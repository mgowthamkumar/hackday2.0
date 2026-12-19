"""Supabase Phone Authentication and JWT/JWKS verification helpers.

Security properties:
- Validates asymmetric Supabase JWTs (ES256/RS256) using the project's JWKS
  endpoint with TTL caching and automatic key-rotation refresh on unknown ``kid``.
- Supports legacy HS256 ONLY when ``SUPABASE_JWT_SECRET`` is explicitly set.
- Strictly validates signature, ``iss``, ``aud``, ``exp``, ``sub`` (UUID), and
  ``role`` (must be ``authenticated``; never trusts ``user_metadata`` for authz).
- Phone OTP flows delegate entirely to Supabase Auth — OTPs are never stored
  in the application database and never fabricated.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional
from uuid import UUID

from backend.supabase_core.config import JwtConfig
from backend.supabase_core.exceptions import AuthenticationError, ValidationError
from backend.supabase_core.logging_utils import (
    get_safe_logger,
    mask_phone,
    normalize_e164_phone,
)

logger = get_safe_logger("loanshield.supabase_core.auth")


@dataclass(frozen=True)
class AuthenticatedUser:
    """Verified caller identity extracted from a validated Supabase JWT."""

    id: UUID
    role: str
    phone_number: Optional[str] = None
    session_id: Optional[str] = None
    aal: Optional[str] = None
    app_metadata: dict[str, Any] = field(default_factory=dict)
    token_exp: Optional[int] = None
    raw_claims: dict[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class AuthSession:
    """Sanitized session payload returned after OTP verification or refresh."""

    access_token: str = field(repr=False)
    refresh_token: Optional[str] = field(default=None, repr=False)
    token_type: str = "bearer"
    expires_in: Optional[int] = None
    expires_at: Optional[int] = None
    user_id: Optional[UUID] = None
    phone_number: Optional[str] = None


def extract_bearer_token(authorization_header: Optional[str]) -> str:
    """Extract the JWT string from an HTTP ``Authorization: Bearer <token>`` header."""
    if not authorization_header or not authorization_header.strip():
        raise AuthenticationError(
            "Missing Authorization header.",
            code="missing_token",
        )
    parts = authorization_header.strip().split()
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
        raise AuthenticationError(
            "Authorization header must use the 'Bearer <token>' format.",
            code="invalid_token",
        )
    return parts[1].strip()


class _JwksCache:
    """Thread-safe TTL cache for Supabase JWKS with key-rotation refresh support."""

    def __init__(
        self,
        jwks_url: str,
        *,
        ttl_seconds: int = 600,
        fetcher: Optional[Callable[[str], dict[str, Any]]] = None,
    ) -> None:
        self._jwks_url = jwks_url
        self._ttl_seconds = ttl_seconds
        self._fetcher = fetcher or self._default_fetch
        self._lock = threading.Lock()
        self._keys_by_kid: dict[str, dict[str, Any]] = {}
        self._fetched_at: float = 0.0

    @staticmethod
    def _default_fetch(url: str) -> dict[str, Any]:
        import httpx

        response = httpx.get(url, timeout=5.0, headers={"Accept": "application/json"})
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict) or "keys" not in data:
            raise ValueError("Invalid JWKS document structure.")
        return data

    def _refresh_locked(self) -> None:
        try:
            jwks_doc = self._fetcher(self._jwks_url)
        except Exception as exc:
            raise AuthenticationError(
                "Unable to retrieve signing keys from Supabase JWKS endpoint.",
                code="jwks_unavailable",
                status_code=503,
            ) from exc

        keys = jwks_doc.get("keys")
        if not isinstance(keys, list):
            raise AuthenticationError(
                "Malformed JWKS response received from Supabase.",
                code="jwks_unavailable",
                status_code=503,
            )

        parsed: dict[str, dict[str, Any]] = {}
        for jwk in keys:
            if isinstance(jwk, dict) and jwk.get("kid"):
                parsed[str(jwk["kid"])] = jwk
        self._keys_by_kid = parsed
        self._fetched_at = time.monotonic()

    def get_jwk_for_kid(self, kid: str) -> dict[str, Any]:
        """Return the JWK matching ``kid``, forcing one refresh on cache miss (rotation)."""
        with self._lock:
            is_expired = (time.monotonic() - self._fetched_at) >= self._ttl_seconds
            if not self._keys_by_kid or is_expired:
                self._refresh_locked()

            jwk = self._keys_by_kid.get(kid)
            if jwk is None:
                # Key may have just rotated; refresh once before rejecting.
                self._refresh_locked()
                jwk = self._keys_by_kid.get(kid)

            if jwk is None:
                raise AuthenticationError(
                    "Token signing key is not recognized.",
                    code="invalid_token",
                )
            return jwk

    def invalidate(self) -> None:
        with self._lock:
            self._keys_by_kid.clear()
            self._fetched_at = 0.0


class JwtVerifier:
    """Verifies Supabase-issued access tokens locally (JWKS or explicit HS256 fallback).

    Compatible with Supabase projects using ES256/RS256 asymmetric signing keys
    (recommended) as well as legacy HS256 symmetric secrets when explicitly configured.
    """

    def __init__(
        self,
        config: JwtConfig,
        *,
        jwks_fetcher: Optional[Callable[[str], dict[str, Any]]] = None,
        remote_verifier: Optional[Callable[[str], Any]] = None,
    ) -> None:
        self._config = config
        self._jwks_cache = _JwksCache(
            config.jwks_url,
            ttl_seconds=config.jwks_cache_ttl_seconds,
            fetcher=jwks_fetcher,
        )
        self._remote_verifier = remote_verifier

    def invalidate_jwks_cache(self) -> None:
        self._jwks_cache.invalidate()

    def _resolve_signing_key(self, token: str) -> tuple[Any, list[str]]:
        import jwt
        from jwt import PyJWK

        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AuthenticationError("Malformed JWT header.", code="invalid_token") from exc

        alg = header.get("alg")
        if not alg or alg not in self._config.allowed_algorithms:
            raise AuthenticationError(
                "Unsupported JWT signing algorithm.",
                code="invalid_token",
            )

        if alg == "HS256":
            if not self._config.legacy_jwt_secret:
                raise AuthenticationError(
                    "Symmetric JWT verification is not enabled for this project.",
                    code="invalid_token",
                )
            return self._config.legacy_jwt_secret, ["HS256"]

        kid = header.get("kid")
        if not kid or not isinstance(kid, str):
            raise AuthenticationError(
                "JWT header is missing required 'kid' claim.",
                code="invalid_token",
            )

        jwk_dict = self._jwks_cache.get_jwk_for_kid(kid)
        try:
            jwk_obj = PyJWK.from_dict(jwk_dict)
        except Exception as exc:
            raise AuthenticationError(
                "Invalid JWK returned by signing-key endpoint.",
                code="jwks_unavailable",
                status_code=503,
            ) from exc
        return jwk_obj.key, [alg]

    def verify_token(self, token: str) -> AuthenticatedUser:
        """Verify a raw Supabase access token and return ``AuthenticatedUser``."""
        import jwt

        if not token or not token.strip():
            raise AuthenticationError("Missing access token.", code="missing_token")
        raw_token = token.strip()

        key, algorithms = self._resolve_signing_key(raw_token)

        try:
            claims = jwt.decode(
                raw_token,
                key,
                algorithms=algorithms,
                audience=self._config.audience,
                issuer=self._config.issuer,
                options={"require": ["exp", "sub", "iss", "aud"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthenticationError(
                "Access token has expired.",
                code="expired_token",
            ) from exc
        except jwt.InvalidIssuerError as exc:
            raise AuthenticationError(
                "Access token issuer is invalid.",
                code="invalid_issuer",
            ) from exc
        except jwt.InvalidAudienceError as exc:
            raise AuthenticationError(
                "Access token audience is invalid.",
                code="invalid_audience",
            ) from exc
        except jwt.PyJWTError as exc:
            raise AuthenticationError(
                "Invalid access token.",
                code="invalid_token",
            ) from exc

        role = str(claims.get("role") or "")
        if role != "authenticated":
            raise AuthenticationError(
                "Access token does not represent an authenticated user.",
                code="invalid_role",
            )

        # Reject anonymous Supabase sign-ins where strict phone authentication is required.
        if claims.get("is_anonymous") is True:
            raise AuthenticationError(
                "Anonymous sessions are not permitted.",
                code="anonymous_not_allowed",
            )

        try:
            user_id = UUID(str(claims["sub"]))
        except (ValueError, TypeError) as exc:
            raise AuthenticationError(
                "Access token subject is not a valid UUID.",
                code="invalid_token",
            ) from exc

        if self._config.verify_remote and self._remote_verifier is not None:
            self._verify_remote_session(raw_token, user_id)

        app_metadata = claims.get("app_metadata")
        safe_app_metadata = dict(app_metadata) if isinstance(app_metadata, Mapping) else {}
        phone_claim = claims.get("phone")
        phone_value = str(phone_claim) if phone_claim else None

        return AuthenticatedUser(
            id=user_id,
            role=role,
            phone_number=phone_value,
            session_id=str(claims["session_id"]) if claims.get("session_id") else None,
            aal=str(claims["aal"]) if claims.get("aal") else None,
            app_metadata=safe_app_metadata,
            token_exp=int(claims["exp"]) if claims.get("exp") is not None else None,
            raw_claims=dict(claims),
        )

    def _verify_remote_session(self, token: str, expected_user_id: UUID) -> None:
        try:
            response = self._remote_verifier(token)  # type: ignore[misc]
        except AuthenticationError:
            raise
        except Exception as exc:
            raise AuthenticationError(
                "Session could not be verified with Supabase Auth.",
                code="session_revoked",
            ) from exc

        remote_user = getattr(response, "user", None)
        remote_id = getattr(remote_user, "id", None)
        if not remote_id or str(remote_id) != str(expected_user_id):
            raise AuthenticationError(
                "Session is no longer valid.",
                code="session_revoked",
            )


def _map_auth_provider_error(exc: Exception, *, fallback_code: str = "auth_provider_error") -> AuthenticationError:
    """Convert raw Supabase Auth errors into safe, consistent ``AuthenticationError``s."""
    message = str(exc).lower()
    if "expired" in message and "otp" in message:
        return AuthenticationError("OTP code has expired. Please request a new code.", code="expired_otp")
    if "expired" in message and "token" in message:
        return AuthenticationError("OTP code or token has expired.", code="expired_otp")
    if "invalid" in message and ("otp" in message or "token" in message):
        return AuthenticationError("Invalid OTP code.", code="invalid_otp")
    if "already registered" in message or "already exists" in message or "duplicate" in message:
        return AuthenticationError(
            "An account with this phone number already exists.",
            code="duplicate_account",
            status_code=409,
        )
    if "invalid" in message and "phone" in message:
        return AuthenticationError(
            "The provided phone number is invalid.",
            code="invalid_phone",
            status_code=422,
        )
    if "rate limit" in message or "too many" in message:
        return AuthenticationError(
            "Too many authentication attempts. Please wait and try again.",
            code="rate_limited",
            status_code=429,
        )
    if "session" in message and ("invalid" in message or "not found" in message):
        return AuthenticationError(
            "Authentication session is invalid or expired.",
            code="session_invalid",
        )
    return AuthenticationError(
        "Authentication request failed.",
        code=fallback_code,
    )


def _extract_session(response: Any) -> AuthSession:
    session = getattr(response, "session", None)
    user = getattr(response, "user", None)
    access_token = getattr(session, "access_token", None) if session else None
    if not access_token:
        raise AuthenticationError(
            "OTP verification did not establish a valid session.",
            code="invalid_otp",
        )
    user_id_raw = getattr(user, "id", None) if user else None
    parsed_user_id: Optional[UUID] = None
    if user_id_raw:
        try:
            parsed_user_id = UUID(str(user_id_raw))
        except ValueError:
            parsed_user_id = None
    return AuthSession(
        access_token=str(access_token),
        refresh_token=getattr(session, "refresh_token", None),
        token_type=str(getattr(session, "token_type", "bearer") or "bearer"),
        expires_in=getattr(session, "expires_in", None),
        expires_at=getattr(session, "expires_at", None),
        user_id=parsed_user_id,
        phone_number=getattr(user, "phone", None) if user else None,
    )


class SupabasePhoneAuthService:
    """Phone-number OTP authentication wrapper around Supabase Auth.

    Never stores OTP codes in PostgreSQL, never bypasses Supabase Auth, and
    never fabricates successful OTP delivery or verification.
    """

    def __init__(self, client: Any) -> None:
        self._client = client

    def request_otp(
        self,
        phone_number: str,
        *,
        should_create_user: bool = True,
    ) -> dict[str, Any]:
        """Request an SMS OTP via Supabase Auth.

        Raises ``ValidationError`` for malformed phone numbers or
        ``AuthenticationError`` when Supabase Auth rejects the request.
        """
        normalized = normalize_e164_phone(phone_number)
        logger.info("Requesting phone OTP for %s", mask_phone(normalized))
        try:
            self._client.auth.sign_in_with_otp(
                {
                    "phone": normalized,
                    "options": {"should_create_user": should_create_user},
                }
            )
        except ValidationError:
            raise
        except Exception as exc:
            raise _map_auth_provider_error(exc, fallback_code="otp_send_failed") from exc

        return {
            "otp_requested": True,
            "phone_masked": mask_phone(normalized),
        }

    def register_with_phone(self, phone_number: str) -> dict[str, Any]:
        """Initiate phone registration by requesting an OTP with user creation enabled."""
        return self.request_otp(phone_number, should_create_user=True)

    def verify_otp(
        self,
        phone_number: str,
        otp_token: str,
        *,
        otp_type: str = "sms",
    ) -> AuthSession:
        """Verify a user-supplied SMS OTP through Supabase Auth and return a session."""
        normalized = normalize_e164_phone(phone_number)
        cleaned_otp = (otp_token or "").strip()
        if not cleaned_otp.isdigit() or not (4 <= len(cleaned_otp) <= 8):
            raise ValidationError(
                "OTP code must contain 4 to 8 digits.",
                code="invalid_otp",
            )
        if otp_type not in {"sms", "phone_change"}:
            raise ValidationError(
                "Unsupported phone OTP verification type.",
                code="invalid_otp_type",
            )

        logger.info("Verifying phone OTP for %s", mask_phone(normalized))
        try:
            response = self._client.auth.verify_otp(
                {
                    "phone": normalized,
                    "token": cleaned_otp,
                    "type": otp_type,
                }
            )
        except Exception as exc:
            raise _map_auth_provider_error(exc, fallback_code="otp_verify_failed") from exc

        return _extract_session(response)

    def refresh_session(self, refresh_token: str) -> AuthSession:
        """Refresh an authenticated Supabase session using a valid refresh token."""
        cleaned = (refresh_token or "").strip()
        if not cleaned:
            raise AuthenticationError("Refresh token is required.", code="missing_token")
        try:
            response = self._client.auth.refresh_session(cleaned)
        except Exception as exc:
            raise _map_auth_provider_error(exc, fallback_code="session_refresh_failed") from exc
        return _extract_session(response)

    def validate_access_token_remote(self, access_token: str) -> AuthenticatedUser:
        """Validate an access token directly against Supabase Auth ``get_user``."""
        cleaned = (access_token or "").strip()
        if not cleaned:
            raise AuthenticationError("Access token is required.", code="missing_token")
        try:
            response = self._client.auth.get_user(cleaned)
        except Exception as exc:
            raise _map_auth_provider_error(exc, fallback_code="invalid_token") from exc

        user = getattr(response, "user", None)
        user_id_raw = getattr(user, "id", None) if user else None
        if not user_id_raw:
            raise AuthenticationError("Invalid access token.", code="invalid_token")
        return AuthenticatedUser(
            id=UUID(str(user_id_raw)),
            role=str(getattr(user, "role", "authenticated") or "authenticated"),
            phone_number=getattr(user, "phone", None),
            app_metadata=dict(getattr(user, "app_metadata", None) or {}),
        )

    def logout(self, access_token: Optional[str] = None, *, scope: str = "global") -> bool:
        """Sign out and revoke the user's Supabase session."""
        if scope not in {"global", "local", "others"}:
            raise ValidationError("Invalid sign-out scope.", code="invalid_scope")
        try:
            if access_token and hasattr(self._client.auth, "admin"):
                self._client.auth.admin.sign_out(access_token, scope=scope)
            else:
                self._client.auth.sign_out({"scope": scope})
        except Exception as exc:
            raise _map_auth_provider_error(exc, fallback_code="logout_failed") from exc
        return True
