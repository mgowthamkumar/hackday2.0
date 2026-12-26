"""Server-side Supabase Auth proxy for Email OTP and Google OAuth PKCE flows.

Moves OAuth initiation, PKCE verifier storage (signed HttpOnly cookie), code exchange,
and Email OTP verification strictly onto the FastAPI backend so deployed clients never
depend on fragile frontend `#/login` fragments or fall back to ``http://localhost:3000``.

Security guarantees:
  - Uses ONLY the project's public ``SUPABASE_ANON_KEY`` when calling GoTrue REST endpoints.
  - Signs PKCE cookie state with HMAC-SHA256 derived from a server-side secret.
  - Validates ``frontend_url`` and ``return_to`` strictly against allowlists (no open redirects).
  - Never logs OTP codes, access tokens, refresh tokens, or API keys.
  - Never fabricates JWTs or bypasses Supabase Auth.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from typing import Any, Optional
from urllib.parse import quote, urlencode, urlparse

import httpx
from fastapi import Request

from backend.app.config import AppSettings
from backend.app.core.exceptions import ApiError
from backend.app.core.logging import get_app_logger

logger = get_app_logger("loanshield.api.auth_proxy")

PKCE_COOKIE_NAME = "loanshield_pkce_state"
PKCE_TTL_SECONDS = 600
DEFAULT_FRONTEND_URL = "https://mgowthamkumar.github.io/hackday2.0/"
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
_OTP_RE = re.compile(r"^\d{4,10}$")
_RETRY_AFTER_MSG_RE = re.compile(r"after\s+(\d+)\s*second", re.IGNORECASE)
_EPHEMERAL_STATE_KEY = secrets.token_bytes(32)


def sanitize_return_route(raw: Optional[str]) -> str:
    """Allow only internal SPA routes starting with a single '/'."""
    if not raw:
        return "/"
    cleaned = raw.strip()
    if not cleaned.startswith("/") or cleaned.startswith("//") or cleaned.startswith("/login"):
        return "/"
    if any(ch in cleaned for ch in ("\r", "\n", "\\")):
        return "/"
    return cleaned[:200]


def _normalize_https_url(raw_url: str) -> Optional[str]:
    try:
        parsed = urlparse(raw_url.strip())
    except ValueError:
        return None
    if parsed.scheme != "https" or not parsed.netloc:
        return None
    if (parsed.hostname or "").lower() in _LOCAL_HOSTS:
        return None
    path = parsed.path or "/"
    if not path.endswith("/"):
        path = f"{path}/"
    return f"{parsed.scheme}://{parsed.netloc}{path}"


def _is_origin_allowed(url: str, settings: AppSettings) -> bool:
    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    if origin in settings.cors_origin_list:
        return True
    if settings.frontend_app_url:
        configured = _normalize_https_url(settings.frontend_app_url)
        if configured:
            cfg_parsed = urlparse(configured)
            if origin == f"{cfg_parsed.scheme}://{cfg_parsed.netloc}":
                return True
    if settings.cors_origin_regex:
        try:
            if re.fullmatch(settings.cors_origin_regex, origin):
                return True
        except re.error:
            pass
    if origin == "https://mgowthamkumar.github.io":
        return True
    return False


def resolve_frontend_url(settings: AppSettings, preferred: Optional[str] = None) -> str:
    """Resolve a trusted, non-localhost HTTPS frontend URL (never redirects to localhost)."""
    if preferred:
        norm = _normalize_https_url(preferred)
        if norm and _is_origin_allowed(norm, settings):
            return norm

    if settings.frontend_app_url:
        norm = _normalize_https_url(settings.frontend_app_url)
        if norm:
            return norm

    for origin in settings.cors_origin_list:
        norm = _normalize_https_url(origin)
        if not norm:
            continue
        if "github.io" in norm and urlparse(norm).path == "/":
            return f"{norm}hackday2.0/"
        return norm

    return DEFAULT_FRONTEND_URL


def resolve_backend_callback_url(request: Request, settings: AppSettings) -> str:
    """Resolve the public HTTPS backend callback URL registered for server-side auth."""
    if settings.auth_callback_url:
        cleaned = settings.auth_callback_url.strip().rstrip("/")
        parsed = urlparse(cleaned)
        if parsed.scheme == "https" and parsed.netloc and (parsed.hostname or "").lower() not in _LOCAL_HOSTS:
            return cleaned

    forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",", 1)[0].strip().lower()
    forwarded_host = (request.headers.get("x-forwarded-host") or "").split(",", 1)[0].strip()
    host = forwarded_host or request.headers.get("host") or request.url.netloc
    proto = "https" if settings.is_production or forwarded_proto == "https" else (request.url.scheme or "https")
    if (host.split(":")[0] or "").lower() in _LOCAL_HOSTS and settings.is_production:
        raise ApiError(
            "AUTH_CALLBACK_URL must be configured to a public HTTPS URL in production.",
            code="auth_callback_unconfigured",
            status_code=503,
        )
    return f"{proto}://{host}/api/{settings.api_version}/auth/oauth/callback"


def _signing_key(settings: AppSettings) -> bytes:
    seed = settings.supabase_jwt_secret or settings.supabase_service_role_key or ""
    if seed:
        return hashlib.sha256(f"loanshield-pkce:{seed}".encode("utf-8")).digest()
    return _EPHEMERAL_STATE_KEY


def generate_pkce_pair() -> tuple[str, str]:
    """Return (code_verifier, S256 code_challenge)."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def sign_pkce_state(payload: dict[str, Any], settings: AppSettings) -> str:
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    body_b64 = base64.urlsafe_b64encode(body).rstrip(b"=").decode("ascii")
    sig = hmac.new(_signing_key(settings), body_b64.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    return f"{body_b64}.{sig_b64}"


def verify_pkce_state(token: Optional[str], settings: AppSettings) -> Optional[dict[str, Any]]:
    if not token or "." not in token:
        return None
    body_b64, sig_b64 = token.split(".", 1)
    expected = hmac.new(_signing_key(settings), body_b64.encode("ascii"), hashlib.sha256).digest()
    expected_b64 = base64.urlsafe_b64encode(expected).rstrip(b"=").decode("ascii")
    if not hmac.compare_digest(expected_b64, sig_b64):
        return None
    try:
        padded = body_b64 + ("=" * (-len(body_b64) % 4))
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    if float(data.get("exp", 0)) < time.time():
        return None
    return data


def build_frontend_session_redirect(
    frontend_url: str,
    session: dict[str, Any],
    return_route: str = "/",
) -> str:
    """Redirect back to the HTTPS frontend carrying session strictly in URL fragment (#...)."""
    fragment_params = {
        "access_token": str(session["access_token"]),
        "token_type": str(session.get("token_type") or "bearer"),
        "expires_in": str(session.get("expires_in") or 3600),
        "type": "oauth",
    }
    if session.get("refresh_token"):
        fragment_params["refresh_token"] = str(session["refresh_token"])
    safe_route = sanitize_return_route(return_route)
    if safe_route != "/":
        fragment_params["return_to"] = safe_route
    return f"{frontend_url}#{urlencode(fragment_params)}"


def build_frontend_error_redirect(frontend_url: str, error_message: str) -> str:
    safe_msg = (error_message or "Authentication could not be completed.")[:180]
    return f"{frontend_url}#/login?error={quote(safe_msg, safe='')}"


class SupabaseAuthProxyClient:
    """Async server-side GoTrue client using only public Supabase URL & anon key."""

    def __init__(
        self,
        *,
        supabase_url: Optional[str],
        supabase_anon_key: Optional[str],
        timeout_seconds: float = 12.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self._url = (supabase_url or "").strip().rstrip("/")
        self._anon_key = (supabase_anon_key or "").strip()
        self._timeout = httpx.Timeout(timeout_seconds)
        self._transport = transport

    @property
    def is_configured(self) -> bool:
        return bool(self._url and self._anon_key)

    def _require_configured(self) -> None:
        if not self.is_configured:
            raise ApiError(
                "Supabase Auth is not configured on the backend (set SUPABASE_URL and SUPABASE_ANON_KEY).",
                code="supabase_auth_unconfigured",
                status_code=503,
            )

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=self._timeout, transport=self._transport)

    def _headers(self) -> dict[str, str]:
        return {
            "apikey": self._anon_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def build_google_authorize_url(self, *, redirect_to: str, code_challenge: str) -> str:
        self._require_configured()
        params = urlencode(
            {
                "provider": "google",
                "redirect_to": redirect_to,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "prompt": "select_account",
            }
        )
        return f"{self._url}/auth/v1/authorize?{params}"

    async def send_email_otp(
        self,
        email: str,
        *,
        create_user: bool = True,
        redirect_to: str,
    ) -> str:
        self._require_configured()
        clean_email = email.strip()
        if len(clean_email) > 254 or not _EMAIL_RE.match(clean_email):
            raise ApiError("Please enter a valid email address.", code="invalid_email", status_code=400)

        target = f"{self._url}/auth/v1/otp?{urlencode({'redirect_to': redirect_to})}"
        try:
            async with self._client() as client:
                res = await client.post(
                    target,
                    headers=self._headers(),
                    json={"email": clean_email, "create_user": create_user},
                )
        except httpx.TimeoutException as exc:
            raise ApiError("Email OTP request timed out.", code="auth_timeout", status_code=504) from exc
        except httpx.RequestError as exc:
            logger.warning("Supabase email OTP request failed: %s", type(exc).__name__)
            raise ApiError("Unable to reach Supabase Auth.", code="auth_unavailable", status_code=503) from exc

        if res.status_code >= 400:
            self._raise_gotrue_error(res, default_msg="Failed to send email OTP.")
        return clean_email

    async def verify_email_otp(self, email: str, token: str) -> dict[str, Any]:
        self._require_configured()
        clean_email = email.strip()
        clean_token = token.strip()
        if len(clean_email) > 254 or not _EMAIL_RE.match(clean_email):
            raise ApiError("Please enter a valid email address.", code="invalid_email", status_code=400)
        if not _OTP_RE.match(clean_token):
            raise ApiError("OTP code must be 4-10 numeric digits.", code="invalid_otp", status_code=400)

        try:
            async with self._client() as client:
                res = await client.post(
                    f"{self._url}/auth/v1/verify",
                    headers=self._headers(),
                    json={"email": clean_email, "token": clean_token, "type": "email"},
                )
        except httpx.TimeoutException as exc:
            raise ApiError("Email OTP verification timed out.", code="auth_timeout", status_code=504) from exc
        except httpx.RequestError as exc:
            logger.warning("Supabase email OTP verify failed: %s", type(exc).__name__)
            raise ApiError("Unable to reach Supabase Auth.", code="auth_unavailable", status_code=503) from exc

        if res.status_code >= 400:
            self._raise_gotrue_error(res, default_msg="Invalid or expired email OTP code.")
        data = res.json()
        if not isinstance(data, dict) or not data.get("access_token"):
            raise ApiError("OTP verification did not return a session.", code="auth_failed", status_code=401)
        return data

    async def exchange_pkce_code(self, code: str, code_verifier: str) -> dict[str, Any]:
        self._require_configured()
        try:
            async with self._client() as client:
                res = await client.post(
                    f"{self._url}/auth/v1/token?grant_type=pkce",
                    headers=self._headers(),
                    json={"auth_code": code, "code_verifier": code_verifier},
                )
        except httpx.TimeoutException as exc:
            raise ApiError("OAuth token exchange timed out.", code="auth_timeout", status_code=504) from exc
        except httpx.RequestError as exc:
            logger.warning("Supabase PKCE exchange failed: %s", type(exc).__name__)
            raise ApiError("Unable to reach Supabase Auth.", code="auth_unavailable", status_code=503) from exc

        if res.status_code >= 400:
            self._raise_gotrue_error(res, default_msg="Google OAuth code exchange failed.")
        data = res.json()
        if not isinstance(data, dict) or not data.get("access_token"):
            raise ApiError("Google sign-in did not return a session.", code="auth_failed", status_code=401)
        return data

    @staticmethod
    def _parse_retry_after(res: httpx.Response, message: str) -> int:
        header = (res.headers.get("retry-after") or "").strip()
        if header.isdigit():
            return max(1, min(3600, int(header)))
        match = _RETRY_AFTER_MSG_RE.search(message)
        if match:
            return max(1, min(3600, int(match.group(1))))
        return 60

    @classmethod
    def _raise_gotrue_error(cls, res: httpx.Response, *, default_msg: str) -> None:
        msg = default_msg
        provider_code: Optional[str] = None
        try:
            body = res.json()
            if isinstance(body, dict):
                msg = str(body.get("msg") or body.get("message") or body.get("error_description") or default_msg)
                raw_code = body.get("error_code") or body.get("code")
                if isinstance(raw_code, str) and raw_code.strip():
                    provider_code = raw_code.strip()[:64]
        except ValueError:
            pass
        if res.status_code == 429:
            retry_after = cls._parse_retry_after(res, msg)
            details: dict[str, Any] = {"retry_after_seconds": retry_after}
            if provider_code:
                details["provider_code"] = provider_code
            raise ApiError(
                msg,
                code="rate_limited",
                status_code=429,
                details=details,
                headers={"Retry-After": str(retry_after)},
            )
        if res.status_code in {401, 403}:
            raise ApiError(msg, code="invalid_or_expired_otp", status_code=401)
        if res.status_code in {400, 404, 422}:
            code = f"auth_rejected_{provider_code}" if provider_code else "auth_request_rejected"
            raise ApiError(msg, code=code[:64], status_code=400)
        raise ApiError(
            msg,
            code=f"auth_provider_{provider_code}"[:64] if provider_code else "auth_provider_error",
            status_code=502,
            details={"provider_code": provider_code} if provider_code else None,
        )
