"""Centralized Supabase configuration with strict public/privileged separation.

Three distinct configuration objects are exposed so callers only receive the
minimum credentials they require:

1. ``PublicSupabaseConfig`` — ``SUPABASE_URL`` + ``SUPABASE_ANON_KEY`` (safe for
   anon/RLS-scoped clients).
2. ``AdminSupabaseConfig`` — ``SUPABASE_URL`` + ``SUPABASE_SERVICE_ROLE_KEY``
   (privileged server-side only; masked in ``repr()``).
3. ``DatabaseConfig`` — ``DATABASE_URL`` (direct PostgreSQL / migrations only;
   masked in ``repr()``).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Mapping, Optional
from urllib.parse import urlparse

from dotenv import load_dotenv

from backend.supabase_core.exceptions import ConfigurationError

_ALLOWED_ENVIRONMENTS = frozenset({"development", "staging", "production", "test"})
_DEFAULT_ALLOWED_ALGORITHMS = ("ES256", "RS256")


def _validate_http_url(url: str, *, field_name: str, allow_http_local: bool = True) -> str:
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        raise ConfigurationError(
            f"{field_name} must be a valid HTTP(S) URL.",
            code="invalid_configuration",
        )
    is_local = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme == "http" and not (allow_http_local and is_local):
        raise ConfigurationError(
            f"{field_name} must use HTTPS outside local development.",
            code="insecure_configuration",
        )
    return cleaned


def _validate_non_empty(value: Optional[str], *, field_name: str) -> str:
    if not value or not value.strip():
        raise ConfigurationError(
            f"Missing required environment variable: {field_name}.",
            code="missing_configuration",
        )
    return value.strip()


@dataclass(frozen=True)
class PublicSupabaseConfig:
    """Public client configuration (safe for anon/publishable-key clients)."""

    url: str
    anon_key: str = field(repr=False)

    def __repr__(self) -> str:
        return f"PublicSupabaseConfig(url={self.url!r}, anon_key='[REDACTED]')"


@dataclass(frozen=True)
class AdminSupabaseConfig:
    """Privileged server-side configuration. NEVER expose to frontend or Android."""

    url: str
    service_role_key: str = field(repr=False)

    def __repr__(self) -> str:
        return f"AdminSupabaseConfig(url={self.url!r}, service_role_key='[REDACTED]')"


@dataclass(frozen=True)
class DatabaseConfig:
    """Direct PostgreSQL connection configuration for server-side/migration use."""

    database_url: str = field(repr=False)

    def __post_init__(self) -> None:
        parsed = urlparse(self.database_url)
        if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname:
            raise ConfigurationError(
                "DATABASE_URL must be a valid postgres:// or postgresql:// connection string.",
                code="invalid_configuration",
            )

    def __repr__(self) -> str:
        parsed = urlparse(self.database_url)
        host = parsed.hostname or "[unknown]"
        return f"DatabaseConfig(host={host!r}, database_url='[REDACTED]')"


@dataclass(frozen=True)
class JwtConfig:
    """JWT verification settings supporting asymmetric JWKS and optional HS256 fallback."""

    issuer: str
    audience: str = "authenticated"
    jwks_url: str = ""
    jwks_cache_ttl_seconds: int = 600
    allowed_algorithms: tuple[str, ...] = _DEFAULT_ALLOWED_ALGORITHMS
    legacy_jwt_secret: Optional[str] = field(default=None, repr=False)
    verify_remote: bool = False

    def __repr__(self) -> str:
        has_secret = bool(self.legacy_jwt_secret)
        return (
            f"JwtConfig(issuer={self.issuer!r}, audience={self.audience!r}, "
            f"jwks_url={self.jwks_url!r}, allowed_algorithms={self.allowed_algorithms!r}, "
            f"legacy_jwt_secret={'[SET]' if has_secret else '[UNSET]'}, "
            f"verify_remote={self.verify_remote!r})"
        )


@dataclass(frozen=True)
class SupabaseSettings:
    """Aggregated validated Supabase configuration."""

    public: PublicSupabaseConfig
    admin: Optional[AdminSupabaseConfig]
    database: Optional[DatabaseConfig]
    jwt: JwtConfig
    environment: str = "development"
    log_level: str = "INFO"

    def require_admin(self) -> AdminSupabaseConfig:
        """Return privileged server-side config or raise a clear ConfigurationError."""
        if self.admin is None:
            raise ConfigurationError(
                "Missing required environment variable: SUPABASE_SERVICE_ROLE_KEY.",
                code="missing_configuration",
            )
        return self.admin

    def require_database(self) -> DatabaseConfig:
        """Return direct database config or raise a clear ConfigurationError."""
        if self.database is None:
            raise ConfigurationError(
                "Missing required environment variable: DATABASE_URL.",
                code="missing_configuration",
            )
        return self.database

    def secret_values(self) -> tuple[str, ...]:
        """Return sensitive values for log redaction filters."""
        secrets: list[str] = [self.public.anon_key]
        if self.admin is not None:
            secrets.append(self.admin.service_role_key)
        if self.database is not None:
            secrets.append(self.database.database_url)
        if self.jwt.legacy_jwt_secret:
            secrets.append(self.jwt.legacy_jwt_secret)
        return tuple(secrets)


def _parse_bool(raw: Optional[str], default: bool = False) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def load_settings(
    env: Optional[Mapping[str, str]] = None,
    *,
    load_dotenv_file: bool = True,
    require_service_role: bool = False,
    require_database_url: bool = False,
) -> SupabaseSettings:
    """Load and validate Supabase settings from environment variables.

    Args:
        env: Optional mapping override (used in isolated unit tests).
        load_dotenv_file: When True and ``env`` is None, loads ``.env`` if present.
        require_service_role: Fail fast if ``SUPABASE_SERVICE_ROLE_KEY`` is missing.
        require_database_url: Fail fast if ``DATABASE_URL`` is missing.

    Raises:
        ConfigurationError: When required variables are missing or malformed.
    """
    if env is None:
        if load_dotenv_file:
            load_dotenv(override=False)
        source: Mapping[str, str] = os.environ
    else:
        source = env

    environment = (source.get("ENVIRONMENT") or "development").strip().lower()
    if environment not in _ALLOWED_ENVIRONMENTS:
        raise ConfigurationError(
            f"ENVIRONMENT must be one of {sorted(_ALLOWED_ENVIRONMENTS)}.",
            code="invalid_configuration",
        )

    allow_http_local = environment in {"development", "test"}

    raw_url = _validate_non_empty(source.get("SUPABASE_URL"), field_name="SUPABASE_URL")
    supabase_url = _validate_http_url(
        raw_url,
        field_name="SUPABASE_URL",
        allow_http_local=allow_http_local,
    )
    anon_key = _validate_non_empty(
        source.get("SUPABASE_ANON_KEY"),
        field_name="SUPABASE_ANON_KEY",
    )
    public_cfg = PublicSupabaseConfig(url=supabase_url, anon_key=anon_key)

    raw_service_role = (source.get("SUPABASE_SERVICE_ROLE_KEY") or "").strip()
    if require_service_role and not raw_service_role:
        raise ConfigurationError(
            "Missing required environment variable: SUPABASE_SERVICE_ROLE_KEY.",
            code="missing_configuration",
        )
    admin_cfg = (
        AdminSupabaseConfig(url=supabase_url, service_role_key=raw_service_role)
        if raw_service_role
        else None
    )

    if admin_cfg and admin_cfg.service_role_key == public_cfg.anon_key:
        raise ConfigurationError(
            "SUPABASE_SERVICE_ROLE_KEY must not be identical to SUPABASE_ANON_KEY.",
            code="invalid_configuration",
        )

    raw_db_url = (source.get("DATABASE_URL") or "").strip()
    if require_database_url and not raw_db_url:
        raise ConfigurationError(
            "Missing required environment variable: DATABASE_URL.",
            code="missing_configuration",
        )
    db_cfg = DatabaseConfig(database_url=raw_db_url) if raw_db_url else None

    default_issuer = f"{supabase_url}/auth/v1"
    raw_issuer = (source.get("SUPABASE_JWT_ISSUER") or "").strip()
    issuer = _validate_http_url(
        raw_issuer or default_issuer,
        field_name="SUPABASE_JWT_ISSUER",
        allow_http_local=allow_http_local,
    )

    default_jwks = f"{supabase_url}/auth/v1/.well-known/jwks.json"
    raw_jwks = (source.get("SUPABASE_JWKS_URL") or "").strip()
    jwks_url = _validate_http_url(
        raw_jwks or default_jwks,
        field_name="SUPABASE_JWKS_URL",
        allow_http_local=allow_http_local,
    )

    audience = (source.get("SUPABASE_JWT_AUDIENCE") or "authenticated").strip()
    if not audience:
        raise ConfigurationError(
            "SUPABASE_JWT_AUDIENCE cannot be empty.",
            code="invalid_configuration",
        )

    raw_ttl = (source.get("SUPABASE_JWKS_CACHE_TTL_SECONDS") or "600").strip()
    try:
        jwks_ttl = int(raw_ttl)
    except ValueError as exc:
        raise ConfigurationError(
            "SUPABASE_JWKS_CACHE_TTL_SECONDS must be a positive integer.",
            code="invalid_configuration",
        ) from exc
    if jwks_ttl <= 0:
        raise ConfigurationError(
            "SUPABASE_JWKS_CACHE_TTL_SECONDS must be a positive integer.",
            code="invalid_configuration",
        )

    legacy_secret = (source.get("SUPABASE_JWT_SECRET") or "").strip() or None
    allowed_algs = list(_DEFAULT_ALLOWED_ALGORITHMS)
    if legacy_secret:
        allowed_algs.append("HS256")

    raw_log_level = (source.get("LOG_LEVEL") or "INFO").strip().upper()
    verify_remote = _parse_bool(source.get("SUPABASE_AUTH_VERIFY_REMOTE"), default=False)

    jwt_cfg = JwtConfig(
        issuer=issuer,
        audience=audience,
        jwks_url=jwks_url,
        jwks_cache_ttl_seconds=jwks_ttl,
        allowed_algorithms=tuple(allowed_algs),
        legacy_jwt_secret=legacy_secret,
        verify_remote=verify_remote,
    )

    return SupabaseSettings(
        public=public_cfg,
        admin=admin_cfg,
        database=db_cfg,
        jwt=jwt_cfg,
        environment=environment,
        log_level=raw_log_level,
    )
