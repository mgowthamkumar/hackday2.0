"""Centralized FastAPI application settings backed by Pydantic Settings.

Reuses ``backend.supabase_core.config.load_settings`` as the single source of
truth for Supabase credentials and JWT configuration — zero duplicate clients
or auth config.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal, Optional

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from backend.supabase_core.config import SupabaseSettings, load_settings
from backend.supabase_core.exceptions import ConfigurationError

EnvironmentName = Literal["development", "staging", "production", "test"]


class AppSettings(BaseSettings):
    """Validated runtime configuration for the LoanShield AI FastAPI service."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Core application
    app_name: str = Field(default="LoanShield AI API")
    environment: EnvironmentName = Field(default="development")
    debug: bool = Field(default=False)
    api_version: str = Field(default="v1")
    log_level: str = Field(default="INFO")

    # Supabase configuration (passed straight into supabase_core.load_settings)
    supabase_url: Optional[str] = Field(default=None)
    supabase_anon_key: Optional[str] = Field(default=None, repr=False)
    supabase_service_role_key: Optional[str] = Field(default=None, repr=False)
    database_url: Optional[str] = Field(default=None, repr=False)
    supabase_jwt_issuer: Optional[str] = Field(default=None)
    supabase_jwt_audience: str = Field(default="authenticated")
    supabase_jwks_url: Optional[str] = Field(default=None)
    supabase_jwks_cache_ttl_seconds: int = Field(default=600, gt=0)
    supabase_jwt_secret: Optional[str] = Field(default=None, repr=False)
    supabase_auth_verify_remote: bool = Field(default=False)
    frontend_app_url: Optional[str] = Field(
        default=None,
        description="Public HTTPS frontend URL used for server-side OAuth/email redirects (never localhost).",
    )
    auth_callback_url: Optional[str] = Field(
        default=None,
        description="Optional explicit HTTPS backend callback URL (e.g. https://hackday2-0.onrender.com/api/v1/auth/oauth/callback).",
    )

    # Security / CORS / Request limits
    cors_origins: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173",
        description="Comma-separated list of allowed CORS origins. Wildcard '*' is forbidden in production.",
    )
    cors_origin_regex: Optional[str] = Field(
        default=None,
        description="Optional strict regex for trusted HTTPS preview origins (e.g. ^https://hackday2-0-[a-z0-9-]+\\.vercel\\.app$).",
    )
    cors_allow_credentials: bool = Field(
        default=False,
        description="Keep false for Bearer-token APIs unless cookie auth is explicitly introduced.",
    )
    hsts_enabled: bool = Field(default=True)
    enable_api_docs: bool = Field(
        default=False,
        description="Keep false in production unless OpenAPI UI exposure is explicitly approved.",
    )
    max_request_body_bytes: int = Field(default=65536, ge=1024, le=1_048_576)
    max_sms_length: int = Field(default=2000, ge=10, le=5000)

    # Pluggable rate-limiting settings (swap backend for Redis in Implementation 03)
    rate_limit_enabled: bool = Field(default=True)
    rate_limit_requests_per_minute: int = Field(default=120, ge=1)
    rate_limit_sms_analyze_per_minute: int = Field(default=30, ge=1)
    rate_limit_analytics_per_minute: int = Field(default=60, ge=1)
    rate_limit_history_per_minute: int = Field(default=60, ge=1)
    rate_limit_unauth_ip_per_minute: int = Field(default=30, ge=1)
    rate_limit_email_otp_max_sends: int = Field(default=4, ge=1, le=20)
    rate_limit_email_otp_window_seconds: int = Field(default=3600, ge=60, le=86400)

    # Optional external AI service hook (Member 2 integration)
    ai_service_url: Optional[str] = Field(default=None)
    ai_service_timeout_seconds: float = Field(default=10.0, gt=0.0, le=60.0)
    ai_service_api_key: Optional[str] = Field(default=None, repr=False)
    loanshield_message_encryption_key: Optional[str] = Field(default=None, repr=False)

    # Optional Vonage Verify API settings (Phone OTP — backend only, never expose to clients)
    vonage_api_key: Optional[str] = Field(default=None, repr=False)
    vonage_api_secret: Optional[str] = Field(default=None, repr=False)
    vonage_brand_name: str = Field(default="LoanShield", min_length=1, max_length=18)

    # Google OAuth credentials for read-only Gmail inbox sync (backend only — never expose to clients)
    google_client_id: Optional[str] = Field(default=None)
    google_client_secret: Optional[str] = Field(default=None, repr=False)
    gmail_oauth_callback_url: Optional[str] = Field(
        default=None,
        description="Optional explicit HTTPS callback URL (e.g. https://hackday2-0.onrender.com/api/v1/gmail/oauth/callback).",
    )

    # PostgreSQL / SQLAlchemy pool settings (Implementation 04)
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=20, ge=0, le=200)
    db_pool_timeout: int = Field(default=30, ge=1, le=300)
    db_pool_recycle: int = Field(default=1800, ge=60, le=86400)
    db_connect_timeout: int = Field(default=10, ge=1, le=60)
    db_echo: bool = Field(default=False)
    db_ssl_mode: Literal["disable", "allow", "prefer", "require", "verify-ca", "verify-full"] = Field(
        default="require"
    )
    db_statement_cache_size: int = Field(
        default=0,
        ge=0,
        le=1024,
        description="Set 0 for Supabase PgBouncer transaction pooler compatibility.",
    )

    # Redis configuration (caching, atomic rate limiting, ARQ job queue)
    redis_url: str = Field(default="redis://localhost:6379/0", repr=False)
    redis_enabled: bool = Field(default=True)
    redis_max_connections: int = Field(default=20, ge=1, le=500)
    redis_socket_timeout: float = Field(default=5.0, gt=0.0, le=60.0)
    redis_connect_timeout: float = Field(default=5.0, gt=0.0, le=60.0)
    redis_cache_default_ttl: int = Field(default=300, ge=1, le=86400)
    redis_cache_profile_ttl: int = Field(default=300, ge=1, le=86400)
    redis_cache_devices_ttl: int = Field(default=180, ge=1, le=86400)
    redis_cache_analytics_ttl: int = Field(default=120, ge=1, le=86400)
    redis_cache_consent_ttl: int = Field(default=30, ge=1, le=300)
    redis_cache_analysis_ttl: int = Field(default=600, ge=1, le=86400)
    redis_rate_limit_enabled: bool = Field(default=True)
    redis_job_queue_enabled: bool = Field(default=True)
    redis_job_timeout_seconds: int = Field(default=60, ge=5, le=600)
    redis_job_max_tries: int = Field(default=3, ge=1, le=10)
    redis_worker_max_jobs: int = Field(default=10, ge=1, le=100)

    # Endpoint-specific rate limits (requests per 60-second window)
    rate_limit_auth_verify_per_minute: int = Field(default=60, ge=1)
    rate_limit_device_register_per_minute: int = Field(default=20, ge=1)
    rate_limit_consent_per_minute: int = Field(default=30, ge=1)
    rate_limit_sms_sync_per_minute: int = Field(default=60, ge=1)
    rate_limit_reports_per_minute: int = Field(default=20, ge=1)
    rate_limit_fail_closed_scopes: str = Field(
        default="auth_verify,sms_analyze,device_register,consent_change,reports_spam",
        description="Comma-separated rate-limit scopes that fail closed (503) during a Redis outage.",
    )

    @field_validator("api_version")
    @classmethod
    def validate_api_version(cls, value: str) -> str:
        cleaned = value.strip().lstrip("/")
        if not cleaned or not cleaned.startswith("v"):
            raise ValueError("API_VERSION must start with 'v' (e.g. 'v1').")
        return cleaned

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, value: str) -> str:
        upper = value.strip().upper()
        if upper not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("LOG_LEVEL must be one of DEBUG, INFO, WARNING, ERROR, CRITICAL.")
        return upper

    @field_validator("redis_url")
    @classmethod
    def validate_redis_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned.startswith(("redis://", "rediss://", "unix://")):
            raise ValueError("REDIS_URL must start with redis://, rediss://, or unix://.")
        return cleaned

    @property
    def cors_origin_list(self) -> list[str]:
        from urllib.parse import urlparse

        origins: list[str] = []
        for raw in self.cors_origins.split(","):
            cleaned = raw.strip().rstrip("/")
            if not cleaned:
                continue
            parsed = urlparse(cleaned)
            if parsed.scheme in {"http", "https"} and parsed.netloc and parsed.path:
                origin = f"{parsed.scheme}://{parsed.netloc}"
            else:
                origin = cleaned
            if origin not in origins:
                origins.append(origin)
        return origins

    @property
    def fail_closed_scope_set(self) -> frozenset[str]:
        return frozenset(s.strip() for s in self.rate_limit_fail_closed_scopes.split(",") if s.strip())

    @property
    def api_prefix(self) -> str:
        return f"/api/{self.api_version}"

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @model_validator(mode="after")
    def validate_production_safety(self) -> "AppSettings":
        from urllib.parse import urlparse

        origins = self.cors_origin_list
        if self.cors_allow_credentials and "*" in origins:
            raise ValueError("CORS_ORIGINS cannot contain '*' when CORS_ALLOW_CREDENTIALS is true.")
        if self.is_production:
            if self.debug:
                raise ValueError("DEBUG must be false in production.")
            if not origins or "*" in origins:
                raise ValueError(
                    "CORS_ORIGINS must specify explicit allowed origins (never '*') in production."
                )
            for origin in origins:
                parsed = urlparse(origin)
                if parsed.scheme != "https" or not parsed.netloc:
                    raise ValueError(
                        f"Production CORS origin must be a valid HTTPS origin: {origin}"
                    )
            if self.database_url and self.db_ssl_mode == "disable":
                raise ValueError("DB_SSL_MODE must not be 'disable' in production.")
        if self.cors_origin_regex is not None:
            import re

            pattern = self.cors_origin_regex.strip()
            if not pattern:
                self.cors_origin_regex = None
            else:
                try:
                    compiled = re.compile(pattern)
                except re.error as exc:
                    raise ValueError(f"CORS_ORIGIN_REGEX is invalid: {exc}") from exc
                if self.is_production and (
                    not pattern.startswith("^https://")
                    or compiled.fullmatch("https://evil.example.com")
                    or compiled.fullmatch("http://evil.example.com")
                ):
                    raise ValueError(
                        "Production CORS_ORIGIN_REGEX must be anchored to ^https:// and reject untrusted origins."
                    )
                self.cors_origin_regex = pattern
        return self

    def build_supabase_settings(self) -> SupabaseSettings:
        """Delegate Supabase validation to Implementation 01's ``load_settings``."""
        env_map: dict[str, str] = {
            "ENVIRONMENT": self.environment,
            "LOG_LEVEL": self.log_level,
            "SUPABASE_JWT_AUDIENCE": self.supabase_jwt_audience,
            "SUPABASE_JWKS_CACHE_TTL_SECONDS": str(self.supabase_jwks_cache_ttl_seconds),
            "SUPABASE_AUTH_VERIFY_REMOTE": "true" if self.supabase_auth_verify_remote else "false",
        }
        if self.supabase_url:
            env_map["SUPABASE_URL"] = self.supabase_url
        if self.supabase_anon_key:
            env_map["SUPABASE_ANON_KEY"] = self.supabase_anon_key
        if self.supabase_service_role_key:
            env_map["SUPABASE_SERVICE_ROLE_KEY"] = self.supabase_service_role_key
        if self.database_url:
            env_map["DATABASE_URL"] = self.database_url
        if self.supabase_jwt_issuer:
            env_map["SUPABASE_JWT_ISSUER"] = self.supabase_jwt_issuer
        if self.supabase_jwks_url:
            env_map["SUPABASE_JWKS_URL"] = self.supabase_jwks_url
        if self.supabase_jwt_secret:
            env_map["SUPABASE_JWT_SECRET"] = self.supabase_jwt_secret
        return load_settings(env=env_map, load_dotenv_file=False)

    def secret_values(self) -> tuple[str, ...]:
        """Sensitive strings to redact from logs."""
        items: list[str] = []
        for candidate in (
            self.supabase_anon_key,
            self.supabase_service_role_key,
            self.database_url,
            self.supabase_jwt_secret,
            self.ai_service_api_key,
            self.redis_url,
            self.loanshield_message_encryption_key,
            self.vonage_api_key,
            self.vonage_api_secret,
            self.google_client_secret,
        ):
            if candidate:
                items.append(candidate)
        return tuple(items)


def try_build_supabase_settings(settings: AppSettings) -> Optional[SupabaseSettings]:
    """Attempt to validate Supabase settings without crashing liveness-only inspection."""
    try:
        return settings.build_supabase_settings()
    except ConfigurationError:
        return None


@lru_cache(maxsize=1)
def get_app_settings() -> AppSettings:
    """Return process-cached ``AppSettings`` loaded from environment / ``.env``."""
    return AppSettings()
