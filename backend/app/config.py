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

    # Security / CORS / Request limits
    cors_origins: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173",
        description="Comma-separated list of allowed CORS origins. Wildcard '*' is forbidden in production.",
    )
    max_request_body_bytes: int = Field(default=65536, ge=1024, le=1_048_576)
    max_sms_length: int = Field(default=2000, ge=10, le=5000)

    # Pluggable rate-limiting settings (swap backend for Redis in Implementation 03)
    rate_limit_enabled: bool = Field(default=True)
    rate_limit_requests_per_minute: int = Field(default=120, ge=1)
    rate_limit_sms_analyze_per_minute: int = Field(default=30, ge=1)

    # Optional external AI service hook (Member 2 integration)
    ai_service_url: Optional[str] = Field(default=None)
    ai_service_timeout_seconds: float = Field(default=10.0, gt=0.0, le=60.0)
    ai_service_api_key: Optional[str] = Field(default=None, repr=False)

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

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip().rstrip("/") for o in self.cors_origins.split(",") if o.strip()]

    @property
    def api_prefix(self) -> str:
        return f"/api/{self.api_version}"

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @model_validator(mode="after")
    def validate_production_safety(self) -> "AppSettings":
        origins = self.cors_origin_list
        if self.is_production:
            if self.debug:
                raise ValueError("DEBUG must be false in production.")
            if not origins or "*" in origins:
                raise ValueError(
                    "CORS_ORIGINS must specify explicit allowed origins (never '*') in production."
                )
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
