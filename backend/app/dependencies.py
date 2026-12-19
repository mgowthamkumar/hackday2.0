"""FastAPI dependency wiring built on Implementation 01's ``backend.supabase_core``."""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated, Optional

from fastapi import Depends, Header, Request

from backend.app.config import AppSettings, get_app_settings
from backend.app.core.exceptions import RateLimitExceededError
from backend.app.core.middleware import InMemorySlidingWindowRateLimiter, RateLimiter
from backend.app.core.security import verify_authorization_header
from backend.app.integrations.ai_client import (
    AIServiceClient,
    HttpAIServiceClient,
    UnavailableAIServiceClient,
)
from backend.app.integrations.supabase import (
    SupabaseDataAdapter,
    get_admin_client_if_configured,
    make_user_adapter,
)
from backend.supabase_core import (
    AuthenticatedUser,
    JwtVerifier,
    SupabaseSettings,
    create_public_client,
    extract_bearer_token,
)

_default_rate_limiter = InMemorySlidingWindowRateLimiter()


def get_settings() -> AppSettings:
    return get_app_settings()


def get_supabase_settings(
    settings: Annotated[AppSettings, Depends(get_settings)],
) -> SupabaseSettings:
    return settings.build_supabase_settings()


@lru_cache(maxsize=1)
def _build_cached_verifier(
    issuer: str,
    audience: str,
    jwks_url: str,
    jwks_ttl: int,
    allowed_algs: tuple[str, ...],
    legacy_secret: Optional[str],
    verify_remote: bool,
    supabase_url: str,
    anon_key: str,
) -> JwtVerifier:
    from backend.supabase_core import JwtConfig, load_settings

    jwt_cfg = JwtConfig(
        issuer=issuer,
        audience=audience,
        jwks_url=jwks_url,
        jwks_cache_ttl_seconds=jwks_ttl,
        allowed_algorithms=allowed_algs,
        legacy_jwt_secret=legacy_secret,
        verify_remote=verify_remote,
    )
    remote_fn = None
    if verify_remote:
        supa_settings = load_settings(
            env={"SUPABASE_URL": supabase_url, "SUPABASE_ANON_KEY": anon_key},
            load_dotenv_file=False,
        )
        public_client = create_public_client(supa_settings)
        remote_fn = lambda token: public_client.auth.get_user(token)  # noqa: E731
    return JwtVerifier(jwt_cfg, remote_verifier=remote_fn)


def get_jwt_verifier(
    supa_settings: Annotated[SupabaseSettings, Depends(get_supabase_settings)],
) -> JwtVerifier:
    jwt_cfg = supa_settings.jwt
    return _build_cached_verifier(
        jwt_cfg.issuer,
        jwt_cfg.audience,
        jwt_cfg.jwks_url,
        jwt_cfg.jwks_cache_ttl_seconds,
        jwt_cfg.allowed_algorithms,
        jwt_cfg.legacy_jwt_secret,
        jwt_cfg.verify_remote,
        supa_settings.public.url,
        supa_settings.public.anon_key,
    )


def get_bearer_token(
    authorization: Annotated[Optional[str], Header(alias="Authorization")] = None,
) -> str:
    return extract_bearer_token(authorization)


def get_current_user(
    request: Request,
    authorization: Annotated[Optional[str], Header(alias="Authorization")] = None,
    verifier: JwtVerifier = Depends(get_jwt_verifier),
) -> AuthenticatedUser:
    user = verify_authorization_header(authorization, verifier=verifier)
    request.state.user_id = str(user.id)
    return user


def get_data_adapter(
    token: Annotated[str, Depends(get_bearer_token)],
    _user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    supa_settings: Annotated[SupabaseSettings, Depends(get_supabase_settings)],
) -> SupabaseDataAdapter:
    admin_client = get_admin_client_if_configured(supa_settings)
    return make_user_adapter(supa_settings, token, admin_client=admin_client)


def get_ai_service(
    settings: Annotated[AppSettings, Depends(get_settings)],
) -> AIServiceClient:
    if settings.ai_service_url:
        return HttpAIServiceClient(
            settings.ai_service_url,
            timeout_seconds=settings.ai_service_timeout_seconds,
            api_key=settings.ai_service_api_key,
        )
    return UnavailableAIServiceClient()


def get_rate_limiter() -> RateLimiter:
    return _default_rate_limiter


def enforce_rate_limit(
    *,
    scope: str,
    limit: int,
):
    """Build a FastAPI dependency enforcing per-user/IP sliding-window limits."""

    def _dependency(
        request: Request,
        settings: Annotated[AppSettings, Depends(get_settings)],
        limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    ) -> None:
        if not settings.rate_limit_enabled:
            return
        user_id = getattr(request.state, "user_id", None)
        client_host = request.client.host if request.client else "unknown"
        key = f"{scope}:{user_id or client_host}"
        allowed, retry_after = limiter.allow(key, limit=limit, window_seconds=60)
        if not allowed:
            raise RateLimitExceededError(retry_after_seconds=retry_after)

    return _dependency


def enforce_sms_analyze_rate_limit(
    request: Request,
    settings: Annotated[AppSettings, Depends(get_settings)],
    limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
) -> None:
    if not settings.rate_limit_enabled:
        return
    key = f"sms_analyze:{user.id}"
    allowed, retry_after = limiter.allow(
        key,
        limit=settings.rate_limit_sms_analyze_per_minute,
        window_seconds=60,
    )
    if not allowed:
        raise RateLimitExceededError(retry_after_seconds=retry_after)
    _ = request


def reset_api_caches() -> None:
    _build_cached_verifier.cache_clear()
    get_app_settings.cache_clear()
    _default_rate_limiter.reset()
