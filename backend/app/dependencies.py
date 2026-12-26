"""FastAPI dependency wiring built on Implementation 01's ``backend.supabase_core``."""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated, Optional

from fastapi import Depends, Header, Request

from backend.app.config import AppSettings, get_app_settings
from backend.app.core.exceptions import RateLimitExceededError
from backend.app.core.middleware import InMemorySlidingWindowRateLimiter, RateLimiter
from backend.app.core.rate_limiter import AsyncRateLimiter, RedisSlidingWindowRateLimiter
from backend.app.core.security import verify_authorization_header
from backend.app.database.engine import DatabaseManager
from backend.app.database.session import managed_session
from backend.app.integrations.ai_client import (
    AIServiceClient,
    HttpAIServiceClient,
    UnavailableAIServiceClient,
)
from backend.app.integrations.supabase_auth_proxy import SupabaseAuthProxyClient
from backend.app.integrations.vonage import VonageVerifyClient
from backend.app.integrations.redis_manager import RedisConnectionManager
from backend.app.integrations.supabase import (
    SupabaseDataAdapter,
    get_admin_client_if_configured,
    make_user_adapter,
)
from backend.app.services.cache_service import CacheService
from backend.app.workers.queue import JobQueueService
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


def get_vonage_client(
    settings: Annotated[AppSettings, Depends(get_settings)],
) -> VonageVerifyClient:
    return VonageVerifyClient(
        api_key=settings.vonage_api_key,
        api_secret=settings.vonage_api_secret,
        brand=settings.vonage_brand_name,
    )


def get_supabase_auth_proxy(
    settings: Annotated[AppSettings, Depends(get_settings)],
) -> SupabaseAuthProxyClient:
    return SupabaseAuthProxyClient(
        supabase_url=settings.supabase_url,
        supabase_anon_key=settings.supabase_anon_key,
    )


def get_database_manager(
    request: Request,
    settings: Annotated[AppSettings, Depends(get_settings)],
) -> DatabaseManager:
    manager: Optional[DatabaseManager] = getattr(request.app.state, "db_manager", None)
    if manager is None:
        manager = DatabaseManager(settings)
        request.app.state.db_manager = manager
    return manager


async def get_db_session(
    manager: Annotated[DatabaseManager, Depends(get_database_manager)],
):
    """Yield a managed SQLAlchemy ``AsyncSession`` (rolls back on error, always closes)."""
    async with managed_session(manager) as session:
        yield session


def get_redis_manager(
    request: Request,
    settings: Annotated[AppSettings, Depends(get_settings)],
) -> RedisConnectionManager:
    manager: Optional[RedisConnectionManager] = getattr(request.app.state, "redis_manager", None)
    if manager is None:
        manager = RedisConnectionManager(settings)
        request.app.state.redis_manager = manager
    return manager


def get_redis_client(
    manager: Annotated[RedisConnectionManager, Depends(get_redis_manager)],
):
    return manager.get_client()


def get_cache_service(
    manager: Annotated[RedisConnectionManager, Depends(get_redis_manager)],
    settings: Annotated[AppSettings, Depends(get_settings)],
) -> CacheService:
    return CacheService(manager, settings)


def get_job_queue_service(
    request: Request,
    settings: Annotated[AppSettings, Depends(get_settings)],
) -> JobQueueService:
    queue: Optional[JobQueueService] = getattr(request.app.state, "job_queue", None)
    if queue is None:
        queue = JobQueueService(settings)
        request.app.state.job_queue = queue
    return queue


def get_async_rate_limiter(
    manager: Annotated[RedisConnectionManager, Depends(get_redis_manager)],
    settings: Annotated[AppSettings, Depends(get_settings)],
) -> AsyncRateLimiter:
    return RedisSlidingWindowRateLimiter(manager, settings)


def get_rate_limiter() -> RateLimiter:
    return _default_rate_limiter


async def _check_async_limit(
    *,
    scope: str,
    identity: str,
    limit: int,
    settings: AppSettings,
    async_limiter: AsyncRateLimiter,
    legacy_limiter: RateLimiter,
) -> None:
    if not settings.rate_limit_enabled:
        return
    # When Redis is explicitly enabled, use the atomic distributed Redis limiter.
    if settings.redis_enabled and settings.redis_rate_limit_enabled:
        allowed, retry_after = await async_limiter.check(
            scope=scope,
            identity=identity,
            limit=limit,
            window_seconds=60,
        )
    else:
        allowed, retry_after = legacy_limiter.allow(
            f"{scope}:{identity}",
            limit=limit,
            window_seconds=60,
        )
    if not allowed:
        raise RateLimitExceededError(retry_after_seconds=retry_after)


def _identity_for_request(request: Request, user: Optional[AuthenticatedUser] = None) -> str:
    if user is not None:
        return f"user:{user.id}"
    state_uid = getattr(request.state, "user_id", None)
    if state_uid:
        return f"user:{state_uid}"
    client_host = request.client.host if request.client else "unknown"
    return f"ip:{client_host}"


async def enforce_unauth_ip_rate_limit(
    request: Request,
    settings: Annotated[AppSettings, Depends(get_settings)],
    async_limiter: Annotated[AsyncRateLimiter, Depends(get_async_rate_limiter)],
    legacy_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> None:
    """IP-based rate limit applied BEFORE JWT verification to block token floods."""
    client_host = request.client.host if request.client else "unknown"
    await _check_async_limit(
        scope="auth_verify",
        identity=f"ip:{client_host}",
        limit=settings.rate_limit_unauth_ip_per_minute,
        settings=settings,
        async_limiter=async_limiter,
        legacy_limiter=legacy_limiter,
    )


async def enforce_analytics_rate_limit(
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    async_limiter: Annotated[AsyncRateLimiter, Depends(get_async_rate_limiter)],
    legacy_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> None:
    await _check_async_limit(
        scope="analytics",
        identity=_identity_for_request(request, user),
        limit=settings.rate_limit_analytics_per_minute,
        settings=settings,
        async_limiter=async_limiter,
        legacy_limiter=legacy_limiter,
    )


async def enforce_history_rate_limit(
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    async_limiter: Annotated[AsyncRateLimiter, Depends(get_async_rate_limiter)],
    legacy_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> None:
    await _check_async_limit(
        scope="history",
        identity=_identity_for_request(request, user),
        limit=settings.rate_limit_history_per_minute,
        settings=settings,
        async_limiter=async_limiter,
        legacy_limiter=legacy_limiter,
    )


async def enforce_auth_verify_rate_limit(
    request: Request,
    settings: Annotated[AppSettings, Depends(get_settings)],
    async_limiter: Annotated[AsyncRateLimiter, Depends(get_async_rate_limiter)],
    legacy_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> None:
    await _check_async_limit(
        scope="auth_verify",
        identity=_identity_for_request(request),
        limit=settings.rate_limit_auth_verify_per_minute,
        settings=settings,
        async_limiter=async_limiter,
        legacy_limiter=legacy_limiter,
    )


async def enforce_device_register_rate_limit(
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    async_limiter: Annotated[AsyncRateLimiter, Depends(get_async_rate_limiter)],
    legacy_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> None:
    await _check_async_limit(
        scope="device_register",
        identity=_identity_for_request(request, user),
        limit=settings.rate_limit_device_register_per_minute,
        settings=settings,
        async_limiter=async_limiter,
        legacy_limiter=legacy_limiter,
    )


async def enforce_consent_rate_limit(
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    async_limiter: Annotated[AsyncRateLimiter, Depends(get_async_rate_limiter)],
    legacy_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> None:
    await _check_async_limit(
        scope="consent_change",
        identity=_identity_for_request(request, user),
        limit=settings.rate_limit_consent_per_minute,
        settings=settings,
        async_limiter=async_limiter,
        legacy_limiter=legacy_limiter,
    )


async def enforce_sms_sync_rate_limit(
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    async_limiter: Annotated[AsyncRateLimiter, Depends(get_async_rate_limiter)],
    legacy_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> None:
    await _check_async_limit(
        scope="sms_sync",
        identity=_identity_for_request(request, user),
        limit=settings.rate_limit_sms_sync_per_minute,
        settings=settings,
        async_limiter=async_limiter,
        legacy_limiter=legacy_limiter,
    )


async def enforce_reports_rate_limit(
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    async_limiter: Annotated[AsyncRateLimiter, Depends(get_async_rate_limiter)],
    legacy_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> None:
    await _check_async_limit(
        scope="reports_spam",
        identity=_identity_for_request(request, user),
        limit=settings.rate_limit_reports_per_minute,
        settings=settings,
        async_limiter=async_limiter,
        legacy_limiter=legacy_limiter,
    )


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


async def enforce_sms_analyze_rate_limit(
    request: Request,
    settings: Annotated[AppSettings, Depends(get_settings)],
    async_limiter: Annotated[AsyncRateLimiter, Depends(get_async_rate_limiter)],
    legacy_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
) -> None:
    await _check_async_limit(
        scope="sms_analyze",
        identity=_identity_for_request(request, user),
        limit=settings.rate_limit_sms_analyze_per_minute,
        settings=settings,
        async_limiter=async_limiter,
        legacy_limiter=legacy_limiter,
    )


def reset_api_caches() -> None:
    _build_cached_verifier.cache_clear()
    get_app_settings.cache_clear()
    _default_rate_limiter.reset()
