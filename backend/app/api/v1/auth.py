"""Authentication API routes (Supabase Auth session verify & logout)."""

from __future__ import annotations

from typing import Annotated, Optional

from fastapi import APIRouter, Body, Depends

from backend.app.config import AppSettings
from backend.app.dependencies import (
    enforce_auth_verify_rate_limit,
    enforce_unauth_ip_rate_limit,
    get_bearer_token,
    get_cache_service,
    get_current_user,
    get_data_adapter,
    get_settings,
)
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.auth import (
    AuthLogoutRequest,
    AuthLogoutResponse,
    AuthVerifyResponse,
)
from backend.app.services.auth_service import AuthService
from backend.app.services.cache_service import CacheKeys, CacheService
from backend.supabase_core import AuthenticatedUser

router = APIRouter(prefix="/auth", tags=["Authentication"])
_service = AuthService()


@router.post("/verify", response_model=AuthVerifyResponse)
async def verify_session(
    _ip_rl: Annotated[None, Depends(enforce_unauth_ip_rate_limit)],
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    cache: Annotated[CacheService, Depends(get_cache_service)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    _rl: Annotated[None, Depends(enforce_auth_verify_rate_limit)],
) -> AuthVerifyResponse:
    """Validate the caller's Supabase Bearer JWT and return basic account info."""
    key = CacheKeys.user_profile(user.id)
    cached = await cache.get_json(key)
    if cached is not None:
        try:
            return AuthVerifyResponse.model_validate(cached)
        except Exception:
            await cache.delete(key)
    result = _service.verify_session(user=user, adapter=adapter)
    await cache.set_json(key, result.model_dump(mode="json"), ttl_seconds=settings.redis_cache_profile_ttl)
    return result


@router.post("/logout", response_model=AuthLogoutResponse)
def logout(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    access_token: Annotated[str, Depends(get_bearer_token)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    payload: Optional[AuthLogoutRequest] = Body(default=None),
) -> AuthLogoutResponse:
    """Sign out the caller's Supabase session honestly reporting token semantics."""
    scope = payload.scope if payload is not None else "global"
    return _service.logout(
        user=user,
        access_token=access_token,
        scope=scope,
        adapter=adapter,
    )
