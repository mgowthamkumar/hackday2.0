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
    get_vonage_client,
)
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.integrations.vonage import VonageVerifyClient
from backend.app.schemas.auth import (
    AuthLogoutRequest,
    AuthLogoutResponse,
    AuthVerifyResponse,
    OtpSendRequest,
    OtpSendResponse,
    OtpVerifyRequest,
    OtpVerifyResponse,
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


@router.post("/otp/send", response_model=OtpSendResponse)
async def send_phone_otp(
    payload: OtpSendRequest,
    _ip_rl: Annotated[None, Depends(enforce_unauth_ip_rate_limit)],
    vonage: Annotated[VonageVerifyClient, Depends(get_vonage_client)],
) -> OtpSendResponse:
    """Send a phone verification OTP via Vonage Verify API (backend-only credentials)."""
    result = await vonage.start_verification(payload.phone)
    return OtpSendResponse(
        otp_requested=True,
        request_id=result.request_id,
        phone=result.phone_e164,
        provider="vonage",
    )


@router.post("/otp/verify", response_model=OtpVerifyResponse)
async def verify_phone_otp(
    payload: OtpVerifyRequest,
    _ip_rl: Annotated[None, Depends(enforce_unauth_ip_rate_limit)],
    vonage: Annotated[VonageVerifyClient, Depends(get_vonage_client)],
) -> OtpVerifyResponse:
    """Verify a phone OTP code via Vonage Verify API.

    NOTE: Does not fabricate a Supabase JWT. To issue Supabase Auth sessions
    directly for RLS-protected APIs, also configure Vonage in Supabase Dashboard
    -> Authentication -> Providers -> Phone.
    """
    result = await vonage.check_verification(payload.request_id, payload.code)
    return OtpVerifyResponse(
        verified=result.verified,
        request_id=result.request_id,
        provider="vonage",
    )
