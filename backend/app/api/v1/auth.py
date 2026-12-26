"""Authentication API routes (Supabase Auth session verify & logout)."""

from __future__ import annotations

import hashlib
import re
import time
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Body, Depends, Query, Request
from fastapi.responses import RedirectResponse

from backend.app.config import AppSettings
from backend.app.core.exceptions import ApiError
from backend.app.core.logging import get_app_logger
from backend.app.core.middleware import RateLimiter
from backend.app.core.rate_limiter import AsyncRateLimiter
from backend.app.dependencies import (
    enforce_auth_verify_rate_limit,
    enforce_unauth_ip_rate_limit,
    get_async_rate_limiter,
    get_bearer_token,
    get_cache_service,
    get_current_user,
    get_data_adapter,
    get_rate_limiter,
    get_settings,
    get_supabase_auth_proxy,
    get_vonage_client,
)
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.integrations.supabase_auth_proxy import (
    PKCE_COOKIE_NAME,
    PKCE_TTL_SECONDS,
    SupabaseAuthProxyClient,
    build_frontend_error_redirect,
    build_frontend_session_redirect,
    generate_pkce_pair,
    resolve_backend_callback_url,
    resolve_frontend_url,
    sanitize_return_route,
    sign_pkce_state,
    verify_pkce_state,
)
from backend.app.integrations.vonage import VonageVerifyClient
from backend.app.schemas.auth import (
    AuthLogoutRequest,
    AuthLogoutResponse,
    AuthVerifyResponse,
    EmailOtpSendRequest,
    EmailOtpSendResponse,
    EmailOtpVerifyRequest,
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
_EMAIL_FORMAT_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
_oauth_logger = get_app_logger("loanshield.api.auth.oauth")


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


@router.post("/email/otp/send", response_model=EmailOtpSendResponse)
async def send_email_otp(
    payload: EmailOtpSendRequest,
    request: Request,
    _ip_rl: Annotated[None, Depends(enforce_unauth_ip_rate_limit)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    proxy: Annotated[SupabaseAuthProxyClient, Depends(get_supabase_auth_proxy)],
    async_limiter: Annotated[AsyncRateLimiter, Depends(get_async_rate_limiter)],
    legacy_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> EmailOtpSendResponse:
    """Send an email OTP through the backend (max 4 sends per email per window)."""
    clean_email = payload.email.strip()
    if len(clean_email) > 254 or not _EMAIL_FORMAT_RE.match(clean_email):
        raise ApiError("Please enter a valid email address.", code="invalid_email", status_code=400)

    if settings.rate_limit_enabled:
        email_hash = hashlib.sha256(clean_email.lower().encode("utf-8")).hexdigest()[:32]
        max_sends = settings.rate_limit_email_otp_max_sends
        window_seconds = settings.rate_limit_email_otp_window_seconds
        if settings.redis_enabled and settings.redis_rate_limit_enabled:
            allowed, retry_after = await async_limiter.check(
                scope="email_otp_send",
                identity=f"email:{email_hash}",
                limit=max_sends,
                window_seconds=window_seconds,
            )
        else:
            allowed, retry_after = legacy_limiter.allow(
                f"email_otp_send:email:{email_hash}",
                limit=max_sends,
                window_seconds=window_seconds,
            )
        if not allowed:
            raise ApiError(
                f"OTP send limit reached (max {max_sends} attempts). Please wait before requesting another code.",
                code="otp_send_limit_reached",
                status_code=429,
                details={
                    "max_sends": max_sends,
                    "retry_after_seconds": retry_after,
                },
                headers={"Retry-After": str(retry_after)},
            )

    callback_url = resolve_backend_callback_url(request, settings)
    sent_email = await proxy.send_email_otp(
        clean_email,
        create_user=payload.create_user,
        redirect_to=callback_url,
    )
    return EmailOtpSendResponse(
        otp_requested=True,
        email=sent_email,
        redirect_to=callback_url,
        max_sends=settings.rate_limit_email_otp_max_sends,
        cooldown_seconds=60,
    )


@router.post("/email/otp/verify")
async def verify_email_otp_backend(
    payload: EmailOtpVerifyRequest,
    _ip_rl: Annotated[None, Depends(enforce_unauth_ip_rate_limit)],
    proxy: Annotated[SupabaseAuthProxyClient, Depends(get_supabase_auth_proxy)],
) -> dict[str, Any]:
    """Verify an email OTP code server-to-server (zero browser redirect, never hits localhost)."""
    return await proxy.verify_email_otp(payload.email, payload.token)


@router.get("/oauth/google/start")
async def start_google_oauth_backend(
    request: Request,
    _ip_rl: Annotated[None, Depends(enforce_unauth_ip_rate_limit)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    proxy: Annotated[SupabaseAuthProxyClient, Depends(get_supabase_auth_proxy)],
    return_to: str = Query(default="/", max_length=200),
    frontend_url: Optional[str] = Query(default=None, max_length=300),
) -> RedirectResponse:
    """Initiate Google OAuth PKCE purely on the backend (signed HttpOnly cookie)."""
    safe_frontend = resolve_frontend_url(settings, preferred=frontend_url)
    safe_return = sanitize_return_route(return_to)
    callback_url = resolve_backend_callback_url(request, settings)

    verifier, challenge = generate_pkce_pair()
    state_cookie = sign_pkce_state(
        {
            "v": verifier,
            "r": safe_return,
            "f": safe_frontend,
            "exp": time.time() + PKCE_TTL_SECONDS,
        },
        settings,
    )
    authorize_url = proxy.build_google_authorize_url(
        redirect_to=callback_url,
        code_challenge=challenge,
    )

    is_secure = settings.is_production or request.url.scheme == "https"
    response = RedirectResponse(url=authorize_url, status_code=302)
    response.set_cookie(
        key=PKCE_COOKIE_NAME,
        value=state_cookie,
        max_age=PKCE_TTL_SECONDS,
        httponly=True,
        samesite="none" if is_secure else "lax",
        secure=is_secure,
        path="/",
    )
    return response


@router.get("/oauth/callback")
async def handle_oauth_callback_backend(
    request: Request,
    _ip_rl: Annotated[None, Depends(enforce_unauth_ip_rate_limit)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    proxy: Annotated[SupabaseAuthProxyClient, Depends(get_supabase_auth_proxy)],
    code: Optional[str] = Query(default=None, max_length=512),
    error: Optional[str] = Query(default=None, max_length=200),
    error_description: Optional[str] = Query(default=None, max_length=300),
) -> RedirectResponse:
    """Exchange OAuth PKCE code on the server and redirect strictly to the HTTPS frontend."""
    cookie_val = request.cookies.get(PKCE_COOKIE_NAME)
    state = verify_pkce_state(cookie_val, settings)
    frontend_url = resolve_frontend_url(
        settings,
        preferred=str(state.get("f")) if state and state.get("f") else None,
    )
    return_route = sanitize_return_route(str(state.get("r")) if state else "/")

    def _clear_and_redirect(url: str) -> RedirectResponse:
        is_secure = settings.is_production or request.url.scheme == "https"
        resp = RedirectResponse(url=url, status_code=302)
        resp.delete_cookie(
            key=PKCE_COOKIE_NAME,
            path="/",
            samesite="none" if is_secure else "lax",
            secure=is_secure,
        )
        return resp

    if error or error_description:
        _oauth_logger.warning("Google OAuth callback received provider error.")
        return _clear_and_redirect(
            build_frontend_error_redirect(frontend_url, error_description or error or "Authentication failed.")
        )

    if not code:
        _oauth_logger.warning("Google OAuth callback missing authorization code.")
        return _clear_and_redirect(
            build_frontend_error_redirect(frontend_url, "Missing authorization code from sign-in provider.")
        )

    if not state or not state.get("v"):
        _oauth_logger.warning(
            "Google OAuth callback missing/invalid PKCE cookie (cookie_present=%s).",
            bool(cookie_val),
        )
        return _clear_and_redirect(
            build_frontend_error_redirect(
                frontend_url,
                "Sign-in session expired. Please start Sign in with Google again.",
            )
        )

    try:
        session = await proxy.exchange_pkce_code(code, str(state["v"]))
    except ApiError as exc:
        _oauth_logger.warning(
            "Google OAuth PKCE exchange failed (status=%s, code=%s).",
            exc.status_code,
            exc.code,
        )
        return _clear_and_redirect(
            build_frontend_error_redirect(
                frontend_url,
                f"Sign-in code exchange failed ({exc.status_code}: {exc.code}). Please try again.",
            )
        )
    except Exception as exc:
        _oauth_logger.warning("Google OAuth PKCE exchange error (%s).", type(exc).__name__)
        return _clear_and_redirect(
            build_frontend_error_redirect(frontend_url, "Sign-in code exchange failed. Please try again.")
        )

    return _clear_and_redirect(
        build_frontend_session_redirect(frontend_url, session, return_route=return_route)
    )
