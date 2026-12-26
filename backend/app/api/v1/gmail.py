"""FastAPI routes for authenticated Real Gmail Inbox Sync & AI Analysis."""

from __future__ import annotations

from typing import Annotated, Optional
from urllib.parse import urlparse
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import RedirectResponse

from backend.app.config import AppSettings
from backend.app.core.exceptions import ApiError
from backend.app.dependencies import (
    enforce_analytics_rate_limit,
    enforce_history_rate_limit,
    enforce_sms_sync_rate_limit,
    enforce_unauth_ip_rate_limit,
    get_ai_service,
    get_current_user,
    get_data_adapter,
    get_job_queue_service,
    get_redis_manager,
    get_settings,
    get_supabase_settings,
)
from backend.app.integrations.ai_client import AIServiceClient
from backend.app.integrations.gmail_client import GmailApiClient
from backend.app.integrations.redis_manager import RedisConnectionManager
from backend.app.integrations.supabase import SupabaseDataAdapter, get_admin_client_if_configured
from backend.app.schemas.gmail import (
    GmailAnalyticsResponse,
    GmailCategoriesResponse,
    GmailCategoryFilter,
    GmailDisconnectResponse,
    GmailMessageDeleteResponse,
    GmailMessageDetailResponse,
    GmailMessageListResponse,
    GmailOAuthStartRequest,
    GmailOAuthStartResponse,
    GmailReclassifyRequest,
    GmailReclassifyResponse,
    GmailRetryFailedRequest,
    GmailRetryFailedResponse,
    GmailSecurityFilter,
    GmailStatusResponse,
    GmailSyncProgressResponse,
    GmailSyncRequest,
    GmailSyncResponse,
)
from backend.app.services.gmail_service import GmailService
from backend.app.workers.queue import JobQueueService
from backend.supabase_core import AuthenticatedUser, SupabaseSettings

router = APIRouter(prefix="/gmail", tags=["Gmail Inbox Sync"])


def _resolve_gmail_callback_url(request: Request, settings: AppSettings) -> str:
    if settings.gmail_oauth_callback_url:
        cleaned = settings.gmail_oauth_callback_url.strip().rstrip("/")
        parsed = urlparse(cleaned)
        if parsed.scheme == "https" and parsed.netloc:
            return cleaned
    forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",", 1)[0].strip().lower()
    forwarded_host = (request.headers.get("x-forwarded-host") or "").split(",", 1)[0].strip()
    host = forwarded_host or request.headers.get("host") or request.url.netloc
    proto = "https" if settings.is_production or forwarded_proto == "https" else (request.url.scheme or "https")
    if (host.split(":")[0] or "").lower() in {"localhost", "127.0.0.1"} and settings.is_production:
        raise ApiError(
            "GMAIL_OAUTH_CALLBACK_URL must be configured to a public HTTPS URL in production.",
            code="gmail_callback_unconfigured",
            status_code=503,
        )
    return f"{proto}://{host}/api/{settings.api_version}/gmail/oauth/callback"


def get_gmail_service(
    settings: Annotated[AppSettings, Depends(get_settings)],
    ai_client: Annotated[AIServiceClient, Depends(get_ai_service)],
) -> GmailService:
    client = GmailApiClient(
        client_id=settings.google_client_id,
        client_secret=settings.google_client_secret,
    )
    return GmailService(settings=settings, gmail_client=client, ai_client=ai_client)


@router.get("/status", response_model=GmailStatusResponse)
def get_gmail_status(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[GmailService, Depends(get_gmail_service)],
    _rl: Annotated[None, Depends(enforce_history_rate_limit)],
) -> GmailStatusResponse:
    """Return the authenticated user's Gmail connection status (never exposes tokens)."""
    return service.get_status(user_id=user.id, adapter=adapter)


@router.post("/oauth/start", response_model=GmailOAuthStartResponse)
async def start_gmail_oauth(
    payload: GmailOAuthStartRequest,
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    redis_manager: Annotated[RedisConnectionManager, Depends(get_redis_manager)],
    service: Annotated[GmailService, Depends(get_gmail_service)],
    _rl: Annotated[None, Depends(enforce_sms_sync_rate_limit)],
) -> GmailOAuthStartResponse:
    """Return a Google OAuth 2.0 PKCE URL bound strictly to the authenticated user."""
    callback_url = _resolve_gmail_callback_url(request, settings)
    auth_url = await service.start_oauth(
        user_id=user.id,
        redirect_uri=callback_url,
        preferred_frontend_url=payload.frontend_url,
        return_to=payload.return_to,
        redis_client=redis_manager.get_client(),
    )
    return GmailOAuthStartResponse(authorization_url=auth_url)


@router.get("/oauth/callback")
async def gmail_oauth_callback(
    request: Request,
    _ip_rl: Annotated[None, Depends(enforce_unauth_ip_rate_limit)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    supa_settings: Annotated[SupabaseSettings, Depends(get_supabase_settings)],
    redis_manager: Annotated[RedisConnectionManager, Depends(get_redis_manager)],
    service: Annotated[GmailService, Depends(get_gmail_service)],
    code: Optional[str] = Query(default=None, max_length=512),
    state: Optional[str] = Query(default=None, max_length=1500),
    error: Optional[str] = Query(default=None, max_length=200),
) -> RedirectResponse:
    """Exchange Google OAuth code, encrypt tokens server-side, and return to the app."""
    callback_url = _resolve_gmail_callback_url(request, settings)
    admin_client = get_admin_client_if_configured(supa_settings)
    frontend_url, fragment_suffix = await service.handle_oauth_callback(
        code=code,
        state_token=state,
        error=error,
        redirect_uri=callback_url,
        admin_client=admin_client,
        redis_client=redis_manager.get_client(),
    )
    return RedirectResponse(url=f"{frontend_url}{fragment_suffix}", status_code=302)


@router.post("/disconnect", response_model=GmailDisconnectResponse)
async def disconnect_gmail(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[GmailService, Depends(get_gmail_service)],
    _rl: Annotated[None, Depends(enforce_sms_sync_rate_limit)],
) -> GmailDisconnectResponse:
    """Revoke Gmail access and clear stored encrypted tokens for the authenticated user."""
    return await service.disconnect(user_id=user.id, adapter=adapter)


@router.post("/sync", response_model=GmailSyncResponse)
async def sync_gmail_inbox(
    payload: GmailSyncRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[GmailService, Depends(get_gmail_service)],
    job_queue: Annotated[JobQueueService, Depends(get_job_queue_service)],
    _rl: Annotated[None, Depends(enforce_sms_sync_rate_limit)],
) -> GmailSyncResponse:
    """Sync Gmail messages (supports full nextPageToken pagination & automatic background analysis)."""
    if payload.background or payload.sync_all:
        return await service.start_background_sync(
            user_id=user.id,
            adapter=adapter,
            sync_all=payload.sync_all,
            max_results=payload.max_results,
            scope=payload.scope,
            job_queue=job_queue,
        )
    return await service.sync_inbox(
        user_id=user.id,
        adapter=adapter,
        max_results=payload.max_results,
        load_more=payload.load_more,
        sync_all=payload.sync_all,
        scope=payload.scope,
        job_queue=job_queue,
    )


@router.get("/sync/progress", response_model=GmailSyncProgressResponse)
async def get_gmail_sync_progress(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[GmailService, Depends(get_gmail_service)],
    _rl: Annotated[None, Depends(enforce_history_rate_limit)],
) -> GmailSyncProgressResponse:
    """Return live Gmail synchronization & auto-analysis progress backed by real DB counts."""
    return await service.get_sync_progress(user_id=user.id, adapter=adapter)


@router.post("/retry-failed", response_model=GmailRetryFailedResponse)
async def retry_failed_gmail_analysis(
    payload: GmailRetryFailedRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[GmailService, Depends(get_gmail_service)],
    _rl: Annotated[None, Depends(enforce_sms_sync_rate_limit)],
) -> GmailRetryFailedResponse:
    """Reset retry counters and re-run analysis on failed/pending Gmail messages."""
    return await service.retry_failed_messages(
        user_id=user.id,
        adapter=adapter,
        batch_size=payload.batch_size,
    )


@router.get("/categories", response_model=GmailCategoriesResponse)
def get_gmail_categories(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[GmailService, Depends(get_gmail_service)],
    _rl: Annotated[None, Depends(enforce_history_rate_limit)],
) -> GmailCategoriesResponse:
    """Return the 16 canonical Gmail categories with real user message & unread counts."""
    return service.get_categories(user_id=user.id, adapter=adapter)


@router.post("/reclassify", response_model=GmailReclassifyResponse)
async def reclassify_gmail_messages(
    payload: GmailReclassifyRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[GmailService, Depends(get_gmail_service)],
    _rl: Annotated[None, Depends(enforce_sms_sync_rate_limit)],
) -> GmailReclassifyResponse:
    """Re-run dual-axis classification on pending/unclassified user-owned Gmail messages."""
    return await service.reclassify_messages(
        user_id=user.id,
        adapter=adapter,
        force=payload.force,
        batch_size=payload.batch_size,
    )


@router.get("/analytics", response_model=GmailAnalyticsResponse)
def get_gmail_analytics(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[GmailService, Depends(get_gmail_service)],
    _rl: Annotated[None, Depends(enforce_analytics_rate_limit)],
) -> GmailAnalyticsResponse:
    """Return real DB-computed statistics across the user's analyzed Gmail messages."""
    return service.get_analytics(user_id=user.id, adapter=adapter)


@router.get("/messages", response_model=GmailMessageListResponse)
def list_gmail_messages(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[GmailService, Depends(get_gmail_service)],
    _rl: Annotated[None, Depends(enforce_history_rate_limit)],
    category: GmailCategoryFilter = Query(default="ALL"),
    primary_category: Optional[str] = Query(default=None, max_length=64),
    security_filter: Optional[GmailSecurityFilter] = Query(default=None),
    q: Optional[str] = Query(default=None, max_length=120),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> GmailMessageListResponse:
    """List paginated analyzed Gmail messages owned strictly by the authenticated user."""
    return service.list_messages(
        user_id=user.id,
        adapter=adapter,
        category=category,
        primary_category=primary_category,
        security_filter=security_filter,
        search_query=q,
        limit=limit,
        offset=offset,
    )


@router.get("/messages/{message_id}", response_model=GmailMessageDetailResponse)
def get_gmail_message_detail(
    message_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[GmailService, Depends(get_gmail_service)],
) -> GmailMessageDetailResponse:
    """Return single analyzed Gmail message with decrypted body for the owning user."""
    return service.get_message_detail(user_id=user.id, message_id=message_id, adapter=adapter)


@router.post("/messages/{message_id}/reanalyze", response_model=GmailMessageDetailResponse)
async def reanalyze_gmail_message(
    message_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[GmailService, Depends(get_gmail_service)],
    _rl: Annotated[None, Depends(enforce_sms_sync_rate_limit)],
) -> GmailMessageDetailResponse:
    """Re-run LoanShield AI analysis on an existing user-owned Gmail message."""
    return await service.reanalyze_message(user_id=user.id, message_id=message_id, adapter=adapter)


@router.delete("/messages/{message_id}", response_model=GmailMessageDeleteResponse)
def delete_gmail_message(
    message_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[GmailService, Depends(get_gmail_service)],
) -> GmailMessageDeleteResponse:
    """Delete a synchronized Gmail message owned strictly by the authenticated user."""
    return service.delete_message(user_id=user.id, message_id=message_id, adapter=adapter)
