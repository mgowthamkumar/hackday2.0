"""Phase 5 FastAPI routes for authenticated Android Real Messages & Device Sync."""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request

from backend.app.config import AppSettings, get_app_settings
from backend.app.core.middleware import InMemorySlidingWindowRateLimiter
from backend.app.core.security import verify_authorization_header
from backend.app.integrations.local_risk_adapter import LocalRiskAdapter
from backend.app.integrations.supabase import (
    SupabaseDataAdapter,
    get_admin_client_if_configured,
    make_user_adapter,
)
from backend.app.schemas.real_messages import (
    CategoryFilter,
    RealDeviceStatusListResponse,
    RealDeviceSyncStatusItem,
    RealDeviceSyncUpdateRequest,
    RealMessageAnalyticsResponse,
    RealMessageBatchSyncRequest,
    RealMessageBatchSyncResponse,
    RealMessageDeleteResponse,
    RealMessageDetailResponse,
    RealMessageListResponse,
    RealMessageReleaseRequest,
    RealMessageReviewRequest,
    SeparatedConsentStatusResponse,
    SeparatedConsentUpdateRequest,
)
from backend.app.services.real_messages_service import MessageCryptoBox, RealMessagesService
from backend.supabase_core import (
    AuthenticatedUser,
    JwtConfig,
    JwtVerifier,
    SupabaseSettings,
    extract_bearer_token,
)

# Reuse canonical app dependencies whenever optional Redis/worker extras are installed;
# degrade cleanly to equivalent supabase_core + in-memory security dependencies otherwise.
try:
    from backend.app.dependencies import (
        enforce_analytics_rate_limit as _canonical_analytics_rl,
        enforce_consent_rate_limit as _canonical_consent_rl,
        enforce_history_rate_limit as _canonical_history_rl,
        enforce_sms_sync_rate_limit as _canonical_sync_rl,
        get_current_user as _canonical_current_user,
        get_data_adapter as _canonical_data_adapter,
        get_settings as _canonical_settings,
    )

    get_settings = _canonical_settings
    get_current_user = _canonical_current_user
    get_data_adapter = _canonical_data_adapter
    enforce_analytics_rl = _canonical_analytics_rl
    enforce_consent_rl = _canonical_consent_rl
    enforce_history_rl = _canonical_history_rl
    enforce_sync_rl = _canonical_sync_rl
except ImportError:
    _fallback_limiter = InMemorySlidingWindowRateLimiter()

    def get_settings() -> AppSettings:
        return get_app_settings()

    @lru_cache(maxsize=1)
    def _fallback_verifier(
        issuer: str,
        audience: str,
        jwks_url: str,
        jwks_ttl: int,
        allowed_algs: tuple[str, ...],
        legacy_secret: Optional[str],
    ) -> JwtVerifier:
        return JwtVerifier(
            JwtConfig(
                issuer=issuer,
                audience=audience,
                jwks_url=jwks_url,
                jwks_cache_ttl_seconds=jwks_ttl,
                allowed_algorithms=allowed_algs,
                legacy_jwt_secret=legacy_secret,
            )
        )

    def get_jwt_verifier(
        settings: Annotated[AppSettings, Depends(get_settings)],
    ) -> JwtVerifier:
        supa_cfg: SupabaseSettings = settings.build_supabase_settings()
        jwt_cfg = supa_cfg.jwt
        return _fallback_verifier(
            jwt_cfg.issuer,
            jwt_cfg.audience,
            jwt_cfg.jwks_url,
            jwt_cfg.jwks_cache_ttl_seconds,
            jwt_cfg.allowed_algorithms,
            jwt_cfg.legacy_jwt_secret,
        )

    def get_current_user(
        request: Request,
        authorization: Annotated[Optional[str], Header(alias="Authorization")] = None,
        verifier: JwtVerifier = Depends(get_jwt_verifier),
    ) -> AuthenticatedUser:
        user = verify_authorization_header(authorization, verifier=verifier)
        request.state.user_id = str(user.id)
        return user

    def get_data_adapter(
        _user: Annotated[AuthenticatedUser, Depends(get_current_user)],
        settings: Annotated[AppSettings, Depends(get_settings)],
        authorization: Annotated[Optional[str], Header(alias="Authorization")] = None,
    ) -> SupabaseDataAdapter:
        token = extract_bearer_token(authorization)
        supa_cfg = settings.build_supabase_settings()
        admin_client = get_admin_client_if_configured(supa_cfg)
        return make_user_adapter(supa_cfg, token, admin_client=admin_client)

    def _enforce_mem_rl(scope: str, limit_attr: str):
        def _dep(
            user: Annotated[AuthenticatedUser, Depends(get_current_user)],
            settings: Annotated[AppSettings, Depends(get_settings)],
        ) -> None:
            if not settings.rate_limit_enabled:
                return
            _fallback_limiter.check(f"{scope}:{user.id}", limit=getattr(settings, limit_attr))

        return _dep

    enforce_analytics_rl = _enforce_mem_rl("analytics", "rate_limit_analytics_per_minute")
    enforce_consent_rl = _enforce_mem_rl("consent_change", "rate_limit_consent_per_minute")
    enforce_history_rl = _enforce_mem_rl("history", "rate_limit_history_per_minute")
    enforce_sync_rl = _enforce_mem_rl("sms_sync", "rate_limit_sms_sync_per_minute")


@lru_cache(maxsize=1)
def _build_default_real_messages_service(environment: str) -> RealMessagesService:
    return RealMessagesService(
        risk_adapter=LocalRiskAdapter(include_semantic_search=False),
        crypto_box=MessageCryptoBox(environment=environment),
        environment=environment,
    )


def get_real_messages_service(
    settings: Annotated[AppSettings, Depends(get_settings)],
) -> RealMessagesService:
    return _build_default_real_messages_service(settings.environment)


router = APIRouter(prefix="/real-messages", tags=["Real Messages"])


@router.get("/device-status", response_model=RealDeviceStatusListResponse)
def get_device_statuses(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[RealMessagesService, Depends(get_real_messages_service)],
    _rl: Annotated[None, Depends(enforce_history_rl)],
) -> RealDeviceStatusListResponse:
    """Return all user-owned devices combined with Phase 5 sync & role state."""
    return service.list_device_statuses(user_id=user.id, adapter=adapter)


@router.post("/device-status", response_model=RealDeviceSyncStatusItem)
def update_device_status(
    payload: RealDeviceSyncUpdateRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[RealMessagesService, Depends(get_real_messages_service)],
    _rl: Annotated[None, Depends(enforce_sync_rl)],
) -> RealDeviceSyncStatusItem:
    """Update authenticated Android device synchronization telemetry, errors, or role status."""
    return service.update_device_sync_state(user_id=user.id, payload=payload, adapter=adapter)


@router.get("/analytics", response_model=RealMessageAnalyticsResponse)
def get_real_messages_analytics(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[RealMessagesService, Depends(get_real_messages_service)],
    _rl: Annotated[None, Depends(enforce_analytics_rl)],
) -> RealMessageAnalyticsResponse:
    """Return real DB-computed counts across SAFE, SUSPICIOUS, SPAM, and QUARANTINED messages."""
    return service.get_analytics(user_id=user.id, adapter=adapter)


@router.get("/consent", response_model=SeparatedConsentStatusResponse)
def get_separated_consent_status(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[RealMessagesService, Depends(get_real_messages_service)],
    device_id: Optional[UUID] = Query(default=None),
) -> SeparatedConsentStatusResponse:
    """Return separated SMS processing, transient server AI, and full encrypted storage consents."""
    return service.get_separated_consent(user_id=user.id, device_id=device_id, adapter=adapter)


@router.post("/consent", response_model=SeparatedConsentStatusResponse)
def update_separated_consent_status(
    payload: SeparatedConsentUpdateRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[RealMessagesService, Depends(get_real_messages_service)],
    _rl: Annotated[None, Depends(enforce_consent_rl)],
) -> SeparatedConsentStatusResponse:
    """Update separated consent controls and preserve append-only consent audit trails."""
    return service.update_separated_consent(user_id=user.id, payload=payload, adapter=adapter)


@router.post("/sync", response_model=RealMessageBatchSyncResponse)
def sync_real_messages(
    payload: RealMessageBatchSyncRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[RealMessagesService, Depends(get_real_messages_service)],
    _rl: Annotated[None, Depends(enforce_sync_rl)],
) -> RealMessageBatchSyncResponse:
    """Idempotently ingest metadata, transient server AI verdicts, or opt-in encrypted messages."""
    return service.sync_real_messages(user_id=user.id, payload=payload, adapter=adapter)


@router.get("", response_model=RealMessageListResponse)
def list_real_messages(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[RealMessagesService, Depends(get_real_messages_service)],
    _rl: Annotated[None, Depends(enforce_history_rl)],
    category: CategoryFilter = Query(default="ALL"),
    device_id: Optional[UUID] = Query(default=None),
    q: Optional[str] = Query(default=None, max_length=120),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> RealMessageListResponse:
    """List paginated real SMS classifications owned by the authenticated user."""
    return service.list_real_messages(
        user_id=user.id,
        adapter=adapter,
        category=category,
        device_id=device_id,
        search_query=q,
        limit=limit,
        offset=offset,
    )


@router.get("/{message_id}", response_model=RealMessageDetailResponse)
def get_real_message_detail(
    message_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[RealMessagesService, Depends(get_real_messages_service)],
) -> RealMessageDetailResponse:
    """Return single real SMS detail (decrypting body ONLY if full storage consent is active)."""
    return service.get_real_message_detail(user_id=user.id, message_id=message_id, adapter=adapter)


@router.post("/{message_id}/release", response_model=RealMessageDetailResponse)
def release_quarantined_message(
    message_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[RealMessagesService, Depends(get_real_messages_service)],
    payload: Optional[RealMessageReleaseRequest] = None,
) -> RealMessageDetailResponse:
    """Release a quarantined or flagged SMS into RELEASED_BY_USER for the owning user."""
    return service.release_message(
        user_id=user.id,
        message_id=message_id,
        payload=payload or RealMessageReleaseRequest(),
        adapter=adapter,
    )


@router.post("/{message_id}/review", response_model=RealMessageDetailResponse)
def review_real_message(
    message_id: UUID,
    payload: RealMessageReviewRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[RealMessagesService, Depends(get_real_messages_service)],
) -> RealMessageDetailResponse:
    """Record explicit user triage review action (confirm_spam, mark_safe, quarantine, release)."""
    return service.review_message(
        user_id=user.id,
        message_id=message_id,
        payload=payload,
        adapter=adapter,
    )


@router.delete("/{message_id}", response_model=RealMessageDeleteResponse)
def delete_real_message(
    message_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    service: Annotated[RealMessagesService, Depends(get_real_messages_service)],
) -> RealMessageDeleteResponse:
    """Permanently delete a synchronized message, filtering state, and encrypted content."""
    return service.delete_real_message(
        user_id=user.id,
        message_id=message_id,
        adapter=adapter,
    )
