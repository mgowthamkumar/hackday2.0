"""Consent management API routes (explicit opt-in & append-only history)."""

from __future__ import annotations

from typing import Annotated, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status

from backend.app.config import AppSettings
from backend.app.dependencies import (
    enforce_consent_rate_limit,
    get_cache_service,
    get_current_user,
    get_data_adapter,
    get_settings,
)
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.consent import (
    ConsentActionRequest,
    ConsentRecordResponse,
    ConsentStatusResponse,
    ConsentType,
)
from backend.app.services.cache_service import CacheKeys, CacheService
from backend.app.services.consent_service import ConsentService
from backend.supabase_core import AuthenticatedUser

router = APIRouter(prefix="/consent", tags=["Consent"])
_service = ConsentService()


@router.post("/grant", response_model=ConsentRecordResponse, status_code=status.HTTP_201_CREATED)
async def grant_consent(
    payload: ConsentActionRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    cache: Annotated[CacheService, Depends(get_cache_service)],
    _rl: Annotated[None, Depends(enforce_consent_rate_limit)],
) -> ConsentRecordResponse:
    """Record explicit user consent (never implied by phone authentication)."""
    result = _service.grant_consent(user_id=user.id, payload=payload, adapter=adapter)
    await cache.invalidate_user_consent(
        user.id,
        consent_type=payload.consent_type,
        device_id=payload.device_id,
    )
    return result


@router.post("/revoke", response_model=ConsentRecordResponse, status_code=status.HTTP_201_CREATED)
async def revoke_consent(
    payload: ConsentActionRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    cache: Annotated[CacheService, Depends(get_cache_service)],
    _rl: Annotated[None, Depends(enforce_consent_rate_limit)],
) -> ConsentRecordResponse:
    """Append an explicit consent revocation record and immediately clear cache."""
    result = _service.revoke_consent(user_id=user.id, payload=payload, adapter=adapter)
    await cache.invalidate_user_consent(
        user.id,
        consent_type=payload.consent_type,
        device_id=payload.device_id,
    )
    return result


@router.get("/status", response_model=ConsentStatusResponse)
async def get_consent_status(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    cache: Annotated[CacheService, Depends(get_cache_service)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    consent_type: ConsentType = Query(default="sms_processing"),
    device_id: Optional[UUID] = Query(default=None),
) -> ConsentStatusResponse:
    """Return the authenticated user's latest consent state (short TTL read cache).

    NOTE: Cached consent is never used as sole authority for SMS analysis.
    """
    key = CacheKeys.user_consent(user.id, consent_type=consent_type, device_id=device_id)
    cached = await cache.get_json(key)
    if cached is not None:
        try:
            return ConsentStatusResponse.model_validate(cached)
        except Exception:
            await cache.delete(key)
    result = _service.get_status(
        user_id=user.id,
        consent_type=consent_type,
        device_id=device_id,
        adapter=adapter,
    )
    await cache.set_json(key, result.model_dump(mode="json"), ttl_seconds=settings.redis_cache_consent_ttl)
    return result
