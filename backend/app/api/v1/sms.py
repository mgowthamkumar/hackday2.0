"""SMS analysis and idempotent device synchronization routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from backend.app.config import AppSettings
from backend.app.dependencies import (
    enforce_sms_analyze_rate_limit,
    enforce_sms_sync_rate_limit,
    get_ai_service,
    get_cache_service,
    get_current_user,
    get_data_adapter,
    get_settings,
)
from backend.app.integrations.ai_client import AIServiceClient
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.sms import (
    SmsAnalyzeRequest,
    SmsAnalyzeResponse,
    SmsSyncRequest,
    SmsSyncResponse,
)
from backend.app.services.cache_service import CacheKeys, CacheService
from backend.app.services.sms_service import SmsService
from backend.supabase_core import AuthenticatedUser

router = APIRouter(prefix="/sms", tags=["SMS"])
_service = SmsService()


@router.post("/analyze", response_model=SmsAnalyzeResponse)
async def analyze_sms(
    payload: SmsAnalyzeRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    ai_client: Annotated[AIServiceClient, Depends(get_ai_service)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    cache: Annotated[CacheService, Depends(get_cache_service)],
    _rl: Annotated[None, Depends(enforce_sms_analyze_rate_limit)],
) -> SmsAnalyzeResponse:
    """Analyze an SMS via Member 2's AI service contract (503 if AI is unavailable)."""
    result = await _service.analyze_sms(
        user_id=user.id,
        payload=payload,
        adapter=adapter,
        ai_client=ai_client,
        max_sms_length=settings.max_sms_length,
    )
    # Invalidate user analytics and cache non-PII detection metadata only.
    await cache.invalidate_user_analytics(user.id)
    await cache.set_json(
        CacheKeys.message_analysis(result.message_id),
        {
            "scan_result_id": str(result.scan_result_id),
            "classification": result.classification,
            "confidence": result.confidence,
            "risk_score": result.risk_score,
            "decision": result.decision,
            "reasons": result.reasons,
            "model_version": result.model_version,
        },
        ttl_seconds=settings.redis_cache_analysis_ttl,
    )
    return result


@router.post("/sync", response_model=SmsSyncResponse)
async def sync_sms(
    payload: SmsSyncRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    cache: Annotated[CacheService, Depends(get_cache_service)],
    _rl: Annotated[None, Depends(enforce_sms_sync_rate_limit)],
) -> SmsSyncResponse:
    """Idempotently synchronize minimized SMS metadata from an authorized device."""
    result = _service.sync_messages(user_id=user.id, payload=payload, adapter=adapter)
    if result.synced_count > 0:
        await cache.invalidate_user_analytics(user.id)
    return result
