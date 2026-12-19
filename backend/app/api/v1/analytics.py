"""User-scoped analytics routes computed strictly from real database records."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, Query

from backend.app.config import AppSettings
from backend.app.dependencies import (
    enforce_analytics_rate_limit,
    get_cache_service,
    get_current_user,
    get_data_adapter,
    get_settings,
)
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.analytics import (
    AnalyticsOverviewResponse,
    AnalyticsTrendsResponse,
    DetectionBreakdownResponse,
)
from backend.app.services.analytics_service import AnalyticsService
from backend.app.services.cache_service import CacheKeys, CacheService
from backend.supabase_core import AuthenticatedUser

router = APIRouter(prefix="/analytics", tags=["Analytics"])
_service = AnalyticsService()


@router.get("/overview", response_model=AnalyticsOverviewResponse)
async def get_overview(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    cache: Annotated[CacheService, Depends(get_cache_service)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    _rl: Annotated[None, Depends(enforce_analytics_rate_limit)],
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
) -> AnalyticsOverviewResponse:
    key = CacheKeys.user_analytics(
        user.id,
        kind="overview",
        start_date=start_date.isoformat() if start_date else None,
        end_date=end_date.isoformat() if end_date else None,
    )
    cached = await cache.get_json(key)
    if cached is not None:
        try:
            return AnalyticsOverviewResponse.model_validate(cached)
        except Exception:
            await cache.delete(key)
    result = _service.get_overview(
        user_id=user.id,
        adapter=adapter,
        start_date=start_date,
        end_date=end_date,
    )
    await cache.set_json(key, result.model_dump(mode="json"), ttl_seconds=settings.redis_cache_analytics_ttl)
    return result


@router.get("/detections", response_model=DetectionBreakdownResponse)
async def get_detections(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    cache: Annotated[CacheService, Depends(get_cache_service)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    _rl: Annotated[None, Depends(enforce_analytics_rate_limit)],
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
) -> DetectionBreakdownResponse:
    key = CacheKeys.user_analytics(
        user.id,
        kind="detections",
        start_date=start_date.isoformat() if start_date else None,
        end_date=end_date.isoformat() if end_date else None,
    )
    cached = await cache.get_json(key)
    if cached is not None:
        try:
            return DetectionBreakdownResponse.model_validate(cached)
        except Exception:
            await cache.delete(key)
    result = _service.get_detections(
        user_id=user.id,
        adapter=adapter,
        start_date=start_date,
        end_date=end_date,
    )
    await cache.set_json(key, result.model_dump(mode="json"), ttl_seconds=settings.redis_cache_analytics_ttl)
    return result


@router.get("/trends", response_model=AnalyticsTrendsResponse)
async def get_trends(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    cache: Annotated[CacheService, Depends(get_cache_service)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    _rl: Annotated[None, Depends(enforce_analytics_rate_limit)],
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
) -> AnalyticsTrendsResponse:
    key = CacheKeys.user_analytics(
        user.id,
        kind="trends",
        start_date=start_date.isoformat() if start_date else None,
        end_date=end_date.isoformat() if end_date else None,
    )
    cached = await cache.get_json(key)
    if cached is not None:
        try:
            return AnalyticsTrendsResponse.model_validate(cached)
        except Exception:
            await cache.delete(key)
    result = _service.get_trends(
        user_id=user.id,
        adapter=adapter,
        start_date=start_date,
        end_date=end_date,
    )
    await cache.set_json(key, result.model_dump(mode="json"), ttl_seconds=settings.redis_cache_analytics_ttl)
    return result
