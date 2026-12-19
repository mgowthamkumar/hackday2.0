"""User-scoped analytics routes computed strictly from real database records."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, Query

from backend.app.dependencies import get_current_user, get_data_adapter
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.analytics import (
    AnalyticsOverviewResponse,
    AnalyticsTrendsResponse,
    DetectionBreakdownResponse,
)
from backend.app.services.analytics_service import AnalyticsService
from backend.supabase_core import AuthenticatedUser

router = APIRouter(prefix="/analytics", tags=["Analytics"])
_service = AnalyticsService()


@router.get("/overview", response_model=AnalyticsOverviewResponse)
def get_overview(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
) -> AnalyticsOverviewResponse:
    return _service.get_overview(
        user_id=user.id,
        adapter=adapter,
        start_date=start_date,
        end_date=end_date,
    )


@router.get("/detections", response_model=DetectionBreakdownResponse)
def get_detections(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
) -> DetectionBreakdownResponse:
    return _service.get_detections(
        user_id=user.id,
        adapter=adapter,
        start_date=start_date,
        end_date=end_date,
    )


@router.get("/trends", response_model=AnalyticsTrendsResponse)
def get_trends(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
) -> AnalyticsTrendsResponse:
    return _service.get_trends(
        user_id=user.id,
        adapter=adapter,
        start_date=start_date,
        end_date=end_date,
    )
