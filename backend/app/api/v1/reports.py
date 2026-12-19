"""Spam reporting API routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, status

from backend.app.dependencies import get_current_user, get_data_adapter
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.sms import (
    SpamReportCreateRequest,
    SpamReportListResponse,
    SpamReportResponse,
)
from backend.app.services.sms_service import SmsService
from backend.supabase_core import AuthenticatedUser

router = APIRouter(prefix="/reports", tags=["Reports"])
_service = SmsService()


@router.post("/spam", response_model=SpamReportResponse, status_code=status.HTTP_201_CREATED)
def report_spam(
    payload: SpamReportCreateRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
) -> SpamReportResponse:
    """Submit a spam/scam report linked to a message owned by the authenticated user."""
    return _service.create_spam_report(
        user_id=user.id,
        payload=payload,
        adapter=adapter,
    )


@router.get("", response_model=SpamReportListResponse)
def list_reports(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    limit: int = Query(default=50, ge=1, le=200),
) -> SpamReportListResponse:
    """List spam reports submitted by the authenticated user."""
    return _service.list_spam_reports(
        user_id=user.id,
        adapter=adapter,
        limit=limit,
    )
