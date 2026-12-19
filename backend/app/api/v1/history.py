"""SMS scan history routes (registered after /sms/analyze and /sms/sync)."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from backend.app.dependencies import (
    enforce_history_rate_limit,
    get_current_user,
    get_data_adapter,
)
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.sms import SmsHistoryItem, SmsHistoryResponse
from backend.app.services.sms_service import SmsService
from backend.supabase_core import AuthenticatedUser

router = APIRouter(prefix="/sms", tags=["History"])
_service = SmsService()


@router.get("/history", response_model=SmsHistoryResponse)
def get_sms_history(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    _rl: Annotated[None, Depends(enforce_history_rate_limit)],
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
) -> SmsHistoryResponse:
    """Return paginated SMS history and latest scan summary for the caller."""
    return _service.get_history(
        user_id=user.id,
        adapter=adapter,
        limit=limit,
        offset=offset,
        start_date=start_date,
        end_date=end_date,
    )


@router.get("/{message_id}", response_model=SmsHistoryItem)
def get_sms_detail(
    message_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
) -> SmsHistoryItem:
    """Retrieve a single message owned by the authenticated caller."""
    return _service.get_message_detail(
        user_id=user.id,
        message_id=message_id,
        adapter=adapter,
    )
