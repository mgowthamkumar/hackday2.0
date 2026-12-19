"""Consent management API routes (explicit opt-in & append-only history)."""

from __future__ import annotations

from typing import Annotated, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status

from backend.app.dependencies import get_current_user, get_data_adapter
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.consent import (
    ConsentActionRequest,
    ConsentRecordResponse,
    ConsentStatusResponse,
    ConsentType,
)
from backend.app.services.consent_service import ConsentService
from backend.supabase_core import AuthenticatedUser

router = APIRouter(prefix="/consent", tags=["Consent"])
_service = ConsentService()


@router.post("/grant", response_model=ConsentRecordResponse, status_code=status.HTTP_201_CREATED)
def grant_consent(
    payload: ConsentActionRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
) -> ConsentRecordResponse:
    """Record explicit user consent (never implied by phone authentication)."""
    return _service.grant_consent(user_id=user.id, payload=payload, adapter=adapter)


@router.post("/revoke", response_model=ConsentRecordResponse, status_code=status.HTTP_201_CREATED)
def revoke_consent(
    payload: ConsentActionRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
) -> ConsentRecordResponse:
    """Append an explicit consent revocation record."""
    return _service.revoke_consent(user_id=user.id, payload=payload, adapter=adapter)


@router.get("/status", response_model=ConsentStatusResponse)
def get_consent_status(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    consent_type: ConsentType = Query(default="sms_processing"),
    device_id: Optional[UUID] = Query(default=None),
) -> ConsentStatusResponse:
    """Return the authenticated user's latest consent state."""
    return _service.get_status(
        user_id=user.id,
        consent_type=consent_type,
        device_id=device_id,
        adapter=adapter,
    )
