"""Device management API routes."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status

from backend.app.dependencies import get_current_user, get_data_adapter
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.device import (
    DeviceDeleteResponse,
    DeviceListResponse,
    DeviceRegisterRequest,
    DeviceResponse,
)
from backend.app.services.device_service import DeviceService
from backend.supabase_core import AuthenticatedUser

router = APIRouter(prefix="/devices", tags=["Devices"])
_service = DeviceService()


@router.post("/register", response_model=DeviceResponse, status_code=status.HTTP_201_CREATED)
def register_device(
    payload: DeviceRegisterRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
) -> DeviceResponse:
    """Register an Android or web device owned by the authenticated user."""
    return _service.register_device(user_id=user.id, payload=payload, adapter=adapter)


@router.get("", response_model=DeviceListResponse)
def list_devices(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    active_only: bool = Query(default=False),
) -> DeviceListResponse:
    """List devices belonging to the authenticated user."""
    return _service.list_devices(user_id=user.id, adapter=adapter, active_only=active_only)


@router.get("/{device_id}", response_model=DeviceResponse)
def get_device(
    device_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
) -> DeviceResponse:
    """Retrieve a single device owned by the authenticated user."""
    return _service.get_device(user_id=user.id, device_id=device_id, adapter=adapter)


@router.delete("/{device_id}", response_model=DeviceDeleteResponse)
def delete_device(
    device_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
) -> DeviceDeleteResponse:
    """Delete (revoke) a device owned by the authenticated user."""
    return _service.delete_device(user_id=user.id, device_id=device_id, adapter=adapter)
