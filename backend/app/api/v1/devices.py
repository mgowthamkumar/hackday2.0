"""Device management API routes."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status

from backend.app.config import AppSettings
from backend.app.dependencies import (
    enforce_device_register_rate_limit,
    get_cache_service,
    get_current_user,
    get_data_adapter,
    get_settings,
)
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.device import (
    DeviceDeleteResponse,
    DeviceListResponse,
    DeviceRegisterRequest,
    DeviceResponse,
)
from backend.app.services.cache_service import CacheKeys, CacheService
from backend.app.services.device_service import DeviceService
from backend.supabase_core import AuthenticatedUser

router = APIRouter(prefix="/devices", tags=["Devices"])
_service = DeviceService()


@router.post("/register", response_model=DeviceResponse, status_code=status.HTTP_201_CREATED)
async def register_device(
    payload: DeviceRegisterRequest,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    cache: Annotated[CacheService, Depends(get_cache_service)],
    _rl: Annotated[None, Depends(enforce_device_register_rate_limit)],
) -> DeviceResponse:
    """Register an Android or web device owned by the authenticated user."""
    result = _service.register_device(user_id=user.id, payload=payload, adapter=adapter)
    await cache.invalidate_user_devices(user.id)
    return result


@router.get("", response_model=DeviceListResponse)
async def list_devices(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    cache: Annotated[CacheService, Depends(get_cache_service)],
    settings: Annotated[AppSettings, Depends(get_settings)],
    active_only: bool = Query(default=False),
) -> DeviceListResponse:
    """List devices belonging to the authenticated user."""
    key = CacheKeys.user_devices(user.id, active_only=active_only)
    cached = await cache.get_json(key)
    if cached is not None:
        try:
            return DeviceListResponse.model_validate(cached)
        except Exception:
            await cache.delete(key)
    result = _service.list_devices(user_id=user.id, adapter=adapter, active_only=active_only)
    await cache.set_json(key, result.model_dump(mode="json"), ttl_seconds=settings.redis_cache_devices_ttl)
    return result


@router.get("/{device_id}", response_model=DeviceResponse)
def get_device(
    device_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
) -> DeviceResponse:
    """Retrieve a single device owned by the authenticated user."""
    return _service.get_device(user_id=user.id, device_id=device_id, adapter=adapter)


@router.delete("/{device_id}", response_model=DeviceDeleteResponse)
async def delete_device(
    device_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    cache: Annotated[CacheService, Depends(get_cache_service)],
) -> DeviceDeleteResponse:
    """Delete (revoke) a device owned by the authenticated user."""
    result = _service.delete_device(user_id=user.id, device_id=device_id, adapter=adapter)
    await cache.invalidate_user_devices(user.id)
    await cache.invalidate_user_consent(user.id, device_id=device_id)
    return result
