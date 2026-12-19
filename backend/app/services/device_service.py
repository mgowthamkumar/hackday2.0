"""Device management service enforcing strict authenticated user ownership."""

from __future__ import annotations

from uuid import UUID

from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.device import (
    DeviceDeleteResponse,
    DeviceListResponse,
    DeviceRegisterRequest,
    DeviceResponse,
)


class DeviceService:
    def register_device(
        self,
        *,
        user_id: UUID,
        payload: DeviceRegisterRequest,
        adapter: SupabaseDataAdapter,
    ) -> DeviceResponse:
        row = adapter.devices.register_device(
            user_id=user_id,
            device_name=payload.device_name,
            platform=payload.platform,
            device_identifier=payload.device_identifier,
            device_identifier_hash=payload.device_identifier_hash,
            app_version=payload.app_version,
        )
        adapter.try_record_audit(
            user_id=user_id,
            action="device_registered",
            resource_type="devices",
            resource_id=str(row["id"]),
        )
        return DeviceResponse.model_validate(row)

    def list_devices(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        active_only: bool = False,
    ) -> DeviceListResponse:
        rows = adapter.devices.list_devices(user_id=user_id, active_only=active_only)
        devices = [DeviceResponse.model_validate(r) for r in rows]
        return DeviceListResponse(devices=devices, total=len(devices))

    def get_device(
        self,
        *,
        user_id: UUID,
        device_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> DeviceResponse:
        row = adapter.get_device_owned(user_id=user_id, device_id=device_id)
        return DeviceResponse.model_validate(row)

    def delete_device(
        self,
        *,
        user_id: UUID,
        device_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> DeviceDeleteResponse:
        adapter.delete_device_owned(user_id=user_id, device_id=device_id)
        adapter.try_record_audit(
            user_id=user_id,
            action="device_deleted",
            resource_type="devices",
            resource_id=str(device_id),
        )
        return DeviceDeleteResponse(deleted=True, device_id=device_id)
