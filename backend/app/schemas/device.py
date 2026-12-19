"""Device management API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

DevicePlatform = Literal["android", "web", "ios", "other"]


class DeviceRegisterRequest(BaseModel):
    """Strictly rejects extra fields (e.g. client-supplied user_id)."""

    model_config = ConfigDict(extra="forbid")

    device_name: str = Field(min_length=1, max_length=120)
    platform: DevicePlatform
    device_identifier: Optional[str] = Field(
        default=None,
        min_length=4,
        max_length=256,
        description="Raw install-scoped identifier (hashed with SHA-256 before persistence).",
    )
    device_identifier_hash: Optional[str] = Field(
        default=None,
        pattern=r"^[a-f0-9]{64}$",
        description="Pre-computed lowercase SHA-256 hex digest of the install identifier.",
    )
    app_version: Optional[str] = Field(default=None, max_length=40)


class DeviceResponse(BaseModel):
    id: UUID
    device_name: str
    platform: DevicePlatform
    app_version: Optional[str] = None
    is_active: bool
    last_seen_at: Optional[datetime] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class DeviceListResponse(BaseModel):
    devices: list[DeviceResponse]
    total: int


class DeviceDeleteResponse(BaseModel):
    deleted: bool = True
    device_id: UUID
