"""Device management API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DevicePlatform = Literal["android", "web", "ios", "other"]


def _reject_control_chars(value: Optional[str], field_name: str) -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip()
    if any(ord(c) < 32 or ord(c) == 127 for c in cleaned):
        raise ValueError(f"{field_name} cannot contain control characters.")
    return cleaned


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

    @field_validator("device_name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        cleaned = _reject_control_chars(value, "device_name") or ""
        if not cleaned:
            raise ValueError("device_name cannot be blank.")
        return cleaned

    @field_validator("device_identifier")
    @classmethod
    def validate_identifier(cls, value: Optional[str]) -> Optional[str]:
        return _reject_control_chars(value, "device_identifier")

    @field_validator("app_version")
    @classmethod
    def validate_app_version(cls, value: Optional[str]) -> Optional[str]:
        return _reject_control_chars(value, "app_version")

    @model_validator(mode="after")
    def require_identifier_or_hash(self) -> "DeviceRegisterRequest":
        if not self.device_identifier and not self.device_identifier_hash:
            raise ValueError("Either device_identifier or device_identifier_hash is required.")
        return self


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
