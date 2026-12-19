"""Consent management API schemas."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

_FORBIDDEN_META_KEYS = frozenset({"otp", "password", "token", "secret", "raw_sms", "message", "access_token"})
_MAX_META_BYTES = 2048


def _validate_metadata_depth(obj: Any, *, depth: int = 0) -> None:
    if depth > 2:
        raise ValueError("metadata nesting depth cannot exceed 2 levels.")
    if isinstance(obj, dict):
        if len(obj) > 20:
            raise ValueError("metadata cannot contain more than 20 keys.")
        for k, v in obj.items():
            if str(k).strip().lower() in _FORBIDDEN_META_KEYS:
                raise ValueError(f"metadata key '{k}' is forbidden.")
            _validate_metadata_depth(v, depth=depth + 1)
    elif isinstance(obj, list):
        if len(obj) > 20:
            raise ValueError("metadata list cannot contain more than 20 items.")
        for item in obj:
            _validate_metadata_depth(item, depth=depth + 1)


ConsentType = Literal[
    "sms_processing",
    "scam_reporting",
    "telemetry",
    "privacy_policy",
    "terms_of_service",
]


class ConsentActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    consent_type: ConsentType = Field(default="sms_processing")
    consent_version: str = Field(min_length=1, max_length=32)
    device_id: Optional[UUID] = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("consent_version")
    @classmethod
    def validate_version(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or any(ord(c) < 32 or ord(c) == 127 for c in cleaned):
            raise ValueError("consent_version must be non-empty without control characters.")
        return cleaned

    @field_validator("metadata")
    @classmethod
    def validate_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        _validate_metadata_depth(value)
        if len(json.dumps(value, default=str).encode("utf-8")) > _MAX_META_BYTES:
            raise ValueError(f"metadata exceeds maximum serialized size of {_MAX_META_BYTES} bytes.")
        return value


class ConsentRecordResponse(BaseModel):
    id: UUID
    device_id: Optional[UUID] = None
    consent_type: ConsentType
    consent_version: str
    granted: bool
    granted_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    created_at: Optional[datetime] = None


class ConsentStatusResponse(BaseModel):
    consent_type: ConsentType
    device_id: Optional[UUID] = None
    granted: bool
    consent_version: Optional[str] = None
    granted_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    latest_record_id: Optional[UUID] = None
