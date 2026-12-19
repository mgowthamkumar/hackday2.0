"""Consent management API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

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
