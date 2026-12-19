"""Pydantic v2 request and response schemas for Phase 5 Real Messages & Sync APIs."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

RealMessageClassification = Literal["SAFE", "SUSPICIOUS", "SPAM", "PENDING_ANALYSIS"]
FilteringStatus = Literal[
    "PENDING_ANALYSIS",
    "ALLOWED",
    "FLAGGED_SUSPICIOUS",
    "FLAGGED_SPAM",
    "QUARANTINED",
    "RELEASED_BY_USER",
]
CategoryFilter = Literal[
    "ALL",
    "SAFE",
    "SUSPICIOUS",
    "SPAM",
    "QUARANTINED",
    "BLOCKED",
    "PENDING_ANALYSIS",
]
DeviceConnectionStatus = Literal["disconnected", "connected", "auth_expired", "sync_error", "revoked"]
DeviceRegistrationStatus = Literal["pending", "active", "revoked"]
FilteringCapability = Literal["DISABLED", "DETECTION_ALERT_ONLY", "FULL_ROLE_FILTERING"]
ReviewStatus = Literal["unreviewed", "confirmed_spam", "marked_safe", "released"]
ReviewAction = Literal["confirm_spam", "mark_safe", "quarantine", "release"]
AnalysisStatus = Literal["complete", "partial", "pending", "unavailable", "failed"]


def _validate_clean_text(value: str, *, field_name: str, max_len: int) -> str:
    cleaned = value.strip()
    if not cleaned or any(ord(c) < 32 or ord(c) == 127 for c in cleaned):
        raise ValueError(f"{field_name} must be non-empty without control characters.")
    if len(cleaned) > max_len:
        raise ValueError(f"{field_name} cannot exceed {max_len} characters.")
    return cleaned


def _validate_not_far_future(value: Optional[datetime], *, field_name: str) -> Optional[datetime]:
    if value is None:
        return None
    normalized = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if normalized > datetime.now(timezone.utc) + timedelta(hours=24):
        raise ValueError(f"{field_name} cannot be more than 24 hours in the future.")
    return normalized


class SeparatedConsentUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device_id: Optional[UUID] = None
    sms_processing_consented: bool
    server_ai_analysis_consented: bool = False
    full_sms_storage_consented: bool = False
    retention_days: int = Field(default=30, ge=1, le=365)
    consent_version: str = Field(default="v1.0", min_length=1, max_length=32)
    purge_stored_bodies_on_revoke: bool = False

    @field_validator("consent_version")
    @classmethod
    def check_version(cls, value: str) -> str:
        return _validate_clean_text(value, field_name="consent_version", max_len=32)


class SeparatedConsentStatusResponse(BaseModel):
    device_id: Optional[UUID] = None
    sms_processing_consented: bool
    server_ai_analysis_consented: bool
    full_sms_storage_consented: bool
    retention_days: int
    consent_version: str
    purged_encrypted_count: int = 0
    updated_at: Optional[datetime] = None


class RealDeviceSyncUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device_id: UUID
    connection_status: DeviceConnectionStatus = "connected"
    registration_status: DeviceRegistrationStatus = "active"
    default_sms_role_held: bool = False
    receive_sms_permission_granted: bool = False
    filtering_capability: FilteringCapability = "DISABLED"
    last_synced_at: Optional[datetime] = None
    last_heartbeat_at: Optional[datetime] = None
    last_sync_error: Optional[str] = Field(default=None, max_length=400)
    last_sync_error_code: Optional[str] = Field(default=None, max_length=64)

    @field_validator("last_synced_at")
    @classmethod
    def check_synced_at(cls, value: Optional[datetime]) -> Optional[datetime]:
        return _validate_not_far_future(value, field_name="last_synced_at")

    @field_validator("last_heartbeat_at")
    @classmethod
    def check_heartbeat_at(cls, value: Optional[datetime]) -> Optional[datetime]:
        return _validate_not_far_future(value, field_name="last_heartbeat_at")

    @field_validator("last_sync_error_code")
    @classmethod
    def check_err_code(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return _validate_clean_text(value, field_name="last_sync_error_code", max_len=64)


class RealDeviceSyncStatusItem(BaseModel):
    device_id: UUID
    device_name: str
    platform: str
    app_version: Optional[str] = None
    is_active: bool
    connection_status: DeviceConnectionStatus
    registration_status: DeviceRegistrationStatus
    default_sms_role_held: bool
    receive_sms_permission_granted: bool
    filtering_capability: FilteringCapability
    last_synced_at: Optional[datetime] = None
    last_heartbeat_at: Optional[datetime] = None
    last_seen_at: Optional[datetime] = None
    last_sync_error: Optional[str] = None
    last_sync_error_code: Optional[str] = None
    updated_at: Optional[datetime] = None


class RealDeviceStatusListResponse(BaseModel):
    devices: list[RealDeviceSyncStatusItem]
    total: int


class RealMessageIngestItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client_message_id: str = Field(min_length=1, max_length=128)
    device_id: UUID
    sender: str = Field(min_length=1, max_length=120)
    sender_display: Optional[str] = Field(default=None, max_length=64)
    raw_message: Optional[str] = Field(default=None, max_length=2000)
    message_preview: Optional[str] = Field(default=None, max_length=280)
    received_at: datetime
    part_count: int = Field(default=1, ge=1, le=50)
    local_classification: RealMessageClassification = "PENDING_ANALYSIS"
    local_risk_score: int = Field(default=0, ge=0, le=100)
    local_reasons: list[str] = Field(default_factory=list, max_length=25)
    local_filtering_status: FilteringStatus = "PENDING_ANALYSIS"
    actually_quarantined_on_device: bool = False
    model_version: str = Field(default="pending", min_length=1, max_length=64)
    run_server_ai: bool = False
    language: Literal["en", "ta"] = "en"

    @field_validator("client_message_id")
    @classmethod
    def check_client_id(cls, value: str) -> str:
        return _validate_clean_text(value, field_name="client_message_id", max_len=128)

    @field_validator("sender")
    @classmethod
    def check_sender(cls, value: str) -> str:
        return _validate_clean_text(value, field_name="sender", max_len=120)

    @field_validator("sender_display")
    @classmethod
    def check_sender_display(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return _validate_clean_text(value, field_name="sender_display", max_len=64)

    @field_validator("received_at")
    @classmethod
    def check_received_at(cls, value: datetime) -> datetime:
        checked = _validate_not_far_future(value, field_name="received_at")
        assert checked is not None
        return checked


class RealMessageBatchSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[RealMessageIngestItem] = Field(min_length=1, max_length=100)


class RealMessageSyncResultItem(BaseModel):
    client_message_id: str
    message_id: UUID
    status: Literal["synced", "duplicate_skipped"]
    classification: RealMessageClassification
    filtering_status: FilteringStatus
    risk_score: int = Field(ge=0, le=100)
    actually_quarantined_on_device: bool
    encrypted_content_stored: bool
    ai_executed_transiently: bool


class RealMessageBatchSyncResponse(BaseModel):
    synced_count: int
    duplicate_count: int
    results: list[RealMessageSyncResultItem]


class RealMessageListItem(BaseModel):
    message_id: UUID
    client_message_id: Optional[str] = None
    device_id: Optional[UUID] = None
    sender_hash: str
    sender_display: Optional[str] = None
    message_content_available: bool
    message_content: Optional[str] = None
    content_unavailable_reason: Optional[str] = None
    received_at: datetime
    analyzed_at: Optional[datetime] = None
    classification: RealMessageClassification
    risk_score: int = Field(ge=0, le=100)
    score_is_calibrated_probability: bool = False
    detection_reasons: list[str]
    explanation_summary: Optional[str] = None
    recommended_actions: list[str]
    filtering_status: FilteringStatus
    actually_quarantined_on_device: bool
    review_status: ReviewStatus
    model_version: str
    analysis_status: AnalysisStatus
    ai_failure_reason: Optional[str] = None
    part_count: int = 1


class RealMessageDetailResponse(RealMessageListItem):
    retention_expires_at: Optional[datetime] = None
    reviewed_at: Optional[datetime] = None


class RealMessageCategoryCounts(BaseModel):
    ALL: int = 0
    SAFE: int = 0
    SUSPICIOUS: int = 0
    SPAM: int = 0
    QUARANTINED: int = 0
    BLOCKED: int = 0
    PENDING_ANALYSIS: int = 0


class RealMessageListResponse(BaseModel):
    items: list[RealMessageListItem]
    limit: int
    offset: int
    has_more: bool
    category_counts: RealMessageCategoryCounts


class RealMessageAnalyticsResponse(BaseModel):
    total_messages: int
    safe_count: int
    suspicious_count: int
    spam_count: int
    quarantined_count: int
    pending_count: int
    actually_blocked_count: int
    average_risk_score: float
    connected_device_count: int
    last_synced_at: Optional[datetime] = None


class RealMessageReleaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    notes: Optional[str] = Field(default=None, max_length=300)


class RealMessageReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: ReviewAction
    notes: Optional[str] = Field(default=None, max_length=300)


class RealMessageDeleteResponse(BaseModel):
    deleted: bool
    message_id: UUID
    encrypted_content_purged: bool
