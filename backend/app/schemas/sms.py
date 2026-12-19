"""SMS analysis, synchronization, history, and spam-report API schemas."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _check_not_far_future(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    normalized = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if normalized > datetime.now(timezone.utc) + timedelta(hours=24):
        raise ValueError("received_at cannot be more than 24 hours in the future.")
    return value

Classification = Literal["spam", "legitimate", "suspicious", "scam"]
Decision = Literal["allow", "review", "quarantine"]
ReportCategory = Literal[
    "advance_fee",
    "fake_approval",
    "otp_harvesting",
    "identity_theft",
    "phishing_link",
    "impersonation",
    "suspicious_ad",
    "other_scam",
    "false_positive",
]


class SmsAnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(min_length=1, max_length=2000)
    sender: str = Field(min_length=1, max_length=120)
    device_id: UUID
    received_at: Optional[datetime] = None
    store_preview: bool = Field(
        default=False,
        description="Opt-in truncated non-OTP message preview storage. Defaults to false.",
    )

    @field_validator("message")
    @classmethod
    def validate_message_not_blank(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("message cannot be blank.")
        return value

    @field_validator("sender")
    @classmethod
    def validate_sender_not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or any(ord(c) < 32 or ord(c) == 127 for c in cleaned):
            raise ValueError("sender must be non-empty without control characters.")
        return cleaned

    @field_validator("received_at")
    @classmethod
    def validate_received_at(cls, value: Optional[datetime]) -> Optional[datetime]:
        return _check_not_far_future(value)


class SmsAnalyzeResponse(BaseModel):
    message_id: UUID
    scan_result_id: UUID
    classification: Classification
    confidence: float = Field(ge=0.0, le=1.0)
    risk_score: int = Field(ge=0, le=100)
    decision: Decision
    reasons: list[str]
    model_version: str
    preview_stored: bool
    analyzed_at: datetime


class SmsSyncItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client_message_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    sender: str = Field(min_length=1, max_length=120)
    message_preview: Optional[str] = Field(default=None, max_length=280)
    device_id: UUID
    received_at: datetime
    store_preview: bool = Field(default=False)

    @field_validator("client_message_id")
    @classmethod
    def validate_client_msg_id(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned or any(ord(c) < 32 or ord(c) == 127 for c in cleaned):
            raise ValueError("client_message_id must be non-empty without control characters.")
        return cleaned

    @field_validator("sender")
    @classmethod
    def validate_sync_sender(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or any(ord(c) < 32 or ord(c) == 127 for c in cleaned):
            raise ValueError("sender must be non-empty without control characters.")
        return cleaned

    @field_validator("received_at")
    @classmethod
    def validate_sync_received_at(cls, value: datetime) -> datetime:
        return _check_not_far_future(value)  # type: ignore[return-value]


class SmsSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[SmsSyncItem] = Field(min_length=1, max_length=100)


class SmsSyncResultItem(BaseModel):
    client_message_id: Optional[str] = None
    message_id: UUID
    status: Literal["synced", "duplicate_skipped"]


class SmsSyncResponse(BaseModel):
    synced_count: int
    duplicate_count: int
    results: list[SmsSyncResultItem]


class ScanResultSummary(BaseModel):
    id: UUID
    classification: Classification
    confidence: float = Field(ge=0.0, le=1.0)
    risk_score: int = Field(ge=0, le=100)
    decision: Decision
    reasons: list[Any]
    model_version: str
    created_at: Optional[datetime] = None


class SmsHistoryItem(BaseModel):
    id: UUID
    device_id: Optional[UUID] = None
    sender_hash: str
    message_preview: Optional[str] = None
    received_at: Optional[datetime] = None
    created_at: Optional[datetime] = None
    latest_scan: Optional[ScanResultSummary] = None


class SmsHistoryResponse(BaseModel):
    items: list[SmsHistoryItem]
    limit: int
    offset: int
    has_more: bool


class SpamReportCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message_id: UUID
    report_category: ReportCategory
    user_feedback: Optional[str] = Field(default=None, max_length=1000)


class SpamReportResponse(BaseModel):
    id: UUID
    message_id: UUID
    report_category: ReportCategory
    user_feedback: Optional[str] = None
    created_at: Optional[datetime] = None


class SpamReportListResponse(BaseModel):
    reports: list[SpamReportResponse]
    total: int
