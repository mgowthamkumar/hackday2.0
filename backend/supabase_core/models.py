"""Shared Pydantic data-contract models mirroring the Supabase PostgreSQL schema.

These models define the typed contracts for the upcoming FastAPI layer and
coordinate with Member 2's BAAI/bge-small-en-v1.5 (384-dim) embedding pipeline.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

AccountStatus = Literal[
    "active",
    "pending_verification",
    "suspended",
    "deletion_requested",
    "deleted",
]
DevicePlatform = Literal["android", "web", "ios", "other"]
ConsentType = Literal[
    "sms_processing",
    "scam_reporting",
    "telemetry",
    "privacy_policy",
    "terms_of_service",
]
ScanClassification = Literal["spam", "legitimate", "suspicious", "scam"]
ScanDecision = Literal["allow", "review", "quarantine"]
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
FeedbackType = Literal[
    "agree",
    "disagree",
    "false_positive",
    "false_negative",
    "helpful",
    "not_helpful",
]

# Agreed semantic embedding contract (Member 1 <-> Member 2 coordination).
EMBEDDING_MODEL_NAME = "BAAI/bge-small-en-v1.5"
EMBEDDING_DIMENSION = 384


class UserProfile(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: UUID
    phone_number: Optional[str] = None
    display_name: Optional[str] = Field(default=None, max_length=120)
    account_status: AccountStatus = "active"
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class DeviceRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: UUID
    user_id: UUID
    device_name: str = Field(min_length=1, max_length=120)
    platform: DevicePlatform
    device_identifier_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    app_version: Optional[str] = Field(default=None, max_length=40)
    is_active: bool = True
    last_seen_at: Optional[datetime] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class ConsentRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: UUID
    user_id: UUID
    device_id: Optional[UUID] = None
    consent_type: ConsentType
    consent_version: str = Field(min_length=1, max_length=32)
    granted: bool
    granted_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: Optional[datetime] = None


class MessageRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: UUID
    user_id: UUID
    device_id: Optional[UUID] = None
    sender_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    message_preview: Optional[str] = Field(default=None, max_length=280)
    received_at: Optional[datetime] = None
    created_at: Optional[datetime] = None


class ScanResultRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: UUID
    message_id: UUID
    user_id: UUID
    classification: ScanClassification
    confidence: float = Field(ge=0.0, le=1.0)
    risk_score: int = Field(ge=0, le=100)
    decision: ScanDecision
    detection_reasons: list[Any] = Field(default_factory=list)
    model_version: str = Field(min_length=1, max_length=64)
    created_at: Optional[datetime] = None


class SpamReportRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: UUID
    user_id: UUID
    message_id: UUID
    report_category: ReportCategory
    user_feedback: Optional[str] = Field(default=None, max_length=1000)
    created_at: Optional[datetime] = None


class BlockedSenderRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: UUID
    user_id: UUID
    sender_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    reason: Optional[str] = Field(default=None, max_length=300)
    is_active: bool = True
    created_at: Optional[datetime] = None


class UserFeedbackRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: UUID
    user_id: UUID
    scan_result_id: UUID
    feedback_type: FeedbackType
    feedback_text: Optional[str] = Field(default=None, max_length=1000)
    created_at: Optional[datetime] = None


class AuditLogRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: UUID
    user_id: Optional[UUID] = None
    action: str = Field(min_length=1, max_length=120)
    resource_type: str = Field(min_length=1, max_length=80)
    resource_id: Optional[str] = Field(default=None, max_length=128)
    created_at: Optional[datetime] = None


class EmbeddingContract(BaseModel):
    """Shared vector storage contract for Member 2's semantic similarity pipeline."""

    model_config = ConfigDict(extra="forbid")

    pattern_key: str = Field(min_length=1, max_length=120)
    category: str = Field(min_length=1, max_length=64)
    model_name: Literal["BAAI/bge-small-en-v1.5"] = EMBEDDING_MODEL_NAME
    model_version: str = Field(min_length=1, max_length=64)
    embedding_dimension: Literal[384] = EMBEDDING_DIMENSION
    embedding: list[float]
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("embedding")
    @classmethod
    def validate_embedding_dimension(cls, value: list[float]) -> list[float]:
        if len(value) != EMBEDDING_DIMENSION:
            raise ValueError(
                f"Embedding vector must have exactly {EMBEDDING_DIMENSION} dimensions "
                f"for {EMBEDDING_MODEL_NAME}; received {len(value)}."
            )
        return value
