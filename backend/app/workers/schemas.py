"""Validated Pydantic v2 task payload schemas for ARQ background jobs.

Privacy rule: Job payloads carry identifiers and non-sensitive metadata only.
Raw SMS message bodies, OTP codes, and access tokens are forbidden in queues.
"""

from __future__ import annotations

from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class SmsSyncJobPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(min_length=4, max_length=128)
    user_id: UUID
    device_id: UUID
    message_ids: list[UUID] = Field(min_length=1, max_length=100)


class DetectionResultJobPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(min_length=4, max_length=128)
    user_id: UUID
    message_id: UUID
    scan_result_id: UUID


class AnalyticsAggregationJobPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(min_length=4, max_length=128)
    user_id: UUID


class CacheCleanupJobPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(min_length=4, max_length=128)
    prefix: str = Field(default="loanshield:tmp:", min_length=4, max_length=120)


class NotificationJobPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(min_length=4, max_length=128)
    user_id: UUID
    scan_result_id: UUID
    channel: Literal["in_app", "push_pending"] = "in_app"
    severity: Literal["high", "medium", "low"] = "high"


class MaintenanceJobPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(min_length=4, max_length=128)
    task_scope: Literal["health_snapshot", "stale_marker_check"] = "health_snapshot"
    notes: Optional[str] = Field(default=None, max_length=120)


class GmailAnalysisJobPayload(BaseModel):
    """ID-only Gmail analysis job payload (zero email content or OAuth tokens)."""

    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(min_length=4, max_length=128)
    user_id: UUID
    message_ids: list[UUID] = Field(min_length=1, max_length=200)
    force: bool = False
