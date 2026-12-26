"""Pydantic v2 request and response schemas for Real Gmail Inbox Sync & Analysis."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

GmailConnectionStatus = Literal["connected", "disconnected", "auth_expired", "error"]
GmailClassification = Literal["SAFE", "SUSPICIOUS", "HIGH_RISK", "SPAM", "PENDING_ANALYSIS"]
GmailCategoryFilter = Literal["ALL", "SAFE", "SUSPICIOUS", "HIGH_RISK", "SPAM", "PENDING_ANALYSIS"]
GmailSecurityClassification = Literal[
    "SAFE",
    "LOW_RISK",
    "MODERATE_RISK",
    "SUSPICIOUS",
    "HIGH_RISK",
    "CRITICAL_RISK",
    "NEEDS_REVIEW",
    "PENDING_ANALYSIS",
]
GmailSecurityFilter = Literal[
    "ALL",
    "SAFE",
    "LOW_RISK",
    "MODERATE_RISK",
    "SUSPICIOUS",
    "HIGH_RISK",
    "CRITICAL_RISK",
    "NEEDS_REVIEW",
    "PENDING_ANALYSIS",
]
GmailAnalysisStatus = Literal["complete", "partial", "analyzing", "pending", "unavailable", "failed"]
GmailSyncScope = Literal["all", "inbox"]


class GmailOAuthStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    frontend_url: Optional[str] = Field(default=None, max_length=300)
    return_to: str = Field(default="/real-messages", max_length=200)


class GmailOAuthStartResponse(BaseModel):
    authorization_url: str


class GmailStatusResponse(BaseModel):
    configured: bool
    status: GmailConnectionStatus
    gmail_email: Optional[str] = None
    last_synced_at: Optional[datetime] = None
    last_sync_error: Optional[str] = None
    has_more: bool = False
    last_discovered_count: int = 0
    last_sync_mode: Optional[str] = None


class GmailDisconnectResponse(BaseModel):
    disconnected: bool
    status: GmailConnectionStatus = "disconnected"


class GmailSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_results: int = Field(default=500, ge=1, le=500)
    load_more: bool = False
    sync_all: bool = False
    background: bool = False
    scope: GmailSyncScope = "all"


class GmailSyncResponse(BaseModel):
    synced_count: int
    skipped_count: int
    failed_count: int
    has_more: bool
    last_synced_at: Optional[datetime] = None
    total_discovered: int = 0
    fetched_count: int = 0
    saved_count: int = 0
    analyzed_count: int = 0
    pending_count: int = 0
    pages_fetched: int = 0
    truncated: bool = False
    status: Literal["completed", "running", "already_running", "failed"] = "completed"
    job_id: Optional[str] = None


class GmailSyncProgressResponse(BaseModel):
    job_id: Optional[str] = None
    sync_status: Literal["idle", "running", "completed", "failed"] = "idle"
    sync_mode: Optional[str] = None
    total_discovered: int = 0
    fetched: int = 0
    saved: int = 0
    skipped_duplicates: int = 0
    failed_fetch: int = 0
    analyzed: int = 0
    analyzing: int = 0
    pending: int = 0
    failed: int = 0
    needs_review: int = 0
    retry_scheduled: int = 0
    total_in_db: int = 0
    pages_fetched: int = 0
    truncated: bool = False
    started_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    last_error: Optional[str] = None
    ai_service_status: Optional[str] = None


class GmailReclassifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    force: bool = False
    batch_size: int = Field(default=50, ge=1, le=200)


class GmailReclassifyResponse(BaseModel):
    processed_count: int
    updated_count: int
    failed_count: int
    pending_remaining: int


class GmailRetryFailedRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    batch_size: int = Field(default=50, ge=1, le=200)


class GmailRetryFailedResponse(BaseModel):
    retried_count: int
    analyzed_count: int
    still_pending_count: int
    failed_count: int


class GmailCategoryInfo(BaseModel):
    key: str
    label: str
    short_label: str
    description: str
    count: int = 0
    unread_count: int = 0


class GmailCategoriesResponse(BaseModel):
    categories: list[GmailCategoryInfo]
    total_messages: int = 0
    total_unread: int = 0
    dataset_version: str


class GmailMessageListItem(BaseModel):
    id: UUID
    gmail_message_id: str
    thread_id: Optional[str] = None
    sender_name: Optional[str] = None
    sender_email: Optional[str] = None
    sender_domain: Optional[str] = None
    subject: Optional[str] = None
    snippet: Optional[str] = None
    has_attachments: bool = False
    received_at: datetime
    analyzed_at: Optional[datetime] = None
    classification: GmailClassification
    risk_score: int = Field(ge=0, le=100)
    analysis_status: GmailAnalysisStatus
    suspicious_sender: bool = False
    suspicious_link_count: int = 0
    model_version: str
    primary_category: Optional[str] = None
    subcategory: Optional[str] = None
    security_classification: Optional[GmailSecurityClassification] = None
    ai_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    is_unread: bool = False
    needs_review: bool = False
    dataset_version: Optional[str] = None
    analysis_attempts: int = 0
    next_retry_at: Optional[datetime] = None
    last_error_code: Optional[str] = None


class GmailMessageDetailResponse(GmailMessageListItem):
    body_text: Optional[str] = None
    detection_reasons: list[str] = Field(default_factory=list)
    suspicious_links: list[str] = Field(default_factory=list)
    explanation_summary: Optional[str] = None
    recommended_actions: list[str] = Field(default_factory=list)
    ai_failure_reason: Optional[str] = None
    dataset_match_info: dict[str, Any] = Field(default_factory=dict)
    extracted_urls: list[str] = Field(default_factory=list)
    auth_results: dict[str, str] = Field(default_factory=dict)


class GmailCategoryCounts(BaseModel):
    ALL: int = 0
    SAFE: int = 0
    SUSPICIOUS: int = 0
    HIGH_RISK: int = 0
    SPAM: int = 0
    PENDING_ANALYSIS: int = 0


class GmailMessageListResponse(BaseModel):
    items: list[GmailMessageListItem]
    limit: int
    offset: int
    has_more: bool
    category_counts: GmailCategoryCounts
    primary_category_counts: dict[str, int] = Field(default_factory=dict)
    unread_counts: dict[str, int] = Field(default_factory=dict)
    security_counts: dict[str, int] = Field(default_factory=dict)


class GmailAnalyticsResponse(BaseModel):
    total_messages: int
    safe_count: int
    suspicious_count: int
    high_risk_count: int
    spam_count: int
    pending_count: int
    average_risk_score: float
    last_synced_at: Optional[datetime] = None
    gmail_email: Optional[str] = None
    critical_risk_count: int = 0
    needs_review_count: int = 0
    unread_count: int = 0
    analyzed_count: int = 0
    analyzing_count: int = 0
    failed_count: int = 0
    primary_category_counts: dict[str, int] = Field(default_factory=dict)
    risk_distribution: dict[str, int] = Field(default_factory=dict)


class GmailMessageDeleteResponse(BaseModel):
    deleted: bool
    id: UUID
