"""Analytics API schemas (computed strictly from real database records)."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel


class AnalyticsOverviewResponse(BaseModel):
    total_messages: int
    total_scans: int
    quarantined_count: int
    review_count: int
    allowed_count: int
    spam_or_scam_count: int
    spam_reports_count: int
    active_blocked_senders_count: int
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None


class DetectionBreakdownResponse(BaseModel):
    total_scans: int
    by_classification: dict[str, int]
    by_decision: dict[str, int]
    average_risk_score: Optional[float] = None
    average_confidence: Optional[float] = None
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None


class TrendBucket(BaseModel):
    date: str
    total_scans: int
    quarantined_count: int
    scam_count: int
    spam_count: int
    suspicious_count: int
    legitimate_count: int


class AnalyticsTrendsResponse(BaseModel):
    buckets: list[TrendBucket]
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None
