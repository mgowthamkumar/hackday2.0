"""Analytics service computing real user statistics strictly from DB records."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from typing import Optional
from uuid import UUID

from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.analytics import (
    AnalyticsOverviewResponse,
    AnalyticsTrendsResponse,
    DetectionBreakdownResponse,
    TrendBucket,
)
from backend.supabase_core import ValidationError


def _validate_range(start_date: Optional[datetime], end_date: Optional[datetime]) -> None:
    if start_date and end_date and start_date > end_date:
        raise ValidationError(
            "start_date must be earlier than or equal to end_date.",
            code="invalid_date_range",
        )


def _date_key(iso_value: object) -> str:
    if not iso_value:
        return "unknown"
    text = str(iso_value)
    return text[:10] if len(text) >= 10 else text


class AnalyticsService:
    def get_overview(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> AnalyticsOverviewResponse:
        _validate_range(start_date, end_date)
        messages = adapter.list_messages_paginated(
            user_id=user_id,
            limit=500,
            offset=0,
            start_date=start_date,
            end_date=end_date,
        )
        scans = adapter.list_scan_results_filtered(
            user_id=user_id,
            start_date=start_date,
            end_date=end_date,
            limit=500,
        )
        reports = adapter.spam_reports.list_reports(user_id=user_id, limit=200)
        blocked = adapter.blocked_senders.list_blocked_senders(user_id=user_id, active_only=True)

        decision_counts = Counter(str(r.get("decision") or "") for r in scans)
        classification_counts = Counter(str(r.get("classification") or "") for r in scans)

        return AnalyticsOverviewResponse(
            total_messages=len(messages),
            total_scans=len(scans),
            quarantined_count=decision_counts.get("quarantine", 0),
            review_count=decision_counts.get("review", 0),
            allowed_count=decision_counts.get("allow", 0),
            spam_or_scam_count=classification_counts.get("spam", 0) + classification_counts.get("scam", 0),
            spam_reports_count=len(reports),
            active_blocked_senders_count=len(blocked),
            start_date=start_date,
            end_date=end_date,
        )

    def get_detections(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> DetectionBreakdownResponse:
        _validate_range(start_date, end_date)
        scans = adapter.list_scan_results_filtered(
            user_id=user_id,
            start_date=start_date,
            end_date=end_date,
            limit=500,
        )
        by_cls = Counter(str(r.get("classification") or "unknown") for r in scans)
        by_dec = Counter(str(r.get("decision") or "unknown") for r in scans)

        avg_risk: Optional[float] = None
        avg_conf: Optional[float] = None
        if scans:
            avg_risk = round(sum(int(r.get("risk_score", 0)) for r in scans) / len(scans), 2)
            avg_conf = round(sum(float(r.get("confidence", 0.0)) for r in scans) / len(scans), 4)

        return DetectionBreakdownResponse(
            total_scans=len(scans),
            by_classification=dict(by_cls),
            by_decision=dict(by_dec),
            average_risk_score=avg_risk,
            average_confidence=avg_conf,
            start_date=start_date,
            end_date=end_date,
        )

    def get_trends(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> AnalyticsTrendsResponse:
        _validate_range(start_date, end_date)
        scans = adapter.list_scan_results_filtered(
            user_id=user_id,
            start_date=start_date,
            end_date=end_date,
            limit=500,
        )
        grouped: dict[str, dict[str, int]] = defaultdict(
            lambda: {
                "total_scans": 0,
                "quarantined_count": 0,
                "scam_count": 0,
                "spam_count": 0,
                "suspicious_count": 0,
                "legitimate_count": 0,
            }
        )
        for row in scans:
            day = _date_key(row.get("created_at"))
            bucket = grouped[day]
            bucket["total_scans"] += 1
            if row.get("decision") == "quarantine":
                bucket["quarantined_count"] += 1
            cls = str(row.get("classification") or "")
            if cls == "scam":
                bucket["scam_count"] += 1
            elif cls == "spam":
                bucket["spam_count"] += 1
            elif cls == "suspicious":
                bucket["suspicious_count"] += 1
            elif cls == "legitimate":
                bucket["legitimate_count"] += 1

        buckets = [
            TrendBucket(date=day, **grouped[day])
            for day in sorted(grouped.keys())
        ]
        return AnalyticsTrendsResponse(
            buckets=buckets,
            start_date=start_date,
            end_date=end_date,
        )
