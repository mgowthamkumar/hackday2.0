"""SQL-aggregate analytics repository (never loads full tables into memory)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional
from uuid import UUID

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.database.models.blocked_sender import BlockedSender
from backend.app.database.models.message import Message
from backend.app.database.models.report import SpamReport
from backend.app.database.models.scan_result import ScanResult
from backend.app.database.repositories.base import validate_date_range
from backend.app.database.session import translate_db_exception

TrendGranularity = Literal["day", "week", "month"]


class AnalyticsRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    @staticmethod
    def _build_scan_filters(
        user_id: UUID,
        start_date: Optional[datetime],
        end_date: Optional[datetime],
    ) -> list[Any]:
        filters: list[Any] = [ScanResult.user_id == user_id]
        if start_date is not None:
            filters.append(ScanResult.created_at >= start_date)
        if end_date is not None:
            filters.append(ScanResult.created_at <= end_date)
        return filters

    async def get_overview(
        self,
        *,
        user_id: UUID,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> dict[str, int]:
        validate_date_range(start_date, end_date)
        scan_filters = self._build_scan_filters(user_id, start_date, end_date)

        msg_stmt = select(func.count(Message.id)).where(Message.user_id == user_id)
        if start_date is not None:
            msg_stmt = msg_stmt.where(Message.received_at >= start_date)
        if end_date is not None:
            msg_stmt = msg_stmt.where(Message.received_at <= end_date)

        scan_stmt = select(
            func.count(ScanResult.id).label("total_scans"),
            func.count(ScanResult.id).filter(ScanResult.decision == "quarantine").label("quarantined_count"),
            func.count(ScanResult.id).filter(ScanResult.decision == "review").label("review_count"),
            func.count(ScanResult.id).filter(ScanResult.decision == "allow").label("allowed_count"),
            func.count(ScanResult.id).filter(ScanResult.classification == "spam").label("spam_count"),
            func.count(ScanResult.id).filter(ScanResult.classification == "scam").label("scam_count"),
            func.count(ScanResult.id).filter(ScanResult.classification == "legitimate").label("legitimate_count"),
            func.count(ScanResult.id).filter(ScanResult.classification == "suspicious").label("suspicious_count"),
        ).where(*scan_filters)

        report_stmt = select(func.count(SpamReport.id)).where(SpamReport.user_id == user_id)
        blocked_stmt = select(func.count(BlockedSender.id)).where(
            BlockedSender.user_id == user_id,
            BlockedSender.is_active.is_(True),
        )

        try:
            total_messages = int((await self._session.execute(msg_stmt)).scalar_one())
            scan_row = (await self._session.execute(scan_stmt)).one()
            reports_count = int((await self._session.execute(report_stmt)).scalar_one())
            blocked_count = int((await self._session.execute(blocked_stmt)).scalar_one())
        except Exception as exc:
            raise translate_db_exception(exc, context="analytics.get_overview") from exc

        return {
            "total_messages": total_messages,
            "total_scans": int(scan_row.total_scans or 0),
            "quarantined_count": int(scan_row.quarantined_count or 0),
            "review_count": int(scan_row.review_count or 0),
            "allowed_count": int(scan_row.allowed_count or 0),
            "spam_count": int(scan_row.spam_count or 0),
            "scam_count": int(scan_row.scam_count or 0),
            "suspicious_count": int(scan_row.suspicious_count or 0),
            "legitimate_count": int(scan_row.legitimate_count or 0),
            "spam_or_scam_count": int(scan_row.spam_count or 0) + int(scan_row.scam_count or 0),
            "spam_reports_count": reports_count,
            "active_blocked_senders_count": blocked_count,
        }

    async def get_risk_distribution(
        self,
        *,
        user_id: UUID,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> dict[str, Any]:
        validate_date_range(start_date, end_date)
        scan_filters = self._build_scan_filters(user_id, start_date, end_date)

        risk_bucket = case(
            (ScanResult.risk_score >= 70, "high"),
            (ScanResult.risk_score >= 40, "medium"),
            else_="low",
        )
        dist_stmt = (
            select(risk_bucket.label("bucket"), func.count(ScanResult.id).label("cnt"))
            .where(*scan_filters)
            .group_by(risk_bucket)
        )
        avg_stmt = select(
            func.count(ScanResult.id).label("total"),
            func.avg(ScanResult.risk_score).label("avg_risk"),
            func.avg(ScanResult.confidence).label("avg_conf"),
        ).where(*scan_filters)

        try:
            dist_rows = (await self._session.execute(dist_stmt)).all()
            avg_row = (await self._session.execute(avg_stmt)).one()
        except Exception as exc:
            raise translate_db_exception(exc, context="analytics.get_risk_distribution") from exc

        distribution = {"low": 0, "medium": 0, "high": 0}
        for r in dist_rows:
            distribution[str(r.bucket)] = int(r.cnt)

        return {
            "total_scans": int(avg_row.total or 0),
            "distribution": distribution,
            "average_risk_score": round(float(avg_row.avg_risk), 2) if avg_row.avg_risk is not None else None,
            "average_confidence": round(float(avg_row.avg_conf), 4) if avg_row.avg_conf is not None else None,
        }

    async def get_trends(
        self,
        *,
        user_id: UUID,
        granularity: TrendGranularity = "day",
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> list[dict[str, Any]]:
        validate_date_range(start_date, end_date)
        if granularity not in {"day", "week", "month"}:
            raise ValueError("granularity must be 'day', 'week', or 'month'.")
        scan_filters = self._build_scan_filters(user_id, start_date, end_date)
        bucket_expr = func.date_trunc(granularity, ScanResult.created_at)

        stmt = (
            select(
                bucket_expr.label("bucket"),
                func.count(ScanResult.id).label("total_scans"),
                func.count(ScanResult.id).filter(ScanResult.decision == "quarantine").label("quarantined_count"),
                func.count(ScanResult.id).filter(ScanResult.classification == "scam").label("scam_count"),
                func.count(ScanResult.id).filter(ScanResult.classification == "spam").label("spam_count"),
                func.count(ScanResult.id).filter(ScanResult.classification == "suspicious").label("suspicious_count"),
                func.count(ScanResult.id).filter(ScanResult.classification == "legitimate").label("legitimate_count"),
            )
            .where(*scan_filters)
            .group_by(bucket_expr)
            .order_by(bucket_expr.asc())
        )
        try:
            rows = (await self._session.execute(stmt)).all()
        except Exception as exc:
            raise translate_db_exception(exc, context="analytics.get_trends") from exc

        return [
            {
                "date": r.bucket.date().isoformat() if hasattr(r.bucket, "date") else str(r.bucket)[:10],
                "total_scans": int(r.total_scans or 0),
                "quarantined_count": int(r.quarantined_count or 0),
                "scam_count": int(r.scam_count or 0),
                "spam_count": int(r.spam_count or 0),
                "suspicious_count": int(r.suspicious_count or 0),
                "legitimate_count": int(r.legitimate_count or 0),
            }
            for r in rows
        ]
