"""Async SQLAlchemy repository for ``public.scan_results`` (Member 2 AI-ready)."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any, Optional
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.database.models.scan_result import ScanResult
from backend.app.database.repositories.base import (
    clamp_limit,
    clamp_offset,
    validate_date_range,
)
from backend.app.database.session import translate_db_exception


class ScanResultRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        classification: str,
        confidence: float | Decimal,
        risk_score: int,
        decision: str,
        model_version: str,
        detection_reasons: Optional[list[Any]] = None,
    ) -> ScanResult:
        """Persist a validated AI scan result (composite FK enforces ownership)."""
        row = ScanResult(
            message_id=message_id,
            user_id=user_id,
            classification=classification,
            confidence=Decimal(str(round(float(confidence), 4))),
            risk_score=risk_score,
            decision=decision,
            detection_reasons=detection_reasons or [],
            model_version=model_version,
        )
        try:
            self._session.add(row)
            await self._session.flush()
            return row
        except Exception as exc:
            raise translate_db_exception(exc, context="scan_results.create") from exc

    async def get_by_id(self, *, user_id: UUID, scan_result_id: UUID) -> Optional[ScanResult]:
        try:
            stmt = select(ScanResult).where(
                ScanResult.id == scan_result_id,
                ScanResult.user_id == user_id,
            )
            return (await self._session.execute(stmt)).scalar_one_or_none()
        except Exception as exc:
            raise translate_db_exception(exc, context="scan_results.get_by_id") from exc

    async def list_by_user(
        self,
        *,
        user_id: UUID,
        limit: int = 20,
        offset: int = 0,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        classification: Optional[str] = None,
        decision: Optional[str] = None,
    ) -> list[ScanResult]:
        validate_date_range(start_date, end_date)
        try:
            stmt = select(ScanResult).where(ScanResult.user_id == user_id)
            if start_date is not None:
                stmt = stmt.where(ScanResult.created_at >= start_date)
            if end_date is not None:
                stmt = stmt.where(ScanResult.created_at <= end_date)
            if classification is not None:
                stmt = stmt.where(ScanResult.classification == classification)
            if decision is not None:
                stmt = stmt.where(ScanResult.decision == decision)
            stmt = (
                stmt.order_by(ScanResult.created_at.desc(), ScanResult.id.desc())
                .limit(clamp_limit(limit))
                .offset(clamp_offset(offset))
            )
            return list((await self._session.execute(stmt)).scalars().all())
        except Exception as exc:
            raise translate_db_exception(exc, context="scan_results.list_by_user") from exc

    async def list_latest_for_messages(
        self,
        *,
        user_id: UUID,
        message_ids: list[UUID],
    ) -> dict[UUID, ScanResult]:
        """Batch-fetch latest scan result per message (prevents N+1 queries)."""
        if not message_ids:
            return {}
        try:
            stmt = (
                select(ScanResult)
                .distinct(ScanResult.message_id)
                .where(
                    ScanResult.user_id == user_id,
                    ScanResult.message_id.in_(message_ids),
                )
                .order_by(
                    ScanResult.message_id,
                    ScanResult.created_at.desc(),
                    ScanResult.id.desc(),
                )
            )
            rows = (await self._session.execute(stmt)).scalars().all()
            return {row.message_id: row for row in rows}
        except Exception as exc:
            raise translate_db_exception(exc, context="scan_results.list_latest_for_messages") from exc

    async def count_by_user(self, *, user_id: UUID) -> int:
        try:
            stmt = select(func.count(ScanResult.id)).where(ScanResult.user_id == user_id)
            return int((await self._session.execute(stmt)).scalar_one())
        except Exception as exc:
            raise translate_db_exception(exc, context="scan_results.count_by_user") from exc
