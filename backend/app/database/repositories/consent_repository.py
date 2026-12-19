"""Async SQLAlchemy repository for append-only ``public.consent_records``."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.database.models.consent import ConsentRecord
from backend.app.database.repositories.base import clamp_limit, clamp_offset
from backend.app.database.session import translate_db_exception


class ConsentRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def record(
        self,
        *,
        user_id: UUID,
        consent_type: str,
        consent_version: str,
        granted: bool,
        device_id: Optional[UUID] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> ConsentRecord:
        now = datetime.now(timezone.utc)
        entry = ConsentRecord(
            user_id=user_id,
            device_id=device_id,
            consent_type=consent_type,
            consent_version=consent_version,
            granted=granted,
            granted_at=now if granted else None,
            revoked_at=None if granted else now,
            consent_metadata=metadata or {},
        )
        try:
            self._session.add(entry)
            await self._session.flush()
            return entry
        except Exception as exc:
            raise translate_db_exception(exc, context="consent_records.record") from exc

    async def get_latest(
        self,
        *,
        user_id: UUID,
        consent_type: str = "sms_processing",
        device_id: Optional[UUID] = None,
    ) -> Optional[ConsentRecord]:
        try:
            stmt = select(ConsentRecord).where(
                ConsentRecord.user_id == user_id,
                ConsentRecord.consent_type == consent_type,
            )
            if device_id is not None:
                stmt = stmt.where(ConsentRecord.device_id == device_id)
            else:
                stmt = stmt.where(ConsentRecord.device_id.is_(None))
            stmt = stmt.order_by(ConsentRecord.created_at.desc(), ConsentRecord.id.desc()).limit(1)
            return (await self._session.execute(stmt)).scalar_one_or_none()
        except Exception as exc:
            raise translate_db_exception(exc, context="consent_records.get_latest") from exc

    async def has_active_consent(
        self,
        *,
        user_id: UUID,
        consent_type: str = "sms_processing",
        device_id: Optional[UUID] = None,
    ) -> bool:
        latest = await self.get_latest(
            user_id=user_id,
            consent_type=consent_type,
            device_id=device_id,
        )
        return bool(latest is not None and latest.granted and latest.revoked_at is None)

    async def list_history(
        self,
        *,
        user_id: UUID,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ConsentRecord]:
        try:
            stmt = (
                select(ConsentRecord)
                .where(ConsentRecord.user_id == user_id)
                .order_by(ConsentRecord.created_at.desc(), ConsentRecord.id.desc())
                .limit(clamp_limit(limit))
                .offset(clamp_offset(offset))
            )
            return list((await self._session.execute(stmt)).scalars().all())
        except Exception as exc:
            raise translate_db_exception(exc, context="consent_records.list_history") from exc
