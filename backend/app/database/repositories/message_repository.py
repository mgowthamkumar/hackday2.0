"""Async SQLAlchemy repository for ``public.messages`` (cursor & offset pagination)."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Optional
from uuid import UUID

from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.database.models.message import Message
from backend.app.database.models.scan_result import ScanResult
from backend.app.database.repositories.base import (
    clamp_limit,
    clamp_offset,
    decode_cursor,
    encode_cursor,
    validate_date_range,
)
from backend.app.database.session import transaction, translate_db_exception
from backend.supabase_core.exceptions import NotFoundError


class MessageRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        user_id: UUID,
        sender_hash: str,
        device_id: Optional[UUID] = None,
        message_preview: Optional[str] = None,
        received_at: Optional[datetime] = None,
        message_id: Optional[UUID] = None,
    ) -> Message:
        msg = Message(
            user_id=user_id,
            device_id=device_id,
            sender_hash=sender_hash,
            message_preview=message_preview,
            received_at=received_at or datetime.now(timezone.utc),
        )
        if message_id is not None:
            msg.id = message_id
        try:
            self._session.add(msg)
            await self._session.flush()
            return msg
        except Exception as exc:
            raise translate_db_exception(exc, context="messages.create") from exc

    async def create_with_scan_result(
        self,
        *,
        user_id: UUID,
        sender_hash: str,
        classification: str,
        confidence: float | Decimal,
        risk_score: int,
        decision: str,
        model_version: str,
        detection_reasons: Optional[list[Any]] = None,
        device_id: Optional[UUID] = None,
        message_preview: Optional[str] = None,
        received_at: Optional[datetime] = None,
    ) -> tuple[Message, ScanResult]:
        """Atomically persist a message and its scan result in a single transaction.

        Guarantees zero partial writes if saving the scan result fails.
        """
        async with transaction(self._session, context="messages.create_with_scan_result"):
            msg = Message(
                user_id=user_id,
                device_id=device_id,
                sender_hash=sender_hash,
                message_preview=message_preview,
                received_at=received_at or datetime.now(timezone.utc),
            )
            self._session.add(msg)
            await self._session.flush()

            scan = ScanResult(
                message_id=msg.id,
                user_id=user_id,
                classification=classification,
                confidence=Decimal(str(round(float(confidence), 4))),
                risk_score=risk_score,
                decision=decision,
                detection_reasons=detection_reasons or [],
                model_version=model_version,
            )
            self._session.add(scan)
            await self._session.flush()
            return msg, scan

    async def get_by_id(self, *, user_id: UUID, message_id: UUID) -> Optional[Message]:
        try:
            stmt = select(Message).where(Message.id == message_id, Message.user_id == user_id)
            return (await self._session.execute(stmt)).scalar_one_or_none()
        except Exception as exc:
            raise translate_db_exception(exc, context="messages.get_by_id") from exc

    async def list_by_user(
        self,
        *,
        user_id: UUID,
        limit: int = 20,
        offset: int = 0,
        cursor: Optional[str] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> tuple[list[Message], Optional[str], bool]:
        """List user messages using keyset cursor (preferred for large sets) or offset."""
        validate_date_range(start_date, end_date)
        safe_limit = clamp_limit(limit)

        stmt = select(Message).where(Message.user_id == user_id)
        if start_date is not None:
            stmt = stmt.where(Message.received_at >= start_date)
        if end_date is not None:
            stmt = stmt.where(Message.received_at <= end_date)

        if cursor:
            cursor_ts, cursor_id = decode_cursor(cursor)
            stmt = stmt.where(
                or_(
                    Message.received_at < cursor_ts,
                    and_(Message.received_at == cursor_ts, Message.id < cursor_id),
                )
            )
        else:
            stmt = stmt.offset(clamp_offset(offset))

        stmt = stmt.order_by(Message.received_at.desc(), Message.id.desc()).limit(safe_limit + 1)

        try:
            rows = list((await self._session.execute(stmt)).scalars().all())
        except Exception as exc:
            raise translate_db_exception(exc, context="messages.list_by_user") from exc

        has_more = len(rows) > safe_limit
        page = rows[:safe_limit]
        next_cursor = encode_cursor(page[-1].received_at, page[-1].id) if (has_more and page) else None
        return page, next_cursor, has_more

    async def count_by_user(
        self,
        *,
        user_id: UUID,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> int:
        validate_date_range(start_date, end_date)
        try:
            stmt = select(func.count(Message.id)).where(Message.user_id == user_id)
            if start_date is not None:
                stmt = stmt.where(Message.received_at >= start_date)
            if end_date is not None:
                stmt = stmt.where(Message.received_at <= end_date)
            return int((await self._session.execute(stmt)).scalar_one())
        except Exception as exc:
            raise translate_db_exception(exc, context="messages.count_by_user") from exc

    async def delete(self, *, user_id: UUID, message_id: UUID) -> bool:
        try:
            stmt = (
                delete(Message)
                .where(Message.id == message_id, Message.user_id == user_id)
                .returning(Message.id)
            )
            deleted = (await self._session.execute(stmt)).scalar_one_or_none()
            if deleted is None:
                raise NotFoundError("Message not found for this user.", code="message_not_found")
            return True
        except NotFoundError:
            raise
        except Exception as exc:
            raise translate_db_exception(exc, context="messages.delete") from exc
