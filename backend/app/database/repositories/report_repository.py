"""Async SQLAlchemy repositories for reports, blocked senders, feedback & audit logs."""

from __future__ import annotations

from typing import Optional
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.database.models.audit_log import AuditLog
from backend.app.database.models.blocked_sender import BlockedSender
from backend.app.database.models.feedback import UserFeedback
from backend.app.database.models.report import SpamReport
from backend.app.database.repositories.base import clamp_limit, clamp_offset
from backend.app.database.session import translate_db_exception
from backend.supabase_core.exceptions import NotFoundError


class SpamReportRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        report_category: str,
        user_feedback: Optional[str] = None,
    ) -> SpamReport:
        report = SpamReport(
            user_id=user_id,
            message_id=message_id,
            report_category=report_category,
            user_feedback=user_feedback,
        )
        try:
            self._session.add(report)
            await self._session.flush()
            return report
        except Exception as exc:
            raise translate_db_exception(exc, context="spam_reports.create") from exc

    async def exists_duplicate(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        report_category: str,
    ) -> bool:
        try:
            stmt = (
                select(SpamReport.id)
                .where(
                    SpamReport.user_id == user_id,
                    SpamReport.message_id == message_id,
                    SpamReport.report_category == report_category,
                )
                .limit(1)
            )
            return (await self._session.execute(stmt)).scalar_one_or_none() is not None
        except Exception as exc:
            raise translate_db_exception(exc, context="spam_reports.exists_duplicate") from exc

    async def list_by_user(
        self,
        *,
        user_id: UUID,
        limit: int = 50,
        offset: int = 0,
    ) -> list[SpamReport]:
        try:
            stmt = (
                select(SpamReport)
                .where(SpamReport.user_id == user_id)
                .order_by(SpamReport.created_at.desc(), SpamReport.id.desc())
                .limit(clamp_limit(limit))
                .offset(clamp_offset(offset))
            )
            return list((await self._session.execute(stmt)).scalars().all())
        except Exception as exc:
            raise translate_db_exception(exc, context="spam_reports.list_by_user") from exc

    async def count_by_user(self, *, user_id: UUID) -> int:
        try:
            stmt = select(func.count(SpamReport.id)).where(SpamReport.user_id == user_id)
            return int((await self._session.execute(stmt)).scalar_one())
        except Exception as exc:
            raise translate_db_exception(exc, context="spam_reports.count_by_user") from exc


class BlockedSenderRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def block(
        self,
        *,
        user_id: UUID,
        sender_hash: str,
        reason: Optional[str] = None,
    ) -> BlockedSender:
        row = BlockedSender(
            user_id=user_id,
            sender_hash=sender_hash,
            reason=reason,
            is_active=True,
        )
        try:
            self._session.add(row)
            await self._session.flush()
            return row
        except Exception as exc:
            raise translate_db_exception(exc, context="blocked_senders.block") from exc

    async def unblock(self, *, user_id: UUID, blocked_sender_id: UUID) -> BlockedSender:
        try:
            stmt = (
                update(BlockedSender)
                .where(
                    BlockedSender.id == blocked_sender_id,
                    BlockedSender.user_id == user_id,
                )
                .values(is_active=False)
                .returning(BlockedSender)
            )
            row = (await self._session.execute(stmt)).scalar_one_or_none()
            if row is None:
                raise NotFoundError("Blocked sender not found.", code="not_found")
            return row
        except NotFoundError:
            raise
        except Exception as exc:
            raise translate_db_exception(exc, context="blocked_senders.unblock") from exc

    async def list_by_user(
        self,
        *,
        user_id: UUID,
        active_only: bool = True,
        limit: int = 50,
        offset: int = 0,
    ) -> list[BlockedSender]:
        try:
            stmt = select(BlockedSender).where(BlockedSender.user_id == user_id)
            if active_only:
                stmt = stmt.where(BlockedSender.is_active.is_(True))
            stmt = (
                stmt.order_by(BlockedSender.created_at.desc(), BlockedSender.id.desc())
                .limit(clamp_limit(limit))
                .offset(clamp_offset(offset))
            )
            return list((await self._session.execute(stmt)).scalars().all())
        except Exception as exc:
            raise translate_db_exception(exc, context="blocked_senders.list_by_user") from exc


class UserFeedbackRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        user_id: UUID,
        scan_result_id: UUID,
        feedback_type: str,
        feedback_text: Optional[str] = None,
    ) -> UserFeedback:
        row = UserFeedback(
            user_id=user_id,
            scan_result_id=scan_result_id,
            feedback_type=feedback_type,
            feedback_text=feedback_text,
        )
        try:
            self._session.add(row)
            await self._session.flush()
            return row
        except Exception as exc:
            raise translate_db_exception(exc, context="user_feedback.create") from exc


class AuditLogRepository:
    """Append-only audit log repository (ordinary users have SELECT only)."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def record(
        self,
        *,
        action: str,
        resource_type: str,
        user_id: Optional[UUID] = None,
        resource_id: Optional[str] = None,
    ) -> AuditLog:
        row = AuditLog(
            user_id=user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
        )
        try:
            self._session.add(row)
            await self._session.flush()
            return row
        except Exception as exc:
            raise translate_db_exception(exc, context="audit_logs.record") from exc

    async def list_by_user(
        self,
        *,
        user_id: UUID,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AuditLog]:
        try:
            stmt = (
                select(AuditLog)
                .where(AuditLog.user_id == user_id)
                .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
                .limit(clamp_limit(limit))
                .offset(clamp_offset(offset))
            )
            return list((await self._session.execute(stmt)).scalars().all())
        except Exception as exc:
            raise translate_db_exception(exc, context="audit_logs.list_by_user") from exc
