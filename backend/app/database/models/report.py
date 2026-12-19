"""SQLAlchemy 2.x model for ``public.spam_reports``."""

from __future__ import annotations

from datetime import datetime
from typing import Optional
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, Text, func
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.database.base import Base


class SpamReport(Base):
    __tablename__ = "spam_reports"
    __table_args__ = (
        ForeignKeyConstraint(
            ["message_id", "user_id"],
            ["public.messages.id", "public.messages.user_id"],
            name="spam_reports_message_owner_fk",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "report_category IN ('advance_fee', 'fake_approval', 'otp_harvesting', 'identity_theft', "
            "'phishing_link', 'impersonation', 'suspicious_ad', 'other_scam', 'false_positive')",
            name="category",
        ),
        {"schema": "public"},
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("public.users.id", ondelete="CASCADE"),
        nullable=False,
    )
    message_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    report_category: Mapped[str] = mapped_column(Text, nullable=False)
    user_feedback: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
