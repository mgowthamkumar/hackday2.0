"""SQLAlchemy 2.x model for ``public.user_feedback``."""

from __future__ import annotations

from datetime import datetime
from typing import Optional
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, Text, func
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.database.base import Base


class UserFeedback(Base):
    __tablename__ = "user_feedback"
    __table_args__ = (
        ForeignKeyConstraint(
            ["scan_result_id", "user_id"],
            ["public.scan_results.id", "public.scan_results.user_id"],
            name="user_feedback_scan_result_owner_fk",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "feedback_type IN ('agree', 'disagree', 'false_positive', 'false_negative', 'helpful', 'not_helpful')",
            name="type",
        ),
        {"schema": "public"},
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("public.users.id", ondelete="CASCADE"),
        nullable=False,
    )
    scan_result_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    feedback_type: Mapped[str] = mapped_column(Text, nullable=False)
    feedback_text: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
