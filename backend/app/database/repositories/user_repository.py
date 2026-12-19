"""Async SQLAlchemy repository for ``public.users``."""

from __future__ import annotations

from typing import Optional
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.database.models.user import User
from backend.app.database.session import translate_db_exception
from backend.supabase_core.exceptions import NotFoundError


class UserRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_id(self, user_id: UUID) -> Optional[User]:
        try:
            stmt = select(User).where(User.id == user_id)
            return (await self._session.execute(stmt)).scalar_one_or_none()
        except Exception as exc:
            raise translate_db_exception(exc, context="users.get_by_id") from exc

    async def ensure_profile(
        self,
        *,
        user_id: UUID,
        phone_number: Optional[str] = None,
        display_name: Optional[str] = None,
    ) -> User:
        try:
            stmt = (
                pg_insert(User)
                .values(
                    id=user_id,
                    phone_number=phone_number,
                    display_name=display_name,
                    account_status="active",
                )
                .on_conflict_do_nothing(index_elements=[User.id])
            )
            await self._session.execute(stmt)
            await self._session.flush()
            user = await self.get_by_id(user_id)
            if user is None:
                raise NotFoundError("User profile not found.", code="profile_not_found")
            return user
        except NotFoundError:
            raise
        except Exception as exc:
            raise translate_db_exception(exc, context="users.ensure_profile") from exc

    async def update_display_name(self, *, user_id: UUID, display_name: Optional[str]) -> User:
        try:
            stmt = (
                update(User)
                .where(User.id == user_id)
                .values(display_name=display_name)
                .returning(User)
            )
            row = (await self._session.execute(stmt)).scalar_one_or_none()
            if row is None:
                raise NotFoundError("User profile not found.", code="profile_not_found")
            return row
        except NotFoundError:
            raise
        except Exception as exc:
            raise translate_db_exception(exc, context="users.update_display_name") from exc

    async def mark_deletion_requested(self, *, user_id: UUID) -> User:
        try:
            stmt = (
                update(User)
                .where(User.id == user_id)
                .values(account_status="deletion_requested")
                .returning(User)
            )
            row = (await self._session.execute(stmt)).scalar_one_or_none()
            if row is None:
                raise NotFoundError("User profile not found.", code="profile_not_found")
            return row
        except NotFoundError:
            raise
        except Exception as exc:
            raise translate_db_exception(exc, context="users.mark_deletion_requested") from exc
