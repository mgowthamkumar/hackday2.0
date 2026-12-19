"""Async SQLAlchemy repository for ``public.devices``."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional
from uuid import UUID

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.database.models.device import Device
from backend.app.database.repositories.base import clamp_limit, clamp_offset
from backend.app.database.session import translate_db_exception
from backend.supabase_core.exceptions import NotFoundError


class DeviceRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        user_id: UUID,
        device_name: str,
        platform: str,
        device_identifier_hash: str,
        app_version: Optional[str] = None,
    ) -> Device:
        device = Device(
            user_id=user_id,
            device_name=device_name,
            platform=platform,
            device_identifier_hash=device_identifier_hash,
            app_version=app_version,
            is_active=True,
            last_seen_at=datetime.now(timezone.utc),
        )
        try:
            self._session.add(device)
            await self._session.flush()
            return device
        except Exception as exc:
            raise translate_db_exception(exc, context="devices.create") from exc

    async def get_by_id(self, *, user_id: UUID, device_id: UUID) -> Optional[Device]:
        try:
            stmt = select(Device).where(Device.id == device_id, Device.user_id == user_id)
            return (await self._session.execute(stmt)).scalar_one_or_none()
        except Exception as exc:
            raise translate_db_exception(exc, context="devices.get_by_id") from exc

    async def list_by_user(
        self,
        *,
        user_id: UUID,
        active_only: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Device]:
        try:
            stmt = select(Device).where(Device.user_id == user_id)
            if active_only:
                stmt = stmt.where(Device.is_active.is_(True))
            stmt = (
                stmt.order_by(Device.created_at.desc(), Device.id.desc())
                .limit(clamp_limit(limit))
                .offset(clamp_offset(offset))
            )
            return list((await self._session.execute(stmt)).scalars().all())
        except Exception as exc:
            raise translate_db_exception(exc, context="devices.list_by_user") from exc

    async def count_by_user(self, *, user_id: UUID, active_only: bool = False) -> int:
        try:
            stmt = select(func.count(Device.id)).where(Device.user_id == user_id)
            if active_only:
                stmt = stmt.where(Device.is_active.is_(True))
            return int((await self._session.execute(stmt)).scalar_one())
        except Exception as exc:
            raise translate_db_exception(exc, context="devices.count_by_user") from exc

    async def deactivate(self, *, user_id: UUID, device_id: UUID) -> Device:
        try:
            stmt = (
                update(Device)
                .where(Device.id == device_id, Device.user_id == user_id)
                .values(is_active=False)
                .returning(Device)
            )
            row = (await self._session.execute(stmt)).scalar_one_or_none()
            if row is None:
                raise NotFoundError("Device not found for this user.", code="device_not_found")
            return row
        except NotFoundError:
            raise
        except Exception as exc:
            raise translate_db_exception(exc, context="devices.deactivate") from exc

    async def delete(self, *, user_id: UUID, device_id: UUID) -> bool:
        try:
            stmt = (
                delete(Device)
                .where(Device.id == device_id, Device.user_id == user_id)
                .returning(Device.id)
            )
            deleted = (await self._session.execute(stmt)).scalar_one_or_none()
            if deleted is None:
                raise NotFoundError("Device not found for this user.", code="device_not_found")
            return True
        except NotFoundError:
            raise
        except Exception as exc:
            raise translate_db_exception(exc, context="devices.delete") from exc
