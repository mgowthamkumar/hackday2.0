"""SQLAlchemy 2.x DeclarativeBase for LoanShield AI PostgreSQL models."""

from __future__ import annotations

from sqlalchemy import MetaData
from sqlalchemy.orm import DeclarativeBase

NAMING_CONVENTION = {
    "ix": "%(table_name)s_%(column_0_name)s_idx",
    "uq": "%(table_name)s_%(column_0_name)s_uidx",
    "ck": "%(table_name)s_%(constraint_name)s_chk",
    "fk": "%(table_name)s_%(column_0_name)s_fk",
    "pk": "%(table_name)s_pkey",
}


class Base(DeclarativeBase):
    """Shared base class mirroring Supabase's ``public`` schema tables."""

    metadata = MetaData(schema="public", naming_convention=NAMING_CONVENTION)
