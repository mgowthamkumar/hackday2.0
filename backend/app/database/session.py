"""Async session lifecycle, explicit transactions, RLS context & error translation."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.exc import (
    DBAPIError,
    IntegrityError,
    InterfaceError,
    OperationalError,
    SQLAlchemyError,
    TimeoutError as SATimeoutError,
)
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.database.engine import DatabaseManager
from backend.supabase_core.exceptions import (
    AuthorizationError,
    ConflictError,
    DatabaseError,
    OwnershipError,
    ValidationError,
)


def _extract_pg_sqlstate(exc: BaseException) -> str:
    """Extract PostgreSQL SQLSTATE from asyncpg/SQLAlchemy wrapped exceptions."""
    orig = getattr(exc, "orig", None)
    for candidate in (orig, exc):
        if candidate is None:
            continue
        for attr in ("sqlstate", "pgcode"):
            val = getattr(candidate, attr, None)
            if val:
                return str(val)
    return ""


def translate_db_exception(exc: Exception, *, context: str = "database_operation") -> Exception:
    """Map SQLAlchemy/asyncpg errors into safe domain exceptions (no leaked SQL/creds)."""
    if isinstance(exc, (ConflictError, OwnershipError, AuthorizationError, ValidationError, DatabaseError)):
        return exc

    sqlstate = _extract_pg_sqlstate(exc)

    if isinstance(exc, IntegrityError) or sqlstate in {"23505", "23503", "23514", "23502"}:
        if sqlstate == "23505":
            return ConflictError(f"Duplicate record conflict during {context}.", code="conflict")
        if sqlstate == "23503":
            return OwnershipError(
                f"Referenced record missing or owned by another user ({context}).",
                code="ownership_violation",
            )
        if sqlstate in {"23514", "23502"}:
            return ValidationError(
                f"Database constraint violation during {context}.",
                code="constraint_violation",
            )
        return ConflictError(f"Integrity error during {context}.", code="integrity_error")

    if sqlstate == "42501":
        return AuthorizationError(
            f"Operation denied by database security policy ({context}).",
            code="forbidden",
        )

    if sqlstate in {"40P01", "40001"}:
        return ConflictError(
            f"Concurrent transaction conflict during {context}; please retry.",
            code="transaction_conflict",
        )

    if isinstance(exc, (SATimeoutError, TimeoutError)) or sqlstate == "57014":
        return DatabaseError(
            f"Database query timed out during {context}.",
            code="database_timeout",
            status_code=504,
        )

    if isinstance(exc, (OperationalError, InterfaceError)):
        return DatabaseError(
            f"Database connection unavailable during {context}.",
            code="database_unavailable",
            status_code=503,
        )

    if isinstance(exc, (DBAPIError, SQLAlchemyError)):
        return DatabaseError(
            f"Database operation failed during {context}.",
            code="database_error",
            status_code=502,
        )

    return DatabaseError(
        f"Unexpected database error during {context}.",
        code="database_error",
        status_code=502,
    )


@asynccontextmanager
async def managed_session(manager: DatabaseManager) -> AsyncIterator[AsyncSession]:
    """Yield a managed ``AsyncSession`` that rolls back on error and always closes."""
    if manager.session_factory is None:
        raise DatabaseError(
            "PostgreSQL database session factory is not available.",
            code="database_unavailable",
            status_code=503,
        )
    session = manager.session_factory()
    try:
        yield session
    except Exception:
        await session.rollback()
        raise
    finally:
        await session.close()


@asynccontextmanager
async def transaction(session: AsyncSession, *, context: str = "transaction") -> AsyncIterator[AsyncSession]:
    """Run work inside an explicit atomic transaction (savepoint if already active)."""
    try:
        if session.in_transaction():
            async with session.begin_nested():
                yield session
        else:
            async with session.begin():
                yield session
    except Exception as exc:
        raise translate_db_exception(exc, context=context) from exc


async def set_rls_user_context(
    session: AsyncSession,
    *,
    user_id: UUID,
    role: str = "authenticated",
    extra_claims: dict[str, Any] | None = None,
) -> None:
    """Apply transaction-local JWT claims & role for Supabase RLS enforcement.

    Uses ``set_config(..., is_local=true)`` so claims are automatically cleared
    at transaction end and NEVER leak across pooled connections.

    NOTE: Effective only when the connecting PostgreSQL role respects RLS
    (does not hold ``SUPERUSER`` or ``BYPASSRLS``).
    """
    if role not in {"authenticated", "anon"}:
        raise ValidationError("Invalid RLS session role.", code="invalid_role")

    claims: dict[str, Any] = {"sub": str(user_id), "role": role}
    if extra_claims:
        for k, v in extra_claims.items():
            if k not in {"sub", "role", "user_metadata"}:
                claims[k] = v

    await session.execute(
        text("SELECT pg_catalog.set_config('role', :role, true)"),
        {"role": role},
    )
    await session.execute(
        text("SELECT pg_catalog.set_config('request.jwt.claims', :claims, true)"),
        {"claims": json.dumps(claims)},
    )
