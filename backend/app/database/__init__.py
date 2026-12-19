"""LoanShield AI — PostgreSQL Integration Layer (Member 1 | Implementation 04/06)."""

from backend.app.database.base import Base
from backend.app.database.engine import (
    DatabaseManager,
    build_ssl_connect_arg,
    normalize_asyncpg_url,
    sanitize_database_url_for_log,
)
from backend.app.database.session import (
    managed_session,
    set_rls_user_context,
    transaction,
    translate_db_exception,
)

__all__ = [
    "Base",
    "DatabaseManager",
    "build_ssl_connect_arg",
    "managed_session",
    "normalize_asyncpg_url",
    "sanitize_database_url_for_log",
    "set_rls_user_context",
    "transaction",
    "translate_db_exception",
]
