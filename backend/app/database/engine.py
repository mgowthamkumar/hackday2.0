"""Centralized asynchronous SQLAlchemy 2.x / asyncpg database connection manager.

Supabase PostgreSQL remains the sole primary database. This manager:
- Builds one pooled ``AsyncEngine`` reused across the FastAPI lifespan.
- Supports Supabase pooler mode (``statement_cache_size=0``).
- Configures SSL cleanly via ``ssl.SSLContext`` (never passes unsupported
  ``sslmode=`` query params to ``asyncpg``).
- Never logs database URLs containing passwords.
- Reports honest readiness via real ``SELECT 1`` probe.
"""

from __future__ import annotations

import asyncio
import ssl
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from backend.app.config import AppSettings
from backend.app.core.logging import get_app_logger
from backend.supabase_core.exceptions import ConfigurationError

logger = get_app_logger("loanshield.database")


def sanitize_database_url_for_log(database_url: str) -> str:
    """Strip username/password from a PostgreSQL connection URL before logging."""
    try:
        parsed = urlparse(database_url)
        host = parsed.hostname or "unknown"
        port = f":{parsed.port}" if parsed.port else ""
        path = parsed.path or ""
        return f"{parsed.scheme}://{host}{port}{path}"
    except Exception:
        return "postgresql://[invalid-url]"


def normalize_asyncpg_url(database_url: str) -> tuple[str, Optional[str]]:
    """Convert a PostgreSQL URL to ``postgresql+asyncpg://`` and extract ``sslmode``.

    ``asyncpg`` rejects libpq's ``sslmode`` query parameter, so we strip it and
    configure TLS explicitly through ``connect_args['ssl']``.
    """
    cleaned = (database_url or "").strip()
    if not cleaned:
        raise ConfigurationError("DATABASE_URL cannot be empty.", code="missing_configuration")

    parsed = urlparse(cleaned)
    if parsed.scheme not in {"postgres", "postgresql", "postgresql+asyncpg", "postgresql+psycopg"}:
        raise ConfigurationError(
            "DATABASE_URL must use a postgres:// or postgresql:// scheme.",
            code="invalid_configuration",
        )
    if not parsed.hostname:
        raise ConfigurationError(
            "DATABASE_URL must include a database hostname.",
            code="invalid_configuration",
        )

    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    url_ssl_mode: Optional[str] = None
    filtered_pairs: list[tuple[str, str]] = []
    for key, val in query_pairs:
        if key.lower() == "sslmode":
            url_ssl_mode = val.strip().lower()
        else:
            filtered_pairs.append((key, val))

    normalized = parsed._replace(
        scheme="postgresql+asyncpg",
        query=urlencode(filtered_pairs),
    )
    return urlunparse(normalized), url_ssl_mode


def build_ssl_connect_arg(ssl_mode: str) -> bool | ssl.SSLContext:
    """Map libpq-style ``DB_SSL_MODE`` values to asyncpg ``ssl`` connect_arg."""
    mode = (ssl_mode or "require").strip().lower()
    if mode == "disable":
        return False
    if mode in {"allow", "prefer"}:
        return False
    if mode == "require":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if mode == "verify-ca":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx
    if mode == "verify-full":
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx
    raise ConfigurationError(f"Unsupported DB_SSL_MODE: {ssl_mode}", code="invalid_configuration")


class DatabaseManager:
    """Lifecycle-managed pooled async SQLAlchemy engine and session factory."""

    def __init__(self, settings: AppSettings) -> None:
        self._settings = settings
        self._engine: Optional[AsyncEngine] = None
        self._session_factory: Optional[async_sessionmaker[AsyncSession]] = None
        self._initialized: bool = False

    @property
    def configured(self) -> bool:
        return bool(self._settings.database_url and self._settings.database_url.strip())

    @property
    def initialized(self) -> bool:
        return self._initialized

    @property
    def engine(self) -> Optional[AsyncEngine]:
        return self._engine

    @property
    def session_factory(self) -> Optional[async_sessionmaker[AsyncSession]]:
        return self._session_factory

    def _build_engine_kwargs(self, ssl_mode: str) -> dict[str, Any]:
        return {
            "pool_size": self._settings.db_pool_size,
            "max_overflow": self._settings.db_max_overflow,
            "pool_timeout": self._settings.db_pool_timeout,
            "pool_recycle": self._settings.db_pool_recycle,
            "pool_pre_ping": True,
            "echo": self._settings.db_echo,
            "connect_args": {
                "timeout": self._settings.db_connect_timeout,
                "ssl": build_ssl_connect_arg(ssl_mode),
                "statement_cache_size": self._settings.db_statement_cache_size,
            },
        }

    async def initialize(self, *, probe: bool = True) -> bool:
        """Create the shared pooled ``AsyncEngine`` and optionally probe with ``SELECT 1``."""
        if not self.configured:
            logger.info("Direct PostgreSQL DATABASE_URL is not configured; using Supabase REST API.")
            return False

        if self._initialized and self._engine is not None:
            return await self._ping() if probe else True

        raw_url = self._settings.database_url or ""
        async_url, url_ssl_mode = normalize_asyncpg_url(raw_url)
        effective_ssl = url_ssl_mode or self._settings.db_ssl_mode
        safe_url = sanitize_database_url_for_log(raw_url)

        try:
            self._engine = create_async_engine(
                async_url,
                **self._build_engine_kwargs(effective_ssl),
            )
            self._session_factory = async_sessionmaker(
                bind=self._engine,
                class_=AsyncSession,
                expire_on_commit=False,
                autoflush=False,
            )
            self._initialized = True
        except Exception as exc:
            logger.error("Failed to initialize PostgreSQL engine for %s: %s", safe_url, type(exc).__name__)
            self._engine = None
            self._session_factory = None
            self._initialized = False
            return False

        if not probe:
            return True

        healthy = await self._ping()
        if healthy:
            logger.info(
                "PostgreSQL pool connected (%s, pool_size=%d, max_overflow=%d).",
                safe_url,
                self._settings.db_pool_size,
                self._settings.db_max_overflow,
            )
        else:
            logger.warning("PostgreSQL engine initialized for %s, but initial SELECT 1 failed.", safe_url)
        return healthy

    async def _ping(self) -> bool:
        if self._engine is None:
            return False
        try:
            async with asyncio.timeout(max(1.0, float(self._settings.db_connect_timeout))):
                async with self._engine.connect() as conn:
                    result = await conn.execute(text("SELECT 1"))
                    return result.scalar() == 1
        except Exception as exc:
            logger.warning("PostgreSQL health probe failed: %s", type(exc).__name__)
            return False

    async def health_check(self) -> dict[str, Any]:
        """Return honest PostgreSQL pool readiness status."""
        if not self.configured:
            return {
                "status": "unconfigured",
                "configured": False,
                "detail": "DATABASE_URL is not configured.",
            }
        if not self._initialized or self._engine is None:
            return {
                "status": "unavailable",
                "configured": True,
                "detail": "PostgreSQL engine is not initialized.",
            }
        ok = await self._ping()
        return {
            "status": "healthy" if ok else "unavailable",
            "configured": True,
            "target": sanitize_database_url_for_log(self._settings.database_url or ""),
        }

    async def close(self) -> None:
        """Dispose the pooled SQLAlchemy engine cleanly on shutdown."""
        if self._engine is not None:
            try:
                await self._engine.dispose()
            except Exception as exc:
                logger.warning("Error disposing PostgreSQL engine: %s", type(exc).__name__)
            self._engine = None
        self._session_factory = None
        self._initialized = False
        logger.info("PostgreSQL connection manager shut down cleanly.")
