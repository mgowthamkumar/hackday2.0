"""PostgreSQL + pgvector pooled connection and transaction manager."""

from __future__ import annotations

import logging
import os
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator, Optional

logger = logging.getLogger("loanshield.vector_db")


class VectorDatabaseError(RuntimeError):
    """Base error raised by the PostgreSQL pgvector layer."""


class VectorDatabaseUnavailableError(VectorDatabaseError):
    """Raised when PostgreSQL is unconfigured, unreachable, or times out."""


def _parse_int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        val = int(raw.strip())
        return val if val > 0 else default
    except ValueError:
        return default


def _normalize_pg_dsn(raw: Optional[str]) -> Optional[str]:
    if not raw or not raw.strip():
        return None
    dsn = raw.strip()
    if dsn.startswith("postgres://"):
        dsn = "postgresql://" + dsn[len("postgres://") :]
    return dsn


@dataclass(frozen=True)
class VectorDBConfig:
    """Configuration for PostgreSQL + pgvector connections (never stores hardcoded credentials)."""

    dsn: Optional[str] = None
    min_connections: int = 1
    max_connections: int = 10
    connect_timeout_sec: int = 5
    statement_timeout_ms: int = 5000

    @classmethod
    def from_env(cls) -> "VectorDBConfig":
        raw_dsn = (
            os.getenv("LOANSHIELD_PG_DSN")
            or os.getenv("SUPABASE_DB_URL")
            or os.getenv("DATABASE_URL")
        )
        return cls(
            dsn=_normalize_pg_dsn(raw_dsn),
            min_connections=_parse_int_env("LOANSHIELD_PG_MIN_CONN", 1),
            max_connections=_parse_int_env("LOANSHIELD_PG_MAX_CONN", 10),
            connect_timeout_sec=_parse_int_env("LOANSHIELD_PG_CONNECT_TIMEOUT", 5),
            statement_timeout_ms=_parse_int_env("LOANSHIELD_PG_STATEMENT_TIMEOUT_MS", 5000),
        )


class VectorDatabaseManager:
    """Thread-safe PostgreSQL ThreadedConnectionPool wrapper with safe transaction scoping."""

    def __init__(self, config: Optional[VectorDBConfig] = None) -> None:
        self.config = config or VectorDBConfig.from_env()
        self._lock = threading.Lock()
        self._pool: Any = None

    @property
    def is_configured(self) -> bool:
        return bool(self.config.dsn)

    def _get_pool(self) -> Any:
        if self._pool is not None:
            return self._pool

        if not self.config.dsn:
            raise VectorDatabaseUnavailableError(
                "PostgreSQL connection string is not configured."
            )

        with self._lock:
            if self._pool is not None:
                return self._pool
            try:
                from psycopg2.pool import ThreadedConnectionPool
            except ImportError as exc:
                raise VectorDatabaseUnavailableError(
                    "PostgreSQL driver 'psycopg2' is not installed."
                ) from exc

            try:
                self._pool = ThreadedConnectionPool(
                    minconn=self.config.min_connections,
                    maxconn=max(self.config.min_connections, self.config.max_connections),
                    dsn=self.config.dsn,
                    connect_timeout=self.config.connect_timeout_sec,
                )
                return self._pool
            except Exception as exc:
                logger.warning("Failed to initialize PostgreSQL connection pool.")
                raise VectorDatabaseUnavailableError(
                    "PostgreSQL vector database is unavailable."
                ) from exc

    @contextmanager
    def transaction(self, *, user_id: Optional[str] = None) -> Iterator[Any]:
        """Yield a cursor inside an isolated transaction with timeout and RLS user scoping."""
        pool = self._get_pool()
        conn = None
        try:
            conn = pool.getconn()
        except Exception as exc:
            logger.warning("Could not acquire connection from PostgreSQL pool.")
            raise VectorDatabaseUnavailableError(
                "Could not obtain a database connection from pool."
            ) from exc

        try:
            with conn.cursor() as cur:
                if self.config.statement_timeout_ms > 0:
                    cur.execute(
                        "SELECT set_config('statement_timeout', %s, true);",
                        (str(self.config.statement_timeout_ms),),
                    )
                if user_id is not None:
                    cur.execute(
                        "SELECT set_config('app.current_user_id', %s, true);",
                        (user_id,),
                    )
                yield cur
            conn.commit()
        except VectorDatabaseUnavailableError:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            try:
                import psycopg2

                if isinstance(exc, psycopg2.OperationalError):
                    raise VectorDatabaseUnavailableError(
                        "PostgreSQL connection failed during query execution."
                    ) from exc
            except ImportError:
                pass
            raise VectorDatabaseError("Vector database operation failed.") from exc
        finally:
            try:
                pool.putconn(conn)
            except Exception:
                pass

    def close(self) -> None:
        with self._lock:
            if self._pool is not None:
                try:
                    self._pool.closeall()
                except Exception:
                    pass
                self._pool = None


_db_lock = threading.Lock()
_singleton_db: Optional[VectorDatabaseManager] = None


def get_vector_db_manager(
    config: Optional[VectorDBConfig] = None,
) -> VectorDatabaseManager:
    global _singleton_db
    if _singleton_db is not None and config is None:
        return _singleton_db
    with _db_lock:
        if config is not None:
            _singleton_db = VectorDatabaseManager(config=config)
        elif _singleton_db is None:
            _singleton_db = VectorDatabaseManager()
        return _singleton_db


def reset_vector_db_manager() -> None:
    global _singleton_db
    with _db_lock:
        if _singleton_db is not None:
            _singleton_db.close()
        _singleton_db = None
