"""Centralized asynchronous Redis connection manager (redis-py asyncio).

- Reuses a single ``ConnectionPool`` across the FastAPI lifespan.
- Supports authenticated and TLS (``rediss://``) Redis URLs.
- Never logs passwords or credentials from ``REDIS_URL``.
- Handles ``REDIS_ENABLED=false`` explicitly and reports honest health status.
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional
from urllib.parse import urlparse

import redis.asyncio as aioredis
from redis.exceptions import RedisError

from backend.app.config import AppSettings
from backend.app.core.logging import get_app_logger

logger = get_app_logger("loanshield.redis")


def sanitize_redis_url_for_log(redis_url: str) -> str:
    """Strip credentials from a Redis URL before logging."""
    try:
        parsed = urlparse(redis_url)
        host = parsed.hostname or "unknown"
        port = f":{parsed.port}" if parsed.port else ""
        path = parsed.path or ""
        return f"{parsed.scheme}://{host}{port}{path}"
    except Exception:
        return "redis://[invalid-url]"


class RedisConnectionManager:
    """Lifecycle-managed asynchronous Redis client and connection pool."""

    def __init__(self, settings: AppSettings) -> None:
        self._settings = settings
        self._pool: Optional[aioredis.ConnectionPool] = None
        self._client: Optional[aioredis.Redis] = None
        self._initialized: bool = False

    @property
    def enabled(self) -> bool:
        return bool(self._settings.redis_enabled)

    @property
    def initialized(self) -> bool:
        return self._initialized

    def get_client(self) -> Optional[aioredis.Redis]:
        """Return the shared async Redis client, or ``None`` if disabled/uninitialized."""
        if not self.enabled or not self._initialized:
            return None
        return self._client

    async def initialize(self) -> bool:
        """Create the shared connection pool and probe connectivity.

        Returns ``True`` if Redis responded to ``PING``, ``False`` otherwise.
        Does not crash application startup when Redis is temporarily unavailable
        so non-critical caching can degrade safely.
        """
        if not self.enabled:
            logger.info("Redis is explicitly disabled (REDIS_ENABLED=false).")
            return False

        if self._initialized and self._client is not None:
            return await self._ping()

        safe_url = sanitize_redis_url_for_log(self._settings.redis_url)
        try:
            self._pool = aioredis.ConnectionPool.from_url(
                self._settings.redis_url,
                max_connections=self._settings.redis_max_connections,
                socket_timeout=self._settings.redis_socket_timeout,
                socket_connect_timeout=self._settings.redis_connect_timeout,
                decode_responses=True,
                health_check_interval=30,
            )
            self._client = aioredis.Redis(connection_pool=self._pool)
            self._initialized = True
        except Exception as exc:
            logger.error("Failed to create Redis connection pool for %s: %s", safe_url, type(exc).__name__)
            self._pool = None
            self._client = None
            self._initialized = False
            return False

        healthy = await self._ping()
        if healthy:
            logger.info(
                "Redis connected (%s, max_connections=%d).",
                safe_url,
                self._settings.redis_max_connections,
            )
        else:
            logger.warning("Redis pool initialized for %s, but initial PING failed.", safe_url)
        return healthy

    async def _ping(self) -> bool:
        if self._client is None:
            return False
        try:
            pong = await asyncio.wait_for(
                self._client.ping(),
                timeout=max(1.0, float(self._settings.redis_socket_timeout)),
            )
            return bool(pong)
        except (RedisError, OSError, TimeoutError, asyncio.TimeoutError) as exc:
            logger.warning("Redis PING failed: %s", type(exc).__name__)
            return False

    async def health_check(self) -> dict[str, Any]:
        """Return honest Redis readiness status."""
        if not self.enabled:
            return {
                "status": "disabled",
                "enabled": False,
                "detail": "REDIS_ENABLED=false",
            }
        if not self._initialized or self._client is None:
            return {
                "status": "unavailable",
                "enabled": True,
                "detail": "Redis connection manager is not initialized.",
            }
        ok = await self._ping()
        return {
            "status": "healthy" if ok else "unavailable",
            "enabled": True,
            "target": sanitize_redis_url_for_log(self._settings.redis_url),
        }

    async def close(self) -> None:
        """Close the Redis client and disconnect the shared pool cleanly."""
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception as exc:
                logger.warning("Error closing Redis client: %s", type(exc).__name__)
            self._client = None
        if self._pool is not None:
            try:
                await self._pool.disconnect()
            except Exception as exc:
                logger.warning("Error disconnecting Redis pool: %s", type(exc).__name__)
            self._pool = None
        self._initialized = False
        logger.info("Redis connection manager shut down cleanly.")
