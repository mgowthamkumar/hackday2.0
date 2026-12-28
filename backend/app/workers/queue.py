"""ARQ Redis job queue enqueue service.

Strict honesty guarantee:
- If Redis or ``REDIS_JOB_QUEUE_ENABLED`` is disabled/unavailable, raises
  ``JobQueueUnavailableError`` (HTTP 503) instead of silently dropping jobs.
- Always returns ``status="queued"`` (never claims a queued job has completed).
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional
from urllib.parse import urlparse

from arq import create_pool
from arq.connections import ArqRedis, RedisSettings
from pydantic import BaseModel

from backend.app.config import AppSettings
from backend.app.core.exceptions import ApiError
from backend.app.core.logging import get_app_logger
from backend.app.integrations.redis_manager import sanitize_redis_url_for_log

logger = get_app_logger("loanshield.redis.queue")


class JobQueueUnavailableError(ApiError):
    """Raised when a durable background job cannot be enqueued into Redis."""

    def __init__(self, message: str = "Background job queue is unavailable.") -> None:
        super().__init__(
            message,
            code="job_queue_unavailable",
            status_code=503,
        )


def build_arq_redis_settings(settings: AppSettings) -> RedisSettings:
    """Convert ``AppSettings.redis_url`` into ARQ ``RedisSettings`` (supports TLS & auth)."""
    parsed = urlparse(settings.redis_url)
    db = 0
    if parsed.path and parsed.path.lstrip("/").isdigit():
        db = int(parsed.path.lstrip("/"))
    return RedisSettings(
        host=parsed.hostname or "localhost",
        port=parsed.port or 6379,
        database=db,
        username=parsed.username,
        password=parsed.password,
        ssl=(parsed.scheme == "rediss"),
        conn_timeout=int(max(1, settings.redis_connect_timeout)),
        conn_retries=1,
    )


class JobQueueService:
    """Manages an ARQ Redis pool and enqueues validated background tasks."""

    def __init__(self, settings: AppSettings) -> None:
        self._settings = settings
        self._pool: Optional[ArqRedis] = None

    @property
    def enabled(self) -> bool:
        return bool(self._settings.redis_enabled and self._settings.redis_job_queue_enabled)

    async def initialize(self) -> bool:
        if not self.enabled:
            logger.info("Redis job queue is explicitly disabled.")
            return False
        safe_url = sanitize_redis_url_for_log(self._settings.redis_url)
        try:
            self._pool = await asyncio.wait_for(
                create_pool(build_arq_redis_settings(self._settings)),
                timeout=max(2.0, float(self._settings.redis_connect_timeout)),
            )
            logger.info("ARQ job queue connected (%s).", safe_url)
            return True
        except Exception as exc:
            logger.warning("ARQ job queue initialization failed (%s): %s", safe_url, type(exc).__name__)
            self._pool = None
            return False

    async def enqueue(
        self,
        task_name: str,
        payload: BaseModel,
        *,
        job_id: Optional[str] = None,
        defer_by: Optional[float] = None,
    ) -> dict[str, Any]:
        """Durably enqueue a validated job payload into Redis via ARQ."""
        if not self.enabled:
            raise JobQueueUnavailableError("Background job queue is disabled by configuration.")
        if self._pool is None:
            raise JobQueueUnavailableError("Background job queue is currently unreachable.")

        data = payload.model_dump(mode="json")
        try:
            job = await self._pool.enqueue_job(
                task_name,
                data,
                _job_id=job_id,
                _defer_by=defer_by,
            )
        except Exception as exc:
            logger.error("Failed to enqueue task=%s: %s", task_name, type(exc).__name__)
            raise JobQueueUnavailableError("Failed to enqueue background job.") from exc

        if job is None:
            # ARQ returns None when a job with the exact same _job_id is already queued.
            return {
                "status": "duplicate_queued",
                "task": task_name,
                "job_id": job_id,
            }

        logger.info("Enqueued task=%s job_id=%s", task_name, job.job_id)
        return {
            "status": "queued",
            "task": task_name,
            "job_id": job.job_id,
        }

    async def health_check(self) -> dict[str, Any]:
        if not self._settings.redis_enabled:
            return {"status": "disabled", "enabled": False, "detail": "REDIS_ENABLED=false"}
        if not self._settings.redis_job_queue_enabled:
            return {"status": "disabled", "enabled": False, "detail": "REDIS_JOB_QUEUE_ENABLED=false"}
        if self._pool is None:
            return {"status": "unavailable", "enabled": True, "detail": "ARQ pool not connected."}
        try:
            pong = await asyncio.wait_for(
                self._pool.ping(),
                timeout=max(1.0, float(self._settings.redis_socket_timeout)),
            )
            return {"status": "healthy" if pong else "unavailable", "enabled": True}
        except Exception as exc:
            return {"status": "unavailable", "enabled": True, "detail": type(exc).__name__}

    async def close(self) -> None:
        if self._pool is not None:
            try:
                await self._pool.aclose()
            except Exception as exc:
                logger.warning("Error closing ARQ pool: %s", type(exc).__name__)
            self._pool = None
