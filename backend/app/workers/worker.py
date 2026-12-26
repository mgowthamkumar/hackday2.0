"""Standalone ARQ background worker entry point.

Start command (from repository root):
    python -m arq backend.app.workers.worker.WorkerSettings
"""

from __future__ import annotations

from typing import Any

from arq import cron

from backend.app.config import get_app_settings
from backend.app.core.logging import configure_logging, get_app_logger
from backend.app.integrations.redis_manager import RedisConnectionManager
from backend.app.services.cache_service import CacheService
from backend.app.workers.queue import build_arq_redis_settings
from backend.app.workers.tasks import (
    aggregate_user_analytics_job,
    cleanup_expired_cache_job,
    prepare_notification_job,
    process_detection_result_job,
    process_gmail_analysis_job,
    process_sms_sync_job,
    run_scheduled_maintenance_job,
)

logger = get_app_logger("loanshield.workers")


async def on_startup(ctx: dict[str, Any]) -> None:
    """Initialize shared Redis connection and cache service for the worker process."""
    settings = get_app_settings()
    configure_logging(level=settings.log_level, extra_secrets=settings.secret_values())
    manager = RedisConnectionManager(settings)
    await manager.initialize()
    ctx["settings"] = settings
    ctx["redis_manager"] = manager
    ctx["redis_client"] = manager.get_client()
    ctx["cache_service"] = CacheService(manager, settings)
    ctx["max_tries"] = settings.redis_job_max_tries
    logger.info("LoanShield ARQ worker started (max_jobs=%d).", settings.redis_worker_max_jobs)


async def on_shutdown(ctx: dict[str, Any]) -> None:
    """Close Redis connections cleanly on graceful worker shutdown."""
    manager: RedisConnectionManager | None = ctx.get("redis_manager")
    if manager is not None:
        await manager.close()
    logger.info("LoanShield ARQ worker shut down cleanly.")


def _load_worker_settings():
    settings = get_app_settings()
    return settings


_cfg = _load_worker_settings()


class WorkerSettings:
    """ARQ WorkerSettings class referenced by ``python -m arq ...``."""

    functions = [
        process_sms_sync_job,
        process_detection_result_job,
        process_gmail_analysis_job,
        aggregate_user_analytics_job,
        cleanup_expired_cache_job,
        prepare_notification_job,
        run_scheduled_maintenance_job,
    ]
    cron_jobs = [
        cron(cleanup_expired_cache_job, hour={3}, minute={0}),
        cron(run_scheduled_maintenance_job, minute={0}),
    ]
    redis_settings = build_arq_redis_settings(_cfg)
    on_startup = on_startup
    on_shutdown = on_shutdown
    job_timeout = _cfg.redis_job_timeout_seconds
    max_tries = _cfg.redis_job_max_tries
    max_jobs = _cfg.redis_worker_max_jobs
    keep_result = 300
