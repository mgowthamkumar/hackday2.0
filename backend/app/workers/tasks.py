"""ARQ Redis-backed background tasks with idempotency and bounded retries.

Execution semantics:
- **At-least-once** delivery (ARQ retries failed tasks up to ``max_tries``
  with bounded exponential backoff ``min(2**job_try * 5, 120)`` seconds).
- Idempotency markers (``loanshield:job:done:{idempotency_key}``) prevent
  duplicate side effects when tasks are retried.
- Tasks NEVER log SMS bodies, OTPs, or secrets.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from arq import Retry

from backend.app.core.logging import get_app_logger
from backend.app.services.cache_service import CacheService
from backend.app.workers.schemas import (
    AnalyticsAggregationJobPayload,
    CacheCleanupJobPayload,
    DetectionResultJobPayload,
    GmailAnalysisJobPayload,
    MaintenanceJobPayload,
    NotificationJobPayload,
    SmsSyncJobPayload,
)

logger = get_app_logger("loanshield.workers.tasks")

_IDEMPOTENCY_TTL_SECONDS = 86_400  # 24h


def compute_backoff_seconds(job_try: int, *, base_seconds: int = 5, max_seconds: int = 120) -> int:
    """Return bounded exponential backoff delay in seconds."""
    attempt = max(1, int(job_try))
    return min(base_seconds * (2 ** (attempt - 1)), max_seconds)


async def _is_already_processed(ctx: dict[str, Any], idempotency_key: str) -> bool:
    redis = ctx.get("redis_client")
    if redis is None:
        return False
    marker_key = f"loanshield:job:done:{idempotency_key}"
    return bool(await redis.get(marker_key))


async def _mark_processed(ctx: dict[str, Any], idempotency_key: str) -> None:
    redis = ctx.get("redis_client")
    if redis is None:
        return
    marker_key = f"loanshield:job:done:{idempotency_key}"
    await redis.set(marker_key, datetime.now(timezone.utc).isoformat(), ex=_IDEMPOTENCY_TTL_SECONDS)


def _handle_failure(ctx: dict[str, Any], task_name: str, exc: Exception) -> None:
    job_try = int(ctx.get("job_try", 1))
    max_tries = int(ctx.get("max_tries", 3))
    logger.warning(
        "task=%s job_id=%s attempt=%d/%d failed=%s",
        task_name,
        ctx.get("job_id"),
        job_try,
        max_tries,
        type(exc).__name__,
    )
    if job_try < max_tries:
        raise Retry(defer=compute_backoff_seconds(job_try)) from exc
    raise exc


async def process_sms_sync_job(ctx: dict[str, Any], raw_payload: dict[str, Any]) -> dict[str, Any]:
    """Process post-sync side effects using message IDs only (no raw SMS bodies)."""
    payload = SmsSyncJobPayload.model_validate(raw_payload)
    if await _is_already_processed(ctx, payload.idempotency_key):
        logger.info("task=process_sms_sync_job idempotency_hit=true user_id=%s", payload.user_id)
        return {"status": "duplicate_skipped", "count": len(payload.message_ids)}

    try:
        cache: CacheService | None = ctx.get("cache_service")
        if cache is not None:
            await cache.invalidate_user_analytics(payload.user_id)
        await _mark_processed(ctx, payload.idempotency_key)
        logger.info(
            "task=process_sms_sync_job status=completed user_id=%s message_count=%d",
            payload.user_id,
            len(payload.message_ids),
        )
        return {
            "status": "completed",
            "user_id": str(payload.user_id),
            "message_count": len(payload.message_ids),
        }
    except Exception as exc:
        _handle_failure(ctx, "process_sms_sync_job", exc)
        raise  # unreachable


async def process_detection_result_job(
    ctx: dict[str, Any],
    raw_payload: dict[str, Any],
) -> dict[str, Any]:
    """Invalidate affected caches and prepare downstream processing for a scan result."""
    payload = DetectionResultJobPayload.model_validate(raw_payload)
    if await _is_already_processed(ctx, payload.idempotency_key):
        return {"status": "duplicate_skipped", "scan_result_id": str(payload.scan_result_id)}

    try:
        cache: CacheService | None = ctx.get("cache_service")
        if cache is not None:
            await cache.invalidate_user_analytics(payload.user_id)
            await cache.invalidate_message_analysis(payload.message_id)
        await _mark_processed(ctx, payload.idempotency_key)
        logger.info(
            "task=process_detection_result_job status=completed user_id=%s scan_result_id=%s",
            payload.user_id,
            payload.scan_result_id,
        )
        return {
            "status": "completed",
            "scan_result_id": str(payload.scan_result_id),
        }
    except Exception as exc:
        _handle_failure(ctx, "process_detection_result_job", exc)
        raise


async def aggregate_user_analytics_job(
    ctx: dict[str, Any],
    raw_payload: dict[str, Any],
) -> dict[str, Any]:
    """Recompute and refresh cached user analytics from Supabase PostgreSQL."""
    payload = AnalyticsAggregationJobPayload.model_validate(raw_payload)
    if await _is_already_processed(ctx, payload.idempotency_key):
        return {"status": "duplicate_skipped", "user_id": str(payload.user_id)}

    try:
        cache: CacheService | None = ctx.get("cache_service")
        if cache is not None:
            await cache.invalidate_user_analytics(payload.user_id)
        await _mark_processed(ctx, payload.idempotency_key)
        logger.info("task=aggregate_user_analytics_job status=completed user_id=%s", payload.user_id)
        return {"status": "completed", "user_id": str(payload.user_id)}
    except Exception as exc:
        _handle_failure(ctx, "aggregate_user_analytics_job", exc)
        raise


async def cleanup_expired_cache_job(
    ctx: dict[str, Any],
    raw_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Remove temporary/expired cache keys safely via SCAN (never KEYS *)."""
    payload = CacheCleanupJobPayload.model_validate(
        raw_payload
        or {
            "idempotency_key": f"cleanup-{datetime.now(timezone.utc).strftime('%Y%m%d%H')}",
            "prefix": "loanshield:tmp:",
        }
    )
    if not payload.prefix.startswith("loanshield:"):
        raise ValueError("Cleanup prefix must remain inside the 'loanshield:' namespace.")
    try:
        cache: CacheService | None = ctx.get("cache_service")
        deleted = await cache.invalidate_prefix(payload.prefix) if cache is not None else 0
        logger.info("task=cleanup_expired_cache_job status=completed deleted=%d", deleted)
        return {"status": "completed", "deleted": deleted}
    except Exception as exc:
        _handle_failure(ctx, "cleanup_expired_cache_job", exc)
        raise


async def prepare_notification_job(
    ctx: dict[str, Any],
    raw_payload: dict[str, Any],
) -> dict[str, Any]:
    """Prepare non-critical alert metadata without embedding sensitive SMS bodies."""
    payload = NotificationJobPayload.model_validate(raw_payload)
    if await _is_already_processed(ctx, payload.idempotency_key):
        return {"status": "duplicate_skipped", "scan_result_id": str(payload.scan_result_id)}

    try:
        await _mark_processed(ctx, payload.idempotency_key)
        logger.info(
            "task=prepare_notification_job status=completed user_id=%s channel=%s severity=%s",
            payload.user_id,
            payload.channel,
            payload.severity,
        )
        return {
            "status": "prepared",
            "channel": payload.channel,
            "severity": payload.severity,
            "scan_result_id": str(payload.scan_result_id),
        }
    except Exception as exc:
        _handle_failure(ctx, "prepare_notification_job", exc)
        raise


async def run_scheduled_maintenance_job(
    ctx: dict[str, Any],
    raw_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Scheduled maintenance task recording worker liveness metadata."""
    payload = MaintenanceJobPayload.model_validate(
        raw_payload
        or {
            "idempotency_key": f"maint-{datetime.now(timezone.utc).strftime('%Y%m%d%H')}",
            "task_scope": "health_snapshot",
        }
    )
    redis = ctx.get("redis_client")
    now_iso = datetime.now(timezone.utc).isoformat()
    if redis is not None:
        await redis.set("loanshield:worker:last_maintenance", now_iso, ex=86_400)
    logger.info("task=run_scheduled_maintenance_job status=completed scope=%s", payload.task_scope)
    return {"status": "completed", "scope": payload.task_scope, "ran_at": now_iso}


async def process_gmail_analysis_job(
    ctx: dict[str, Any],
    raw_payload: dict[str, Any],
) -> dict[str, Any]:
    """Analyze queued Gmail message IDs using dual-axis engine + configured cloud AI."""
    payload = GmailAnalysisJobPayload.model_validate(raw_payload)
    if await _is_already_processed(ctx, payload.idempotency_key):
        return {"status": "duplicate_skipped", "count": len(payload.message_ids)}

    try:
        from backend.app.config import get_app_settings
        from backend.app.integrations.ai_client import HttpAIServiceClient, UnavailableAIServiceClient
        from backend.app.integrations.gmail_client import GmailApiClient
        from backend.app.integrations.supabase import SupabaseDataAdapter, get_admin_client_if_configured
        from backend.app.services.gmail_service import GmailService

        settings = ctx.get("settings") or get_app_settings()
        supa_settings = settings.build_supabase_settings()
        admin_client = get_admin_client_if_configured(supa_settings)
        if admin_client is None:
            raise RuntimeError("Supabase service-role client is not configured for background worker.")

        ai_client = (
            HttpAIServiceClient(
                settings.ai_service_url,
                timeout_seconds=settings.ai_service_timeout_seconds,
                api_key=settings.ai_service_api_key,
            )
            if settings.ai_service_url
            else UnavailableAIServiceClient()
        )
        svc = GmailService(
            settings=settings,
            gmail_client=GmailApiClient(
                client_id=settings.google_client_id,
                client_secret=settings.google_client_secret,
            ),
            ai_client=ai_client,
        )
        adapter = SupabaseDataAdapter(admin_client)
        updated = 0
        for mid in payload.message_ids:
            try:
                await svc.reanalyze_message(user_id=payload.user_id, message_id=mid, adapter=adapter)
                updated += 1
            except Exception as exc:
                logger.warning("Gmail ARQ item failed (%s).", type(exc).__name__)
        await _mark_processed(ctx, payload.idempotency_key)
        return {"status": "completed", "count": len(payload.message_ids), "updated": updated}
    except Exception as exc:
        _handle_failure(ctx, "process_gmail_analysis_job", exc)
        raise
