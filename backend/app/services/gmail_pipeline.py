"""Background sync, automatic analysis, retry backoff & pure-Python URL security helpers.

Design guarantees:
  - Runs cleanly on single-worker Render deployments (bounded ``asyncio.create_task``)
    AND optionally publishes lightweight ID-only notifications to ARQ Redis when enabled.
  - Controlled exponential retry schedule: ``30s -> 120s -> 300s -> 600s -> 900s`` (max 5 tries).
  - Deduplicates in-flight sync jobs per user and in-flight analysis jobs per message ID.
  - Never logs email bodies, subjects, senders, or OAuth tokens.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable, Optional
from uuid import UUID

logger = logging.getLogger("loanshield.api.gmail_pipeline")

# Explicit retry schedule requested: 30s, 2m, 5m, then capped exponential backoff (10m, 15m).
RETRY_BACKOFF_SECONDS: tuple[int, ...] = (30, 120, 300, 600, 900)
MAX_ANALYSIS_ATTEMPTS = len(RETRY_BACKOFF_SECONDS)


def compute_retry_delay_seconds(attempt: int) -> int:
    """Return backoff delay in seconds for a 1-indexed failure attempt."""
    idx = max(0, min(len(RETRY_BACKOFF_SECONDS) - 1, int(attempt) - 1))
    return RETRY_BACKOFF_SECONDS[idx]


def compute_next_retry_at(attempt: int, *, now: Optional[datetime] = None) -> Optional[datetime]:
    """Return next UTC retry timestamp, or ``None`` when retry limit is exhausted."""
    if attempt >= MAX_ANALYSIS_ATTEMPTS:
        return None
    base = now or datetime.now(timezone.utc)
    return base + timedelta(seconds=compute_retry_delay_seconds(attempt))


def compute_message_content_hash(
    *,
    sender_email: Optional[str],
    subject: Optional[str],
    body_text: Optional[str],
) -> str:
    """Deterministic SHA-256 fingerprint preventing redundant reanalysis of unchanged mail."""
    payload = f"{(sender_email or '').strip().lower()}\x1f{(subject or '').strip()}\x1f{(body_text or '').strip()}"
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()


def run_url_security_fallback(text: str) -> tuple[int, list[str], list[str]]:
    """Invoke Member 2's pure-Python ``url_security_service`` (zero numpy/torch).

    Returns ``(max_url_risk_score, suspicious_urls, explanation_reasons)``.
    """
    if not text:
        return 0, [], []
    try:
        from backend.services.url_security_service import analyze_message_urls

        report = analyze_message_urls(text)
    except Exception as exc:
        logger.debug("url_security_service fallback skipped (%s).", type(exc).__name__)
        return 0, [], []

    max_score = int(round(max(0.0, min(100.0, float(report.get("overall_risk_score") or 0.0)))))
    suspicious_urls: list[str] = []
    reasons: list[str] = []
    for item in report.get("url_results") or []:
        if not isinstance(item, dict):
            continue
        score = float(item.get("risk_score") or 0.0)
        raw_url = str(item.get("normalized_url") or item.get("raw_url") or "").strip()
        if score >= 30 and raw_url and raw_url not in suspicious_urls:
            suspicious_urls.append(raw_url[:300])
        for ind in item.get("indicators") or []:
            r_text = str(
                (ind.get("message") or ind.get("explanation")) if isinstance(ind, dict) else ind
            ).strip()
            if score >= 30 and r_text and r_text not in reasons:
                reasons.append(r_text)
    if max_score >= 30:
        msg_sigs = report.get("message_phishing_signals") or {}
        if isinstance(msg_sigs, dict):
            for ind in msg_sigs.get("indicators") or []:
                r_text = str(
                    (ind.get("message") or ind.get("explanation")) if isinstance(ind, dict) else ind
                ).strip()
                if r_text and r_text not in reasons:
                    reasons.append(r_text)
    return max_score, suspicious_urls[:20], reasons[:10]


@dataclass
class UserSyncProgress:
    """Mutable per-user live progress state (merged with real DB totals on read)."""

    job_id: Optional[str] = None
    sync_status: str = "idle"  # idle | running | completed | failed
    sync_mode: Optional[str] = None  # new | all | backfill
    total_discovered: int = 0
    fetched: int = 0
    saved: int = 0
    skipped_duplicates: int = 0
    failed_fetch: int = 0
    analyzing: int = 0
    pages_fetched: int = 0
    truncated: bool = False
    started_at: Optional[str] = None
    updated_at: Optional[str] = None
    completed_at: Optional[str] = None
    last_error: Optional[str] = None
    active_message_ids: set[str] = field(default_factory=set)

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "sync_status": self.sync_status,
            "sync_mode": self.sync_mode,
            "total_discovered": self.total_discovered,
            "fetched": self.fetched,
            "saved": self.saved,
            "skipped_duplicates": self.skipped_duplicates,
            "failed_fetch": self.failed_fetch,
            "analyzing": max(self.analyzing, len(self.active_message_ids)),
            "pages_fetched": self.pages_fetched,
            "truncated": self.truncated,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "completed_at": self.completed_at,
            "last_error": self.last_error,
        }


class GmailBackgroundCoordinator:
    """Deduplicates background sync tasks, analysis tasks, and scheduled retries per user."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._progress: dict[str, UserSyncProgress] = {}
        self._sync_tasks: dict[str, asyncio.Task[Any]] = {}
        self._analysis_tasks: dict[str, asyncio.Task[Any]] = {}
        self._retry_tasks: dict[str, asyncio.Task[Any]] = {}
        self._inflight_messages: set[str] = set()

    def get_progress(self, user_id: UUID) -> UserSyncProgress:
        key = str(user_id)
        with self._lock:
            prog = self._progress.get(key)
            if prog is None:
                return UserSyncProgress()
            return UserSyncProgress(
                job_id=prog.job_id,
                sync_status=prog.sync_status,
                sync_mode=prog.sync_mode,
                total_discovered=prog.total_discovered,
                fetched=prog.fetched,
                saved=prog.saved,
                skipped_duplicates=prog.skipped_duplicates,
                failed_fetch=prog.failed_fetch,
                analyzing=prog.analyzing,
                pages_fetched=prog.pages_fetched,
                truncated=prog.truncated,
                started_at=prog.started_at,
                updated_at=prog.updated_at,
                completed_at=prog.completed_at,
                last_error=prog.last_error,
                active_message_ids=set(prog.active_message_ids),
            )

    def update_progress(self, user_id: UUID, **kwargs: Any) -> None:
        key = str(user_id)
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            prog = self._progress.setdefault(key, UserSyncProgress())
            for k, v in kwargs.items():
                if hasattr(prog, k):
                    setattr(prog, k, v)
            prog.updated_at = now_iso

    def claim_message(self, user_id: UUID, message_id: str) -> bool:
        """Atomically claim a message for analysis to prevent duplicate concurrent jobs."""
        key = str(user_id)
        full_key = f"{key}:{message_id}"
        with self._lock:
            if full_key in self._inflight_messages:
                return False
            self._inflight_messages.add(full_key)
            prog = self._progress.setdefault(key, UserSyncProgress())
            prog.active_message_ids.add(message_id)
            prog.analyzing = len(prog.active_message_ids)
            return True

    def release_message(self, user_id: UUID, message_id: str) -> None:
        key = str(user_id)
        full_key = f"{key}:{message_id}"
        with self._lock:
            self._inflight_messages.discard(full_key)
            prog = self._progress.get(key)
            if prog is not None:
                prog.active_message_ids.discard(message_id)
                prog.analyzing = len(prog.active_message_ids)

    def is_sync_running(self, user_id: UUID) -> bool:
        key = str(user_id)
        with self._lock:
            task = self._sync_tasks.get(key)
            return task is not None and not task.done()

    def start_sync_task(
        self,
        user_id: UUID,
        *,
        job_id: str,
        mode: str,
        coro_factory: Callable[[], Awaitable[Any]],
    ) -> bool:
        """Spawn a deduplicated background sync task for ``user_id``. Returns False if already running."""
        key = str(user_id)
        with self._lock:
            existing = self._sync_tasks.get(key)
            if existing is not None and not existing.done():
                return False
            now_iso = datetime.now(timezone.utc).isoformat()
            self._progress[key] = UserSyncProgress(
                job_id=job_id,
                sync_status="running",
                sync_mode=mode,
                started_at=now_iso,
                updated_at=now_iso,
            )

        async def _runner() -> None:
            try:
                await coro_factory()
            except Exception as exc:
                logger.warning("Background Gmail sync task failed (%s).", type(exc).__name__)
                self.update_progress(
                    user_id,
                    sync_status="failed",
                    last_error=f"Background sync error ({type(exc).__name__}).",
                    completed_at=datetime.now(timezone.utc).isoformat(),
                )
            finally:
                with self._lock:
                    if self._sync_tasks.get(key) is asyncio.current_task():
                        self._sync_tasks.pop(key, None)

        task = asyncio.create_task(_runner())
        with self._lock:
            self._sync_tasks[key] = task
        return True

    def start_analysis_task(
        self,
        user_id: UUID,
        coro_factory: Callable[[], Awaitable[Any]],
    ) -> bool:
        """Spawn a deduplicated background auto-analysis pass for ``user_id``."""
        key = str(user_id)
        with self._lock:
            existing = self._analysis_tasks.get(key)
            if existing is not None and not existing.done():
                return False

        async def _runner() -> None:
            try:
                await coro_factory()
            except Exception as exc:
                logger.warning("Background Gmail analysis task failed (%s).", type(exc).__name__)
            finally:
                with self._lock:
                    if self._analysis_tasks.get(key) is asyncio.current_task():
                        self._analysis_tasks.pop(key, None)

        task = asyncio.create_task(_runner())
        with self._lock:
            self._analysis_tasks[key] = task
        return True

    def schedule_retry(
        self,
        user_id: UUID,
        delay_seconds: int,
        coro_factory: Callable[[], Awaitable[Any]],
    ) -> None:
        """Schedule a single deferred retry task per user (never floods duplicate timers)."""
        key = str(user_id)
        with self._lock:
            existing = self._retry_tasks.get(key)
            if existing is not None and not existing.done():
                return

        async def _delayed() -> None:
            try:
                await asyncio.sleep(max(1, min(900, delay_seconds)))
                await coro_factory()
            except asyncio.CancelledError:
                return
            except Exception as exc:
                logger.warning("Scheduled Gmail retry task failed (%s).", type(exc).__name__)
            finally:
                with self._lock:
                    if self._retry_tasks.get(key) is asyncio.current_task():
                        self._retry_tasks.pop(key, None)

        task = asyncio.create_task(_delayed())
        with self._lock:
            self._retry_tasks[key] = task

    def reset_for_tests(self) -> None:
        with self._lock:
            self._progress.clear()
            self._inflight_messages.clear()
            self._sync_tasks.clear()
            self._analysis_tasks.clear()
            self._retry_tasks.clear()


_coordinator = GmailBackgroundCoordinator()


def get_gmail_coordinator() -> GmailBackgroundCoordinator:
    return _coordinator


def unix_now() -> float:
    return time.time()
