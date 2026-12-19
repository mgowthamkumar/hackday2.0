"""Comprehensive Redis infrastructure tests (mocked unit + gated live Redis test)."""

from __future__ import annotations

import asyncio
import os
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from arq import Retry
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError

from backend.app.config import AppSettings
from backend.app.core.rate_limiter import (
    RateLimiterUnavailableError,
    RedisSlidingWindowRateLimiter,
)
from backend.app.integrations.redis_manager import (
    RedisConnectionManager,
    sanitize_redis_url_for_log,
)
from backend.app.services.cache_service import CacheKeys, CacheService
from backend.app.workers.queue import (
    JobQueueService,
    JobQueueUnavailableError,
    build_arq_redis_settings,
)
from backend.app.workers.schemas import SmsSyncJobPayload
from backend.app.workers.tasks import (
    aggregate_user_analytics_job,
    cleanup_expired_cache_job,
    compute_backoff_seconds,
    prepare_notification_job,
    process_detection_result_job,
    process_sms_sync_job,
    run_scheduled_maintenance_job,
)


class FakeAsyncRedis:
    """In-memory async Redis fake implementing get/set/delete/scan_iter/ping/eval/aclose."""

    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.data: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.zsets: dict[str, list[tuple[float, str]]] = {}
        self.closed = False

    def _maybe_fail(self) -> None:
        if self.fail:
            raise RedisConnectionError("Simulated Redis outage")

    async def ping(self) -> bool:
        self._maybe_fail()
        return True

    async def get(self, key: str) -> str | None:
        self._maybe_fail()
        return self.data.get(key)

    async def set(self, key: str, value: str, ex: int | None = None) -> bool:
        self._maybe_fail()
        self.data[key] = value
        if ex is not None:
            self.ttls[key] = ex
        return True

    async def delete(self, *keys: str) -> int:
        self._maybe_fail()
        removed = 0
        for key in keys:
            if key in self.data:
                del self.data[key]
                removed += 1
            if key in self.zsets:
                del self.zsets[key]
                removed += 1
        return removed

    async def scan_iter(self, match: str = "*", count: int = 100):  # noqa: ARG002
        self._maybe_fail()
        prefix = match.rstrip("*")
        for k in list(self.data.keys()):
            if k.startswith(prefix):
                yield k

    async def eval(
        self,
        _script: str,
        _numkeys: int,
        key: str,
        now_ms_s: str,
        window_ms_s: str,
        limit_s: str,
        member: str,
    ) -> list[int]:
        """Simulates the exact atomic Lua sliding-window script."""
        self._maybe_fail()
        now_ms = float(now_ms_s)
        window_ms = float(window_ms_s)
        limit = int(limit_s)
        cutoff = now_ms - window_ms
        entries = [(score, mem) for score, mem in self.zsets.get(key, []) if score > cutoff]
        if len(entries) >= limit:
            oldest = min(entries, key=lambda e: e[0])[0]
            retry_ms = max(1000.0, (oldest + window_ms) - now_ms)
            self.zsets[key] = entries
            return [0, int((retry_ms + 999) // 1000), len(entries)]
        entries.append((now_ms, member))
        self.zsets[key] = entries
        return [1, 0, len(entries)]

    async def aclose(self) -> None:
        self.closed = True


def _settings(**overrides) -> AppSettings:
    defaults = {
        "environment": "test",
        "redis_url": "redis://:supersecret@localhost:6379/2",
        "redis_enabled": True,
        "redis_max_connections": 10,
        "redis_cache_default_ttl": 300,
        "redis_rate_limit_enabled": True,
        "redis_job_queue_enabled": True,
        "supabase_url": "https://example-project.supabase.co",
        "supabase_anon_key": "anon-key-123456",
    }
    defaults.update(overrides)
    return AppSettings(**defaults)


def _manager_with_fake(fake: FakeAsyncRedis, settings: AppSettings) -> RedisConnectionManager:
    mgr = RedisConnectionManager(settings)
    mgr._client = fake  # type: ignore[assignment]
    mgr._initialized = True
    return mgr


# --- 1. Connection Manager Tests ---


@pytest.mark.anyio
async def test_connection_manager_disabled_and_url_redaction() -> None:
    safe = sanitize_redis_url_for_log("redis://default:supersecret@redis.example.com:6380/1")
    assert "supersecret" not in safe
    assert safe == "redis://redis.example.com:6380/1"

    mgr = RedisConnectionManager(_settings(redis_enabled=False))
    assert await mgr.initialize() is False
    assert mgr.get_client() is None
    health = await mgr.health_check()
    assert health["status"] == "disabled"
    await mgr.close()


@pytest.mark.anyio
async def test_connection_manager_pool_health_and_shutdown() -> None:
    fake = FakeAsyncRedis()
    fake_pool = MagicMock()
    fake_pool.disconnect = AsyncMock()
    settings = _settings()
    mgr = RedisConnectionManager(settings)

    with (
        patch("backend.app.integrations.redis_manager.aioredis.ConnectionPool.from_url", return_value=fake_pool),
        patch("backend.app.integrations.redis_manager.aioredis.Redis", return_value=fake),
    ):
        assert await mgr.initialize() is True
        # Re-initializing reuses pool instead of recreating
        assert await mgr.initialize() is True
        assert (await mgr.health_check())["status"] == "healthy"

        # Simulate outage
        fake.fail = True
        assert (await mgr.health_check())["status"] == "unavailable"

        await mgr.close()
        assert fake.closed is True
        fake_pool.disconnect.assert_awaited_once()
        assert mgr.get_client() is None


# --- 2. Cache Service Tests ---


@pytest.mark.anyio
async def test_cache_set_get_ttl_corrupt_isolation_and_outage() -> None:
    settings = _settings()
    fake = FakeAsyncRedis()
    cache = CacheService(_manager_with_fake(fake, settings), settings)
    user_a, user_b = uuid4(), uuid4()

    key_a = CacheKeys.user_devices(user_a, active_only=True)
    key_b = CacheKeys.user_devices(user_b, active_only=True)
    assert await cache.set_json(key_a, {"devices": ["A"]}, ttl_seconds=120) is True
    assert fake.ttls[key_a] == 120
    assert await cache.get_json(key_a) == {"devices": ["A"]}
    assert await cache.get_json(key_b) is None  # user isolation

    # Corrupted JSON evicted safely
    fake.data[key_a] = "{not-valid-json"
    assert await cache.get_json(key_a) is None
    assert key_a not in fake.data

    # Forbidden secret/OTP/SMS keys rejected
    with pytest.raises(ValueError):
        await cache.set_json("loanshield:user:1:otp", {"code": "123456"})

    # Invalidation only clears target user
    await cache.set_json(key_a, {"devices": ["A"]})
    await cache.set_json(key_b, {"devices": ["B"]})
    await cache.invalidate_user_devices(user_a)
    assert await cache.get_json(key_a) is None
    assert await cache.get_json(key_b) == {"devices": ["B"]}

    # Redis outage degrades gracefully without raising
    fake.fail = True
    assert await cache.get_json(key_b) is None
    assert await cache.set_json(key_b, {"x": 1}) is False


# --- 3. Atomic Redis Rate Limiter Tests ---


@pytest.mark.anyio
async def test_redis_rate_limiter_limits_isolation_concurrency_and_outage() -> None:
    settings = _settings()
    fake = FakeAsyncRedis()
    limiter = RedisSlidingWindowRateLimiter(_manager_with_fake(fake, settings), settings)

    # Concurrent burst of 5 with limit=3 -> exactly 3 allowed, 2 denied
    results = await asyncio.gather(
        *[
            limiter.check(scope="sms_analyze", identity="user:u1", limit=3, window_seconds=60)
            for _ in range(5)
        ]
    )
    assert sum(1 for ok, _ in results if ok) == 3
    assert sum(1 for ok, retry in results if not ok and retry >= 1) == 2

    # Different user / IP is isolated
    ok_other, _ = await limiter.check(scope="sms_analyze", identity="user:u2", limit=3, window_seconds=60)
    assert ok_other is True
    ok_ip, _ = await limiter.check(scope="auth_verify", identity="ip:10.0.0.1", limit=1, window_seconds=60)
    assert ok_ip is True

    # Simulated window reset (remove old timestamps)
    fake.zsets.clear()
    ok_reset, _ = await limiter.check(scope="sms_analyze", identity="user:u1", limit=3, window_seconds=60)
    assert ok_reset is True

    # Outage: fail-closed scope raises 503; fail-open scope permits request
    fake.fail = True
    with pytest.raises(RateLimiterUnavailableError) as exc_info:
        await limiter.check(scope="sms_analyze", identity="user:u1", limit=3, window_seconds=60)
    assert exc_info.value.status_code == 503

    ok_open, _ = await limiter.check(scope="sms_sync", identity="user:u1", limit=60, window_seconds=60)
    assert ok_open is True


# --- 4. Background Job Queue & ARQ Worker Task Tests ---


@pytest.mark.anyio
async def test_job_queue_enqueue_duplicate_and_outage() -> None:
    settings = _settings()
    payload = SmsSyncJobPayload(
        idempotency_key="sync-idem-1",
        user_id=uuid4(),
        device_id=uuid4(),
        message_ids=[uuid4()],
    )

    # Queue unreachable raises honest 503
    queue_down = JobQueueService(settings)
    with pytest.raises(JobQueueUnavailableError):
        await queue_down.enqueue("process_sms_sync_job", payload)

    # Disabled queue raises 503
    queue_off = JobQueueService(_settings(redis_job_queue_enabled=False))
    with pytest.raises(JobQueueUnavailableError):
        await queue_off.enqueue("process_sms_sync_job", payload)

    # Successful enqueue returns status="queued" (never "completed")
    fake_pool = MagicMock()
    fake_pool.enqueue_job = AsyncMock(return_value=SimpleNamespace(job_id="job-123"))
    fake_pool.ping = AsyncMock(return_value=True)
    fake_pool.aclose = AsyncMock()
    queue_down._pool = fake_pool
    res = await queue_down.enqueue("process_sms_sync_job", payload, job_id="job-123")
    assert res == {"status": "queued", "task": "process_sms_sync_job", "job_id": "job-123"}

    # Duplicate _job_id (ARQ returns None)
    fake_pool.enqueue_job = AsyncMock(return_value=None)
    dup = await queue_down.enqueue("process_sms_sync_job", payload, job_id="job-123")
    assert dup["status"] == "duplicate_queued"
    assert (await queue_down.health_check())["status"] == "healthy"
    await queue_down.close()

    # TLS & auth URL parsing check for ARQ settings
    arq_cfg = build_arq_redis_settings(_settings(redis_url="rediss://user:pass@red.example.com:6380/3"))
    assert arq_cfg.ssl is True
    assert arq_cfg.database == 3
    assert arq_cfg.port == 6380


@pytest.mark.anyio
async def test_worker_tasks_idempotency_retry_backoff_and_validation() -> None:
    settings = _settings()
    fake = FakeAsyncRedis()
    cache = CacheService(_manager_with_fake(fake, settings), settings)
    uid, mid, dev_id, scan_id = uuid4(), uuid4(), uuid4(), uuid4()
    ctx = {"redis_client": fake, "cache_service": cache, "job_id": "j1", "job_try": 1, "max_tries": 3}

    # Seed caches to verify invalidation side effects
    await cache.set_json(CacheKeys.user_analytics(uid, kind="overview"), {"total": 1})
    await cache.set_json(CacheKeys.message_analysis(mid), {"risk": 80})

    sync_payload = {
        "idempotency_key": "sync-1",
        "user_id": str(uid),
        "device_id": str(dev_id),
        "message_ids": [str(mid)],
    }
    first = await process_sms_sync_job(ctx, sync_payload)
    assert first["status"] == "completed"
    assert await cache.get_json(CacheKeys.user_analytics(uid, kind="overview")) is None

    # Idempotent retry skips duplicate execution
    second = await process_sms_sync_job(ctx, sync_payload)
    assert second["status"] == "duplicate_skipped"

    det = await process_detection_result_job(
        ctx,
        {
            "idempotency_key": "det-1",
            "user_id": str(uid),
            "message_id": str(mid),
            "scan_result_id": str(scan_id),
        },
    )
    assert det["status"] == "completed"
    assert await cache.get_json(CacheKeys.message_analysis(mid)) is None

    assert (await aggregate_user_analytics_job(ctx, {"idempotency_key": "agg-1", "user_id": str(uid)}))["status"] == "completed"
    assert (await prepare_notification_job(ctx, {"idempotency_key": "notif-1", "user_id": str(uid), "scan_result_id": str(scan_id)}))["status"] == "prepared"
    await cache.set_json("loanshield:tmp:scratch", {"a": 1})
    assert (await cleanup_expired_cache_job(ctx, {"idempotency_key": "cleanup-1", "prefix": "loanshield:tmp:"}))["deleted"] == 1
    assert (await run_scheduled_maintenance_job(ctx))["status"] == "completed"

    # Invalid payload (raw SMS field forbidden)
    with pytest.raises(Exception):
        await process_sms_sync_job(ctx, {**sync_payload, "raw_sms": "secret text"})

    # Retry with bounded exponential backoff
    assert compute_backoff_seconds(1) == 5
    assert compute_backoff_seconds(2) == 10
    assert compute_backoff_seconds(10) == 120
    broken_cache = MagicMock()
    broken_cache.invalidate_user_analytics = AsyncMock(side_effect=RuntimeError("boom"))
    with pytest.raises(Retry):
        await aggregate_user_analytics_job(
            {**ctx, "cache_service": broken_cache, "job_try": 1, "max_tries": 3},
            {"idempotency_key": "agg-fail", "user_id": str(uid)},
        )


def test_readiness_distinguishes_redis_status() -> None:
    from backend.app.main import create_app

    app = create_app(settings=_settings(redis_enabled=True, redis_job_queue_enabled=True))
    client = TestClient(app)
    with patch(
        "backend.app.main.probe_supabase_health",
        new=AsyncMock(return_value={"status": "healthy", "http_status": 200}),
    ):
        res = client.get("/health/ready")
    assert res.status_code == 503
    deps = res.json()["dependencies"]
    assert deps["supabase_auth"]["status"] == "healthy"
    assert deps["redis"]["status"] == "unavailable"
    assert deps["job_queue"]["status"] == "unavailable"


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_REDIS_TESTS") != "1",
    reason="Live Redis test skipped (start Redis and set RUN_LIVE_REDIS_TESTS=1).",
)
@pytest.mark.anyio
async def test_live_redis_roundtrip() -> None:
    settings = _settings(redis_url=os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    mgr = RedisConnectionManager(settings)
    assert await mgr.initialize() is True
    try:
        cache = CacheService(mgr, settings)
        k = f"loanshield:tmp:live-test:{time.time_ns()}"
        assert await cache.set_json(k, {"ok": True}, ttl_seconds=10) is True
        assert await cache.get_json(k) == {"ok": True}
        assert await cache.delete(k) == 1
    finally:
        await mgr.close()
