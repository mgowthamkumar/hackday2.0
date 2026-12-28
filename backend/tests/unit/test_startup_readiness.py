"""Unit tests verifying fast non-blocking lifespan startup and lightweight /health checks."""

from __future__ import annotations

import asyncio
import time
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from backend.app.config import AppSettings
from backend.app.main import create_app


def _test_settings() -> AppSettings:
    return AppSettings(
        _env_file=None,
        environment="test",
        redis_enabled=False,
        redis_rate_limit_enabled=False,
        redis_job_queue_enabled=False,
    )


def test_lifespan_initializes_dependencies_in_parallel_and_survives_failures() -> None:
    """Slow/failing DB, Redis, or ARQ must run concurrently and never block or crash startup."""
    started_count = 0
    all_started = asyncio.Event()

    async def _barrier_wait() -> None:
        nonlocal started_count
        started_count += 1
        if started_count >= 3:
            all_started.set()
        # Only succeeds if all 3 initialize coroutines run concurrently inside lifespan.
        await asyncio.wait_for(all_started.wait(), timeout=0.5)

    async def _slow_db(*_a, **_kw) -> bool:
        await _barrier_wait()
        return False

    async def _slow_redis(*_a, **_kw) -> bool:
        await _barrier_wait()
        raise ConnectionError("redis down")

    async def _slow_queue(*_a, **_kw) -> bool:
        await _barrier_wait()
        return False

    cfg = _test_settings()
    with (
        patch("backend.app.database.engine.DatabaseManager.initialize", new=AsyncMock(side_effect=_slow_db)),
        patch("backend.app.integrations.redis_manager.RedisConnectionManager.initialize", new=AsyncMock(side_effect=_slow_redis)),
        patch("backend.app.workers.queue.JobQueueService.initialize", new=AsyncMock(side_effect=_slow_queue)),
    ):
        app = create_app(cfg)
        with TestClient(app) as client:
            assert started_count == 3
            assert all_started.is_set()
            # /health remains instant and never triggers AI or DB probes
            health = client.get("/health")
            assert health.status_code == 200
            assert health.json()["status"] == "healthy"


def test_readiness_probes_concurrently_without_stacking_timeouts() -> None:
    async def _delay_healthy(*_a, **_kw) -> dict:
        await asyncio.sleep(0.12)
        return {"status": "healthy"}

    async def _delay_disabled(*_a, **_kw) -> dict:
        await asyncio.sleep(0.12)
        return {"status": "disabled"}

    cfg = _test_settings()
    app = create_app(cfg)
    with (
        patch("backend.app.main.probe_supabase_health", new=AsyncMock(side_effect=_delay_healthy)),
        patch("backend.app.database.engine.DatabaseManager.health_check", new=AsyncMock(side_effect=_delay_healthy)),
        patch("backend.app.integrations.redis_manager.RedisConnectionManager.health_check", new=AsyncMock(side_effect=_delay_disabled)),
        patch("backend.app.workers.queue.JobQueueService.health_check", new=AsyncMock(side_effect=_delay_disabled)),
        patch("backend.app.integrations.ai_client.UnavailableAIServiceClient.health_check", new=AsyncMock(side_effect=_delay_healthy)),
        patch("backend.app.main.try_build_supabase_settings", return_value=object()),
    ):
        with TestClient(app) as client:
            t0 = time.monotonic()
            res = client.get("/health/ready")
            elapsed = time.monotonic() - t0
            assert res.status_code == 200
            assert elapsed < 0.40, f"/health/ready stacked sequentially ({elapsed:.2f}s)"
            deps = res.json()["dependencies"]
            assert set(deps.keys()) == {"supabase_auth", "postgresql", "redis", "job_queue", "ai_service"}
