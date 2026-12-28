"""LoanShield AI FastAPI Backend Entrypoint (Member 1 | Implementation 02/06).

Start locally:
    uvicorn backend.app.main:app --reload --port 8000

Production (Render):
    uvicorn backend.app.main:app --host 0.0.0.0 --port ${PORT:-8000}
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from typing import AsyncIterator, Optional

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app.api.v1 import analytics, auth, consent, devices, gmail, history, real_messages, reports, sms
from backend.app.config import AppSettings, get_app_settings, try_build_supabase_settings
from backend.app.core.exceptions import register_exception_handlers
from backend.app.core.logging import configure_logging, get_app_logger
from backend.app.core.middleware import SecurityAndObservabilityMiddleware
from backend.app.database.engine import DatabaseManager
from backend.app.dependencies import (
    get_ai_service,
    get_database_manager,
    get_job_queue_service,
    get_redis_manager,
    get_settings,
)
from backend.app.integrations.ai_client import AIServiceClient
from backend.app.integrations.redis_manager import RedisConnectionManager
from backend.app.integrations.supabase import probe_supabase_health
from backend.app.schemas.common import HealthResponse, ReadinessResponse, RootResponse
from backend.app.workers.queue import JobQueueService


def create_app(settings: Optional[AppSettings] = None) -> FastAPI:
    """Application factory enabling clean configuration injection during tests."""
    active_settings = settings or get_app_settings()
    configure_logging(
        level=active_settings.log_level,
        extra_secrets=active_settings.secret_values(),
    )
    logger = get_app_logger("loanshield.api")

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "Starting %s (env=%s, api_version=%s, redis_enabled=%s)",
            active_settings.app_name,
            active_settings.environment,
            active_settings.api_version,
            active_settings.redis_enabled,
        )
        db_manager = DatabaseManager(active_settings)
        redis_manager = RedisConnectionManager(active_settings)
        job_queue = JobQueueService(active_settings)
        app_instance.state.db_manager = db_manager
        app_instance.state.redis_manager = redis_manager
        app_instance.state.job_queue = job_queue

        async def _init_with_timeout(name: str, coro, timeout_s: float) -> bool:
            try:
                return bool(await asyncio.wait_for(coro, timeout=timeout_s))
            except asyncio.TimeoutError:
                logger.warning("Startup initialization for %s timed out after %.1fs (continuing degraded).", name, timeout_s)
                return False
            except Exception as exc:
                logger.warning("Startup initialization for %s failed (%s); continuing degraded.", name, type(exc).__name__)
                return False

        # Initialize pool, Redis, and ARQ concurrently with bounded timeouts so Render
        # cold starts do not stack sequential connection delays before serving requests.
        db_ok, redis_ok, queue_ok = await asyncio.gather(
            _init_with_timeout(
                "postgresql",
                db_manager.initialize(),
                min(max(float(active_settings.db_connect_timeout), 3.0), 10.0),
            ),
            _init_with_timeout(
                "redis",
                redis_manager.initialize(),
                min(max(float(active_settings.redis_connect_timeout), 2.0), 6.0),
            ),
            _init_with_timeout(
                "job_queue",
                job_queue.initialize(),
                min(max(float(active_settings.redis_connect_timeout), 2.0), 6.0),
            ),
        )
        logger.info(
            "Startup checks complete (postgresql=%s, redis=%s, job_queue=%s).",
            "ok" if db_ok else "degraded_or_unconfigured",
            "ok" if redis_ok else "degraded_or_disabled",
            "ok" if queue_ok else "degraded_or_disabled",
        )
        try:
            yield
        finally:
            await asyncio.gather(
                job_queue.close(),
                redis_manager.close(),
                db_manager.close(),
                return_exceptions=True,
            )
            logger.info("Shutting down %s cleanly.", active_settings.app_name)

    show_docs = (not active_settings.is_production) or active_settings.enable_api_docs
    app = FastAPI(
        title=active_settings.app_name,
        version=active_settings.api_version,
        debug=active_settings.debug,
        docs_url="/docs" if show_docs else None,
        redoc_url="/redoc" if show_docs else None,
        openapi_url="/openapi.json" if show_docs else None,
        description=(
            "FastAPI backend foundation for LoanShield AI built on top of Supabase Auth "
            "and PostgreSQL RLS. AI inference delegates through Member 2's integration contract."
        ),
        lifespan=lifespan,
    )

    if settings is not None:
        app.dependency_overrides[get_settings] = lambda: active_settings

    # Register SecurityAndObservabilityMiddleware first so CORSMiddleware (added after)
    # executes OUTERMOST in Starlette's LIFO stack — ensuring even 400/413/415 middleware
    # responses carry valid CORS headers for explicitly allowed origins.
    app.add_middleware(
        SecurityAndObservabilityMiddleware,
        max_body_bytes=active_settings.max_request_body_bytes,
        is_production=active_settings.is_production,
        hsts_enabled=active_settings.hsts_enabled,
    )
    # CORS allowlisting (wildcard '*' and insecure origins are forbidden in production).
    allow_origins = active_settings.cors_origin_list
    allow_credentials = bool(active_settings.cors_allow_credentials and "*" not in allow_origins)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allow_origins,
        allow_origin_regex=active_settings.cors_origin_regex,
        allow_credentials=allow_credentials,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID", "Retry-After"],
    )

    register_exception_handlers(app)

    @app.get("/", response_model=RootResponse, tags=["System"])
    async def root() -> RootResponse:
        """Simple root endpoint confirming the API service is running."""
        return RootResponse(
            status="success",
            message="LoanShield AI API is running",
            version=active_settings.api_version,
        )

    @app.get("/health", response_model=HealthResponse, tags=["System"])
    async def health() -> HealthResponse:
        """Process liveness check (does not assert database or AI readiness)."""
        return HealthResponse(
            status="healthy",
            service=active_settings.app_name,
            version=active_settings.api_version,
        )

    @app.get(
        "/health/ready",
        response_model=ReadinessResponse,
        tags=["System"],
    )
    async def readiness(
        cfg: AppSettings = Depends(get_settings),
        ai_client: AIServiceClient = Depends(get_ai_service),
        db_manager: DatabaseManager = Depends(get_database_manager),
        redis_manager: RedisConnectionManager = Depends(get_redis_manager),
        job_queue: JobQueueService = Depends(get_job_queue_service),
    ) -> JSONResponse:
        """Actual dependency readiness probe for Supabase, PostgreSQL, Redis, Queue & AI."""
        async def _probe(name: str, coro, timeout_s: float = 5.0) -> dict:
            try:
                return await asyncio.wait_for(coro, timeout=timeout_s)
            except asyncio.TimeoutError:
                logger.warning("Readiness probe for %s timed out after %.1fs.", name, timeout_s)
                return {"status": "unavailable"}
            except Exception as exc:
                logger.warning("Readiness probe for %s failed (%s).", name, type(exc).__name__)
                return {"status": "unavailable"}

        supa_cfg = try_build_supabase_settings(cfg)
        if supa_cfg is None:
            supa_coro = asyncio.sleep(0, result={"status": "unconfigured"})
        else:
            supa_coro = probe_supabase_health(supa_cfg)

        # Probe all dependencies concurrently with strict timeouts so /health/ready
        # responds promptly and never initializes heavy AI models in-process.
        supa_status, pg_status, redis_status, queue_status, ai_status = await asyncio.gather(
            _probe("supabase_auth", supa_coro, 5.0),
            _probe("postgresql", db_manager.health_check(), 5.0),
            _probe("redis", redis_manager.health_check(), 4.0),
            _probe("job_queue", job_queue.health_check(), 4.0),
            _probe("ai_service", ai_client.health_check(), 5.0),
        )

        supa_ok = supa_status.get("status") == "healthy"
        pg_ok = pg_status.get("status") in {"healthy", "unconfigured"}
        redis_ok = redis_status.get("status") in {"healthy", "disabled"}
        overall_healthy = supa_ok and pg_ok and redis_ok

        def _public_dep_status(raw: dict) -> dict:
            # Strip internal hostnames/targets/exception details from public readiness responses.
            return {"status": str(raw.get("status", "unknown"))}

        payload = ReadinessResponse(
            status="healthy" if overall_healthy else "degraded",
            service=cfg.app_name,
            version=cfg.api_version,
            dependencies={
                "supabase_auth": _public_dep_status(supa_status),
                "postgresql": _public_dep_status(pg_status),
                "redis": _public_dep_status(redis_status),
                "job_queue": _public_dep_status(queue_status),
                "ai_service": _public_dep_status(ai_status),
            },
        )
        return JSONResponse(
            status_code=200 if overall_healthy else 503,
            content=payload.model_dump(),
        )

    api_prefix = active_settings.api_prefix
    app.include_router(auth.router, prefix=api_prefix)
    app.include_router(devices.router, prefix=api_prefix)
    app.include_router(consent.router, prefix=api_prefix)
    app.include_router(sms.router, prefix=api_prefix)
    app.include_router(history.router, prefix=api_prefix)
    app.include_router(analytics.router, prefix=api_prefix)
    app.include_router(reports.router, prefix=api_prefix)
    app.include_router(real_messages.router, prefix=api_prefix)
    app.include_router(gmail.router, prefix=api_prefix)

    return app


app = create_app()
