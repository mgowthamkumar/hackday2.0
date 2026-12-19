"""LoanShield AI FastAPI Backend Entrypoint (Member 1 | Implementation 02/06).

Start locally:
    uvicorn backend.app.main:app --reload --port 8000

Production (Render):
    uvicorn backend.app.main:app --host 0.0.0.0 --port ${PORT:-8000}
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator, Optional

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app.api.v1 import analytics, auth, consent, devices, history, reports, sms
from backend.app.config import AppSettings, get_app_settings, try_build_supabase_settings
from backend.app.core.exceptions import register_exception_handlers
from backend.app.core.logging import configure_logging, get_app_logger
from backend.app.core.middleware import SecurityAndObservabilityMiddleware
from backend.app.dependencies import get_ai_service, get_settings
from backend.app.integrations.ai_client import AIServiceClient
from backend.app.integrations.supabase import probe_supabase_health
from backend.app.schemas.common import HealthResponse, ReadinessResponse


def create_app(settings: Optional[AppSettings] = None) -> FastAPI:
    """Application factory enabling clean configuration injection during tests."""
    active_settings = settings or get_app_settings()
    configure_logging(
        level=active_settings.log_level,
        extra_secrets=active_settings.secret_values(),
    )
    logger = get_app_logger("loanshield.api")

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "Starting %s (env=%s, api_version=%s)",
            active_settings.app_name,
            active_settings.environment,
            active_settings.api_version,
        )
        yield
        logger.info("Shutting down %s cleanly.", active_settings.app_name)

    app = FastAPI(
        title=active_settings.app_name,
        version=active_settings.api_version,
        debug=active_settings.debug,
        description=(
            "FastAPI backend foundation for LoanShield AI built on top of Supabase Auth "
            "and PostgreSQL RLS. AI inference delegates through Member 2's integration contract."
        ),
        lifespan=lifespan,
    )

    if settings is not None:
        app.dependency_overrides[get_settings] = lambda: active_settings

    # CORS allowlisting (wildcard '*' is forbidden in production by AppSettings).
    allow_origins = active_settings.cors_origin_list
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allow_origins,
        allow_credentials=("*" not in allow_origins),
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID", "Retry-After"],
    )
    app.add_middleware(
        SecurityAndObservabilityMiddleware,
        max_body_bytes=active_settings.max_request_body_bytes,
    )

    register_exception_handlers(app)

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
    ) -> JSONResponse:
        """Actual dependency readiness probe for Supabase Auth and AI service."""
        supa_cfg = try_build_supabase_settings(cfg)
        if supa_cfg is None:
            supa_status = {
                "status": "unconfigured",
                "detail": "SUPABASE_URL or SUPABASE_ANON_KEY is missing.",
            }
        else:
            supa_status = await probe_supabase_health(supa_cfg)

        ai_status = await ai_client.health_check()
        overall_healthy = supa_status.get("status") == "healthy"
        payload = ReadinessResponse(
            status="healthy" if overall_healthy else "degraded",
            service=cfg.app_name,
            version=cfg.api_version,
            dependencies={
                "supabase_auth": supa_status,
                "ai_service": ai_status,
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

    return app


app = create_app()
