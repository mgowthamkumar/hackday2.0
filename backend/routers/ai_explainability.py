"""FastAPI router for LoanShield AI Explainability."""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException

from backend.routers.semantic_search import _SAFE_USER_ID_RE, _verify_hs256_jwt
from backend.schemas import (
    AiExplainabilityHealthResponse,
    AiExplainRequest,
    AiExplainResponse,
)
from backend.services.ai_explainability_service import (
    ExplainabilityInputError,
    TrustedAssessmentNotFoundError,
    get_ai_explainability_service,
    get_trusted_assessment,
    store_trusted_assessment,
)
from backend.services.ai_risk_engine import RiskEngineInputError, get_ai_risk_engine

logger = logging.getLogger("loanshield.ai_explainability_router")

router = APIRouter(prefix="/api/v1/ai-explainability", tags=["AI Explainability"])


def get_explainability_user_context(
    authorization: Optional[str] = Header(default=None),
    x_user_id: Optional[str] = Header(default=None),
) -> Optional[str]:
    """Authenticate callers safely without trusting X-User-Id in production mode."""
    jwt_secret = os.getenv("SUPABASE_JWT_SECRET") or os.getenv("LOANSHIELD_JWT_SECRET")
    env_mode = os.getenv("LOANSHIELD_ENV", "development").strip().lower()

    if jwt_secret:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Valid Bearer token is required.")
        try:
            return _verify_hs256_jwt(authorization[7:].strip(), jwt_secret)
        except Exception as exc:
            raise HTTPException(status_code=401, detail="Invalid or expired Bearer token.") from exc

    if env_mode == "production":
        raise HTTPException(
            status_code=401,
            detail="Production mode requires verified JWT authentication.",
        )

    if x_user_id is not None:
        trimmed = x_user_id.strip()
        if not trimmed or not _SAFE_USER_ID_RE.match(trimmed):
            raise HTTPException(status_code=401, detail="Invalid X-User-Id header format.")
        return trimmed

    return None


@router.get("/health", response_model=AiExplainabilityHealthResponse)
def explainability_health() -> AiExplainabilityHealthResponse:
    """Inspect explainability subsystem availability."""
    risk_health = get_ai_risk_engine().get_health()
    return AiExplainabilityHealthResponse(
        status="ready",
        supported_languages=["en", "ta"],
        risk_engine_status=str(risk_health.get("status", "degraded")),
        trusted_cache_active=True,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@router.post("/explain", response_model=AiExplainResponse)
def explain_risk_assessment(
    payload: AiExplainRequest,
    user_id: Optional[str] = Depends(get_explainability_user_context),
) -> AiExplainResponse:
    """Explain either a trusted server-issued analysis_id or run AiRiskEngine on message text."""
    if not payload.analysis_id and not payload.message:
        raise HTTPException(
            status_code=422,
            detail="Provide either a server-issued 'analysis_id' or 'message' text.",
        )

    explain_svc = get_ai_explainability_service()

    if payload.analysis_id:
        try:
            assessment = get_trusted_assessment(payload.analysis_id, owner_id=user_id)
        except TrustedAssessmentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
    else:
        engine = get_ai_risk_engine()
        try:
            assessment = engine.analyze_message(
                payload.message,
                user_id=user_id,
                include_semantic_search=payload.include_semantic_search,
            )
            store_trusted_assessment(assessment, owner_id=user_id)
        except RiskEngineInputError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except Exception:
            logger.exception("Unexpected error invoking risk engine for explainability.")
            raise HTTPException(status_code=500, detail="Risk assessment failed.")

    try:
        explained = explain_svc.explain_assessment(assessment, language=payload.language)
        return AiExplainResponse(**explained)
    except ExplainabilityInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception:
        logger.exception("Unexpected error generating risk explanation.")
        raise HTTPException(status_code=500, detail="Explanation generation failed.")
