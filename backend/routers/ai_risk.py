"""FastAPI router for LoanShield AI Unified AI Risk Engine."""

from __future__ import annotations

import logging
import os
import time
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException

from backend.routers.semantic_search import _SAFE_USER_ID_RE, _verify_hs256_jwt
from backend.schemas import (
    AiRiskAnalyzeRequest,
    AiRiskAnalyzeResponse,
    AiRiskBatchRequest,
    AiRiskBatchResponse,
    AiRiskHealthResponse,
)
from backend.services.ai_explainability_service import store_trusted_assessment
from backend.services.ai_risk_engine import (
    RiskEngineInputError,
    get_ai_risk_engine,
)

logger = logging.getLogger("loanshield.ai_risk_router")

router = APIRouter(prefix="/api/v1/ai-risk", tags=["AI Risk Engine"])


def get_risk_user_context(
    authorization: Optional[str] = Header(default=None),
    x_user_id: Optional[str] = Header(default=None),
) -> Optional[str]:
    """Enforce JWT auth when secret is configured; accept optional validated X-User-Id in dev."""
    jwt_secret = os.getenv("SUPABASE_JWT_SECRET") or os.getenv("LOANSHIELD_JWT_SECRET")
    if jwt_secret:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Valid Bearer token is required.")
        try:
            return _verify_hs256_jwt(authorization[7:].strip(), jwt_secret)
        except Exception as exc:
            raise HTTPException(status_code=401, detail="Invalid or expired Bearer token.") from exc

    if x_user_id is not None:
        trimmed = x_user_id.strip()
        if not trimmed or not _SAFE_USER_ID_RE.match(trimmed):
            raise HTTPException(status_code=401, detail="Invalid X-User-Id header format.")
        return trimmed

    return None


@router.get("/health", response_model=AiRiskHealthResponse)
def ai_risk_health() -> AiRiskHealthResponse:
    """Inspect readiness across all Unified AI Risk Engine signal providers."""
    engine = get_ai_risk_engine()
    return AiRiskHealthResponse(**engine.get_health())


@router.post("/analyze", response_model=AiRiskAnalyzeResponse)
def analyze_single_risk(
    payload: AiRiskAnalyzeRequest,
    user_id: Optional[str] = Depends(get_risk_user_context),
) -> AiRiskAnalyzeResponse:
    """Analyze a single SMS across BGE, classifier, pgvector, URL security, and rules."""
    engine = get_ai_risk_engine()
    try:
        assessment = engine.analyze_message(
            payload.message,
            user_id=user_id,
            include_semantic_search=payload.include_semantic_search,
        )
        store_trusted_assessment(assessment, owner_id=user_id)
        return AiRiskAnalyzeResponse(**assessment)
    except RiskEngineInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception:
        logger.exception("Unexpected error during AI risk assessment.")
        raise HTTPException(status_code=500, detail="AI risk assessment failed.")


@router.post("/analyze/batch", response_model=AiRiskBatchResponse)
def analyze_batch_risk(
    payload: AiRiskBatchRequest,
    user_id: Optional[str] = Depends(get_risk_user_context),
) -> AiRiskBatchResponse:
    """Analyze a batch of SMS messages using the Unified AI Risk Engine."""
    engine = get_ai_risk_engine()
    t0 = time.perf_counter()
    try:
        assessments = engine.analyze_batch(
            payload.messages,
            user_id=user_id,
            include_semantic_search=payload.include_semantic_search,
        )
        for item in assessments:
            store_trusted_assessment(item, owner_id=user_id)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return AiRiskBatchResponse(
            results=[AiRiskAnalyzeResponse(**a) for a in assessments],
            count=len(assessments),
            inference_ms=elapsed_ms,
        )
    except RiskEngineInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception:
        logger.exception("Unexpected error during batch AI risk assessment.")
        raise HTTPException(status_code=500, detail="Batch AI risk assessment failed.")
