"""FastAPI endpoints for the Scikit-learn SMS spam and fraud classifier."""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException

from backend.schemas import (
    ClassifierBatchRequest,
    ClassifierBatchResponse,
    ClassifierHealthResponse,
    ClassifierPredictRequest,
    ClassifierPredictResponse,
)
from backend.services.classifier_service import (
    ClassifierInputError,
    ClassifierModelUnavailableError,
    get_classifier_service,
)

logger = logging.getLogger("loanshield.classifier_router")

router = APIRouter(prefix="/api/v1/classifier", tags=["Classifier"])


@router.get("/health", response_model=ClassifierHealthResponse)
def classifier_health() -> ClassifierHealthResponse:
    """Return Scikit-learn classifier availability and integrity metadata without internal paths."""
    service = get_classifier_service()
    status_info = service.get_model_status()
    return ClassifierHealthResponse(
        status=status_info["status"],
        loaded=status_info["loaded"],
        artifact_present=status_info["artifact_present"],
        integrity_verified=status_info["integrity_verified"],
        model_version=status_info["model_version"],
        algorithm=status_info["algorithm"],
        classes=status_info["classes"],
        device=status_info["device"],
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@router.post("/predict", response_model=ClassifierPredictResponse)
def predict_single_sms(payload: ClassifierPredictRequest) -> ClassifierPredictResponse:
    """Classify one SMS message into Legitimate, Spam, Scam, or Phishing."""
    service = get_classifier_service()
    t0 = time.perf_counter()
    try:
        result = service.predict_message(payload.text)
    except ClassifierInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ClassifierModelUnavailableError as exc:
        logger.warning("Classifier prediction failed due to unavailable model: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="SMS classifier model is currently unavailable.",
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected error during SMS classification.")
        raise HTTPException(
            status_code=500,
            detail="Failed to classify SMS message.",
        ) from exc

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return ClassifierPredictResponse(**result, inference_ms=elapsed_ms)


@router.post("/batch", response_model=ClassifierBatchResponse)
def predict_batch_sms(payload: ClassifierBatchRequest) -> ClassifierBatchResponse:
    """Classify a batch of SMS messages using the Scikit-learn pipeline."""
    service = get_classifier_service()
    t0 = time.perf_counter()
    try:
        results = service.predict_batch(payload.texts)
    except ClassifierInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ClassifierModelUnavailableError as exc:
        logger.warning("Batch classifier prediction failed due to unavailable model: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="SMS classifier model is currently unavailable.",
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected error during batch SMS classification.")
        raise HTTPException(
            status_code=500,
            detail="Failed to classify SMS batch.",
        ) from exc

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return ClassifierBatchResponse(
        predictions=[ClassifierPredictResponse(**item, inference_ms=elapsed_ms) for item in results],
        count=len(results),
        model_version=results[0]["model_version"],
        status="ok",
        inference_ms=elapsed_ms,
    )
