"""FastAPI router for AI Evaluation readiness and metadata checks (read-only)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter

from backend.schemas import AiEvaluationHealthResponse
from backend.services.ai_evaluation_service import (
    DEFAULT_HOLDOUT_PATH,
    DEFAULT_ML_DATASETS_DIR,
    DEFAULT_REPORTS_DIR,
)
from backend.services.classifier_service import get_classifier_service

router = APIRouter(prefix="/api/v1/ai-evaluation", tags=["AI Evaluation"])


@router.get("/health", response_model=AiEvaluationHealthResponse)
def evaluation_health() -> AiEvaluationHealthResponse:
    """Report read-only evaluation framework readiness without exposing private data or triggering training."""
    ml_test_ok = (DEFAULT_ML_DATASETS_DIR / "test.csv").exists()
    holdout_ok = DEFAULT_HOLDOUT_PATH.exists()
    clf_status = get_classifier_service().get_model_status()
    clf_ok = bool(clf_status.get("artifact_present"))

    report_path = DEFAULT_REPORTS_DIR / "latest_evaluation_report.json"
    report_present = report_path.exists()
    report_ts = None
    if report_present:
        try:
            report_ts = json.loads(report_path.read_text(encoding="utf-8")).get("evaluated_at")
        except Exception:
            report_ts = None

    ready = ml_test_ok and holdout_ok and clf_ok
    return AiEvaluationHealthResponse(
        status="ready" if ready else "degraded",
        offline_evaluation_default=True,
        ml_test_dataset_present=ml_test_ok,
        holdout_dataset_present=holdout_ok,
        classifier_artifact_present=clf_ok,
        latest_report_present=report_present,
        latest_report_timestamp=report_ts,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
