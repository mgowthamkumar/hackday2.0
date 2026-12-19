"""FastAPI supporting backend for LoanShield AI.

Provides model manifests and synthetic dataset evaluation metrics.
Strictly prohibited from receiving, analyzing, or storing private user messages.
"""

from __future__ import annotations

import json
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sklearn.metrics import accuracy_score, precision_recall_fscore_support

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.db import init_db, insert_run, list_runs
from backend.routers.ai_evaluation import router as ai_evaluation_router
from backend.routers.ai_explainability import router as ai_explainability_router
from backend.routers.ai_risk import router as ai_risk_router
from backend.routers.classifier import router as classifier_router
from backend.routers.embeddings import router as embeddings_router
from backend.routers.semantic_search import router as semantic_search_router
from backend.routers.url_security import router as url_security_router
from backend.schemas import (
    DatasetInfo,
    DatasetsResponse,
    EvaluationRunCreateRequest,
    EvaluationRunRecord,
    EvaluationRunsResponse,
    HealthResponse,
)

MODELS_DIR = ROOT_DIR / "ml" / "models"
CONTRACTS_DIR = ROOT_DIR / "contracts"
DATASETS_DIR = ROOT_DIR / "ml" / "datasets"

app = FastAPI(
    title="LoanShield AI — Metadata & Synthetic Evaluation Service",
    description=(
        "Supporting FastAPI service providing ONNX model manifests and synthetic evaluation "
        "metrics. All private loan message analysis executes strictly on-device in the browser."
    ),
    version="2.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["*"],
)

app.include_router(embeddings_router)
app.include_router(classifier_router)
app.include_router(semantic_search_router)
app.include_router(url_security_router)
app.include_router(ai_risk_router)
app.include_router(ai_explainability_router)
app.include_router(ai_evaluation_router)


def _read_json(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Required artifact missing: {path.name}")
    return json.loads(path.read_text(encoding="utf-8"))


def _seed_baseline_run_if_empty() -> None:
    init_db()
    if list_runs():
        return
    report_path = MODELS_DIR / "evaluation_report.json"
    if not report_path.exists():
        return
    report = json.loads(report_path.read_text(encoding="utf-8"))
    insert_run(
        {
            "run_id": "RUN-BASELINE-TEST",
            "dataset_id": "test",
            "model_version": report.get("model_version", "v2.1.0-onnx"),
            "num_samples": report.get("num_test_samples", 0),
            "accuracy": report.get("overall", {}).get("accuracy", 0.0),
            "macro_f1": report.get("overall", {}).get("macro_f1", 0.0),
            "avg_onnx_inference_ms": report.get("avg_onnx_inference_ms"),
            "per_language": report.get("per_language", {}),
            "notes": "Initial baseline evaluation from Developer 1 ONNX export.",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
    )


@app.on_event("startup")
def on_startup() -> None:
    _seed_baseline_run_if_empty()


@app.get("/health", response_model=HealthResponse, tags=["System"])
def health() -> HealthResponse:
    onnx_ok = (MODELS_DIR / "loanshield_classifier.onnx").exists()
    vocab_ok = (MODELS_DIR / "tokenizer_vocab.json").exists()
    meta_path = MODELS_DIR / "model_metadata.json"
    version = "unknown"
    if meta_path.exists():
        version = json.loads(meta_path.read_text(encoding="utf-8")).get("model_version", "unknown")

    return HealthResponse(
        status="ok" if (onnx_ok and vocab_ok) else "degraded",
        service="loanshield-supporting-backend",
        model_version=version,
        onnx_artifact_present=onnx_ok,
        tokenizer_present=vocab_ok,
        accepts_user_messages=False,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@app.get("/api/v1/models/manifest", tags=["Models"])
def get_model_manifest() -> Dict[str, Any]:
    metadata = _read_json(MODELS_DIR / "model_metadata.json")
    categories = _read_json(CONTRACTS_DIR / "fraud-categories.json")
    languages = _read_json(CONTRACTS_DIR / "supported-languages.json")
    return {
        "model_metadata": metadata,
        "fraud_categories": categories.get("categories", []),
        "supported_languages": languages,
        "privacy_policy": {
            "on_device_inference": True,
            "cloud_message_analysis": False,
        },
    }


@app.get("/api/v1/evaluation/summary", tags=["Evaluation"])
def get_evaluation_summary() -> Dict[str, Any]:
    return _read_json(MODELS_DIR / "evaluation_report.json")


@app.get("/api/v1/evaluation/datasets", response_model=DatasetsResponse, tags=["Evaluation"])
def get_evaluation_datasets() -> DatasetsResponse:
    datasets: List[DatasetInfo] = []
    for split in ("train", "val", "test"):
        csv_path = DATASETS_DIR / f"{split}.csv"
        if not csv_path.exists():
            continue
        df = pd.read_csv(csv_path)
        datasets.append(
            DatasetInfo(
                dataset_id=split,
                filename=f"ml/datasets/{split}.csv",
                split=split,
                row_count=int(len(df)),
                languages=sorted(df["language"].astype(str).unique().tolist()),
                categories=sorted(df["category"].astype(str).unique().tolist()),
                synthetic_only=True,
            )
        )
    return DatasetsResponse(datasets=datasets)


@app.get("/api/v1/evaluation/runs", response_model=EvaluationRunsResponse, tags=["Evaluation"])
def get_evaluation_runs() -> EvaluationRunsResponse:
    _seed_baseline_run_if_empty()
    records = [EvaluationRunRecord(**r) for r in list_runs()]
    return EvaluationRunsResponse(runs=records)


@app.post(
    "/api/v1/evaluation/runs",
    response_model=EvaluationRunRecord,
    status_code=201,
    tags=["Evaluation"],
)
def create_evaluation_run(payload: EvaluationRunCreateRequest) -> EvaluationRunRecord:
    csv_path = DATASETS_DIR / f"{payload.dataset_id}.csv"
    if not csv_path.exists():
        raise HTTPException(status_code=404, detail="Synthetic dataset split not found.")

    from ml.export.infer_onnx import LoanShieldOnnxPredictor

    df = pd.read_csv(csv_path)
    predictor = LoanShieldOnnxPredictor()
    y_true = df["category"].astype(str).tolist()
    langs = df["language"].astype(str).tolist()
    y_pred: List[str] = []

    t0 = time.perf_counter()
    for text in df["text"].astype(str).tolist():
        y_pred.append(predictor.predict_raw(text)["category_key"])
    avg_ms = ((time.perf_counter() - t0) * 1000.0) / max(1, len(y_true))

    acc = float(accuracy_score(y_true, y_pred))
    _, _, macro_f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="macro", zero_division=0
    )

    per_language: Dict[str, Any] = {}
    for lang in sorted(set(langs)):
        idx = [i for i, l in enumerate(langs) if l == lang]
        yt = [y_true[i] for i in idx]
        yp = [y_pred[i] for i in idx]
        _, _, lf1, _ = precision_recall_fscore_support(yt, yp, average="macro", zero_division=0)
        per_language[lang] = {
            "samples": len(idx),
            "accuracy": round(float(accuracy_score(yt, yp)), 4),
            "macro_f1": round(float(lf1), 4),
        }

    record = {
        "run_id": f"RUN-{uuid.uuid4().hex[:8].upper()}",
        "dataset_id": payload.dataset_id,
        "model_version": predictor.model_version,
        "num_samples": len(y_true),
        "accuracy": round(acc, 4),
        "macro_f1": round(float(macro_f1), 4),
        "avg_onnx_inference_ms": round(avg_ms, 3),
        "per_language": per_language,
        "notes": payload.notes,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    insert_run(record)
    return EvaluationRunRecord(**record)
