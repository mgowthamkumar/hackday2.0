"""Pydantic schemas for the LoanShield AI supporting metadata & synthetic evaluation backend.

This backend never accepts, processes, or stores private user loan messages.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    service: str
    model_version: str
    onnx_artifact_present: bool
    tokenizer_present: bool
    accepts_user_messages: bool = False
    timestamp: str


class DatasetInfo(BaseModel):
    dataset_id: str
    filename: str
    split: str
    row_count: int
    languages: List[str]
    categories: List[str]
    synthetic_only: bool = True


class DatasetsResponse(BaseModel):
    datasets: List[DatasetInfo]


class EvaluationRunCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dataset_id: Literal["test", "val"] = Field(
        default="test",
        description="Permitted synthetic dataset split to evaluate. Private user messages are forbidden.",
    )
    notes: Optional[str] = Field(default=None, max_length=240)


class EvaluationRunRecord(BaseModel):
    run_id: str
    dataset_id: str
    model_version: str
    num_samples: int
    accuracy: float
    macro_f1: float
    avg_onnx_inference_ms: Optional[float] = None
    per_language: Dict[str, Any]
    notes: Optional[str] = None
    created_at: str


class EvaluationRunsResponse(BaseModel):
    runs: List[EvaluationRunRecord]
