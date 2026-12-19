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


class EmbeddingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(..., min_length=1, max_length=16000, description="SMS or query text to embed.")
    is_query: bool = Field(
        default=False,
        description="Set true only for retrieval search queries to prepend BGE query instruction.",
    )


class EmbeddingResponse(BaseModel):
    embedding: List[float]
    dimension: int
    model_id: str
    normalized: bool = True
    is_query: bool = False
    inference_ms: float


class BatchEmbeddingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    texts: List[str] = Field(..., min_length=1, max_length=64)
    is_query: bool = Field(
        default=False,
        description="Set true only for retrieval search queries to prepend BGE query instruction.",
    )


class BatchEmbeddingResponse(BaseModel):
    embeddings: List[List[float]]
    count: int
    dimension: int
    model_id: str
    normalized: bool = True
    is_query: bool = False
    inference_ms: float


class EmbeddingHealthResponse(BaseModel):
    status: Literal["ready", "unloaded", "unavailable"]
    model_id: str
    embedding_dimension: int
    normalized: bool = True
    device: str
    offline_mode: bool
    loaded: bool
    dependency_installed: bool
    timestamp: str


class ClassifierPredictRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(..., min_length=1, max_length=16000, description="SMS message to classify.")


class ClassifierBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    texts: List[str] = Field(..., min_length=1, max_length=64)


class ClassifierIndicatorsSummary(BaseModel):
    has_url: bool
    has_shortener: bool
    financial_signals: int
    credential_signals: int
    sender_header_present: bool


class ClassifierPredictResponse(BaseModel):
    predicted_category: Literal["Legitimate", "Spam", "Scam", "Phishing"]
    confidence: float
    probabilities: Dict[str, float]
    compatible_project_categories: List[str]
    indicators: ClassifierIndicatorsSummary
    model_version: str
    status: Literal["ok"]
    inference_ms: float


class ClassifierBatchResponse(BaseModel):
    predictions: List[ClassifierPredictResponse]
    count: int
    model_version: str
    status: Literal["ok"]
    inference_ms: float


class ClassifierHealthResponse(BaseModel):
    status: Literal["ready", "unloaded", "unavailable"]
    loaded: bool
    artifact_present: bool
    integrity_verified: bool
    model_version: str
    algorithm: str
    classes: List[str]
    device: str
    timestamp: str


class SemanticIndexRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message_id: str = Field(..., min_length=1, max_length=128)
    text: Optional[str] = Field(default=None, min_length=1, max_length=16000)
    embedding: Optional[List[float]] = Field(default=None, min_length=384, max_length=384)
    message_category: Optional[str] = Field(default=None, max_length=64)
    source_type: str = Field(default="sms", min_length=1, max_length=32)
    force_regenerate: bool = False


class SemanticBatchIndexRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: List[SemanticIndexRequest] = Field(..., min_length=1, max_length=64)


class SemanticIndexResponse(BaseModel):
    message_id: str
    message_category: Optional[str] = None
    source_type: str
    model_name: str
    model_version: str
    created_at: str
    updated_at: str
    status: Literal["indexed", "existing"]


class SemanticBatchIndexResponse(BaseModel):
    items: List[SemanticIndexResponse]
    count: int
    query_ms: float


class SemanticSearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query_text: Optional[str] = Field(default=None, min_length=1, max_length=16000)
    query_embedding: Optional[List[float]] = Field(default=None, min_length=384, max_length=384)
    source_message_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    limit: int = Field(default=5, ge=1, le=50)
    min_similarity: float = Field(default=0.0, ge=-1.0, le=1.0)
    category_filter: Optional[str] = Field(default=None, max_length=64)
    exclude_message_id: Optional[str] = Field(default=None, max_length=128)
    exclude_source_message: bool = True


class SemanticSearchMatch(BaseModel):
    message_id: str
    similarity_score: float
    distance: float
    message_category: Optional[str] = None
    source_type: str
    model_version: str
    created_at: str


class SemanticSearchResponse(BaseModel):
    matches: List[SemanticSearchMatch]
    count: int
    limit: int
    min_similarity: float
    metric: Literal["cosine_similarity"] = "cosine_similarity"
    query_ms: float


class SemanticDeleteResponse(BaseModel):
    message_id: str
    deleted: bool


class SemanticSearchHealthResponse(BaseModel):
    status: Literal["ready", "degraded", "unavailable"]
    database_configured: bool
    database_connected: bool
    pgvector_enabled: bool
    pgvector_version: Optional[str] = None
    table_exists: bool
    vector_dimension: int
    index_type: str
    bge_model_id: str
    timestamp: str


class UrlSecurityAnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: Optional[str] = Field(default=None, min_length=1, max_length=2048)
    message: Optional[str] = Field(default=None, min_length=1, max_length=16000)


class UrlBatchAnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    urls: List[str] = Field(..., min_length=1, max_length=64)


class UrlIndicatorReasonSchema(BaseModel):
    code: str
    message: str
    severity: Literal["low", "medium", "high", "critical"]
    category: str


class UrlSingleResultSchema(BaseModel):
    raw_url: str
    normalized_url: str
    status: Literal["ok", "invalid_url", "unsafe_scheme"]
    risk_score: int
    risk_level: Literal["Low", "Medium", "High", "Critical"]
    score_type: str
    domain_info: Optional[Dict[str, Any]] = None
    indicators: List[UrlIndicatorReasonSchema]
    reputation: Dict[str, Any]
    recommendations: List[str]


class UrlMessageSignalsSchema(BaseModel):
    matched_groups: List[str]
    indicators: List[UrlIndicatorReasonSchema]


class UrlSecurityAnalyzeResponse(BaseModel):
    urls_found: int
    url_results: List[UrlSingleResultSchema]
    message_phishing_signals: UrlMessageSignalsSchema
    overall_risk_score: int
    overall_risk_level: Literal["Low", "Medium", "High", "Critical"]
    score_type: str
    recommendations: List[str]


class UrlBatchAnalyzeResponse(BaseModel):
    results: List[UrlSingleResultSchema]
    count: int


class UrlSecurityHealthResponse(BaseModel):
    status: Literal["ready", "degraded"]
    engine: str
    version: str
    external_network_required: bool
    protected_brand_count: int
    shortener_count: int
    timestamp: str


class AiRiskAnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(..., min_length=1, max_length=16000)
    include_semantic_search: bool = True


class AiRiskBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    messages: List[str] = Field(..., min_length=1, max_length=32)
    include_semantic_search: bool = True


class AiRiskReasonSchema(BaseModel):
    indicator_code: str
    category: str
    severity: Literal["low", "medium", "high", "critical"]
    explanation: str
    source_component: str
    evidence_reference: Optional[str] = None


class AiRiskDetectedUrlSchema(BaseModel):
    raw_url: Optional[str] = None
    normalized_url: Optional[str] = None
    status: Optional[str] = None
    risk_score: Optional[int] = None
    risk_level: Optional[str] = None
    indicator_codes: List[str] = []


class AiRiskAnalyzeResponse(BaseModel):
    analysis_id: str
    risk_score: float
    risk_category: Literal["Safe", "Low Risk", "Medium Risk", "High Risk", "Critical Risk"]
    predicted_category: Optional[str] = None
    classifier_confidence: Optional[float] = None
    classifier_probabilities: Optional[Dict[str, float]] = None
    semantic_similarity: Optional[float] = None
    similar_message_count: int
    url_risk_score: Optional[int] = None
    rule_based_indicators: List[str]
    detected_urls: List[AiRiskDetectedUrlSchema]
    detection_reasons: List[AiRiskReasonSchema]
    analysis_status: Literal["complete", "partial", "unavailable", "failed"]
    available_components: List[str]
    unavailable_components: List[str]
    model_versions: Dict[str, str]
    analysis_timestamp: str


class AiRiskBatchResponse(BaseModel):
    results: List[AiRiskAnalyzeResponse]
    count: int
    inference_ms: float


class AiRiskHealthResponse(BaseModel):
    status: Literal["ready", "degraded"]
    bge_loaded: bool
    classifier_status: str
    pgvector_configured: bool
    available_components: List[str]
    unavailable_components: List[str]
    timestamp: str


class AiExplainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    analysis_id: Optional[str] = Field(default=None, min_length=4, max_length=64)
    message: Optional[str] = Field(default=None, min_length=1, max_length=4000)
    language: Literal["en", "ta"] = "en"
    include_semantic_search: bool = True


class AiExplanationItemSchema(BaseModel):
    indicator_code: str
    category: str
    severity: Literal["low", "medium", "high", "critical"]
    title: str
    explanation: str
    source: str
    evidence_reference: Optional[str] = None
    confidence_label: Optional[str] = None
    recommended_action: str


class AiExplainResponse(BaseModel):
    analysis_id: str
    language: Literal["en", "ta"]
    risk_category: Literal["Safe", "Low Risk", "Medium Risk", "High Risk", "Critical Risk"]
    risk_score: float
    predicted_category: Optional[str] = None
    analysis_status: Literal["complete", "partial", "unavailable", "failed"]
    summary: str
    main_reasons: List[AiExplanationItemSchema]
    detected_indicators: List[AiExplanationItemSchema]
    category_groups: Dict[str, List[AiExplanationItemSchema]]
    recommended_actions: List[str]
    available_components: List[str]
    unavailable_components: List[str]
    limitation_statement: Optional[str] = None
    generated_at: str


class AiExplainabilityHealthResponse(BaseModel):
    status: Literal["ready", "degraded"]
    supported_languages: List[str]
    risk_engine_status: str
    trusted_cache_active: bool
    timestamp: str


class AiEvaluationHealthResponse(BaseModel):
    status: Literal["ready", "degraded"]
    offline_evaluation_default: bool
    ml_test_dataset_present: bool
    holdout_dataset_present: bool
    classifier_artifact_present: bool
    latest_report_present: bool
    latest_report_timestamp: Optional[str] = None
    timestamp: str

