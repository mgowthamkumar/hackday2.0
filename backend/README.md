# LoanShield AI — Supporting FastAPI Backend (`backend2`)

Provides model manifests and synthetic dataset evaluation tracking.
**Privacy rule:** This backend never accepts, analyzes, or logs private user messages. All user message analysis runs locally on-device in the browser via ONNX Runtime Web.

## Endpoints

- `GET /health` — Service health and ONNX artifact availability.
- `GET /api/v1/models/manifest` — Model metadata, categories, and supported languages.
- `GET /api/v1/evaluation/summary` — Held-out synthetic evaluation metrics (`ml/models/evaluation_report.json`).
- `GET /api/v1/evaluation/datasets` — Permitted synthetic dataset split summaries.
- `GET /api/v1/evaluation/runs` — Stored evaluation runs (SQLite).
- `POST /api/v1/evaluation/runs` — Trigger a new evaluation run on synthetic `test` or `val` splits (rejects arbitrary extra fields/messages).
- `GET /api/v1/embeddings/health` — Check BGE embedding (`BAAI/bge-small-en-v1.5`, 384-d) availability and device configuration.
- `POST /api/v1/embeddings` — Generate a normalized 384-d embedding for one message.
- `POST /api/v1/embeddings/batch` — Generate normalized 384-d embeddings for a batch of messages.
- `GET /api/v1/classifier/health` — Check Scikit-learn SMS classifier readiness and SHA-256 verification status.
- `POST /api/v1/classifier/predict` — Classify one SMS (`Legitimate`, `Spam`, `Scam`, `Phishing`) with calibrated probabilities.
- `POST /api/v1/classifier/batch` — Classify a batch of SMS messages.
- `GET /api/v1/semantic-search/health` — Check PostgreSQL + pgvector connectivity and HNSW/IVFFlat index state.
- `POST /api/v1/semantic-search/index` — Store/upsert a user-scoped 384-d BGE vector reference (no raw SMS text stored).
- `POST /api/v1/semantic-search/index/batch` — Batch index up to 64 SMS vector references.
- `POST /api/v1/semantic-search/search` — Cosine-similarity semantic search with threshold, category, and user isolation.
- `DELETE /api/v1/semantic-search/{message_id}` — Delete a user-scoped vector reference.
- `GET /api/v1/url-security/health` — Check local URL & phishing detection engine status.
- `POST /api/v1/url-security/analyze` — Extract and inspect URLs & phishing keywords locally (never opens links).
- `POST /api/v1/url-security/analyze/batch` — Batch inspect up to 64 URLs safely.
- `GET /api/v1/ai-risk/health` — Inspect readiness across BGE, classifier, pgvector, URL security, and rules.
- `POST /api/v1/ai-risk/analyze` — Run the Unified AI Risk Engine across all available signal providers.
- `POST /api/v1/ai-risk/analyze/batch` — Batch risk assessment for up to 32 SMS messages.
- `GET /api/v1/ai-explainability/health` — Check AI explainability subsystem readiness (`en`, `ta`).
- `POST /api/v1/ai-explainability/explain` — Generate traceable English or Tamil explanations from trusted server-side risk assessments.
- `GET /api/v1/ai-evaluation/health` — Read-only evaluation dataset, artifact, and report readiness status.

See [backend/docs/BGE_EMBEDDING_GUIDE.md](docs/BGE_EMBEDDING_GUIDE.md), [backend/docs/SCIKIT_LEARN_CLASSIFIER_GUIDE.md](docs/SCIKIT_LEARN_CLASSIFIER_GUIDE.md), [backend/docs/PGVECTOR_SEMANTIC_SEARCH_GUIDE.md](docs/PGVECTOR_SEMANTIC_SEARCH_GUIDE.md), [backend/docs/URL_PHISHING_DETECTION_GUIDE.md](docs/URL_PHISHING_DETECTION_GUIDE.md), [backend/docs/AI_RISK_ENGINE_GUIDE.md](docs/AI_RISK_ENGINE_GUIDE.md), and [backend/docs/AI_EXPLAINABILITY_EVALUATION_GUIDE.md](docs/AI_EXPLAINABILITY_EVALUATION_GUIDE.md).

## Running Locally

```bash
uvicorn backend.main:app --reload --port 8000
```

## Running Tests

```bash
python -m unittest backend/tests/test_api.py -v
python -m unittest backend/tests/test_bge_embedding.py -v
python -m unittest backend/tests/test_sms_classifier.py -v
python -m unittest backend/tests/test_pgvector_semantic_search.py -v
python -m unittest backend/tests/test_url_security.py -v
python -m unittest backend/tests/test_ai_risk_engine.py -v
python -m unittest backend/tests/test_ai_explainability.py -v
python -m unittest backend/tests/test_ai_evaluation.py -v
```
