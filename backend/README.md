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

## Running Locally

```bash
uvicorn backend.main:app --reload --port 8000
```

## Running Tests

```bash
python -m unittest backend/tests/test_api.py -v
```
