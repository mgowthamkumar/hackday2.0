# LoanShield AI — Explainability & Evaluation Guide

## 1. Architecture Overview

Implementation 6 adds a non-intrusive explainability and evaluation layer on top of LoanShield AI's Unified AI Risk Engine without duplicating risk scoring or mutating trained classifier artifacts:

1. **Explainability Service (`backend/services/ai_explainability_service.py`)**:
   - Consumes structured `AiRiskEngine` assessment outputs (`detection_reasons`, `risk_score`, `risk_category`, `predicted_category`, `classifier_confidence`, `semantic_similarity`, `similar_message_count`, `available_components`, `unavailable_components`).
   - Maps technical codes into concise, end-user English (`en`) and Tamil (`ta`) explanations grouped into canonical risk themes (`OTP and credential theft`, `Advance-payment fraud`, `Fake loan offers`, `KYC and account threats`, `Suspicious URLs`, `Brand impersonation`, `Suspicious sender patterns`, `Similar historical scam patterns`, `Automated message classification`, and `System and coverage notices`).
   - Attaches source attribution (`Classifier`, `URL security engine`, `Rule engine`, `Semantic similarity`, `Risk engine`), sanitizes `evidence_reference` values, deduplicates redundant findings, preserves `None` when evidence is absent, blocks fabricated semantic matches when `similar_message_count == 0`, and emits explicit partial-analysis `limitation_statement` disclosures.

2. **Trusted Explanation API (`backend/routers/ai_explainability.py`)**:
   - `GET /api/v1/ai-explainability/health`
   - `POST /api/v1/ai-explainability/explain`
   - Rejects forged client-supplied risk payloads (`extra="forbid"`). Callers either pass raw `message` (executed server-side via `AiRiskEngine` without persisting raw SMS text) or a server-issued `analysis_id` retrieved from an ephemeral, bounded, user-scoped `TrustedAssessmentStore`.

3. **Evaluation, Calibration & Threshold Analysis (`backend/services/ai_evaluation_service.py`, `backend/routers/ai_evaluation.py`)**:
   - `GET /api/v1/ai-evaluation/health` (read-only readiness check; training and heavy runs remain offline by default).
   - Evaluates the Scikit-learn classifier and Unified AI Risk Engine separately across disjoint synthetic splits (`ml/datasets/test.csv` + `backend/datasets/ai_evaluation_holdout.csv`), generating machine-readable JSON and Markdown reports under `backend/reports/ai_evaluation/`.

---

## 2. API Requests & Responses

### `POST /api/v1/ai-explainability/explain`

Accepts either `analysis_id` (from `/api/v1/ai-risk/analyze`) or `message`:

```json
{
  "message": "Urgent: Pay ₹999 processing fee immediately to release ₹2 lakh loan.",
  "language": "en",
  "include_semantic_search": true
}
```

Response fields:
- `risk_category`, `risk_score` (0–100 heuristic composite, **not** fraud probability), `predicted_category`, `analysis_status`
- `summary`: Plain-language English or Tamil assessment summary
- `main_reasons`: Top deduplicated fraud/phishing explanation items (excluding system-coverage telemetry)
- `detected_indicators`: All deduplicated explanation objects (`indicator_code`, `category`, `severity`, `title`, `explanation`, `source`, `evidence_reference`, `confidence_label`, `recommended_action`)
- `category_groups`: Explanations grouped by end-user fraud theme
- `recommended_actions`: Deduplicated prioritized user safety actions
- `available_components` / `unavailable_components`
- `limitation_statement`: Always populated when analysis is `partial` or `unavailable`

---

## 3. Dataset Provenance & Synthetic Labeling

- `ml/datasets/test.csv`: Existing held-out synthetic split (`61` unique rows after template deduplication; disjoint from `train.csv` and `val.csv`).
- `backend/datasets/ai_evaluation_holdout.csv`: Member 2 supplementary synthetic holdout (`40` unique rows across English, Tamil, Tanglish, and Hindi, explicitly marked `is_synthetic=true`).
- Combined evaluation set (`combined_synthetic`): **`101`** unique synthetic messages (`50 Scam`, `21 Phishing`, `15 Spam`, `15 Legitimate`), verified programmatically for zero overlap with `train.csv` and `val.csv` (`training_leakage_removed=0`).
- **Important**: Because every sample is synthetic, metrics must not be presented as real-world telecom carrier performance.

---

## 4. Evaluation Metrics, Calibration & Thresholds

- **Classifier Metrics (separate from Risk Engine)**: Accuracy, macro/weighted precision, recall, F1, confusion matrix, and per-class `FPR = FP / (FP + TN)` and `FNR = FN / (FN + TP)`.
- **Calibration Analysis**: Multi-class Brier score, top-label Expected Calibration Error (ECE across 10 bins), and one-vs-rest reliability curves.
  - Current empirical values on the 101-sample synthetic set (`Brier = 0.0917`, `ECE = 0.1228`) show a measurable ~12.3% confidence-accuracy gap on synthetic data and confirm that statistical calibration on real-world SMS traffic is **unverified**.
- **Threshold Sensitivity**: Compares candidate risk-score cutoffs (`25.0`, `30.0`, `40.0`, `50.0`, `55.0`, `65.0`) against production defaults (`threshold_medium=30.0`, `threshold_high=55.0`) without modifying `AiRiskConfig`.
  - On the synthetic set, cutoffs `<= 55.0` retain high Scam+Phishing detection (`0.9859–1.0000`) with a `0.2000` Legitimate false-alarm rate driven largely by sparse Legitimate training coverage (`13` rows), whereas cutoff `65.0` lowers false alarms to `0.0000` while dropping fraud recall to `0.6761`.

---

## 5. Security, Privacy & Production Prerequisites

- **Authentication**: In production (`LOANSHIELD_ENV=production` or when `SUPABASE_JWT_SECRET` / `LOANSHIELD_JWT_SECRET` is configured), verified HS256 `Authorization: Bearer` tokens are strictly enforced; unverified `X-User-Id` headers are rejected with `401`.
- **Zero Raw SMS Persistence**: Neither `TrustedAssessmentStore` nor generated reports store raw SMS messages, embeddings, or DB credentials.
- **Production Prerequisites**: Real carrier SMS holdout evaluation, live PostgreSQL + `pgvector` DSN configuration, calibrated probability validation on domain-representative traffic, and expanded genuine banking SMS samples are required before production policy enforcement.

---

## 6. Reproducing Evaluation & Tests

```powershell
python -m unittest backend/tests/test_ai_explainability.py -v
python -m unittest backend/tests/test_ai_evaluation.py -v
python -c "from backend.services.ai_evaluation_service import run_comprehensive_evaluation; run_comprehensive_evaluation(save_reports=True)"
```
