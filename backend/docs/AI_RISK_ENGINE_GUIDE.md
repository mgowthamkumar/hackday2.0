# LoanShield AI — Unified AI Risk Engine Guide

## 1. Overall Architecture

`backend/services/ai_risk_engine.py` orchestrates all four completed Member 2 subsystems plus bilingual fraud-rule heuristics inside one modular pipeline:

```mermaid
flowchart TD
    SMS["Incoming SMS (Validated & NFC Normalized)"] --> BGE["1. BGE Embeddings (384-d Query Vector)"]
    SMS --> CLF["2. Scikit-learn Classifier (Calibrated Probs)"]
    SMS --> URL["4. URL & Phishing Engine (Zero-Navigation)"]
    SMS --> RULE["5. Bilingual Fraud Rules (EN / TA / Tanglish / HI)"]
    BGE --> PGV["3. pgvector User-Scoped Search"]
    CLF --> FUSE["Deterministic Evidentiary Risk Fusion Engine"]
    PGV --> FUSE
    URL --> FUSE
    RULE --> FUSE
    FUSE --> OUT["Structured Risk Assessment + Deduplicated Reasons"]
```

---

## 2. Component Responsibilities

1. **BGE Embedding Service (`bge_embeddings`)**: Reuses the singleton in `backend/services/embedding_service.py` once per message to compute a validated `384`-d normalized query vector.
2. **Scikit-learn Classifier (`sklearn_classifier`)**: Runs `classifier_service.predict_message()` to obtain `Legitimate`/`Spam`/`Scam`/`Phishing` predictions and calibrated probabilities.
3. **pgvector Semantic Search (`pgvector_semantic_search`)**: Queries user-isolated historical embeddings in PostgreSQL without returning another user's records or fabricating missing matches.
4. **URL & Phishing Security (`url_security`)**: Runs local structural, brand-impersonation, homograph, shortener, and keyword checks without opening any link.
5. **Bilingual Rule Engine (`rule_engine`)**: Evaluates 10 non-overlapping indicator rules (`OTP_HARVESTING_REQUEST`, `ADVANCE_PAYMENT_REQUEST`, `FAKE_LOAN_APPROVAL_FEE`, `ACCOUNT_SUSPENSION_THREAT`, `KYC_UPDATE_REQUEST`, `CREDENTIAL_HARVESTING_REQUEST`, `URGENT_PAYMENT_REQUEST`, `BANKING_IMPERSONATION`, `UNEXPECTED_REWARD_LURE`, `SUSPICIOUS_SENDER_PATTERN`).

---

## 3. Risk Fusion Methodology

Rather than naively averaging heterogeneous subsystems (which would dangerously dilute severe URL or OTP threats when other databases return no match), `AiRiskEngine` performs **Re-normalized Weighted Fusion + Corroboration + Severe-Threat Floors**:

1. **Signal Normalization (`[0, 100]`)**:
   - Classifier risk signal: `S_clf = 100 * (P(Scam) + P(Phishing) + 0.65 * P(Spam))`
   - URL security signal: `S_url` (`overall_risk_score` when URLs are detected)
   - Semantic match signal: `S_sem = 100 * max_similarity * category_severity_factor` (only active when risky matches exist)
   - Rule engine signal: deduplicated sum of matched rule weights capped at `100`
   - *Note*: Heuristic risk scores and cosine similarity values are **not** treated as calibrated statistical probabilities.
2. **Re-normalized Base Composite**:
   - Active default weights: `w_clf = 0.35`, `w_url = 0.30` (included if URLs present), `w_rules = 0.25`, `w_sem = 0.10` (included if risky historical matches exist).
3. **Corroboration & Severe-Threat Overrides**:
   - Multiple distinct strong signals (`>= 45`) add `+8` (2 signals) or `+14` (3+ signals).
   - Critical URL threats (`>= 75` or `UNSAFE_URL_SCHEME`) or critical OTP/advance-fee combos (`S_rule >= 75`) enforce a `78.0` floor (`High Risk` / `Critical Risk`) even if the classifier predicts `Legitimate`.

---

## 4. Risk Categories & Thresholds

| Final Risk Score | Category | Guardrail |
|---|---|---|
| `< 10` (all core checks healthy & zero warnings) | **`Safe`** | Blocked whenever critical engines failed or warnings exist |
| `10 – 29.99` (or `< 10` with warnings/partial core failure) | **`Low Risk`** | Low score never guarantees lender legitimacy |
| `30 – 54.99` | **`Medium Risk`** | Caution advised |
| `55 – 79.99` | **`High Risk`** | Strong fraud/phishing indicators |
| `80 – 100` | **`Critical Risk`** | Severe multi-signal threat |

---

## 5. Partial Failure Handling & Privacy

- **`analysis_status`**: Returns `"complete"` (all components including pgvector succeeded), `"partial"` (one or more components unavailable; others continued cleanly), or `"unavailable"` (all core automated engines failed).
- **Safe Non-Masking**: Unavailable components are explicitly listed in `unavailable_components` and never silently counted as `"Safe"`.
- **Privacy**: Raw SMS text is never stored or returned alongside embeddings; raw 384-d vectors and DB DSNs are never exposed; semantic search requires verified `user_id` scoping (`Authorization: Bearer` when JWT secret is set, or validated `X-User-Id`).

---

## 6. FastAPI Endpoints

- `GET /api/v1/ai-risk/health`
- `POST /api/v1/ai-risk/analyze` (`{"message": "...", "include_semantic_search": true}`)
- `POST /api/v1/ai-risk/analyze/batch` (`{"messages": ["...", "..."], "include_semantic_search": true}`)

---

## 7. Running Tests & Limitations

```powershell
python -m unittest backend/tests/test_ai_risk_engine.py -v
uvicorn backend.main:app --reload --port 8000
```

**Limitations**:
- The unified fusion score (`0–100`) is a deterministic heuristic composite rather than a statistically calibrated probability on real carrier traffic.
- When no PostgreSQL/pgvector DSN or user scope is active, `pgvector_semantic_search` degrades cleanly with `analysis_status: "partial"`.
