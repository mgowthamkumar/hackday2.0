# LoanShield AI — Scikit-learn SMS Spam & Fraud Classifier Guide

## 1. Overview & Architecture

The Scikit-learn SMS classifier (`backend/services/classifier_service.py`) classifies incoming SMS messages into four unified safety categories while preserving compatibility with existing LoanShield AI labels:

| Unified Classifier Label | Mapped LoanShield Project Categories (`contracts/fraud-categories.json`) |
|---|---|
| **`Legitimate`** | `no_clear_indicators` |
| **`Spam`** | `suspicious_ad` |
| **`Scam`** | `advance_fee`, `fake_approval`, `otp_harvesting`, `identity_theft`, `impersonation` |
| **`Phishing`** | `phishing_link` |

### Selected Pipeline

Three candidate Scikit-learn algorithms (`LogisticRegression(class_weight="balanced")`, `MultinomialNB`, and `CalibratedClassifierCV(LinearSVC(class_weight="balanced"))`) were trained on the deduplicated training split and compared on the deduplicated validation split. **Balanced Logistic Regression** won on validation Macro F1 (`0.9228`) and validation Legitimate FPR (`0.0`).

The unified `sklearn.pipeline.Pipeline` combines:
1. **Word N-gram TF-IDF** (`1–2` word n-grams, `sublinear_tf=True`, up to `4,000` features)
2. **Character-WB N-gram TF-IDF** (`2–5` char n-grams, `sublinear_tf=True`, up to `6,000` features) — resilient to Tamil/Tanglish morphology and URL/spelling obfuscation
3. **Stateless SMS Indicator Features + `MaxAbsScaler`**:
   - URL presence & count, URL shortener match (`bit.ly`, `tinyurl.com`, etc.)
   - Financial keyword hits (`₹`, `Rs.`, `fee`, `GST`, `UPI`, Tamil/Hindi equivalents)
   - Credential/OTP/KYC keyword hits (`OTP`, `PIN`, `Aadhaar`, `PAN`, `KYC`)
   - Legitimate banking signal count, DLT/phone sender header detection
   - Log character length, digit ratio, uppercase ratio, and special-character count

All stateful transformers (`TfidfVectorizer` IDFs and `MaxAbsScaler` scaling bounds) are fit exclusively on the training split to eliminate train/validation/test leakage.

---

## 2. Dataset Format & Deduplication

- Built-in synthetic datasets live in `ml/datasets/{train,val,test}.csv` (`text`, `category`, `language` columns) or a custom CSV path (`text` + `category`/`label` columns) can be supplied via `--data-path`.
- During training (`clean_and_map_dataframe` & `load_splits_from_path`):
  - Missing text/label cells, empty/whitespace messages, and invalid labels are dropped.
  - Exact duplicate messages within splits (`150` rows in `ml/datasets`) are deduplicated, leaving **`303` unique messages** (`186` train, `56` val, `61` test) with **0 cross-split overlap**.
  - When a single custom CSV file is supplied, deterministic stratified `70% / 15% / 15%` splitting (`random_state=42`) is applied.

---

## 3. Text Preprocessing

Shared identically between training and runtime via `preprocess_classifier_text()` in `backend/services/sms_features.py`:
- Rejects `None`, non-strings, and empty/whitespace-only messages (`ValueError` / `ClassifierInputError`).
- Normalizes Unicode via **NFC** (`unicodedata.normalize("NFC", text)`) to keep Tamil, Hindi, Tanglish, and English characters uncorrupted.
- Strips control characters and collapses duplicate spaces while **preserving** URLs, currency amounts (`₹2,00,000`), `OTP`/`KYC`/`UPI`/`bank` terms, punctuation, and sender IDs (`AD-HDFCBK`).
- Truncates exceptionally long messages safely at a word boundary (`MAX_SMS_CHARS = 8000`).

---

## 4. Training & Evaluation Results (`v1.0.0-sklearn`)

Run training reproducibly with:

```bash
python backend/training/train_sms_classifier.py
# Or with a custom CSV/directory:
python backend/training/train_sms_classifier.py --data-path path/to/dataset.csv --output-dir backend/models
```

### Measured Validation Comparison (`n = 56` unique messages)

| Candidate Algorithm | Accuracy | Macro F1 | Scam Recall | Phishing Recall | Legitimate FPR | ROC-AUC (OvR) |
|---|---:|---:|---:|---:|---:|---:|
| **`logistic_regression_balanced`** | **0.9286** | **0.9228** | **0.9412** | **1.0000** | **0.0000** | **0.9938** |
| `multinomial_nb` | 0.9107 | 0.8916 | 0.9412 | 1.0000 | 0.2000 | 0.9924 |
| `calibrated_linear_svm` | 0.8929 | 0.8714 | 0.9412 | 1.0000 | 0.0000 | 0.9918 |

### Held-Out Test Metrics (`n = 61` unique messages, `backend/models/classifier_evaluation.json`)

- **Accuracy**: `0.9508`
- **Precision (Macro)**: `0.9368`
- **Recall (Macro)**: `0.9155`
- **Macro F1**: `0.9253` (Weighted F1: `0.9507`)
- **Scam Recall**: `0.9730` (`36 / 37`)
- **Phishing Recall**: `1.0000` (`10 / 10`)
- **Legitimate False Positive Rate**: `0.2000` (`1 / 5`)
- **ROC-AUC (OvR Macro)**: `0.9985`
- **Confusion Matrix** (`[Legitimate, Spam, Scam, Phishing]`): `[[4, 0, 1, 0], [0, 8, 1, 0], [1, 0, 36, 0], [0, 0, 0, 10]]`

---

## 5. Prediction Service & API Endpoints

### Python Service (`backend/services/classifier_service.py`)
- `load_model()` — Thread-safe singleton loader with **SHA-256 checksum verification** against `sms_classifier_metadata.json` prior to `joblib.load()` (never loads unverified/tampered pickles).
- `validate_model()` — Confirms schema, 4 unified classes, and calibrated `predict_proba` sum = `1.0`.
- `get_model_status()` — Safe readiness state without exposing internal paths.
- `predict_message(text)`, `predict_batch(texts)`, `predict_proba(text)` — CPU inference returning `predicted_category`, calibrated `confidence`, `probabilities`, `compatible_project_categories`, `indicators`, `model_version`, and `status`.

Configurable environment variables:
- `LOANSHIELD_CLASSIFIER_MODEL_PATH` (default: `backend/models/sms_classifier_bundle.joblib`)
- `LOANSHIELD_CLASSIFIER_META_PATH` (default: `backend/models/sms_classifier_metadata.json`)
- `LOANSHIELD_CLASSIFIER_VERIFY_CHECKSUM` (default: `true`)

### FastAPI Endpoints (`backend/routers/classifier.py`)
- `GET /api/v1/classifier/health`
- `POST /api/v1/classifier/predict` — JSON body `{"text": "..."}`
- `POST /api/v1/classifier/batch` — JSON body `{"texts": ["...", "..."]}`

---

## 6. Integration Compatibility with Implementation 1 (BGE Embeddings)

- Normal TF-IDF + indicator classification executes independently without invoking `BAAI/bge-small-en-v1.5`, preserving low CPU latency.
- For the future combined AI risk engine, `build_risk_engine_input(text, bge_embedding=...)` in `backend/services/classifier_service.py` pairs classifier probabilities & indicators with a 384-d vector from `backend/services/embedding_service.py` (`generate_embedding(text)`).

---

## 7. Known Limitations

1. **Synthetic Dataset Scope**: Metrics above come from `303` deduplicated synthetic multilingual messages (`ml/datasets`); real carrier SMS noise and benign bank alerts may differ.
2. **Class Imbalance**: The `Legitimate` class has only `13` train / `5` val / `5` test unique samples (`1/5` misclassified on test = `20%` FPR), so expanding benign transactional SMS coverage is recommended before automated blocking.
3. **Serialized Artifact Trust**: `joblib` artifacts must remain checksum-verified via `sms_classifier_metadata.json` (`verify_checksum=True`); never load third-party `.joblib` files with verification disabled.

---

## 8. Running Tests

```bash
python -m unittest backend/tests/test_sms_classifier.py -v
python -m unittest backend/tests/test_bge_embedding.py -v
python -m unittest backend/tests/test_api.py -v
```
