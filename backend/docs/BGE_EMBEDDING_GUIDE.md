# LoanShield AI — BGE Embedding System Guide

## Overview

LoanShield AI uses **`BAAI/bge-small-en-v1.5`** via `sentence-transformers` inside `backend/services/embedding_service.py` to generate **384-dimensional L2-normalized** semantic embeddings for SMS messages and retrieval queries.

This module is implemented as an isolated, reusable service so future subsystems—**pgvector semantic search**, **AI risk engine**, **scam detection**, **semantic message comparison**, and **AI explainability**—can consume consistent embeddings without duplicating model initialization or preprocessing logic.

---

## Model Architecture & Why 384 Dimensions

- **Model**: `BAAI/bge-small-en-v1.5` (BERT-small encoder architecture, ~33M parameters, 512-token context window).
- **Why 384 dimensions**:
  - Compact vector size (384 float32 values ≈ 1.5 KB per message) keeps pgvector storage, memory overhead, and cosine similarity latency low.
  - Strong semantic retrieval fidelity compared to larger 768/1024-d models while remaining fast on CPU environments.
- **Query vs. Document Instruction Rule**:
  - Retrieval **queries** (`is_query=True`) automatically receive the recommended BGE prefix:
    `Represent this sentence for searching relevant passages: `
  - **Document / SMS embeddings** (`is_query=False`, the default) do **not** receive the query prefix, following the official BGE-v1.5 usage specification.

---

## Fraud-Aware Text Preprocessing

Implemented in `preprocess_sms_text(text, max_chars=8000)`:

1. Rejects `None`, non-string values, empty strings, and whitespace-only strings (`EmbeddingInputError`).
2. Normalizes Unicode via **NFC** (`unicodedata.normalize("NFC", text)`) so Tamil, Hindi, Tanglish, and English scripts remain intact.
3. Strips invisible ASCII control / zero-width characters while keeping readable punctuation.
4. Collapses repeated whitespace and line breaks cleanly.
5. **Preserves fraud signals** intentionally—URLs, currency symbols (`₹`, `$`), numbers, `OTP`/`KYC` indicators, and sender IDs (`AD-HDFCBK`) are never stripped or corrupted.
6. Safely caps excessively long inputs at `max_chars` along a word boundary so tokenizer limits cannot crash inference.

---

## Reusable Python Service API

Import directly from `backend.services.embedding_service` (or `backend.services`):

```python
from backend.services import (
    generate_embedding,
    generate_embeddings,
    validate_embedding,
    get_embedding_dimension,
    calculate_similarity,
)

# Document / SMS embedding (default is_query=False)
doc_vec = generate_embedding("Your ₹2,00,000 loan is approved. Pay ₹999 at http://bit.ly/loan")

# Retrieval query embedding (prepends BGE query instruction)
query_vec = generate_embedding("advance fee loan scam asking processing charge", is_query=True)

# Batch embedding
batch_vecs = generate_embeddings([
    "Ungal loan approve aagiduchu. OTP share pannunga.",
    "உங்கள் வங்கி கணக்கு விவரங்களை உறுதிப்படுத்தவும்",
])

assert get_embedding_dimension() == 384
assert validate_embedding(doc_vec) is True
similarity = calculate_similarity(query_vec, doc_vec)
```

### Downstream Consumer Pattern

- **pgvector**: store `generate_embedding(sms)` as `VECTOR(384)` and query with `generate_embedding(search_query, is_query=True)`.
- **Semantic comparison / Scam matching**: compare normalized embeddings directly using `calculate_similarity(vec_a, vec_b)`.
- **Risk Engine / Explainability**: reuse `get_embedding_service()` singleton so the model stays warm in memory across all modules.

---

## FastAPI Endpoints

- `GET /api/v1/embeddings/health` — Returns model status (`ready`, `unloaded`, `unavailable`), `embedding_dimension` (`384`), resolved device (`cpu`/`cuda`/`mps`), offline flag, and dependency readiness without exposing filesystem paths.
- `POST /api/v1/embeddings` — Body: `{"text": "...", "is_query": false}` -> returns `embedding` (`384` floats), `dimension`, `model_id`, `normalized`, `inference_ms`.
- `POST /api/v1/embeddings/batch` — Body: `{"texts": ["...", "..."], "is_query": false}` -> returns `embeddings`, `count`, `dimension`, `inference_ms`.

Malformed requests (`empty`, missing fields, extra fields) return HTTP `422`; model unavailability returns sanitized HTTP `503`.

---

## Configuration & Offline / CPU / GPU Usage

| Environment Variable | Default | Description |
|---|---|---|
| `LOANSHIELD_BGE_MODEL` / `BGE_MODEL_PATH` | `BAAI/bge-small-en-v1.5` | Hugging Face model ID or local directory path |
| `LOANSHIELD_BGE_DEVICE` | `auto` | `auto` (prefers CUDA/MPS if available, else CPU), `cpu`, `cuda`, `mps` |
| `LOANSHIELD_BGE_BATCH_SIZE` | `32` | Default batch size for `generate_embeddings` |
| `LOANSHIELD_BGE_MAX_SEQ_LENGTH` | `512` | Max sequence tokens passed to SentenceTransformer |
| `LOANSHIELD_BGE_MAX_CHARS` | `8000` | Max raw characters after preprocessing |
| `LOANSHIELD_BGE_CACHE_DIR` | `HF_HOME` / default | Local cache directory for Hugging Face weights |
| `LOANSHIELD_BGE_OFFLINE` | `false` | Set `true` to enforce strictly offline loading (`local_files_only=True`) |

### Downloading Model Once for Offline Inference

```bash
pip install -r backend/requirements.txt
python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('BAAI/bge-small-en-v1.5')"
```

After initial download, run offline with:

```bash
set LOANSHIELD_BGE_OFFLINE=true
```

---

## Running Tests

Fast deterministic unit + API suite (uses mocked `SentenceTransformer`, no download required):

```bash
python -m unittest backend/tests/test_bge_embedding.py -v
python -m unittest backend/tests/test_api.py -v
```

Optional real-model integration test (requires `BAAI/bge-small-en-v1.5` downloaded/cached locally):

```bash
set RUN_REAL_BGE_TEST=1
python -m unittest backend/tests/test_bge_embedding.py -v
```
