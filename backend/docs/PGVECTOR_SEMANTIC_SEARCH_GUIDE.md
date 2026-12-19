# LoanShield AI — pgvector Semantic Search Guide

## 1. Architecture Overview

LoanShield AI implements privacy-preserving semantic vector storage and similarity retrieval using **PostgreSQL + `pgvector`** and **`BAAI/bge-small-en-v1.5`** (`384`-dimensional normalized embeddings from `backend/services/embedding_service.py`).

To protect user privacy, PostgreSQL **never stores raw SMS message content**. Only message reference IDs (`message_id`), user ownership (`user_id`), metadata (`message_category`, `source_type`, `model_name`, `model_version`), and `vector(384)` embeddings are stored.

---

## 2. Database Schema & Privacy Isolation

### Tables (`backend/migrations/001_enable_pgvector_and_sms_embeddings.sql`)

1. **`sms_message_refs`**:
   - Holds parent message references (`id`, `message_id`, `user_id`, `source_type`, `created_at`) with `UNIQUE (user_id, message_id)`.
2. **`sms_embeddings`**:
   - `id` (`BIGSERIAL PRIMARY KEY`)
   - `message_id` (`TEXT NOT NULL`)
   - `user_id` (`TEXT NOT NULL DEFAULT 'anonymous'`)
   - `message_ref_id` (`BIGINT NOT NULL REFERENCES sms_message_refs(id) ON DELETE CASCADE`)
   - `embedding` (`vector(384) NOT NULL`)
   - `message_category` (`TEXT`)
   - `source_type` (`TEXT NOT NULL DEFAULT 'sms'`)
   - `model_name` (`TEXT NOT NULL DEFAULT 'BAAI/bge-small-en-v1.5'`)
   - `model_version` (`TEXT NOT NULL DEFAULT 'v1.0.0-bge'`)
   - `created_at`, `updated_at` (`TIMESTAMPTZ`)
   - `UNIQUE (user_id, message_id)` prevents duplicate records per user and powers idempotent upserts (`ON CONFLICT DO UPDATE`).

### Security & Row-Level Security (RLS)

- Both `sms_message_refs` and `sms_embeddings` enable PostgreSQL **Row-Level Security (RLS)** policies validating `user_id` against `current_setting('app.current_user_id', true)` or Supabase `request.jwt.claim.sub`.
- Every database transaction sets `SELECT set_config('app.current_user_id', %s, true)` locally inside the transaction alongside parameterized `WHERE user_id = %s` filters—enforcing defense-in-depth user isolation.
- All queries use `%s` bound parameters (never string interpolation).

---

## 3. Vector Indexing (`HNSW` + `IVFFlat` Fallback)

The UP migration activates `CREATE EXTENSION IF NOT EXISTS vector;` and creates a cosine-distance similarity index (`vector_cosine_ops`):

- **Primary Index**: `HNSW` (`m = 16`, `ef_construction = 64`) on `embedding vector_cosine_ops`.
  - Best suited for streaming SMS inserts because HNSW builds incrementally without requiring prior training rows.
- **Automatic Fallback**: If the PostgreSQL/pgvector version does not support HNSW (`pgvector < 0.5.0`), the migration falls back inside its `EXCEPTION` block to `IVFFlat` (`lists = 100`), or exact sequential cosine scan if index permissions are restricted.
- `inspect_vector_schema()` reads `pg_extension` and `pg_indexes` after migration so `/api/v1/semantic-search/health` reports the real active `index_type` (`hnsw`, `ivfflat`, or `none`).

---

## 4. Migrations (Setup & Rollback)

### Enable pgvector on PostgreSQL / Supabase

```sql
CREATE EXTENSION IF NOT EXISTS vector;
```

### Run / Rollback via CLI

```powershell
# Apply UP migration (set LOANSHIELD_PG_DSN / SUPABASE_DB_URL / DATABASE_URL first)
python backend/migrations/runner.py up

# Inspect live pgvector extension & active index type
python backend/migrations/runner.py status

# Rollback migration cleanly
python backend/migrations/runner.py down
```

---

## 5. BGE Integration & Similarity Math

- **Indexing (`is_query=False`)**: `store_embedding()` and `store_embeddings_batch()` call `generate_embedding(text, is_query=False)` and `generate_embeddings(...)` from `backend/services/embedding_service.py` (no query prefix added to stored SMS vectors).
- **Searching (`is_query=True`)**: `search_similar_messages(query_text=...)` generates a retrieval query embedding via `generate_embedding(query_text, is_query=True)` (prepending BGE's `'Represent this sentence for searching relevant passages: '`).
- **Cosine Distance vs. Cosine Similarity**:
  - pgvector operator `<=>` computes **cosine distance** (`1 - cosine_similarity`, range `[0.0, 2.0]`, lower = closer).
  - Returned `similarity_score` = `1.0 - distance` (range `[-1.0, 1.0]`, higher = more similar).
  - Public search responses omit raw vectors to reduce payload size and exposure.

---

## 6. FastAPI Endpoints

Authentication uses `Authorization: Bearer <JWT>` (when `SUPABASE_JWT_SECRET` or `LOANSHIELD_JWT_SECRET` is configured) or validated `X-User-Id` header in local/dev environments. Missing/invalid identity returns HTTP `401`.

- `GET /api/v1/semantic-search/health` — Reports DB connectivity, `pgvector_enabled`, `vector_dimension` (`384`), and actual `index_type` without exposing credentials.
- `POST /api/v1/semantic-search/index` — Upserts one message reference (`message_id`, `text` or `embedding`, optional `message_category`, `source_type`, `force_regenerate`).
- `POST /api/v1/semantic-search/index/batch` — Batch indexes up to `64` entries atomically.
- `POST /api/v1/semantic-search/search` — Searches via `query_text`, `query_embedding`, or `source_message_id` with `limit`, `min_similarity`, `category_filter`, and `exclude_message_id`.
- `DELETE /api/v1/semantic-search/{message_id}` — Deletes user-scoped embedding reference (`404` if not found or owned by another user).

---

## 7. Environment Variables

Never commit passwords or connection strings into source control.

| Variable | Default | Description |
|---|---|---|
| `LOANSHIELD_PG_DSN` / `SUPABASE_DB_URL` / `DATABASE_URL` | unset | PostgreSQL connection string (`postgresql://user:pass@host:5432/db`) |
| `LOANSHIELD_PG_MIN_CONN` | `1` | Minimum pooled connections |
| `LOANSHIELD_PG_MAX_CONN` | `10` | Maximum pooled connections |
| `LOANSHIELD_PG_CONNECT_TIMEOUT` | `5` | Connection timeout (seconds) |
| `LOANSHIELD_PG_STATEMENT_TIMEOUT_MS` | `5000` | Per-transaction query timeout (ms) |
| `SUPABASE_JWT_SECRET` / `LOANSHIELD_JWT_SECRET` | unset | HS256 secret for Bearer token verification |

---

## 8. Running Tests

### Unit & Mocked API Suite (Offline, No DB Server Required)

```powershell
python -m unittest backend/tests/test_pgvector_semantic_search.py -v
```

### Real PostgreSQL + pgvector Integration Tests

Set a test PostgreSQL DSN with pgvector installed and run:

```powershell
$env:LOANSHIELD_PG_DSN = "postgresql://postgres:password@localhost:5432/loanshield_test"
python backend/migrations/runner.py up
python -m unittest backend/tests/test_pgvector_semantic_search.py -v
```

---

## 9. Production Considerations

- Enable SSL (`?sslmode=require`) on Supabase / managed PostgreSQL DSNs.
- Adjust `m` / `ef_construction` and `hnsw.ef_search` as stored SMS corpus size scales past 100K+ vectors.
- For future Implementation 5 (AI Risk Engine), consume `prepare_semantic_context_for_risk_engine()` in `backend/services/semantic_search_service.py` alongside `classifier_service.predict_message()`.
