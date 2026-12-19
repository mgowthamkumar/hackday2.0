# LoanShield AI — PostgreSQL Database Integration Guide

> **Owner:** Member 1 | **Implementation:** 04/06 | **Branch:** `message1`  
> **Primary Database:** Supabase PostgreSQL (15+; local Supabase config uses 17).  
> **Migrations:** Supabase CLI (`supabase/migrations/`) remains the **single** schema migration system (no competing Alembic history).

---

## 1. Architecture & Technology Choice

- **ORM / Query Layer:** SQLAlchemy 2.x asyncio (`sqlalchemy[asyncio]==2.1.10`) + `asyncpg==0.32.0` (`greenlet==3.5.6`).
- **Coexistence with Implementation 01:** User-authenticated FastAPI routes continue to use per-request RLS-scoped Supabase REST clients (`backend/supabase_core/`) where appropriate. `backend/app/database/` adds a structured, pooled direct-PostgreSQL async SQLAlchemy layer for atomic multi-step transactions, SQL-aggregate analytics, keyset cursor pagination, and background workers.
- **Redis Compatibility:** PostgreSQL is the sole persistent source of truth. Redis caches are invalidated in the service layer (repositories stay decoupled from Redis).

---

## 2. Connection Manager & Pooling (`backend/app/database/engine.py`)

| Setting | Default | Notes |
| --- | --- | --- |
| `DATABASE_URL` | *(unset)* | Accepts `postgres://`, `postgresql://`, `postgresql+asyncpg://` (auto-normalized) |
| `DB_POOL_SIZE` | `10` | Persistent pooled connections |
| `DB_MAX_OVERFLOW` | `20` | Burst connections above `DB_POOL_SIZE` |
| `DB_POOL_TIMEOUT` | `30` | Seconds to wait for a free pool slot |
| `DB_POOL_RECYCLE` | `1800` | Seconds before recycling idle/old connections |
| `DB_CONNECT_TIMEOUT` | `10` | asyncpg TCP/TLS connect timeout |
| `DB_ECHO` | `false` | SQL statement logging (keep `false` in prod) |
| `DB_SSL_MODE` | `require` | `disable` forbidden in `production`; mapped to `ssl.SSLContext` for asyncpg |
| `DB_STATEMENT_CACHE_SIZE` | `0` | Required for Supabase PgBouncer transaction pooler compatibility |

- Initialized once during FastAPI `lifespan` and disposed cleanly via `engine.dispose()` on shutdown.
- Passwords/credentials are stripped by `sanitize_database_url_for_log()` before any log output.
- `GET /health/ready` runs a real `SELECT 1` probe (`unconfigured` when `DATABASE_URL` is unset, `healthy` / `unavailable` when configured).

---

## 3. SQLAlchemy Models (`backend/app/database/models/`)

Exact 1:1 mirror of existing `public.*` tables created in `supabase/migrations/`:
`User`, `Device`, `ConsentRecord` (`consent_metadata` mapped to column `"metadata"`), `Message`, `ScanResult`, `SpamReport`, `BlockedSender`, `UserFeedback`, `AuditLog`.

No duplicate tables were created, and no vector tables conflict with Member 2 (`BAAI/bge-small-en-v1.5`, 384-dim).

---

## 4. Repositories, Transactions & Pagination

Under `backend/app/database/repositories/`:
- `UserRepository`, `DeviceRepository`, `ConsentRepository`
- `MessageRepository` — supports **both offset and keyset cursor pagination** (`(received_at DESC, id DESC)`) plus atomic `create_with_scan_result()` inside one transaction (`async with transaction(session):`) so partial writes cannot occur.
- `ScanResultRepository` — includes `list_latest_for_messages()` using PostgreSQL `DISTINCT ON` (zero N+1 queries) and ready-to-use persistence interfaces for Member 2's AI output.
- `SpamReportRepository`, `BlockedSenderRepository`, `UserFeedbackRepository`, `AuditLogRepository`.
- `AnalyticsRepository` — pure SQL aggregates (`COUNT ... FILTER (WHERE ...)`, `AVG`, `CASE` risk buckets, `date_trunc('day'|'week'|'month', created_at)`). Never loads full message tables into Python memory.

---

## 5. RLS & User Ownership Rules

Direct PostgreSQL connections running as a privileged role (`postgres` / `BYPASSRLS`) do **not** automatically enforce RLS. Therefore:
1. Every repository method requires an explicit verified `user_id` filter sourced from JWT auth (never from untrusted client payloads).
2. `set_rls_user_context(session, user_id=..., role="authenticated")` applies transaction-local `set_config(..., true)` claims (`is_local=true`), resetting automatically when the transaction ends so pooled connections never leak user context.
3. Composite foreign keys (`(device_id, user_id)`, `(message_id, user_id)`, `(scan_result_id, user_id)`) enforce ownership integrity even for privileged roles.
4. Existing RLS policies from Migration 03 remain enabled and untouched.

---

## 6. Migrations & Indexing Strategy

- **Migration 05** (`supabase/migrations/20261219163225_add_analytics_indexes_and_report_uniqueness.sql`):
  - `scan_results_user_classification_created_idx (user_id, classification, created_at DESC)` — accelerates analytics breakdowns & trends.
  - `messages_user_received_id_idx (user_id, received_at DESC, id DESC)` — supports stable keyset cursor pagination without sorting ties.
  - `spam_reports_user_msg_cat_uidx (user_id, message_id, report_category)` — enforces duplicate spam-report uniqueness at the DB layer.
  - Includes manual `DROP INDEX` rollback comments.
- Run with `supabase db push` (or `supabase db reset` locally when Docker is running).

---

## 7. Error Translation

`translate_db_exception()` maps SQLSTATE / SQLAlchemy errors into safe domain exceptions with zero leaked SQL, passwords, or connection strings:
- `23505` (unique) → `409 ConflictError`
- `23503` (FK) → `403 OwnershipError`
- `23514` / `23502` (CHECK / NOT NULL) → `422 ValidationError`
- `42501` (RLS / privilege) → `403 AuthorizationError`
- `40P01` / `40001` (deadlock / serialization) → `409 ConflictError`
- Timeout / `57014` → `504 DatabaseError`
- `OperationalError` / `InterfaceError` → `503 DatabaseError`

---

## 8. Testing

```powershell
# Isolated SQLAlchemy/model/repo/transaction/migration tests
.\.venv\Scripts\python.exe -m pytest backend/tests/database -v

# Full regression suite (Supabase core + FastAPI + Redis + DB)
.\.venv\Scripts\python.exe -m pytest backend/tests/unit backend/tests/security backend/tests/integration backend/tests/redis backend/tests/database -v
.\.venv\Scripts\python.exe -m unittest backend/tests/test_supabase_core.py -v

# Live PostgreSQL integration test (local/staging ONLY — never production)
$env:RUN_LIVE_POSTGRES_TESTS="1"
$env:TEST_DATABASE_URL="postgresql://..."
.\.venv\Scripts\python.exe -m pytest backend/tests/database -v
```
