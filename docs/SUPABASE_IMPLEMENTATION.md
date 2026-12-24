# LoanShield AI — Supabase Core Implementation Guide

> **Owner:** Member 1 | **Implementation:** 01 | **Branch:** `backend-core`  
> **Scope:** Supabase Auth, PostgreSQL schema, RLS, pgvector preparation, and reusable Python integration foundation for the upcoming FastAPI layer.

---

## 1. Architecture Overview

LoanShield AI separates public client access, privileged server-side access, and direct database connectivity:

- **Supabase Auth (Email OTP):** The current web/mobile client requests and verifies email OTPs, then uses Supabase-issued sessions for protected backend requests. OTP codes are **never** stored in the application database.
- **PostgreSQL + RLS (`public` schema):** 9 core tables protected by least-privilege `GRANT`/`REVOKE`, Row Level Security (RLS), and composite foreign keys that enforce cross-user ownership consistency at the database layer.
- **Private Schema (`app_private`):** Holds internal trigger functions (`set_updated_at`, `prevent_audit_log_mutation`, `prevent_consent_mutation`, `handle_new_auth_user`, `sync_auth_user_phone`). `app_private` is **not** exposed via PostgREST/Data API.
- **Python Foundation (`backend/supabase_core/`):** Centralized config, safe logging/redaction, SDK client factories, JWKS/JWT verifier, phone-auth wrapper, RLS-scoped repositories, and FastAPI-dependency-compatible interfaces.
- **Existing Services Preserved:** Existing frontend (`src/`), ML (`ml/`), contracts (`contracts/`), and supporting FastAPI service (`backend/main.py`, `backend/db.py`, `backend/schemas.py`) remain untouched.

---

## 2. Supabase Project Creation & Configuration

1. Create a new Supabase project at <https://supabase.com/dashboard> (use separate projects for dev/staging and production).
2. Copy the project **URL**, **Anon / Publishable Key**, **Service Role Key** (keep strictly server-side), and **Database Connection String** (`DATABASE_URL`).
3. Confirm **Data API → Exposed Schemas** includes `public` (and does **not** include `app_private`).
4. Under **Auth → JWT Signing Keys**, prefer **asymmetric signing keys (ES256/RS256)**. The backend verifier automatically reads `<SUPABASE_URL>/auth/v1/.well-known/jwks.json` and handles key rotation.

---

## 3. Email OTP Setup

1. Open **Authentication → Providers → Email** in the Supabase Dashboard and enable email sign-in.
2. Configure the confirmation / magic-link email templates to include the OTP token placeholder (`{{ .Token }}`), because this client asks users to enter a six-digit code.
3. For production delivery, configure a reliable SMTP provider and verify the sender domain. Supabase's default email delivery is intended for limited testing and may enforce low send limits.
4. Configure allowed redirect URLs if the project also uses magic links elsewhere; the current login flow verifies an email OTP in-app and does not depend on a magic-link redirect.
5. Tune email OTP expiry, rate limits, and minimum resend interval to prevent abuse.

> **Important:** Email authentication does not grant consent to analyze a message. Message analysis remains user-initiated through paste, Android share, or local text-file import, and any backend analysis requires separate explicit consent.

### Google OAuth Setup

Google sign-in uses Supabase Auth's OAuth authorization-code PKCE flow. Configure the provider outside the source tree:

1. Create a **Web application** OAuth client in Google Cloud. Add the deployed app origin (and the Vite localhost origin for development) to **Authorized JavaScript origins**.
2. Add the Supabase project's Auth callback URL, `https://<project-ref>.supabase.co/auth/v1/callback`, to Google's **Authorized redirect URIs**.
3. In **Supabase Dashboard → Authentication → Providers → Google**, enable Google and enter the Google Client ID and Client Secret.
4. In **Supabase Dashboard → Authentication → URL Configuration**, allow the app's login callback URL, such as `http://localhost:5173/#/login`, and the production app URL.
5. Keep the OAuth scopes to the defaults needed for sign-in (`openid`, email, profile). The app does not request Gmail mailbox access.

`VITE_GOOGLE_LOGIN_HINT` is optional and only prefills the Google account picker. It is not an access-control rule. To restrict sign-in to one account, configure an appropriate server-side policy; a client-side email check is not an authorization boundary.

---

## 4. Environment Variables

Copy `.env.example` to `.env` (never commit `.env`):

| Variable | Exposure | Required | Purpose |
| --- | --- | --- | --- |
| `SUPABASE_URL` | Public / Server | Yes | Project API base URL |
| `SUPABASE_ANON_KEY` | Public / Server | Yes | Anon/publishable key (RLS enforced) |
| `SUPABASE_SERVICE_ROLE_KEY` | **Server ONLY** | Admin tasks | Privileged key (bypasses RLS) |
| `DATABASE_URL` | **Server ONLY** | Migrations/SQL | Direct PostgreSQL connection string |
| `ENVIRONMENT` | Server | No (`development`) | `development`, `staging`, `production`, `test` |
| `LOG_LEVEL` | Server | No (`INFO`) | Logger threshold |
| `SUPABASE_JWT_ISSUER` | Server | No | Defaults to `<SUPABASE_URL>/auth/v1` |
| `SUPABASE_JWT_AUDIENCE` | Server | No (`authenticated`) | Expected JWT `aud` claim |
| `SUPABASE_JWKS_URL` | Server | No | Defaults to `<SUPABASE_URL>/auth/v1/.well-known/jwks.json` |
| `SUPABASE_JWKS_CACHE_TTL_SECONDS` | Server | No (`600`) | JWKS cache TTL in seconds |
| `SUPABASE_JWT_SECRET` | **Server ONLY** | Legacy HS256 only | Leave blank for ES256/RS256 projects |
| `SUPABASE_AUTH_VERIFY_REMOTE` | Server | No (`false`) | Additionally verify session via Auth `get_user()` |

---

## 5. SQL Migrations & Execution

Migrations live in `supabase/migrations/` (generated via `supabase migration new`):

1. `20261219153954_enable_extensions_and_private_helpers.sql` — `extensions` schema, `pgcrypto`, unexposed `app_private` schema, `set_updated_at`, audit/consent immutability triggers.
2. `20261219154301_create_core_schema.sql` — All 9 core tables, composite ownership FKs, CHECK/UNIQUE constraints, indexes, `active_consent_status` view (`security_invoker = true`), and `auth.users` triggers.
3. `20261219154303_enable_rls_and_policies.sql` — Explicit `REVOKE`/`GRANT` least-privilege rules, RLS enabled on all 9 tables, and per-command ownership policies.
4. `20261219154305_prepare_pgvector_embeddings.sql` — Conditional `vector` extension check and `public.scam_pattern_embeddings` (`extensions.vector(384)`, `BAAI/bge-small-en-v1.5`, HNSW cosine index).

Apply locally or to a linked project:

```bash
# Local (requires Docker Desktop running)
supabase start
supabase db reset

# Remote staging/production (after linking with `supabase link --project-ref <ref>`)
supabase db push
supabase db advisors
```

---

## 6. Database Schema & Entity Relationships

```mermaid
erDiagram
    AUTH_USERS ||--|| USERS : "id (1:1 trigger)"
    USERS ||--o{ DEVICES : "user_id"
    USERS ||--o{ CONSENT_RECORDS : "user_id"
    DEVICES o|--o{ CONSENT_RECORDS : "device_id + user_id"
    USERS ||--o{ MESSAGES : "user_id"
    DEVICES o|--o{ MESSAGES : "device_id + user_id"
    MESSAGES ||--o{ SCAN_RESULTS : "message_id + user_id"
    MESSAGES ||--o{ SPAM_REPORTS : "message_id + user_id"
    SCAN_RESULTS ||--o{ USER_FEEDBACK : "scan_result_id + user_id"
    USERS ||--o{ BLOCKED_SENDERS : "user_id"
    USERS ||--o{ AUDIT_LOGS : "user_id (ON DELETE SET NULL)"
```

### Cross-User Ownership Enforcement
`devices`, `messages`, and `scan_results` define `UNIQUE (id, user_id)`. Child tables (`consent_records`, `messages`, `scan_results`, `spam_reports`, `user_feedback`) declare composite foreign keys referencing `(parent_id, user_id)`. Even if application code had a bug or ran with `service_role`, PostgreSQL physically rejects linking User B's scan result, report, or feedback to User A's message or device.

### Key Tables Summary
- **`public.users`**: 1:1 with `auth.users(id)` (`ON DELETE CASCADE`). Auto-created by `app_private.handle_new_auth_user()` with `ON CONFLICT (id) DO NOTHING`. E.164 phone format validated.
- **`public.devices`**: Multi-device support per user. Stores SHA-256 `device_identifier_hash` only (64 lowercase hex chars), unique per active `(user_id, device_identifier_hash)`.
- **`public.consent_records`**: Append-only history. Enforces timestamp invariants (`granted = true` requires `granted_at IS NOT NULL AND revoked_at IS NULL`; `granted = false` requires `revoked_at IS NOT NULL`). Trigger blocks `UPDATE` and user `DELETE`.
- **`public.messages`**: Minimized SMS metadata (`sender_hash` SHA-256, nullable `message_preview <= 280` chars). `MessagesRepository` requires explicit active `sms_processing` consent and always drops previews for likely OTP messages.
- **`public.scan_results`**: `classification IN ('spam','legitimate','suspicious','scam')`, `confidence NUMERIC(5,4) 0..1`, `risk_score 0..100`, `decision IN ('allow','review','quarantine')`, `detection_reasons JSONB` array, `model_version`.
- **`public.spam_reports`**: User-submitted scam/false-positive reports bound to own `message_id`.
- **`public.blocked_senders`**: Partial unique index on `(user_id, sender_hash) WHERE is_active = true` prevents duplicate active blocks while allowing re-blocking after unblocking.
- **`public.user_feedback`**: User agreement/correction feedback bound to own `scan_result_id`.
- **`public.audit_logs`**: Append-only immutable trail (`ON DELETE SET NULL` on `user_id` preserves anonymized audit events after account deletion).

---

## 7. Row Level Security (RLS) Policies

- **Baseline:** `REVOKE ALL` from `PUBLIC, anon, authenticated` on all 9 user tables + view. `anon` has **zero** access to user tables.
- **Role scoping:** All policies use `TO authenticated` (never deprecated `auth.role()`).
- **Performance:** All ownership predicates wrap `auth.uid()` as `(select auth.uid())` for Postgres initPlan caching and are backed by B-tree indexes.
- **No `user_metadata` claims:** Policies never read editable `user_metadata`.
- **UPDATE protection:** Every `UPDATE` policy specifies **both** `USING` and `WITH CHECK`. Column-level `GRANT UPDATE (...)` prevents users from altering `users.account_status`, `users.phone_number`, or `users.id`.
- **Append-only tables:** `consent_records` allows `SELECT`/`INSERT` only; `audit_logs` allows `SELECT` only (server writes via `service_role`).

---

## 8. Authentication Verification Flow

1. The client calls `requestEmailOtp(email)` / `verifyEmailOtp(email, otp)` against Supabase Auth (`/auth/v1/otp`, then `/auth/v1/verify` with `type: "email"`).
2. Client sends `Authorization: Bearer <access_token>` to FastAPI.
3. FastAPI calls `resolve_authenticated_user(authorization_header)` (via `JwtVerifier`):
   - Parses `alg` and `kid` header.
   - Rejects unsupported algorithms; only accepts `HS256` if `SUPABASE_JWT_SECRET` is explicitly configured.
   - Fetches/caches public JWK from `<SUPABASE_URL>/auth/v1/.well-known/jwks.json` (TTL cache + single automatic refresh on unknown `kid` for key rotation).
   - Verifies cryptographic signature, `iss`, `aud` (`authenticated`), `exp`, `sub` (UUID), `role == "authenticated"`, and rejects `is_anonymous == true`.
   - Optionally confirms session validity with `supabase.auth.get_user(token)` when `SUPABASE_AUTH_VERIFY_REMOTE=true` (recommended for sensitive actions like account deletion, since deleting a user does not immediately expire in-flight JWTs).

---

## 9. pgvector Preparation & Member 2 Coordination

- **Agreed model:** `BAAI/bge-small-en-v1.5` (**384 dimensions**). Do **not** use MiniLM.
- **Migration:** `20261219154305_prepare_pgvector_embeddings.sql` checks `pg_available_extensions` for `vector`, installs it in `extensions`, and creates `public.scam_pattern_embeddings` with:
  - `embedding extensions.vector(384) NOT NULL`
  - `CHECK (model_name = 'BAAI/bge-small-en-v1.5')`
  - `CHECK (embedding_dimension = 384)`
  - HNSW cosine index (`m = 16, ef_construction = 64`)
  - RLS: `authenticated` `SELECT` where `is_active = true`; writes `service_role` only.
- **Coordination required:** Confirm final table name (`scam_pattern_embeddings`), metadata schema, and similarity RPC contract with **Member 2 (`backend-ai`)** before running ingestion jobs. No fake embeddings or similarity functions were implemented here.

---

## 10. FastAPI Integration Interfaces (`backend/supabase_core/`)

No HTTP routes are defined in this task. Implementation 02 can consume these modules directly:

- `config.py`: `load_settings()`, `SupabaseSettings`, `PublicSupabaseConfig`, `AdminSupabaseConfig`, `DatabaseConfig`, `JwtConfig`.
- `clients.py`: `create_public_client()`, `create_user_client()`, `create_admin_client()`, cached getters.
- `auth.py`: `JwtVerifier`, `AuthenticatedUser`, `AuthSession`, backend auth helpers, and `extract_bearer_token()`. The PWA's current email OTP flow calls Supabase Auth directly from `src/integrations/authIntegration.ts`.
- `repositories.py`: `UsersRepository`, `DevicesRepository`, `ConsentRepository`, `MessagesRepository`, `ScanResultsRepository`, `SpamReportsRepository`, `BlockedSendersRepository`, `UserFeedbackRepository`, `AuditLogsRepository`.
- `dependencies.py`: `get_supabase_settings()`, `get_jwt_verifier()`, `get_public_supabase_client()`, `get_admin_supabase_client()`, `get_phone_auth_service()`, `resolve_authenticated_user()`, `get_user_supabase_client_for_token()`, `build_repository_bundle()`, `RepositoryBundle`.
- `exceptions.py`: Typed errors with `.code`, `.status_code`, and `.to_public_dict()`.
- `logging_utils.py`: `get_safe_logger()`, `redact_sensitive_text()`, `hash_identifier()`, `normalize_e164_phone()`, `mask_phone()`, `is_likely_otp_message()`, `sanitize_message_preview()`.
- `models.py`: Pydantic v2 contracts including `EmbeddingContract` (384-dim `BAAI/bge-small-en-v1.5`).

---

## 11. Privacy, Retention & Responsibility Matrix

| Control | Provided By | Details |
| --- | --- | --- |
| Encryption at rest & TLS in transit | Supabase infrastructure defaults | Standard managed disk encryption and HTTPS endpoints (not custom-implemented here) |
| Email OTP storage & delivery | Supabase Auth | Zero OTP codes stored in `public` tables |
| Sender & device pseudonymization | This application + SQL CHECKs | SHA-256 hex digests (`^[a-f0-9]{64}$`) |
| Message minimization & OTP stripping | This application | `store_preview=False` by default; likely OTP messages always stripped |
| Explicit consent & revocation history | This application + PostgreSQL | Append-only `consent_records` + `ConsentRequiredError` gate |
| Cross-user isolation | PostgreSQL RLS + composite FKs | Database-enforced tenant boundary |
| Account deletion & session invalidation | Server-side workflow | Revoke sessions first, mark `deletion_requested`, log audit event, then `admin.delete_user(id)` (cascades user data; anonymizes `audit_logs.user_id` to `NULL`) |

---

## 12. Testing

```bash
# 1. Unit + static SQL migration checks (no credentials required)
python -m unittest backend/tests/test_supabase_core.py -v

# 2. Existing supporting backend tests (confirm no regressions)
python -m unittest backend/tests/test_api.py -v

# 3. Real PostgreSQL RLS & constraint verification (LOCAL/STAGING ONLY; ends with ROLLBACK)
psql "$TEST_DATABASE_URL" -v ON_ERROR_STOP=1 -f supabase/tests/rls_and_constraints_test.sql

# 4. Live Supabase integration test (requires dedicated test project)
RUN_LIVE_SUPABASE_TESTS=1 \
TEST_SUPABASE_URL=... \
TEST_SUPABASE_ANON_KEY=... \
python -m unittest backend/tests/test_supabase_core.py -v
```

---

## 13. Known Limitations & Remaining Live Checks

- Docker Desktop daemon was not running during Implementation 01, so `supabase start`, `supabase db reset`, `supabase db advisors`, and `supabase/tests/rls_and_constraints_test.sql` could **not** be executed against a live PostgreSQL instance in this session.
- A production SMTP sender is not verified here, so live email OTP delivery and `TestLiveSupabaseIntegration` remain pending. Do not configure phone OTP as a fallback for the client login flow.
- `public.scam_pattern_embeddings` awaits final schema sign-off with Member 2 (`backend-ai`).
