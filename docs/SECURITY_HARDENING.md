# LoanShield AI — API Security Hardening Guide

> **Owner:** Member 1 | **Implementation:** 05/06 | **Branch:** `message1`  
> **Scope:** Hardened authentication, authorization, validation, rate limiting, CORS, security headers, safe error handling, audit logging, and secret hygiene built directly on Implementations 01–04.

---

## 1. Authentication & JWT Verification
- Reuses `backend/supabase_core/auth.py` (`JwtVerifier` + JWKS with TTL cache & key rotation).
- Validates cryptographic signature (`RS256`/`ES256`, optional `HS256` only when `SUPABASE_JWT_SECRET` is explicitly set), `exp`, `iss`, `aud` (`authenticated`), `sub` UUID, `role == "authenticated"`, and rejects `alg=none` and `is_anonymous == true`.
- Unauthenticated IP rate limiting (`enforce_unauth_ip_rate_limit`) now runs **before** JWT verification on `POST /api/v1/auth/verify` to stop invalid-token floods.

---

## 2. Authorization & Data Isolation
- Every protected route derives `user_id` strictly from the verified JWT — request bodies forbid `user_id` (`extra="forbid"`).
- Device ownership, message ownership, and spam-report ownership are validated on every read/write/delete, returning `404` consistently for missing or other-user records (prevents IDOR existence probing).
- Database-level RLS (`supabase/migrations/20261219154303_enable_rls_and_policies.sql`), composite ownership FKs, and `set_rls_user_context()` (`is_local=true`) remain active and untouched.

---

## 3. Input Validation & Request Caps
- `SecurityAndObservabilityMiddleware` enforces:
  - `Content-Length` ceiling **and** actual raw body byte length ceiling (`MAX_REQUEST_BODY_BYTES=65536`) — blocks chunked/missing-length bypasses (`413`).
  - `Content-Type: application/json` for non-empty `POST`/`PUT`/`PATCH` bodies (`415`).
  - Strict `X-Request-ID` sanitization (`^[A-Za-z0-9._-]{1,64}$`) preventing header/log injection.
- Pydantic v2 schema hardening:
  - `DeviceRegisterRequest`: requires at least one of `device_identifier` / `device_identifier_hash`; rejects control characters and extra fields.
  - `ConsentActionRequest`: restricts `metadata` nesting depth (`<= 2`), keys/items (`<= 20`), serialized size (`<= 2048` bytes), and forbids keys like `otp`, `password`, `token`, `secret`, `raw_sms`, `message`.
  - `SmsAnalyzeRequest` & `SmsSyncItem`: reject blank/whitespace strings, control chars, `> 2000` char SMS body, and `received_at > 24h` in the future.
  - Pagination bounds: `limit` in `[1, 100]`, `offset >= 0`.

---

## 4. Rate Limiting (Reusing Implementation 03 Redis Limiter)
| Endpoint | Scope | Default Limit (per 60s) | Redis Outage Policy |
| --- | --- | --- | --- |
| `POST /api/v1/auth/verify` (pre-JWT) | `auth_verify` (`ip:...`) | `RATE_LIMIT_UNAUTH_IP_PER_MINUTE=30` | Fail closed (`503`) |
| `POST /api/v1/auth/verify` (post-JWT) | `auth_verify` (`user:...`) | `RATE_LIMIT_AUTH_VERIFY_PER_MINUTE=60` | Fail closed (`503`) |
| `POST /api/v1/devices/register` | `device_register` | `RATE_LIMIT_DEVICE_REGISTER_PER_MINUTE=20` | Fail closed (`503`) |
| `POST /api/v1/consent/*` | `consent_change` | `RATE_LIMIT_CONSENT_PER_MINUTE=30` | Fail closed (`503`) |
| `POST /api/v1/sms/analyze` | `sms_analyze` | `RATE_LIMIT_SMS_ANALYZE_PER_MINUTE=30` | Fail closed (`503`) |
| `POST /api/v1/sms/sync` | `sms_sync` | `RATE_LIMIT_SMS_SYNC_PER_MINUTE=60` | Fail open (logged) |
| `POST /api/v1/reports/spam` | `reports_spam` | `RATE_LIMIT_REPORTS_PER_MINUTE=20` | Fail closed (`503`) |
| `GET /api/v1/analytics/*` | `analytics` | `RATE_LIMIT_ANALYTICS_PER_MINUTE=60` | Fail open (logged) |
| `GET /api/v1/sms/history` | `history` | `RATE_LIMIT_HISTORY_PER_MINUTE=60` | Fail open (logged) |

---

## 5. CORS, Security Headers & Docs Exposure
- **CORS:** Explicit origin allowlist (`CORS_ORIGINS`); `CORS_ALLOW_CREDENTIALS=false` by default for Bearer-token APIs. Wildcard `*` with credentials is rejected in all environments; non-`https://` origins and `*` are rejected in `production`.
- **Security Headers:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` (skipped on Swagger UI paths), `Cache-Control: no-store` + `Pragma: no-cache` on `/api/*`.
- **HSTS:** Emitted (`max-age=31536000; includeSubDomains`) **only** when `ENVIRONMENT=production`, `HSTS_ENABLED=true`, and the request is HTTPS (`scheme` or `X-Forwarded-Proto`).
- **OpenAPI Docs:** `/docs`, `/redoc`, and `/openapi.json` are disabled in `production` unless `ENABLE_API_DOCS=true`.

---

## 6. Safe Errors, Health Privacy & Audit Logging
- **Errors:** Uniform `{ error_code, message, request_id }` JSON responses; never exposes stack traces, DB URLs, SQL statements, internal hostnames, or echoed SMS payloads. Unexpected errors log only the exception type name.
- **Health privacy:** `GET /health` returns liveness only; `GET /health/ready` returns only `{"status": ...}` per dependency (no internal hostnames, ports, or connection strings).
- **Security audit logs:** `401`, `403`, and `429` `SupabaseCoreError` events are logged with `req_id`, method, path, status, and error code; secrets, JWTs, phone numbers, and SMS bodies are redacted.

---

## 7. Security Audit Result & Testing
- Automated regex scan across `backend/`, `supabase/`, and `src/` found **zero** hardcoded JWTs, Supabase secrets, AWS keys, or real PostgreSQL passwords.
- Run security & regression tests:
  ```powershell
  .\.venv\Scripts\python.exe -m pytest backend/tests/unit backend/tests/security backend/tests/integration backend/tests/redis backend/tests/database -v
  .\.venv\Scripts\python.exe -m unittest backend/tests/test_supabase_core.py -v
  ```
