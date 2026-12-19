# LoanShield AI — Redis Infrastructure Guide

> **Owner:** Member 1 | **Implementation:** 03/06 | **Branch:** `message1`  
> **Scope:** Asynchronous Redis caching, distributed atomic rate limiting, and ARQ background job processing integrated cleanly on top of Supabase (Impl 01) and FastAPI (Impl 02).  
> **Source of truth:** Supabase PostgreSQL remains the sole primary database. Redis is strictly for caching, rate limiting, and background job transport.

---

## 1. Architecture & Library Choice

- **Redis Client:** `redis-py` asyncio (`redis[hiredis]>=5.2.0,<6.0.0`, installed `5.3.1` + `hiredis 3.5.0`).
- **Background Worker:** **ARQ** (`arq>=0.28.0,<1.0.0`, installed `0.28.0`) — chosen over Celery because it is natively `asyncio`, shares Redis with FastAPI without needing a separate broker, supports Python 3.14, and provides retries, job timeouts, unique `_job_id` deduplication, and cron scheduling with minimal operational complexity.

```text
FastAPI Request -> Validate Auth & Consent -> Enqueue ARQ Job -> Redis Queue -> ARQ Worker -> Supabase / Cache
```

---

## 2. Environment Variables

See `.env.example` / `backend/.env.example`:

- `REDIS_URL` (`redis://localhost:6379/0`; use `rediss://` for TLS in production; credentials are never logged)
- `REDIS_ENABLED` (`true` / `false`)
- `REDIS_MAX_CONNECTIONS` (`20`), `REDIS_SOCKET_TIMEOUT` (`5`), `REDIS_CONNECT_TIMEOUT` (`5`)
- Cache TTLs (seconds):
  - `REDIS_CACHE_DEFAULT_TTL=300`
  - `REDIS_CACHE_PROFILE_TTL=300`
  - `REDIS_CACHE_DEVICES_TTL=180`
  - `REDIS_CACHE_ANALYTICS_TTL=120`
  - `REDIS_CACHE_CONSENT_TTL=30` *(short TTL; read-only acceleration — never sole authority for SMS analysis)*
  - `REDIS_CACHE_ANALYSIS_TTL=600` *(non-PII detection metadata only)*
- `REDIS_RATE_LIMIT_ENABLED=true`
- `REDIS_JOB_QUEUE_ENABLED=true`, `REDIS_JOB_TIMEOUT_SECONDS=60`, `REDIS_JOB_MAX_TRIES=3`, `REDIS_WORKER_MAX_JOBS=10`
- Rate limits (requests per 60s window): `auth_verify=60`, `device_register=20`, `consent_change=30`, `sms_analyze=30`, `sms_sync=60`, `reports_spam=20`.
- `RATE_LIMIT_FAIL_CLOSED_SCOPES=auth_verify,sms_analyze,device_register,consent_change,reports_spam`

---

## 3. Local Development (Docker Compose & Startup Commands)

```powershell
# Start Redis 7 locally (bound to 127.0.0.1:6379 only)
docker compose up -d redis

# Start FastAPI API server
python -m uvicorn backend.app.main:app --reload

# Start ARQ background worker (separate terminal)
python -m arq backend.app.workers.worker.WorkerSettings

# Stop Redis
docker compose stop redis
```

---

## 4. Cache Key Namespaces, Privacy & Invalidation Strategy

| Namespace | Contents | TTL | Invalidated On |
| --- | --- | --- | --- |
| `loanshield:user:{user_id}:profile` | Basic `AuthVerifyResponse` | 300s | Profile updates |
| `loanshield:user:{user_id}:devices:{all\|active}` | User device list metadata | 180s | `POST /devices/register`, `DELETE /devices/{id}` |
| `loanshield:user:{user_id}:consent:{type}:{device\|account}` | Read-only latest consent status | 30s | `POST /consent/grant`, `POST /consent/revoke`, `DELETE /devices/{id}` |
| `loanshield:user:{user_id}:analytics:{kind}:{start}:{end}` | User dashboard stats | 120s | `POST /sms/analyze`, `POST /sms/sync`, `POST /reports/spam`, worker analytics task |
| `loanshield:message:{message_id}:analysis` | Non-PII scan metadata only | 600s | Detection result updates |

- **Strict privacy rules:** Raw SMS bodies, OTP values, access tokens, passwords, and privileged keys are **never** cached. `CacheService.set_json` rejects forbidden key markers.
- **Authoritative consent:** `POST /api/v1/sms/analyze` and `POST /api/v1/sms/sync` **always** verify consent directly against Supabase PostgreSQL.
- **Non-blocking invalidation:** Prefix deletion uses `SCAN` (`scan_iter`), never `KEYS *`.

---

## 5. Atomic Rate Limiting & Outage Policy

Implemented in `backend/app/core/rate_limiter.py` via a single Redis Lua script (`ZREMRANGEBYSCORE`, `ZCARD`, `ZADD`, `PEXPIRE`) with unique `timestamp_ms:uuid` members so concurrent requests across distributed API workers cannot race.

- Authenticated routes key by `loanshield:rl:{scope}:user:{user_id}` (verified JWT identity only).
- Unauthenticated routes key by `loanshield:rl:{scope}:ip:{client_ip}`.
- Exceeded requests return HTTP `429` with `Retry-After` header.
- **Outage policy:**
  - **Fail-closed (`503 rate_limiter_unavailable`):** `auth_verify`, `sms_analyze`, `device_register`, `consent_change`, `reports_spam`.
  - **Fail-open (logged warning):** `sms_sync` (so legitimate Android sync degrades gracefully during transient Redis issues).
  - **Explicitly disabled:** `REDIS_ENABLED=false` or `REDIS_RATE_LIMIT_ENABLED=false`.

---

## 6. Background Jobs, Retries & Idempotency

Implemented in `backend/app/workers/` using ARQ:
1. `process_sms_sync_job` (`SmsSyncJobPayload` — message IDs only, no SMS bodies)
2. `process_detection_result_job` (`DetectionResultJobPayload`)
3. `aggregate_user_analytics_job` (`AnalyticsAggregationJobPayload`)
4. `cleanup_expired_cache_job` (`CacheCleanupJobPayload`, cron daily 03:00 UTC)
5. `prepare_notification_job` (`NotificationJobPayload`)
6. `run_scheduled_maintenance_job` (`MaintenanceJobPayload`, cron hourly)

- **Semantics:** At-least-once delivery with bounded exponential backoff (`min(5 * 2^(attempt-1), 120)` seconds, max `3` tries).
- **Idempotency:** Redis completion marker `loanshield:job:done:{idempotency_key}` (`EX 86400`) skips already-completed retries safely.
- **Failure honesty:** If Redis or ARQ is down/disabled, `JobQueueService.enqueue()` raises HTTP `503 job_queue_unavailable` instead of silently dropping jobs or claiming completion.

---

## 7. Health Monitoring

- `GET /health` — Process liveness only (`healthy`, `LoanShield AI API`, `v1`).
- `GET /health/ready` — Real dependency probes for `supabase_auth`, `redis`, `job_queue`, and `ai_service` (`503` if Supabase Auth or enabled Redis is unavailable).

---

## 8. Testing

```powershell
# Unit, security, integration & mocked Redis tests
.\.venv\Scripts\python.exe -m pytest backend/tests/unit backend/tests/security backend/tests/integration backend/tests/redis -v

# Optional live Redis test (requires Docker / local Redis running)
$env:RUN_LIVE_REDIS_TESTS="1"
.\.venv\Scripts\python.exe -m pytest backend/tests/redis -v
```
