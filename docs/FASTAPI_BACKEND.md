# LoanShield AI — FastAPI Backend & Frontend Integration Guide

> **Owner:** Member 1 | **Implementation:** 02/06 | **Branch:** `backend-core`  
> **Foundation:** Reuses `backend/supabase_core/` (Implementation 01) for config, JWT/JWKS auth, clients, and RLS-scoped repositories.

---

## 1. Local & Production Startup

```bash
# Development (from repository root)
uvicorn backend.app.main:app --reload --port 8000

# Production / Render
uvicorn backend.app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers
```

Note: The legacy supporting evaluation backend remains intact at `backend.main:app` and is **not** modified.

---

## 2. API Endpoints Overview

- **API Base URL:** `http://127.0.0.1:8000/api/v1` (or your deployed Render HTTPS URL + `/api/v1`)
- **Authentication Header:** `Authorization: Bearer <supabase_access_token>` (required on all `/api/v1/*` routes)
- **OpenAPI Docs:** `/docs` and `/redoc`

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/health` | No | Process liveness check (`status`, `service`, `version`) |
| `GET` | `/health/ready` | No | Real dependency probe against Supabase Auth & AI service (`200` / `503`) |
| `POST` | `/api/v1/auth/verify` | Bearer JWT | Verifies Supabase session and returns basic profile info |
| `POST` | `/api/v1/auth/logout` | Bearer JWT | Attempts Supabase session revocation and reports stateless JWT semantics honestly |
| `POST` | `/api/v1/devices/register` | Bearer JWT | Registers a device (SHA-256 identifier hash, rejects `user_id` extra field) |
| `GET` | `/api/v1/devices` | Bearer JWT | Lists caller's devices (`?active_only=true\|false`) |
| `GET` | `/api/v1/devices/{device_id}` | Bearer JWT | Gets one caller-owned device (`404` if missing or owned by another user) |
| `DELETE` | `/api/v1/devices/{device_id}` | Bearer JWT | Deletes/revokes a caller-owned device |
| `POST` | `/api/v1/consent/grant` | Bearer JWT | Appends explicit consent grant (`consent_type`, `consent_version`, optional `device_id`) |
| `POST` | `/api/v1/consent/revoke` | Bearer JWT | Appends explicit consent revocation |
| `GET` | `/api/v1/consent/status` | Bearer JWT | Latest consent status (`?consent_type=sms_processing&device_id=...`) |
| `POST` | `/api/v1/sms/analyze` | Bearer JWT + Consent | Verifies active device ownership, explicit consent, rate limit, calls AI contract (`503` if unconfigured), stores minimized metadata & scan result |
| `POST` | `/api/v1/sms/sync` | Bearer JWT + Consent | Idempotently syncs up to 100 minimized SMS items (UUIDv5 derived from `user_id + client_message_id` or dedup by `sender_hash + received_at + device_id`) |
| `GET` | `/api/v1/sms/history` | Bearer JWT | Paginated history (`limit`, `offset`, `start_date`, `end_date`) with batched latest scan summary |
| `GET` | `/api/v1/sms/{message_id}` | Bearer JWT | Single message detail + latest scan summary (caller-owned only) |
| `GET` | `/api/v1/analytics/overview` | Bearer JWT | Real DB counts (messages, scans, quarantined, review, allowed, spam/scam, reports, blocked senders) |
| `GET` | `/api/v1/analytics/detections` | Bearer JWT | Classification & decision breakdown + average risk score & confidence |
| `GET` | `/api/v1/analytics/trends` | Bearer JWT | Daily scan/classification/quarantine buckets (`start_date`, `end_date`) |
| `POST` | `/api/v1/reports/spam` | Bearer JWT | Reports a caller-owned message (`409` on duplicate `(user, message, category)`) |
| `GET` | `/api/v1/reports` | Bearer JWT | Lists caller's submitted spam reports |

---

## 3. Uniform Error Response Format

Every error returns JSON with no stack traces, credentials, or echoed SMS payloads:

```json
{
  "error_code": "consent_required",
  "message": "Explicit 'sms_processing' consent is required before performing this action.",
  "request_id": "a1b2c3d4e5f6..."
}
```

Status codes: `400`, `401`, `403`, `404`, `409`, `413`, `422`, `429`, `500`, `503`, `504`.

---

## 4. AI Service Integration Contract (Member 1 ↔ Member 2)

Defined in `backend/app/integrations/ai_client.py`:

```python
async def analyze_message(self, message: str, metadata: dict[str, Any]) -> AnalysisResult: ...
```

Expected response schema (`AnalysisResult`):

```json
{
  "classification": "spam",
  "confidence": 0.94,
  "risk_score": 88,
  "decision": "quarantine",
  "reasons": ["Suspicious financial request"],
  "model_version": "loanshield-v1"
}
```

- Valid classifications: `spam | legitimate | suspicious | scam`.
- Valid decisions: `allow | review | quarantine`.
- `confidence` in `[0.0, 1.0]`, `risk_score` integer in `[0, 100]`.
- When `AI_SERVICE_URL` is unset, `UnavailableAIServiceClient` raises HTTP `503` (`ai_service_unavailable`) instead of fabricating results.
- Member 2 can integrate either by hosting an HTTP service (`AI_SERVICE_URL`) matching `POST /analyze` + `GET /health`, or by providing an adapter wired into `get_ai_service`.

---

## 5. Existing React Frontend Integration Notes

The existing frontend (`src/pages/SettingsPage.tsx`) currently reads `VITE_SUPPORTING_API_URL` (`http://127.0.0.1:8000`) to query the legacy evaluation backend's `/health` and `/api/v1/evaluation/summary`.
No frontend files were modified in Implementation 02. When connecting the web dashboard to this API:
- Add a separate env var (e.g., `VITE_API_BASE_URL`) pointing at this FastAPI service.
- Pass the Supabase Auth access token in `Authorization: Bearer <access_token>`.
- Add the deployed frontend origin (e.g., `https://mgowthamkumar.github.io`) to `CORS_ORIGINS`.

---

## 6. Render Deployment Instructions

1. Create a new **Web Service** on Render pointing to branch `backend-core` (or `main` once reviewed and merged by the team).
2. **Option A — Docker:** Set Dockerfile path to `backend/Dockerfile`, Docker context to `.` (repository root).
3. **Option B — Native Python:**
   - Build command: `pip install -r backend/requirements.txt`
   - Start command: `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT --proxy-headers`
4. Set **Health Check Path** to `/health` (liveness) and monitor `/health/ready` for dependency health.
5. Configure environment variables (`ENVIRONMENT=production`, `DEBUG=false`, explicit `CORS_ORIGINS`, `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `DATABASE_URL`, optional `AI_SERVICE_URL` & `AI_SERVICE_API_KEY`).

---

## 7. Security & Rate Limiting Notes

- **CORS:** Wildcard `*` and `DEBUG=true` are rejected at startup when `ENVIRONMENT=production`.
- **Rate Limiting:** Pluggable `RateLimiter` protocol (`backend/app/core/middleware.py`). Defaults to a thread-safe in-memory sliding window per user/IP (ready to swap for Redis in Implementation 03).
- **Headers & Limits:** `X-Request-ID`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on `/api/*`, and `MAX_REQUEST_BODY_BYTES` enforcement (`413`).
- **Logout honesty:** Supabase session revocation does not instantaneously invalidate already-issued stateless JWTs unless `SUPABASE_AUTH_VERIFY_REMOTE=true` is enabled; `/api/v1/auth/logout` reports `session_revoked` and an explicit note.
