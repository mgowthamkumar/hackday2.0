"""Service layer for Real Gmail Inbox Sync, encrypted token storage & dual-axis AI analysis.

Reuses existing LoanShield AI infrastructure with zero duplication:
  - ``MessageCryptoBox`` (AES-256-GCM envelope encryption for tokens & email bodies)
  - ``AIServiceClient`` (Member 2's deployed Unified AI Risk Engine on ``AI_SERVICE_URL``)
  - ``GmailClassifier`` (pure-Python 16-category dual-axis classifier trained strictly on train.csv)
  - ``url_security_service`` (pure-Python URL & phishing detection fallback)
  - ``GmailBackgroundCoordinator`` (deduplicated batch sync, auto-analysis & retry backoff)
  - ``LocalRiskAdapter`` fallback (only when HTTP AI is unset and sklearn is installed)
  - ``derive_idempotent_message_id`` (deterministic per-user UUIDv5)
  - ``supabase_auth_proxy`` HMAC signing & PKCE utilities
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from uuid import UUID, uuid4

from backend.app.config import AppSettings
from backend.app.core.crypto import MessageCryptoBox
from backend.app.core.exceptions import ApiError
from backend.app.integrations.ai_client import AIServiceClient, AnalysisResult
from backend.app.integrations.gmail_client import (
    GmailApiClient,
    ParsedGmailMessage,
    _extract_urls,
)
from backend.app.integrations.supabase import SupabaseDataAdapter, derive_idempotent_message_id
from backend.app.integrations.supabase_auth_proxy import (
    generate_pkce_pair,
    resolve_frontend_url,
    sanitize_return_route,
    sign_pkce_state,
    verify_pkce_state,
)
from backend.app.schemas.gmail import (
    GmailAnalyticsResponse,
    GmailCategoriesResponse,
    GmailCategoryCounts,
    GmailCategoryFilter,
    GmailCategoryInfo,
    GmailClassification,
    GmailDisconnectResponse,
    GmailMessageDeleteResponse,
    GmailMessageDetailResponse,
    GmailMessageListItem,
    GmailMessageListResponse,
    GmailReclassifyResponse,
    GmailRetryFailedResponse,
    GmailSecurityFilter,
    GmailStatusResponse,
    GmailSyncProgressResponse,
    GmailSyncResponse,
    GmailSyncScope,
)
from backend.app.services.gmail_classifier import (
    GmailClassificationResult,
    analyze_url_security,
    get_gmail_classifier,
)
from backend.app.services.gmail_pipeline import (
    MAX_ANALYSIS_ATTEMPTS,
    compute_message_content_hash,
    compute_next_retry_at,
    compute_retry_delay_seconds,
    get_gmail_coordinator,
    run_url_security_fallback,
)
from backend.app.services.gmail_taxonomy import (
    CATEGORY_BY_KEY,
    CATEGORY_KEYS,
    DATASET_VERSION,
    GMAIL_CATEGORIES,
    score_to_security_band,
)
from backend.supabase_core import NotFoundError
from backend.supabase_core.exceptions import ConfigurationError
from backend.supabase_core.repositories import _first_row, _map_db_error, _rows

logger = logging.getLogger("loanshield.api.gmail_service")

_OAUTH_STATE_TTL_SECONDS = 600
_SYNC_BATCH_SIZE = 25
_IN_QUERY_CHUNK = 200
_LEGACY_LIST_COLS = (
    "id,gmail_message_id,thread_id,sender_name,sender_email,sender_domain,"
    "subject,snippet,has_attachments,received_at,analyzed_at,classification,"
    "risk_score,analysis_status,suspicious_sender,suspicious_links,model_version"
)
_CAT_LIST_COLS = (
    f"{_LEGACY_LIST_COLS},"
    "primary_category,subcategory,security_classification,ai_confidence,"
    "is_unread,needs_review,dataset_version"
)
_EXTENDED_LIST_COLS = (
    f"{_CAT_LIST_COLS},"
    "analysis_attempts,next_retry_at,last_error_code,content_hash"
)
_CAT_MSG_COLUMNS = frozenset({
    "primary_category",
    "subcategory",
    "security_classification",
    "ai_confidence",
    "dataset_match_info",
    "extracted_urls",
    "auth_results",
    "is_unread",
    "needs_review",
    "dataset_version",
})
_RETRY_MSG_COLUMNS = frozenset({
    "analysis_attempts",
    "next_retry_at",
    "last_error_code",
    "content_hash",
})
_ALL_OPTIONAL_MSG_COLUMNS = _CAT_MSG_COLUMNS | _RETRY_MSG_COLUMNS
_OPTIONAL_CONN_COLUMNS = frozenset({"last_discovered_count", "last_sync_mode"})


class _OAuthNonceStore:
    """Single-use PKCE verifier store (thread-safe in-memory with TTL; Redis used when available)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[str, float]] = {}

    def put(self, nonce: str, verifier: str, ttl_seconds: int = _OAUTH_STATE_TTL_SECONDS) -> None:
        now = time.time()
        with self._lock:
            expired = [k for k, (_, exp) in self._entries.items() if exp < now]
            for k in expired:
                self._entries.pop(k, None)
            self._entries[nonce] = (verifier, now + ttl_seconds)

    def pop(self, nonce: str) -> Optional[str]:
        now = time.time()
        with self._lock:
            item = self._entries.pop(nonce, None)
        if item is None:
            return None
        verifier, exp = item
        return verifier if exp >= now else None


_nonce_store = _OAuthNonceStore()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(val: Any) -> Optional[datetime]:
    if val is None or isinstance(val, datetime):
        return val
    try:
        return datetime.fromisoformat(str(val).replace("Z", "+00:00"))
    except ValueError:
        return None


def _is_missing_column_error(exc: Exception, columns: frozenset[str] = _ALL_OPTIONAL_MSG_COLUMNS) -> bool:
    """Detect Postgres/PostgREST missing-column errors prior to additive migrations."""
    msg = str(exc).lower()
    if "42703" in msg or "pgrst204" in msg:
        return True
    if ("column" in msg and "does not exist" in msg) or "could not find the" in msg:
        return any(col in msg for col in columns)
    return False


def _is_check_constraint_analyzing_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return "analysis_status_chk" in msg or ("check constraint" in msg and "analyzing" in msg)


def _strip_columns(payload: dict[str, Any], cols: frozenset[str]) -> dict[str, Any]:
    return {k: v for k, v in payload.items() if k not in cols}


def _identify_suspicious_links(urls: list[str], sender_domain: Optional[str]) -> list[str]:
    flagged, _ = analyze_url_security(urls, sender_domain)
    return flagged


def _map_ai_result_to_gmail_class(
    result: AnalysisResult,
    *,
    suspicious_links: list[str],
    suspicious_sender: bool,
) -> tuple[GmailClassification, int]:
    score = max(0, min(100, int(result.risk_score)))
    if result.classification == "scam" or result.decision == "quarantine" or score >= 70:
        return "HIGH_RISK", score
    if result.classification == "spam":
        return "SPAM", max(score, 50) if score < 50 else score
    if result.classification == "suspicious" or score >= 30 or suspicious_links or suspicious_sender:
        return "SUSPICIOUS", max(score, 30) if (suspicious_links or suspicious_sender) and score < 30 else score
    return "SAFE", score


def _build_analysis_input(msg: ParsedGmailMessage) -> str:
    parts: list[str] = []
    if msg.subject:
        parts.append(f"Subject: {msg.subject}")
    if msg.sender_name or msg.sender_email:
        sender_txt = f"{msg.sender_name or ''} <{msg.sender_email or ''}>".strip()
        parts.append(f"From: {sender_txt}")
    if msg.sender_mismatch and msg.reply_to_domain:
        parts.append(f"Reply-To domain mismatch: {msg.reply_to_domain}")
    body = (msg.body_text or msg.snippet or "").strip()
    if body:
        parts.append(body[:3200])
    if msg.urls:
        parts.append("Links: " + " ".join(msg.urls[:10]))
    return "\n".join(parts)[:4000]


def _default_actions(classification: GmailClassification) -> list[str]:
    if classification == "HIGH_RISK":
        return [
            "Do not click any links, download attachments, or reply to this email.",
            "Never share OTPs, bank PINs, passwords, or Aadhaar/PAN details.",
            "Verify directly through your bank's official app or customer care number.",
        ]
    if classification == "SPAM":
        return [
            "Ignore or delete this unsolicited email.",
            "Avoid clicking links or paying any upfront processing fees.",
        ]
    if classification == "SUSPICIOUS":
        return [
            "Check the sender's full email domain carefully before taking any action.",
            "Confirm requests directly on the official website or app instead of clicking links.",
        ]
    if classification == "PENDING_ANALYSIS":
        return [
            "Automated analysis is currently pending; treat this message cautiously until analyzed.",
        ]
    return [
        "No strong fraud indicators were found, though you should still verify unexpected payment requests.",
    ]


def _risk_band_key(score: int) -> str:
    s = max(0, min(100, int(score)))
    if s <= 20:
        return "0-20"
    if s <= 40:
        return "21-40"
    if s <= 60:
        return "41-60"
    if s <= 80:
        return "61-80"
    return "81-100"


def _format_cloud_ai_failure_note(
    error_code: str,
    error_name: str,
    fallback_label: str,
    *,
    sklearn_err_code: Optional[str] = None,
) -> str:
    if error_code == "ai_service_endpoint_missing":
        prefix = "External cloud AI endpoint unavailable (HTTP 404 — /api/v1/ai-risk/analyze not mounted on AI_SERVICE_URL)"
    elif error_code == "ai_service_auth_failed":
        prefix = "External cloud AI rejected authentication (HTTP 401/403 — check AI_SERVICE_API_KEY vs AI service JWT secret)"
    elif error_code == "ai_service_rate_limited":
        prefix = "External cloud AI rate limit exceeded (HTTP 429)"
    elif error_code == "ai_service_error":
        prefix = "External cloud AI returned a server error (HTTP 5xx)"
    elif error_code in {"AIServiceTimeoutError", "TimeoutError"} or error_name in {"AIServiceTimeoutError", "TimeoutError"}:
        prefix = "External cloud AI request timed out"
    else:
        prefix = f"External cloud AI temporarily unavailable ({error_name})"
    suffix = f" [local ML bundle skipped: {sklearn_err_code}]" if sklearn_err_code else ""
    return f"{prefix}; analyzed using {fallback_label}.{suffix}"


def _legacy_security_fallback(row: dict[str, Any]) -> str:
    sec = row.get("security_classification")
    if sec:
        return str(sec)
    cls = str(row.get("classification") or "PENDING_ANALYSIS")
    if cls == "SPAM":
        return "MODERATE_RISK"
    if cls in {"SAFE", "SUSPICIOUS", "HIGH_RISK", "PENDING_ANALYSIS"}:
        return cls
    return "PENDING_ANALYSIS"


def _labels_for_scope(scope: GmailSyncScope) -> Optional[tuple[str, ...]]:
    return ("INBOX",) if scope == "inbox" else None


def _is_row_analyzed(row: dict[str, Any]) -> bool:
    return (
        str(row.get("classification") or "PENDING_ANALYSIS") != "PENDING_ANALYSIS"
        and str(row.get("analysis_status") or "pending") in {"complete", "partial"}
    )


def _is_row_pending(row: dict[str, Any]) -> bool:
    status = str(row.get("analysis_status") or "pending")
    cls = str(row.get("classification") or "PENDING_ANALYSIS")
    return cls == "PENDING_ANALYSIS" or status in {"pending", "unavailable"}


def _is_row_failed(row: dict[str, Any]) -> bool:
    return str(row.get("analysis_status") or "") == "failed"


class GmailService:
    """Orchestrates user-scoped Gmail OAuth, full pagination sync, auto-analysis & retries."""

    def __init__(
        self,
        *,
        settings: AppSettings,
        gmail_client: GmailApiClient,
        ai_client: AIServiceClient,
        crypto_box: Optional[MessageCryptoBox] = None,
    ) -> None:
        self._settings = settings
        self._gmail = gmail_client
        self._ai = ai_client
        self._crypto = crypto_box or MessageCryptoBox(environment=settings.environment)
        self._classifier = get_gmail_classifier()
        self._coordinator = get_gmail_coordinator()

    # ------------------------------------------------------------------
    # OAuth Connection Lifecycle (Reusing existing Google OAuth credentials)
    # ------------------------------------------------------------------
    async def start_oauth(
        self,
        *,
        user_id: UUID,
        redirect_uri: str,
        preferred_frontend_url: Optional[str] = None,
        return_to: str = "/real-messages",
        redis_client: Optional[Any] = None,
    ) -> str:
        if not self._gmail.is_configured:
            raise ApiError(
                "Google OAuth credentials are not configured on the backend.",
                code="gmail_oauth_unconfigured",
                status_code=503,
            )
        frontend_url = resolve_frontend_url(self._settings, preferred=preferred_frontend_url)
        safe_return = sanitize_return_route(return_to)
        verifier, challenge = generate_pkce_pair()
        nonce = secrets.token_urlsafe(24)

        stored_in_redis = False
        if redis_client is not None:
            try:
                await redis_client.setex(f"loanshield:gmail_pkce:{nonce}", _OAUTH_STATE_TTL_SECONDS, verifier)
                stored_in_redis = True
            except Exception:
                stored_in_redis = False
        if not stored_in_redis:
            _nonce_store.put(nonce, verifier, ttl_seconds=_OAUTH_STATE_TTL_SECONDS)

        signed_state = sign_pkce_state(
            {
                "uid": str(user_id),
                "n": nonce,
                "f": frontend_url,
                "r": safe_return,
                "exp": time.time() + _OAUTH_STATE_TTL_SECONDS,
            },
            self._settings,
        )
        return self._gmail.build_authorize_url(
            redirect_uri=redirect_uri,
            state=signed_state,
            code_challenge=challenge,
        )

    async def handle_oauth_callback(
        self,
        *,
        code: Optional[str],
        state_token: Optional[str],
        error: Optional[str],
        redirect_uri: str,
        admin_client: Optional[Any],
        redis_client: Optional[Any] = None,
    ) -> tuple[str, str]:
        """Return ``(frontend_url, query_suffix)`` after saving encrypted Gmail tokens."""
        state = verify_pkce_state(state_token, self._settings)
        frontend_url = resolve_frontend_url(
            self._settings,
            preferred=str(state.get("f")) if state and state.get("f") else None,
        )
        return_route = sanitize_return_route(str(state.get("r")) if state else "/real-messages")

        if error:
            return frontend_url, f"#{return_route}?gmail=error&reason=access_denied"
        if not code or not state or not state.get("uid") or not state.get("n"):
            return frontend_url, f"#{return_route}?gmail=error&reason=invalid_state"
        if admin_client is None:
            return frontend_url, f"#{return_route}?gmail=error&reason=server_unconfigured"

        nonce = str(state["n"])
        verifier: Optional[str] = None
        if redis_client is not None:
            try:
                raw = await redis_client.get(f"loanshield:gmail_pkce:{nonce}")
                if raw:
                    verifier = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else str(raw)
                    await redis_client.delete(f"loanshield:gmail_pkce:{nonce}")
            except Exception:
                verifier = None
        if not verifier:
            verifier = _nonce_store.pop(nonce)
        if not verifier:
            return frontend_url, f"#{return_route}?gmail=error&reason=state_expired"

        try:
            user_id = UUID(str(state["uid"]))
        except ValueError:
            return frontend_url, f"#{return_route}?gmail=error&reason=invalid_state"

        try:
            tokens = await self._gmail.exchange_code(
                code=code,
                code_verifier=verifier,
                redirect_uri=redirect_uri,
            )
            access_token = str(tokens["access_token"])
            refresh_token = str(tokens["refresh_token"]).strip() if tokens.get("refresh_token") else None
            expires_in = int(tokens.get("expires_in") or 3600)
            expires_at = _utc_now() + timedelta(seconds=max(60, expires_in))
            scope = str(tokens.get("scope") or "").strip()[:500] or None
            gmail_email = await self._gmail.get_profile_email(access_token)

            access_ct = self._crypto.encrypt(
                access_token,
                user_id=user_id,
                message_id=derive_idempotent_message_id(user_id, "gmail_access_token"),
            )
            existing_res = (
                admin_client.table("gmail_connections")
                .select("refresh_token_ciphertext")
                .eq("user_id", str(user_id))
                .limit(1)
                .execute()
            )
            existing_row = _first_row(existing_res)
            if refresh_token:
                refresh_ct = self._crypto.encrypt(
                    refresh_token,
                    user_id=user_id,
                    message_id=derive_idempotent_message_id(user_id, "gmail_refresh_token"),
                )
            else:
                refresh_ct = (existing_row or {}).get("refresh_token_ciphertext")

            record = {
                "user_id": str(user_id),
                "gmail_email": gmail_email,
                "status": "connected",
                "access_token_ciphertext": access_ct,
                "refresh_token_ciphertext": refresh_ct,
                "token_expires_at": expires_at.isoformat(),
                "scope": scope,
                "last_sync_error": None,
                "updated_at": _utc_now().isoformat(),
            }
            if existing_row is not None:
                admin_client.table("gmail_connections").update(record).eq("user_id", str(user_id)).execute()
            else:
                admin_client.table("gmail_connections").insert(record).execute()
        except ConfigurationError:
            logger.error("LOANSHIELD_MESSAGE_ENCRYPTION_KEY missing; cannot store Gmail tokens.")
            return frontend_url, f"#{return_route}?gmail=error&reason=encryption_unconfigured"
        except ApiError:
            return frontend_url, f"#{return_route}?gmail=error&reason=oauth_exchange_failed"
        except Exception as exc:
            logger.warning("Gmail OAuth callback storage failed: %s", type(exc).__name__)
            return frontend_url, f"#{return_route}?gmail=error&reason=storage_failed"

        return frontend_url, f"#{return_route}?gmail=connected"

    def get_status(self, *, user_id: UUID, adapter: SupabaseDataAdapter) -> GmailStatusResponse:
        row = self._get_connection_row(user_id=user_id, adapter=adapter)
        if row is None:
            return GmailStatusResponse(
                configured=self._gmail.is_configured,
                status="disconnected",
                gmail_email=None,
                last_synced_at=None,
                last_sync_error=None,
                has_more=False,
                last_discovered_count=0,
                last_sync_mode=None,
            )
        return GmailStatusResponse(
            configured=self._gmail.is_configured,
            status=str(row.get("status") or "disconnected"),  # type: ignore[arg-type]
            gmail_email=row.get("gmail_email"),
            last_synced_at=_parse_dt(row.get("last_synced_at")),
            last_sync_error=row.get("last_sync_error"),
            has_more=bool(row.get("next_page_token")),
            last_discovered_count=int(row.get("last_discovered_count") or 0),
            last_sync_mode=row.get("last_sync_mode"),
        )

    async def disconnect(self, *, user_id: UUID, adapter: SupabaseDataAdapter) -> GmailDisconnectResponse:
        row = self._get_connection_row(user_id=user_id, adapter=adapter)
        if row is not None:
            token_to_revoke = None
            if row.get("refresh_token_ciphertext"):
                token_to_revoke = self._crypto.decrypt(
                    str(row["refresh_token_ciphertext"]),
                    user_id=user_id,
                    message_id=derive_idempotent_message_id(user_id, "gmail_refresh_token"),
                )
            elif row.get("access_token_ciphertext"):
                token_to_revoke = self._crypto.decrypt(
                    str(row["access_token_ciphertext"]),
                    user_id=user_id,
                    message_id=derive_idempotent_message_id(user_id, "gmail_access_token"),
                )
            if token_to_revoke:
                await self._gmail.revoke_token(token_to_revoke)
            try:
                (
                    adapter.client.table("gmail_connections")
                    .update(
                        {
                            "status": "disconnected",
                            "access_token_ciphertext": None,
                            "refresh_token_ciphertext": None,
                            "token_expires_at": None,
                            "next_page_token": None,
                            "last_sync_error": None,
                            "updated_at": _utc_now().isoformat(),
                        }
                    )
                    .eq("user_id", str(user_id))
                    .execute()
                )
            except Exception as exc:
                raise _map_db_error(exc, context="gmail_disconnect") from exc
        return GmailDisconnectResponse(disconnected=True, status="disconnected")

    # ------------------------------------------------------------------
    # Full Pagination Sync, Backfill & Automatic Background Analysis
    # ------------------------------------------------------------------
    async def start_background_sync(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        sync_all: bool = True,
        max_results: int = 500,
        scope: GmailSyncScope = "all",
        job_queue: Optional[Any] = None,
    ) -> GmailSyncResponse:
        """Start a non-blocking, deduplicated background sync + auto-analysis job."""
        conn = self._get_connection_row(user_id=user_id, adapter=adapter)
        if conn is None or conn.get("status") == "disconnected":
            raise ApiError(
                "Gmail inbox is not connected yet. Connect Gmail first.",
                code="gmail_not_connected",
                status_code=400,
            )

        job_id = f"gm-sync-{uuid4().hex[:12]}"
        mode = "all" if sync_all else "new"
        started = self._coordinator.start_sync_task(
            user_id,
            job_id=job_id,
            mode=mode,
            coro_factory=lambda: self.sync_inbox(
                user_id=user_id,
                adapter=adapter,
                max_results=max_results,
                load_more=False,
                sync_all=sync_all,
                scope=scope,
                job_queue=job_queue,
                _job_id=job_id,
            ),
        )
        prog = self._coordinator.get_progress(user_id)
        return GmailSyncResponse(
            synced_count=prog.saved,
            skipped_count=prog.skipped_duplicates,
            failed_count=prog.failed_fetch,
            has_more=bool(conn.get("next_page_token")),
            last_synced_at=_parse_dt(conn.get("last_synced_at")),
            total_discovered=prog.total_discovered,
            fetched_count=prog.fetched,
            saved_count=prog.saved,
            pages_fetched=prog.pages_fetched,
            truncated=prog.truncated,
            status="running" if started else "already_running",
            job_id=prog.job_id or job_id,
        )

    async def sync_inbox(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        max_results: int = 500,
        load_more: bool = False,
        sync_all: bool = False,
        scope: GmailSyncScope = "all",
        job_queue: Optional[Any] = None,
        _job_id: Optional[str] = None,
    ) -> GmailSyncResponse:
        conn = self._get_connection_row(user_id=user_id, adapter=adapter)
        if conn is None or conn.get("status") == "disconnected":
            raise ApiError(
                "Gmail inbox is not connected yet. Connect Gmail first.",
                code="gmail_not_connected",
                status_code=400,
            )

        access_token = await self._ensure_valid_access_token(user_id=user_id, conn=conn, adapter=adapter)
        page_token = str(conn["next_page_token"]).strip() if load_more and conn.get("next_page_token") else None
        label_ids = _labels_for_scope(scope)
        mode = "all" if sync_all else "new"
        job_id = _job_id or f"gm-sync-{uuid4().hex[:12]}"
        started_iso = _utc_now().isoformat()

        self._coordinator.update_progress(
            user_id,
            job_id=job_id,
            sync_status="running",
            sync_mode=mode,
            total_discovered=0,
            fetched=0,
            saved=0,
            skipped_duplicates=0,
            failed_fetch=0,
            pages_fetched=0,
            truncated=False,
            started_at=started_iso,
            completed_at=None,
            last_error=None,
        )

        try:
            if sync_all:
                msg_ids, pages_fetched, truncated = await self._gmail.list_all_message_ids(
                    access_token,
                    page_size=min(500, max(50, max_results)),
                    max_pages=50,
                    label_ids=label_ids,
                )
                next_page_token = None
            else:
                msg_ids, next_page_token = await self._gmail.list_message_ids(
                    access_token,
                    max_results=max_results,
                    page_token=page_token,
                    label_ids=label_ids,
                )
                pages_fetched = 1
                truncated = False
        except ApiError as exc:
            status_val = "auth_expired" if exc.code == "gmail_auth_expired" else "error"
            self._mark_connection_error(user_id=user_id, adapter=adapter, status=status_val, error=exc.message)
            self._coordinator.update_progress(
                user_id,
                sync_status="failed",
                last_error=exc.message[:200],
                completed_at=_utc_now().isoformat(),
            )
            raise

        total_discovered = len(msg_ids)
        self._coordinator.update_progress(
            user_id,
            total_discovered=total_discovered,
            pages_fetched=pages_fetched,
            truncated=truncated,
        )

        existing_ids = self._fetch_existing_gmail_ids(user_id=user_id, adapter=adapter, msg_ids=msg_ids)
        new_ids = [gm_id for gm_id in msg_ids if gm_id not in existing_ids]
        skipped = len(msg_ids) - len(new_ids)
        self._coordinator.update_progress(user_id, skipped_duplicates=skipped)

        fetched_count = 0
        saved_count = 0
        failed_count = 0
        analyzed_now = 0
        pending_now = 0
        saved_message_uuids: list[UUID] = []
        auth_expired_error: Optional[ApiError] = None
        sem = asyncio.Semaphore(5)

        async def _fetch_and_analyze(gm_id: str) -> tuple[Optional[dict[str, Any]], Optional[ApiError]]:
            nonlocal fetched_count
            async with sem:
                try:
                    parsed = await self._gmail.get_message_full(access_token, gm_id)
                    fetched_count += 1
                    row_id = derive_idempotent_message_id(user_id, f"gmail:{parsed.gmail_message_id}")
                    self._coordinator.claim_message(user_id, str(row_id))
                    try:
                        analysis = await self._analyze_gmail_message(parsed, user_id=user_id)
                    finally:
                        self._coordinator.release_message(user_id, str(row_id))
                    body_ct = (
                        self._crypto.encrypt(parsed.body_text, user_id=user_id, message_id=row_id)
                        if parsed.body_text
                        else None
                    )
                    content_hash = compute_message_content_hash(
                        sender_email=parsed.sender_email,
                        subject=parsed.subject,
                        body_text=parsed.body_text or parsed.snippet or "",
                    )
                    insert_row = {
                        "id": str(row_id),
                        "user_id": str(user_id),
                        "gmail_message_id": parsed.gmail_message_id,
                        "thread_id": parsed.thread_id,
                        "sender_name": parsed.sender_name,
                        "sender_email": parsed.sender_email,
                        "sender_domain": parsed.sender_domain,
                        "subject": parsed.subject,
                        "snippet": parsed.snippet,
                        "body_ciphertext": body_ct,
                        "has_attachments": parsed.has_attachments,
                        "received_at": parsed.received_at.isoformat(),
                        "analyzed_at": (
                            _utc_now().isoformat()
                            if analysis["analysis_status"] in {"complete", "partial"}
                            else None
                        ),
                        "is_unread": bool(parsed.is_unread),
                        "content_hash": content_hash,
                        **analysis,
                    }
                    return insert_row, None
                except ApiError as exc:
                    return None, exc
                except Exception as exc:
                    logger.warning("Failed to fetch/analyze Gmail message (%s).", type(exc).__name__)
                    return None, ApiError("Message sync error.", code="gmail_message_error", status_code=500)

        # Process in memory-safe batches of 25 so large mailboxes (500–5000+) never OOM Render.
        for start in range(0, len(new_ids), _SYNC_BATCH_SIZE):
            chunk = new_ids[start : start + _SYNC_BATCH_SIZE]
            results = await asyncio.gather(*(_fetch_and_analyze(gm_id) for gm_id in chunk))
            for insert_row, err in results:
                if err is not None:
                    if err.code == "gmail_auth_expired" and auth_expired_error is None:
                        auth_expired_error = err
                    failed_count += 1
                    continue
                if insert_row is None:
                    failed_count += 1
                    continue
                try:
                    self._upsert_message_safe(adapter=adapter, payload=insert_row)
                    saved_count += 1
                    saved_message_uuids.append(UUID(str(insert_row["id"])))
                    if insert_row.get("classification") != "PENDING_ANALYSIS" and insert_row.get("analysis_status") in {"complete", "partial"}:
                        analyzed_now += 1
                    else:
                        pending_now += 1
                except Exception as exc:
                    logger.warning("Failed to upsert Gmail message (%s).", type(exc).__name__)
                    failed_count += 1

            self._coordinator.update_progress(
                user_id,
                fetched=fetched_count,
                saved=saved_count,
                failed_fetch=failed_count,
            )

        if auth_expired_error is not None and saved_count == 0:
            self._mark_connection_error(
                user_id=user_id,
                adapter=adapter,
                status="auth_expired",
                error=auth_expired_error.message,
            )
            self._coordinator.update_progress(
                user_id,
                sync_status="failed",
                last_error=auth_expired_error.message[:200],
                completed_at=_utc_now().isoformat(),
            )
            raise auth_expired_error

        # Also sweep any previously pending/missing-category emails automatically!
        if not sync_all:
            await self._enqueue_optional_arq_job(
                job_queue=job_queue,
                user_id=user_id,
                message_ids=saved_message_uuids,
            )

        extra_pending = await self._sweep_existing_pending(user_id=user_id, adapter=adapter, max_items=50)
        analyzed_now += extra_pending["updated"]

        # Schedule controlled retry if anything remained transiently pending.
        still_pending_rows = self._find_retryable_rows(user_id=user_id, adapter=adapter)
        if still_pending_rows:
            min_delay = self._next_retry_delay_for_rows(still_pending_rows)
            self._coordinator.schedule_retry(
                user_id,
                min_delay,
                lambda: self._sweep_existing_pending(user_id=user_id, adapter=adapter, max_items=50),
            )

        now_iso = _utc_now().isoformat()
        update_fields: dict[str, Any] = {
            "status": "connected",
            "last_synced_at": now_iso,
            "last_sync_error": None,
            "updated_at": now_iso,
            "last_discovered_count": total_discovered,
            "last_sync_mode": mode,
        }
        if sync_all or load_more or not conn.get("next_page_token"):
            update_fields["next_page_token"] = next_page_token
        self._update_connection_safe(user_id=user_id, adapter=adapter, fields=update_fields)

        self._coordinator.update_progress(
            user_id,
            sync_status="completed",
            fetched=fetched_count,
            saved=saved_count,
            skipped_duplicates=skipped,
            failed_fetch=failed_count,
            completed_at=now_iso,
            last_error=None,
        )

        effective_next = update_fields.get("next_page_token", conn.get("next_page_token"))
        return GmailSyncResponse(
            synced_count=saved_count,
            skipped_count=skipped,
            failed_count=failed_count,
            has_more=bool(effective_next),
            last_synced_at=_parse_dt(now_iso),
            total_discovered=total_discovered,
            fetched_count=fetched_count,
            saved_count=saved_count,
            analyzed_count=analyzed_now,
            pending_count=len(still_pending_rows) if still_pending_rows else pending_now,
            pages_fetched=pages_fetched,
            truncated=truncated,
            status="completed",
            job_id=job_id,
        )

    async def _enqueue_optional_arq_job(
        self,
        *,
        job_queue: Optional[Any],
        user_id: UUID,
        message_ids: list[UUID],
    ) -> None:
        if job_queue is None or not message_ids:
            return
        try:
            if not getattr(job_queue, "enabled", False):
                return
            from backend.app.workers.schemas import GmailAnalysisJobPayload

            for start in range(0, len(message_ids), 100):
                chunk = message_ids[start : start + 100]
                payload = GmailAnalysisJobPayload(
                    idempotency_key=f"gmail-auto-{user_id.hex[:8]}-{uuid4().hex[:10]}",
                    user_id=user_id,
                    message_ids=chunk,
                    force=False,
                )
                await job_queue.enqueue("process_gmail_analysis_job", payload)
        except Exception as exc:
            # In-process automatic analysis already ran; log only non-sensitive class name.
            logger.debug("Optional ARQ Gmail enqueue skipped (%s).", type(exc).__name__)

    def _fetch_existing_gmail_ids(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        msg_ids: list[str],
    ) -> set[str]:
        existing_ids: set[str] = set()
        if not msg_ids:
            return existing_ids
        for start in range(0, len(msg_ids), _IN_QUERY_CHUNK):
            chunk = msg_ids[start : start + _IN_QUERY_CHUNK]
            try:
                ex_res = (
                    adapter.client.table("gmail_messages")
                    .select("gmail_message_id")
                    .eq("user_id", str(user_id))
                    .in_("gmail_message_id", chunk)
                    .execute()
                )
                for r in _rows(ex_res):
                    if r.get("gmail_message_id"):
                        existing_ids.add(str(r["gmail_message_id"]))
            except Exception as exc:
                raise _map_db_error(exc, context="gmail_check_duplicates") from exc
        return existing_ids

    def _find_retryable_rows(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> list[dict[str, Any]]:
        rows = self._select_user_messages(user_id=user_id, adapter=adapter, limit=1000)
        return [
            r for r in rows
            if (_is_row_pending(r) or not r.get("primary_category"))
            and int(r.get("analysis_attempts") or 0) < MAX_ANALYSIS_ATTEMPTS
        ]

    @staticmethod
    def _next_retry_delay_for_rows(rows: list[dict[str, Any]]) -> int:
        if not rows:
            return compute_retry_delay_seconds(1)
        min_attempt = min(max(1, int(r.get("analysis_attempts") or 1)) for r in rows)
        return compute_retry_delay_seconds(min_attempt)

    async def _sweep_existing_pending(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        max_items: int = 50,
    ) -> dict[str, int]:
        rows = self._select_user_messages(user_id=user_id, adapter=adapter, limit=1000)
        now = _utc_now()
        targets: list[dict[str, Any]] = []
        for r in rows:
            needs_work = _is_row_pending(r) or not r.get("primary_category")
            if not needs_work:
                continue
            attempts = int(r.get("analysis_attempts") or 0)
            if attempts >= MAX_ANALYSIS_ATTEMPTS:
                continue
            next_retry = _parse_dt(r.get("next_retry_at"))
            if next_retry is not None and next_retry > now:
                continue
            targets.append(r)

        batch = targets[: max(1, min(200, max_items))]
        if not batch:
            return {"processed": 0, "updated": 0, "failed": 0}

        updated = 0
        failed = 0
        sem = asyncio.Semaphore(5)

        async def _run_one(row_id_str: str) -> bool:
            if not self._coordinator.claim_message(user_id, row_id_str):
                return False
            async with sem:
                try:
                    detail = await self.reanalyze_message(
                        user_id=user_id,
                        message_id=UUID(row_id_str),
                        adapter=adapter,
                    )
                    return detail.classification != "PENDING_ANALYSIS"
                except Exception as exc:
                    logger.warning("Pending Gmail sweep failed (%s).", type(exc).__name__)
                    return False
                finally:
                    self._coordinator.release_message(user_id, row_id_str)

        outcomes = await asyncio.gather(*(_run_one(str(r["id"])) for r in batch))
        for ok in outcomes:
            if ok:
                updated += 1
            else:
                failed += 1
        return {"processed": len(batch), "updated": updated, "failed": failed}

    async def get_sync_progress(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> GmailSyncProgressResponse:
        prog = self._coordinator.get_progress(user_id)
        conn = self._get_connection_row(user_id=user_id, adapter=adapter)
        rows = self._select_user_messages(user_id=user_id, adapter=adapter, limit=2500)

        analyzed = analyzing = pending = failed = needs_review = retry_scheduled = 0
        for r in rows:
            status = str(r.get("analysis_status") or "pending")
            if status == "analyzing":
                analyzing += 1
            elif _is_row_failed(r):
                failed += 1
            elif _is_row_pending(r):
                pending += 1
                if r.get("next_retry_at"):
                    retry_scheduled += 1
            elif _is_row_analyzed(r):
                analyzed += 1
            else:
                pending += 1
            if bool(r.get("needs_review")):
                needs_review += 1

        ai_status: Optional[str] = None
        try:
            health = await asyncio.wait_for(self._ai.health_check(), timeout=4.0)
            ai_status = str(health.get("status") or "unknown")
        except Exception:
            ai_status = "unavailable"

        total_discovered = prog.total_discovered or int((conn or {}).get("last_discovered_count") or 0)
        return GmailSyncProgressResponse(
            job_id=prog.job_id,
            sync_status=prog.sync_status,  # type: ignore[arg-type]
            sync_mode=prog.sync_mode or (conn or {}).get("last_sync_mode"),
            total_discovered=total_discovered,
            fetched=prog.fetched,
            saved=prog.saved,
            skipped_duplicates=prog.skipped_duplicates,
            failed_fetch=prog.failed_fetch,
            analyzed=analyzed,
            analyzing=max(analyzing, len(prog.active_message_ids)),
            pending=pending,
            failed=failed,
            needs_review=needs_review,
            retry_scheduled=retry_scheduled,
            total_in_db=len(rows),
            pages_fetched=prog.pages_fetched,
            truncated=prog.truncated,
            started_at=_parse_dt(prog.started_at),
            updated_at=_parse_dt(prog.updated_at),
            completed_at=_parse_dt(prog.completed_at),
            last_error=prog.last_error,
            ai_service_status=ai_status,
        )

    async def _ensure_valid_access_token(
        self,
        *,
        user_id: UUID,
        conn: dict[str, Any],
        adapter: SupabaseDataAdapter,
    ) -> str:
        expires_at = _parse_dt(conn.get("token_expires_at"))
        access_ct = conn.get("access_token_ciphertext")
        refresh_ct = conn.get("refresh_token_ciphertext")

        if access_ct and (expires_at is None or expires_at > _utc_now() + timedelta(seconds=60)):
            decrypted = self._crypto.decrypt(
                str(access_ct),
                user_id=user_id,
                message_id=derive_idempotent_message_id(user_id, "gmail_access_token"),
            )
            if decrypted:
                return decrypted

        if not refresh_ct:
            self._mark_connection_error(
                user_id=user_id,
                adapter=adapter,
                status="auth_expired",
                error="Gmail session expired. Please reconnect Gmail.",
            )
            raise ApiError("Gmail session expired. Please reconnect Gmail.", code="gmail_auth_expired", status_code=401)

        refresh_token = self._crypto.decrypt(
            str(refresh_ct),
            user_id=user_id,
            message_id=derive_idempotent_message_id(user_id, "gmail_refresh_token"),
        )
        if not refresh_token:
            self._mark_connection_error(
                user_id=user_id,
                adapter=adapter,
                status="auth_expired",
                error="Stored Gmail credentials could not be decrypted. Please reconnect Gmail.",
            )
            raise ApiError("Gmail credentials expired. Please reconnect Gmail.", code="gmail_auth_expired", status_code=401)

        try:
            refreshed = await self._gmail.refresh_access_token(refresh_token)
        except ApiError as exc:
            self._mark_connection_error(user_id=user_id, adapter=adapter, status="auth_expired", error=exc.message)
            raise

        new_access = str(refreshed["access_token"])
        new_exp = _utc_now() + timedelta(seconds=max(60, int(refreshed.get("expires_in") or 3600)))
        new_ct = self._crypto.encrypt(
            new_access,
            user_id=user_id,
            message_id=derive_idempotent_message_id(user_id, "gmail_access_token"),
        )
        try:
            (
                adapter.client.table("gmail_connections")
                .update(
                    {
                        "status": "connected",
                        "access_token_ciphertext": new_ct,
                        "token_expires_at": new_exp.isoformat(),
                        "last_sync_error": None,
                        "updated_at": _utc_now().isoformat(),
                    }
                )
                .eq("user_id", str(user_id))
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="gmail_save_refreshed_token") from exc
        return new_access

    @staticmethod
    def _fuse_with_http_ai(
        clf_res: GmailClassificationResult,
        ai_res: AnalysisResult,
        *,
        url_score: int = 0,
        url_links: Optional[list[str]] = None,
        url_reasons: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        """Conservatively combine GmailClassifier + url_security_service with HTTP AI result."""
        merged_links = list(dict.fromkeys([*clf_res.suspicious_links, *(url_links or [])]))[:20]
        ai_cls, ai_score = _map_ai_result_to_gmail_class(
            ai_res,
            suspicious_links=merged_links,
            suspicious_sender=clf_res.suspicious_sender,
        )
        primary_category = clf_res.primary_category
        subcategory = clf_res.subcategory
        risk_score = max(clf_res.risk_score, ai_score, url_score)
        needs_review = clf_res.needs_review
        reasons = list(dict.fromkeys([*clf_res.detection_reasons, *(url_reasons or []), *ai_res.reasons]))

        if (ai_cls == "HIGH_RISK" or url_score >= 70) and primary_category not in {"suspicious_fraud"}:
            primary_category = "suspicious_fraud"
            subcategory = "phishing"
            needs_review = False
        elif ai_cls == "SPAM" and primary_category not in {"suspicious_fraud", "spam_unwanted"}:
            primary_category = "spam_unwanted"
            subcategory = "bulk_spam"
            risk_score = max(risk_score, 50)
            needs_review = False

        if primary_category == "suspicious_fraud" or clf_res.decisive_threat or ai_cls == "HIGH_RISK":
            legacy_cls: GmailClassification = "HIGH_RISK"
            security_cls = score_to_security_band(risk_score)
            needs_review = False
        elif primary_category == "spam_unwanted" or ai_cls == "SPAM":
            legacy_cls = "SPAM" if risk_score < 61 else "HIGH_RISK"
            security_cls = score_to_security_band(risk_score)
        elif needs_review and risk_score < 41:
            legacy_cls = "SUSPICIOUS" if ai_cls == "SUSPICIOUS" else "SAFE"
            security_cls = "NEEDS_REVIEW"
        else:
            security_cls = score_to_security_band(risk_score)
            if risk_score >= 61:
                legacy_cls = "HIGH_RISK"
            elif risk_score >= 41 or merged_links or clf_res.suspicious_sender or ai_cls == "SUSPICIOUS":
                legacy_cls = "SUSPICIOUS"
            else:
                legacy_cls = "SAFE"

        cat_label = CATEGORY_BY_KEY.get(primary_category).label if primary_category in CATEGORY_BY_KEY else primary_category
        confidence = round(max(clf_res.ai_confidence, min(0.99, float(ai_res.confidence or 0.5))), 3)
        summary = (
            f"Classified as {cat_label} ({subcategory.replace('_', ' ')}) · "
            f"{security_cls.replace('_', ' ').title()} ({risk_score}/100, "
            f"{int(round(confidence * 100))}% confidence)."
        )
        return {
            "classification": legacy_cls,
            "risk_score": risk_score,
            "analysis_status": "complete",
            "detection_reasons": reasons[:25],
            "suspicious_links": merged_links,
            "suspicious_sender": clf_res.suspicious_sender,
            "explanation_summary": summary,
            "recommended_actions": (
                clf_res.recommended_actions
                if security_cls == clf_res.security_classification
                else _default_actions(legacy_cls)
            ),
            "model_version": f"{ai_res.model_version}+{clf_res.model_version}"[:64],
            "ai_failure_reason": None,
            "primary_category": primary_category,
            "subcategory": subcategory,
            "security_classification": security_cls,
            "ai_confidence": confidence,
            "dataset_match_info": clf_res.dataset_match_info,
            "extracted_urls": clf_res.extracted_urls,
            "auth_results": clf_res.auth_results,
            "needs_review": needs_review,
            "dataset_version": clf_res.dataset_version,
            "analysis_attempts": 0,
            "next_retry_at": None,
            "last_error_code": None,
        }

    async def _analyze_gmail_message(
        self,
        msg: ParsedGmailMessage,
        *,
        user_id: UUID,
        previous_attempts: int = 0,
    ) -> dict[str, Any]:
        text = _build_analysis_input(msg)
        # Always run lightweight pure-Python 16-category classifier + URL security engine (~2 ms, zero numpy)
        clf_res = self._classifier.classify(
            sender_name=msg.sender_name,
            sender_email=msg.sender_email,
            sender_domain=msg.sender_domain,
            subject=msg.subject,
            body_text=msg.body_text or msg.snippet or "",
            urls=msg.urls,
            sender_mismatch=msg.sender_mismatch,
            auth_results=msg.auth_results,
            has_attachments=msg.has_attachments,
            attachment_names=msg.attachment_names,
        )
        url_score, url_links, url_reasons = run_url_security_fallback(text)

        # Tier 1: Configured external cloud AI service (Member 2 Unified AI Risk Engine)
        ai_timeout = min(max(float(self._settings.ai_service_timeout_seconds or 12.0), 12.0), 25.0)
        http_err_code = "ai_service_unavailable"
        http_err_name = "AIServiceUnavailableError"
        try:
            result = await asyncio.wait_for(
                self._ai.analyze_message(
                    text,
                    {
                        "user_id": str(user_id),
                        "source": "gmail",
                        "sender_domain": msg.sender_domain,
                        "include_semantic_search": False,
                    },
                ),
                timeout=ai_timeout,
            )
            return self._fuse_with_http_ai(
                clf_res,
                result,
                url_score=url_score,
                url_links=url_links,
                url_reasons=url_reasons,
            )
        except Exception as exc:
            http_err_name = type(exc).__name__
            http_err_code = str(getattr(exc, "code", None) or http_err_name)[:80]
            logger.warning("Cloud AI analysis unavailable for Gmail message (%s).", http_err_code)

        # Tier 2a: Reuse verified on-disk Scikit-learn bundle (backend/models/sms_classifier_bundle.joblib,
        # SHA-256 checked, CPU-only, ZERO torch/sentence_transformers) even when external AI_SERVICE_URL
        # points to a 404/misconfigured host or is temporarily unreachable.
        sklearn_err_code: Optional[str] = None
        try:
            from backend.services.classifier_service import get_classifier_service

            clf_svc = get_classifier_service()
            sk_pred = clf_svc.predict_message(text)
            sk_cat = str(sk_pred.get("predicted_category") or "").strip().lower()
            sk_conf = max(0.0, min(1.0, float(sk_pred.get("confidence") or 0.0)))
            sk_ver = str(sk_pred.get("model_version") or "v1.0.0-sklearn")[:32]
            merged_links = list(dict.fromkeys([*clf_res.suspicious_links, *url_links]))[:20]
            merged_reasons = list(dict.fromkeys([*clf_res.detection_reasons, *url_reasons]))[:25]

            sk_risk = 0
            if sk_cat in {"phishing", "scam"}:
                sk_risk = max(72, int(round(65 + 30 * sk_conf)))
                if f"LoanShield classifier flagged potential {sk_cat} patterns ({int(round(sk_conf * 100))}% confidence)." not in merged_reasons:
                    merged_reasons.insert(
                        0,
                        f"LoanShield classifier flagged potential {sk_cat} patterns ({int(round(sk_conf * 100))}% confidence).",
                    )
            elif sk_cat == "spam":
                sk_risk = max(50, int(round(45 + 15 * sk_conf)))
                if f"LoanShield classifier flagged spam indicators ({int(round(sk_conf * 100))}% confidence)." not in merged_reasons:
                    merged_reasons.insert(
                        0,
                        f"LoanShield classifier flagged spam indicators ({int(round(sk_conf * 100))}% confidence).",
                    )
            else:
                sk_risk = min(18, int(round((1.0 - sk_conf) * 20)))

            # Never downgrade decisive Gmail contextual threats or risky URL scores.
            fused_score = max(clf_res.risk_score, url_score, sk_risk)
            primary_cat = clf_res.primary_category
            subcat = clf_res.subcategory
            if (sk_cat in {"phishing", "scam"} and sk_conf >= 0.60) or url_score >= 70:
                if primary_cat != "suspicious_fraud":
                    primary_cat = "suspicious_fraud"
                    subcat = "phishing" if sk_cat == "phishing" or url_score >= 70 else "advance_fee"
            elif sk_cat == "spam" and sk_conf >= 0.60 and primary_cat not in {"suspicious_fraud", "spam_unwanted"}:
                primary_cat = "spam_unwanted"
                subcat = "bulk_spam"

            sec_cls = score_to_security_band(fused_score)
            if primary_cat == "suspicious_fraud" or clf_res.decisive_threat or fused_score >= 61:
                legacy_cls_sk: GmailClassification = "HIGH_RISK"
            elif primary_cat == "spam_unwanted" or sk_cat == "spam":
                legacy_cls_sk = "SPAM" if fused_score < 61 else "HIGH_RISK"
            elif fused_score >= 41 or merged_links or clf_res.suspicious_sender:
                legacy_cls_sk = "SUSPICIOUS"
            else:
                legacy_cls_sk = "SAFE"

            fused_conf = round(max(clf_res.ai_confidence, sk_conf), 3)
            cat_label = CATEGORY_BY_KEY.get(primary_cat).label if primary_cat in CATEGORY_BY_KEY else primary_cat
            is_endpoint_missing = http_err_code == "ai_service_endpoint_missing"
            return {
                "classification": legacy_cls_sk,
                "risk_score": fused_score,
                "analysis_status": "partial",
                "detection_reasons": merged_reasons[:25],
                "suspicious_links": merged_links,
                "suspicious_sender": clf_res.suspicious_sender,
                "explanation_summary": (
                    f"Classified as {cat_label} ({subcat.replace('_', ' ')}) · "
                    f"{sec_cls.replace('_', ' ').title()} ({fused_score}/100, "
                    f"{int(round(fused_conf * 100))}% confidence) via LoanShield ML bundle + URL engine."
                ),
                "recommended_actions": (
                    _default_actions(legacy_cls_sk)
                    if legacy_cls_sk != clf_res.legacy_classification
                    else clf_res.recommended_actions
                ),
                "model_version": f"{sk_ver}+{clf_res.model_version}"[:64],
                "ai_failure_reason": _format_cloud_ai_failure_note(
                    http_err_code,
                    http_err_name,
                    f"verified local ML model ({sk_ver}) & URL engine",
                ),
                "primary_category": primary_cat,
                "subcategory": subcat,
                "security_classification": sec_cls,
                "ai_confidence": fused_conf,
                "dataset_match_info": clf_res.dataset_match_info,
                "extracted_urls": clf_res.extracted_urls,
                "auth_results": clf_res.auth_results,
                "needs_review": False if (clf_res.decisive_threat or sk_conf >= 0.65) else clf_res.needs_review,
                "dataset_version": clf_res.dataset_version,
                "analysis_attempts": 0 if is_endpoint_missing else previous_attempts,
                "next_retry_at": None,
                "last_error_code": http_err_code,
            }
        except ImportError:
            sklearn_err_code = "missing_sklearn_dependency"
        except Exception as exc:
            err_cls = type(exc).__name__
            if err_cls == "ClassifierArtifactIntegrityError":
                sklearn_err_code = "sms_bundle_checksum_mismatch"
                logger.error("Local SMS classifier bundle failed SHA-256 verification.")
            elif err_cls == "ClassifierModelUnavailableError":
                sklearn_err_code = "sms_bundle_missing"
                logger.warning("Local SMS classifier bundle unavailable or unreadable.")
            else:
                sklearn_err_code = err_cls[:80]
                logger.warning("Local SMS classifier fallback failed (%s).", sklearn_err_code)

        # Tier 2b: Full LocalRiskAdapter only when no external AI_SERVICE_URL is configured
        if not self._settings.ai_service_url and sklearn_err_code is None:
            try:
                from backend.app.integrations.local_risk_adapter import LocalRiskAdapter

                local = LocalRiskAdapter(include_semantic_search=False).assess_real_message(
                    text,
                    user_id=str(user_id),
                    include_semantic_search=False,
                )
                if not local.is_pending:
                    cls_map = {
                        "SAFE": "SAFE",
                        "SUSPICIOUS": "SUSPICIOUS",
                        "SPAM": "HIGH_RISK" if local.risk_score >= 70 else "SPAM",
                        "PENDING_ANALYSIS": "PENDING_ANALYSIS",
                    }
                    classification: GmailClassification = cls_map.get(local.classification, "SUSPICIOUS")  # type: ignore[assignment]
                    score = max(local.risk_score, clf_res.risk_score, url_score)
                    merged_links = list(dict.fromkeys([*clf_res.suspicious_links, *url_links]))[:20]
                    if (merged_links or clf_res.suspicious_sender) and classification == "SAFE":
                        classification = "SUSPICIOUS"
                        score = max(score, 30)
                    reasons = list(dict.fromkeys([*clf_res.detection_reasons, *url_reasons, *local.detection_reasons]))[:25]
                    return {
                        "classification": classification,
                        "risk_score": score,
                        "analysis_status": local.analysis_status,
                        "detection_reasons": reasons,
                        "suspicious_links": merged_links,
                        "suspicious_sender": clf_res.suspicious_sender,
                        "explanation_summary": clf_res.explanation_summary,
                        "recommended_actions": local.recommended_actions or clf_res.recommended_actions,
                        "model_version": local.model_version[:64],
                        "ai_failure_reason": None,
                        "primary_category": clf_res.primary_category,
                        "subcategory": clf_res.subcategory,
                        "security_classification": score_to_security_band(score),
                        "ai_confidence": clf_res.ai_confidence,
                        "dataset_match_info": clf_res.dataset_match_info,
                        "extracted_urls": clf_res.extracted_urls,
                        "auth_results": clf_res.auth_results,
                        "needs_review": clf_res.needs_review,
                        "dataset_version": clf_res.dataset_version,
                        "analysis_attempts": 0,
                        "next_retry_at": None,
                        "last_error_code": None,
                    }
            except Exception as exc:
                logger.warning("LocalRiskAdapter unavailable for Gmail message (%s).", type(exc).__name__)

        # Tier 2c: Lightweight pure-Python dual-axis fallback (GmailClassifier + url_security_service).
        # Gives immediate real risk scores & 16-category classification for clear emails even when
        # the external cloud AI server is 404/misconfigured or temporarily unreachable — while NEVER
        # guessing Safe on vague low-confidence emails!
        merged_links = list(dict.fromkeys([*clf_res.suspicious_links, *url_links]))[:20]
        merged_reasons = list(dict.fromkeys([*clf_res.detection_reasons, *url_reasons]))[:25]
        effective_score = max(clf_res.risk_score, url_score)
        has_decisive_signal = bool(clf_res.decisive_threat or url_score >= 40)
        has_confident_category = bool(clf_res.ai_confidence >= 0.45 and not clf_res.needs_review)

        if has_decisive_signal or has_confident_category:
            primary_cat = clf_res.primary_category
            subcat = clf_res.subcategory
            if url_score >= 70 and primary_cat != "suspicious_fraud":
                primary_cat = "suspicious_fraud"
                subcat = "phishing"
            sec_cls = score_to_security_band(effective_score)
            if primary_cat == "suspicious_fraud" or effective_score >= 61:
                legacy_cls: GmailClassification = "HIGH_RISK"
            elif primary_cat == "spam_unwanted":
                legacy_cls = "SPAM"
            elif effective_score >= 41 or merged_links or clf_res.suspicious_sender:
                legacy_cls = "SUSPICIOUS"
            else:
                legacy_cls = "SAFE"
            is_endpoint_missing = http_err_code == "ai_service_endpoint_missing"
            cat_label = CATEGORY_BY_KEY.get(primary_cat).label if primary_cat in CATEGORY_BY_KEY else primary_cat
            summary = (
                f"Classified as {cat_label} ({subcat.replace('_', ' ')}) · "
                f"{sec_cls.replace('_', ' ').title()} ({effective_score}/100, "
                f"{int(round(clf_res.ai_confidence * 100))}% confidence) via LoanShield local classifier + URL engine."
            )
            failure_note = _format_cloud_ai_failure_note(
                http_err_code,
                http_err_name,
                "local 16-category classifier & URL security engine",
                sklearn_err_code=sklearn_err_code,
            )
            return {
                "classification": legacy_cls,
                "risk_score": effective_score,
                "analysis_status": "partial",
                "detection_reasons": merged_reasons[:25],
                "suspicious_links": merged_links,
                "suspicious_sender": clf_res.suspicious_sender,
                "explanation_summary": summary,
                "recommended_actions": _default_actions(legacy_cls) if legacy_cls != clf_res.legacy_classification else clf_res.recommended_actions,
                "model_version": f"{clf_res.model_version}+urlsec"[:64],
                "ai_failure_reason": failure_note,
                "primary_category": primary_cat,
                "subcategory": subcat,
                "security_classification": sec_cls,
                "ai_confidence": clf_res.ai_confidence,
                "dataset_match_info": clf_res.dataset_match_info,
                "extracted_urls": clf_res.extracted_urls,
                "auth_results": clf_res.auth_results,
                "needs_review": False if has_decisive_signal else clf_res.needs_review,
                "dataset_version": clf_res.dataset_version,
                "analysis_attempts": 0 if is_endpoint_missing else previous_attempts,
                "next_retry_at": None,
                "last_error_code": http_err_code,
            }

        # Tier 3: Honest pending/failed fallback — NEVER mark vague/unverified emails as Safe!
        attempts = min(MAX_ANALYSIS_ATTEMPTS, previous_attempts + 1)
        next_retry = compute_next_retry_at(attempts)
        status_out = "failed" if next_retry is None else "unavailable"
        reasons = list(merged_reasons)
        if not reasons:
            reasons.append("AI analysis service was temporarily unavailable; awaiting automatic retry.")
        return {
            "classification": "PENDING_ANALYSIS",
            "risk_score": 0,
            "analysis_status": status_out,
            "detection_reasons": reasons[:25],
            "suspicious_links": merged_links,
            "suspicious_sender": clf_res.suspicious_sender,
            "explanation_summary": (
                "Automated AI analysis failed after retries; use Retry Failed to run again."
                if status_out == "failed"
                else "Automated AI analysis was unavailable; message remains pending verification with automatic retry scheduled."
            ),
            "recommended_actions": _default_actions("PENDING_ANALYSIS"),
            "model_version": "pending",
            "ai_failure_reason": f"AI engine unavailable ({http_err_name}). Automatic retry {'exhausted' if status_out == 'failed' else 'scheduled'}.",
            "primary_category": clf_res.primary_category,
            "subcategory": clf_res.subcategory,
            "security_classification": "PENDING_ANALYSIS",
            "ai_confidence": clf_res.ai_confidence,
            "dataset_match_info": clf_res.dataset_match_info,
            "extracted_urls": clf_res.extracted_urls,
            "auth_results": clf_res.auth_results,
            "needs_review": True,
            "dataset_version": clf_res.dataset_version,
            "analysis_attempts": attempts,
            "next_retry_at": next_retry.isoformat() if next_retry else None,
            "last_error_code": http_err_code,
        }

    # ------------------------------------------------------------------
    # Queries, Categories, Analytics, Reclassify, Retry & Delete
    # ------------------------------------------------------------------
    def _select_user_messages(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        for cols in (_EXTENDED_LIST_COLS, _CAT_LIST_COLS, _LEGACY_LIST_COLS):
            try:
                res = (
                    adapter.client.table("gmail_messages")
                    .select(cols)
                    .eq("user_id", str(user_id))
                    .order("received_at", desc=True)
                    .order("id", desc=True)
                    .limit(limit)
                    .execute()
                )
                return _rows(res)
            except Exception as exc:
                if cols == _LEGACY_LIST_COLS or not _is_missing_column_error(exc):
                    raise _map_db_error(exc, context="list_gmail_messages") from exc
        return []

    def _upsert_message_safe(self, *, adapter: SupabaseDataAdapter, payload: dict[str, Any]) -> None:
        current = dict(payload)
        for _ in range(3):
            try:
                adapter.client.table("gmail_messages").upsert(
                    current, on_conflict="user_id,gmail_message_id"
                ).execute()
                return
            except Exception as exc:
                if _is_missing_column_error(exc, _RETRY_MSG_COLUMNS):
                    current = _strip_columns(current, _RETRY_MSG_COLUMNS)
                    continue
                if _is_missing_column_error(exc, _CAT_MSG_COLUMNS):
                    current = _strip_columns(current, _CAT_MSG_COLUMNS)
                    continue
                if _is_check_constraint_analyzing_error(exc) and current.get("analysis_status") == "analyzing":
                    current["analysis_status"] = "pending"
                    continue
                raise

    def _update_message_safe(
        self,
        *,
        adapter: SupabaseDataAdapter,
        user_id: UUID,
        message_id: UUID,
        payload: dict[str, Any],
    ) -> None:
        current = dict(payload)
        for _ in range(3):
            try:
                (
                    adapter.client.table("gmail_messages")
                    .update(current)
                    .eq("id", str(message_id))
                    .eq("user_id", str(user_id))
                    .execute()
                )
                return
            except Exception as exc:
                if _is_missing_column_error(exc, _RETRY_MSG_COLUMNS):
                    current = _strip_columns(current, _RETRY_MSG_COLUMNS)
                    continue
                if _is_missing_column_error(exc, _CAT_MSG_COLUMNS):
                    current = _strip_columns(current, _CAT_MSG_COLUMNS)
                    continue
                if _is_check_constraint_analyzing_error(exc) and current.get("analysis_status") == "analyzing":
                    current["analysis_status"] = "pending"
                    continue
                raise

    def _update_connection_safe(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        fields: dict[str, Any],
    ) -> None:
        try:
            adapter.client.table("gmail_connections").update(fields).eq("user_id", str(user_id)).execute()
        except Exception as exc:
            if not _is_missing_column_error(exc, _OPTIONAL_CONN_COLUMNS):
                raise _map_db_error(exc, context="gmail_update_sync_cursor") from exc
            try:
                adapter.client.table("gmail_connections").update(
                    _strip_columns(fields, _OPTIONAL_CONN_COLUMNS)
                ).eq("user_id", str(user_id)).execute()
            except Exception as inner_exc:
                raise _map_db_error(inner_exc, context="gmail_update_sync_cursor") from inner_exc

    def get_categories(self, *, user_id: UUID, adapter: SupabaseDataAdapter) -> GmailCategoriesResponse:
        rows = self._select_user_messages(user_id=user_id, adapter=adapter, limit=2000)
        cat_counts: dict[str, int] = {k: 0 for k in CATEGORY_KEYS}
        unread_counts: dict[str, int] = {k: 0 for k in CATEGORY_KEYS}
        total_unread = 0
        for r in rows:
            cat = str(r.get("primary_category") or "")
            is_unread = bool(r.get("is_unread"))
            if is_unread:
                total_unread += 1
            if cat in cat_counts:
                cat_counts[cat] += 1
                if is_unread:
                    unread_counts[cat] += 1
        items = [
            GmailCategoryInfo(
                key=c.key,
                label=c.label,
                short_label=c.short_label,
                description=c.description,
                count=cat_counts[c.key],
                unread_count=unread_counts[c.key],
            )
            for c in GMAIL_CATEGORIES
        ]
        return GmailCategoriesResponse(
            categories=items,
            total_messages=len(rows),
            total_unread=total_unread,
            dataset_version=DATASET_VERSION,
        )

    def list_messages(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        category: GmailCategoryFilter = "ALL",
        primary_category: Optional[str] = None,
        security_filter: Optional[GmailSecurityFilter] = None,
        search_query: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
    ) -> GmailMessageListResponse:
        all_rows = self._select_user_messages(user_id=user_id, adapter=adapter, limit=2000)

        counts = GmailCategoryCounts(ALL=len(all_rows))
        primary_counts: dict[str, int] = {k: 0 for k in CATEGORY_KEYS}
        unread_counts: dict[str, int] = {k: 0 for k in CATEGORY_KEYS}
        security_counts: dict[str, int] = {
            "ALL": len(all_rows),
            "SAFE": 0,
            "LOW_RISK": 0,
            "MODERATE_RISK": 0,
            "SUSPICIOUS": 0,
            "HIGH_RISK": 0,
            "CRITICAL_RISK": 0,
            "NEEDS_REVIEW": 0,
            "PENDING_ANALYSIS": 0,
        }

        for r in all_rows:
            cls = str(r.get("classification") or "PENDING_ANALYSIS")
            if cls == "SAFE":
                counts.SAFE += 1
            elif cls == "SUSPICIOUS":
                counts.SUSPICIOUS += 1
            elif cls == "HIGH_RISK":
                counts.HIGH_RISK += 1
            elif cls == "SPAM":
                counts.SPAM += 1
            else:
                counts.PENDING_ANALYSIS += 1

            pcat = str(r.get("primary_category") or "")
            if pcat in primary_counts:
                primary_counts[pcat] += 1
                if r.get("is_unread"):
                    unread_counts[pcat] += 1

            sec = _legacy_security_fallback(r)
            if sec in security_counts:
                security_counts[sec] += 1
            if r.get("needs_review") and sec != "NEEDS_REVIEW":
                security_counts["NEEDS_REVIEW"] += 1

        q_lower = (search_query or "").strip().lower()
        pcat_filter = (primary_category or "").strip()
        sec_filter = (security_filter or "").strip()
        filtered: list[dict[str, Any]] = []
        for r in all_rows:
            if category != "ALL" and str(r.get("classification") or "") != category:
                continue
            if pcat_filter and pcat_filter != "ALL" and str(r.get("primary_category") or "") != pcat_filter:
                continue
            if sec_filter and sec_filter != "ALL":
                sec_val = _legacy_security_fallback(r)
                if sec_filter == "NEEDS_REVIEW":
                    if not (sec_val == "NEEDS_REVIEW" or bool(r.get("needs_review"))):
                        continue
                elif sec_val != sec_filter:
                    continue
            if q_lower:
                haystack = " ".join(
                    str(r.get(k) or "")
                    for k in (
                        "sender_name", "sender_email", "sender_domain",
                        "subject", "snippet", "primary_category", "subcategory",
                    )
                ).lower()
                if q_lower not in haystack:
                    continue
            filtered.append(r)

        page_rows = filtered[offset : offset + limit]
        items = [self._to_list_item(r) for r in page_rows]
        return GmailMessageListResponse(
            items=items,
            limit=limit,
            offset=offset,
            has_more=(offset + limit) < len(filtered),
            category_counts=counts,
            primary_category_counts=primary_counts,
            unread_counts=unread_counts,
            security_counts=security_counts,
        )

    def get_message_detail(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> GmailMessageDetailResponse:
        row = self._get_message_row(user_id=user_id, message_id=message_id, adapter=adapter)
        body_text: Optional[str] = None
        if row.get("body_ciphertext"):
            body_text = self._crypto.decrypt(
                str(row["body_ciphertext"]),
                user_id=user_id,
                message_id=message_id,
            )
        if not body_text:
            body_text = row.get("snippet")
        base = self._to_list_item(row)
        raw_urls = row.get("extracted_urls")
        extracted_urls = list(raw_urls) if isinstance(raw_urls, list) else _extract_urls(f"{row.get('subject') or ''}\n{body_text or ''}")
        raw_match = row.get("dataset_match_info")
        raw_auth = row.get("auth_results")
        return GmailMessageDetailResponse(
            **base.model_dump(),
            body_text=body_text,
            detection_reasons=list(row.get("detection_reasons") or []),
            suspicious_links=list(row.get("suspicious_links") or []),
            explanation_summary=row.get("explanation_summary"),
            recommended_actions=list(row.get("recommended_actions") or []),
            ai_failure_reason=row.get("ai_failure_reason"),
            dataset_match_info=dict(raw_match) if isinstance(raw_match, dict) else {},
            extracted_urls=extracted_urls,
            auth_results=dict(raw_auth) if isinstance(raw_auth, dict) else {},
        )

    async def reanalyze_message(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        adapter: SupabaseDataAdapter,
        reset_attempts: bool = False,
    ) -> GmailMessageDetailResponse:
        row = self._get_message_row(user_id=user_id, message_id=message_id, adapter=adapter)
        body_text = (
            self._crypto.decrypt(str(row["body_ciphertext"]), user_id=user_id, message_id=message_id)
            if row.get("body_ciphertext")
            else None
        ) or str(row.get("snippet") or "")
        raw_auth = row.get("auth_results")
        prev_attempts = 0 if reset_attempts else int(row.get("analysis_attempts") or 0)
        had_valid_score = _is_row_analyzed(row)

        parsed = ParsedGmailMessage(
            gmail_message_id=str(row["gmail_message_id"]),
            thread_id=row.get("thread_id"),
            sender_name=row.get("sender_name"),
            sender_email=row.get("sender_email"),
            sender_domain=row.get("sender_domain"),
            reply_to_domain=None,
            subject=row.get("subject"),
            snippet=row.get("snippet"),
            body_text=body_text,
            has_attachments=bool(row.get("has_attachments")),
            received_at=_parse_dt(row.get("received_at")) or _utc_now(),
            urls=_extract_urls(f"{row.get('subject') or ''}\n{body_text}"),
            sender_mismatch=bool(row.get("suspicious_sender")),
            auth_results=dict(raw_auth) if isinstance(raw_auth, dict) else {},
            is_unread=bool(row.get("is_unread")),
        )
        analysis = await self._analyze_gmail_message(parsed, user_id=user_id, previous_attempts=prev_attempts)

        # Never overwrite a previously valid security score if a retry fails/is unavailable!
        if had_valid_score and analysis["classification"] == "PENDING_ANALYSIS":
            update_payload = {
                "analysis_attempts": analysis["analysis_attempts"],
                "next_retry_at": analysis["next_retry_at"],
                "last_error_code": analysis["last_error_code"],
                "ai_failure_reason": analysis["ai_failure_reason"],
                "updated_at": _utc_now().isoformat(),
            }
        else:
            update_payload = {
                **analysis,
                "analyzed_at": (
                    _utc_now().isoformat()
                    if analysis["analysis_status"] in {"complete", "partial"}
                    else row.get("analyzed_at")
                ),
                "content_hash": compute_message_content_hash(
                    sender_email=parsed.sender_email,
                    subject=parsed.subject,
                    body_text=body_text,
                ),
                "updated_at": _utc_now().isoformat(),
            }

        try:
            self._update_message_safe(adapter=adapter, user_id=user_id, message_id=message_id, payload=update_payload)
        except Exception as exc:
            raise _map_db_error(exc, context="reanalyze_gmail_message") from exc
        return self.get_message_detail(user_id=user_id, message_id=message_id, adapter=adapter)

    async def reclassify_messages(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        force: bool = False,
        batch_size: int = 50,
    ) -> GmailReclassifyResponse:
        rows = self._select_user_messages(user_id=user_id, adapter=adapter, limit=2000)
        targets = [
            r for r in rows
            if force
            or not r.get("primary_category")
            or _is_row_pending(r)
            or _is_row_failed(r)
        ]
        batch = targets[: max(1, min(200, batch_size))]
        pending_remaining = max(0, len(targets) - len(batch))
        updated = 0
        failed = 0
        sem = asyncio.Semaphore(5)

        async def _process(row_id_str: str) -> bool:
            if not self._coordinator.claim_message(user_id, row_id_str):
                return False
            async with sem:
                try:
                    await self.reanalyze_message(
                        user_id=user_id,
                        message_id=UUID(row_id_str),
                        adapter=adapter,
                        reset_attempts=True,
                    )
                    return True
                except Exception as exc:
                    logger.warning("Reclassify failed for Gmail message (%s).", type(exc).__name__)
                    return False
                finally:
                    self._coordinator.release_message(user_id, row_id_str)

        outcomes = await asyncio.gather(*(_process(str(r["id"])) for r in batch))
        for ok in outcomes:
            if ok:
                updated += 1
            else:
                failed += 1
        return GmailReclassifyResponse(
            processed_count=len(batch),
            updated_count=updated,
            failed_count=failed,
            pending_remaining=pending_remaining,
        )

    async def retry_failed_messages(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        batch_size: int = 50,
    ) -> GmailRetryFailedResponse:
        rows = self._select_user_messages(user_id=user_id, adapter=adapter, limit=2000)
        targets = [r for r in rows if _is_row_failed(r) or _is_row_pending(r)][: max(1, min(200, batch_size))]
        analyzed = still_pending = failed = 0
        sem = asyncio.Semaphore(5)

        async def _run_one(row_id_str: str) -> str:
            if not self._coordinator.claim_message(user_id, row_id_str):
                return "pending"
            async with sem:
                try:
                    detail = await self.reanalyze_message(
                        user_id=user_id,
                        message_id=UUID(row_id_str),
                        adapter=adapter,
                        reset_attempts=True,
                    )
                    if detail.classification != "PENDING_ANALYSIS" and detail.analysis_status in {"complete", "partial"}:
                        return "analyzed"
                    if detail.analysis_status == "failed":
                        return "failed"
                    return "pending"
                except Exception as exc:
                    logger.warning("Retry failed for Gmail message (%s).", type(exc).__name__)
                    return "failed"
                finally:
                    self._coordinator.release_message(user_id, row_id_str)

        outcomes = await asyncio.gather(*(_run_one(str(r["id"])) for r in targets))
        for status in outcomes:
            if status == "analyzed":
                analyzed += 1
            elif status == "failed":
                failed += 1
            else:
                still_pending += 1

        return GmailRetryFailedResponse(
            retried_count=len(targets),
            analyzed_count=analyzed,
            still_pending_count=still_pending,
            failed_count=failed,
        )

    def get_analytics(self, *, user_id: UUID, adapter: SupabaseDataAdapter) -> GmailAnalyticsResponse:
        conn = self._get_connection_row(user_id=user_id, adapter=adapter)
        rows = self._select_user_messages(user_id=user_id, adapter=adapter, limit=2500)

        safe = suspicious = high_risk = spam = pending = 0
        critical = needs_review = unread = analyzed = analyzing = failed = 0
        primary_counts: dict[str, int] = {k: 0 for k in CATEGORY_KEYS}
        risk_dist: dict[str, int] = {
            "0-20": 0,
            "21-40": 0,
            "41-60": 0,
            "61-80": 0,
            "81-100": 0,
        }
        scores: list[int] = []
        for r in rows:
            cls = str(r.get("classification") or "PENDING_ANALYSIS")
            sec = _legacy_security_fallback(r)
            status = str(r.get("analysis_status") or "pending")
            if cls == "SAFE":
                safe += 1
            elif cls == "SUSPICIOUS":
                suspicious += 1
            elif cls == "HIGH_RISK":
                high_risk += 1
            elif cls == "SPAM":
                spam += 1
            else:
                pending += 1
            if sec == "CRITICAL_RISK":
                critical += 1
            if sec == "NEEDS_REVIEW" or bool(r.get("needs_review")):
                needs_review += 1
            if bool(r.get("is_unread")):
                unread += 1
            if status == "analyzing":
                analyzing += 1
            elif status == "failed":
                failed += 1
            elif _is_row_analyzed(r):
                analyzed += 1
            pcat = str(r.get("primary_category") or "")
            if pcat in primary_counts:
                primary_counts[pcat] += 1
            if cls != "PENDING_ANALYSIS":
                sc = int(r.get("risk_score") or 0)
                scores.append(sc)
                risk_dist[_risk_band_key(sc)] += 1

        prog = self._coordinator.get_progress(user_id)
        avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0
        return GmailAnalyticsResponse(
            total_messages=len(rows),
            safe_count=safe,
            suspicious_count=suspicious,
            high_risk_count=high_risk,
            spam_count=spam,
            pending_count=pending,
            average_risk_score=avg_score,
            last_synced_at=_parse_dt((conn or {}).get("last_synced_at")),
            gmail_email=(conn or {}).get("gmail_email"),
            critical_risk_count=critical,
            needs_review_count=needs_review,
            unread_count=unread,
            analyzed_count=analyzed,
            analyzing_count=max(analyzing, len(prog.active_message_ids)),
            failed_count=failed,
            primary_category_counts=primary_counts,
            risk_distribution=risk_dist,
        )

    def delete_message(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> GmailMessageDeleteResponse:
        try:
            res = (
                adapter.client.table("gmail_messages")
                .delete()
                .eq("id", str(message_id))
                .eq("user_id", str(user_id))
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="delete_gmail_message") from exc
        if not _rows(res):
            raise NotFoundError("Gmail message not found for this user.", code="gmail_message_not_found")
        return GmailMessageDeleteResponse(deleted=True, id=message_id)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _get_connection_row(self, *, user_id: UUID, adapter: SupabaseDataAdapter) -> Optional[dict[str, Any]]:
        for cols in (
            "user_id,gmail_email,status,access_token_ciphertext,refresh_token_ciphertext,"
            "token_expires_at,scope,last_synced_at,last_sync_error,next_page_token,"
            "last_discovered_count,last_sync_mode",
            "user_id,gmail_email,status,access_token_ciphertext,refresh_token_ciphertext,"
            "token_expires_at,scope,last_synced_at,last_sync_error,next_page_token",
        ):
            try:
                res = (
                    adapter.client.table("gmail_connections")
                    .select(cols)
                    .eq("user_id", str(user_id))
                    .limit(1)
                    .execute()
                )
                return _first_row(res)
            except Exception as exc:
                if "last_discovered_count" not in cols or not _is_missing_column_error(exc, _OPTIONAL_CONN_COLUMNS):
                    raise _map_db_error(exc, context="get_gmail_connection") from exc
        return None

    def _get_message_row(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> dict[str, Any]:
        try:
            res = (
                adapter.client.table("gmail_messages")
                .select("*")
                .eq("id", str(message_id))
                .eq("user_id", str(user_id))
                .limit(1)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="get_gmail_message") from exc
        row = _first_row(res)
        if row is None:
            raise NotFoundError("Gmail message not found for this user.", code="gmail_message_not_found")
        return row

    def _mark_connection_error(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        status: str,
        error: str,
    ) -> None:
        try:
            (
                adapter.client.table("gmail_connections")
                .update(
                    {
                        "status": status,
                        "last_sync_error": error[:400],
                        "updated_at": _utc_now().isoformat(),
                    }
                )
                .eq("user_id", str(user_id))
                .execute()
            )
        except Exception:
            pass

    @staticmethod
    def _to_list_item(row: dict[str, Any]) -> GmailMessageListItem:
        links = row.get("suspicious_links") or []
        raw_conf = row.get("ai_confidence")
        conf = float(raw_conf) if isinstance(raw_conf, (int, float)) else None
        if conf is not None:
            conf = max(0.0, min(1.0, conf))
        sec_val = _legacy_security_fallback(row)
        return GmailMessageListItem(
            id=UUID(str(row["id"])),
            gmail_message_id=str(row["gmail_message_id"]),
            thread_id=row.get("thread_id"),
            sender_name=row.get("sender_name"),
            sender_email=row.get("sender_email"),
            sender_domain=row.get("sender_domain"),
            subject=row.get("subject"),
            snippet=row.get("snippet"),
            has_attachments=bool(row.get("has_attachments")),
            received_at=_parse_dt(row.get("received_at")) or _utc_now(),
            analyzed_at=_parse_dt(row.get("analyzed_at")),
            classification=str(row.get("classification") or "PENDING_ANALYSIS"),  # type: ignore[arg-type]
            risk_score=int(row.get("risk_score") or 0),
            analysis_status=str(row.get("analysis_status") or "pending"),  # type: ignore[arg-type]
            suspicious_sender=bool(row.get("suspicious_sender")),
            suspicious_link_count=len(links) if isinstance(links, list) else 0,
            model_version=str(row.get("model_version") or "pending"),
            primary_category=row.get("primary_category"),
            subcategory=row.get("subcategory"),
            security_classification=sec_val,  # type: ignore[arg-type]
            ai_confidence=conf,
            is_unread=bool(row.get("is_unread")),
            needs_review=bool(row.get("needs_review")),
            dataset_version=row.get("dataset_version"),
            analysis_attempts=int(row.get("analysis_attempts") or 0),
            next_retry_at=_parse_dt(row.get("next_retry_at")),
            last_error_code=row.get("last_error_code"),
        )
