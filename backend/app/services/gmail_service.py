"""Service layer for Real Gmail Inbox Sync, encrypted token storage & AI analysis.

Reuses existing LoanShield AI infrastructure with zero duplication:
  - ``MessageCryptoBox`` (AES-256-GCM envelope encryption for tokens & email bodies)
  - ``AIServiceClient`` (Member 2's deployed Unified AI Risk Engine on ``AI_SERVICE_URL``)
  - ``LocalRiskAdapter`` fallback (when installed locally and HTTP AI is unset/unavailable)
  - ``derive_idempotent_message_id`` (deterministic per-user UUIDv5)
  - ``supabase_auth_proxy`` HMAC signing & PKCE utilities
"""

from __future__ import annotations

import asyncio
import logging
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from urllib.parse import urlparse
from uuid import UUID

from backend.app.config import AppSettings
from backend.app.core.exceptions import ApiError
from backend.app.integrations.ai_client import AIServiceClient, AnalysisResult
from backend.app.integrations.gmail_client import GmailApiClient, ParsedGmailMessage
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
    GmailCategoryCounts,
    GmailCategoryFilter,
    GmailClassification,
    GmailDisconnectResponse,
    GmailMessageDeleteResponse,
    GmailMessageDetailResponse,
    GmailMessageListItem,
    GmailMessageListResponse,
    GmailStatusResponse,
    GmailSyncResponse,
)
from backend.app.core.crypto import MessageCryptoBox
from backend.supabase_core import NotFoundError
from backend.supabase_core.exceptions import ConfigurationError
from backend.supabase_core.repositories import _first_row, _map_db_error, _rows

logger = logging.getLogger("loanshield.api.gmail_service")

_OAUTH_STATE_TTL_SECONDS = 600
_SHORTENER_DOMAINS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "rb.gy", "is.gd", "shorturl.at", "ow.ly",
})
_RISKY_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".zip", ".buzz", ".loan", ".info")
_IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_PHISH_URL_WORDS = ("kyc", "verify", "otp", "login", "signin", "secure", "update", "bank", "loan", "reward", "claim", "upi", "refund")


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


def _identify_suspicious_links(urls: list[str], sender_domain: Optional[str]) -> list[str]:
    flagged: list[str] = []
    for raw_url in urls:
        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").lower()
        path_q = f"{parsed.path} {parsed.query}".lower()
        is_suspicious = False
        if not host:
            continue
        if host in _SHORTENER_DOMAINS or any(host.endswith(f".{s}") for s in _SHORTENER_DOMAINS):
            is_suspicious = True
        elif _IP_HOST_RE.match(host):
            is_suspicious = True
        elif any(host.endswith(tld) for tld in _RISKY_TLDS):
            is_suspicious = True
        elif parsed.scheme == "http" and any(w in path_q or w in host for w in _PHISH_URL_WORDS):
            is_suspicious = True
        elif any(w in host for w in ("kyc", "loan-approve", "instant-loan", "verify-bank", "free-reward", "upi-refund")):
            is_suspicious = True
        elif sender_domain and ("bank" in path_q or "login" in path_q or "verify" in path_q) and host != sender_domain and not host.endswith(f".{sender_domain}"):
            is_suspicious = True
        if is_suspicious and raw_url not in flagged:
            flagged.append(raw_url)
    return flagged[:20]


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


class GmailService:
    """Orchestrates user-scoped Gmail OAuth, message sync, encryption & AI analysis."""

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
            )
        return GmailStatusResponse(
            configured=self._gmail.is_configured,
            status=str(row.get("status") or "disconnected"),  # type: ignore[arg-type]
            gmail_email=row.get("gmail_email"),
            last_synced_at=_parse_dt(row.get("last_synced_at")),
            last_sync_error=row.get("last_sync_error"),
            has_more=bool(row.get("next_page_token")),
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
    # Synchronization & AI Analysis
    # ------------------------------------------------------------------
    async def sync_inbox(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        max_results: int = 15,
        load_more: bool = False,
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

        try:
            msg_ids, next_page_token = await self._gmail.list_message_ids(
                access_token,
                max_results=max_results,
                page_token=page_token,
            )
        except ApiError as exc:
            if exc.code == "gmail_auth_expired":
                self._mark_connection_error(user_id=user_id, adapter=adapter, status="auth_expired", error=exc.message)
            else:
                self._mark_connection_error(user_id=user_id, adapter=adapter, status="error", error=exc.message)
            raise

        existing_ids: set[str] = set()
        if msg_ids:
            try:
                ex_res = (
                    adapter.client.table("gmail_messages")
                    .select("gmail_message_id")
                    .eq("user_id", str(user_id))
                    .in_("gmail_message_id", msg_ids)
                    .execute()
                )
                existing_ids = {str(r["gmail_message_id"]) for r in _rows(ex_res) if r.get("gmail_message_id")}
            except Exception as exc:
                raise _map_db_error(exc, context="gmail_check_duplicates") from exc

        new_ids = [gm_id for gm_id in msg_ids if gm_id not in existing_ids]
        skipped = len(msg_ids) - len(new_ids)
        synced = 0
        failed = 0
        auth_expired_error: Optional[ApiError] = None

        # Fetch and analyze concurrently (bounded to 5) so sync finishes fast on Render.
        sem = asyncio.Semaphore(5)

        async def _fetch_and_analyze(gm_id: str) -> tuple[Optional[dict[str, Any]], Optional[ApiError]]:
            async with sem:
                try:
                    parsed = await self._gmail.get_message_full(access_token, gm_id)
                    analysis = await self._analyze_gmail_message(parsed, user_id=user_id)
                    row_id = derive_idempotent_message_id(user_id, f"gmail:{parsed.gmail_message_id}")
                    body_ct = (
                        self._crypto.encrypt(parsed.body_text, user_id=user_id, message_id=row_id)
                        if parsed.body_text
                        else None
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
                        "analyzed_at": _utc_now().isoformat() if analysis["analysis_status"] != "pending" else None,
                        **analysis,
                    }
                    return insert_row, None
                except ApiError as exc:
                    return None, exc
                except Exception as exc:
                    logger.warning("Failed to fetch/analyze Gmail message (%s).", type(exc).__name__)
                    return None, ApiError("Message sync error.", code="gmail_message_error", status_code=500)

        results = await asyncio.gather(*(_fetch_and_analyze(gm_id) for gm_id in new_ids))
        for insert_row, err in results:
            if err is not None:
                if err.code == "gmail_auth_expired" and auth_expired_error is None:
                    auth_expired_error = err
                failed += 1
                continue
            if insert_row is None:
                failed += 1
                continue
            try:
                adapter.client.table("gmail_messages").upsert(
                    insert_row, on_conflict="user_id,gmail_message_id"
                ).execute()
                synced += 1
            except Exception as exc:
                logger.warning("Failed to upsert Gmail message (%s).", type(exc).__name__)
                failed += 1

        if auth_expired_error is not None and synced == 0:
            self._mark_connection_error(
                user_id=user_id,
                adapter=adapter,
                status="auth_expired",
                error=auth_expired_error.message,
            )
            raise auth_expired_error

        now_iso = _utc_now().isoformat()
        update_fields: dict[str, Any] = {
            "status": "connected",
            "last_synced_at": now_iso,
            "last_sync_error": None,
            "updated_at": now_iso,
        }
        # Only replace next_page_token when paginating or first sync without an existing cursor
        if load_more or not conn.get("next_page_token"):
            update_fields["next_page_token"] = next_page_token
        try:
            adapter.client.table("gmail_connections").update(update_fields).eq("user_id", str(user_id)).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="gmail_update_sync_cursor") from exc

        effective_next = update_fields.get("next_page_token", conn.get("next_page_token"))
        return GmailSyncResponse(
            synced_count=synced,
            skipped_count=skipped,
            failed_count=failed,
            has_more=bool(effective_next),
            last_synced_at=_parse_dt(now_iso),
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

    async def _analyze_gmail_message(self, msg: ParsedGmailMessage, *, user_id: UUID) -> dict[str, Any]:
        suspicious_links = _identify_suspicious_links(msg.urls, msg.sender_domain)
        suspicious_sender = bool(msg.sender_mismatch)
        text = _build_analysis_input(msg)

        # 1. Reuse configured HTTP AI service (Member 2 Unified AI Risk Engine on Render)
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
                timeout=8.0,
            )
            classification, risk_score = _map_ai_result_to_gmail_class(
                result,
                suspicious_links=suspicious_links,
                suspicious_sender=suspicious_sender,
            )
            reasons = list(result.reasons)
            if suspicious_sender:
                reasons.insert(0, f"Reply-To domain ({msg.reply_to_domain}) does not match sender domain ({msg.sender_domain}).")
            if suspicious_links and not any("link" in r.lower() or "url" in r.lower() for r in reasons):
                reasons.append(f"Contains {len(suspicious_links)} suspicious link(s).")
            return {
                "classification": classification,
                "risk_score": risk_score,
                "analysis_status": "complete",
                "detection_reasons": reasons[:25],
                "suspicious_links": suspicious_links,
                "suspicious_sender": suspicious_sender,
                "explanation_summary": f"Analyzed by LoanShield AI ({classification.replace('_', ' ').title()}, risk score {risk_score}/100).",
                "recommended_actions": _default_actions(classification),
                "model_version": result.model_version[:64],
                "ai_failure_reason": None,
            }
        except Exception as exc:
            http_err = type(exc).__name__
            logger.warning("HTTP AI analysis unavailable for Gmail message (%s).", http_err)

        # 2. Only load in-process LocalRiskAdapter when no external AI_SERVICE_URL is configured
        #    (avoids loading heavy ML models / OOM-crashing Render's Core web worker on a timeout).
        if not self._settings.ai_service_url:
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
                    score = local.risk_score
                    if (suspicious_links or suspicious_sender) and classification == "SAFE":
                        classification = "SUSPICIOUS"
                        score = max(score, 30)
                    reasons = list(local.detection_reasons)
                    if suspicious_sender:
                        reasons.insert(0, f"Reply-To domain ({msg.reply_to_domain}) does not match sender domain ({msg.sender_domain}).")
                    return {
                        "classification": classification,
                        "risk_score": score,
                        "analysis_status": local.analysis_status,
                        "detection_reasons": reasons[:25],
                        "suspicious_links": suspicious_links,
                        "suspicious_sender": suspicious_sender,
                        "explanation_summary": local.explanation_summary,
                        "recommended_actions": local.recommended_actions or _default_actions(classification),
                        "model_version": local.model_version[:64],
                        "ai_failure_reason": None,
                    }
            except Exception as exc:
                logger.warning("LocalRiskAdapter unavailable for Gmail message (%s).", type(exc).__name__)

        # 3. Honest fallback: NEVER mark Safe when AI engine failed/unavailable
        reasons = []
        if suspicious_sender:
            reasons.append(f"Reply-To domain ({msg.reply_to_domain}) does not match sender domain ({msg.sender_domain}).")
        if suspicious_links:
            reasons.append(f"Contains {len(suspicious_links)} suspicious link(s).")
        if not reasons:
            reasons.append("AI analysis service was temporarily unavailable; awaiting retry.")
        return {
            "classification": "PENDING_ANALYSIS",
            "risk_score": 0,
            "analysis_status": "unavailable",
            "detection_reasons": reasons,
            "suspicious_links": suspicious_links,
            "suspicious_sender": suspicious_sender,
            "explanation_summary": "Automated AI analysis was unavailable; message remains pending verification.",
            "recommended_actions": _default_actions("PENDING_ANALYSIS"),
            "model_version": "pending",
            "ai_failure_reason": f"AI engine unavailable ({http_err}). Click Re-analyze to retry.",
        }

    # ------------------------------------------------------------------
    # Queries, Analytics, Re-analyze & Delete (Strictly user-scoped)
    # ------------------------------------------------------------------
    def list_messages(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        category: GmailCategoryFilter = "ALL",
        search_query: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
    ) -> GmailMessageListResponse:
        try:
            res = (
                adapter.client.table("gmail_messages")
                .select(
                    "id,gmail_message_id,thread_id,sender_name,sender_email,sender_domain,"
                    "subject,snippet,has_attachments,received_at,analyzed_at,classification,"
                    "risk_score,analysis_status,suspicious_sender,suspicious_links,model_version"
                )
                .eq("user_id", str(user_id))
                .order("received_at", desc=True)
                .order("id", desc=True)
                .limit(500)
                .execute()
            )
            all_rows = _rows(res)
        except Exception as exc:
            raise _map_db_error(exc, context="list_gmail_messages") from exc

        counts = GmailCategoryCounts(ALL=len(all_rows))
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

        q_lower = (search_query or "").strip().lower()
        filtered: list[dict[str, Any]] = []
        for r in all_rows:
            if category != "ALL" and str(r.get("classification") or "") != category:
                continue
            if q_lower:
                haystack = " ".join(
                    str(r.get(k) or "")
                    for k in ("sender_name", "sender_email", "sender_domain", "subject", "snippet")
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
        return GmailMessageDetailResponse(
            **base.model_dump(),
            body_text=body_text,
            detection_reasons=list(row.get("detection_reasons") or []),
            suspicious_links=list(row.get("suspicious_links") or []),
            explanation_summary=row.get("explanation_summary"),
            recommended_actions=list(row.get("recommended_actions") or []),
            ai_failure_reason=row.get("ai_failure_reason"),
        )

    async def reanalyze_message(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> GmailMessageDetailResponse:
        row = self._get_message_row(user_id=user_id, message_id=message_id, adapter=adapter)
        body_text = (
            self._crypto.decrypt(str(row["body_ciphertext"]), user_id=user_id, message_id=message_id)
            if row.get("body_ciphertext")
            else None
        ) or str(row.get("snippet") or "")
        from backend.app.integrations.gmail_client import _extract_urls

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
        )
        analysis = await self._analyze_gmail_message(parsed, user_id=user_id)
        analysis["analyzed_at"] = _utc_now().isoformat() if analysis["analysis_status"] != "pending" else None
        analysis["updated_at"] = _utc_now().isoformat()
        try:
            (
                adapter.client.table("gmail_messages")
                .update(analysis)
                .eq("id", str(message_id))
                .eq("user_id", str(user_id))
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="reanalyze_gmail_message") from exc
        return self.get_message_detail(user_id=user_id, message_id=message_id, adapter=adapter)

    def get_analytics(self, *, user_id: UUID, adapter: SupabaseDataAdapter) -> GmailAnalyticsResponse:
        conn = self._get_connection_row(user_id=user_id, adapter=adapter)
        try:
            res = (
                adapter.client.table("gmail_messages")
                .select("classification,risk_score")
                .eq("user_id", str(user_id))
                .limit(1000)
                .execute()
            )
            rows = _rows(res)
        except Exception as exc:
            raise _map_db_error(exc, context="gmail_analytics") from exc

        safe = suspicious = high_risk = spam = pending = 0
        scores: list[int] = []
        for r in rows:
            cls = str(r.get("classification") or "PENDING_ANALYSIS")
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
            if cls != "PENDING_ANALYSIS":
                scores.append(int(r.get("risk_score") or 0))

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
        try:
            res = (
                adapter.client.table("gmail_connections")
                .select(
                    "user_id,gmail_email,status,access_token_ciphertext,refresh_token_ciphertext,"
                    "token_expires_at,scope,last_synced_at,last_sync_error,next_page_token"
                )
                .eq("user_id", str(user_id))
                .limit(1)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="get_gmail_connection") from exc
        return _first_row(res)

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
        )
