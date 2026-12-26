"""Integration tests for full Gmail pagination, auto-analysis, AI 404 fix & retry backoff."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from uuid import UUID, uuid4

import httpx
import pytest

from backend.app.config import AppSettings
from backend.app.core.crypto import MessageCryptoBox
from backend.app.core.exceptions import AIServiceUnavailableError
from backend.app.integrations.ai_client import (
    AnalysisResult,
    HttpAIServiceClient,
    reset_ai_endpoint_cache,
)
from backend.app.integrations.gmail_client import GmailApiClient
from backend.app.integrations.supabase import derive_idempotent_message_id
from backend.app.services.gmail_pipeline import (
    MAX_ANALYSIS_ATTEMPTS,
    RETRY_BACKOFF_SECONDS,
    compute_retry_delay_seconds,
    get_gmail_coordinator,
)
from backend.app.services.gmail_service import GmailService


def _b64url(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).rstrip(b"=").decode("ascii")


class _FakeRes:
    def __init__(self, data: list[dict[str, Any]]) -> None:
        self.data = data


class _FakeTable:
    def __init__(self, rows: list[dict[str, Any]], *, fail_retry_cols: bool = False) -> None:
        self._rows = rows
        self._fail_retry_cols = fail_retry_cols
        self._op = "select"
        self._cols = "*"
        self._payload: dict[str, Any] = {}
        self._filters: list[tuple[str, str, Any]] = []
        self._limit: Optional[int] = None
        self._on_conflict: Optional[str] = None

    def select(self, cols: str = "*") -> "_FakeTable":
        self._op = "select"
        self._cols = cols
        return self

    def upsert(self, payload: dict[str, Any], on_conflict: Optional[str] = None) -> "_FakeTable":
        self._op = "upsert"
        self._payload = dict(payload)
        self._on_conflict = on_conflict
        return self

    def update(self, payload: dict[str, Any]) -> "_FakeTable":
        self._op = "update"
        self._payload = dict(payload)
        return self

    def insert(self, payload: dict[str, Any]) -> "_FakeTable":
        self._op = "insert"
        self._payload = dict(payload)
        return self

    def delete(self) -> "_FakeTable":
        self._op = "delete"
        return self

    def eq(self, col: str, val: Any) -> "_FakeTable":
        self._filters.append(("eq", col, str(val)))
        return self

    def in_(self, col: str, vals: list[Any]) -> "_FakeTable":
        self._filters.append(("in", col, {str(v) for v in vals}))
        return self

    def order(self, col: str, desc: bool = False) -> "_FakeTable":  # noqa: ARG002
        return self

    def limit(self, n: int) -> "_FakeTable":
        self._limit = n
        return self

    def _matches(self, row: dict[str, Any]) -> bool:
        for op, col, val in self._filters:
            rv = str(row.get(col) if row.get(col) is not None else "")
            if op == "eq" and rv != val:
                return False
            if op == "in" and rv not in val:
                return False
        return True

    def execute(self) -> _FakeRes:
        if self._fail_retry_cols and (
            "analysis_attempts" in self._cols or "analysis_attempts" in self._payload
        ):
            raise RuntimeError("ERROR: column gmail_messages.analysis_attempts does not exist (42703)")
        if self._op == "select":
            matched = [dict(r) for r in self._rows if self._matches(r)]
            return _FakeRes(matched[: self._limit] if self._limit else matched)
        if self._op == "insert":
            self._rows.append(dict(self._payload))
            return _FakeRes([dict(self._payload)])
        if self._op == "upsert":
            if self._on_conflict == "user_id,gmail_message_id":
                for i, r in enumerate(self._rows):
                    if (
                        str(r.get("user_id")) == str(self._payload.get("user_id"))
                        and str(r.get("gmail_message_id")) == str(self._payload.get("gmail_message_id"))
                    ):
                        self._rows[i] = dict(self._payload)
                        return _FakeRes([dict(self._rows[i])])
            self._rows.append(dict(self._payload))
            return _FakeRes([dict(self._payload)])
        if self._op == "update":
            updated = []
            for r in self._rows:
                if self._matches(r):
                    r.update(self._payload)
                    updated.append(dict(r))
            return _FakeRes(updated)
        if self._op == "delete":
            kept, removed = [], []
            for r in self._rows:
                if self._matches(r):
                    removed.append(dict(r))
                else:
                    kept.append(r)
            self._rows[:] = kept
            return _FakeRes(removed)
        return _FakeRes([])


class _FakeClient:
    def __init__(self, tables: dict[str, list[dict[str, Any]]], *, fail_retry_cols: bool = False) -> None:
        self._tables = tables
        self._fail_retry_cols = fail_retry_cols

    def table(self, name: str) -> _FakeTable:
        return _FakeTable(self._tables[name], fail_retry_cols=self._fail_retry_cols)


class _FakeAdapter:
    def __init__(self, client: _FakeClient) -> None:
        self.client = client


class _FlakyAI:
    def __init__(self, *, fail: bool = True) -> None:
        self.fail = fail
        self.calls = 0

    async def analyze_message(self, message: str, _meta: dict[str, Any]) -> AnalysisResult:
        self.calls += 1
        if self.fail:
            raise AIServiceUnavailableError("AI backend temporarily down", code="ai_service_unavailable")
        score = 88 if "otp" in message.lower() else 6
        return AnalysisResult(
            classification="scam" if score >= 70 else "legitimate",
            confidence=0.92,
            risk_score=score,
            decision="quarantine" if score >= 70 else "allow",
            reasons=["Detected by cloud AI."] if score >= 70 else [],
            model_version="cloud-ai-v2",
        )

    async def health_check(self) -> dict[str, Any]:
        return {"status": "unavailable" if self.fail else "healthy"}


def test_retry_backoff_schedule_matches_spec() -> None:
    assert RETRY_BACKOFF_SECONDS == (30, 120, 300, 600, 900)
    assert compute_retry_delay_seconds(1) == 30
    assert compute_retry_delay_seconds(2) == 120
    assert compute_retry_delay_seconds(3) == 300
    assert compute_retry_delay_seconds(4) == 600
    assert compute_retry_delay_seconds(5) == 900


@pytest.mark.anyio
async def test_ai_client_detects_self_url_and_prevents_false_healthy() -> None:
    reset_ai_endpoint_cache()
    hits = {"analyze": 0, "legacy_analyze": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/ai-risk/health":
            return httpx.Response(404, json={"detail": "Not Found"})
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "healthy", "service": "LoanShield AI API", "version": "v1"})
        if request.url.path == "/api/v1/ai-risk/analyze":
            hits["analyze"] += 1
            return httpx.Response(404, json={"detail": "Not Found"})
        if request.url.path == "/analyze":
            hits["legacy_analyze"] += 1
            return httpx.Response(404, json={"detail": "Not Found"})
        return httpx.Response(404)

    client = HttpAIServiceClient(
        "https://hackday2-0.onrender.com",
        transport=httpx.MockTransport(handler),
    )
    health = await client.health_check()
    assert health["status"] == "misconfigured"
    assert health["contract"] == "core_api_self_url"

    # Negative cache prevents repeated 404 self-calls across dozens of emails.
    with pytest.raises(AIServiceUnavailableError) as exc1:
        await client.analyze_message("test message", {})
    assert exc1.value.code == "ai_service_endpoint_missing"
    with pytest.raises(AIServiceUnavailableError):
        await client.analyze_message("test message 2", {})
    assert hits["analyze"] == 0
    assert hits["legacy_analyze"] == 0
    reset_ai_endpoint_cache()


@pytest.mark.anyio
async def test_full_gmail_pagination_over_50_messages_and_auto_analysis() -> None:
    get_gmail_coordinator().reset_for_tests()
    uid = uuid4()
    crypto = MessageCryptoBox(raw_key=b"\x07" * 32, environment="test")
    ai = _FlakyAI(fail=True)
    saw_label_filter: list[Optional[str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/gmail/v1/users/me/messages":
            saw_label_filter.append(request.url.params.get("labelIds"))
            tok = request.url.params.get("pageToken")
            if tok is None:
                ids = [{"id": f"m-{i}"} for i in range(1, 26)]
                return httpx.Response(200, json={"messages": ids, "nextPageToken": "p2"})
            if tok == "p2":
                ids = [{"id": f"m-{i}"} for i in range(26, 51)]
                return httpx.Response(200, json={"messages": ids, "nextPageToken": "p3"})
            ids = [{"id": f"m-{i}"} for i in range(51, 66)]
            return httpx.Response(200, json={"messages": ids})

        mid = request.url.path.rsplit("/", 1)[-1]
        num = int(mid.split("-")[1])
        if num == 65:
            # One vague message to verify unavailable fallback never marks Safe
            subj, body, frm = "Hello", "Hello body", "someone@example.com"
        elif num % 3 == 0:
            subj = f"Urgent: Share OTP for alert #{num}"
            body = "Your account will be frozen today. Reply with your 6-digit OTP and ATM PIN immediately."
            frm = "Bank Help <alert@scam-fix.example.xyz>"
        elif num % 3 == 1:
            subj = f"Account debited by INR {1000 + num}"
            body = f"Your savings account ending 4821 was debited by INR {1000 + num} via UPI payment. Available balance INR 45,000."
            frm = "Retail Bank <alerts@alerts.example-bank.test>"
        else:
            subj = f"Order confirmed #SK-{40000 + num}"
            body = "Thank you for your order. Your package has shipped and estimated delivery is Friday."
            frm = "ShopKart <orders@orders.example-shop.test>"
        return httpx.Response(
            200,
            json={
                "id": mid,
                "threadId": f"th-{mid}",
                "internalDate": str(1798260000000 + num * 1000),
                "snippet": body,
                "labelIds": ["INBOX", "UNREAD"] if num % 2 == 0 else ["SENT"],
                "payload": {
                    "mimeType": "text/plain",
                    "headers": [{"name": "From", "value": frm}, {"name": "Subject", "value": subj}],
                    "body": {"data": _b64url(body)},
                },
            },
        )

    tables: dict[str, list[dict[str, Any]]] = {
        "gmail_connections": [
            {
                "user_id": str(uid),
                "gmail_email": "user@example.test",
                "status": "connected",
                "access_token_ciphertext": crypto.encrypt(
                    "tok", user_id=uid, message_id=derive_idempotent_message_id(uid, "gmail_access_token")
                ),
                "refresh_token_ciphertext": None,
                "token_expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
            }
        ],
        "gmail_messages": [],
    }

    svc = GmailService(
        settings=AppSettings(_env_file=None, environment="test", ai_service_url="https://ai.example.test"),
        gmail_client=GmailApiClient(client_id="id", client_secret="sec", transport=httpx.MockTransport(handler)),
        ai_client=ai,
        crypto_box=crypto,
    )
    adapter = _FakeAdapter(_FakeClient(tables))

    # Full sync fetches all 65 messages across all 3 pages (no 15-message cap, no INBOX-only restriction)
    res = await svc.sync_inbox(user_id=uid, adapter=adapter, sync_all=True, scope="all", max_results=25)
    assert res.total_discovered == 65
    assert res.fetched_count == 65
    assert res.saved_count == 65
    assert res.skipped_count == 0
    assert res.pages_fetched == 3
    assert res.truncated is False
    assert all(lbl is None for lbl in saw_label_filter)
    assert len(tables["gmail_messages"]) == 65

    # Clear messages were automatically analyzed via local 16-category + URL security fallback even with cloud AI down!
    by_id = {r["gmail_message_id"]: r for r in tables["gmail_messages"]}
    assert by_id["m-3"]["primary_category"] == "suspicious_fraud"
    assert by_id["m-3"]["risk_score"] >= 81
    assert by_id["m-3"]["analysis_status"] == "partial"
    assert by_id["m-1"]["primary_category"] == "banking_finance"
    assert by_id["m-1"]["classification"] == "SAFE"
    assert by_id["m-2"]["primary_category"] == "shopping_ecommerce"

    # Vague message remained PENDING_ANALYSIS (never falsely marked Safe) with retry scheduled
    assert by_id["m-65"]["classification"] == "PENDING_ANALYSIS"
    assert by_id["m-65"]["risk_score"] == 0
    assert by_id["m-65"]["analysis_attempts"] >= 1
    assert by_id["m-65"]["next_retry_at"] is not None

    # Running backfill again skips all 65 duplicates without deleting or duplicating rows
    res2 = await svc.sync_inbox(user_id=uid, adapter=adapter, sync_all=True, scope="all", max_results=25)
    assert res2.saved_count == 0
    assert res2.skipped_count == 65
    assert len(tables["gmail_messages"]) == 65

    # Live progress endpoint merges coordinator + DB counts accurately
    prog = await svc.get_sync_progress(user_id=uid, adapter=adapter)
    assert prog.total_discovered == 65
    assert prog.total_in_db == 65
    assert prog.analyzed == 64
    assert prog.pending == 1
    assert prog.failed == 0

    # Cloud AI recovers -> Retry Failed upgrades the pending message cleanly!
    ai.fail = False
    retry_res = await svc.retry_failed_messages(user_id=uid, adapter=adapter, batch_size=20)
    assert retry_res.retried_count == 1
    assert retry_res.analyzed_count == 1
    assert by_id["m-65"]["analysis_status"] == "complete"
    assert by_id["m-65"]["analysis_attempts"] == 0

    # Failed reanalysis NEVER overwrites an existing valid security score!
    ai.fail = True
    prev_score = by_id["m-3"]["risk_score"]
    await svc.reanalyze_message(user_id=uid, message_id=UUID(by_id["m-3"]["id"]), adapter=adapter)
    assert by_id["m-3"]["risk_score"] == prev_score

    # Schema fallback works seamlessly if 20261226220000 migration is not yet applied
    legacy_adapter = _FakeAdapter(_FakeClient(tables, fail_retry_cols=True))
    legacy_prog = await svc.get_sync_progress(user_id=uid, adapter=legacy_adapter)
    assert legacy_prog.total_in_db == 65
    assert MAX_ANALYSIS_ATTEMPTS == 5
