"""Unit tests for Real Gmail Inbox Sync, MIME decoding, encryption, AI & user isolation."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse
from uuid import UUID, uuid4

import httpx
import pytest

from backend.app.config import AppSettings
from backend.app.core.exceptions import AIServiceUnavailableError
from backend.app.integrations.ai_client import AnalysisResult
from backend.app.integrations.gmail_client import GmailApiClient, parse_gmail_message
from backend.app.services.gmail_service import GmailService
from backend.app.core.crypto import MessageCryptoBox


def _b64url(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).rstrip(b"=").decode("ascii")


class _FakeResult:
    def __init__(self, data: list[dict[str, Any]]) -> None:
        self.data = data


class _FakeQuery:
    def __init__(self, table: list[dict[str, Any]], user_scope: Optional[str] = None) -> None:
        self._table = table
        self._user_scope = user_scope
        self._filters: list[tuple[str, str, Any]] = []
        self._op = "select"
        self._payload: Any = None
        self._on_conflict: Optional[str] = None
        self._limit: Optional[int] = None
        self._orders: list[tuple[str, bool]] = []

    def select(self, _cols: str = "*") -> "_FakeQuery":
        self._op = "select"
        return self

    def insert(self, payload: dict[str, Any]) -> "_FakeQuery":
        self._op = "insert"
        self._payload = dict(payload)
        return self

    def upsert(self, payload: dict[str, Any], on_conflict: Optional[str] = None) -> "_FakeQuery":
        self._op = "upsert"
        self._payload = dict(payload)
        self._on_conflict = on_conflict
        return self

    def update(self, payload: dict[str, Any]) -> "_FakeQuery":
        self._op = "update"
        self._payload = dict(payload)
        return self

    def delete(self) -> "_FakeQuery":
        self._op = "delete"
        return self

    def eq(self, col: str, val: Any) -> "_FakeQuery":
        self._filters.append(("eq", col, val))
        return self

    def in_(self, col: str, vals: list[Any]) -> "_FakeQuery":
        self._filters.append(("in", col, set(vals)))
        return self

    def order(self, col: str, desc: bool = False) -> "_FakeQuery":
        self._orders.append((col, desc))
        return self

    def limit(self, n: int) -> "_FakeQuery":
        self._limit = n
        return self

    def _matches(self, row: dict[str, Any]) -> bool:
        if self._user_scope is not None and str(row.get("user_id")) != self._user_scope:
            return False
        for op, col, val in self._filters:
            rv = row.get(col)
            if op == "eq" and str(rv) != str(val):
                return False
            if op == "in" and rv not in val:
                return False
        return True

    def execute(self) -> _FakeResult:
        if self._op == "select":
            rows = [dict(r) for r in self._table if self._matches(r)]
            for col, desc in reversed(self._orders):
                rows.sort(key=lambda r: str(r.get(col) or ""), reverse=desc)
            if self._limit is not None:
                rows = rows[: self._limit]
            return _FakeResult(rows)
        if self._op == "insert":
            row = dict(self._payload)
            self._table.append(row)
            return _FakeResult([dict(row)])
        if self._op == "upsert":
            if self._on_conflict == "user_id,gmail_message_id":
                for i, r in enumerate(self._table):
                    if r.get("user_id") == self._payload.get("user_id") and r.get("gmail_message_id") == self._payload.get("gmail_message_id"):
                        self._table[i] = dict(self._payload)
                        return _FakeResult([dict(self._table[i])])
            self._table.append(dict(self._payload))
            return _FakeResult([dict(self._payload)])
        if self._op == "update":
            updated = []
            for r in self._table:
                if self._matches(r):
                    r.update(self._payload)
                    updated.append(dict(r))
            return _FakeResult(updated)
        if self._op == "delete":
            kept = []
            removed = []
            for r in self._table:
                if self._matches(r):
                    removed.append(dict(r))
                else:
                    kept.append(r)
            self._table[:] = kept
            return _FakeResult(removed)
        raise AssertionError(self._op)


class _FakeDB:
    def __init__(self) -> None:
        self.tables: dict[str, list[dict[str, Any]]] = {
            "gmail_connections": [],
            "gmail_messages": [],
        }

    def client_for(self, user_id: Optional[UUID]) -> "_FakeClient":
        return _FakeClient(self, str(user_id) if user_id else None)


class _FakeClient:
    def __init__(self, db: _FakeDB, user_scope: Optional[str]) -> None:
        self._db = db
        self._user_scope = user_scope

    def table(self, name: str) -> _FakeQuery:
        return _FakeQuery(self._db.tables[name], user_scope=self._user_scope)


class _FakeAdapter:
    def __init__(self, db: _FakeDB, user_id: UUID) -> None:
        self.client = db.client_for(user_id)


class _FakeAI:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.calls = 0

    async def analyze_message(self, message: str, _meta: dict[str, Any]) -> AnalysisResult:
        self.calls += 1
        if self.fail:
            raise AIServiceUnavailableError("down")
        lower = message.lower()
        if "otp" in lower or "instant loan" in lower or "bit.ly" in lower:
            return AnalysisResult(
                classification="scam",
                confidence=0.95,
                risk_score=88,
                decision="quarantine",
                reasons=["Requests OTP or contains phishing loan link."],
                model_version="test-ai-v1",
            )
        if "offer" in lower or "promo" in lower:
            return AnalysisResult(
                classification="spam",
                confidence=0.8,
                risk_score=60,
                decision="review",
                reasons=["Unsolicited promotional content."],
                model_version="test-ai-v1",
            )
        return AnalysisResult(
            classification="legitimate",
            confidence=0.9,
            risk_score=5,
            decision="allow",
            reasons=[],
            model_version="test-ai-v1",
        )

    async def health_check(self) -> dict[str, Any]:
        return {"status": "healthy"}


def _settings() -> AppSettings:
    return AppSettings(
        _env_file=None,
        environment="test",
        google_client_id="client-id-123.apps.googleusercontent.com",
        google_client_secret="client-secret-test",
        supabase_jwt_secret="hmac-seed-for-tests-only",
        cors_origins="https://mgowthamkumar.github.io",
        frontend_app_url="https://mgowthamkumar.github.io/hackday2.0/",
    )


def test_parse_gmail_message_multipart_html_spoof_and_attachments() -> None:
    raw = {
        "id": "gm-100",
        "threadId": "th-100",
        "internalDate": str(int(datetime(2026, 12, 26, 6, 0, tzinfo=timezone.utc).timestamp() * 1000)),
        "snippet": "Urgent KYC update needed",
        "payload": {
            "mimeType": "multipart/mixed",
            "headers": [
                {"name": "From", "value": "Fake Bank <alert@safe-bank.com>"},
                {"name": "Reply-To", "value": "scammer@evil.example"},
                {"name": "Subject", "value": "Urgent instant loan KYC"},
            ],
            "parts": [
                {
                    "mimeType": "text/html",
                    "body": {
                        "data": _b64url(
                            "<html><head><style>.x{}</style></head><body><script>evil()</script>"
                            "<p>Pay Rs 999 now and share OTP at http://bit.ly/fake-kyc</p></body></html>"
                        )
                    },
                },
                {
                    "mimeType": "application/pdf",
                    "filename": "approval.pdf",
                    "body": {"attachmentId": "att-1"},
                },
            ],
        },
    }
    parsed = parse_gmail_message(raw)
    assert parsed.gmail_message_id == "gm-100"
    assert parsed.sender_name == "Fake Bank"
    assert parsed.sender_email == "alert@safe-bank.com"
    assert parsed.sender_domain == "safe-bank.com"
    assert parsed.sender_mismatch is True
    assert parsed.has_attachments is True
    assert "evil()" not in parsed.body_text
    assert "Pay Rs 999 now" in parsed.body_text
    assert "http://bit.ly/fake-kyc" in parsed.urls


@pytest.mark.anyio
async def test_gmail_oauth_sync_dedup_refresh_analytics_and_isolation() -> None:
    user_a = uuid4()
    user_b = uuid4()
    db = _FakeDB()
    crypto = MessageCryptoBox(raw_key=b"\x01" * 32, environment="test")
    ai = _FakeAI()
    calls = {"token_refresh": 0, "list": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url == httpx.URL("https://oauth2.googleapis.com/token"):
            body = request.content.decode("utf-8")
            if "grant_type=refresh_token" in body:
                calls["token_refresh"] += 1
                return httpx.Response(200, json={"access_token": "tok-refreshed", "expires_in": 3600})
            return httpx.Response(
                200,
                json={
                    "access_token": "tok-initial",
                    "refresh_token": "rtok-secret",
                    "expires_in": 3600,
                    "scope": "https://www.googleapis.com/auth/gmail.readonly email",
                },
            )
        if request.url == httpx.URL("https://gmail.googleapis.com/gmail/v1/users/me/profile"):
            return httpx.Response(200, json={"emailAddress": "alice@gmail.com"})
        if request.url.path == "/gmail/v1/users/me/messages":
            calls["list"] += 1
            if request.url.params.get("pageToken") == "page-2":
                return httpx.Response(200, json={"messages": [{"id": "m3"}]})
            return httpx.Response(
                200,
                json={"messages": [{"id": "m1"}, {"id": "m2"}], "nextPageToken": "page-2"},
            )
        if request.url.path.startswith("/gmail/v1/users/me/messages/"):
            mid = request.url.path.rsplit("/", 1)[-1]
            subjects = {
                "m1": ("Instant loan OTP required", "Share OTP at http://bit.ly/loan-scam"),
                "m2": ("Team meeting notes", "Agenda for Monday sync."),
                "m3": ("Mega promo offer", "Special discount promo email."),
            }
            subj, body_txt = subjects[mid]
            return httpx.Response(
                200,
                json={
                    "id": mid,
                    "threadId": f"th-{mid}",
                    "internalDate": "1798260000000",
                    "snippet": body_txt,
                    "payload": {
                        "mimeType": "text/plain",
                        "headers": [
                            {"name": "From", "value": "Sender <sender@example.com>"},
                            {"name": "Subject", "value": subj},
                        ],
                        "body": {"data": _b64url(body_txt)},
                    },
                },
            )
        return httpx.Response(404)

    cfg = _settings()
    gmail_client = GmailApiClient(
        client_id=cfg.google_client_id,
        client_secret=cfg.google_client_secret,
        transport=httpx.MockTransport(handler),
    )
    svc = GmailService(settings=cfg, gmail_client=gmail_client, ai_client=ai, crypto_box=crypto)

    # 1. Start OAuth bound to user_a (read-only scope + PKCE S256)
    auth_url = await svc.start_oauth(
        user_id=user_a,
        redirect_uri="https://hackday2-0.onrender.com/api/v1/gmail/oauth/callback",
    )
    qs = parse_qs(urlparse(auth_url).query)
    assert "gmail.readonly" in qs["scope"][0]
    assert qs["code_challenge_method"] == ["S256"]
    state_tok = qs["state"][0]

    # 2. Callback exchanges code & stores ENCRYPTED tokens (never plaintext)
    frontend_url, suffix = await svc.handle_oauth_callback(
        code="g-code-1",
        state_token=state_tok,
        error=None,
        redirect_uri="https://hackday2-0.onrender.com/api/v1/gmail/oauth/callback",
        admin_client=db.client_for(None),
    )
    assert frontend_url == "https://mgowthamkumar.github.io/hackday2.0/"
    assert suffix == "#/real-messages?gmail=connected"
    stored_conn = db.tables["gmail_connections"][0]
    assert stored_conn["access_token_ciphertext"].startswith("enc:v1:")
    assert stored_conn["refresh_token_ciphertext"].startswith("enc:v1:")
    assert "tok-initial" not in json.dumps(stored_conn)
    assert "rtok-secret" not in json.dumps(stored_conn)

    # Replay of same single-use state fails safely
    _, replay_suffix = await svc.handle_oauth_callback(
        code="g-code-1",
        state_token=state_tok,
        error=None,
        redirect_uri="https://hackday2-0.onrender.com/api/v1/gmail/oauth/callback",
        admin_client=db.client_for(None),
    )
    assert "state_expired" in replay_suffix

    adapter_a = _FakeAdapter(db, user_a)
    adapter_b = _FakeAdapter(db, user_b)

    # 3. Initial sync fetches m1 & m2 and analyzes them
    res1 = await svc.sync_inbox(user_id=user_a, adapter=adapter_a, max_results=2)
    assert res1.synced_count == 2
    assert res1.skipped_count == 0
    assert res1.has_more is True
    assert ai.calls == 2

    # 4. Refresh sync skips duplicates and does NOT re-analyze unchanged messages
    res2 = await svc.sync_inbox(user_id=user_a, adapter=adapter_a, max_results=2)
    assert res2.synced_count == 0
    assert res2.skipped_count == 2
    assert ai.calls == 2

    # 5. Expired access token triggers automatic refresh + load_more fetches m3
    db.tables["gmail_connections"][0]["token_expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    res3 = await svc.sync_inbox(user_id=user_a, adapter=adapter_a, max_results=2, load_more=True)
    assert calls["token_refresh"] == 1
    assert res3.synced_count == 1
    assert res3.has_more is False

    # 6. Analytics & listing reflect real messages
    ana = svc.get_analytics(user_id=user_a, adapter=adapter_a)
    assert ana.total_messages == 3
    assert ana.high_risk_count == 1
    assert ana.safe_count == 1
    assert ana.spam_count == 1

    listed_a = svc.list_messages(user_id=user_a, adapter=adapter_a)
    assert len(listed_a.items) == 3
    scam_item = next(i for i in listed_a.items if i.gmail_message_id == "m1")
    detail = svc.get_message_detail(user_id=user_a, message_id=scam_item.id, adapter=adapter_a)
    assert "http://bit.ly/loan-scam" in detail.suspicious_links
    assert "Share OTP" in (detail.body_text or "")

    # 7. Strict cross-user isolation: user_b cannot see or delete user_a's messages
    listed_b = svc.list_messages(user_id=user_b, adapter=adapter_b)
    assert listed_b.items == []
    with pytest.raises(Exception):
        svc.get_message_detail(user_id=user_b, message_id=scam_item.id, adapter=adapter_b)
    with pytest.raises(Exception):
        svc.delete_message(user_id=user_b, message_id=scam_item.id, adapter=adapter_b)


@pytest.mark.anyio
async def test_gmail_ai_unavailable_marks_pending_never_safe() -> None:
    user_id = uuid4()
    db = _FakeDB()
    crypto = MessageCryptoBox(raw_key=b"\x02" * 32, environment="test")
    ai = _FakeAI(fail=True)
    cfg = _settings()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/gmail/v1/users/me/messages":
            return httpx.Response(200, json={"messages": [{"id": "m-pending"}]})
        return httpx.Response(
            200,
            json={
                "id": "m-pending",
                "internalDate": "1798260000000",
                "snippet": "Check this email",
                "payload": {
                    "mimeType": "text/plain",
                    "headers": [{"name": "From", "value": "x@example.com"}, {"name": "Subject", "value": "Hello"}],
                    "body": {"data": _b64url("Hello body")},
                },
            },
        )

    db.tables["gmail_connections"].append({
        "user_id": str(user_id),
        "gmail_email": "alice@gmail.com",
        "status": "connected",
        "access_token_ciphertext": crypto.encrypt("tok", user_id=user_id, message_id=UUID("00000000-0000-0000-0000-000000000001")),
        "refresh_token_ciphertext": None,
        "token_expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
    })
    # Encrypt with the canonical derived ID used by GmailService
    from backend.app.integrations.supabase import derive_idempotent_message_id

    db.tables["gmail_connections"][0]["access_token_ciphertext"] = crypto.encrypt(
        "tok", user_id=user_id, message_id=derive_idempotent_message_id(user_id, "gmail_access_token")
    )

    svc = GmailService(
        settings=cfg,
        gmail_client=GmailApiClient(client_id="id", client_secret="sec", transport=httpx.MockTransport(handler)),
        ai_client=ai,
        crypto_box=crypto,
    )
    adapter = _FakeAdapter(db, user_id)
    res = await svc.sync_inbox(user_id=user_id, adapter=adapter)
    assert res.synced_count == 1
    msg = svc.list_messages(user_id=user_id, adapter=adapter).items[0]
    assert msg.classification == "PENDING_ANALYSIS"
    assert msg.risk_score == 0
