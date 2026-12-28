"""Unit tests for lazy backend.services imports and Gmail AI model fallback tiers."""

from __future__ import annotations

import hashlib
import json
import sys
import types
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from uuid import UUID, uuid4

import pytest

from backend.app.config import AppSettings
from backend.app.core.crypto import MessageCryptoBox
from backend.app.core.exceptions import AIServiceUnavailableError
from backend.app.services.gmail_service import GmailService, ParsedGmailMessage


class _FakeRes:
    def __init__(self, data: list[dict[str, Any]]) -> None:
        self.data = data


class _FakeTable:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows
        self._op = "select"
        self._payload: dict[str, Any] = {}
        self._filters: list[tuple[str, str]] = []
        self._limit: Optional[int] = None

    def select(self, _cols: str = "*") -> "_FakeTable":
        self._op = "select"
        return self

    def update(self, payload: dict[str, Any]) -> "_FakeTable":
        self._op = "update"
        self._payload = dict(payload)
        return self

    def eq(self, col: str, val: Any) -> "_FakeTable":
        self._filters.append((col, str(val)))
        return self

    def limit(self, n: int) -> "_FakeTable":
        self._limit = n
        return self

    def execute(self) -> _FakeRes:
        matched = [
            r for r in self._rows
            if all(str(r.get(c) if r.get(c) is not None else "") == v for c, v in self._filters)
        ]
        if self._op == "select":
            rows = [dict(r) for r in matched]
            return _FakeRes(rows[: self._limit] if self._limit is not None else rows)
        if self._op == "update":
            for r in matched:
                r.update(self._payload)
            return _FakeRes([dict(r) for r in matched])
        return _FakeRes([])


class _FakeAdapter:
    def __init__(self, tables: dict[str, list[dict[str, Any]]]) -> None:
        self.client = types.SimpleNamespace(table=lambda name: _FakeTable(tables[name]))


class _MissingEndpointAI:
    async def analyze_message(self, _message: str, _meta: dict[str, Any]) -> Any:
        raise AIServiceUnavailableError(
            "AI endpoint returned 404 (core_api_self_url)",
            code="ai_service_endpoint_missing",
        )

    async def health_check(self) -> dict[str, Any]:
        return {"status": "misconfigured", "contract": "core_api_self_url"}


def _make_msg(subject: str, body: str, sender_email: str = "alert@example.test") -> ParsedGmailMessage:
    return ParsedGmailMessage(
        gmail_message_id="gm-test-1",
        thread_id="th-1",
        sender_name="Sender",
        sender_email=sender_email,
        sender_domain=sender_email.split("@")[-1],
        reply_to_domain=None,
        subject=subject,
        snippet=body,
        body_text=body,
        has_attachments=False,
        received_at=datetime.now(timezone.utc),
        urls=[],
        sender_mismatch=False,
        auth_results={},
        is_unread=True,
    )


def _make_service() -> GmailService:
    return GmailService(
        settings=AppSettings(
            _env_file=None,
            environment="test",
            ai_service_url="https://hackday2-0.onrender.com",
        ),
        gmail_client=types.SimpleNamespace(),  # type: ignore[arg-type]
        ai_client=_MissingEndpointAI(),  # type: ignore[arg-type]
        crypto_box=MessageCryptoBox(raw_key=b"\x11" * 32, environment="test"),
    )


def test_url_security_service_imports_lazily_without_numpy() -> None:
    """PEP 562 lazy backend.services.__init__ must not pull in numpy/torch for url_security_service."""
    for mod in list(sys.modules):
        if mod in {"backend.services", "backend.services.url_security_service", "backend.services.embedding_service"}:
            del sys.modules[mod]

    from backend.app.services.gmail_pipeline import run_url_security_fallback
    from backend.services.url_security_service import analyze_message_urls

    sample = "Verify your KYC now at http://192.168.1.9/login-bank"
    result = analyze_message_urls(sample)
    assert result["urls_found"] == 1
    assert result["overall_risk_score"] > 0
    assert "backend.services.embedding_service" not in sys.modules

    score, links, reasons = run_url_security_fallback(sample)
    assert score >= 30
    assert len(links) == 1
    assert "192.168.1.9" in links[0]
    assert len(reasons) >= 1


def test_sms_classifier_bundle_checksum_matches_metadata() -> None:
    models_dir = Path(__file__).resolve().parents[2] / "models"
    bundle = models_dir / "sms_classifier_bundle.joblib"
    metadata = models_dir / "sms_classifier_metadata.json"
    assert bundle.is_file()
    assert metadata.is_file()
    meta = json.loads(metadata.read_text(encoding="utf-8"))
    expected = meta.get("artifact_sha256") or meta.get("sha256") or ""
    actual = hashlib.sha256(bundle.read_bytes()).hexdigest()
    assert expected, "Expected SHA-256 recorded in sms_classifier_metadata.json"
    assert actual.lower() == str(expected).lower()


@pytest.mark.anyio
async def test_tier2a_sklearn_bundle_runs_when_cloud_ai_returns_404(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeClassifierService:
        def predict_message(self, _text: str) -> dict[str, Any]:
            return {
                "predicted_category": "phishing",
                "confidence": 0.91,
                "model_version": "v1.0.0-sklearn",
            }

    fake_mod = types.ModuleType("backend.services.classifier_service")
    fake_mod.get_classifier_service = lambda: _FakeClassifierService()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "backend.services.classifier_service", fake_mod)

    svc = _make_service()
    msg = _make_msg(
        subject="Important notice",
        body="Please review your account access update immediately at http://192.168.1.5/verify",
    )
    res = await svc._analyze_gmail_message(msg, user_id=uuid4())

    assert res["analysis_status"] == "partial"
    assert res["risk_score"] >= 72
    assert res["primary_category"] == "suspicious_fraud"
    assert res["classification"] == "HIGH_RISK"
    assert "v1.0.0-sklearn+" in res["model_version"]
    assert res["last_error_code"] == "ai_service_endpoint_missing"
    assert res["analysis_attempts"] == 0
    assert "HTTP 404" in (res["ai_failure_reason"] or "")


@pytest.mark.anyio
@pytest.mark.parametrize(
    "exc_name",
    ["ClassifierArtifactIntegrityError", "ClassifierModelUnavailableError"],
)
async def test_tier2a_errors_degrade_safely_without_marking_vague_email_safe(
    monkeypatch: pytest.MonkeyPatch,
    exc_name: str,
) -> None:
    exc_cls = type(exc_name, (RuntimeError,), {})

    def _boom() -> Any:
        raise exc_cls("synthetic failure")

    fake_mod = types.ModuleType("backend.services.classifier_service")
    fake_mod.get_classifier_service = _boom  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "backend.services.classifier_service", fake_mod)

    svc = _make_service()
    vague = _make_msg(subject="Hello", body="Hello body")
    res = await svc._analyze_gmail_message(vague, user_id=uuid4())

    assert res["classification"] == "PENDING_ANALYSIS"
    assert res["security_classification"] == "PENDING_ANALYSIS"
    assert res["risk_score"] == 0
    assert res["analysis_status"] in {"unavailable", "failed"}


@pytest.mark.anyio
async def test_reanalyze_message_persists_tier2a_result(monkeypatch: pytest.MonkeyPatch) -> None:
    uid = uuid4()
    mid = uuid4()
    crypto = MessageCryptoBox(raw_key=b"\x11" * 32, environment="test")
    body = "Urgent alert: your account will be blocked. Submit OTP and PAN immediately."
    tables = {
        "gmail_messages": [
            {
                "id": str(mid),
                "user_id": str(uid),
                "gmail_message_id": "gm-re-1",
                "thread_id": "th-re-1",
                "sender_name": "Help Desk",
                "sender_email": "help@fake-bank.example",
                "sender_domain": "fake-bank.example",
                "subject": "Account suspended",
                "snippet": body,
                "body_ciphertext": crypto.encrypt(body, user_id=uid, message_id=mid),
                "has_attachments": False,
                "received_at": datetime.now(timezone.utc).isoformat(),
                "classification": "PENDING_ANALYSIS",
                "security_classification": "PENDING_ANALYSIS",
                "risk_score": 0,
                "analysis_status": "unavailable",
                "detection_reasons": [],
                "suspicious_links": [],
                "suspicious_sender": False,
                "explanation_summary": None,
                "recommended_actions": [],
                "model_version": "pending",
                "ai_failure_reason": "AI engine unavailable (AIServiceUnavailableError).",
                "is_unread": True,
                "auth_results": {},
                "dataset_match_info": {},
                "extracted_urls": [],
                "analysis_attempts": 1,
            }
        ]
    }

    class _FakeClassifierService:
        def predict_message(self, _text: str) -> dict[str, Any]:
            return {
                "predicted_category": "scam",
                "confidence": 0.94,
                "model_version": "v1.0.0-sklearn",
            }

    fake_mod = types.ModuleType("backend.services.classifier_service")
    fake_mod.get_classifier_service = lambda: _FakeClassifierService()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "backend.services.classifier_service", fake_mod)

    svc = GmailService(
        settings=AppSettings(_env_file=None, environment="test", ai_service_url="https://hackday2-0.onrender.com"),
        gmail_client=types.SimpleNamespace(),  # type: ignore[arg-type]
        ai_client=_MissingEndpointAI(),  # type: ignore[arg-type]
        crypto_box=crypto,
    )
    adapter = _FakeAdapter(tables)
    detail = await svc.reanalyze_message(user_id=uid, message_id=UUID(str(mid)), adapter=adapter, reset_attempts=True)  # type: ignore[arg-type]

    assert detail.classification == "HIGH_RISK"
    assert detail.risk_score >= 80
    assert detail.primary_category == "suspicious_fraud"
    assert detail.analysis_status == "partial"
    assert "v1.0.0-sklearn+" in detail.model_version
    assert tables["gmail_messages"][0]["risk_score"] == detail.risk_score
    assert tables["gmail_messages"][0]["analyzed_at"] is not None
