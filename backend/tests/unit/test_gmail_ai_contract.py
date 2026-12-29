"""Tests for external AI HTTP error handling, retries, and 5-email re-analysis scenarios."""

from __future__ import annotations

import types
from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest

from backend.app.config import AppSettings
from backend.app.core.crypto import MessageCryptoBox
from backend.app.core.exceptions import AIServiceTimeoutError, AIServiceUnavailableError
from backend.app.integrations.ai_client import (
    HttpAIServiceClient,
    reset_ai_endpoint_cache,
)
from backend.app.services.gmail_service import GmailService


class _FakeRes:
    def __init__(self, data: list[dict[str, Any]]) -> None:
        self.data = data


class _FakeTable:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows
        self._op = "select"
        self._payload: dict[str, Any] = {}
        self._filters: list[tuple[str, str]] = []
        self._limit: int | None = None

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


def _member2_response(score: int, pred: str, risk_cat: str, reasons: list[str]) -> dict[str, Any]:
    return {
        "analysis_status": "complete",
        "risk_score": score,
        "risk_category": risk_cat,
        "predicted_category": pred,
        "classifier_confidence": 0.93,
        "detection_reasons": [{"explanation": r} for r in reasons],
        "model_versions": {"ai_risk_engine": "v1.0.0", "sklearn_classifier": "v1.0.0-sklearn"},
    }


@pytest.mark.anyio
@pytest.mark.parametrize(
    "status_code,expected_code,expected_calls",
    [
        (401, "ai_service_auth_failed", 1),
        (403, "ai_service_auth_failed", 1),
        (429, "ai_service_rate_limited", 1),
    ],
)
async def test_ai_client_maps_auth_and_rate_limit_without_retry(
    status_code: int, expected_code: str, expected_calls: int
) -> None:
    reset_ai_endpoint_cache()
    calls = 0

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        headers = {"Retry-After": "30"} if status_code == 429 else {}
        return httpx.Response(status_code, json={"detail": "error"}, headers=headers)

    client = HttpAIServiceClient("https://ai.example.test", transport=httpx.MockTransport(handler))
    with pytest.raises(AIServiceUnavailableError) as exc:
        await client.analyze_message("sample text", {})
    assert exc.value.code == expected_code
    assert calls == expected_calls


@pytest.mark.anyio
async def test_ai_client_retries_once_on_5xx_then_succeeds() -> None:
    reset_ai_endpoint_cache()
    calls = 0

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(503, json={"detail": "busy"})
        return httpx.Response(200, json=_member2_response(12, "legitimate", "Low Risk", []))

    client = HttpAIServiceClient("https://ai.example.test", transport=httpx.MockTransport(handler))
    res = await client.analyze_message("order shipped", {})
    assert calls == 2
    assert res.classification == "legitimate"
    assert res.risk_score == 12


@pytest.mark.anyio
async def test_ai_client_retries_once_on_timeout_then_raises() -> None:
    reset_ai_endpoint_cache()
    calls = 0

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ReadTimeout("timed out")

    client = HttpAIServiceClient("https://ai.example.test", transport=httpx.MockTransport(handler))
    with pytest.raises(AIServiceTimeoutError):
        await client.analyze_message("sample", {})
    assert calls == 2


@pytest.mark.anyio
@pytest.mark.parametrize(
    "label,subject,body,sender,cloud_score,cloud_pred,cloud_cat,expected_fallback_min",
    [
        ("normal", "Team meeting tomorrow", "Hi, our sprint sync starts at 10 AM tomorrow in room 3.", "manager@company.example", 4, "legitimate", "Safe", 0),
        ("suspicious", "Urgent processing fee required", "Pay processing fee today to unlock your pre-approved personal loan offer immediately.", "alerts@unverified-check.example", 48, "spam", "Medium Risk", 20),
        ("phishing", "Account suspended - verify KYC", "Your bank account will be frozen in 24 hours. Verify PAN and KYC now at http://192.168.1.9/kyc-login", "bank-help@scam-fix.example.xyz", 92, "phishing", "Critical Risk", 70),
        ("url", "Claim cashback reward", "Click here to claim instant cashback reward at http://bit.ly/claim-loan-now", "rewards@promo.example", 78, "scam", "High Risk", 30),
        ("otp", "Your 6-digit OTP code", "Your verification code is 482910. Do not share this OTP with anyone.", "noreply@accounts.google.com", 6, "legitimate", "Safe", 0),
    ],
)
async def test_reanalyze_five_email_types_cloud_contract_and_local_fallback(
    label: str,
    subject: str,
    body: str,
    sender: str,
    cloud_score: int,
    cloud_pred: str,
    cloud_cat: str,
    expected_fallback_min: int,
) -> None:
    reset_ai_endpoint_cache()
    uid = uuid4()
    mid = uuid4()
    crypto = MessageCryptoBox(raw_key=b"\x22" * 32, environment="test")

    def make_tables() -> dict[str, list[dict[str, Any]]]:
        return {
            "gmail_messages": [
                {
                    "id": str(mid),
                    "user_id": str(uid),
                    "gmail_message_id": f"gm-{label}",
                    "thread_id": f"th-{label}",
                    "sender_name": "Sender",
                    "sender_email": sender,
                    "sender_domain": sender.split("@")[-1],
                    "subject": subject,
                    "snippet": body,
                    "body_ciphertext": crypto.encrypt(body, user_id=uid, message_id=mid),
                    "has_attachments": False,
                    "received_at": datetime.now(timezone.utc).isoformat(),
                    "classification": "PENDING_ANALYSIS",
                    "security_classification": "PENDING_ANALYSIS",
                    "risk_score": 0,
                    "analysis_status": "pending",
                    "detection_reasons": [],
                    "suspicious_links": [],
                    "suspicious_sender": False,
                    "explanation_summary": None,
                    "recommended_actions": [],
                    "model_version": "pending",
                    "ai_failure_reason": None,
                    "is_unread": True,
                    "auth_results": {},
                    "dataset_match_info": {},
                    "extracted_urls": [],
                    "analysis_attempts": 0,
                }
            ]
        }

    # 1. Cloud AI contract path (200 OK from Member 2 endpoint) -> analysis_status == "complete"
    cloud_tables = make_tables()
    cloud_client = HttpAIServiceClient(
        "https://ai-member2.example.test",
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                200,
                json=_member2_response(cloud_score, cloud_pred, cloud_cat, [f"Cloud indicator for {label}."]),
            )
        ),
    )
    cloud_svc = GmailService(
        settings=AppSettings(_env_file=None, environment="test", ai_service_url="https://ai-member2.example.test"),
        gmail_client=types.SimpleNamespace(),  # type: ignore[arg-type]
        ai_client=cloud_client,
        crypto_box=crypto,
    )
    cloud_detail = await cloud_svc.reanalyze_message(user_id=uid, message_id=UUID(str(mid)), adapter=_FakeAdapter(cloud_tables))  # type: ignore[arg-type]
    assert cloud_detail.analysis_status == "complete"
    assert cloud_detail.ai_failure_reason is None
    assert cloud_detail.risk_score >= cloud_score
    assert len(cloud_tables["gmail_messages"]) == 1  # no duplicate row

    # 2. HTTP 404 fallback path -> analysis_status == "partial" (never falsely marked Cloud AI)
    reset_ai_endpoint_cache()
    fb_tables = make_tables()
    fb_client = HttpAIServiceClient(
        "https://hackday2-0.onrender.com",
        transport=httpx.MockTransport(lambda _req: httpx.Response(404, json={"detail": "Not Found"})),
    )
    fb_svc = GmailService(
        settings=AppSettings(_env_file=None, environment="test", ai_service_url="https://hackday2-0.onrender.com"),
        gmail_client=types.SimpleNamespace(),  # type: ignore[arg-type]
        ai_client=fb_client,
        crypto_box=crypto,
    )
    fb_detail = await fb_svc.reanalyze_message(user_id=uid, message_id=UUID(str(mid)), adapter=_FakeAdapter(fb_tables))  # type: ignore[arg-type]
    assert fb_detail.analysis_status in {"partial", "unavailable"}
    if fb_detail.analysis_status == "partial":
        assert "HTTP 404" in (fb_detail.ai_failure_reason or "")
        assert fb_detail.risk_score >= expected_fallback_min
    assert len(fb_tables["gmail_messages"]) == 1  # no duplicate row
