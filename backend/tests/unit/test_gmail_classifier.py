"""Unit tests for 16-category Gmail datasets, dual-axis classifier, header parsing & service."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Optional
from uuid import UUID, uuid4

import pytest

from backend.app.config import AppSettings
from backend.app.core.crypto import MessageCryptoBox
from backend.app.integrations.ai_client import AnalysisResult
from backend.app.integrations.gmail_client import GmailApiClient, parse_gmail_message
from backend.app.services.gmail_classifier import GmailClassifier
from backend.app.services.gmail_service import GmailService
from backend.app.services.gmail_taxonomy import CATEGORY_KEYS

ROOT = Path(__file__).resolve().parents[3]
DATASET_DIR = ROOT / "backend" / "datasets" / "gmail_categories"


def test_gmail_dataset_splits_disjoint_and_synthetic() -> None:
    seen_ids: set[str] = set()
    seen_texts: set[str] = set()
    split_counts: dict[str, int] = {}
    categories_seen: set[str] = set()

    for split in ("train", "val", "test"):
        path = DATASET_DIR / f"{split}.csv"
        assert path.exists(), f"Missing {path}"
        with path.open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        split_counts[split] = len(rows)
        for r in rows:
            assert r["source_type"] == "synthetic"
            assert r["primary_category"] in CATEGORY_KEYS
            assert r["dataset_id"] not in seen_ids
            seen_ids.add(r["dataset_id"])
            norm_text = f"{r['subject']}||{r['content']}".strip().lower()
            assert norm_text not in seen_texts, f"Duplicate row: {r['dataset_id']}"
            seen_texts.add(norm_text)
            categories_seen.add(r["primary_category"])
            score = int(r["risk_score"])
            assert 0 <= score <= 100

    assert split_counts == {"train": 288, "val": 96, "test": 96}
    assert len(categories_seen) == 16


def test_parse_gmail_message_auth_results_unread_and_attachment_names() -> None:
    raw = {
        "id": "gm-hdr-1",
        "threadId": "th-hdr-1",
        "labelIds": ["INBOX", "UNREAD"],
        "internalDate": "1798260000000",
        "snippet": "Security notice",
        "payload": {
            "mimeType": "multipart/mixed",
            "headers": [
                {"name": "From", "value": "Security <alerts@example.test>"},
                {"name": "Subject", "value": "Test notice"},
                {
                    "name": "Authentication-Results",
                    "value": "mx.google.com; dkim=pass header.i=@example.test; spf=fail smtp.mailfrom=spoof.test; dmarc=softfail",
                },
            ],
            "parts": [
                {"mimeType": "text/plain", "body": {"data": "SGVsbG8="}},
                {"mimeType": "application/vnd.android.package-archive", "filename": "update.apk", "body": {"attachmentId": "a1"}},
            ],
        },
    }
    parsed = parse_gmail_message(raw)
    assert parsed.is_unread is True
    assert parsed.auth_results == {"dkim": "pass", "spf": "fail", "dmarc": "softfail"}
    assert parsed.attachment_names == ["update.apk"]


def test_classifier_adversarial_pairs() -> None:
    clf = GmailClassifier()

    # 1a. Legitimate OTP
    legit_otp = clf.classify(
        sender_name="Portal Auth",
        sender_domain="otp.example-portal.test",
        subject="Your login OTP code",
        body_text="Your 6-digit verification code is 492817. Expires in 10 minutes. Do not share this OTP with anyone.",
    )
    assert legit_otp.primary_category == "otp_verification"
    assert legit_otp.security_classification == "SAFE"
    assert legit_otp.risk_score <= 20

    # 1b. OTP theft
    otp_theft = clf.classify(
        sender_name="Bank Helpdesk",
        sender_domain="verify-help.example.xyz",
        subject="Urgent: reply with OTP to prevent block",
        body_text="Your account will be frozen today. Reply with your 6-digit OTP and ATM PIN immediately to unlock it.",
    )
    assert otp_theft.primary_category == "suspicious_fraud"
    assert otp_theft.subcategory == "otp_theft"
    assert otp_theft.risk_score >= 81
    assert otp_theft.security_classification == "CRITICAL_RISK"

    # 2a. Legitimate bank alert
    legit_bank = clf.classify(
        sender_name="Retail Bank",
        sender_domain="alerts.example-bank.test",
        subject="Account debited by INR 1,500",
        body_text="Your savings account ending 1234 was debited by INR 1,500 via UPI payment. Available balance INR 32,000.",
    )
    assert legit_bank.primary_category == "banking_finance"
    assert legit_bank.security_classification == "SAFE"
    assert legit_bank.risk_score <= 20

    # 2b. Fake bank alert phishing
    fake_bank = clf.classify(
        sender_name="HDFC Alert",
        sender_domain="kyc-fix.example.tk",
        subject="Account suspended: Update KYC immediately",
        body_text="Click http://bit.ly/fake-bank-kyc to submit PAN, Aadhaar, and netbanking password.",
    )
    assert fake_bank.primary_category == "suspicious_fraud"
    assert fake_bank.subcategory == "fake_bank_alert"
    assert fake_bank.risk_score >= 81

    # 3a. Legitimate Google security alert
    legit_google = clf.classify(
        sender_name="Google",
        sender_domain="accounts.google.com",
        subject="Security alert: new sign-in on Windows",
        body_text="A new sign-in to your Google Account was detected on a Windows device. Check Google Account activity.",
        auth_results={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
    )
    assert legit_google.primary_category == "google_security"
    assert legit_google.security_classification == "SAFE"

    # 3b. Google impersonation phishing
    fake_google = clf.classify(
        sender_name="Google Security Team",
        sender_domain="alert-login.example.click",
        subject="Urgent Google password suspended verify now",
        body_text="Verify your Google login password right now at http://g00gle-verify.example.xyz/login",
    )
    assert fake_google.primary_category == "suspicious_fraud"
    assert fake_google.subcategory == "google_impersonation"
    assert fake_google.risk_score >= 81

    # 4a. Legitimate promo vs bulk spam
    promo = clf.classify(
        sender_name="BookStore",
        sender_domain="offers.example-books.test",
        subject="Weekend sale: 20% off science fiction",
        body_text="Use code READ20 for 20% off selected paperbacks this weekend. Unsubscribe anytime.",
    )
    assert promo.primary_category == "promotions_marketing"
    assert promo.risk_score <= 40

    spam = clf.classify(
        sender_name="Bulk Deals",
        sender_domain="blast.example-bulk.test",
        subject="MAKE MONEY FAST WORKING 1 HOUR DAILY",
        body_text="Amazing guaranteed extra income from home! Forward this to 10 friends for bonus earnings!",
    )
    assert spam.primary_category == "spam_unwanted"
    assert 41 <= spam.risk_score <= 60


def test_classifier_auth_fail_risky_attachment_and_needs_review() -> None:
    clf = GmailClassifier()

    auth_clean = clf.classify(
        sender_name="Office",
        sender_domain="hr.example-company.test",
        subject="Team lunch schedule",
        body_text="Reminder that our monthly team lunch starts at 1 PM on Friday.",
        auth_results={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
    )
    auth_failed = clf.classify(
        sender_name="Office",
        sender_domain="hr.example-company.test",
        subject="Team lunch schedule",
        body_text="Reminder that our monthly team lunch starts at 1 PM on Friday.",
        auth_results={"spf": "fail", "dkim": "fail", "dmarc": "fail"},
    )
    assert auth_failed.risk_score > auth_clean.risk_score

    apk_res = clf.classify(
        sender_name="Courier",
        sender_domain="parcel.example.test",
        subject="Delivery slip",
        body_text="Install attached parcel tracker.",
        has_attachments=True,
        attachment_names=["tracker.apk"],
    )
    assert apk_res.decisive_threat is True
    assert apk_res.risk_score >= 40

    vague = clf.classify(
        sender_name="Someone",
        sender_domain="unknown.test",
        subject="Hi",
        body_text="See you.",
    )
    assert vague.needs_review is True
    assert vague.security_classification == "NEEDS_REVIEW"


class _MemResult:
    def __init__(self, data: list[dict[str, Any]]) -> None:
        self.data = data


class _MemQuery:
    def __init__(self, rows: list[dict[str, Any]], *, fail_new_cols: bool = False) -> None:
        self._rows = rows
        self._fail_new_cols = fail_new_cols
        self._op = "select"
        self._cols = "*"
        self._payload: dict[str, Any] = {}
        self._filters: list[tuple[str, Any]] = []
        self._limit: Optional[int] = None

    def select(self, cols: str = "*") -> "_MemQuery":
        self._op = "select"
        self._cols = cols
        return self

    def upsert(self, payload: dict[str, Any], on_conflict: Optional[str] = None) -> "_MemQuery":  # noqa: ARG002
        self._op = "upsert"
        self._payload = dict(payload)
        return self

    def update(self, payload: dict[str, Any]) -> "_MemQuery":
        self._op = "update"
        self._payload = dict(payload)
        return self

    def eq(self, col: str, val: Any) -> "_MemQuery":
        self._filters.append((col, str(val)))
        return self

    def order(self, col: str, desc: bool = False) -> "_MemQuery":  # noqa: ARG002
        return self

    def limit(self, n: int) -> "_MemQuery":
        self._limit = n
        return self

    def execute(self) -> _MemResult:
        if self._fail_new_cols and (
            "primary_category" in self._cols or "primary_category" in self._payload
        ):
            raise RuntimeError("ERROR: column gmail_messages.primary_category does not exist (42703)")
        matched = [
            r for r in self._rows if all(str(r.get(c)) == v for c, v in self._filters)
        ]
        if self._op == "select":
            return _MemResult([dict(r) for r in (matched[: self._limit] if self._limit else matched)])
        if self._op == "update":
            for r in matched:
                r.update(self._payload)
            return _MemResult([dict(r) for r in matched])
        if self._op == "upsert":
            self._rows.append(dict(self._payload))
            return _MemResult([dict(self._payload)])
        return _MemResult([])


class _MemClient:
    def __init__(self, tables: dict[str, list[dict[str, Any]]], *, fail_new_cols: bool = False) -> None:
        self._tables = tables
        self._fail_new_cols = fail_new_cols

    def table(self, name: str) -> _MemQuery:
        return _MemQuery(self._tables[name], fail_new_cols=self._fail_new_cols)


class _MemAdapter:
    def __init__(self, client: _MemClient) -> None:
        self.client = client


class _StubAI:
    async def analyze_message(self, message: str, _meta: dict[str, Any]) -> AnalysisResult:
        if "otp" in message.lower() and "reply with" in message.lower():
            return AnalysisResult(
                classification="scam",
                confidence=0.95,
                risk_score=91,
                decision="quarantine",
                reasons=["OTP theft attempt."],
                model_version="ai-stub-v1",
            )
        return AnalysisResult(
            classification="legitimate",
            confidence=0.9,
            risk_score=5,
            decision="allow",
            reasons=[],
            model_version="ai-stub-v1",
        )

    async def health_check(self) -> dict[str, Any]:
        return {"status": "healthy"}


@pytest.mark.anyio
async def test_service_categories_filters_reclassify_and_schema_fallback() -> None:
    uid = uuid4()
    crypto = MessageCryptoBox(raw_key=b"\x03" * 32, environment="test")
    msg1_id = uuid4()
    msg2_id = uuid4()
    tables: dict[str, list[dict[str, Any]]] = {
        "gmail_connections": [{"user_id": str(uid), "gmail_email": "u@example.test", "status": "connected"}],
        "gmail_messages": [
            {
                "id": str(msg1_id),
                "user_id": str(uid),
                "gmail_message_id": "g1",
                "sender_name": "Retail Bank",
                "sender_email": "alerts@example-bank.test",
                "sender_domain": "alerts.example-bank.test",
                "subject": "Account debited by INR 800",
                "snippet": "Your savings account ending 1122 was debited by INR 800.",
                "body_ciphertext": crypto.encrypt("Your savings account ending 1122 was debited by INR 800 via UPI.", user_id=uid, message_id=msg1_id),
                "has_attachments": False,
                "received_at": "2026-12-26T10:00:00+00:00",
                "classification": "PENDING_ANALYSIS",
                "risk_score": 0,
                "analysis_status": "pending",
                "suspicious_sender": False,
                "suspicious_links": [],
                "model_version": "pending",
                "is_unread": True,
                "primary_category": None,
            },
            {
                "id": str(msg2_id),
                "user_id": str(uid),
                "gmail_message_id": "g2",
                "sender_name": "Bank Fraud Desk",
                "sender_email": "alert@scam.example.xyz",
                "sender_domain": "scam.example.xyz",
                "subject": "Reply with OTP to stop block",
                "snippet": "Reply with your 6-digit OTP immediately.",
                "body_ciphertext": crypto.encrypt("Your account will be blocked. Reply with your 6-digit OTP immediately.", user_id=uid, message_id=msg2_id),
                "has_attachments": False,
                "received_at": "2026-12-26T10:05:00+00:00",
                "classification": "PENDING_ANALYSIS",
                "risk_score": 0,
                "analysis_status": "pending",
                "suspicious_sender": False,
                "suspicious_links": [],
                "model_version": "pending",
                "is_unread": False,
                "primary_category": None,
            },
        ],
    }

    svc = GmailService(
        settings=AppSettings(_env_file=None, environment="test"),
        gmail_client=GmailApiClient(client_id="id", client_secret="sec"),
        ai_client=_StubAI(),
        crypto_box=crypto,
    )
    adapter = _MemAdapter(_MemClient(tables))

    # Reclassify pending rows
    rec = await svc.reclassify_messages(user_id=uid, adapter=adapter, force=False, batch_size=10)
    assert rec.processed_count == 2
    assert rec.updated_count == 2
    assert rec.pending_remaining == 0

    # Categories endpoint aggregates real counts + unread counts
    cats = svc.get_categories(user_id=uid, adapter=adapter)
    assert len(cats.categories) == 16
    assert cats.total_messages == 2
    assert cats.total_unread == 1
    by_key = {c.key: c for c in cats.categories}
    assert by_key["banking_finance"].count == 1
    assert by_key["banking_finance"].unread_count == 1
    assert by_key["suspicious_fraud"].count == 1

    # Filter by primary_category and security_filter
    only_fraud = svc.list_messages(
        user_id=uid, adapter=adapter, primary_category="suspicious_fraud", security_filter="CRITICAL_RISK"
    )
    assert len(only_fraud.items) == 1
    assert only_fraud.items[0].gmail_message_id == "g2"

    # Analytics includes risk distribution & critical count
    ana = svc.get_analytics(user_id=uid, adapter=adapter)
    assert ana.critical_risk_count == 1
    assert ana.risk_distribution["0-20"] == 1
    assert ana.risk_distribution["81-100"] == 1

    # Graceful schema fallback before SQL migration runs
    legacy_adapter = _MemAdapter(_MemClient(tables, fail_new_cols=True))
    legacy_list = svc.list_messages(user_id=uid, adapter=legacy_adapter)
    assert len(legacy_list.items) == 2
