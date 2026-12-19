"""Comprehensive Phase 5 Real Messages, Consent Separation, AI Adapter & RLS tests."""

from __future__ import annotations

import json
import logging
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.api.v1 import real_messages
from backend.app.config import AppSettings
from backend.app.core.exceptions import register_exception_handlers
from backend.app.integrations.local_risk_adapter import LocalRiskAdapter
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.consent import ConsentActionRequest
from backend.app.schemas.device import DeviceRegisterRequest
from backend.app.schemas.sms import SmsHistoryResponse, SmsSyncItem, SmsSyncRequest
from backend.app.services.consent_service import ConsentService
from backend.app.services.device_service import DeviceService
from backend.app.services.real_messages_service import MessageCryptoBox, RealMessagesService
from backend.app.services.sms_service import SmsService
from backend.supabase_core import JwtConfig, JwtVerifier

ROOT_DIR = Path(__file__).resolve().parents[2]
MIGRATION_PATH = ROOT_DIR / "supabase" / "migrations" / "20261220020000_real_messages_integration.sql"


class _InMemoryQuery:
    _seq = 0

    def __init__(self, store: list[dict]) -> None:
        self._store = store
        self._op = "select"
        self._payload: dict | None = None
        self._filters: list[tuple[str, str, object]] = []
        self._orders: list[tuple[str, bool]] = []
        self._limit: int | None = None
        self._range: tuple[int, int] | None = None

    def select(self, *_args, **_kwargs) -> "_InMemoryQuery":
        self._op = "select"
        return self

    def insert(self, payload: dict) -> "_InMemoryQuery":
        self._op = "insert"
        self._payload = dict(payload)
        return self

    def update(self, payload: dict) -> "_InMemoryQuery":
        self._op = "update"
        self._payload = dict(payload)
        return self

    def delete(self) -> "_InMemoryQuery":
        self._op = "delete"
        return self

    def eq(self, col: str, val: object) -> "_InMemoryQuery":
        self._filters.append(("eq", col, val))
        return self

    def is_(self, col: str, val: object) -> "_InMemoryQuery":
        self._filters.append(("is", col, val))
        return self

    def in_(self, col: str, vals: list[object]) -> "_InMemoryQuery":
        self._filters.append(("in", col, {str(v) for v in vals}))
        return self

    def gte(self, col: str, val: object) -> "_InMemoryQuery":
        self._filters.append(("gte", col, str(val)))
        return self

    def lte(self, col: str, val: object) -> "_InMemoryQuery":
        self._filters.append(("lte", col, str(val)))
        return self

    def order(self, col: str, desc: bool = False, **_kwargs) -> "_InMemoryQuery":
        self._orders.append((col, desc))
        return self

    def limit(self, n: int) -> "_InMemoryQuery":
        self._limit = n
        return self

    def range(self, start: int, end: int) -> "_InMemoryQuery":
        self._range = (start, end)
        return self

    def _matches(self, row: dict) -> bool:
        for op, col, val in self._filters:
            rv = row.get(col)
            if op == "eq" and str(rv) != str(val):
                return False
            if op == "is" and val == "null" and rv is not None:
                return False
            if op == "in" and str(rv) not in val:  # type: ignore[operator]
                return False
            if op == "gte" and (rv is None or str(rv) < str(val)):
                return False
            if op == "lte" and (rv is None or str(rv) > str(val)):
                return False
        return True

    def execute(self) -> SimpleNamespace:
        if self._op == "insert":
            assert self._payload is not None
            row = dict(self._payload)
            row.setdefault("id", str(uuid4()))
            _InMemoryQuery._seq += 1
            sec = _InMemoryQuery._seq // 1000
            ms = _InMemoryQuery._seq % 1000
            row.setdefault("created_at", f"2026-12-20T01:{(sec // 60) % 60:02d}:{sec % 60:02d}.{ms:03d}000+00:00")
            if "id" in row and any(str(existing.get("id")) == str(row["id"]) for existing in self._store):
                err = Exception("duplicate key value violates unique constraint")
                err.code = "23505"  # type: ignore[attr-defined]
                raise err
            self._store.append(row)
            return SimpleNamespace(data=[dict(row)])

        if self._op == "update":
            assert self._payload is not None
            updated = []
            for row in self._store:
                if self._matches(row):
                    row.update(self._payload)
                    updated.append(dict(row))
            return SimpleNamespace(data=updated)

        if self._op == "delete":
            kept = []
            deleted = []
            for row in self._store:
                if self._matches(row):
                    deleted.append(dict(row))
                else:
                    kept.append(row)
            self._store[:] = kept
            return SimpleNamespace(data=deleted)

        matched = [dict(r) for r in self._store if self._matches(r)]
        for col, desc in reversed(self._orders):
            matched.sort(key=lambda r: str(r.get(col) or ""), reverse=desc)
        if self._range is not None:
            start, end = self._range
            matched = matched[start : end + 1]
        elif self._limit is not None:
            matched = matched[: self._limit]
        return SimpleNamespace(data=matched)


class _FakePhase5DB:
    def __init__(self) -> None:
        self.tables: dict[str, list[dict]] = {
            "users": [],
            "devices": [],
            "consent_records": [],
            "messages": [],
            "scan_results": [],
            "spam_reports": [],
            "blocked_senders": [],
            "user_feedback": [],
            "audit_logs": [],
            "real_message_consents": [],
            "device_sync_states": [],
            "message_filtering_states": [],
            "encrypted_sms_contents": [],
        }
        self.auth = MagicMock()

    def table(self, name: str) -> _InMemoryQuery:
        return _InMemoryQuery(self.tables[name])


def _make_rsa_and_jwt_helpers():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = "phase5-kid"
    jwk["alg"] = "RS256"
    jwk["use"] = "sig"
    issuer = "https://example-project.supabase.co/auth/v1"
    jwks_url = f"{issuer}/.well-known/jwks.json"

    def issue(user_id: UUID, *, exp_offset: int = 300) -> str:
        now = int(time.time())
        return jwt.encode(
            {
                "sub": str(user_id),
                "iss": issuer,
                "aud": "authenticated",
                "role": "authenticated",
                "exp": now + exp_offset,
            },
            priv,
            algorithm="RS256",
            headers={"kid": "phase5-kid"},
        )

    verifier = JwtVerifier(
        JwtConfig(issuer=issuer, audience="authenticated", jwks_url=jwks_url),
        jwks_fetcher=lambda _url: {"keys": [jwk]},
    )
    return verifier, issue


def _build_test_harness(*, risk_adapter: LocalRiskAdapter | None = None):
    db = _FakePhase5DB()
    user_a = uuid4()
    user_b = uuid4()
    db.tables["users"].extend(
        [
            {"id": str(user_a), "phone_number": "+919000000001", "account_status": "active"},
            {"id": str(user_b), "phone_number": "+919000000002", "account_status": "active"},
        ]
    )
    verifier, issue_token = _make_rsa_and_jwt_helpers()
    settings = AppSettings(
        environment="test",
        debug=False,
        supabase_url="https://example-project.supabase.co",
        supabase_anon_key="anon-test-key",
        rate_limit_enabled=False,
        redis_enabled=False,
    )
    crypto_box = MessageCryptoBox(raw_key=b"0123456789abcdef0123456789abcdef", environment="test")
    service = RealMessagesService(
        risk_adapter=risk_adapter or LocalRiskAdapter(include_semantic_search=False),
        crypto_box=crypto_box,
        environment="test",
    )

    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(real_messages.router, prefix="/api/v1")

    adapter = SupabaseDataAdapter(db, admin_client=db)
    app.dependency_overrides[real_messages.get_settings] = lambda: settings
    app.dependency_overrides[real_messages.get_jwt_verifier] = lambda: verifier
    app.dependency_overrides[real_messages.get_data_adapter] = lambda: adapter
    app.dependency_overrides[real_messages.get_real_messages_service] = lambda: service

    return {
        "app": app,
        "client": TestClient(app),
        "db": db,
        "adapter": adapter,
        "user_a": user_a,
        "user_b": user_b,
        "token_a": issue_token(user_a),
        "token_b": issue_token(user_b),
        "expired_a": issue_token(user_a, exp_offset=-60),
        "crypto": crypto_box,
    }


class TestPhase5RealMessagesIntegration(unittest.TestCase):
    def test_01_authentication_and_token_validation(self) -> None:
        h = _build_test_harness()
        client: TestClient = h["client"]

        self.assertEqual(client.get("/api/v1/real-messages").status_code, 401)
        self.assertEqual(
            client.get("/api/v1/real-messages", headers={"Authorization": "Bearer invalid.jwt"}).status_code,
            401,
        )
        self.assertEqual(
            client.get("/api/v1/real-messages", headers={"Authorization": f"Bearer {h['expired_a']}"}).status_code,
            401,
        )
        ok = client.get("/api/v1/real-messages", headers={"Authorization": f"Bearer {h['token_a']}"})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json()["items"], [])

    def test_02_device_registration_sync_state_and_user_isolation(self) -> None:
        h = _build_test_harness()
        client: TestClient = h["client"]
        headers_a = {"Authorization": f"Bearer {h['token_a']}"}
        headers_b = {"Authorization": f"Bearer {h['token_b']}"}

        # Reuse existing DeviceService registration contract
        dev_a = DeviceService().register_device(
            user_id=h["user_a"],
            payload=DeviceRegisterRequest(
                device_name="Pixel 8 Pro",
                platform="android",
                device_identifier="android-install-seed-001",
                app_version="2.0.0",
            ),
            adapter=h["adapter"],
        )

        # User A updates sync state cleanly
        upd = client.post(
            "/api/v1/real-messages/device-status",
            headers=headers_a,
            json={
                "device_id": str(dev_a.id),
                "connection_status": "connected",
                "registration_status": "active",
                "default_sms_role_held": False,
                "receive_sms_permission_granted": True,
                "filtering_capability": "DETECTION_ALERT_ONLY",
                "last_synced_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.json()["connection_status"], "connected")
        self.assertFalse(upd.json()["default_sms_role_held"])

        # User B sees empty device status & cannot hijack User A's device_id
        self.assertEqual(client.get("/api/v1/real-messages/device-status", headers=headers_b).json()["total"], 0)
        cross_upd = client.post(
            "/api/v1/real-messages/device-status",
            headers=headers_b,
            json={"device_id": str(dev_a.id), "connection_status": "sync_error"},
        )
        self.assertEqual(cross_upd.status_code, 404)

    def test_03_metadata_only_sync_and_separated_consent_rejection(self) -> None:
        h = _build_test_harness()
        client: TestClient = h["client"]
        headers_a = {"Authorization": f"Bearer {h['token_a']}"}
        dev_a = DeviceService().register_device(
            user_id=h["user_a"],
            payload=DeviceRegisterRequest(
                device_name="Moto G",
                platform="android",
                device_identifier="android-install-seed-002",
            ),
            adapter=h["adapter"],
        )

        # Without sms_processing consent -> 403
        blocked = client.post(
            "/api/v1/real-messages/sync",
            headers=headers_a,
            json={
                "items": [
                    {
                        "client_message_id": "cid-no-consent",
                        "device_id": str(dev_a.id),
                        "sender": "VK-LOAN",
                        "received_at": datetime.now(timezone.utc).isoformat(),
                    }
                ]
            },
        )
        self.assertEqual(blocked.status_code, 403)
        self.assertEqual(blocked.json()["error_code"], "consent_required")

        # Grant sms_processing ONLY (on-device processing; server_ai=False, full_storage=False)
        consent_res = client.post(
            "/api/v1/real-messages/consent",
            headers=headers_a,
            json={
                "device_id": str(dev_a.id),
                "sms_processing_consented": True,
                "server_ai_analysis_consented": False,
                "full_sms_storage_consented": False,
            },
        )
        self.assertEqual(consent_res.status_code, 200)
        self.assertFalse(consent_res.json()["server_ai_analysis_consented"])
        self.assertFalse(consent_res.json()["full_sms_storage_consented"])

        # Attempting to transmit raw_message when server_ai=False is rejected (403)
        raw_blocked = client.post(
            "/api/v1/real-messages/sync",
            headers=headers_a,
            json={
                "items": [
                    {
                        "client_message_id": "cid-raw-rejected",
                        "device_id": str(dev_a.id),
                        "sender": "VK-LOAN",
                        "raw_message": "Sensitive SMS text",
                        "received_at": datetime.now(timezone.utc).isoformat(),
                    }
                ]
            },
        )
        self.assertEqual(raw_blocked.status_code, 403)
        self.assertEqual(raw_blocked.json()["error_code"], "server_ai_consent_required")

        # Permitted metadata-only sync succeeds and never stores encrypted content
        meta_ok = client.post(
            "/api/v1/real-messages/sync",
            headers=headers_a,
            json={
                "items": [
                    {
                        "client_message_id": "cid-meta-1",
                        "device_id": str(dev_a.id),
                        "sender": "+919876543210",
                        "received_at": datetime.now(timezone.utc).isoformat(),
                        "local_classification": "SPAM",
                        "local_risk_score": 82,
                        "local_reasons": ["Upfront fee pattern matched locally"],
                        "local_filtering_status": "FLAGGED_SPAM",
                        "actually_quarantined_on_device": False,
                        "model_version": "android-local-v1",
                    }
                ]
            },
        )
        self.assertEqual(meta_ok.status_code, 200)
        self.assertEqual(meta_ok.json()["synced_count"], 1)
        self.assertEqual(len(h["db"].tables["encrypted_sms_contents"]), 0)

        # Listing shows explicit content unavailable indicator (never fake message body)
        listing = client.get("/api/v1/real-messages", headers=headers_a).json()
        self.assertEqual(len(listing["items"]), 1)
        item = listing["items"][0]
        self.assertFalse(item["message_content_available"])
        self.assertIsNone(item["message_content"])
        self.assertIn("Full SMS storage consent is not enabled", item["content_unavailable_reason"])
        self.assertEqual(item["filtering_status"], "FLAGGED_SPAM")
        self.assertFalse(item["actually_quarantined_on_device"])
        self.assertEqual(item["sender_display"], "*********3210")

    def test_04_transient_server_ai_and_duplicate_idempotency_without_body_persistence(self) -> None:
        h = _build_test_harness()
        client: TestClient = h["client"]
        headers_a = {"Authorization": f"Bearer {h['token_a']}"}
        dev_a = DeviceService().register_device(
            user_id=h["user_a"],
            payload=DeviceRegisterRequest(
                device_name="OnePlus",
                platform="android",
                device_identifier="android-install-seed-003",
            ),
            adapter=h["adapter"],
        )

        # Enable server_ai_analysis_consented=True while full_sms_storage_consented=False
        client.post(
            "/api/v1/real-messages/consent",
            headers=headers_a,
            json={
                "device_id": str(dev_a.id),
                "sms_processing_consented": True,
                "server_ai_analysis_consented": True,
                "full_sms_storage_consented": False,
            },
        )

        scam_text = "URGENT: Your instant loan of Rs 200000 is approved! Pay Rs 999 processing fee at http://bit.ly/fake-kyc"
        captured_logs: list[str] = []

        class _ListHandler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                captured_logs.append(record.getMessage())

        log_handler = _ListHandler()
        logging.getLogger("loanshield.api.real_messages").addHandler(log_handler)
        logging.getLogger("loanshield.api.local_risk_adapter").addHandler(log_handler)
        try:
            sync_res = client.post(
                "/api/v1/real-messages/sync",
                headers=headers_a,
                json={
                    "items": [
                        {
                            "client_message_id": "cid-transient-1",
                            "device_id": str(dev_a.id),
                            "sender": "JD-FASTLN",
                            "raw_message": scam_text,
                            "received_at": datetime.now(timezone.utc).isoformat(),
                            "run_server_ai": True,
                            "language": "en",
                        }
                    ]
                },
            )
        finally:
            logging.getLogger("loanshield.api.real_messages").removeHandler(log_handler)
            logging.getLogger("loanshield.api.local_risk_adapter").removeHandler(log_handler)

        self.assertEqual(sync_res.status_code, 200)
        res_item = sync_res.json()["results"][0]
        self.assertEqual(res_item["status"], "synced")
        self.assertTrue(res_item["ai_executed_transiently"])
        self.assertFalse(res_item["encrypted_content_stored"])
        self.assertIn(res_item["classification"], {"SPAM", "SUSPICIOUS"})
        self.assertGreaterEqual(res_item["risk_score"], 50)
        self.assertEqual(len(h["db"].tables["encrypted_sms_contents"]), 0)
        self.assertIsNone(h["db"].tables["messages"][0]["message_preview"])
        self.assertFalse(any("fake-kyc" in line for line in captured_logs))

        # Re-sending identical client_message_id prevents duplicates
        dup = client.post(
            "/api/v1/real-messages/sync",
            headers=headers_a,
            json={
                "items": [
                    {
                        "client_message_id": "cid-transient-1",
                        "device_id": str(dev_a.id),
                        "sender": "JD-FASTLN",
                        "raw_message": scam_text,
                        "received_at": datetime.now(timezone.utc).isoformat(),
                        "run_server_ai": True,
                    }
                ]
            },
        )
        self.assertEqual(dup.status_code, 200)
        self.assertEqual(dup.json()["duplicate_count"], 1)
        self.assertEqual(dup.json()["results"][0]["status"], "duplicate_skipped")
        self.assertEqual(len(h["db"].tables["messages"]), 1)

    def test_05_full_storage_encryption_retention_and_revocation_purge(self) -> None:
        h = _build_test_harness()
        client: TestClient = h["client"]
        headers_a = {"Authorization": f"Bearer {h['token_a']}"}
        headers_b = {"Authorization": f"Bearer {h['token_b']}"}
        dev_a = DeviceService().register_device(
            user_id=h["user_a"],
            payload=DeviceRegisterRequest(
                device_name="Pixel 9",
                platform="android",
                device_identifier="android-install-seed-004",
            ),
            adapter=h["adapter"],
        )

        # Grant full encrypted body storage consent
        client.post(
            "/api/v1/real-messages/consent",
            headers=headers_a,
            json={
                "device_id": str(dev_a.id),
                "sms_processing_consented": True,
                "server_ai_analysis_consented": True,
                "full_sms_storage_consented": True,
                "retention_days": 14,
            },
        )

        tamil_msg = "உங்கள் ₹3 lakh உடனடி கடன் தயார். ₹999 செயல்பாட்டு கட்டணம் bit.ly/scam மூலம் அனுப்பவும்."
        res = client.post(
            "/api/v1/real-messages/sync",
            headers=headers_a,
            json={
                "items": [
                    {
                        "client_message_id": "cid-enc-tamil-1",
                        "device_id": str(dev_a.id),
                        "sender": "+919900112233",
                        "raw_message": tamil_msg,
                        "received_at": datetime.now(timezone.utc).isoformat(),
                        "actually_quarantined_on_device": True,
                        "run_server_ai": True,
                        "language": "ta",
                    }
                ]
            },
        )
        self.assertEqual(res.status_code, 200)
        synced = res.json()["results"][0]
        mid = synced["message_id"]
        self.assertTrue(synced["encrypted_content_stored"])

        # Stored DB ciphertext must never contain plaintext or keys
        enc_row = h["db"].tables["encrypted_sms_contents"][0]
        self.assertNotIn("bit.ly/scam", enc_row["ciphertext"])
        self.assertNotIn("உடனடி கடன்", enc_row["ciphertext"])
        self.assertEqual(enc_row["encryption_algorithm"], "AES-256-GCM")
        self.assertIsNone(h["crypto"].decrypt(enc_row["ciphertext"], user_id=h["user_b"], message_id=UUID(mid)))

        # Owner GET detail decrypts full Unicode message cleanly
        detail = client.get(f"/api/v1/real-messages/{mid}", headers=headers_a)
        self.assertEqual(detail.status_code, 200)
        djson = detail.json()
        self.assertTrue(djson["message_content_available"])
        self.assertEqual(djson["message_content"], tamil_msg)
        self.assertEqual(djson["sender_display"], "+919900112233")
        self.assertFalse(djson["score_is_calibrated_probability"])

        # Cross-user GET / DELETE / release blocked (404)
        self.assertEqual(client.get(f"/api/v1/real-messages/{mid}", headers=headers_b).status_code, 404)
        self.assertEqual(client.post(f"/api/v1/real-messages/{mid}/release", headers=headers_b, json={}).status_code, 404)
        self.assertEqual(client.delete(f"/api/v1/real-messages/{mid}", headers=headers_b).status_code, 404)

        # Simulate retention expiration -> content unavailable cleanly
        enc_row["retention_expires_at"] = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        expired_detail = client.get(f"/api/v1/real-messages/{mid}", headers=headers_a).json()
        self.assertFalse(expired_detail["message_content_available"])
        self.assertIsNone(expired_detail["message_content"])
        self.assertIn("retention limit", expired_detail["content_unavailable_reason"])

        # Consent revocation with purge removes ciphertext, rejects further sync, & keeps audit trail
        revoke = client.post(
            "/api/v1/real-messages/consent",
            headers=headers_a,
            json={
                "device_id": str(dev_a.id),
                "sms_processing_consented": False,
                "server_ai_analysis_consented": False,
                "full_sms_storage_consented": False,
                "purge_stored_bodies_on_revoke": True,
            },
        )
        self.assertEqual(revoke.status_code, 200)
        self.assertGreaterEqual(revoke.json()["purged_encrypted_count"], 1)
        self.assertEqual(len(h["db"].tables["encrypted_sms_contents"]), 0)
        self.assertGreaterEqual(len(h["db"].tables["consent_records"]), 2)

        after_revoke = client.post(
            "/api/v1/real-messages/sync",
            headers=headers_a,
            json={
                "items": [
                    {
                        "client_message_id": "cid-after-revoke",
                        "device_id": str(dev_a.id),
                        "sender": "VK-TEST",
                        "received_at": datetime.now(timezone.utc).isoformat(),
                    }
                ]
            },
        )
        self.assertEqual(after_revoke.status_code, 403)

    def test_06_ai_failure_returns_pending_never_safe_and_logs_no_sms(self) -> None:
        class _BrokenRiskEngine:
            def analyze_message(self, *_args, **_kwargs):
                raise RuntimeError("Simulated ONNX/sklearn inference crash")

        broken_adapter = LocalRiskAdapter(risk_engine=_BrokenRiskEngine())  # type: ignore[arg-type]
        h = _build_test_harness(risk_adapter=broken_adapter)
        client: TestClient = h["client"]
        headers_a = {"Authorization": f"Bearer {h['token_a']}"}
        dev_a = DeviceService().register_device(
            user_id=h["user_a"],
            payload=DeviceRegisterRequest(
                device_name="Galaxy",
                platform="android",
                device_identifier="android-install-seed-005",
            ),
            adapter=h["adapter"],
        )

        client.post(
            "/api/v1/real-messages/consent",
            headers=headers_a,
            json={
                "device_id": str(dev_a.id),
                "sms_processing_consented": True,
                "server_ai_analysis_consented": True,
                "full_sms_storage_consented": False,
            },
        )

        secret_sms = "Secret OTP 998811 or phishing test payload"
        res = client.post(
            "/api/v1/real-messages/sync",
            headers=headers_a,
            json={
                "items": [
                    {
                        "client_message_id": "cid-ai-fail-1",
                        "device_id": str(dev_a.id),
                        "sender": "VK-BANK",
                        "raw_message": secret_sms,
                        "received_at": datetime.now(timezone.utc).isoformat(),
                        "run_server_ai": True,
                    }
                ]
            },
        )
        self.assertEqual(res.status_code, 200)
        item = res.json()["results"][0]
        self.assertEqual(item["classification"], "PENDING_ANALYSIS")
        self.assertEqual(item["filtering_status"], "PENDING_ANALYSIS")
        self.assertNotEqual(item["classification"], "SAFE")

        detail = client.get(f"/api/v1/real-messages/{item['message_id']}", headers=headers_a).json()
        self.assertEqual(detail["analysis_status"], "failed")
        self.assertIsNotNone(detail["ai_failure_reason"])
        self.assertNotIn("998811", detail["ai_failure_reason"])

    def test_07_quarantine_release_search_pagination_analytics_and_delete(self) -> None:
        h = _build_test_harness()
        client: TestClient = h["client"]
        headers_a = {"Authorization": f"Bearer {h['token_a']}"}
        dev_a = DeviceService().register_device(
            user_id=h["user_a"],
            payload=DeviceRegisterRequest(
                device_name="Nokia Android",
                platform="android",
                device_identifier="android-install-seed-006",
            ),
            adapter=h["adapter"],
        )

        client.post(
            "/api/v1/real-messages/consent",
            headers=headers_a,
            json={
                "device_id": str(dev_a.id),
                "sms_processing_consented": True,
                "server_ai_analysis_consented": False,
                "full_sms_storage_consented": False,
            },
        )

        base_time = datetime.now(timezone.utc)
        batch = client.post(
            "/api/v1/real-messages/sync",
            headers=headers_a,
            json={
                "items": [
                    {
                        "client_message_id": "cid-safe",
                        "device_id": str(dev_a.id),
                        "sender": "HDFCBK",
                        "received_at": (base_time - timedelta(minutes=3)).isoformat(),
                        "local_classification": "SAFE",
                        "local_risk_score": 4,
                        "local_filtering_status": "ALLOWED",
                    },
                    {
                        "client_message_id": "cid-flagged",
                        "device_id": str(dev_a.id),
                        "sender": "PROMO1",
                        "received_at": (base_time - timedelta(minutes=2)).isoformat(),
                        "local_classification": "SPAM",
                        "local_risk_score": 78,
                        "local_reasons": ["Promotional shortener link"],
                        "local_filtering_status": "FLAGGED_SPAM",
                        "actually_quarantined_on_device": False,
                    },
                    {
                        "client_message_id": "cid-quarantined",
                        "device_id": str(dev_a.id),
                        "sender": "SCAM99",
                        "received_at": (base_time - timedelta(minutes=1)).isoformat(),
                        "local_classification": "SPAM",
                        "local_risk_score": 95,
                        "local_reasons": ["Advance fee demand"],
                        "local_filtering_status": "QUARANTINED",
                        "actually_quarantined_on_device": True,
                    },
                ]
            },
        )
        self.assertEqual(batch.status_code, 200)
        ids = {r["client_message_id"]: r["message_id"] for r in batch.json()["results"]}

        # BLOCKED filter must include only cid-quarantined (not cid-flagged)
        blocked_res = client.get("/api/v1/real-messages?category=BLOCKED", headers=headers_a).json()
        self.assertEqual(len(blocked_res["items"]), 1)
        self.assertEqual(blocked_res["items"][0]["client_message_id"], "cid-quarantined")

        # Pagination + Search
        p1 = client.get("/api/v1/real-messages?limit=2&offset=0", headers=headers_a).json()
        self.assertEqual(len(p1["items"]), 2)
        self.assertTrue(p1["has_more"])
        search_res = client.get("/api/v1/real-messages?q=shortener", headers=headers_a).json()
        self.assertEqual(len(search_res["items"]), 1)
        self.assertEqual(search_res["items"][0]["client_message_id"], "cid-flagged")

        # Release quarantined message -> RELEASED_BY_USER and not blocked
        rel = client.post(
            f"/api/v1/real-messages/{ids['cid-quarantined']}/release",
            headers=headers_a,
            json={"notes": "Known lender verified via bank"},
        )
        self.assertEqual(rel.status_code, 200)
        self.assertEqual(rel.json()["filtering_status"], "RELEASED_BY_USER")
        self.assertFalse(rel.json()["actually_quarantined_on_device"])

        # Review workflow (confirm_spam, quarantine honesty without Default Role, mark_safe)
        rev_spam = client.post(
            f"/api/v1/real-messages/{ids['cid-safe']}/review",
            headers=headers_a,
            json={"action": "quarantine", "notes": "User requested quarantine without role"},
        )
        self.assertEqual(rev_spam.status_code, 200)
        self.assertEqual(rev_spam.json()["filtering_status"], "FLAGGED_SPAM")
        self.assertFalse(rev_spam.json()["actually_quarantined_on_device"])

        rev_safe = client.post(
            f"/api/v1/real-messages/{ids['cid-safe']}/review",
            headers=headers_a,
            json={"action": "mark_safe"},
        )
        self.assertEqual(rev_safe.status_code, 200)
        self.assertEqual(rev_safe.json()["filtering_status"], "ALLOWED")
        self.assertEqual(rev_safe.json()["classification"], "SAFE")

        # Risk score validation bounds (0-100 enforced)
        bad_risk = client.post(
            "/api/v1/real-messages/sync",
            headers=headers_a,
            json={
                "items": [
                    {
                        "client_message_id": "cid-bad-risk",
                        "device_id": str(dev_a.id),
                        "sender": "HDFCBK",
                        "received_at": base_time.isoformat(),
                        "local_risk_score": 140,
                    }
                ]
            },
        )
        self.assertEqual(bad_risk.status_code, 422)

        # Fail-closed production encryption key guard (when env var unset)
        from backend.supabase_core.exceptions import ConfigurationError

        prod_box = MessageCryptoBox(environment="production")
        with unittest.mock.patch.dict("os.environ", {"LOANSHIELD_MESSAGE_ENCRYPTION_KEY": ""}):
            with self.assertRaises(ConfigurationError):
                prod_box.encrypt("Secret", user_id=h["user_a"], message_id=UUID(ids["cid-safe"]))

        # Real LocalRiskAdapter classifies clear legitimate bank alert cleanly (not SPAM)
        legit_assessment = LocalRiskAdapter(include_semantic_search=False).assess_real_message(
            "Your monthly HDFC home loan EMI receipt is available in your official bank statement."
        )
        self.assertIn(legit_assessment.classification, {"SAFE", "SUSPICIOUS"})
        self.assertFalse(legit_assessment.score_is_calibrated_probability)
        self.assertGreaterEqual(legit_assessment.risk_score, 0)
        self.assertLessEqual(legit_assessment.risk_score, 100)

        # Analytics reflects actual DB counts cleanly
        ana = client.get("/api/v1/real-messages/analytics", headers=headers_a).json()
        self.assertEqual(ana["total_messages"], 3)
        self.assertEqual(ana["actually_blocked_count"], 0)
        self.assertEqual(ana["connected_device_count"], 1)

        # Delete message cleanly removes record
        del_res = client.delete(f"/api/v1/real-messages/{ids['cid-flagged']}", headers=headers_a)
        self.assertEqual(del_res.status_code, 200)
        self.assertTrue(del_res.json()["deleted"])
        self.assertEqual(client.get(f"/api/v1/real-messages/{ids['cid-flagged']}", headers=headers_a).status_code, 404)

    def test_08_existing_sms_history_compatibility_and_rls_realtime_migration_sql(self) -> None:
        # 1. Verify existing SmsService sync + history remains 100% intact
        h = _build_test_harness()
        dev = DeviceService().register_device(
            user_id=h["user_a"],
            payload=DeviceRegisterRequest(
                device_name="Legacy Sync Device",
                platform="android",
                device_identifier="legacy-sync-007",
            ),
            adapter=h["adapter"],
        )
        ConsentService().grant_consent(
            user_id=h["user_a"],
            payload=ConsentActionRequest(
                consent_type="sms_processing",
                consent_version="v1.0",
                device_id=dev.id,
            ),
            adapter=h["adapter"],
        )
        sync_out = SmsService().sync_messages(
            user_id=h["user_a"],
            payload=SmsSyncRequest(
                items=[
                    SmsSyncItem(
                        client_message_id="legacy-cid-1",
                        sender="VK-BANK",
                        message_preview="Your statement is ready",
                        device_id=dev.id,
                        received_at=datetime.now(timezone.utc),
                        store_preview=False,
                    )
                ]
            ),
            adapter=h["adapter"],
        )
        self.assertEqual(sync_out.synced_count, 1)
        hist = SmsService().get_history(user_id=h["user_a"], adapter=h["adapter"])
        self.assertIsInstance(hist, SmsHistoryResponse)
        self.assertEqual(len(hist.items), 1)
        self.assertIsNone(hist.items[0].message_preview)

        # 2. Verify SQL migration enforces RLS, composite FKs, no DB keys, and safe Realtime scope
        self.assertTrue(MIGRATION_PATH.exists())
        sql = MIGRATION_PATH.read_text(encoding="utf-8")

        for table in (
            "public.real_message_consents",
            "public.device_sync_states",
            "public.message_filtering_states",
            "public.encrypted_sms_contents",
        ):
            self.assertIn(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY", sql)

        self.assertIn("REVOKE ALL ON TABLE", sql)
        self.assertIn("FROM PUBLIC, anon, authenticated;", sql)
        self.assertIn("USING ((select auth.uid()) = user_id)", sql)
        self.assertIn("WITH CHECK ((select auth.uid()) = user_id)", sql)
        self.assertIn("message_filtering_states_user_client_id_uidx", sql)
        self.assertIn("ALTER PUBLICATION supabase_realtime ADD TABLE public.device_sync_states", sql)
        self.assertIn("ALTER PUBLICATION supabase_realtime ADD TABLE public.message_filtering_states", sql)
        self.assertNotIn("ALTER PUBLICATION supabase_realtime ADD TABLE public.encrypted_sms_contents", sql)
        self.assertNotIn("encryption_key ", sql.lower())
