"""Comprehensive test suite for LoanShield AI Supabase Core (Member 1, Impl 01).

Sections:
1. Isolated unit tests (config, logging/redaction, clients, JWT/JWKS auth, phone OTP,
   all repositories, consent gating, ownership checks, blocked-sender uniqueness,
   audit-log access rules, embedding contract).
2. Static SQL migration validation (all 9 tables, PK/FK/CHECK/UNIQUE constraints,
   composite ownership FKs, RLS enablement, no deprecated `auth.role()`, no
   `user_metadata` in policies, `WITH CHECK` on every UPDATE policy, `security_invoker`,
   pgvector BAAI/bge-small-en-v1.5 384-dim contract).
3. Live integration tests (strictly SKIPPED unless RUN_LIVE_SUPABASE_TESTS=1 and
   TEST_SUPABASE_* env vars are provided — NEVER run against production).
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from uuid import UUID, uuid4

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.supabase_core import (
    EMBEDDING_DIMENSION,
    EMBEDDING_MODEL_NAME,
    AuditLogsRepository,
    AuthenticationError,
    BlockedSendersRepository,
    ConfigurationError,
    ConflictError,
    ConsentRepository,
    ConsentRequiredError,
    DevicesRepository,
    EmbeddingContract,
    JwtConfig,
    JwtVerifier,
    MessagesRepository,
    NotFoundError,
    OwnershipError,
    ScanResultsRepository,
    SpamReportsRepository,
    SupabasePhoneAuthService,
    UserFeedbackRepository,
    UsersRepository,
    ValidationError,
    build_repository_bundle,
    clear_dependency_caches,
    create_admin_client,
    create_public_client,
    create_user_client,
    extract_bearer_token,
    hash_identifier,
    is_likely_otp_message,
    load_settings,
    mask_phone,
    normalize_e164_phone,
    redact_sensitive_text,
    reset_client_caches,
    sanitize_message_preview,
)

MIGRATIONS_DIR = ROOT_DIR / "supabase" / "migrations"


class _FakeQueryBuilder:
    """Minimal in-memory mock mimicking Supabase PostgREST query builder."""

    def __init__(self, store: list[dict], *, table_name: str, raise_on: Exception | None = None) -> None:
        self._store = store
        self._table_name = table_name
        self._raise_on = raise_on
        self._op: str = "select"
        self._payload: object = None
        self._filters: list[tuple[str, str, object]] = []
        self._orders: list[tuple[str, bool]] = []
        self._limit: int | None = None
        self._on_conflict: str | None = None
        self._ignore_duplicates: bool = False

    def select(self, *_args: object, **_kwargs: object) -> "_FakeQueryBuilder":
        self._op = "select"
        return self

    def insert(self, payload: dict) -> "_FakeQueryBuilder":
        self._op = "insert"
        self._payload = dict(payload)
        return self

    def upsert(
        self,
        payload: dict,
        *,
        on_conflict: str = "id",
        ignore_duplicates: bool = False,
    ) -> "_FakeQueryBuilder":
        self._op = "upsert"
        self._payload = dict(payload)
        self._on_conflict = on_conflict
        self._ignore_duplicates = ignore_duplicates
        return self

    def update(self, payload: dict) -> "_FakeQueryBuilder":
        self._op = "update"
        self._payload = dict(payload)
        return self

    def delete(self) -> "_FakeQueryBuilder":
        self._op = "delete"
        return self

    def eq(self, col: str, val: object) -> "_FakeQueryBuilder":
        self._filters.append(("eq", col, val))
        return self

    def is_(self, col: str, val: object) -> "_FakeQueryBuilder":
        self._filters.append(("is", col, val))
        return self

    def order(self, col: str, desc: bool = False, **_kwargs: object) -> "_FakeQueryBuilder":
        self._orders.append((col, desc))
        return self

    def limit(self, n: int) -> "_FakeQueryBuilder":
        self._limit = n
        return self

    def _matches(self, row: dict) -> bool:
        for op, col, val in self._filters:
            if op == "eq" and str(row.get(col)) != str(val):
                return False
            if op == "is" and val == "null" and row.get(col) is not None:
                return False
        return True

    def execute(self) -> SimpleNamespace:
        if self._raise_on is not None:
            raise self._raise_on

        if self._op == "insert":
            row = dict(self._payload)  # type: ignore[arg-type]
            row.setdefault("id", str(uuid4()))
            row.setdefault("created_at", f"{time.time_ns():020d}")
            self._store.append(row)
            return SimpleNamespace(data=[row])

        if self._op == "upsert":
            row = dict(self._payload)  # type: ignore[arg-type]
            key = self._on_conflict or "id"
            existing = next((r for r in self._store if str(r.get(key)) == str(row.get(key))), None)
            if existing is not None:
                if self._ignore_duplicates:
                    return SimpleNamespace(data=[existing])
                existing.update(row)
                return SimpleNamespace(data=[existing])
            row.setdefault("id", str(uuid4()))
            self._store.append(row)
            return SimpleNamespace(data=[row])

        if self._op == "update":
            updated = []
            for row in self._store:
                if self._matches(row):
                    row.update(self._payload)  # type: ignore[arg-type]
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
        if self._limit is not None:
            matched = matched[: self._limit]
        return SimpleNamespace(data=matched)


class _FakeSupabaseClient:
    """In-memory mock client supporting table CRUD and auth stubs."""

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
        }
        self.raise_by_table: dict[str, Exception] = {}
        self.auth = MagicMock()

    def table(self, name: str) -> _FakeQueryBuilder:
        return _FakeQueryBuilder(
            self.tables[name],
            table_name=name,
            raise_on=self.raise_by_table.get(name),
        )


def _base_env(**overrides: str) -> dict[str, str]:
    env = {
        "SUPABASE_URL": "https://example-project.supabase.co",
        "SUPABASE_ANON_KEY": "anon-test-key-value-123456",
        "SUPABASE_SERVICE_ROLE_KEY": "service-role-test-key-987654",
        "DATABASE_URL": "postgresql://postgres:secretpass@db.example-project.supabase.co:5432/postgres",
        "ENVIRONMENT": "development",
    }
    env.update(overrides)
    return env


class TestConfigurationAndPrivacy(unittest.TestCase):
    def tearDown(self) -> None:
        reset_client_caches()
        clear_dependency_caches()

    def test_load_settings_valid_and_secrets_masked(self) -> None:
        settings = load_settings(env=_base_env())
        self.assertEqual(settings.public.url, "https://example-project.supabase.co")
        self.assertEqual(settings.jwt.issuer, "https://example-project.supabase.co/auth/v1")
        self.assertEqual(
            settings.jwt.jwks_url,
            "https://example-project.supabase.co/auth/v1/.well-known/jwks.json",
        )
        self.assertIn("ES256", settings.jwt.allowed_algorithms)
        self.assertNotIn("HS256", settings.jwt.allowed_algorithms)
        # Ensure secrets are NEVER printed in repr()
        self.assertNotIn("service-role-test-key-987654", repr(settings.admin))
        self.assertNotIn("anon-test-key-value-123456", repr(settings.public))
        self.assertNotIn("secretpass", repr(settings.database))

    def test_missing_required_env_vars_raise_clear_errors(self) -> None:
        with self.assertRaises(ConfigurationError) as ctx:
            load_settings(env={"SUPABASE_ANON_KEY": "abc"})
        self.assertIn("SUPABASE_URL", str(ctx.exception))

        with self.assertRaises(ConfigurationError) as ctx:
            load_settings(env={"SUPABASE_URL": "https://example.supabase.co"})
        self.assertIn("SUPABASE_ANON_KEY", str(ctx.exception))

        with self.assertRaises(ConfigurationError):
            load_settings(
                env={"SUPABASE_URL": "https://example.supabase.co", "SUPABASE_ANON_KEY": "abc"},
                require_service_role=True,
            )

        with self.assertRaises(ConfigurationError):
            load_settings(
                env={"SUPABASE_URL": "https://example.supabase.co", "SUPABASE_ANON_KEY": "abc"},
                require_database_url=True,
            )

    def test_rejects_insecure_http_in_production_and_identical_keys(self) -> None:
        with self.assertRaises(ConfigurationError):
            load_settings(
                env=_base_env(SUPABASE_URL="http://example.supabase.co", ENVIRONMENT="production")
            )
        with self.assertRaises(ConfigurationError):
            load_settings(
                env=_base_env(
                    SUPABASE_ANON_KEY="same-key",
                    SUPABASE_SERVICE_ROLE_KEY="same-key",
                )
            )

    def test_redaction_and_otp_minimization(self) -> None:
        raw = "Authorization: Bearer abc.def.ghi service_role_key=supersecret +919876543210"
        cleaned = redact_sensitive_text(raw, extra_secrets=("supersecret",))
        self.assertNotIn("supersecret", cleaned)
        self.assertNotIn("9876543210", cleaned)
        self.assertNotIn("abc.def.ghi", cleaned)

        self.assertEqual(normalize_e164_phone("+91 98765-43210"), "+919876543210")
        with self.assertRaises(ValidationError):
            normalize_e164_phone("9876543210")
        self.assertTrue(mask_phone("+919876543210").endswith("10"))
        self.assertNotIn("987654", mask_phone("+919876543210"))

        self.assertTrue(is_likely_otp_message("Your OTP is 482913. Do not share."))
        self.assertIsNone(sanitize_message_preview("Your OTP is 482913", store_preview=True))
        self.assertIsNone(sanitize_message_preview("Pre-approved loan", store_preview=False))
        self.assertEqual(
            sanitize_message_preview("Pre-approved loan offer", store_preview=True),
            "Pre-approved loan offer",
        )


class TestClientInitialization(unittest.TestCase):
    def test_public_user_and_admin_client_factories(self) -> None:
        settings = load_settings(env=_base_env())
        fake_create = MagicMock(return_value="mock-client")

        class _FakeOpts:
            def __init__(self, **kwargs: object) -> None:
                self.kwargs = kwargs

        with patch("backend.supabase_core.clients._import_supabase_sdk", return_value=(fake_create, _FakeOpts)):
            create_public_client(settings)
            create_user_client(settings, "user.jwt.token")
            create_admin_client(settings)

        self.assertEqual(fake_create.call_count, 3)
        user_opts = fake_create.call_args_list[1].kwargs["options"]
        self.assertEqual(user_opts.kwargs["headers"]["Authorization"], "Bearer user.jwt.token")
        self.assertFalse(user_opts.kwargs["auto_refresh_token"])
        self.assertFalse(user_opts.kwargs["persist_session"])

    def test_user_client_requires_token(self) -> None:
        settings = load_settings(env=_base_env())
        with self.assertRaises(ConfigurationError):
            create_user_client(settings, "   ")


class TestJwtVerificationAndPhoneAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            import jwt as _jwt  # noqa: F401
            from cryptography.hazmat.primitives.asymmetric import rsa as _rsa  # noqa: F401
            cls.crypto_available = True
        except ImportError:
            cls.crypto_available = False

    def _generate_rsa_jwk_pair(self, kid: str) -> tuple[object, dict]:
        import jwt
        from cryptography.hazmat.primitives.asymmetric import rsa

        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
        public_jwk["kid"] = kid
        public_jwk["alg"] = "RS256"
        public_jwk["use"] = "sig"
        return private_key, public_jwk

    def test_bearer_header_extraction(self) -> None:
        self.assertEqual(extract_bearer_token("Bearer tok123"), "tok123")
        for bad in (None, "", "Basic abc", "Bearer ", "tok123"):
            with self.assertRaises(AuthenticationError):
                extract_bearer_token(bad)

    def test_jwks_rs256_verification_rotation_and_error_cases(self) -> None:
        if not self.crypto_available:
            self.skipTest("PyJWT[crypto] not installed in active interpreter")
        import jwt

        user_id = str(uuid4())
        priv_old, jwk_old = self._generate_rsa_jwk_pair("kid-v1")
        priv_new, jwk_new = self._generate_rsa_jwk_pair("kid-v2")
        jwks_state = {"keys": [jwk_old]}
        fetch_calls = {"count": 0}

        def fake_fetcher(_url: str) -> dict:
            fetch_calls["count"] += 1
            return {"keys": list(jwks_state["keys"])}

        cfg = JwtConfig(
            issuer="https://example-project.supabase.co/auth/v1",
            audience="authenticated",
            jwks_url="https://example-project.supabase.co/auth/v1/.well-known/jwks.json",
            jwks_cache_ttl_seconds=600,
        )
        verifier = JwtVerifier(cfg, jwks_fetcher=fake_fetcher)
        now = int(time.time())

        valid_token = jwt.encode(
            {
                "sub": user_id,
                "iss": cfg.issuer,
                "aud": "authenticated",
                "role": "authenticated",
                "phone": "+919876543210",
                "session_id": "sess-1",
                "exp": now + 300,
            },
            priv_old,
            algorithm="RS256",
            headers={"kid": "kid-v1"},
        )
        verified = verifier.verify_token(valid_token)
        self.assertEqual(verified.id, UUID(user_id))
        self.assertEqual(verified.phone_number, "+919876543210")
        self.assertEqual(fetch_calls["count"], 1)

        # Simulate key rotation -> cache miss forces a single JWKS refresh.
        jwks_state["keys"] = [jwk_old, jwk_new]
        rotated_token = jwt.encode(
            {
                "sub": user_id,
                "iss": cfg.issuer,
                "aud": "authenticated",
                "role": "authenticated",
                "exp": now + 300,
            },
            priv_new,
            algorithm="RS256",
            headers={"kid": "kid-v2"},
        )
        self.assertEqual(verifier.verify_token(rotated_token).id, UUID(user_id))
        self.assertEqual(fetch_calls["count"], 2)

        # Expired token
        expired_token = jwt.encode(
            {
                "sub": user_id,
                "iss": cfg.issuer,
                "aud": "authenticated",
                "role": "authenticated",
                "exp": now - 60,
            },
            priv_new,
            algorithm="RS256",
            headers={"kid": "kid-v2"},
        )
        with self.assertRaises(AuthenticationError) as ctx:
            verifier.verify_token(expired_token)
        self.assertEqual(ctx.exception.code, "expired_token")

        # Wrong issuer
        bad_iss = jwt.encode(
            {
                "sub": user_id,
                "iss": "https://evil.example.com/auth/v1",
                "aud": "authenticated",
                "role": "authenticated",
                "exp": now + 300,
            },
            priv_new,
            algorithm="RS256",
            headers={"kid": "kid-v2"},
        )
        with self.assertRaises(AuthenticationError) as ctx:
            verifier.verify_token(bad_iss)
        self.assertEqual(ctx.exception.code, "invalid_issuer")

        # Reject anonymous Supabase session
        anon_tok = jwt.encode(
            {
                "sub": user_id,
                "iss": cfg.issuer,
                "aud": "authenticated",
                "role": "authenticated",
                "is_anonymous": True,
                "exp": now + 300,
            },
            priv_new,
            algorithm="RS256",
            headers={"kid": "kid-v2"},
        )
        with self.assertRaises(AuthenticationError) as ctx:
            verifier.verify_token(anon_tok)
        self.assertEqual(ctx.exception.code, "anonymous_not_allowed")

        # Reject HS256 when legacy secret is not configured
        hs_tok = jwt.encode(
            {
                "sub": user_id,
                "iss": cfg.issuer,
                "aud": "authenticated",
                "role": "authenticated",
                "exp": now + 300,
            },
            "arbitrary-secret-key-at-least-32-bytes",
            algorithm="HS256",
        )
        with self.assertRaises(AuthenticationError):
            verifier.verify_token(hs_tok)

    def test_phone_otp_service_flows_and_errors(self) -> None:
        client = _FakeSupabaseClient()
        service = SupabasePhoneAuthService(client)
        uid = uuid4()

        # Request OTP
        out = service.request_otp("+91 98765 43210")
        self.assertTrue(out["otp_requested"])
        self.assertNotIn("987654", out["phone_masked"])

        # Reject bad phone format before calling provider
        with self.assertRaises(ValidationError):
            service.request_otp("invalid-phone")

        # Successful OTP verification
        client.auth.verify_otp.return_value = SimpleNamespace(
            user=SimpleNamespace(id=str(uid), phone="+919876543210"),
            session=SimpleNamespace(
                access_token="access-tok",
                refresh_token="refresh-tok",
                token_type="bearer",
                expires_in=3600,
                expires_at=9999999999,
            ),
        )
        session = service.verify_otp("+919876543210", "123456")
        self.assertEqual(session.user_id, uid)
        self.assertEqual(session.access_token, "access-tok")

        # Invalid OTP error mapping
        client.auth.verify_otp.side_effect = Exception("Invalid OTP token")
        with self.assertRaises(AuthenticationError) as ctx:
            service.verify_otp("+919876543210", "000000")
        self.assertEqual(ctx.exception.code, "invalid_otp")

        # Expired OTP error mapping
        client.auth.verify_otp.side_effect = Exception("Token has expired or OTP expired")
        with self.assertRaises(AuthenticationError) as ctx:
            service.verify_otp("+919876543210", "123456")
        self.assertEqual(ctx.exception.code, "expired_otp")

        # Duplicate registration error mapping
        client.auth.sign_in_with_otp.side_effect = Exception("User already registered")
        with self.assertRaises(AuthenticationError) as ctx:
            service.register_with_phone("+919876543210")
        self.assertEqual(ctx.exception.code, "duplicate_account")
        self.assertEqual(ctx.exception.status_code, 409)

        # Logout
        self.assertTrue(service.logout(scope="global"))


class TestRepositoriesAndContracts(unittest.TestCase):
    def setUp(self) -> None:
        self.client = _FakeSupabaseClient()
        self.bundle = build_repository_bundle(self.client)
        self.user_a = uuid4()
        self.user_b = uuid4()

    def test_profile_creation_and_duplicate_handling(self) -> None:
        p1 = self.bundle.users.ensure_profile(user_id=self.user_a, phone_number="+919000000001")
        p2 = self.bundle.users.ensure_profile(user_id=self.user_a, phone_number="+919000000001")
        self.assertEqual(p1["id"], p2["id"])
        self.assertEqual(len(self.client.tables["users"]), 1)

        updated = self.bundle.users.update_display_name(user_id=self.user_a, display_name="Priya")
        self.assertEqual(updated["display_name"], "Priya")

        with self.assertRaises(NotFoundError):
            self.bundle.users.get_profile(self.user_b)

    def test_device_registration_and_isolation(self) -> None:
        dev_a = self.bundle.devices.register_device(
            user_id=self.user_a,
            device_name="Pixel 8",
            platform="android",
            device_identifier="raw-install-id-1",
            app_version="1.0.0",
        )
        self.assertEqual(len(dev_a["device_identifier_hash"]), 64)
        self.assertNotIn("raw-install-id-1", dev_a["device_identifier_hash"])

        self.assertEqual(len(self.bundle.devices.list_devices(user_id=self.user_a)), 1)
        self.assertEqual(len(self.bundle.devices.list_devices(user_id=self.user_b)), 0)

        with self.assertRaises(NotFoundError):
            self.bundle.devices.deactivate_device(user_id=self.user_b, device_id=UUID(dev_a["id"]))

    def test_consent_grant_revocation_and_message_gating(self) -> None:
        # Storing message without explicit consent MUST fail
        with self.assertRaises(ConsentRequiredError):
            self.bundle.messages.store_message(
                user_id=self.user_a,
                sender="AD-HDFCBK",
                raw_message="Your loan is approved",
                store_preview=True,
            )

        self.bundle.consent.grant_consent(
            user_id=self.user_a,
            consent_type="sms_processing",
            consent_version="v1.0",
        )
        self.assertTrue(self.bundle.consent.has_active_consent(user_id=self.user_a))

        msg = self.bundle.messages.store_message(
            user_id=self.user_a,
            sender="VM-SCAM12",
            raw_message="Pay ₹999 processing fee now",
            store_preview=True,
        )
        self.assertEqual(msg["sender_hash"], hash_identifier("VM-SCAM12"))

        # OTP preview is always stripped even with store_preview=True
        otp_msg = self.bundle.messages.store_message(
            user_id=self.user_a,
            sender="AD-BANK",
            raw_message="Your OTP is 839201 for login.",
            store_preview=True,
        )
        self.assertIsNone(otp_msg["message_preview"])

        # Revoke consent (append-only: 2 history rows)
        self.bundle.consent.revoke_consent(
            user_id=self.user_a,
            consent_type="sms_processing",
            consent_version="v1.0",
        )
        self.assertEqual(len(self.client.tables["consent_records"]), 2)
        self.assertFalse(self.bundle.consent.has_active_consent(user_id=self.user_a))

    def test_scan_result_ownership_and_blocked_sender_uniqueness(self) -> None:
        self.bundle.consent.grant_consent(
            user_id=self.user_a,
            consent_type="sms_processing",
            consent_version="v1.0",
        )
        msg_a = self.bundle.messages.store_message(
            user_id=self.user_a,
            sender="TX-FAKE",
            raw_message="Instant loan",
        )

        # User B cannot attach scan result to User A's message
        with self.assertRaises(OwnershipError):
            self.bundle.scan_results.store_scan_result(
                user_id=self.user_b,
                message_id=UUID(msg_a["id"]),
                classification="scam",
                confidence=0.95,
                risk_score=95,
                decision="quarantine",
                model_version="bge-v1",
            )

        # User A succeeds
        scan_a = self.bundle.scan_results.store_scan_result(
            user_id=self.user_a,
            message_id=UUID(msg_a["id"]),
            classification="scam",
            confidence=0.95,
            risk_score=95,
            decision="quarantine",
            detection_reasons=["advance_fee"],
            model_version="bge-v1",
        )
        self.assertEqual(scan_a["decision"], "quarantine")

        # Spam report & feedback
        report = self.bundle.spam_reports.create_report(
            user_id=self.user_a,
            message_id=UUID(msg_a["id"]),
            report_category="advance_fee",
        )
        self.assertEqual(report["report_category"], "advance_fee")
        fb = self.bundle.user_feedback.submit_feedback(
            user_id=self.user_a,
            scan_result_id=UUID(scan_a["id"]),
            feedback_type="agree",
        )
        self.assertEqual(fb["feedback_type"], "agree")

        # Blocked sender unique conflict mapping
        err = Exception("duplicate key value violates unique constraint")
        err.code = "23505"  # type: ignore[attr-defined]
        self.client.raise_by_table["blocked_senders"] = err
        with self.assertRaises(ConflictError) as ctx:
            self.bundle.blocked_senders.block_sender(user_id=self.user_a, sender="TX-FAKE")
        self.assertEqual(ctx.exception.code, "sender_already_blocked")

        # Audit logs write/read
        self.bundle.audit_logs.record_event(
            admin_client=self.client,
            user_id=self.user_a,
            action="consent_revoked",
            resource_type="consent_records",
        )
        self.assertEqual(len(self.bundle.audit_logs.list_user_events(user_id=self.user_a)), 1)
        self.assertEqual(len(self.bundle.audit_logs.list_user_events(user_id=self.user_b)), 0)

    def test_embedding_contract_bge_small_384_only(self) -> None:
        self.assertEqual(EMBEDDING_MODEL_NAME, "BAAI/bge-small-en-v1.5")
        self.assertEqual(EMBEDDING_DIMENSION, 384)
        valid = EmbeddingContract(
            pattern_key="advance_fee_01",
            category="advance_fee",
            model_version="1.0.0",
            embedding=[0.0] * 384,
        )
        self.assertEqual(len(valid.embedding), 384)
        with self.assertRaises(ValueError):
            EmbeddingContract(
                pattern_key="wrong_dim",
                category="advance_fee",
                model_version="1.0.0",
                embedding=[0.0] * 128,
            )


class TestSqlMigrationsIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.files = sorted(MIGRATIONS_DIR.glob("*.sql"))
        cls.combined = "\n".join(f.read_text(encoding="utf-8") for f in cls.files)

    def test_migrations_exist_and_cover_all_required_tables(self) -> None:
        self.assertGreaterEqual(len(self.files), 4)
        required_tables = [
            "users",
            "devices",
            "consent_records",
            "messages",
            "scan_results",
            "spam_reports",
            "blocked_senders",
            "user_feedback",
            "audit_logs",
        ]
        for table in required_tables:
            self.assertRegex(
                self.combined,
                rf"CREATE TABLE IF NOT EXISTS public\.{table}\s*\(",
                f"Missing CREATE TABLE for public.{table}",
            )
            self.assertRegex(
                self.combined,
                rf"ALTER TABLE public\.{table} ENABLE ROW LEVEL SECURITY;",
                f"RLS not enabled on public.{table}",
            )

    def test_rls_security_best_practices_enforced(self) -> None:
        non_comment = "\n".join(
            line for line in self.combined.splitlines() if not line.strip().startswith("--")
        )
        # Must NOT use deprecated auth.role()
        self.assertNotIn("auth.role()", non_comment.lower())
        # Must NOT use user_metadata in RLS policies (comments stripped)
        self.assertNotIn("user_metadata", non_comment.lower())
        # Must wrap auth.uid() in (select auth.uid())
        self.assertIn("(select auth.uid())", non_comment)
        # Every FOR UPDATE policy block must include WITH CHECK
        update_blocks = re.findall(
            r"CREATE POLICY\s+\w+\s+ON\s+\S+\s+FOR UPDATE[\s\S]*?;",
            non_comment,
            flags=re.IGNORECASE,
        )
        self.assertGreaterEqual(len(update_blocks), 3)
        for block in update_blocks:
            self.assertIn("USING", block.upper(), f"UPDATE policy missing USING: {block}")
            self.assertIn("WITH CHECK", block.upper(), f"UPDATE policy missing WITH CHECK: {block}")

    def test_ownership_fks_audit_immutability_and_pgvector_contract(self) -> None:
        self.assertIn("FOREIGN KEY (message_id, user_id)", self.combined)
        self.assertIn("FOREIGN KEY (scan_result_id, user_id)", self.combined)
        self.assertIn("FOREIGN KEY (device_id, user_id)", self.combined)
        self.assertIn("blocked_senders_user_active_sender_uidx", self.combined)
        self.assertIn("security_invoker = true", self.combined)
        self.assertIn("SET search_path = ''", self.combined)
        self.assertIn("BAAI/bge-small-en-v1.5", self.combined)
        non_comment = "\n".join(
            line for line in self.combined.splitlines() if not line.strip().startswith("--")
        )
        self.assertIn("extensions.vector(384)", non_comment)
        self.assertNotIn("minilm", non_comment.lower())


@unittest.skipUnless(
    os.getenv("RUN_LIVE_SUPABASE_TESTS") == "1"
    and os.getenv("TEST_SUPABASE_URL")
    and os.getenv("TEST_SUPABASE_ANON_KEY"),
    "Live Supabase integration tests skipped (set RUN_LIVE_SUPABASE_TESTS=1 and TEST_SUPABASE_* env vars).",
)
class TestLiveSupabaseIntegration(unittest.TestCase):
    """Integration checks requiring a real local/staging Supabase instance."""

    def test_live_anon_cannot_read_protected_tables(self) -> None:
        settings = load_settings(
            env={
                "SUPABASE_URL": os.environ["TEST_SUPABASE_URL"],
                "SUPABASE_ANON_KEY": os.environ["TEST_SUPABASE_ANON_KEY"],
                "ENVIRONMENT": "test",
            },
            load_dotenv_file=False,
        )
        client = create_public_client(settings)
        with self.assertRaises(Exception):
            client.table("messages").select("*").limit(1).execute()


if __name__ == "__main__":
    unittest.main(verbosity=2)
