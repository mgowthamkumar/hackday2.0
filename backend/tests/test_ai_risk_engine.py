"""Comprehensive automated test suite for the Unified AI Risk Engine."""

from __future__ import annotations

import hashlib
import math
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import numpy as np
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.main import app
from backend.services.ai_risk_engine import (
    AiRiskConfig,
    AiRiskEngine,
    RiskEngineInputError,
    reset_ai_risk_engine,
)
from backend.services.classifier_service import (
    ClassifierModelUnavailableError,
    SmsClassifierService,
    reset_classifier_service,
)
from backend.services.embedding_service import (
    BGE_EMBEDDING_DIMENSION,
    BGEEmbeddingConfig,
    EmbeddingModelUnavailableError,
    get_embedding_service,
    reset_embedding_service,
)
from backend.services.semantic_search_service import (
    SemanticSearchService,
    reset_semantic_search_service,
)
from backend.services.vector_db import VectorDatabaseUnavailableError


class _FakeBgeService:
    model_id = "BAAI/bge-small-en-v1.5"
    is_loaded = True

    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.calls = 0

    def generate_embedding(self, text: str, *, is_query: bool = False):
        self.calls += 1
        if self.fail:
            raise EmbeddingModelUnavailableError("Simulated BGE outage.")
        digest = hashlib.sha256(text.encode("utf-8")).digest()
        seed = int.from_bytes(digest[:8], "little")
        rng = np.random.default_rng(seed)
        vec = rng.standard_normal(BGE_EMBEDDING_DIMENSION)
        return (vec / np.linalg.norm(vec)).tolist()


class _FakeSemanticService:
    def __init__(
        self,
        *,
        configured: bool = True,
        fail_db: bool = False,
        stored_by_user: dict[str, list[dict]] | None = None,
    ) -> None:
        self.db = SimpleNamespace(is_configured=configured)
        self.fail_db = fail_db
        self.stored_by_user = stored_by_user or {}

    def search_similar_messages(self, *, user_id: str, **kwargs):
        if self.fail_db:
            raise VectorDatabaseUnavailableError("Simulated pgvector outage.")
        return list(self.stored_by_user.get(user_id, []))


class _FakeBrokenClassifierService:
    def get_model_status(self):
        return {"status": "unavailable"}

    def predict_message(self, text: str):
        raise ClassifierModelUnavailableError("Simulated classifier outage.")


class TestUnifiedAiRiskEngine(unittest.TestCase):
    def setUp(self) -> None:
        reset_ai_risk_engine()
        reset_classifier_service()
        reset_embedding_service()
        reset_semantic_search_service()

    def tearDown(self) -> None:
        reset_ai_risk_engine()

    def _build_complete_engine(
        self,
        *,
        stored_by_user: dict[str, list[dict]] | None = None,
    ) -> AiRiskEngine:
        return AiRiskEngine(
            embedding_service=_FakeBgeService(),  # type: ignore[arg-type]
            semantic_search_service=_FakeSemanticService(stored_by_user=stored_by_user),  # type: ignore[arg-type]
        )

    def test_01_legitimate_sms(self) -> None:
        engine = self._build_complete_engine()
        res = engine.analyze_message(
            "Please visit your official bank branch for standard loan eligibility checks with no advance fee.",
            user_id="alice",
        )
        self.assertEqual(res["analysis_status"], "complete")
        self.assertEqual(res["predicted_category"], "Legitimate")
        self.assertIn(res["risk_category"], ("Safe", "Low Risk"))
        self.assertLess(res["risk_score"], 30.0)

    def test_02_spam_sms(self) -> None:
        engine = self._build_complete_engine()
        res = engine.analyze_message(
            "Zero interest instant loan offer today only! Hurry limited offer without CIBIL check!",
            user_id="alice",
        )
        self.assertEqual(res["predicted_category"], "Spam")
        self.assertGreaterEqual(res["risk_score"], 30.0)
        self.assertIn(res["risk_category"], ("Medium Risk", "High Risk", "Critical Risk"))

    def test_03_financial_scam_and_06_english(self) -> None:
        engine = self._build_complete_engine()
        res = engine.analyze_message(
            "Congratulations! Your Rs 2,00,000 loan is pre-approved. Pay Rs 999 processing fee immediately.",
            user_id="alice",
        )
        self.assertEqual(res["predicted_category"], "Scam")
        self.assertIn("ADVANCE_PAYMENT_REQUEST", res["rule_based_indicators"])
        self.assertIn(res["risk_category"], ("High Risk", "Critical Risk"))
        self.assertGreaterEqual(res["risk_score"], 55.0)

    def test_04_and_07_and_08_phishing_suspicious_and_shortened_urls(self) -> None:
        engine = self._build_complete_engine()
        res = engine.analyze_message(
            "Account blocked! Verify KYC immediately at http://bit.ly/hdfcbank-kyc-claim",
            user_id="alice",
        )
        self.assertEqual(res["predicted_category"], "Phishing")
        self.assertGreaterEqual(res["url_risk_score"], 50)
        self.assertEqual(len(res["detected_urls"]), 1)
        codes = {r["indicator_code"] for r in res["detection_reasons"]}
        self.assertIn("URL_SHORTENER_DETECTED", codes)
        self.assertIn("PHISHING_URL_DETECTED", codes)
        self.assertIn(res["risk_category"], ("High Risk", "Critical Risk"))

    def test_05_tamil_sms(self) -> None:
        engine = self._build_complete_engine()
        res = engine.analyze_message(
            "உங்கள் ₹2,00,000 கடன் அங்கீகரிக்கப்பட்டது. உடனே ₹999 செயல்பாட்டு கட்டணம் செலுத்தவும்.",
            user_id="alice",
        )
        self.assertEqual(res["predicted_category"], "Scam")
        self.assertIn("ADVANCE_PAYMENT_REQUEST", res["rule_based_indicators"])
        self.assertGreaterEqual(res["risk_score"], 55.0)

    def test_09_and_10_otp_harvesting_and_fake_loan_approval(self) -> None:
        engine = self._build_complete_engine()
        res = engine.analyze_message(
            "Guaranteed 100% instant loan approved without CIBIL! Share your OTP 482910 and UPI PIN now.",
            user_id="alice",
        )
        self.assertIn("OTP_HARVESTING_REQUEST", res["rule_based_indicators"])
        self.assertIn("FAKE_LOAN_APPROVAL_FEE", res["rule_based_indicators"])
        self.assertIn(res["risk_category"], ("High Risk", "Critical Risk"))

    def test_11_and_12_semantic_matches_vs_no_matches(self) -> None:
        # With high-similarity scam match
        with_match = self._build_complete_engine(
            stored_by_user={
                "alice": [
                    {
                        "message_id": "hist-scam-9",
                        "similarity_score": 0.91,
                        "distance": 0.09,
                        "message_category": "Scam",
                    }
                ]
            }
        )
        r_match = with_match.analyze_message(
            "Pay Rs 999 verification fee to unlock loan", user_id="alice"
        )
        self.assertEqual(r_match["similar_message_count"], 1)
        self.assertAlmostEqual(r_match["semantic_similarity"], 0.91, places=4)
        self.assertIn("SEMANTIC_SIMILARITY_MATCH", {r["indicator_code"] for r in r_match["detection_reasons"]})

        # Without matches — never fabricate similarity
        no_match = self._build_complete_engine(stored_by_user={"alice": []})
        r_none = no_match.analyze_message("Pay Rs 999 verification fee to unlock loan", user_id="alice")
        self.assertEqual(r_none["similar_message_count"], 0)
        self.assertIsNone(r_none["semantic_similarity"])
        self.assertNotIn("SEMANTIC_SIMILARITY_MATCH", {r["indicator_code"] for r in r_none["detection_reasons"]})

    def test_13_bge_unavailable_partial_analysis(self) -> None:
        engine = AiRiskEngine(
            embedding_service=_FakeBgeService(fail=True),  # type: ignore[arg-type]
            semantic_search_service=_FakeSemanticService(),  # type: ignore[arg-type]
        )
        res = engine.analyze_message("Pay Rs 999 fee immediately at http://bit.ly/loan", user_id="alice")
        self.assertEqual(res["analysis_status"], "partial")
        self.assertIn("bge_embeddings", res["unavailable_components"])
        self.assertIn("pgvector_semantic_search", res["unavailable_components"])
        self.assertIn("sklearn_classifier", res["available_components"])
        self.assertGreaterEqual(res["risk_score"], 55.0)

    def test_14_classifier_unavailable_partial_never_safe(self) -> None:
        engine = AiRiskEngine(
            embedding_service=_FakeBgeService(),  # type: ignore[arg-type]
            classifier_service=_FakeBrokenClassifierService(),  # type: ignore[arg-type]
            semantic_search_service=_FakeSemanticService(),  # type: ignore[arg-type]
        )
        res_benign = engine.analyze_message("Visit official bank branch.", user_id="alice")
        self.assertEqual(res_benign["analysis_status"], "partial")
        self.assertIn("sklearn_classifier", res_benign["unavailable_components"])
        self.assertIsNone(res_benign["predicted_category"])
        self.assertNotEqual(res_benign["risk_category"], "Safe")

        res_scam = engine.analyze_message("Share your OTP now and pay Rs 999 fee!", user_id="alice")
        self.assertIn(res_scam["risk_category"], ("High Risk", "Critical Risk"))

    def test_15_postgresql_unavailable_continues_gracefully(self) -> None:
        engine = AiRiskEngine(
            embedding_service=_FakeBgeService(),  # type: ignore[arg-type]
            semantic_search_service=_FakeSemanticService(fail_db=True),  # type: ignore[arg-type]
        )
        res = engine.analyze_message("Pay Rs 999 fee before loan release.", user_id="alice")
        self.assertEqual(res["analysis_status"], "partial")
        self.assertIn("pgvector_semantic_search", res["unavailable_components"])
        self.assertEqual(res["similar_message_count"], 0)
        self.assertIsNone(res["semantic_similarity"])
        self.assertEqual(res["predicted_category"], "Scam")

    def test_16_url_service_unavailable_handled_gracefully(self) -> None:
        def _broken_url(_: str):
            raise RuntimeError("Simulated URL engine failure")

        engine = AiRiskEngine(
            embedding_service=_FakeBgeService(),  # type: ignore[arg-type]
            semantic_search_service=_FakeSemanticService(),  # type: ignore[arg-type]
            url_analyzer=_broken_url,
        )
        res = engine.analyze_message("Visit official bank branch.", user_id="alice")
        self.assertEqual(res["analysis_status"], "partial")
        self.assertIn("url_security", res["unavailable_components"])
        self.assertNotEqual(res["risk_category"], "Safe")

        # All automated engines down -> status unavailable
        all_down = AiRiskEngine(
            embedding_service=_FakeBgeService(fail=True),  # type: ignore[arg-type]
            classifier_service=_FakeBrokenClassifierService(),  # type: ignore[arg-type]
            semantic_search_service=_FakeSemanticService(fail_db=True),  # type: ignore[arg-type]
            url_analyzer=_broken_url,
        )
        r_down = all_down.analyze_message("Test message", user_id="alice")
        self.assertEqual(r_down["analysis_status"], "unavailable")

    def test_17_and_18_complete_vs_partial_status_and_bge_single_call(self) -> None:
        bge = _FakeBgeService()
        engine = AiRiskEngine(
            embedding_service=bge,  # type: ignore[arg-type]
            semantic_search_service=_FakeSemanticService(),  # type: ignore[arg-type]
        )
        res_complete = engine.analyze_message("Visit official bank branch", user_id="alice")
        self.assertEqual(res_complete["analysis_status"], "complete")
        self.assertEqual(res_complete["unavailable_components"], [])
        self.assertEqual(bge.calls, 1)

    def test_19_and_20_invalid_and_empty_input(self) -> None:
        engine = self._build_complete_engine()
        for bad in ("", "   ", "\n\t", None, 1234):
            with self.assertRaises(RiskEngineInputError):
                engine.analyze_message(bad)  # type: ignore[arg-type]

    def test_21_batch_analysis(self) -> None:
        engine = self._build_complete_engine()
        batch_res = engine.analyze_batch(
            [
                "Pay Rs 999 advance fee immediately!",
                "Visit your official bank branch for standard loan processing.",
            ],
            user_id="alice",
        )
        self.assertEqual(len(batch_res), 2)
        self.assertGreater(batch_res[0]["risk_score"], batch_res[1]["risk_score"])

        with self.assertRaises(RiskEngineInputError):
            engine.analyze_batch([])

    def test_22_user_isolation(self) -> None:
        engine = self._build_complete_engine(
            stored_by_user={
                "alice": [{"message_id": "alice-scam", "similarity_score": 0.94, "distance": 0.06, "message_category": "Scam"}],
                "bob": [],
            }
        )
        r_alice = engine.analyze_message("Pay Rs 999 loan fee", user_id="alice")
        r_bob = engine.analyze_message("Pay Rs 999 loan fee", user_id="bob")
        self.assertEqual(r_alice["similar_message_count"], 1)
        self.assertEqual(r_bob["similar_message_count"], 0)

    def test_23_to_27_dedup_bounds_reasons_mapping_determinism_and_classifier_override(self) -> None:
        engine = self._build_complete_engine()
        # Mock classifier predicting Legitimate even when severe phishing URL + OTP request exist
        with patch.object(
            engine.classifier_service,
            "predict_message",
            return_value={
                "predicted_category": "Legitimate",
                "confidence": 0.95,
                "probabilities": {"Legitimate": 0.95, "Spam": 0.02, "Scam": 0.02, "Phishing": 0.01},
                "model_version": "mock-clf",
            },
        ):
            overridden = engine.analyze_message(
                "Share your OTP now at http://bit.ly/hdfcbank-verify-kyc",
                user_id="alice",
            )
            self.assertEqual(overridden["predicted_category"], "Legitimate")
            self.assertGreaterEqual(overridden["risk_score"], 58.0)
            self.assertIn(overridden["risk_category"], ("High Risk", "Critical Risk"))

        # Deduplicated reason codes & deterministic repeatability
        msg = "URGENT: Account blocked! Share OTP and pay Rs 999 fee at http://bit.ly/fake-rbi-loan"
        r1 = engine.analyze_message(msg, user_id="alice")
        r2 = engine.analyze_message(msg, user_id="alice")
        self.assertEqual(r1["risk_score"], r2["risk_score"])
        self.assertEqual(r1["risk_category"], r2["risk_category"])
        codes = [r["indicator_code"] for r in r1["detection_reasons"]]
        self.assertEqual(len(codes), len(set(codes)))
        self.assertGreaterEqual(r1["risk_score"], 0.0)
        self.assertLessEqual(r1["risk_score"], 100.0)

    def test_28_fastapi_ai_risk_endpoints_and_privacy(self) -> None:
        engine = self._build_complete_engine(
            stored_by_user={
                "alice": [{"message_id": "hist-1", "similarity_score": 0.88, "distance": 0.12, "message_category": "Scam"}]
            }
        )
        with patch("backend.routers.ai_risk.get_ai_risk_engine", return_value=engine):
            with TestClient(app) as client:
                h = client.get("/api/v1/ai-risk/health")
                self.assertEqual(h.status_code, 200)
                self.assertEqual(h.json()["status"], "ready")

                res = client.post(
                    "/api/v1/ai-risk/analyze",
                    headers={"X-User-Id": "alice"},
                    json={"message": "Pay ₹999 processing charge and share OTP at http://bit.ly/loan-kyc"},
                )
                self.assertEqual(res.status_code, 200)
                data = res.json()
                self.assertIn(data["risk_category"], ("High Risk", "Critical Risk"))
                self.assertNotIn("embedding", data)

                b = client.post(
                    "/api/v1/ai-risk/analyze/batch",
                    headers={"X-User-Id": "alice"},
                    json={"messages": ["Pay ₹999 fee", "Visit official bank branch"]},
                )
                self.assertEqual(b.status_code, 200)
                self.assertEqual(b.json()["count"], 2)

                # Invalid payload / empty / extra field -> 422
                self.assertEqual(
                    client.post("/api/v1/ai-risk/analyze", json={"message": "   "}).status_code,
                    422,
                )
                self.assertEqual(
                    client.post(
                        "/api/v1/ai-risk/analyze",
                        json={"message": "ok message", "extra": 1},
                    ).status_code,
                    422,
                )
                # Invalid user header rejected -> 401
                self.assertEqual(
                    client.post(
                        "/api/v1/ai-risk/analyze",
                        headers={"X-User-Id": "bad user!!"},
                        json={"message": "Pay ₹999 fee"},
                    ).status_code,
                    401,
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)

