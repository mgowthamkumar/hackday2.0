"""Comprehensive tests for AI Explainability Service and FastAPI endpoints."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import unittest
from typing import Any, Dict, List, Optional
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.main import app
from backend.services.ai_explainability_service import (
    AiExplainabilityService,
    ExplainabilityInputError,
    clear_trusted_assessments,
    get_ai_explainability_service,
)
from backend.services.ai_risk_engine import (
    AiRiskEngine,
    get_ai_risk_engine,
    reset_ai_risk_engine,
)
from backend.services.classifier_service import get_classifier_service
from backend.services.embedding_service import BGEEmbeddingService
from backend.services.semantic_search_service import SemanticSearchService
from backend.services.vector_db import VectorDatabaseUnavailableError


class _FakeBGE(BGEEmbeddingService):
    def __init__(self) -> None:
        self._model_id = "BAAI/bge-small-en-v1.5"

    @property
    def is_loaded(self) -> bool:
        return True

    @property
    def model_id(self) -> str:
        return self._model_id

    def generate_embedding(self, text: Optional[str], *, is_query: bool = False) -> List[float]:
        vec = [0.0] * 384
        vec[0] = 1.0
        return vec


class _EmptySemantic(SemanticSearchService):
    def __init__(self) -> None:
        pass

    def search_similar_messages(self, *args: Any, **kwargs: Any) -> List[Dict[str, Any]]:
        return []


class _UnavailableBGE(BGEEmbeddingService):
    def __init__(self) -> None:
        pass

    @property
    def is_loaded(self) -> bool:
        return False

    def generate_embedding(self, text: Optional[str], *, is_query: bool = False) -> List[float]:
        raise RuntimeError("Simulated BGE offline")


class _UnavailableSemantic(SemanticSearchService):
    def __init__(self) -> None:
        pass

    def search_similar_messages(self, *args: Any, **kwargs: Any) -> List[Dict[str, Any]]:
        raise VectorDatabaseUnavailableError("Simulated pgvector outage")


def _make_hs256_jwt(sub: str, secret: str, exp_offset_sec: int = 300) -> str:
    def _b64(obj: Dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    header = _b64({"alg": "HS256", "typ": "JWT"})
    payload = _b64({"sub": sub, "exp": int(time.time()) + exp_offset_sec})
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{header}.{payload}.{sig_b64}"


class TestAiExplainability(unittest.TestCase):
    def setUp(self) -> None:
        clear_trusted_assessments()
        reset_ai_risk_engine()
        self.explain = get_ai_explainability_service()
        self.complete_engine = AiRiskEngine(
            embedding_service=_FakeBGE(),
            classifier_service=get_classifier_service(),
            semantic_search_service=_EmptySemantic(),
        )

    def tearDown(self) -> None:
        clear_trusted_assessments()
        reset_ai_risk_engine()

    def test_01_safe_legitimate_message_explanation(self) -> None:
        assessment = self.complete_engine.analyze_message(
            "Please visit your official bank branch for standard loan eligibility checks with no advance fee.",
            user_id="alice",
        )
        explained = self.explain.explain_assessment(assessment, language="en")
        self.assertIn(explained["risk_category"], {"Safe", "Low Risk"})
        self.assertEqual(explained["main_reasons"], [])
        self.assertGreaterEqual(len(explained["recommended_actions"]), 1)
        self.assertIn("does not guarantee", explained["summary"].lower())

    def test_02_spam_explanation(self) -> None:
        assessment = self.complete_engine.analyze_message(
            "Flash Festival Offer! Grab low-interest lifestyle loan EMI deals today with zero interest bonus rewards!",
            user_id="alice",
        )
        explained = self.explain.explain_assessment(assessment, language="en")
        self.assertGreaterEqual(len(explained["main_reasons"]), 1)
        sources = {r["source"] for r in explained["main_reasons"]}
        self.assertTrue({"Classifier", "Rule engine"} & sources)

    def test_03_scam_and_06_fake_loan_fee_explanation(self) -> None:
        assessment = self.complete_engine.analyze_message(
            "Pre-approved ₹3,00,000 instant loan! Pay ₹999 processing fee immediately to release loan transfer.",
            user_id="alice",
        )
        explained = self.explain.explain_assessment(assessment, language="en")
        self.assertIn(explained["risk_category"], {"High Risk", "Critical Risk"})
        categories = set(explained["category_groups"].keys())
        self.assertIn("Advance-payment fraud", categories)
        codes = {r["indicator_code"] for r in explained["main_reasons"]}
        self.assertIn("ADVANCE_PAYMENT_REQUEST", codes)

    def test_04_and_07_phishing_and_suspicious_url_explanation(self) -> None:
        assessment = self.complete_engine.analyze_message(
            "Urgent KYC expired! Verify your account at http://hdfc-kyc-update.tk/verify now.",
            user_id="alice",
        )
        explained = self.explain.explain_assessment(assessment, language="en")
        self.assertIn(explained["risk_category"], {"High Risk", "Critical Risk"})
        self.assertIn("Suspicious URLs", explained["category_groups"])
        url_reasons = [r for r in explained["main_reasons"] if r["source"] == "URL security engine"]
        self.assertGreaterEqual(len(url_reasons), 1)
        self.assertTrue(any(r["evidence_reference"] for r in url_reasons))

    def test_05_otp_theft_explanation(self) -> None:
        assessment = self.complete_engine.analyze_message(
            "Account alert: Bank will suspend your account unless you share your OTP immediately.",
            user_id="alice",
        )
        explained = self.explain.explain_assessment(assessment, language="en")
        self.assertIn("OTP and credential theft", explained["category_groups"])
        otp_items = explained["category_groups"]["OTP and credential theft"]
        self.assertTrue(any(i["indicator_code"] == "OTP_HARVESTING_REQUEST" for i in otp_items))
        self.assertEqual(otp_items[0]["source"], "Rule engine")

    def test_08_multiple_indicators_in_one_message(self) -> None:
        assessment = self.complete_engine.analyze_message(
            "Official RBI notice: Share OTP, pay ₹1,299 processing charge immediately at https://bit.ly/fake-loan.",
            user_id="alice",
        )
        explained = self.explain.explain_assessment(assessment, language="en")
        self.assertGreaterEqual(len(explained["main_reasons"]), 3)
        self.assertGreaterEqual(len(explained["category_groups"]), 3)

    def test_09_duplicate_reason_removal(self) -> None:
        synthetic_assessment = {
            "analysis_id": "AIR-DEDUP01",
            "risk_score": 82.0,
            "risk_category": "Critical Risk",
            "predicted_category": "Scam",
            "classifier_confidence": 0.91,
            "semantic_similarity": None,
            "similar_message_count": 0,
            "analysis_status": "complete",
            "available_components": ["sklearn_classifier", "rule_engine", "url_security"],
            "unavailable_components": [],
            "detection_reasons": [
                {
                    "indicator_code": "OTP_HARVESTING_REQUEST",
                    "category": "credential_theft",
                    "severity": "medium",
                    "explanation": "OTP requested",
                    "source_component": "rule_engine",
                    "evidence_reference": None,
                },
                {
                    "indicator_code": "OTP_HARVESTING_REQUEST",
                    "category": "credential_theft",
                    "severity": "critical",
                    "explanation": "OTP requested",
                    "source_component": "rule_engine",
                    "evidence_reference": "share OTP",
                },
            ],
        }
        explained = self.explain.explain_assessment(synthetic_assessment, language="en")
        otp_reasons = [r for r in explained["detected_indicators"] if r["indicator_code"] == "OTP_HARVESTING_REQUEST"]
        self.assertEqual(len(otp_reasons), 1)
        self.assertEqual(otp_reasons[0]["severity"], "critical")
        self.assertEqual(otp_reasons[0]["evidence_reference"], "share OTP")

    def test_10_missing_evidence_reference_preserved_as_none(self) -> None:
        assessment = {
            "analysis_id": "AIR-NOEVID",
            "risk_score": 60.0,
            "risk_category": "High Risk",
            "predicted_category": "Scam",
            "classifier_confidence": 0.85,
            "semantic_similarity": None,
            "similar_message_count": 0,
            "analysis_status": "complete",
            "available_components": ["sklearn_classifier"],
            "unavailable_components": [],
            "detection_reasons": [
                {
                    "indicator_code": "FAKE_LOAN_APPROVAL_FEE",
                    "category": "fake_approval",
                    "severity": "high",
                    "explanation": "Fake approval pattern.",
                    "source_component": "rule_engine",
                    "evidence_reference": None,
                }
            ],
        }
        explained = self.explain.explain_assessment(assessment, language="en")
        self.assertEqual(len(explained["main_reasons"]), 1)
        self.assertIsNone(explained["main_reasons"][0]["evidence_reference"])

    def test_11_and_12_partial_and_unavailable_component_explanation(self) -> None:
        partial_engine = AiRiskEngine(
            embedding_service=_UnavailableBGE(),
            classifier_service=get_classifier_service(),
            semantic_search_service=_UnavailableSemantic(),
        )
        partial_res = partial_engine.analyze_message(
            "Your monthly home loan statement is ready inside our bank app.",
            user_id="alice",
        )
        explained = self.explain.explain_assessment(partial_res, language="en")
        self.assertEqual(explained["analysis_status"], "partial")
        self.assertIn("bge_embeddings", explained["unavailable_components"])
        self.assertIn("pgvector_semantic_search", explained["unavailable_components"])
        self.assertIsNotNone(explained["limitation_statement"])
        self.assertIn("Partial analysis", explained["limitation_statement"])

        # Unavailable core status disclosure
        unavailable_assessment = {
            "analysis_id": "AIR-UNAVAIL",
            "risk_score": 10.0,
            "risk_category": "Low Risk",
            "predicted_category": None,
            "classifier_confidence": None,
            "semantic_similarity": None,
            "similar_message_count": 0,
            "analysis_status": "unavailable",
            "available_components": ["rule_engine"],
            "unavailable_components": ["bge_embeddings", "sklearn_classifier", "url_security", "pgvector_semantic_search"],
            "detection_reasons": [],
        }
        explained_unavail = self.explain.explain_assessment(unavailable_assessment, language="en")
        self.assertEqual(explained_unavail["analysis_status"], "unavailable")
        self.assertIsNotNone(explained_unavail["limitation_statement"])
        self.assertIn("cannot verify message safety", explained_unavail["limitation_statement"])

    def test_13_tamil_and_unicode_explanations(self) -> None:
        assessment = self.complete_engine.analyze_message(
            "வங்கி கணக்கு முடக்கப்படும். உடனே ஓடிபி மற்றும் பின் எண் அனுப்புங்கள்.",
            user_id="alice",
        )
        explained_ta = self.explain.explain_assessment(assessment, language="ta")
        self.assertEqual(explained_ta["language"], "ta")
        self.assertIn("ஆய்வு முடிவு", explained_ta["summary"])
        self.assertGreaterEqual(len(explained_ta["main_reasons"]), 1)
        self.assertTrue(any(ord(ch) >= 0x0B80 for ch in explained_ta["main_reasons"][0]["title"]))

        with self.assertRaises(ExplainabilityInputError):
            self.explain.explain_assessment(assessment, language="fr")  # type: ignore[arg-type]

    def test_14_no_fabricated_semantic_matches(self) -> None:
        forged_semantic_assessment = {
            "analysis_id": "AIR-NOSEM",
            "risk_score": 15.0,
            "risk_category": "Low Risk",
            "predicted_category": "Legitimate",
            "classifier_confidence": 0.72,
            "semantic_similarity": None,
            "similar_message_count": 0,
            "analysis_status": "complete",
            "available_components": ["bge_embeddings", "sklearn_classifier", "pgvector_semantic_search", "url_security", "rule_engine"],
            "unavailable_components": [],
            "detection_reasons": [
                {
                    "indicator_code": "SEMANTIC_SIMILARITY_MATCH",
                    "category": "semantic_search",
                    "severity": "high",
                    "explanation": "Fake match",
                    "source_component": "pgvector_semantic_search",
                    "evidence_reference": "SECRET-OTHER-USER-MSG",
                }
            ],
        }
        explained = self.explain.explain_assessment(forged_semantic_assessment, language="en")
        codes = {r["indicator_code"] for r in explained["detected_indicators"]}
        self.assertNotIn("SEMANTIC_SIMILARITY_MATCH", codes)
        self.assertIn("No matching historical scam vectors", explained["summary"])

    def test_27_api_endpoints_trusted_lookup_auth_and_privacy(self) -> None:
        client = TestClient(app)

        # Health endpoint
        health_resp = client.get("/api/v1/ai-explainability/health")
        self.assertEqual(health_resp.status_code, 200)
        self.assertEqual(health_resp.json()["supported_languages"], ["en", "ta"])

        # Reject forged client-supplied risk payload fields
        forged_resp = client.post(
            "/api/v1/ai-explainability/explain",
            json={"message": "test", "risk_score": 0, "risk_category": "Safe"},
        )
        self.assertEqual(forged_resp.status_code, 422)

        # Analyze via /api/v1/ai-risk/analyze for alice, then explain by analysis_id
        with patch("backend.routers.ai_risk.get_ai_risk_engine", return_value=self.complete_engine):
            risk_resp = client.post(
                "/api/v1/ai-risk/analyze",
                headers={"X-User-Id": "alice"},
                json={"message": "Urgent: Pay ₹999 processing fee immediately to release ₹2 lakh loan."},
            )
        self.assertEqual(risk_resp.status_code, 200)
        analysis_id = risk_resp.json()["analysis_id"]

        # Bob must NOT be able to access alice's analysis_id
        bob_resp = client.post(
            "/api/v1/ai-explainability/explain",
            headers={"X-User-Id": "bob"},
            json={"analysis_id": analysis_id, "language": "en"},
        )
        self.assertEqual(bob_resp.status_code, 404)

        # Alice CAN explain her own analysis_id in Tamil
        alice_resp = client.post(
            "/api/v1/ai-explainability/explain",
            headers={"X-User-Id": "alice"},
            json={"analysis_id": analysis_id, "language": "ta"},
        )
        self.assertEqual(alice_resp.status_code, 200)
        alice_body = alice_resp.json()
        self.assertEqual(alice_body["analysis_id"], analysis_id)
        self.assertEqual(alice_body["language"], "ta")
        serialized = json.dumps(alice_body)
        self.assertNotIn('"embedding"', serialized)
        self.assertNotIn("release ₹2 lakh loan", serialized)

        # Direct message explanation via server-side risk engine
        with patch("backend.routers.ai_explainability.get_ai_risk_engine", return_value=self.complete_engine):
            direct_resp = client.post(
                "/api/v1/ai-explainability/explain",
                headers={"X-User-Id": "alice"},
                json={"message": "Share your OTP now to prevent suspension.", "language": "en"},
            )
        self.assertEqual(direct_resp.status_code, 200)
        self.assertIn("OTP and credential theft", direct_resp.json()["category_groups"])

        # Production mode rejects unverified X-User-Id and requires valid JWT
        with patch.dict(os.environ, {"LOANSHIELD_ENV": "production", "SUPABASE_JWT_SECRET": "test-jwt-secret-key-01"}, clear=False):
            unauth_resp = client.post(
                "/api/v1/ai-explainability/explain",
                headers={"X-User-Id": "alice"},
                json={"analysis_id": analysis_id},
            )
            self.assertEqual(unauth_resp.status_code, 401)

            jwt_token = _make_hs256_jwt("alice", "test-jwt-secret-key-01")
            auth_resp = client.post(
                "/api/v1/ai-explainability/explain",
                headers={"Authorization": f"Bearer {jwt_token}"},
                json={"analysis_id": analysis_id, "language": "en"},
            )
            self.assertEqual(auth_resp.status_code, 200)


if __name__ == "__main__":
    unittest.main()
