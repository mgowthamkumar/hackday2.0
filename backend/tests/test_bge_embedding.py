"""Automated tests for LoanShield AI's BAAI/bge-small-en-v1.5 embedding system."""

from __future__ import annotations

import hashlib
import math
import os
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
from backend.services.embedding_service import (
    BGE_EMBEDDING_DIMENSION,
    BGE_MODEL_NAME,
    BGE_QUERY_INSTRUCTION,
    BGEEmbeddingConfig,
    BGEEmbeddingService,
    EmbeddingInputError,
    EmbeddingModelUnavailableError,
    calculate_similarity,
    generate_embedding,
    generate_embeddings,
    get_embedding_dimension,
    get_embedding_service,
    preprocess_sms_text,
    reset_embedding_service,
    validate_embedding,
)


class _DeterministicFakeSentenceTransformer:
    """Fast, offline fake SentenceTransformer yielding deterministic 384-d vectors."""

    init_count = 0

    def __init__(self, model_name_or_path: str, **kwargs: object) -> None:
        type(self).init_count += 1
        self.model_name_or_path = model_name_or_path
        self.kwargs = kwargs
        self.max_seq_length = 512
        self.encoded_calls: list[list[str]] = []
        self.eval_called = False

    def eval(self) -> None:
        self.eval_called = True

    def encode(
        self,
        sentences: list[str],
        batch_size: int = 32,
        normalize_embeddings: bool = True,
        convert_to_numpy: bool = True,
        show_progress_bar: bool = False,
    ) -> np.ndarray:
        self.encoded_calls.append(list(sentences))
        rows = []
        for s in sentences:
            digest = hashlib.sha256(s.encode("utf-8")).digest()
            seed = int.from_bytes(digest[:8], "little")
            rng = np.random.default_rng(seed)
            vec = rng.standard_normal(BGE_EMBEDDING_DIMENSION).astype(np.float32)
            if normalize_embeddings:
                vec = vec / np.linalg.norm(vec)
            rows.append(vec)
        return np.vstack(rows)


class TestBGEEmbeddingSystem(unittest.TestCase):
    def setUp(self) -> None:
        reset_embedding_service()
        _DeterministicFakeSentenceTransformer.init_count = 0

    def tearDown(self) -> None:
        reset_embedding_service()

    def _patch_fake_st(self):
        fake_module = SimpleNamespace(SentenceTransformer=_DeterministicFakeSentenceTransformer)
        return patch.dict(sys.modules, {"sentence_transformers": fake_module})

    def test_01_model_initialization_and_singleton_reuse(self) -> None:
        with self._patch_fake_st():
            cfg = BGEEmbeddingConfig(model_name_or_path=BGE_MODEL_NAME, device="cpu", local_files_only=True)
            svc1 = get_embedding_service(cfg)
            vec1 = svc1.generate_embedding("Pay ₹999 processing charge now")
            vec2 = svc1.generate_embedding("Another test SMS message")
            svc2 = get_embedding_service()

            self.assertIs(svc1, svc2)
            self.assertEqual(_DeterministicFakeSentenceTransformer.init_count, 1)
            self.assertTrue(svc1.is_loaded)
            self.assertEqual(svc1.resolved_device, "cpu")
            self.assertEqual(len(vec1), 384)
            self.assertEqual(len(vec2), 384)

    def test_02_single_message_embedding_and_query_instruction_rule(self) -> None:
        with self._patch_fake_st():
            svc = get_embedding_service(BGEEmbeddingConfig(device="cpu"))
            doc_vec = generate_embedding("Loan approved! Pay fee now.")
            query_vec = generate_embedding("loan scam fee", is_query=True)

            self.assertEqual(get_embedding_dimension(), 384)
            self.assertTrue(validate_embedding(doc_vec))
            self.assertTrue(validate_embedding(query_vec))

            calls = svc._model.encoded_calls
            self.assertFalse(calls[0][0].startswith(BGE_QUERY_INSTRUCTION))
            self.assertTrue(calls[1][0].startswith(BGE_QUERY_INSTRUCTION))

    def test_03_batch_embedding(self) -> None:
        msgs = [
            "Your ₹5,00,000 personal loan is ready. Pay ₹999 verification fee.",
            "Ungal loan approve aagiduchu. OTP share pannunga.",
            "உங்கள் கடன் விண்ணப்பம் அங்கீகரிக்கப்பட்டது.",
        ]
        with self._patch_fake_st():
            vecs = generate_embeddings(msgs, batch_size=2)
            self.assertEqual(len(vecs), 3)
            for v in vecs:
                self.assertEqual(len(v), 384)
                self.assertTrue(validate_embedding(v))

        with self.assertRaises(EmbeddingInputError):
            generate_embeddings([])

    def test_04_empty_and_whitespace_input_rejected(self) -> None:
        for bad in ("", "   ", "\n\t\r  "):
            with self.assertRaises(EmbeddingInputError):
                preprocess_sms_text(bad)
            with self.assertRaises(EmbeddingInputError):
                generate_embedding(bad)

    def test_05_null_and_invalid_type_rejected(self) -> None:
        for bad in (None, 12345, ["list"]):
            with self.assertRaises(EmbeddingInputError):
                preprocess_sms_text(bad)  # type: ignore[arg-type]
            with self.assertRaises(EmbeddingInputError):
                generate_embedding(bad)  # type: ignore[arg-type]

    def test_06_unicode_tamil_and_mixed_text_preserved(self) -> None:
        tamil_sms = "வணக்கம்!   உங்கள் ₹2,00,000 கடன் தயார். OTP 482910 பகிரவும்."
        cleaned = preprocess_sms_text(tamil_sms)
        self.assertEqual(cleaned, "வணக்கம்! உங்கள் ₹2,00,000 கடன் தயார். OTP 482910 பகிரவும்.")
        with self._patch_fake_st():
            vec = generate_embedding(tamil_sms)
            self.assertTrue(validate_embedding(vec))

    def test_07_financial_sms_indicators_preserved(self) -> None:
        sms = "AD-HDFCBK: Instant Rs. 3,00,000 loan! Pay ₹999 GST & share OTP immediately."
        cleaned = preprocess_sms_text(sms)
        for token in ("AD-HDFCBK:", "Rs.", "3,00,000", "₹999", "GST", "OTP"):
            self.assertIn(token, cleaned)
        with self._patch_fake_st():
            vec = generate_embedding(sms)
            self.assertEqual(len(vec), 384)

    def test_08_url_and_long_message_handling(self) -> None:
        url_sms = "Verify KYC now at https://fake-bank-rbi.tk/login?ref=9981&otp=1 before account block."
        cleaned_url = preprocess_sms_text(url_sms)
        self.assertIn("https://fake-bank-rbi.tk/login?ref=9981&otp=1", cleaned_url)

        long_sms = ("Pay ₹999 immediately at http://bit.ly/scamloan " * 400).strip()
        cleaned_long = preprocess_sms_text(long_sms, max_chars=2000)
        self.assertLessEqual(len(cleaned_long), 2000)
        self.assertGreater(len(cleaned_long), 1500)

        with self._patch_fake_st():
            vec = generate_embedding(url_sms)
            self.assertTrue(validate_embedding(vec))

    def test_09_embedding_dimension_validation(self) -> None:
        valid = np.ones(384, dtype=np.float64) / math.sqrt(384)
        self.assertTrue(validate_embedding(valid))
        self.assertFalse(validate_embedding(np.ones(383) / math.sqrt(383)))
        self.assertFalse(validate_embedding(np.ones(385) / math.sqrt(385)))
        self.assertFalse(validate_embedding(np.zeros((2, 384))))

    def test_10_normalized_vector_validation(self) -> None:
        unit = [1.0] + [0.0] * 383
        unnormalized = [2.0] + [0.0] * 383
        zero_vec = [0.0] * 384
        self.assertTrue(validate_embedding(unit, require_normalized=True))
        self.assertFalse(validate_embedding(unnormalized, require_normalized=True))
        self.assertTrue(validate_embedding(unnormalized, require_normalized=False))
        self.assertFalse(validate_embedding(zero_vec, require_normalized=False))

    def test_11_cosine_similarity_calculation(self) -> None:
        e1 = [1.0, 0.0] + [0.0] * 382
        e2 = [1.0, 0.0] + [0.0] * 382
        e_orth = [0.0, 1.0] + [0.0] * 382
        e_opp = [-1.0, 0.0] + [0.0] * 382

        self.assertAlmostEqual(calculate_similarity(e1, e2), 1.0, places=6)
        self.assertAlmostEqual(calculate_similarity(e1, e_orth), 0.0, places=6)
        self.assertAlmostEqual(calculate_similarity(e1, e_opp), -1.0, places=6)

    def test_12_invalid_embedding_handling(self) -> None:
        bad_nan = [float("nan")] + [0.0] * 383
        bad_inf = [float("inf")] + [0.0] * 383
        bad_bool = [True] + [False] * 383
        for bad in (None, "vector", 42, bad_nan, bad_inf, bad_bool, [0.0] * 384):
            self.assertFalse(validate_embedding(bad))
            with self.assertRaises(EmbeddingInputError):
                calculate_similarity(bad, [1.0] + [0.0] * 383)  # type: ignore[arg-type]

    def test_13_model_loading_failure_graceful(self) -> None:
        class _BrokenST:
            def __init__(self, *args: object, **kwargs: object) -> None:
                raise OSError("/secret/internal/model/path missing")

        broken_module = SimpleNamespace(SentenceTransformer=_BrokenST)
        with patch.dict(sys.modules, {"sentence_transformers": broken_module}):
            svc = BGEEmbeddingService(BGEEmbeddingConfig(model_name_or_path="/secret/internal/model/path"))
            with self.assertRaises(EmbeddingModelUnavailableError) as ctx:
                svc.generate_embedding("Test failure handling")
            self.assertNotIn("/secret/internal/model/path", str(ctx.exception))

    def test_14_fastapi_embedding_endpoints_and_error_handling(self) -> None:
        with TestClient(app) as client:
            with self._patch_fake_st():
                health_res = client.get("/api/v1/embeddings/health")
                self.assertEqual(health_res.status_code, 200)
                hdata = health_res.json()
                self.assertEqual(hdata["model_id"], BGE_MODEL_NAME)
                self.assertEqual(hdata["embedding_dimension"], 384)
                self.assertIn(hdata["status"], ("unloaded", "ready"))

                single_res = client.post(
                    "/api/v1/embeddings",
                    json={"text": "Your ₹2 lakh loan is approved. Pay ₹999 now."},
                )
                self.assertEqual(single_res.status_code, 200)
                sdata = single_res.json()
                self.assertEqual(sdata["dimension"], 384)
                self.assertTrue(sdata["normalized"])
                self.assertTrue(validate_embedding(sdata["embedding"]))

                batch_res = client.post(
                    "/api/v1/embeddings/batch",
                    json={"texts": ["First SMS ₹500 fee", "Second SMS OTP request"], "is_query": True},
                )
                self.assertEqual(batch_res.status_code, 200)
                bdata = batch_res.json()
                self.assertEqual(bdata["count"], 2)
                self.assertEqual(bdata["dimension"], 384)
                self.assertTrue(bdata["is_query"])
                self.assertTrue(all(validate_embedding(v) for v in bdata["embeddings"]))

                # Malformed / empty / extra fields return 422
                self.assertEqual(client.post("/api/v1/embeddings", json={"text": "   "}).status_code, 422)
                self.assertEqual(
                    client.post("/api/v1/embeddings", json={"text": "ok", "extra": 1}).status_code,
                    422,
                )
                self.assertEqual(
                    client.post("/api/v1/embeddings/batch", json={"texts": []}).status_code,
                    422,
                )

            # Unavailable model returns sanitized 503 without internal path leaks
            reset_embedding_service()

            class _BrokenST:
                def __init__(self, *args: object, **kwargs: object) -> None:
                    raise RuntimeError("C:/private/hf_cache/secret_path failed")

            with patch.dict(sys.modules, {"sentence_transformers": SimpleNamespace(SentenceTransformer=_BrokenST)}):
                err_res = client.post("/api/v1/embeddings", json={"text": "Test unavailable model"})
                self.assertEqual(err_res.status_code, 503)
                self.assertNotIn("secret_path", err_res.text)

    @unittest.skipUnless(
        os.getenv("RUN_REAL_BGE_TEST") == "1",
        "Set RUN_REAL_BGE_TEST=1 to run integration test against real BAAI/bge-small-en-v1.5 weights.",
    )
    def test_15_real_bge_model_optional_integration(self) -> None:
        reset_embedding_service()
        vec_a = generate_embedding("Congratulations! Pay ₹999 processing charge before loan release.")
        vec_b = generate_embedding("Pay Rs 999 upfront fee to unlock your pre-approved loan.")
        vec_c = generate_embedding("Your electricity bill for March is paid successfully.")

        self.assertEqual(len(vec_a), 384)
        self.assertTrue(validate_embedding(vec_a))
        sim_scam = calculate_similarity(vec_a, vec_b)
        sim_unrelated = calculate_similarity(vec_a, vec_c)
        self.assertGreater(sim_scam, sim_unrelated)


if __name__ == "__main__":
    unittest.main(verbosity=2)
