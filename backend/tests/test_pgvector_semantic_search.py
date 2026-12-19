"""Automated tests for pgvector semantic search & storage (mocked + optional live DB)."""

from __future__ import annotations

import hashlib
import math
import os
import re
import sys
import unittest
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

import numpy as np
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.main import app
from backend.migrations.runner import UP_SQL_PATH, DOWN_SQL_PATH, inspect_vector_schema, run_migration
from backend.services.embedding_service import (
    BGE_EMBEDDING_DIMENSION,
    BGE_MODEL_NAME,
    BGE_QUERY_INSTRUCTION,
    BGEEmbeddingConfig,
    get_embedding_service,
    reset_embedding_service,
    validate_embedding,
)
from backend.services.semantic_search_service import (
    SemanticRecordNotFoundError,
    SemanticSearchInputError,
    SemanticSearchService,
    calculate_similarity,
    format_pgvector_literal,
    get_semantic_search_service,
    parse_pgvector_literal,
    prepare_semantic_context_for_risk_engine,
    reset_semantic_search_service,
)
from backend.services.vector_db import (
    VectorDBConfig,
    VectorDatabaseManager,
    VectorDatabaseUnavailableError,
    get_vector_db_manager,
    reset_vector_db_manager,
)


class _DeterministicFakeST:
    """Offline fake SentenceTransformer yielding deterministic 384-d unit vectors."""

    def __init__(self, model_name_or_path: str, **kwargs: object) -> None:
        self.model_name_or_path = model_name_or_path
        self.encoded_calls: List[str] = []

    def eval(self) -> None:
        pass

    def encode(
        self,
        sentences: List[str],
        batch_size: int = 32,
        normalize_embeddings: bool = True,
        convert_to_numpy: bool = True,
        show_progress_bar: bool = False,
    ) -> np.ndarray:
        self.encoded_calls.extend(sentences)
        rows = []
        for s in sentences:
            # Semantic grouping hint for controlled similarity tests while keeping SHA determinism
            base_s = s.replace(BGE_QUERY_INSTRUCTION, "")
            low = base_s.lower()
            base_vec = np.zeros(BGE_EMBEDDING_DIMENSION, dtype=np.float64)
            if any(k in low for k in ("fee", "processing", "charge", "scam", "otp")):
                base_vec[0] = 3.0
                base_vec[1] = 1.5
            elif any(k in low for k in ("bit.ly", "phishing", "kyc link", "verify link")):
                base_vec[2] = 3.0
                base_vec[3] = 1.5
            elif any(k in low for k in ("branch", "official", "statement", "never asks")):
                base_vec[4] = 3.0
                base_vec[5] = 1.5

            digest = hashlib.sha256(base_s.encode("utf-8")).digest()
            seed = int.from_bytes(digest[:8], "little")
            rng = np.random.default_rng(seed)
            noise = rng.standard_normal(BGE_EMBEDDING_DIMENSION) * 0.03
            vec = base_vec + noise
            vec = vec / np.linalg.norm(vec)
            rows.append(vec.astype(np.float32))
        return np.vstack(rows)


class _InMemoryPgVectorCursor:
    """In-memory PostgreSQL + pgvector cursor emulator for deterministic mocked DB tests."""

    def __init__(self, state: Dict[str, Any], active_user_ref: List[Optional[str]]) -> None:
        self.state = state
        self.active_user_ref = active_user_ref
        self._rows: List[Tuple[Any, ...]] = []

    def execute(self, sql: str, params: Tuple[Any, ...] = ()) -> None:
        normalized = " ".join(sql.strip().split())
        self._rows = []

        if "set_config('statement_timeout'" in normalized:
            return
        if "set_config('app.current_user_id'" in normalized:
            self.active_user_ref[0] = params[0]
            return

        if "FROM pg_extension WHERE extname = 'vector'" in normalized:
            self._rows = [("vector", "0.7.0")] if self.state["extension"] else []
            return
        if "FROM information_schema.tables" in normalized:
            self._rows = [(self.state["table_exists"],)]
            return
        if "FROM pg_indexes" in normalized:
            self._rows = list(self.state["indexes"])
            return

        if "INSERT INTO sms_message_refs" in normalized:
            msg_id, user_id, src = params
            key = (user_id, msg_id)
            if key not in self.state["refs"]:
                self.state["next_ref_id"] += 1
                self.state["refs"][key] = {
                    "id": self.state["next_ref_id"],
                    "message_id": msg_id,
                    "user_id": user_id,
                    "source_type": src,
                    "created_at": datetime.now(timezone.utc),
                }
            else:
                self.state["refs"][key]["source_type"] = src
            self._rows = [(self.state["refs"][key]["id"],)]
            return

        if "INSERT INTO sms_embeddings" in normalized:
            msg_id, user_id, ref_id, vec_lit, cat, src, m_name, m_ver = params
            vec = parse_pgvector_literal(vec_lit)
            assert vec is not None and len(vec) == 384
            key = (user_id, msg_id)
            now = datetime.now(timezone.utc)
            created = self.state["embeddings"][key]["created_at"] if key in self.state["embeddings"] else now
            self.state["embeddings"][key] = {
                "message_id": msg_id,
                "user_id": user_id,
                "message_ref_id": ref_id,
                "embedding": vec,
                "message_category": cat,
                "source_type": src,
                "model_name": m_name,
                "model_version": m_ver,
                "created_at": created,
                "updated_at": now,
            }
            rec = self.state["embeddings"][key]
            self._rows = [
                (
                    rec["message_id"],
                    rec["message_category"],
                    rec["source_type"],
                    rec["model_name"],
                    rec["model_version"],
                    rec["created_at"],
                    rec["updated_at"],
                )
            ]
            return

        if "FROM sms_embeddings" in normalized and "WHERE user_id = %s AND message_id = %s" in normalized:
            user_id, msg_id = params
            # Enforce simulated RLS active_user check as well
            if self.active_user_ref[0] and self.active_user_ref[0] != user_id:
                self._rows = []
                return
            rec = self.state["embeddings"].get((user_id, msg_id))
            if rec is None:
                self._rows = []
            elif "embedding::text" in normalized:
                self._rows = [
                    (
                        rec["message_id"],
                        rec["message_category"],
                        rec["source_type"],
                        rec["model_name"],
                        rec["model_version"],
                        rec["created_at"],
                        rec["updated_at"],
                        format_pgvector_literal(rec["embedding"]),
                    )
                ]
            else:
                self._rows = [
                    (
                        rec["message_id"],
                        rec["message_category"],
                        rec["source_type"],
                        rec["model_name"],
                        rec["model_version"],
                        rec["created_at"],
                        rec["updated_at"],
                    )
                ]
            return

        if "DELETE FROM sms_message_refs" in normalized:
            user_id, msg_id = params
            key = (user_id, msg_id)
            if key in self.state["refs"]:
                del self.state["refs"][key]
                self.state["embeddings"].pop(key, None)
                self._rows = [(msg_id,)]
            return

        if "AS similarity_score" in normalized and "FROM sms_embeddings" in normalized:
            q_lit_1, q_lit_2, user_id, q_lit_3, min_sim = params[:5]
            idx = 5
            cat_filter = None
            if "message_category = %s" in normalized:
                cat_filter = params[idx]
                idx += 1
            excl_id = None
            if "message_id <> %s" in normalized:
                excl_id = params[idx]
                idx += 1
            limit = int(params[idx])

            q_vec = parse_pgvector_literal(q_lit_1)
            assert q_vec is not None
            scored = []
            for (rec_user, _), rec in self.state["embeddings"].items():
                if rec_user != user_id:
                    continue
                if self.active_user_ref[0] and self.active_user_ref[0] != rec_user:
                    continue
                if cat_filter is not None and rec["message_category"] != cat_filter:
                    continue
                if excl_id is not None and rec["message_id"] == excl_id:
                    continue
                sim = calculate_similarity(q_vec, rec["embedding"])
                dist = 1.0 - sim
                if sim >= float(min_sim):
                    scored.append(
                        (
                            dist,
                            (
                                rec["message_id"],
                                sim,
                                dist,
                                rec["message_category"],
                                rec["source_type"],
                                rec["model_version"],
                                rec["created_at"],
                            ),
                        )
                    )
            scored.sort(key=lambda item: item[0])
            self._rows = [item[1] for item in scored[:limit]]
            return

    def fetchone(self) -> Optional[Tuple[Any, ...]]:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> List[Tuple[Any, ...]]:
        return list(self._rows)


class _InMemoryVectorDB(VectorDatabaseManager):
    """Drop-in mocked VectorDatabaseManager implementing pgvector SQL & transaction semantics."""

    def __init__(self) -> None:
        super().__init__(VectorDBConfig(dsn="postgresql://mock:mock@localhost:5432/mockdb"))
        self.state: Dict[str, Any] = {
            "extension": True,
            "table_exists": True,
            "indexes": [
                (
                    "idx_sms_embeddings_hnsw_cosine",
                    "CREATE INDEX idx_sms_embeddings_hnsw_cosine ON public.sms_embeddings USING hnsw (embedding vector_cosine_ops)",
                )
            ],
            "refs": {},
            "embeddings": {},
            "next_ref_id": 0,
        }
        self.fail_unavailable = False

    @contextmanager
    def transaction(self, *, user_id: Optional[str] = None):
        if self.fail_unavailable:
            raise VectorDatabaseUnavailableError("Simulated DB connection failure.")
        active_user_ref: List[Optional[str]] = [user_id]
        yield _InMemoryPgVectorCursor(self.state, active_user_ref)


class TestPgvectorSemanticSearchUnit(unittest.TestCase):
    """18 mocked unit + FastAPI API integration tests for pgvector semantic search."""

    def setUp(self) -> None:
        reset_embedding_service()
        reset_vector_db_manager()
        reset_semantic_search_service()
        self.db = _InMemoryVectorDB()
        self.fake_st_patch = patch.dict(
            sys.modules,
            {"sentence_transformers": SimpleNamespace(SentenceTransformer=_DeterministicFakeST)},
        )
        self.fake_st_patch.start()
        get_embedding_service(BGEEmbeddingConfig(device="cpu"))
        self.svc = get_semantic_search_service(db=self.db)

    def tearDown(self) -> None:
        self.fake_st_patch.stop()
        reset_semantic_search_service()
        reset_vector_db_manager()
        reset_embedding_service()

    def test_01_database_config_and_pool_sanitization(self) -> None:
        cfg = VectorDBConfig(dsn="postgresql://user:secret_pass@db.example.com:5432/app")
        mgr = VectorDatabaseManager(cfg)
        self.assertTrue(mgr.is_configured)
        unconfigured = VectorDatabaseManager(VectorDBConfig(dsn=None))
        self.assertFalse(unconfigured.is_configured)
        with self.assertRaises(VectorDatabaseUnavailableError) as ctx:
            with unconfigured.transaction():
                pass
        self.assertNotIn("secret_pass", str(ctx.exception))

    def test_02_pgvector_extension_and_index_inspection(self) -> None:
        schema = inspect_vector_schema(self.db)
        self.assertTrue(schema["pgvector_enabled"])
        self.assertTrue(schema["table_exists"])
        self.assertEqual(schema["index_type"], "hnsw")

    def test_03_vector_dimension_validation(self) -> None:
        with self.assertRaises(SemanticSearchInputError):
            format_pgvector_literal([0.1] * 383)
        with self.assertRaises(SemanticSearchInputError):
            format_pgvector_literal([0.1] * 385)
        unit = [1.0] + [0.0] * 383
        lit = format_pgvector_literal(unit)
        self.assertEqual(len(parse_pgvector_literal(lit) or []), 384)

    def test_04_single_embedding_insertion_and_privacy(self) -> None:
        res = self.svc.store_embedding(
            "msg-001",
            user_id="user_a",
            text="SECRET_RAW_SMS Pay ₹999 upfront fee before loan release.",
            message_category="Scam",
        )
        self.assertEqual(res["status"], "indexed")
        self.assertEqual(res["model_name"], BGE_MODEL_NAME)
        # Privacy check: raw SMS text must not be persisted in PostgreSQL table state
        serialized_state = repr(self.db.state)
        self.assertNotIn("SECRET_RAW_SMS", serialized_state)

        # Duplicate insert without force_regenerate avoids regenerating embeddings unnecessarily
        second = self.svc.store_embedding(
            "msg-001",
            user_id="user_a",
            text="Pay ₹999 upfront fee before loan release.",
            message_category="Scam",
            force_regenerate=False,
        )
        self.assertEqual(second["status"], "existing")

    def test_05_batch_insertion(self) -> None:
        items = [
            {"message_id": "b1", "text": "Pay ₹999 processing fee today", "message_category": "Scam"},
            {"message_id": "b2", "text": "Tap http://bit.ly/fake-kyc link", "message_category": "Phishing"},
            {"message_id": "b3", "text": "Visit official bank branch", "message_category": "Legitimate"},
        ]
        saved = self.svc.store_embeddings_batch(items, user_id="user_a")
        self.assertEqual(len(saved), 3)
        self.assertEqual(len(self.db.state["embeddings"]), 3)

    def test_06_and_07_duplicate_upsert_and_update_embedding(self) -> None:
        self.svc.store_embedding(
            "msg-dup",
            user_id="user_a",
            text="Pay Rs 500 processing fee",
            message_category="Spam",
        )
        updated = self.svc.update_embedding(
            "msg-dup",
            user_id="user_a",
            text="Pay Rs 999 advance fee and share OTP immediately",
            message_category="Scam",
        )
        self.assertEqual(updated["status"], "indexed")
        self.assertEqual(updated["message_category"], "Scam")
        self.assertEqual(len(self.db.state["embeddings"]), 1)

        with self.assertRaises(SemanticRecordNotFoundError):
            self.svc.update_embedding("missing-id", user_id="user_a", text="Updated text")

    def test_08_delete_embedding_cascades_cleanly(self) -> None:
        self.svc.store_embedding("del-1", user_id="user_a", text="Delete test SMS ₹500 fee")
        self.assertTrue(self.svc.delete_embedding("del-1", user_id="user_a"))
        self.assertIsNone(self.svc.get_embedding_by_message_id("del-1", user_id="user_a"))
        self.assertFalse(self.svc.delete_embedding("del-1", user_id="user_a"))

    def test_09_and_10_cosine_similarity_and_semantic_retrieval(self) -> None:
        self.svc.store_embeddings_batch(
            [
                {"message_id": "scam-1", "text": "Pay Rs 999 processing charge before loan release", "message_category": "Scam"},
                {"message_id": "phish-1", "text": "Open http://bit.ly/kyc-verify-link", "message_category": "Phishing"},
                {"message_id": "legit-1", "text": "Visit official bank branch for monthly statement", "message_category": "Legitimate"},
            ],
            user_id="user_a",
        )

        # Query text uses BGE query instruction internally
        matches = self.svc.search_similar_messages(
            user_id="user_a",
            query_text="loan asking advance processing fee scam",
            limit=3,
            min_similarity=-1.0,
        )
        self.assertEqual(len(matches), 3)
        self.assertEqual(matches[0]["message_id"], "scam-1")
        self.assertAlmostEqual(matches[0]["similarity_score"], 1.0 - matches[0]["distance"], places=5)
        self.assertNotIn("embedding", matches[0])

        # Verify query instruction was applied for search query text
        st_model = get_embedding_service()._model
        self.assertTrue(any(call.startswith(BGE_QUERY_INSTRUCTION) for call in st_model.encoded_calls))

        # Find similar by ID excludes source message by default
        by_id = self.svc.find_similar_message_by_id("scam-1", user_id="user_a", limit=2)
        self.assertTrue(all(m["message_id"] != "scam-1" for m in by_id))

    def test_11_category_filtering_and_13_similarity_threshold(self) -> None:
        self.svc.store_embeddings_batch(
            [
                {"message_id": "m1", "text": "Pay Rs 999 fee for loan", "message_category": "Scam"},
                {"message_id": "m2", "text": "Visit official bank branch", "message_category": "Legitimate"},
            ],
            user_id="user_a",
        )
        cat_only = self.svc.search_similar_messages(
            user_id="user_a",
            query_text="Pay Rs 999 fee",
            category_filter="Legitimate",
        )
        self.assertEqual([m["message_id"] for m in cat_only], ["m2"])

        high_thresh = self.svc.search_similar_messages(
            user_id="user_a",
            query_text="Pay Rs 999 fee",
            min_similarity=0.80,
        )
        self.assertEqual([m["message_id"] for m in high_thresh], ["m1"])

    def test_12_strict_user_isolation(self) -> None:
        self.svc.store_embedding("private-msg", user_id="alice", text="Alice OTP scam ₹500 fee")
        self.svc.store_embedding("bob-msg", user_id="bob", text="Bob official bank branch")

        alice_matches = self.svc.search_similar_messages(user_id="alice", query_text="Alice OTP scam")
        self.assertEqual([m["message_id"] for m in alice_matches], ["private-msg"])

        self.assertIsNone(self.svc.get_embedding_by_message_id("private-msg", user_id="bob"))
        self.assertFalse(self.svc.delete_embedding("private-msg", user_id="bob"))
        with self.assertRaises(SemanticRecordNotFoundError):
            self.svc.find_similar_message_by_id("private-msg", user_id="bob")

    def test_14_invalid_vector_rejection(self) -> None:
        bad_nan = [float("nan")] + [0.0] * 383
        bad_unnormalized = [3.0] + [0.0] * 383
        for bad in (bad_nan, bad_unnormalized, [0.0] * 384, [1.0] * 10):
            self.assertFalse(validate_embedding(bad))
            with self.assertRaises(SemanticSearchInputError):
                self.svc.store_embedding("bad-1", user_id="user_a", embedding=bad)
            with self.assertRaises(SemanticSearchInputError):
                self.svc.search_similar_messages(user_id="user_a", query_embedding=bad)

    def test_15_database_unavailable_handling(self) -> None:
        self.db.fail_unavailable = True
        with self.assertRaises(VectorDatabaseUnavailableError):
            self.svc.store_embedding("x", user_id="user_a", text="Test SMS ₹500 fee")

    def test_16_fastapi_endpoints_validation_and_isolation(self) -> None:
        with patch("backend.routers.semantic_search.get_vector_db_manager", return_value=self.db), patch(
            "backend.routers.semantic_search.get_semantic_search_service", return_value=self.svc
        ):
            with TestClient(app) as client:
                h_res = client.get("/api/v1/semantic-search/health")
                self.assertEqual(h_res.status_code, 200)
                self.assertTrue(h_res.json()["pgvector_enabled"])
                self.assertEqual(h_res.json()["vector_dimension"], 384)
                self.assertEqual(h_res.json()["index_type"], "hnsw")

                # Missing user auth -> 401
                no_auth = client.post(
                    "/api/v1/semantic-search/index",
                    json={"message_id": "m1", "text": "Pay Rs 999"},
                )
                self.assertEqual(no_auth.status_code, 401)

                # Index single + batch for user_a
                idx_res = client.post(
                    "/api/v1/semantic-search/index",
                    headers={"X-User-Id": "user_a"},
                    json={"message_id": "api-1", "text": "Pay Rs 999 fee for loan", "message_category": "Scam"},
                )
                self.assertEqual(idx_res.status_code, 200)
                self.assertEqual(idx_res.json()["status"], "indexed")

                b_res = client.post(
                    "/api/v1/semantic-search/index/batch",
                    headers={"X-User-Id": "user_a"},
                    json={
                        "items": [
                            {"message_id": "api-2", "text": "Visit official bank branch", "message_category": "Legitimate"}
                        ]
                    },
                )
                self.assertEqual(b_res.status_code, 200)
                self.assertEqual(b_res.json()["count"], 1)

                # Search returns user_a matches only
                s_res = client.post(
                    "/api/v1/semantic-search/search",
                    headers={"X-User-Id": "user_a"},
                    json={"query_text": "advance processing fee loan", "limit": 5},
                )
                self.assertEqual(s_res.status_code, 200)
                self.assertEqual(s_res.json()["matches"][0]["message_id"], "api-1")

                # Another user cannot see or delete user_a's record
                bob_search = client.post(
                    "/api/v1/semantic-search/search",
                    headers={"X-User-Id": "user_b"},
                    json={"query_text": "advance processing fee loan"},
                )
                self.assertEqual(bob_search.status_code, 200)
                self.assertEqual(bob_search.json()["count"], 0)

                bob_del = client.delete("/api/v1/semantic-search/api-1", headers={"X-User-Id": "user_b"})
                self.assertEqual(bob_del.status_code, 404)

                # Invalid extra fields / limits -> 422
                self.assertEqual(
                    client.post(
                        "/api/v1/semantic-search/search",
                        headers={"X-User-Id": "user_a"},
                        json={"query_text": "ok", "limit": 999},
                    ).status_code,
                    422,
                )

                # Delete by owner succeeds
                alice_del = client.delete("/api/v1/semantic-search/api-1", headers={"X-User-Id": "user_a"})
                self.assertEqual(alice_del.status_code, 200)
                self.assertTrue(alice_del.json()["deleted"])

                # Simulated DB down -> sanitized 503
                self.db.fail_unavailable = True
                down_res = client.post(
                    "/api/v1/semantic-search/search",
                    headers={"X-User-Id": "user_a"},
                    json={"query_text": "test"},
                )
                self.assertEqual(down_res.status_code, 503)
                self.assertNotIn("postgresql://", down_res.text)

    def test_17_risk_engine_compatibility_handoff(self) -> None:
        self.svc.store_embedding(
            "hist-1",
            user_id="user_a",
            text="Pay Rs 999 fee before receiving your loan",
            message_category="Scam",
        )
        ctx = prepare_semantic_context_for_risk_engine(
            "Pay Rs 999 processing charge now",
            user_id="user_a",
            top_k=3,
            min_similarity=0.5,
        )
        self.assertEqual(ctx["embedding_dim"], 384)
        self.assertEqual(ctx["matched_categories"], ["Scam"])
        self.assertGreater(ctx["max_similarity"], 0.8)

    def test_18_migration_sql_contains_pgvector_hnsw_fallback_and_rls(self) -> None:
        up_sql = UP_SQL_PATH.read_text(encoding="utf-8")
        down_sql = DOWN_SQL_PATH.read_text(encoding="utf-8")
        self.assertIn("CREATE EXTENSION IF NOT EXISTS vector", up_sql)
        self.assertIn("vector(384)", up_sql)
        self.assertIn("USING hnsw (embedding vector_cosine_ops)", up_sql)
        self.assertIn("USING ivfflat (embedding vector_cosine_ops)", up_sql)
        self.assertIn("ENABLE ROW LEVEL SECURITY", up_sql)
        self.assertIn("ON DELETE CASCADE", up_sql)
        self.assertIn("DROP TABLE IF EXISTS sms_embeddings CASCADE", down_sql)


@unittest.skipUnless(
    bool(os.getenv("LOANSHIELD_PG_DSN") or os.getenv("SUPABASE_DB_URL") or os.getenv("DATABASE_URL")),
    "No PostgreSQL + pgvector DSN configured in env; skipping live database integration test.",
)
class TestPgvectorLiveIntegration(unittest.TestCase):
    """Real PostgreSQL + pgvector integration suite executed only when a live DSN is configured."""

    def test_live_pgvector_migration_insert_search_delete_and_timing(self) -> None:
        reset_vector_db_manager()
        reset_semantic_search_service()
        reset_embedding_service()

        db = get_vector_db_manager()
        schema = run_migration(db)
        self.assertTrue(schema["pgvector_enabled"])
        self.assertTrue(schema["table_exists"])

        with patch.dict(
            sys.modules,
            {"sentence_transformers": SimpleNamespace(SentenceTransformer=_DeterministicFakeST)},
        ):
            svc = get_semantic_search_service(db=db)
            svc.store_embedding("live-1", user_id="it_user", text="Pay Rs 999 advance loan fee", message_category="Scam")
            matches = svc.search_similar_messages(user_id="it_user", query_text="advance fee loan scam")
            self.assertGreaterEqual(len(matches), 1)
            self.assertEqual(matches[0]["message_id"], "live-1")
            self.assertTrue(svc.delete_embedding("live-1", user_id="it_user"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
