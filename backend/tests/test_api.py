"""Automated tests for the privacy-preserving FastAPI supporting backend."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.main import app


class TestSupportingBackend(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client = TestClient(app)

    def test_health(self) -> None:
        res = self.client.get("/health")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["onnx_artifact_present"])
        self.assertTrue(data["tokenizer_present"])
        self.assertFalse(data["accepts_user_messages"])

    def test_model_manifest(self) -> None:
        res = self.client.get("/api/v1/models/manifest")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["model_metadata"]["model_version"], "v2.1.0-onnx")
        self.assertFalse(data["privacy_policy"]["cloud_message_analysis"])
        self.assertTrue(len(data["fraud_categories"]) >= 8)

    def test_evaluation_summary_and_datasets(self) -> None:
        sum_res = self.client.get("/api/v1/evaluation/summary")
        self.assertEqual(sum_res.status_code, 200)
        self.assertIn("per_language", sum_res.json())

        ds_res = self.client.get("/api/v1/evaluation/datasets")
        self.assertEqual(ds_res.status_code, 200)
        ids = [d["dataset_id"] for d in ds_res.json()["datasets"]]
        self.assertIn("test", ids)
        self.assertIn("val", ids)

    def test_evaluation_runs_create_and_reject_private_messages(self) -> None:
        # Reject private user message payloads
        bad_res = self.client.post(
            "/api/v1/evaluation/runs",
            json={"dataset_id": "test", "message": "private user message"},
        )
        self.assertEqual(bad_res.status_code, 422)

        # Permit synthetic evaluation run
        ok_res = self.client.post(
            "/api/v1/evaluation/runs",
            json={"dataset_id": "val", "notes": "automated test run"},
        )
        self.assertEqual(ok_res.status_code, 201)
        created = ok_res.json()
        self.assertEqual(created["dataset_id"], "val")
        self.assertGreaterEqual(created["accuracy"], 0.9)

        list_res = self.client.get("/api/v1/evaluation/runs")
        self.assertEqual(list_res.status_code, 200)
        self.assertTrue(any(r["run_id"] == created["run_id"] for r in list_res.json()["runs"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
