"""Comprehensive tests for AI Evaluation, Calibration, Threshold Analysis, and Reports."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from backend.main import app
from backend.services.ai_evaluation_service import (
    DEFAULT_HOLDOUT_PATH,
    DEFAULT_ML_DATASETS_DIR,
    EvaluationInputError,
    compute_classifier_metrics,
    evaluate_calibration,
    evaluate_risk_thresholds,
    load_evaluation_records,
    run_comprehensive_evaluation,
)
from backend.services.classifier_service import get_classifier_service


class TestAiEvaluationFramework(unittest.TestCase):
    def test_15_to_18_classifier_metrics_confusion_per_class_fpr_fnr(self) -> None:
        # 8 samples across Legitimate, Spam, Scam, Phishing
        y_true = ["Legitimate", "Legitimate", "Spam", "Spam", "Scam", "Scam", "Phishing", "Phishing"]
        y_pred = ["Legitimate", "Scam", "Spam", "Spam", "Scam", "Phishing", "Phishing", "Phishing"]

        res = compute_classifier_metrics(y_true, y_pred)
        self.assertEqual(res["sample_count"], 8)
        self.assertAlmostEqual(res["accuracy"], 0.75, places=4)

        cm = res["confusion_matrix"]["matrix"]
        # Labels order: Legitimate (0), Spam (1), Scam (2), Phishing (3)
        self.assertEqual(cm[0], [1, 0, 1, 0])
        self.assertEqual(cm[1], [0, 2, 0, 0])
        self.assertEqual(cm[2], [0, 0, 1, 1])
        self.assertEqual(cm[3], [0, 0, 0, 2])

        # Legitimate: TP=1, FN=1, FP=0, TN=6 => precision=1.0, recall=0.5, FPR=0.0, FNR=0.5
        legit = res["per_class"]["Legitimate"]
        self.assertAlmostEqual(legit["precision"], 1.0, places=4)
        self.assertAlmostEqual(legit["recall"], 0.5, places=4)
        self.assertAlmostEqual(legit["false_positive_rate"], 0.0, places=4)
        self.assertAlmostEqual(legit["false_negative_rate"], 0.5, places=4)

        # Scam: TP=1, FP=1 (from Legit), FN=1 (to Phish), TN=5 => precision=0.5, recall=0.5, FPR=1/6, FNR=0.5
        scam = res["per_class"]["Scam"]
        self.assertAlmostEqual(scam["precision"], 0.5, places=4)
        self.assertAlmostEqual(scam["recall"], 0.5, places=4)
        self.assertAlmostEqual(scam["false_positive_rate"], round(1 / 6, 4), places=4)
        self.assertAlmostEqual(scam["false_negative_rate"], 0.5, places=4)

    def test_19_empty_evaluation_dataset_handled(self) -> None:
        with self.assertRaises(EvaluationInputError):
            compute_classifier_metrics([], [])
        with self.assertRaises(EvaluationInputError):
            evaluate_calibration([], [])

    def test_20_single_class_dataset_handled(self) -> None:
        y_true = ["Scam", "Scam", "Scam"]
        y_pred = ["Scam", "Scam", "Legitimate"]
        res = compute_classifier_metrics(y_true, y_pred)
        self.assertEqual(res["sample_count"], 3)
        self.assertAlmostEqual(res["accuracy"], round(2 / 3, 4), places=4)
        self.assertEqual(res["distinct_ground_truth_classes"], ["Scam"])
        self.assertAlmostEqual(res["per_class"]["Scam"]["recall"], round(2 / 3, 4), places=4)

    def test_21_and_22_and_26_reproducible_synthetic_eval_and_artifact_integrity(self) -> None:
        clf = get_classifier_service()
        bundle_path = clf.config.model_path
        sha_before = hashlib.sha256(bundle_path.read_bytes()).hexdigest()

        # Verify holdout dataset has zero overlap with train/val/test
        records, ds_meta = load_evaluation_records(
            dataset_mode="holdout_only",
            ml_datasets_dir=DEFAULT_ML_DATASETS_DIR,
            holdout_csv_path=DEFAULT_HOLDOUT_PATH,
        )
        self.assertTrue(ds_meta["is_synthetic"])
        self.assertEqual(ds_meta["cross_split_overlap"], 0)
        self.assertGreaterEqual(ds_meta["dataset_size"], 35)
        self.assertTrue(all(r["is_synthetic"] for r in records))
        self.assertIn("synthetic", ds_meta["real_world_carrier_warning"].lower())

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_reports = Path(tmpdir)
            run_a = run_comprehensive_evaluation(
                dataset_mode="combined_synthetic",
                save_reports=True,
                reports_dir=tmp_reports,
                random_seed=42,
            )
            run_b = run_comprehensive_evaluation(
                dataset_mode="combined_synthetic",
                save_reports=False,
                random_seed=42,
            )
            # Classifier + risk engine metrics must be 100% deterministic
            self.assertEqual(run_a["classifier_metrics"], run_b["classifier_metrics"])
            self.assertEqual(run_a["calibration_analysis"], run_b["calibration_analysis"])
            self.assertEqual(run_a["risk_engine_metrics"], run_b["risk_engine_metrics"])
            self.assertTrue(run_a["model_metadata"]["artifact_unchanged_after_evaluation"])

            json_file = tmp_reports / "latest_evaluation_report.json"
            md_file = tmp_reports / "latest_evaluation_report.md"
            self.assertTrue(json_file.exists())
            self.assertTrue(md_file.exists())

            # Reports must not leak raw evaluation SMS strings or secrets
            md_text = md_file.read_text(encoding="utf-8")
            self.assertIn("Scikit-learn Classifier Metrics", md_text)
            self.assertIn("Threshold Sensitivity Analysis", md_text)
            self.assertNotIn("hdfc-kyc-update.tk", json_file.read_text(encoding="utf-8"))

        sha_after = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
        self.assertEqual(sha_before, sha_after)

    def test_23_risk_threshold_comparison(self) -> None:
        records = [
            {"label": "Legitimate"},
            {"label": "Legitimate"},
            {"label": "Scam"},
            {"label": "Phishing"},
        ]
        assessments = [
            {"risk_score": 5.0},
            {"risk_score": 28.0},
            {"risk_score": 45.0},
            {"risk_score": 85.0},
        ]
        sweep = evaluate_risk_thresholds(records, assessments, candidate_cutoffs=(25.0, 30.0, 50.0))
        by_cutoff = {row["risk_score_cutoff"]: row for row in sweep}
        self.assertEqual(by_cutoff[25.0]["legitimate_false_alarm_rate"], 0.5)
        self.assertEqual(by_cutoff[30.0]["legitimate_false_alarm_rate"], 0.0)
        self.assertEqual(by_cutoff[30.0]["fraud_detection_rate_recall"], 1.0)
        self.assertTrue(by_cutoff[30.0]["is_current_medium_threshold"])
        self.assertEqual(by_cutoff[50.0]["fraud_detection_rate_recall"], 0.5)

    def test_24_calibration_metrics_valid_inputs(self) -> None:
        y_true = ["Legitimate", "Spam", "Scam", "Phishing"]
        probs = [
            {"Legitimate": 0.85, "Spam": 0.05, "Scam": 0.05, "Phishing": 0.05},
            {"Legitimate": 0.10, "Spam": 0.70, "Scam": 0.15, "Phishing": 0.05},
            {"Legitimate": 0.02, "Spam": 0.03, "Scam": 0.90, "Phishing": 0.05},
            {"Legitimate": 0.01, "Spam": 0.02, "Scam": 0.07, "Phishing": 0.90},
        ]
        cal = evaluate_calibration(y_true, probs, n_bins=5)
        self.assertEqual(cal["sample_count"], 4)
        self.assertLess(cal["multiclass_brier_score"], 0.20)
        self.assertIn("Scam", cal["per_class_calibration"])
        self.assertIn("synthetic", cal["calibration_caveat"].lower())

    def test_25_invalid_or_incomplete_probability_inputs_rejected(self) -> None:
        # Missing class key
        with self.assertRaises(EvaluationInputError):
            evaluate_calibration(
                ["Scam"],
                [{"Legitimate": 0.1, "Spam": 0.1, "Scam": 0.8}],
            )
        # Sum != 1.0
        with self.assertRaises(EvaluationInputError):
            evaluate_calibration(
                ["Scam"],
                [{"Legitimate": 0.5, "Spam": 0.5, "Scam": 0.5, "Phishing": 0.1}],
            )
        # Negative probability
        with self.assertRaises(EvaluationInputError):
            evaluate_calibration(
                ["Scam"],
                [{"Legitimate": -0.1, "Spam": 0.1, "Scam": 0.9, "Phishing": 0.1}],
            )

    def test_27_evaluation_health_endpoint_read_only_safe(self) -> None:
        client = TestClient(app)
        resp = client.get("/api/v1/ai-evaluation/health")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["offline_evaluation_default"])
        self.assertTrue(body["ml_test_dataset_present"])
        self.assertTrue(body["holdout_dataset_present"])
        self.assertTrue(body["classifier_artifact_present"])


if __name__ == "__main__":
    unittest.main()
