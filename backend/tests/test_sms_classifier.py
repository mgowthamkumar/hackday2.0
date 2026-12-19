"""Automated tests for LoanShield AI's Scikit-learn SMS spam and fraud classifier."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.main import app
from backend.services.classifier_service import (
    ClassifierArtifactIntegrityError,
    ClassifierConfig,
    ClassifierInputError,
    ClassifierModelUnavailableError,
    SmsClassifierService,
    build_risk_engine_input,
    get_classifier_service,
    get_model_status,
    load_model,
    predict_batch,
    predict_message,
    predict_proba,
    reset_classifier_service,
    validate_model,
)
from backend.services.sms_features import UNIFIED_CLASSES, preprocess_classifier_text
from backend.training.train_sms_classifier import train_and_evaluate


class TestScikitLearnSmsClassifier(unittest.TestCase):
    def setUp(self) -> None:
        reset_classifier_service()

    def tearDown(self) -> None:
        reset_classifier_service()

    def test_01_model_loading_singleton_and_validation(self) -> None:
        svc = get_classifier_service()
        pipe1 = load_model()
        pipe2 = svc.load_model()
        self.assertIs(pipe1, pipe2)
        val_info = validate_model()
        self.assertTrue(val_info["valid"])
        self.assertTrue(val_info["integrity_verified"])
        self.assertEqual(set(val_info["classes"]), set(UNIFIED_CLASSES))

        status = get_model_status()
        self.assertEqual(status["status"], "ready")
        self.assertTrue(status["loaded"])

    def test_02_legitimate_sms_classification(self) -> None:
        res = predict_message(
            "Please visit your official bank branch for standard loan eligibility checks. We never charge any advance fee."
        )
        self.assertEqual(res["predicted_category"], "Legitimate")
        self.assertEqual(res["status"], "ok")
        self.assertIn("no_clear_indicators", res["compatible_project_categories"])

    def test_03_spam_classification(self) -> None:
        res = predict_message(
            "Zero interest instant loan offer today only! Hurry limited offer apply now without CIBIL check!"
        )
        self.assertEqual(res["predicted_category"], "Spam")
        self.assertIn("suspicious_ad", res["compatible_project_categories"])

    def test_04_scam_classification(self) -> None:
        res = predict_message(
            "Congratulations! Your Rs 2,00,000 loan is pre-approved. Pay Rs 999 processing fee via UPI and share OTP immediately."
        )
        self.assertEqual(res["predicted_category"], "Scam")
        self.assertGreater(res["indicators"]["financial_signals"], 0)
        self.assertGreater(res["indicators"]["credential_signals"], 0)

    def test_05_phishing_classification(self) -> None:
        res = predict_message(
            "Urgent KYC update required! Tap http://bit.ly/fake-rbi-loan-kyc to verify bank account immediately."
        )
        self.assertEqual(res["predicted_category"], "Phishing")
        self.assertTrue(res["indicators"]["has_url"])
        self.assertTrue(res["indicators"]["has_shortener"])

    def test_06_empty_and_whitespace_input(self) -> None:
        for bad in ("", "   ", "\n\t  "):
            with self.assertRaises(ClassifierInputError):
                predict_message(bad)

    def test_07_null_and_invalid_type_input(self) -> None:
        for bad in (None, 123, {"text": "abc"}):
            with self.assertRaises(ClassifierInputError):
                predict_message(bad)  # type: ignore[arg-type]

    def test_08_tamil_unicode_input(self) -> None:
        tamil_scam = "உங்கள் ₹2,00,000 கடன் அங்கீகரிக்கப்பட்டது. உடனே ₹999 செயல்பாட்டு கட்டணம் செலுத்தவும்."
        cleaned = preprocess_classifier_text(tamil_scam)
        self.assertIn("₹2,00,000", cleaned)
        res = predict_message(tamil_scam)
        self.assertEqual(res["predicted_category"], "Scam")

    def test_09_financial_sms_message(self) -> None:
        sms = "AD-HDFCBK: Pay Rs 1,500 GST & verification charges to unlock Rs 5,00,000 sanctioned amount."
        res = predict_message(sms)
        self.assertIn(res["predicted_category"], ("Scam", "Phishing", "Spam"))
        self.assertTrue(res["indicators"]["sender_header_present"])
        self.assertGreater(res["indicators"]["financial_signals"], 0)

    def test_10_url_containing_message(self) -> None:
        res = predict_message("Claim instant loan now: https://secure-loan-claim.tk/login?id=99")
        self.assertEqual(res["predicted_category"], "Phishing")
        self.assertTrue(res["indicators"]["has_url"])

    def test_11_batch_predictions(self) -> None:
        batch = [
            "Pay ₹999 processing charge to receive your loan.",
            "Click http://bit.ly/loan-verify to submit Aadhaar.",
            "Visit your official bank branch; we never ask for OTP.",
        ]
        results = predict_batch(batch)
        self.assertEqual(len(results), 3)
        self.assertEqual([r["predicted_category"] for r in results], ["Scam", "Phishing", "Legitimate"])

        with self.assertRaises(ClassifierInputError):
            predict_batch([])
        with self.assertRaises(ClassifierInputError):
            predict_batch(["valid message", "   "])

    def test_12_probability_output_calibrated(self) -> None:
        probs = predict_proba("Your loan is approved! Pay Rs 999 upfront fee now.")
        self.assertEqual(set(probs.keys()), set(UNIFIED_CLASSES))
        total = sum(probs.values())
        self.assertAlmostEqual(total, 1.0, places=3)
        for v in probs.values():
            self.assertGreaterEqual(v, 0.0)
            self.assertLessEqual(v, 1.0)

    def test_13_missing_model_files_handled_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = ClassifierConfig(
                model_path=Path(tmpdir) / "nonexistent.joblib",
                metadata_path=Path(tmpdir) / "nonexistent.json",
            )
            svc = SmsClassifierService(cfg)
            self.assertEqual(svc.get_model_status()["status"], "unavailable")
            with self.assertRaises(ClassifierModelUnavailableError):
                svc.predict_message("Test missing model")

    def test_14_invalid_and_tampered_model_artifacts_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bad_bundle = tmp / "bad.joblib"
            bad_meta = tmp / "bad_meta.json"
            bad_bundle.write_bytes(b"corrupted-not-a-model")
            bad_meta.write_text(
                json.dumps({"artifact_sha256": "0" * 64}),
                encoding="utf-8",
            )
            svc = SmsClassifierService(ClassifierConfig(model_path=bad_bundle, metadata_path=bad_meta))
            with self.assertRaises(ClassifierArtifactIntegrityError):
                svc.load_model()

    def test_15_fastapi_classifier_endpoints_and_validation(self) -> None:
        with TestClient(app) as client:
            health_res = client.get("/api/v1/classifier/health")
            self.assertEqual(health_res.status_code, 200)
            hdata = health_res.json()
            self.assertEqual(set(hdata["classes"]), set(UNIFIED_CLASSES))

            pred_res = client.post(
                "/api/v1/classifier/predict",
                json={"text": "Pay Rs 999 advance charge for your 2 lakh loan."},
            )
            self.assertEqual(pred_res.status_code, 200)
            pdata = pred_res.json()
            self.assertEqual(pdata["predicted_category"], "Scam")
            self.assertAlmostEqual(sum(pdata["probabilities"].values()), 1.0, places=3)

            batch_res = client.post(
                "/api/v1/classifier/batch",
                json={
                    "texts": [
                        "Tap http://bit.ly/kyc-loan immediately",
                        "Visit your bank branch for verified loan processing.",
                    ]
                },
            )
            self.assertEqual(batch_res.status_code, 200)
            bdata = batch_res.json()
            self.assertEqual(bdata["count"], 2)

            # Validation & extra-field errors -> 422
            self.assertEqual(client.post("/api/v1/classifier/predict", json={"text": "   "}).status_code, 422)
            self.assertEqual(
                client.post("/api/v1/classifier/predict", json={"text": "ok", "extra": 1}).status_code,
                422,
            )
            self.assertEqual(client.post("/api/v1/classifier/batch", json={"texts": []}).status_code, 422)

    def test_16_preprocessing_consistency_and_bge_compatibility(self) -> None:
        raw = "  From: AD-HDFCBK  Pay ₹999  at https://example.com/a?x=1  OTP 1234  \n"
        cleaned_a = preprocess_classifier_text(raw)
        cleaned_b = preprocess_classifier_text(cleaned_a)
        self.assertEqual(cleaned_a, cleaned_b)
        self.assertIn("https://example.com/a?x=1", cleaned_a)
        self.assertIn("₹999", cleaned_a)

        fake_bge = [0.0] * 384
        handoff = build_risk_engine_input(raw, bge_embedding=fake_bge)
        self.assertTrue(handoff["bge_embedding_attached"])
        self.assertEqual(handoff["bge_embedding_dim"], 384)
        self.assertEqual(handoff["classification"]["status"], "ok")

    def test_17_and_18_reproducible_training_and_evaluation_output(self) -> None:
        # Synthetic small CSV fixture avoiding any network download
        rows = [
            ("Pay Rs 999 processing fee before loan release", "advance_fee", "english"),
            ("Share your OTP immediately to unlock loan", "otp_harvesting", "english"),
            ("Send Aadhaar and PAN photo via WhatsApp", "identity_theft", "english"),
            ("RBI notice: your loan is sanctioned pay tax", "impersonation", "english"),
            ("Pre-approved instant loan Rs 5 lakh guaranteed", "fake_approval", "english"),
            ("Click http://bit.ly/fast-loan-kyc now", "phishing_link", "english"),
            ("Verify KYC at http://bank-loan.tk/claim", "phishing_link", "english"),
            ("Tap http://tinyurl.com/rbi-offer today", "phishing_link", "english"),
            ("Open http://kyc-update.xyz/loan immediately", "phishing_link", "english"),
            ("Download APK from http://loan-fast.click/app", "phishing_link", "english"),
            ("Zero interest instant loan without CIBIL limited offer", "suspicious_ad", "english"),
            ("No paperwork instant loan apply today only!", "suspicious_ad", "english"),
            ("Flash loan discount zero processing today!", "suspicious_ad", "english"),
            ("Low EMI special loan festival offer apply fast!", "suspicious_ad", "english"),
            ("Unlimited instant personal loan offer click today", "suspicious_ad", "english"),
            ("Visit your official bank branch; we never ask for OTP", "no_clear_indicators", "english"),
            ("No advance fee is charged before loan disbursement at branch", "no_clear_indicators", "english"),
            ("Your monthly EMI statement is ready inside bank app", "no_clear_indicators", "english"),
            ("Call official customer care listed on the back of your card", "no_clear_indicators", "english"),
            ("Apply directly on the official bank portal with verified KYC", "no_clear_indicators", "english"),
            ("Ungal kadan approve aagiduchu pay Rs 500 kattanam", "advance_fee", "tanglish"),
            ("Pay registration charge Rs 499 to claim loan amount", "advance_fee", "english"),
            ("Account will be blocked share PIN for verification", "otp_harvesting", "english"),
            ("Pay verification fee Rs 750 via UPI immediately", "advance_fee", "english"),
            ("Government scheme loan approved pay GST Rs 1200", "impersonation", "english"),
        ]
        # Add 1 duplicate + 1 invalid row to verify deduplication & cleaning
        rows.append(rows[0])
        rows.append(("   ", "advance_fee", "english"))

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            csv_path = tmp / "mini_sms.csv"
            out_dir = tmp / "out"
            with csv_path.open("w", encoding="utf-8", newline="") as f:
                f.write("text,category,language\n")
                for t_val, c_val, l_val in rows:
                    f.write(f'"{t_val}","{c_val}","{l_val}"\n')

            rep1 = train_and_evaluate(data_path=csv_path, output_dir=out_dir / "r1")
            rep2 = train_and_evaluate(data_path=csv_path, output_dir=out_dir / "r2")

            self.assertEqual(rep1["selected_algorithm"], rep2["selected_algorithm"])
            self.assertEqual(rep1["test_metrics"]["accuracy"], rep2["test_metrics"]["accuracy"])
            self.assertEqual(rep1["dataset_info"]["full_stats"]["duplicates_removed"], 1)
            self.assertEqual(rep1["dataset_info"]["full_stats"]["invalid_texts_dropped"], 1)
            self.assertTrue((out_dir / "r1" / "sms_classifier_bundle.joblib").exists())
            self.assertTrue((out_dir / "r1" / "sms_classifier_metadata.json").exists())
            self.assertTrue((out_dir / "r1" / "classifier_evaluation.json").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
