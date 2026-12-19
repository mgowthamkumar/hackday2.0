"""Automated tests for the LoanShield AI ML & ONNX pipeline."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml.export.infer_onnx import LoanShieldOnnxPredictor
from ml.preprocessing.language_detector import detect_language
from ml.preprocessing.normalize import normalize_for_model


class TestLoanShieldMLPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.predictor = LoanShieldOnnxPredictor()
        cls.schema = json.loads(
            (ROOT_DIR / "contracts" / "analysis-schema.json").read_text(encoding="utf-8")
        )

    def test_model_artifacts_exist(self) -> None:
        models_dir = ROOT_DIR / "ml" / "models"
        self.assertTrue((models_dir / "loanshield_classifier.onnx").exists())
        self.assertTrue((models_dir / "tokenizer_vocab.json").exists())
        self.assertTrue((models_dir / "model_metadata.json").exists())
        self.assertTrue((models_dir / "evaluation_report.json").exists())

    def test_language_detection_multilingual(self) -> None:
        self.assertEqual(detect_language("Pay ₹999 processing fee today.").code, "english")
        self.assertEqual(detect_language("உடனடி கடன் பெற கட்டணம் செலுத்தவும்.").code, "tamil")
        self.assertEqual(
            detect_language("Ungal loan approve aagiduchu. OTP share pannunga.").code, "tanglish"
        )
        self.assertEqual(
            detect_language("तुरंत सूचना: अभी अपना ओटीपी बताएं।").code, "hindi"
        )
        self.assertEqual(
            detect_language("வணக்கம்! Instant loan approved.").code, "mixed"
        )

    def test_normalization_preserves_meaning(self) -> None:
        norm = normalize_for_model("Ungal kadan approve aagiduchu http://bit.ly/x ₹999")
        self.assertIn("your", norm)
        self.assertIn("loan", norm)
        self.assertIn("__SHORTENER_URL__", norm)
        self.assertIn("__MONEY__", norm)

    def test_onnx_inference_categories_and_schema(self) -> None:
        cases = [
            (
                "Congratulations! Your ₹2 lakh loan is approved. Pay ₹999 processing charges immediately.",
                "advance_fee",
                "high",
            ),
            (
                "Ungal loan approve aagiduchu. OTP share pannunga udane verify panna.",
                "otp_harvesting",
                "high",
            ),
            (
                "உடனடி ₹5,00,000 கடன் அனுமதி! செயல்பாட்டு கட்டணம் ₹750 இன்று மட்டுமே செலுத்தவும்.",
                "advance_fee",
                "high",
            ),
            (
                "तुरंत सूचना: आपका बैंक खाता बंद होने वाला है। सत्यापन के लिए अभी अपना ओटीपी बताएं।",
                "otp_harvesting",
                "high",
            ),
            (
                "Our regulated bank offers personal loans at standard rates. Apply via our official app. No upfront fee.",
                "no_clear_indicators",
                "low",
            ),
        ]

        required_fields = self.schema["definitions"]["AnalyzeResponse"]["required"]

        for msg, expected_cat, expected_risk in cases:
            result = self.predictor.analyze(msg)
            for field in required_fields:
                self.assertIn(field, result, f"Missing required schema field: {field}")
            self.assertEqual(result["fraud_category_key"], expected_cat, msg=msg)
            self.assertEqual(result["risk_level"], expected_risk, msg=msg)
            self.assertTrue(len(result["explanation_en"]) > 10)
            self.assertTrue(len(result["explanation_ta"]) > 10)
            self.assertTrue(len(result["explanation_hi"]) > 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
