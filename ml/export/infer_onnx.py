"""On-device ONNX Runtime inference pipeline implementing contracts/analysis-schema.json."""

from __future__ import annotations

import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import onnxruntime as ort

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml.preprocessing.language_detector import detect_language
from ml.preprocessing.normalize import normalize_for_model
from ml.training.explain import (
    CATEGORY_LABELS,
    generate_explanations,
    generate_recommended_actions,
)
from ml.training.indicators import compute_risk_assessment, extract_indicators

MODELS_DIR = ROOT_DIR / "ml" / "models"
CONTRACTS_DIR = ROOT_DIR / "contracts"


class LoanShieldOnnxPredictor:
    """Runs local ONNX inference + bilingual indicator extraction."""

    def __init__(self, confidence_threshold: float = 0.25) -> None:
        self.bundle = joblib.load(MODELS_DIR / "sklearn_bundle.joblib")
        self.vectorizer = self.bundle["vectorizer"]
        self.classes: List[str] = self.bundle["classes"]
        self.model_version: str = self.bundle["model_version"]
        self.confidence_threshold = confidence_threshold
        self.session = ort.InferenceSession(
            str(MODELS_DIR / "loanshield_classifier.onnx"),
            providers=["CPUExecutionProvider"],
        )

    def predict_raw(self, text: str) -> Dict[str, Any]:
        normalized = normalize_for_model(text)
        features = self.vectorizer.transform([normalized]).toarray().astype(np.float32)
        labels_out, probs_out = self.session.run(None, {"tfidf_features": features})
        probs = probs_out[0]
        best_idx = int(np.argmax(probs))
        confidence = float(probs[best_idx])
        predicted_key = str(labels_out[0])
        if confidence < self.confidence_threshold:
            predicted_key = "unclassified"
        return {
            "category_key": predicted_key,
            "confidence": round(confidence, 4),
            "probabilities": {cls: round(float(p), 4) for cls, p in zip(self.classes, probs)},
        }

    def analyze(self, message: str) -> Dict[str, Any]:
        lang_info = detect_language(message)
        ml_out = self.predict_raw(message)
        indicators, highlighted_phrases, indicator_score = extract_indicators(message)

        category_key = ml_out["category_key"]
        confidence = ml_out["confidence"]

        # Transparent fallback if ML predicts clean yet high-severity explicit indicators triggered
        if category_key == "no_clear_indicators" and indicator_score >= 38:
            top_ind = indicators[0]["key"]
            ind_to_cat = {
                "otp": "otp_harvesting",
                "upfront": "advance_fee",
                "personal": "identity_theft",
                "impersonation": "impersonation",
                "url": "phishing_link",
            }
            category_key = ind_to_cat.get(str(top_ind), "unclassified")

        risk_level, risk_score = compute_risk_assessment(
            category_key=category_key,
            model_confidence=confidence,
            indicator_score=indicator_score,
        )
        explanations = generate_explanations(category_key, risk_level)
        actions = generate_recommended_actions(category_key, risk_level)

        return {
            "analysis_id": f"LS-{uuid.uuid4().hex[:8].upper()}",
            "detected_language": lang_info.to_dict(),
            "fraud_category_key": category_key,
            "fraud_category": CATEGORY_LABELS.get(category_key, "Unknown / Unclassified"),
            "risk_level": risk_level,
            "risk_score": risk_score,
            "confidence": confidence,
            "detected_indicators": indicators,
            "highlighted_phrases": highlighted_phrases,
            "explanation_en": explanations["en"],
            "explanation_ta": explanations["ta"],
            "explanation_hi": explanations["hi"],
            "recommended_actions": actions["en"],
            "recommended_actions_ta": actions["ta"],
            "recommended_actions_hi": actions["hi"],
            "model_version": self.model_version,
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
            "processing_mode": "onnx-runtime",
            "transparency_note": (
                "On-device ONNX classification identifies warning signs and cannot guarantee "
                "legitimacy. Always verify lenders independently."
            ),
        }


def write_example_outputs() -> None:
    predictor = LoanShieldOnnxPredictor()
    samples = [
        "Congratulations! Your ₹2 lakh loan is approved. Pay ₹999 processing charges immediately.",
        "Ungal loan approve aagiduchu. OTP share pannunga udane verify panna.",
        "உடனடி ₹5,00,000 கடன் அனுமதி! செயல்பாட்டு கட்டணம் ₹750 இன்று மட்டுமே செலுத்தவும்.",
        "तुरंत सूचना: आपका बैंक खाता बंद होने वाला है। सत्यापन के लिए अभी अपना ओटीपी बताएं।",
        "Our regulated bank offers personal loans at standard rates. Apply via our official app. No upfront fee.",
    ]
    outputs = [predictor.analyze(s) for s in samples]
    payload = {
        "note": "Measured outputs generated locally by ml/export/infer_onnx.py using ONNX Runtime.",
        "model_version": predictor.model_version,
        "examples": outputs,
    }
    (CONTRACTS_DIR / "example-outputs.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"Updated {CONTRACTS_DIR / 'example-outputs.json'} with {len(outputs)} measured examples.")


if __name__ == "__main__":
    write_example_outputs()
