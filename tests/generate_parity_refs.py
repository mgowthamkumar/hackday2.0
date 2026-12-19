"""Generate reference TF-IDF and ONNX predictions from Developer 1's Python pipeline."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ml.export.infer_onnx import LoanShieldOnnxPredictor
from ml.preprocessing.normalize import normalize_for_model


def main() -> None:
    bundle = joblib.load(ROOT / "ml" / "models" / "sklearn_bundle.joblib")
    vec = bundle["vectorizer"]
    predictor = LoanShieldOnnxPredictor()
    test_df = pd.read_csv(ROOT / "ml" / "datasets" / "test.csv")

    extra_cases = [
        ("EDGE-WS", "  Congratulations!\n\n  Your ₹2   lakh loan is approved.   Pay ₹999 processing charges immediately.  ", "english"),
        ("EDGE-TG", "Ungal loan approve aagiduchu.\nOTP share pannunga udane!", "tanglish"),
        ("EDGE-TA", "உடனடி ₹5,00,000 கடன் அனுமதி! செயல்பாட்டு கட்டணம் ₹750 இன்று மட்டுமே செலுத்தவும்.", "tamil"),
        ("EDGE-HI", "तुरंत सूचना: आपका बैंक खाता बंद होने वाला है। सत्यापन के लिए अभी अपना ओटीपी बताएं।", "hindi"),
        ("EDGE-LEGIT", "Our regulated bank offers personal loans at standard rates. Apply via our official app. No upfront fee.", "english"),
        ("EDGE-URL", "Click http://sbi-loan-verify-kyc.tk/login to claim ₹3 lakh loan now!", "english"),
    ]

    items = [(row["id"], str(row["text"]), str(row["language"])) for _, row in test_df.head(25).iterrows()]
    items.extend(extra_cases)

    refs = []
    for cid, txt, lang in items:
        norm = normalize_for_model(txt)
        X = vec.transform([norm]).toarray().astype(np.float32)[0]
        nz_idx = np.nonzero(X)[0]
        ml_out = predictor.predict_raw(txt)
        refs.append(
            {
                "id": cid,
                "language": lang,
                "text": txt,
                "normalized": norm,
                "num_features": int(X.shape[0]),
                "nonzero_indices": nz_idx.tolist(),
                "nonzero_values": [float(X[i]) for i in nz_idx],
                "l2_norm": float(np.linalg.norm(X)),
                "predicted_category": ml_out["category_key"],
                "confidence": ml_out["confidence"],
                "probabilities": ml_out["probabilities"],
            }
        )

    out_path = ROOT / "tests" / "python_parity_refs.json"
    out_path.write_text(json.dumps(refs, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Wrote {len(refs)} Python reference vectors to {out_path}")


if __name__ == "__main__":
    main()
