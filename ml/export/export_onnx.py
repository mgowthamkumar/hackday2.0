"""Export the trained LoanShield classifier to ONNX and verify parity with ONNX Runtime."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import onnx
import onnxruntime as ort
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

MODELS_DIR = ROOT_DIR / "ml" / "models"


def export_to_onnx() -> Path:
    bundle = joblib.load(MODELS_DIR / "sklearn_bundle.joblib")
    vectorizer = bundle["vectorizer"]
    clf = bundle["classifier"]
    n_features = len(vectorizer.vocabulary_)

    initial_types = [("tfidf_features", FloatTensorType([None, n_features]))]
    onnx_model = convert_sklearn(
        clf,
        initial_types=initial_types,
        target_opset=15,
        options={id(clf): {"zipmap": False}},
    )
    onnx.checker.check_model(onnx_model)

    onnx_path = MODELS_DIR / "loanshield_classifier.onnx"
    onnx_path.write_bytes(onnx_model.SerializeToString())

    # Verify exact numerical parity between sklearn and ONNX Runtime
    sample_inputs = np.random.default_rng(42).random((5, n_features), dtype=np.float32)
    sk_probs = clf.predict_proba(sample_inputs)

    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    ort_outputs = sess.run(None, {"tfidf_features": sample_inputs})
    ort_probs = ort_outputs[1]

    max_diff = float(np.max(np.abs(sk_probs - ort_probs)))
    size_kb = onnx_path.stat().st_size / 1024.0
    print(f"Exported ONNX model to {onnx_path} ({size_kb:.1f} KB) | max_prob_diff={max_diff:.2e}")
    assert max_diff < 1e-4, f"ONNX parity check failed: max_diff={max_diff}"

    # Update metadata with exact ONNX file size
    meta_path = MODELS_DIR / "model_metadata.json"
    if meta_path.exists():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["onnx_file"] = "ml/models/loanshield_classifier.onnx"
        meta["tokenizer_file"] = "ml/models/tokenizer_vocab.json"
        meta["onnx_size_kb"] = round(size_kb, 2)
        meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")

    return onnx_path


if __name__ == "__main__":
    export_to_onnx()
