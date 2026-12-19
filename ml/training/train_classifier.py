"""Train a lightweight multilingual loan-fraud classifier suitable for smartphone ONNX deployment."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Dict, List

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml.preprocessing.normalize import normalize_for_model

DATASETS_DIR = ROOT_DIR / "ml" / "datasets"
MODELS_DIR = ROOT_DIR / "ml" / "models"
MODEL_VERSION = "v2.1.0-onnx"


def load_split(name: str) -> pd.DataFrame:
    df = pd.read_csv(DATASETS_DIR / f"{name}.csv")
    df["normalized_text"] = df["text"].astype(str).map(normalize_for_model)
    return df


def train() -> Dict[str, object]:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    train_df = load_split("train")
    val_df = load_split("val")

    vectorizer = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(2, 5),
        max_features=5000,
        sublinear_tf=True,
        lowercase=True,
        dtype=np.float32,
    )

    X_train = vectorizer.fit_transform(train_df["normalized_text"]).toarray().astype(np.float32)
    y_train = train_df["category"].to_numpy()
    X_val = vectorizer.transform(val_df["normalized_text"]).toarray().astype(np.float32)
    y_val = val_df["category"].to_numpy()

    best_c = 1.0
    best_f1 = -1.0
    best_clf: LogisticRegression | None = None

    for c_val in (1.0, 2.5, 5.0, 8.0):
        clf = LogisticRegression(
            C=c_val,
            max_iter=1000,
            class_weight="balanced",
            random_state=42,
        )
        clf.fit(X_train, y_train)
        preds = clf.predict(X_val)
        macro_f1 = float(f1_score(y_val, preds, average="macro"))
        if macro_f1 > best_f1:
            best_f1 = macro_f1
            best_c = c_val
            best_clf = clf

    assert best_clf is not None
    val_preds = best_clf.predict(X_val)
    val_acc = float(accuracy_score(y_val, val_preds))

    bundle = {
        "vectorizer": vectorizer,
        "classifier": best_clf,
        "classes": best_clf.classes_.tolist(),
        "model_version": MODEL_VERSION,
    }
    joblib.dump(bundle, MODELS_DIR / "sklearn_bundle.joblib")

    # Export portable tokenizer/vocabulary JSON for browser/edge WASM preprocessing
    vocab_ordered: List[str] = [
        term for term, _ in sorted(vectorizer.vocabulary_.items(), key=lambda kv: kv[1])
    ]
    tokenizer_payload = {
        "model_version": MODEL_VERSION,
        "analyzer": "char_wb",
        "ngram_range": [2, 5],
        "lowercase": True,
        "sublinear_tf": True,
        "norm": "l2",
        "num_features": len(vocab_ordered),
        "classes": best_clf.classes_.tolist(),
        "vocabulary": {term: int(idx) for term, idx in vectorizer.vocabulary_.items()},
        "idf": [round(float(x), 6) for x in vectorizer.idf_.tolist()],
    }
    (MODELS_DIR / "tokenizer_vocab.json").write_text(
        json.dumps(tokenizer_payload, ensure_ascii=False), encoding="utf-8"
    )

    metadata = {
        "model_name": "LoanShield Multilingual Fraud Classifier",
        "model_version": MODEL_VERSION,
        "architecture": "Char-WB TF-IDF (2-5 ngrams, 3500 dims) + Calibrated Multinomial Logistic Regression",
        "classes": best_clf.classes_.tolist(),
        "num_features": len(vocab_ordered),
        "best_regularization_C": best_c,
        "validation_accuracy": round(val_acc, 4),
        "validation_macro_f1": round(best_f1, 4),
        "supported_languages": ["english", "tamil", "tanglish", "hindi", "mixed"],
        "confidence_threshold": 0.25,
        "onnx_input_name": "tfidf_features",
        "onnx_input_shape": ["batch_size", len(vocab_ordered)],
        "onnx_input_dtype": "float32",
        "onnx_outputs": ["label", "probabilities"],
    }
    (MODELS_DIR / "model_metadata.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    print(
        f"Trained classifier (C={best_c}) | features={len(vocab_ordered)} | "
        f"val_acc={val_acc:.4f} | val_macro_f1={best_f1:.4f}"
    )
    return metadata


if __name__ == "__main__":
    train()
