"""Evaluate the exported ONNX model overall and per-language on held-out test.csv."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml.export.infer_onnx import LoanShieldOnnxPredictor

DATASETS_DIR = ROOT_DIR / "ml" / "datasets"
MODELS_DIR = ROOT_DIR / "ml" / "models"


def evaluate() -> Dict[str, Any]:
    test_df = pd.read_csv(DATASETS_DIR / "test.csv")
    predictor = LoanShieldOnnxPredictor()

    y_true: List[str] = test_df["category"].tolist()
    langs: List[str] = test_df["language"].tolist()
    y_pred: List[str] = []

    t0 = time.perf_counter()
    for text in test_df["text"].astype(str).tolist():
        res = predictor.predict_raw(text)
        y_pred.append(res["category_key"])
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    avg_latency_ms = elapsed_ms / max(1, len(y_true))

    labels = sorted(list(set(y_true)))
    overall_acc = float(accuracy_score(y_true, y_pred))
    prec_m, rec_m, f1_m, _ = precision_recall_fscore_support(
        y_true, y_pred, average="macro", zero_division=0
    )
    prec_w, rec_w, f1_w, _ = precision_recall_fscore_support(
        y_true, y_pred, average="weighted", zero_division=0
    )
    cm = confusion_matrix(y_true, y_pred, labels=labels).tolist()
    cls_report = classification_report(y_true, y_pred, labels=labels, output_dict=True, zero_division=0)

    per_language: Dict[str, Dict[str, Any]] = {}
    for lang in sorted(set(langs)):
        idx = [i for i, l in enumerate(langs) if l == lang]
        yt = [y_true[i] for i in idx]
        yp = [y_pred[i] for i in idx]
        lp, lr, lf1, _ = precision_recall_fscore_support(yt, yp, average="macro", zero_division=0)
        per_language[lang] = {
            "samples": len(idx),
            "accuracy": round(float(accuracy_score(yt, yp)), 4),
            "macro_precision": round(float(lp), 4),
            "macro_recall": round(float(lr), 4),
            "macro_f1": round(float(lf1), 4),
        }

    report = {
        "model_version": predictor.model_version,
        "dataset_split": "test.csv (synthetic held-out templates)",
        "num_test_samples": len(y_true),
        "avg_onnx_inference_ms": round(avg_latency_ms, 3),
        "overall": {
            "accuracy": round(overall_acc, 4),
            "macro_precision": round(float(prec_m), 4),
            "macro_recall": round(float(rec_m), 4),
            "macro_f1": round(float(f1_m), 4),
            "weighted_precision": round(float(prec_w), 4),
            "weighted_recall": round(float(rec_w), 4),
            "weighted_f1": round(float(f1_w), 4),
        },
        "per_language": per_language,
        "labels": labels,
        "confusion_matrix": cm,
        "per_category": {
            lbl: {
                "precision": round(float(cls_report[lbl]["precision"]), 4),
                "recall": round(float(cls_report[lbl]["recall"]), 4),
                "f1_score": round(float(cls_report[lbl]["f1-score"]), 4),
                "support": int(cls_report[lbl]["support"]),
            }
            for lbl in labels
        },
    }

    out_path = MODELS_DIR / "evaluation_report.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    print(
        f"Test Accuracy={overall_acc:.4f} | Macro F1={f1_m:.4f} | "
        f"Avg Latency={avg_latency_ms:.3f} ms/msg"
    )
    for lang, stats in per_language.items():
        print(f"  {lang:10s} -> n={stats['samples']:2d}, acc={stats['accuracy']:.4f}, f1={stats['macro_f1']:.4f}")

    return report


if __name__ == "__main__":
    evaluate()
