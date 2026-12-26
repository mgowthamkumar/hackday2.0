"""Evaluate GmailClassifier strictly on the held-out test.csv split (never tunes on test).

Usage:
    python backend/scripts/evaluate_gmail_classifier.py
"""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app.services.gmail_classifier import GmailClassifier, MODEL_VERSION
from backend.app.services.gmail_taxonomy import CATEGORY_KEYS, DATASET_VERSION

TRAIN_CSV = ROOT / "backend" / "datasets" / "gmail_categories" / "train.csv"
VAL_CSV = ROOT / "backend" / "datasets" / "gmail_categories" / "val.csv"
TEST_CSV = ROOT / "backend" / "datasets" / "gmail_categories" / "test.csv"
OUT_REPORT = ROOT / "backend" / "reports" / "gmail_evaluation" / "latest_evaluation_report.json"


def evaluate_split(clf: GmailClassifier, csv_path: Path, split_name: str) -> dict[str, Any]:
    rows: list[dict[str, str]] = []
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))

    idx = {cat: i for i, cat in enumerate(CATEGORY_KEYS)}
    n_cls = len(CATEGORY_KEYS)
    cm = [[0 for _ in range(n_cls)] for _ in range(n_cls)]
    correct = 0
    misclassified: list[dict[str, Any]] = []

    # Binary threat metrics: threat = suspicious_fraud (high/critical)
    tp = fp = tn = fn = 0
    # Adversarial pair breakdown
    pair_stats: dict[str, dict[str, int]] = {
        "otp_verification_vs_otp_theft": {"total": 0, "correct": 0},
        "banking_finance_vs_fake_bank": {"total": 0, "correct": 0},
        "google_security_vs_google_impersonation": {"total": 0, "correct": 0},
        "promotions_vs_spam": {"total": 0, "correct": 0},
    }

    for r in rows:
        true_cat = r["primary_category"]
        true_sub = r["subcategory"]
        res = clf.classify(
            sender_name=r.get("sender_display_name"),
            sender_domain=r.get("sender_domain"),
            subject=r.get("subject"),
            body_text=r.get("content"),
            has_attachments=true_cat == "documents_attachments",
        )
        pred_cat = res.primary_category
        cm[idx[true_cat]][idx[pred_cat]] += 1
        if pred_cat == true_cat:
            correct += 1
        else:
            misclassified.append({
                "dataset_id": r["dataset_id"],
                "true_category": true_cat,
                "true_subcategory": true_sub,
                "pred_category": pred_cat,
                "pred_subcategory": res.subcategory,
                "risk_score": res.risk_score,
                "confidence": res.ai_confidence,
            })

        true_threat = true_cat == "suspicious_fraud"
        pred_threat = pred_cat == "suspicious_fraud" or res.risk_score >= 61
        if true_threat and pred_threat:
            tp += 1
        elif not true_threat and pred_threat:
            fp += 1
        elif not true_threat and not pred_threat:
            tn += 1
        else:
            fn += 1

        if true_cat == "otp_verification" or (true_cat == "suspicious_fraud" and true_sub == "otp_theft"):
            pair_stats["otp_verification_vs_otp_theft"]["total"] += 1
            if pred_cat == true_cat:
                pair_stats["otp_verification_vs_otp_theft"]["correct"] += 1
        if true_cat == "banking_finance" or (true_cat == "suspicious_fraud" and true_sub == "fake_bank_alert"):
            pair_stats["banking_finance_vs_fake_bank"]["total"] += 1
            if pred_cat == true_cat:
                pair_stats["banking_finance_vs_fake_bank"]["correct"] += 1
        if true_cat == "google_security" or (true_cat == "suspicious_fraud" and true_sub == "google_impersonation"):
            pair_stats["google_security_vs_google_impersonation"]["total"] += 1
            if pred_cat == true_cat:
                pair_stats["google_security_vs_google_impersonation"]["correct"] += 1
        if true_cat in {"promotions_marketing", "spam_unwanted"}:
            pair_stats["promotions_vs_spam"]["total"] += 1
            if pred_cat == true_cat:
                pair_stats["promotions_vs_spam"]["correct"] += 1

    per_category: dict[str, dict[str, Any]] = {}
    p_list: list[float] = []
    r_list: list[float] = []
    f1_list: list[float] = []
    w_p = w_r = w_f1 = 0.0
    total = len(rows) or 1

    for i, cat in enumerate(CATEGORY_KEYS):
        c_tp = cm[i][i]
        c_fp = sum(cm[row_i][i] for row_i in range(n_cls)) - c_tp
        c_fn = sum(cm[i][col_i] for col_i in range(n_cls)) - c_tp
        support = c_tp + c_fn
        prec = c_tp / (c_tp + c_fp) if (c_tp + c_fp) else 0.0
        rec = c_tp / support if support else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        per_category[cat] = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "support": support,
        }
        p_list.append(prec)
        r_list.append(rec)
        f1_list.append(f1)
        w_p += prec * support
        w_r += rec * support
        w_f1 += f1 * support

    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    pair_accuracy = {
        name: {
            **stats,
            "accuracy": round(stats["correct"] / stats["total"], 4) if stats["total"] else None,
        }
        for name, stats in pair_stats.items()
    }

    return {
        "split": split_name,
        "dataset_version": DATASET_VERSION,
        "model_version": MODEL_VERSION,
        "sample_count": len(rows),
        "accuracy": round(correct / total, 4),
        "macro_precision": round(sum(p_list) / n_cls, 4),
        "macro_recall": round(sum(r_list) / n_cls, 4),
        "macro_f1": round(sum(f1_list) / n_cls, 4),
        "weighted_precision": round(w_p / total, 4),
        "weighted_recall": round(w_r / total, 4),
        "weighted_f1": round(w_f1 / total, 4),
        "threat_detection": {
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "false_positive_rate": round(fpr, 4),
            "false_negative_rate": round(fnr, 4),
        },
        "adversarial_pairs": pair_accuracy,
        "per_category": per_category,
        "confusion_matrix_labels": list(CATEGORY_KEYS),
        "confusion_matrix": cm,
        "misclassified": misclassified,
    }


def main() -> None:
    clf = GmailClassifier(train_csv_path=TRAIN_CSV)
    val_report = evaluate_split(clf, VAL_CSV, "val")
    test_report = evaluate_split(clf, TEST_CSV, "test")

    report = {
        "dataset_version": DATASET_VERSION,
        "model_version": MODEL_VERSION,
        "train_rows": len(clf._docs),
        "val_summary": {
            k: val_report[k]
            for k in ("sample_count", "accuracy", "macro_f1", "weighted_f1", "threat_detection", "adversarial_pairs")
        },
        "test": test_report,
    }
    OUT_REPORT.parent.mkdir(parents=True, exist_ok=True)
    OUT_REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({
        "val_accuracy": val_report["accuracy"],
        "val_macro_f1": val_report["macro_f1"],
        "val_misclassified": len(val_report["misclassified"]),
        "test_accuracy": test_report["accuracy"],
        "test_macro_precision": test_report["macro_precision"],
        "test_macro_recall": test_report["macro_recall"],
        "test_macro_f1": test_report["macro_f1"],
        "test_weighted_f1": test_report["weighted_f1"],
        "test_fpr": test_report["threat_detection"]["false_positive_rate"],
        "test_fnr": test_report["threat_detection"]["false_negative_rate"],
        "test_misclassified_count": len(test_report["misclassified"]),
        "adversarial_pairs": test_report["adversarial_pairs"],
    }, indent=2))


if __name__ == "__main__":
    main()
