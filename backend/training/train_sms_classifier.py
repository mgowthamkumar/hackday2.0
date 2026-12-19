"""Reproducible training and evaluation pipeline for the Scikit-learn SMS classifier.

Evaluates Logistic Regression, Multinomial Naive Bayes, and Calibrated Linear SVM
on deduplicated, stratified/leakage-checked SMS datasets and saves the winning
serialized Scikit-learn pipeline alongside SHA-256 integrity metadata and an
evaluation report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import MaxAbsScaler
from sklearn.svm import LinearSVC

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.services.sms_features import (
    PROJECT_TO_UNIFIED_LABEL,
    UNIFIED_CLASSES,
    SmsIndicatorTransformer,
    map_to_unified_label,
    preprocess_classifier_text,
)

DEFAULT_DATASETS_DIR = ROOT_DIR / "ml" / "datasets"
DEFAULT_OUTPUT_DIR = ROOT_DIR / "backend" / "models"
CLASSIFIER_MODEL_VERSION = "v1.0.0-sklearn"


def _compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def clean_and_map_dataframe(
    df: pd.DataFrame,
    *,
    text_col: str = "text",
    label_col: str = "category",
) -> Tuple[pd.DataFrame, Dict[str, int]]:
    """Validate rows, drop null/empty/invalid labels, map to unified classes, and deduplicate."""
    if text_col not in df.columns:
        raise ValueError(f"Missing required text column '{text_col}'.")
    if label_col not in df.columns:
        if "label" in df.columns:
            label_col = "label"
        else:
            raise ValueError(f"Missing required label column '{label_col}'.")

    raw_rows = int(len(df))
    missing_values = int(df[[text_col, label_col]].isna().sum().sum())

    valid_rows: List[Dict[str, Any]] = []
    invalid_labels = 0
    invalid_texts = 0

    for _, row in df.iterrows():
        raw_text = row[text_col]
        raw_label = row[label_col]
        if pd.isna(raw_text) or pd.isna(raw_label):
            invalid_texts += 1
            continue

        try:
            cleaned = preprocess_classifier_text(str(raw_text))
        except ValueError:
            invalid_texts += 1
            continue

        unified = map_to_unified_label(str(raw_label))
        if unified is None:
            invalid_labels += 1
            continue

        lang_val = str(row["language"]) if "language" in df.columns and not pd.isna(row["language"]) else "unknown"
        valid_rows.append(
            {
                "text": cleaned,
                "label": unified,
                "source_label": str(raw_label),
                "language": lang_val,
            }
        )

    cleaned_df = pd.DataFrame(valid_rows)
    if cleaned_df.empty:
        raise ValueError("Dataset contains no valid rows after cleaning and label validation.")

    before_dedup = int(len(cleaned_df))
    cleaned_df = cleaned_df.drop_duplicates(subset=["text"]).reset_index(drop=True)
    duplicates_removed = before_dedup - int(len(cleaned_df))

    stats = {
        "raw_rows": raw_rows,
        "missing_cells": missing_values,
        "invalid_texts_dropped": invalid_texts,
        "invalid_labels_dropped": invalid_labels,
        "duplicates_removed": duplicates_removed,
        "unique_valid_rows": int(len(cleaned_df)),
    }
    return cleaned_df, stats


def load_splits_from_path(
    data_path: Path,
    *,
    random_state: int = 42,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, Dict[str, Any]]:
    """Load train/val/test splits cleanly without intra-split or cross-split leakage."""
    if data_path.is_dir():
        train_csv = data_path / "train.csv"
        val_csv = data_path / "val.csv"
        test_csv = data_path / "test.csv"
        if train_csv.exists() and val_csv.exists() and test_csv.exists():
            raw_tr = pd.read_csv(train_csv)
            raw_va = pd.read_csv(val_csv)
            raw_te = pd.read_csv(test_csv)

            tr_df, tr_stats = clean_and_map_dataframe(raw_tr)
            va_df, va_stats = clean_and_map_dataframe(raw_va)
            te_df, te_stats = clean_and_map_dataframe(raw_te)

            # Enforce zero cross-split leakage
            tr_texts = set(tr_df["text"])
            va_df = va_df[~va_df["text"].isin(tr_texts)].reset_index(drop=True)
            seen_tr_va = tr_texts | set(va_df["text"])
            te_df = te_df[~te_df["text"].isin(seen_tr_va)].reset_index(drop=True)

            dataset_info = {
                "source": str(data_path),
                "split_strategy": "existing_deduplicated_splits",
                "train_stats": tr_stats,
                "val_stats": va_stats,
                "test_stats": te_stats,
                "cross_split_overlap": 0,
            }
            return tr_df, va_df, te_df, dataset_info

    if data_path.is_file():
        raw_df = pd.read_csv(data_path)
    else:
        raise FileNotFoundError(f"Training data path does not exist: {data_path}")

    full_df, full_stats = clean_and_map_dataframe(raw_df)
    class_counts = full_df["label"].value_counts()
    can_stratify = bool((class_counts >= 3).all())

    tr_df, temp_df = train_test_split(
        full_df,
        test_size=0.30,
        random_state=random_state,
        stratify=full_df["label"] if can_stratify else None,
    )
    temp_counts = temp_df["label"].value_counts()
    can_stratify_temp = bool((temp_counts >= 2).all())
    va_df, te_df = train_test_split(
        temp_df,
        test_size=0.50,
        random_state=random_state,
        stratify=temp_df["label"] if can_stratify_temp else None,
    )
    dataset_info = {
        "source": str(data_path),
        "split_strategy": "stratified_70_15_15" if can_stratify else "random_70_15_15",
        "full_stats": full_stats,
        "cross_split_overlap": 0,
    }
    return tr_df.reset_index(drop=True), va_df.reset_index(drop=True), te_df.reset_index(drop=True), dataset_info


def build_feature_union() -> FeatureUnion:
    """Build combined Word TF-IDF + Char-WB TF-IDF + scaled SMS indicator features."""
    return FeatureUnion(
        [
            (
                "word_tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    max_features=4000,
                    lowercase=True,
                    token_pattern=r"(?u)\b\w+\b",
                ),
            ),
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(2, 5),
                    sublinear_tf=True,
                    max_features=6000,
                    lowercase=True,
                ),
            ),
            (
                "sms_indicators",
                Pipeline(
                    [
                        ("extract", SmsIndicatorTransformer()),
                        ("scale", MaxAbsScaler()),
                    ]
                ),
            ),
        ]
    )


def build_candidate_pipelines(min_class_count: int) -> Dict[str, Pipeline]:
    """Construct candidate Scikit-learn classification pipelines."""
    cv_folds = max(2, min(3, min_class_count))
    return {
        "logistic_regression_balanced": Pipeline(
            [
                ("features", build_feature_union()),
                (
                    "classifier",
                    LogisticRegression(
                        C=3.0,
                        max_iter=2000,
                        class_weight="balanced",
                        random_state=42,
                    ),
                ),
            ]
        ),
        "multinomial_nb": Pipeline(
            [
                ("features", build_feature_union()),
                ("classifier", MultinomialNB(alpha=0.25)),
            ]
        ),
        "calibrated_linear_svm": Pipeline(
            [
                ("features", build_feature_union()),
                (
                    "classifier",
                    CalibratedClassifierCV(
                        estimator=LinearSVC(
                            C=1.0,
                            class_weight="balanced",
                            max_iter=5000,
                            random_state=42,
                        ),
                        method="sigmoid",
                        cv=cv_folds,
                    ),
                ),
            ]
        ),
    }


def evaluate_predictions(
    y_true: List[str],
    y_pred: List[str],
    y_proba: Optional[np.ndarray],
    classes: List[str],
) -> Dict[str, Any]:
    """Compute comprehensive fraud-focused metrics without relying solely on accuracy."""
    present_labels = [c for c in UNIFIED_CLASSES if c in set(y_true) | set(classes)]
    acc = float(accuracy_score(y_true, y_pred))
    prec_macro, rec_macro, f1_macro, _ = precision_recall_fscore_support(
        y_true, y_pred, labels=present_labels, average="macro", zero_division=0
    )
    _, _, f1_weighted, _ = precision_recall_fscore_support(
        y_true, y_pred, labels=present_labels, average="weighted", zero_division=0
    )
    report = classification_report(
        y_true, y_pred, labels=present_labels, output_dict=True, zero_division=0
    )
    cm = confusion_matrix(y_true, y_pred, labels=present_labels).tolist()

    scam_recall = float(report.get("Scam", {}).get("recall", 0.0))
    phishing_recall = float(report.get("Phishing", {}).get("recall", 0.0))

    # False positive rate on Legitimate messages flagged as risky (Spam/Scam/Phishing)
    legit_indices = [i for i, y in enumerate(y_true) if y == "Legitimate"]
    if legit_indices:
        fp_legit = sum(1 for i in legit_indices if y_pred[i] != "Legitimate")
        legit_fpr = float(fp_legit / len(legit_indices))
    else:
        legit_fpr = 0.0

    roc_auc_macro: Optional[float] = None
    if y_proba is not None and len(set(y_true)) >= 2 and set(y_true).issubset(set(classes)):
        try:
            roc_labels = sorted(set(y_true))
            class_idx = [classes.index(c) for c in roc_labels]
            aligned_proba = y_proba[:, class_idx]
            if len(roc_labels) == 2:
                roc_auc_macro = float(
                    roc_auc_score([1 if y == roc_labels[1] else 0 for y in y_true], aligned_proba[:, 1])
                )
            else:
                row_sums = aligned_proba.sum(axis=1, keepdims=True)
                row_sums[row_sums == 0] = 1.0
                roc_auc_macro = float(
                    roc_auc_score(
                        y_true,
                        aligned_proba / row_sums,
                        labels=roc_labels,
                        multi_class="ovr",
                        average="macro",
                    )
                )
        except ValueError:
            roc_auc_macro = None

    return {
        "accuracy": round(acc, 4),
        "precision_macro": round(float(prec_macro), 4),
        "recall_macro": round(float(rec_macro), 4),
        "macro_f1": round(float(f1_macro), 4),
        "weighted_f1": round(float(f1_weighted), 4),
        "scam_recall": round(scam_recall, 4),
        "phishing_recall": round(phishing_recall, 4),
        "legitimate_false_positive_rate": round(legit_fpr, 4),
        "roc_auc_ovr_macro": round(roc_auc_macro, 4) if roc_auc_macro is not None else None,
        "labels": present_labels,
        "confusion_matrix": cm,
        "classification_report": report,
    }


def train_and_evaluate(
    data_path: Path = DEFAULT_DATASETS_DIR,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    model_version: str = CLASSIFIER_MODEL_VERSION,
) -> Dict[str, Any]:
    """Train candidate models, select winner on validation, evaluate on test, and save artifacts."""
    output_dir.mkdir(parents=True, exist_ok=True)
    tr_df, va_df, te_df, dataset_info = load_splits_from_path(data_path)

    X_train = tr_df["text"].tolist()
    y_train = tr_df["label"].tolist()
    X_val = va_df["text"].tolist()
    y_val = va_df["label"].tolist()
    X_test = te_df["text"].tolist()
    y_test = te_df["label"].tolist()

    min_class_count = int(pd.Series(y_train).value_counts().min())
    candidates = build_candidate_pipelines(min_class_count=min_class_count)

    val_benchmarks: Dict[str, Dict[str, Any]] = {}
    best_name = ""
    best_score = (-1.0, -1.0, -1.0)
    best_pipeline: Optional[Pipeline] = None

    for name, pipe in candidates.items():
        pipe.fit(X_train, y_train)
        val_pred = pipe.predict(X_val).tolist()
        val_proba = pipe.predict_proba(X_val)
        classes = pipe.named_steps["classifier"].classes_.tolist()
        metrics = evaluate_predictions(y_val, val_pred, val_proba, classes)
        val_benchmarks[name] = {
            "accuracy": metrics["accuracy"],
            "macro_f1": metrics["macro_f1"],
            "scam_recall": metrics["scam_recall"],
            "phishing_recall": metrics["phishing_recall"],
            "legitimate_false_positive_rate": metrics["legitimate_false_positive_rate"],
            "roc_auc_ovr_macro": metrics["roc_auc_ovr_macro"],
        }
        # Rank primarily by Macro F1, then Scam Recall, then Accuracy
        score_tuple = (metrics["macro_f1"], metrics["scam_recall"], metrics["accuracy"])
        if score_tuple > best_score:
            best_score = score_tuple
            best_name = name
            best_pipeline = pipe

    assert best_pipeline is not None
    test_pred = best_pipeline.predict(X_test).tolist()
    test_proba = best_pipeline.predict_proba(X_test)
    model_classes = best_pipeline.named_steps["classifier"].classes_.tolist()
    test_metrics = evaluate_predictions(y_test, test_pred, test_proba, model_classes)

    bundle_path = output_dir / "sms_classifier_bundle.joblib"
    bundle = {
        "pipeline": best_pipeline,
        "classes": model_classes,
        "model_version": model_version,
        "algorithm": best_name,
        "feature_names_indicators": SmsIndicatorTransformer.FEATURE_NAMES,
        "project_label_mapping": PROJECT_TO_UNIFIED_LABEL,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    joblib.dump(bundle, bundle_path)
    artifact_sha256 = _compute_sha256(bundle_path)

    evaluation_report = {
        "model_name": "LoanShield SMS Spam & Fraud Classifier",
        "model_version": model_version,
        "selected_algorithm": best_name,
        "classes": model_classes,
        "project_label_mapping": PROJECT_TO_UNIFIED_LABEL,
        "dataset_info": dataset_info,
        "split_sizes": {
            "train": len(tr_df),
            "val": len(va_df),
            "test": len(te_df),
        },
        "class_distribution": {
            "train": pd.Series(y_train).value_counts().to_dict(),
            "val": pd.Series(y_val).value_counts().to_dict(),
            "test": pd.Series(y_test).value_counts().to_dict(),
        },
        "validation_comparison": val_benchmarks,
        "test_metrics": test_metrics,
        "limitations": [
            "Trained on synthetic multilingual SMS datasets from ml/datasets after deduplicating repeated templates (303 unique messages total).",
            "The Legitimate class contains relatively few unique examples (13 train / 5 val / 5 test), so real-world bank transactional SMS evaluation is recommended before high-stakes automated blocking.",
            "Metrics reflect held-out synthetic split performance and are not extrapolated to unseen carrier traffic.",
        ],
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
    }

    report_path = output_dir / "classifier_evaluation.json"
    report_path.write_text(json.dumps(evaluation_report, indent=2, ensure_ascii=False), encoding="utf-8")

    metadata = {
        "model_name": "LoanShield SMS Spam & Fraud Classifier",
        "model_version": model_version,
        "selected_algorithm": best_name,
        "artifact_filename": bundle_path.name,
        "artifact_sha256": artifact_sha256,
        "classes": model_classes,
        "project_label_mapping": PROJECT_TO_UNIFIED_LABEL,
        "test_summary": {
            "accuracy": test_metrics["accuracy"],
            "macro_f1": test_metrics["macro_f1"],
            "scam_recall": test_metrics["scam_recall"],
            "phishing_recall": test_metrics["phishing_recall"],
            "roc_auc_ovr_macro": test_metrics["roc_auc_ovr_macro"],
        },
        "created_at": evaluation_report["evaluated_at"],
    }
    metadata_path = output_dir / "sms_classifier_metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8")

    return evaluation_report


def main() -> None:
    parser = argparse.ArgumentParser(description="Train LoanShield Scikit-learn SMS classifier.")
    parser.add_argument(
        "--data-path",
        type=Path,
        default=DEFAULT_DATASETS_DIR,
        help="Path to datasets directory (containing train/val/test.csv) or a single CSV file.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Output directory for serialized model bundle, metadata, and evaluation report.",
    )
    args = parser.parse_args()
    report = train_and_evaluate(data_path=args.data_path, output_dir=args.output_dir)
    print(
        json.dumps(
            {
                "selected_algorithm": report["selected_algorithm"],
                "split_sizes": report["split_sizes"],
                "validation_comparison": report["validation_comparison"],
                "test_accuracy": report["test_metrics"]["accuracy"],
                "test_macro_f1": report["test_metrics"]["macro_f1"],
                "test_scam_recall": report["test_metrics"]["scam_recall"],
                "test_phishing_recall": report["test_metrics"]["phishing_recall"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
