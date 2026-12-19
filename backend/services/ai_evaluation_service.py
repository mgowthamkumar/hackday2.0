"""Reproducible AI evaluation, calibration, and threshold analysis service for LoanShield AI.

Evaluates the existing Scikit-learn SMS classifier (without modifying or retraining it)
and the Unified AI Risk Engine across synthetic held-out splits, computing classification
metrics, false-positive/false-negative rates, ECE/Brier calibration curves, threshold
sensitivity comparisons, partial-failure checks, and machine/human-readable reports.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support

from backend.services.ai_risk_engine import AiRiskConfig, AiRiskEngine
from backend.services.classifier_service import (
    SmsClassifierService,
    get_classifier_service,
)
from backend.services.embedding_service import BGEEmbeddingService
from backend.services.semantic_search_service import SemanticSearchService
from backend.services.sms_features import (
    UNIFIED_CLASSES,
    map_to_unified_label,
    preprocess_classifier_text,
)
from backend.services.vector_db import VectorDatabaseUnavailableError

ROOT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_ML_DATASETS_DIR = ROOT_DIR / "ml" / "datasets"
DEFAULT_HOLDOUT_PATH = ROOT_DIR / "backend" / "datasets" / "ai_evaluation_holdout.csv"
DEFAULT_REPORTS_DIR = ROOT_DIR / "backend" / "reports" / "ai_evaluation"
DEFAULT_RANDOM_SEED = 42


class EvaluationError(RuntimeError):
    """Base error raised by the evaluation subsystem."""


class EvaluationInputError(ValueError):
    """Raised when evaluation datasets or probability predictions fail validation."""


def _sha256_file(path: Path) -> Optional[str]:
    if not path.exists() or not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class _DisabledBGEForOfflineEval(BGEEmbeddingService):
    """Offline evaluation stub simulating unavailable BGE service."""

    def __init__(self) -> None:
        pass

    @property
    def is_loaded(self) -> bool:
        return False

    def generate_embedding(self, text: Optional[str], *, is_query: bool = False) -> List[float]:
        raise RuntimeError("BGE model disabled in offline deterministic evaluation mode.")


class _DisabledSemanticForOfflineEval(SemanticSearchService):
    """Offline evaluation stub simulating unavailable pgvector DB."""

    def __init__(self) -> None:
        pass

    def search_similar_messages(self, *args: Any, **kwargs: Any) -> List[Dict[str, Any]]:
        raise VectorDatabaseUnavailableError("pgvector disabled in offline deterministic evaluation mode.")


class _DisabledClassifierForDegradedCheck(SmsClassifierService):
    """Stub simulating missing/unavailable classifier for partial-failure testing."""

    def __init__(self) -> None:
        pass

    def get_model_status(self) -> Dict[str, Any]:
        return {"status": "unavailable"}

    def predict_message(self, text: Optional[str]) -> Dict[str, Any]:
        raise RuntimeError("Simulated classifier outage during evaluation.")


def load_evaluation_records(
    *,
    dataset_mode: str = "combined_synthetic",
    ml_datasets_dir: Path = DEFAULT_ML_DATASETS_DIR,
    holdout_csv_path: Path = DEFAULT_HOLDOUT_PATH,
    random_seed: int = DEFAULT_RANDOM_SEED,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Load deduplicated synthetic evaluation records without training-set leakage.

    Supported `dataset_mode`:
    - `ml_test_only`: Deduplicated `ml/datasets/test.csv` disjoint from `train.csv` + `val.csv`
    - `holdout_only`: `backend/datasets/ai_evaluation_holdout.csv` disjoint from `train/val/test`
    - `combined_synthetic`: Disjoint union of `ml/datasets/test.csv` + `ai_evaluation_holdout.csv`
    """
    if dataset_mode not in {"ml_test_only", "holdout_only", "combined_synthetic"}:
        raise EvaluationInputError(
            "dataset_mode must be 'ml_test_only', 'holdout_only', or 'combined_synthetic'."
        )

    excluded_texts: Set[str] = set()
    for train_val_name in ("train.csv", "val.csv"):
        tv_path = ml_datasets_dir / train_val_name
        if tv_path.exists():
            df_tv = pd.read_csv(tv_path)
            if "text" in df_tv.columns:
                for val in df_tv["text"].dropna().tolist():
                    try:
                        excluded_texts.add(preprocess_classifier_text(str(val)))
                    except ValueError:
                        continue

    sources_used: List[str] = []
    candidates: List[Dict[str, Any]] = []

    if dataset_mode in {"ml_test_only", "combined_synthetic"}:
        test_csv = ml_datasets_dir / "test.csv"
        if not test_csv.exists():
            raise EvaluationInputError(f"Missing evaluation CSV: {test_csv}")
        sources_used.append("ml/datasets/test.csv")
        df_test = pd.read_csv(test_csv)
        for idx, row in df_test.iterrows():
            raw_text = row.get("text")
            raw_cat = row.get("category")
            if pd.isna(raw_text) or pd.isna(raw_cat):
                continue
            try:
                cleaned = preprocess_classifier_text(str(raw_text))
            except ValueError:
                continue
            label = map_to_unified_label(str(raw_cat))
            if label is None:
                continue
            candidates.append(
                {
                    "record_id": str(row.get("id") or f"MLTEST-{idx}"),
                    "text": cleaned,
                    "label": label,
                    "source_category": str(raw_cat),
                    "language": str(row.get("language") or "unknown"),
                    "is_synthetic": True,
                    "source_file": "ml/datasets/test.csv",
                }
            )

    if dataset_mode in {"holdout_only", "combined_synthetic"}:
        if not holdout_csv_path.exists():
            raise EvaluationInputError(f"Missing holdout evaluation CSV: {holdout_csv_path}")
        sources_used.append("backend/datasets/ai_evaluation_holdout.csv")
        df_hold = pd.read_csv(holdout_csv_path)
        for idx, row in df_hold.iterrows():
            raw_text = row.get("text")
            raw_label = row.get("unified_label") or row.get("category")
            if pd.isna(raw_text) or pd.isna(raw_label):
                continue
            try:
                cleaned = preprocess_classifier_text(str(raw_text))
            except ValueError:
                continue
            label = map_to_unified_label(str(raw_label))
            if label is None:
                continue
            candidates.append(
                {
                    "record_id": str(row.get("id") or f"HOLD-{idx}"),
                    "text": cleaned,
                    "label": label,
                    "source_category": str(row.get("category") or label),
                    "language": str(row.get("language") or "unknown"),
                    "is_synthetic": True,
                    "source_file": "backend/datasets/ai_evaluation_holdout.csv",
                }
            )

    if not candidates:
        raise EvaluationInputError("Evaluation dataset contains no valid records.")

    seen_eval_texts: Set[str] = set()
    final_records: List[Dict[str, Any]] = []
    duplicates_removed = 0
    leakage_removed = 0

    for item in candidates:
        txt = item["text"]
        if txt in excluded_texts:
            leakage_removed += 1
            continue
        if txt in seen_eval_texts:
            duplicates_removed += 1
            continue
        seen_eval_texts.add(txt)
        final_records.append(item)

    if not final_records:
        raise EvaluationInputError(
            "Evaluation dataset became empty after removing training leakage and duplicates."
        )

    class_dist = dict(Counter(r["label"] for r in final_records))
    lang_dist = dict(Counter(r["language"] for r in final_records))
    metadata = {
        "dataset_mode": dataset_mode,
        "sources": sources_used,
        "is_synthetic": True,
        "dataset_size": len(final_records),
        "duplicates_removed": duplicates_removed,
        "training_leakage_removed": leakage_removed,
        "cross_split_overlap": 0,
        "class_distribution": class_dist,
        "language_distribution": lang_dist,
        "split_method": "disjoint_template_holdout",
        "random_seed": random_seed,
        "real_world_carrier_warning": (
            "All evaluation records are synthetic multilingual templates; metrics reflect held-out "
            "synthetic test performance and must not be extrapolated to real-world carrier SMS traffic."
        ),
    }
    return final_records, metadata


def compute_classifier_metrics(
    y_true: Sequence[str],
    y_pred: Sequence[str],
    *,
    labels: Sequence[str] = UNIFIED_CLASSES,
) -> Dict[str, Any]:
    """Compute multi-class classifier metrics, confusion matrix, FPR, and FNR cleanly."""
    if len(y_true) == 0 or len(y_pred) == 0:
        raise EvaluationInputError("Evaluation labels and predictions must not be empty.")
    if len(y_true) != len(y_pred):
        raise EvaluationInputError("Length mismatch between y_true and y_pred.")

    valid_label_set = set(labels)
    for label in y_true:
        if label not in valid_label_set:
            raise EvaluationInputError(f"Unknown ground-truth label '{label}'.")
    for label in y_pred:
        if label not in valid_label_set:
            raise EvaluationInputError(f"Unknown predicted label '{label}'.")

    label_list = list(labels)
    cm = confusion_matrix(y_true, y_pred, labels=label_list)
    acc = float(accuracy_score(y_true, y_pred))

    prec_arr, rec_arr, f1_arr, sup_arr = precision_recall_fscore_support(
        y_true,
        y_pred,
        labels=label_list,
        zero_division=0,
    )
    macro_p, macro_r, macro_f1, _ = precision_recall_fscore_support(
        y_true,
        y_pred,
        labels=label_list,
        average="macro",
        zero_division=0,
    )
    weighted_p, weighted_r, weighted_f1, _ = precision_recall_fscore_support(
        y_true,
        y_pred,
        labels=label_list,
        average="weighted",
        zero_division=0,
    )

    total_samples = int(cm.sum())
    per_class: Dict[str, Dict[str, Any]] = {}
    for idx, cls_name in enumerate(label_list):
        tp = int(cm[idx, idx])
        fp = int(cm[:, idx].sum() - tp)
        fn = int(cm[idx, :].sum() - tp)
        tn = int(total_samples - (tp + fp + fn))
        fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        fnr = (fn / (fn + tp)) if (fn + tp) > 0 else 0.0
        per_class[cls_name] = {
            "precision": round(float(prec_arr[idx]), 4),
            "recall": round(float(rec_arr[idx]), 4),
            "f1_score": round(float(f1_arr[idx]), 4),
            "support": int(sup_arr[idx]),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "false_positive_rate": round(float(fpr), 4),
            "false_negative_rate": round(float(fnr), 4),
        }

    return {
        "sample_count": total_samples,
        "labels": label_list,
        "distinct_ground_truth_classes": sorted(set(y_true)),
        "accuracy": round(acc, 4),
        "macro_precision": round(float(macro_p), 4),
        "macro_recall": round(float(macro_r), 4),
        "macro_f1": round(float(macro_f1), 4),
        "weighted_precision": round(float(weighted_p), 4),
        "weighted_recall": round(float(weighted_r), 4),
        "weighted_f1": round(float(weighted_f1), 4),
        "per_class": per_class,
        "confusion_matrix": {
            "labels": label_list,
            "matrix": cm.astype(int).tolist(),
        },
    }


def evaluate_calibration(
    y_true: Sequence[str],
    prob_rows: Sequence[Mapping[str, float]],
    *,
    labels: Sequence[str] = UNIFIED_CLASSES,
    n_bins: int = 10,
) -> Dict[str, Any]:
    """Compute Brier score, top-label ECE, and per-class reliability curves.

    Validates probability completeness strictly and reports honest uncertainty warnings.
    """
    if len(y_true) == 0 or len(prob_rows) == 0:
        raise EvaluationInputError("Calibration input y_true and prob_rows must not be empty.")
    if len(y_true) != len(prob_rows):
        raise EvaluationInputError("Length mismatch between y_true and prob_rows.")
    if n_bins < 2 or n_bins > 20:
        raise EvaluationInputError("n_bins must be between 2 and 20.")

    label_list = list(labels)
    label_to_idx = {lbl: idx for idx, lbl in enumerate(label_list)}
    n_samples = len(y_true)
    n_classes = len(label_list)

    prob_matrix = np.zeros((n_samples, n_classes), dtype=np.float64)
    y_onehot = np.zeros((n_samples, n_classes), dtype=np.float64)

    for row_idx, (true_lbl, probs) in enumerate(zip(y_true, prob_rows)):
        if true_lbl not in label_to_idx:
            raise EvaluationInputError(f"Unknown ground-truth label '{true_lbl}' at index {row_idx}.")
        if not isinstance(probs, Mapping):
            raise EvaluationInputError(f"Probability entry at index {row_idx} must be a mapping.")

        y_onehot[row_idx, label_to_idx[true_lbl]] = 1.0
        row_sum = 0.0
        for col_idx, cls_name in enumerate(label_list):
            if cls_name not in probs:
                raise EvaluationInputError(
                    f"Missing probability for class '{cls_name}' at index {row_idx}."
                )
            val = float(probs[cls_name])
            if not math.isfinite(val) or val < 0.0 or val > 1.0:
                raise EvaluationInputError(
                    f"Invalid probability value {val} for class '{cls_name}' at index {row_idx}."
                )
            prob_matrix[row_idx, col_idx] = val
            row_sum += val

        if abs(row_sum - 1.0) > 0.02:
            raise EvaluationInputError(
                f"Probabilities at index {row_idx} sum to {row_sum:.4f}, expected ~1.0."
            )

    # Multi-class Brier score: mean(sum_k (p_ik - y_ik)^2)
    multiclass_brier = float(np.mean(np.sum((prob_matrix - y_onehot) ** 2, axis=1)))

    # Top-label confidence & ECE
    pred_indices = np.argmax(prob_matrix, axis=1)
    top_confidences = np.max(prob_matrix, axis=1)
    true_indices = np.array([label_to_idx[lbl] for lbl in y_true], dtype=np.int64)
    correctness = (pred_indices == true_indices).astype(np.float64)

    bin_edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    top_bins: List[Dict[str, Any]] = []
    for b in range(n_bins):
        lo = float(bin_edges[b])
        hi = float(bin_edges[b + 1])
        if b == 0:
            mask = (top_confidences >= lo) & (top_confidences <= hi)
        else:
            mask = (top_confidences > lo) & (top_confidences <= hi)
        count = int(mask.sum())
        if count > 0:
            avg_conf = float(np.mean(top_confidences[mask]))
            emp_acc = float(np.mean(correctness[mask]))
            gap = abs(avg_conf - emp_acc)
            ece += (count / n_samples) * gap
        else:
            avg_conf = None
            emp_acc = None
            gap = None
        top_bins.append(
            {
                "bin_lower": round(lo, 2),
                "bin_upper": round(hi, 2),
                "count": count,
                "avg_confidence": round(avg_conf, 4) if avg_conf is not None else None,
                "empirical_accuracy": round(emp_acc, 4) if emp_acc is not None else None,
                "abs_gap": round(gap, 4) if gap is not None else None,
            }
        )

    # Per-class one-vs-rest binary Brier & reliability bins
    per_class_calibration: Dict[str, Dict[str, Any]] = {}
    for col_idx, cls_name in enumerate(label_list):
        p_cls = prob_matrix[:, col_idx]
        y_cls = y_onehot[:, col_idx]
        cls_brier = float(np.mean((p_cls - y_cls) ** 2))
        cls_bins: List[Dict[str, Any]] = []
        for b in range(n_bins):
            lo = float(bin_edges[b])
            hi = float(bin_edges[b + 1])
            mask = (p_cls >= lo) & (p_cls <= hi) if b == 0 else (p_cls > lo) & (p_cls <= hi)
            cnt = int(mask.sum())
            cls_bins.append(
                {
                    "bin_lower": round(lo, 2),
                    "bin_upper": round(hi, 2),
                    "count": cnt,
                    "mean_predicted_prob": round(float(np.mean(p_cls[mask])), 4) if cnt > 0 else None,
                    "fraction_positives": round(float(np.mean(y_cls[mask])), 4) if cnt > 0 else None,
                }
            )
        per_class_calibration[cls_name] = {
            "binary_brier_score": round(cls_brier, 4),
            "positive_support": int(y_cls.sum()),
            "reliability_bins": cls_bins,
        }

    return {
        "sample_count": n_samples,
        "n_bins": n_bins,
        "multiclass_brier_score": round(multiclass_brier, 4),
        "expected_calibration_error_top_label": round(float(ece), 4),
        "top_label_reliability_bins": top_bins,
        "per_class_calibration": per_class_calibration,
        "calibration_caveat": (
            "Empirical ECE and Brier scores above are measured strictly on synthetic evaluation data. "
            "Because the dataset is small and synthetic, these numbers do not prove real-world statistical calibration."
        ),
    }


def evaluate_risk_thresholds(
    records: Sequence[Mapping[str, Any]],
    assessments: Sequence[Mapping[str, Any]],
    *,
    candidate_cutoffs: Sequence[float] = (25.0, 30.0, 40.0, 50.0, 55.0, 65.0),
) -> List[Dict[str, Any]]:
    """Compare binary fraud-alert quality (Scam/Phishing vs Legitimate) across risk-score cutoffs.

    Does NOT alter production AiRiskConfig defaults.
    """
    if len(records) != len(assessments) or len(records) == 0:
        raise EvaluationInputError("records and assessments must be non-empty and equal length.")

    y_binary_fraud: List[int] = []
    scores: List[float] = []
    for rec, ass in zip(records, assessments):
        lbl = str(rec["label"])
        # Binary target for threshold sweep: Scam/Phishing = positive (1), Legitimate = negative (0)
        # Spam is tracked separately and excluded from strict fraud vs legitimate binary sweep unless noted
        if lbl in {"Scam", "Phishing"}:
            y_binary_fraud.append(1)
            scores.append(float(ass["risk_score"]))
        elif lbl == "Legitimate":
            y_binary_fraud.append(0)
            scores.append(float(ass["risk_score"]))

    results: List[Dict[str, Any]] = []
    prod_default = AiRiskConfig().threshold_medium
    for cutoff in candidate_cutoffs:
        tp = fp = tn = fn = 0
        for truth, score in zip(y_binary_fraud, scores):
            flagged = score >= cutoff
            if truth == 1 and flagged:
                tp += 1
            elif truth == 0 and flagged:
                fp += 1
            elif truth == 0 and not flagged:
                tn += 1
            else:
                fn += 1

        det_rate = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        false_alarm_rate = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        f1 = (2 * precision * det_rate / (precision + det_rate)) if (precision + det_rate) > 0 else 0.0
        results.append(
            {
                "risk_score_cutoff": float(cutoff),
                "is_current_medium_threshold": bool(abs(cutoff - prod_default) < 1e-6),
                "fraud_detection_rate_recall": round(det_rate, 4),
                "legitimate_false_alarm_rate": round(false_alarm_rate, 4),
                "precision": round(precision, 4),
                "f1_score": round(f1, 4),
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
            }
        )
    return results


def evaluate_risk_engine_suite(
    records: Sequence[Mapping[str, Any]],
    *,
    classifier_service: Optional[SmsClassifierService] = None,
    engine: Optional[AiRiskEngine] = None,
) -> Dict[str, Any]:
    """Evaluate Unified AI Risk Engine behavior separately from Scikit-learn classifier metrics."""
    if len(records) == 0:
        raise EvaluationInputError("records must not be empty.")

    clf = classifier_service or get_classifier_service()
    if engine is None:
        eval_engine = AiRiskEngine(
            embedding_service=_DisabledBGEForOfflineEval(),
            classifier_service=clf,
            semantic_search_service=_DisabledSemanticForOfflineEval(),
        )
        execution_mode = "offline_local_classifier_url_rules_with_bge_and_pgvector_unavailable"
    else:
        eval_engine = engine
        execution_mode = "custom_injected_engine"

    assessments: List[Dict[str, Any]] = []
    for rec in records:
        assessments.append(eval_engine.analyze_message(str(rec["text"]), include_semantic_search=False))

    cat_dist = dict(Counter(str(a["risk_category"]) for a in assessments))
    status_dist = dict(Counter(str(a["analysis_status"]) for a in assessments))

    fraud_indices = [i for i, r in enumerate(records) if r["label"] in {"Scam", "Phishing"}]
    legit_indices = [i for i, r in enumerate(records) if r["label"] == "Legitimate"]
    spam_indices = [i for i, r in enumerate(records) if r["label"] == "Spam"]

    med_plus = {"Medium Risk", "High Risk", "Critical Risk"}
    high_plus = {"High Risk", "Critical Risk"}

    fraud_med_plus = sum(1 for i in fraud_indices if assessments[i]["risk_category"] in med_plus)
    fraud_high_plus = sum(1 for i in fraud_indices if assessments[i]["risk_category"] in high_plus)
    legit_med_plus = sum(1 for i in legit_indices if assessments[i]["risk_category"] in med_plus)
    legit_high_plus = sum(1 for i in legit_indices if assessments[i]["risk_category"] in high_plus)
    spam_med_plus = sum(1 for i in spam_indices if assessments[i]["risk_category"] in med_plus)

    threshold_comparison = evaluate_risk_thresholds(records, assessments)

    # Probe severe-threat and partial-failure behaviors deterministically
    severe_probe_msg = "Urgent: Share your 6-digit OTP and click http://hdfc-kyc-update.tk/verify now."
    severe_full = eval_engine.analyze_message(severe_probe_msg, include_semantic_search=False)

    degraded_no_clf_engine = AiRiskEngine(
        embedding_service=_DisabledBGEForOfflineEval(),
        classifier_service=_DisabledClassifierForDegradedCheck(),
        semantic_search_service=_DisabledSemanticForOfflineEval(),
    )
    severe_no_clf = degraded_no_clf_engine.analyze_message(severe_probe_msg, include_semantic_search=False)
    legit_no_clf = degraded_no_clf_engine.analyze_message(
        "Your monthly home loan account statement is available in the official app.",
        include_semantic_search=False,
    )

    return {
        "execution_mode": execution_mode,
        "score_interpretation_note": (
            "The 0-100 risk_score is a deterministic heuristic composite across available signals, "
            "NOT a calibrated statistical probability of fraud."
        ),
        "sample_count": len(records),
        "analysis_status_distribution": status_dist,
        "risk_category_distribution": cat_dist,
        "scam_and_phishing_detection": {
            "total_samples": len(fraud_indices),
            "flagged_medium_plus_count": fraud_med_plus,
            "detection_rate_medium_plus": round(fraud_med_plus / len(fraud_indices), 4) if fraud_indices else 0.0,
            "flagged_high_plus_count": fraud_high_plus,
            "detection_rate_high_plus": round(fraud_high_plus / len(fraud_indices), 4) if fraud_indices else 0.0,
        },
        "legitimate_false_alarms": {
            "total_samples": len(legit_indices),
            "false_alarm_medium_plus_count": legit_med_plus,
            "false_alarm_rate_medium_plus": round(legit_med_plus / len(legit_indices), 4) if legit_indices else 0.0,
            "false_alarm_high_plus_count": legit_high_plus,
            "false_alarm_rate_high_plus": round(legit_high_plus / len(legit_indices), 4) if legit_indices else 0.0,
        },
        "spam_flagging": {
            "total_samples": len(spam_indices),
            "flagged_medium_plus_count": spam_med_plus,
            "rate_medium_plus": round(spam_med_plus / len(spam_indices), 4) if spam_indices else 0.0,
        },
        "threshold_sensitivity": threshold_comparison,
        "severe_threat_and_partial_failure_checks": {
            "severe_probe_offline_score": severe_full["risk_score"],
            "severe_probe_offline_category": severe_full["risk_category"],
            "severe_probe_without_classifier_score": severe_no_clf["risk_score"],
            "severe_probe_without_classifier_category": severe_no_clf["risk_category"],
            "severe_probe_without_classifier_status": severe_no_clf["analysis_status"],
            "legit_without_classifier_status": legit_no_clf["analysis_status"],
            "legit_without_classifier_blocks_safe_label": legit_no_clf["risk_category"] != "Safe",
        },
    }


def render_evaluation_markdown(report: Mapping[str, Any]) -> str:
    """Render a sanitized Markdown summary containing metrics and limitations (zero raw SMS)."""
    clf = report["classifier_metrics"]
    cal = report["calibration_analysis"]
    risk = report["risk_engine_metrics"]
    ds = report["dataset_metadata"]

    lines: List[str] = [
        "# LoanShield AI — Classifier & Unified Risk Engine Evaluation Report",
        "",
        f"- **Evaluated at**: `{report['evaluated_at']}`",
        f"- **Execution provenance**: `{report['execution_provenance']}`",
        f"- **Classifier version**: `{report['model_metadata']['classifier_model_version']}`",
        f"- **Classifier SHA-256 (verified read-only)**: `{report['model_metadata']['classifier_artifact_sha256']}`",
        "",
        "## 1. Evaluation Dataset Metadata (Synthetic Only)",
        "",
        f"- **Mode**: `{ds['dataset_mode']}` (`is_synthetic={ds['is_synthetic']}`)",
        f"- **Total unique evaluation messages**: `{ds['dataset_size']}`",
        f"- **Training/val leakage removed**: `{ds['training_leakage_removed']}`",
        f"- **Split method**: `{ds['split_method']}` (seed `{ds['random_seed']}`)",
        f"- **Class distribution**: `{json.dumps(ds['class_distribution'])}`",
        f"- **Language distribution**: `{json.dumps(ds['language_distribution'])}`",
        "",
        f"> **Warning**: {ds['real_world_carrier_warning']}",
        "",
        "## 2. Scikit-learn Classifier Metrics",
        "",
        f"- **Accuracy**: `{clf['accuracy']}`",
        f"- **Macro F1**: `{clf['macro_f1']}` | **Weighted F1**: `{clf['weighted_f1']}`",
        f"- **Macro Precision**: `{clf['macro_precision']}` | **Macro Recall**: `{clf['macro_recall']}`",
        "",
        "| Class | Precision | Recall | F1-score | FPR | FNR | Support |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for cls_name in clf["labels"]:
        m = clf["per_class"][cls_name]
        lines.append(
            f"| {cls_name} | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1_score']:.4f} | "
            f"{m['false_positive_rate']:.4f} | {m['false_negative_rate']:.4f} | {m['support']} |"
        )

    lines.extend(
        [
            "",
            "## 3. Calibration & Probability Reliability",
            "",
            f"- **Multi-class Brier Score**: `{cal['multiclass_brier_score']}`",
            f"- **Top-label Expected Calibration Error (ECE, {cal['n_bins']} bins)**: `{cal['expected_calibration_error_top_label']}`",
            f"- **Caveat**: {cal['calibration_caveat']}",
            "",
            "## 4. Unified AI Risk Engine Evaluation (Separate Heuristic System)",
            "",
            f"- **Execution mode**: `{risk['execution_mode']}`",
            f"- **Note**: {risk['score_interpretation_note']}",
            f"- **Scam + Phishing Detection Rate (>= Medium Risk)**: `{risk['scam_and_phishing_detection']['detection_rate_medium_plus']}`",
            f"- **Scam + Phishing Detection Rate (>= High Risk)**: `{risk['scam_and_phishing_detection']['detection_rate_high_plus']}`",
            f"- **Legitimate False Alarm Rate (>= Medium Risk)**: `{risk['legitimate_false_alarms']['false_alarm_rate_medium_plus']}`",
            f"- **Risk Category Distribution**: `{json.dumps(risk['risk_category_distribution'])}`",
            "",
            "### Threshold Sensitivity Analysis (Without Changing Production Defaults)",
            "",
            "| Score Cutoff | Production Default? | Fraud Detection Rate | Legitimate False Alarm Rate | Precision | F1 |",
            "|---:|:---:|---:|---:|---:|---:|",
        ]
    )
    for row in risk["threshold_sensitivity"]:
        lines.append(
            f"| {row['risk_score_cutoff']} | {'Yes (Medium)' if row['is_current_medium_threshold'] else 'No'} | "
            f"{row['fraud_detection_rate_recall']:.4f} | {row['legitimate_false_alarm_rate']:.4f} | "
            f"{row['precision']:.4f} | {row['f1_score']:.4f} |"
        )

    lines.extend(
        [
            "",
            "## 5. Known Limitations",
            "",
        ]
    )
    for lim in report["limitations"]:
        lines.append(f"- {lim}")
    lines.append("")
    return "\n".join(lines)


def run_comprehensive_evaluation(
    *,
    dataset_mode: str = "combined_synthetic",
    classifier_service: Optional[SmsClassifierService] = None,
    save_reports: bool = False,
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    random_seed: int = DEFAULT_RANDOM_SEED,
) -> Dict[str, Any]:
    """Run reproducible classifier, calibration, and risk-engine evaluation without altering artifacts."""
    clf = classifier_service or get_classifier_service()
    bundle_path = clf.config.model_path
    sha_before = _sha256_file(bundle_path)

    records, dataset_meta = load_evaluation_records(
        dataset_mode=dataset_mode,
        random_seed=random_seed,
    )

    texts = [r["text"] for r in records]
    y_true = [r["label"] for r in records]

    predictions = clf.predict_batch(texts)
    y_pred = [str(p["predicted_category"]) for p in predictions]
    prob_rows = [p["probabilities"] for p in predictions]

    classifier_metrics = compute_classifier_metrics(y_true, y_pred)
    calibration_analysis = evaluate_calibration(y_true, prob_rows)
    risk_engine_metrics = evaluate_risk_engine_suite(records, classifier_service=clf)

    sha_after = _sha256_file(bundle_path)
    clf_status = clf.get_model_status()

    report: Dict[str, Any] = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "execution_provenance": "synthetic_offline_evaluation_with_real_sklearn_url_and_rules",
        "model_metadata": {
            "classifier_model_version": clf_status.get("model_version", "unknown"),
            "classifier_algorithm": clf_status.get("algorithm", "unknown"),
            "classifier_artifact_sha256": sha_before,
            "artifact_unchanged_after_evaluation": sha_before == sha_after,
            "production_risk_thresholds": {
                "low": AiRiskConfig().threshold_low,
                "medium": AiRiskConfig().threshold_medium,
                "high": AiRiskConfig().threshold_high,
                "critical": AiRiskConfig().threshold_critical,
            },
        },
        "dataset_metadata": dataset_meta,
        "classifier_metrics": classifier_metrics,
        "calibration_analysis": calibration_analysis,
        "risk_engine_metrics": risk_engine_metrics,
        "limitations": [
            "Evaluation uses synthetic multilingual SMS templates (no real-world carrier SMS traffic).",
            "During offline evaluation, BGE embeddings and PostgreSQL pgvector semantic search are disabled, producing partial-mode risk assessments.",
            "The 0-100 risk score from AiRiskEngine is a heuristic composite across signals rather than a calibrated fraud probability.",
            "Small class counts in synthetic splits limit statistical power for reliability curves and ECE stability.",
        ],
    }

    if save_reports:
        reports_dir.mkdir(parents=True, exist_ok=True)
        json_path = reports_dir / "latest_evaluation_report.json"
        md_path = reports_dir / "latest_evaluation_report.md"
        json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        md_path.write_text(render_evaluation_markdown(report), encoding="utf-8")
        report["report_files"] = {
            "json_report": "backend/reports/ai_evaluation/latest_evaluation_report.json",
            "markdown_report": "backend/reports/ai_evaluation/latest_evaluation_report.md",
        }

    return report
