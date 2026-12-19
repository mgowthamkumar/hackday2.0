"""Production-ready Scikit-learn SMS spam and fraud classifier service.

Loads the serialized Scikit-learn pipeline once with SHA-256 integrity
verification, executes CPU inference using shared fraud-aware preprocessing,
and exposes clean structured outputs compatible with LoanShield AI's BGE
embedding subsystem (Implementation 1) for future risk-engine composition.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import joblib
import numpy as np

from backend.services.sms_features import (
    MAX_SMS_CHARS,
    UNIFIED_CLASSES,
    UNIFIED_TO_PROJECT_CATEGORIES,
    extract_sms_indicator_dict,
    preprocess_classifier_text,
)

logger = logging.getLogger("loanshield.sms_classifier")

ROOT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_MODELS_DIR = ROOT_DIR / "backend" / "models"
DEFAULT_BUNDLE_FILENAME = "sms_classifier_bundle.joblib"
DEFAULT_METADATA_FILENAME = "sms_classifier_metadata.json"


class ClassifierError(RuntimeError):
    """Base error raised by the Scikit-learn SMS classifier subsystem."""


class ClassifierInputError(ValueError):
    """Raised when SMS input text or batch payload fails validation."""


class ClassifierModelUnavailableError(ClassifierError):
    """Raised when model artifacts are missing, untrusted, or fail validation."""


class ClassifierArtifactIntegrityError(ClassifierModelUnavailableError):
    """Raised when serialized artifact checksum verification fails."""


def _compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass(frozen=True)
class ClassifierConfig:
    """Configuration for Scikit-learn SMS classifier artifact paths and validation."""

    model_path: Path = DEFAULT_MODELS_DIR / DEFAULT_BUNDLE_FILENAME
    metadata_path: Path = DEFAULT_MODELS_DIR / DEFAULT_METADATA_FILENAME
    max_chars: int = MAX_SMS_CHARS
    verify_checksum: bool = True

    @classmethod
    def from_env(cls) -> "ClassifierConfig":
        model_env = os.getenv("LOANSHIELD_CLASSIFIER_MODEL_PATH")
        meta_env = os.getenv("LOANSHIELD_CLASSIFIER_META_PATH")
        verify_env = os.getenv("LOANSHIELD_CLASSIFIER_VERIFY_CHECKSUM", "true").strip().lower()
        return cls(
            model_path=Path(model_env).resolve() if model_env else (DEFAULT_MODELS_DIR / DEFAULT_BUNDLE_FILENAME),
            metadata_path=Path(meta_env).resolve() if meta_env else (DEFAULT_MODELS_DIR / DEFAULT_METADATA_FILENAME),
            max_chars=MAX_SMS_CHARS,
            verify_checksum=verify_env in {"1", "true", "yes", "on"},
        )


class SmsClassifierService:
    """Thread-safe service wrapping the serialized Scikit-learn SMS classifier."""

    def __init__(self, config: Optional[ClassifierConfig] = None) -> None:
        self.config = config or ClassifierConfig.from_env()
        self._lock = threading.Lock()
        self._pipeline: Any = None
        self._classes: List[str] = []
        self._model_version: str = "unknown"
        self._algorithm: str = "unknown"
        self._integrity_verified: bool = False

    @property
    def is_loaded(self) -> bool:
        return self._pipeline is not None

    def _verify_artifact_integrity(self) -> None:
        if not self.config.model_path.exists() or not self.config.model_path.is_file():
            raise ClassifierModelUnavailableError("Classifier model artifact is missing.")

        if not self.config.verify_checksum:
            return

        if not self.config.metadata_path.exists() or not self.config.metadata_path.is_file():
            raise ClassifierArtifactIntegrityError(
                "Classifier metadata checksum file is missing; refusing to load unverified artifact."
            )

        try:
            meta = json.loads(self.config.metadata_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ClassifierArtifactIntegrityError(
                "Classifier metadata checksum file is unreadable or malformed."
            ) from exc

        expected_sha = meta.get("artifact_sha256")
        if not isinstance(expected_sha, str) or len(expected_sha) != 64:
            raise ClassifierArtifactIntegrityError(
                "Classifier metadata does not contain a valid SHA-256 digest."
            )

        actual_sha = _compute_sha256(self.config.model_path)
        if actual_sha.lower() != expected_sha.lower():
            logger.error(
                "Artifact SHA-256 mismatch for %s (expected %s, got %s).",
                self.config.model_path.name,
                expected_sha,
                actual_sha,
            )
            raise ClassifierArtifactIntegrityError(
                "Classifier artifact integrity verification failed."
            )

    def load_model(self) -> Any:
        """Load the verified Scikit-learn bundle once using double-checked locking."""
        if self._pipeline is not None:
            return self._pipeline

        with self._lock:
            if self._pipeline is not None:
                return self._pipeline

            self._verify_artifact_integrity()

            try:
                bundle = joblib.load(self.config.model_path)
            except Exception as exc:
                logger.exception("Failed to deserialize classifier model artifact.")
                raise ClassifierModelUnavailableError(
                    "Classifier artifact could not be loaded safely."
                ) from exc

            if not isinstance(bundle, dict) or "pipeline" not in bundle or "classes" not in bundle:
                raise ClassifierModelUnavailableError(
                    "Classifier artifact schema is invalid."
                )

            pipeline = bundle["pipeline"]
            classes = [str(c) for c in bundle["classes"]]
            if not hasattr(pipeline, "predict") or not hasattr(pipeline, "predict_proba"):
                raise ClassifierModelUnavailableError(
                    "Classifier pipeline does not implement predict and predict_proba."
                )
            if not set(UNIFIED_CLASSES).issubset(set(classes)):
                raise ClassifierModelUnavailableError(
                    "Classifier artifact classes do not match required unified categories."
                )

            self._pipeline = pipeline
            self._classes = classes
            self._model_version = str(bundle.get("model_version", "v1.0.0-sklearn"))
            self._algorithm = str(bundle.get("algorithm", "sklearn"))
            self._integrity_verified = self.config.verify_checksum
            logger.info(
                "Loaded SMS classifier model (version=%s, algorithm=%s).",
                self._model_version,
                self._algorithm,
            )
            return self._pipeline

    def validate_model(self) -> Dict[str, Any]:
        """Validate loaded model structure, class labels, and calibrated probability probe."""
        pipeline = self.load_model()
        probe_text = preprocess_classifier_text(
            "Instant loan approved! Pay Rs 999 processing charge at http://bit.ly/test"
        )
        probs = np.asarray(pipeline.predict_proba([probe_text]), dtype=np.float64)
        if probs.ndim != 2 or probs.shape != (1, len(self._classes)):
            raise ClassifierModelUnavailableError("Classifier probe probability shape invalid.")
        if not np.all(np.isfinite(probs)):
            raise ClassifierModelUnavailableError("Classifier probe produced non-finite probabilities.")
        prob_sum = float(probs.sum())
        if abs(prob_sum - 1.0) > 1e-2:
            raise ClassifierModelUnavailableError("Classifier probe probabilities are not calibrated/normalized.")

        return {
            "valid": True,
            "model_version": self._model_version,
            "algorithm": self._algorithm,
            "classes": list(self._classes),
            "integrity_verified": self._integrity_verified,
        }

    def get_model_status(self) -> Dict[str, Any]:
        """Return safe model status without exposing internal filesystem paths."""
        artifact_present = self.config.model_path.exists() and self.config.metadata_path.exists()
        if self._pipeline is not None:
            status = "ready"
        elif artifact_present:
            status = "unloaded"
        else:
            status = "unavailable"

        return {
            "status": status,
            "loaded": self._pipeline is not None,
            "artifact_present": artifact_present,
            "integrity_verified": self._integrity_verified,
            "model_version": self._model_version,
            "algorithm": self._algorithm,
            "classes": list(self._classes) if self._classes else list(UNIFIED_CLASSES),
            "device": "cpu",
        }

    def _build_prediction_dict(
        self,
        cleaned_text: str,
        prob_row: np.ndarray,
    ) -> Dict[str, Any]:
        prob_map = {
            cls: round(float(prob_row[idx]), 6)
            for idx, cls in enumerate(self._classes)
        }
        best_idx = int(np.argmax(prob_row))
        predicted_category = self._classes[best_idx]
        confidence = round(float(prob_row[best_idx]), 6)
        indicators = extract_sms_indicator_dict(cleaned_text)

        return {
            "predicted_category": predicted_category,
            "confidence": confidence,
            "probabilities": prob_map,
            "compatible_project_categories": UNIFIED_TO_PROJECT_CATEGORIES.get(
                predicted_category, []
            ),
            "indicators": {
                "has_url": bool(indicators["has_url"]),
                "has_shortener": bool(indicators["has_shortener"]),
                "financial_signals": int(indicators["financial_kw_count"]),
                "credential_signals": int(indicators["credential_kw_count"]),
                "sender_header_present": bool(indicators["sender_header_present"]),
            },
            "model_version": self._model_version,
            "status": "ok",
        }

    def predict_message(self, text: Optional[str]) -> Dict[str, Any]:
        """Classify a single SMS message using the Scikit-learn pipeline."""
        try:
            cleaned = preprocess_classifier_text(text, max_chars=self.config.max_chars)
        except ValueError as exc:
            raise ClassifierInputError(str(exc)) from exc

        pipeline = self.load_model()
        try:
            probs = np.asarray(pipeline.predict_proba([cleaned]), dtype=np.float64)[0]
        except Exception as exc:
            logger.exception("SMS classifier single-message inference failed.")
            raise ClassifierModelUnavailableError("Classifier inference failed.") from exc

        return self._build_prediction_dict(cleaned, probs)

    def predict_batch(self, texts: Optional[Sequence[Optional[str]]]) -> List[Dict[str, Any]]:
        """Classify a batch of SMS messages efficiently."""
        if texts is None or isinstance(texts, (str, bytes)):
            raise ClassifierInputError("texts must be a non-empty sequence of strings.")
        items = list(texts)
        if not items:
            raise ClassifierInputError("texts batch must contain at least one message.")

        cleaned_list: List[str] = []
        for idx, raw in enumerate(items):
            try:
                cleaned_list.append(preprocess_classifier_text(raw, max_chars=self.config.max_chars))
            except ValueError as exc:
                raise ClassifierInputError(f"Item at index {idx}: {exc}") from exc

        pipeline = self.load_model()
        try:
            prob_matrix = np.asarray(pipeline.predict_proba(cleaned_list), dtype=np.float64)
        except Exception as exc:
            logger.exception("SMS classifier batch inference failed.")
            raise ClassifierModelUnavailableError("Classifier batch inference failed.") from exc

        return [
            self._build_prediction_dict(cleaned_list[i], prob_matrix[i])
            for i in range(len(cleaned_list))
        ]

    def predict_proba(self, text: Optional[str]) -> Dict[str, float]:
        """Return calibrated per-class probabilities for one SMS message."""
        result = self.predict_message(text)
        return dict(result["probabilities"])


_singleton_lock = threading.Lock()
_singleton_service: Optional[SmsClassifierService] = None


def get_classifier_service(
    config: Optional[ClassifierConfig] = None,
) -> SmsClassifierService:
    """Return the process-wide SmsClassifierService singleton."""
    global _singleton_service
    if _singleton_service is not None and config is None:
        return _singleton_service

    with _singleton_lock:
        if config is not None:
            _singleton_service = SmsClassifierService(config=config)
        elif _singleton_service is None:
            _singleton_service = SmsClassifierService()
        return _singleton_service


def reset_classifier_service() -> None:
    """Reset the singleton classifier instance (intended for automated tests)."""
    global _singleton_service
    with _singleton_lock:
        _singleton_service = None


def load_model() -> Any:
    return get_classifier_service().load_model()


def validate_model() -> Dict[str, Any]:
    return get_classifier_service().validate_model()


def get_model_status() -> Dict[str, Any]:
    return get_classifier_service().get_model_status()


def predict_message(text: Optional[str]) -> Dict[str, Any]:
    return get_classifier_service().predict_message(text)


def predict_batch(texts: Optional[Sequence[Optional[str]]]) -> List[Dict[str, Any]]:
    return get_classifier_service().predict_batch(texts)


def predict_proba(text: Optional[str]) -> Dict[str, float]:
    return get_classifier_service().predict_proba(text)


def build_risk_engine_input(
    text: str,
    *,
    bge_embedding: Optional[Sequence[float]] = None,
) -> Dict[str, Any]:
    """Integration helper preparing classifier output alongside optional BGE embedding.

    Keeps normal TF-IDF classification independent from BGE inference while
    exposing a clean handoff structure for the future combined AI risk engine.
    """
    classification = predict_message(text)
    payload: Dict[str, Any] = {
        "classification": classification,
        "bge_embedding_attached": bge_embedding is not None,
    }
    if bge_embedding is not None:
        payload["bge_embedding_dim"] = len(bge_embedding)
    return payload
