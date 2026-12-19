"""Production-ready BAAI/bge-small-en-v1.5 semantic embedding service.

Provides singleton model initialization, fraud-aware SMS preprocessing,
single and batch 384-dimensional normalized embedding generation, vector
validation, and cosine similarity calculation for downstream LoanShield AI
components (semantic search, risk scoring, scam matching, explainability).
"""

from __future__ import annotations

import logging
import math
import os
import re
import threading
import unicodedata
from dataclasses import dataclass
from typing import Any, List, Optional, Sequence

import numpy as np

logger = logging.getLogger("loanshield.bge_embedding")

BGE_MODEL_NAME = "BAAI/bge-small-en-v1.5"
BGE_EMBEDDING_DIMENSION = 384
BGE_QUERY_INSTRUCTION = "Represent this sentence for searching relevant passages: "

_DEFAULT_MAX_CHARS = 8000
_DEFAULT_BATCH_SIZE = 32
_NORM_TOLERANCE = 1e-3

# Control characters to strip while preserving Unicode letters, Tamil/Indic scripts,
# financial symbols (₹, $), URLs, OTP tags, and punctuation.
_INVISIBLE_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200d\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")


class EmbeddingError(RuntimeError):
    """Base error raised by the BGE embedding subsystem."""


class EmbeddingInputError(ValueError):
    """Raised when input text or an embedding vector fails validation."""


class EmbeddingModelUnavailableError(EmbeddingError):
    """Raised when the SentenceTransformer model cannot be loaded or inferred."""


def _parse_bool_env(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        val = int(raw.strip())
        return val if val > 0 else default
    except ValueError:
        return default


def resolve_device(preferred: Optional[str] = None) -> str:
    """Resolve inference device ('cuda', 'mps', or 'cpu') safely."""
    candidate = (preferred or os.getenv("LOANSHIELD_BGE_DEVICE") or "auto").strip().lower()
    if candidate in {"cpu", "cuda", "mps"}:
        if candidate == "cuda":
            try:
                import torch

                if not torch.cuda.is_available():
                    logger.warning("CUDA requested via config, but no GPU is available; falling back to CPU.")
                    return "cpu"
            except Exception:
                return "cpu"
        return candidate

    try:
        import torch

        if torch.cuda.is_available():
            return "cuda"
        if hasattr(torch.backends, "mps") and torch.backends.mps.is_available():
            return "mps"
    except Exception:
        pass
    return "cpu"


@dataclass(frozen=True)
class BGEEmbeddingConfig:
    """Configuration for the BAAI/bge-small-en-v1.5 embedding service."""

    model_name_or_path: str = BGE_MODEL_NAME
    device: str = "auto"
    batch_size: int = _DEFAULT_BATCH_SIZE
    max_seq_length: int = 512
    max_chars: int = _DEFAULT_MAX_CHARS
    cache_dir: Optional[str] = None
    local_files_only: bool = False
    normalize_embeddings: bool = True

    @classmethod
    def from_env(cls) -> "BGEEmbeddingConfig":
        """Build configuration from environment variables with safe defaults."""
        model_path = (
            os.getenv("LOANSHIELD_BGE_MODEL")
            or os.getenv("BGE_MODEL_PATH")
            or BGE_MODEL_NAME
        ).strip()
        return cls(
            model_name_or_path=model_path or BGE_MODEL_NAME,
            device=(os.getenv("LOANSHIELD_BGE_DEVICE") or "auto").strip(),
            batch_size=_parse_int_env("LOANSHIELD_BGE_BATCH_SIZE", _DEFAULT_BATCH_SIZE),
            max_seq_length=_parse_int_env("LOANSHIELD_BGE_MAX_SEQ_LENGTH", 512),
            max_chars=_parse_int_env("LOANSHIELD_BGE_MAX_CHARS", _DEFAULT_MAX_CHARS),
            cache_dir=os.getenv("LOANSHIELD_BGE_CACHE_DIR") or os.getenv("HF_HOME"),
            local_files_only=_parse_bool_env("LOANSHIELD_BGE_OFFLINE", default=False),
            normalize_embeddings=True,
        )


def preprocess_sms_text(
    text: Optional[str],
    *,
    max_chars: int = _DEFAULT_MAX_CHARS,
) -> str:
    """Normalize SMS text while preserving URLs, amounts, OTPs, sender IDs, and Unicode scripts.

    Unlike aggressive NLP cleaners, this intentionally preserves:
    - Financial numbers, Rupee/currency symbols (₹, Rs.)
    - Full URLs, query parameters, and domains
    - Sender IDs and phone numbers (e.g. AD-HDFCBK, +91...)
    - Uppercase scam indicators (OTP, KYC, RBI, PIN)
    - Tamil, English, Tanglish, and Hindi Unicode characters (NFC-normalized)
    """
    if text is None:
        raise EmbeddingInputError("Message text must not be None.")
    if not isinstance(text, str):
        raise EmbeddingInputError("Message text must be a string.")

    cleaned = unicodedata.normalize("NFC", text)
    cleaned = _INVISIBLE_CONTROL_RE.sub(" ", cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()

    if not cleaned:
        raise EmbeddingInputError("Message text must not be empty or whitespace only.")

    if max_chars > 0 and len(cleaned) > max_chars:
        truncated = cleaned[:max_chars]
        last_space = truncated.rfind(" ")
        if last_space > int(max_chars * 0.75):
            truncated = truncated[:last_space]
        cleaned = truncated.strip()

    return cleaned


def _format_for_bge(text: str, is_query: bool) -> str:
    """Apply BGE retrieval query instruction only for query texts, never for documents."""
    if not is_query:
        return text
    if text.startswith(BGE_QUERY_INSTRUCTION):
        return text
    return f"{BGE_QUERY_INSTRUCTION}{text}"


def validate_embedding(
    embedding: Any,
    *,
    require_normalized: bool = True,
    norm_tolerance: float = _NORM_TOLERANCE,
) -> bool:
    """Validate that an embedding is a finite 384-dimensional vector (and normalized if required)."""
    if embedding is None or isinstance(embedding, (str, bytes, dict, bool)):
        return False

    try:
        if isinstance(embedding, np.ndarray):
            if embedding.ndim != 1 or embedding.shape[0] != BGE_EMBEDDING_DIMENSION:
                return False
            arr = embedding.astype(np.float64, copy=False)
        else:
            seq = list(embedding)
            if len(seq) != BGE_EMBEDDING_DIMENSION:
                return False
            if any(isinstance(v, bool) for v in seq):
                return False
            arr = np.asarray(seq, dtype=np.float64)
            if arr.ndim != 1 or arr.shape[0] != BGE_EMBEDDING_DIMENSION:
                return False
    except (TypeError, ValueError):
        return False

    if not np.all(np.isfinite(arr)):
        return False

    norm = float(np.linalg.norm(arr))
    if norm <= 1e-9:
        return False

    if require_normalized and abs(norm - 1.0) > norm_tolerance:
        return False

    return True


def get_embedding_dimension() -> int:
    """Return the fixed embedding vector dimensionality for BAAI/bge-small-en-v1.5."""
    return BGE_EMBEDDING_DIMENSION


def calculate_similarity(
    embedding_a: Sequence[float] | np.ndarray,
    embedding_b: Sequence[float] | np.ndarray,
) -> float:
    """Compute cosine similarity between two valid 384-dimensional embeddings."""
    if not validate_embedding(embedding_a, require_normalized=False):
        raise EmbeddingInputError(
            f"First embedding must be a finite, non-zero {BGE_EMBEDDING_DIMENSION}-dimensional vector."
        )
    if not validate_embedding(embedding_b, require_normalized=False):
        raise EmbeddingInputError(
            f"Second embedding must be a finite, non-zero {BGE_EMBEDDING_DIMENSION}-dimensional vector."
        )

    vec_a = np.asarray(embedding_a, dtype=np.float64)
    vec_b = np.asarray(embedding_b, dtype=np.float64)
    denom = float(np.linalg.norm(vec_a) * np.linalg.norm(vec_b))
    if denom <= 1e-12 or not math.isfinite(denom):
        raise EmbeddingInputError("Cannot compute cosine similarity for zero-norm vector.")

    score = float(np.dot(vec_a, vec_b) / denom)
    return max(-1.0, min(1.0, score))


class BGEEmbeddingService:
    """Thread-safe SentenceTransformer wrapper for BAAI/bge-small-en-v1.5 embeddings."""

    def __init__(self, config: Optional[BGEEmbeddingConfig] = None) -> None:
        self.config = config or BGEEmbeddingConfig.from_env()
        self.resolved_device = resolve_device(self.config.device)
        self._model: Any = None
        self._model_lock = threading.Lock()

    @property
    def model_id(self) -> str:
        """Public identifier exposed in API responses without leaking local paths."""
        return BGE_MODEL_NAME

    @property
    def is_loaded(self) -> bool:
        """Return True once the underlying SentenceTransformer model is initialized."""
        return self._model is not None

    def _load_model(self) -> Any:
        """Load SentenceTransformer once using double-checked locking."""
        if self._model is not None:
            return self._model

        with self._model_lock:
            if self._model is not None:
                return self._model

            try:
                from sentence_transformers import SentenceTransformer
            except ImportError as exc:
                logger.error("sentence-transformers is not installed: %s", exc)
                raise EmbeddingModelUnavailableError(
                    "Embedding dependency 'sentence-transformers' is not installed."
                ) from exc

            try:
                logger.info(
                    "Initializing BGE embedding model (device=%s, offline=%s).",
                    self.resolved_device,
                    self.config.local_files_only,
                )
                kwargs: dict[str, Any] = {
                    "device": self.resolved_device,
                    "local_files_only": self.config.local_files_only,
                }
                if self.config.cache_dir:
                    kwargs["cache_folder"] = self.config.cache_dir

                try:
                    model = SentenceTransformer(self.config.model_name_or_path, **kwargs)
                except TypeError:
                    # Compatibility fallback if older/mocked SentenceTransformer omits local_files_only
                    kwargs.pop("local_files_only", None)
                    model = SentenceTransformer(self.config.model_name_or_path, **kwargs)

                if hasattr(model, "max_seq_length"):
                    model.max_seq_length = self.config.max_seq_length
                if hasattr(model, "eval"):
                    model.eval()

                self._model = model
                logger.info("BGE embedding model initialized successfully.")
                return self._model
            except EmbeddingModelUnavailableError:
                raise
            except Exception as exc:
                logger.exception("Failed to initialize BGE embedding model.")
                raise EmbeddingModelUnavailableError(
                    "Embedding model could not be loaded. Verify local model availability or cache."
                ) from exc

    def _encode_texts(
        self,
        prepared_texts: Sequence[str],
        *,
        batch_size: Optional[int] = None,
    ) -> List[List[float]]:
        model = self._load_model()
        effective_batch = batch_size or self.config.batch_size
        if effective_batch <= 0:
            raise EmbeddingInputError("batch_size must be a positive integer.")

        try:
            raw_vectors = model.encode(
                list(prepared_texts),
                batch_size=effective_batch,
                normalize_embeddings=self.config.normalize_embeddings,
                convert_to_numpy=True,
                show_progress_bar=False,
            )
        except EmbeddingError:
            raise
        except Exception as exc:
            logger.exception("BGE model inference failed.")
            raise EmbeddingModelUnavailableError(
                "Embedding inference failed due to an internal model error."
            ) from exc

        arr = np.asarray(raw_vectors, dtype=np.float64)
        if arr.ndim == 1 and len(prepared_texts) == 1:
            arr = arr.reshape(1, -1)

        if arr.ndim != 2 or arr.shape != (len(prepared_texts), BGE_EMBEDDING_DIMENSION):
            raise EmbeddingModelUnavailableError(
                f"Unexpected embedding output shape {arr.shape}; expected "
                f"({len(prepared_texts)}, {BGE_EMBEDDING_DIMENSION})."
            )

        if not np.all(np.isfinite(arr)):
            raise EmbeddingModelUnavailableError("Model produced non-finite embedding values.")

        results: List[List[float]] = []
        for idx in range(arr.shape[0]):
            row = arr[idx]
            norm = float(np.linalg.norm(row))
            if norm <= 1e-9:
                raise EmbeddingModelUnavailableError("Model produced a zero-norm embedding vector.")
            if abs(norm - 1.0) > _NORM_TOLERANCE:
                row = row / norm
            vec = [float(x) for x in row.tolist()]
            if not validate_embedding(vec, require_normalized=True):
                raise EmbeddingModelUnavailableError("Generated embedding failed output validation.")
            results.append(vec)

        return results

    def generate_embedding(self, text: Optional[str], *, is_query: bool = False) -> List[float]:
        """Generate a normalized 384-dimensional embedding for a single SMS or query."""
        cleaned = preprocess_sms_text(text, max_chars=self.config.max_chars)
        formatted = _format_for_bge(cleaned, is_query=is_query)
        return self._encode_texts([formatted], batch_size=1)[0]

    def generate_embeddings(
        self,
        texts: Optional[Sequence[Optional[str]]],
        *,
        is_query: bool = False,
        batch_size: Optional[int] = None,
    ) -> List[List[float]]:
        """Generate normalized 384-dimensional embeddings for a batch of messages."""
        if texts is None or isinstance(texts, (str, bytes)):
            raise EmbeddingInputError("texts must be a non-empty sequence of strings.")

        text_list = list(texts)
        if len(text_list) == 0:
            raise EmbeddingInputError("texts batch must contain at least one message.")

        prepared: List[str] = []
        for idx, item in enumerate(text_list):
            try:
                cleaned = preprocess_sms_text(item, max_chars=self.config.max_chars)
            except EmbeddingInputError as exc:
                raise EmbeddingInputError(f"Item at index {idx}: {exc}") from exc
            prepared.append(_format_for_bge(cleaned, is_query=is_query))

        return self._encode_texts(prepared, batch_size=batch_size)


_singleton_lock = threading.Lock()
_singleton_service: Optional[BGEEmbeddingService] = None


def get_embedding_service(
    config: Optional[BGEEmbeddingConfig] = None,
) -> BGEEmbeddingService:
    """Return the process-wide BGEEmbeddingService singleton."""
    global _singleton_service
    if _singleton_service is not None and config is None:
        return _singleton_service

    with _singleton_lock:
        if config is not None:
            _singleton_service = BGEEmbeddingService(config=config)
        elif _singleton_service is None:
            _singleton_service = BGEEmbeddingService()
        return _singleton_service


def reset_embedding_service() -> None:
    """Reset the singleton instance (primarily intended for automated tests)."""
    global _singleton_service
    with _singleton_lock:
        _singleton_service = None


def generate_embedding(text: Optional[str], *, is_query: bool = False) -> List[float]:
    """Convenience helper: generate a 384-d normalized embedding for one message."""
    return get_embedding_service().generate_embedding(text, is_query=is_query)


def generate_embeddings(
    texts: Optional[Sequence[Optional[str]]],
    *,
    is_query: bool = False,
    batch_size: Optional[int] = None,
) -> List[List[float]]:
    """Convenience helper: generate 384-d normalized embeddings for multiple messages."""
    return get_embedding_service().generate_embeddings(
        texts, is_query=is_query, batch_size=batch_size
    )
