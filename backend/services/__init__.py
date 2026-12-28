"""Reusable backend AI/ML services for LoanShield AI.

Uses PEP 562 lazy module attributes so lightweight stdlib modules such as
``url_security_service`` and ``gmail_classifier`` never trigger eager
``numpy`` / ``torch`` / ``sentence_transformers`` imports during FastAPI cold start.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from backend.services.embedding_service import (
        BGE_EMBEDDING_DIMENSION,
        BGE_MODEL_NAME,
        BGE_QUERY_INSTRUCTION,
        BGEEmbeddingConfig,
        BGEEmbeddingService,
        EmbeddingError,
        EmbeddingInputError,
        EmbeddingModelUnavailableError,
        calculate_similarity,
        generate_embedding,
        generate_embeddings,
        get_embedding_dimension,
        get_embedding_service,
        preprocess_sms_text,
        reset_embedding_service,
        validate_embedding,
    )

__all__ = [
    "BGE_EMBEDDING_DIMENSION",
    "BGE_MODEL_NAME",
    "BGE_QUERY_INSTRUCTION",
    "BGEEmbeddingConfig",
    "BGEEmbeddingService",
    "EmbeddingError",
    "EmbeddingInputError",
    "EmbeddingModelUnavailableError",
    "calculate_similarity",
    "generate_embedding",
    "generate_embeddings",
    "get_embedding_dimension",
    "get_embedding_service",
    "preprocess_sms_text",
    "reset_embedding_service",
    "validate_embedding",
]


def __getattr__(name: str) -> Any:
    if name in __all__:
        from backend.services import embedding_service

        return getattr(embedding_service, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
