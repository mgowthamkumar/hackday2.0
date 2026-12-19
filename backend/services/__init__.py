"""Reusable backend AI/ML services for LoanShield AI."""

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
