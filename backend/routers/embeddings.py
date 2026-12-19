"""FastAPI endpoints for BAAI/bge-small-en-v1.5 semantic embeddings."""

from __future__ import annotations

import importlib.util
import logging
import sys
import time
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException

from backend.schemas import (
    BatchEmbeddingRequest,
    BatchEmbeddingResponse,
    EmbeddingHealthResponse,
    EmbeddingRequest,
    EmbeddingResponse,
)
from backend.services.embedding_service import (
    BGE_EMBEDDING_DIMENSION,
    BGE_MODEL_NAME,
    EmbeddingInputError,
    EmbeddingModelUnavailableError,
    get_embedding_service,
)

logger = logging.getLogger("loanshield.bge_router")

router = APIRouter(prefix="/api/v1/embeddings", tags=["Embeddings"])


def _is_dependency_installed() -> bool:
    if "sentence_transformers" in sys.modules:
        return sys.modules["sentence_transformers"] is not None
    try:
        return importlib.util.find_spec("sentence_transformers") is not None
    except ValueError:
        return True


@router.get("/health", response_model=EmbeddingHealthResponse)
def embedding_health() -> EmbeddingHealthResponse:
    """Check BGE embedding model availability without exposing internal paths."""
    service = get_embedding_service()
    dependency_ok = _is_dependency_installed()

    if not dependency_ok:
        status = "unavailable"
    elif service.is_loaded:
        status = "ready"
    else:
        status = "unloaded"

    return EmbeddingHealthResponse(
        status=status,
        model_id=BGE_MODEL_NAME,
        embedding_dimension=BGE_EMBEDDING_DIMENSION,
        normalized=True,
        device=service.resolved_device,
        offline_mode=service.config.local_files_only,
        loaded=service.is_loaded,
        dependency_installed=dependency_ok,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@router.post("", response_model=EmbeddingResponse)
def create_embedding(payload: EmbeddingRequest) -> EmbeddingResponse:
    """Generate a single 384-dimensional normalized BGE embedding."""
    service = get_embedding_service()
    t0 = time.perf_counter()
    try:
        vector = service.generate_embedding(payload.text, is_query=payload.is_query)
    except EmbeddingInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except EmbeddingModelUnavailableError as exc:
        logger.warning("Embedding request failed because model is unavailable: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="Embedding model is currently unavailable.",
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected error during single embedding generation.")
        raise HTTPException(
            status_code=500,
            detail="Failed to generate embedding.",
        ) from exc

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return EmbeddingResponse(
        embedding=vector,
        dimension=BGE_EMBEDDING_DIMENSION,
        model_id=service.model_id,
        normalized=True,
        is_query=payload.is_query,
        inference_ms=elapsed_ms,
    )


@router.post("/batch", response_model=BatchEmbeddingResponse)
def create_batch_embeddings(payload: BatchEmbeddingRequest) -> BatchEmbeddingResponse:
    """Generate normalized 384-dimensional BGE embeddings for a batch of messages."""
    service = get_embedding_service()
    t0 = time.perf_counter()
    try:
        vectors = service.generate_embeddings(payload.texts, is_query=payload.is_query)
    except EmbeddingInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except EmbeddingModelUnavailableError as exc:
        logger.warning("Batch embedding request failed because model is unavailable: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="Embedding model is currently unavailable.",
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected error during batch embedding generation.")
        raise HTTPException(
            status_code=500,
            detail="Failed to generate batch embeddings.",
        ) from exc

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return BatchEmbeddingResponse(
        embeddings=vectors,
        count=len(vectors),
        dimension=BGE_EMBEDDING_DIMENSION,
        model_id=service.model_id,
        normalized=True,
        is_query=payload.is_query,
        inference_ms=elapsed_ms,
    )
