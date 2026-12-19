"""FastAPI router for PostgreSQL + pgvector semantic SMS indexing and search."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException

from backend.migrations.runner import inspect_vector_schema
from backend.schemas import (
    SemanticBatchIndexRequest,
    SemanticBatchIndexResponse,
    SemanticDeleteResponse,
    SemanticIndexRequest,
    SemanticIndexResponse,
    SemanticSearchHealthResponse,
    SemanticSearchMatch,
    SemanticSearchRequest,
    SemanticSearchResponse,
)
from backend.services.embedding_service import (
    BGE_EMBEDDING_DIMENSION,
    BGE_MODEL_NAME,
    EmbeddingModelUnavailableError,
)
from backend.services.semantic_search_service import (
    SemanticRecordNotFoundError,
    SemanticSearchInputError,
    get_semantic_search_service,
)
from backend.services.vector_db import (
    VectorDatabaseError,
    VectorDatabaseUnavailableError,
    get_vector_db_manager,
)

logger = logging.getLogger("loanshield.semantic_search_router")

router = APIRouter(prefix="/api/v1/semantic-search", tags=["Semantic Search"])

_SAFE_USER_ID_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,128}$")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _verify_hs256_jwt(token: str, secret: str) -> str:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed JWT.")
    header_b64, payload_b64, sig_b64 = parts
    signed = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).digest()
    actual_sig = _b64url_decode(sig_b64)
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise ValueError("Invalid token signature.")
    claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    exp = claims.get("exp")
    if isinstance(exp, (int, float)) and time.time() > float(exp):
        raise ValueError("Token expired.")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not _SAFE_USER_ID_RE.match(sub):
        raise ValueError("Missing or invalid subject claim.")
    return sub


def get_current_user_id(
    authorization: Optional[str] = Header(default=None),
    x_user_id: Optional[str] = Header(default=None),
) -> str:
    """Resolve authenticated user identity for strict per-user vector isolation."""
    jwt_secret = os.getenv("SUPABASE_JWT_SECRET") or os.getenv("LOANSHIELD_JWT_SECRET")
    if jwt_secret:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Valid Bearer token is required.")
        token = authorization[7:].strip()
        try:
            return _verify_hs256_jwt(token, jwt_secret)
        except Exception as exc:
            raise HTTPException(status_code=401, detail="Invalid or expired Bearer token.") from exc

    if x_user_id and _SAFE_USER_ID_RE.match(x_user_id.strip()):
        return x_user_id.strip()

    raise HTTPException(
        status_code=401,
        detail="User authentication context is required (provide X-User-Id or Bearer token).",
    )


@router.get("/health", response_model=SemanticSearchHealthResponse)
def semantic_search_health() -> SemanticSearchHealthResponse:
    """Inspect PostgreSQL/pgvector connectivity and index status without exposing credentials."""
    db = get_vector_db_manager()
    if not db.is_configured:
        return SemanticSearchHealthResponse(
            status="unavailable",
            database_configured=False,
            database_connected=False,
            pgvector_enabled=False,
            table_exists=False,
            vector_dimension=BGE_EMBEDDING_DIMENSION,
            index_type="none",
            bge_model_id=BGE_MODEL_NAME,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    try:
        schema = inspect_vector_schema(db)
        healthy = bool(schema["pgvector_enabled"] and schema["table_exists"])
        return SemanticSearchHealthResponse(
            status="ready" if healthy else "degraded",
            database_configured=True,
            database_connected=True,
            pgvector_enabled=bool(schema["pgvector_enabled"]),
            pgvector_version=schema.get("pgvector_version"),
            table_exists=bool(schema["table_exists"]),
            vector_dimension=BGE_EMBEDDING_DIMENSION,
            index_type=str(schema.get("index_type", "none")),
            bge_model_id=BGE_MODEL_NAME,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
    except VectorDatabaseUnavailableError:
        return SemanticSearchHealthResponse(
            status="unavailable",
            database_configured=True,
            database_connected=False,
            pgvector_enabled=False,
            table_exists=False,
            vector_dimension=BGE_EMBEDDING_DIMENSION,
            index_type="none",
            bge_model_id=BGE_MODEL_NAME,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
    except Exception:
        logger.exception("Unexpected error during semantic search health check.")
        return SemanticSearchHealthResponse(
            status="unavailable",
            database_configured=True,
            database_connected=False,
            pgvector_enabled=False,
            table_exists=False,
            vector_dimension=BGE_EMBEDDING_DIMENSION,
            index_type="none",
            bge_model_id=BGE_MODEL_NAME,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )


@router.post("/index", response_model=SemanticIndexResponse)
def index_sms_embedding(
    payload: SemanticIndexRequest,
    user_id: str = Depends(get_current_user_id),
) -> SemanticIndexResponse:
    """Index or update an SMS reference and 384-d BGE vector (never persists raw text)."""
    service = get_semantic_search_service()
    try:
        res = service.store_embedding(
            payload.message_id,
            user_id=user_id,
            text=payload.text,
            embedding=payload.embedding,
            message_category=payload.message_category,
            source_type=payload.source_type,
            force_regenerate=payload.force_regenerate,
        )
        return SemanticIndexResponse(**res)
    except SemanticSearchInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (VectorDatabaseUnavailableError, EmbeddingModelUnavailableError) as exc:
        logger.warning("Semantic index unavailable: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="Semantic vector storage or embedding model is currently unavailable.",
        ) from exc
    except VectorDatabaseError as exc:
        logger.warning("Semantic index database error: %s", exc)
        raise HTTPException(status_code=500, detail="Failed to store semantic embedding.") from exc


@router.post("/index/batch", response_model=SemanticBatchIndexResponse)
def index_sms_embeddings_batch(
    payload: SemanticBatchIndexRequest,
    user_id: str = Depends(get_current_user_id),
) -> SemanticBatchIndexResponse:
    """Batch index up to 64 SMS embedding references atomically for the authenticated user."""
    service = get_semantic_search_service()
    t0 = time.perf_counter()
    try:
        items = [item.model_dump() for item in payload.items]
        saved = service.store_embeddings_batch(items, user_id=user_id)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return SemanticBatchIndexResponse(
            items=[SemanticIndexResponse(**entry) for entry in saved],
            count=len(saved),
            query_ms=elapsed_ms,
        )
    except SemanticSearchInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (VectorDatabaseUnavailableError, EmbeddingModelUnavailableError) as exc:
        logger.warning("Batch semantic index unavailable: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="Semantic vector storage or embedding model is currently unavailable.",
        ) from exc
    except VectorDatabaseError as exc:
        logger.warning("Batch semantic index DB error: %s", exc)
        raise HTTPException(status_code=500, detail="Failed to batch-index embeddings.") from exc


@router.post("/search", response_model=SemanticSearchResponse)
def search_semantic_messages(
    payload: SemanticSearchRequest,
    user_id: str = Depends(get_current_user_id),
) -> SemanticSearchResponse:
    """Search user-scoped semantically similar historical SMS references using cosine similarity."""
    service = get_semantic_search_service()
    t0 = time.perf_counter()
    try:
        if payload.source_message_id:
            matches = service.find_similar_message_by_id(
                payload.source_message_id,
                user_id=user_id,
                limit=payload.limit,
                min_similarity=payload.min_similarity,
                category_filter=payload.category_filter,
                exclude_self=payload.exclude_source_message,
            )
        else:
            matches = service.search_similar_messages(
                user_id=user_id,
                query_text=payload.query_text,
                query_embedding=payload.query_embedding,
                limit=payload.limit,
                min_similarity=payload.min_similarity,
                category_filter=payload.category_filter,
                exclude_message_id=payload.exclude_message_id,
            )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return SemanticSearchResponse(
            matches=[SemanticSearchMatch(**m) for m in matches],
            count=len(matches),
            limit=payload.limit,
            min_similarity=payload.min_similarity,
            metric="cosine_similarity",
            query_ms=elapsed_ms,
        )
    except SemanticRecordNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except SemanticSearchInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (VectorDatabaseUnavailableError, EmbeddingModelUnavailableError) as exc:
        logger.warning("Semantic search unavailable: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="Semantic search database or embedding model is currently unavailable.",
        ) from exc
    except VectorDatabaseError as exc:
        logger.warning("Semantic search DB error: %s", exc)
        raise HTTPException(status_code=500, detail="Semantic similarity search failed.") from exc


@router.delete("/{message_id}", response_model=SemanticDeleteResponse)
def delete_sms_embedding(
    message_id: str,
    user_id: str = Depends(get_current_user_id),
) -> SemanticDeleteResponse:
    """Delete a user-scoped SMS reference and its associated vector embedding."""
    service = get_semantic_search_service()
    try:
        deleted = service.delete_embedding(message_id, user_id=user_id)
    except SemanticSearchInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except VectorDatabaseUnavailableError as exc:
        logger.warning("Semantic delete unavailable: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="Semantic vector database is currently unavailable.",
        ) from exc
    except VectorDatabaseError as exc:
        logger.warning("Semantic delete DB error: %s", exc)
        raise HTTPException(status_code=500, detail="Failed to delete embedding.") from exc

    if not deleted:
        raise HTTPException(status_code=404, detail="Message embedding not found.")

    return SemanticDeleteResponse(message_id=message_id, deleted=True)
