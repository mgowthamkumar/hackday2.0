"""Production-ready pgvector semantic storage and cosine similarity search service.

Integrates directly with Implementation 1 (backend/services/embedding_service.py)
using 384-dimensional normalized BAAI/bge-small-en-v1.5 vectors without modifying
or duplicating the BGE model loader, and never stores raw SMS text in PostgreSQL.
"""

from __future__ import annotations

import logging
import math
import threading
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence

from backend.services.embedding_service import (
    BGE_EMBEDDING_DIMENSION,
    BGE_MODEL_NAME,
    EmbeddingInputError,
    calculate_similarity,
    generate_embedding,
    generate_embeddings,
    get_embedding_service,
    validate_embedding,
)
from backend.services.vector_db import (
    VectorDatabaseManager,
    VectorDatabaseUnavailableError,
    get_vector_db_manager,
)

logger = logging.getLogger("loanshield.semantic_search")

MODEL_VERSION_TAG = "v1.0.0-bge"


class SemanticSearchInputError(ValueError):
    """Raised when semantic indexing or search arguments fail validation."""


class SemanticRecordNotFoundError(LookupError):
    """Raised when a requested user-scoped message embedding does not exist."""


def format_pgvector_literal(embedding: Sequence[float]) -> str:
    """Format a validated 384-d finite float vector into a pgvector SQL literal."""
    if not validate_embedding(embedding, require_normalized=True):
        raise SemanticSearchInputError(
            f"Embedding must be a finite, normalized {BGE_EMBEDDING_DIMENSION}-dimensional vector."
        )
    return "[" + ",".join(f"{float(v):.8f}" for v in embedding) + "]"


def parse_pgvector_literal(raw: Any) -> Optional[List[float]]:
    """Parse pgvector text or sequence output back into a Python float list."""
    if raw is None:
        return None
    if isinstance(raw, (list, tuple)):
        return [float(x) for x in raw]
    if isinstance(raw, str):
        cleaned = raw.strip().lstrip("[").rstrip("]")
        if not cleaned:
            return []
        return [float(part.strip()) for part in cleaned.split(",")]
    return None


def _validate_id(value: Optional[str], field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SemanticSearchInputError(f"{field_name} must be a non-empty string.")
    trimmed = value.strip()
    if len(trimmed) > 128:
        raise SemanticSearchInputError(f"{field_name} exceeds maximum length of 128 characters.")
    return trimmed


class SemanticSearchService:
    """User-isolated PostgreSQL pgvector semantic indexing and cosine search service."""

    def __init__(self, db: Optional[VectorDatabaseManager] = None) -> None:
        self.db = db or get_vector_db_manager()
        self.embedding_service = get_embedding_service()

    def _resolve_document_embedding(
        self,
        *,
        text: Optional[str],
        embedding: Optional[Sequence[float]],
    ) -> List[float]:
        if embedding is not None:
            if not validate_embedding(embedding, require_normalized=True):
                raise SemanticSearchInputError(
                    f"Provided embedding must be a finite, normalized {BGE_EMBEDDING_DIMENSION}-d vector."
                )
            return [float(x) for x in embedding]

        if text is None or not str(text).strip():
            raise SemanticSearchInputError(
                "Either non-empty 'text' or a precomputed 384-d 'embedding' must be provided."
            )
        try:
            vec = generate_embedding(text, is_query=False)
        except EmbeddingInputError as exc:
            raise SemanticSearchInputError(str(exc)) from exc
        if not validate_embedding(vec, require_normalized=True):
            raise SemanticSearchInputError("Generated BGE embedding failed 384-d normalization validation.")
        return vec

    def get_embedding_by_message_id(
        self,
        message_id: str,
        *,
        user_id: str,
        include_vector: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Retrieve user-scoped embedding metadata (and vector only when explicitly requested)."""
        clean_msg_id = _validate_id(message_id, "message_id")
        clean_user_id = _validate_id(user_id, "user_id")

        with self.db.transaction(user_id=clean_user_id) as cur:
            if include_vector:
                cur.execute(
                    """
                    SELECT message_id, message_category, source_type, model_name,
                           model_version, created_at, updated_at, embedding::text
                    FROM sms_embeddings
                    WHERE user_id = %s AND message_id = %s
                    LIMIT 1;
                    """,
                    (clean_user_id, clean_msg_id),
                )
            else:
                cur.execute(
                    """
                    SELECT message_id, message_category, source_type, model_name,
                           model_version, created_at, updated_at
                    FROM sms_embeddings
                    WHERE user_id = %s AND message_id = %s
                    LIMIT 1;
                    """,
                    (clean_user_id, clean_msg_id),
                )
            row = cur.fetchone()

        if row is None:
            return None

        record: Dict[str, Any] = {
            "message_id": row[0],
            "message_category": row[1],
            "source_type": row[2],
            "model_name": row[3],
            "model_version": row[4],
            "created_at": row[5].isoformat() if isinstance(row[5], datetime) else str(row[5]),
            "updated_at": row[6].isoformat() if isinstance(row[6], datetime) else str(row[6]),
        }
        if include_vector and len(row) > 7:
            record["embedding"] = parse_pgvector_literal(row[7])
        return record

    def store_embedding(
        self,
        message_id: str,
        *,
        user_id: str,
        text: Optional[str] = None,
        embedding: Optional[Sequence[float]] = None,
        message_category: Optional[str] = None,
        source_type: str = "sms",
        force_regenerate: bool = False,
    ) -> Dict[str, Any]:
        """Store or upsert a 384-d BGE embedding reference without saving raw SMS text."""
        clean_msg_id = _validate_id(message_id, "message_id")
        clean_user_id = _validate_id(user_id, "user_id")
        clean_source = _validate_id(source_type, "source_type")
        clean_cat = message_category.strip() if isinstance(message_category, str) and message_category.strip() else None

        if not force_regenerate and embedding is None:
            existing = self.get_embedding_by_message_id(clean_msg_id, user_id=clean_user_id)
            if existing is not None:
                return {**existing, "status": "existing"}

        vec = self._resolve_document_embedding(text=text, embedding=embedding)
        vec_literal = format_pgvector_literal(vec)

        with self.db.transaction(user_id=clean_user_id) as cur:
            cur.execute(
                """
                INSERT INTO sms_message_refs (message_id, user_id, source_type)
                VALUES (%s, %s, %s)
                ON CONFLICT (user_id, message_id)
                DO UPDATE SET source_type = EXCLUDED.source_type
                RETURNING id;
                """,
                (clean_msg_id, clean_user_id, clean_source),
            )
            ref_row = cur.fetchone()
            message_ref_id = int(ref_row[0])

            cur.execute(
                """
                INSERT INTO sms_embeddings (
                    message_id, user_id, message_ref_id, embedding,
                    message_category, source_type, model_name, model_version
                )
                VALUES (%s, %s, %s, %s::vector(384), %s, %s, %s, %s)
                ON CONFLICT (user_id, message_id)
                DO UPDATE SET
                    embedding = EXCLUDED.embedding,
                    message_category = EXCLUDED.message_category,
                    source_type = EXCLUDED.source_type,
                    model_name = EXCLUDED.model_name,
                    model_version = EXCLUDED.model_version,
                    updated_at = NOW()
                RETURNING message_id, message_category, source_type, model_name,
                          model_version, created_at, updated_at;
                """,
                (
                    clean_msg_id,
                    clean_user_id,
                    message_ref_id,
                    vec_literal,
                    clean_cat,
                    clean_source,
                    BGE_MODEL_NAME,
                    MODEL_VERSION_TAG,
                ),
            )
            saved = cur.fetchone()

        return {
            "message_id": saved[0],
            "message_category": saved[1],
            "source_type": saved[2],
            "model_name": saved[3],
            "model_version": saved[4],
            "created_at": saved[5].isoformat() if isinstance(saved[5], datetime) else str(saved[5]),
            "updated_at": saved[6].isoformat() if isinstance(saved[6], datetime) else str(saved[6]),
            "status": "indexed",
        }

    def store_embeddings_batch(
        self,
        items: Sequence[Dict[str, Any]],
        *,
        user_id: str,
    ) -> List[Dict[str, Any]]:
        """Batch-embed missing vectors via Implementation 1 and upsert atomically."""
        clean_user_id = _validate_id(user_id, "user_id")
        if items is None or isinstance(items, (str, bytes)):
            raise SemanticSearchInputError("items must be a non-empty sequence.")
        item_list = list(items)
        if not item_list:
            raise SemanticSearchInputError("items batch must not be empty.")

        normalized_items: List[Dict[str, Any]] = []
        texts_to_embed: List[str] = []
        embed_indices: List[int] = []

        for idx, entry in enumerate(item_list):
            if not isinstance(entry, dict):
                raise SemanticSearchInputError(f"Item at index {idx} must be a mapping.")
            msg_id = _validate_id(entry.get("message_id"), f"items[{idx}].message_id")
            src = _validate_id(entry.get("source_type") or "sms", f"items[{idx}].source_type")
            raw_cat = entry.get("message_category")
            cat = raw_cat.strip() if isinstance(raw_cat, str) and raw_cat.strip() else None
            precomputed = entry.get("embedding")
            raw_text = entry.get("text")

            if precomputed is not None:
                if not validate_embedding(precomputed, require_normalized=True):
                    raise SemanticSearchInputError(
                        f"Item at index {idx} has an invalid 384-d normalized embedding."
                    )
                vec: Optional[List[float]] = [float(x) for x in precomputed]
            else:
                if raw_text is None or not str(raw_text).strip():
                    raise SemanticSearchInputError(
                        f"Item at index {idx} must provide either 'text' or 'embedding'."
                    )
                vec = None
                texts_to_embed.append(str(raw_text))
                embed_indices.append(idx)

            normalized_items.append(
                {
                    "message_id": msg_id,
                    "source_type": src,
                    "message_category": cat,
                    "embedding": vec,
                }
            )

        if texts_to_embed:
            try:
                generated = generate_embeddings(texts_to_embed, is_query=False)
            except EmbeddingInputError as exc:
                raise SemanticSearchInputError(str(exc)) from exc
            for list_pos, item_idx in enumerate(embed_indices):
                vec = generated[list_pos]
                if not validate_embedding(vec, require_normalized=True):
                    raise SemanticSearchInputError(
                        f"Generated embedding at index {item_idx} failed validation."
                    )
                normalized_items[item_idx]["embedding"] = vec

        results: List[Dict[str, Any]] = []
        with self.db.transaction(user_id=clean_user_id) as cur:
            for item in normalized_items:
                vec_literal = format_pgvector_literal(item["embedding"])
                cur.execute(
                    """
                    INSERT INTO sms_message_refs (message_id, user_id, source_type)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (user_id, message_id)
                    DO UPDATE SET source_type = EXCLUDED.source_type
                    RETURNING id;
                    """,
                    (item["message_id"], clean_user_id, item["source_type"]),
                )
                message_ref_id = int(cur.fetchone()[0])

                cur.execute(
                    """
                    INSERT INTO sms_embeddings (
                        message_id, user_id, message_ref_id, embedding,
                        message_category, source_type, model_name, model_version
                    )
                    VALUES (%s, %s, %s, %s::vector(384), %s, %s, %s, %s)
                    ON CONFLICT (user_id, message_id)
                    DO UPDATE SET
                        embedding = EXCLUDED.embedding,
                        message_category = EXCLUDED.message_category,
                        source_type = EXCLUDED.source_type,
                        model_name = EXCLUDED.model_name,
                        model_version = EXCLUDED.model_version,
                        updated_at = NOW()
                    RETURNING message_id, message_category, source_type, model_name,
                              model_version, created_at, updated_at;
                    """,
                    (
                        item["message_id"],
                        clean_user_id,
                        message_ref_id,
                        vec_literal,
                        item["message_category"],
                        item["source_type"],
                        BGE_MODEL_NAME,
                        MODEL_VERSION_TAG,
                    ),
                )
                saved = cur.fetchone()
                results.append(
                    {
                        "message_id": saved[0],
                        "message_category": saved[1],
                        "source_type": saved[2],
                        "model_name": saved[3],
                        "model_version": saved[4],
                        "created_at": saved[5].isoformat() if isinstance(saved[5], datetime) else str(saved[5]),
                        "updated_at": saved[6].isoformat() if isinstance(saved[6], datetime) else str(saved[6]),
                        "status": "indexed",
                    }
                )

        return results

    def update_embedding(
        self,
        message_id: str,
        *,
        user_id: str,
        text: Optional[str] = None,
        embedding: Optional[Sequence[float]] = None,
        message_category: Optional[str] = None,
        source_type: str = "sms",
    ) -> Dict[str, Any]:
        """Update an existing message embedding cleanly (raises SemanticRecordNotFoundError if absent)."""
        clean_msg_id = _validate_id(message_id, "message_id")
        clean_user_id = _validate_id(user_id, "user_id")
        existing = self.get_embedding_by_message_id(clean_msg_id, user_id=clean_user_id)
        if existing is None:
            raise SemanticRecordNotFoundError(
                f"No embedding found for message_id '{clean_msg_id}'."
            )
        return self.store_embedding(
            clean_msg_id,
            user_id=clean_user_id,
            text=text,
            embedding=embedding,
            message_category=message_category if message_category is not None else existing["message_category"],
            source_type=source_type,
            force_regenerate=True,
        )

    def delete_embedding(self, message_id: str, *, user_id: str) -> bool:
        """Delete user-scoped message reference (cascading cleanly to sms_embeddings)."""
        clean_msg_id = _validate_id(message_id, "message_id")
        clean_user_id = _validate_id(user_id, "user_id")

        with self.db.transaction(user_id=clean_user_id) as cur:
            cur.execute(
                """
                DELETE FROM sms_message_refs
                WHERE user_id = %s AND message_id = %s
                RETURNING message_id;
                """,
                (clean_user_id, clean_msg_id),
            )
            deleted = cur.fetchone()
        return deleted is not None

    def search_similar_messages(
        self,
        *,
        user_id: str,
        query_text: Optional[str] = None,
        query_embedding: Optional[Sequence[float]] = None,
        limit: int = 5,
        min_similarity: float = 0.0,
        category_filter: Optional[str] = None,
        exclude_message_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve nearest semantic matches using parameterized pgvector cosine distance (<=>)."""
        clean_user_id = _validate_id(user_id, "user_id")
        if limit < 1 or limit > 50:
            raise SemanticSearchInputError("limit must be between 1 and 50.")
        if not math.isfinite(min_similarity) or min_similarity < -1.0 or min_similarity > 1.0:
            raise SemanticSearchInputError("min_similarity must be between -1.0 and 1.0.")

        if query_embedding is not None:
            if not validate_embedding(query_embedding, require_normalized=True):
                raise SemanticSearchInputError(
                    f"query_embedding must be a finite, normalized {BGE_EMBEDDING_DIMENSION}-d vector."
                )
            q_vec = [float(x) for x in query_embedding]
        elif query_text is not None and str(query_text).strip():
            try:
                q_vec = generate_embedding(query_text, is_query=True)
            except EmbeddingInputError as exc:
                raise SemanticSearchInputError(str(exc)) from exc
            if not validate_embedding(q_vec, require_normalized=True):
                raise SemanticSearchInputError("Generated query vector failed validation.")
        else:
            raise SemanticSearchInputError(
                "Either 'query_text' or 'query_embedding' must be provided."
            )

        vec_literal = format_pgvector_literal(q_vec)

        conditions = [
            "user_id = %s",
            "(1.0 - (embedding <=> %s::vector(384))) >= %s",
        ]
        params: List[Any] = [clean_user_id, vec_literal, float(min_similarity)]

        if isinstance(category_filter, str) and category_filter.strip():
            conditions.append("message_category = %s")
            params.append(category_filter.strip())

        if isinstance(exclude_message_id, str) and exclude_message_id.strip():
            conditions.append("message_id <> %s")
            params.append(exclude_message_id.strip())

        where_sql = " AND ".join(conditions)
        sql = f"""
            SELECT
                message_id,
                (1.0 - (embedding <=> %s::vector(384))) AS similarity_score,
                (embedding <=> %s::vector(384)) AS distance,
                message_category,
                source_type,
                model_version,
                created_at
            FROM sms_embeddings
            WHERE {where_sql}
            ORDER BY distance ASC
            LIMIT %s;
        """
        full_params: List[Any] = [vec_literal, vec_literal, *params, int(limit)]

        with self.db.transaction(user_id=clean_user_id) as cur:
            cur.execute(sql, tuple(full_params))
            rows = cur.fetchall()

        matches: List[Dict[str, Any]] = []
        for row in rows:
            dist = float(row[2])
            sim = float(row[1])
            matches.append(
                {
                    "message_id": row[0],
                    "similarity_score": round(max(-1.0, min(1.0, sim)), 6),
                    "distance": round(max(0.0, dist), 6),
                    "message_category": row[3],
                    "source_type": row[4],
                    "model_version": row[5],
                    "created_at": row[6].isoformat() if isinstance(row[6], datetime) else str(row[6]),
                }
            )
        return matches

    def find_similar_message_by_id(
        self,
        message_id: str,
        *,
        user_id: str,
        limit: int = 5,
        min_similarity: float = 0.0,
        category_filter: Optional[str] = None,
        exclude_self: bool = True,
    ) -> List[Dict[str, Any]]:
        """Find historical messages semantically similar to a stored user-scoped message_id."""
        clean_msg_id = _validate_id(message_id, "message_id")
        clean_user_id = _validate_id(user_id, "user_id")
        existing = self.get_embedding_by_message_id(
            clean_msg_id, user_id=clean_user_id, include_vector=True
        )
        if existing is None or not existing.get("embedding"):
            raise SemanticRecordNotFoundError(
                f"No stored embedding found for message_id '{clean_msg_id}'."
            )
        return self.search_similar_messages(
            user_id=clean_user_id,
            query_embedding=existing["embedding"],
            limit=limit,
            min_similarity=min_similarity,
            category_filter=category_filter,
            exclude_message_id=clean_msg_id if exclude_self else None,
        )


_search_lock = threading.Lock()
_singleton_search: Optional[SemanticSearchService] = None


def get_semantic_search_service(
    db: Optional[VectorDatabaseManager] = None,
) -> SemanticSearchService:
    global _singleton_search
    if _singleton_search is not None and db is None:
        return _singleton_search
    with _search_lock:
        if db is not None:
            _singleton_search = SemanticSearchService(db=db)
        elif _singleton_search is None:
            _singleton_search = SemanticSearchService()
        return _singleton_search


def reset_semantic_search_service() -> None:
    global _singleton_search
    with _search_lock:
        _singleton_search = None


# Module-level reusable helpers matching required API signatures
def store_embedding(
    message_id: str,
    *,
    user_id: str,
    text: Optional[str] = None,
    embedding: Optional[Sequence[float]] = None,
    message_category: Optional[str] = None,
    source_type: str = "sms",
    force_regenerate: bool = False,
) -> Dict[str, Any]:
    return get_semantic_search_service().store_embedding(
        message_id,
        user_id=user_id,
        text=text,
        embedding=embedding,
        message_category=message_category,
        source_type=source_type,
        force_regenerate=force_regenerate,
    )


def store_embeddings_batch(
    items: Sequence[Dict[str, Any]],
    *,
    user_id: str,
) -> List[Dict[str, Any]]:
    return get_semantic_search_service().store_embeddings_batch(items, user_id=user_id)


def search_similar_messages(
    *,
    user_id: str,
    query_text: Optional[str] = None,
    query_embedding: Optional[Sequence[float]] = None,
    limit: int = 5,
    min_similarity: float = 0.0,
    category_filter: Optional[str] = None,
    exclude_message_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    return get_semantic_search_service().search_similar_messages(
        user_id=user_id,
        query_text=query_text,
        query_embedding=query_embedding,
        limit=limit,
        min_similarity=min_similarity,
        category_filter=category_filter,
        exclude_message_id=exclude_message_id,
    )


def find_similar_message_by_id(
    message_id: str,
    *,
    user_id: str,
    limit: int = 5,
    min_similarity: float = 0.0,
    category_filter: Optional[str] = None,
    exclude_self: bool = True,
) -> List[Dict[str, Any]]:
    return get_semantic_search_service().find_similar_message_by_id(
        message_id,
        user_id=user_id,
        limit=limit,
        min_similarity=min_similarity,
        category_filter=category_filter,
        exclude_self=exclude_self,
    )


def delete_embedding(message_id: str, *, user_id: str) -> bool:
    return get_semantic_search_service().delete_embedding(message_id, user_id=user_id)


def update_embedding(
    message_id: str,
    *,
    user_id: str,
    text: Optional[str] = None,
    embedding: Optional[Sequence[float]] = None,
    message_category: Optional[str] = None,
    source_type: str = "sms",
) -> Dict[str, Any]:
    return get_semantic_search_service().update_embedding(
        message_id,
        user_id=user_id,
        text=text,
        embedding=embedding,
        message_category=message_category,
        source_type=source_type,
    )


def get_embedding_by_message_id(
    message_id: str,
    *,
    user_id: str,
    include_vector: bool = False,
) -> Optional[Dict[str, Any]]:
    return get_semantic_search_service().get_embedding_by_message_id(
        message_id, user_id=user_id, include_vector=include_vector
    )


def prepare_semantic_context_for_risk_engine(
    sms_text: str,
    *,
    user_id: str,
    top_k: int = 5,
    min_similarity: float = 0.5,
) -> Dict[str, Any]:
    """Future AI Risk Engine compatibility handoff (Implementation 5 interface)."""
    doc_vec = generate_embedding(sms_text, is_query=False)
    matches = search_similar_messages(
        user_id=user_id,
        query_text=sms_text,
        limit=top_k,
        min_similarity=min_similarity,
    )
    max_sim = max((m["similarity_score"] for m in matches), default=0.0)
    matched_categories = sorted(
        {m["message_category"] for m in matches if m.get("message_category")}
    )
    return {
        "embedding_dim": len(doc_vec),
        "similar_matches": matches,
        "max_similarity": max_sim,
        "matched_categories": matched_categories,
    }


__all__ = [
    "MODEL_VERSION_TAG",
    "SemanticRecordNotFoundError",
    "SemanticSearchInputError",
    "SemanticSearchService",
    "calculate_similarity",
    "delete_embedding",
    "find_similar_message_by_id",
    "format_pgvector_literal",
    "get_embedding_by_message_id",
    "get_semantic_search_service",
    "parse_pgvector_literal",
    "prepare_semantic_context_for_risk_engine",
    "reset_semantic_search_service",
    "search_similar_messages",
    "store_embedding",
    "store_embeddings_batch",
    "update_embedding",
]
