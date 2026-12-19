"""PostgreSQL + pgvector migration runner and schema inspector."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Dict

from backend.services.vector_db import VectorDatabaseManager, get_vector_db_manager

MIGRATIONS_DIR = Path(__file__).resolve().parent
UP_SQL_PATH = MIGRATIONS_DIR / "001_enable_pgvector_and_sms_embeddings.sql"
DOWN_SQL_PATH = MIGRATIONS_DIR / "001_enable_pgvector_and_sms_embeddings_down.sql"


def inspect_vector_schema(db: VectorDatabaseManager | None = None) -> Dict[str, Any]:
    """Inspect real PostgreSQL pgvector extension, table, and index state."""
    manager = db or get_vector_db_manager()
    with manager.transaction() as cur:
        cur.execute("SELECT extname, extversion FROM pg_extension WHERE extname = 'vector';")
        ext_row = cur.fetchone()

        cur.execute(
            """
            SELECT EXISTS (
                SELECT 1 FROM information_schema.tables
                WHERE table_schema = 'public' AND table_name = 'sms_embeddings'
            );
            """
        )
        table_exists = bool(cur.fetchone()[0])

        cur.execute(
            """
            SELECT indexname, indexdef
            FROM pg_indexes
            WHERE schemaname = 'public' AND tablename = 'sms_embeddings';
            """
        )
        index_rows = cur.fetchall()

    index_type = "none"
    active_indexes = []
    for idx_name, idx_def in index_rows:
        active_indexes.append(idx_name)
        low_def = (idx_def or "").lower()
        if "using hnsw" in low_def:
            index_type = "hnsw"
        elif "using ivfflat" in low_def and index_type == "none":
            index_type = "ivfflat"

    return {
        "pgvector_enabled": ext_row is not None,
        "pgvector_version": ext_row[1] if ext_row is not None else None,
        "table_exists": table_exists,
        "index_type": index_type,
        "indexes": active_indexes,
    }


def run_migration(db: VectorDatabaseManager | None = None) -> Dict[str, Any]:
    """Apply the pgvector & sms_embeddings SQL migration and return verified schema state."""
    manager = db or get_vector_db_manager()
    sql = UP_SQL_PATH.read_text(encoding="utf-8")
    with manager.transaction() as cur:
        cur.execute(sql)
    return inspect_vector_schema(manager)


def rollback_migration(db: VectorDatabaseManager | None = None) -> Dict[str, Any]:
    """Rollback the sms_embeddings and sms_message_refs tables."""
    manager = db or get_vector_db_manager()
    sql = DOWN_SQL_PATH.read_text(encoding="utf-8")
    with manager.transaction() as cur:
        cur.execute(sql)
    return inspect_vector_schema(manager)


def main() -> None:
    import json

    parser = argparse.ArgumentParser(description="Run or rollback LoanShield pgvector migration.")
    parser.add_argument("action", choices=["up", "down", "status"], default="up", nargs="?")
    args = parser.parse_args()

    if args.action == "up":
        out = run_migration()
    elif args.action == "down":
        out = rollback_migration()
    else:
        out = inspect_vector_schema()
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
