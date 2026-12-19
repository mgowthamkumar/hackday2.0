"""Lightweight SQLite store for synthetic model evaluation run records."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List

DB_PATH = Path(__file__).resolve().parent / "evaluation_runs.db"


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS evaluation_runs (
                run_id TEXT PRIMARY KEY,
                dataset_id TEXT NOT NULL,
                model_version TEXT NOT NULL,
                num_samples INTEGER NOT NULL,
                accuracy REAL NOT NULL,
                macro_f1 REAL NOT NULL,
                avg_onnx_inference_ms REAL,
                per_language_json TEXT NOT NULL,
                notes TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def insert_run(record: Dict[str, Any]) -> None:
    init_db()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO evaluation_runs (
                run_id, dataset_id, model_version, num_samples, accuracy,
                macro_f1, avg_onnx_inference_ms, per_language_json, notes, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["run_id"],
                record["dataset_id"],
                record["model_version"],
                record["num_samples"],
                record["accuracy"],
                record["macro_f1"],
                record.get("avg_onnx_inference_ms"),
                json.dumps(record["per_language"], ensure_ascii=False),
                record.get("notes"),
                record["created_at"],
            ),
        )
        conn.commit()


def list_runs() -> List[Dict[str, Any]]:
    init_db()
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM evaluation_runs ORDER BY created_at DESC LIMIT 50"
        ).fetchall()
    return [
        {
            "run_id": r["run_id"],
            "dataset_id": r["dataset_id"],
            "model_version": r["model_version"],
            "num_samples": r["num_samples"],
            "accuracy": r["accuracy"],
            "macro_f1": r["macro_f1"],
            "avg_onnx_inference_ms": r["avg_onnx_inference_ms"],
            "per_language": json.loads(r["per_language_json"]),
            "notes": r["notes"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]
