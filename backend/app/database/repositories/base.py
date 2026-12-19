"""Shared pagination, cursor encoding, and date-range helpers for repositories."""

from __future__ import annotations

import base64
import json
from datetime import datetime
from typing import Optional
from uuid import UUID

from backend.supabase_core.exceptions import ValidationError

DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 100


def clamp_limit(limit: int, *, maximum: int = MAX_PAGE_SIZE) -> int:
    if limit < 1:
        return DEFAULT_PAGE_SIZE
    return min(int(limit), maximum)


def clamp_offset(offset: int) -> int:
    return max(0, int(offset))


def validate_date_range(start_date: Optional[datetime], end_date: Optional[datetime]) -> None:
    if start_date and end_date and start_date > end_date:
        raise ValidationError(
            "start_date must be earlier than or equal to end_date.",
            code="invalid_date_range",
        )


def encode_cursor(timestamp: datetime, row_id: UUID) -> str:
    """Encode a stable ``(timestamp, id)`` keyset cursor as URL-safe base64."""
    payload = json.dumps({"ts": timestamp.isoformat(), "id": str(row_id)}, separators=(",", ":"))
    return base64.urlsafe_b64encode(payload.encode("utf-8")).decode("ascii").rstrip("=")


def decode_cursor(cursor: str) -> tuple[datetime, UUID]:
    """Decode a keyset cursor created by ``encode_cursor``."""
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        return datetime.fromisoformat(str(data["ts"])), UUID(str(data["id"]))
    except Exception as exc:
        raise ValidationError("Invalid pagination cursor.", code="invalid_cursor") from exc
