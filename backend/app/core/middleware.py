"""Middleware and pluggable rate-limiting hook for LoanShield AI FastAPI.

The ``RateLimiter`` protocol allows Implementation 03 (Redis) to drop in a
distributed sliding-window limiter without changing any API routers.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import defaultdict, deque
from typing import Protocol

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from backend.app.core.logging import get_app_logger

logger = get_app_logger("loanshield.api.access")


class RateLimiter(Protocol):
    """Interface for pluggable rate limiters (in-memory now, Redis in Impl 03)."""

    def allow(self, key: str, *, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        """Return ``(allowed, retry_after_seconds)``."""


class InMemorySlidingWindowRateLimiter:
    """Thread-safe single-process sliding-window rate limiter (development/hook)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, *, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, int(window_seconds - (now - bucket[0])) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


class SecurityAndObservabilityMiddleware(BaseHTTPMiddleware):
    """Adds request IDs, security headers, size caps, and safe access logs."""

    def __init__(self, app: object, *, max_body_bytes: int = 65536) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self._max_body_bytes = max_body_bytes

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex
        request.state.request_id = request_id

        # Enforce request Content-Length ceiling before reading body into memory.
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > self._max_body_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "error_code": "payload_too_large",
                            "message": f"Request payload exceeds {self._max_body_bytes} bytes.",
                            "request_id": request_id,
                        },
                        headers={"X-Request-ID": request_id},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error_code": "bad_request",
                        "message": "Invalid Content-Length header.",
                        "request_id": request_id,
                    },
                    headers={"X-Request-ID": request_id},
                )

        started = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)

        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"

        # Log ONLY non-sensitive request metadata (never tokens, headers, or SMS bodies).
        logger.info(
            "req_id=%s method=%s path=%s status=%s duration_ms=%s",
            request_id,
            request.method,
            request.url.path,
            response.status_code,
            elapsed_ms,
        )
        return response
