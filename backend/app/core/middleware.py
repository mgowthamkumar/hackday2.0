"""Middleware and pluggable rate-limiting hook for LoanShield AI FastAPI.

The ``RateLimiter`` protocol allows Implementation 03 (Redis) to drop in a
distributed sliding-window limiter without changing any API routers.
"""

from __future__ import annotations

import re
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

_SAFE_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})
_DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")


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
    """Adds sanitized request IDs, content/size checks, security headers & safe logs."""

    def __init__(
        self,
        app: object,
        *,
        max_body_bytes: int = 65536,
        is_production: bool = False,
        hsts_enabled: bool = True,
    ) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self._max_body_bytes = max_body_bytes
        self._is_production = is_production
        self._hsts_enabled = hsts_enabled

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        incoming_id = (request.headers.get("X-Request-ID") or "").strip()
        request_id = incoming_id if _SAFE_REQUEST_ID.match(incoming_id) else uuid.uuid4().hex
        request.state.request_id = request_id

        # 1. Enforce Content-Length ceiling before reading body into memory.
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) < 0:
                    raise ValueError("negative")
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

        # 2. Enforce JSON Content-Type and actual body byte cap (blocks chunked bypass).
        if request.method in _BODY_METHODS:
            raw_body = await request.body()
            if len(raw_body) > self._max_body_bytes:
                return JSONResponse(
                    status_code=413,
                    content={
                        "error_code": "payload_too_large",
                        "message": f"Request payload exceeds {self._max_body_bytes} bytes.",
                        "request_id": request_id,
                    },
                    headers={"X-Request-ID": request_id},
                )
            if raw_body:
                content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
                if content_type != "application/json":
                    return JSONResponse(
                        status_code=415,
                        content={
                            "error_code": "unsupported_media_type",
                            "message": "Content-Type must be application/json.",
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
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"

        if not request.url.path.startswith(_DOCS_PATHS):
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"

        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"

        # Emit HSTS only when running in production over HTTPS.
        forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",", 1)[0].strip().lower()
        is_https = request.url.scheme == "https" or forwarded_proto == "https"
        if self._is_production and self._hsts_enabled and is_https:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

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
