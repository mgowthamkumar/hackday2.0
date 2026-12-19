"""Consistent API error types and FastAPI exception handlers."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from backend.app.core.logging import get_app_logger
from backend.supabase_core.exceptions import SupabaseCoreError

logger = get_app_logger("loanshield.api.errors")


class ApiError(Exception):
    """Domain-level HTTP error with a sanitized JSON contract."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "api_error",
        status_code: int = status.HTTP_400_BAD_REQUEST,
        details: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details or {}
        self.headers = headers


class RateLimitExceededError(ApiError):
    def __init__(self, retry_after_seconds: int = 60) -> None:
        super().__init__(
            "Too many requests. Please slow down and try again.",
            code="rate_limit_exceeded",
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            details={"retry_after_seconds": retry_after_seconds},
            headers={"Retry-After": str(retry_after_seconds)},
        )


class AIServiceUnavailableError(ApiError):
    def __init__(
        self,
        message: str = "AI analysis service is currently unavailable.",
        *,
        code: str = "ai_service_unavailable",
    ) -> None:
        super().__init__(
            message,
            code=code,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


class AIServiceTimeoutError(ApiError):
    def __init__(self, message: str = "AI analysis service timed out.") -> None:
        super().__init__(
            message,
            code="ai_service_timeout",
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
        )


class PayloadTooLargeError(ApiError):
    def __init__(self, max_bytes: int) -> None:
        super().__init__(
            f"Request payload exceeds the maximum allowed size of {max_bytes} bytes.",
            code="payload_too_large",
            status_code=413,
        )


def _error_response(
    request: Request,
    *,
    status_code: int,
    error_code: str,
    message: str,
    details: Optional[dict[str, Any]] = None,
    headers: Optional[dict[str, str]] = None,
) -> JSONResponse:
    request_id = getattr(request.state, "request_id", None)
    body: dict[str, Any] = {
        "error_code": error_code,
        "message": message,
    }
    if request_id:
        body["request_id"] = request_id
    if details:
        body["details"] = details
    return JSONResponse(status_code=status_code, content=body, headers=headers)


def register_exception_handlers(app: FastAPI) -> None:
    """Register safe, uniform JSON exception handlers on the FastAPI app."""

    @app.exception_handler(ApiError)
    async def handle_api_error(request: Request, exc: ApiError) -> JSONResponse:
        return _error_response(
            request,
            status_code=exc.status_code,
            error_code=exc.code,
            message=exc.message,
            details=exc.details or None,
            headers=exc.headers,
        )

    @app.exception_handler(SupabaseCoreError)
    async def handle_supabase_core_error(request: Request, exc: SupabaseCoreError) -> JSONResponse:
        if exc.status_code in {401, 403, 429}:
            logger.warning(
                "security_event req_id=%s method=%s path=%s status=%s code=%s",
                getattr(request.state, "request_id", None),
                request.method,
                request.url.path,
                exc.status_code,
                exc.code,
            )
        return _error_response(
            request,
            status_code=exc.status_code,
            error_code=exc.code,
            message=exc.message,
            details=exc.details or None,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        sanitized_errors = []
        for err in exc.errors():
            # Never echo raw user input (e.g. SMS text or tokens) back in error details.
            sanitized_errors.append(
                {
                    "field": ".".join(str(p) for p in err.get("loc", ())),
                    "type": err.get("type", "validation_error"),
                    "msg": err.get("msg", "Invalid value"),
                }
            )
        return _error_response(
            request,
            status_code=422,
            error_code="validation_error",
            message="Request validation failed.",
            details={"errors": sanitized_errors},
        )

    @app.exception_handler(HTTPException)
    async def handle_http_exception(request: Request, exc: HTTPException) -> JSONResponse:
        code_map = {
            400: "bad_request",
            401: "unauthorized",
            403: "forbidden",
            404: "not_found",
            405: "method_not_allowed",
            409: "conflict",
            413: "payload_too_large",
            422: "validation_error",
            429: "rate_limit_exceeded",
            503: "service_unavailable",
        }
        return _error_response(
            request,
            status_code=exc.status_code,
            error_code=code_map.get(exc.status_code, "http_error"),
            message=str(exc.detail) if exc.detail else "Request failed.",
            headers=dict(exc.headers) if exc.headers else None,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.error(
            "Unhandled server exception req_id=%s on %s %s: %s",
            getattr(request.state, "request_id", None),
            request.method,
            request.url.path,
            type(exc).__name__,
        )
        return _error_response(
            request,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            error_code="internal_server_error",
            message="An unexpected internal error occurred.",
        )
