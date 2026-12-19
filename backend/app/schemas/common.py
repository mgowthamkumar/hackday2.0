"""Shared API response schemas."""

from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict


class RootResponse(BaseModel):
    status: Literal["success"] = "success"
    message: str = "LoanShield AI API is running"
    version: str = "v1"


class HealthResponse(BaseModel):
    status: Literal["healthy"] = "healthy"
    service: str = "LoanShield AI API"
    version: str = "v1"


class ReadinessResponse(BaseModel):
    status: Literal["healthy", "degraded"]
    service: str = "LoanShield AI API"
    version: str = "v1"
    dependencies: dict[str, Any]


class ErrorResponse(BaseModel):
    error_code: str
    message: str
    request_id: Optional[str] = None
    details: Optional[dict[str, Any]] = None


class MessageResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str
