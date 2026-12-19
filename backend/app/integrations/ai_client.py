"""Stable AI service integration contract (Member 1 <-> Member 2 boundary).

Member 2 implements the AI classifier and BAAI/bge-small-en-v1.5 semantic
embedding engine on branch ``backend-ai``. FastAPI interacts ONLY through the
``AIServiceClient`` protocol and validated ``AnalysisResult`` schema.

NEVER add hardcoded predictions, fake confidence scores, or MiniLM here.
"""

from __future__ import annotations

from typing import Any, Literal, Optional, Protocol

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError as PydanticValidationError

from backend.app.core.exceptions import (
    AIServiceTimeoutError,
    AIServiceUnavailableError,
)
from backend.app.core.logging import get_app_logger

logger = get_app_logger("loanshield.api.ai_client")

Classification = Literal["spam", "legitimate", "suspicious", "scam"]
Decision = Literal["allow", "review", "quarantine"]


class AnalysisResult(BaseModel):
    """Validated response contract expected from Member 2's AI engine."""

    model_config = ConfigDict(extra="ignore")

    classification: Classification
    confidence: float = Field(ge=0.0, le=1.0)
    risk_score: int = Field(ge=0, le=100)
    decision: Decision
    reasons: list[str] = Field(default_factory=list, max_length=25)
    model_version: str = Field(min_length=1, max_length=64)


class AIServiceClient(Protocol):
    """Protocol implemented by Member 2's adapter, HTTP client, or test doubles."""

    async def analyze_message(self, message: str, metadata: dict[str, Any]) -> AnalysisResult:
        """Analyze an SMS message and return a validated ``AnalysisResult``."""

    async def health_check(self) -> dict[str, Any]:
        """Return actual readiness info for the configured AI service."""


class UnavailableAIServiceClient:
    """Default adapter when Member 2's AI service is not yet configured/wired.

    Honestly fails with HTTP 503 instead of fabricating spam predictions.
    """

    async def analyze_message(self, message: str, metadata: dict[str, Any]) -> AnalysisResult:  # noqa: ARG002
        raise AIServiceUnavailableError(
            "AI analysis service is not yet integrated or configured (AI_SERVICE_URL is unset).",
            code="ai_service_unavailable",
        )

    async def health_check(self) -> dict[str, Any]:
        return {
            "status": "unavailable",
            "configured": False,
            "detail": "AI_SERVICE_URL is not configured.",
        }


class HttpAIServiceClient:
    """Optional HTTP adapter for calling Member 2's AI microservice over REST."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout_seconds: float = 10.0,
        api_key: Optional[str] = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = httpx.Timeout(timeout_seconds)
        self._headers: dict[str, str] = {"Accept": "application/json"}
        if api_key:
            self._headers["Authorization"] = f"Bearer {api_key}"

    async def analyze_message(self, message: str, metadata: dict[str, Any]) -> AnalysisResult:
        url = f"{self._base_url}/analyze"
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                response = await client.post(
                    url,
                    json={"message": message, "metadata": metadata},
                    headers=self._headers,
                )
        except httpx.TimeoutException as exc:
            logger.warning("AI service request timed out.")
            raise AIServiceTimeoutError("AI analysis request timed out.") from exc
        except httpx.RequestError as exc:
            logger.warning("AI service request failed: %s", type(exc).__name__)
            raise AIServiceUnavailableError("AI analysis service could not be reached.") from exc

        if response.status_code >= 500:
            raise AIServiceUnavailableError(
                "AI analysis service returned a server error.",
                code="ai_service_error",
            )
        if response.status_code >= 400:
            raise AIServiceUnavailableError(
                "AI analysis service rejected the request.",
                code="ai_service_rejected",
            )

        try:
            return AnalysisResult.model_validate(response.json())
        except (ValueError, PydanticValidationError) as exc:
            logger.warning("AI service returned invalid response schema.")
            raise AIServiceUnavailableError(
                "AI analysis service returned an invalid response payload.",
                code="ai_service_invalid_response",
            ) from exc

    async def health_check(self) -> dict[str, Any]:
        url = f"{self._base_url}/health"
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(3.0)) as client:
                response = await client.get(url, headers=self._headers)
            return {
                "status": "healthy" if response.status_code == 200 else "degraded",
                "configured": True,
                "http_status": response.status_code,
            }
        except httpx.RequestError as exc:
            return {
                "status": "unavailable",
                "configured": True,
                "detail": type(exc).__name__,
            }
