"""Stable AI service integration contract (Member 1 <-> Member 2 boundary).

Member 2 implements the AI classifier, URL security, Unified AI Risk Engine,
and BAAI/bge-small-en-v1.5 semantic embedding engine (``backend.main:app``).
FastAPI interacts ONLY through the ``AIServiceClient`` protocol and validated
``AnalysisResult`` schema.

``HttpAIServiceClient`` supports BOTH:
  1. Member 2's actual Unified AI Risk Engine endpoints:
       - ``POST {AI_SERVICE_URL}/api/v1/ai-risk/analyze``
       - ``GET  {AI_SERVICE_URL}/api/v1/ai-risk/health``
  2. The legacy microservice contract (automatic fallback on HTTP 404):
       - ``POST {AI_SERVICE_URL}/analyze``
       - ``GET  {AI_SERVICE_URL}/health``

NEVER add hardcoded predictions, fake confidence scores, or MiniLM here.
"""

from __future__ import annotations

import asyncio
import time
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

_MEMBER2_ANALYZE_PATH = "/api/v1/ai-risk/analyze"
_MEMBER2_HEALTH_PATH = "/api/v1/ai-risk/health"
_LEGACY_ANALYZE_PATH = "/analyze"
_LEGACY_HEALTH_PATH = "/health"

# Short negative cache so misconfigured URLs returning 404 do not spam self-calls per email.
_MISSING_ENDPOINT_TTL_SECONDS = 60.0
_missing_endpoint_until: dict[str, float] = {}


def reset_ai_endpoint_cache() -> None:
    """Clear negative endpoint cache (useful for tests or after config changes)."""
    _missing_endpoint_until.clear()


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


def _map_member2_classification(
    predicted_category: Optional[str],
    risk_category: Optional[str],
) -> Classification:
    pred = (predicted_category or "").strip().lower()
    risk = (risk_category or "").strip().lower()

    if pred in {"scam", "phishing"}:
        return "scam"
    if pred == "spam":
        return "spam"
    if pred == "legitimate":
        if risk in {"medium risk", "high risk", "critical risk"}:
            return "suspicious"
        return "legitimate"

    if risk in {"critical risk", "high risk"}:
        return "scam"
    if risk == "medium risk":
        return "suspicious"
    return "legitimate"


def _map_member2_decision(risk_category: Optional[str]) -> Decision:
    risk = (risk_category or "").strip().lower()
    if risk in {"critical risk", "high risk"}:
        return "quarantine"
    if risk in {"medium risk", "low risk"}:
        return "review"
    return "allow"


def map_ai_risk_response_to_analysis_result(payload: dict[str, Any]) -> AnalysisResult:
    """Deterministically convert Member 2's real ``AiRiskAnalyzeResponse`` into ``AnalysisResult``.

    Raises ``AIServiceUnavailableError`` when the AI engine reports ``unavailable``
    or ``failed`` status, or when required numeric fields are invalid.
    Never fabricates spam predictions or confidence values.
    """
    if not isinstance(payload, dict):
        raise AIServiceUnavailableError(
            "AI analysis service returned an invalid response payload.",
            code="ai_service_invalid_response",
        )

    status = str(payload.get("analysis_status", "")).strip().lower()
    if status in {"unavailable", "failed"}:
        raise AIServiceUnavailableError(
            "AI risk engine reported that analysis components are unavailable.",
            code="ai_service_unavailable",
        )

    try:
        raw_score = float(payload["risk_score"])
    except (KeyError, TypeError, ValueError) as exc:
        raise AIServiceUnavailableError(
            "AI analysis service returned an invalid risk_score.",
            code="ai_service_invalid_response",
        ) from exc
    risk_score = max(0, min(100, round(raw_score)))

    raw_conf = payload.get("classifier_confidence")
    if raw_conf is None:
        confidence = 0.0
    else:
        try:
            confidence = max(0.0, min(1.0, float(raw_conf)))
        except (TypeError, ValueError) as exc:
            raise AIServiceUnavailableError(
                "AI analysis service returned an invalid classifier_confidence.",
                code="ai_service_invalid_response",
            ) from exc

    risk_category = payload.get("risk_category")
    predicted_category = payload.get("predicted_category")
    classification = _map_member2_classification(
        str(predicted_category) if predicted_category is not None else None,
        str(risk_category) if risk_category is not None else None,
    )
    decision = _map_member2_decision(
        str(risk_category) if risk_category is not None else None
    )

    reasons: list[str] = []
    raw_reasons = payload.get("detection_reasons")
    if isinstance(raw_reasons, list):
        for item in raw_reasons:
            if isinstance(item, dict):
                text = str(item.get("explanation") or item.get("indicator_code") or "").strip()
            else:
                text = str(item).strip()
            if text and text not in reasons:
                reasons.append(text)
            if len(reasons) >= 25:
                break

    if not reasons:
        raw_rules = payload.get("rule_based_indicators")
        if isinstance(raw_rules, list):
            for code in raw_rules:
                text = str(code).strip()
                if text and text not in reasons:
                    reasons.append(text)
                if len(reasons) >= 25:
                    break

    model_versions = payload.get("model_versions")
    model_version = "ai-risk-engine-v1"
    if isinstance(model_versions, dict) and model_versions:
        preferred = model_versions.get("sklearn_classifier") or model_versions.get("ai_risk_engine")
        if preferred:
            model_version = str(preferred)[:64]
        else:
            first_key = next(iter(model_versions))
            model_version = f"{first_key}:{model_versions[first_key]}"[:64]

    try:
        return AnalysisResult(
            classification=classification,
            confidence=confidence,
            risk_score=risk_score,
            decision=decision,
            reasons=reasons,
            model_version=model_version,
        )
    except PydanticValidationError as exc:
        logger.warning("AI risk response failed AnalysisResult validation.")
        raise AIServiceUnavailableError(
            "AI analysis service returned an invalid response payload.",
            code="ai_service_invalid_response",
        ) from exc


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
    """HTTP adapter for calling Member 2's AI backend (or a legacy ``/analyze`` service)."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout_seconds: float = 10.0,
        api_key: Optional[str] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = httpx.Timeout(timeout_seconds)
        self._transport = transport
        self._headers: dict[str, str] = {"Accept": "application/json"}
        if api_key:
            self._headers["Authorization"] = f"Bearer {api_key}"

    def _client(self, timeout: Optional[httpx.Timeout] = None) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=timeout or self._timeout,
            transport=self._transport,
        )

    def _raise_for_status(self, response: httpx.Response) -> None:
        if response.status_code in {401, 403}:
            raise AIServiceUnavailableError(
                f"AI analysis service rejected authentication credentials (HTTP {response.status_code}).",
                code="ai_service_auth_failed",
            )
        if response.status_code == 429:
            retry_after = (response.headers.get("Retry-After") or "").strip()
            detail = f" (Retry-After: {retry_after}s)" if retry_after.isdigit() else ""
            raise AIServiceUnavailableError(
                f"AI analysis service rate limit exceeded (HTTP 429){detail}.",
                code="ai_service_rate_limited",
            )
        if response.status_code >= 500:
            raise AIServiceUnavailableError(
                f"AI analysis service returned a server error (HTTP {response.status_code}).",
                code="ai_service_error",
            )
        if response.status_code >= 400:
            raise AIServiceUnavailableError(
                f"AI analysis service rejected the request (HTTP {response.status_code}).",
                code="ai_service_rejected",
            )

    def _parse_json(self, response: httpx.Response) -> dict[str, Any]:
        try:
            data = response.json()
        except ValueError as exc:
            logger.warning("AI service returned non-JSON response.")
            raise AIServiceUnavailableError(
                "AI analysis service returned an invalid response payload.",
                code="ai_service_invalid_response",
            ) from exc
        if not isinstance(data, dict):
            raise AIServiceUnavailableError(
                "AI analysis service returned an invalid response payload.",
                code="ai_service_invalid_response",
            )
        return data

    async def analyze_message(self, message: str, metadata: dict[str, Any]) -> AnalysisResult:
        lower_base = self._base_url.lower()
        explicit_member2 = lower_base.endswith(_MEMBER2_ANALYZE_PATH)
        explicit_legacy = lower_base.endswith(_LEGACY_ANALYZE_PATH) and not explicit_member2

        member2_payload = {
            "message": message,
            "include_semantic_search": bool(metadata.get("include_semantic_search", False)),
        }
        legacy_payload = {"message": message, "metadata": metadata}

        blocked_until = _missing_endpoint_until.get(self._base_url, 0.0)
        if blocked_until > time.monotonic():
            raise AIServiceUnavailableError(
                "Configured AI_SERVICE_URL does not expose /api/v1/ai-risk/analyze or /analyze (HTTP 404).",
                code="ai_service_endpoint_missing",
            )

        max_attempts = 2
        for attempt in range(max_attempts):
            try:
                async with self._client() as client:
                    if explicit_legacy:
                        response = await client.post(
                            self._base_url,
                            json=legacy_payload,
                            headers=self._headers,
                        )
                        if response.status_code >= 500 and attempt + 1 < max_attempts:
                            await asyncio.sleep(1.0)
                            continue
                        self._raise_for_status(response)
                        return AnalysisResult.model_validate(self._parse_json(response))

                    member2_url = (
                        self._base_url
                        if explicit_member2
                        else f"{self._base_url}{_MEMBER2_ANALYZE_PATH}"
                    )
                    response = await client.post(
                        member2_url,
                        json=member2_payload,
                        headers=self._headers,
                    )

                    # Fall back to legacy /analyze contract only when /api/v1/ai-risk/analyze is absent.
                    if response.status_code == 404 and not explicit_member2:
                        legacy_url = f"{self._base_url}{_LEGACY_ANALYZE_PATH}"
                        legacy_res = await client.post(
                            legacy_url,
                            json=legacy_payload,
                            headers=self._headers,
                        )
                        if legacy_res.status_code == 404:
                            _missing_endpoint_until[self._base_url] = (
                                time.monotonic() + _MISSING_ENDPOINT_TTL_SECONDS
                            )
                            raise AIServiceUnavailableError(
                                "Configured AI_SERVICE_URL does not expose /api/v1/ai-risk/analyze or /analyze (HTTP 404).",
                                code="ai_service_endpoint_missing",
                            )
                        if legacy_res.status_code >= 500 and attempt + 1 < max_attempts:
                            await asyncio.sleep(1.0)
                            continue
                        self._raise_for_status(legacy_res)
                        return AnalysisResult.model_validate(self._parse_json(legacy_res))

                    if response.status_code >= 500 and attempt + 1 < max_attempts:
                        await asyncio.sleep(1.0)
                        continue
                    self._raise_for_status(response)
                    _missing_endpoint_until.pop(self._base_url, None)
                    return map_ai_risk_response_to_analysis_result(self._parse_json(response))
            except httpx.TimeoutException as exc:
                if attempt + 1 < max_attempts:
                    await asyncio.sleep(1.0)
                    continue
                logger.warning("AI service request timed out after retry.")
                raise AIServiceTimeoutError("AI analysis request timed out.") from exc
            except httpx.RequestError as exc:
                logger.warning("AI service request failed: %s", type(exc).__name__)
                raise AIServiceUnavailableError("AI analysis service could not be reached.") from exc
            except PydanticValidationError as exc:
                logger.warning("AI service returned invalid response schema.")
                raise AIServiceUnavailableError(
                    "AI analysis service returned an invalid response payload.",
                    code="ai_service_invalid_response",
                ) from exc
        raise AIServiceUnavailableError("AI analysis service could not be reached.")

    async def health_check(self) -> dict[str, Any]:
        lower_base = self._base_url.lower()
        root_base = self._base_url
        if lower_base.endswith(_MEMBER2_ANALYZE_PATH):
            root_base = self._base_url[: -len(_MEMBER2_ANALYZE_PATH)].rstrip("/")
        elif lower_base.endswith(_LEGACY_ANALYZE_PATH):
            root_base = self._base_url[: -len(_LEGACY_ANALYZE_PATH)].rstrip("/")

        probe_timeout = httpx.Timeout(5.0)
        try:
            async with self._client(timeout=probe_timeout) as client:
                response = await client.get(
                    f"{root_base}{_MEMBER2_HEALTH_PATH}",
                    headers=self._headers,
                )
                if response.status_code == 200:
                    data = response.json() if response.content else {}
                    raw_status = str(data.get("status", "")).strip().lower()
                    return {
                        "status": "healthy" if raw_status in {"ready", "ok", "healthy"} else "degraded",
                        "configured": True,
                        "contract": "member2_ai_risk",
                        "http_status": 200,
                        "available_components": data.get("available_components", []),
                        "unavailable_components": data.get("unavailable_components", []),
                    }

                if response.status_code == 404:
                    legacy_res = await client.get(
                        f"{root_base}{_LEGACY_HEALTH_PATH}",
                        headers=self._headers,
                    )
                    if legacy_res.status_code == 200:
                        leg_data = legacy_res.json() if legacy_res.content else {}
                        svc_name = str(leg_data.get("service", "")).strip()
                        # Prevent false-positive "healthy" when AI_SERVICE_URL points to the Core FastAPI server itself.
                        if svc_name == "LoanShield AI API" and "onnx_artifact_present" not in leg_data:
                            _missing_endpoint_until[self._base_url] = (
                                time.monotonic() + _MISSING_ENDPOINT_TTL_SECONDS
                            )
                            return {
                                "status": "misconfigured",
                                "configured": True,
                                "contract": "core_api_self_url",
                                "http_status": 404,
                                "detail": "AI_SERVICE_URL points to Core API; /api/v1/ai-risk/health returned 404.",
                            }
                    return {
                        "status": "healthy" if legacy_res.status_code == 200 else "degraded",
                        "configured": True,
                        "contract": "legacy",
                        "http_status": legacy_res.status_code,
                    }

                return {
                    "status": "degraded",
                    "configured": True,
                    "contract": "member2_ai_risk",
                    "http_status": response.status_code,
                }
        except (httpx.RequestError, ValueError) as exc:
            return {
                "status": "unavailable",
                "configured": True,
                "detail": type(exc).__name__,
            }
