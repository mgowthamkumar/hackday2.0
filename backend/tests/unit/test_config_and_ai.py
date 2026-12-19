"""Unit tests for FastAPI configuration, health checks, and AI service contract."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError as PydanticValidationError

from backend.app.config import AppSettings
from backend.app.dependencies import get_ai_service
from backend.app.integrations.ai_client import (
    AnalysisResult,
    HttpAIServiceClient,
    UnavailableAIServiceClient,
    map_ai_risk_response_to_analysis_result,
)
from backend.app.core.exceptions import AIServiceTimeoutError, AIServiceUnavailableError
from backend.app.main import create_app


def test_app_startup_and_routes_registered(api_env: dict) -> None:
    app = api_env["app"]
    paths = set(app.openapi()["paths"].keys())
    expected = {
        "/",
        "/health",
        "/health/ready",
        "/api/v1/auth/verify",
        "/api/v1/auth/logout",
        "/api/v1/devices/register",
        "/api/v1/devices",
        "/api/v1/devices/{device_id}",
        "/api/v1/consent/grant",
        "/api/v1/consent/revoke",
        "/api/v1/consent/status",
        "/api/v1/sms/analyze",
        "/api/v1/sms/sync",
        "/api/v1/sms/history",
        "/api/v1/sms/{message_id}",
        "/api/v1/analytics/overview",
        "/api/v1/analytics/detections",
        "/api/v1/analytics/trends",
        "/api/v1/reports/spam",
        "/api/v1/reports",
    }
    assert expected.issubset(paths)


def test_root_endpoint_exact_contract(api_env: dict) -> None:
    client = TestClient(api_env["app"])
    res = client.get("/")
    assert res.status_code == 200
    assert res.json() == {
        "status": "success",
        "message": "LoanShield AI API is running",
        "version": "v1",
    }
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"
    assert res.headers.get("X-Request-ID")


def test_health_endpoint_exact_contract(api_env: dict) -> None:
    client = TestClient(api_env["app"])
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {
        "status": "healthy",
        "service": "LoanShield AI API",
        "version": "v1",
    }
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"
    assert res.headers.get("X-Request-ID")


def test_readiness_endpoint_probes_actual_dependencies(api_env: dict) -> None:
    client = TestClient(api_env["app"])
    with patch(
        "backend.app.main.probe_supabase_health",
        new=AsyncMock(return_value={"status": "healthy", "http_status": 200}),
    ):
        res = client.get("/health/ready")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "healthy"
    assert body["dependencies"]["supabase_auth"]["status"] == "healthy"
    assert body["dependencies"]["ai_service"]["status"] == "unavailable"

    with patch(
        "backend.app.main.probe_supabase_health",
        new=AsyncMock(return_value={"status": "unavailable", "detail": "ConnectError"}),
    ):
        res = client.get("/health/ready")
    assert res.status_code == 503
    assert res.json()["status"] == "degraded"


def test_configuration_validation_production_safety() -> None:
    with pytest.raises(PydanticValidationError):
        AppSettings(environment="production", debug=True, cors_origins="https://app.example.com")

    with pytest.raises(PydanticValidationError):
        AppSettings(environment="production", debug=False, cors_origins="*")

    with pytest.raises(PydanticValidationError):
        AppSettings(api_version="1")

    valid = AppSettings(
        environment="production",
        debug=False,
        cors_origins="https://mgowthamkumar.github.io",
        supabase_url="https://example.supabase.co",
        supabase_anon_key="anon-key",
    )
    assert valid.cors_origin_list == ["https://mgowthamkumar.github.io"]
    assert valid.api_prefix == "/api/v1"


@pytest.mark.anyio
async def test_ai_unavailable_client_raises_503() -> None:
    client = UnavailableAIServiceClient()
    with pytest.raises(AIServiceUnavailableError) as exc_info:
        await client.analyze_message("test sms", {})
    assert exc_info.value.status_code == 503


def test_analysis_result_schema_validation() -> None:
    valid = AnalysisResult(
        classification="spam",
        confidence=0.94,
        risk_score=88,
        decision="quarantine",
        reasons=["Suspicious fee"],
        model_version="loanshield-v1",
    )
    assert valid.risk_score == 88

    with pytest.raises(PydanticValidationError):
        AnalysisResult(
            classification="spam",
            confidence=1.5,
            risk_score=88,
            decision="quarantine",
            reasons=[],
            model_version="v1",
        )
    with pytest.raises(PydanticValidationError):
        AnalysisResult(
            classification="unknown_label",  # type: ignore[arg-type]
            confidence=0.5,
            risk_score=50,
            decision="review",
            reasons=[],
            model_version="v1",
        )


def test_unconfigured_app_still_boots_for_liveness() -> None:
    cfg = AppSettings(environment="test", supabase_url=None, supabase_anon_key=None)
    app = create_app(settings=cfg)
    client = TestClient(app)
    assert client.get("/health").status_code == 200
    assert client.get("/health/ready").status_code == 503


def test_map_member2_ai_risk_response_contract() -> None:
    scam = map_ai_risk_response_to_analysis_result(
        {
            "analysis_id": "SYN-1",
            "risk_score": 87.6,
            "risk_category": "Critical Risk",
            "predicted_category": "Phishing",
            "classifier_confidence": 0.92,
            "detection_reasons": [
                {"indicator_code": "OTP_HARVESTING_REQUEST", "explanation": "Requests confidential OTP."}
            ],
            "rule_based_indicators": ["OTP_HARVESTING_REQUEST"],
            "analysis_status": "complete",
            "model_versions": {"sklearn_classifier": "sklearn-v2"},
        }
    )
    assert scam.classification == "scam"
    assert scam.decision == "quarantine"
    assert scam.risk_score == 88
    assert scam.confidence == pytest.approx(0.92)
    assert scam.reasons == ["Requests confidential OTP."]
    assert scam.model_version == "sklearn-v2"

    legit = map_ai_risk_response_to_analysis_result(
        {
            "risk_score": 4.0,
            "risk_category": "Safe",
            "predicted_category": "Legitimate",
            "classifier_confidence": None,
            "detection_reasons": [],
            "analysis_status": "partial",
            "model_versions": {},
        }
    )
    assert legit.classification == "legitimate"
    assert legit.decision == "allow"
    assert legit.confidence == 0.0

    with pytest.raises(AIServiceUnavailableError):
        map_ai_risk_response_to_analysis_result(
            {"risk_score": 0, "analysis_status": "unavailable"}
        )

    with pytest.raises(AIServiceUnavailableError):
        map_ai_risk_response_to_analysis_result({"analysis_status": "complete"})


@pytest.mark.anyio
async def test_http_ai_client_calls_member2_endpoint_and_auth() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/api/v1/ai-risk/analyze":
            assert request.headers.get("authorization") == "Bearer test-service-jwt"
            body = json.loads(request.content.decode("utf-8"))
            assert body["message"] == "SYNTHETIC: Pay fee Rs 999 now for instant loan"
            assert body["include_semantic_search"] is False
            return httpx.Response(
                200,
                json={
                    "analysis_id": "SYN-2",
                    "risk_score": 76.2,
                    "risk_category": "High Risk",
                    "predicted_category": "Scam",
                    "classifier_confidence": 0.89,
                    "detection_reasons": [
                        {
                            "indicator_code": "ADVANCE_PAYMENT_REQUEST",
                            "explanation": "Advance fee requested before loan disbursement.",
                        }
                    ],
                    "analysis_status": "complete",
                    "model_versions": {"sklearn_classifier": "m2-v1"},
                },
            )
        if request.url.path == "/api/v1/ai-risk/health":
            return httpx.Response(
                200,
                json={
                    "status": "ready",
                    "available_components": ["classifier", "url_security", "rules"],
                    "unavailable_components": ["pgvector"],
                },
            )
        return httpx.Response(404)

    client = HttpAIServiceClient(
        "https://ai.example.test",
        api_key="test-service-jwt",
        transport=httpx.MockTransport(handler),
    )
    res = await client.analyze_message("SYNTHETIC: Pay fee Rs 999 now for instant loan", {})
    assert res.classification == "scam"
    assert res.decision == "quarantine"
    assert res.risk_score == 76
    assert res.model_version == "m2-v1"

    health = await client.health_check()
    assert health["status"] == "healthy"
    assert health["contract"] == "member2_ai_risk"
    assert len(seen) == 2


@pytest.mark.anyio
async def test_http_ai_client_falls_back_to_legacy_contract_on_404() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/ai-risk/analyze":
            return httpx.Response(404, json={"detail": "Not Found"})
        if request.url.path == "/analyze":
            return httpx.Response(
                200,
                json={
                    "classification": "spam",
                    "confidence": 0.81,
                    "risk_score": 65,
                    "decision": "review",
                    "reasons": ["Synthetic spam indicator"],
                    "model_version": "legacy-v1",
                },
            )
        if request.url.path == "/api/v1/ai-risk/health":
            return httpx.Response(404)
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(404)

    client = HttpAIServiceClient(
        "https://legacy-ai.example.test",
        transport=httpx.MockTransport(handler),
    )
    result = await client.analyze_message("SYNTHETIC: promotional loan SMS", {"sender_hash": "abc"})
    assert result.classification == "spam"
    assert result.model_version == "legacy-v1"

    health = await client.health_check()
    assert health["status"] == "healthy"
    assert health["contract"] == "legacy"


@pytest.mark.anyio
async def test_http_ai_client_error_handling() -> None:
    def auth_fail(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "Invalid token"})

    with pytest.raises(AIServiceUnavailableError) as exc_auth:
        await HttpAIServiceClient(
            "https://ai.example.test", transport=httpx.MockTransport(auth_fail)
        ).analyze_message("SYNTHETIC msg", {})
    assert exc_auth.value.code == "ai_service_auth_failed"

    def timeout_fail(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    with pytest.raises(AIServiceTimeoutError):
        await HttpAIServiceClient(
            "https://ai.example.test", transport=httpx.MockTransport(timeout_fail)
        ).analyze_message("SYNTHETIC msg", {})

    def conn_fail(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    client = HttpAIServiceClient(
        "https://ai.example.test", transport=httpx.MockTransport(conn_fail)
    )
    with pytest.raises(AIServiceUnavailableError):
        await client.analyze_message("SYNTHETIC msg", {})
    assert (await client.health_check())["status"] == "unavailable"


def test_readiness_reports_healthy_ai_when_member2_service_ready() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/ai-risk/health":
            return httpx.Response(200, json={"status": "ready"})
        return httpx.Response(404)

    cfg = AppSettings(
        _env_file=None,
        environment="test",
        supabase_url="https://example.supabase.co",
        supabase_anon_key="anon-key",
        database_url=None,
        redis_enabled=False,
    )
    app = create_app(settings=cfg)
    app.dependency_overrides[get_ai_service] = lambda: HttpAIServiceClient(
        "https://ai.example.test",
        transport=httpx.MockTransport(handler),
    )
    try:
        client = TestClient(app)
        with patch(
            "backend.app.main.probe_supabase_health",
            new=AsyncMock(return_value={"status": "healthy", "http_status": 200}),
        ):
            res = client.get("/health/ready")
        assert res.status_code == 200
        assert res.json()["status"] == "healthy"
        assert res.json()["dependencies"]["ai_service"]["status"] == "healthy"
    finally:
        app.dependency_overrides.pop(get_ai_service, None)
