"""Unit tests for FastAPI configuration, health checks, and AI service contract."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError as PydanticValidationError

from backend.app.config import AppSettings
from backend.app.integrations.ai_client import (
    AnalysisResult,
    UnavailableAIServiceClient,
)
from backend.app.core.exceptions import AIServiceUnavailableError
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
