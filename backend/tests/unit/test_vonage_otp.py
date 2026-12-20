"""Unit tests for Vonage Verify API v1 integration (synthetic data, mocked HTTP)."""

from __future__ import annotations

from urllib.parse import parse_qs

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.api.v1 import auth as auth_router
from backend.app.config import AppSettings
from backend.app.core.exceptions import ApiError, register_exception_handlers
from backend.app.dependencies import enforce_unauth_ip_rate_limit, get_vonage_client
from backend.app.integrations.vonage import VonageVerifyClient


def test_vonage_secrets_redacted_from_settings() -> None:
    cfg = AppSettings(
        _env_file=None,
        environment="test",
        vonage_api_key="test-key-123",
        vonage_api_secret="super-secret-xyz",
    )
    secrets = cfg.secret_values()
    assert "test-key-123" in secrets
    assert "super-secret-xyz" in secrets
    assert "super-secret-xyz" not in repr(cfg)


@pytest.mark.anyio
async def test_vonage_unconfigured_returns_503() -> None:
    client = VonageVerifyClient(api_key=None, api_secret=None)
    with pytest.raises(ApiError) as exc_start:
        await client.start_verification("+919876543210")
    assert exc_start.value.status_code == 503
    assert exc_start.value.code == "otp_provider_unconfigured"

    with pytest.raises(ApiError) as exc_check:
        await client.check_verification("req-1234", "123456")
    assert exc_check.value.status_code == 503


@pytest.mark.anyio
async def test_vonage_start_and_check_success() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        form = parse_qs(request.content.decode("utf-8"))
        assert form["api_key"] == ["k-test"]
        assert form["api_secret"] == ["s-test"]
        if request.url.path == "/verify/json":
            assert form["number"] == ["919876543210"]
            assert form["brand"] == ["LoanShield"]
            assert form["code_length"] == ["6"]
            return httpx.Response(200, json={"status": "0", "request_id": "von-req-999"})
        if request.url.path == "/verify/check/json":
            assert form["request_id"] == ["von-req-999"]
            assert form["code"] == ["654321"]
            return httpx.Response(200, json={"status": "0"})
        return httpx.Response(404)

    client = VonageVerifyClient(
        api_key="k-test",
        api_secret="s-test",
        transport=httpx.MockTransport(handler),
    )
    started = await client.start_verification("+919876543210")
    assert started.request_id == "von-req-999"
    assert started.phone_e164 == "+919876543210"

    checked = await client.check_verification("von-req-999", "654321")
    assert checked.verified is True


@pytest.mark.anyio
async def test_vonage_error_mapping() -> None:
    def make_client(payload: dict) -> VonageVerifyClient:
        return VonageVerifyClient(
            api_key="k",
            api_secret="s",
            transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=payload)),
        )

    with pytest.raises(ApiError) as exc_bad:
        await make_client({"status": "16", "error_text": "Wrong code"}).check_verification(
            "req-1", "111111"
        )
    assert exc_bad.value.status_code == 401
    assert exc_bad.value.code == "invalid_otp"

    with pytest.raises(ApiError) as exc_exp:
        await make_client({"status": "6", "error_text": "Not found"}).check_verification(
            "req-1", "111111"
        )
    assert exc_exp.value.status_code == 401
    assert exc_exp.value.code == "otp_expired"

    with pytest.raises(ApiError) as exc_auth:
        await make_client({"status": "4", "error_text": "Bad creds"}).start_verification(
            "+919876543210"
        )
    assert exc_auth.value.status_code == 503
    assert exc_auth.value.code == "otp_provider_auth_failed"

    with pytest.raises(ApiError) as exc_wl:
        await make_client(
            {"status": "29", "error_text": "Non White-listed Destination - rejected"}
        ).start_verification("+919876543211")
    assert exc_wl.value.status_code == 403
    assert exc_wl.value.code == "otp_destination_not_whitelisted"


@pytest.mark.anyio
async def test_vonage_routes_distinct_dynamic_users() -> None:
    recipients: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        form = parse_qs(request.content.decode("utf-8"))
        recipients.append(form["number"][0])
        return httpx.Response(200, json={"status": "0", "request_id": f"req-{len(recipients)}"})

    client = VonageVerifyClient(
        api_key="k",
        api_secret="s",
        transport=httpx.MockTransport(handler),
    )
    a = await client.start_verification("+919876543210")
    b = await client.start_verification("+919876543211")
    assert recipients == ["919876543210", "919876543211"]
    assert a.request_id != b.request_id


def test_auth_otp_routes_send_and_verify() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/verify/json":
            return httpx.Response(200, json={"status": "0", "request_id": "route-req-1"})
        if request.url.path == "/verify/check/json":
            return httpx.Response(200, json={"status": "0"})
        return httpx.Response(404)

    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(auth_router.router, prefix="/api/v1")
    app.dependency_overrides[enforce_unauth_ip_rate_limit] = lambda: None
    app.dependency_overrides[get_vonage_client] = lambda: VonageVerifyClient(
        api_key="k",
        api_secret="s",
        transport=httpx.MockTransport(handler),
    )

    tc = TestClient(app)
    r_bad = tc.post("/api/v1/auth/otp/send", json={"phone": "98765"})
    assert r_bad.status_code == 422

    r_send = tc.post("/api/v1/auth/otp/send", json={"phone": "+919876543210"})
    assert r_send.status_code == 200
    assert r_send.json() == {
        "otp_requested": True,
        "request_id": "route-req-1",
        "phone": "+919876543210",
        "provider": "vonage",
    }

    r_verify = tc.post(
        "/api/v1/auth/otp/verify",
        json={"request_id": "route-req-1", "code": "123456"},
    )
    assert r_verify.status_code == 200
    assert r_verify.json()["verified"] is True
    assert r_verify.json()["provider"] == "vonage"
