"""Security tests: JWT verification, CORS, rate limiting, error consistency, size caps."""

from __future__ import annotations

import jwt
from fastapi.testclient import TestClient

from backend.app.config import AppSettings
from backend.app.dependencies import get_settings
from backend.tests.conftest import make_jwt


def test_missing_invalid_and_expired_jwt_rejected(api_env: dict) -> None:
    client = TestClient(api_env["app"])

    # Missing auth
    res = client.post("/api/v1/auth/verify")
    assert res.status_code == 401
    assert res.json()["error_code"] == "missing_token"

    # Malformed token
    res = client.post("/api/v1/auth/verify", headers={"Authorization": "Bearer not-a-jwt"})
    assert res.status_code == 401
    assert res.json()["error_code"] == "invalid_token"

    # Expired token
    expired = make_jwt(api_env["rsa_keys"], user_id=api_env["user_a"], exp_offset=-120)
    res = client.post("/api/v1/auth/verify", headers={"Authorization": f"Bearer {expired}"})
    assert res.status_code == 401
    assert res.json()["error_code"] == "expired_token"

    # Unsigned token (alg=none)
    unsigned = jwt.encode(
        {"sub": str(api_env["user_a"]), "aud": "authenticated", "iss": api_env["rsa_keys"]["issuer"], "role": "authenticated"},
        key="",
        algorithm="none",
    )
    res = client.post("/api/v1/auth/verify", headers={"Authorization": f"Bearer {unsigned}"})
    assert res.status_code == 401


def test_valid_jwt_verify_and_honest_logout(api_env: dict) -> None:
    client = TestClient(api_env["app"])
    headers = {"Authorization": f"Bearer {api_env['token_a']}"}

    res = client.post("/api/v1/auth/verify", headers=headers)
    assert res.status_code == 200
    body = res.json()
    assert body["authenticated"] is True
    assert body["user_id"] == str(api_env["user_a"])
    assert body["profile_found"] is True

    # Logout reports honest revocation semantics (admin mock present)
    res = client.post("/api/v1/auth/logout", headers=headers, json={"scope": "global"})
    assert res.status_code == 200
    logout_body = res.json()
    assert logout_body["logged_out"] is True
    assert logout_body["session_revoked"] is True
    assert "Stateless access tokens" in logout_body["access_token_note"]


def test_cors_allowlist_enforced(api_env: dict) -> None:
    client = TestClient(api_env["app"])

    ok = client.options(
        "/api/v1/devices",
        headers={
            "Origin": "https://mgowthamkumar.github.io",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert ok.headers.get("access-control-allow-origin") == "https://mgowthamkumar.github.io"

    blocked = client.options(
        "/api/v1/devices",
        headers={
            "Origin": "https://evil.example.com",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert blocked.headers.get("access-control-allow-origin") is None


def test_rate_limiting_and_payload_size_limit(api_env: dict) -> None:
    app = api_env["app"]
    strict_settings = AppSettings(
        environment="test",
        supabase_url="https://example-project.supabase.co",
        supabase_anon_key="test-anon-key-123456",
        cors_origins="https://mgowthamkumar.github.io",
        rate_limit_enabled=True,
        rate_limit_sms_analyze_per_minute=2,
        max_request_body_bytes=65536,
        redis_enabled=False,
        redis_rate_limit_enabled=False,
    )
    app.dependency_overrides[get_settings] = lambda: strict_settings
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {api_env['token_a']}"}

    # Register device and grant consent first (rate limit only wraps /sms/analyze).
    dev_res = client.post(
        "/api/v1/devices/register",
        headers=headers,
        json={"device_name": "Phone", "platform": "android", "device_identifier": "install-rl-1"},
    )
    device_id = dev_res.json()["id"]
    payload = {"message": "Loan fee test", "sender": "BANK", "device_id": device_id}

    # 1st & 2nd hit rate limiter pass through to consent check (403); 3rd hits 429!
    assert client.post("/api/v1/sms/analyze", headers=headers, json=payload).status_code == 403
    assert client.post("/api/v1/sms/analyze", headers=headers, json=payload).status_code == 403
    third = client.post("/api/v1/sms/analyze", headers=headers, json=payload)
    assert third.status_code == 429
    assert third.json()["error_code"] == "rate_limit_exceeded"
    assert int(third.headers.get("Retry-After", "0")) >= 1

    # Oversized payload rejected before reading body (413).
    huge_res = client.post(
        "/api/v1/sms/analyze",
        headers={**headers, "Content-Length": "100000"},
        content=b"{}",
    )
    assert huge_res.status_code == 413
    assert huge_res.json()["error_code"] == "payload_too_large"


def test_validation_error_never_echoes_raw_sms(api_env: dict) -> None:
    client = TestClient(api_env["app"])
    headers = {"Authorization": f"Bearer {api_env['token_a']}"}
    secret_sms = "TOP_SECRET_SMS_BODY_999888"
    res = client.post(
        "/api/v1/sms/analyze",
        headers=headers,
        json={"message": secret_sms, "sender": "BANK", "device_id": "not-a-uuid"},
    )
    assert res.status_code == 422
    assert res.json()["error_code"] == "validation_error"
    assert secret_sms not in res.text
    assert res.json().get("request_id")
