"""Comprehensive API security hardening test suite (Implementation 05/06)."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
from fastapi.testclient import TestClient
from pydantic import ValidationError as PydanticValidationError

from backend.app.config import AppSettings
from backend.app.dependencies import get_settings
from backend.app.main import create_app
from backend.supabase_core.logging_utils import redact_sensitive_text
from backend.tests.conftest import make_jwt


# --- 1. Authentication Hardening ---


def test_wrong_signature_audience_and_role_rejected(api_env: dict) -> None:
    client = TestClient(api_env["app"])
    rsa_keys = api_env["rsa_keys"]
    uid = api_env["user_a"]

    # Wrong RSA signing key (signature mismatch)
    rogue_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged_jwt = jwt.encode(
        {
            "sub": str(uid),
            "iss": rsa_keys["issuer"],
            "aud": "authenticated",
            "role": "authenticated",
            "exp": int(datetime.now(timezone.utc).timestamp()) + 300,
        },
        rogue_key,
        algorithm="RS256",
        headers={"kid": "test-kid-1"},
    )
    res = client.post("/api/v1/auth/verify", headers={"Authorization": f"Bearer {forged_jwt}"})
    assert res.status_code == 401
    assert res.json()["error_code"] == "invalid_token"

    # Wrong audience
    bad_aud = make_jwt(rsa_keys, user_id=uid, audience="anon-other")
    res = client.post("/api/v1/auth/verify", headers={"Authorization": f"Bearer {bad_aud}"})
    assert res.status_code == 401
    assert res.json()["error_code"] == "invalid_audience"

    # Wrong role (anon role JWT)
    bad_role = make_jwt(rsa_keys, user_id=uid, role="anon")
    res = client.post("/api/v1/auth/verify", headers={"Authorization": f"Bearer {bad_role}"})
    assert res.status_code == 401
    assert res.json()["error_code"] == "invalid_role"


# --- 2. Input Validation & Request Hardening ---


def test_content_type_invalid_json_chunked_body_and_request_id(api_env: dict) -> None:
    client = TestClient(api_env["app"])
    headers = {"Authorization": f"Bearer {api_env['token_a']}"}

    # Wrong Content-Type on POST with body -> 415
    res = client.post(
        "/api/v1/devices/register",
        headers={**headers, "Content-Type": "text/plain"},
        content=b"not json",
    )
    assert res.status_code == 415
    assert res.json()["error_code"] == "unsupported_media_type"

    # Malformed JSON -> 422 sanitized error
    res = client.post(
        "/api/v1/devices/register",
        headers={**headers, "Content-Type": "application/json"},
        content=b"{bad json",
    )
    assert res.status_code == 422
    assert res.json()["error_code"] == "validation_error"

    # Missing Content-Length / chunked oversized body rejected via actual body length check -> 413
    oversized = b'{"x":"' + (b"a" * 70_000) + b'"}'
    res = client.post(
        "/api/v1/devices/register",
        headers={**headers, "Content-Type": "application/json"},
        content=oversized,
    )
    assert res.status_code == 413
    assert res.json()["error_code"] == "payload_too_large"

    # Control-char / spoofed X-Request-ID is replaced with a clean hex UUID
    res = client.get("/health", headers={"X-Request-ID": "bad\r\nid with spaces!!"})
    assert res.status_code == 200
    assert "\n" not in res.headers["X-Request-ID"]
    assert "bad" not in res.headers["X-Request-ID"]


def test_strict_schema_validation_edge_cases(api_env: dict) -> None:
    client = TestClient(api_env["app"])
    headers = {"Authorization": f"Bearer {api_env['token_a']}"}

    # Device missing both identifier and hash
    res = client.post(
        "/api/v1/devices/register",
        headers=headers,
        json={"device_name": "Phone", "platform": "android"},
    )
    assert res.status_code == 422

    # Consent forbidden metadata key & excessive nesting
    res = client.post(
        "/api/v1/consent/grant",
        headers=headers,
        json={
            "consent_type": "sms_processing",
            "consent_version": "v1",
            "metadata": {"otp": "123456"},
        },
    )
    assert res.status_code == 422

    res = client.post(
        "/api/v1/consent/grant",
        headers=headers,
        json={
            "consent_type": "sms_processing",
            "consent_version": "v1",
            "metadata": {"a": {"b": {"c": {"d": 1}}}},
        },
    )
    assert res.status_code == 422

    # Excessively long SMS, whitespace-only SMS, far-future timestamp
    dev_res = client.post(
        "/api/v1/devices/register",
        headers=headers,
        json={"device_name": "Phone", "platform": "android", "device_identifier": "val-id-1"},
    )
    dev_id = dev_res.json()["id"]

    assert (
        client.post(
            "/api/v1/sms/analyze",
            headers=headers,
            json={"message": "x" * 2001, "sender": "BANK", "device_id": dev_id},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/sms/analyze",
            headers=headers,
            json={"message": "   ", "sender": "BANK", "device_id": dev_id},
        ).status_code
        == 422
    )
    future_ts = (datetime.now(timezone.utc) + timedelta(days=3)).isoformat()
    assert (
        client.post(
            "/api/v1/sms/analyze",
            headers=headers,
            json={"message": "Valid text", "sender": "BANK", "device_id": dev_id, "received_at": future_ts},
        ).status_code
        == 422
    )

    # Invalid pagination bounds & invalid UUID
    assert client.get("/api/v1/sms/history?limit=0", headers=headers).status_code == 422
    assert client.get("/api/v1/sms/history?limit=500", headers=headers).status_code == 422
    assert client.get("/api/v1/sms/history?offset=-5", headers=headers).status_code == 422
    assert client.get("/api/v1/devices/not-a-uuid", headers=headers).status_code == 422


# --- 3. Security Headers, HSTS, Production Docs & CORS ---


def test_security_headers_hsts_docs_and_readiness_privacy(api_env: dict) -> None:
    client = TestClient(api_env["app"])
    res = client.get("/health")
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["X-Frame-Options"] == "DENY"
    assert res.headers["Referrer-Policy"] == "no-referrer"
    assert "default-src 'none'" in res.headers["Content-Security-Policy"]
    assert "camera=()" in res.headers["Permissions-Policy"]
    # Non-production must NOT emit HSTS
    assert "Strict-Transport-Security" not in res.headers

    # Production API responses: HSTS only on HTTPS, docs disabled by default, no target hostnames leaked
    prod_settings = AppSettings(
        environment="production",
        debug=False,
        cors_origins="https://mgowthamkumar.github.io",
        supabase_url="https://example-project.supabase.co",
        supabase_anon_key="prod-anon-key",
        database_url="postgresql://postgres:pw@db.internal.secret:5432/postgres",
        redis_enabled=False,
        enable_api_docs=False,
    )
    prod_app = create_app(settings=prod_settings)
    prod_client = TestClient(prod_app)

    assert prod_client.get("/docs").status_code == 404
    assert prod_client.get("/openapi.json").status_code == 404

    https_res = prod_client.get("/health", headers={"X-Forwarded-Proto": "https"})
    assert "max-age=31536000" in https_res.headers.get("Strict-Transport-Security", "")

    with patch(
        "backend.app.main.probe_supabase_health",
        new=AsyncMock(return_value={"status": "healthy", "http_status": 200}),
    ):
        ready = prod_client.get("/health/ready")
    assert "db.internal.secret" not in ready.text
    assert "target" not in ready.text

    # Production rejects non-HTTPS CORS origin and wildcard with credentials
    with pytest.raises(PydanticValidationError):
        AppSettings(environment="production", cors_origins="http://insecure.example.com")
    with pytest.raises(PydanticValidationError):
        AppSettings(environment="development", cors_origins="*", cors_allow_credentials=True)


# --- 4. Unauthenticated IP Rate Limiting & Analytics/History Limits ---


def test_unauth_ip_rate_limit_blocks_token_flood_before_jwt(api_env: dict) -> None:
    app = api_env["app"]
    strict = AppSettings(
        environment="test",
        supabase_url="https://example-project.supabase.co",
        supabase_anon_key="test-anon-key-123456",
        cors_origins="https://mgowthamkumar.github.io",
        rate_limit_enabled=True,
        rate_limit_unauth_ip_per_minute=2,
        rate_limit_analytics_per_minute=1,
        rate_limit_history_per_minute=1,
        redis_enabled=False,
        redis_rate_limit_enabled=False,
    )
    app.dependency_overrides[get_settings] = lambda: strict
    client = TestClient(app)

    # First two bad tokens -> 401; third -> 429 before JWT verification!
    assert client.post("/api/v1/auth/verify", headers={"Authorization": "Bearer bad1"}).status_code == 401
    assert client.post("/api/v1/auth/verify", headers={"Authorization": "Bearer bad2"}).status_code == 401
    flood = client.post("/api/v1/auth/verify", headers={"Authorization": "Bearer bad3"})
    assert flood.status_code == 429
    assert int(flood.headers["Retry-After"]) >= 1

    headers = {"Authorization": f"Bearer {api_env['token_a']}"}
    assert client.get("/api/v1/analytics/overview", headers=headers).status_code == 200
    assert client.get("/api/v1/analytics/overview", headers=headers).status_code == 429
    assert client.get("/api/v1/sms/history", headers=headers).status_code == 200
    assert client.get("/api/v1/sms/history", headers=headers).status_code == 429


# --- 5. Safe Unexpected Error Handling & Secret Redaction ---


def test_unexpected_exception_hides_stack_trace_and_secrets(caplog: pytest.LogCaptureFixture) -> None:
    settings = AppSettings(
        environment="test",
        supabase_url="https://example-project.supabase.co",
        supabase_anon_key="anon-secret-key-999",
        redis_enabled=False,
    )
    app = create_app(settings=settings)

    @app.get("/_test_boom")
    async def boom() -> None:
        raise RuntimeError("postgresql://postgres:TOPSECRET@db:5432/postgres Traceback internal")

    client = TestClient(app, raise_server_exceptions=False)
    with caplog.at_level(logging.ERROR, logger="loanshield"):
        res = client.get("/_test_boom")

    assert res.status_code == 500
    body = res.json()
    assert body["error_code"] == "internal_server_error"
    assert "TOPSECRET" not in res.text
    assert "Traceback" not in res.text
    assert body.get("request_id")
    # Even server log line logs only exception type name, never raw secret string
    assert "TOPSECRET" not in caplog.text

    # Redaction utility strips Bearer tokens, JWTs, secrets & phone numbers
    sample = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef123456 +919876543210 password=hunter2"
    redacted = redact_sensitive_text(sample)
    assert "eyJhbGciOi" not in redacted
    assert "9876543210" not in redacted
    assert "hunter2" not in redacted
