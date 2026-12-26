"""Unit tests for backend-driven Email OTP and Google OAuth PKCE proxy."""

from __future__ import annotations

import json
import time
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.api.v1 import auth as auth_router
from backend.app.config import AppSettings
from backend.app.core.exceptions import register_exception_handlers
from backend.app.core.middleware import InMemorySlidingWindowRateLimiter
from backend.app.dependencies import (
    enforce_unauth_ip_rate_limit,
    get_rate_limiter,
    get_settings,
    get_supabase_auth_proxy,
)
from backend.app.integrations.supabase_auth_proxy import (
    DEFAULT_FRONTEND_URL,
    PKCE_COOKIE_NAME,
    SupabaseAuthProxyClient,
    resolve_frontend_url,
    sign_pkce_state,
    verify_pkce_state,
)


def _prod_settings(**overrides) -> AppSettings:
    defaults = dict(
        _env_file=None,
        environment="production",
        debug=False,
        supabase_url="https://proj.supabase.co",
        supabase_anon_key="anon-public-key",
        supabase_jwt_secret="test-signing-seed-for-hmac-only",
        cors_origins="https://mgowthamkumar.github.io,https://hackday2-0.vercel.app",
        frontend_app_url="https://mgowthamkumar.github.io/hackday2.0/",
        auth_callback_url="https://hackday2-0.onrender.com/api/v1/auth/oauth/callback",
    )
    defaults.update(overrides)
    return AppSettings(**defaults)


def test_resolve_frontend_url_blocks_localhost_and_untrusted_origins() -> None:
    cfg = _prod_settings()
    assert resolve_frontend_url(cfg, "http://localhost:3000") == "https://mgowthamkumar.github.io/hackday2.0/"
    assert resolve_frontend_url(cfg, "https://evil.example.com/") == "https://mgowthamkumar.github.io/hackday2.0/"
    assert resolve_frontend_url(cfg, "https://hackday2-0.vercel.app") == "https://hackday2-0.vercel.app/"

    fallback_cfg = _prod_settings(frontend_app_url=None, cors_origins="https://mgowthamkumar.github.io")
    assert resolve_frontend_url(fallback_cfg) == DEFAULT_FRONTEND_URL


def test_pkce_cookie_signature_and_expiry() -> None:
    cfg = _prod_settings()
    valid = sign_pkce_state({"v": "verifier123", "r": "/real-messages", "exp": time.time() + 60}, cfg)
    assert verify_pkce_state(valid, cfg)["v"] == "verifier123"
    assert verify_pkce_state(valid + "x", cfg) is None

    expired = sign_pkce_state({"v": "verifier123", "r": "/", "exp": time.time() - 5}, cfg)
    assert verify_pkce_state(expired, cfg) is None


def test_backend_email_otp_send_and_verify_zero_localhost() -> None:
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        assert request.headers.get("apikey") == "anon-public-key"
        if request.url.path == "/auth/v1/otp":
            assert request.url.params.get("redirect_to") == "https://hackday2-0.onrender.com/api/v1/auth/oauth/callback"
            return httpx.Response(200, json={})
        if request.url.path == "/auth/v1/verify":
            body = json.loads(request.content.decode("utf-8"))
            if body["token"] == "123456":
                return httpx.Response(
                    200,
                    json={
                        "access_token": "real-supa-jwt",
                        "refresh_token": "real-refresh",
                        "token_type": "bearer",
                        "expires_in": 3600,
                        "user": {"id": "u-1", "email": "user@example.com"},
                    },
                )
            return httpx.Response(401, json={"msg": "Token has expired or is invalid"})
        return httpx.Response(404)

    cfg = _prod_settings()
    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(auth_router.router, prefix="/api/v1")
    app.dependency_overrides[enforce_unauth_ip_rate_limit] = lambda: None
    app.dependency_overrides[get_settings] = lambda: cfg
    app.dependency_overrides[get_supabase_auth_proxy] = lambda: SupabaseAuthProxyClient(
        supabase_url=cfg.supabase_url,
        supabase_anon_key=cfg.supabase_anon_key,
        transport=httpx.MockTransport(handler),
    )
    tc = TestClient(app)

    r_send = tc.post("/api/v1/auth/email/otp/send", json={"email": "user@example.com"})
    assert r_send.status_code == 200
    assert r_send.json()["redirect_to"] == "https://hackday2-0.onrender.com/api/v1/auth/oauth/callback"
    assert "localhost" not in seen_urls[0]

    r_ok = tc.post("/api/v1/auth/email/otp/verify", json={"email": "user@example.com", "token": "123456"})
    assert r_ok.status_code == 200
    assert r_ok.json()["access_token"] == "real-supa-jwt"

    r_bad = tc.post("/api/v1/auth/email/otp/verify", json={"email": "user@example.com", "token": "000000"})
    assert r_bad.status_code == 401


def test_backend_google_oauth_pkce_round_trip() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/auth/v1/token":
            assert request.url.params.get("grant_type") == "pkce"
            body = json.loads(request.content.decode("utf-8"))
            assert body["auth_code"] == "pkce-auth-code"
            assert len(body["code_verifier"]) >= 40
            return httpx.Response(
                200,
                json={
                    "access_token": "oauth-access-jwt",
                    "refresh_token": "oauth-refresh-tok",
                    "token_type": "bearer",
                    "expires_in": 3600,
                },
            )
        return httpx.Response(404)

    cfg = _prod_settings()
    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(auth_router.router, prefix="/api/v1")
    app.dependency_overrides[enforce_unauth_ip_rate_limit] = lambda: None
    app.dependency_overrides[get_settings] = lambda: cfg
    app.dependency_overrides[get_supabase_auth_proxy] = lambda: SupabaseAuthProxyClient(
        supabase_url=cfg.supabase_url,
        supabase_anon_key=cfg.supabase_anon_key,
        transport=httpx.MockTransport(handler),
    )
    tc = TestClient(app)

    start_res = tc.get(
        "/api/v1/auth/oauth/google/start",
        params={"return_to": "/real-messages", "frontend_url": "https://hackday2-0.vercel.app"},
        follow_redirects=False,
    )
    assert start_res.status_code == 302
    loc = urlparse(start_res.headers["location"])
    qs = parse_qs(loc.query)
    assert loc.netloc == "proj.supabase.co"
    assert qs["provider"] == ["google"]
    assert qs["redirect_to"] == ["https://hackday2-0.onrender.com/api/v1/auth/oauth/callback"]
    assert qs["code_challenge_method"] == ["s256"]
    assert PKCE_COOKIE_NAME in start_res.cookies

    cb_res = tc.get(
        "/api/v1/auth/oauth/callback",
        params={"code": "pkce-auth-code"},
        cookies={PKCE_COOKIE_NAME: start_res.cookies[PKCE_COOKIE_NAME]},
        follow_redirects=False,
    )
    assert cb_res.status_code == 302
    dest = urlparse(cb_res.headers["location"])
    assert dest.scheme == "https"
    assert dest.netloc == "hackday2-0.vercel.app"
    frag = parse_qs(dest.fragment)
    assert frag["access_token"] == ["oauth-access-jwt"]
    assert frag["return_to"] == ["/real-messages"]
    assert "localhost" not in cb_res.headers["location"]

    # Tampered cookie fails safely to frontend login error route (never localhost)
    bad_cb = tc.get(
        "/api/v1/auth/oauth/callback",
        params={"code": "pkce-auth-code"},
        cookies={PKCE_COOKIE_NAME: "tampered.sig"},
        follow_redirects=False,
    )
    assert bad_cb.status_code == 302
    assert bad_cb.headers["location"].startswith("https://mgowthamkumar.github.io/hackday2.0/#/login?error=")


def test_email_otp_enforces_4_send_limit_per_email() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/auth/v1/otp":
            return httpx.Response(200, json={})
        return httpx.Response(404)

    cfg = _prod_settings(redis_enabled=False, redis_rate_limit_enabled=False)
    limiter = InMemorySlidingWindowRateLimiter()
    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(auth_router.router, prefix="/api/v1")
    app.dependency_overrides[enforce_unauth_ip_rate_limit] = lambda: None
    app.dependency_overrides[get_settings] = lambda: cfg
    app.dependency_overrides[get_rate_limiter] = lambda: limiter
    app.dependency_overrides[get_supabase_auth_proxy] = lambda: SupabaseAuthProxyClient(
        supabase_url=cfg.supabase_url,
        supabase_anon_key=cfg.supabase_anon_key,
        transport=httpx.MockTransport(handler),
    )
    tc = TestClient(app)

    for i in range(4):
        res = tc.post("/api/v1/auth/email/otp/send", json={"email": "Alice@Example.com"})
        assert res.status_code == 200, f"send {i + 1} failed: {res.text}"
        assert res.json()["max_sends"] == 4
        assert res.json()["cooldown_seconds"] == 60

    # 5th attempt (case-insensitive normalized email) is blocked with 429 + Retry-After
    blocked = tc.post("/api/v1/auth/email/otp/send", json={"email": "alice@example.com"})
    assert blocked.status_code == 429
    assert blocked.json()["error_code"] == "otp_send_limit_reached"
    assert int(blocked.headers["retry-after"]) >= 1

    # Invalid email does not consume quota; separate user still allowed
    invalid = tc.post("/api/v1/auth/email/otp/send", json={"email": "not-an-email"})
    assert invalid.status_code == 400
    other = tc.post("/api/v1/auth/email/otp/send", json={"email": "bob@example.com"})
    assert other.status_code == 200


def test_supabase_429_preserves_retry_after_and_cors_strips_path() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/auth/v1/otp":
            return httpx.Response(
                429,
                json={"msg": "For security purposes, you can only request this after 47 seconds.", "error_code": "over_email_send_rate_limit"},
            )
        return httpx.Response(404)

    cfg = _prod_settings(
        redis_enabled=False,
        redis_rate_limit_enabled=False,
        cors_origins="https://mgowthamkumar.github.io/hackday2.0/,https://hackday2-0.vercel.app/",
    )
    assert cfg.cors_origin_list == ["https://mgowthamkumar.github.io", "https://hackday2-0.vercel.app"]

    limiter = InMemorySlidingWindowRateLimiter()
    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(auth_router.router, prefix="/api/v1")
    app.dependency_overrides[enforce_unauth_ip_rate_limit] = lambda: None
    app.dependency_overrides[get_settings] = lambda: cfg
    app.dependency_overrides[get_rate_limiter] = lambda: limiter
    app.dependency_overrides[get_supabase_auth_proxy] = lambda: SupabaseAuthProxyClient(
        supabase_url=cfg.supabase_url,
        supabase_anon_key=cfg.supabase_anon_key,
        transport=httpx.MockTransport(handler),
    )
    tc = TestClient(app)

    res = tc.post("/api/v1/auth/email/otp/send", json={"email": "user@example.com"})
    assert res.status_code == 429
    assert res.headers["retry-after"] == "47"
    assert res.json()["error_code"] == "rate_limited"
    assert res.json()["details"]["provider_code"] == "over_email_send_rate_limit"
