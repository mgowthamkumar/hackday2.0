"""Shared pytest fixtures for LoanShield AI FastAPI tests (Member 1 | Impl 02)."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace
from typing import Any, Optional
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

from backend.app.config import AppSettings
from backend.app.core.middleware import InMemorySlidingWindowRateLimiter
from backend.app.dependencies import (
    get_data_adapter,
    get_jwt_verifier,
    get_rate_limiter,
    reset_api_caches,
)
from backend.app.integrations.ai_client import AnalysisResult
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.main import create_app
from backend.supabase_core import JwtConfig, JwtVerifier


class InMemoryQuery:
    """In-memory query builder supporting eq, is_, in_, gte, lte, order, range, limit."""

    _seq: int = 0

    def __init__(self, store: list[dict[str, Any]]) -> None:
        self._store = store
        self._op = "select"
        self._payload: Optional[dict[str, Any]] = None
        self._filters: list[tuple[str, str, Any]] = []
        self._orders: list[tuple[str, bool]] = []
        self._limit: Optional[int] = None
        self._range: Optional[tuple[int, int]] = None

    def select(self, *_args: Any, **_kwargs: Any) -> "InMemoryQuery":
        self._op = "select"
        return self

    def insert(self, payload: dict[str, Any]) -> "InMemoryQuery":
        self._op = "insert"
        self._payload = dict(payload)
        return self

    def update(self, payload: dict[str, Any]) -> "InMemoryQuery":
        self._op = "update"
        self._payload = dict(payload)
        return self

    def delete(self) -> "InMemoryQuery":
        self._op = "delete"
        return self

    def eq(self, col: str, val: Any) -> "InMemoryQuery":
        self._filters.append(("eq", col, val))
        return self

    def is_(self, col: str, val: Any) -> "InMemoryQuery":
        self._filters.append(("is", col, val))
        return self

    def in_(self, col: str, vals: list[Any]) -> "InMemoryQuery":
        self._filters.append(("in", col, {str(v) for v in vals}))
        return self

    def gte(self, col: str, val: Any) -> "InMemoryQuery":
        self._filters.append(("gte", col, str(val)))
        return self

    def lte(self, col: str, val: Any) -> "InMemoryQuery":
        self._filters.append(("lte", col, str(val)))
        return self

    def order(self, col: str, desc: bool = False, **_kwargs: Any) -> "InMemoryQuery":
        self._orders.append((col, desc))
        return self

    def limit(self, n: int) -> "InMemoryQuery":
        self._limit = n
        return self

    def range(self, start: int, end: int) -> "InMemoryQuery":
        self._range = (start, end)
        return self

    def _matches(self, row: dict[str, Any]) -> bool:
        for op, col, val in self._filters:
            rv = row.get(col)
            if op == "eq" and str(rv) != str(val):
                return False
            if op == "is" and val == "null" and rv is not None:
                return False
            if op == "in" and str(rv) not in val:
                return False
            if op == "gte" and (rv is None or str(rv) < val):
                return False
            if op == "lte" and (rv is None or str(rv) > val):
                return False
        return True

    def execute(self) -> SimpleNamespace:
        if self._op == "insert":
            assert self._payload is not None
            row = dict(self._payload)
            row.setdefault("id", str(uuid4()))
            InMemoryQuery._seq += 1
            sec = InMemoryQuery._seq // 1000
            ms = InMemoryQuery._seq % 1000
            row.setdefault("created_at", f"2026-12-19T12:{(sec // 60) % 60:02d}:{sec % 60:02d}.{ms:03d}000+00:00")
            if "id" in row and any(str(existing.get("id")) == str(row["id"]) for existing in self._store):
                err = Exception("duplicate key value violates unique constraint")
                err.code = "23505"  # type: ignore[attr-defined]
                raise err
            self._store.append(row)
            return SimpleNamespace(data=[dict(row)])

        if self._op == "update":
            assert self._payload is not None
            updated = []
            for row in self._store:
                if self._matches(row):
                    row.update(self._payload)
                    updated.append(dict(row))
            return SimpleNamespace(data=updated)

        if self._op == "delete":
            kept = []
            deleted = []
            for row in self._store:
                if self._matches(row):
                    deleted.append(dict(row))
                else:
                    kept.append(row)
            self._store[:] = kept
            return SimpleNamespace(data=deleted)

        matched = [dict(r) for r in self._store if self._matches(r)]
        for col, desc in reversed(self._orders):
            matched.sort(key=lambda r: str(r.get(col) or ""), reverse=desc)
        if self._range is not None:
            start, end = self._range
            matched = matched[start : end + 1]
        elif self._limit is not None:
            matched = matched[: self._limit]
        return SimpleNamespace(data=matched)


class FakeSupabaseDB:
    """Shared in-memory table store mimicking RLS-backed Supabase tables."""

    def __init__(self) -> None:
        self.tables: dict[str, list[dict[str, Any]]] = {
            "users": [],
            "devices": [],
            "consent_records": [],
            "messages": [],
            "scan_results": [],
            "spam_reports": [],
            "blocked_senders": [],
            "user_feedback": [],
            "audit_logs": [],
        }
        self.auth = MagicMock()

    def table(self, name: str) -> InMemoryQuery:
        return InMemoryQuery(self.tables[name])


class ControlledAIService:
    """Deterministic test double implementing ``AIServiceClient``."""

    def __init__(self, result: Optional[AnalysisResult] = None) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.result = result or AnalysisResult(
            classification="scam",
            confidence=0.94,
            risk_score=91,
            decision="quarantine",
            reasons=["Requests upfront processing fee", "Matches advance-fee scam pattern"],
            model_version="test-double-v1",
        )

    async def analyze_message(self, message: str, metadata: dict[str, Any]) -> AnalysisResult:
        self.calls.append((message, metadata))
        return self.result

    async def health_check(self) -> dict[str, Any]:
        return {"status": "healthy", "configured": True, "mode": "test-double"}


@pytest.fixture()
def rsa_keys() -> dict[str, Any]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = "test-kid-1"
    jwk["alg"] = "RS256"
    jwk["use"] = "sig"
    issuer = "https://example-project.supabase.co/auth/v1"
    jwks_url = f"{issuer}/.well-known/jwks.json"
    return {"private": priv, "jwk": jwk, "issuer": issuer, "jwks_url": jwks_url}


def make_jwt(
    rsa_keys: dict[str, Any],
    *,
    user_id: UUID,
    phone: str = "+919000000001",
    exp_offset: int = 300,
    issuer: Optional[str] = None,
    audience: str = "authenticated",
    role: str = "authenticated",
) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "sub": str(user_id),
            "iss": issuer or rsa_keys["issuer"],
            "aud": audience,
            "role": role,
            "phone": phone,
            "session_id": f"sess-{user_id}",
            "exp": now + exp_offset,
        },
        rsa_keys["private"],
        algorithm="RS256",
        headers={"kid": "test-kid-1"},
    )


@pytest.fixture()
def api_env(rsa_keys: dict[str, Any]) -> dict[str, Any]:
    reset_api_caches()
    settings = AppSettings(
        environment="test",
        debug=False,
        supabase_url="https://example-project.supabase.co",
        supabase_anon_key="test-anon-key-123456",
        supabase_service_role_key="test-service-role-987654",
        cors_origins="https://mgowthamkumar.github.io,http://localhost:5173",
        rate_limit_enabled=True,
        rate_limit_sms_analyze_per_minute=30,
        max_request_body_bytes=65536,
        redis_enabled=False,
        redis_rate_limit_enabled=False,
        redis_job_queue_enabled=False,
    )
    db = FakeSupabaseDB()
    user_a = uuid4()
    user_b = uuid4()
    db.tables["users"].extend(
        [
            {"id": str(user_a), "phone_number": "+919000000001", "account_status": "active", "display_name": "User A"},
            {"id": str(user_b), "phone_number": "+919000000002", "account_status": "active", "display_name": "User B"},
        ]
    )
    verifier = JwtVerifier(
        JwtConfig(
            issuer=rsa_keys["issuer"],
            audience="authenticated",
            jwks_url=rsa_keys["jwks_url"],
        ),
        jwks_fetcher=lambda _url: {"keys": [rsa_keys["jwk"]]},
    )
    limiter = InMemorySlidingWindowRateLimiter()
    app = create_app(settings=settings)
    app.dependency_overrides[get_jwt_verifier] = lambda: verifier
    app.dependency_overrides[get_data_adapter] = lambda: SupabaseDataAdapter(db, admin_client=db)
    app.dependency_overrides[get_rate_limiter] = lambda: limiter
    return {
        "app": app,
        "db": db,
        "settings": settings,
        "user_a": user_a,
        "user_b": user_b,
        "token_a": make_jwt(rsa_keys, user_id=user_a, phone="+919000000001"),
        "token_b": make_jwt(rsa_keys, user_id=user_b, phone="+919000000002"),
        "rsa_keys": rsa_keys,
        "limiter": limiter,
    }
