"""Comprehensive PostgreSQL / SQLAlchemy layer tests (isolated + gated live PG)."""

from __future__ import annotations

import os
import re
import ssl
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from pydantic import ValidationError as PydanticValidationError
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError, OperationalError, TimeoutError as SATimeoutError

from backend.app.config import AppSettings
from backend.app.database import (
    Base,
    DatabaseManager,
    build_ssl_connect_arg,
    managed_session,
    normalize_asyncpg_url,
    sanitize_database_url_for_log,
    set_rls_user_context,
    transaction,
    translate_db_exception,
)
from backend.app.database.models import (
    AuditLog,
    BlockedSender,
    ConsentRecord,
    Device,
    Message,
    ScanResult,
    SpamReport,
    User,
    UserFeedback,
)
from backend.app.database.repositories import (
    AnalyticsRepository,
    AuditLogRepository,
    BlockedSenderRepository,
    ConsentRepository,
    DeviceRepository,
    MessageRepository,
    ScanResultRepository,
    SpamReportRepository,
    UserFeedbackRepository,
    UserRepository,
    decode_cursor,
    encode_cursor,
)
from backend.supabase_core.exceptions import (
    AuthorizationError,
    ConflictError,
    ConfigurationError,
    DatabaseError,
    NotFoundError,
    OwnershipError,
    ValidationError,
)

ROOT_DIR = Path(__file__).resolve().parents[3]
MIGRATIONS_DIR = ROOT_DIR / "supabase" / "migrations"


def _settings(**overrides) -> AppSettings:
    defaults = {
        "environment": "test",
        "database_url": "postgresql://postgres:secretpw@db.example.supabase.co:5432/postgres?sslmode=require",
        "db_pool_size": 5,
        "db_max_overflow": 10,
        "db_pool_timeout": 15,
        "db_pool_recycle": 900,
        "db_echo": False,
        "db_ssl_mode": "require",
        "db_statement_cache_size": 0,
        "redis_enabled": False,
    }
    defaults.update(overrides)
    return AppSettings(**defaults)


def _mock_result(scalar=None, scalars=None, one=None, all_rows=None) -> MagicMock:
    res = MagicMock()
    res.scalar.return_value = scalar
    res.scalar_one.return_value = scalar
    res.scalar_one_or_none.return_value = scalar
    res.one.return_value = one
    res.all.return_value = all_rows or []
    scalars_mock = MagicMock()
    scalars_mock.all.return_value = scalars or []
    res.scalars.return_value = scalars_mock
    return res


def _mock_session() -> MagicMock:
    session = MagicMock()
    session.execute = AsyncMock()
    session.flush = AsyncMock()
    session.rollback = AsyncMock()
    session.close = AsyncMock()
    session.add = MagicMock()
    session.in_transaction = MagicMock(return_value=False)
    cm = AsyncMock()
    cm.__aenter__ = AsyncMock(return_value=None)
    cm.__aexit__ = AsyncMock(return_value=False)
    session.begin = MagicMock(return_value=cm)
    session.begin_nested = MagicMock(return_value=cm)
    return session


# --- 1. Connection Manager, URL & SSL Tests ---


def test_url_normalization_sanitization_and_ssl_modes() -> None:
    async_url, ssl_mode = normalize_asyncpg_url(
        "postgres://postgres:secretpw@db.example.supabase.co:5432/postgres?sslmode=require&application_name=ls"
    )
    assert async_url.startswith("postgresql+asyncpg://")
    assert "sslmode=" not in async_url
    assert "application_name=ls" in async_url
    assert ssl_mode == "require"

    safe = sanitize_database_url_for_log("postgresql://postgres:secretpw@db.example.supabase.co:5432/postgres")
    assert "secretpw" not in safe
    assert "db.example.supabase.co" in safe

    assert build_ssl_connect_arg("disable") is False
    req_ctx = build_ssl_connect_arg("require")
    assert isinstance(req_ctx, ssl.SSLContext)
    assert req_ctx.verify_mode == ssl.CERT_NONE
    full_ctx = build_ssl_connect_arg("verify-full")
    assert isinstance(full_ctx, ssl.SSLContext)
    assert full_ctx.check_hostname is True
    assert full_ctx.verify_mode == ssl.CERT_REQUIRED

    with pytest.raises(ConfigurationError):
        normalize_asyncpg_url("mysql://user:pw@localhost/db")

    # Production forbids DB_SSL_MODE=disable when DATABASE_URL is set
    with pytest.raises(PydanticValidationError):
        AppSettings(
            environment="production",
            debug=False,
            cors_origins="https://mgowthamkumar.github.io",
            database_url="postgresql://postgres:pw@db.example.supabase.co:5432/postgres",
            db_ssl_mode="disable",
        )


@pytest.mark.anyio
async def test_database_manager_unconfigured_pool_health_and_shutdown() -> None:
    # Unconfigured
    unconf = DatabaseManager(_settings(database_url=None))
    assert await unconf.initialize() is False
    assert (await unconf.health_check())["status"] == "unconfigured"

    # Configured with mocked AsyncEngine
    fake_conn = AsyncMock()
    fake_conn.execute = AsyncMock(return_value=_mock_result(scalar=1))
    conn_cm = AsyncMock()
    conn_cm.__aenter__ = AsyncMock(return_value=fake_conn)
    conn_cm.__aexit__ = AsyncMock(return_value=False)

    fake_engine = MagicMock()
    fake_engine.connect = MagicMock(return_value=conn_cm)
    fake_engine.dispose = AsyncMock()

    mgr = DatabaseManager(_settings())
    with patch("backend.app.database.engine.create_async_engine", return_value=fake_engine) as create_mock:
        assert await mgr.initialize() is True
        kwargs = create_mock.call_args.kwargs
        assert kwargs["pool_size"] == 5
        assert kwargs["max_overflow"] == 10
        assert kwargs["pool_timeout"] == 15
        assert kwargs["pool_recycle"] == 900
        assert kwargs["pool_pre_ping"] is True
        assert kwargs["connect_args"]["statement_cache_size"] == 0
        assert (await mgr.health_check())["status"] == "healthy"

        # Simulate connection failure
        fake_conn.execute.side_effect = OperationalError("SELECT 1", {}, Exception("down"))
        assert (await mgr.health_check())["status"] == "unavailable"

        await mgr.close()
        fake_engine.dispose.assert_awaited_once()
        assert mgr.engine is None


# --- 2. ORM Model Parity vs SQL Migrations ---


def test_sqlalchemy_models_match_supabase_migrations() -> None:
    expected_models = [
        User,
        Device,
        ConsentRecord,
        Message,
        ScanResult,
        SpamReport,
        BlockedSender,
        UserFeedback,
        AuditLog,
    ]
    migrations_sql = "\n".join(f.read_text(encoding="utf-8") for f in sorted(MIGRATIONS_DIR.glob("*.sql")))

    for model in expected_models:
        table_name = model.__tablename__
        assert f"public.{table_name}" in Base.metadata.tables
        match = re.search(
            rf"CREATE TABLE IF NOT EXISTS public\.{table_name}\s*\(([\s\S]*?)\n\);",
            migrations_sql,
        )
        assert match, f"Table public.{table_name} not found in migrations"
        sql_body = match.group(1)
        for col in model.__table__.columns:
            assert re.search(rf"^\s*{re.escape(col.name)}\s+", sql_body, flags=re.MULTILINE), (
                f"Column public.{table_name}.{col.name} missing from SQL migrations"
            )

    # Incremental Migration 05 check
    mig5 = MIGRATIONS_DIR / "20261219163225_add_analytics_indexes_and_report_uniqueness.sql"
    assert mig5.exists()
    sql5 = mig5.read_text(encoding="utf-8")
    assert "scan_results_user_classification_created_idx" in sql5
    assert "messages_user_received_id_idx" in sql5
    assert "spam_reports_user_msg_cat_uidx" in sql5
    assert "DROP TABLE" not in sql5.upper()


# --- 3. Session, Transactions, Error Translation & RLS Context ---


@pytest.mark.anyio
async def test_session_cleanup_transaction_rollback_and_rls_context() -> None:
    fake_session = _mock_session()
    mgr = DatabaseManager(_settings())
    mgr._session_factory = MagicMock(return_value=fake_session)  # type: ignore[assignment]

    with pytest.raises(RuntimeError):
        async with managed_session(mgr) as s:
            assert s is fake_session
            raise RuntimeError("boom")
    fake_session.rollback.assert_awaited_once()
    fake_session.close.assert_awaited_once()

    # Transaction error translation
    orig = SimpleNamespace(sqlstate="23505")
    dup_err = IntegrityError("INSERT ...", {}, orig)
    fake_session.begin.return_value.__aexit__ = AsyncMock(return_value=False)
    with pytest.raises(ConflictError):
        async with transaction(fake_session, context="test_tx"):
            raise dup_err

    # Transaction-local RLS helper
    uid = uuid4()
    await set_rls_user_context(fake_session, user_id=uid, role="authenticated", extra_claims={"user_metadata": {"admin": True}})
    assert fake_session.execute.await_count == 2
    role_sql = str(fake_session.execute.call_args_list[0].args[0])
    claims_json = fake_session.execute.call_args_list[1].args[1]["claims"]
    assert "set_config('role', :role, true)" in role_sql
    assert str(uid) in claims_json
    assert "user_metadata" not in claims_json

    with pytest.raises(ValidationError):
        await set_rls_user_context(fake_session, user_id=uid, role="postgres")  # type: ignore[arg-type]


def test_error_translation_covers_all_pg_error_classes() -> None:
    assert isinstance(translate_db_exception(IntegrityError("x", {}, SimpleNamespace(sqlstate="23505"))), ConflictError)
    assert isinstance(translate_db_exception(IntegrityError("x", {}, SimpleNamespace(sqlstate="23503"))), OwnershipError)
    assert isinstance(translate_db_exception(IntegrityError("x", {}, SimpleNamespace(sqlstate="23514"))), ValidationError)
    assert isinstance(translate_db_exception(Exception("x"), context="test"), DatabaseError)
    assert isinstance(translate_db_exception(SATimeoutError("timeout")), DatabaseError)
    assert translate_db_exception(OperationalError("q", {}, Exception("down"))).status_code == 503  # type: ignore[attr-defined]
    priv_err = IntegrityError("x", {}, SimpleNamespace(sqlstate="42501"))
    # Even non-IntegrityError with sqlstate 42501 maps to AuthorizationError:
    plain_priv = RuntimeError("denied")
    plain_priv.sqlstate = "42501"  # type: ignore[attr-defined]
    assert isinstance(translate_db_exception(plain_priv), AuthorizationError)
    assert priv_err is not None
    deadlock = RuntimeError("deadlock")
    deadlock.sqlstate = "40P01"  # type: ignore[attr-defined]
    assert isinstance(translate_db_exception(deadlock), ConflictError)


# --- 4. Repository Tests (All 9 Entities + Cursor Pagination + Atomic Tx + Analytics) ---


@pytest.mark.anyio
async def test_all_repositories_and_postgres_sql_compilation() -> None:
    session = _mock_session()
    uid = uuid4()
    dev_id = uuid4()
    msg_id = uuid4()
    scan_id = uuid4()
    now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
    digest = "a" * 64

    # Cursor roundtrip
    cursor = encode_cursor(now, msg_id)
    assert decode_cursor(cursor) == (now, msg_id)
    with pytest.raises(ValidationError):
        decode_cursor("not-a-valid-cursor!!!")

    # UserRepository
    user_obj = User(id=uid, phone_number="+919000000001", account_status="active")
    session.execute.return_value = _mock_result(scalar=user_obj)
    assert (await UserRepository(session).ensure_profile(user_id=uid)).id == uid
    session.execute.return_value = _mock_result(scalar=None)
    with pytest.raises(NotFoundError):
        await UserRepository(session).update_display_name(user_id=uid, display_name="X")

    # DeviceRepository
    dev_repo = DeviceRepository(session)
    created_dev = await dev_repo.create(
        user_id=uid,
        device_name="Pixel",
        platform="android",
        device_identifier_hash=digest,
    )
    assert created_dev.user_id == uid
    session.execute.return_value = _mock_result(scalars=[created_dev])
    assert len(await dev_repo.list_by_user(user_id=uid, active_only=True)) == 1
    session.execute.return_value = _mock_result(scalar=dev_id)
    assert await dev_repo.delete(user_id=uid, device_id=dev_id) is True

    # ConsentRepository
    consent_repo = ConsentRepository(session)
    rec = await consent_repo.record(user_id=uid, consent_type="sms_processing", consent_version="v1", granted=True)
    assert rec.granted is True and rec.revoked_at is None
    session.execute.return_value = _mock_result(scalar=rec)
    assert await consent_repo.has_active_consent(user_id=uid) is True

    # MessageRepository atomic create_with_scan_result + cursor pagination
    msg_repo = MessageRepository(session)
    msg, scan = await msg_repo.create_with_scan_result(
        user_id=uid,
        sender_hash=digest,
        classification="scam",
        confidence=0.92,
        risk_score=90,
        decision="quarantine",
        model_version="v1",
    )
    assert scan.message_id == msg.id
    assert scan.user_id == uid
    msg_a = Message(id=uuid4(), user_id=uid, sender_hash=digest, received_at=now)
    msg_b = Message(id=uuid4(), user_id=uid, sender_hash=digest, received_at=now)
    session.execute.return_value = _mock_result(scalars=[msg_a, msg_b])
    page, next_cursor, has_more = await msg_repo.list_by_user(user_id=uid, limit=1, cursor=cursor)
    assert len(page) == 1 and has_more is True and next_cursor is not None

    # ScanResultRepository batched DISTINCT ON
    scan_row = ScanResult(
        id=scan_id,
        message_id=msg_id,
        user_id=uid,
        classification="scam",
        confidence=Decimal("0.9100"),
        risk_score=88,
        decision="quarantine",
        detection_reasons=["fee"],
        model_version="v1",
    )
    session.execute.return_value = _mock_result(scalars=[scan_row])
    latest_map = await ScanResultRepository(session).list_latest_for_messages(user_id=uid, message_ids=[msg_id])
    assert latest_map[msg_id].decision == "quarantine"
    compiled_sql = str(
        session.execute.call_args.args[0].compile(dialect=postgresql.dialect())
    )
    assert "DISTINCT ON" in compiled_sql.upper()

    # SpamReport, BlockedSender, UserFeedback, AuditLog
    report = await SpamReportRepository(session).create(
        user_id=uid, message_id=msg_id, report_category="advance_fee"
    )
    assert report.report_category == "advance_fee"
    blocked = await BlockedSenderRepository(session).block(user_id=uid, sender_hash=digest, reason="spam")
    assert blocked.is_active is True
    fb = await UserFeedbackRepository(session).create(
        user_id=uid, scan_result_id=scan_id, feedback_type="agree"
    )
    assert fb.feedback_type == "agree"
    audit = await AuditLogRepository(session).record(
        action="sms_analyzed", resource_type="scan_results", user_id=uid, resource_id=str(scan_id)
    )
    assert audit.action == "sms_analyzed"

    # AnalyticsRepository SQL aggregates (overview, risk distribution, trends)
    analytics_repo = AnalyticsRepository(session)
    scan_agg = SimpleNamespace(
        total_scans=2,
        quarantined_count=1,
        review_count=0,
        allowed_count=1,
        spam_count=0,
        scam_count=1,
        legitimate_count=1,
        suspicious_count=0,
    )
    session.execute.side_effect = [
        _mock_result(scalar=3),
        _mock_result(one=scan_agg),
        _mock_result(scalar=1),
        _mock_result(scalar=1),
    ]
    overview = await analytics_repo.get_overview(user_id=uid)
    assert overview["total_messages"] == 3
    assert overview["quarantined_count"] == 1
    assert overview["spam_or_scam_count"] == 1

    # Risk distribution (empty case returns None averages)
    session.execute.side_effect = [
        _mock_result(all_rows=[]),
        _mock_result(one=SimpleNamespace(total=0, avg_risk=None, avg_conf=None)),
    ]
    dist = await analytics_repo.get_risk_distribution(user_id=uid)
    assert dist["average_risk_score"] is None
    assert dist["distribution"] == {"low": 0, "medium": 0, "high": 0}

    # Weekly trends
    session.execute.side_effect = [
        _mock_result(
            all_rows=[
                SimpleNamespace(
                    bucket=now,
                    total_scans=2,
                    quarantined_count=1,
                    scam_count=1,
                    spam_count=0,
                    suspicious_count=0,
                    legitimate_count=1,
                )
            ]
        )
    ]
    trends = await analytics_repo.get_trends(user_id=uid, granularity="week")
    assert trends[0]["date"] == "2026-12-19"
    trend_sql = str(session.execute.call_args.args[0].compile(dialect=postgresql.dialect()))
    assert "date_trunc" in trend_sql.lower()


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_POSTGRES_TESTS") != "1" or not os.getenv("TEST_DATABASE_URL"),
    reason="Live PostgreSQL test skipped (set RUN_LIVE_POSTGRES_TESTS=1 and TEST_DATABASE_URL).",
)
@pytest.mark.anyio
async def test_live_postgres_health_check() -> None:
    mgr = DatabaseManager(_settings(database_url=os.environ["TEST_DATABASE_URL"]))
    assert await mgr.initialize() is True
    try:
        assert (await mgr.health_check())["status"] == "healthy"
    finally:
        await mgr.close()
