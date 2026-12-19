"""End-to-end API flow tests using controlled test doubles (mocked Supabase & AI)."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from backend.app.dependencies import get_ai_service
from backend.tests.conftest import ControlledAIService


def _register_device(client: TestClient, headers: dict, name: str = "Pixel 8", ident: str = "install-abc-123") -> str:
    res = client.post(
        "/api/v1/devices/register",
        headers=headers,
        json={
            "device_name": name,
            "platform": "android",
            "device_identifier": ident,
            "app_version": "1.0.0",
        },
    )
    assert res.status_code == 201
    return res.json()["id"]


def test_device_registration_rejects_client_user_id_and_isolates_users(api_env: dict) -> None:
    client = TestClient(api_env["app"])
    headers_a = {"Authorization": f"Bearer {api_env['token_a']}"}
    headers_b = {"Authorization": f"Bearer {api_env['token_b']}"}

    # Client-supplied user_id is rejected by extra="forbid".
    bad = client.post(
        "/api/v1/devices/register",
        headers=headers_a,
        json={
            "user_id": str(api_env["user_b"]),
            "device_name": "Spoofed",
            "platform": "android",
            "device_identifier": "spoof-1234",
        },
    )
    assert bad.status_code == 422

    dev_a_id = _register_device(client, headers_a)

    # User A sees own device; User B sees none and cannot GET/DELETE User A's device.
    assert client.get("/api/v1/devices", headers=headers_a).json()["total"] == 1
    assert client.get("/api/v1/devices", headers=headers_b).json()["total"] == 0
    assert client.get(f"/api/v1/devices/{dev_a_id}", headers=headers_b).status_code == 404
    assert client.delete(f"/api/v1/devices/{dev_a_id}", headers=headers_b).status_code == 404

    # User A can read and delete own device.
    assert client.get(f"/api/v1/devices/{dev_a_id}", headers=headers_a).status_code == 200
    assert client.delete(f"/api/v1/devices/{dev_a_id}", headers=headers_a).status_code == 200
    assert client.get("/api/v1/devices", headers=headers_a).json()["total"] == 0


def test_consent_lifecycle_and_sms_analysis_unavailable_vs_double(api_env: dict) -> None:
    app = api_env["app"]
    client = TestClient(app)
    headers_a = {"Authorization": f"Bearer {api_env['token_a']}"}
    headers_b = {"Authorization": f"Bearer {api_env['token_b']}"}
    dev_a = _register_device(client, headers_a)

    # Before consent, status is false and analysis is blocked (403).
    status_res = client.get(f"/api/v1/consent/status?consent_type=sms_processing&device_id={dev_a}", headers=headers_a)
    assert status_res.status_code == 200
    assert status_res.json()["granted"] is False

    blocked = client.post(
        "/api/v1/sms/analyze",
        headers=headers_a,
        json={"message": "Pay Rs 999 fee for instant loan", "sender": "VM-LOAN", "device_id": dev_a},
    )
    assert blocked.status_code == 403
    assert blocked.json()["error_code"] == "consent_required"

    # Grant explicit consent.
    grant = client.post(
        "/api/v1/consent/grant",
        headers=headers_a,
        json={"consent_type": "sms_processing", "consent_version": "v1.0", "device_id": dev_a},
    )
    assert grant.status_code == 201
    assert grant.json()["granted"] is True

    # Without Member 2's AI service configured, return honest 503 and store nothing.
    unavail = client.post(
        "/api/v1/sms/analyze",
        headers=headers_a,
        json={"message": "Pay Rs 999 fee for instant loan", "sender": "VM-LOAN", "device_id": dev_a},
    )
    assert unavail.status_code == 503
    assert unavail.json()["error_code"] == "ai_service_unavailable"
    assert len(api_env["db"].tables["messages"]) == 0

    # Inject controlled AI test double -> succeeds, stores minimized message & scan result.
    fake_ai = ControlledAIService()
    app.dependency_overrides[get_ai_service] = lambda: fake_ai

    ok = client.post(
        "/api/v1/sms/analyze",
        headers=headers_a,
        json={
            "message": "Pay Rs 999 fee for instant loan",
            "sender": "VM-LOAN",
            "device_id": dev_a,
            "store_preview": True,
        },
    )
    assert ok.status_code == 200
    data = ok.json()
    assert data["classification"] == "scam"
    assert data["decision"] == "quarantine"
    assert data["confidence"] == 0.94
    assert data["preview_stored"] is True
    assert len(fake_ai.calls) == 1

    # OTP message preview is stripped even when store_preview=True.
    otp_ok = client.post(
        "/api/v1/sms/analyze",
        headers=headers_a,
        json={
            "message": "Your OTP is 492817 for login.",
            "sender": "AD-BANK",
            "device_id": dev_a,
            "store_preview": True,
        },
    )
    assert otp_ok.status_code == 200
    assert otp_ok.json()["preview_stored"] is False

    # User B cannot read User A's message or submit a spam report on it.
    msg_id = data["message_id"]
    assert client.get(f"/api/v1/sms/{msg_id}", headers=headers_b).status_code == 404
    assert (
        client.post(
            "/api/v1/reports/spam",
            headers=headers_b,
            json={"message_id": msg_id, "report_category": "advance_fee"},
        ).status_code
        == 404
    )

    # User A reports spam once -> 201; duplicate -> 409.
    rep1 = client.post(
        "/api/v1/reports/spam",
        headers=headers_a,
        json={"message_id": msg_id, "report_category": "advance_fee", "user_feedback": "Fake lender"},
    )
    assert rep1.status_code == 201
    rep2 = client.post(
        "/api/v1/reports/spam",
        headers=headers_a,
        json={"message_id": msg_id, "report_category": "advance_fee"},
    )
    assert rep2.status_code == 409
    assert client.get("/api/v1/reports", headers=headers_a).json()["total"] == 1

    # Revoke consent -> subsequent analysis is blocked again.
    revoke = client.post(
        "/api/v1/consent/revoke",
        headers=headers_a,
        json={"consent_type": "sms_processing", "consent_version": "v1.0", "device_id": dev_a},
    )
    assert revoke.status_code == 201
    after_revoke = client.post(
        "/api/v1/sms/analyze",
        headers=headers_a,
        json={"message": "Another loan offer", "sender": "VM-LOAN", "device_id": dev_a},
    )
    assert after_revoke.status_code == 403


def test_sync_idempotency_history_pagination_and_analytics(api_env: dict) -> None:
    app = api_env["app"]
    client = TestClient(app)
    headers_a = {"Authorization": f"Bearer {api_env['token_a']}"}
    headers_b = {"Authorization": f"Bearer {api_env['token_b']}"}

    # Empty analytics for User B returns zeros cleanly (no fabricated values).
    empty_ov = client.get("/api/v1/analytics/overview", headers=headers_b)
    assert empty_ov.status_code == 200
    assert empty_ov.json()["total_messages"] == 0
    assert empty_ov.json()["total_scans"] == 0
    assert client.get("/api/v1/analytics/detections", headers=headers_b).json()["average_risk_score"] is None
    assert client.get("/api/v1/analytics/trends", headers=headers_b).json()["buckets"] == []

    # Setup User A device + consent.
    dev_a = _register_device(client, headers_a, ident="install-sync-1")
    client.post(
        "/api/v1/consent/grant",
        headers=headers_a,
        json={"consent_type": "sms_processing", "consent_version": "v1.0", "device_id": dev_a},
    )

    now_iso = datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc).isoformat()
    sync_payload = {
        "items": [
            {
                "client_message_id": "sms-local-1",
                "sender": "AD-LEND1",
                "message_preview": "Zero interest loan",
                "device_id": dev_a,
                "received_at": now_iso,
                "store_preview": True,
            },
            {
                "client_message_id": "sms-local-2",
                "sender": "AD-LEND2",
                "message_preview": "Instant approval",
                "device_id": dev_a,
                "received_at": now_iso,
                "store_preview": True,
            },
        ]
    }
    first_sync = client.post("/api/v1/sms/sync", headers=headers_a, json=sync_payload)
    assert first_sync.status_code == 200
    assert first_sync.json()["synced_count"] == 2
    assert first_sync.json()["duplicate_count"] == 0

    # Re-sending the exact batch skips duplicates idempotently.
    second_sync = client.post("/api/v1/sms/sync", headers=headers_a, json=sync_payload)
    assert second_sync.status_code == 200
    assert second_sync.json()["synced_count"] == 0
    assert second_sync.json()["duplicate_count"] == 2

    # History pagination works.
    page1 = client.get("/api/v1/sms/history?limit=1&offset=0", headers=headers_a)
    assert page1.status_code == 200
    assert len(page1.json()["items"]) == 1
    assert page1.json()["has_more"] is True

    page2 = client.get("/api/v1/sms/history?limit=1&offset=1", headers=headers_a)
    assert page2.status_code == 200
    assert len(page2.json()["items"]) == 1
    assert page2.json()["has_more"] is False

    # Populated analytics after one analyzed scan.
    app.dependency_overrides[get_ai_service] = lambda: ControlledAIService()
    client.post(
        "/api/v1/sms/analyze",
        headers=headers_a,
        json={"message": "Pay fee", "sender": "VM-FEE", "device_id": dev_a},
    )

    ov = client.get("/api/v1/analytics/overview", headers=headers_a).json()
    assert ov["total_messages"] == 3
    assert ov["total_scans"] == 1
    assert ov["quarantined_count"] == 1

    det = client.get("/api/v1/analytics/detections", headers=headers_a).json()
    assert det["by_classification"]["scam"] == 1
    assert det["average_risk_score"] == 91.0

    trends = client.get("/api/v1/analytics/trends", headers=headers_a).json()
    assert len(trends["buckets"]) == 1
    assert trends["buckets"][0]["scam_count"] == 1

    # Invalid date range rejected.
    bad_range = client.get(
        "/api/v1/analytics/overview?start_date=2026-12-20T00:00:00Z&end_date=2026-12-01T00:00:00Z",
        headers=headers_a,
    )
    assert bad_range.status_code == 422
