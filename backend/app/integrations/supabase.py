"""Thin adapter reusing Implementation 01's ``backend.supabase_core`` package.

Never duplicates Supabase client initialization, JWT verification, or config.
Adds query helpers needed by FastAPI endpoints (pagination, date filtering,
single-record ownership reads, idempotent sync checks, and real health probe).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
from uuid import UUID, uuid5

import httpx

from backend.supabase_core.clients import (
    create_user_client,
    get_cached_admin_client,
    get_cached_public_client,
)
from backend.supabase_core import (
    AuditLogsRepository,
    BlockedSendersRepository,
    ConsentRepository,
    DatabaseError,
    DevicesRepository,
    MessagesRepository,
    NotFoundError,
    OwnershipError,
    ScanResultsRepository,
    SpamReportsRepository,
    SupabaseSettings,
    UserFeedbackRepository,
    UsersRepository,
)
from backend.supabase_core.repositories import _first_row, _map_db_error, _rows

# Namespace for deterministic UUIDv5 idempotency keys scoped to (user_id, client_message_id).
SYNC_IDEMPOTENCY_NAMESPACE = UUID("6f3e4d2b-2f7b-4f88-9b70-4c6f1a92c111")


def derive_idempotent_message_id(user_id: UUID, client_message_id: str) -> UUID:
    """Derive a collision-free per-user UUIDv5 from a client sync identifier."""
    return uuid5(SYNC_IDEMPOTENCY_NAMESPACE, f"{user_id}:{client_message_id.strip()}")


class SupabaseDataAdapter:
    """High-level per-request data adapter wrapping ``backend.supabase_core``."""

    def __init__(self, client: Any, *, admin_client: Optional[Any] = None) -> None:
        self.client = client
        self.admin_client = admin_client
        self.users = UsersRepository(client)
        self.devices = DevicesRepository(client)
        self.consent = ConsentRepository(client)
        self.messages = MessagesRepository(client, consent_repo=self.consent)
        self.scan_results = ScanResultsRepository(client)
        self.spam_reports = SpamReportsRepository(client)
        self.blocked_senders = BlockedSendersRepository(client)
        self.user_feedback = UserFeedbackRepository(client)
        self.audit_logs = AuditLogsRepository(client)

    def get_device_owned(self, *, user_id: UUID, device_id: UUID) -> dict[str, Any]:
        try:
            res = (
                self.client.table("devices")
                .select("*")
                .eq("id", str(device_id))
                .eq("user_id", str(user_id))
                .limit(1)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="get_device_owned") from exc
        row = _first_row(res)
        if row is None:
            raise NotFoundError("Device not found for this user.", code="device_not_found")
        return row

    def delete_device_owned(self, *, user_id: UUID, device_id: UUID) -> bool:
        try:
            res = (
                self.client.table("devices")
                .delete()
                .eq("id", str(device_id))
                .eq("user_id", str(user_id))
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="delete_device_owned") from exc
        if not _rows(res):
            raise NotFoundError("Device not found for this user.", code="device_not_found")
        return True

    def get_message_owned(self, *, user_id: UUID, message_id: UUID) -> dict[str, Any]:
        try:
            res = (
                self.client.table("messages")
                .select("*")
                .eq("id", str(message_id))
                .eq("user_id", str(user_id))
                .limit(1)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="get_message_owned") from exc
        row = _first_row(res)
        if row is None:
            raise NotFoundError("Message not found for this user.", code="message_not_found")
        return row

    def find_message_by_id(self, *, user_id: UUID, message_id: UUID) -> Optional[dict[str, Any]]:
        try:
            res = (
                self.client.table("messages")
                .select("*")
                .eq("id", str(message_id))
                .eq("user_id", str(user_id))
                .limit(1)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="find_message_by_id") from exc
        return _first_row(res)

    def find_duplicate_synced_message(
        self,
        *,
        user_id: UUID,
        sender_hash: str,
        received_at_iso: str,
        device_id: Optional[UUID] = None,
    ) -> Optional[dict[str, Any]]:
        try:
            query = (
                self.client.table("messages")
                .select("*")
                .eq("user_id", str(user_id))
                .eq("sender_hash", sender_hash)
                .eq("received_at", received_at_iso)
            )
            if device_id is not None:
                query = query.eq("device_id", str(device_id))
            res = query.limit(1).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="find_duplicate_synced_message") from exc
        return _first_row(res)

    def insert_message_with_id(self, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            res = self.client.table("messages").insert(payload).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="insert_message_with_id") from exc
        row = _first_row(res)
        if row is None:
            raise DatabaseError("Message insert returned no data.", code="database_error")
        return row

    def list_messages_paginated(
        self,
        *,
        user_id: UUID,
        limit: int = 20,
        offset: int = 0,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> list[dict[str, Any]]:
        try:
            query = (
                self.client.table("messages")
                .select("*")
                .eq("user_id", str(user_id))
            )
            if start_date is not None:
                query = query.gte("received_at", start_date.isoformat())
            if end_date is not None:
                query = query.lte("received_at", end_date.isoformat())
            res = query.order("received_at", desc=True).range(offset, offset + limit - 1).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="list_messages_paginated") from exc
        return _rows(res)

    def list_scan_results_for_messages(
        self,
        *,
        user_id: UUID,
        message_ids: list[str],
    ) -> dict[str, dict[str, Any]]:
        """Batch-fetch latest scan result per message_id (avoids N+1 queries)."""
        if not message_ids:
            return {}
        try:
            res = (
                self.client.table("scan_results")
                .select("*")
                .eq("user_id", str(user_id))
                .in_("message_id", message_ids)
                .order("created_at", desc=True)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="list_scan_results_for_messages") from exc
        latest_by_msg: dict[str, dict[str, Any]] = {}
        for row in _rows(res):
            mid = str(row.get("message_id") or "")
            if mid and mid not in latest_by_msg:
                latest_by_msg[mid] = row
        return latest_by_msg

    def list_scan_results_filtered(
        self,
        *,
        user_id: UUID,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        try:
            query = self.client.table("scan_results").select("*").eq("user_id", str(user_id))
            if start_date is not None:
                query = query.gte("created_at", start_date.isoformat())
            if end_date is not None:
                query = query.lte("created_at", end_date.isoformat())
            res = query.order("created_at", desc=True).limit(limit).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="list_scan_results_filtered") from exc
        return _rows(res)

    def find_existing_spam_report(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        report_category: str,
    ) -> Optional[dict[str, Any]]:
        try:
            res = (
                self.client.table("spam_reports")
                .select("id")
                .eq("user_id", str(user_id))
                .eq("message_id", str(message_id))
                .eq("report_category", report_category)
                .limit(1)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="find_existing_spam_report") from exc
        return _first_row(res)

    def verify_active_device_owned(self, *, user_id: UUID, device_id: UUID) -> dict[str, Any]:
        device = self.get_device_owned(user_id=user_id, device_id=device_id)
        if not device.get("is_active", False):
            raise OwnershipError(
                "The specified device is inactive or has been revoked.",
                code="device_inactive",
            )
        return device

    def try_record_audit(
        self,
        *,
        user_id: Optional[UUID],
        action: str,
        resource_type: str,
        resource_id: Optional[str] = None,
    ) -> bool:
        """Record an audit event when admin_client is configured; never raises."""
        if self.admin_client is None:
            return False
        try:
            self.audit_logs.record_event(
                admin_client=self.admin_client,
                user_id=user_id,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
            )
            return True
        except Exception:
            return False


async def probe_supabase_health(supabase_settings: SupabaseSettings) -> dict[str, Any]:
    """Perform a real HTTP probe against Supabase Auth health endpoint."""
    url = f"{supabase_settings.public.url}/auth/v1/health"
    headers = {"apikey": supabase_settings.public.anon_key}
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(3.0)) as client:
            res = await client.get(url, headers=headers)
        return {
            "status": "healthy" if res.status_code == 200 else "degraded",
            "http_status": res.status_code,
        }
    except httpx.RequestError as exc:
        return {
            "status": "unavailable",
            "detail": type(exc).__name__,
        }


def make_user_adapter(
    supabase_settings: SupabaseSettings,
    access_token: str,
    *,
    admin_client: Optional[Any] = None,
) -> SupabaseDataAdapter:
    """Build a per-request RLS-scoped ``SupabaseDataAdapter``."""
    user_client = create_user_client(supabase_settings, access_token)
    return SupabaseDataAdapter(user_client, admin_client=admin_client)


def get_public_client(supabase_settings: SupabaseSettings) -> Any:
    return get_cached_public_client(supabase_settings)


def get_admin_client_if_configured(supabase_settings: SupabaseSettings) -> Optional[Any]:
    if supabase_settings.admin is None:
        return None
    try:
        return get_cached_admin_client(supabase_settings)
    except Exception:
        return None
