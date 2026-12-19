"""RLS-friendly database access helpers for LoanShield AI core tables.

Every user-scoped method requires an explicit ``user_id`` sourced from a
verified ``AuthenticatedUser`` (never from untrusted client payloads) and
returns validated dictionaries/models. Cross-user consistency is additionally
enforced at the PostgreSQL layer via composite foreign keys and RLS.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional
from uuid import UUID

from backend.supabase_core.exceptions import (
    ConflictError,
    ConsentRequiredError,
    DatabaseError,
    NotFoundError,
    OwnershipError,
    ValidationError,
)
from backend.supabase_core.logging_utils import (
    ensure_sha256_hex,
    hash_identifier,
    normalize_e164_phone,
    sanitize_message_preview,
)
from backend.supabase_core.models import (
    ConsentType,
    DevicePlatform,
    FeedbackType,
    ReportCategory,
    ScanClassification,
    ScanDecision,
)

_ALLOWED_CONSENT_TYPES = frozenset(
    {"sms_processing", "scam_reporting", "telemetry", "privacy_policy", "terms_of_service"}
)
_ALLOWED_PLATFORMS = frozenset({"android", "web", "ios", "other"})
_ALLOWED_CLASSIFICATIONS = frozenset({"spam", "legitimate", "suspicious", "scam"})
_ALLOWED_DECISIONS = frozenset({"allow", "review", "quarantine"})
_ALLOWED_REPORT_CATEGORIES = frozenset(
    {
        "advance_fee",
        "fake_approval",
        "otp_harvesting",
        "identity_theft",
        "phishing_link",
        "impersonation",
        "suspicious_ad",
        "other_scam",
        "false_positive",
    }
)
_ALLOWED_FEEDBACK_TYPES = frozenset(
    {"agree", "disagree", "false_positive", "false_negative", "helpful", "not_helpful"}
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _map_db_error(exc: Exception, *, context: str) -> DatabaseError | ConflictError | OwnershipError:
    """Map PostgREST / PostgreSQL error codes into safe domain exceptions."""
    code = str(getattr(exc, "code", "") or "")
    text = str(exc).lower()

    if code == "23505" or "duplicate key" in text or "unique constraint" in text:
        return ConflictError(f"Duplicate record conflict during {context}.", code="conflict")
    if code == "23503" or "foreign key" in text:
        return OwnershipError(
            f"Referenced resource does not exist or is not owned by the caller ({context}).",
            code="ownership_violation",
        )
    if code == "42501" or "row-level security" in text or "permission denied" in text:
        return OwnershipError(f"Operation denied by database security policy ({context}).", code="forbidden")
    return DatabaseError(f"Database operation failed during {context}.", code="database_error")


def _rows(response: Any) -> list[dict[str, Any]]:
    data = getattr(response, "data", None)
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [data]
    return []


def _first_row(response: Any) -> Optional[dict[str, Any]]:
    items = _rows(response)
    return items[0] if items else None


class UsersRepository:
    """Database access helper for ``public.users``."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def get_profile(self, user_id: UUID) -> dict[str, Any]:
        try:
            res = (
                self._client.table("users")
                .select("*")
                .eq("id", str(user_id))
                .limit(1)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="get_profile") from exc
        row = _first_row(res)
        if row is None:
            raise NotFoundError("User profile not found.", code="profile_not_found")
        return row

    def ensure_profile(
        self,
        *,
        user_id: UUID,
        phone_number: Optional[str] = None,
        display_name: Optional[str] = None,
    ) -> dict[str, Any]:
        """Idempotently ensure a profile exists for an auth.users identity (server-side).

        Safe under duplicate profile creation via ``on_conflict="id"`` with
        ``ignore_duplicates=True``.
        """
        normalized_phone = normalize_e164_phone(phone_number) if phone_number else None
        payload: dict[str, Any] = {
            "id": str(user_id),
            "phone_number": normalized_phone,
            "display_name": display_name.strip()[:120] if display_name else None,
            "account_status": "active",
        }
        try:
            self._client.table("users").upsert(
                payload,
                on_conflict="id",
                ignore_duplicates=True,
            ).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="ensure_profile") from exc
        return self.get_profile(user_id)

    def update_display_name(self, *, user_id: UUID, display_name: Optional[str]) -> dict[str, Any]:
        cleaned = display_name.strip() if display_name else None
        if cleaned is not None and len(cleaned) > 120:
            raise ValidationError("display_name must be at most 120 characters.", code="invalid_display_name")
        try:
            res = (
                self._client.table("users")
                .update({"display_name": cleaned})
                .eq("id", str(user_id))
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="update_display_name") from exc
        row = _first_row(res)
        if row is None:
            raise NotFoundError("User profile not found.", code="profile_not_found")
        return row

    def mark_deletion_requested(self, *, admin_client: Any, user_id: UUID) -> dict[str, Any]:
        """Mark an account as deletion_requested (server-side admin client only)."""
        try:
            res = (
                admin_client.table("users")
                .update({"account_status": "deletion_requested"})
                .eq("id", str(user_id))
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="mark_deletion_requested") from exc
        row = _first_row(res)
        if row is None:
            raise NotFoundError("User profile not found.", code="profile_not_found")
        return row

    def delete_auth_user(self, *, admin_client: Any, user_id: UUID) -> bool:
        """Delete the user from Supabase Auth (cascades to public user-owned tables).

        Callers should revoke active sessions before invoking deletion so
        in-flight access tokens are invalidated immediately.
        """
        try:
            admin_client.auth.admin.delete_user(str(user_id))
        except Exception as exc:
            raise _map_db_error(exc, context="delete_auth_user") from exc
        return True


class DevicesRepository:
    """Database access helper for ``public.devices``."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def register_device(
        self,
        *,
        user_id: UUID,
        device_name: str,
        platform: DevicePlatform,
        device_identifier: Optional[str] = None,
        device_identifier_hash: Optional[str] = None,
        app_version: Optional[str] = None,
        hash_salt: Optional[str] = None,
    ) -> dict[str, Any]:
        cleaned_name = (device_name or "").strip()
        if not cleaned_name or len(cleaned_name) > 120:
            raise ValidationError("device_name must be between 1 and 120 characters.", code="invalid_device_name")
        if platform not in _ALLOWED_PLATFORMS:
            raise ValidationError(f"platform must be one of {sorted(_ALLOWED_PLATFORMS)}.", code="invalid_platform")

        if device_identifier_hash:
            digest = ensure_sha256_hex(device_identifier_hash, field_name="device_identifier_hash")
        elif device_identifier:
            digest = hash_identifier(device_identifier, salt=hash_salt)
        else:
            raise ValidationError(
                "Either device_identifier or device_identifier_hash is required.",
                code="missing_device_identifier",
            )

        payload: dict[str, Any] = {
            "user_id": str(user_id),
            "device_name": cleaned_name,
            "platform": platform,
            "device_identifier_hash": digest,
            "app_version": app_version.strip()[:40] if app_version else None,
            "is_active": True,
            "last_seen_at": _utc_now_iso(),
        }
        try:
            res = self._client.table("devices").insert(payload).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="register_device") from exc
        row = _first_row(res)
        if row is None:
            raise DatabaseError("Device registration returned no record.", code="database_error")
        return row

    def list_devices(self, *, user_id: UUID, active_only: bool = False) -> list[dict[str, Any]]:
        try:
            query = self._client.table("devices").select("*").eq("user_id", str(user_id))
            if active_only:
                query = query.eq("is_active", True)
            res = query.order("created_at", desc=True).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="list_devices") from exc
        return _rows(res)

    def deactivate_device(self, *, user_id: UUID, device_id: UUID) -> dict[str, Any]:
        try:
            res = (
                self._client.table("devices")
                .update({"is_active": False})
                .eq("id", str(device_id))
                .eq("user_id", str(user_id))
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="deactivate_device") from exc
        row = _first_row(res)
        if row is None:
            raise NotFoundError("Device not found for this user.", code="device_not_found")
        return row

    def touch_last_seen(self, *, user_id: UUID, device_id: UUID) -> dict[str, Any]:
        try:
            res = (
                self._client.table("devices")
                .update({"last_seen_at": _utc_now_iso()})
                .eq("id", str(device_id))
                .eq("user_id", str(user_id))
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="touch_last_seen") from exc
        row = _first_row(res)
        if row is None:
            raise NotFoundError("Device not found for this user.", code="device_not_found")
        return row


class ConsentRepository:
    """Append-only consent history helper for ``public.consent_records``."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def record_consent(
        self,
        *,
        user_id: UUID,
        consent_type: ConsentType,
        consent_version: str,
        granted: bool,
        device_id: Optional[UUID] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Append an explicit consent grant or revocation event."""
        if consent_type not in _ALLOWED_CONSENT_TYPES:
            raise ValidationError(
                f"consent_type must be one of {sorted(_ALLOWED_CONSENT_TYPES)}.",
                code="invalid_consent_type",
            )
        version = (consent_version or "").strip()
        if not version or len(version) > 32:
            raise ValidationError(
                "consent_version must be between 1 and 32 characters.",
                code="invalid_consent_version",
            )
        if not isinstance(granted, bool):
            raise ValidationError("granted must be an explicit boolean.", code="invalid_consent_value")

        now_iso = _utc_now_iso()
        payload: dict[str, Any] = {
            "user_id": str(user_id),
            "device_id": str(device_id) if device_id else None,
            "consent_type": consent_type,
            "consent_version": version,
            "granted": granted,
            "granted_at": now_iso if granted else None,
            "revoked_at": None if granted else now_iso,
            "metadata": metadata if isinstance(metadata, dict) else {},
        }
        try:
            res = self._client.table("consent_records").insert(payload).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="record_consent") from exc
        row = _first_row(res)
        if row is None:
            raise DatabaseError("Consent record insert returned no data.", code="database_error")
        return row

    def grant_consent(
        self,
        *,
        user_id: UUID,
        consent_type: ConsentType,
        consent_version: str,
        device_id: Optional[UUID] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        return self.record_consent(
            user_id=user_id,
            consent_type=consent_type,
            consent_version=consent_version,
            granted=True,
            device_id=device_id,
            metadata=metadata,
        )

    def revoke_consent(
        self,
        *,
        user_id: UUID,
        consent_type: ConsentType,
        consent_version: str,
        device_id: Optional[UUID] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        return self.record_consent(
            user_id=user_id,
            consent_type=consent_type,
            consent_version=consent_version,
            granted=False,
            device_id=device_id,
            metadata=metadata,
        )

    def get_latest_consent(
        self,
        *,
        user_id: UUID,
        consent_type: ConsentType,
        device_id: Optional[UUID] = None,
    ) -> Optional[dict[str, Any]]:
        try:
            query = (
                self._client.table("consent_records")
                .select("*")
                .eq("user_id", str(user_id))
                .eq("consent_type", consent_type)
            )
            if device_id is not None:
                query = query.eq("device_id", str(device_id))
            else:
                query = query.is_("device_id", "null")
            res = query.order("created_at", desc=True).order("id", desc=True).limit(1).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="get_latest_consent") from exc
        return _first_row(res)

    def has_active_consent(
        self,
        *,
        user_id: UUID,
        consent_type: ConsentType = "sms_processing",
        device_id: Optional[UUID] = None,
    ) -> bool:
        latest = self.get_latest_consent(
            user_id=user_id,
            consent_type=consent_type,
            device_id=device_id,
        )
        return bool(latest and latest.get("granted") is True and latest.get("revoked_at") is None)

    def require_active_consent(
        self,
        *,
        user_id: UUID,
        consent_type: ConsentType = "sms_processing",
        device_id: Optional[UUID] = None,
    ) -> dict[str, Any]:
        latest = self.get_latest_consent(
            user_id=user_id,
            consent_type=consent_type,
            device_id=device_id,
        )
        if not latest or latest.get("granted") is not True or latest.get("revoked_at") is not None:
            raise ConsentRequiredError(
                f"Explicit '{consent_type}' consent is required before performing this action.",
                code="consent_required",
            )
        return latest


class MessagesRepository:
    """Privacy-first helper for ``public.messages``."""

    def __init__(self, client: Any, consent_repo: Optional[ConsentRepository] = None) -> None:
        self._client = client
        self._consent_repo = consent_repo or ConsentRepository(client)

    def store_message(
        self,
        *,
        user_id: UUID,
        sender: Optional[str] = None,
        sender_hash: Optional[str] = None,
        raw_message: Optional[str] = None,
        device_id: Optional[UUID] = None,
        store_preview: bool = False,
        received_at: Optional[datetime] = None,
        enforce_consent: bool = True,
        hash_salt: Optional[str] = None,
    ) -> dict[str, Any]:
        """Store minimized SMS metadata only after verifying explicit consent."""
        if enforce_consent:
            self._consent_repo.require_active_consent(
                user_id=user_id,
                consent_type="sms_processing",
                device_id=device_id,
            )

        if sender_hash:
            digest = ensure_sha256_hex(sender_hash, field_name="sender_hash")
        elif sender:
            digest = hash_identifier(sender, salt=hash_salt)
        else:
            raise ValidationError("Either sender or sender_hash is required.", code="missing_sender")

        preview = sanitize_message_preview(raw_message, store_preview=store_preview)
        payload: dict[str, Any] = {
            "user_id": str(user_id),
            "device_id": str(device_id) if device_id else None,
            "sender_hash": digest,
            "message_preview": preview,
            "received_at": received_at.isoformat() if received_at else _utc_now_iso(),
        }
        try:
            res = self._client.table("messages").insert(payload).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="store_message") from exc
        row = _first_row(res)
        if row is None:
            raise DatabaseError("Message insert returned no data.", code="database_error")
        return row

    def list_messages(self, *, user_id: UUID, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        try:
            res = (
                self._client.table("messages")
                .select("*")
                .eq("user_id", str(user_id))
                .order("received_at", desc=True)
                .limit(safe_limit)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="list_messages") from exc
        return _rows(res)

    def delete_message(self, *, user_id: UUID, message_id: UUID) -> bool:
        try:
            res = (
                self._client.table("messages")
                .delete()
                .eq("id", str(message_id))
                .eq("user_id", str(user_id))
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="delete_message") from exc
        if not _rows(res):
            raise NotFoundError("Message not found for this user.", code="message_not_found")
        return True


class ScanResultsRepository:
    """Helper for ``public.scan_results`` with strict ownership verification."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def store_scan_result(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        classification: ScanClassification,
        confidence: float,
        risk_score: int,
        decision: ScanDecision,
        model_version: str,
        detection_reasons: Optional[list[Any]] = None,
    ) -> dict[str, Any]:
        if classification not in _ALLOWED_CLASSIFICATIONS:
            raise ValidationError(
                f"classification must be one of {sorted(_ALLOWED_CLASSIFICATIONS)}.",
                code="invalid_classification",
            )
        if decision not in _ALLOWED_DECISIONS:
            raise ValidationError(
                f"decision must be one of {sorted(_ALLOWED_DECISIONS)}.",
                code="invalid_decision",
            )
        if not (0.0 <= float(confidence) <= 1.0):
            raise ValidationError("confidence must be between 0.0 and 1.0.", code="invalid_confidence")
        if not isinstance(risk_score, int) or isinstance(risk_score, bool) or not (0 <= risk_score <= 100):
            raise ValidationError("risk_score must be an integer between 0 and 100.", code="invalid_risk_score")
        version = (model_version or "").strip()
        if not version or len(version) > 64:
            raise ValidationError("model_version must be between 1 and 64 characters.", code="invalid_model_version")

        # Defense-in-depth application ownership check (also enforced by DB composite FK).
        msg_res = (
            self._client.table("messages")
            .select("id,user_id")
            .eq("id", str(message_id))
            .eq("user_id", str(user_id))
            .limit(1)
            .execute()
        )
        if _first_row(msg_res) is None:
            raise OwnershipError(
                "Cannot attach a scan result to a message not owned by the caller.",
                code="ownership_violation",
            )

        payload: dict[str, Any] = {
            "message_id": str(message_id),
            "user_id": str(user_id),
            "classification": classification,
            "confidence": round(float(confidence), 4),
            "risk_score": risk_score,
            "decision": decision,
            "detection_reasons": detection_reasons if isinstance(detection_reasons, list) else [],
            "model_version": version,
        }
        try:
            res = self._client.table("scan_results").insert(payload).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="store_scan_result") from exc
        row = _first_row(res)
        if row is None:
            raise DatabaseError("Scan result insert returned no data.", code="database_error")
        return row

    def list_scan_results(self, *, user_id: UUID, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        try:
            res = (
                self._client.table("scan_results")
                .select("*")
                .eq("user_id", str(user_id))
                .order("created_at", desc=True)
                .limit(safe_limit)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="list_scan_results") from exc
        return _rows(res)


class SpamReportsRepository:
    """Helper for ``public.spam_reports``."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def create_report(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        report_category: ReportCategory,
        user_feedback: Optional[str] = None,
    ) -> dict[str, Any]:
        if report_category not in _ALLOWED_REPORT_CATEGORIES:
            raise ValidationError(
                f"report_category must be one of {sorted(_ALLOWED_REPORT_CATEGORIES)}.",
                code="invalid_report_category",
            )
        cleaned_feedback = user_feedback.strip()[:1000] if user_feedback else None
        payload: dict[str, Any] = {
            "user_id": str(user_id),
            "message_id": str(message_id),
            "report_category": report_category,
            "user_feedback": cleaned_feedback,
        }
        try:
            res = self._client.table("spam_reports").insert(payload).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="create_report") from exc
        row = _first_row(res)
        if row is None:
            raise DatabaseError("Spam report insert returned no data.", code="database_error")
        return row

    def list_reports(self, *, user_id: UUID, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        try:
            res = (
                self._client.table("spam_reports")
                .select("*")
                .eq("user_id", str(user_id))
                .order("created_at", desc=True)
                .limit(safe_limit)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="list_reports") from exc
        return _rows(res)


class BlockedSendersRepository:
    """Helper for ``public.blocked_senders`` (unique active sender per user)."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def block_sender(
        self,
        *,
        user_id: UUID,
        sender: Optional[str] = None,
        sender_hash: Optional[str] = None,
        reason: Optional[str] = None,
        hash_salt: Optional[str] = None,
    ) -> dict[str, Any]:
        if sender_hash:
            digest = ensure_sha256_hex(sender_hash, field_name="sender_hash")
        elif sender:
            digest = hash_identifier(sender, salt=hash_salt)
        else:
            raise ValidationError("Either sender or sender_hash is required.", code="missing_sender")

        payload: dict[str, Any] = {
            "user_id": str(user_id),
            "sender_hash": digest,
            "reason": reason.strip()[:300] if reason else None,
            "is_active": True,
        }
        try:
            res = self._client.table("blocked_senders").insert(payload).execute()
        except Exception as exc:
            mapped = _map_db_error(exc, context="block_sender")
            if isinstance(mapped, ConflictError):
                raise ConflictError("Sender is already actively blocked for this user.", code="sender_already_blocked") from exc
            raise mapped from exc
        row = _first_row(res)
        if row is None:
            raise DatabaseError("Blocked sender insert returned no data.", code="database_error")
        return row

    def unblock_sender(self, *, user_id: UUID, blocked_sender_id: UUID) -> dict[str, Any]:
        try:
            res = (
                self._client.table("blocked_senders")
                .update({"is_active": False})
                .eq("id", str(blocked_sender_id))
                .eq("user_id", str(user_id))
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="unblock_sender") from exc
        row = _first_row(res)
        if row is None:
            raise NotFoundError("Blocked sender record not found.", code="not_found")
        return row

    def list_blocked_senders(self, *, user_id: UUID, active_only: bool = True) -> list[dict[str, Any]]:
        try:
            query = self._client.table("blocked_senders").select("*").eq("user_id", str(user_id))
            if active_only:
                query = query.eq("is_active", True)
            res = query.order("created_at", desc=True).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="list_blocked_senders") from exc
        return _rows(res)


class UserFeedbackRepository:
    """Helper for ``public.user_feedback``."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def submit_feedback(
        self,
        *,
        user_id: UUID,
        scan_result_id: UUID,
        feedback_type: FeedbackType,
        feedback_text: Optional[str] = None,
    ) -> dict[str, Any]:
        if feedback_type not in _ALLOWED_FEEDBACK_TYPES:
            raise ValidationError(
                f"feedback_type must be one of {sorted(_ALLOWED_FEEDBACK_TYPES)}.",
                code="invalid_feedback_type",
            )
        payload: dict[str, Any] = {
            "user_id": str(user_id),
            "scan_result_id": str(scan_result_id),
            "feedback_type": feedback_type,
            "feedback_text": feedback_text.strip()[:1000] if feedback_text else None,
        }
        try:
            res = self._client.table("user_feedback").insert(payload).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="submit_feedback") from exc
        row = _first_row(res)
        if row is None:
            raise DatabaseError("Feedback insert returned no data.", code="database_error")
        return row


class AuditLogsRepository:
    """Append-only audit log helper (writes MUST use server-side admin client)."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def record_event(
        self,
        *,
        admin_client: Any,
        action: str,
        resource_type: str,
        user_id: Optional[UUID] = None,
        resource_id: Optional[str] = None,
    ) -> dict[str, Any]:
        cleaned_action = (action or "").strip()
        cleaned_type = (resource_type or "").strip()
        if not cleaned_action or len(cleaned_action) > 120:
            raise ValidationError("action must be between 1 and 120 characters.", code="invalid_action")
        if not cleaned_type or len(cleaned_type) > 80:
            raise ValidationError("resource_type must be between 1 and 80 characters.", code="invalid_resource_type")

        payload: dict[str, Any] = {
            "user_id": str(user_id) if user_id else None,
            "action": cleaned_action,
            "resource_type": cleaned_type,
            "resource_id": str(resource_id)[:128] if resource_id else None,
        }
        try:
            res = admin_client.table("audit_logs").insert(payload).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="record_audit_event") from exc
        row = _first_row(res)
        if row is None:
            raise DatabaseError("Audit log insert returned no data.", code="database_error")
        return row

    def list_user_events(self, *, user_id: UUID, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        try:
            res = (
                self._client.table("audit_logs")
                .select("*")
                .eq("user_id", str(user_id))
                .order("created_at", desc=True)
                .limit(safe_limit)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="list_user_events") from exc
        return _rows(res)
