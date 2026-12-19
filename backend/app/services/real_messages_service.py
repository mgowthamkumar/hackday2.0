"""Phase 5 Real Messages, Device Sync State, Consent Separation & Encrypted Storage Service."""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend.app.integrations.local_risk_adapter import LocalRiskAdapter, LocalRiskAssessment
from backend.app.integrations.supabase import (
    SupabaseDataAdapter,
    derive_idempotent_message_id,
)
from backend.app.schemas.real_messages import (
    CategoryFilter,
    RealDeviceStatusListResponse,
    RealDeviceSyncStatusItem,
    RealDeviceSyncUpdateRequest,
    RealMessageAnalyticsResponse,
    RealMessageBatchSyncRequest,
    RealMessageBatchSyncResponse,
    RealMessageCategoryCounts,
    RealMessageDeleteResponse,
    RealMessageDetailResponse,
    RealMessageIngestItem,
    RealMessageListItem,
    RealMessageListResponse,
    RealMessageReleaseRequest,
    RealMessageReviewRequest,
    RealMessageSyncResultItem,
    SeparatedConsentStatusResponse,
    SeparatedConsentUpdateRequest,
)
from backend.supabase_core import (
    ConflictError,
    ConsentRequiredError,
    DatabaseError,
    NotFoundError,
    hash_identifier,
    sanitize_message_preview,
)
from backend.supabase_core.exceptions import ConfigurationError
from backend.supabase_core.repositories import _first_row, _map_db_error, _rows

logger = logging.getLogger("loanshield.api.real_messages")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(val: Any) -> Optional[datetime]:
    if val is None or isinstance(val, datetime):
        return val
    try:
        return datetime.fromisoformat(str(val).replace("Z", "+00:00"))
    except ValueError:
        return None


def _mask_sender(sender: str) -> str:
    cleaned = sender.strip()
    if len(cleaned) <= 4:
        return "***"
    if cleaned.startswith("+") or cleaned.isdigit():
        return ("*" * max(3, len(cleaned) - 4)) + cleaned[-4:]
    # Bank alphanumeric sender header (e.g., VK-HDFCBK) contains no phone PII
    return cleaned[:24]


class MessageCryptoBox:
    """Server-side AES-256-GCM envelope encryption for opt-in full SMS bodies.

    Encryption keys come solely from server-side environment/config (never DB).
    """

    _ENV_VAR = "LOANSHIELD_MESSAGE_ENCRYPTION_KEY"
    _PREFIX = "enc:v1:"

    def __init__(
        self,
        *,
        raw_key: Optional[bytes] = None,
        key_id: str = "env-v1",
        environment: str = "development",
    ) -> None:
        self._environment = environment.strip().lower()
        self._key_id = key_id
        self._lock = threading.Lock()
        self._ephemeral_key: Optional[bytes] = None
        self._configured_key: Optional[bytes] = raw_key

    def _resolve_key(self) -> bytes:
        if self._configured_key is not None:
            return self._configured_key
        env_secret = os.getenv(self._ENV_VAR, "").strip()
        if env_secret:
            # Accept either raw 32-byte urlsafe base64 or derive uniform 256-bit key
            try:
                decoded = base64.urlsafe_b64decode(env_secret.encode("ascii") + b"==")
                if len(decoded) == 32:
                    return decoded
            except Exception:
                pass
            return hashlib.sha256(env_secret.encode("utf-8")).digest()

        if self._environment == "production":
            raise ConfigurationError(
                "Server-side LOANSHIELD_MESSAGE_ENCRYPTION_KEY is required in production before storing SMS bodies.",
                code="encryption_key_missing",
            )
        with self._lock:
            if self._ephemeral_key is None:
                self._ephemeral_key = AESGCM.generate_key(bit_length=256)
            return self._ephemeral_key

    @property
    def key_id(self) -> str:
        return self._key_id

    def encrypt(self, plaintext: str, *, user_id: UUID, message_id: UUID) -> str:
        key = self._resolve_key()
        aes = AESGCM(key)
        nonce = os.urandom(12)
        aad = f"{user_id}:{message_id}".encode("utf-8")
        ct = aes.encrypt(nonce, plaintext.encode("utf-8"), aad)
        packed = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
        return f"{self._PREFIX}{packed}"

    def decrypt(self, token: str, *, user_id: UUID, message_id: UUID) -> Optional[str]:
        if not token or not token.startswith(self._PREFIX):
            return None
        try:
            raw = base64.urlsafe_b64decode(token[len(self._PREFIX) :].encode("ascii"))
            if len(raw) <= 13:
                return None
            nonce, ct = raw[:12], raw[12:]
            aes = AESGCM(self._resolve_key())
            aad = f"{user_id}:{message_id}".encode("utf-8")
            plain_bytes = aes.decrypt(nonce, ct, aad)
            return plain_bytes.decode("utf-8")
        except (InvalidTag, ValueError, ConfigurationError):
            logger.warning("Encrypted SMS content could not be decrypted for message_id=%s.", message_id)
            return None


class RealMessagesService:
    """Orchestrates authenticated device sync states, separated consent, AI triage & history."""

    def __init__(
        self,
        *,
        risk_adapter: Optional[LocalRiskAdapter] = None,
        crypto_box: Optional[MessageCryptoBox] = None,
        environment: str = "development",
    ) -> None:
        self._risk_adapter = risk_adapter or LocalRiskAdapter()
        self._crypto = crypto_box or MessageCryptoBox(environment=environment)

    # ------------------------------------------------------------------
    # Separated Consent Management
    # ------------------------------------------------------------------
    def get_separated_consent(
        self,
        *,
        user_id: UUID,
        device_id: Optional[UUID],
        adapter: SupabaseDataAdapter,
    ) -> SeparatedConsentStatusResponse:
        if device_id is not None:
            adapter.get_device_owned(user_id=user_id, device_id=device_id)

        row = self._find_separated_consent_row(user_id=user_id, device_id=device_id, adapter=adapter)
        if row is None and device_id is not None:
            row = self._find_separated_consent_row(user_id=user_id, device_id=None, adapter=adapter)

        # Backwards compatibility with existing consent_records table (e.g., Phase 3 Android grant/revoke)
        legacy_latest = adapter.consent.get_latest_consent(
            user_id=user_id,
            consent_type="sms_processing",
            device_id=device_id,
        )
        if legacy_latest is None and device_id is not None:
            legacy_latest = adapter.consent.get_latest_consent(
                user_id=user_id,
                consent_type="sms_processing",
                device_id=None,
            )

        if row is None:
            legacy_granted = bool(
                legacy_latest and legacy_latest.get("granted") is True and legacy_latest.get("revoked_at") is None
            )
            return SeparatedConsentStatusResponse(
                device_id=device_id,
                sms_processing_consented=legacy_granted,
                server_ai_analysis_consented=False,
                full_sms_storage_consented=False,
                retention_days=30,
                consent_version=str((legacy_latest or {}).get("consent_version") or "v1.0"),
                updated_at=_parse_dt((legacy_latest or {}).get("created_at")),
            )

        sms_proc = bool(row.get("sms_processing_consented"))
        # If an external call to /api/v1/consent/revoke revoked sms_processing AFTER row.updated_at, honor revocation.
        if legacy_latest and legacy_latest.get("granted") is False:
            revoked_at = _parse_dt(legacy_latest.get("revoked_at") or legacy_latest.get("created_at"))
            row_updated = _parse_dt(row.get("updated_at") or row.get("created_at"))
            if revoked_at is not None and (row_updated is None or revoked_at >= row_updated):
                sms_proc = False

        return SeparatedConsentStatusResponse(
            device_id=row.get("device_id") or device_id,
            sms_processing_consented=sms_proc,
            server_ai_analysis_consented=sms_proc and bool(row.get("server_ai_analysis_consented")),
            full_sms_storage_consented=sms_proc and bool(row.get("full_sms_storage_consented")),
            retention_days=int(row.get("retention_days") or 30),
            consent_version=str(row.get("consent_version") or "v1.0"),
            updated_at=_parse_dt(row.get("updated_at") or row.get("created_at")),
        )

    def update_separated_consent(
        self,
        *,
        user_id: UUID,
        payload: SeparatedConsentUpdateRequest,
        adapter: SupabaseDataAdapter,
    ) -> SeparatedConsentStatusResponse:
        if payload.device_id is not None:
            adapter.verify_active_device_owned(user_id=user_id, device_id=payload.device_id)

        sms_proc = payload.sms_processing_consented
        server_ai = sms_proc and payload.server_ai_analysis_consented
        full_storage = sms_proc and payload.full_sms_storage_consented
        now_iso = _utc_now().isoformat()

        existing = self._find_separated_consent_row(
            user_id=user_id,
            device_id=payload.device_id,
            adapter=adapter,
        )
        data = {
            "user_id": str(user_id),
            "device_id": str(payload.device_id) if payload.device_id else None,
            "sms_processing_consented": sms_proc,
            "server_ai_analysis_consented": server_ai,
            "full_sms_storage_consented": full_storage,
            "retention_days": payload.retention_days,
            "consent_version": payload.consent_version,
            "updated_at": now_iso,
        }
        try:
            if existing is not None:
                res = (
                    adapter.client.table("real_message_consents")
                    .update(data)
                    .eq("id", str(existing["id"]))
                    .eq("user_id", str(user_id))
                    .execute()
                )
            else:
                res = adapter.client.table("real_message_consents").insert(data).execute()
            saved = _first_row(res) or data
        except Exception as exc:
            raise _map_db_error(exc, context="update_separated_consent") from exc

        # Append tamper-evident audit history in existing consent_records table (no PII/secrets).
        meta = {
            "source": "real_messages_api",
            "server_ai_analysis_opted_in": server_ai,
            "full_body_storage_opted_in": full_storage,
            "retention_days": payload.retention_days,
        }
        if sms_proc:
            adapter.consent.grant_consent(
                user_id=user_id,
                consent_type="sms_processing",
                consent_version=payload.consent_version,
                device_id=payload.device_id,
                metadata=meta,
            )
            adapter.try_record_audit(
                user_id=user_id,
                action="real_messages_consent_updated",
                resource_type="real_message_consents",
                resource_id=str(saved.get("id") or user_id),
            )
        else:
            adapter.consent.revoke_consent(
                user_id=user_id,
                consent_type="sms_processing",
                consent_version=payload.consent_version,
                device_id=payload.device_id,
                metadata=meta,
            )
            adapter.try_record_audit(
                user_id=user_id,
                action="real_messages_consent_revoked",
                resource_type="real_message_consents",
                resource_id=str(saved.get("id") or user_id),
            )

        purged_count = 0
        if (not full_storage) and (payload.purge_stored_bodies_on_revoke or not sms_proc):
            purged_count = self._purge_encrypted_contents_for_user(user_id=user_id, adapter=adapter)

        return SeparatedConsentStatusResponse(
            device_id=payload.device_id,
            sms_processing_consented=sms_proc,
            server_ai_analysis_consented=server_ai,
            full_sms_storage_consented=full_storage,
            retention_days=payload.retention_days,
            consent_version=payload.consent_version,
            purged_encrypted_count=purged_count,
            updated_at=_parse_dt(saved.get("updated_at")),
        )

    # ------------------------------------------------------------------
    # Device Sync Status
    # ------------------------------------------------------------------
    def update_device_sync_state(
        self,
        *,
        user_id: UUID,
        payload: RealDeviceSyncUpdateRequest,
        adapter: SupabaseDataAdapter,
    ) -> RealDeviceSyncStatusItem:
        device = adapter.get_device_owned(user_id=user_id, device_id=payload.device_id)
        if not device.get("is_active", True) and payload.registration_status != "revoked":
            raise ConflictError("Device is inactive or has been revoked.", code="device_inactive")

        now_iso = _utc_now().isoformat()
        state_payload = {
            "device_id": str(payload.device_id),
            "user_id": str(user_id),
            "connection_status": payload.connection_status,
            "registration_status": payload.registration_status,
            "default_sms_role_held": payload.default_sms_role_held,
            "receive_sms_permission_granted": payload.receive_sms_permission_granted,
            "filtering_capability": payload.filtering_capability,
            "last_synced_at": payload.last_synced_at.isoformat() if payload.last_synced_at else None,
            "last_heartbeat_at": payload.last_heartbeat_at.isoformat() if payload.last_heartbeat_at else now_iso,
            "last_sync_error": payload.last_sync_error,
            "last_sync_error_code": payload.last_sync_error_code,
            "updated_at": now_iso,
        }
        existing = self._get_device_sync_row(user_id=user_id, device_id=payload.device_id, adapter=adapter)
        try:
            if existing is not None:
                # Preserve prior last_synced_at if caller sent heartbeat/error without overriding it
                if state_payload["last_synced_at"] is None and existing.get("last_synced_at") is not None:
                    state_payload["last_synced_at"] = existing["last_synced_at"]
                res = (
                    adapter.client.table("device_sync_states")
                    .update(state_payload)
                    .eq("device_id", str(payload.device_id))
                    .eq("user_id", str(user_id))
                    .execute()
                )
            else:
                res = adapter.client.table("device_sync_states").insert(state_payload).execute()
            saved = _first_row(res) or state_payload
        except Exception as exc:
            raise _map_db_error(exc, context="update_device_sync_state") from exc

        if payload.last_heartbeat_at is not None or payload.connection_status == "connected":
            adapter.devices.touch_last_seen(user_id=user_id, device_id=payload.device_id)

        if payload.registration_status == "revoked":
            adapter.devices.deactivate_device(user_id=user_id, device_id=payload.device_id)

        return self._merge_device_and_sync(device=device, sync_row=saved)

    def list_device_statuses(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> RealDeviceStatusListResponse:
        devices = adapter.devices.list_devices(user_id=user_id, active_only=False)
        try:
            res = adapter.client.table("device_sync_states").select("*").eq("user_id", str(user_id)).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="list_device_statuses") from exc

        sync_by_device = {str(r.get("device_id")): r for r in _rows(res)}
        merged = [
            self._merge_device_and_sync(device=d, sync_row=sync_by_device.get(str(d.get("id"))))
            for d in devices
        ]
        return RealDeviceStatusListResponse(devices=merged, total=len(merged))

    # ------------------------------------------------------------------
    # Message Batch Sync & Consent-Gated Transient / Encrypted Storage
    # ------------------------------------------------------------------
    def sync_real_messages(
        self,
        *,
        user_id: UUID,
        payload: RealMessageBatchSyncRequest,
        adapter: SupabaseDataAdapter,
    ) -> RealMessageBatchSyncResponse:
        verified_devices: dict[UUID, dict[str, Any]] = {}
        consent_cache: dict[UUID, SeparatedConsentStatusResponse] = {}
        results: list[RealMessageSyncResultItem] = []
        synced_count = 0
        duplicate_count = 0

        for item in payload.items:
            if item.device_id not in verified_devices:
                verified_devices[item.device_id] = adapter.verify_active_device_owned(
                    user_id=user_id,
                    device_id=item.device_id,
                )

            if item.device_id not in consent_cache:
                consent_cache[item.device_id] = self.get_separated_consent(
                    user_id=user_id,
                    device_id=item.device_id,
                    adapter=adapter,
                )
            consent = consent_cache[item.device_id]

            if not consent.sms_processing_consented:
                raise ConsentRequiredError(
                    "Explicit 'sms_processing' consent is required before syncing or analyzing messages.",
                    code="consent_required",
                )

            # Separated consent guard: raw message text MUST NOT be sent when server AI & storage are off.
            if (item.raw_message is not None or item.run_server_ai) and not consent.server_ai_analysis_consented:
                raise ConsentRequiredError(
                    "Server-side AI consent is disabled; only local metadata synchronization is permitted.",
                    code="server_ai_consent_required",
                )

            # Idempotency check via (user_id, client_message_id) & deterministic UUIDv5.
            derived_msg_id = derive_idempotent_message_id(user_id, item.client_message_id)
            existing_state = self._find_state_by_client_id(
                user_id=user_id,
                client_message_id=item.client_message_id,
                adapter=adapter,
            )
            if existing_state is None:
                existing_msg = adapter.find_message_by_id(user_id=user_id, message_id=derived_msg_id)
                if existing_msg is not None:
                    existing_state = self._find_state_by_message_id(
                        user_id=user_id,
                        message_id=derived_msg_id,
                        adapter=adapter,
                    )

            if existing_state is not None:
                duplicate_count += 1
                results.append(
                    RealMessageSyncResultItem(
                        client_message_id=item.client_message_id,
                        message_id=UUID(str(existing_state["message_id"])),
                        status="duplicate_skipped",
                        classification=existing_state["classification"],  # type: ignore[arg-type]
                        filtering_status=existing_state["filtering_status"],  # type: ignore[arg-type]
                        risk_score=int(existing_state.get("risk_score") or 0),
                        actually_quarantined_on_device=bool(existing_state.get("actually_quarantined_on_device")),
                        encrypted_content_stored=False,
                        ai_executed_transiently=False,
                    )
                )
                continue

            outcome = self._ingest_single_item(
                user_id=user_id,
                message_id=derived_msg_id,
                item=item,
                consent=consent,
                adapter=adapter,
            )
            synced_count += 1
            results.append(outcome)

        # Record device sync timestamp safely once batch completes.
        now_dt = _utc_now()
        for dev_id in verified_devices:
            self._touch_device_synced(user_id=user_id, device_id=dev_id, synced_at=now_dt, adapter=adapter)

        return RealMessageBatchSyncResponse(
            synced_count=synced_count,
            duplicate_count=duplicate_count,
            results=results,
        )

    def _ingest_single_item(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        item: RealMessageIngestItem,
        consent: SeparatedConsentStatusResponse,
        adapter: SupabaseDataAdapter,
    ) -> RealMessageSyncResultItem:
        sender_hash = (
            item.sender.lower()
            if len(item.sender) == 64 and all(c in "0123456789abcdefABCDEF" for c in item.sender)
            else hash_identifier(item.sender)
        )
        received_utc = (
            item.received_at
            if item.received_at.tzinfo is not None
            else item.received_at.replace(tzinfo=timezone.utc)
        )
        received_iso = received_utc.isoformat()

        # Preview strictly stays None unless full storage consent is granted.
        safe_preview = sanitize_message_preview(
            item.message_preview,
            store_preview=consent.full_sms_storage_consented and bool(item.message_preview),
        )
        msg_payload = {
            "id": str(message_id),
            "user_id": str(user_id),
            "device_id": str(item.device_id),
            "sender_hash": sender_hash,
            "message_preview": safe_preview,
            "received_at": received_iso,
        }
        try:
            adapter.insert_message_with_id(msg_payload)
        except ConflictError:
            existing_state = self._find_state_by_message_id(user_id=user_id, message_id=message_id, adapter=adapter)
            return RealMessageSyncResultItem(
                client_message_id=item.client_message_id,
                message_id=message_id,
                status="duplicate_skipped",
                classification=(existing_state or {}).get("classification", item.local_classification),
                filtering_status=(existing_state or {}).get("filtering_status", item.local_filtering_status),
                risk_score=int((existing_state or {}).get("risk_score") or item.local_risk_score),
                actually_quarantined_on_device=bool((existing_state or {}).get("actually_quarantined_on_device", False)),
                encrypted_content_stored=False,
                ai_executed_transiently=False,
            )

        # Transient AI execution ONLY if server_ai_analysis_consented and raw text supplied.
        classification = item.local_classification
        filtering_status = item.local_filtering_status
        risk_score = item.local_risk_score
        reasons = list(item.local_reasons)
        model_version = item.model_version
        explanation_summary: Optional[str] = None
        recommended_actions: list[str] = []
        analysis_status = "pending" if classification == "PENDING_ANALYSIS" else "complete"
        ai_failure_reason: Optional[str] = None
        actually_quarantined = bool(item.actually_quarantined_on_device and filtering_status == "QUARANTINED")
        analyzed_at_iso: Optional[str] = None
        scan_result_id: Optional[str] = None
        ai_ran = False

        if item.raw_message and consent.server_ai_analysis_consented:
            ai_ran = True
            assessment: LocalRiskAssessment = self._risk_adapter.assess_real_message(
                item.raw_message,
                user_id=str(user_id),
                language=item.language,
            )
            classification = assessment.classification  # type: ignore[assignment]
            risk_score = assessment.risk_score
            reasons = assessment.detection_reasons
            model_version = assessment.model_version
            explanation_summary = assessment.explanation_summary
            recommended_actions = assessment.recommended_actions
            analysis_status = assessment.analysis_status
            ai_failure_reason = assessment.ai_failure_reason
            analyzed_at_iso = _utc_now().isoformat()

            if assessment.is_pending:
                filtering_status = "PENDING_ANALYSIS"
                actually_quarantined = False
            elif classification == "SPAM":
                filtering_status = "QUARANTINED" if item.actually_quarantined_on_device else "FLAGGED_SPAM"
                actually_quarantined = bool(filtering_status == "QUARANTINED")
            elif classification == "SUSPICIOUS":
                filtering_status = "QUARANTINED" if (item.actually_quarantined_on_device and risk_score >= 70) else "FLAGGED_SUSPICIOUS"
                actually_quarantined = bool(filtering_status == "QUARANTINED")
            elif classification == "SAFE":
                filtering_status = "ALLOWED"
                actually_quarantined = False

            scan_row = adapter.scan_results.store_scan_result(
                user_id=user_id,
                message_id=message_id,
                classification=assessment.scan_classification,  # type: ignore[arg-type]
                confidence=assessment.confidence,
                risk_score=risk_score,
                decision=assessment.decision,  # type: ignore[arg-type]
                detection_reasons=reasons,
                model_version=model_version,
            )
            scan_result_id = str(scan_row["id"])
        else:
            # Record scan_results from Android local verdict (never faking calibrated score).
            mapped_scan_cls = {
                "SAFE": "legitimate",
                "SUSPICIOUS": "suspicious",
                "SPAM": "spam",
                "PENDING_ANALYSIS": "suspicious",
            }[classification]
            mapped_decision = (
                "quarantine"
                if (filtering_status == "QUARANTINED" or classification == "SPAM")
                else ("allow" if classification == "SAFE" else "review")
            )
            scan_row = adapter.scan_results.store_scan_result(
                user_id=user_id,
                message_id=message_id,
                classification=mapped_scan_cls,  # type: ignore[arg-type]
                confidence=0.0,
                risk_score=risk_score,
                decision=mapped_decision,  # type: ignore[arg-type]
                detection_reasons=reasons,
                model_version=model_version,
            )
            scan_result_id = str(scan_row["id"])
            analyzed_at_iso = _utc_now().isoformat() if classification != "PENDING_ANALYSIS" else None

        # Only persist sender header display if safe masked/header or full-storage consented
        safe_sender_display = item.sender_display or (_mask_sender(item.sender) if item.sender != sender_hash else None)
        state_row = {
            "message_id": str(message_id),
            "user_id": str(user_id),
            "device_id": str(item.device_id),
            "latest_scan_result_id": scan_result_id,
            "client_message_id": item.client_message_id,
            "sender_display": safe_sender_display[:64] if safe_sender_display else None,
            "classification": classification,
            "risk_score": risk_score,
            "detection_reasons": reasons,
            "explanation_summary": explanation_summary,
            "recommended_actions": recommended_actions,
            "filtering_status": filtering_status,
            "actually_quarantined_on_device": actually_quarantined,
            "review_status": "unreviewed",
            "analysis_status": analysis_status,
            "ai_failure_reason": ai_failure_reason,
            "model_version": model_version,
            "part_count": item.part_count,
            "received_at": received_iso,
            "analyzed_at": analyzed_at_iso,
        }
        try:
            adapter.client.table("message_filtering_states").insert(state_row).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="insert_message_filtering_state") from exc

        # Persist encrypted body ONLY when full_sms_storage_consented is explicitly True.
        encrypted_stored = False
        if item.raw_message and consent.full_sms_storage_consented:
            ciphertext = self._crypto.encrypt(item.raw_message, user_id=user_id, message_id=message_id)
            sender_ct = (
                self._crypto.encrypt(item.sender, user_id=user_id, message_id=message_id)
                if item.sender != sender_hash
                else None
            )
            expires_at = (_utc_now() + timedelta(days=consent.retention_days)).isoformat()
            enc_payload = {
                "message_id": str(message_id),
                "user_id": str(user_id),
                "ciphertext": ciphertext,
                "sender_ciphertext": sender_ct,
                "encryption_algorithm": "AES-256-GCM",
                "key_id": self._crypto.key_id,
                "retention_expires_at": expires_at,
                "deleted_at": None,
            }
            try:
                adapter.client.table("encrypted_sms_contents").insert(enc_payload).execute()
                encrypted_stored = True
            except Exception as exc:
                raise _map_db_error(exc, context="insert_encrypted_sms_content") from exc

        adapter.try_record_audit(
            user_id=user_id,
            action="real_message_synced",
            resource_type="messages",
            resource_id=str(message_id),
        )
        return RealMessageSyncResultItem(
            client_message_id=item.client_message_id,
            message_id=message_id,
            status="synced",
            classification=classification,  # type: ignore[arg-type]
            filtering_status=filtering_status,  # type: ignore[arg-type]
            risk_score=risk_score,
            actually_quarantined_on_device=actually_quarantined,
            encrypted_content_stored=encrypted_stored,
            ai_executed_transiently=ai_ran,
        )

    # ------------------------------------------------------------------
    # Message Listing, Detail, Release, Review & Deletion
    # ------------------------------------------------------------------
    def list_real_messages(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        category: CategoryFilter = "ALL",
        device_id: Optional[UUID] = None,
        search_query: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
    ) -> RealMessageListResponse:
        if device_id is not None:
            adapter.get_device_owned(user_id=user_id, device_id=device_id)

        all_states = self._list_all_states_for_user(user_id=user_id, adapter=adapter)
        counts = self._compute_category_counts(all_states)

        consent = self.get_separated_consent(user_id=user_id, device_id=device_id, adapter=adapter)
        msg_map = self._map_messages_by_id(user_id=user_id, adapter=adapter)
        enc_map = self._map_encrypted_by_message_id(user_id=user_id, adapter=adapter)

        filtered: list[RealMessageListItem] = []
        q_norm = search_query.strip().lower() if search_query and search_query.strip() else None

        for state in all_states:
            if device_id is not None and str(state.get("device_id") or "") != str(device_id):
                continue
            if not self._matches_category(state, category):
                continue

            mid = UUID(str(state["message_id"]))
            msg_row = msg_map.get(str(mid), {})
            enc_row = enc_map.get(str(mid))
            item, _, _ = self._hydrate_message_item(
                user_id=user_id,
                state=state,
                msg_row=msg_row,
                enc_row=enc_row,
                consent=consent,
            )
            if q_norm and not self._matches_search(item, q_norm):
                continue
            filtered.append(item)

        page = filtered[offset : offset + limit]
        has_more = (offset + limit) < len(filtered)
        return RealMessageListResponse(
            items=page,
            limit=limit,
            offset=offset,
            has_more=has_more,
            category_counts=counts,
        )

    def get_real_message_detail(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> RealMessageDetailResponse:
        msg_row = adapter.get_message_owned(user_id=user_id, message_id=message_id)
        state = self._find_state_by_message_id(user_id=user_id, message_id=message_id, adapter=adapter)
        if state is None:
            raise NotFoundError("Real message record not found for this user.", code="message_not_found")

        dev_uuid = UUID(str(state["device_id"])) if state.get("device_id") else None
        consent = self.get_separated_consent(user_id=user_id, device_id=dev_uuid, adapter=adapter)
        enc_row = self._find_encrypted_row(user_id=user_id, message_id=message_id, adapter=adapter)
        item, retention_expires_at, reviewed_at = self._hydrate_message_item(
            user_id=user_id,
            state=state,
            msg_row=msg_row,
            enc_row=enc_row,
            consent=consent,
        )
        return RealMessageDetailResponse(
            **item.model_dump(),
            retention_expires_at=retention_expires_at,
            reviewed_at=reviewed_at,
        )

    def release_message(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        payload: RealMessageReleaseRequest,
        adapter: SupabaseDataAdapter,
    ) -> RealMessageDetailResponse:
        state = self._find_state_by_message_id(user_id=user_id, message_id=message_id, adapter=adapter)
        if state is None:
            raise NotFoundError("Message not found for this user.", code="message_not_found")

        now_iso = _utc_now().isoformat()
        reasons = list(state.get("detection_reasons") or [])
        if payload.notes:
            reasons.append(f"User release note: {payload.notes.strip()}")
        try:
            adapter.client.table("message_filtering_states").update(
                {
                    "classification": "SAFE",
                    "filtering_status": "RELEASED_BY_USER",
                    "actually_quarantined_on_device": False,
                    "review_status": "released",
                    "reviewed_at": now_iso,
                    "detection_reasons": reasons[:25],
                }
            ).eq("message_id", str(message_id)).eq("user_id", str(user_id)).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="release_message") from exc

        adapter.try_record_audit(
            user_id=user_id,
            action="real_message_released",
            resource_type="message_filtering_states",
            resource_id=str(message_id),
        )
        return self.get_real_message_detail(user_id=user_id, message_id=message_id, adapter=adapter)

    def review_message(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        payload: RealMessageReviewRequest,
        adapter: SupabaseDataAdapter,
    ) -> RealMessageDetailResponse:
        state = self._find_state_by_message_id(user_id=user_id, message_id=message_id, adapter=adapter)
        if state is None:
            raise NotFoundError("Message not found for this user.", code="message_not_found")

        now_iso = _utc_now().isoformat()
        updates: dict[str, Any] = {"reviewed_at": now_iso}

        if payload.action == "release":
            return self.release_message(
                user_id=user_id,
                message_id=message_id,
                payload=RealMessageReleaseRequest(notes=payload.notes),
                adapter=adapter,
            )
        if payload.action == "mark_safe":
            updates.update(
                {
                    "classification": "SAFE",
                    "filtering_status": "ALLOWED",
                    "actually_quarantined_on_device": False,
                    "review_status": "marked_safe",
                }
            )
        elif payload.action == "confirm_spam":
            updates.update(
                {
                    "classification": "SPAM",
                    "filtering_status": (
                        "QUARANTINED" if state.get("actually_quarantined_on_device") else "FLAGGED_SPAM"
                    ),
                    "review_status": "confirmed_spam",
                }
            )
        elif payload.action == "quarantine":
            # Only set actually_quarantined_on_device=True if owning device holds Default SMS Role
            dev_sync = (
                self._get_device_sync_row(user_id=user_id, device_id=UUID(str(state["device_id"])), adapter=adapter)
                if state.get("device_id")
                else None
            )
            has_role = bool(dev_sync and dev_sync.get("default_sms_role_held"))
            updates.update(
                {
                    "classification": "SPAM",
                    "filtering_status": "QUARANTINED" if has_role else "FLAGGED_SPAM",
                    "actually_quarantined_on_device": has_role,
                    "review_status": "confirmed_spam",
                }
            )

        try:
            adapter.client.table("message_filtering_states").update(updates).eq(
                "message_id", str(message_id)
            ).eq("user_id", str(user_id)).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="review_message") from exc

        adapter.try_record_audit(
            user_id=user_id,
            action=f"real_message_review_{payload.action}",
            resource_type="message_filtering_states",
            resource_id=str(message_id),
        )
        return self.get_real_message_detail(user_id=user_id, message_id=message_id, adapter=adapter)

    def delete_real_message(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> RealMessageDeleteResponse:
        adapter.get_message_owned(user_id=user_id, message_id=message_id)
        enc_purged = False
        try:
            enc_del = (
                adapter.client.table("encrypted_sms_contents")
                .delete()
                .eq("message_id", str(message_id))
                .eq("user_id", str(user_id))
                .execute()
            )
            enc_purged = bool(_rows(enc_del))
            adapter.client.table("message_filtering_states").delete().eq(
                "message_id", str(message_id)
            ).eq("user_id", str(user_id)).execute()
            adapter.client.table("scan_results").delete().eq(
                "message_id", str(message_id)
            ).eq("user_id", str(user_id)).execute()
            adapter.client.table("messages").delete().eq(
                "id", str(message_id)
            ).eq("user_id", str(user_id)).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="delete_real_message") from exc

        adapter.try_record_audit(
            user_id=user_id,
            action="real_message_deleted",
            resource_type="messages",
            resource_id=str(message_id),
        )
        return RealMessageDeleteResponse(
            deleted=True,
            message_id=message_id,
            encrypted_content_purged=enc_purged,
        )

    def get_analytics(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> RealMessageAnalyticsResponse:
        states = self._list_all_states_for_user(user_id=user_id, adapter=adapter)
        counts = self._compute_category_counts(states)
        avg_risk = round(
            sum(int(s.get("risk_score") or 0) for s in states) / len(states), 2
        ) if states else 0.0

        dev_status = self.list_device_statuses(user_id=user_id, adapter=adapter)
        connected = sum(1 for d in dev_status.devices if d.connection_status == "connected" and d.is_active)
        sync_times = [d.last_synced_at for d in dev_status.devices if d.last_synced_at is not None]
        latest_sync = max(sync_times) if sync_times else None

        return RealMessageAnalyticsResponse(
            total_messages=counts.ALL,
            safe_count=counts.SAFE,
            suspicious_count=counts.SUSPICIOUS,
            spam_count=counts.SPAM,
            quarantined_count=counts.QUARANTINED,
            pending_count=counts.PENDING_ANALYSIS,
            actually_blocked_count=counts.BLOCKED,
            average_risk_score=avg_risk,
            connected_device_count=connected,
            last_synced_at=latest_sync,
        )

    # ------------------------------------------------------------------
    # Internal Helpers
    # ------------------------------------------------------------------
    def _find_separated_consent_row(
        self,
        *,
        user_id: UUID,
        device_id: Optional[UUID],
        adapter: SupabaseDataAdapter,
    ) -> Optional[dict[str, Any]]:
        try:
            q = adapter.client.table("real_message_consents").select("*").eq("user_id", str(user_id))
            if device_id is not None:
                q = q.eq("device_id", str(device_id))
            else:
                q = q.is_("device_id", "null")
            res = q.limit(1).execute()
        except Exception as exc:
            raise _map_db_error(exc, context="find_separated_consent") from exc
        return _first_row(res)

    def _purge_encrypted_contents_for_user(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> int:
        try:
            del_res = (
                adapter.client.table("encrypted_sms_contents")
                .delete()
                .eq("user_id", str(user_id))
                .execute()
            )
            adapter.client.table("messages").update({"message_preview": None}).eq(
                "user_id", str(user_id)
            ).execute()
            return len(_rows(del_res))
        except Exception as exc:
            raise _map_db_error(exc, context="purge_encrypted_contents") from exc

    def _get_device_sync_row(
        self,
        *,
        user_id: UUID,
        device_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> Optional[dict[str, Any]]:
        try:
            res = (
                adapter.client.table("device_sync_states")
                .select("*")
                .eq("device_id", str(device_id))
                .eq("user_id", str(user_id))
                .limit(1)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="get_device_sync_row") from exc
        return _first_row(res)

    def _touch_device_synced(
        self,
        *,
        user_id: UUID,
        device_id: UUID,
        synced_at: datetime,
        adapter: SupabaseDataAdapter,
    ) -> None:
        now_iso = synced_at.isoformat()
        existing = self._get_device_sync_row(user_id=user_id, device_id=device_id, adapter=adapter)
        try:
            if existing is not None:
                adapter.client.table("device_sync_states").update(
                    {
                        "connection_status": "connected",
                        "last_synced_at": now_iso,
                        "last_heartbeat_at": now_iso,
                        "last_sync_error": None,
                        "last_sync_error_code": None,
                        "updated_at": now_iso,
                    }
                ).eq("device_id", str(device_id)).eq("user_id", str(user_id)).execute()
            else:
                adapter.client.table("device_sync_states").insert(
                    {
                        "device_id": str(device_id),
                        "user_id": str(user_id),
                        "connection_status": "connected",
                        "registration_status": "active",
                        "default_sms_role_held": False,
                        "receive_sms_permission_granted": False,
                        "filtering_capability": "DETECTION_ALERT_ONLY",
                        "last_synced_at": now_iso,
                        "last_heartbeat_at": now_iso,
                        "updated_at": now_iso,
                    }
                ).execute()
            adapter.devices.touch_last_seen(user_id=user_id, device_id=device_id)
        except Exception:
            # Device telemetry update should never discard already-persisted SMS results.
            logger.warning("Failed updating device_sync_states for device_id=%s.", device_id)

    def _find_state_by_client_id(
        self,
        *,
        user_id: UUID,
        client_message_id: str,
        adapter: SupabaseDataAdapter,
    ) -> Optional[dict[str, Any]]:
        try:
            res = (
                adapter.client.table("message_filtering_states")
                .select("*")
                .eq("user_id", str(user_id))
                .eq("client_message_id", client_message_id)
                .limit(1)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="find_state_by_client_id") from exc
        return _first_row(res)

    def _find_state_by_message_id(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> Optional[dict[str, Any]]:
        try:
            res = (
                adapter.client.table("message_filtering_states")
                .select("*")
                .eq("user_id", str(user_id))
                .eq("message_id", str(message_id))
                .limit(1)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="find_state_by_message_id") from exc
        return _first_row(res)

    def _list_all_states_for_user(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> list[dict[str, Any]]:
        try:
            res = (
                adapter.client.table("message_filtering_states")
                .select("*")
                .eq("user_id", str(user_id))
                .order("received_at", desc=True)
                .limit(500)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="list_real_messages") from exc
        return _rows(res)

    def _map_messages_by_id(self, *, user_id: UUID, adapter: SupabaseDataAdapter) -> dict[str, dict[str, Any]]:
        try:
            res = (
                adapter.client.table("messages")
                .select("*")
                .eq("user_id", str(user_id))
                .limit(500)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="map_messages_by_id") from exc
        return {str(r["id"]): r for r in _rows(res)}

    def _map_encrypted_by_message_id(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> dict[str, dict[str, Any]]:
        try:
            res = (
                adapter.client.table("encrypted_sms_contents")
                .select("*")
                .eq("user_id", str(user_id))
                .limit(500)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="map_encrypted_by_message_id") from exc
        return {str(r["message_id"]): r for r in _rows(res)}

    def _find_encrypted_row(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> Optional[dict[str, Any]]:
        try:
            res = (
                adapter.client.table("encrypted_sms_contents")
                .select("*")
                .eq("user_id", str(user_id))
                .eq("message_id", str(message_id))
                .limit(1)
                .execute()
            )
        except Exception as exc:
            raise _map_db_error(exc, context="find_encrypted_row") from exc
        return _first_row(res)

    def _hydrate_message_item(
        self,
        *,
        user_id: UUID,
        state: dict[str, Any],
        msg_row: dict[str, Any],
        enc_row: Optional[dict[str, Any]],
        consent: SeparatedConsentStatusResponse,
    ) -> tuple[RealMessageListItem, Optional[datetime], Optional[datetime]]:
        mid = UUID(str(state["message_id"]))
        sender_hash = str(msg_row.get("sender_hash") or "")
        sender_display = state.get("sender_display")

        content_available = False
        message_content: Optional[str] = None
        unavailable_reason: Optional[str] = None
        retention_expires_at = _parse_dt(enc_row.get("retention_expires_at")) if enc_row else None

        if not consent.full_sms_storage_consented:
            unavailable_reason = (
                "Full SMS storage consent is not enabled; original message content stays on-device."
            )
        elif enc_row is None or enc_row.get("deleted_at") is not None:
            unavailable_reason = "No stored message content is available for this synchronized record."
        elif retention_expires_at is not None and retention_expires_at <= _utc_now():
            unavailable_reason = "Stored message content has reached its configured retention limit."
        else:
            decrypted = self._crypto.decrypt(
                str(enc_row.get("ciphertext") or ""),
                user_id=user_id,
                message_id=mid,
            )
            if decrypted is not None:
                content_available = True
                message_content = decrypted
                if enc_row.get("sender_ciphertext"):
                    dec_sender = self._crypto.decrypt(
                        str(enc_row["sender_ciphertext"]),
                        user_id=user_id,
                        message_id=mid,
                    )
                    if dec_sender:
                        sender_display = dec_sender
            else:
                unavailable_reason = "Stored message content could not be decrypted with the active server key."

        received_dt = _parse_dt(state.get("received_at") or msg_row.get("received_at")) or _utc_now()
        item = RealMessageListItem(
            message_id=mid,
            client_message_id=state.get("client_message_id"),
            device_id=UUID(str(state["device_id"])) if state.get("device_id") else None,
            sender_hash=sender_hash,
            sender_display=sender_display,
            message_content_available=content_available,
            message_content=message_content,
            content_unavailable_reason=unavailable_reason,
            received_at=received_dt,
            analyzed_at=_parse_dt(state.get("analyzed_at")),
            classification=state.get("classification", "PENDING_ANALYSIS"),
            risk_score=int(state.get("risk_score") or 0),
            score_is_calibrated_probability=False,
            detection_reasons=list(state.get("detection_reasons") or []),
            explanation_summary=state.get("explanation_summary"),
            recommended_actions=list(state.get("recommended_actions") or []),
            filtering_status=state.get("filtering_status", "PENDING_ANALYSIS"),
            actually_quarantined_on_device=bool(state.get("actually_quarantined_on_device")),
            review_status=state.get("review_status", "unreviewed"),
            model_version=str(state.get("model_version") or "pending"),
            analysis_status=state.get("analysis_status", "pending"),
            ai_failure_reason=state.get("ai_failure_reason"),
            part_count=int(state.get("part_count") or 1),
        )
        return item, retention_expires_at, _parse_dt(state.get("reviewed_at"))

    @staticmethod
    def _matches_category(state: dict[str, Any], category: CategoryFilter) -> bool:
        if category == "ALL":
            return True
        cls = state.get("classification")
        fst = state.get("filtering_status")
        quarantined = bool(state.get("actually_quarantined_on_device")) and fst == "QUARANTINED"
        if category == "BLOCKED":
            return quarantined
        if category == "QUARANTINED":
            return fst == "QUARANTINED"
        return cls == category

    @staticmethod
    def _matches_search(item: RealMessageListItem, q_norm: str) -> bool:
        fields = [
            item.sender_display or "",
            item.sender_hash,
            item.client_message_id or "",
            item.explanation_summary or "",
            " ".join(item.detection_reasons),
            item.message_content or "",
        ]
        return any(q_norm in f.lower() for f in fields if f)

    @staticmethod
    def _compute_category_counts(states: list[dict[str, Any]]) -> RealMessageCategoryCounts:
        safe = suspicious = spam = quarantined = blocked = pending = 0
        for s in states:
            cls = s.get("classification")
            fst = s.get("filtering_status")
            if cls == "SAFE":
                safe += 1
            elif cls == "SUSPICIOUS":
                suspicious += 1
            elif cls == "SPAM":
                spam += 1
            elif cls == "PENDING_ANALYSIS":
                pending += 1
            if fst == "QUARANTINED":
                quarantined += 1
                if bool(s.get("actually_quarantined_on_device")):
                    blocked += 1
        return RealMessageCategoryCounts(
            ALL=len(states),
            SAFE=safe,
            SUSPICIOUS=suspicious,
            SPAM=spam,
            QUARANTINED=quarantined,
            BLOCKED=blocked,
            PENDING_ANALYSIS=pending,
        )

    @staticmethod
    def _merge_device_and_sync(
        *,
        device: dict[str, Any],
        sync_row: Optional[dict[str, Any]],
    ) -> RealDeviceSyncStatusItem:
        active = bool(device.get("is_active", False))
        return RealDeviceSyncStatusItem(
            device_id=UUID(str(device["id"])),
            device_name=str(device.get("device_name") or "Android Device"),
            platform=str(device.get("platform") or "android"),
            app_version=device.get("app_version"),
            is_active=active,
            connection_status=(sync_row or {}).get("connection_status") or ("connected" if active else "revoked"),
            registration_status=(sync_row or {}).get("registration_status") or ("active" if active else "revoked"),
            default_sms_role_held=bool((sync_row or {}).get("default_sms_role_held", False)),
            receive_sms_permission_granted=bool((sync_row or {}).get("receive_sms_permission_granted", False)),
            filtering_capability=(sync_row or {}).get("filtering_capability") or "DISABLED",
            last_synced_at=_parse_dt((sync_row or {}).get("last_synced_at")),
            last_heartbeat_at=_parse_dt((sync_row or {}).get("last_heartbeat_at")),
            last_seen_at=_parse_dt(device.get("last_seen_at")),
            last_sync_error=(sync_row or {}).get("last_sync_error"),
            last_sync_error_code=(sync_row or {}).get("last_sync_error_code"),
            updated_at=_parse_dt((sync_row or {}).get("updated_at") or device.get("updated_at")),
        )
