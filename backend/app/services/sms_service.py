"""SMS analysis, idempotent sync, history, and spam-report services."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional
from uuid import UUID

from backend.app.integrations.ai_client import AIServiceClient
from backend.app.integrations.supabase import (
    SupabaseDataAdapter,
    derive_idempotent_message_id,
)
from backend.app.schemas.sms import (
    ScanResultSummary,
    SmsAnalyzeRequest,
    SmsAnalyzeResponse,
    SmsHistoryItem,
    SmsHistoryResponse,
    SmsSyncRequest,
    SmsSyncResponse,
    SmsSyncResultItem,
    SpamReportCreateRequest,
    SpamReportListResponse,
    SpamReportResponse,
)
from backend.supabase_core import (
    ConflictError,
    ValidationError,
    hash_identifier,
    sanitize_message_preview,
)


def _validate_date_range(start_date: Optional[datetime], end_date: Optional[datetime]) -> None:
    if start_date and end_date and start_date > end_date:
        raise ValidationError(
            "start_date must be earlier than or equal to end_date.",
            code="invalid_date_range",
        )


def _map_scan_summary(scan_row: Optional[dict]) -> Optional[ScanResultSummary]:
    if not scan_row:
        return None
    return ScanResultSummary(
        id=scan_row["id"],
        classification=scan_row["classification"],
        confidence=float(scan_row["confidence"]),
        risk_score=int(scan_row["risk_score"]),
        decision=scan_row["decision"],
        reasons=scan_row.get("detection_reasons") or [],
        model_version=scan_row["model_version"],
        created_at=scan_row.get("created_at"),
    )


class SmsService:
    async def analyze_sms(
        self,
        *,
        user_id: UUID,
        payload: SmsAnalyzeRequest,
        adapter: SupabaseDataAdapter,
        ai_client: AIServiceClient,
        max_sms_length: int = 2000,
    ) -> SmsAnalyzeResponse:
        if len(payload.message) > max_sms_length:
            raise ValidationError(
                f"Message length exceeds maximum of {max_sms_length} characters.",
                code="message_too_long",
            )

        # 1. Verify active device ownership.
        adapter.verify_active_device_owned(user_id=user_id, device_id=payload.device_id)

        # 2. Enforce explicit SMS-processing consent (check device-level first, then account-level).
        has_device_consent = adapter.consent.has_active_consent(
            user_id=user_id,
            consent_type="sms_processing",
            device_id=payload.device_id,
        )
        if not has_device_consent:
            adapter.consent.require_active_consent(
                user_id=user_id,
                consent_type="sms_processing",
                device_id=None,
            )

        # 3. Call AI service through the stable Member 2 contract (503 if unavailable).
        sender_hash = hash_identifier(payload.sender)
        metadata = {
            "sender_hash": sender_hash,
            "device_id": str(payload.device_id),
            "received_at": (payload.received_at or datetime.now(timezone.utc)).isoformat(),
        }
        analysis = await ai_client.analyze_message(payload.message, metadata)

        # 4. Persist minimized message metadata only AFTER AI succeeds and consent is verified.
        #    OTP previews are always stripped by sanitize_message_preview().
        message_row = adapter.messages.store_message(
            user_id=user_id,
            sender_hash=sender_hash,
            raw_message=payload.message,
            device_id=payload.device_id,
            store_preview=payload.store_preview,
            received_at=payload.received_at,
            enforce_consent=False,  # already verified above (device- or account-level)
        )

        # 5. Persist scan result bound strictly to message_id + user_id.
        scan_row = adapter.scan_results.store_scan_result(
            user_id=user_id,
            message_id=UUID(str(message_row["id"])),
            classification=analysis.classification,
            confidence=analysis.confidence,
            risk_score=analysis.risk_score,
            decision=analysis.decision,
            detection_reasons=analysis.reasons,
            model_version=analysis.model_version,
        )

        adapter.try_record_audit(
            user_id=user_id,
            action="sms_analyzed",
            resource_type="scan_results",
            resource_id=str(scan_row["id"]),
        )

        analyzed_at_raw = scan_row.get("created_at")
        analyzed_at = (
            datetime.fromisoformat(str(analyzed_at_raw).replace("Z", "+00:00"))
            if analyzed_at_raw
            else datetime.now(timezone.utc)
        )

        return SmsAnalyzeResponse(
            message_id=UUID(str(message_row["id"])),
            scan_result_id=UUID(str(scan_row["id"])),
            classification=analysis.classification,
            confidence=analysis.confidence,
            risk_score=analysis.risk_score,
            decision=analysis.decision,
            reasons=analysis.reasons,
            model_version=analysis.model_version,
            preview_stored=message_row.get("message_preview") is not None,
            analyzed_at=analyzed_at,
        )

    def sync_messages(
        self,
        *,
        user_id: UUID,
        payload: SmsSyncRequest,
        adapter: SupabaseDataAdapter,
    ) -> SmsSyncResponse:
        # Cache device ownership & consent checks across items in the same batch (avoid N+1).
        verified_devices: set[UUID] = set()
        account_consent = adapter.consent.has_active_consent(
            user_id=user_id,
            consent_type="sms_processing",
            device_id=None,
        )
        device_consent_cache: dict[UUID, bool] = {}

        results: list[SmsSyncResultItem] = []
        synced_count = 0
        duplicate_count = 0

        for item in payload.items:
            if item.device_id not in verified_devices:
                adapter.verify_active_device_owned(user_id=user_id, device_id=item.device_id)
                verified_devices.add(item.device_id)

            if item.device_id not in device_consent_cache:
                device_consent_cache[item.device_id] = adapter.consent.has_active_consent(
                    user_id=user_id,
                    consent_type="sms_processing",
                    device_id=item.device_id,
                )
            if not device_consent_cache[item.device_id] and not account_consent:
                adapter.consent.require_active_consent(
                    user_id=user_id,
                    consent_type="sms_processing",
                    device_id=item.device_id,
                )

            sender_hash = hash_identifier(item.sender)
            received_iso = (
                item.received_at
                if item.received_at.tzinfo is not None
                else item.received_at.replace(tzinfo=timezone.utc)
            ).isoformat()

            # Idempotency Strategy 1: deterministic per-user UUIDv5 when client_message_id provided.
            derived_id = (
                derive_idempotent_message_id(user_id, item.client_message_id)
                if item.client_message_id
                else None
            )
            existing = None
            if derived_id is not None:
                existing = adapter.find_message_by_id(user_id=user_id, message_id=derived_id)
            if existing is None:
                existing = adapter.find_duplicate_synced_message(
                    user_id=user_id,
                    sender_hash=sender_hash,
                    received_at_iso=received_iso,
                    device_id=item.device_id,
                )

            if existing is not None:
                duplicate_count += 1
                results.append(
                    SmsSyncResultItem(
                        client_message_id=item.client_message_id,
                        message_id=UUID(str(existing["id"])),
                        status="duplicate_skipped",
                    )
                )
                continue

            insert_payload = {
                "user_id": str(user_id),
                "device_id": str(item.device_id),
                "sender_hash": sender_hash,
                "message_preview": sanitize_message_preview(
                    item.message_preview,
                    store_preview=item.store_preview,
                ),
                "received_at": received_iso,
            }
            if derived_id is not None:
                insert_payload["id"] = str(derived_id)

            try:
                row = adapter.insert_message_with_id(insert_payload)
            except ConflictError:
                duplicate_count += 1
                results.append(
                    SmsSyncResultItem(
                        client_message_id=item.client_message_id,
                        message_id=derived_id,  # type: ignore[arg-type]
                        status="duplicate_skipped",
                    )
                )
                continue

            synced_count += 1
            results.append(
                SmsSyncResultItem(
                    client_message_id=item.client_message_id,
                    message_id=UUID(str(row["id"])),
                    status="synced",
                )
            )

        return SmsSyncResponse(
            synced_count=synced_count,
            duplicate_count=duplicate_count,
            results=results,
        )

    def get_history(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        limit: int = 20,
        offset: int = 0,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> SmsHistoryResponse:
        _validate_date_range(start_date, end_date)
        rows = adapter.list_messages_paginated(
            user_id=user_id,
            limit=limit + 1,  # Fetch one extra row to determine has_more without COUNT(*).
            offset=offset,
            start_date=start_date,
            end_date=end_date,
        )
        has_more = len(rows) > limit
        page_rows = rows[:limit]
        message_ids = [str(r["id"]) for r in page_rows]
        scans_by_msg = adapter.list_scan_results_for_messages(
            user_id=user_id,
            message_ids=message_ids,
        )

        items = [
            SmsHistoryItem(
                id=row["id"],
                device_id=row.get("device_id"),
                sender_hash=row["sender_hash"],
                message_preview=row.get("message_preview"),
                received_at=row.get("received_at"),
                created_at=row.get("created_at"),
                latest_scan=_map_scan_summary(scans_by_msg.get(str(row["id"]))),
            )
            for row in page_rows
        ]
        return SmsHistoryResponse(
            items=items,
            limit=limit,
            offset=offset,
            has_more=has_more,
        )

    def get_message_detail(
        self,
        *,
        user_id: UUID,
        message_id: UUID,
        adapter: SupabaseDataAdapter,
    ) -> SmsHistoryItem:
        row = adapter.get_message_owned(user_id=user_id, message_id=message_id)
        scans_by_msg = adapter.list_scan_results_for_messages(
            user_id=user_id,
            message_ids=[str(message_id)],
        )
        return SmsHistoryItem(
            id=row["id"],
            device_id=row.get("device_id"),
            sender_hash=row["sender_hash"],
            message_preview=row.get("message_preview"),
            received_at=row.get("received_at"),
            created_at=row.get("created_at"),
            latest_scan=_map_scan_summary(scans_by_msg.get(str(message_id))),
        )

    def create_spam_report(
        self,
        *,
        user_id: UUID,
        payload: SpamReportCreateRequest,
        adapter: SupabaseDataAdapter,
    ) -> SpamReportResponse:
        # Ensure message belongs to the authenticated user.
        adapter.get_message_owned(user_id=user_id, message_id=payload.message_id)

        # Prevent duplicate reports for the same (user, message, category).
        existing = adapter.find_existing_spam_report(
            user_id=user_id,
            message_id=payload.message_id,
            report_category=payload.report_category,
        )
        if existing is not None:
            raise ConflictError(
                "You have already submitted a report for this message and category.",
                code="duplicate_spam_report",
            )

        row = adapter.spam_reports.create_report(
            user_id=user_id,
            message_id=payload.message_id,
            report_category=payload.report_category,
            user_feedback=payload.user_feedback,
        )
        adapter.try_record_audit(
            user_id=user_id,
            action="spam_reported",
            resource_type="spam_reports",
            resource_id=str(row["id"]),
        )
        return SpamReportResponse.model_validate(row)

    def list_spam_reports(
        self,
        *,
        user_id: UUID,
        adapter: SupabaseDataAdapter,
        limit: int = 50,
    ) -> SpamReportListResponse:
        rows = adapter.spam_reports.list_reports(user_id=user_id, limit=limit)
        reports = [SpamReportResponse.model_validate(r) for r in rows]
        return SpamReportListResponse(reports=reports, total=len(reports))
