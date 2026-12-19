"""Consent management service enforcing explicit opt-in & append-only history."""

from __future__ import annotations

from typing import Optional
from uuid import UUID

from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.consent import (
    ConsentActionRequest,
    ConsentRecordResponse,
    ConsentStatusResponse,
    ConsentType,
)


class ConsentService:
    def grant_consent(
        self,
        *,
        user_id: UUID,
        payload: ConsentActionRequest,
        adapter: SupabaseDataAdapter,
    ) -> ConsentRecordResponse:
        if payload.device_id is not None:
            adapter.verify_active_device_owned(user_id=user_id, device_id=payload.device_id)

        row = adapter.consent.grant_consent(
            user_id=user_id,
            consent_type=payload.consent_type,
            consent_version=payload.consent_version,
            device_id=payload.device_id,
            metadata=payload.metadata,
        )
        adapter.try_record_audit(
            user_id=user_id,
            action="consent_granted",
            resource_type="consent_records",
            resource_id=str(row["id"]),
        )
        return ConsentRecordResponse.model_validate(row)

    def revoke_consent(
        self,
        *,
        user_id: UUID,
        payload: ConsentActionRequest,
        adapter: SupabaseDataAdapter,
    ) -> ConsentRecordResponse:
        if payload.device_id is not None:
            adapter.get_device_owned(user_id=user_id, device_id=payload.device_id)

        row = adapter.consent.revoke_consent(
            user_id=user_id,
            consent_type=payload.consent_type,
            consent_version=payload.consent_version,
            device_id=payload.device_id,
            metadata=payload.metadata,
        )
        adapter.try_record_audit(
            user_id=user_id,
            action="consent_revoked",
            resource_type="consent_records",
            resource_id=str(row["id"]),
        )
        return ConsentRecordResponse.model_validate(row)

    def get_status(
        self,
        *,
        user_id: UUID,
        consent_type: ConsentType,
        device_id: Optional[UUID],
        adapter: SupabaseDataAdapter,
    ) -> ConsentStatusResponse:
        if device_id is not None:
            adapter.get_device_owned(user_id=user_id, device_id=device_id)

        latest = adapter.consent.get_latest_consent(
            user_id=user_id,
            consent_type=consent_type,
            device_id=device_id,
        )
        if latest is None:
            return ConsentStatusResponse(
                consent_type=consent_type,
                device_id=device_id,
                granted=False,
            )

        is_granted = bool(latest.get("granted") is True and latest.get("revoked_at") is None)
        return ConsentStatusResponse(
            consent_type=consent_type,
            device_id=device_id,
            granted=is_granted,
            consent_version=latest.get("consent_version"),
            granted_at=latest.get("granted_at"),
            revoked_at=latest.get("revoked_at"),
            latest_record_id=latest.get("id"),
        )
