/**
 * LoanShield AI — Privacy & Explicit Consent Integration
 *
 * Connects to Core FastAPI consent endpoints (`backend.app.main:app`):
 *   - POST /api/v1/consent/grant
 *   - POST /api/v1/consent/revoke
 *   - GET  /api/v1/consent/status
 *
 * Privacy rules:
 *   - Authentication NEVER implies SMS-processing consent.
 *   - Consent is recorded explicitly with version and optional device scope.
 *   - Metadata must never carry OTPs, passwords, tokens, or raw SMS text.
 *   - Missing backend endpoints (blocked senders CRUD, user feedback, profile
 *     update, account deletion) are explicitly surfaced as `endpoint_unavailable`
 *     rather than fabricated.
 */

import { ApiClientError, apiRequest } from './apiClient';
import type {
  ConsentActionRequest,
  ConsentRecordResponse,
  ConsentStatusResponse,
  ConsentType,
} from './types';

export interface PrivacyRequestOptions {
  authToken?: string | null;
  baseUrlOverride?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

const FORBIDDEN_METADATA_KEYS = new Set([
  'otp',
  'password',
  'token',
  'secret',
  'raw_sms',
  'message',
  'access_token',
]);

function validateConsentMetadata(metadata?: Record<string, unknown>): Record<string, unknown> {
  if (!metadata) return {};
  for (const key of Object.keys(metadata)) {
    if (FORBIDDEN_METADATA_KEYS.has(key.trim().toLowerCase())) {
      throw new ApiClientError({
        code: 'invalid_input',
        message: `Forbidden consent metadata key: "${key}".`,
      });
    }
  }
  return metadata;
}

export async function grantConsent(
  payload: ConsentActionRequest,
  options: PrivacyRequestOptions = {}
): Promise<ConsentRecordResponse> {
  if (!payload.consent_version || !payload.consent_version.trim()) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'consent_version is required.',
    });
  }
  return apiRequest<ConsentRecordResponse>({
    target: 'core',
    path: '/api/v1/consent/grant',
    method: 'POST',
    body: {
      consent_type: payload.consent_type ?? 'sms_processing',
      consent_version: payload.consent_version.trim(),
      device_id: payload.device_id ?? null,
      metadata: validateConsentMetadata(payload.metadata),
    },
    requireAuth: true,
    ...options,
  });
}

export async function revokeConsent(
  payload: ConsentActionRequest,
  options: PrivacyRequestOptions = {}
): Promise<ConsentRecordResponse> {
  if (!payload.consent_version || !payload.consent_version.trim()) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'consent_version is required.',
    });
  }
  return apiRequest<ConsentRecordResponse>({
    target: 'core',
    path: '/api/v1/consent/revoke',
    method: 'POST',
    body: {
      consent_type: payload.consent_type ?? 'sms_processing',
      consent_version: payload.consent_version.trim(),
      device_id: payload.device_id ?? null,
      metadata: validateConsentMetadata(payload.metadata),
    },
    requireAuth: true,
    ...options,
  });
}

export async function getConsentStatus(
  params: { consentType?: ConsentType; deviceId?: string | null } = {},
  options: PrivacyRequestOptions = {}
): Promise<ConsentStatusResponse> {
  return apiRequest<ConsentStatusResponse>({
    target: 'core',
    path: '/api/v1/consent/status',
    method: 'GET',
    query: {
      consent_type: params.consentType ?? 'sms_processing',
      device_id: params.deviceId ?? null,
    },
    requireAuth: true,
    ...options,
  });
}

/**
 * Verifies authoritative backend consent before allowing server-side SMS analysis.
 */
export async function assertSmsProcessingConsent(
  deviceId: string | null | undefined,
  options: PrivacyRequestOptions = {}
): Promise<ConsentStatusResponse> {
  const status = await getConsentStatus(
    { consentType: 'sms_processing', deviceId: deviceId ?? null },
    options
  );
  if (!status.granted) {
    throw new ApiClientError({
      code: 'forbidden_or_consent_required',
      status: 403,
      message: 'Explicit SMS-processing consent has not been granted for this user/device.',
    });
  }
  return status;
}

// ---------------------------------------------------------------------------
// Documented Backend Endpoint Gaps (do NOT modify backend files)
// ---------------------------------------------------------------------------

export const UNAVAILABLE_PRIVACY_ENDPOINTS = {
  blocked_senders:
    'No /api/v1/blocked-senders CRUD router exists in backend/app/api/v1/ (table exists in DB schema and count is included in /api/v1/analytics/overview).',
  user_feedback:
    'No standalone /api/v1/feedback router exists in backend/app/api/v1/ (user_feedback field exists inside POST /api/v1/reports/spam).',
  profile_update:
    'No PUT/PATCH /api/v1/profile or /api/v1/users/me endpoint exists in backend/app/api/v1/.',
  account_deletion:
    'No DELETE /api/v1/account or /api/v1/users/me endpoint exists in backend/app/api/v1/.',
} as const;
