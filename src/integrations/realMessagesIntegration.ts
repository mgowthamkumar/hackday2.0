/**
 * LoanShield AI — Phase 6 Real Messages API Integration
 *
 * Connects the existing React frontend to the mounted FastAPI `/api/v1/real-messages/*`
 * routes via the shared `apiRequest` client (strict HTTPS enforcement, volatile
 * `sessionStorage` Bearer JWT, automatic 401 token clearance, zero `localStorage` tokens).
 *
 * Matches Pydantic schemas in `backend/app/schemas/real_messages.py` verbatim.
 */

import { ApiClientError, apiRequest } from './apiClient';

export type RealMessageClassification = 'SAFE' | 'SUSPICIOUS' | 'SPAM' | 'PENDING_ANALYSIS';

export type FilteringStatus =
  | 'PENDING_ANALYSIS'
  | 'ALLOWED'
  | 'FLAGGED_SUSPICIOUS'
  | 'FLAGGED_SPAM'
  | 'QUARANTINED'
  | 'RELEASED_BY_USER';

export type RealMessageCategoryFilter =
  | 'ALL'
  | 'SAFE'
  | 'SUSPICIOUS'
  | 'SPAM'
  | 'QUARANTINED'
  | 'BLOCKED'
  | 'PENDING_ANALYSIS';

export type DeviceConnectionStatus =
  | 'disconnected'
  | 'connected'
  | 'auth_expired'
  | 'sync_error'
  | 'revoked';

export type DeviceRegistrationStatus = 'pending' | 'active' | 'revoked';

export type FilteringCapability = 'DISABLED' | 'DETECTION_ALERT_ONLY' | 'FULL_ROLE_FILTERING';

export type ReviewStatus = 'unreviewed' | 'confirmed_spam' | 'marked_safe' | 'released';
export type ReviewAction = 'confirm_spam' | 'mark_safe' | 'quarantine' | 'release';
export type RealMessageAnalysisStatus = 'complete' | 'partial' | 'pending' | 'unavailable' | 'failed';

export interface SeparatedConsentUpdateRequest {
  device_id?: string | null;
  sms_processing_consented: boolean;
  server_ai_analysis_consented: boolean;
  full_sms_storage_consented: boolean;
  retention_days: number;
  consent_version?: string;
  purge_stored_bodies_on_revoke?: boolean;
}

export interface SeparatedConsentStatusResponse {
  device_id?: string | null;
  sms_processing_consented: boolean;
  server_ai_analysis_consented: boolean;
  full_sms_storage_consented: boolean;
  retention_days: number;
  consent_version: string;
  purged_encrypted_count: number;
  updated_at?: string | null;
}

export interface RealDeviceSyncUpdateRequest {
  device_id: string;
  connection_status: DeviceConnectionStatus;
  registration_status?: DeviceRegistrationStatus;
  default_sms_role_held?: boolean;
  receive_sms_permission_granted?: boolean;
  filtering_capability?: FilteringCapability;
  last_synced_at?: string | null;
  last_heartbeat_at?: string | null;
  last_sync_error?: string | null;
  last_sync_error_code?: string | null;
}

export interface RealDeviceSyncStatusItem {
  device_id: string;
  device_name: string;
  platform: string;
  app_version?: string | null;
  is_active: boolean;
  connection_status: DeviceConnectionStatus;
  registration_status: DeviceRegistrationStatus;
  default_sms_role_held: boolean;
  receive_sms_permission_granted: boolean;
  filtering_capability: FilteringCapability;
  last_synced_at?: string | null;
  last_heartbeat_at?: string | null;
  last_seen_at?: string | null;
  last_sync_error?: string | null;
  last_sync_error_code?: string | null;
  updated_at?: string | null;
}

export interface RealDeviceStatusListResponse {
  devices: RealDeviceSyncStatusItem[];
  total: number;
}

export interface RealMessageListItem {
  message_id: string;
  client_message_id?: string | null;
  device_id?: string | null;
  sender_hash: string;
  sender_display?: string | null;
  message_content_available: boolean;
  message_content?: string | null;
  content_unavailable_reason?: string | null;
  received_at: string;
  analyzed_at?: string | null;
  classification: RealMessageClassification;
  risk_score: number;
  score_is_calibrated_probability: boolean;
  detection_reasons: string[];
  explanation_summary?: string | null;
  recommended_actions: string[];
  filtering_status: FilteringStatus;
  actually_quarantined_on_device: boolean;
  review_status: ReviewStatus;
  model_version: string;
  analysis_status: RealMessageAnalysisStatus;
  ai_failure_reason?: string | null;
  part_count: number;
}

export interface RealMessageDetailResponse extends RealMessageListItem {
  retention_expires_at?: string | null;
  reviewed_at?: string | null;
}

export interface RealMessageCategoryCounts {
  ALL: number;
  SAFE: number;
  SUSPICIOUS: number;
  SPAM: number;
  QUARANTINED: number;
  BLOCKED: number;
  PENDING_ANALYSIS: number;
}

export interface RealMessageListResponse {
  items: RealMessageListItem[];
  limit: number;
  offset: number;
  has_more: boolean;
  category_counts: RealMessageCategoryCounts;
}

export interface RealMessageAnalyticsResponse {
  total_messages: number;
  safe_count: number;
  suspicious_count: number;
  spam_count: number;
  quarantined_count: number;
  pending_count: number;
  actually_blocked_count: number;
  average_risk_score: number;
  connected_device_count: number;
  last_synced_at?: string | null;
}

export interface RealMessageReleaseRequest {
  notes?: string | null;
}

export interface RealMessageReviewRequest {
  action: ReviewAction;
  notes?: string | null;
}

export interface RealMessageDeleteResponse {
  deleted: boolean;
  message_id: string;
  encrypted_content_purged: boolean;
}

export interface RealMessagesRequestOptions {
  authToken?: string | null;
  baseUrlOverride?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

const VALID_CLASSIFICATIONS = new Set<string>(['SAFE', 'SUSPICIOUS', 'SPAM', 'PENDING_ANALYSIS']);
const VALID_FILTERING_STATUSES = new Set<string>([
  'PENDING_ANALYSIS',
  'ALLOWED',
  'FLAGGED_SUSPICIOUS',
  'FLAGGED_SPAM',
  'QUARANTINED',
  'RELEASED_BY_USER',
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function invalidResponse(message: string): ApiClientError {
  return new ApiClientError({
    code: 'server_error',
    message: `Invalid Real Messages response: ${message}`,
  });
}

function validateMessageItem(raw: unknown): RealMessageListItem {
  if (!isRecord(raw)) throw invalidResponse('message item must be an object.');
  if (typeof raw.message_id !== 'string' || !raw.message_id.trim()) {
    throw invalidResponse('missing message_id.');
  }
  if (typeof raw.classification !== 'string' || !VALID_CLASSIFICATIONS.has(raw.classification)) {
    throw invalidResponse('invalid classification.');
  }
  if (
    typeof raw.filtering_status !== 'string' ||
    !VALID_FILTERING_STATUSES.has(raw.filtering_status)
  ) {
    throw invalidResponse('invalid filtering_status.');
  }
  const score = Number(raw.risk_score);
  if (!Number.isFinite(score) || score < 0 || score > 100) {
    throw invalidResponse('risk_score out of 0–100 bounds.');
  }
  if (typeof raw.message_content_available !== 'boolean') {
    throw invalidResponse('missing message_content_available boolean.');
  }
  return {
    ...(raw as unknown as RealMessageListItem),
    risk_score: Math.round(score),
    message_content: raw.message_content_available && typeof raw.message_content === 'string'
      ? raw.message_content
      : null,
    detection_reasons: Array.isArray(raw.detection_reasons)
      ? raw.detection_reasons.filter((r): r is string => typeof r === 'string')
      : [],
    recommended_actions: Array.isArray(raw.recommended_actions)
      ? raw.recommended_actions.filter((a): a is string => typeof a === 'string')
      : [],
  };
}

function validateListResponse(raw: unknown): RealMessageListResponse {
  if (!isRecord(raw) || !Array.isArray(raw.items) || !isRecord(raw.category_counts)) {
    throw invalidResponse('expected items array and category_counts object.');
  }
  return {
    items: raw.items.map(validateMessageItem),
    limit: typeof raw.limit === 'number' ? raw.limit : 20,
    offset: typeof raw.offset === 'number' ? raw.offset : 0,
    has_more: Boolean(raw.has_more),
    category_counts: {
      ALL: Number(raw.category_counts.ALL ?? 0),
      SAFE: Number(raw.category_counts.SAFE ?? 0),
      SUSPICIOUS: Number(raw.category_counts.SUSPICIOUS ?? 0),
      SPAM: Number(raw.category_counts.SPAM ?? 0),
      QUARANTINED: Number(raw.category_counts.QUARANTINED ?? 0),
      BLOCKED: Number(raw.category_counts.BLOCKED ?? 0),
      PENDING_ANALYSIS: Number(raw.category_counts.PENDING_ANALYSIS ?? 0),
    },
  };
}

function validateAnalyticsResponse(raw: unknown): RealMessageAnalyticsResponse {
  if (!isRecord(raw)) throw invalidResponse('analytics payload must be an object.');
  const reqNum = (k: string): number => {
    const v = Number(raw[k]);
    if (!Number.isFinite(v) || v < 0) throw invalidResponse(`invalid ${k}.`);
    return v;
  };
  return {
    total_messages: reqNum('total_messages'),
    safe_count: reqNum('safe_count'),
    suspicious_count: reqNum('suspicious_count'),
    spam_count: reqNum('spam_count'),
    quarantined_count: reqNum('quarantined_count'),
    pending_count: reqNum('pending_count'),
    actually_blocked_count: reqNum('actually_blocked_count'),
    average_risk_score: Number.isFinite(Number(raw.average_risk_score))
      ? Number(raw.average_risk_score)
      : 0,
    connected_device_count: reqNum('connected_device_count'),
    last_synced_at: typeof raw.last_synced_at === 'string' ? raw.last_synced_at : null,
  };
}

function validateConsentResponse(raw: unknown): SeparatedConsentStatusResponse {
  if (!isRecord(raw)) throw invalidResponse('consent payload must be an object.');
  if (
    typeof raw.sms_processing_consented !== 'boolean' ||
    typeof raw.server_ai_analysis_consented !== 'boolean' ||
    typeof raw.full_sms_storage_consented !== 'boolean'
  ) {
    throw invalidResponse('consent boolean flags missing.');
  }
  return {
    device_id: typeof raw.device_id === 'string' ? raw.device_id : null,
    sms_processing_consented: raw.sms_processing_consented,
    server_ai_analysis_consented: raw.server_ai_analysis_consented,
    full_sms_storage_consented: raw.full_sms_storage_consented,
    retention_days: typeof raw.retention_days === 'number' ? raw.retention_days : 30,
    consent_version: typeof raw.consent_version === 'string' ? raw.consent_version : 'v1.0',
    purged_encrypted_count:
      typeof raw.purged_encrypted_count === 'number' ? raw.purged_encrypted_count : 0,
    updated_at: typeof raw.updated_at === 'string' ? raw.updated_at : null,
  };
}

function validateDeviceStatusList(raw: unknown): RealDeviceStatusListResponse {
  if (!isRecord(raw) || !Array.isArray(raw.devices)) {
    throw invalidResponse('device-status payload missing devices array.');
  }
  return {
    devices: raw.devices as RealDeviceSyncStatusItem[],
    total: typeof raw.total === 'number' ? raw.total : raw.devices.length,
  };
}

export async function listRealMessages(
  params: {
    category?: RealMessageCategoryFilter;
    deviceId?: string | null;
    q?: string | null;
    limit?: number;
    offset?: number;
  } = {},
  options: RealMessagesRequestOptions = {}
): Promise<RealMessageListResponse> {
  const limit = params.limit ?? 20;
  const offset = params.offset ?? 0;
  if (limit < 1 || limit > 100 || offset < 0) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Pagination limit must be 1–100 and offset must be non-negative.',
    });
  }
  const raw = await apiRequest<unknown>({
    target: 'core',
    path: '/api/v1/real-messages',
    method: 'GET',
    query: {
      category: params.category ?? 'ALL',
      device_id: params.deviceId ?? null,
      q: params.q?.trim() ? params.q.trim().slice(0, 120) : null,
      limit,
      offset,
    },
    requireAuth: true,
    ...options,
  });
  return validateListResponse(raw);
}

export async function getRealMessageDetail(
  messageId: string,
  options: RealMessagesRequestOptions = {}
): Promise<RealMessageDetailResponse> {
  const cleanId = messageId.trim();
  if (!cleanId) {
    throw new ApiClientError({ code: 'invalid_input', message: 'message_id is required.' });
  }
  const raw = await apiRequest<unknown>({
    target: 'core',
    path: `/api/v1/real-messages/${encodeURIComponent(cleanId)}`,
    method: 'GET',
    requireAuth: true,
    ...options,
  });
  const base = validateMessageItem(raw);
  const rec = raw as Record<string, unknown>;
  return {
    ...base,
    retention_expires_at:
      typeof rec.retention_expires_at === 'string' ? rec.retention_expires_at : null,
    reviewed_at: typeof rec.reviewed_at === 'string' ? rec.reviewed_at : null,
  };
}

export async function getRealMessagesAnalytics(
  options: RealMessagesRequestOptions = {}
): Promise<RealMessageAnalyticsResponse> {
  const raw = await apiRequest<unknown>({
    target: 'core',
    path: '/api/v1/real-messages/analytics',
    method: 'GET',
    requireAuth: true,
    ...options,
  });
  return validateAnalyticsResponse(raw);
}

export async function getRealMessagesConsent(
  params: { deviceId?: string | null } = {},
  options: RealMessagesRequestOptions = {}
): Promise<SeparatedConsentStatusResponse> {
  const raw = await apiRequest<unknown>({
    target: 'core',
    path: '/api/v1/real-messages/consent',
    method: 'GET',
    query: { device_id: params.deviceId ?? null },
    requireAuth: true,
    ...options,
  });
  return validateConsentResponse(raw);
}

export async function updateRealMessagesConsent(
  payload: SeparatedConsentUpdateRequest,
  options: RealMessagesRequestOptions = {}
): Promise<SeparatedConsentStatusResponse> {
  const retention = Math.round(payload.retention_days);
  if (!Number.isFinite(retention) || retention < 1 || retention > 365) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'retention_days must be between 1 and 365.',
    });
  }
  const smsProc = Boolean(payload.sms_processing_consented);
  const raw = await apiRequest<unknown>({
    target: 'core',
    path: '/api/v1/real-messages/consent',
    method: 'POST',
    body: {
      device_id: payload.device_id ?? null,
      sms_processing_consented: smsProc,
      server_ai_analysis_consented: smsProc && Boolean(payload.server_ai_analysis_consented),
      full_sms_storage_consented: smsProc && Boolean(payload.full_sms_storage_consented),
      retention_days: retention,
      consent_version: payload.consent_version?.trim() || 'v1.0',
      purge_stored_bodies_on_revoke: Boolean(payload.purge_stored_bodies_on_revoke),
    },
    requireAuth: true,
    ...options,
  });
  return validateConsentResponse(raw);
}

export async function getRealMessageDeviceStatuses(
  options: RealMessagesRequestOptions = {}
): Promise<RealDeviceStatusListResponse> {
  const raw = await apiRequest<unknown>({
    target: 'core',
    path: '/api/v1/real-messages/device-status',
    method: 'GET',
    requireAuth: true,
    ...options,
  });
  return validateDeviceStatusList(raw);
}

export async function updateRealMessageDeviceStatus(
  payload: RealDeviceSyncUpdateRequest,
  options: RealMessagesRequestOptions = {}
): Promise<RealDeviceSyncStatusItem> {
  if (!payload.device_id || !payload.device_id.trim()) {
    throw new ApiClientError({ code: 'invalid_input', message: 'device_id is required.' });
  }
  const raw = await apiRequest<unknown>({
    target: 'core',
    path: '/api/v1/real-messages/device-status',
    method: 'POST',
    body: {
      device_id: payload.device_id.trim(),
      connection_status: payload.connection_status,
      registration_status: payload.registration_status ?? 'active',
      default_sms_role_held: Boolean(payload.default_sms_role_held),
      receive_sms_permission_granted: Boolean(payload.receive_sms_permission_granted),
      filtering_capability: payload.filtering_capability ?? 'DISABLED',
      ...(payload.last_synced_at !== undefined ? { last_synced_at: payload.last_synced_at } : {}),
      ...(payload.last_heartbeat_at !== undefined
        ? { last_heartbeat_at: payload.last_heartbeat_at }
        : {}),
      ...(payload.last_sync_error !== undefined ? { last_sync_error: payload.last_sync_error } : {}),
      ...(payload.last_sync_error_code !== undefined
        ? { last_sync_error_code: payload.last_sync_error_code }
        : {}),
    },
    requireAuth: true,
    ...options,
  });
  if (!isRecord(raw) || typeof raw.device_id !== 'string') {
    throw invalidResponse('invalid device status update response.');
  }
  return raw as unknown as RealDeviceSyncStatusItem;
}

export async function releaseRealMessage(
  messageId: string,
  payload: RealMessageReleaseRequest = {},
  options: RealMessagesRequestOptions = {}
): Promise<RealMessageDetailResponse> {
  const cleanId = messageId.trim();
  if (!cleanId) {
    throw new ApiClientError({ code: 'invalid_input', message: 'message_id is required.' });
  }
  const raw = await apiRequest<unknown>({
    target: 'core',
    path: `/api/v1/real-messages/${encodeURIComponent(cleanId)}/release`,
    method: 'POST',
    body: {
      notes: payload.notes?.trim() ? payload.notes.trim().slice(0, 300) : null,
    },
    requireAuth: true,
    ...options,
  });
  const base = validateMessageItem(raw);
  const rec = raw as Record<string, unknown>;
  return {
    ...base,
    retention_expires_at:
      typeof rec.retention_expires_at === 'string' ? rec.retention_expires_at : null,
    reviewed_at: typeof rec.reviewed_at === 'string' ? rec.reviewed_at : null,
  };
}

export async function reviewRealMessage(
  messageId: string,
  payload: RealMessageReviewRequest,
  options: RealMessagesRequestOptions = {}
): Promise<RealMessageDetailResponse> {
  const cleanId = messageId.trim();
  if (!cleanId) {
    throw new ApiClientError({ code: 'invalid_input', message: 'message_id is required.' });
  }
  const raw = await apiRequest<unknown>({
    target: 'core',
    path: `/api/v1/real-messages/${encodeURIComponent(cleanId)}/review`,
    method: 'POST',
    body: {
      action: payload.action,
      notes: payload.notes?.trim() ? payload.notes.trim().slice(0, 300) : null,
    },
    requireAuth: true,
    ...options,
  });
  const base = validateMessageItem(raw);
  const rec = raw as Record<string, unknown>;
  return {
    ...base,
    retention_expires_at:
      typeof rec.retention_expires_at === 'string' ? rec.retention_expires_at : null,
    reviewed_at: typeof rec.reviewed_at === 'string' ? rec.reviewed_at : null,
  };
}

export async function deleteRealMessage(
  messageId: string,
  options: RealMessagesRequestOptions = {}
): Promise<RealMessageDeleteResponse> {
  const cleanId = messageId.trim();
  if (!cleanId) {
    throw new ApiClientError({ code: 'invalid_input', message: 'message_id is required.' });
  }
  const raw = await apiRequest<unknown>({
    target: 'core',
    path: `/api/v1/real-messages/${encodeURIComponent(cleanId)}`,
    method: 'DELETE',
    requireAuth: true,
    ...options,
  });
  if (!isRecord(raw) || typeof raw.deleted !== 'boolean' || typeof raw.message_id !== 'string') {
    throw invalidResponse('invalid delete response.');
  }
  return {
    deleted: raw.deleted,
    message_id: raw.message_id,
    encrypted_content_purged: Boolean(raw.encrypted_content_purged),
  };
}
