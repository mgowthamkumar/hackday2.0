/**
 * LoanShield AI — SMS Analysis, Sync, History, Analytics & Reports Integration
 *
 * Connects to Core FastAPI endpoints (`backend.app.main:app`):
 *   - POST /api/v1/sms/analyze
 *   - POST /api/v1/sms/sync
 *   - GET  /api/v1/sms/history
 *   - GET  /api/v1/sms/{message_id}
 *   - GET  /api/v1/analytics/overview
 *   - GET  /api/v1/analytics/detections
 *   - GET  /api/v1/analytics/trends
 *   - POST /api/v1/reports/spam
 *   - GET  /api/v1/reports
 *
 * Privacy rules:
 *   - `store_preview` defaults to `false` (data minimization).
 *   - Never calculates replacement risk scores in the frontend.
 *   - Never bypasses backend consent or device ownership checks.
 */

import { ApiClientError, apiRequest } from './apiClient';
import type {
  AnalyticsDateFilter,
  AnalyticsOverviewResponse,
  AnalyticsTrendsResponse,
  DetectionBreakdownResponse,
  SmsAnalyzeRequest,
  SmsAnalyzeResponse,
  SmsHistoryItem,
  SmsHistoryResponse,
  SmsSyncRequest,
  SmsSyncResponse,
  SpamReportCreateRequest,
  SpamReportListResponse,
  SpamReportResponse,
} from './types';

export interface MessageRequestOptions {
  authToken?: string | null;
  baseUrlOverride?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

const MAX_SMS_LENGTH = 2000;
const MAX_SYNC_BATCH = 100;

/**
 * Submits a consented SMS message to Core FastAPI (`POST /api/v1/sms/analyze`).
 * Returns HTTP 503 (`service_unavailable`) if `AI_SERVICE_URL` is not configured
 * on the Core backend.
 */
export async function analyzeSmsCore(
  payload: SmsAnalyzeRequest,
  options: MessageRequestOptions = {}
): Promise<SmsAnalyzeResponse> {
  const message = payload.message.trim();
  const sender = payload.sender.trim();

  if (!message) {
    throw new ApiClientError({ code: 'invalid_input', message: 'SMS message cannot be blank.' });
  }
  if (message.length > MAX_SMS_LENGTH) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: `SMS message exceeds maximum length of ${MAX_SMS_LENGTH} characters.`,
    });
  }
  if (!sender) {
    throw new ApiClientError({ code: 'invalid_input', message: 'Sender is required.' });
  }
  if (!payload.device_id || !payload.device_id.trim()) {
    throw new ApiClientError({ code: 'invalid_input', message: 'device_id is required.' });
  }

  return apiRequest<SmsAnalyzeResponse>({
    target: 'core',
    path: '/api/v1/sms/analyze',
    method: 'POST',
    body: {
      message: payload.message,
      sender,
      device_id: payload.device_id.trim(),
      received_at: payload.received_at ?? null,
      store_preview: payload.store_preview ?? false,
    },
    requireAuth: true,
    ...options,
  });
}

/**
 * Idempotently syncs minimized SMS metadata from an authorized device
 * (`POST /api/v1/sms/sync`).
 */
export async function syncSmsBatch(
  payload: SmsSyncRequest,
  options: MessageRequestOptions = {}
): Promise<SmsSyncResponse> {
  if (!Array.isArray(payload.items) || payload.items.length === 0) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'At least one SMS sync item is required.',
    });
  }
  if (payload.items.length > MAX_SYNC_BATCH) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: `SMS sync batch cannot exceed ${MAX_SYNC_BATCH} items.`,
    });
  }

  return apiRequest<SmsSyncResponse>({
    target: 'core',
    path: '/api/v1/sms/sync',
    method: 'POST',
    body: {
      items: payload.items.map((item) => ({
        ...item,
        store_preview: item.store_preview ?? false,
      })),
    },
    requireAuth: true,
    ...options,
  });
}

export async function getSmsHistory(
  params: {
    limit?: number;
    offset?: number;
    startDate?: string | null;
    endDate?: string | null;
  } = {},
  options: MessageRequestOptions = {}
): Promise<SmsHistoryResponse> {
  const limit = params.limit ?? 20;
  const offset = params.offset ?? 0;
  if (limit < 1 || limit > 100) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Pagination limit must be between 1 and 100.',
    });
  }
  if (offset < 0) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Pagination offset cannot be negative.',
    });
  }

  return apiRequest<SmsHistoryResponse>({
    target: 'core',
    path: '/api/v1/sms/history',
    method: 'GET',
    query: {
      limit,
      offset,
      start_date: params.startDate ?? null,
      end_date: params.endDate ?? null,
    },
    requireAuth: true,
    ...options,
  });
}

export async function getSmsDetail(
  messageId: string,
  options: MessageRequestOptions = {}
): Promise<SmsHistoryItem> {
  if (!messageId.trim()) {
    throw new ApiClientError({ code: 'invalid_input', message: 'messageId is required.' });
  }
  return apiRequest<SmsHistoryItem>({
    target: 'core',
    path: `/api/v1/sms/${encodeURIComponent(messageId.trim())}`,
    method: 'GET',
    requireAuth: true,
    ...options,
  });
}

export async function getAnalyticsOverview(
  filter: AnalyticsDateFilter = {},
  options: MessageRequestOptions = {}
): Promise<AnalyticsOverviewResponse> {
  return apiRequest<AnalyticsOverviewResponse>({
    target: 'core',
    path: '/api/v1/analytics/overview',
    method: 'GET',
    query: {
      start_date: filter.start_date ?? null,
      end_date: filter.end_date ?? null,
    },
    requireAuth: true,
    ...options,
  });
}

export async function getAnalyticsDetections(
  filter: AnalyticsDateFilter = {},
  options: MessageRequestOptions = {}
): Promise<DetectionBreakdownResponse> {
  return apiRequest<DetectionBreakdownResponse>({
    target: 'core',
    path: '/api/v1/analytics/detections',
    method: 'GET',
    query: {
      start_date: filter.start_date ?? null,
      end_date: filter.end_date ?? null,
    },
    requireAuth: true,
    ...options,
  });
}

export async function getAnalyticsTrends(
  filter: AnalyticsDateFilter = {},
  options: MessageRequestOptions = {}
): Promise<AnalyticsTrendsResponse> {
  return apiRequest<AnalyticsTrendsResponse>({
    target: 'core',
    path: '/api/v1/analytics/trends',
    method: 'GET',
    query: {
      start_date: filter.start_date ?? null,
      end_date: filter.end_date ?? null,
    },
    requireAuth: true,
    ...options,
  });
}

export async function submitSpamReport(
  payload: SpamReportCreateRequest,
  options: MessageRequestOptions = {}
): Promise<SpamReportResponse> {
  if (!payload.message_id || !payload.message_id.trim()) {
    throw new ApiClientError({ code: 'invalid_input', message: 'message_id is required.' });
  }
  return apiRequest<SpamReportResponse>({
    target: 'core',
    path: '/api/v1/reports/spam',
    method: 'POST',
    body: {
      message_id: payload.message_id.trim(),
      report_category: payload.report_category,
      user_feedback: payload.user_feedback ?? null,
    },
    requireAuth: true,
    ...options,
  });
}

export async function listSpamReports(
  params: { limit?: number } = {},
  options: MessageRequestOptions = {}
): Promise<SpamReportListResponse> {
  const limit = params.limit ?? 50;
  if (limit < 1 || limit > 200) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Reports limit must be between 1 and 200.',
    });
  }
  return apiRequest<SpamReportListResponse>({
    target: 'core',
    path: '/api/v1/reports',
    method: 'GET',
    query: { limit },
    requireAuth: true,
    ...options,
  });
}
