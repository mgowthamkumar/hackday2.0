/**
 * LoanShield AI — Real Gmail Inbox Sync & AI Analysis Integration Client
 *
 * Calls the Core FastAPI `/api/v1/gmail/*` endpoints strictly via `apiRequest`
 * (HTTPS enforced, volatile `sessionStorage` Bearer JWT, zero Google tokens in browser).
 * Matches Pydantic schemas in `backend/app/schemas/gmail.py` verbatim.
 */

import { ApiClientError, apiRequest } from './apiClient';
import { resolveGoogleOAuthRedirectUrl } from './authIntegration';

export type GmailConnectionStatus = 'connected' | 'disconnected' | 'auth_expired' | 'error';
export type GmailClassification =
  | 'SAFE'
  | 'SUSPICIOUS'
  | 'HIGH_RISK'
  | 'SPAM'
  | 'PENDING_ANALYSIS';
export type GmailCategoryFilter = 'ALL' | GmailClassification;
export type GmailAnalysisStatus = 'complete' | 'partial' | 'pending' | 'unavailable' | 'failed';

export interface GmailStatusResponse {
  configured: boolean;
  status: GmailConnectionStatus;
  gmail_email: string | null;
  last_synced_at: string | null;
  last_sync_error: string | null;
  has_more: boolean;
}

export interface GmailSyncResponse {
  synced_count: number;
  skipped_count: number;
  failed_count: number;
  has_more: boolean;
  last_synced_at: string | null;
}

export interface GmailMessageListItem {
  id: string;
  gmail_message_id: string;
  thread_id: string | null;
  sender_name: string | null;
  sender_email: string | null;
  sender_domain: string | null;
  subject: string | null;
  snippet: string | null;
  has_attachments: boolean;
  received_at: string;
  analyzed_at: string | null;
  classification: GmailClassification;
  risk_score: number;
  analysis_status: GmailAnalysisStatus;
  suspicious_sender: boolean;
  suspicious_link_count: number;
  model_version: string;
}

export interface GmailMessageDetailResponse extends GmailMessageListItem {
  body_text: string | null;
  detection_reasons: string[];
  suspicious_links: string[];
  explanation_summary: string | null;
  recommended_actions: string[];
  ai_failure_reason: string | null;
}

export interface GmailCategoryCounts {
  ALL: number;
  SAFE: number;
  SUSPICIOUS: number;
  HIGH_RISK: number;
  SPAM: number;
  PENDING_ANALYSIS: number;
}

export interface GmailMessageListResponse {
  items: GmailMessageListItem[];
  limit: number;
  offset: number;
  has_more: boolean;
  category_counts: GmailCategoryCounts;
}

export interface GmailAnalyticsResponse {
  total_messages: number;
  safe_count: number;
  suspicious_count: number;
  high_risk_count: number;
  spam_count: number;
  pending_count: number;
  average_risk_score: number;
  last_synced_at: string | null;
  gmail_email: string | null;
}

export interface GmailRequestOptions {
  authToken?: string | null;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

const GMAIL_SYNC_TIMEOUT_MS = 60000;

export async function getGmailStatus(
  options: GmailRequestOptions = {}
): Promise<GmailStatusResponse> {
  return apiRequest<GmailStatusResponse>({
    target: 'core',
    path: '/api/v1/gmail/status',
    method: 'GET',
    requireAuth: true,
    timeoutMs: options.timeoutMs ?? 25000,
    ...options,
  });
}

export async function startGmailOAuth(
  returnTo = '/real-messages',
  options: GmailRequestOptions = {}
): Promise<string> {
  const frontendUrl = resolveGoogleOAuthRedirectUrl();
  const res = await apiRequest<{ authorization_url: string }>({
    target: 'core',
    path: '/api/v1/gmail/oauth/start',
    method: 'POST',
    body: {
      frontend_url: frontendUrl,
      return_to: returnTo,
    },
    requireAuth: true,
    timeoutMs: options.timeoutMs ?? 25000,
    ...options,
  });
  if (!res?.authorization_url) {
    throw new ApiClientError({
      code: 'server_error',
      message: 'Backend did not return a Google authorization URL.',
    });
  }
  return res.authorization_url;
}

export async function disconnectGmail(
  options: GmailRequestOptions = {}
): Promise<{ disconnected: boolean; status: GmailConnectionStatus }> {
  return apiRequest<{ disconnected: boolean; status: GmailConnectionStatus }>({
    target: 'core',
    path: '/api/v1/gmail/disconnect',
    method: 'POST',
    requireAuth: true,
    timeoutMs: options.timeoutMs ?? 25000,
    ...options,
  });
}

export async function syncGmailInbox(
  params: { maxResults?: number; loadMore?: boolean } = {},
  options: GmailRequestOptions = {}
): Promise<GmailSyncResponse> {
  return apiRequest<GmailSyncResponse>({
    target: 'core',
    path: '/api/v1/gmail/sync',
    method: 'POST',
    body: {
      max_results: params.maxResults ?? 15,
      load_more: Boolean(params.loadMore),
    },
    requireAuth: true,
    timeoutMs: options.timeoutMs ?? GMAIL_SYNC_TIMEOUT_MS,
    ...options,
  });
}

export async function listGmailMessages(
  params: {
    category?: GmailCategoryFilter;
    q?: string | null;
    limit?: number;
    offset?: number;
  } = {},
  options: GmailRequestOptions = {}
): Promise<GmailMessageListResponse> {
  return apiRequest<GmailMessageListResponse>({
    target: 'core',
    path: '/api/v1/gmail/messages',
    method: 'GET',
    query: {
      category: params.category ?? 'ALL',
      q: params.q?.trim() ? params.q.trim().slice(0, 120) : null,
      limit: params.limit ?? 20,
      offset: params.offset ?? 0,
    },
    requireAuth: true,
    timeoutMs: options.timeoutMs ?? 25000,
    ...options,
  });
}

export async function getGmailMessageDetail(
  id: string,
  options: GmailRequestOptions = {}
): Promise<GmailMessageDetailResponse> {
  return apiRequest<GmailMessageDetailResponse>({
    target: 'core',
    path: `/api/v1/gmail/messages/${encodeURIComponent(id.trim())}`,
    method: 'GET',
    requireAuth: true,
    timeoutMs: options.timeoutMs ?? 25000,
    ...options,
  });
}

export async function reanalyzeGmailMessage(
  id: string,
  options: GmailRequestOptions = {}
): Promise<GmailMessageDetailResponse> {
  return apiRequest<GmailMessageDetailResponse>({
    target: 'core',
    path: `/api/v1/gmail/messages/${encodeURIComponent(id.trim())}/reanalyze`,
    method: 'POST',
    requireAuth: true,
    timeoutMs: options.timeoutMs ?? GMAIL_SYNC_TIMEOUT_MS,
    ...options,
  });
}

export async function getGmailAnalytics(
  options: GmailRequestOptions = {}
): Promise<GmailAnalyticsResponse> {
  return apiRequest<GmailAnalyticsResponse>({
    target: 'core',
    path: '/api/v1/gmail/analytics',
    method: 'GET',
    requireAuth: true,
    timeoutMs: options.timeoutMs ?? 25000,
    ...options,
  });
}

export async function deleteGmailMessage(
  id: string,
  options: GmailRequestOptions = {}
): Promise<{ deleted: boolean; id: string }> {
  return apiRequest<{ deleted: boolean; id: string }>({
    target: 'core',
    path: `/api/v1/gmail/messages/${encodeURIComponent(id.trim())}`,
    method: 'DELETE',
    requireAuth: true,
    timeoutMs: options.timeoutMs ?? 25000,
    ...options,
  });
}
