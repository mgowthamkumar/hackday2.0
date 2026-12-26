/**
 * LoanShield AI — Real Gmail Inbox Sync & 16-Category AI Analysis Integration Client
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
export type GmailSecurityClassification =
  | 'SAFE'
  | 'LOW_RISK'
  | 'MODERATE_RISK'
  | 'SUSPICIOUS'
  | 'HIGH_RISK'
  | 'CRITICAL_RISK'
  | 'NEEDS_REVIEW'
  | 'PENDING_ANALYSIS';
export type GmailSecurityFilter = 'ALL' | GmailSecurityClassification;
export type GmailAnalysisStatus =
  | 'complete'
  | 'partial'
  | 'analyzing'
  | 'pending'
  | 'unavailable'
  | 'failed';
export type GmailSyncScope = 'all' | 'inbox';

export interface GmailStatusResponse {
  configured: boolean;
  status: GmailConnectionStatus;
  gmail_email: string | null;
  last_synced_at: string | null;
  last_sync_error: string | null;
  has_more: boolean;
  last_discovered_count?: number;
  last_sync_mode?: string | null;
}

export interface GmailSyncResponse {
  synced_count: number;
  skipped_count: number;
  failed_count: number;
  has_more: boolean;
  last_synced_at: string | null;
  total_discovered?: number;
  fetched_count?: number;
  saved_count?: number;
  analyzed_count?: number;
  pending_count?: number;
  pages_fetched?: number;
  truncated?: boolean;
  status?: 'completed' | 'running' | 'already_running' | 'failed';
  job_id?: string | null;
}

export interface GmailSyncProgressResponse {
  job_id: string | null;
  sync_status: 'idle' | 'running' | 'completed' | 'failed';
  sync_mode: string | null;
  total_discovered: number;
  fetched: number;
  saved: number;
  skipped_duplicates: number;
  failed_fetch: number;
  analyzed: number;
  analyzing: number;
  pending: number;
  failed: number;
  needs_review: number;
  retry_scheduled: number;
  total_in_db: number;
  pages_fetched: number;
  truncated: boolean;
  started_at: string | null;
  updated_at: string | null;
  completed_at: string | null;
  last_error: string | null;
  ai_service_status: string | null;
}

export interface GmailReclassifyResponse {
  processed_count: number;
  updated_count: number;
  failed_count: number;
  pending_remaining: number;
}

export interface GmailRetryFailedResponse {
  retried_count: number;
  analyzed_count: number;
  still_pending_count: number;
  failed_count: number;
}

export interface GmailCategoryInfo {
  key: string;
  label: string;
  short_label: string;
  description: string;
  count: number;
  unread_count: number;
}

export interface GmailCategoriesResponse {
  categories: GmailCategoryInfo[];
  total_messages: number;
  total_unread: number;
  dataset_version: string;
}

export interface GmailDatasetMatchInfo {
  matched_dataset_id?: string | null;
  matched_category?: string | null;
  similarity?: number | null;
  dataset_version?: string | null;
  engine?: string | null;
  top_candidates?: Array<{
    dataset_id: string;
    primary_category: string;
    similarity: number;
  }>;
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
  primary_category?: string | null;
  subcategory?: string | null;
  security_classification?: GmailSecurityClassification | null;
  ai_confidence?: number | null;
  is_unread?: boolean;
  needs_review?: boolean;
  dataset_version?: string | null;
  analysis_attempts?: number;
  next_retry_at?: string | null;
  last_error_code?: string | null;
}

export interface GmailMessageDetailResponse extends GmailMessageListItem {
  body_text: string | null;
  detection_reasons: string[];
  suspicious_links: string[];
  explanation_summary: string | null;
  recommended_actions: string[];
  ai_failure_reason: string | null;
  dataset_match_info?: GmailDatasetMatchInfo;
  extracted_urls?: string[];
  auth_results?: Record<string, string>;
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
  primary_category_counts?: Record<string, number>;
  unread_counts?: Record<string, number>;
  security_counts?: Record<string, number>;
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
  critical_risk_count?: number;
  needs_review_count?: number;
  unread_count?: number;
  analyzed_count?: number;
  analyzing_count?: number;
  failed_count?: number;
  primary_category_counts?: Record<string, number>;
  risk_distribution?: Record<string, number>;
}

export interface GmailRequestOptions {
  authToken?: string | null;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

const GMAIL_SYNC_TIMEOUT_MS = 90000;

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

export async function getGmailCategories(
  options: GmailRequestOptions = {}
): Promise<GmailCategoriesResponse> {
  return apiRequest<GmailCategoriesResponse>({
    target: 'core',
    path: '/api/v1/gmail/categories',
    method: 'GET',
    requireAuth: true,
    timeoutMs: options.timeoutMs ?? 25000,
    ...options,
  });
}

export async function getGmailSyncProgress(
  options: GmailRequestOptions = {}
): Promise<GmailSyncProgressResponse> {
  return apiRequest<GmailSyncProgressResponse>({
    target: 'core',
    path: '/api/v1/gmail/sync/progress',
    method: 'GET',
    requireAuth: true,
    timeoutMs: options.timeoutMs ?? 20000,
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
  params: {
    maxResults?: number;
    loadMore?: boolean;
    syncAll?: boolean;
    background?: boolean;
    scope?: GmailSyncScope;
  } = {},
  options: GmailRequestOptions = {}
): Promise<GmailSyncResponse> {
  return apiRequest<GmailSyncResponse>({
    target: 'core',
    path: '/api/v1/gmail/sync',
    method: 'POST',
    body: {
      max_results: params.maxResults ?? 500,
      load_more: Boolean(params.loadMore),
      sync_all: Boolean(params.syncAll),
      background: Boolean(params.background),
      scope: params.scope ?? 'all',
    },
    requireAuth: true,
    timeoutMs: options.timeoutMs ?? GMAIL_SYNC_TIMEOUT_MS,
    ...options,
  });
}

export async function reclassifyGmailMessages(
  params: { force?: boolean; batchSize?: number } = {},
  options: GmailRequestOptions = {}
): Promise<GmailReclassifyResponse> {
  return apiRequest<GmailReclassifyResponse>({
    target: 'core',
    path: '/api/v1/gmail/reclassify',
    method: 'POST',
    body: {
      force: Boolean(params.force),
      batch_size: params.batchSize ?? 50,
    },
    requireAuth: true,
    timeoutMs: options.timeoutMs ?? GMAIL_SYNC_TIMEOUT_MS,
    ...options,
  });
}

export async function retryFailedGmailAnalysis(
  params: { batchSize?: number } = {},
  options: GmailRequestOptions = {}
): Promise<GmailRetryFailedResponse> {
  return apiRequest<GmailRetryFailedResponse>({
    target: 'core',
    path: '/api/v1/gmail/retry-failed',
    method: 'POST',
    body: {
      batch_size: params.batchSize ?? 50,
    },
    requireAuth: true,
    timeoutMs: options.timeoutMs ?? GMAIL_SYNC_TIMEOUT_MS,
    ...options,
  });
}

export async function listGmailMessages(
  params: {
    category?: GmailCategoryFilter;
    primaryCategory?: string | null;
    securityFilter?: GmailSecurityFilter | null;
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
      primary_category:
        params.primaryCategory && params.primaryCategory !== 'ALL'
          ? params.primaryCategory
          : null,
      security_filter:
        params.securityFilter && params.securityFilter !== 'ALL'
          ? params.securityFilter
          : null,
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
