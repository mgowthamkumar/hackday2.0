/**
 * LoanShield AI — Shared Frontend Integration Contracts
 *
 * Mirrors the exact Pydantic request/response schemas exposed by the two existing
 * FastAPI applications WITHOUT modifying any backend or existing frontend file:
 *   1. Core API (`backend.app.main:app`) — Supabase Auth JWT (JWKS), Redis, PostgreSQL RLS
 *   2. Supporting / AI API (`backend.main:app`) — BGE, Sklearn, pgvector, URL, Risk, Explainability
 */

import type { AnalysisResult, UILanguage } from '../types/analysis';
import type {
  ApiExplainResponsePayload,
  ApiRiskAssessmentPayload,
} from '../services/backendRiskClient';

export type { ApiExplainResponsePayload, ApiRiskAssessmentPayload, AnalysisResult, UILanguage };

// ---------------------------------------------------------------------------
// Configuration & Client Types
// ---------------------------------------------------------------------------

export type BackendTarget = 'core' | 'ai';

export interface IntegrationConfig {
  /** Base URL for the Core FastAPI backend (`backend.app.main:app`). */
  coreApiUrl: string;
  /** Base URL for the Supporting / AI FastAPI backend (`backend.main:app`). */
  aiApiUrl: string;
  /** Public Supabase project URL (e.g. https://<ref>.supabase.co). */
  supabaseUrl: string;
  /** Public Supabase anon / publishable key ONLY. Never pass a service-role or secret key. */
  supabaseAnonKey: string;
  /** Request timeout in milliseconds. */
  timeoutMs: number;
}

export type IntegrationErrorCode =
  | 'offline'
  | 'invalid_url'
  | 'insecure_protocol'
  | 'not_configured'
  | 'invalid_input'
  | 'auth_required'
  | 'auth_expired'
  | 'forbidden_or_consent_required'
  | 'not_found'
  | 'conflict'
  | 'rate_limited'
  | 'service_unavailable'
  | 'endpoint_unavailable'
  | 'network_error'
  | 'timeout'
  | 'server_error';

export interface ApiErrorEnvelope {
  error_code?: string;
  message?: string;
  detail?: unknown;
  request_id?: string | null;
  details?: Record<string, unknown> | null;
}

export interface RequestOptions {
  target: BackendTarget;
  path: string;
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  query?: Record<string, string | number | boolean | null | undefined>;
  authToken?: string | null;
  requireAuth?: boolean;
  headers?: Record<string, string>;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
  /** Optional explicit override base URL for tests or environment injection. */
  baseUrlOverride?: string;
}

// ---------------------------------------------------------------------------
// System / Health (`backend.app.main:app` & `backend.main:app`)
// ---------------------------------------------------------------------------

export interface CoreRootResponse {
  status: 'success';
  message: string;
  version: string;
}

export interface CoreHealthResponse {
  status: 'healthy';
  service: string;
  version: string;
}

export interface CoreReadinessResponse {
  status: 'healthy' | 'degraded';
  service: string;
  version: string;
  dependencies: Record<string, { status: string }>;
}

export interface SupportingHealthResponse {
  status: 'ok' | 'degraded';
  service: string;
  model_version: string;
  onnx_artifact_present: boolean;
  tokenizer_present: boolean;
  accepts_user_messages: boolean;
  timestamp: string;
}

// ---------------------------------------------------------------------------
// Authentication (Supabase Auth REST + Core `/api/v1/auth/*`)
// ---------------------------------------------------------------------------

export interface SupabaseAuthUser {
  id: string;
  aud?: string;
  role?: string;
  email?: string | null;
  phone?: string | null;
  user_metadata?: Record<string, unknown>;
  app_metadata?: Record<string, unknown>;
  created_at?: string;
}

export interface SupabaseAuthSession {
  access_token: string;
  refresh_token?: string;
  token_type: string;
  expires_in?: number;
  expires_at?: number;
  user: SupabaseAuthUser;
}

export interface AuthVerifyResponse {
  authenticated: boolean;
  user_id: string;
  phone_number: string | null;
  display_name: string | null;
  account_status: string;
  role: string;
  session_id: string | null;
  profile_found: boolean;
}

export type LogoutScope = 'global' | 'local' | 'others';

export interface AuthLogoutResponse {
  logged_out: boolean;
  session_revoked: boolean;
  scope: string;
  access_token_note: string;
}

// ---------------------------------------------------------------------------
// Devices (Core `/api/v1/devices/*`)
// ---------------------------------------------------------------------------

export type DevicePlatform = 'android' | 'web' | 'ios' | 'other';

export interface DeviceRegisterRequest {
  device_name: string;
  platform: DevicePlatform;
  device_identifier?: string;
  device_identifier_hash?: string;
  app_version?: string;
}

export interface DeviceResponse {
  id: string;
  device_name: string;
  platform: DevicePlatform;
  app_version: string | null;
  is_active: boolean;
  last_seen_at: string | null;
  created_at: string | null;
  updated_at: string | null;
}

export interface DeviceListResponse {
  devices: DeviceResponse[];
  total: number;
}

export interface DeviceDeleteResponse {
  deleted: boolean;
  device_id: string;
}

// ---------------------------------------------------------------------------
// Consent & Privacy (Core `/api/v1/consent/*`)
// ---------------------------------------------------------------------------

export type ConsentType =
  | 'sms_processing'
  | 'scam_reporting'
  | 'telemetry'
  | 'privacy_policy'
  | 'terms_of_service';

export interface ConsentActionRequest {
  consent_type?: ConsentType;
  consent_version: string;
  device_id?: string | null;
  metadata?: Record<string, unknown>;
}

export interface ConsentRecordResponse {
  id: string;
  device_id: string | null;
  consent_type: ConsentType;
  consent_version: string;
  granted: boolean;
  granted_at: string | null;
  revoked_at: string | null;
  created_at: string | null;
}

export interface ConsentStatusResponse {
  consent_type: ConsentType;
  device_id: string | null;
  granted: boolean;
  consent_version: string | null;
  granted_at: string | null;
  revoked_at: string | null;
  latest_record_id: string | null;
}

// ---------------------------------------------------------------------------
// SMS, History, Analytics & Reports (Core `/api/v1/sms/*`, `/analytics/*`, `/reports/*`)
// ---------------------------------------------------------------------------

export type CoreClassification = 'spam' | 'legitimate' | 'suspicious' | 'scam';
export type CoreDecision = 'allow' | 'review' | 'quarantine';
export type ReportCategory =
  | 'advance_fee'
  | 'fake_approval'
  | 'otp_harvesting'
  | 'identity_theft'
  | 'phishing_link'
  | 'impersonation'
  | 'suspicious_ad'
  | 'other_scam'
  | 'false_positive';

export interface SmsAnalyzeRequest {
  message: string;
  sender: string;
  device_id: string;
  received_at?: string | null;
  /** Defaults to false on backend for data minimization. */
  store_preview?: boolean;
}

export interface SmsAnalyzeResponse {
  message_id: string;
  scan_result_id: string;
  classification: CoreClassification;
  confidence: number;
  risk_score: number;
  decision: CoreDecision;
  reasons: string[];
  model_version: string;
  preview_stored: boolean;
  analyzed_at: string;
}

export interface SmsSyncItem {
  client_message_id?: string | null;
  sender: string;
  message_preview?: string | null;
  device_id: string;
  received_at: string;
  store_preview?: boolean;
}

export interface SmsSyncRequest {
  items: SmsSyncItem[];
}

export interface SmsSyncResultItem {
  client_message_id: string | null;
  message_id: string;
  status: 'synced' | 'duplicate_skipped';
}

export interface SmsSyncResponse {
  synced_count: number;
  duplicate_count: number;
  results: SmsSyncResultItem[];
}

export interface ScanResultSummary {
  id: string;
  classification: CoreClassification;
  confidence: number;
  risk_score: number;
  decision: CoreDecision;
  reasons: unknown[];
  model_version: string;
  created_at: string | null;
}

export interface SmsHistoryItem {
  id: string;
  device_id: string | null;
  sender_hash: string;
  message_preview: string | null;
  received_at: string | null;
  created_at: string | null;
  latest_scan: ScanResultSummary | null;
}

export interface SmsHistoryResponse {
  items: SmsHistoryItem[];
  limit: number;
  offset: number;
  has_more: boolean;
}

export interface AnalyticsDateFilter {
  start_date?: string | null;
  end_date?: string | null;
}

export interface AnalyticsOverviewResponse {
  total_messages: number;
  total_scans: number;
  quarantined_count: number;
  review_count: number;
  allowed_count: number;
  spam_or_scam_count: number;
  spam_reports_count: number;
  active_blocked_senders_count: number;
  start_date: string | null;
  end_date: string | null;
}

export interface DetectionBreakdownResponse {
  total_scans: number;
  by_classification: Record<string, number>;
  by_decision: Record<string, number>;
  average_risk_score: number | null;
  average_confidence: number | null;
  start_date: string | null;
  end_date: string | null;
}

export interface TrendBucket {
  date: string;
  total_scans: number;
  quarantined_count: number;
  scam_count: number;
  spam_count: number;
  suspicious_count: number;
  legitimate_count: number;
}

export interface AnalyticsTrendsResponse {
  buckets: TrendBucket[];
  start_date: string | null;
  end_date: string | null;
}

export interface SpamReportCreateRequest {
  message_id: string;
  report_category: ReportCategory;
  user_feedback?: string | null;
}

export interface SpamReportResponse {
  id: string;
  message_id: string;
  report_category: ReportCategory;
  user_feedback: string | null;
  created_at: string | null;
}

export interface SpamReportListResponse {
  reports: SpamReportResponse[];
  total: number;
}

// ---------------------------------------------------------------------------
// Member 2 AI Endpoints (`backend.main:app`)
// ---------------------------------------------------------------------------

// BGE Embeddings (BAAI/bge-small-en-v1.5, 384-dim)
export interface EmbeddingHealthResponse {
  status: 'ready' | 'unloaded' | 'unavailable';
  model_id: string;
  embedding_dimension: number;
  normalized: boolean;
  device: string;
  offline_mode: boolean;
  loaded: boolean;
  dependency_installed: boolean;
  timestamp: string;
}

export interface EmbeddingResponse {
  embedding: number[];
  dimension: number;
  model_id: string;
  normalized: boolean;
  is_query: boolean;
  inference_ms: number;
}

export interface BatchEmbeddingResponse {
  embeddings: number[][];
  count: number;
  dimension: number;
  model_id: string;
  normalized: boolean;
  is_query: boolean;
  inference_ms: number;
}

// Scikit-learn Spam Classifier
export interface ClassifierHealthResponse {
  status: 'ready' | 'unloaded' | 'unavailable';
  loaded: boolean;
  artifact_present: boolean;
  integrity_verified: boolean;
  model_version: string;
  algorithm: string;
  classes: string[];
  device: string;
  timestamp: string;
}

export interface ClassifierIndicatorsSummary {
  has_url: boolean;
  has_shortener: boolean;
  financial_signals: number;
  credential_signals: number;
  sender_header_present: boolean;
}

export interface ClassifierPredictResponse {
  predicted_category: 'Legitimate' | 'Spam' | 'Scam' | 'Phishing';
  confidence: number;
  probabilities: Record<string, number>;
  compatible_project_categories: string[];
  indicators: ClassifierIndicatorsSummary;
  model_version: string;
  status: 'ok';
  inference_ms: number;
}

export interface ClassifierBatchResponse {
  predictions: ClassifierPredictResponse[];
  count: number;
  model_version: string;
  status: 'ok';
  inference_ms: number;
}

// PostgreSQL pgvector Semantic Search (via FastAPI only)
export interface SemanticSearchHealthResponse {
  status: 'ready' | 'degraded' | 'unavailable';
  database_configured: boolean;
  database_connected: boolean;
  pgvector_enabled: boolean;
  pgvector_version: string | null;
  table_exists: boolean;
  vector_dimension: number;
  index_type: string;
  bge_model_id: string;
  timestamp: string;
}

export interface SemanticIndexRequest {
  message_id: string;
  text?: string;
  embedding?: number[];
  message_category?: string;
  source_type?: string;
  force_regenerate?: boolean;
}

export interface SemanticIndexResponse {
  message_id: string;
  message_category: string | null;
  source_type: string;
  model_name: string;
  model_version: string;
  created_at: string;
  updated_at: string;
  status: 'indexed' | 'existing';
}

export interface SemanticBatchIndexResponse {
  items: SemanticIndexResponse[];
  count: number;
  query_ms: number;
}

export interface SemanticSearchRequest {
  query_text?: string;
  query_embedding?: number[];
  source_message_id?: string;
  limit?: number;
  min_similarity?: number;
  category_filter?: string;
  exclude_message_id?: string;
  exclude_source_message?: boolean;
}

export interface SemanticSearchMatch {
  message_id: string;
  similarity_score: number;
  distance: number;
  message_category: string | null;
  source_type: string;
  model_version: string;
  created_at: string;
}

export interface SemanticSearchResponse {
  matches: SemanticSearchMatch[];
  count: number;
  limit: number;
  min_similarity: number;
  metric: 'cosine_similarity';
  query_ms: number;
}

export interface SemanticDeleteResponse {
  message_id: string;
  deleted: boolean;
}

// URL & Phishing Detection
export interface UrlSecurityHealthResponse {
  status: 'ready' | 'degraded';
  engine: string;
  version: string;
  external_network_required: boolean;
  protected_brand_count: number;
  shortener_count: number;
  timestamp: string;
}

export interface UrlIndicatorReason {
  code: string;
  message: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  category: string;
}

export interface UrlSingleResult {
  raw_url: string;
  normalized_url: string;
  status: 'ok' | 'invalid_url' | 'unsafe_scheme';
  risk_score: number;
  risk_level: 'Low' | 'Medium' | 'High' | 'Critical';
  score_type: string;
  domain_info: Record<string, unknown> | null;
  indicators: UrlIndicatorReason[];
  reputation: Record<string, unknown>;
  recommendations: string[];
}

export interface UrlSecurityAnalyzeRequest {
  url?: string;
  message?: string;
}

export interface UrlSecurityAnalyzeResponse {
  urls_found: number;
  url_results: UrlSingleResult[];
  message_phishing_signals: {
    matched_groups: string[];
    indicators: UrlIndicatorReason[];
  };
  overall_risk_score: number;
  overall_risk_level: 'Low' | 'Medium' | 'High' | 'Critical';
  score_type: string;
  recommendations: string[];
}

export interface UrlBatchAnalyzeResponse {
  results: UrlSingleResult[];
  count: number;
}

// Unified AI Risk Engine & Explainability
export interface AiRiskHealthResponse {
  status: 'ready' | 'degraded';
  bge_loaded: boolean;
  classifier_status: string;
  pgvector_configured: boolean;
  available_components: string[];
  unavailable_components: string[];
  timestamp: string;
}

export interface AiRiskBatchResponse {
  results: ApiRiskAssessmentPayload[];
  count: number;
  inference_ms: number;
}

export interface AiExplainabilityHealthResponse {
  status: 'ready' | 'degraded';
  supported_languages: string[];
  risk_engine_status: string;
  trusted_cache_active: boolean;
  timestamp: string;
}

export interface AiExplainRequest {
  analysis_id?: string;
  message?: string;
  language?: 'en' | 'ta';
  include_semantic_search?: boolean;
}

// Evaluation & Model Manifest
export interface AiEvaluationHealthResponse {
  status: 'ready' | 'degraded';
  offline_evaluation_default: boolean;
  ml_test_dataset_present: boolean;
  holdout_dataset_present: boolean;
  classifier_artifact_present: boolean;
  latest_report_present: boolean;
  latest_report_timestamp: string | null;
  timestamp: string;
}

export interface EvaluationDatasetInfo {
  dataset_id: string;
  filename: string;
  split: string;
  row_count: number;
  languages: string[];
  categories: string[];
  synthetic_only: boolean;
}

export interface EvaluationRunRecord {
  run_id: string;
  dataset_id: string;
  model_version: string;
  num_samples: number;
  accuracy: number;
  macro_f1: number;
  avg_onnx_inference_ms: number | null;
  per_language: Record<string, unknown>;
  notes: string | null;
  created_at: string;
}
