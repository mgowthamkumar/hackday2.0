import {
  AnalysisResult,
  FraudCategory,
  FraudCategoryKey,
  RiskLevel,
  UILanguage,
} from '../types/analysis';
import { detectLanguage } from './analysisService';
import { SmsImportSource } from './smsImportService';

export const BACKEND_STORAGE_KEYS = {
  API_BASE_URL: 'loanshield_backend_api_url',
  AUTH_TOKEN: 'loanshield_session_bearer_token',
} as const;

const LOCAL_DEV_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '10.0.2.2']);
const DEFAULT_TIMEOUT_MS = 10000;

export type BackendRiskErrorCode =
  | 'offline'
  | 'invalid_url'
  | 'insecure_protocol'
  | 'invalid_input'
  | 'auth_expired'
  | 'network_error'
  | 'server_unavailable';

export class BackendRiskError extends Error {
  readonly code: BackendRiskErrorCode;
  readonly status?: number;

  constructor(code: BackendRiskErrorCode, message: string, status?: number) {
    super(message);
    this.name = 'BackendRiskError';
    this.code = code;
    this.status = status;
  }
}

export interface ApiRiskAssessmentPayload {
  analysis_id: string;
  risk_score: number;
  risk_category: 'Safe' | 'Low Risk' | 'Medium Risk' | 'High Risk' | 'Critical Risk';
  predicted_category: string | null;
  classifier_confidence: number | null;
  classifier_probabilities: Record<string, number> | null;
  semantic_similarity: number | null;
  similar_message_count: number;
  url_risk_score: number | null;
  rule_based_indicators: string[];
  detected_urls: Array<{
    raw_url?: string | null;
    normalized_url?: string | null;
    status?: string | null;
    risk_score?: number | null;
    risk_level?: string | null;
    indicator_codes?: string[];
  }>;
  detection_reasons: Array<{
    indicator_code: string;
    category: string;
    severity: string;
    explanation: string;
    source_component: string;
    evidence_reference?: string | null;
  }>;
  analysis_status: 'complete' | 'partial' | 'unavailable' | 'failed';
  available_components: string[];
  unavailable_components: string[];
  model_versions: Record<string, string>;
  analysis_timestamp: string;
}

export interface ApiExplainResponsePayload {
  analysis_id: string;
  language: 'en' | 'ta';
  risk_category: 'Safe' | 'Low Risk' | 'Medium Risk' | 'High Risk' | 'Critical Risk';
  risk_score: number;
  predicted_category: string | null;
  analysis_status: 'complete' | 'partial' | 'unavailable' | 'failed';
  summary: string;
  main_reasons: Array<{
    indicator_code: string;
    category: string;
    severity: string;
    title: string;
    explanation: string;
    source: string;
    evidence_reference?: string | null;
    confidence_label?: string | null;
    recommended_action: string;
  }>;
  detected_indicators: ApiExplainResponsePayload['main_reasons'];
  recommended_actions: string[];
  available_components: string[];
  unavailable_components: string[];
  limitation_statement: string | null;
  generated_at: string;
}

export function getConfiguredBackendUrl(): string {
  try {
    const saved =
      typeof localStorage !== 'undefined'
        ? localStorage.getItem(BACKEND_STORAGE_KEYS.API_BASE_URL)
        : null;
    if (saved && saved.trim()) return saved.trim();
  } catch {
    // ignore storage errors
  }
  const envUrl =
    typeof import.meta !== 'undefined' && import.meta.env
      ? ((import.meta.env.VITE_SUPPORTING_API_URL as string | undefined) ||
          (import.meta.env.VITE_API_BASE_URL as string | undefined))
      : undefined;
  return (envUrl || '').trim();
}

export function setConfiguredBackendUrl(url: string): string {
  const cleaned = url.trim().replace(/\/+$/, '');
  if (!cleaned) {
    try {
      localStorage?.removeItem(BACKEND_STORAGE_KEYS.API_BASE_URL);
    } catch {
      // ignore
    }
    return '';
  }
  const validated = validateBackendApiUrl(cleaned);
  try {
    localStorage?.setItem(BACKEND_STORAGE_KEYS.API_BASE_URL, validated);
  } catch {
    // ignore
  }
  return validated;
}

/**
 * Enforces HTTPS for all non-local backend servers so Android & web clients never leak
 * bearer tokens or reviewed SMS content over plaintext remote HTTP.
 */
export function validateBackendApiUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  if (!trimmed) {
    throw new BackendRiskError('invalid_url', 'Backend API URL is not configured.');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new BackendRiskError('invalid_url', 'Backend API URL is not a valid URL.');
  }
  if (parsed.protocol === 'https:') {
    return parsed.origin + parsed.pathname.replace(/\/+$/, '');
  }
  if (parsed.protocol === 'http:' && LOCAL_DEV_HOSTS.has(parsed.hostname.toLowerCase())) {
    return parsed.origin + parsed.pathname.replace(/\/+$/, '');
  }
  throw new BackendRiskError(
    'insecure_protocol',
    'Production backend URLs must use HTTPS. Plain HTTP is allowed only for localhost / 10.0.2.2 development.'
  );
}

/**
 * Stores Bearer JWT strictly in volatile sessionStorage (never persisted in plaintext localStorage).
 */
export function getSessionAuthToken(): string | null {
  try {
    if (typeof sessionStorage === 'undefined') return null;
    const tok = sessionStorage.getItem(BACKEND_STORAGE_KEYS.AUTH_TOKEN);
    return tok && tok.trim() ? tok.trim() : null;
  } catch {
    return null;
  }
}

export function setSessionAuthToken(token: string): void {
  try {
    if (typeof sessionStorage === 'undefined') return;
    const trimmed = token.trim();
    if (!trimmed) {
      sessionStorage.removeItem(BACKEND_STORAGE_KEYS.AUTH_TOKEN);
    } else {
      sessionStorage.setItem(BACKEND_STORAGE_KEYS.AUTH_TOKEN, trimmed);
    }
  } catch {
    // ignore
  }
}

export function clearSessionAuthToken(): void {
  try {
    if (typeof sessionStorage !== 'undefined') {
      sessionStorage.removeItem(BACKEND_STORAGE_KEYS.AUTH_TOKEN);
    }
  } catch {
    // ignore
  }
}

function mapRiskCategoryToLevel(
  backendRisk: ApiRiskAssessmentPayload['risk_category']
): RiskLevel {
  if (backendRisk === 'Critical Risk' || backendRisk === 'High Risk') return 'high';
  if (backendRisk === 'Medium Risk') return 'medium';
  return 'low';
}

function mapIndicatorSeverity(sev: string): RiskLevel {
  const s = sev.toLowerCase();
  if (s === 'critical' || s === 'high') return 'high';
  if (s === 'medium') return 'medium';
  return 'low';
}

function inferCategoryMapping(
  assessment: ApiRiskAssessmentPayload
): { key: FraudCategoryKey; label: FraudCategory } {
  const codes = new Set(assessment.rule_based_indicators || []);
  const urlCodes = new Set(
    (assessment.detected_urls || []).flatMap((u) => u.indicator_codes || [])
  );
  if (codes.has('OTP_HARVESTING_REQUEST')) {
    return { key: 'otp_harvesting', label: 'OTP Harvesting' };
  }
  if (codes.has('ADVANCE_PAYMENT_REQUEST')) {
    return { key: 'advance_fee', label: 'Advance Fee Loan Scam' };
  }
  if (codes.has('CREDENTIAL_HARVESTING_REQUEST') || codes.has('KYC_UPDATE_REQUEST')) {
    return { key: 'identity_theft', label: 'Identity Theft Attempt' };
  }
  if (codes.has('BANKING_IMPERSONATION') || urlCodes.has('BRAND_IMPERSONATION')) {
    return { key: 'impersonation', label: 'Impersonation' };
  }
  if (
    assessment.predicted_category === 'Phishing' ||
    (assessment.url_risk_score ?? 0) >= 50
  ) {
    return { key: 'phishing_link', label: 'Phishing Link' };
  }
  if (codes.has('FAKE_LOAN_APPROVAL_FEE')) {
    return { key: 'fake_approval', label: 'Fake Loan Approval' };
  }
  if (assessment.predicted_category === 'Spam') {
    return { key: 'suspicious_ad', label: 'Suspicious Loan Advertisement' };
  }
  if (
    assessment.predicted_category === 'Legitimate' &&
    assessment.risk_category === 'Safe'
  ) {
    return { key: 'no_clear_indicators', label: 'No Clear Fraud Indicators' };
  }
  if (assessment.predicted_category === 'Scam') {
    return { key: 'advance_fee', label: 'Advance Fee Loan Scam' };
  }
  return {
    key: 'unclassified',
    label: 'Unclassified — Further Verification Recommended',
  };
}

export function mapBackendAssessmentToAnalysisResult(params: {
  message: string;
  assessment: ApiRiskAssessmentPayload;
  explanation?: ApiExplainResponsePayload | null;
  importSource?: SmsImportSource | 'manual';
  sender?: string | null;
  inferenceMs?: number;
}): AnalysisResult {
  const { message, assessment, explanation, importSource, sender, inferenceMs } = params;
  const detectedLang = detectLanguage(message);
  const category = inferCategoryMapping(assessment);
  const explainItems = explanation?.main_reasons ?? [];
  const highlights = Array.from(
    new Set(
      [
        ...explainItems
          .map((item) => item.evidence_reference || '')
          .filter((val) => val && message.toLowerCase().includes(val.toLowerCase())),
        ...(assessment.detected_urls || [])
          .map((u) => u.raw_url || '')
          .filter((val) => Boolean(val)),
      ]
    )
  );

  const summaryText =
    explanation?.summary ||
    `Unified Risk Engine (${assessment.risk_category}, heuristic score ${Math.round(assessment.risk_score)}/100).`;
  const actions = explanation?.recommended_actions?.length
    ? explanation.recommended_actions
    : ['Verify directly via your bank’s official app or branch before acting.'];

  return {
    analysis_id: assessment.analysis_id,
    detected_language: detectedLang,
    fraud_category_key: category.key,
    fraud_category: category.label,
    risk_level: mapRiskCategoryToLevel(assessment.risk_category),
    risk_score: Math.round(assessment.risk_score),
    confidence:
      typeof assessment.classifier_confidence === 'number'
        ? assessment.classifier_confidence
        : undefined,
    detected_indicators: explainItems.map((item) => ({
      key: item.indicator_code,
      label: item.title,
      label_ta: item.title,
      label_hi: item.title,
      severity: mapIndicatorSeverity(item.severity),
      matched_phrases: item.evidence_reference ? [item.evidence_reference] : [],
      what_en: item.explanation,
      why_en: `${item.source}${item.confidence_label ? ` · ${item.confidence_label}` : ''}`,
      what_ta: item.explanation,
      why_ta: `${item.source}${item.confidence_label ? ` · ${item.confidence_label}` : ''}`,
      what_hi: item.explanation,
      why_hi: `${item.source}${item.confidence_label ? ` · ${item.confidence_label}` : ''}`,
    })),
    highlighted_phrases: highlights,
    explanation_en: summaryText,
    explanation_ta: summaryText,
    explanation_hi: summaryText,
    recommended_actions: actions,
    recommended_actions_ta: actions,
    recommended_actions_hi: actions,
    model_version: assessment.model_versions?.sklearn_classifier || 'ai-risk-engine-v1',
    analyzed_at: assessment.analysis_timestamp || new Date().toISOString(),
    processing_mode: 'backend-api',
    inference_ms: inferenceMs,
    message,
    import_source: importSource,
    sms_sender: sender || null,
    transparency_note:
      explanation?.limitation_statement ||
      'Risk score (0–100) is a deterministic heuristic composite across AI signals, not a calibrated statistical probability.',
    backend_risk_category: assessment.risk_category,
    backend_analysis_status: assessment.analysis_status,
    backend_available_components: assessment.available_components,
    backend_unavailable_components: assessment.unavailable_components,
    backend_limitation_statement: explanation?.limitation_statement ?? null,
    backend_summary: summaryText,
    backend_explain_items: explainItems,
  };
}

export interface BackendAnalyzeOptions {
  message: string;
  uiLang: UILanguage;
  importSource?: SmsImportSource | 'manual';
  sender?: string | null;
  apiBaseUrl?: string;
  authToken?: string | null;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

/**
 * Executes explicitly consented SMS analysis against the FastAPI Unified AI Risk Engine
 * and Explainability endpoints. Never runs automatically without user action.
 */
export async function analyzeWithBackendRiskEngine(
  options: BackendAnalyzeOptions
): Promise<AnalysisResult> {
  const trimmed = options.message.trim();
  if (!trimmed || trimmed.length < 10) {
    throw new BackendRiskError('invalid_input', 'Message must contain at least 10 characters.');
  }

  if (typeof navigator !== 'undefined' && navigator.onLine === false) {
    throw new BackendRiskError('offline', 'Device is currently offline.');
  }

  const baseUrl = validateBackendApiUrl(options.apiBaseUrl ?? getConfiguredBackendUrl());
  const token = options.authToken !== undefined ? options.authToken : getSessionAuthToken();
  const parsedUrl = new URL(baseUrl);
  const isLocalDev = LOCAL_DEV_HOSTS.has(parsedUrl.hostname.toLowerCase());

  if (!isLocalDev && !token) {
    throw new BackendRiskError(
      'auth_expired',
      'Authentication token is required for remote HTTPS risk analysis.',
      401
    );
  }

  const fetcher = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const onExternalAbort = () => controller.abort();
  options.signal?.addEventListener('abort', onExternalAbort, { once: true });

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const startedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  try {
    const riskRes = await fetcher(`${baseUrl}/api/v1/ai-risk/analyze`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        message: options.message,
        include_semantic_search: Boolean(token),
      }),
      signal: controller.signal,
    });

    if (riskRes.status === 401 || riskRes.status === 403) {
      clearSessionAuthToken();
      throw new BackendRiskError(
        'auth_expired',
        'Authentication session expired or unauthorized. Please sign in again.',
        riskRes.status
      );
    }
    if (riskRes.status === 422) {
      throw new BackendRiskError('invalid_input', 'Message rejected by input validation.', 422);
    }
    if (!riskRes.ok) {
      throw new BackendRiskError(
        'server_unavailable',
        `Risk Engine backend returned HTTP ${riskRes.status}.`,
        riskRes.status
      );
    }

    const assessment = (await riskRes.json()) as ApiRiskAssessmentPayload;
    if (assessment.analysis_status === 'unavailable' || assessment.analysis_status === 'failed') {
      throw new BackendRiskError(
        'server_unavailable',
        'Core AI Risk Engine analysis components are currently unavailable.'
      );
    }

    let explanation: ApiExplainResponsePayload | null = null;
    try {
      const explainRes = await fetcher(`${baseUrl}/api/v1/ai-explainability/explain`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          analysis_id: assessment.analysis_id,
          language: options.uiLang === 'ta' ? 'ta' : 'en',
        }),
        signal: controller.signal,
      });
      if (explainRes.ok) {
        explanation = (await explainRes.json()) as ApiExplainResponsePayload;
      }
    } catch {
      // Explainability enrichment is non-fatal when Risk assessment succeeded
      explanation = null;
    }

    const endedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
    return mapBackendAssessmentToAnalysisResult({
      message: options.message,
      assessment,
      explanation,
      importSource: options.importSource,
      sender: options.sender,
      inferenceMs: Math.round(Math.max(1, endedAt - startedAt)),
    });
  } catch (err) {
    if (err instanceof BackendRiskError) throw err;
    throw new BackendRiskError(
      'network_error',
      'Unable to reach the LoanShield AI Risk Engine backend.'
    );
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener('abort', onExternalAbort);
  }
}
