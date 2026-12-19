/**
 * LoanShield AI — Spam Classifier, URL Security, AI Risk Engine & Explainability Integration
 *
 * Connects to Member 2's Supporting / AI FastAPI backend (`backend.main:app`):
 *   - Classifier:     GET  /api/v1/classifier/health
 *                     POST /api/v1/classifier/predict
 *                     POST /api/v1/classifier/batch
 *   - URL & Phishing: GET  /api/v1/url-security/health
 *                     POST /api/v1/url-security/analyze
 *                     POST /api/v1/url-security/analyze/batch
 *   - AI Risk Engine: GET  /api/v1/ai-risk/health
 *                     POST /api/v1/ai-risk/analyze
 *                     POST /api/v1/ai-risk/analyze/batch
 *   - Explainability: GET  /api/v1/ai-explainability/health
 *                     POST /api/v1/ai-explainability/explain
 *   - Evaluation:     GET  /api/v1/ai-evaluation/health
 *                     GET  /api/v1/models/manifest
 *                     GET  /api/v1/evaluation/summary
 *                     GET  /api/v1/evaluation/datasets
 *                     GET  /api/v1/evaluation/runs
 *
 * Reuses `mapBackendAssessmentToAnalysisResult` from `backendRiskClient.ts`
 * without modifying that file. Never calculates replacement risk scores in the frontend.
 */

import {
  mapBackendAssessmentToAnalysisResult,
  type ApiExplainResponsePayload,
  type ApiRiskAssessmentPayload,
} from '../services/backendRiskClient';
import type { SmsImportSource } from '../services/smsImportService';
import type { AnalysisResult, UILanguage } from '../types/analysis';
import { ApiClientError, apiRequest } from './apiClient';
import type {
  AiEvaluationHealthResponse,
  AiExplainRequest,
  AiExplainabilityHealthResponse,
  AiRiskBatchResponse,
  AiRiskHealthResponse,
  ClassifierBatchResponse,
  ClassifierHealthResponse,
  ClassifierPredictResponse,
  EvaluationDatasetInfo,
  EvaluationRunRecord,
  UrlBatchAnalyzeResponse,
  UrlSecurityAnalyzeRequest,
  UrlSecurityAnalyzeResponse,
  UrlSecurityHealthResponse,
} from './types';

export interface DetectionRequestOptions {
  authToken?: string | null;
  baseUrlOverride?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

const MAX_BATCH_SIZE = 64;
const MAX_RISK_BATCH_SIZE = 32;

// ---------------------------------------------------------------------------
// Scikit-learn Spam Classifier (backend-only inference)
// ---------------------------------------------------------------------------

export async function checkClassifierHealth(
  options: DetectionRequestOptions = {}
): Promise<ClassifierHealthResponse> {
  return apiRequest<ClassifierHealthResponse>({
    target: 'ai',
    path: '/api/v1/classifier/health',
    method: 'GET',
    ...options,
  });
}

export async function predictSpamClassifier(
  text: string,
  options: DetectionRequestOptions = {}
): Promise<ClassifierPredictResponse> {
  if (!text.trim()) {
    throw new ApiClientError({ code: 'invalid_input', message: 'Message text is required.' });
  }
  return apiRequest<ClassifierPredictResponse>({
    target: 'ai',
    path: '/api/v1/classifier/predict',
    method: 'POST',
    body: { text },
    ...options,
  });
}

export async function predictSpamClassifierBatch(
  texts: string[],
  options: DetectionRequestOptions = {}
): Promise<ClassifierBatchResponse> {
  if (!Array.isArray(texts) || texts.length === 0 || texts.length > MAX_BATCH_SIZE) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: `texts must contain between 1 and ${MAX_BATCH_SIZE} items.`,
    });
  }
  return apiRequest<ClassifierBatchResponse>({
    target: 'ai',
    path: '/api/v1/classifier/batch',
    method: 'POST',
    body: { texts },
    ...options,
  });
}

// ---------------------------------------------------------------------------
// URL & Phishing Detection (backend-only engine)
// ---------------------------------------------------------------------------

export async function checkUrlSecurityHealth(
  options: DetectionRequestOptions = {}
): Promise<UrlSecurityHealthResponse> {
  return apiRequest<UrlSecurityHealthResponse>({
    target: 'ai',
    path: '/api/v1/url-security/health',
    method: 'GET',
    ...options,
  });
}

export async function analyzeUrlSecurity(
  payload: UrlSecurityAnalyzeRequest,
  options: DetectionRequestOptions = {}
): Promise<UrlSecurityAnalyzeResponse> {
  if (!payload.url?.trim() && !payload.message?.trim()) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Either url or message is required for URL security analysis.',
    });
  }
  return apiRequest<UrlSecurityAnalyzeResponse>({
    target: 'ai',
    path: '/api/v1/url-security/analyze',
    method: 'POST',
    body: {
      ...(payload.url ? { url: payload.url.trim() } : {}),
      ...(payload.message ? { message: payload.message } : {}),
    },
    ...options,
  });
}

export async function analyzeUrlSecurityBatch(
  urls: string[],
  options: DetectionRequestOptions = {}
): Promise<UrlBatchAnalyzeResponse> {
  if (!Array.isArray(urls) || urls.length === 0 || urls.length > MAX_BATCH_SIZE) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: `urls must contain between 1 and ${MAX_BATCH_SIZE} items.`,
    });
  }
  return apiRequest<UrlBatchAnalyzeResponse>({
    target: 'ai',
    path: '/api/v1/url-security/analyze/batch',
    method: 'POST',
    body: { urls },
    ...options,
  });
}

// ---------------------------------------------------------------------------
// Unified AI Risk Engine & Explainability
// ---------------------------------------------------------------------------

export async function checkAiRiskHealth(
  options: DetectionRequestOptions = {}
): Promise<AiRiskHealthResponse> {
  return apiRequest<AiRiskHealthResponse>({
    target: 'ai',
    path: '/api/v1/ai-risk/health',
    method: 'GET',
    ...options,
  });
}

export async function analyzeAiRisk(
  params: { message: string; includeSemanticSearch?: boolean },
  options: DetectionRequestOptions = {}
): Promise<ApiRiskAssessmentPayload> {
  if (!params.message.trim()) {
    throw new ApiClientError({ code: 'invalid_input', message: 'Message text is required.' });
  }
  return apiRequest<ApiRiskAssessmentPayload>({
    target: 'ai',
    path: '/api/v1/ai-risk/analyze',
    method: 'POST',
    body: {
      message: params.message,
      include_semantic_search: params.includeSemanticSearch ?? true,
    },
    ...options,
  });
}

export async function analyzeAiRiskBatch(
  params: { messages: string[]; includeSemanticSearch?: boolean },
  options: DetectionRequestOptions = {}
): Promise<AiRiskBatchResponse> {
  if (
    !Array.isArray(params.messages) ||
    params.messages.length === 0 ||
    params.messages.length > MAX_RISK_BATCH_SIZE
  ) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: `messages must contain between 1 and ${MAX_RISK_BATCH_SIZE} items.`,
    });
  }
  return apiRequest<AiRiskBatchResponse>({
    target: 'ai',
    path: '/api/v1/ai-risk/analyze/batch',
    method: 'POST',
    body: {
      messages: params.messages,
      include_semantic_search: params.includeSemanticSearch ?? true,
    },
    ...options,
  });
}

export async function checkExplainabilityHealth(
  options: DetectionRequestOptions = {}
): Promise<AiExplainabilityHealthResponse> {
  return apiRequest<AiExplainabilityHealthResponse>({
    target: 'ai',
    path: '/api/v1/ai-explainability/health',
    method: 'GET',
    ...options,
  });
}

export async function explainRiskAssessment(
  payload: AiExplainRequest,
  options: DetectionRequestOptions = {}
): Promise<ApiExplainResponsePayload> {
  if (!payload.analysis_id && !payload.message?.trim()) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Either analysis_id or message is required.',
    });
  }
  return apiRequest<ApiExplainResponsePayload>({
    target: 'ai',
    path: '/api/v1/ai-explainability/explain',
    method: 'POST',
    body: {
      ...(payload.analysis_id ? { analysis_id: payload.analysis_id } : {}),
      ...(payload.message ? { message: payload.message } : {}),
      language: payload.language ?? 'en',
      include_semantic_search: payload.include_semantic_search ?? true,
    },
    ...options,
  });
}

/**
 * Full AI Risk Engine + optional Explainability flow returning the frontend's
 * existing `AnalysisResult` type using the backend's authoritative risk score.
 */
export async function analyzeAndExplainAsUiResult(
  params: {
    message: string;
    uiLang: UILanguage;
    includeSemanticSearch?: boolean;
    importSource?: SmsImportSource | 'manual';
    sender?: string | null;
  },
  options: DetectionRequestOptions = {}
): Promise<AnalysisResult> {
  const startedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const assessment = await analyzeAiRisk(
    {
      message: params.message,
      includeSemanticSearch: params.includeSemanticSearch,
    },
    options
  );

  if (assessment.analysis_status === 'unavailable' || assessment.analysis_status === 'failed') {
    throw new ApiClientError({
      code: 'service_unavailable',
      message: 'Core AI Risk Engine analysis components are currently unavailable.',
    });
  }

  let explanation: ApiExplainResponsePayload | null = null;
  try {
    explanation = await explainRiskAssessment(
      {
        analysis_id: assessment.analysis_id,
        language: params.uiLang === 'ta' ? 'ta' : 'en',
      },
      options
    );
  } catch {
    explanation = null;
  }

  const endedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  return mapBackendAssessmentToAnalysisResult({
    message: params.message,
    assessment,
    explanation,
    importSource: params.importSource,
    sender: params.sender,
    inferenceMs: Math.round(Math.max(1, endedAt - startedAt)),
  });
}

// ---------------------------------------------------------------------------
// Read-Only Model Manifest & Evaluation Metadata
// ---------------------------------------------------------------------------

export async function checkAiEvaluationHealth(
  options: DetectionRequestOptions = {}
): Promise<AiEvaluationHealthResponse> {
  return apiRequest<AiEvaluationHealthResponse>({
    target: 'ai',
    path: '/api/v1/ai-evaluation/health',
    method: 'GET',
    ...options,
  });
}

export async function getModelManifest(
  options: DetectionRequestOptions = {}
): Promise<Record<string, unknown>> {
  return apiRequest<Record<string, unknown>>({
    target: 'ai',
    path: '/api/v1/models/manifest',
    method: 'GET',
    ...options,
  });
}

export async function getEvaluationSummary(
  options: DetectionRequestOptions = {}
): Promise<Record<string, unknown>> {
  return apiRequest<Record<string, unknown>>({
    target: 'ai',
    path: '/api/v1/evaluation/summary',
    method: 'GET',
    ...options,
  });
}

export async function getEvaluationDatasets(
  options: DetectionRequestOptions = {}
): Promise<{ datasets: EvaluationDatasetInfo[] }> {
  return apiRequest<{ datasets: EvaluationDatasetInfo[] }>({
    target: 'ai',
    path: '/api/v1/evaluation/datasets',
    method: 'GET',
    ...options,
  });
}

export async function getEvaluationRuns(
  options: DetectionRequestOptions = {}
): Promise<{ runs: EvaluationRunRecord[] }> {
  return apiRequest<{ runs: EvaluationRunRecord[] }>({
    target: 'ai',
    path: '/api/v1/evaluation/runs',
    method: 'GET',
    ...options,
  });
}
