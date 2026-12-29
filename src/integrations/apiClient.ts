/**
 * LoanShield AI — Centralized Dual-Backend API Client
 *
 * Connects the existing frontend to BOTH FastAPI applications without modifying
 * any existing frontend or backend files:
 *   - 'core': Member 1's FastAPI backend (`backend.app.main:app`)
 *             Configured via `VITE_API_BASE_URL` or `localStorage['loanshield_core_api_url']`.
 *   - 'ai':   Member 2's Supporting / AI FastAPI backend (`backend.main:app`)
 *             Reuses `getConfiguredBackendUrl()` (`VITE_SUPPORTING_API_URL` /
 *             `localStorage['loanshield_backend_api_url']`).
 *
 * Security guarantees:
 *   - Enforces HTTPS for all non-local URLs (reusing `validateBackendApiUrl`).
 *   - Reads Bearer JWT strictly from volatile `sessionStorage` via `backendRiskClient`.
 *   - Never persists secrets, tokens, or passwords in `localStorage`.
 *   - Never logs authorization headers, tokens, or SMS message bodies.
 *   - Propagates `X-Request-ID` and `Retry-After` headers for observability & 429 handling.
 */

import {
  BackendRiskError,
  clearSessionAuthToken,
  getConfiguredBackendUrl,
  getSessionAuthToken,
  validateBackendApiUrl,
} from '../services/backendRiskClient';
import {
  probeBackendHealthOnce,
  reportBackendOnline,
  reportBackendUnavailable,
  reportBackendWaking,
} from './backendStatus';
import type {
  ApiErrorEnvelope,
  BackendTarget,
  CoreHealthResponse,
  CoreReadinessResponse,
  CoreRootResponse,
  IntegrationConfig,
  IntegrationErrorCode,
  RequestOptions,
  SupportingHealthResponse,
} from './types';

export const INTEGRATION_STORAGE_KEYS = {
  CORE_API_URL: 'loanshield_core_api_url',
  AI_API_URL: 'loanshield_backend_api_url',
  /** Never stores raw credentials — strictly non-sensitive device install UUID. */
  DEVICE_INSTALL_ID: 'loanshield_device_install_id',
} as const;

const DEFAULT_TIMEOUT_MS = 30000;
const COLD_START_RETRY_DELAYS_MS = [2000, 5000, 8000] as const;

function isTransientColdStartStatus(status: number): boolean {
  return status === 502 || status === 503 || status === 504;
}

function waitWithAbort(ms: number, signal?: AbortSignal): Promise<boolean> {
  return new Promise((resolve) => {
    if (signal?.aborted) {
      resolve(false);
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve(true);
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve(false);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export class ApiClientError extends Error {
  readonly code: IntegrationErrorCode;
  readonly status?: number;
  readonly requestId?: string | null;
  readonly retryAfterSeconds?: number | null;
  readonly serverErrorCode?: string | null;

  constructor(params: {
    code: IntegrationErrorCode;
    message: string;
    status?: number;
    requestId?: string | null;
    retryAfterSeconds?: number | null;
    serverErrorCode?: string | null;
  }) {
    super(params.message);
    this.name = 'ApiClientError';
    this.code = params.code;
    this.status = params.status;
    this.requestId = params.requestId ?? null;
    this.retryAfterSeconds = params.retryAfterSeconds ?? null;
    this.serverErrorCode = params.serverErrorCode ?? null;
  }
}

function readEnvString(key: string): string {
  try {
    if (typeof import.meta !== 'undefined' && import.meta.env) {
      const val = (import.meta.env as Record<string, unknown>)[key];
      if (typeof val === 'string') return val.trim();
    }
  } catch {
    // ignore runtime environments without import.meta.env
  }
  return '';
}

function safeReadLocalStorage(key: string): string {
  try {
    if (typeof localStorage !== 'undefined') {
      return (localStorage.getItem(key) || '').trim();
    }
  } catch {
    // ignore storage restrictions
  }
  return '';
}

function safeWriteLocalStorage(key: string, value: string): void {
  try {
    if (typeof localStorage === 'undefined') return;
    if (!value) {
      localStorage.removeItem(key);
    } else {
      localStorage.setItem(key, value);
    }
  } catch {
    // ignore storage restrictions
  }
}

/**
 * Guards against accidentally putting a Supabase service-role / secret key into
 * a frontend environment variable.
 */
export function assertNotPrivilegedSupabaseKey(key: string): void {
  const trimmed = key.trim();
  if (!trimmed) return;
  if (trimmed.startsWith('sb_secret_') || /service_role/i.test(trimmed)) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Privileged Supabase secret/service-role keys must never be used in the browser.',
    });
  }
}

export function getIntegrationConfig(): IntegrationConfig {
  const envCoreUrl = readEnvString('VITE_API_BASE_URL').replace(/\/+$/, '');
  let coreFromStorage = safeReadLocalStorage(INTEGRATION_STORAGE_KEYS.CORE_API_URL).replace(/\/+$/, '');
  // Guard against accidentally persisting the frontend website origin (e.g. Vercel / GitHub Pages)
  // as the Core FastAPI URL, which overrides VITE_API_BASE_URL and breaks Real Messages.
  if (coreFromStorage && typeof window !== 'undefined' && window.location?.origin) {
    try {
      const storedOrigin = new URL(coreFromStorage).origin;
      const envOrigin = envCoreUrl ? new URL(envCoreUrl).origin : '';
      if (storedOrigin === window.location.origin && envOrigin && envOrigin !== window.location.origin) {
        safeWriteLocalStorage(INTEGRATION_STORAGE_KEYS.CORE_API_URL, '');
        coreFromStorage = '';
      }
    } catch {
      // ignore malformed override URL so validation handles it explicitly
    }
  }
  const coreApiUrl = coreFromStorage || envCoreUrl;
  const aiApiUrl = getConfiguredBackendUrl() || coreApiUrl;
  const supabaseUrl = readEnvString('VITE_SUPABASE_URL');
  const supabaseAnonKey =
    readEnvString('VITE_SUPABASE_PUBLISHABLE_KEY') ||
    readEnvString('VITE_SUPABASE_ANON_KEY');

  if (supabaseAnonKey) {
    assertNotPrivilegedSupabaseKey(supabaseAnonKey);
  }

  return {
    coreApiUrl: coreApiUrl.replace(/\/+$/, ''),
    aiApiUrl: aiApiUrl.replace(/\/+$/, ''),
    supabaseUrl: supabaseUrl.replace(/\/+$/, ''),
    supabaseAnonKey,
    timeoutMs: DEFAULT_TIMEOUT_MS,
  };
}

export function validateApiBaseUrl(rawUrl: string): string {
  try {
    return validateBackendApiUrl(rawUrl);
  } catch (err) {
    if (err instanceof BackendRiskError) {
      throw new ApiClientError({
        code: err.code === 'insecure_protocol' ? 'insecure_protocol' : 'invalid_url',
        message: err.message,
      });
    }
    throw new ApiClientError({
      code: 'invalid_url',
      message: 'API base URL is invalid.',
    });
  }
}

export function setCoreApiUrl(url: string): string {
  const cleaned = url.trim().replace(/\/+$/, '');
  if (!cleaned) {
    safeWriteLocalStorage(INTEGRATION_STORAGE_KEYS.CORE_API_URL, '');
    return '';
  }
  const validated = validateApiBaseUrl(cleaned);
  safeWriteLocalStorage(INTEGRATION_STORAGE_KEYS.CORE_API_URL, validated);
  return validated;
}

export function resolveTargetBaseUrl(
  target: BackendTarget,
  override?: string
): string {
  if (override !== undefined && override.trim()) {
    return validateApiBaseUrl(override);
  }
  const cfg = getIntegrationConfig();
  const raw = target === 'core' ? cfg.coreApiUrl : cfg.aiApiUrl;
  if (!raw) {
    throw new ApiClientError({
      code: 'not_configured',
      message:
        target === 'core'
          ? 'Core backend API URL is not configured (set VITE_API_BASE_URL).'
          : 'AI / Supporting backend API URL is not configured (set VITE_SUPPORTING_API_URL).',
    });
  }
  return validateApiBaseUrl(raw);
}

export function buildUrlWithQuery(
  baseUrl: string,
  path: string,
  query?: Record<string, string | number | boolean | null | undefined>
): string {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const url = new URL(`${baseUrl}${normalizedPath}`);
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === null || v === '') continue;
      url.searchParams.set(k, String(v));
    }
  }
  return url.toString();
}

function generateRequestId(): string {
  try {
    if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
      return crypto.randomUUID();
    }
  } catch {
    // fallback below
  }
  return `ls-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

function parseRetryAfter(headerValue: string | null): number | null {
  if (!headerValue) return null;
  const seconds = Number(headerValue.trim());
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.ceil(seconds);
  }
  return null;
}

async function safeParseErrorBody(res: Response): Promise<ApiErrorEnvelope> {
  try {
    const contentType = res.headers.get('content-type') || '';
    if (!contentType.includes('application/json')) return {};
    return (await res.json()) as ApiErrorEnvelope;
  } catch {
    return {};
  }
}

function mapStatusToError(
  status: number,
  envelope: ApiErrorEnvelope,
  requestId: string | null,
  retryAfterSeconds: number | null
): ApiClientError {
  const serverMsg =
    (typeof envelope.message === 'string' && envelope.message.trim()) ||
    (typeof envelope.detail === 'string' && envelope.detail.trim()) ||
    '';

  const base = {
    status,
    requestId: envelope.request_id ?? requestId,
    retryAfterSeconds,
    serverErrorCode: envelope.error_code ?? null,
  };

  if (status === 400 || status === 422) {
    return new ApiClientError({
      ...base,
      code: 'invalid_input',
      message: serverMsg || 'Request was rejected by input validation.',
    });
  }
  if (status === 401) {
    clearSessionAuthToken();
    return new ApiClientError({
      ...base,
      code: 'auth_expired',
      message: serverMsg || 'Authentication required or session expired. Please sign in again.',
    });
  }
  if (status === 403) {
    return new ApiClientError({
      ...base,
      code: 'forbidden_or_consent_required',
      message: serverMsg || 'Access denied or explicit consent is required for this action.',
    });
  }
  if (status === 404) {
    return new ApiClientError({
      ...base,
      code: 'not_found',
      message: serverMsg || 'Requested resource was not found.',
    });
  }
  if (status === 409) {
    return new ApiClientError({
      ...base,
      code: 'conflict',
      message: serverMsg || 'A conflicting or duplicate record already exists.',
    });
  }
  if (status === 429) {
    return new ApiClientError({
      ...base,
      code: 'rate_limited',
      message:
        serverMsg ||
        (retryAfterSeconds != null
          ? `Rate limit exceeded. Retry after ${retryAfterSeconds}s.`
          : 'Rate limit exceeded. Please wait before retrying.'),
    });
  }
  if (status === 503) {
    return new ApiClientError({
      ...base,
      code: 'service_unavailable',
      message: serverMsg || 'Required backend service is currently unavailable.',
    });
  }
  return new ApiClientError({
    ...base,
    code: 'server_error',
    message: serverMsg || `Backend request failed with HTTP ${status}.`,
  });
}

/**
 * Executes a typed JSON request against the Core or AI FastAPI backend.
 */
export async function apiRequest<T>(options: RequestOptions): Promise<T> {
  if (typeof navigator !== 'undefined' && navigator.onLine === false) {
    throw new ApiClientError({
      code: 'offline',
      message: 'Device is currently offline.',
    });
  }

  const baseUrl = resolveTargetBaseUrl(options.target, options.baseUrlOverride);
  const token =
    options.authToken !== undefined ? options.authToken : getSessionAuthToken();

  if (options.requireAuth && !token) {
    throw new ApiClientError({
      code: 'auth_required',
      status: 401,
      message: 'Authentication token is required for this request.',
    });
  }

  const url = buildUrlWithQuery(baseUrl, options.path, options.query);
  const method = options.method ?? (options.body !== undefined ? 'POST' : 'GET');
  const requestId = generateRequestId();
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const fetcher = options.fetchImpl ?? fetch;
  // Retry idempotent GETs automatically during Render cold starts (never mutating POST/DELETE).
  const maxRetries = method === 'GET' ? COLD_START_RETRY_DELAYS_MS.length : 0;

  const headers: Record<string, string> = {
    Accept: 'application/json',
    'X-Request-ID': requestId,
    ...(options.headers ?? {}),
  };

  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    const controller = new AbortController();
    let timedOut = false;
    const attemptStartedAt = Date.now();
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    const onExternalAbort = () => controller.abort();
    options.signal?.addEventListener('abort', onExternalAbort, { once: true });

    try {
      const res = await fetcher(url, {
        method,
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
        signal: controller.signal,
      });

      const respRequestId = res.headers.get('X-Request-ID') || requestId;

      if (!res.ok) {
        if (options.target === 'core' && isTransientColdStartStatus(res.status)) {
          if (attempt < maxRetries) {
            reportBackendWaking(attempt + 1, `HTTP ${res.status}`);
            const keepGoing = await waitWithAbort(COLD_START_RETRY_DELAYS_MS[attempt], options.signal);
            if (!keepGoing) {
              throw new ApiClientError({
                code: 'network_error',
                requestId: respRequestId,
                message: 'Request cancelled.',
              });
            }
            continue;
          }
          reportBackendUnavailable(`Backend returned HTTP ${res.status}.`);
        }
        const envelope = await safeParseErrorBody(res);
        const retryAfter = parseRetryAfter(res.headers.get('Retry-After'));
        throw mapStatusToError(res.status, envelope, respRequestId, retryAfter);
      }

      if (options.target === 'core') {
        reportBackendOnline();
      }

      if (res.status === 204) {
        return undefined as T;
      }

      return (await res.json()) as T;
    } catch (err) {
      if (err instanceof ApiClientError) throw err;
      if (options.signal?.aborted) {
        const abortErr = new Error('Request cancelled.');
        abortErr.name = 'AbortError';
        throw abortErr;
      }
      const elapsedMs = Date.now() - attemptStartedAt;
      // Fast network rejection (< 5s, not a timeout) is typically a CORS origin block or DNS/TLS
      // error rather than a Render cold start; avoid showing a misleading "waking up" message.
      const likelyCorsOrOriginBlock =
        !timedOut &&
        elapsedMs < 5000 &&
        typeof window !== 'undefined' &&
        Boolean(window.location?.origin);

      if (options.target === 'core' && attempt < maxRetries && !likelyCorsOrOriginBlock) {
        reportBackendWaking(attempt + 1, timedOut ? 'timeout' : 'network_error');
        const keepGoing = await waitWithAbort(COLD_START_RETRY_DELAYS_MS[attempt], options.signal);
        if (!keepGoing) {
          const abortErr = new Error('Request cancelled.');
          abortErr.name = 'AbortError';
          throw abortErr;
        }
        continue;
      }
      if (options.target === 'core') {
        const originLabel =
          typeof window !== 'undefined' && window.location?.origin ? window.location.origin : '';
        const diagMsg = timedOut
          ? 'Backend startup timed out.'
          : likelyCorsOrOriginBlock
            ? `Unable to reach backend (${baseUrl}) from ${originLabel}. Verify this exact origin is allowed in Render CORS_ORIGINS.`
            : 'Unable to reach backend.';
        reportBackendUnavailable(diagMsg);
        // Only run the single-flight /health wake-up probe for timeouts/slow failures — never
        // mask a fast CORS rejection with "Backend service is waking up".
        if (!likelyCorsOrOriginBlock && options.path !== '/health' && options.path !== '/health/ready') {
          void probeBackendHealthOnce(baseUrl, fetcher);
        }
      }
      if (timedOut) {
        throw new ApiClientError({
          code: 'timeout',
          requestId,
          message: `Backend request timed out after ${timeoutMs}ms.`,
        });
      }
      const originNote =
        options.target === 'core' && typeof window !== 'undefined' && window.location?.origin
          ? `Current origin: ${window.location.origin}. `
          : '';
      const configurationHint =
        options.target === 'core'
          ? 'Set the Core FastAPI URL to your Render backend, not the frontend, in Settings → Advanced.'
          : 'Check the optional Risk Engine URL in Settings → Advanced.';
      throw new ApiClientError({
        code: 'network_error',
        requestId,
        message: `Unable to reach the LoanShield AI backend service (${baseUrl}). ${originNote}${configurationHint} Also verify Render CORS_ORIGINS includes this exact origin.`,
      });
    } finally {
      clearTimeout(timer);
      options.signal?.removeEventListener('abort', onExternalAbort);
    }
  }

  throw new ApiClientError({
    code: 'network_error',
    requestId,
    message: `Unable to reach the LoanShield AI backend service (${baseUrl}).`,
  });
}

export interface ApiProbeOptions {
  baseUrlOverride?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export async function getCoreRoot(opts: ApiProbeOptions = {}): Promise<CoreRootResponse> {
  return apiRequest<CoreRootResponse>({
    target: 'core',
    path: '/',
    method: 'GET',
    ...opts,
  });
}

export async function checkCoreHealth(opts: ApiProbeOptions = {}): Promise<CoreHealthResponse> {
  return apiRequest<CoreHealthResponse>({
    target: 'core',
    path: '/health',
    method: 'GET',
    ...opts,
  });
}

export async function checkCoreReadiness(
  opts: ApiProbeOptions = {}
): Promise<CoreReadinessResponse> {
  return apiRequest<CoreReadinessResponse>({
    target: 'core',
    path: '/health/ready',
    method: 'GET',
    ...opts,
  });
}

export async function checkSupportingHealth(
  opts: ApiProbeOptions = {}
): Promise<SupportingHealthResponse> {
  return apiRequest<SupportingHealthResponse>({
    target: 'ai',
    path: '/health',
    method: 'GET',
    ...opts,
  });
}
