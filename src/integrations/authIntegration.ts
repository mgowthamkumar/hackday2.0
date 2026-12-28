/**
 * LoanShield AI — Supabase Auth & Core Session Integration
 *
 * Uses Supabase Auth public REST endpoints for email OTP and the browser SDK for
 * Google OAuth, paired with the
 * Core FastAPI backend endpoints:
 *   - POST /api/v1/auth/verify   (JWKS-verified identity & profile)
 *   - POST /api/v1/auth/logout   (Supabase session sign-out)
 *
 * Security rules:
 *   - Uses ONLY `VITE_SUPABASE_URL` and `VITE_SUPABASE_PUBLISHABLE_KEY` /
 *     `VITE_SUPABASE_ANON_KEY`. Secret / service-role keys are rejected.
 *   - Access tokens are kept strictly in volatile `sessionStorage` via
 *     `backendRiskClient`'s existing helpers — NEVER persisted in `localStorage`.
 *   - OTP values and passwords are never stored or logged.
 *   - OAuth sessions and PKCE verifier are limited to sessionStorage.
 *   - Authentication alone NEVER implies message-processing consent.
 */

import { createClient } from '@supabase/supabase-js';
import {
  clearSessionAuthToken,
  getSessionAuthToken,
  setSessionAuthToken,
} from '../services/backendRiskClient';
import {
  ApiClientError,
  apiRequest,
  assertNotPrivilegedSupabaseKey,
  getIntegrationConfig,
  validateApiBaseUrl,
} from './apiClient';
import type {
  AuthLogoutResponse,
  AuthVerifyResponse,
  LogoutScope,
  SupabaseAuthSession,
  SupabaseAuthUser,
} from './types';

export interface SupabaseAuthOptions {
  supabaseUrl?: string;
  supabaseAnonKey?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

export interface CoreAuthOptions {
  authToken?: string | null;
  baseUrlOverride?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const OTP_RE = /^\d{4,10}$/;
const GOOGLE_OAUTH_STORAGE_KEY = 'loanshield_google_oauth_session';
const OAUTH_RETURN_ROUTE_KEY = 'loanshield_oauth_return_to';
const OAUTH_VIA_BACKEND_KEY = 'loanshield_oauth_via_backend';
const LOCAL_DEV_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

// Snapshot callback parameters synchronously before HashRouter's catch-all route can rewrite the hash.
let capturedOAuthParams: URLSearchParams | null = null;

/**
 * Default deployed server callback URL used when no explicit `VITE_AUTH_REDIRECT_URL`
 * is provided and the app runs on a local host. Never falls back to localhost.
 */
export const DEFAULT_PRODUCTION_SITE_URL = 'https://mgowthamkumar.github.io/hackday2.0/';

export const AUTH_SESSION_META_KEY = 'loanshield_auth_session_meta';
export const AUTH_CHANGED_EVENT = 'loanshield:auth-changed';

export const MAX_EMAIL_OTP_SENDS = 4;
export const EMAIL_OTP_WINDOW_MS = 60 * 60 * 1000;
export const EMAIL_OTP_RESEND_COOLDOWN_SECONDS = 60;
export const AUTH_BACKEND_TIMEOUT_MS = 45000;
const OTP_SEND_LOG_KEY = 'loanshield_otp_send_log_v1';
let warmUpSent = false;

/** Fire-and-forget /health ping to wake a sleeping Render backend before the user clicks Continue. */
export function warmUpAuthBackend(): void {
  if (warmUpSent || typeof fetch !== 'function') return;
  if (typeof navigator !== 'undefined' && navigator.onLine === false) return;
  try {
    const cfg = getIntegrationConfig();
    if (!cfg.coreApiUrl) return;
    const baseUrl = validateApiBaseUrl(cfg.coreApiUrl);
    warmUpSent = true;
    void fetch(`${baseUrl}/health`, {
      method: 'GET',
      mode: 'cors',
      cache: 'no-store',
    }).catch(() => {
      warmUpSent = false;
    });
  } catch {
    warmUpSent = false;
  }
}

export interface OtpSendQuota {
  sent: number;
  remaining: number;
  limitReached: boolean;
  retryAfterSeconds: number;
}

function hashEmailKey(rawEmail: string): string {
  const input = rawEmail.trim().toLowerCase();
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return `e_${(hash >>> 0).toString(16)}`;
}

function readOtpSendLog(): Record<string, number[]> {
  try {
    if (typeof sessionStorage === 'undefined') return {};
    const raw = sessionStorage.getItem(OTP_SEND_LOG_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    return parsed as Record<string, number[]>;
  } catch {
    return {};
  }
}

function writeOtpSendLog(log: Record<string, number[]>): void {
  try {
    if (typeof sessionStorage === 'undefined') return;
    sessionStorage.setItem(OTP_SEND_LOG_KEY, JSON.stringify(log));
  } catch {
    // ignore storage restrictions
  }
}

function computeQuotaFromTimestamps(timestamps: number[], now: number): OtpSendQuota {
  const active = timestamps
    .filter((ts) => typeof ts === 'number' && Number.isFinite(ts) && now - ts < EMAIL_OTP_WINDOW_MS)
    .sort((a, b) => a - b);
  const sent = active.length;
  const remaining = Math.max(0, MAX_EMAIL_OTP_SENDS - sent);
  const limitReached = sent >= MAX_EMAIL_OTP_SENDS;
  const retryAfterSeconds =
    limitReached && active.length > 0
      ? Math.max(1, Math.ceil((active[0] + EMAIL_OTP_WINDOW_MS - now) / 1000))
      : 0;
  return { sent, remaining, limitReached, retryAfterSeconds };
}

export function getEmailOtpSendQuota(email: string, now = Date.now()): OtpSendQuota {
  const cleaned = email.trim().toLowerCase();
  if (!cleaned) {
    return { sent: 0, remaining: MAX_EMAIL_OTP_SENDS, limitReached: false, retryAfterSeconds: 0 };
  }
  const key = hashEmailKey(cleaned);
  const log = readOtpSendLog();
  const active = Array.isArray(log[key])
    ? log[key].filter((ts) => typeof ts === 'number' && Number.isFinite(ts) && now - ts < EMAIL_OTP_WINDOW_MS)
    : [];
  if (Array.isArray(log[key]) && active.length !== log[key].length) {
    log[key] = active;
    writeOtpSendLog(log);
  }
  return computeQuotaFromTimestamps(active, now);
}

export function recordEmailOtpSend(email: string, now = Date.now()): OtpSendQuota {
  const cleaned = email.trim().toLowerCase();
  if (!cleaned) {
    return { sent: 0, remaining: MAX_EMAIL_OTP_SENDS, limitReached: false, retryAfterSeconds: 0 };
  }
  const key = hashEmailKey(cleaned);
  const log = readOtpSendLog();
  const active = Array.isArray(log[key])
    ? log[key].filter((ts) => typeof ts === 'number' && Number.isFinite(ts) && now - ts < EMAIL_OTP_WINDOW_MS)
    : [];
  active.push(now);
  log[key] = active.slice(-MAX_EMAIL_OTP_SENDS);
  writeOtpSendLog(log);
  return computeQuotaFromTimestamps(log[key], now);
}

export function syncEmailOtpLimitReached(
  email: string,
  retryAfterSeconds = Math.floor(EMAIL_OTP_WINDOW_MS / 1000),
  now = Date.now()
): OtpSendQuota {
  const cleaned = email.trim().toLowerCase();
  if (!cleaned) {
    return { sent: MAX_EMAIL_OTP_SENDS, remaining: 0, limitReached: true, retryAfterSeconds };
  }
  const key = hashEmailKey(cleaned);
  const log = readOtpSendLog();
  const clampedRetry = Math.max(1, Math.min(Math.floor(EMAIL_OTP_WINDOW_MS / 1000), retryAfterSeconds));
  const syntheticOldest = now - EMAIL_OTP_WINDOW_MS + clampedRetry * 1000;
  log[key] = Array.from({ length: MAX_EMAIL_OTP_SENDS }, (_, i) => syntheticOldest + i);
  writeOtpSendLog(log);
  return computeQuotaFromTimestamps(log[key], now);
}

let googleOAuthClient: ReturnType<typeof createClient> | null = null;
let googleOAuthCallbackPromise: Promise<SupabaseAuthSession> | null = null;

function sanitizeInternalRoute(raw?: string | null): string {
  if (!raw || typeof raw !== 'string') return '/';
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/login')) {
    return '/';
  }
  return trimmed;
}

export function saveOAuthReturnRoute(route: string): void {
  try {
    if (typeof sessionStorage !== 'undefined') {
      sessionStorage.setItem(OAUTH_RETURN_ROUTE_KEY, sanitizeInternalRoute(route));
    }
  } catch {
    // ignore storage restrictions
  }
}

export function consumeOAuthReturnRoute(): string {
  try {
    if (typeof sessionStorage === 'undefined') return '/';
    const saved = sessionStorage.getItem(OAUTH_RETURN_ROUTE_KEY);
    sessionStorage.removeItem(OAUTH_RETURN_ROUTE_KEY);
    return sanitizeInternalRoute(saved);
  } catch {
    return '/';
  }
}

function normalizeServerCallbackUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl.trim());
  if (parsed.protocol !== 'https:' || LOCAL_DEV_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new ApiClientError({
      code: 'insecure_protocol',
      message:
        'VITE_AUTH_REDIRECT_URL must be an HTTPS server URL (localhost is not allowed for server-level Google login).',
    });
  }
  const pathname = parsed.pathname.endsWith('/') ? parsed.pathname : `${parsed.pathname}/`;
  return `${parsed.origin}${pathname}`;
}

/**
 * Resolves the exact clean HTTPS callback URL sent to Supabase OAuth (no `#/login`
 * fragment, never `localhost`), preventing Supabase from falling back to `http://localhost:3000`.
 */
export function resolveGoogleOAuthRedirectUrl(): string {
  const envRedirect =
    typeof import.meta !== 'undefined' && import.meta.env
      ? (import.meta.env.VITE_AUTH_REDIRECT_URL as string | undefined)?.trim()
      : undefined;
  if (envRedirect) {
    return normalizeServerCallbackUrl(envRedirect);
  }

  if (typeof window !== 'undefined') {
    const isHttps = window.location.protocol === 'https:';
    const isLocal = LOCAL_DEV_HOSTS.has(window.location.hostname.toLowerCase());
    if (isHttps && !isLocal) {
      const pathname = window.location.pathname.endsWith('/')
        ? window.location.pathname
        : `${window.location.pathname}/`;
      return `${window.location.origin}${pathname}`;
    }
  }

  return DEFAULT_PRODUCTION_SITE_URL;
}

function getGoogleOAuthClient(): ReturnType<typeof createClient> {
  if (googleOAuthClient) return googleOAuthClient;
  if (typeof window === 'undefined' || typeof sessionStorage === 'undefined') {
    throw new ApiClientError({
      code: 'not_configured',
      message: 'Google sign-in is only available in the browser.',
    });
  }

  const config = getIntegrationConfig();
  if (!config.supabaseUrl || !config.supabaseAnonKey) {
    throw new ApiClientError({
      code: 'not_configured',
      message: 'Supabase authentication is not configured.',
    });
  }

  googleOAuthClient = createClient(config.supabaseUrl, config.supabaseAnonKey, {
    auth: {
      autoRefreshToken: false,
      detectSessionInUrl: false,
      flowType: 'pkce',
      persistSession: true,
      storage: sessionStorage,
      storageKey: GOOGLE_OAUTH_STORAGE_KEY,
    },
  });
  return googleOAuthClient;
}

function readWindowOAuthParams(): URLSearchParams {
  const params = new URLSearchParams(window.location.search);
  const rawHash = window.location.hash || '';
  const hashQueryIndex = rawHash.indexOf('?');
  if (hashQueryIndex >= 0) {
    new URLSearchParams(rawHash.slice(hashQueryIndex + 1)).forEach((value, key) => {
      if (!params.has(key)) params.set(key, value);
    });
  } else if (rawHash.startsWith('#') && !rawHash.startsWith('#/')) {
    // Handle backend OAuth PKCE & Supabase implicit fragments like #access_token=...&type=oauth
    new URLSearchParams(rawHash.slice(1)).forEach((value, key) => {
      if (!params.has(key)) params.set(key, value);
    });
  }
  return params;
}

function getOAuthCallbackParams(): URLSearchParams {
  if (capturedOAuthParams) {
    return new URLSearchParams(capturedOAuthParams);
  }
  const params = readWindowOAuthParams();
  if (params.has('code') || params.has('access_token') || params.has('error')) {
    capturedOAuthParams = new URLSearchParams(params);
  }
  return params;
}

export function hasGoogleOAuthCallback(): boolean {
  if (typeof window === 'undefined') return false;
  const params = getOAuthCallbackParams();
  return params.has('code') || params.has('access_token') || params.has('error');
}

function wasOAuthStartedViaBackend(): boolean {
  try {
    return typeof sessionStorage !== 'undefined' && sessionStorage.getItem(OAUTH_VIA_BACKEND_KEY) === '1';
  } catch {
    return false;
  }
}

function clearOAuthViaBackendFlag(): void {
  try {
    if (typeof sessionStorage !== 'undefined') {
      sessionStorage.removeItem(OAUTH_VIA_BACKEND_KEY);
    }
  } catch {
    // ignore storage restrictions
  }
}

function clearOAuthCallbackParams(targetRoute?: string): void {
  capturedOAuthParams = null;
  clearOAuthViaBackendFlag();
  if (typeof window === 'undefined') return;
  const rawHash = window.location.hash || '';
  const fallbackRoute = rawHash.startsWith('#/') ? rawHash.split('?')[0] : '#/';
  const route = targetRoute ? `#${sanitizeInternalRoute(targetRoute)}` : (fallbackRoute || '#/');
  window.history.replaceState(null, '', `${window.location.pathname}${route}`);
}

/**
 * Starts the Supabase-managed Google OAuth authorization-code PKCE flow strictly on
 * a server-level HTTPS origin (never redirects back to localhost).
 *
 * Accepts an internal app route (e.g. `/real-messages` or `/`) to return to after
 * sign-in, keeping the OAuth `redirectTo` URL clean without hash fragments.
 */
export async function startGoogleOAuth(returnRoute: string = '/'): Promise<void> {
  const frontendCallbackUrl = resolveGoogleOAuthRedirectUrl();
  saveOAuthReturnRoute(returnRoute);

  // Prefer the backend-driven server-side OAuth PKCE process when VITE_API_BASE_URL is configured
  // (keeps PKCE verifier in a signed HttpOnly server cookie and never redirects back to localhost).
  const cfg = getIntegrationConfig();
  const callbackOrigin = new URL(frontendCallbackUrl).origin;
  const directSupabaseReady =
    Boolean(cfg.supabaseUrl && cfg.supabaseAnonKey) &&
    typeof window !== 'undefined' &&
    window.location.origin === callbackOrigin;

  // Prefer direct Supabase Auth PKCE when public client keys are available on the matching
  // HTTPS origin so Google Sign-In never waits on a sleeping Render backend.
  if (directSupabaseReady) {
    clearOAuthViaBackendFlag();
    const client = getGoogleOAuthClient();
    const loginHint = import.meta.env.VITE_GOOGLE_LOGIN_HINT?.trim();
    const { error } = await client.auth.signInWithOAuth({
      provider: 'google',
      options: {
        redirectTo: frontendCallbackUrl,
        queryParams: {
          prompt: 'select_account',
          ...(loginHint ? { login_hint: loginHint } : {}),
        },
      },
    });
    if (error) {
      throw new ApiClientError({ code: 'network_error', message: error.message });
    }
    return;
  }

  // Fallback to backend-driven server-side OAuth PKCE when frontend Supabase public keys
  // are not bundled into the static build (keeps verifier in a signed HttpOnly cookie).
  if (cfg.coreApiUrl) {
    const backendUrl = validateApiBaseUrl(cfg.coreApiUrl);
    try {
      if (typeof sessionStorage !== 'undefined') {
        sessionStorage.setItem(OAUTH_VIA_BACKEND_KEY, '1');
      }
    } catch {
      // ignore storage restrictions
    }
    const params = new URLSearchParams({
      return_to: sanitizeInternalRoute(returnRoute),
      frontend_url: frontendCallbackUrl,
    });
    if (typeof window !== 'undefined') {
      window.location.assign(`${backendUrl}/api/v1/auth/oauth/google/start?${params.toString()}`);
      return;
    }
  }

  if (typeof window !== 'undefined' && window.location.origin !== callbackOrigin) {
    window.location.assign(`${frontendCallbackUrl}#/login`);
    return;
  }

  const client = getGoogleOAuthClient();
  const loginHint = import.meta.env.VITE_GOOGLE_LOGIN_HINT?.trim();
  const { error } = await client.auth.signInWithOAuth({
    provider: 'google',
    options: {
      redirectTo: frontendCallbackUrl,
      queryParams: {
        prompt: 'select_account',
        ...(loginHint ? { login_hint: loginHint } : {}),
      },
    },
  });
  if (error) {
    throw new ApiClientError({ code: 'network_error', message: error.message });
  }
}

/** Exchanges the OAuth callback code and transfers the session into app auth state. */
async function exchangeGoogleOAuthCallback(): Promise<SupabaseAuthSession> {
  const params = getOAuthCallbackParams();
  const providerError = params.get('error_description') || params.get('error');
  if (providerError) {
    clearOAuthCallbackParams();
    throw new ApiClientError({
      code: 'auth_required',
      message: providerError,
    });
  }

  // Handle backend OAuth PKCE or Supabase implicit redirect (#access_token=...)
  const implicitAccessToken = params.get('access_token');
  if (implicitAccessToken) {
    try {
      const cfg = getIntegrationConfig();
      const expiresInRaw = Number(params.get('expires_in') || '3600');
      const expiresIn = Number.isFinite(expiresInRaw) && expiresInRaw > 0 ? expiresInRaw : 3600;
      let supaUser: SupabaseAuthUser;
      let expiresAt = Math.floor(Date.now() / 1000) + expiresIn;

      if (cfg.supabaseUrl && cfg.supabaseAnonKey) {
        // Validate directly against Supabase Auth (independent of Render cold starts).
        supaUser = await getSupabaseUser({ accessToken: implicitAccessToken });
      } else {
        // Do NOT block OAuth navigation waiting on a cold-starting Render backend.
        // Decode display claims strictly to populate UI metadata & verify non-expired shape;
        // AuthContext verifies asynchronously via /api/v1/auth/verify, and every protected
        // backend endpoint strictly enforces full JWKS verification server-side.
        let jwtSub = '';
        let jwtEmail: string | null = null;
        let jwtPhone: string | null = null;
        let jwtExp: number | null = null;
        try {
          const payloadB64 = implicitAccessToken.split('.')[1];
          if (payloadB64) {
            const norm = payloadB64.replace(/-/g, '+').replace(/_/g, '/');
            const padded = norm + '='.repeat((4 - (norm.length % 4)) % 4);
            const parsed = JSON.parse(atob(padded)) as {
              sub?: unknown;
              email?: unknown;
              phone?: unknown;
              exp?: unknown;
            };
            if (typeof parsed.sub === 'string' && parsed.sub.trim()) {
              jwtSub = parsed.sub.trim();
            }
            if (typeof parsed.email === 'string' && parsed.email.includes('@')) {
              jwtEmail = parsed.email;
            }
            if (typeof parsed.phone === 'string' && parsed.phone.trim()) {
              jwtPhone = parsed.phone.trim();
            }
            if (typeof parsed.exp === 'number' && Number.isFinite(parsed.exp)) {
              jwtExp = parsed.exp;
            }
          }
        } catch {
          jwtSub = '';
        }
        if (!jwtSub) {
          throw new ApiClientError({
            code: 'auth_expired',
            status: 401,
            message: 'Sign-in returned a malformed session token. Please try again.',
          });
        }
        if (jwtExp && Math.floor(Date.now() / 1000) >= jwtExp) {
          throw new ApiClientError({
            code: 'auth_expired',
            status: 401,
            message: 'Sign-in session token has already expired. Please try again.',
          });
        }
        if (jwtExp) {
          expiresAt = jwtExp;
        }
        supaUser = {
          id: jwtSub,
          email: jwtEmail,
          phone: jwtPhone,
        };
      }

      const session: SupabaseAuthSession = {
        access_token: implicitAccessToken,
        refresh_token: params.get('refresh_token') || undefined,
        token_type: params.get('token_type') || 'bearer',
        expires_in: expiresIn,
        expires_at: expiresAt,
        user: supaUser,
      };
      const callbackReturnTo = params.get('return_to');
      if (callbackReturnTo) {
        saveOAuthReturnRoute(callbackReturnTo);
      }
      setSessionAuthToken(session.access_token);
      persistAuthSessionMeta(session);
      clearOAuthCallbackParams();
      emitAuthChanged();
      return session;
    } catch (error) {
      clearOAuthCallbackParams();
      if (error instanceof ApiClientError) throw error;
      throw new ApiClientError({
        code: 'auth_required',
        message: error instanceof Error ? error.message : 'Email confirmation sign-in could not be completed.',
      });
    }
  }

  const code = params.get('code');
  if (!code) {
    throw new ApiClientError({
      code: 'auth_required',
      message: 'Google sign-in did not return an authorization code.',
    });
  }

  // If Supabase fell back to the frontend Site URL with ?code=... (instead of Render's
  // callback URL), forward the code to Render where the PKCE cookie lives — even when
  // Supabase public env vars are also configured in the frontend (e.g. Vercel / local dev).
  const cfg = getIntegrationConfig();
  const shouldForwardToBackend =
    wasOAuthStartedViaBackend() || !cfg.supabaseUrl || !cfg.supabaseAnonKey;
  if (shouldForwardToBackend && cfg.coreApiUrl && typeof window !== 'undefined') {
    capturedOAuthParams = null;
    clearOAuthViaBackendFlag();
    const backendUrl = validateApiBaseUrl(cfg.coreApiUrl);
    const forwardUrl = `${backendUrl}/api/v1/auth/oauth/callback?code=${encodeURIComponent(code)}`;
    window.location.replace(forwardUrl);
    return new Promise<SupabaseAuthSession>(() => {});
  }

  try {
    const { data, error } = await getGoogleOAuthClient().auth.exchangeCodeForSession(code);
    if (error) throw error;
    if (!data.session) {
      throw new Error('Google sign-in did not return a session.');
    }

    const session = data.session as SupabaseAuthSession;
    setSessionAuthToken(session.access_token);
    persistAuthSessionMeta(session);
    clearOAuthCallbackParams();
    emitAuthChanged();
    return session;
  } catch (error) {
    clearOAuthCallbackParams();
    if (error instanceof ApiClientError) throw error;
    throw new ApiClientError({
      code: 'auth_required',
      message: error instanceof Error ? error.message : 'Google sign-in could not be completed.',
    });
  }
}

export function completeGoogleOAuthCallback(): Promise<SupabaseAuthSession> {
  if (googleOAuthCallbackPromise) return googleOAuthCallbackPromise;
  googleOAuthCallbackPromise = exchangeGoogleOAuthCallback().finally(() => {
    googleOAuthCallbackPromise = null;
  });
  return googleOAuthCallbackPromise;
}

export async function clearGoogleOAuthSession(): Promise<void> {
  if (!googleOAuthClient) return;
  await googleOAuthClient.auth.signOut({ scope: 'local' }).catch(() => undefined);
}

export interface StoredAuthSessionMeta {
  refresh_token: string | null;
  expires_at: number | null;
  user: {
    id: string;
    email: string | null;
    phone: string | null;
  } | null;
}

function emitAuthChanged(): void {
  try {
    if (typeof window !== 'undefined' && typeof window.dispatchEvent === 'function') {
      window.dispatchEvent(new Event(AUTH_CHANGED_EVENT));
    }
  } catch {
    // ignore non-DOM environments
  }
}

export function persistAuthSessionMeta(session: SupabaseAuthSession): void {
  try {
    if (typeof sessionStorage === 'undefined') return;
    const expiresAt =
      typeof session.expires_at === 'number'
        ? session.expires_at
        : typeof session.expires_in === 'number'
          ? Math.floor(Date.now() / 1000) + session.expires_in
          : null;
    const meta: StoredAuthSessionMeta = {
      refresh_token: typeof session.refresh_token === 'string' && session.refresh_token.trim()
        ? session.refresh_token.trim()
        : null,
      expires_at: expiresAt,
      user: session.user?.id
          ? {
              id: session.user.id,
              email: typeof session.user.email === 'string' ? session.user.email : null,
              phone: typeof session.user.phone === 'string' ? session.user.phone : null,
          }
        : null,
    };
    sessionStorage.setItem(AUTH_SESSION_META_KEY, JSON.stringify(meta));
  } catch {
    // ignore storage errors
  }
}

export function readAuthSessionMeta(): StoredAuthSessionMeta | null {
  try {
    if (typeof sessionStorage === 'undefined') return null;
    const raw = sessionStorage.getItem(AUTH_SESSION_META_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredAuthSessionMeta>;
    if (!parsed || typeof parsed !== 'object') return null;
    return {
      refresh_token:
        typeof parsed.refresh_token === 'string' && parsed.refresh_token.trim()
          ? parsed.refresh_token.trim()
          : null,
      expires_at: typeof parsed.expires_at === 'number' ? parsed.expires_at : null,
      user:
        parsed.user && typeof parsed.user.id === 'string'
          ? {
              id: parsed.user.id,
              email: typeof parsed.user.email === 'string' ? parsed.user.email : null,
              phone: typeof parsed.user.phone === 'string' ? parsed.user.phone : null,
            }
          : null,
    };
  } catch {
    return null;
  }
}

export function clearAuthSessionMeta(): void {
  try {
    if (typeof sessionStorage !== 'undefined') {
      sessionStorage.removeItem(AUTH_SESSION_META_KEY);
    }
  } catch {
    // ignore storage errors
  }
}

export function isSessionExpired(expiresAt: number | null | undefined, leewaySeconds = 60): boolean {
  if (typeof expiresAt !== 'number' || !Number.isFinite(expiresAt)) return false;
  return Math.floor(Date.now() / 1000) + leewaySeconds >= expiresAt;
}

function resolveSupabasePublicConfig(opts: SupabaseAuthOptions): {
  url: string;
  anonKey: string;
} {
  const cfg = getIntegrationConfig();
  const rawUrl = (opts.supabaseUrl ?? cfg.supabaseUrl).trim();
  const anonKey = (opts.supabaseAnonKey ?? cfg.supabaseAnonKey).trim();

  if (!rawUrl || !anonKey) {
    throw new ApiClientError({
      code: 'not_configured',
      message:
        'Supabase public client config missing. Set VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY (or VITE_SUPABASE_ANON_KEY).',
    });
  }
  assertNotPrivilegedSupabaseKey(anonKey);
  return { url: validateApiBaseUrl(rawUrl), anonKey };
}

async function supabaseAuthRequest<T>(
  path: string,
  opts: SupabaseAuthOptions & {
    method: 'GET' | 'POST';
    body?: Record<string, unknown>;
    accessToken?: string | null;
  }
): Promise<T> {
  if (typeof navigator !== 'undefined' && navigator.onLine === false) {
    throw new ApiClientError({
      code: 'offline',
      message: 'Device is currently offline.',
    });
  }

  const { url, anonKey } = resolveSupabasePublicConfig(opts);
  const fetcher = opts.fetchImpl ?? fetch;
  const controller = new AbortController();
  let timedOut = false;
  const timeoutMs = opts.timeoutMs ?? 12000;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const onExternalAbort = () => controller.abort();
  opts.signal?.addEventListener('abort', onExternalAbort, { once: true });

  const headers: Record<string, string> = {
    apikey: anonKey,
    Accept: 'application/json',
  };
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (opts.accessToken) {
    headers.Authorization = `Bearer ${opts.accessToken}`;
  }

  try {
    const res = await fetcher(`${url}${path}`, {
      method: opts.method,
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      signal: controller.signal,
    });

    if (!res.ok) {
      let msg = '';
      let providerCode: string | null = null;
      try {
        const errBody = (await res.json()) as {
          msg?: string;
          message?: string;
          error_description?: string;
          error_code?: string;
          code?: string;
        };
        msg = errBody.msg || errBody.message || errBody.error_description || '';
        const rawCode = errBody.error_code || errBody.code;
        if (typeof rawCode === 'string' && rawCode.trim()) {
          providerCode = rawCode.trim();
        }
      } catch {
        msg = '';
      }

      if (res.status === 401 || res.status === 403) {
        clearLocalAuthSession();
        throw new ApiClientError({
          code: 'auth_expired',
          status: res.status,
          serverErrorCode: providerCode,
          message: msg || 'Authentication failed or OTP/session expired.',
        });
      }
      if (res.status === 429) {
        const retryHeader = res.headers.get('Retry-After');
        let retryAfterSeconds: number | null = null;
        if (retryHeader && /^\d+$/.test(retryHeader.trim())) {
          retryAfterSeconds = Math.max(1, Math.min(3600, Number(retryHeader.trim())));
        } else {
          const match = msg.match(/after\s+(\d+)\s*second/i);
          retryAfterSeconds = match ? Math.max(1, Math.min(3600, Number(match[1]))) : 60;
        }
        throw new ApiClientError({
          code: 'rate_limited',
          status: 429,
          serverErrorCode: providerCode,
          retryAfterSeconds,
          message: msg || 'Too many authentication attempts. Please wait and retry.',
        });
      }
      if (res.status === 400 || res.status === 422) {
        throw new ApiClientError({
          code: 'invalid_input',
          status: res.status,
          serverErrorCode: providerCode,
          message: msg || 'Invalid authentication request.',
        });
      }
      throw new ApiClientError({
        code: 'server_error',
        status: res.status,
        serverErrorCode: providerCode,
        message: msg || `Supabase Auth returned HTTP ${res.status}.`,
      });
    }

    if (res.status === 204) {
      return undefined as T;
    }
    return (await res.json()) as T;
  } catch (err) {
    if (err instanceof ApiClientError) throw err;
    if (timedOut) {
      throw new ApiClientError({
        code: 'timeout',
        message: `Supabase Auth request timed out after ${timeoutMs}ms.`,
      });
    }
    throw new ApiClientError({
      code: 'network_error',
      message: 'Unable to reach Supabase Auth.',
    });
  } finally {
    clearTimeout(timer);
    opts.signal?.removeEventListener('abort', onExternalAbort);
  }
}

export function normalizeEmail(rawEmail: string): string {
  const email = rawEmail.trim();
  if (email.length > 254 || !EMAIL_RE.test(email)) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Please enter a valid email address.',
    });
  }
  return email;
}

/**
 * Requests an email OTP via Supabase Auth (`POST /auth/v1/otp`).
 * Set `createUser: true` for registration + login, `false` for existing-user login only.
 */
export async function requestEmailOtp(
  email: string,
  options: SupabaseAuthOptions & { createUser?: boolean; emailRedirectTo?: string } = {}
): Promise<{ otp_requested: true; email: string }> {
  const normalizedEmail = normalizeEmail(email);
  const rawRedirect = options.emailRedirectTo?.trim();
  const redirectUrl = rawRedirect
    ? normalizeServerCallbackUrl(rawRedirect)
    : resolveGoogleOAuthRedirectUrl();

  // Route through Core backend process when configured (unless test injects explicit supabaseUrl).
  const cfg = getIntegrationConfig();
  if (cfg.coreApiUrl && !options.supabaseUrl) {
    try {
      await apiRequest<{ otp_requested: boolean; email: string }>({
        target: 'core',
        path: '/api/v1/auth/email/otp/send',
        method: 'POST',
        body: {
          email: normalizedEmail,
          create_user: options.createUser ?? true,
          redirect_to: redirectUrl,
        },
        fetchImpl: options.fetchImpl,
        timeoutMs: options.timeoutMs ?? AUTH_BACKEND_TIMEOUT_MS,
        signal: options.signal,
      });
      return { otp_requested: true, email: normalizedEmail };
    } catch (err) {
      // Fall back to direct Supabase REST only if backend hasn't deployed the new route yet (404).
      if (!(err instanceof ApiClientError && err.code === 'not_found')) {
        throw err;
      }
    }
  }

  const otpPath = `/auth/v1/otp?redirect_to=${encodeURIComponent(redirectUrl)}`;
  await supabaseAuthRequest<Record<string, unknown>>(otpPath, {
    ...options,
    method: 'POST',
    body: {
      email: normalizedEmail,
      create_user: options.createUser ?? true,
    },
  });
  return { otp_requested: true, email: normalizedEmail };
}

/**
 * Verifies an email OTP with Supabase Auth (`POST /auth/v1/verify`) and stores
 * the resulting access token strictly in volatile `sessionStorage`.
 */
export async function verifyEmailOtp(
  email: string,
  token: string,
  options: SupabaseAuthOptions = {}
): Promise<SupabaseAuthSession> {
  const normalizedEmail = normalizeEmail(email);
  const cleanedOtp = token.trim();
  if (!OTP_RE.test(cleanedOtp)) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'OTP code must be 4–10 numeric digits.',
    });
  }

  // Verify server-to-server via Core backend when configured (zero browser redirect ever).
  let session: SupabaseAuthSession | null = null;
  const cfg = getIntegrationConfig();
  if (cfg.coreApiUrl && !options.supabaseUrl) {
    try {
      session = await apiRequest<SupabaseAuthSession>({
        target: 'core',
        path: '/api/v1/auth/email/otp/verify',
        method: 'POST',
        body: {
          email: normalizedEmail,
          token: cleanedOtp,
        },
        fetchImpl: options.fetchImpl,
        timeoutMs: options.timeoutMs ?? AUTH_BACKEND_TIMEOUT_MS,
        signal: options.signal,
      });
    } catch (err) {
      if (!(err instanceof ApiClientError && err.code === 'not_found')) {
        throw err;
      }
    }
  }

  if (!session) {
    session = await supabaseAuthRequest<SupabaseAuthSession>('/auth/v1/verify', {
      ...options,
      method: 'POST',
      body: {
        email: normalizedEmail,
        token: cleanedOtp,
        type: 'email',
      },
    });
  }

  if (!session?.access_token) {
    throw new ApiClientError({
      code: 'auth_expired',
      message: 'OTP verification did not return an access token.',
    });
  }

  setSessionAuthToken(session.access_token);
  persistAuthSessionMeta(session);
  emitAuthChanged();
  return session;
}

/**
 * Refreshes an active Supabase Auth session using a refresh token held in memory.
 */
export async function refreshSupabaseSession(
  refreshToken: string,
  options: SupabaseAuthOptions = {}
): Promise<SupabaseAuthSession> {
  const cleaned = refreshToken.trim();
  if (!cleaned) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Refresh token is required.',
    });
  }
  const session = await supabaseAuthRequest<SupabaseAuthSession>(
    '/auth/v1/token?grant_type=refresh_token',
    {
      ...options,
      method: 'POST',
      body: { refresh_token: cleaned },
    }
  );
  if (session?.access_token) {
    setSessionAuthToken(session.access_token);
    persistAuthSessionMeta(session);
    emitAuthChanged();
  }
  return session;
}

/**
 * Fetches the authenticated user profile directly from Supabase Auth (`GET /auth/v1/user`).
 */
export async function getSupabaseUser(
  options: SupabaseAuthOptions & { accessToken?: string | null } = {}
): Promise<SupabaseAuthUser> {
  const token = options.accessToken !== undefined ? options.accessToken : getSessionAuthToken();
  if (!token) {
    throw new ApiClientError({
      code: 'auth_required',
      status: 401,
      message: 'No active session token found.',
    });
  }
  return supabaseAuthRequest<SupabaseAuthUser>('/auth/v1/user', {
    ...options,
    method: 'GET',
    accessToken: token,
  });
}

/**
 * Validates the active Bearer JWT against the Core FastAPI backend (`POST /api/v1/auth/verify`).
 */
export async function verifyCoreSession(
  options: CoreAuthOptions = {}
): Promise<AuthVerifyResponse> {
  return apiRequest<AuthVerifyResponse>({
    target: 'core',
    path: '/api/v1/auth/verify',
    method: 'POST',
    requireAuth: true,
    ...options,
  });
}

/**
 * Logs out through the Core FastAPI backend (`POST /api/v1/auth/logout`) and clears
 * the volatile `sessionStorage` access token even if the network call fails.
 */
export async function logoutSession(
  scope: LogoutScope = 'global',
  options: CoreAuthOptions = {}
): Promise<AuthLogoutResponse> {
  try {
    return await apiRequest<AuthLogoutResponse>({
      target: 'core',
      path: '/api/v1/auth/logout',
      method: 'POST',
      body: { scope },
      requireAuth: true,
      ...options,
    });
  } finally {
    clearLocalAuthSession();
  }
}

export function getActiveAccessToken(): string | null {
  return getSessionAuthToken();
}

export function clearLocalAuthSession(): void {
  clearSessionAuthToken();
  clearAuthSessionMeta();
  void clearGoogleOAuthSession();
  emitAuthChanged();
}

export function setManualSessionToken(token: string): void {
  setSessionAuthToken(token);
  clearAuthSessionMeta();
  emitAuthChanged();
}
