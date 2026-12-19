/**
 * LoanShield AI — Supabase Auth & Core Session Integration
 *
 * Uses Supabase Auth public REST endpoints directly (no new npm dependency and
 * never imports `@supabase/server` into the browser bundle) paired with the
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
 *   - Authentication alone NEVER implies SMS-processing consent.
 */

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

const E164_PHONE_RE = /^\+[1-9]\d{7,14}$/;
const OTP_RE = /^\d{4,10}$/;

export const AUTH_SESSION_META_KEY = 'loanshield_auth_session_meta';
export const AUTH_CHANGED_EVENT = 'loanshield:auth-changed';

export interface StoredAuthSessionMeta {
  refresh_token: string | null;
  expires_at: number | null;
  user: {
    id: string;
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
      try {
        const errBody = (await res.json()) as {
          msg?: string;
          message?: string;
          error_description?: string;
        };
        msg = errBody.msg || errBody.message || errBody.error_description || '';
      } catch {
        msg = '';
      }

      if (res.status === 401 || res.status === 403) {
        clearLocalAuthSession();
        throw new ApiClientError({
          code: 'auth_expired',
          status: res.status,
          message: msg || 'Authentication failed or OTP/session expired.',
        });
      }
      if (res.status === 429) {
        throw new ApiClientError({
          code: 'rate_limited',
          status: 429,
          message: msg || 'Too many authentication attempts. Please wait and retry.',
        });
      }
      if (res.status === 400 || res.status === 422) {
        throw new ApiClientError({
          code: 'invalid_input',
          status: res.status,
          message: msg || 'Invalid authentication request.',
        });
      }
      throw new ApiClientError({
        code: 'server_error',
        status: res.status,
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

export function normalizePhoneE164(rawPhone: string): string {
  const cleaned = rawPhone.replace(/[\s()-]+/g, '').trim();
  if (!E164_PHONE_RE.test(cleaned)) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Phone number must be in valid E.164 format (e.g. +919876543210).',
    });
  }
  return cleaned;
}

/**
 * Requests a phone OTP via Supabase Auth (`POST /auth/v1/otp`).
 * Set `createUser: true` for registration + login, `false` for existing-user login only.
 */
export async function requestPhoneOtp(
  phone: string,
  options: SupabaseAuthOptions & { createUser?: boolean } = {}
): Promise<{ otp_requested: true; phone: string }> {
  const normalizedPhone = normalizePhoneE164(phone);
  await supabaseAuthRequest<Record<string, unknown>>('/auth/v1/otp', {
    ...options,
    method: 'POST',
    body: {
      phone: normalizedPhone,
      create_user: options.createUser ?? true,
    },
  });
  return { otp_requested: true, phone: normalizedPhone };
}

/**
 * Verifies a phone SMS OTP with Supabase Auth (`POST /auth/v1/verify`) and stores
 * the resulting access token strictly in volatile `sessionStorage`.
 */
export async function verifyPhoneOtp(
  phone: string,
  token: string,
  options: SupabaseAuthOptions = {}
): Promise<SupabaseAuthSession> {
  const normalizedPhone = normalizePhoneE164(phone);
  const cleanedOtp = token.trim();
  if (!OTP_RE.test(cleanedOtp)) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'OTP code must be 4–10 numeric digits.',
    });
  }

  const session = await supabaseAuthRequest<SupabaseAuthSession>('/auth/v1/verify', {
    ...options,
    method: 'POST',
    body: {
      phone: normalizedPhone,
      token: cleanedOtp,
      type: 'sms',
    },
  });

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
  emitAuthChanged();
}

export function setManualSessionToken(token: string): void {
  setSessionAuthToken(token);
  clearAuthSessionMeta();
  emitAuthChanged();
}
