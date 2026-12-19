import { Capacitor, registerPlugin } from '@capacitor/core';

export type DeviceConnectionStatus =
  | 'DISCONNECTED'
  | 'CONNECTED'
  | 'AUTH_EXPIRED'
  | 'SYNC_ERROR';

export interface VerifiedSessionResult {
  authenticated: boolean;
  userId: string;
  phoneNumber?: string;
  accountStatus: string;
  userSwitched?: boolean;
}

export interface RegisteredDeviceResult {
  deviceId: string;
  deviceName: string;
  platform: 'android' | 'web' | 'ios' | 'other';
  isActive: boolean;
  connectionStatus: DeviceConnectionStatus;
}

export interface ConsentStatusResult {
  consentType: string;
  granted: boolean;
  consentVersion?: string;
  deviceId?: string;
  fullBodyStorageConsented?: boolean;
}

export interface PermissionAndRoleStatusResult {
  hasReceiveSmsPermission: boolean;
  isDefaultSmsRoleHolder: boolean;
  smsProcessingConsented: boolean;
  fullBodyStorageConsented: boolean;
  filteringCapability: 'FULL_ROLE_FILTERING' | 'DETECTION_ALERT_ONLY' | 'DISABLED';
  canQuarantineOnDevice: boolean;
  receiveSmsRationale: string;
  defaultSmsRoleRationale: string;
}

export interface DeviceSyncSnapshot {
  userId: string;
  deviceId: string;
  deviceName: string;
  apiBaseUrl: string;
  smsProcessingConsented: boolean;
  fullBodyStorageConsented: boolean;
  connectionStatus: DeviceConnectionStatus;
  lastHeartbeatAtMs: number;
  lastSyncAtMs: number;
  lastSyncError: string;
  pendingQueueCount?: number;
  hasActiveToken?: boolean;
}

export interface LoanShieldSmsSyncPluginContract {
  setSessionCredentials(opts: {
    apiBaseUrl: string;
    bearerToken: string;
  }): Promise<VerifiedSessionResult>;
  clearSession(opts?: {
    logoutRemote?: boolean;
    scope?: 'global' | 'local' | 'others';
    wipePendingQueue?: boolean;
  }): Promise<{ loggedOut: boolean; remoteRevoked: boolean }>;
  registerDevice(opts?: {
    deviceName?: string;
    appVersion?: string;
  }): Promise<RegisteredDeviceResult>;
  sendHeartbeat(): Promise<DeviceSyncSnapshot>;
  revokeDevice(): Promise<{ revoked: boolean }>;
  grantConsent(opts: {
    consentType?: string;
    consentVersion: string;
    fullBodyStorageConsented?: boolean;
  }): Promise<ConsentStatusResult>;
  revokeConsent(opts: {
    consentType?: string;
    consentVersion: string;
  }): Promise<ConsentStatusResult>;
  getConsentStatus(opts?: { consentType?: string }): Promise<ConsentStatusResult>;
  getPermissionAndRoleStatus(): Promise<PermissionAndRoleStatusResult>;
  getSyncStatus(): Promise<DeviceSyncSnapshot>;
  requestReceiveSmsPermission(): Promise<PermissionAndRoleStatusResult>;
  requestDefaultSmsRole(): Promise<PermissionAndRoleStatusResult>;
}

const LoanShieldSmsSync =
  registerPlugin<LoanShieldSmsSyncPluginContract>('LoanShieldSmsSync');

const LOCAL_DEV_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '10.0.2.2']);
const DEFAULT_TIMEOUT_MS = 10_000;

export class DeviceSyncError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, message: string, status: number = 0) {
    super(message);
    this.name = 'DeviceSyncError';
    this.code = code;
    this.status = status;
  }
}

export function isNativeAndroidPlatform(): boolean {
  try {
    return Capacitor.isNativePlatform() && Capacitor.getPlatform() === 'android';
  } catch {
    return false;
  }
}

/**
 * Enforces HTTPS for all remote servers while allowing plain HTTP strictly for local dev/emulator hosts.
 */
export function normalizeAndValidateApiUrl(rawUrl: string): string {
  const cleaned = (rawUrl || '').trim().replace(/\/+$/, '');
  if (!cleaned) {
    throw new DeviceSyncError('invalid_url', 'Backend API URL is required.');
  }
  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new DeviceSyncError('invalid_url', 'Backend API URL is invalid.');
  }
  if (parsed.protocol === 'https:') {
    return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
  }
  if (parsed.protocol === 'http:' && LOCAL_DEV_HOSTS.has(parsed.hostname.toLowerCase())) {
    return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
  }
  throw new DeviceSyncError(
    'insecure_protocol',
    'Remote backend connections require HTTPS. HTTP is restricted to localhost / 10.0.2.2.'
  );
}

/**
 * Browser / Android unified client reusing Member 1 FastAPI `/api/v1/auth/*`,
 * `/api/v1/devices/*`, and `/api/v1/consent/*` contracts with zero hardcoded secrets.
 */
export class AndroidDeviceSyncService {
  private bearerToken: string | null = null;
  private apiBaseUrl: string = '';
  private readonly fetchImpl: typeof fetch;

  constructor(fetchImpl?: typeof fetch) {
    this.fetchImpl = fetchImpl || fetch;
  }

  hasActiveToken(): boolean {
    return Boolean(this.bearerToken);
  }

  async bindSession(apiBaseUrl: string, bearerToken: string): Promise<VerifiedSessionResult> {
    const cleanUrl = normalizeAndValidateApiUrl(apiBaseUrl);
    const cleanTok = (bearerToken || '').trim();
    if (!cleanTok) {
      throw new DeviceSyncError('missing_token', 'Bearer JWT token is required.', 401);
    }

    if (isNativeAndroidPlatform()) {
      const nativeRes = await LoanShieldSmsSync.setSessionCredentials({
        apiBaseUrl: cleanUrl,
        bearerToken: cleanTok,
      });
      this.apiBaseUrl = cleanUrl;
      this.bearerToken = cleanTok;
      return nativeRes;
    }

    const res = await this.requestJson<{
      authenticated: boolean;
      user_id: string;
      phone_number?: string;
      account_status: string;
    }>('POST', `${cleanUrl}/api/v1/auth/verify`, cleanTok);

    this.apiBaseUrl = cleanUrl;
    this.bearerToken = cleanTok;
    return {
      authenticated: res.authenticated,
      userId: res.user_id,
      phoneNumber: res.phone_number,
      accountStatus: res.account_status,
    };
  }

  async clearSession(options?: {
    logoutRemote?: boolean;
    scope?: 'global' | 'local' | 'others';
  }): Promise<{ loggedOut: boolean; remoteRevoked: boolean }> {
    const tok = this.bearerToken;
    const base = this.apiBaseUrl;
    this.bearerToken = null;

    if (isNativeAndroidPlatform()) {
      return LoanShieldSmsSync.clearSession({
        logoutRemote: options?.logoutRemote ?? true,
        scope: options?.scope ?? 'global',
        wipePendingQueue: true,
      });
    }

    let remoteRevoked = false;
    if ((options?.logoutRemote ?? true) && tok && base) {
      try {
        const res = await this.requestJson<{ logged_out: boolean }>(
          'POST',
          `${base}/api/v1/auth/logout`,
          tok,
          { scope: options?.scope ?? 'global' }
        );
        remoteRevoked = Boolean(res.logged_out);
      } catch {
        remoteRevoked = false;
      }
    }
    return { loggedOut: true, remoteRevoked };
  }

  async registerDevice(opts: {
    deviceName: string;
    platform?: 'android' | 'web';
    deviceIdentifierHash: string;
    appVersion?: string;
  }): Promise<RegisteredDeviceResult> {
    if (isNativeAndroidPlatform()) {
      return LoanShieldSmsSync.registerDevice({
        deviceName: opts.deviceName,
        appVersion: opts.appVersion,
      });
    }

    const { base, token } = this.requireCredentials();
    const res = await this.requestJson<{
      id: string;
      device_name: string;
      platform: 'android' | 'web' | 'ios' | 'other';
      is_active: boolean;
    }>('POST', `${base}/api/v1/devices/register`, token, {
      device_name: opts.deviceName,
      platform: opts.platform || 'web',
      device_identifier_hash: opts.deviceIdentifierHash,
      app_version: opts.appVersion || '2.0.0',
    });

    return {
      deviceId: res.id,
      deviceName: res.device_name,
      platform: res.platform,
      isActive: res.is_active,
      connectionStatus: res.is_active ? 'CONNECTED' : 'DISCONNECTED',
    };
  }

  async grantConsent(opts: {
    consentType?: string;
    consentVersion: string;
    deviceId?: string;
    fullBodyStorageConsented?: boolean;
  }): Promise<ConsentStatusResult> {
    if (isNativeAndroidPlatform()) {
      return LoanShieldSmsSync.grantConsent({
        consentType: opts.consentType || 'sms_processing',
        consentVersion: opts.consentVersion,
        fullBodyStorageConsented: Boolean(opts.fullBodyStorageConsented),
      });
    }

    const { base, token } = this.requireCredentials();
    const res = await this.requestJson<{
      consent_type: string;
      granted: boolean;
      consent_version?: string;
      device_id?: string;
    }>('POST', `${base}/api/v1/consent/grant`, token, {
      consent_type: opts.consentType || 'sms_processing',
      consent_version: opts.consentVersion,
      device_id: opts.deviceId || null,
      metadata: {
        source: 'web_client',
        full_body_storage_opted_in: Boolean(opts.fullBodyStorageConsented),
      },
    });
    return {
      consentType: res.consent_type,
      granted: res.granted,
      consentVersion: res.consent_version,
      deviceId: res.device_id,
      fullBodyStorageConsented: Boolean(opts.fullBodyStorageConsented),
    };
  }

  async revokeConsent(opts: {
    consentType?: string;
    consentVersion: string;
    deviceId?: string;
  }): Promise<ConsentStatusResult> {
    if (isNativeAndroidPlatform()) {
      return LoanShieldSmsSync.revokeConsent({
        consentType: opts.consentType || 'sms_processing',
        consentVersion: opts.consentVersion,
      });
    }

    const { base, token } = this.requireCredentials();
    const res = await this.requestJson<{
      consent_type: string;
      granted: boolean;
      consent_version?: string;
      device_id?: string;
    }>('POST', `${base}/api/v1/consent/revoke`, token, {
      consent_type: opts.consentType || 'sms_processing',
      consent_version: opts.consentVersion,
      device_id: opts.deviceId || null,
      metadata: { source: 'web_client' },
    });
    return {
      consentType: res.consent_type,
      granted: res.granted,
      consentVersion: res.consent_version,
      deviceId: res.device_id,
      fullBodyStorageConsented: false,
    };
  }

  async getPermissionAndRoleStatus(): Promise<PermissionAndRoleStatusResult | null> {
    if (!isNativeAndroidPlatform()) {
      return null;
    }
    return LoanShieldSmsSync.getPermissionAndRoleStatus();
  }

  async getSyncStatus(): Promise<DeviceSyncSnapshot | null> {
    if (!isNativeAndroidPlatform()) {
      return null;
    }
    return LoanShieldSmsSync.getSyncStatus();
  }

  private requireCredentials(): { base: string; token: string } {
    if (!this.apiBaseUrl || !this.bearerToken) {
      throw new DeviceSyncError('auth_expired', 'Authenticated session is required.', 401);
    }
    return { base: this.apiBaseUrl, token: this.bearerToken };
  }

  private async requestJson<T>(
    method: string,
    url: string,
    token: string,
    body?: Record<string, unknown>
  ): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), DEFAULT_TIMEOUT_MS);
    try {
      const response = await this.fetchImpl(url, {
        method,
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/json',
          ...(body ? { 'Content-Type': 'application/json' } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });

      if (response.status === 401) {
        this.bearerToken = null;
        throw new DeviceSyncError('auth_expired', 'Session expired; sign in again.', 401);
      }
      if (!response.ok) {
        let detail = `Server returned HTTP ${response.status}`;
        let code = `http_${response.status}`;
        try {
          const err = (await response.json()) as { error_code?: string; detail?: string; message?: string };
          code = err.error_code || code;
          detail = err.message || err.detail || detail;
        } catch {
          // ignore non-json error
        }
        throw new DeviceSyncError(code, detail, response.status);
      }
      return (await response.json()) as T;
    } catch (err) {
      if (err instanceof DeviceSyncError) throw err;
      throw new DeviceSyncError('network_error', 'Unable to reach LoanShield backend.');
    } finally {
      clearTimeout(timer);
    }
  }
}
