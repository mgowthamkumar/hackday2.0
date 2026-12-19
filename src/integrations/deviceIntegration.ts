/**
 * LoanShield AI — Device Management & Android Interop Integration
 *
 * Connects to Core FastAPI device endpoints (`backend.app.main:app`):
 *   - POST   /api/v1/devices/register
 *   - GET    /api/v1/devices
 *   - GET    /api/v1/devices/{device_id}
 *   - DELETE /api/v1/devices/{device_id}
 *
 * Reuses `isNativeAndroid()` from `src/services/androidShareBridge.ts` without
 * modifying any Android or existing frontend files.
 */

import { isNativeAndroid } from '../services/androidShareBridge';
import {
  ApiClientError,
  INTEGRATION_STORAGE_KEYS,
  apiRequest,
} from './apiClient';
import type {
  DeviceDeleteResponse,
  DeviceListResponse,
  DevicePlatform,
  DeviceRegisterRequest,
  DeviceResponse,
} from './types';

export interface DeviceRequestOptions {
  authToken?: string | null;
  baseUrlOverride?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

const SHA256_HEX_RE = /^[a-f0-9]{64}$/;

export function detectDevicePlatform(): DevicePlatform {
  if (isNativeAndroid()) return 'android';
  if (typeof navigator !== 'undefined' && /android/i.test(navigator.userAgent)) {
    return 'android';
  }
  if (typeof navigator !== 'undefined' && /iphone|ipad|ipod/i.test(navigator.userAgent)) {
    return 'ios';
  }
  return 'web';
}

/**
 * Generates or reads a random install-scoped UUID (never a hardware IMEI/serial).
 */
export function getOrCreateInstallIdentifier(): string {
  try {
    if (typeof localStorage !== 'undefined') {
      const existing = localStorage.getItem(INTEGRATION_STORAGE_KEYS.DEVICE_INSTALL_ID);
      if (existing && existing.trim().length >= 8) return existing.trim();
    }
  } catch {
    // ignore storage restrictions
  }

  let created: string;
  try {
    created =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `ls-dev-${Date.now()}-${Math.random().toString(36).slice(2, 12)}`;
  } catch {
    created = `ls-dev-${Date.now()}-${Math.random().toString(36).slice(2, 12)}`;
  }

  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(INTEGRATION_STORAGE_KEYS.DEVICE_INSTALL_ID, created);
    }
  } catch {
    // ignore storage restrictions
  }
  return created;
}

/**
 * Computes lowercase SHA-256 hex digest via Web Crypto so raw install identifiers
 * do not need to leave the device.
 */
export async function hashDeviceIdentifier(rawIdentifier: string): Promise<string> {
  const cleaned = rawIdentifier.trim();
  if (cleaned.length < 4) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Device identifier must be at least 4 characters long.',
    });
  }
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    throw new ApiClientError({
      code: 'service_unavailable',
      message: 'Web Crypto SHA-256 is unavailable in this runtime.',
    });
  }
  const bytes = new TextEncoder().encode(cleaned);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function registerDevice(
  payload: DeviceRegisterRequest,
  options: DeviceRequestOptions = {}
): Promise<DeviceResponse> {
  if (!payload.device_name || !payload.device_name.trim()) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Device name is required.',
    });
  }
  if (!payload.device_identifier && !payload.device_identifier_hash) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Either device_identifier or device_identifier_hash is required.',
    });
  }
  if (
    payload.device_identifier_hash &&
    !SHA256_HEX_RE.test(payload.device_identifier_hash)
  ) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'device_identifier_hash must be a 64-character lowercase SHA-256 hex digest.',
    });
  }

  return apiRequest<DeviceResponse>({
    target: 'core',
    path: '/api/v1/devices/register',
    method: 'POST',
    body: {
      device_name: payload.device_name.trim(),
      platform: payload.platform,
      ...(payload.device_identifier ? { device_identifier: payload.device_identifier } : {}),
      ...(payload.device_identifier_hash
        ? { device_identifier_hash: payload.device_identifier_hash }
        : {}),
      ...(payload.app_version ? { app_version: payload.app_version } : {}),
    },
    requireAuth: true,
    ...options,
  });
}

/**
 * Convenience helper that hashes a random install-scoped UUID before registration.
 */
export async function registerCurrentDevice(
  params: { deviceName: string; appVersion?: string },
  options: DeviceRequestOptions = {}
): Promise<DeviceResponse> {
  const installId = getOrCreateInstallIdentifier();
  const identifierHash = await hashDeviceIdentifier(installId);
  return registerDevice(
    {
      device_name: params.deviceName,
      platform: detectDevicePlatform(),
      device_identifier_hash: identifierHash,
      app_version: params.appVersion,
    },
    options
  );
}

export async function listDevices(
  params: { activeOnly?: boolean } = {},
  options: DeviceRequestOptions = {}
): Promise<DeviceListResponse> {
  return apiRequest<DeviceListResponse>({
    target: 'core',
    path: '/api/v1/devices',
    method: 'GET',
    query: { active_only: params.activeOnly ?? false },
    requireAuth: true,
    ...options,
  });
}

export async function getDeviceById(
  deviceId: string,
  options: DeviceRequestOptions = {}
): Promise<DeviceResponse> {
  if (!deviceId.trim()) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'deviceId is required.',
    });
  }
  return apiRequest<DeviceResponse>({
    target: 'core',
    path: `/api/v1/devices/${encodeURIComponent(deviceId.trim())}`,
    method: 'GET',
    requireAuth: true,
    ...options,
  });
}

export async function revokeDevice(
  deviceId: string,
  options: DeviceRequestOptions = {}
): Promise<DeviceDeleteResponse> {
  if (!deviceId.trim()) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'deviceId is required.',
    });
  }
  return apiRequest<DeviceDeleteResponse>({
    target: 'core',
    path: `/api/v1/devices/${encodeURIComponent(deviceId.trim())}`,
    method: 'DELETE',
    requireAuth: true,
    ...options,
  });
}
