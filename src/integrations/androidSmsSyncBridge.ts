/**
 * LoanShield AI — Typed Capacitor Bridge for Native Android SMS Synchronization
 *
 * Wraps the existing `LoanShieldSmsSync` Java plugin safely for both native Android
 * and browser environments (never crashes on web; never stores JWTs on disk).
 */

import { registerPlugin } from '@capacitor/core';
import { isNativeAndroid } from '../services/androidShareBridge';

export interface AndroidPermissionAndRoleStatus {
  hasReceiveSmsPermission: boolean;
  isDefaultSmsRoleHolder: boolean;
  smsProcessingConsented: boolean;
  fullBodyStorageConsented: boolean;
  filteringCapability: 'DISABLED' | 'DETECTION_ALERT_ONLY' | 'FULL_ROLE_FILTERING';
  canQuarantineOnDevice: boolean;
  receiveSmsRationale: string;
  defaultSmsRoleRationale: string;
}

export interface AndroidHistoricalSyncStatus {
  hasReadSmsPermission: boolean;
  lastSyncedTimestampMs: number;
  lastSyncedSmsId: number;
  totalHistoricalEnqueued: number;
  totalHistoricalSkipped: number;
  lastRunAtMs: number;
  lastSyncError: string | null;
  readSmsRationale: string;
  pendingQueueCount: number;
  smsProcessingConsented: boolean;
  serverAiAnalysisConsented: boolean;
}

export interface AndroidHistoricalSyncBatchResult {
  scannedCount: number;
  enqueuedCount: number;
  duplicateSkippedCount: number;
  syncedCount: number;
  rescheduledCount: number;
  hasMore: boolean;
  lastSyncedTimestampMs: number;
  totalHistoricalEnqueued: number;
  syncStatus: string;
  authExpired: boolean;
  error?: string;
}

export interface AndroidSyncNowResult {
  status: string;
  syncedCount: number;
  duplicateSkippedCount: number;
  rescheduledCount: number;
  exhaustedCount: number;
  authExpired: boolean;
}

interface LoanShieldSmsSyncContract {
  setSessionCredentials(opts: { apiBaseUrl: string; bearerToken: string }): Promise<Record<string, unknown>>;
  clearSession(opts?: { logoutRemote?: boolean; wipePendingQueue?: boolean }): Promise<Record<string, unknown>>;
  registerDevice(opts?: { deviceName?: string; appVersion?: string }): Promise<Record<string, unknown>>;
  sendHeartbeat(): Promise<Record<string, unknown>>;
  revokeDevice(): Promise<Record<string, unknown>>;
  getPermissionAndRoleStatus(): Promise<AndroidPermissionAndRoleStatus>;
  requestReceiveSmsPermission(): Promise<AndroidPermissionAndRoleStatus>;
  requestDefaultSmsRole(): Promise<AndroidPermissionAndRoleStatus>;
  requestReadSmsPermission(): Promise<AndroidHistoricalSyncStatus>;
  getHistoricalSyncStatus(): Promise<AndroidHistoricalSyncStatus>;
  startHistoricalSmsSync(opts?: { batchSize?: number; language?: 'en' | 'ta' }): Promise<AndroidHistoricalSyncBatchResult>;
  resetHistoricalSyncCheckpoint(): Promise<{ reset: boolean }>;
  getSeparatedConsent(): Promise<Record<string, unknown>>;
  updateSeparatedConsent(opts: {
    smsProcessingConsented: boolean;
    serverAiAnalysisConsented: boolean;
    fullSmsStorageConsented: boolean;
    retentionDays?: number;
    purgeStoredBodiesOnRevoke?: boolean;
  }): Promise<Record<string, unknown>>;
  syncPendingMessagesNow(opts?: { language?: 'en' | 'ta' }): Promise<AndroidSyncNowResult>;
  syncRealMessageStatus(opts?: { lastSyncError?: string; lastSyncErrorCode?: string }): Promise<Record<string, unknown>>;
}

const LoanShieldSmsSync = registerPlugin<LoanShieldSmsSyncContract>('LoanShieldSmsSync');

export function isAndroidSmsSyncAvailable(): boolean {
  return isNativeAndroid();
}

export function getSmsSyncPlugin(): LoanShieldSmsSyncContract {
  if (!isNativeAndroid()) {
    throw new Error('Native Android SMS synchronization is available only in the LoanShield Android app.');
  }
  return LoanShieldSmsSync;
}

export async function syncAndroidHistoricalInbox(
  opts: { batchSize?: number; language?: 'en' | 'ta'; maxBatches?: number } = {}
): Promise<AndroidHistoricalSyncBatchResult[]> {
  const plugin = getSmsSyncPlugin();
  const maxBatches = Math.max(1, Math.min(20, opts.maxBatches ?? 10));
  const results: AndroidHistoricalSyncBatchResult[] = [];

  for (let i = 0; i < maxBatches; i += 1) {
    const batch = await plugin.startHistoricalSmsSync({
      batchSize: opts.batchSize ?? 50,
      language: opts.language ?? 'en',
    });
    results.push(batch);
    if (!batch.hasMore || batch.authExpired || batch.error) {
      break;
    }
  }
  return results;
}
