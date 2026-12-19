import { Capacitor, PluginListenerHandle, registerPlugin } from '@capacitor/core';
import { App as CapacitorApp } from '@capacitor/app';
import { ImportedSmsPayload, parseImportedSms } from './smsImportService';

export interface NativeShareEventPayload {
  originalMessage?: string;
  sender?: string | null;
  fingerprint?: string;
  receivedAtMs?: number;
  source?: 'share-intent';
}

export interface ConsumePendingShareResult {
  hasShare: boolean;
  payload?: NativeShareEventPayload;
}

export interface LoanShieldSharePluginContract {
  consumePendingShare(): Promise<ConsumePendingShareResult>;
  addListener(
    eventName: 'smsShared',
    listenerFunc: (event: NativeShareEventPayload) => void
  ): Promise<PluginListenerHandle>;
}

const LoanShieldShare = registerPlugin<LoanShieldSharePluginContract>('LoanShieldShare');

export const PENDING_IMPORT_STORAGE_KEY = 'loanshield_pending_sms_import';
const RECENT_FINGERPRINTS_KEY = 'loanshield_recent_share_fingerprints';
const DUPLICATE_SUPPRESSION_MS = 3000;
const MAX_STORED_FINGERPRINTS = 16;

export function isNativeAndroid(): boolean {
  try {
    return Capacitor.isNativePlatform() && Capacitor.getPlatform() === 'android';
  } catch {
    return false;
  }
}

export function computeShareFingerprint(rawMessage: string, sender?: string | null): string {
  const normalized = `${rawMessage.replace(/\0/g, '').trim()}|${(sender || '').trim().toLowerCase()}`;
  let hash = 2166136261;
  for (let i = 0; i < normalized.length; i += 1) {
    hash ^= normalized.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return `sh-${(hash >>> 0).toString(16)}`;
}

/**
 * Prevents duplicate Android Share Intent imports when the OS replays or double-delivers
 * identical text within a short window, using volatile sessionStorage.
 */
export function shouldSuppressDuplicateShare(
  fingerprint: string,
  nowMs: number = Date.now()
): boolean {
  if (!fingerprint) return false;
  try {
    if (typeof sessionStorage === 'undefined') return false;
    const raw = sessionStorage.getItem(RECENT_FINGERPRINTS_KEY);
    const entries: Array<{ fp: string; ts: number }> = raw ? JSON.parse(raw) : [];
    const active = entries.filter((e) => nowMs - e.ts <= DUPLICATE_SUPPRESSION_MS);
    const isDup = active.some((e) => e.fp === fingerprint);
    if (!isDup) {
      active.push({ fp: fingerprint, ts: nowMs });
      sessionStorage.setItem(
        RECENT_FINGERPRINTS_KEY,
        JSON.stringify(active.slice(-MAX_STORED_FINGERPRINTS))
      );
    }
    return isDup;
  } catch {
    return false;
  }
}

/**
 * Converts a native LoanShieldShare event into a verified ImportedSmsPayload while
 * rejecting empty/whitespace payloads and duplicate shares.
 */
export function normalizeNativeShareEvent(
  event: NativeShareEventPayload | null | undefined,
  options?: { dedupe?: boolean; nowMs?: number }
): ImportedSmsPayload | null {
  if (!event || typeof event.originalMessage !== 'string') return null;

  const parsed = parseImportedSms({
    rawText: event.originalMessage,
    explicitSender: event.sender || null,
    source: 'share-intent',
  });
  if (!parsed) return null;

  if (options?.dedupe !== false) {
    const fp = event.fingerprint || computeShareFingerprint(parsed.originalMessage, parsed.sender);
    if (shouldSuppressDuplicateShare(fp, options?.nowMs)) {
      return null;
    }
  }
  return parsed;
}

export function persistPendingShareForRecovery(payload: ImportedSmsPayload): void {
  try {
    if (typeof sessionStorage !== 'undefined') {
      sessionStorage.setItem(PENDING_IMPORT_STORAGE_KEY, JSON.stringify(payload));
    }
  } catch {
    // ignore storage quota errors
  }
}

export function readPendingShareForRecovery(): ImportedSmsPayload | null {
  try {
    if (typeof sessionStorage === 'undefined') return null;
    const raw = sessionStorage.getItem(PENDING_IMPORT_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as ImportedSmsPayload;
    return parsed?.originalMessage ? parsed : null;
  } catch {
    return null;
  }
}

export function clearPendingShareRecovery(): void {
  try {
    if (typeof sessionStorage !== 'undefined') {
      sessionStorage.removeItem(PENDING_IMPORT_STORAGE_KEY);
    }
  } catch {
    // ignore
  }
}

/**
 * Consumes any cold-start shared SMS queued before WebView JS mounted, and subscribes
 * to warm-start Android `onNewIntent` SMS shares cleanly.
 */
export async function initNativeAndroidShareListener(
  onShareReceived: (payload: ImportedSmsPayload) => void
): Promise<() => void> {
  if (!isNativeAndroid()) {
    return () => undefined;
  }

  let disposed = false;
  let listenerHandle: PluginListenerHandle | null = null;

  try {
    const pending = await LoanShieldShare.consumePendingShare();
    if (!disposed && pending?.hasShare && pending.payload) {
      const normalized = normalizeNativeShareEvent(pending.payload);
      if (normalized) {
        onShareReceived(normalized);
      }
    }
  } catch {
    // Ignore when running outside native Capacitor shell
  }

  try {
    listenerHandle = await LoanShieldShare.addListener('smsShared', (event) => {
      if (disposed) return;
      const normalized = normalizeNativeShareEvent(event);
      if (normalized) {
        onShareReceived(normalized);
      }
    });
  } catch {
    // Safe fallback when plugin listener is unavailable
  }

  return () => {
    disposed = true;
    listenerHandle?.remove().catch(() => undefined);
  };
}

/**
 * Handles Android hardware Back button navigation across React Router views cleanly.
 */
export function registerAndroidBackHandler(handler: () => boolean): () => void {
  if (!isNativeAndroid()) {
    return () => undefined;
  }
  let handle: PluginListenerHandle | null = null;
  let disposed = false;

  CapacitorApp.addListener('backButton', ({ canGoBack }) => {
    if (disposed) return;
    const handled = handler();
    if (handled) return;
    if (canGoBack) {
      window.history.back();
    } else {
      CapacitorApp.exitApp().catch(() => undefined);
    }
  })
    .then((h) => {
      if (disposed) {
        h.remove().catch(() => undefined);
      } else {
        handle = h;
      }
    })
    .catch(() => undefined);

  return () => {
    disposed = true;
    handle?.remove().catch(() => undefined);
  };
}
