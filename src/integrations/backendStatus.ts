/**
 * LoanShield AI — Lightweight shared Core backend availability tracker.
 *
 * Strictly reactive: NEVER pings Render on LoginPage mount or during Google OAuth.
 * Only activates when a backend-dependent request hits a cold-start failure
 * (network error, timeout, or 502/503/504), deduplicating concurrent wake-up checks
 * so multiple simultaneous requests never flood a waking Render instance.
 */

export type BackendAvailability = 'unknown' | 'online' | 'waking' | 'unavailable';

export interface BackendStatusSnapshot {
  status: BackendAvailability;
  attempt: number;
  lastUpdatedAt: number;
  lastError: string | null;
}

type StatusListener = (snapshot: BackendStatusSnapshot) => void;

let snapshot: BackendStatusSnapshot = {
  status: 'unknown',
  attempt: 0,
  lastUpdatedAt: 0,
  lastError: null,
};
let inflightProbe: Promise<boolean> | null = null;
const listeners = new Set<StatusListener>();

function emit(): void {
  for (const listener of listeners) {
    listener(snapshot);
  }
}

export function getBackendStatusSnapshot(): BackendStatusSnapshot {
  return snapshot;
}

export function subscribeBackendStatus(listener: StatusListener): () => void {
  listeners.add(listener);
  listener(snapshot);
  return () => {
    listeners.delete(listener);
  };
}

export function reportBackendOnline(): void {
  if (snapshot.status === 'online' && snapshot.attempt === 0 && !snapshot.lastError) return;
  snapshot = {
    status: 'online',
    attempt: 0,
    lastUpdatedAt: Date.now(),
    lastError: null,
  };
  emit();
}

export function reportBackendWaking(attempt = 1, lastError: string | null = null): void {
  snapshot = {
    status: 'waking',
    attempt,
    lastUpdatedAt: Date.now(),
    lastError,
  };
  emit();
}

export function reportBackendUnavailable(lastError: string | null = null): void {
  snapshot = {
    status: 'unavailable',
    attempt: snapshot.attempt,
    lastUpdatedAt: Date.now(),
    lastError,
  };
  emit();
}

/**
 * Single-flight lightweight GET /health wake-up probe used only after a backend
 * request fails with a cold-start error (or when the user clicks Retry).
 */
export function probeBackendHealthOnce(
  baseUrl: string,
  fetchImpl: typeof fetch = fetch
): Promise<boolean> {
  if (inflightProbe) return inflightProbe;
  const target = `${baseUrl.replace(/\/+$/, '')}/health`;
  inflightProbe = (async () => {
    const delays = [0, 3000, 6000, 10000];
    for (let i = 0; i < delays.length; i += 1) {
      if (delays[i] > 0) {
        await new Promise((resolve) => setTimeout(resolve, delays[i]));
      }
      reportBackendWaking(i + 1, null);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 12000);
      try {
        const res = await fetchImpl(target, {
          method: 'GET',
          mode: 'cors',
          cache: 'no-store',
          signal: controller.signal,
        });
        if (res.ok) {
          reportBackendOnline();
          return true;
        }
      } catch {
        // Continue bounded backoff attempts
      } finally {
        clearTimeout(timer);
      }
    }
    reportBackendUnavailable('Backend is still starting up. Please retry in a moment.');
    return false;
  })().finally(() => {
    inflightProbe = null;
  });
  return inflightProbe;
}

export function resetBackendStatusForTests(): void {
  snapshot = {
    status: 'unknown',
    attempt: 0,
    lastUpdatedAt: 0,
    lastError: null,
  };
  inflightProbe = null;
  listeners.clear();
}
