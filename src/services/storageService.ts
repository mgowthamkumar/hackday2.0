import { AnalysisResult, RiskLevel } from '../types/analysis';

const DB_NAME = 'loanshield_db';
const DB_VERSION = 1;
const STORE_NAME = 'reports';

export const STORAGE_KEYS = {
  RETENTION: 'loanshield_retention',
  LANG_PREFS: 'loanshield_lang_prefs',
  THEME: 'loanshield_theme',
  ONBOARDING: 'loanshield_onboarding',
  AWARENESS_LANG: 'loanshield_awareness_lang',
  AWARENESS_PROGRESS: 'loanshield_awareness_progress',
  FEEDBACK: 'loanshield_feedback',
  NOTIFICATIONS: 'loanshield_notifications',
  OFFLINE_PREFS: 'loanshield_offline_prefs',
  TEXT_SIZE: 'loanshield_text_size',
  SESSION_RESULT: 'loanshield_result',
} as const;

function openDB(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof window === 'undefined' || !window.indexedDB) {
      reject(new Error('IndexedDB is not available in this browser.'));
      return;
    }
    const req = window.indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'id', autoIncrement: true });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

// Normalize legacy v1 reports saved by the earlier db.js implementation into AnalysisResult
export function normalizeStoredReport(raw: Record<string, unknown>): AnalysisResult {
  if (raw.analysis_id && raw.fraud_category) {
    return raw as unknown as AnalysisResult;
  }
  const categoryRaw = (raw.category as RiskLevel) || (raw.risk as RiskLevel) || 'low';
  const legacyIndicators = Array.isArray(raw.indicators)
    ? (raw.indicators as Array<Record<string, unknown>>)
        .filter((i) => i.detected !== false)
        .map((i) => ({
          key: String(i.key || 'indicator'),
          label: String(i.label || 'Warning Indicator'),
          severity: (i.severity as RiskLevel) || 'medium',
          matched_phrases: [],
          what_en: String(i.whatEn || ''),
          why_en: String(i.whyEn || ''),
          understand_en: String(i.understandEn || ''),
          what_ta: String(i.whatTa || ''),
          why_ta: String(i.whyTa || ''),
          understand_ta: String(i.understandTa || ''),
        }))
    : [];

  return {
    id: typeof raw.id === 'number' ? raw.id : undefined,
    analysis_id: raw.id != null ? `LS-${raw.id}` : 'LS-LEGACY',
    detected_language: (raw.language as AnalysisResult['detected_language']) || {
      code: 'english',
      label: 'English',
      supported: true,
      tamil_chars: 0,
      latin_chars: 0,
    },
    fraud_category:
      categoryRaw === 'low'
        ? 'No Clear Fraud Indicators'
        : 'Unclassified — Further Verification Recommended',
    risk_level: categoryRaw,
    risk_score: typeof raw.score === 'number' ? raw.score : 0,
    detected_indicators: legacyIndicators,
    highlighted_phrases: Array.isArray(raw.highlights) ? (raw.highlights as string[]) : [],
    explanation_en:
      String(raw.transparency || '') ||
      'Imported from a previous local scan record.',
    explanation_ta:
      'முந்தைய உள்ளூர் ஆய்வில் இருந்து பெறப்பட்ட பதிவு.',
    recommended_actions: Array.isArray(raw.safeActions)
      ? (raw.safeActions as string[])
      : ['Verify the lender independently through official sources.'],
    model_version: String(raw.modelVersion || 'v1.0.0'),
    analyzed_at: String(raw.analysisDate || raw.savedAt || new Date().toISOString()),
    saved_at: raw.savedAt ? String(raw.savedAt) : undefined,
    processing_mode: 'on-device',
    detail_depth: raw.mode === 'detailed' ? 'detailed' : 'standard',
    message: typeof raw.message === 'string' ? raw.message : null,
    message_retained: Boolean(raw.messageRetained ?? raw.message),
    transparency_note:
      'Automated analysis identifies warning signs based on local rules. It cannot guarantee legitimacy.',
  };
}

export async function addReport(report: AnalysisResult): Promise<number> {
  const retentionEnabled = localStorage.getItem(STORAGE_KEYS.RETENTION) === 'true';
  const toSave: AnalysisResult = {
    ...report,
    message: retentionEnabled ? report.message ?? null : null,
    highlighted_phrases: retentionEnabled ? report.highlighted_phrases : [],
    message_retained: retentionEnabled && Boolean(report.message),
    saved_at: new Date().toISOString(),
  };
  delete toSave.id;

  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const req = store.add(toSave);
    req.onsuccess = () => {
      db.close();
      resolve(req.result as number);
    };
    req.onerror = () => {
      db.close();
      reject(req.error);
    };
  });
}

export async function getAllReports(): Promise<AnalysisResult[]> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const req = store.getAll();
    req.onsuccess = () => {
      db.close();
      const rows = (req.result || []).map((r) => normalizeStoredReport(r as Record<string, unknown>));
      rows.sort((a, b) => new Date(b.analyzed_at).getTime() - new Date(a.analyzed_at).getTime());
      resolve(rows);
    };
    req.onerror = () => {
      db.close();
      reject(req.error);
    };
  });
}

export async function deleteReport(id: number): Promise<void> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const req = store.delete(id);
    req.onsuccess = () => {
      db.close();
      resolve();
    };
    req.onerror = () => {
      db.close();
      reject(req.error);
    };
  });
}

export async function clearAllReports(): Promise<void> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const req = store.clear();
    req.onsuccess = () => {
      db.close();
      resolve();
    };
    req.onerror = () => {
      db.close();
      reject(req.error);
    };
  });
}

export function clearAllLocalPreferences(): void {
  Object.values(STORAGE_KEYS).forEach((k) => {
    try {
      localStorage.removeItem(k);
    } catch {
      // ignore storage errors
    }
  });
  try {
    sessionStorage.removeItem(STORAGE_KEYS.SESSION_RESULT);
  } catch {
    // ignore
  }
}

export function countSavedPreferenceKeys(): number {
  try {
    return Object.values(STORAGE_KEYS).filter((k) => localStorage.getItem(k) !== null).length;
  } catch {
    return 0;
  }
}
