import { AnalysisResult, FraudCategoryKey, RiskLevel } from '../types/analysis';

const DB_NAME = 'loanshield_db';
const DB_VERSION = 1;
const STORE_NAME = 'reports';

export const STORAGE_KEYS = {
  UI_LANG: 'loanshield_ui_lang',
  RETENTION: 'loanshield_retention',
  LANG_PREFS: 'loanshield_lang_prefs',
  THEME: 'loanshield_theme',
  READ_ALOUD: 'loanshield_read_aloud',
  VOICE_INPUT: 'loanshield_voice_input',
  REDUCED_MOTION: 'loanshield_reduced_motion',
  TEXT_SIZE: 'loanshield_text_size',
  SESSION_RESULT: 'loanshield_result',
  ONBOARDING: 'loanshield_onboarding',
  AWARENESS_PROGRESS: 'loanshield_awareness_progress',
  FEEDBACK: 'loanshield_feedback',
  NOTIFICATIONS: 'loanshield_notifications',
  OFFLINE_PREFS: 'loanshield_offline_prefs',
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

function inferCategoryKey(category?: string, risk?: RiskLevel): FraudCategoryKey {
  if (!category) return risk === 'low' ? 'no_clear_indicators' : 'unclassified';
  const c = category.toLowerCase();
  if (c.includes('advance fee')) return 'advance_fee';
  if (c.includes('otp')) return 'otp_harvesting';
  if (c.includes('identity')) return 'identity_theft';
  if (c.includes('phishing')) return 'phishing_link';
  if (c.includes('impersonation')) return 'impersonation';
  if (c.includes('fake loan')) return 'fake_approval';
  if (c.includes('advertisement')) return 'suspicious_ad';
  if (c.includes('no clear')) return 'no_clear_indicators';
  return 'unclassified';
}

export function normalizeStoredReport(raw: Record<string, unknown>): AnalysisResult {
  if (raw.analysis_id && raw.fraud_category) {
    const existing = raw as unknown as AnalysisResult;
    return {
      ...existing,
      fraud_category_key:
        existing.fraud_category_key || inferCategoryKey(existing.fraud_category, existing.risk_level),
      explanation_hi:
        existing.explanation_hi ||
        'यह रिपोर्ट आपके फ़ोन पर सहेजे गए पुराने रिकॉर्ड से खोली गई है।',
      recommended_actions_ta:
        existing.recommended_actions_ta || [
          'அதிகாரப்பூர்வ வங்கி ஆப் அல்லது கிளை வழியாக சரிபார்க்கவும்.',
        ],
      recommended_actions_hi:
        existing.recommended_actions_hi || [
          'हमेशा बैंक की आधिकारिक ऐप या शाखा से पुष्टि करें।',
        ],
    };
  }
  const categoryRaw = (raw.category as RiskLevel) || (raw.risk as RiskLevel) || 'low';
  const legacyIndicators = Array.isArray(raw.indicators)
    ? (raw.indicators as Array<Record<string, unknown>>)
        .filter((i) => i.detected !== false)
        .map((i) => ({
          key: String(i.key || 'indicator'),
          label: String(i.label || 'Warning Indicator'),
          label_ta: String(i.label || 'எச்சரிக்கை அறிகுறி'),
          label_hi: String(i.label || 'चेतावनी संकेत'),
          severity: (i.severity as RiskLevel) || 'medium',
          matched_phrases: [],
          what_en: String(i.whatEn || ''),
          why_en: String(i.whyEn || ''),
          what_ta: String(i.whatTa || ''),
          why_ta: String(i.whyTa || ''),
          what_hi: String(i.whatEn || ''),
          why_hi: String(i.whyEn || ''),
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
      devanagari_chars: 0,
      latin_chars: 0,
    },
    fraud_category_key: categoryRaw === 'low' ? 'no_clear_indicators' : 'unclassified',
    fraud_category:
      categoryRaw === 'low'
        ? 'No Clear Fraud Indicators'
        : 'Unclassified — Further Verification Recommended',
    risk_level: categoryRaw,
    risk_score: typeof raw.score === 'number' ? raw.score : 0,
    detected_indicators: legacyIndicators,
    highlighted_phrases: Array.isArray(raw.highlights) ? (raw.highlights as string[]) : [],
    explanation_en:
      String(raw.transparency || '') || 'Imported from a previous local scan record.',
    explanation_ta: 'முந்தைய உள்ளூர் ஆய்வில் இருந்து பெறப்பட்ட பதிவு.',
    explanation_hi: 'पिछली स्थानीय जाँच से प्राप्त रिकॉर्ड।',
    recommended_actions: Array.isArray(raw.safeActions)
      ? (raw.safeActions as string[])
      : ['Verify the lender independently through official sources.'],
    recommended_actions_ta: ['அதிகாரப்பூர்வ வழிகளில் கடன் வழங்குநரைச் சரிபார்க்கவும்.'],
    recommended_actions_hi: ['हमेशा आधिकारिक माध्यम से ऋणदाता की पुष्टि करें।'],
    model_version: String(raw.modelVersion || 'v1.0.0'),
    analyzed_at: String(raw.analysisDate || raw.savedAt || new Date().toISOString()),
    saved_at: raw.savedAt ? String(raw.savedAt) : undefined,
    processing_mode: 'on-device',
    message: typeof raw.message === 'string' ? raw.message : null,
    message_retained: Boolean(raw.messageRetained ?? raw.message),
    transparency_note:
      'Automated analysis identifies warning signs based on local rules. It cannot guarantee legitimacy.',
  };
}

export interface AddReportOptions {
  retainOriginalMessage?: boolean;
  dedupeByAnalysisId?: boolean;
}

export async function addReport(
  report: AnalysisResult,
  options?: AddReportOptions
): Promise<number> {
  const retentionEnabled =
    options?.retainOriginalMessage ??
    localStorage.getItem(STORAGE_KEYS.RETENTION) === 'true';

  if (options?.dedupeByAnalysisId && report.analysis_id) {
    const existing = await getAllReports();
    const matched = existing.find((item) => item.analysis_id === report.analysis_id);
    if (matched?.id != null) {
      return matched.id;
    }
  }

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
      // ignore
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
