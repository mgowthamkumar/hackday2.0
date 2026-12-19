import { create } from 'zustand';
import {
  AnalysisResult,
  TextSizeMode,
  ThemeMode,
  UILanguage,
} from '../types/analysis';
import { STORAGE_KEYS } from '../services/storageService';

export interface ToastItem {
  id: string;
  message: string;
  type: 'success' | 'warning' | 'error' | 'info';
}

function readStoredUiLang(): UILanguage {
  try {
    const direct = localStorage.getItem(STORAGE_KEYS.UI_LANG);
    if (direct === 'en' || direct === 'ta' || direct === 'hi') return direct;
    const legacy = JSON.parse(localStorage.getItem(STORAGE_KEYS.LANG_PREFS) || '{}');
    if (legacy.interface === 'tamil') return 'ta';
    if (legacy.interface === 'hindi') return 'hi';
    return 'en';
  } catch {
    return 'en';
  }
}

function readStoredTheme(): ThemeMode {
  try {
    const val = localStorage.getItem(STORAGE_KEYS.THEME);
    if (val === 'dark' || val === 'system' || val === 'light') return val;
    return 'light';
  } catch {
    return 'light';
  }
}

function readStoredTextSize(): TextSizeMode {
  try {
    const val = localStorage.getItem(STORAGE_KEYS.TEXT_SIZE);
    if (val === 'small' || val === 'medium' || val === 'large' || val === 'xlarge') return val;
    return 'medium';
  } catch {
    return 'medium';
  }
}

function readStoredBool(key: string, fallback: boolean): boolean {
  try {
    const v = localStorage.getItem(key);
    if (v === null) return fallback;
    return v === 'true';
  } catch {
    return fallback;
  }
}

function readStoredSessionResult(): AnalysisResult | null {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEYS.SESSION_RESULT);
    return raw ? (JSON.parse(raw) as AnalysisResult) : null;
  } catch {
    return null;
  }
}

interface AppState {
  uiLang: UILanguage;
  theme: ThemeMode;
  textSize: TextSizeMode;
  readAloudEnabled: boolean;
  voiceInputEnabled: boolean;
  reducedMotion: boolean;
  retentionEnabled: boolean;
  currentResult: AnalysisResult | null;
  toasts: ToastItem[];
  setUiLang: (lang: UILanguage) => void;
  setTheme: (theme: ThemeMode) => void;
  setTextSize: (size: TextSizeMode) => void;
  setReadAloudEnabled: (enabled: boolean) => void;
  setVoiceInputEnabled: (enabled: boolean) => void;
  setReducedMotion: (enabled: boolean) => void;
  setRetentionEnabled: (enabled: boolean) => void;
  setCurrentResult: (result: AnalysisResult | null) => void;
  pushToast: (message: string, type?: ToastItem['type']) => void;
  dismissToast: (id: string) => void;
}

export const useAppStore = create<AppState>((set, get) => ({
  uiLang: readStoredUiLang(),
  theme: readStoredTheme(),
  textSize: readStoredTextSize(),
  readAloudEnabled: readStoredBool(STORAGE_KEYS.READ_ALOUD, true),
  voiceInputEnabled: readStoredBool(STORAGE_KEYS.VOICE_INPUT, true),
  reducedMotion: readStoredBool(STORAGE_KEYS.REDUCED_MOTION, false),
  retentionEnabled: readStoredBool(STORAGE_KEYS.RETENTION, false),
  currentResult: readStoredSessionResult(),
  toasts: [],

  setUiLang: (uiLang) => {
    try {
      localStorage.setItem(STORAGE_KEYS.UI_LANG, uiLang);
      localStorage.setItem(
        STORAGE_KEYS.LANG_PREFS,
        JSON.stringify({
          interface: uiLang === 'ta' ? 'tamil' : uiLang === 'hi' ? 'hindi' : 'english',
          explanation: uiLang === 'ta' ? 'tamil' : uiLang === 'hi' ? 'hindi' : 'english',
        })
      );
    } catch {
      // ignore
    }
    set({ uiLang });
  },

  setTheme: (theme) => {
    try {
      localStorage.setItem(STORAGE_KEYS.THEME, theme);
    } catch {
      // ignore
    }
    set({ theme });
  },

  setTextSize: (textSize) => {
    try {
      localStorage.setItem(STORAGE_KEYS.TEXT_SIZE, textSize);
    } catch {
      // ignore
    }
    set({ textSize });
  },

  setReadAloudEnabled: (readAloudEnabled) => {
    try {
      localStorage.setItem(STORAGE_KEYS.READ_ALOUD, String(readAloudEnabled));
    } catch {
      // ignore
    }
    set({ readAloudEnabled });
  },

  setVoiceInputEnabled: (voiceInputEnabled) => {
    try {
      localStorage.setItem(STORAGE_KEYS.VOICE_INPUT, String(voiceInputEnabled));
    } catch {
      // ignore
    }
    set({ voiceInputEnabled });
  },

  setReducedMotion: (reducedMotion) => {
    try {
      localStorage.setItem(STORAGE_KEYS.REDUCED_MOTION, String(reducedMotion));
    } catch {
      // ignore
    }
    set({ reducedMotion });
  },

  setRetentionEnabled: (retentionEnabled) => {
    try {
      localStorage.setItem(STORAGE_KEYS.RETENTION, String(retentionEnabled));
    } catch {
      // ignore
    }
    set({ retentionEnabled });
  },

  setCurrentResult: (result) => {
    try {
      if (result) {
        sessionStorage.setItem(STORAGE_KEYS.SESSION_RESULT, JSON.stringify(result));
      } else {
        sessionStorage.removeItem(STORAGE_KEYS.SESSION_RESULT);
      }
    } catch {
      // ignore
    }
    set({ currentResult: result });
  },

  pushToast: (message, type = 'info') => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    set((s) => ({ toasts: [...s.toasts, { id, message, type }] }));
    window.setTimeout(() => {
      get().dismissToast(id);
    }, 3600);
  },

  dismissToast: (id) => {
    set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }));
  },
}));
