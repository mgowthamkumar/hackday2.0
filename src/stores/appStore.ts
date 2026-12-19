import { create } from 'zustand';
import {
  AnalysisResult,
  LanguagePreference,
  TextSizeMode,
  ThemeMode,
} from '../types/analysis';
import { STORAGE_KEYS } from '../services/storageService';

export interface ToastItem {
  id: string;
  message: string;
  type: 'success' | 'warning' | 'error' | 'info';
}

interface LanguagePrefs {
  interface: 'english' | 'tamil';
  explanation: LanguagePreference;
}

function readStoredTheme(): ThemeMode {
  try {
    const val = localStorage.getItem(STORAGE_KEYS.THEME);
    return val === 'dark' ? 'dark' : 'light';
  } catch {
    return 'light';
  }
}

function readStoredTextSize(): TextSizeMode {
  try {
    const val = localStorage.getItem(STORAGE_KEYS.TEXT_SIZE);
    if (val === 'small' || val === 'large') return val;
    return 'medium';
  } catch {
    return 'medium';
  }
}

function readStoredLangPrefs(): LanguagePrefs {
  try {
    const raw = JSON.parse(localStorage.getItem(STORAGE_KEYS.LANG_PREFS) || '{}');
    return {
      interface: raw.interface === 'tamil' ? 'tamil' : 'english',
      explanation:
        raw.explanation === 'tamil' || raw.explanation === 'tanglish'
          ? raw.explanation
          : 'english',
    };
  } catch {
    return { interface: 'english', explanation: 'english' };
  }
}

function readStoredSessionResult(): AnalysisResult | null {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEYS.SESSION_RESULT);
    if (!raw) return null;
    return JSON.parse(raw) as AnalysisResult;
  } catch {
    return null;
  }
}

function readRetention(): boolean {
  try {
    return localStorage.getItem(STORAGE_KEYS.RETENTION) === 'true';
  } catch {
    return false;
  }
}

interface AppState {
  theme: ThemeMode;
  textSize: TextSizeMode;
  langPrefs: LanguagePrefs;
  retentionEnabled: boolean;
  sidebarCollapsed: boolean;
  mobileDrawerOpen: boolean;
  currentResult: AnalysisResult | null;
  toasts: ToastItem[];
  setTheme: (theme: ThemeMode) => void;
  toggleTheme: () => void;
  setTextSize: (size: TextSizeMode) => void;
  setLangPrefs: (prefs: Partial<LanguagePrefs>) => void;
  setRetentionEnabled: (enabled: boolean) => void;
  setSidebarCollapsed: (collapsed: boolean) => void;
  setMobileDrawerOpen: (open: boolean) => void;
  setCurrentResult: (result: AnalysisResult | null) => void;
  pushToast: (message: string, type?: ToastItem['type']) => void;
  dismissToast: (id: string) => void;
}

export const useAppStore = create<AppState>((set, get) => ({
  theme: readStoredTheme(),
  textSize: readStoredTextSize(),
  langPrefs: readStoredLangPrefs(),
  retentionEnabled: readRetention(),
  sidebarCollapsed: false,
  mobileDrawerOpen: false,
  currentResult: readStoredSessionResult(),
  toasts: [],

  setTheme: (theme) => {
    try {
      localStorage.setItem(STORAGE_KEYS.THEME, theme);
    } catch {
      // ignore
    }
    set({ theme });
  },

  toggleTheme: () => {
    const next = get().theme === 'light' ? 'dark' : 'light';
    get().setTheme(next);
  },

  setTextSize: (textSize) => {
    try {
      localStorage.setItem(STORAGE_KEYS.TEXT_SIZE, textSize);
    } catch {
      // ignore
    }
    set({ textSize });
  },

  setLangPrefs: (partial) => {
    const next = { ...get().langPrefs, ...partial };
    try {
      localStorage.setItem(STORAGE_KEYS.LANG_PREFS, JSON.stringify(next));
    } catch {
      // ignore
    }
    set({ langPrefs: next });
  },

  setRetentionEnabled: (enabled) => {
    try {
      localStorage.setItem(STORAGE_KEYS.RETENTION, enabled ? 'true' : 'false');
    } catch {
      // ignore
    }
    set({ retentionEnabled: enabled });
  },

  setSidebarCollapsed: (sidebarCollapsed) => set({ sidebarCollapsed }),
  setMobileDrawerOpen: (mobileDrawerOpen) => set({ mobileDrawerOpen }),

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
