import React, { useEffect } from 'react';
import { HashRouter, Navigate, Route, Routes, useNavigate } from 'react-router-dom';
import { useAppStore } from './stores/appStore';
import {
  clearShareIntentParamsFromUrl,
  extractShareIntentFromWindow,
} from './services/smsImportService';
import { AppShell } from './components/layout/AppShell';
import { ToastContainer } from './components/ui/ToastContainer';
import { HomePage } from './pages/HomePage';
import { ScannerPage } from './pages/ScannerPage';
import { ResultsPage } from './pages/ResultsPage';
import { LinkInspectorPage } from './pages/LinkInspectorPage';
import { HistoryPage } from './pages/HistoryPage';
import { LearnPage } from './pages/LearnPage';
import { SettingsPage } from './pages/SettingsPage';

export const PENDING_IMPORT_STORAGE_KEY = 'loanshield_pending_sms_import';

const ShareIntentListener: React.FC = () => {
  const navigate = useNavigate();

  useEffect(() => {
    const incoming = extractShareIntentFromWindow();
    if (!incoming) return;
    try {
      sessionStorage.setItem(PENDING_IMPORT_STORAGE_KEY, JSON.stringify(incoming));
    } catch {
      // ignore storage quota errors
    }
    clearShareIntentParamsFromUrl();
    navigate('/scanner', { replace: true });
  }, [navigate]);

  return null;
};

export const App: React.FC = () => {
  const { theme, textSize, reducedMotion, uiLang } = useAppStore();

  useEffect(() => {
    const root = document.documentElement;
    const applyResolvedTheme = () => {
      const prefersDark =
        typeof window !== 'undefined' &&
        window.matchMedia('(prefers-color-scheme: dark)').matches;
      const shouldBeDark = theme === 'dark' || (theme === 'system' && prefersDark);
      root.classList.toggle('dark', shouldBeDark);
    };

    applyResolvedTheme();
    if (theme !== 'system') return;

    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    mq.addEventListener('change', applyResolvedTheme);
    return () => mq.removeEventListener('change', applyResolvedTheme);
  }, [theme]);

  useEffect(() => {
    const root = document.documentElement;
    root.classList.remove(
      'text-scale-small',
      'text-scale-medium',
      'text-scale-large',
      'text-scale-xlarge'
    );
    root.classList.add(`text-scale-${textSize}`);
  }, [textSize]);

  useEffect(() => {
    document.documentElement.classList.toggle('reduce-motion', reducedMotion);
  }, [reducedMotion]);

  useEffect(() => {
    document.documentElement.lang = uiLang;
  }, [uiLang]);

  return (
    <HashRouter>
      <ShareIntentListener />
      <AppShell>
        <Routes>
          <Route path="/" element={<HomePage />} />
          <Route path="/index.html" element={<Navigate to="/" replace />} />
          <Route path="/dashboard" element={<Navigate to="/" replace />} />
          <Route path="/dashboard.html" element={<Navigate to="/" replace />} />

          <Route path="/scanner" element={<ScannerPage />} />
          <Route path="/scanner.html" element={<Navigate to="/scanner" replace />} />

          <Route path="/results" element={<ResultsPage />} />
          <Route path="/results.html" element={<Navigate to="/results" replace />} />

          <Route path="/link-inspector" element={<LinkInspectorPage />} />
          <Route path="/link-inspector.html" element={<Navigate to="/link-inspector" replace />} />

          <Route path="/history" element={<HistoryPage />} />
          <Route path="/history.html" element={<Navigate to="/history" replace />} />

          <Route path="/learn" element={<LearnPage />} />
          <Route path="/awareness" element={<Navigate to="/learn" replace />} />
          <Route path="/awareness.html" element={<Navigate to="/learn" replace />} />

          <Route path="/settings" element={<SettingsPage />} />
          <Route path="/settings.html" element={<Navigate to="/settings" replace />} />
          <Route path="/privacy" element={<Navigate to="/settings" replace />} />
          <Route path="/privacy.html" element={<Navigate to="/settings" replace />} />
          <Route path="/language-centre" element={<Navigate to="/settings" replace />} />
          <Route path="/language-centre.html" element={<Navigate to="/settings" replace />} />

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </AppShell>
      <ToastContainer />
    </HashRouter>
  );
};

export default App;
