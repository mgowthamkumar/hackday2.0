import React, { useEffect } from 'react';
import { HashRouter, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import { Loader2 } from 'lucide-react';
import { useAppStore } from './stores/appStore';
import { useTranslation } from './i18n/useTranslation';
import {
  clearShareIntentParamsFromUrl,
  extractShareIntentFromWindow,
  ImportedSmsPayload,
} from './services/smsImportService';
import {
  initNativeAndroidShareListener,
  PENDING_IMPORT_STORAGE_KEY,
  persistPendingShareForRecovery,
  registerAndroidBackHandler,
} from './services/androidShareBridge';
import { AppShell } from './components/layout/AppShell';
import { ToastContainer } from './components/ui/ToastContainer';
import { InstallAppPrompt } from './components/ui/InstallAppPrompt';
import { HomePage } from './pages/HomePage';
import { ScannerPage } from './pages/ScannerPage';
import { ResultsPage } from './pages/ResultsPage';
import { LinkInspectorPage } from './pages/LinkInspectorPage';
import { HistoryPage } from './pages/HistoryPage';
import { LearnPage } from './pages/LearnPage';
import { SettingsPage } from './pages/SettingsPage';
import { RealMessagesPage } from './pages/RealMessagesPage';
import { DemoMessagesPage } from './pages/DemoMessagesPage';
import { LoginPage } from './pages/LoginPage';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ProtectedRoute } from './components/auth/ProtectedRoute';

const OAuthCallbackGate: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { isOAuthCallbackPending } = useAuth();
  const { t } = useTranslation();

  // Wait for Google OAuth callback exchange BEFORE mounting HashRouter so the
  // catch-all "*" route cannot overwrite #access_token=... before AuthContext reads it.
  if (isOAuthCallbackPending) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-[var(--bg-canvas)] p-6 text-center">
        <Loader2 className="h-7 w-7 animate-spin text-[#87A96B]" />
        <p className="text-sm font-medium text-[var(--text-muted)]">{t.auth.restoringSession}</p>
      </div>
    );
  }

  return <>{children}</>;
};

export { PENDING_IMPORT_STORAGE_KEY };

export const ANDROID_SHARE_EVENT_NAME = 'loanshield:android-share';

const ShareIntentListener: React.FC = () => {
  const navigate = useNavigate();
  const location = useLocation();

  useEffect(() => {
    const dispatchImportedShare = (incoming: ImportedSmsPayload) => {
      persistPendingShareForRecovery(incoming);
      window.dispatchEvent(new CustomEvent(ANDROID_SHARE_EVENT_NAME, { detail: incoming }));
      navigate('/scanner', { replace: true });
    };

    const webShare = extractShareIntentFromWindow();
    if (webShare) {
      clearShareIntentParamsFromUrl();
      dispatchImportedShare(webShare);
    }

    let cleanupNative: (() => void) | undefined;
    initNativeAndroidShareListener((nativeShare) => {
      dispatchImportedShare(nativeShare);
    }).then((cleanup) => {
      cleanupNative = cleanup;
    });

    return () => {
      cleanupNative?.();
    };
  }, [navigate]);

  useEffect(() => {
    return registerAndroidBackHandler(() => {
      if (location.pathname !== '/') {
        navigate(-1);
        return true;
      }
      return false;
    });
  }, [location.pathname, navigate]);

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
    <AuthProvider>
      <OAuthCallbackGate>
        <HashRouter>
          <ShareIntentListener />
          <AppShell>
            <Routes>
              <Route path="/" element={<HomePage />} />
              <Route path="/index.html" element={<Navigate to="/" replace />} />
              <Route path="/dashboard" element={<Navigate to="/" replace />} />
              <Route path="/dashboard.html" element={<Navigate to="/" replace />} />

              <Route path="/login" element={<LoginPage />} />
              <Route path="/demo-messages" element={<DemoMessagesPage />} />

              <Route path="/scanner" element={<ScannerPage />} />
              <Route path="/scanner.html" element={<Navigate to="/scanner" replace />} />

              <Route path="/results" element={<ResultsPage />} />
              <Route path="/results.html" element={<Navigate to="/results" replace />} />

              <Route path="/link-inspector" element={<LinkInspectorPage />} />
              <Route path="/link-inspector.html" element={<Navigate to="/link-inspector" replace />} />

              <Route path="/history" element={<HistoryPage />} />
              <Route path="/history.html" element={<Navigate to="/history" replace />} />

              <Route
                path="/real-messages"
                element={
                  <ProtectedRoute>
                    <RealMessagesPage />
                  </ProtectedRoute>
                }
              />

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
          <InstallAppPrompt />
          <ToastContainer />
        </HashRouter>
      </OAuthCallbackGate>
    </AuthProvider>
  );
};

export default App;
