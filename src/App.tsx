import React, { useEffect } from 'react';
import { HashRouter, Navigate, Route, Routes } from 'react-router-dom';
import { useAppStore } from './stores/appStore';
import { AppShell } from './components/layout/AppShell';
import { ToastContainer } from './components/ui/ToastContainer';
import { LandingPage } from './pages/LandingPage';
import { DashboardPage } from './pages/DashboardPage';
import { ScannerPage } from './pages/ScannerPage';
import { ResultsPage } from './pages/ResultsPage';
import { LinkInspectorPage } from './pages/LinkInspectorPage';
import { HistoryPage } from './pages/HistoryPage';
import { AwarenessPage } from './pages/AwarenessPage';
import { LanguageCentrePage } from './pages/LanguageCentrePage';
import { PrivacyPage } from './pages/PrivacyPage';
import { SettingsPage } from './pages/SettingsPage';
import { EvaluationPage } from './pages/EvaluationPage';
import { LoginPage, OnboardingPage, RegisterPage } from './pages/AuthPages';

const WorkspaceRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <AppShell>{children}</AppShell>
);

export const App: React.FC = () => {
  const { theme, textSize } = useAppStore();

  useEffect(() => {
    const root = document.documentElement;
    root.classList.toggle('dark', theme === 'dark');
  }, [theme]);

  useEffect(() => {
    const root = document.documentElement;
    root.classList.remove('text-scale-small', 'text-scale-medium', 'text-scale-large');
    root.classList.add(`text-scale-${textSize}`);
  }, [textSize]);

  return (
    <HashRouter>
      <Routes>
        <Route path="/" element={<LandingPage />} />
        <Route path="/index.html" element={<Navigate to="/" replace />} />

        <Route path="/dashboard" element={<WorkspaceRoute><DashboardPage /></WorkspaceRoute>} />
        <Route path="/dashboard.html" element={<Navigate to="/dashboard" replace />} />

        <Route path="/scanner" element={<WorkspaceRoute><ScannerPage /></WorkspaceRoute>} />
        <Route path="/scanner.html" element={<Navigate to="/scanner" replace />} />

        <Route path="/results" element={<WorkspaceRoute><ResultsPage /></WorkspaceRoute>} />
        <Route path="/results.html" element={<Navigate to="/results" replace />} />

        <Route path="/link-inspector" element={<WorkspaceRoute><LinkInspectorPage /></WorkspaceRoute>} />
        <Route path="/link-inspector.html" element={<Navigate to="/link-inspector" replace />} />

        <Route path="/history" element={<WorkspaceRoute><HistoryPage /></WorkspaceRoute>} />
        <Route path="/history.html" element={<Navigate to="/history" replace />} />

        <Route path="/awareness" element={<WorkspaceRoute><AwarenessPage /></WorkspaceRoute>} />
        <Route path="/awareness.html" element={<Navigate to="/awareness" replace />} />

        <Route path="/language-centre" element={<WorkspaceRoute><LanguageCentrePage /></WorkspaceRoute>} />
        <Route path="/language-centre.html" element={<Navigate to="/language-centre" replace />} />

        <Route path="/privacy" element={<WorkspaceRoute><PrivacyPage /></WorkspaceRoute>} />
        <Route path="/privacy.html" element={<Navigate to="/privacy" replace />} />

        <Route path="/settings" element={<WorkspaceRoute><SettingsPage /></WorkspaceRoute>} />
        <Route path="/settings.html" element={<Navigate to="/settings" replace />} />

        <Route path="/evaluation" element={<WorkspaceRoute><EvaluationPage /></WorkspaceRoute>} />

        <Route path="/login" element={<LoginPage />} />
        <Route path="/login.html" element={<Navigate to="/login" replace />} />

        <Route path="/register" element={<RegisterPage />} />
        <Route path="/register.html" element={<Navigate to="/register" replace />} />

        <Route path="/onboarding" element={<OnboardingPage />} />
        <Route path="/onboarding.html" element={<Navigate to="/onboarding" replace />} />

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
      <ToastContainer />
    </HashRouter>
  );
};

export default App;
