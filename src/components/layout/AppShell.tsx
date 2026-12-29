import React, { useEffect, useState } from 'react';
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom';
import {
  ArrowLeft,
  BookOpen,
  History,
  Home,
  Link2,
  Loader2,
  Lock,
  MessageSquare,
  Moon,
  ScanSearch,
  Settings,
  ShieldCheck,
  Sun,
  WifiOff,
} from 'lucide-react';
import { useTranslation } from '../../i18n/useTranslation';
import { useOnlineStatus } from '../../hooks/useOnlineStatus';
import { useOnnxStatus } from '../../hooks/useOnnxStatus';
import { useAppStore } from '../../stores/appStore';
import { UILanguage } from '../../types/analysis';
import { getIntegrationConfig } from '../../integrations/apiClient';
import {
  probeBackendHealthOnce,
  subscribeBackendStatus,
  type BackendStatusSnapshot,
} from '../../integrations/backendStatus';
import { InstallAppNavButton } from '../ui/InstallAppPrompt';

const LANG_OPTIONS: { code: UILanguage; label: string }[] = [
  { code: 'en', label: 'English' },
  { code: 'ta', label: 'தமிழ்' },
  { code: 'hi', label: 'हिन्दी' },
];

export const AppShell: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { t, uiLang, setUiLang } = useTranslation();
  const isOnline = useOnlineStatus();
  const onnx = useOnnxStatus(true);
  const { theme, setTheme } = useAppStore();
  const location = useLocation();
  const navigate = useNavigate();
  const [backendStatus, setBackendStatus] = useState<BackendStatusSnapshot>({
    status: 'unknown',
    attempt: 0,
    lastUpdatedAt: 0,
    lastError: null,
  });

  useEffect(() => subscribeBackendStatus(setBackendStatus), []);

  const handleRetryBackend = () => {
    try {
      const cfg = getIntegrationConfig();
      if (cfg.coreApiUrl) {
        void probeBackendHealthOnce(cfg.coreApiUrl);
      }
    } catch {
      // ignore invalid config
    }
  };

  const isHome = location.pathname === '/' || location.pathname === '/index.html';

  const pageTitleMap: Record<string, string> = {
    '/': t.nav.home,
    '/scanner': t.scanner.title,
    '/results': t.results.title,
    '/link-inspector': t.linkInspector.title,
    '/history': t.history.title,
    '/real-messages': t.realMessages.title,
    '/demo-messages': t.demoMessages.pageTitle,
    '/login': t.auth.pageTitle,
    '/learn': t.learn.title,
    '/settings': t.settings.title,
  };
  const currentTitle = pageTitleMap[location.pathname] || t.app.name;

  const mobileBottomTabs = [
    { to: '/', label: t.nav.home, icon: Home, end: true },
    { to: '/scanner', label: t.nav.scan, icon: ScanSearch, end: false },
    { to: '/history', label: t.nav.history, icon: History, end: false },
    { to: '/real-messages', label: t.realMessages.tabMessages, icon: MessageSquare, end: false },
    { to: '/settings', label: t.nav.settings, icon: Settings, end: false },
  ];

  const desktopSideLinks = [
    { to: '/', label: t.nav.home, icon: Home, end: true },
    { to: '/scanner', label: t.nav.scan, icon: ScanSearch, end: false },
    { to: '/history', label: t.nav.history, icon: History, end: false },
    { to: '/real-messages', label: t.nav.realMessageAnalyzer, icon: MessageSquare, end: false },
    { to: '/learn', label: t.nav.learn, icon: BookOpen, end: false },
    { to: '/settings', label: t.nav.settings, icon: Settings, end: false },
    { to: '/link-inspector', label: t.nav.linkInspector, icon: Link2, end: false },
  ];

  const toggleQuickTheme = () => {
    setTheme(theme === 'dark' ? 'light' : 'dark');
  };

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-ink)]">
      <div className="flex min-h-screen">
        {/* Compact Desktop Left Sidebar (Original Warm Ivory & Sage Identity) */}
        <aside className="hidden md:flex md:w-60 md:shrink-0 md:flex-col md:sticky md:top-0 md:h-screen border-r border-[var(--border-subtle)] bg-[var(--bg-surface)]">
          <div className="flex h-16 items-center gap-3 border-b border-[var(--border-subtle)] px-5">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-[#5A3E2B] text-[#F8F6EF] shadow-sm">
              <ShieldCheck className="h-5 w-5 text-[#87A96B]" />
            </div>
            <div className="min-w-0">
              <div className="truncate font-editorial text-lg font-bold leading-tight text-[#5A3E2B] dark:text-[#F8F6EF]">
                {t.app.name}
              </div>
              <div className="truncate text-[11px] font-medium text-[var(--text-muted)]">
                {t.app.tagline}
              </div>
            </div>
          </div>

          <nav className="flex-1 space-y-1.5 overflow-y-auto px-3 py-4" aria-label="Main navigation">
            {desktopSideLinks.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) =>
                    `flex min-h-[46px] items-center gap-3 rounded-xl px-3.5 py-2.5 text-sm font-semibold transition ${
                      isActive
                        ? 'bg-[#DCE5D2] text-[#252A22] shadow-sm dark:bg-[#87A96B]/22 dark:text-[#F8F6EF]'
                        : 'text-[var(--text-muted)] hover:bg-[var(--bg-cream)]/70 hover:text-[var(--text-ink)]'
                    }`
                  }
                >
                  <Icon className="h-5 w-5 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </NavLink>
              );
            })}
          </nav>

          <div className="border-t border-[var(--border-subtle)] p-4">
            <InstallAppNavButton variant="sidebar" />
            <div className="rounded-xl bg-[var(--bg-cream)]/75 p-3.5">
              <div className="flex items-center gap-2 text-xs font-semibold text-[#425831] dark:text-[#A8C48E]">
                <Lock className="h-4 w-4 shrink-0" />
                <span>{t.app.onDeviceBadge}</span>
              </div>
              <div className="mt-1.5 flex items-center gap-1.5 text-[11px] text-[var(--text-muted)]">
                <span
                  className={`h-2 w-2 rounded-full ${
                    onnx.status === 'ready'
                      ? 'bg-[#87A96B]'
                      : onnx.status === 'error'
                        ? 'bg-[#C7473B]'
                        : 'animate-pulse bg-[#D5851F]'
                  }`}
                />
                <span>
                  {onnx.status === 'ready'
                    ? `${t.app.modelReady} (${onnx.metadata?.model_version || 'ONNX'})`
                    : onnx.status === 'error'
                      ? t.app.modelError
                      : t.app.modelLoading}
                </span>
              </div>
            </div>
          </div>
        </aside>

        {/* Main Column */}
        <div className="flex min-w-0 flex-1 flex-col pb-24 md:pb-6">
          {/* Top Navigation Bar */}
          <header className="sticky top-0 z-30 border-b border-[var(--border-subtle)] bg-[var(--bg-canvas)]/95 px-4 py-3 backdrop-blur-md md:px-8">
            <div className="mx-auto flex max-w-4xl items-center justify-between gap-2">
              <div className="flex min-w-0 items-center gap-2">
                {!isHome ? (
                  <>
                    <button
                      type="button"
                      onClick={() => navigate(-1)}
                      aria-label={t.app.back}
                      className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-semibold text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)]"
                    >
                      <ArrowLeft className="h-4 w-4" />
                      <span>{t.app.back}</span>
                    </button>
                    <Link
                      to="/"
                      aria-label={t.app.home}
                      className="inline-flex min-h-[40px] items-center gap-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs font-semibold text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)] md:hidden"
                    >
                      <Home className="h-4 w-4" />
                    </Link>
                  </>
                ) : (
                  <div className="flex items-center gap-2.5 md:hidden">
                    <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#5A3E2B] text-[#F8F6EF]">
                      <ShieldCheck className="h-5 w-5 text-[#87A96B]" />
                    </div>
                    <span className="font-editorial text-lg font-bold text-[#5A3E2B] dark:text-[#F8F6EF]">
                      {t.app.name}
                    </span>
                  </div>
                )}

                <span className="hidden truncate text-sm font-semibold text-[var(--text-ink)] sm:inline md:ml-1">
                  {currentTitle}
                </span>
              </div>

              <div className="flex items-center gap-2">
                <div
                  className={`hidden items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium sm:inline-flex ${
                    isOnline
                      ? 'border-[#87A96B]/40 bg-[#DCE5D2]/70 text-[#304024] dark:bg-[#87A96B]/18 dark:text-[#C5D5B4]'
                      : 'border-[#D5851F]/40 bg-[#D5851F]/15 text-[#8F5309] dark:text-[#F1AC4D]'
                  }`}
                >
                  {!isOnline && <WifiOff className="h-3.5 w-3.5" />}
                  <span>{isOnline ? t.app.onlineBadge : t.app.offlineBadge}</span>
                </div>

                <InstallAppNavButton variant="header" />

                <button
                  type="button"
                  onClick={toggleQuickTheme}
                  aria-label="Toggle theme"
                  className="inline-flex min-h-[38px] items-center justify-center rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)]"
                >
                  {theme === 'dark' ? (
                    <Sun className="h-4 w-4 text-[#D5851F]" />
                  ) : (
                    <Moon className="h-4 w-4 text-[#5A3E2B]" />
                  )}
                </button>

                {/* Persistent 3-Language Switcher */}
                <div
                  role="group"
                  aria-label="Interface language"
                  className="inline-flex rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1"
                >
                  {LANG_OPTIONS.map((opt) => (
                    <button
                      key={opt.code}
                      type="button"
                      onClick={() => setUiLang(opt.code)}
                      className={`min-h-[34px] rounded-lg px-2.5 py-1 text-xs font-semibold transition ${
                        uiLang === opt.code
                          ? 'bg-[#5A3E2B] text-[#F8F6EF]'
                          : 'text-[var(--text-muted)] hover:text-[var(--text-ink)]'
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </header>

          {/* Graceful Offline Notification Banner */}
          {!isOnline && (
            <div className="border-b border-[#D5851F]/35 bg-[#D5851F]/12 px-4 py-2.5 text-xs text-[#704006] dark:bg-[#D5851F]/20 dark:text-[#F7E7CE] md:px-8">
              <div className="mx-auto flex max-w-4xl items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <WifiOff className="h-4 w-4 shrink-0 text-[#D5851F]" />
                  <span>
                    <strong>{t.app.offlineBannerTitle}:</strong>{' '}
                    {onnx.status === 'ready'
                      ? t.app.offlineBannerReady
                      : t.app.offlineBannerLoading}
                  </span>
                </div>
                {onnx.status === 'error' && (
                  <button
                    type="button"
                    onClick={() => onnx.retry()}
                    className="shrink-0 rounded-lg bg-[#5A3E2B] px-2.5 py-1 font-semibold text-[#F8F6EF]"
                  >
                    {t.app.retryModel}
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Subtle Reactive Backend Cold-Start Banner (shown only when a backend call is waking/down) */}
          {isOnline && (backendStatus.status === 'waking' || backendStatus.status === 'unavailable') && (
            <div
              role="status"
              className="border-b border-[#D5851F]/35 bg-[#D5851F]/12 px-4 py-2.5 text-xs text-[#704006] dark:bg-[#D5851F]/20 dark:text-[#F7E7CE] md:px-8"
            >
              <div className="mx-auto flex max-w-4xl items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  {backendStatus.status === 'waking' ? (
                    <Loader2 className="h-4 w-4 shrink-0 animate-spin text-[#D5851F]" />
                  ) : (
                    <WifiOff className="h-4 w-4 shrink-0 text-[#D5851F]" />
                  )}
                  <span>
                    {backendStatus.status === 'waking'
                      ? 'Backend service is waking up (Render cold start). Your session is safe — data will load automatically.'
                      : backendStatus.lastError || 'Backend service is temporarily unavailable. Your session stays active.'}
                  </span>
                </div>
                {backendStatus.status === 'unavailable' && (
                  <button
                    type="button"
                    onClick={handleRetryBackend}
                    className="shrink-0 rounded-lg bg-[#5A3E2B] px-2.5 py-1 font-semibold text-[#F8F6EF]"
                  >
                    Retry
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Main Content Area */}
          <main className="mx-auto w-full max-w-4xl flex-1 px-4 py-6 sm:px-6 md:px-8">
            {children}
          </main>
        </div>
      </div>

      {/* Smartphone Bottom Navigation (5 Clear Tabs) */}
      <nav
        aria-label="Bottom navigation"
        className="fixed bottom-0 left-0 right-0 z-40 grid grid-cols-5 border-t border-[var(--border-subtle)] bg-[var(--bg-surface)]/95 px-1 py-1.5 backdrop-blur-md md:hidden"
      >
        {mobileBottomTabs.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `flex min-h-[52px] flex-col items-center justify-center gap-0.5 rounded-xl px-1 py-1 text-[11px] font-semibold transition ${
                  isActive
                    ? 'bg-[#DCE5D2]/80 text-[#252A22] dark:bg-[#87A96B]/22 dark:text-[#F8F6EF]'
                    : 'text-[var(--text-muted)]'
                }`
              }
            >
              <Icon className="h-5 w-5" />
              <span className="truncate max-w-full">{item.label}</span>
            </NavLink>
          );
        })}
      </nav>
    </div>
  );
};
