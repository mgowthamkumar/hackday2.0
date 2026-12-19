import React from 'react';
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom';
import {
  ArrowLeft,
  BookOpen,
  History,
  Home,
  Link2,
  Lock,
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

  const isHome = location.pathname === '/' || location.pathname === '/index.html';

  const pageTitleMap: Record<string, string> = {
    '/': t.nav.home,
    '/scanner': t.scanner.title,
    '/results': t.results.title,
    '/link-inspector': t.linkInspector.title,
    '/history': t.history.title,
    '/learn': t.learn.title,
    '/settings': t.settings.title,
  };
  const currentTitle = pageTitleMap[location.pathname] || t.app.name;

  const primaryTabs = [
    { to: '/', label: t.nav.home, icon: Home, end: true },
    { to: '/scanner', label: t.nav.scan, icon: ScanSearch, end: false },
    { to: '/history', label: t.nav.history, icon: History, end: false },
    { to: '/learn', label: t.nav.learn, icon: BookOpen, end: false },
    { to: '/settings', label: t.nav.settings, icon: Settings, end: false },
  ];

  const desktopSideLinks = [
    ...primaryTabs,
    { to: '/link-inspector', label: t.nav.linkInspector, icon: Link2, end: false },
  ];

  const toggleQuickTheme = () => {
    setTheme(theme === 'dark' ? 'light' : 'dark');
  };

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-ink)]">
      <div className="flex min-h-screen">
        {/* Compact Desktop Left Sidebar */}
        <aside className="hidden md:flex md:w-64 md:shrink-0 md:flex-col md:sticky md:top-0 md:h-screen border-r border-[var(--border-subtle)] bg-slate-900 text-slate-100">
          <div className="flex h-16 items-center gap-3 border-b border-slate-800 px-5">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-blue-600 to-blue-800 text-white shadow-sm">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div className="min-w-0">
              <div className="truncate text-base font-bold tracking-tight text-white">
                {t.app.name}
              </div>
              <div className="truncate text-[11px] font-medium text-slate-400">
                {t.app.tagline}
              </div>
            </div>
          </div>

          <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4" aria-label="Main navigation">
            {desktopSideLinks.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) =>
                    `flex min-h-[44px] items-center gap-3 rounded-xl px-3.5 py-2.5 text-sm font-medium transition ${
                      isActive
                        ? 'bg-blue-600 text-white shadow-sm'
                        : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                    }`
                  }
                >
                  <Icon className="h-5 w-5 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </NavLink>
              );
            })}
          </nav>

          <div className="border-t border-slate-800 p-4">
            <div className="rounded-xl border border-slate-800 bg-slate-800/60 p-3.5">
              <div className="flex items-center gap-2 text-xs font-semibold text-emerald-400">
                <Lock className="h-4 w-4 shrink-0" />
                <span>{t.app.onDeviceBadge}</span>
              </div>
              <div className="mt-1.5 flex items-center gap-1.5 text-[11px] text-slate-400">
                <span
                  className={`h-2 w-2 rounded-full ${
                    onnx.status === 'ready'
                      ? 'bg-emerald-400'
                      : onnx.status === 'error'
                        ? 'bg-red-400'
                        : 'animate-pulse bg-amber-400'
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
        <div className="flex min-w-0 flex-1 flex-col pb-24 md:pb-8">
          {/* Top Navigation Bar */}
          <header className="sticky top-0 z-30 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]/90 px-4 py-3 backdrop-blur-md md:px-8">
            <div className="mx-auto flex max-w-5xl items-center justify-between gap-2">
              <div className="flex min-w-0 items-center gap-2">
                {!isHome ? (
                  <>
                    <button
                      type="button"
                      onClick={() => navigate(-1)}
                      aria-label={t.app.back}
                      className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-1.5 text-xs font-semibold text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)]"
                    >
                      <ArrowLeft className="h-4 w-4" />
                      <span>{t.app.back}</span>
                    </button>
                    <Link
                      to="/"
                      aria-label={t.app.home}
                      className="inline-flex min-h-[38px] items-center gap-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-xs font-semibold text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)] md:hidden"
                    >
                      <Home className="h-4 w-4" />
                    </Link>
                  </>
                ) : (
                  <div className="flex items-center gap-2.5 md:hidden">
                    <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-slate-900 text-white">
                      <ShieldCheck className="h-5 w-5 text-blue-400" />
                    </div>
                    <span className="text-base font-bold tracking-tight text-[var(--text-ink)]">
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
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-800/60 dark:bg-emerald-950/40 dark:text-emerald-300'
                      : 'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-800/60 dark:bg-amber-950/40 dark:text-amber-300'
                  }`}
                >
                  {!isOnline && <WifiOff className="h-3.5 w-3.5" />}
                  <span>{isOnline ? t.app.onlineBadge : t.app.offlineBadge}</span>
                </div>

                <button
                  type="button"
                  onClick={toggleQuickTheme}
                  aria-label="Toggle theme"
                  className="inline-flex min-h-[38px] items-center justify-center rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2.5 text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)]"
                >
                  {theme === 'dark' ? (
                    <Sun className="h-4 w-4 text-amber-400" />
                  ) : (
                    <Moon className="h-4 w-4 text-slate-700" />
                  )}
                </button>

                {/* Persistent 3-Language Switcher */}
                <div
                  role="group"
                  aria-label="Interface language"
                  className="inline-flex rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-1"
                >
                  {LANG_OPTIONS.map((opt) => (
                    <button
                      key={opt.code}
                      type="button"
                      onClick={() => setUiLang(opt.code)}
                      className={`min-h-[32px] rounded-lg px-2.5 py-1 text-xs font-semibold transition ${
                        uiLang === opt.code
                          ? 'bg-slate-900 text-white dark:bg-blue-600'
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
            <div className="border-b border-amber-200 bg-amber-50 px-4 py-2.5 text-xs text-amber-900 dark:border-amber-800/50 dark:bg-amber-950/50 dark:text-amber-200 md:px-8">
              <div className="mx-auto flex max-w-5xl items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <WifiOff className="h-4 w-4 shrink-0" />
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
                    className="shrink-0 rounded-lg bg-amber-200/70 px-2.5 py-1 font-semibold hover:bg-amber-200 dark:bg-amber-800/60"
                  >
                    {t.app.retryModel}
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Main Content Area */}
          <main className="mx-auto w-full max-w-5xl flex-1 px-4 py-6 sm:px-6 md:px-8">
            {children}
          </main>
        </div>
      </div>

      {/* Smartphone Bottom Navigation (5 Clear Tabs) */}
      <nav
        aria-label="Bottom navigation"
        className="fixed bottom-0 left-0 right-0 z-40 grid grid-cols-5 border-t border-[var(--border-subtle)] bg-[var(--bg-surface)]/95 px-1 py-1.5 backdrop-blur-md md:hidden"
      >
        {primaryTabs.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `flex min-h-[50px] flex-col items-center justify-center gap-0.5 rounded-xl px-1 py-1 text-[11px] font-semibold transition ${
                  isActive
                    ? 'bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300'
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
