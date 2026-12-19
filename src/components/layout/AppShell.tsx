import React, { useEffect, useRef, useState } from 'react';
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import {
  Activity,
  BarChart3,
  BookOpen,
  ChevronLeft,
  ChevronRight,
  Cpu,
  FileSearch,
  Globe2,
  History,
  Home,
  LayoutDashboard,
  Link2,
  Lock,
  Menu,
  Moon,
  ScanSearch,
  Settings,
  ShieldCheck,
  Sparkles,
  Sun,
  User,
  WifiOff,
  X,
} from 'lucide-react';
import { useAppStore } from '../../stores/appStore';
import { useOnlineStatus } from '../../hooks/useOnlineStatus';

interface NavItem {
  to: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  group: 'workspace' | 'knowledge' | 'system';
}

const NAV_ITEMS: NavItem[] = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard, group: 'workspace' },
  { to: '/scanner', label: 'Message Scanner', icon: ScanSearch, group: 'workspace' },
  { to: '/results', label: 'Analysis Results', icon: FileSearch, group: 'workspace' },
  { to: '/link-inspector', label: 'Link Inspector', icon: Link2, group: 'workspace' },
  { to: '/history', label: 'Detection History', icon: History, group: 'workspace' },
  { to: '/awareness', label: 'Fraud Awareness', icon: BookOpen, group: 'knowledge' },
  { to: '/language-centre', label: 'Language Centre', icon: Globe2, group: 'knowledge' },
  { to: '/privacy', label: 'Privacy Centre', icon: Lock, group: 'knowledge' },
  { to: '/evaluation', label: 'Model Evaluation', icon: BarChart3, group: 'system' },
  { to: '/settings', label: 'Settings & Help', icon: Settings, group: 'system' },
];

const ROUTE_TITLES: Record<string, string> = {
  '/dashboard': 'Dashboard',
  '/scanner': 'Message Scanner',
  '/results': 'AI Analysis Results',
  '/link-inspector': 'Link Inspector',
  '/history': 'Detection History',
  '/awareness': 'Fraud Awareness Centre',
  '/language-centre': 'Regional Language Centre',
  '/privacy': 'Privacy Centre',
  '/evaluation': 'Model Evaluation',
  '/settings': 'Settings & Help',
};

export const AppShell: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const {
    theme,
    toggleTheme,
    langPrefs,
    setLangPrefs,
    sidebarCollapsed,
    setSidebarCollapsed,
    mobileDrawerOpen,
    setMobileDrawerOpen,
  } = useAppStore();
  const isOnline = useOnlineStatus();
  const location = useLocation();
  const navigate = useNavigate();
  const [profileOpen, setProfileOpen] = useState(false);
  const profileRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setMobileDrawerOpen(false);
    setProfileOpen(false);
  }, [location.pathname, setMobileDrawerOpen]);

  useEffect(() => {
    const onOutside = (e: MouseEvent) => {
      if (profileRef.current && !profileRef.current.contains(e.target as Node)) {
        setProfileOpen(false);
      }
    };
    document.addEventListener('mousedown', onOutside);
    return () => document.removeEventListener('mousedown', onOutside);
  }, []);

  const currentTitle =
    ROUTE_TITLES[location.pathname] ||
    (location.pathname.startsWith('/results') ? 'AI Analysis Results' : 'Workspace');

  const renderNavGroup = (group: NavItem['group'], heading: string, compact: boolean) => {
    const items = NAV_ITEMS.filter((i) => i.group === group);
    return (
      <div className="space-y-1">
        {!compact && (
          <div className="px-3 pb-1 pt-2 font-technical text-[10px] font-semibold uppercase tracking-[0.14em] text-[var(--text-muted)]">
            {heading}
          </div>
        )}
        {items.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              title={compact ? item.label : undefined}
              className={({ isActive }) =>
                `group flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition-all ${
                  isActive
                    ? 'bg-[#DCE5D2] text-[#242B23] shadow-sm dark:bg-[#87A96B]/20 dark:text-[#F5F0E6]'
                    : 'text-[var(--text-muted)] hover:bg-[var(--bg-cream)]/70 hover:text-[var(--text-ink)]'
                } ${compact ? 'justify-center px-2' : ''}`
              }
            >
              <Icon className="h-[18px] w-[18px] shrink-0" />
              {!compact && <span className="truncate">{item.label}</span>}
            </NavLink>
          );
        })}
      </div>
    );
  };

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-ink)] paper-grain">
      <div className="flex min-h-screen">
        {/* Desktop Collapsible Sidebar */}
        <aside
          className={`hidden md:flex md:flex-col md:sticky md:top-0 md:h-screen border-r border-[var(--border-subtle)] bg-[var(--bg-surface)]/95 backdrop-blur-md transition-all duration-200 ${
            sidebarCollapsed ? 'w-[76px]' : 'w-[256px]'
          }`}
        >
          <div className="flex h-16 items-center justify-between border-b border-[var(--border-subtle)] px-4">
            <Link to="/" className="flex items-center gap-2.5 overflow-hidden">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-[#5A3E2B] text-[#F5F0E6] shadow-sm">
                <ShieldCheck className="h-5 w-5 text-[#87A96B]" />
              </div>
              {!sidebarCollapsed && (
                <div className="leading-tight">
                  <div className="font-editorial text-base font-bold tracking-tight text-[var(--text-ink)]">
                    LoanShield AI
                  </div>
                  <div className="font-technical text-[10px] text-[var(--text-muted)]">
                    On-Device Guard
                  </div>
                </div>
              )}
            </Link>
            <button
              type="button"
              onClick={() => setSidebarCollapsed(!sidebarCollapsed)}
              aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)]"
            >
              {sidebarCollapsed ? (
                <ChevronRight className="h-4 w-4" />
              ) : (
                <ChevronLeft className="h-4 w-4" />
              )}
            </button>
          </div>

          <nav className="flex-1 space-y-4 overflow-y-auto px-3 py-4" aria-label="Main navigation">
            {renderNavGroup('workspace', 'Detection', sidebarCollapsed)}
            {renderNavGroup('knowledge', 'Education & Trust', sidebarCollapsed)}
            {renderNavGroup('system', 'Evaluation & Setup', sidebarCollapsed)}
          </nav>

          <div className="border-t border-[var(--border-subtle)] p-3">
            {sidebarCollapsed ? (
              <Link
                to="/"
                title="Landing Home"
                className="flex items-center justify-center rounded-xl p-2.5 text-[var(--text-muted)] hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)]"
              >
                <Home className="h-4 w-4" />
              </Link>
            ) : (
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-cream)]/60 p-3">
                <div className="flex items-center gap-2 text-xs font-semibold text-[#425831] dark:text-[#A6BE8F]">
                  <Cpu className="h-3.5 w-3.5" />
                  <span>Local Inference Ready</span>
                </div>
                <p className="mt-1 text-[11px] leading-snug text-[var(--text-muted)]">
                  Messages stay in your browser. Links are never opened.
                </p>
                <Link
                  to="/"
                  className="mt-2.5 inline-flex items-center gap-1 text-[11px] font-medium text-[#5A3E2B] hover:underline dark:text-[#D8C7AE]"
                >
                  <Home className="h-3 w-3" />
                  Editorial Home
                </Link>
              </div>
            )}
          </div>
        </aside>

        {/* Mobile Drawer */}
        <AnimatePresence>
          {mobileDrawerOpen && (
            <div className="fixed inset-0 z-50 md:hidden">
              <motion.div
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                className="fixed inset-0 bg-[#242B23]/55 backdrop-blur-sm"
                onClick={() => setMobileDrawerOpen(false)}
              />
              <motion.aside
                initial={{ x: -280 }}
                animate={{ x: 0 }}
                exit={{ x: -280 }}
                transition={{ type: 'spring', damping: 28, stiffness: 320 }}
                className="relative z-10 flex h-full w-72 flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-surface)]"
              >
                <div className="flex h-16 items-center justify-between border-b border-[var(--border-subtle)] px-4">
                  <Link to="/" className="flex items-center gap-2.5">
                    <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#5A3E2B] text-[#F5F0E6]">
                      <ShieldCheck className="h-5 w-5 text-[#87A96B]" />
                    </div>
                    <span className="font-editorial text-base font-bold">LoanShield AI</span>
                  </Link>
                  <button
                    type="button"
                    onClick={() => setMobileDrawerOpen(false)}
                    aria-label="Close menu"
                    className="rounded-lg p-1.5 text-[var(--text-muted)]"
                  >
                    <X className="h-5 w-5" />
                  </button>
                </div>
                <nav className="flex-1 space-y-4 overflow-y-auto px-3 py-4">
                  {renderNavGroup('workspace', 'Detection', false)}
                  {renderNavGroup('knowledge', 'Education & Trust', false)}
                  {renderNavGroup('system', 'Evaluation & Setup', false)}
                </nav>
              </motion.aside>
            </div>
          )}
        </AnimatePresence>

        {/* Main Column */}
        <div className="flex min-w-0 flex-1 flex-col pb-20 md:pb-0">
          {/* Minimal Top Navigation Bar */}
          <header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-[var(--border-subtle)] bg-[var(--bg-canvas)]/88 px-4 backdrop-blur-md md:px-8">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => setMobileDrawerOpen(true)}
                aria-label="Open navigation menu"
                className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2 text-[var(--text-ink)] md:hidden"
              >
                <Menu className="h-4 w-4" />
              </button>
              <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm">
                <Link
                  to="/"
                  className="hidden text-[var(--text-muted)] transition hover:text-[var(--text-ink)] sm:inline"
                >
                  LoanShield AI
                </Link>
                <span className="hidden text-[var(--text-muted)] sm:inline">/</span>
                <span className="font-medium text-[var(--text-ink)]">{currentTitle}</span>
              </nav>
            </div>

            <div className="flex items-center gap-2 sm:gap-3">
              {/* Local processing & network status */}
              <div
                className={`hidden items-center gap-1.5 rounded-full border px-3 py-1 font-technical text-[11px] font-medium lg:inline-flex ${
                  isOnline
                    ? 'border-[#87A96B]/40 bg-[#DCE5D2]/60 text-[#304024] dark:bg-[#87A96B]/15 dark:text-[#C5D5B4]'
                    : 'border-[#D5851F]/40 bg-[#D5851F]/15 text-[#9B5D0E] dark:text-[#F1AC4D]'
                }`}
                title="Analysis runs locally on your device"
              >
                {isOnline ? (
                  <Activity className="h-3 w-3 text-[#6E8F53]" />
                ) : (
                  <WifiOff className="h-3 w-3 text-[#D5851F]" />
                )}
                <span>{isOnline ? 'On-Device · Ready' : 'Offline · Ready'}</span>
              </div>

              {/* Language selector */}
              <label className="sr-only" htmlFor="topbar-lang-select">
                Explanation language
              </label>
              <select
                id="topbar-lang-select"
                value={langPrefs.explanation}
                onChange={(e) =>
                  setLangPrefs({
                    explanation: e.target.value as 'english' | 'tamil' | 'tanglish',
                  })
                }
                className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-ink)] outline-none focus:border-[#87A96B]"
              >
                <option value="english">EN</option>
                <option value="tamil">தமிழ்</option>
                <option value="tanglish">Tanglish</option>
              </select>

              {/* Theme toggle */}
              <button
                type="button"
                onClick={toggleTheme}
                aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} theme`}
                className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2 text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)]"
              >
                {theme === 'light' ? (
                  <Moon className="h-4 w-4" />
                ) : (
                  <Sun className="h-4 w-4 text-[#D5851F]" />
                )}
              </button>

              {/* Profile menu */}
              <div className="relative" ref={profileRef}>
                <button
                  type="button"
                  onClick={() => setProfileOpen(!profileOpen)}
                  aria-label="Account and workspace menu"
                  className="flex h-9 w-9 items-center justify-center rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)]"
                >
                  <User className="h-4 w-4" />
                </button>
                <AnimatePresence>
                  {profileOpen && (
                    <motion.div
                      initial={{ opacity: 0, y: 6, scale: 0.97 }}
                      animate={{ opacity: 1, y: 0, scale: 1 }}
                      exit={{ opacity: 0, y: 6, scale: 0.97 }}
                      className="editorial-card absolute right-0 mt-2 w-56 p-2 shadow-editorial-lg"
                    >
                      <div className="border-b border-[var(--border-subtle)] px-3 py-2">
                        <div className="text-xs font-semibold text-[var(--text-ink)]">
                          Local Session
                        </div>
                        <div className="text-[11px] text-[var(--text-muted)]">
                          No account required to scan
                        </div>
                      </div>
                      <div className="mt-1 space-y-0.5 text-sm">
                        <button
                          type="button"
                          onClick={() => navigate('/onboarding')}
                          className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-[var(--text-ink)] hover:bg-[var(--bg-cream)]"
                        >
                          <Sparkles className="h-4 w-4 text-[#87A96B]" />
                          Setup Preferences
                        </button>
                        <button
                          type="button"
                          onClick={() => navigate('/privacy')}
                          className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-[var(--text-ink)] hover:bg-[var(--bg-cream)]"
                        >
                          <Lock className="h-4 w-4 text-[#5A3E2B] dark:text-[#D8C7AE]" />
                          Privacy Controls
                        </button>
                        <button
                          type="button"
                          onClick={() => navigate('/settings')}
                          className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-[var(--text-ink)] hover:bg-[var(--bg-cream)]"
                        >
                          <Settings className="h-4 w-4 text-[var(--text-muted)]" />
                          Settings & Help
                        </button>
                        <div className="my-1 border-t border-[var(--border-subtle)]" />
                        <button
                          type="button"
                          onClick={() => navigate('/login')}
                          className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-xs font-medium text-[var(--text-muted)] hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)]"
                        >
                          Optional Sign In →
                        </button>
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>
            </div>
          </header>

          {/* Main Workspace Content */}
          <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6 md:px-8 md:py-8">
            {children}
          </main>
        </div>
      </div>

      {/* Mobile Bottom Navigation */}
      <nav
        aria-label="Mobile quick navigation"
        className="fixed bottom-0 left-0 right-0 z-40 flex items-center justify-around border-t border-[var(--border-subtle)] bg-[var(--bg-surface)]/95 px-2 py-2 backdrop-blur-md md:hidden"
      >
        {[
          { to: '/dashboard', label: 'Home', icon: LayoutDashboard },
          { to: '/scanner', label: 'Scan', icon: ScanSearch },
          { to: '/link-inspector', label: 'Links', icon: Link2 },
          { to: '/history', label: 'History', icon: History },
          { to: '/privacy', label: 'Privacy', icon: Lock },
        ].map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              className={({ isActive }) =>
                `flex flex-col items-center gap-0.5 rounded-xl px-3 py-1 text-[11px] font-medium transition ${
                  isActive
                    ? 'text-[#5A3E2B] dark:text-[#97B87B]'
                    : 'text-[var(--text-muted)]'
                }`
              }
            >
              <Icon className="h-5 w-5" />
              <span>{item.label}</span>
            </NavLink>
          );
        })}
      </nav>
    </div>
  );
};
