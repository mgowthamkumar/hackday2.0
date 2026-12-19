import React, { useState } from 'react';
import {
  ArrowRight,
  Cpu,
  Download,
  Lock,
  ShieldCheck,
  Trash2,
  WifiOff,
} from 'lucide-react';
import { MODEL_VERSION } from '../services/analysisService';
import {
  clearAllLocalPreferences,
  countSavedPreferenceKeys,
} from '../services/storageService';
import { useReports } from '../hooks/useReports';
import { useOnlineStatus } from '../hooks/useOnlineStatus';
import { useAppStore } from '../stores/appStore';
import { downloadJson } from '../utils/formatters';
import { ConfirmDialog } from '../components/ui/ConfirmDialog';

export const PrivacyPage: React.FC = () => {
  const isOnline = useOnlineStatus();
  const { reports, clearAll, refresh } = useReports();
  const { retentionEnabled, setRetentionEnabled, pushToast } = useAppStore();
  const [confirmClearAllData, setConfirmClearAllData] = useState(false);

  const prefCount = countSavedPreferenceKeys();
  const hasOptionalBackend = Boolean(import.meta.env.VITE_ANALYSIS_API_URL);

  const handleExport = () => {
    if (!reports.length) {
      pushToast('No saved reports to export.', 'info');
      return;
    }
    downloadJson(reports, `loanshield-privacy-export-${new Date().toISOString().slice(0, 10)}.json`);
    pushToast(`Exported ${reports.length} local report(s).`, 'success');
  };

  const handleClearAllLocal = async () => {
    try {
      clearAllLocalPreferences();
      await clearAll();
      setRetentionEnabled(false);
      await refresh();
      pushToast('All local preferences and IndexedDB reports were cleared.', 'success');
    } catch {
      pushToast('Some local data could not be cleared.', 'error');
    } finally {
      setConfirmClearAllData(false);
    }
  };

  return (
    <div className="space-y-6">
      <section>
        <div className="inline-flex items-center gap-1.5 rounded-full bg-[#DCE5D2] px-3 py-1 font-technical text-[11px] font-medium text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
          <Lock className="h-3 w-3" />
          <span>Transparent Local Data Architecture</span>
        </div>
        <h1 className="mt-2.5 font-editorial text-3xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
          Privacy Centre
        </h1>
        <p className="mt-1 text-sm text-[var(--text-muted)]">
          An honest inspection of where messages are processed, what is stored on your device, and
          how to erase local records.
        </p>
      </section>

      {/* Visual Data Flow */}
      <section className="editorial-card p-6">
        <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
          On-Device Data Flow
        </h2>
        <p className="mt-1 text-xs text-[var(--text-muted)]">
          {hasOptionalBackend
            ? 'An optional backend endpoint is configured in environment settings; when unreachable or bypassed, analysis falls back locally.'
            : 'In the current build, no external AI API is configured. Every step executes inside your browser.'}
        </p>

        <div className="mt-5 grid items-center gap-3 md:grid-cols-7">
          {[
            { title: 'User Message', sub: 'Pasted in browser memory' },
            { title: 'Local Processing', sub: 'Script detection & normalization' },
            { title: 'AI Detection', sub: 'On-device classification' },
            { title: 'Analysis Result', sub: 'Displayed without upload' },
          ].map((node, idx) => (
            <React.Fragment key={node.title}>
              <div className="rounded-2xl border border-[#87A96B]/40 bg-[var(--bg-canvas)] p-4 text-center md:col-span-1">
                <div className="font-technical text-[10px] font-semibold text-[#87A96B]">
                  STEP 0{idx + 1}
                </div>
                <div className="mt-1 text-sm font-semibold">{node.title}</div>
                <div className="mt-0.5 text-[11px] text-[var(--text-muted)]">{node.sub}</div>
              </div>
              {idx < 3 && (
                <div className="hidden justify-center md:flex">
                  <ArrowRight className="h-4 w-4 text-[#87A96B]" />
                </div>
              )}
            </React.Fragment>
          ))}
        </div>
      </section>

      {/* Live Status Grid */}
      <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="editorial-card p-5">
          <div className="flex items-center gap-2 font-technical text-xs text-[var(--text-muted)]">
            <Cpu className="h-4 w-4 text-[#87A96B]" />
            Processing Mode
          </div>
          <div className="mt-2 text-lg font-semibold">
            {hasOptionalBackend ? 'API + Local Fallback' : 'On-Device Only'}
          </div>
          <div className="mt-1 font-technical text-xs text-[var(--text-muted)]">
            {MODEL_VERSION}
          </div>
        </div>

        <div className="editorial-card p-5">
          <div className="flex items-center gap-2 font-technical text-xs text-[var(--text-muted)]">
            <WifiOff className="h-4 w-4 text-[#D5851F]" />
            Network Status
          </div>
          <div className="mt-2 text-lg font-semibold">{isOnline ? 'Online' : 'Offline'}</div>
          <div className="mt-1 text-xs text-[var(--text-muted)]">
            Scanning works offline once loaded
          </div>
        </div>

        <div className="editorial-card p-5">
          <div className="font-technical text-xs text-[var(--text-muted)]">
            IndexedDB Reports
          </div>
          <div className="mt-2 font-technical text-2xl font-semibold">{reports.length}</div>
          <div className="mt-1 text-xs text-[var(--text-muted)]">Saved only with consent</div>
        </div>

        <div className="editorial-card p-5">
          <div className="font-technical text-xs text-[var(--text-muted)]">
            Local Preference Keys
          </div>
          <div className="mt-2 font-technical text-2xl font-semibold">{prefCount}</div>
          <div className="mt-1 text-xs text-[var(--text-muted)]">Stored in localStorage</div>
        </div>
      </section>

      {/* Controls */}
      <section className="editorial-card p-6">
        <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
          History &amp; Retention Controls
        </h2>

        <div className="mt-4 flex flex-col justify-between gap-4 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 sm:flex-row sm:items-center">
          <div>
            <div className="text-sm font-semibold">Retain original message in saved reports</div>
            <p className="mt-0.5 text-xs text-[var(--text-muted)]">
              Off by default. Even when enabled, messages remain strictly in your local IndexedDB.
            </p>
          </div>
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-semibold">
            <input
              type="checkbox"
              checked={retentionEnabled}
              onChange={(e) => {
                setRetentionEnabled(e.target.checked);
                pushToast(
                  e.target.checked ? 'Message retention enabled.' : 'Message retention disabled.',
                  'info'
                );
              }}
              className="h-4 w-4 accent-[#87A96B]"
            />
            <span>{retentionEnabled ? 'Enabled' : 'Disabled'}</span>
          </label>
        </div>

        <div className="mt-5 flex flex-wrap gap-3">
          <button
            type="button"
            onClick={handleExport}
            className="inline-flex items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2.5 text-xs font-semibold hover:bg-[var(--bg-cream)]"
          >
            <Download className="h-4 w-4" />
            Export Local Reports (JSON)
          </button>
          <button
            type="button"
            onClick={() => setConfirmClearAllData(true)}
            className="inline-flex items-center gap-2 rounded-xl border border-[#C7473B]/40 bg-[#C7473B]/10 px-4 py-2.5 text-xs font-semibold text-[#C7473B] hover:bg-[#C7473B]/20"
          >
            <Trash2 className="h-4 w-4" />
            Clear All Local Data
          </button>
        </div>
      </section>

      {/* Honest Limitations */}
      <section className="editorial-card-cream p-6">
        <div className="flex items-center gap-2 font-technical text-xs font-semibold uppercase tracking-wider text-[#5A3E2B] dark:text-[#D8C7AE]">
          <ShieldCheck className="h-4 w-4 text-[#87A96B]" />
          Security &amp; Honesty Commitments
        </div>
        <ul className="mt-3 space-y-2 text-xs leading-relaxed text-[var(--text-muted)]">
          <li>
            • LoanShield AI never transmits pasted messages to third-party analytics or external LLM
            providers.
          </li>
          <li>
            • Automated heuristics can miss novel social-engineering wording; low risk is never a
            guarantee of legitimacy.
          </li>
          <li>
            • Link Inspector parses URL strings locally and never fetches remote HTML or redirects.
          </li>
        </ul>
      </section>

      <ConfirmDialog
        open={confirmClearAllData}
        title="Erase All Local Data?"
        description="This permanently removes all saved IndexedDB reports, language settings, theme preferences, and quiz progress from this browser."
        confirmLabel="Erase Everything"
        destructive
        onConfirm={handleClearAllLocal}
        onCancel={() => setConfirmClearAllData(false)}
      />
    </div>
  );
};
