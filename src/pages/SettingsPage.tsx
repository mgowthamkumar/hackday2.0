import React, { useState } from 'react';
import { CheckCircle2, HelpCircle, Settings, ShieldCheck } from 'lucide-react';
import { MODEL_VERSION } from '../services/analysisService';
import { STORAGE_KEYS } from '../services/storageService';
import { useAppStore } from '../stores/appStore';
import { LanguagePreference, TextSizeMode, ThemeMode } from '../types/analysis';

const FAQS = [
  {
    q: 'Do I need an account to scan loan messages?',
    a: 'No. The Message Scanner, Link Inspector, and History work completely without registration.',
  },
  {
    q: 'Do I have to choose the scam category manually?',
    a: 'No. You only paste the message and click Analyse Message. LoanShield AI automatically detects the fraud category and risk indicators.',
  },
  {
    q: 'Are my messages uploaded to an external AI service?',
    a: 'No. In the current build, analysis runs locally inside your browser and never uploads your private message text.',
  },
  {
    q: 'Does a Low Risk score guarantee the lender is legitimate?',
    a: 'Never. Automated analysis detects known warning signals but cannot guarantee legitimacy. Always verify lenders independently through official RBI channels.',
  },
];

export const SettingsPage: React.FC = () => {
  const {
    theme,
    setTheme,
    textSize,
    setTextSize,
    langPrefs,
    setLangPrefs,
    retentionEnabled,
    setRetentionEnabled,
    pushToast,
  } = useAppStore();

  const [fbName, setFbName] = useState('');
  const [fbEmail, setFbEmail] = useState('');
  const [fbMessage, setFbMessage] = useState('');
  const [fbSaved, setFbSaved] = useState(false);

  const handleFeedbackSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!fbMessage.trim()) {
      pushToast('Please write your feedback before submitting.', 'warning');
      return;
    }
    try {
      const existing = JSON.parse(localStorage.getItem(STORAGE_KEYS.FEEDBACK) || '[]');
      existing.push({
        id: Date.now(),
        name: fbName.trim(),
        email: fbEmail.trim(),
        message: fbMessage.trim(),
        savedAt: new Date().toISOString(),
      });
      localStorage.setItem(STORAGE_KEYS.FEEDBACK, JSON.stringify(existing));
      setFbMessage('');
      setFbSaved(true);
      pushToast('Feedback saved locally on this device.', 'success');
    } catch {
      pushToast('Could not save feedback locally.', 'error');
    }
  };

  return (
    <div className="space-y-6">
      <section>
        <div className="inline-flex items-center gap-1.5 rounded-full bg-[#DCE5D2] px-3 py-1 font-technical text-[11px] font-medium text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
          <Settings className="h-3 w-3" />
          <span>Preferences &amp; Support</span>
        </div>
        <h1 className="mt-2.5 font-editorial text-3xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
          Settings &amp; Help
        </h1>
        <p className="mt-1 text-sm text-[var(--text-muted)]">
          Customize theme, typography accessibility, language preferences, and review guidance.
        </p>
      </section>

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Preferences Column */}
        <div className="space-y-6 lg:col-span-6">
          <section className="editorial-card p-6">
            <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
              Appearance &amp; Accessibility
            </h2>
            <div className="mt-4 space-y-4">
              <div>
                <label htmlFor="set-theme" className="block text-xs font-semibold">
                  Theme
                </label>
                <select
                  id="set-theme"
                  value={theme}
                  onChange={(e) => {
                    setTheme(e.target.value as ThemeMode);
                    pushToast('Theme updated.', 'success');
                  }}
                  className="mt-1.5 w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-sm"
                >
                  <option value="light">Warm Ivory (Light)</option>
                  <option value="dark">Forest Charcoal (Dark)</option>
                </select>
              </div>

              <div>
                <label htmlFor="set-text-size" className="block text-xs font-semibold">
                  Accessibility Text Size
                </label>
                <select
                  id="set-text-size"
                  value={textSize}
                  onChange={(e) => {
                    setTextSize(e.target.value as TextSizeMode);
                    pushToast('Text size updated.', 'success');
                  }}
                  className="mt-1.5 w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-sm"
                >
                  <option value="small">Compact (Small)</option>
                  <option value="medium">Standard (Medium)</option>
                  <option value="large">Accessible (Large)</option>
                </select>
              </div>
            </div>
          </section>

          <section className="editorial-card p-6">
            <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
              Language &amp; History Defaults
            </h2>
            <div className="mt-4 space-y-4">
              <div>
                <label htmlFor="set-lang-exp" className="block text-xs font-semibold">
                  Default Explanation Language
                </label>
                <select
                  id="set-lang-exp"
                  value={langPrefs.explanation}
                  onChange={(e) => {
                    setLangPrefs({ explanation: e.target.value as LanguagePreference });
                    pushToast('Language preference saved.', 'success');
                  }}
                  className="mt-1.5 w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-sm"
                >
                  <option value="english">English</option>
                  <option value="tamil">Tamil (தமிழ்)</option>
                  <option value="tanglish">Tanglish</option>
                </select>
              </div>

              <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5 text-xs">
                <input
                  type="checkbox"
                  checked={retentionEnabled}
                  onChange={(e) => {
                    setRetentionEnabled(e.target.checked);
                    pushToast('Retention preference updated.', 'info');
                  }}
                  className="mt-0.5 h-4 w-4 accent-[#87A96B]"
                />
                <span>
                  <strong>Retain original message text when saving reports</strong>
                  <span className="mt-0.5 block text-[var(--text-muted)]">
                    Off by default for maximum privacy.
                  </span>
                </span>
              </label>
            </div>
          </section>

          <section className="editorial-card p-6">
            <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
              About &amp; Model Information
            </h2>
            <dl className="mt-4 space-y-2.5 text-xs">
              <div className="flex justify-between">
                <dt className="text-[var(--text-muted)]">Product</dt>
                <dd className="font-semibold">LoanShield AI</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-[var(--text-muted)]">Model Version</dt>
                <dd className="font-technical font-semibold">{MODEL_VERSION}</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-[var(--text-muted)]">Architecture</dt>
                <dd className="font-medium">On-device heuristic + URL inspector</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-[var(--text-muted)]">Storage</dt>
                <dd className="font-medium">IndexedDB + localStorage (no cloud DB)</dd>
              </div>
            </dl>
          </section>
        </div>

        {/* Help, FAQ & Feedback Column */}
        <div className="space-y-6 lg:col-span-6">
          <section className="editorial-card p-6">
            <div className="flex items-center gap-2 font-technical text-xs uppercase tracking-wider text-[#87A96B]">
              <HelpCircle className="h-4 w-4" />
              How to Use &amp; FAQ
            </div>
            <h2 className="mt-1 font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
              Frequently Asked Questions
            </h2>

            <div className="mt-4 space-y-2.5">
              {FAQS.map((item) => (
                <details
                  key={item.q}
                  className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5"
                >
                  <summary className="cursor-pointer text-xs font-semibold text-[var(--text-ink)]">
                    {item.q}
                  </summary>
                  <p className="mt-2 text-xs leading-relaxed text-[var(--text-muted)]">{item.a}</p>
                </details>
              ))}
            </div>
          </section>

          <section className="editorial-card p-6">
            <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
              Local Feedback
            </h2>
            <p className="mt-1 text-xs text-[var(--text-muted)]">
              Never include private scanned messages, OTPs, or financial identifiers in feedback.
            </p>
            <form onSubmit={handleFeedbackSubmit} className="mt-4 space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <input
                  type="text"
                  value={fbName}
                  onChange={(e) => setFbName(e.target.value)}
                  placeholder="Name (optional)"
                  className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-xs"
                />
                <input
                  type="email"
                  value={fbEmail}
                  onChange={(e) => setFbEmail(e.target.value)}
                  placeholder="Email (optional)"
                  className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-xs"
                />
              </div>
              <textarea
                value={fbMessage}
                onChange={(e) => setFbMessage(e.target.value)}
                rows={4}
                placeholder="Share UI suggestions or report a false positive pattern..."
                className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5 text-xs"
              />
              <div className="flex items-center justify-between">
                {fbSaved ? (
                  <span className="inline-flex items-center gap-1 text-xs font-medium text-[#6E8F53]">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Saved locally
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-[11px] text-[var(--text-muted)]">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    Stored only on this browser
                  </span>
                )}
                <button
                  type="submit"
                  className="rounded-xl bg-[#5A3E2B] px-4 py-2 text-xs font-semibold text-[#F5F0E6] hover:bg-[#473021]"
                >
                  Save Feedback
                </button>
              </div>
            </form>
          </section>
        </div>
      </div>
    </div>
  );
};
