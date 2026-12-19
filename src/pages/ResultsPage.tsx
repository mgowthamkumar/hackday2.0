import React, { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  FileSearch,
  Globe2,
  Link2,
  Lock,
  Save,
  ScanSearch,
  ShieldAlert,
} from 'lucide-react';
import { useAppStore } from '../stores/appStore';
import { addReport } from '../services/storageService';
import { extractUrlsFromText } from '../services/linkInspectorService';
import { buildTextReport, formatDateTime } from '../utils/formatters';
import { CategoryBadge, RiskBadge } from '../components/ui/Badge';
import { ScoreGauge } from '../components/ui/ScoreGauge';

function renderHighlightedSegments(text: string, phrases: string[]): React.ReactNode {
  if (!phrases.length) return text;
  const escaped = phrases
    .filter(Boolean)
    .sort((a, b) => b.length - a.length)
    .map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  if (!escaped.length) return text;

  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  const parts = text.split(regex);
  return parts.map((part, i) => {
    const isMatch = phrases.some((p) => p.toLowerCase() === part.toLowerCase());
    if (!isMatch) return <React.Fragment key={i}>{part}</React.Fragment>;
    return (
      <mark
        key={i}
        className="rounded bg-[#D5851F]/22 px-1 py-0.5 font-medium text-[#5A3E2B] underline decoration-[#D5851F] decoration-2 underline-offset-2 dark:bg-[#D5851F]/30 dark:text-[#F5F0E6]"
      >
        {part}
      </mark>
    );
  });
}

export const ResultsPage: React.FC = () => {
  const navigate = useNavigate();
  const { currentResult, retentionEnabled, pushToast } = useAppStore();
  const [consentOpen, setConsentOpen] = useState(false);
  const [consentChecked, setConsentChecked] = useState(false);
  const [saving, setSaving] = useState(false);

  const extractedUrls = useMemo(() => {
    if (!currentResult?.message) return [];
    return extractUrlsFromText(currentResult.message);
  }, [currentResult]);

  if (!currentResult) {
    return (
      <div className="editorial-card mx-auto max-w-2xl p-10 text-center">
        <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-[var(--bg-cream)] text-[#5A3E2B] dark:text-[#D8C7AE]">
          <FileSearch className="h-7 w-7" />
        </div>
        <h1 className="mt-4 font-editorial text-2xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
          No Active Analysis Report
        </h1>
        <p className="mt-2 text-sm text-[var(--text-muted)]">
          Run a message scan first, or open a saved report from Detection History.
        </p>
        <div className="mt-6 flex flex-wrap justify-center gap-3">
          <Link
            to="/scanner"
            className="inline-flex items-center gap-2 rounded-xl bg-[#87A96B] px-5 py-2.5 text-sm font-semibold text-[#242B23]"
          >
            <ScanSearch className="h-4 w-4" />
            Go to Scanner
          </Link>
          <Link
            to="/history"
            className="inline-flex items-center gap-2 rounded-xl border border-[var(--border-subtle)] px-5 py-2.5 text-sm font-medium"
          >
            Open History
          </Link>
        </div>
      </div>
    );
  }

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(buildTextReport(currentResult));
      pushToast('Analysis report copied to clipboard.', 'success');
    } catch {
      pushToast('Clipboard unavailable in this browser.', 'error');
    }
  };

  const handleSaveLocally = async () => {
    if (!consentChecked) return;
    setSaving(true);
    try {
      await addReport(currentResult);
      pushToast(
        retentionEnabled
          ? 'Report saved to IndexedDB (with original message per your setting).'
          : 'Report saved to IndexedDB (original message stripped for privacy).',
        'success'
      );
      setConsentOpen(false);
      setConsentChecked(false);
    } catch {
      pushToast('Could not save report to IndexedDB.', 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Action Bar */}
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <div className="font-technical text-xs text-[var(--text-muted)]">
            Report ID: {currentResult.analysis_id} · Model {currentResult.model_version}
          </div>
          <h1 className="mt-1 font-editorial text-3xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
            AI Analysis Report
          </h1>
        </div>

        <div className="flex flex-wrap gap-2.5">
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2 text-xs font-semibold transition hover:bg-[var(--bg-cream)]"
          >
            <Copy className="h-3.5 w-3.5" />
            Copy Report
          </button>
          <button
            type="button"
            onClick={() => setConsentOpen(!consentOpen)}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[#87A96B]/50 bg-[#DCE5D2]/60 px-4 py-2 text-xs font-semibold text-[#304024] transition hover:bg-[#DCE5D2] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]"
          >
            <Save className="h-3.5 w-3.5" />
            Save Locally
          </button>
          <button
            type="button"
            onClick={() => navigate('/scanner')}
            className="inline-flex items-center gap-1.5 rounded-xl bg-[#5A3E2B] px-4 py-2 text-xs font-semibold text-[#F5F0E6] transition hover:bg-[#473021]"
          >
            <ScanSearch className="h-3.5 w-3.5" />
            Scan Another
          </button>
        </div>
      </div>

      {/* Explicit Consent Drawer for Saving */}
      {consentOpen && (
        <section className="editorial-card-cream border border-[#87A96B]/50 p-5">
          <h2 className="text-sm font-semibold text-[var(--text-ink)]">
            Confirm Local Storage Consent
          </h2>
          <p className="mt-1 text-xs text-[var(--text-muted)]">
            Saved reports stay inside IndexedDB on this device only. Original message retention is
            currently <strong>{retentionEnabled ? 'ON' : 'OFF (default)'}</strong>. You can change
            this in the Privacy Centre.
          </p>
          <label className="mt-3 flex cursor-pointer items-start gap-2.5 text-xs text-[var(--text-ink)]">
            <input
              type="checkbox"
              checked={consentChecked}
              onChange={(e) => setConsentChecked(e.target.checked)}
              className="mt-0.5 h-4 w-4 accent-[#87A96B]"
            />
            <span>
              I understand this report will be stored locally on my browser and never uploaded.
            </span>
          </label>
          <div className="mt-4 flex gap-2">
            <button
              type="button"
              disabled={!consentChecked || saving}
              onClick={handleSaveLocally}
              className="rounded-xl bg-[#87A96B] px-4 py-2 text-xs font-semibold text-[#242B23] disabled:opacity-45"
            >
              {saving ? 'Saving...' : 'Confirm & Save'}
            </button>
            <button
              type="button"
              onClick={() => {
                setConsentOpen(false);
                setConsentChecked(false);
              }}
              className="rounded-xl border border-[var(--border-subtle)] px-4 py-2 text-xs font-medium"
            >
              Cancel
            </button>
          </div>
        </section>
      )}

      {/* 1–5. Primary Overview Card */}
      <section className="editorial-card p-6">
        <div className="flex flex-col items-center gap-8 md:flex-row">
          <div className="flex shrink-0 flex-col items-center">
            <ScoreGauge score={currentResult.risk_score} level={currentResult.risk_level} />
            <span className="mt-2 font-technical text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
              Risk Score
            </span>
          </div>

          <div className="w-full flex-1 space-y-4">
            <div className="flex flex-wrap items-center gap-2.5">
              <RiskBadge level={currentResult.risk_level} />
              <CategoryBadge category={currentResult.fraud_category} />
            </div>

            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-xl bg-[var(--bg-canvas)] p-3">
                <div className="font-technical text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  Detected Language
                </div>
                <div className="mt-1 flex items-center gap-1.5 text-sm font-semibold">
                  <Globe2 className="h-3.5 w-3.5 text-[#87A96B]" />
                  <span>{currentResult.detected_language.label}</span>
                </div>
              </div>

              <div className="rounded-xl bg-[var(--bg-canvas)] p-3">
                <div className="font-technical text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  Model Confidence
                </div>
                <div className="mt-1 font-technical text-sm font-semibold">
                  {currentResult.confidence != null
                    ? `${Math.round(currentResult.confidence * 100)}%`
                    : 'Not reported'}
                </div>
              </div>

              <div className="rounded-xl bg-[var(--bg-canvas)] p-3">
                <div className="font-technical text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  Processing Mode
                </div>
                <div className="mt-1 font-technical text-sm font-semibold capitalize">
                  {currentResult.processing_mode}
                </div>
              </div>

              <div className="rounded-xl bg-[var(--bg-canvas)] p-3">
                <div className="font-technical text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  Analyzed At
                </div>
                <div className="mt-1 text-xs font-medium">
                  {formatDateTime(currentResult.analyzed_at)}
                </div>
              </div>
            </div>

            {currentResult.risk_level === 'low' && (
              <div className="rounded-xl border border-[#87A96B]/35 bg-[#DCE5D2]/40 px-4 py-2.5 text-xs text-[#304024] dark:bg-[#87A96B]/10 dark:text-[#C5D5B4]">
                <strong>Verification Notice:</strong> Low risk does not prove a lender is
                legitimate. Always verify registration independently before sharing money or IDs.
              </div>
            )}
          </div>
        </div>
      </section>

      {/* 6. Highlighted Suspicious Phrases */}
      <section className="editorial-card p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
            Highlighted Suspicious Phrases
          </h2>
          {extractedUrls.length > 0 && (
            <button
              type="button"
              onClick={() => navigate('/link-inspector')}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#D5851F]/40 bg-[#D5851F]/10 px-3 py-1.5 text-xs font-semibold text-[#9B5D0E] dark:text-[#F1AC4D]"
            >
              <Link2 className="h-3.5 w-3.5" />
              Inspect URL Safely ({extractedUrls.length})
            </button>
          )}
        </div>

        {!currentResult.message ? (
          <div className="mt-4 flex items-center gap-3 rounded-xl border border-dashed border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 text-xs text-[var(--text-muted)]">
            <Lock className="h-4 w-4 shrink-0 text-[#87A96B]" />
            <span>
              Original message content was not retained under your privacy settings. Only metadata
              and risk indicators are stored.
            </span>
          </div>
        ) : (
          <div className="mt-4 space-y-3">
            <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 text-sm leading-relaxed">
              {renderHighlightedSegments(currentResult.message, currentResult.highlighted_phrases)}
            </div>
            {currentResult.highlighted_phrases.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {currentResult.highlighted_phrases.map((phrase) => (
                  <span
                    key={phrase}
                    className="rounded-md bg-[#D5851F]/15 px-2 py-0.5 font-technical text-xs text-[#9B5D0E] dark:text-[#F1AC4D]"
                  >
                    {phrase}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

      {/* 8–9. Bilingual Explanations */}
      <section className="grid gap-6 md:grid-cols-2">
        <div className="editorial-card p-6">
          <div className="font-technical text-xs uppercase tracking-wider text-[#87A96B]">
            Plain-Language Explanation (English)
          </div>
          <p className="mt-3 text-sm leading-relaxed text-[var(--text-ink)]">
            {currentResult.explanation_en}
          </p>
        </div>

        <div className="editorial-card p-6">
          <div className="font-technical text-xs uppercase tracking-wider text-[#5A3E2B] dark:text-[#D8C7AE]">
            தமிழ் விளக்கம் (Tamil Explanation)
          </div>
          <p className="mt-3 text-sm leading-relaxed text-[var(--text-ink)]">
            {currentResult.explanation_ta}
          </p>
        </div>
      </section>

      {/* 7. Detection Reasons */}
      <section className="editorial-card p-6">
        <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
          Detection Reasons &amp; Indicator Breakdown
        </h2>
        {currentResult.detected_indicators.length === 0 ? (
          <div className="mt-4 flex items-center gap-3 rounded-xl bg-[var(--bg-canvas)] p-4 text-sm text-[var(--text-muted)]">
            <CheckCircle2 className="h-5 w-5 text-[#87A96B]" />
            <span>
              No specific fraud-pattern rules matched. Continue to verify the sender independently.
            </span>
          </div>
        ) : (
          <div className="mt-4 grid gap-4 md:grid-cols-2">
            {currentResult.detected_indicators.map((ind) => (
              <div
                key={ind.key}
                className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {ind.severity === 'high' ? (
                      <ShieldAlert className="h-4 w-4 shrink-0 text-[#C7473B]" />
                    ) : (
                      <AlertTriangle className="h-4 w-4 shrink-0 text-[#D5851F]" />
                    )}
                    <h3 className="text-sm font-semibold text-[var(--text-ink)]">{ind.label}</h3>
                  </div>
                  <span
                    className={`rounded-full px-2 py-0.5 font-technical text-[10px] font-semibold uppercase ${
                      ind.severity === 'high'
                        ? 'bg-[#C7473B]/15 text-[#C7473B]'
                        : 'bg-[#D5851F]/15 text-[#9B5D0E] dark:text-[#F1AC4D]'
                    }`}
                  >
                    {ind.severity}
                  </span>
                </div>
                <p className="mt-2 text-xs leading-relaxed text-[var(--text-muted)]">
                  {ind.what_en}
                </p>
                <p className="mt-1.5 text-xs leading-relaxed text-[#5A3E2B] dark:text-[#C5D5B4]">
                  {ind.what_ta}
                </p>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* 10. Recommended Safe Actions */}
      <section className="editorial-card-cream p-6">
        <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
          Recommended Safe Actions
        </h2>
        <ul className="mt-4 grid gap-3 sm:grid-cols-2">
          {currentResult.recommended_actions.map((action) => (
            <li
              key={action}
              className="flex items-start gap-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5 text-sm"
            >
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#87A96B]" />
              <span>{action}</span>
            </li>
          ))}
        </ul>
        <p className="mt-4 text-xs text-[var(--text-muted)]">{currentResult.transparency_note}</p>
      </section>
    </div>
  );
};
