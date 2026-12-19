import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Eraser,
  Link2,
  Lock,
  ScanSearch,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { extractUrlsFromText, inspectUrl } from '../services/linkInspectorService';
import { LinkInspectionResult } from '../types/analysis';
import { useAppStore } from '../stores/appStore';
import { RiskBadge } from '../components/ui/Badge';

const SAMPLE_URLS = [
  { label: 'Shortener + HTTP', url: 'http://bit.ly/instant-loan-claim' },
  { label: 'Lookalike Bank TLD', url: 'http://sbi-loan-verify-kyc.tk/login' },
  { label: 'Raw IP URL', url: 'http://192.168.1.45/loan-update?id=99' },
  { label: 'Official RBI Domain', url: 'https://www.rbi.org.in/' },
];

export const LinkInspectorPage: React.FC = () => {
  const { currentResult, pushToast } = useAppStore();
  const [urlInput, setUrlInput] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [inspection, setInspection] = useState<LinkInspectionResult | null>(null);

  const runInspect = (targetUrl: string) => {
    const { result, error } = inspectUrl(targetUrl);
    if (error || !result) {
      setErrorMsg(error || 'Could not parse URL.');
      setInspection(null);
      return;
    }
    setErrorMsg(null);
    setInspection(result);
  };

  const handleExtractFromLast = () => {
    const msg = currentResult?.message || '';
    const urls = extractUrlsFromText(msg);
    if (urls.length === 0) {
      setErrorMsg('No URL found in the last analysed message. Paste a URL manually.');
      return;
    }
    setUrlInput(urls[0]);
    runInspect(urls[0]);
    pushToast('Extracted URL from your last scanned message without opening it.', 'success');
  };

  const handleCopyReport = async () => {
    if (!inspection) return;
    const lines = [
      'LoanShield AI — Safe Link Inspection Report',
      `URL (Not Opened): ${inspection.input}`,
      `Risk: ${inspection.risk_level.toUpperCase()} (${inspection.risk_score}/100)`,
      `Protocol: ${inspection.protocol} | Host: ${inspection.host} | Domain: ${inspection.effective_domain}`,
      '',
      'Detected Indicators:',
      ...(inspection.warnings.length
        ? inspection.warnings.map((w) => `- [${w.severity.toUpperCase()}] ${w.label}: ${w.detail}`)
        : ['- None detected']),
      '',
      `Summary: ${inspection.explanation}`,
    ];
    try {
      await navigator.clipboard.writeText(lines.join('\n'));
      pushToast('Link inspection report copied.', 'success');
    } catch {
      pushToast('Clipboard unavailable.', 'error');
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <section className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
        <div>
          <div className="inline-flex items-center gap-1.5 rounded-full bg-[#DCE5D2] px-3 py-1 font-technical text-[11px] font-medium text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
            <Lock className="h-3 w-3" />
            <span>Zero-Fetch · Never Opens External URLs</span>
          </div>
          <h1 className="mt-2.5 font-editorial text-3xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
            Safe Link Inspector
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-[var(--text-muted)]">
            Inspect suspicious loan URLs structurally in your browser. LoanShield AI never opens,
            fetches, or previews the destination website.
          </p>
        </div>

        <button
          type="button"
          onClick={handleExtractFromLast}
          className="inline-flex items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2.5 text-xs font-semibold text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)]"
        >
          <Sparkles className="h-3.5 w-3.5 text-[#D5851F]" />
          Extract URL from Analysed Message
        </button>
      </section>

      {/* URL Input Card */}
      <section className="editorial-card p-6">
        <label htmlFor="url-inspector-input" className="text-sm font-semibold">
          URL or Domain to Inspect
        </label>
        <div className="mt-3 flex flex-col gap-3 sm:flex-row">
          <input
            id="url-inspector-input"
            type="text"
            value={urlInput}
            onChange={(e) => {
              setUrlInput(e.target.value);
              if (errorMsg) setErrorMsg(null);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') runInspect(urlInput);
            }}
            placeholder="e.g. http://bit.ly/instant-loan-claim or sbi-kyc-verify.tk"
            className="flex-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-4 py-3 font-technical text-sm text-[var(--text-ink)] focus:border-[#87A96B] focus:outline-none"
          />
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => runInspect(urlInput)}
              className="inline-flex items-center gap-2 rounded-xl bg-[#87A96B] px-5 py-3 text-sm font-semibold text-[#242B23] transition hover:bg-[#76985b]"
            >
              <Link2 className="h-4 w-4" />
              Inspect URL
            </button>
            <button
              type="button"
              onClick={() => {
                setUrlInput('');
                setInspection(null);
                setErrorMsg(null);
              }}
              aria-label="Clear URL"
              className="rounded-xl border border-[var(--border-subtle)] px-3.5 py-3 text-[var(--text-muted)] hover:bg-[var(--bg-cream)]"
            >
              <Eraser className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <span className="text-xs text-[var(--text-muted)]">Test samples:</span>
          {SAMPLE_URLS.map((s) => (
            <button
              key={s.label}
              type="button"
              onClick={() => {
                setUrlInput(s.url);
                runInspect(s.url);
              }}
              className="rounded-lg bg-[var(--bg-cream)] px-2.5 py-1 text-xs font-medium text-[var(--text-ink)] hover:bg-[#DCE5D2] dark:hover:bg-[#87A96B]/20"
            >
              {s.label}
            </button>
          ))}
        </div>

        {errorMsg && (
          <div
            role="alert"
            className="mt-3 rounded-xl border border-[#C7473B]/35 bg-[#C7473B]/10 px-4 py-2.5 text-xs font-medium text-[#C7473B]"
          >
            {errorMsg}
          </div>
        )}
      </section>

      {/* Inspection Result */}
      {inspection ? (
        <div className="space-y-6">
          <section className="editorial-card p-6">
            <div className="flex flex-col justify-between gap-4 border-b border-[var(--border-subtle)] pb-5 sm:flex-row sm:items-center">
              <div className="space-y-1.5">
                <RiskBadge level={inspection.risk_level} />
                <div className="font-technical text-sm font-medium break-all text-[var(--text-ink)]">
                  {inspection.input}
                </div>
                <p className="text-xs text-[var(--text-muted)]">{inspection.explanation}</p>
              </div>
              <div className="flex items-center gap-4">
                <div className="text-right">
                  <div className="font-technical text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                    URL Risk Score
                  </div>
                  <div className="font-technical text-3xl font-semibold">
                    {inspection.risk_score}
                    <span className="text-sm text-[var(--text-muted)]">/100</span>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleCopyReport}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] px-3.5 py-2 text-xs font-semibold hover:bg-[var(--bg-cream)]"
                >
                  <Copy className="h-3.5 w-3.5" />
                  Copy
                </button>
              </div>
            </div>

            {/* Domain & Protocol Breakdown */}
            <h2 className="mt-5 font-editorial text-lg font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
              Domain &amp; Protocol Breakdown
            </h2>
            <div className="mt-3 grid gap-3 sm:grid-cols-3 lg:grid-cols-4">
              {[
                { k: 'Protocol', v: inspection.protocol.toUpperCase() },
                { k: 'Hostname', v: inspection.host },
                { k: 'Registered Domain', v: inspection.effective_domain },
                { k: 'Top-Level Domain', v: `.${inspection.tld}` },
                { k: 'Subdomain Levels', v: String(inspection.subdomain_count) },
                { k: 'Port', v: inspection.port || 'default' },
                { k: 'Path', v: inspection.path || '/' },
                { k: 'Credentials Before @', v: inspection.has_credentials ? 'Yes (Warning)' : 'None' },
              ].map((item) => (
                <div key={item.k} className="rounded-xl bg-[var(--bg-canvas)] p-3">
                  <div className="font-technical text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                    {item.k}
                  </div>
                  <div className="mt-1 truncate font-technical text-xs font-semibold text-[var(--text-ink)]">
                    {item.v}
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Detected Patterns */}
          <section className="editorial-card p-6">
            <h2 className="font-editorial text-lg font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
              Suspicious Pattern Indicators
            </h2>
            {inspection.warnings.length === 0 ? (
              <div className="mt-4 flex items-center gap-3 rounded-xl bg-[var(--bg-canvas)] p-4 text-sm text-[var(--text-muted)]">
                <CheckCircle2 className="h-5 w-5 text-[#87A96B]" />
                <span>
                  No elevated URL pattern warnings were flagged. This does not certify the site as
                  safe — always verify independently.
                </span>
              </div>
            ) : (
              <div className="mt-4 space-y-3">
                {inspection.warnings.map((w) => (
                  <div
                    key={w.label}
                    className="flex items-start gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4"
                  >
                    {w.severity === 'high' ? (
                      <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-[#C7473B]" />
                    ) : (
                      <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-[#D5851F]" />
                    )}
                    <div className="flex-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-sm font-semibold">{w.label}</span>
                        <span className="font-technical text-[10px] uppercase text-[var(--text-muted)]">
                          {w.severity}
                        </span>
                      </div>
                      <p className="mt-1 text-xs leading-relaxed text-[var(--text-muted)]">
                        {w.detail}
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Safe Actions */}
          <section className="editorial-card-cream p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="font-editorial text-lg font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
                Recommended Safe Actions
              </h2>
              <Link
                to="/scanner"
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#5A3E2B] hover:underline dark:text-[#A6BE8F]"
              >
                <ScanSearch className="h-3.5 w-3.5" />
                Back to Message Scanner
              </Link>
            </div>
            <ul className="mt-3 grid gap-2.5 sm:grid-cols-2">
              {inspection.next_steps.map((step) => (
                <li
                  key={step}
                  className="flex items-start gap-2 rounded-xl bg-[var(--bg-surface)] p-3 text-xs"
                >
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#87A96B]" />
                  <span>{step}</span>
                </li>
              ))}
            </ul>
          </section>
        </div>
      ) : (
        <section className="editorial-card p-10 text-center">
          <Link2 className="mx-auto h-9 w-9 text-[#87A96B]" />
          <h2 className="mt-3 font-editorial text-xl font-semibold">Ready to Inspect Safely</h2>
          <p className="mx-auto mt-1.5 max-w-md text-xs text-[var(--text-muted)]">
            Paste any link from a loan SMS or extract one from your latest scan. All inspection
            runs locally on the URL text without making any network requests.
          </p>
        </section>
      )}
    </div>
  );
};
