import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Eraser,
  Link2,
  Lock,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { useTranslation } from '../i18n/useTranslation';
import { useAppStore } from '../stores/appStore';
import { extractUrlsFromText, inspectUrl } from '../services/linkInspectorService';
import { LinkInspectionResult } from '../types/analysis';
import { RiskBadge } from '../components/ui/Badge';

const SAMPLE_URLS = [
  { label: 'bit.ly link', url: 'http://bit.ly/instant-loan-claim' },
  { label: 'sbi-kyc-verify.tk', url: 'http://sbi-loan-verify-kyc.tk/login' },
  { label: 'rbi.org.in', url: 'https://www.rbi.org.in/' },
];

export const LinkInspectorPage: React.FC = () => {
  const { t, uiLang } = useTranslation();
  const { currentResult, pushToast } = useAppStore();

  const [urlInput, setUrlInput] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [inspection, setInspection] = useState<LinkInspectionResult | null>(null);

  const runInspect = (target: string) => {
    const { result, errorKey } = inspectUrl(target);
    if (errorKey === 'empty') {
      setErrorMsg(t.linkInspector.errEmpty);
      setInspection(null);
      return;
    }
    if (errorKey === 'invalid' || !result) {
      setErrorMsg(t.linkInspector.errInvalid);
      setInspection(null);
      return;
    }
    setErrorMsg(null);
    setInspection(result);
  };

  const handleExtractFromLast = () => {
    const urls = extractUrlsFromText(currentResult?.message || '');
    if (urls.length === 0) {
      setErrorMsg(t.linkInspector.extractNotFound);
      return;
    }
    setUrlInput(urls[0]);
    runInspect(urls[0]);
    pushToast(t.linkInspector.extractSuccess, 'success');
  };

  const explanationText =
    inspection?.risk_level === 'high'
      ? t.linkInspector.explainHigh
      : inspection?.risk_level === 'medium'
        ? t.linkInspector.explainMedium
        : t.linkInspector.explainLow;

  return (
    <div className="space-y-6">
      <section>
        <div className="inline-flex items-center gap-2 rounded-full border border-emerald-200 bg-emerald-50 px-3.5 py-1 text-xs font-semibold text-emerald-800 dark:border-emerald-800/60 dark:bg-emerald-950/40 dark:text-emerald-300">
          <Lock className="h-3.5 w-3.5" />
          <span>{t.linkInspector.safetyGuarantee}</span>
        </div>
        <h1 className="mt-3 text-2xl font-bold tracking-tight text-[var(--text-ink)] sm:text-3xl">
          {t.linkInspector.title}
        </h1>
        <p className="mt-1.5 text-base leading-relaxed text-[var(--text-muted)]">
          {t.linkInspector.subtitle}
        </p>
      </section>

      <section className="app-card p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label htmlFor="link-input" className="text-sm font-bold">
            {t.linkInspector.inputLabel}
          </label>
          <button
            type="button"
            onClick={handleExtractFromLast}
            className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-1.5 text-xs font-semibold hover:bg-[var(--bg-cream)]"
          >
            <Sparkles className="h-3.5 w-3.5 text-amber-600" />
            <span>{t.linkInspector.extractBtn}</span>
          </button>
        </div>

        <div className="mt-3 flex flex-col gap-3 sm:flex-row">
          <input
            id="link-input"
            type="text"
            value={urlInput}
            onChange={(e) => {
              setUrlInput(e.target.value);
              if (errorMsg) setErrorMsg(null);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') runInspect(urlInput);
            }}
            placeholder={t.linkInspector.placeholder}
            className="min-h-[48px] flex-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-4 py-2.5 text-sm focus:border-blue-600 focus:outline-none sm:text-base"
          />
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => runInspect(urlInput)}
              className="inline-flex min-h-[48px] flex-1 items-center justify-center gap-2 rounded-xl bg-blue-600 px-5 py-2.5 text-sm font-bold text-white hover:bg-blue-700 sm:flex-none"
            >
              <Link2 className="h-4 w-4" />
              <span>{t.linkInspector.inspectBtn}</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setUrlInput('');
                setInspection(null);
                setErrorMsg(null);
              }}
              aria-label={t.linkInspector.clearBtn}
              className="inline-flex min-h-[50px] items-center justify-center rounded-xl border border-[var(--border-subtle)] px-3.5 text-[var(--text-muted)] hover:bg-[var(--bg-cream)]"
            >
              <Eraser className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-[var(--text-muted)]">
            {t.linkInspector.samplesLabel}
          </span>
          {SAMPLE_URLS.map((s) => (
            <button
              key={s.label}
              type="button"
              onClick={() => {
                setUrlInput(s.url);
                runInspect(s.url);
              }}
              className="min-h-[34px] rounded-lg bg-[var(--bg-cream)] px-3 py-1 text-xs font-semibold hover:bg-blue-50 dark:hover:bg-blue-950/40"
            >
              {s.label}
            </button>
          ))}
        </div>

        {errorMsg && (
          <div
            role="alert"
            className="mt-3 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm font-medium text-red-700 dark:border-red-800/50 dark:bg-red-950/50 dark:text-red-300"
          >
            {errorMsg}
          </div>
        )}
      </section>

      {inspection ? (
        <div className="space-y-5">
          {/* Risk + Explanation */}
          <section className="app-card p-5 sm:p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <RiskBadge level={inspection.risk_level} />
              <span className="font-technical text-sm font-bold">
                {inspection.risk_score} / 100
              </span>
            </div>
            <div className="mt-3 break-all rounded-xl bg-[var(--bg-canvas)] p-3 font-technical text-xs text-[var(--text-muted)]">
              {inspection.input}
            </div>
            <h2 className="mt-4 text-base font-bold">{t.linkInspector.explanationTitle}</h2>
            <p className="mt-1.5 text-base leading-relaxed">{explanationText}</p>
            <p className="mt-2 text-xs font-semibold text-emerald-700 dark:text-emerald-400">
              ✔ {t.linkInspector.neverOpenedNote}
            </p>
          </section>

          {/* URL Structure */}
          <section className="app-card p-5 sm:p-6">
            <h2 className="text-base font-bold text-[var(--text-ink)]">
              {t.linkInspector.structureTitle}
            </h2>
            <div className="mt-3 grid gap-3 sm:grid-cols-3">
              {[
                { k: t.linkInspector.protocol, v: inspection.protocol.toUpperCase() },
                { k: t.linkInspector.host, v: inspection.host },
                { k: t.linkInspector.domain, v: inspection.effective_domain },
                { k: t.linkInspector.tld, v: `.${inspection.tld}` },
                { k: t.linkInspector.subdomains, v: String(inspection.subdomain_count) },
                { k: t.linkInspector.path, v: inspection.path || '/' },
              ].map((item) => (
                <div key={item.k} className="rounded-xl bg-[var(--bg-canvas)] p-3">
                  <div className="text-xs text-[var(--text-muted)]">{item.k}</div>
                  <div className="mt-1 truncate font-technical text-sm font-semibold">
                    {item.v}
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Suspicious Patterns */}
          <section className="app-card p-5 sm:p-6">
            <h2 className="text-base font-bold text-[var(--text-ink)]">
              {t.linkInspector.patternsTitle}
            </h2>
            {inspection.warnings.length === 0 ? (
              <div className="mt-3 flex items-center gap-2.5 rounded-xl bg-[var(--bg-canvas)] p-4 text-sm text-[var(--text-muted)]">
                <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-600" />
                <span>{t.linkInspector.noPatterns}</span>
              </div>
            ) : (
              <div className="mt-3 space-y-2.5">
                {inspection.warnings.map((w) => {
                  const label =
                    uiLang === 'ta' ? w.label_ta : uiLang === 'hi' ? w.label_hi : w.label;
                  const detail =
                    uiLang === 'ta' ? w.detail_ta : uiLang === 'hi' ? w.detail_hi : w.detail;
                  return (
                    <div
                      key={w.key}
                      className="flex items-start gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5"
                    >
                      {w.severity === 'high' ? (
                        <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-red-600" />
                      ) : (
                        <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600" />
                      )}
                      <div>
                        <div className="text-sm font-bold">{label}</div>
                        <p className="mt-0.5 text-sm text-[var(--text-muted)]">{detail}</p>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* Safe Next Steps */}
          <section className="app-card-cream p-5 sm:p-6">
            <h2 className="text-base font-bold text-[var(--text-ink)]">
              {t.linkInspector.safeStepsTitle}
            </h2>
            <ul className="mt-3 space-y-2.5">
              {t.linkInspector.safeSteps.map((step) => (
                <li
                  key={step}
                  className="flex items-start gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5 text-sm font-medium"
                >
                  <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-600" />
                  <span>{step}</span>
                </li>
              ))}
            </ul>
          </section>
        </div>
      ) : (
        <section className="app-card p-8 text-center">
          <Link2 className="mx-auto h-9 w-9 text-blue-600" />
          <h2 className="mt-3 text-xl font-bold">{t.linkInspector.emptyTitle}</h2>
          <p className="mt-1.5 text-sm text-[var(--text-muted)]">{t.linkInspector.emptyDesc}</p>
        </section>
      )}
    </div>
  );
};
