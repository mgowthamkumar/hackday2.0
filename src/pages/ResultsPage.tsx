import React, { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  Link2,
  Lock,
  Save,
  ScanSearch,
  Share2,
  ShieldAlert,
  Square,
  Volume2,
} from 'lucide-react';
import { useTranslation } from '../i18n/useTranslation';
import { useAppStore } from '../stores/appStore';
import { useSpeech } from '../hooks/useSpeech';
import { addReport } from '../services/storageService';
import { extractUrlsFromText, inspectUrl } from '../services/linkInspectorService';
import { buildTextReport, downloadJson } from '../utils/formatters';
import { RiskBadge } from '../components/ui/Badge';
import { ScoreGauge } from '../components/ui/ScoreGauge';

function renderHighlightedSegments(text: string, phrases: string[]): React.ReactNode {
  if (!phrases.length) return text;
  const escaped = phrases
    .filter(Boolean)
    .sort((a, b) => b.length - a.length)
    .map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  if (!escaped.length) return text;

  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  return text.split(regex).map((part, i) => {
    const isMatch = phrases.some((p) => p.toLowerCase() === part.toLowerCase());
    if (!isMatch) return <React.Fragment key={i}>{part}</React.Fragment>;
    return (
      <mark
        key={i}
        className="rounded bg-[#D5851F]/25 px-1 py-0.5 font-semibold text-[#5A3E2B] underline decoration-[#D5851F] decoration-2 underline-offset-2 dark:bg-[#D5851F]/35 dark:text-[#F8F6EF]"
      >
        {part}
      </mark>
    );
  });
}

export const ResultsPage: React.FC = () => {
  const { t, uiLang } = useTranslation();
  const navigate = useNavigate();
  const { currentResult, retentionEnabled, readAloudEnabled, pushToast } = useAppStore();
  const { canSpeak, speaking, speak, stopSpeaking } = useSpeech(uiLang);

  const [consentOpen, setConsentOpen] = useState(false);
  const [consentChecked, setConsentChecked] = useState(false);
  const [keepImportedSms, setKeepImportedSms] = useState(true);
  const [saving, setSaving] = useState(false);

  const extractedUrls = useMemo(() => {
    if (!currentResult?.message) return [];
    return extractUrlsFromText(currentResult.message);
  }, [currentResult]);

  const inlineUrlCheck = useMemo(() => {
    if (!extractedUrls.length) return null;
    return inspectUrl(extractedUrls[0]).result ?? null;
  }, [extractedUrls]);

  if (!currentResult) {
    return (
      <div className="app-card mx-auto max-w-xl p-8 text-center">
        <h1 className="font-editorial text-2xl text-[#5A3E2B] dark:text-[#F8F6EF]">
          {t.results.noReportTitle}
        </h1>
        <p className="mt-2 text-sm text-[var(--text-muted)]">{t.results.noReportDesc}</p>
        <div className="mt-6 flex flex-wrap justify-center gap-3">
          <Link
            to="/scanner"
            className="inline-flex min-h-[48px] items-center gap-2 rounded-xl bg-[#87A96B] px-5 py-3 text-sm font-bold text-[#252A22]"
          >
            <ScanSearch className="h-4 w-4" />
            <span>{t.results.goToScanner}</span>
          </Link>
          <Link
            to="/history"
            className="inline-flex min-h-[48px] items-center gap-2 rounded-xl border border-[var(--border-subtle)] px-5 py-3 text-sm font-semibold"
          >
            {t.results.openHistory}
          </Link>
        </div>
      </div>
    );
  }

  const localizedCategory =
    t.categories[currentResult.fraud_category_key] || currentResult.fraud_category;
  const localizedExplanation =
    uiLang === 'ta'
      ? currentResult.explanation_ta
      : uiLang === 'hi'
        ? currentResult.explanation_hi
        : currentResult.explanation_en;
  const localizedActions =
    uiLang === 'ta'
      ? currentResult.recommended_actions_ta
      : uiLang === 'hi'
        ? currentResult.recommended_actions_hi
        : currentResult.recommended_actions;
  const detectedLangLabel =
    t.detectedLangLabels[currentResult.detected_language.code] ||
    currentResult.detected_language.label;

  const confidenceDisplay =
    typeof currentResult.confidence === 'number'
      ? `${Math.round(currentResult.confidence * 100)}%`
      : t.results.confidenceUnavailable;

  const handleReadAloud = () => {
    if (speaking) {
      stopSpeaking();
      return;
    }
    const speechText = `${localizedCategory}. ${t.risk[currentResult.risk_level]}. ${localizedExplanation}. ${localizedActions.join('. ')}`;
    const ok = speak(speechText);
    if (!ok) {
      pushToast(t.results.speechUnsupported, 'info');
    }
  };

  const handleShareOrExport = async () => {
    const text = buildTextReport({
      title: t.app.name,
      id: currentResult.analysis_id,
      category: localizedCategory,
      risk: t.risk[currentResult.risk_level],
      score: currentResult.risk_score,
      language: detectedLangLabel,
      explanation: localizedExplanation,
      actions: localizedActions,
      message: currentResult.message,
    });

    if (navigator.share) {
      try {
        await navigator.share({ title: `${t.app.name} — ${localizedCategory}`, text });
        pushToast(t.results.sharedToast, 'success');
        return;
      } catch {
        // Fall through
      }
    }

    try {
      await navigator.clipboard.writeText(text);
      pushToast(t.results.copiedToast, 'success');
    } catch {
      downloadJson(currentResult, `loanshield-${currentResult.analysis_id}.json`);
    }
  };

  const handleSaveLocally = async () => {
    if (!consentChecked) return;
    setSaving(true);
    try {
      await addReport(currentResult, {
        retainOriginalMessage: currentResult.import_source
          ? retentionEnabled || keepImportedSms
          : undefined,
        dedupeByAnalysisId: true,
      });
      pushToast(t.results.savedToast, 'success');
      setConsentOpen(false);
      setConsentChecked(false);
    } catch {
      pushToast(t.scanner.errFailed, 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Main Verdict Card */}
      <section className="app-card p-5 sm:p-7">
        <div className="flex flex-col items-center gap-6 sm:flex-row">
          <div className="flex shrink-0 flex-col items-center">
            <ScoreGauge score={currentResult.risk_score} level={currentResult.risk_level} size={138} />
            <span className="mt-1.5 text-xs font-semibold text-[var(--text-muted)]">
              {t.results.riskScoreLabel}
            </span>
          </div>

          <div className="w-full flex-1 space-y-3 text-center sm:text-left">
            <div className="text-xs font-semibold uppercase tracking-wide text-[var(--text-muted)]">
              {t.results.categoryLabel}
            </div>
            <h1 className="font-editorial text-2xl text-[#5A3E2B] dark:text-[#F8F6EF] sm:text-3xl">
              {localizedCategory}
            </h1>

            <div className="flex flex-wrap items-center justify-center gap-2 sm:justify-start">
              <RiskBadge level={currentResult.risk_level} />
              <span className="rounded-xl bg-[var(--bg-cream)] px-3 py-1.5 text-xs font-semibold">
                {t.results.confidenceLabel}: <span className="font-technical">{confidenceDisplay}</span>
              </span>
              <span className="rounded-xl bg-[var(--bg-cream)] px-3 py-1.5 text-xs font-semibold">
                {t.results.detectedLanguageLabel}: {detectedLangLabel}
              </span>
              {currentResult.import_source && (
                <span className="rounded-xl bg-[#DCE5D2] px-3 py-1.5 text-xs font-semibold text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
                  {t.results.importedBadge}
                </span>
              )}
              {currentResult.sms_sender && (
                <span className="rounded-xl bg-[var(--bg-cream)] px-3 py-1.5 text-xs font-semibold">
                  {t.results.senderLabel}: <span className="font-technical">{currentResult.sms_sender}</span>
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-center gap-3 pt-1 sm:justify-start">
              {readAloudEnabled && canSpeak && (
                <button
                  type="button"
                  onClick={handleReadAloud}
                  className={`inline-flex min-h-[44px] items-center gap-2 rounded-xl border px-4 py-2 text-sm font-semibold transition ${
                    speaking
                      ? 'border-[#D5851F] bg-[#D5851F]/15 text-[#8F5309] dark:text-[#F1AC4D]'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:bg-[var(--bg-cream)]'
                  }`}
                >
                  {speaking ? (
                    <>
                      <Square className="h-4 w-4" />
                      <span>{t.results.stopReadingBtn}</span>
                    </>
                  ) : (
                    <>
                      <Volume2 className="h-4 w-4 text-[#87A96B]" />
                      <span>{t.results.readAloudBtn}</span>
                    </>
                  )}
                </button>
              )}

              <span className="font-technical text-xs text-[var(--text-muted)]">
                {currentResult.processing_mode === 'backend-api'
                  ? t.results.processingBackendApi
                  : t.results.processingLocalOnnx}
                {currentResult.inference_ms != null ? ` (${currentResult.inference_ms} ms)` : ''}
              </span>
            </div>
            <p className="text-xs text-[var(--text-muted)]">{t.results.heuristicScoreNote}</p>
          </div>
        </div>
      </section>

      {currentResult.backend_analysis_status &&
        currentResult.backend_analysis_status !== 'complete' && (
          <section
            role="status"
            className="app-card border border-[#D5851F]/45 bg-[#D5851F]/10 p-4 text-sm"
          >
            <div className="font-bold text-[#8F5309] dark:text-[#F1AC4D]">
              {t.results.partialAnalysisTitle} ({currentResult.backend_analysis_status})
            </div>
            <p className="mt-1 text-xs leading-relaxed text-[var(--text-ink)]">
              {currentResult.backend_limitation_statement || t.results.unavailableWarning}
            </p>
          </section>
        )}

      {/* Simple Explanation */}
      <section className="app-card p-5 sm:p-6">
        <h2 className="text-base font-bold text-[#5A3E2B] dark:text-[#F8F6EF]">
          {t.results.explanationLabel}
        </h2>
        <p className="mt-2.5 text-base leading-relaxed text-[var(--text-ink)]">
          {localizedExplanation}
        </p>

        {currentResult.detected_indicators.length > 0 && (
          <div className="mt-4 space-y-2.5">
            {currentResult.detected_indicators.map((ind) => {
              const label =
                uiLang === 'ta' ? ind.label_ta : uiLang === 'hi' ? ind.label_hi : ind.label;
              const what =
                uiLang === 'ta' ? ind.what_ta : uiLang === 'hi' ? ind.what_hi : ind.what_en;
              return (
                <div
                  key={ind.key}
                  className="flex items-start gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5"
                >
                  {ind.severity === 'high' ? (
                    <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-[#C7473B]" />
                  ) : (
                    <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-[#D5851F]" />
                  )}
                  <div>
                    <div className="text-sm font-bold">{label}</div>
                    <p className="mt-0.5 text-sm text-[var(--text-muted)]">{what}</p>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Suspicious Phrases & Inline URL Check */}
      <section className="app-card p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-bold text-[#5A3E2B] dark:text-[#F8F6EF]">
            {t.results.suspiciousPhrasesLabel}
          </h2>
          {extractedUrls.length > 0 && (
            <button
              type="button"
              onClick={() => navigate('/link-inspector')}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[#D5851F]/40 bg-[#D5851F]/12 px-3.5 py-1.5 text-xs font-bold text-[#8F5309] dark:text-[#F1AC4D]"
            >
              <Link2 className="h-4 w-4" />
              <span>{t.results.inspectLinkBtn}</span>
            </button>
          )}
        </div>

        {!currentResult.message ? (
          <div className="mt-3 flex items-center gap-2.5 rounded-xl bg-[var(--bg-canvas)] p-4 text-sm text-[var(--text-muted)]">
            <Lock className="h-4 w-4 shrink-0 text-[#87A96B]" />
            <span>{t.results.noMessageRetained}</span>
          </div>
        ) : (
          <div className="mt-3 space-y-3">
            <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 text-base leading-relaxed">
              {renderHighlightedSegments(currentResult.message, currentResult.highlighted_phrases)}
            </div>
            {currentResult.highlighted_phrases.length === 0 && (
              <p className="text-xs text-[var(--text-muted)]">{t.results.noPhrasesFound}</p>
            )}
            {inlineUrlCheck && (
              <div className="rounded-xl border border-[#D5851F]/35 bg-[#D5851F]/10 p-3.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2 font-bold">
                  <span>{inlineUrlCheck.host}</span>
                  <span>
                    {t.risk[inlineUrlCheck.risk_level]} ({inlineUrlCheck.risk_score}/100)
                  </span>
                </div>
                <p className="mt-1 text-[var(--text-muted)]">{t.linkInspector.neverOpenedNote}</p>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Safe Next Steps */}
      <section className="app-card-cream p-5 sm:p-6">
        <h2 className="text-base font-bold text-[#5A3E2B] dark:text-[#F8F6EF]">
          {t.results.safeActionsLabel}
        </h2>
        <ul className="mt-3 space-y-2.5">
          {localizedActions.map((action) => (
            <li
              key={action}
              className="flex items-start gap-3 rounded-xl bg-[var(--bg-surface)] p-3.5 text-sm font-medium"
            >
              <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-[#6E8F53]" />
              <span>{action}</span>
            </li>
          ))}
        </ul>

        <div className="mt-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/80 p-3.5 text-xs leading-relaxed text-[var(--text-muted)]">
          <strong>{t.results.uncertaintyTitle}: </strong>
          {currentResult.risk_level === 'low'
            ? t.results.uncertaintyLow
            : t.results.uncertaintyGeneral}
        </div>
      </section>

      {/* Consent Panel for Saving Report */}
      {consentOpen && (
        <section className="app-card border-2 border-[#87A96B] p-5">
          <h3 className="text-base font-bold">{t.results.consentTitle}</h3>
          <p className="mt-1 text-sm text-[var(--text-muted)]">{t.results.consentDesc}</p>
          <p className="mt-1 text-xs font-medium text-[var(--text-muted)]">
            {retentionEnabled ? '✔ Message text saving: ON' : '✔ Message text saving: OFF'}
          </p>
          <label className="mt-3 flex cursor-pointer items-center gap-3 text-sm font-medium">
            <input
              type="checkbox"
              checked={consentChecked}
              onChange={(e) => setConsentChecked(e.target.checked)}
              className="h-5 w-5 accent-[#87A96B]"
            />
            <span>{t.results.consentCheckbox}</span>
          </label>
          {currentResult.import_source && currentResult.message && (
            <label className="mt-2.5 flex cursor-pointer items-center gap-3 text-sm font-medium">
              <input
                type="checkbox"
                checked={retentionEnabled || keepImportedSms}
                disabled={retentionEnabled}
                onChange={(e) => setKeepImportedSms(e.target.checked)}
                className="h-5 w-5 accent-[#87A96B]"
              />
              <span>{t.results.retainImportedCheckbox}</span>
            </label>
          )}
          <div className="mt-4 flex flex-wrap gap-2.5">
            <button
              type="button"
              disabled={!consentChecked || saving}
              onClick={handleSaveLocally}
              className="min-h-[44px] rounded-xl bg-[#87A96B] px-5 py-2.5 text-sm font-bold text-[#252A22] disabled:opacity-45"
            >
              {saving ? t.results.savingBtn : t.results.confirmSaveBtn}
            </button>
            <button
              type="button"
              onClick={() => {
                setConsentOpen(false);
                setConsentChecked(false);
              }}
              className="min-h-[44px] rounded-xl border border-[var(--border-subtle)] px-4 py-2.5 text-sm font-semibold"
            >
              {t.app.cancel}
            </button>
          </div>
        </section>
      )}

      {/* Primary Bottom Actions */}
      <section className="grid gap-3 sm:grid-cols-3">
        <button
          type="button"
          onClick={() => {
            stopSpeaking();
            navigate('/scanner');
          }}
          className="flex min-h-[52px] items-center justify-center gap-2 rounded-2xl bg-[#87A96B] px-4 py-3 text-sm font-bold text-[#252A22] transition hover:bg-[#77995b]"
        >
          <ScanSearch className="h-4 w-4" />
          <span>{t.results.scanAnotherBtn}</span>
        </button>

        <button
          type="button"
          onClick={() => setConsentOpen(!consentOpen)}
          className="flex min-h-[52px] items-center justify-center gap-2 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-3 text-sm font-bold transition hover:bg-[var(--bg-cream)]"
        >
          <Save className="h-4 w-4 text-[#5A3E2B] dark:text-[#A8C48E]" />
          <span>{t.results.saveReportBtn}</span>
        </button>

        <button
          type="button"
          onClick={handleShareOrExport}
          className="flex min-h-[52px] items-center justify-center gap-2 rounded-2xl bg-[#5A3E2B] px-4 py-3 text-sm font-bold text-[#F8F6EF] transition hover:bg-[#473021]"
        >
          <Share2 className="h-4 w-4" />
          <span>{t.results.shareExportBtn}</span>
        </button>
      </section>
    </div>
  );
};
