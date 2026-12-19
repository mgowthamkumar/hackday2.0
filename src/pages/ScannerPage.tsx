import React, { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import {
  ArrowRight,
  CheckCircle2,
  ClipboardPaste,
  Cpu,
  Eraser,
  Globe2,
  Loader2,
  Lock,
  ScanSearch,
  Sparkles,
} from 'lucide-react';
import {
  analyzeMessage,
  detectLanguage,
  MODEL_VERSION,
  SYNTHETIC_SAMPLES,
} from '../services/analysisService';
import { AnalysisResult } from '../types/analysis';
import { useAppStore } from '../stores/appStore';
import { CategoryBadge, RiskBadge } from '../components/ui/Badge';

const MAX_CHARS = 2000;

const PIPELINE_STAGES = [
  'Validating message structure',
  'Detecting script & language (EN / தமிழ் / Tanglish)',
  'Normalizing regional tokens',
  'Identifying fraud indicators & category',
  'Inspecting embedded URL patterns safely',
  'Computing risk assessment & bilingual explanation',
];

export const ScannerPage: React.FC = () => {
  const navigate = useNavigate();
  const { setCurrentResult, pushToast } = useAppStore();

  const [message, setMessage] = useState('');
  const [detailDepth, setDetailDepth] = useState<'standard' | 'detailed'>('detailed');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [activeStage, setActiveStage] = useState<number>(-1);
  const [previewResult, setPreviewResult] = useState<AnalysisResult | null>(null);

  const detectedLang = useMemo(() => {
    const trimmed = message.trim();
    if (!trimmed) return null;
    return detectLanguage(trimmed);
  }, [message]);

  const handlePaste = async () => {
    try {
      if (!navigator.clipboard?.readText) {
        pushToast('Clipboard paste unavailable — please paste manually (Ctrl+V).', 'info');
        return;
      }
      const clip = await navigator.clipboard.readText();
      if (!clip.trim()) {
        pushToast('Clipboard is empty.', 'info');
        return;
      }
      setMessage(clip.slice(0, MAX_CHARS));
      setErrorMsg(null);
      setPreviewResult(null);
      pushToast('Message pasted from clipboard.', 'success');
    } catch {
      pushToast('Clipboard permission denied — press Ctrl+V inside the box.', 'warning');
    }
  };

  const handleClear = () => {
    setMessage('');
    setErrorMsg(null);
    setPreviewResult(null);
    setActiveStage(-1);
  };

  const validate = (text: string): string | null => {
    const trimmed = text.trim();
    if (!trimmed) return 'Please paste a loan message to analyse.';
    if (trimmed.length < 10) return 'Message is too short. Paste at least 10 characters.';
    if (trimmed.length > MAX_CHARS) return `Message exceeds ${MAX_CHARS} characters.`;
    if (/^[\s\W_]*$/.test(trimmed)) return 'No readable text detected. Paste a real message.';
    const lang = detectLanguage(trimmed);
    if (!lang.supported) {
      return 'Unsupported script detected. LoanShield AI currently supports English, Tamil, Tanglish, and mixed Tamil–English.';
    }
    return null;
  };

  const handleAnalyse = async () => {
    const err = validate(message);
    if (err) {
      setErrorMsg(err);
      setPreviewResult(null);
      return;
    }

    setErrorMsg(null);
    setAnalyzing(true);
    setPreviewResult(null);

    try {
      for (let i = 0; i < PIPELINE_STAGES.length; i++) {
        setActiveStage(i);
        await new Promise((r) => window.setTimeout(r, 170));
      }
      const result = await analyzeMessage(message, { detailDepth });
      setActiveStage(PIPELINE_STAGES.length);
      setPreviewResult(result);
      setCurrentResult(result);
    } catch {
      setErrorMsg('Local analysis encountered an unexpected error. Please try again.');
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <section className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
        <div>
          <div className="inline-flex items-center gap-1.5 rounded-full bg-[#DCE5D2] px-3 py-1 font-technical text-[11px] font-medium text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
            <Lock className="h-3 w-3" />
            <span>On-Device · Automatic Fraud Classification</span>
          </div>
          <h1 className="mt-2.5 font-editorial text-3xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6] sm:text-4xl">
            Understand Before You Trust.
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-[var(--text-muted)]">
            Paste any loan offer, SMS, or WhatsApp message below. You do not need to select a scam
            type — LoanShield AI automatically classifies the category, flags suspicious indicators,
            and generates English and Tamil explanations locally.
          </p>
        </div>

        <div className="flex items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs">
          <Cpu className="h-4 w-4 text-[#87A96B]" />
          <div>
            <div className="font-semibold text-[var(--text-ink)]">Local Processing</div>
            <div className="font-technical text-[10px] text-[var(--text-muted)]">
              {MODEL_VERSION} · Zero Upload
            </div>
          </div>
        </div>
      </section>

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Main Input Card */}
        <section className="editorial-card p-6 lg:col-span-8">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="scanner-textarea" className="text-sm font-semibold text-[var(--text-ink)]">
              Suspicious Loan Message
            </label>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handlePaste}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-1.5 text-xs font-medium text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)]"
              >
                <ClipboardPaste className="h-3.5 w-3.5 text-[#87A96B]" />
                Paste Message
              </button>
              <button
                type="button"
                onClick={handleClear}
                disabled={!message && !previewResult}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-transparent px-3 py-1.5 text-xs font-medium text-[var(--text-muted)] transition hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)] disabled:opacity-40"
              >
                <Eraser className="h-3.5 w-3.5" />
                Clear
              </button>
            </div>
          </div>

          <textarea
            id="scanner-textarea"
            value={message}
            maxLength={MAX_CHARS}
            onChange={(e) => {
              setMessage(e.target.value);
              if (errorMsg) setErrorMsg(null);
            }}
            rows={7}
            placeholder="Paste message in English, தமிழ், or Tanglish... e.g. 'Congratulations! Your ₹2 lakh loan is approved. Pay ₹999 processing charges immediately.'"
            className="mt-3 w-full rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 text-sm leading-relaxed text-[var(--text-ink)] placeholder:text-[var(--text-muted)]/65 focus:border-[#87A96B] focus:outline-none"
          />

          {/* Status Strip: Character Counter & Language Indicator */}
          <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--bg-cream)] px-2.5 py-1 text-xs">
                <Globe2 className="h-3.5 w-3.5 text-[#5A3E2B] dark:text-[#D8C7AE]" />
                <span className="text-[var(--text-muted)]">Detected:</span>
                <strong
                  className={
                    detectedLang && !detectedLang.supported
                      ? 'text-[#C7473B]'
                      : 'text-[var(--text-ink)]'
                  }
                >
                  {detectedLang ? detectedLang.label : 'Waiting for input'}
                </strong>
                {detectedLang?.confidence ? (
                  <span className="font-technical text-[11px] text-[var(--text-muted)]">
                    ({Math.round(detectedLang.confidence * 100)}%)
                  </span>
                ) : null}
              </span>
            </div>

            <span
              className={`font-technical text-xs ${
                message.length > 1800 ? 'font-semibold text-[#D5851F]' : 'text-[var(--text-muted)]'
              }`}
            >
              {message.length} / {MAX_CHARS}
            </span>
          </div>

          {errorMsg && (
            <div
              role="alert"
              className="mt-3 rounded-xl border border-[#C7473B]/35 bg-[#C7473B]/10 px-4 py-2.5 text-xs font-medium text-[#C7473B] dark:text-[#F08A80]"
            >
              {errorMsg}
            </div>
          )}

          {/* Analysis Depth + Submit */}
          <div className="mt-5 flex flex-col justify-between gap-4 border-t border-[var(--border-subtle)] pt-5 sm:flex-row sm:items-center">
            <div className="flex items-center gap-2 text-xs">
              <span className="text-[var(--text-muted)]">Explanation depth:</span>
              {(['standard', 'detailed'] as const).map((depth) => (
                <button
                  key={depth}
                  type="button"
                  onClick={() => setDetailDepth(depth)}
                  className={`rounded-lg px-3 py-1.5 font-medium capitalize transition ${
                    detailDepth === depth
                      ? 'bg-[#5A3E2B] text-[#F5F0E6]'
                      : 'bg-[var(--bg-cream)] text-[var(--text-muted)] hover:text-[var(--text-ink)]'
                  }`}
                >
                  {depth}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={handleAnalyse}
              disabled={analyzing}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-[#87A96B] px-6 py-3 text-sm font-semibold text-[#242B23] shadow-sm transition hover:bg-[#76985b] disabled:opacity-60"
            >
              {analyzing ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  <span>Analysing On-Device...</span>
                </>
              ) : (
                <>
                  <ScanSearch className="h-4 w-4" />
                  <span>Analyse Message</span>
                </>
              )}
            </button>
          </div>
        </section>

        {/* Synthetic Samples Sidebar */}
        <aside className="editorial-card-cream p-5 lg:col-span-4">
          <div className="flex items-center gap-2 font-technical text-xs font-semibold uppercase tracking-wider text-[#5A3E2B] dark:text-[#D8C7AE]">
            <Sparkles className="h-3.5 w-3.5 text-[#D5851F]" />
            Synthetic Samples
          </div>
          <p className="mt-1.5 text-xs leading-relaxed text-[var(--text-muted)]">
            Load a clearly labelled synthetic demonstration message to test automatic
            classification across English, Tamil, and Tanglish.
          </p>

          <div className="mt-4 space-y-2.5">
            {SYNTHETIC_SAMPLES.map((sample) => (
              <button
                key={sample.id}
                type="button"
                onClick={() => {
                  setMessage(sample.text);
                  setErrorMsg(null);
                  setPreviewResult(null);
                }}
                className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3 text-left transition hover:border-[#87A96B]"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-[var(--text-ink)]">
                    {sample.title}
                  </span>
                  <span className="rounded bg-[var(--bg-cream)] px-1.5 py-0.5 font-technical text-[10px] text-[var(--text-muted)]">
                    {sample.languageTag}
                  </span>
                </div>
                <p className="mt-1 line-clamp-2 text-[11px] text-[var(--text-muted)]">
                  {sample.text}
                </p>
              </button>
            ))}
          </div>
        </aside>
      </div>

      {/* Animated Local Inference Pipeline */}
      <AnimatePresence>
        {(analyzing || previewResult) && (
          <motion.section
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            className="editorial-card p-6"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-editorial text-lg font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
                On-Device Inference Pipeline
              </h2>
              <span className="font-technical text-xs text-[var(--text-muted)]">
                {analyzing ? 'Processing locally...' : 'Completed'}
              </span>
            </div>

            <div className="mt-4 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
              {PIPELINE_STAGES.map((stage, idx) => {
                const isDone = activeStage > idx || (!analyzing && previewResult !== null);
                const isActive = analyzing && activeStage === idx;
                return (
                  <div
                    key={stage}
                    className={`flex items-center gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs transition ${
                      isDone
                        ? 'border-[#87A96B]/40 bg-[#DCE5D2]/40 text-[var(--text-ink)] dark:bg-[#87A96B]/10'
                        : isActive
                          ? 'border-[#D5851F]/50 bg-[#D5851F]/10 text-[var(--text-ink)]'
                          : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-muted)]'
                    }`}
                  >
                    {isDone ? (
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-[#6E8F53]" />
                    ) : isActive ? (
                      <Loader2 className="h-4 w-4 shrink-0 animate-spin text-[#D5851F]" />
                    ) : (
                      <span className="h-2 w-2 shrink-0 rounded-full bg-[var(--text-muted)]/40" />
                    )}
                    <span className="truncate">{stage}</span>
                  </div>
                );
              })}
            </div>
          </motion.section>
        )}
      </AnimatePresence>

      {/* Instant Result Summary Card */}
      <AnimatePresence>
        {previewResult && (
          <motion.section
            initial={{ opacity: 0, y: 14 }}
            animate={{ opacity: 1, y: 0 }}
            className="editorial-card border-2 border-[#87A96B]/45 p-6"
          >
            <div className="flex flex-col justify-between gap-4 border-b border-[var(--border-subtle)] pb-5 md:flex-row md:items-center">
              <div className="space-y-2">
                <div className="font-technical text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                  Automatically Identified Fraud Category
                </div>
                <div className="flex flex-wrap items-center gap-2.5">
                  <h2 className="font-editorial text-2xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
                    {previewResult.fraud_category}
                  </h2>
                  <RiskBadge level={previewResult.risk_level} />
                </div>
              </div>

              <div className="flex items-center gap-4">
                <div className="text-right">
                  <div className="font-technical text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                    Risk Score
                  </div>
                  <div className="font-technical text-3xl font-semibold text-[var(--text-ink)]">
                    {previewResult.risk_score}
                    <span className="text-sm text-[var(--text-muted)]">/100</span>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => navigate('/results')}
                  className="inline-flex items-center gap-2 rounded-xl bg-[#5A3E2B] px-5 py-3 text-sm font-semibold text-[#F5F0E6] transition hover:bg-[#473021]"
                >
                  <span>View Full Report</span>
                  <ArrowRight className="h-4 w-4" />
                </button>
              </div>
            </div>

            <div className="mt-5 grid gap-4 md:grid-cols-2">
              <div className="rounded-xl bg-[var(--bg-canvas)] p-4">
                <div className="font-technical text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                  Simple English Summary
                </div>
                <p className="mt-1.5 text-sm leading-relaxed text-[var(--text-ink)]">
                  {previewResult.explanation_en}
                </p>
              </div>
              <div className="rounded-xl bg-[var(--bg-canvas)] p-4">
                <div className="font-technical text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                  தமிழ் விளக்கம் (Tamil)
                </div>
                <p className="mt-1.5 text-sm leading-relaxed text-[var(--text-ink)]">
                  {previewResult.explanation_ta}
                </p>
              </div>
            </div>

            <div className="mt-4 flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--text-muted)]">
              <div className="flex flex-wrap items-center gap-2">
                <span>Detected indicators: {previewResult.detected_indicators.length}</span>
                <span>·</span>
                <CategoryBadge category={previewResult.detected_language.label} />
              </div>
              <span>{previewResult.transparency_note}</span>
            </div>
          </motion.section>
        )}
      </AnimatePresence>
    </div>
  );
};
