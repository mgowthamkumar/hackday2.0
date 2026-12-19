import React, { useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import {
  CheckCircle2,
  ClipboardPaste,
  Eraser,
  Globe2,
  Loader2,
  Lock,
  Mic,
  ScanSearch,
  Square,
} from 'lucide-react';
import { useTranslation } from '../i18n/useTranslation';
import { useAppStore } from '../stores/appStore';
import { useSpeech } from '../hooks/useSpeech';
import { useOnnxStatus } from '../hooks/useOnnxStatus';
import {
  analyzeMessage,
  detectLanguage,
  SYNTHETIC_SAMPLES,
} from '../services/analysisService';

const MAX_CHARS = 2000;

export const ScannerPage: React.FC = () => {
  const { t, uiLang } = useTranslation();
  const navigate = useNavigate();
  const { voiceInputEnabled, setCurrentResult, pushToast } = useAppStore();
  const { canListen, listening, startListening, stopListening } = useSpeech(uiLang);
  const onnx = useOnnxStatus(true);
  const abortRef = useRef<AbortController | null>(null);

  const [message, setMessage] = useState('');
  const [interimVoice, setInterimVoice] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [activeStage, setActiveStage] = useState(-1);

  const detectedLang = useMemo(() => {
    const trimmed = message.trim();
    if (!trimmed) return null;
    return detectLanguage(trimmed);
  }, [message]);

  const detectedLangLabel = detectedLang
    ? t.detectedLangLabels[detectedLang.code]
    : t.detectedLangLabels.waiting;

  const handlePaste = async () => {
    try {
      if (!navigator.clipboard?.readText) {
        pushToast(t.home.toastClipboardDenied, 'info');
        return;
      }
      const clip = await navigator.clipboard.readText();
      if (!clip.trim()) {
        pushToast(t.home.toastClipboardEmpty, 'info');
        return;
      }
      setMessage(clip.slice(0, MAX_CHARS));
      setErrorMsg(null);
      pushToast(t.home.toastPasted, 'success');
    } catch {
      pushToast(t.home.toastClipboardDenied, 'warning');
    }
  };

  const handleVoice = () => {
    if (listening) {
      stopListening();
      setInterimVoice('');
      return;
    }
    startListening({
      onTranscript: (spoken, isFinal) => {
        if (isFinal) {
          setMessage((prev) => `${prev ? `${prev} ` : ''}${spoken}`.slice(0, MAX_CHARS));
          setInterimVoice('');
          setErrorMsg(null);
        } else {
          setInterimVoice(spoken);
        }
      },
      onError: (reason) => {
        setInterimVoice('');
        if (reason === 'not-allowed' || reason === 'service-not-allowed') {
          pushToast(t.home.voicePermissionDenied, 'error');
        } else {
          pushToast(t.home.voiceErrorGeneric, 'warning');
        }
      },
      onUnsupported: () => pushToast(t.home.toastVoiceUnsupported, 'info'),
    });
  };

  const handleClear = () => {
    abortRef.current?.abort();
    setMessage('');
    setInterimVoice('');
    setErrorMsg(null);
    setActiveStage(-1);
    setAnalyzing(false);
  };

  const validate = (text: string): string | null => {
    const trimmed = text.trim();
    if (!trimmed) return t.scanner.errEmpty;
    if (trimmed.length < 10) return t.scanner.errShort;
    if (trimmed.length > MAX_CHARS) return t.scanner.errLong;
    if (/^[\s\W_]*$/.test(trimmed)) return t.scanner.errNoText;
    const lang = detectLanguage(trimmed);
    if (!lang.supported) return t.scanner.errUnsupported;
    return null;
  };

  const handleAnalyse = async () => {
    const err = validate(message);
    if (err) {
      setErrorMsg(err);
      return;
    }

    setErrorMsg(null);
    setAnalyzing(true);
    const controller = new AbortController();
    abortRef.current = controller;
    try {
      for (let i = 0; i < t.scanner.stages.length - 1; i++) {
        if (controller.signal.aborted) return;
        setActiveStage(i);
        await new Promise((r) => window.setTimeout(r, 110));
      }
      setActiveStage(t.scanner.stages.length - 1);
      const result = await analyzeMessage(message, { signal: controller.signal });
      setActiveStage(t.scanner.stages.length);
      setCurrentResult(result);
      navigate('/results');
    } catch (err) {
      if (!controller.signal.aborted) {
        setErrorMsg(err instanceof Error ? err.message : t.scanner.errFailed);
      }
    } finally {
      setAnalyzing(false);
      abortRef.current = null;
    }
  };

  return (
    <div className="space-y-6">
      <section>
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-2 rounded-full border border-emerald-200 bg-emerald-50 px-3.5 py-1 text-xs font-semibold text-emerald-800 dark:border-emerald-800/60 dark:bg-emerald-950/40 dark:text-emerald-300">
            <Lock className="h-3.5 w-3.5" />
            <span>{t.scanner.localProcessingLabel}</span>
          </div>
          <div className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1 font-technical text-[11px] font-semibold text-[var(--text-muted)]">
            <span
              className={`h-2 w-2 rounded-full ${
                onnx.status === 'ready'
                  ? 'bg-emerald-500'
                  : onnx.status === 'error'
                    ? 'bg-red-500'
                    : 'animate-pulse bg-amber-500'
              }`}
            />
            <span>
              {onnx.status === 'ready'
                ? `${t.app.modelReady} · ${onnx.metadata?.model_version || 'ONNX'}`
                : onnx.status === 'error'
                  ? onnx.error || t.app.modelError
                  : t.app.modelLoading}
            </span>
          </div>
          {onnx.status === 'error' && (
            <button
              type="button"
              onClick={() => onnx.retry()}
              className="rounded-full bg-blue-600 px-3 py-1 text-xs font-semibold text-white hover:bg-blue-700"
            >
              {t.app.retryModel}
            </button>
          )}
        </div>
        <h1 className="mt-3 text-2xl font-bold tracking-tight text-[var(--text-ink)] sm:text-3xl">
          {t.scanner.title}
        </h1>
        <p className="mt-1.5 text-sm leading-relaxed text-[var(--text-muted)] sm:text-base">
          {t.scanner.subtitle}
        </p>
      </section>

      <section className="app-card p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label htmlFor="scanner-input" className="text-sm font-bold">
            {t.scanner.inputLabel}
          </label>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={handlePaste}
              className="inline-flex min-h-[42px] items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2 text-xs font-semibold transition hover:bg-[var(--bg-cream)] sm:text-sm"
            >
              <ClipboardPaste className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              <span>{t.scanner.pasteBtn}</span>
            </button>

            {voiceInputEnabled && canListen && (
              <button
                type="button"
                onClick={handleVoice}
                className={`inline-flex min-h-[42px] items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition sm:text-sm ${
                  listening
                    ? 'border-red-300 bg-red-50 text-red-700 dark:border-red-800 dark:bg-red-950/50 dark:text-red-300'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:bg-[var(--bg-cream)]'
                }`}
              >
                {listening ? (
                  <>
                    <Square className="h-3.5 w-3.5" />
                    <span>{t.scanner.listeningBtn}</span>
                  </>
                ) : (
                  <>
                    <Mic className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                    <span>{t.scanner.voiceBtn}</span>
                  </>
                )}
              </button>
            )}

            <button
              type="button"
              onClick={handleClear}
              disabled={!message && !analyzing}
              className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] px-3.5 py-2 text-xs font-semibold text-[var(--text-muted)] transition hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)] disabled:opacity-40 sm:text-sm"
            >
              <Eraser className="h-4 w-4" />
              <span>{t.scanner.clearBtn}</span>
            </button>
          </div>
        </div>

        <textarea
          id="scanner-input"
          value={message}
          maxLength={MAX_CHARS}
          onChange={(e) => {
            setMessage(e.target.value);
            if (errorMsg) setErrorMsg(null);
          }}
          rows={6}
          placeholder={t.scanner.placeholder}
          className="mt-3 w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 text-sm leading-relaxed text-[var(--text-ink)] placeholder:text-[var(--text-muted)]/70 focus:border-blue-600 focus:outline-none sm:text-base"
        />

        {interimVoice && (
          <div className="mt-2 rounded-xl border border-blue-200 bg-blue-50 px-3.5 py-2 text-xs text-blue-800 dark:border-blue-800/50 dark:bg-blue-950/40 dark:text-blue-200">
            <strong>{t.home.voiceInterimLabel}</strong> {interimVoice}
          </div>
        )}

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center gap-2 rounded-xl bg-[var(--bg-cream)] px-3 py-1.5 text-xs font-medium">
            <Globe2 className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            <span className="text-[var(--text-muted)]">{t.scanner.detectedLangLabel}:</span>
            <strong
              className={
                detectedLang && !detectedLang.supported ? 'text-red-600' : 'text-[var(--text-ink)]'
              }
            >
              {detectedLangLabel}
            </strong>
          </div>

          <span className="font-technical text-xs text-[var(--text-muted)]">
            {message.length} / {MAX_CHARS}
          </span>
        </div>

        {errorMsg && (
          <div
            role="alert"
            className="mt-3 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm font-medium text-red-700 dark:border-red-800/50 dark:bg-red-950/50 dark:text-red-300"
          >
            {errorMsg}
          </div>
        )}

        <div className="mt-5 flex flex-col gap-3 border-t border-[var(--border-subtle)] pt-5 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-xs text-[var(--text-muted)]">{t.scanner.autoCategoryNote}</p>

          <button
            type="button"
            onClick={handleAnalyse}
            disabled={analyzing}
            className="inline-flex min-h-[50px] w-full items-center justify-center gap-2 rounded-xl bg-blue-600 px-7 py-3 text-sm font-bold text-white shadow-sm transition hover:bg-blue-700 disabled:opacity-60 sm:w-auto sm:text-base"
          >
            {analyzing ? (
              <>
                <Loader2 className="h-5 w-5 animate-spin" />
                <span>{t.scanner.analysingBtn}</span>
              </>
            ) : (
              <>
                <ScanSearch className="h-5 w-5" />
                <span>{t.scanner.analyseBtn}</span>
              </>
            )}
          </button>
        </div>
      </section>

      {/* Progress Stages */}
      <AnimatePresence>
        {analyzing && (
          <motion.section
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            className="app-card p-5 sm:p-6"
          >
            <h2 className="text-base font-bold text-[var(--text-ink)]">
              {t.scanner.stagesTitle}
            </h2>
            <div className="mt-3 grid gap-2.5 sm:grid-cols-2">
              {t.scanner.stages.map((label, idx) => {
                const isDone = activeStage > idx;
                const isActive = activeStage === idx;
                return (
                  <div
                    key={label}
                    className={`flex items-center gap-3 rounded-xl border px-4 py-3 text-sm font-medium ${
                      isDone
                        ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-800/50 dark:bg-emerald-950/40 dark:text-emerald-300'
                        : isActive
                          ? 'border-blue-200 bg-blue-50 text-blue-800 dark:border-blue-800/50 dark:bg-blue-950/40 dark:text-blue-200'
                          : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-muted)]'
                    }`}
                  >
                    {isDone ? (
                      <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-600" />
                    ) : isActive ? (
                      <Loader2 className="h-5 w-5 shrink-0 animate-spin text-blue-600" />
                    ) : (
                      <span className="h-2.5 w-2.5 shrink-0 rounded-full bg-slate-400/50" />
                    )}
                    <span>{label}</span>
                  </div>
                );
              })}
            </div>
          </motion.section>
        )}
      </AnimatePresence>

      {/* Sample Messages */}
      <section className="app-card-cream p-5 sm:p-6">
        <h2 className="text-sm font-bold text-[var(--text-ink)]">{t.scanner.samplesTitle}</h2>
        <div className="mt-3 grid gap-2.5 sm:grid-cols-2">
          {SYNTHETIC_SAMPLES.map((sample) => (
            <button
              key={sample.id}
              type="button"
              onClick={() => {
                setMessage(sample.text);
                setErrorMsg(null);
              }}
              className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5 text-left transition hover:border-blue-400"
            >
              <div className="text-xs font-bold text-blue-700 dark:text-blue-400">
                {uiLang === 'ta'
                  ? sample.label_ta
                  : uiLang === 'hi'
                    ? sample.label_hi
                    : sample.label_en}
              </div>
              <p className="mt-1 line-clamp-2 text-xs text-[var(--text-muted)]">{sample.text}</p>
            </button>
          ))}
        </div>
      </section>
    </div>
  );
};
