import React, { useEffect, useMemo, useRef, useState } from 'react';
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
  Smartphone,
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
import { ImportedSmsPayload } from '../services/smsImportService';
import { ImportAnalysisMode, SmsImportPanel } from '../components/scanner/SmsImportPanel';
import { ANDROID_SHARE_EVENT_NAME } from '../App';
import {
  clearPendingShareRecovery,
  readPendingShareForRecovery,
} from '../services/androidShareBridge';
import {
  analyzeWithBackendRiskEngine,
  BackendRiskError,
} from '../services/backendRiskClient';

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
  const [importOpen, setImportOpen] = useState(false);
  const [pendingImport, setPendingImport] = useState<ImportedSmsPayload | null>(null);
  const [backendFallbackPayload, setBackendFallbackPayload] =
    useState<ImportedSmsPayload | null>(null);
  const [activeImportMeta, setActiveImportMeta] = useState<
    Pick<ImportedSmsPayload, 'source' | 'sender'> | null
  >(null);

  useEffect(() => {
    const applyPending = (incoming: ImportedSmsPayload | null) => {
      if (!incoming?.originalMessage) return;
      setPendingImport(incoming);
      setImportOpen(true);
      setBackendFallbackPayload(null);
      setErrorMsg(null);
    };

    applyPending(readPendingShareForRecovery());

    const handleWarmShare = (ev: Event) => {
      const customEv = ev as CustomEvent<ImportedSmsPayload>;
      applyPending(customEv.detail || readPendingShareForRecovery());
    };
    window.addEventListener(ANDROID_SHARE_EVENT_NAME, handleWarmShare);
    return () => window.removeEventListener(ANDROID_SHARE_EVENT_NAME, handleWarmShare);
  }, []);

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
    setActiveImportMeta(null);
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

  const runAnalysis = async (
    targetText: string,
    importMeta?: Pick<ImportedSmsPayload, 'source' | 'sender'> | null,
    mode: ImportAnalysisMode = 'local'
  ) => {
    const err = validate(targetText);
    if (err) {
      setErrorMsg(err);
      return;
    }

    setErrorMsg(null);
    setBackendFallbackPayload(null);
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
      const result =
        mode === 'backend'
          ? await analyzeWithBackendRiskEngine({
              message: targetText,
              uiLang,
              importSource: importMeta?.source,
              sender: importMeta?.sender,
              signal: controller.signal,
            })
          : await analyzeMessage(targetText, { signal: controller.signal });

      setActiveStage(t.scanner.stages.length);
      const finalResult = importMeta
        ? {
            ...result,
            message: targetText,
            import_source: importMeta.source,
            sms_sender: importMeta.sender,
          }
        : result;
      clearPendingShareRecovery();
      setCurrentResult(finalResult);
      navigate('/results');
    } catch (err) {
      if (!controller.signal.aborted) {
        if (mode === 'backend' && err instanceof BackendRiskError) {
          setErrorMsg(err.message);
          if (
            err.code === 'offline' ||
            err.code === 'network_error' ||
            err.code === 'server_unavailable' ||
            err.code === 'auth_expired'
          ) {
            setBackendFallbackPayload({
              originalMessage: targetText,
              sender: importMeta?.sender ?? null,
              extractedUrls: [],
              source: importMeta?.source ?? 'messages-import',
            });
          }
        } else {
          setErrorMsg(err instanceof Error ? err.message : t.scanner.errFailed);
        }
      }
    } finally {
      setAnalyzing(false);
      abortRef.current = null;
    }
  };

  const handleAnalyse = async () => {
    await runAnalysis(message, activeImportMeta, 'local');
  };

  const handleAnalyzeImportedSms = async (
    payload: ImportedSmsPayload,
    mode: ImportAnalysisMode = 'local'
  ) => {
    setMessage(payload.originalMessage.slice(0, MAX_CHARS));
    const meta = { source: payload.source, sender: payload.sender };
    setActiveImportMeta(meta);
    await runAnalysis(payload.originalMessage.slice(0, MAX_CHARS), meta, mode);
  };

  const handleLoadImportedSms = (payload: ImportedSmsPayload) => {
    setMessage(payload.originalMessage.slice(0, MAX_CHARS));
    setActiveImportMeta({ source: payload.source, sender: payload.sender });
    setErrorMsg(null);
    setImportOpen(false);
    pushToast(t.smsImport.toastImported, 'success');
  };

  return (
    <div className="space-y-6">
      <section>
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-2 rounded-full bg-[#DCE5D2] px-3.5 py-1.5 text-xs font-semibold text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
            <Lock className="h-3.5 w-3.5" />
            <span>{t.scanner.localProcessingLabel}</span>
          </div>
          <div className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 font-technical text-[11px] font-semibold text-[var(--text-muted)]">
            <span
              className={`h-2 w-2 rounded-full ${
                onnx.status === 'ready'
                  ? 'bg-[#87A96B]'
                  : onnx.status === 'error'
                    ? 'bg-[#C7473B]'
                    : 'animate-pulse bg-[#D5851F]'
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
              className="rounded-full bg-[#5A3E2B] px-3 py-1 text-xs font-semibold text-[#F8F6EF]"
            >
              {t.app.retryModel}
            </button>
          )}
        </div>
        <h1 className="mt-3 font-editorial text-3xl text-[#5A3E2B] dark:text-[#F8F6EF]">
          {t.scanner.title}
        </h1>
        <p className="mt-1.5 text-base leading-relaxed text-[var(--text-muted)]">
          {t.scanner.subtitle}
        </p>
      </section>

      <SmsImportPanel
        open={importOpen}
        initialPayload={pendingImport}
        analyzing={analyzing}
        onClose={() => {
          setImportOpen(false);
          setBackendFallbackPayload(null);
        }}
        onAnalyzeImported={handleAnalyzeImportedSms}
        onLoadIntoScanner={handleLoadImportedSms}
      />

      {backendFallbackPayload && errorMsg && (
        <section
          role="alert"
          className="app-card border border-[#D5851F]/50 bg-[#D5851F]/10 p-4 text-sm"
        >
          <div className="font-bold text-[#8F5309] dark:text-[#F1AC4D]">{errorMsg}</div>
          <p className="mt-1 text-xs text-[var(--text-ink)]">
            {t.smsImport.backendFallbackPrompt}
          </p>
          <button
            type="button"
            disabled={analyzing}
            onClick={() => runAnalysis(backendFallbackPayload.originalMessage, activeImportMeta, 'local')}
            className="mt-3 inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-[#5A3E2B] px-4 py-2 text-xs font-bold text-[#F8F6EF] hover:bg-[#473021]"
          >
            <ScanSearch className="h-4 w-4" />
            <span>{t.smsImport.runLocalFallbackBtn}</span>
          </button>
        </section>
      )}

      <section className="app-card p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label htmlFor="scanner-input" className="text-sm font-bold">
            {t.scanner.inputLabel}
          </label>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setImportOpen((prev) => !prev)}
              className={`inline-flex min-h-[44px] items-center gap-2 rounded-xl border px-3.5 py-2 text-sm font-semibold transition ${
                importOpen
                  ? 'border-[#87A96B] bg-[#DCE5D2]/60 text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]'
                  : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:bg-[var(--bg-cream)]'
              }`}
            >
              <Smartphone className="h-4 w-4 text-[#5A3E2B] dark:text-[#E2D4C0]" />
              <span>{t.scanner.importMessagesBtn}</span>
            </button>

            <button
              type="button"
              onClick={handlePaste}
              className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2 text-sm font-semibold transition hover:bg-[var(--bg-cream)]"
            >
              <ClipboardPaste className="h-4 w-4 text-[#87A96B]" />
              <span>{t.scanner.pasteBtn}</span>
            </button>

            {voiceInputEnabled && canListen && (
              <button
                type="button"
                onClick={handleVoice}
                className={`inline-flex min-h-[44px] items-center gap-2 rounded-xl border px-3.5 py-2 text-sm font-semibold transition ${
                  listening
                    ? 'border-[#C7473B] bg-[#C7473B]/12 text-[#B5372C] dark:text-[#F28D83]'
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
                    <Mic className="h-4 w-4 text-[#D5851F]" />
                    <span>{t.scanner.voiceBtn}</span>
                  </>
                )}
              </button>
            )}

            <button
              type="button"
              onClick={handleClear}
              disabled={!message && !analyzing}
              className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] px-3.5 py-2 text-sm font-semibold text-[var(--text-muted)] transition hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)] disabled:opacity-40"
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
          className="mt-3 w-full rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 text-base leading-relaxed text-[var(--text-ink)] placeholder:text-[var(--text-muted)]/70 focus:border-[#87A96B] focus:outline-none"
        />

        {interimVoice && (
          <div className="mt-2 rounded-xl border border-[#87A96B]/45 bg-[#DCE5D2]/50 px-3.5 py-2 text-xs text-[#304024] dark:bg-[#87A96B]/15 dark:text-[#C5D5B4]">
            <strong>{t.home.voiceInterimLabel}</strong> {interimVoice}
          </div>
        )}

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center gap-2 rounded-xl bg-[var(--bg-cream)] px-3 py-1.5 text-xs font-medium">
            <Globe2 className="h-4 w-4 text-[#5A3E2B] dark:text-[#E2D4C0]" />
            <span className="text-[var(--text-muted)]">{t.scanner.detectedLangLabel}:</span>
            <strong
              className={
                detectedLang && !detectedLang.supported ? 'text-[#C7473B]' : 'text-[var(--text-ink)]'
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
            className="mt-3 rounded-xl border border-[#C7473B]/40 bg-[#C7473B]/10 px-4 py-3 text-sm font-medium text-[#B5372C] dark:text-[#F28D83]"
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
            className="inline-flex min-h-[54px] w-full items-center justify-center gap-2 rounded-2xl bg-[#87A96B] px-7 py-3.5 text-base font-bold text-[#252A22] shadow-sm transition hover:bg-[#77995b] disabled:opacity-60 sm:w-auto"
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
            <h2 className="text-base font-bold text-[#5A3E2B] dark:text-[#F8F6EF]">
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
                        ? 'border-[#87A96B]/45 bg-[#DCE5D2]/50 dark:bg-[#87A96B]/15'
                        : isActive
                          ? 'border-[#D5851F]/50 bg-[#D5851F]/12'
                          : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-muted)]'
                    }`}
                  >
                    {isDone ? (
                      <CheckCircle2 className="h-5 w-5 shrink-0 text-[#56723F]" />
                    ) : isActive ? (
                      <Loader2 className="h-5 w-5 shrink-0 animate-spin text-[#D5851F]" />
                    ) : (
                      <span className="h-2.5 w-2.5 shrink-0 rounded-full bg-[var(--text-muted)]/40" />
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
        <h2 className="text-sm font-bold text-[#5A3E2B] dark:text-[#E2D4C0]">
          {t.scanner.samplesTitle}
        </h2>
        <div className="mt-3 grid gap-2.5 sm:grid-cols-2">
          {SYNTHETIC_SAMPLES.map((sample) => (
            <button
              key={sample.id}
              type="button"
              onClick={() => {
                setMessage(sample.text);
                setErrorMsg(null);
              }}
              className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5 text-left transition hover:border-[#87A96B]"
            >
              <div className="text-xs font-bold text-[#5A3E2B] dark:text-[#A8C48E]">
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
