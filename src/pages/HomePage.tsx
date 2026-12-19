import React, { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  ClipboardPaste,
  Cpu,
  History,
  Lightbulb,
  Link2,
  Loader2,
  Lock,
  Mic,
  RefreshCw,
  ScanSearch,
  ShieldCheck,
  Square,
} from 'lucide-react';
import { useTranslation } from '../i18n/useTranslation';
import { useAppStore } from '../stores/appStore';
import { useSpeech } from '../hooks/useSpeech';
import { useOnnxStatus } from '../hooks/useOnnxStatus';
import { useReports } from '../hooks/useReports';
import { analyzeMessage, detectLanguage, SYNTHETIC_SAMPLES } from '../services/analysisService';
import { formatDateTime } from '../utils/formatters';
import { CategoryBadge, RiskBadge } from '../components/ui/Badge';

const TIPS_BY_LANG = {
  en: [
    'Real banks never ask you to pay a fee or share an OTP before giving you a loan.',
    'If a message says "pay ₹999 now or offer expires today", slow down and check with your bank.',
    'Never tap unknown web links or install APK files sent on WhatsApp.',
  ],
  ta: [
    'உண்மையான வங்கிகள் கடன் கொடுக்கும் முன் கட்டணம் செலுத்தவோ OTP பகிரவோ ஒருபோதும் கேட்காது.',
    '"இப்போதே ₹999 செலுத்துங்கள்" என அவசரப்படுத்தினால், நிதானித்து வங்கியில் விசாரியுங்கள்.',
    'WhatsApp-இல் வரும் தெரியாத இணைப்புகளையோ APK செயலிகளையோ தொடாதீர்கள்.',
  ],
  hi: [
    'असली बैंक लोन देने से पहले कभी भी प्रोसेसिंग फ़ीस या OTP नहीं माँगते।',
    'अगर संदेश में "अभी 999 रुपये भरें वरना ऑफ़र ख़त्म" लिखा हो, तो रुकें और बैंक से पूछें।',
    'WhatsApp पर आए अनजान लिंक पर क्लिक न करें और न कोई APK ऐप डाउनलोड करें।',
  ],
};

export const HomePage: React.FC = () => {
  const { t, uiLang } = useTranslation();
  const navigate = useNavigate();
  const { voiceInputEnabled, setCurrentResult, pushToast } = useAppStore();
  const { canListen, listening, startListening, stopListening } = useSpeech(uiLang);
  const onnx = useOnnxStatus(true);
  const { reports } = useReports();

  const [message, setMessage] = useState('');
  const [interimVoice, setInterimVoice] = useState('');
  const [checking, setChecking] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [tipIndex, setTipIndex] = useState(0);

  const tips = TIPS_BY_LANG[uiLang];

  const stats = useMemo(() => {
    const total = reports.length;
    const high = reports.filter((r) => r.risk_level === 'high').length;
    const medium = reports.filter((r) => r.risk_level === 'medium').length;
    const low = reports.filter((r) => r.risk_level === 'low').length;
    return { total, high, medium, low };
  }, [reports]);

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
      setMessage(clip.slice(0, 2000));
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
          setMessage((prev) => `${prev ? `${prev} ` : ''}${spoken}`.slice(0, 2000));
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

  const handleCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = message.trim();
    if (trimmed.length < 10) {
      setErrorMsg(t.home.errShort);
      return;
    }
    const langInfo = detectLanguage(trimmed);
    if (!langInfo.supported) {
      setErrorMsg(t.home.errUnsupported);
      return;
    }

    setErrorMsg(null);
    setChecking(true);
    try {
      const result = await analyzeMessage(trimmed);
      setCurrentResult(result);
      navigate('/results');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : t.scanner.errFailed);
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Welcome & ONNX Status Header */}
      <section className="rounded-2xl bg-gradient-to-br from-slate-900 via-slate-900 to-blue-950 p-6 text-white shadow-sm sm:p-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="inline-flex items-center gap-2 rounded-full border border-white/15 bg-white/10 px-3 py-1 text-xs font-medium text-blue-100">
            <Lock className="h-3.5 w-3.5 text-emerald-400" />
            <span>{t.home.privacyText}</span>
          </div>

          <div className="flex items-center gap-2">
            <div className="inline-flex items-center gap-1.5 rounded-full border border-white/15 bg-white/10 px-3 py-1 font-technical text-[11px] font-medium text-slate-200">
              <span
                className={`h-2 w-2 rounded-full ${
                  onnx.status === 'ready'
                    ? 'bg-emerald-400'
                    : onnx.status === 'error'
                      ? 'bg-red-400'
                      : 'animate-pulse bg-amber-400'
                }`}
              />
              <span>
                {onnx.status === 'ready'
                  ? `${t.app.modelReady} · ${onnx.metadata?.model_version || 'ONNX'}`
                  : onnx.status === 'error'
                    ? t.app.modelError
                    : t.app.modelLoading}
              </span>
            </div>
            {onnx.status === 'error' && (
              <button
                type="button"
                onClick={() => onnx.retry()}
                className="rounded-full bg-white/15 px-3 py-1 text-xs font-semibold hover:bg-white/25"
              >
                {t.app.retryModel}
              </button>
            )}
          </div>
        </div>

        <h1 className="mt-4 text-2xl font-bold tracking-tight sm:text-3xl">{t.home.heading}</h1>
        <p className="mt-2 max-w-2xl text-sm leading-relaxed text-slate-300 sm:text-base">
          {t.home.subheading}
        </p>
      </section>

      {/* Fraud Detection Overview (Real Local IndexedDB Counts) */}
      <section aria-label={t.home.overviewTitle} className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-bold uppercase tracking-wider text-[var(--text-muted)]">
            {t.home.overviewTitle}
          </h2>
          <Link
            to="/scanner"
            className="inline-flex items-center gap-1 text-xs font-semibold text-blue-600 hover:underline dark:text-blue-400"
          >
            <span>{t.nav.scan}</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {[
            { label: t.home.totalScansLabel, value: stats.total, tone: 'text-[var(--text-ink)]' },
            { label: t.home.highRiskLabel, value: stats.high, tone: 'text-red-600 dark:text-red-400' },
            {
              label: t.home.mediumRiskLabel,
              value: stats.medium,
              tone: 'text-amber-600 dark:text-amber-400',
            },
            {
              label: t.home.lowRiskLabel,
              value: stats.low,
              tone: 'text-emerald-600 dark:text-emerald-400',
            },
          ].map((item) => (
            <div key={item.label} className="app-card p-4">
              <div className="text-xs font-medium text-[var(--text-muted)]">{item.label}</div>
              <div className={`mt-1.5 font-technical text-2xl font-bold ${item.tone}`}>
                {item.value}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Quick Loan Message Analyzer */}
      <section className="app-card p-5 sm:p-6">
        <form onSubmit={handleCheck} className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={handlePaste}
                className="inline-flex min-h-[42px] items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2 text-xs font-semibold text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)] sm:text-sm"
              >
                <ClipboardPaste className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                <span>{t.home.pasteButton}</span>
              </button>

              {voiceInputEnabled && canListen && (
                <button
                  type="button"
                  onClick={handleVoice}
                  className={`inline-flex min-h-[42px] items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition sm:text-sm ${
                    listening
                      ? 'border-red-300 bg-red-50 text-red-700 dark:border-red-800 dark:bg-red-950/50 dark:text-red-300'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-ink)] hover:bg-[var(--bg-cream)]'
                  }`}
                >
                  {listening ? (
                    <>
                      <Square className="h-3.5 w-3.5" />
                      <span>{t.home.listeningButton}</span>
                    </>
                  ) : (
                    <>
                      <Mic className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                      <span>{t.home.voiceButton}</span>
                    </>
                  )}
                </button>
              )}
            </div>

            <span className="font-technical text-xs text-[var(--text-muted)]">
              {message.length} / 2000
            </span>
          </div>

          <textarea
            value={message}
            maxLength={2000}
            onChange={(e) => {
              setMessage(e.target.value);
              if (errorMsg) setErrorMsg(null);
            }}
            rows={4}
            placeholder={t.home.placeholder}
            aria-label={t.home.heading}
            className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 text-sm leading-relaxed text-[var(--text-ink)] placeholder:text-[var(--text-muted)]/75 focus:border-blue-600 focus:outline-none sm:text-base"
          />

          {interimVoice && (
            <div className="rounded-xl border border-blue-200 bg-blue-50 px-3.5 py-2 text-xs text-blue-800 dark:border-blue-800/50 dark:bg-blue-950/40 dark:text-blue-200">
              <strong>{t.home.voiceInterimLabel}</strong> {interimVoice}
            </div>
          )}

          {errorMsg && (
            <div
              role="alert"
              className="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm font-medium text-red-700 dark:border-red-800/50 dark:bg-red-950/50 dark:text-red-300"
            >
              {errorMsg}
            </div>
          )}

          <div className="space-y-2">
            <div className="text-xs font-semibold text-[var(--text-muted)]">
              {t.home.samplesLabel}
            </div>
            <div className="flex flex-wrap gap-2">
              {SYNTHETIC_SAMPLES.slice(0, 4).map((sample) => (
                <button
                  key={sample.id}
                  type="button"
                  onClick={() => {
                    setMessage(sample.text);
                    setErrorMsg(null);
                  }}
                  className="min-h-[36px] rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-1.5 text-xs font-medium text-[var(--text-ink)] transition hover:border-blue-400 hover:bg-blue-50/50 dark:hover:bg-blue-950/30"
                >
                  {uiLang === 'ta'
                    ? sample.label_ta
                    : uiLang === 'hi'
                      ? sample.label_hi
                      : sample.label_en}
                </button>
              ))}
            </div>
          </div>

          <button
            type="submit"
            disabled={checking}
            className="flex min-h-[50px] w-full items-center justify-center gap-2 rounded-xl bg-blue-600 px-6 py-3 text-sm font-semibold text-white shadow-sm transition hover:bg-blue-700 disabled:opacity-60 sm:w-auto sm:min-w-[220px] sm:text-base"
          >
            {checking ? (
              <>
                <Loader2 className="h-5 w-5 animate-spin" />
                <span>{t.home.checkingButton}</span>
              </>
            ) : (
              <>
                <ScanSearch className="h-5 w-5" />
                <span>{t.home.checkButton}</span>
                <ArrowRight className="h-4 w-4" />
              </>
            )}
          </button>
        </form>
      </section>

      {/* Recent Local Scans & Quick Links */}
      <section className="grid gap-5 lg:grid-cols-12">
        <div className="app-card p-5 lg:col-span-7">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-bold text-[var(--text-ink)]">{t.home.recentTitle}</h2>
            <Link
              to="/history"
              className="text-xs font-semibold text-blue-600 hover:underline dark:text-blue-400"
            >
              {t.home.viewAllLink} →
            </Link>
          </div>

          {reports.length === 0 ? (
            <div className="mt-4 rounded-xl border border-dashed border-[var(--border-subtle)] p-6 text-center text-xs text-[var(--text-muted)]">
              <History className="mx-auto h-6 w-6 text-slate-400" />
              <p className="mt-2">{t.home.recentEmpty}</p>
            </div>
          ) : (
            <div className="mt-3 divide-y divide-[var(--border-subtle)]">
              {reports.slice(0, 3).map((rec) => {
                const cat = t.categories[rec.fraud_category_key] || rec.fraud_category;
                return (
                  <button
                    key={rec.id ?? rec.analysis_id}
                    type="button"
                    onClick={() => {
                      setCurrentResult(rec);
                      navigate('/results');
                    }}
                    className="flex w-full items-center justify-between gap-3 py-3 text-left transition hover:bg-[var(--bg-canvas)]/70"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <CategoryBadge
                          category={cat}
                          isClean={rec.fraud_category_key === 'no_clear_indicators'}
                        />
                        <RiskBadge level={rec.risk_level} size="sm" />
                      </div>
                      <div className="truncate text-xs text-[var(--text-muted)]">
                        {formatDateTime(rec.analyzed_at, uiLang)}
                      </div>
                    </div>
                    <ArrowRight className="h-4 w-4 shrink-0 text-[var(--text-muted)]" />
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="space-y-4 lg:col-span-5">
          {/* Quick Link Inspector Card */}
          <Link
            to="/link-inspector"
            className="app-card flex items-center justify-between p-4 transition hover:border-blue-400"
          >
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300">
                <Link2 className="h-5 w-5" />
              </div>
              <span className="text-sm font-semibold">{t.home.linkCheckLink}</span>
            </div>
            <ArrowRight className="h-4 w-4 text-[var(--text-muted)]" />
          </Link>

          {/* Privacy Architecture Card */}
          <div className="app-card p-5">
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-emerald-700 dark:text-emerald-400">
              <ShieldCheck className="h-4 w-4" />
              <span>{t.home.privacyPanelTitle}</span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-[var(--text-muted)]">
              {t.home.privacyPanelBody}
            </p>
            <div className="mt-3 flex items-center gap-2 text-[11px] font-medium text-[var(--text-muted)]">
              <Cpu className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
              <span>{onnx.metadata?.model_version || 'v2.1.0-onnx'} · Web Worker</span>
            </div>
          </div>

          {/* Safety Tip Card */}
          <div className="app-card-cream p-5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[var(--text-ink)]">
                <Lightbulb className="h-4 w-4 text-amber-600" />
                <span>{t.home.safetyTipTitle}</span>
              </div>
              <button
                type="button"
                onClick={() => setTipIndex((i) => (i + 1) % tips.length)}
                className="inline-flex items-center gap-1 rounded-lg bg-[var(--bg-surface)] px-2.5 py-1 text-xs font-semibold shadow-sm"
              >
                <RefreshCw className="h-3 w-3" />
                <span>{t.home.nextTip}</span>
              </button>
            </div>
            <p className="mt-2.5 text-sm leading-relaxed text-[var(--text-ink)]">{tips[tipIndex]}</p>
          </div>
        </div>
      </section>
    </div>
  );
};
