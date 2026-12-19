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
      {/* Main Accessible Check Card (Original Warm Ivory, Walnut, Sage Identity) */}
      <section className="app-card p-5 sm:p-8">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center gap-2 rounded-full bg-[#DCE5D2] px-3.5 py-1.5 text-xs font-semibold text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
            <Lock className="h-3.5 w-3.5" />
            <span>{t.home.privacyText}</span>
          </div>

          <div className="flex items-center gap-2">
            <div className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-1.5 font-technical text-[11px] font-semibold text-[var(--text-muted)]">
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
                    ? t.app.modelError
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
        </div>

        <h1 className="mt-4 font-editorial text-3xl leading-tight text-[#5A3E2B] dark:text-[#F8F6EF] sm:text-4xl">
          {t.home.heading}
        </h1>
        <p className="mt-2 max-w-2xl text-base leading-relaxed text-[var(--text-muted)]">
          {t.home.subheading}
        </p>

        <form onSubmit={handleCheck} className="mt-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={handlePaste}
                className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-4 py-2 text-sm font-semibold text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)]"
              >
                <ClipboardPaste className="h-4 w-4 text-[#87A96B]" />
                <span>{t.home.pasteButton}</span>
              </button>

              {voiceInputEnabled && canListen && (
                <button
                  type="button"
                  onClick={handleVoice}
                  className={`inline-flex min-h-[44px] items-center gap-2 rounded-xl border px-4 py-2 text-sm font-semibold transition ${
                    listening
                      ? 'border-[#C7473B] bg-[#C7473B]/12 text-[#B5372C] dark:text-[#F28D83]'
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
                      <Mic className="h-4 w-4 text-[#D5851F]" />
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
            rows={5}
            placeholder={t.home.placeholder}
            aria-label={t.home.heading}
            className="w-full rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 text-base leading-relaxed text-[var(--text-ink)] placeholder:text-[var(--text-muted)]/75 focus:border-[#87A96B] focus:outline-none"
          />

          {interimVoice && (
            <div className="rounded-xl border border-[#87A96B]/45 bg-[#DCE5D2]/50 px-3.5 py-2 text-xs text-[#304024] dark:bg-[#87A96B]/15 dark:text-[#C5D5B4]">
              <strong>{t.home.voiceInterimLabel}</strong> {interimVoice}
            </div>
          )}

          {errorMsg && (
            <div
              role="alert"
              className="rounded-xl border border-[#C7473B]/40 bg-[#C7473B]/10 px-4 py-3 text-sm font-medium text-[#B5372C] dark:text-[#F28D83]"
            >
              {errorMsg}
            </div>
          )}

          {/* Quick Sample Chips */}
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
                  className="min-h-[38px] rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-cream)]/60 px-3 py-1.5 text-xs font-medium text-[var(--text-ink)] transition hover:bg-[#DCE5D2] dark:hover:bg-[#87A96B]/20"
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
            className="flex min-h-[54px] w-full items-center justify-center gap-2.5 rounded-2xl bg-[#87A96B] px-6 py-3.5 text-base font-bold text-[#252A22] shadow-sm transition hover:bg-[#77995b] disabled:opacity-60 sm:w-auto sm:min-w-[240px]"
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

      {/* Local Detection Overview (Real IndexedDB Counts) */}
      <section aria-label={t.home.overviewTitle} className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="font-editorial text-lg font-semibold text-[#5A3E2B] dark:text-[#F8F6EF]">
            {t.home.overviewTitle}
          </h2>
          <Link
            to="/scanner"
            className="inline-flex items-center gap-1 text-xs font-semibold text-[#5A3E2B] hover:underline dark:text-[#A8C48E]"
          >
            <span>{t.nav.scan}</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {[
            { label: t.home.totalScansLabel, value: stats.total, tone: 'text-[var(--text-ink)]' },
            { label: t.home.highRiskLabel, value: stats.high, tone: 'text-[#C7473B]' },
            { label: t.home.mediumRiskLabel, value: stats.medium, tone: 'text-[#D5851F]' },
            {
              label: t.home.lowRiskLabel,
              value: stats.low,
              tone: 'text-[#56723F] dark:text-[#A8C48E]',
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

      {/* Secondary Quick Actions */}
      <section className="grid gap-4 sm:grid-cols-2">
        <Link
          to="/history"
          className="app-card flex min-h-[76px] items-center justify-between p-5 transition hover:border-[#87A96B]"
        >
          <div className="flex items-center gap-3.5">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-[#EAE2D3] text-[#5A3E2B] dark:bg-[#352419] dark:text-[#E2D4C0]">
              <History className="h-5 w-5" />
            </div>
            <span className="text-base font-semibold">{t.home.historyLink}</span>
          </div>
          <ArrowRight className="h-5 w-5 text-[var(--text-muted)]" />
        </Link>

        <Link
          to="/link-inspector"
          className="app-card flex min-h-[76px] items-center justify-between p-5 transition hover:border-[#87A96B]"
        >
          <div className="flex items-center gap-3.5">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-[#DCE5D2] text-[#384C28] dark:bg-[#87A96B]/20 dark:text-[#A8C48E]">
              <Link2 className="h-5 w-5" />
            </div>
            <span className="text-base font-semibold">{t.home.linkCheckLink}</span>
          </div>
          <ArrowRight className="h-5 w-5 text-[var(--text-muted)]" />
        </Link>
      </section>

      {/* Recent Scans & Privacy/Safety Cards */}
      <section className="grid gap-4 lg:grid-cols-12">
        <div className="app-card p-5 lg:col-span-6">
          <div className="flex items-center justify-between">
            <h2 className="font-editorial text-lg font-semibold text-[#5A3E2B] dark:text-[#F8F6EF]">
              {t.home.recentTitle}
            </h2>
            <Link
              to="/history"
              className="text-xs font-semibold text-[#5A3E2B] hover:underline dark:text-[#A8C48E]"
            >
              {t.home.viewAllLink} →
            </Link>
          </div>

          {reports.length === 0 ? (
            <div className="mt-4 rounded-xl border border-dashed border-[var(--border-subtle)] p-6 text-center text-xs text-[var(--text-muted)]">
              <History className="mx-auto h-6 w-6 text-[#87A96B]" />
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

        <div className="space-y-4 lg:col-span-6">
          <div className="app-card p-5">
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[#425831] dark:text-[#A8C48E]">
              <ShieldCheck className="h-4 w-4" />
              <span>{t.home.privacyPanelTitle}</span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-[var(--text-muted)]">
              {t.home.privacyPanelBody}
            </p>
            <div className="mt-3 flex items-center gap-2 text-[11px] font-medium text-[var(--text-muted)]">
              <Cpu className="h-3.5 w-3.5 text-[#87A96B]" />
              <span>{onnx.metadata?.model_version || 'v2.1.0-onnx'} · Web Worker</span>
            </div>
          </div>

          <div className="app-card-cream p-5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-bold text-[#5A3E2B] dark:text-[#E2D4C0]">
                <Lightbulb className="h-5 w-5 text-[#D5851F]" />
                <span>{t.home.safetyTipTitle}</span>
              </div>
              <button
                type="button"
                onClick={() => setTipIndex((i) => (i + 1) % tips.length)}
                className="inline-flex min-h-[36px] items-center gap-1.5 rounded-xl bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-semibold text-[var(--text-ink)] shadow-sm"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                <span>{t.home.nextTip}</span>
              </button>
            </div>
            <p className="mt-3 text-base leading-relaxed text-[var(--text-ink)]">{tips[tipIndex]}</p>
          </div>
        </div>
      </section>
    </div>
  );
};
