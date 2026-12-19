import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  ClipboardPaste,
  History,
  Lightbulb,
  Link2,
  Loader2,
  Lock,
  Mic,
  RefreshCw,
  ScanSearch,
} from 'lucide-react';
import { useTranslation } from '../i18n/useTranslation';
import { useAppStore } from '../stores/appStore';
import { useSpeech } from '../hooks/useSpeech';
import { useOnnxStatus } from '../hooks/useOnnxStatus';
import { analyzeMessage, detectLanguage, SYNTHETIC_SAMPLES } from '../services/analysisService';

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
  const { canListen, listening, startListening } = useSpeech(uiLang);
  const onnx = useOnnxStatus(true);

  const [message, setMessage] = useState('');
  const [checking, setChecking] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [tipIndex, setTipIndex] = useState(0);

  const tips = TIPS_BY_LANG[uiLang];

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
    startListening(
      (spoken) => {
        setMessage((prev) => `${prev ? `${prev} ` : ''}${spoken}`.slice(0, 2000));
        setErrorMsg(null);
      },
      () => pushToast(t.home.toastVoiceUnsupported, 'info')
    );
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
    } catch {
      setErrorMsg(t.scanner.errFailed);
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Main Accessible Check Card */}
      <section className="app-card p-5 sm:p-8">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-2 rounded-full bg-[#DCE5D2] px-3.5 py-1.5 text-xs font-semibold text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
            <Lock className="h-3.5 w-3.5" />
            <span>{t.home.privacyText}</span>
          </div>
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
                ? `AI Ready (${onnx.metadata?.model_version || 'ONNX'})`
                : onnx.status === 'error'
                  ? 'AI Model Error'
                  : 'Loading AI Model...'}
            </span>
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
                      ? 'border-[#D5851F] bg-[#D5851F]/15 text-[#8F5309] dark:text-[#F1AC4D]'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-ink)] hover:bg-[var(--bg-cream)]'
                  }`}
                >
                  <Mic className="h-4 w-4 text-[#D5851F]" />
                  <span>{listening ? t.home.listeningButton : t.home.voiceButton}</span>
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

      {/* Simple Safety Tip Card */}
      <section className="app-card-cream p-5 sm:p-6">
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
      </section>
    </div>
  );
};
