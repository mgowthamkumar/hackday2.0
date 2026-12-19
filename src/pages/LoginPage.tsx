import React, { useEffect, useMemo, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  Loader2,
  Lock,
  LogOut,
  RefreshCw,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useTranslation } from '../i18n/useTranslation';
import { useAppStore } from '../stores/appStore';
import {
  ApiClientError,
  getIntegrationConfig,
  setCoreApiUrl,
} from '../integrations/apiClient';

const COUNTRY_CODES = [
  { code: '+91', label: 'India (+91)' },
  { code: '+1', label: 'US / Canada (+1)' },
  { code: '+44', label: 'UK (+44)' },
  { code: '+65', label: 'Singapore (+65)' },
  { code: '+60', label: 'Malaysia (+60)' },
  { code: '+971', label: 'UAE (+971)' },
  { code: '+61', label: 'Australia (+61)' },
  { code: '+94', label: 'Sri Lanka (+94)' },
];

const RESEND_COOLDOWN_SECONDS = 30;

function sanitizeRedirectTarget(raw: unknown): string {
  if (typeof raw !== 'string') return '/real-messages';
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/login')) {
    return '/real-messages';
  }
  return trimmed;
}

function readSafeCoreApiUrl(): string {
  try {
    return getIntegrationConfig().coreApiUrl;
  } catch {
    return '';
  }
}

export const LoginPage: React.FC = () => {
  const { t } = useTranslation();
  const { pushToast } = useAppStore();
  const {
    user,
    isAuthenticated,
    isRestoring,
    supabaseConfigured,
    configError,
    sendOtp,
    verifyOtp,
    connectWithToken,
    signOut,
  } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const redirectTo = useMemo(() => {
    const state = location.state as { from?: unknown } | null;
    return sanitizeRedirectTarget(state?.from);
  }, [location.state]);

  const [countryCode, setCountryCode] = useState('+91');
  const [phoneDigits, setPhoneDigits] = useState('');
  const [fullPhone, setFullPhone] = useState('');
  const [otpInput, setOtpInput] = useState('');
  const [step, setStep] = useState<'phone' | 'otp'>('phone');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [resendTimer, setResendTimer] = useState(0);

  const [showAdvanced, setShowAdvanced] = useState(() => !supabaseConfigured);
  const [apiUrlInput, setApiUrlInput] = useState(() => readSafeCoreApiUrl());
  const [tokenInput, setTokenInput] = useState('');

  useEffect(() => {
    if (resendTimer <= 0) return;
    const id = window.setTimeout(() => setResendTimer((prev) => Math.max(0, prev - 1)), 1000);
    return () => window.clearTimeout(id);
  }, [resendTimer]);

  const combinedPhone = useMemo(() => {
    const digits = phoneDigits.replace(/\D/g, '');
    return `${countryCode}${digits}`;
  }, [countryCode, phoneDigits]);

  const handleSendOtp = async (isResend = false) => {
    setError(null);
    setSuccessMsg(null);

    const targetPhone = isResend && fullPhone ? fullPhone : combinedPhone;
    if (!/^\+[1-9]\d{7,14}$/.test(targetPhone)) {
      setError(t.auth.errInvalidPhone);
      return;
    }

    setBusy(true);
    try {
      const res = await sendOtp(targetPhone);
      setFullPhone(res.phone);
      setStep('otp');
      setResendTimer(RESEND_COOLDOWN_SECONDS);
      const msg = isResend ? t.auth.otpResentSuccess : t.auth.otpSentSuccess;
      setSuccessMsg(msg);
      pushToast(msg, 'success');
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : t.auth.errGeneric);
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);

    const cleanOtp = otpInput.replace(/\D/g, '');
    if (!/^\d{4,10}$/.test(cleanOtp)) {
      setError(t.auth.errInvalidOtp);
      return;
    }

    setBusy(true);
    try {
      await verifyOtp(fullPhone || combinedPhone, cleanOtp);
      setOtpInput('');
      pushToast(t.auth.loginSuccessToast, 'success');
      navigate(redirectTo, { replace: true });
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : t.auth.errGeneric);
    } finally {
      setBusy(false);
    }
  };

  const handleSaveApiUrl = () => {
    setError(null);
    setSuccessMsg(null);
    try {
      const saved = setCoreApiUrl(apiUrlInput);
      setApiUrlInput(saved);
      setSuccessMsg(t.auth.apiUrlSavedToast);
      pushToast(t.auth.apiUrlSavedToast, 'success');
    } catch {
      setError(t.auth.apiUrlInvalidErr);
    }
  };

  const handleConnectToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);
    if (!tokenInput.trim()) return;

    setBusy(true);
    try {
      if (apiUrlInput.trim()) {
        setCoreApiUrl(apiUrlInput);
      }
      await connectWithToken(tokenInput);
      setTokenInput('');
      pushToast(t.auth.loginSuccessToast, 'success');
      navigate(redirectTo, { replace: true });
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : t.auth.errGeneric);
    } finally {
      setBusy(false);
    }
  };

  const handleLogout = async () => {
    setBusy(true);
    setError(null);
    setSuccessMsg(null);
    try {
      await signOut();
      setStep('phone');
      setOtpInput('');
      setResendTimer(0);
      pushToast(t.auth.loggedOutToast, 'info');
    } finally {
      setBusy(false);
    }
  };

  if (isRestoring) {
    return (
      <div className="mx-auto flex max-w-md flex-col items-center justify-center gap-3 py-16 text-center">
        <Loader2 className="h-7 w-7 animate-spin text-[#87A96B]" />
        <p className="text-sm font-medium text-[var(--text-muted)]">{t.auth.restoringSession}</p>
      </div>
    );
  }

  return (
    <div className="mx-auto w-full max-w-lg space-y-5 py-2 sm:py-6">
      {/* Brand Header */}
      <div className="flex flex-col items-center text-center">
        <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-[#5A3E2B] text-[#F8F6EF] shadow-sm">
          <ShieldCheck className="h-7 w-7 text-[#87A96B]" />
        </div>
        <div className="mt-3 inline-flex items-center gap-1.5 rounded-full bg-[#DCE5D2] px-3.5 py-1 text-xs font-semibold text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
          <Lock className="h-3.5 w-3.5" />
          <span>{t.auth.protectedBadge}</span>
        </div>
        <h1 className="mt-3 font-editorial text-3xl text-[#5A3E2B] dark:text-[#F8F6EF]">
          {t.auth.heading}
        </h1>
        <p className="mt-1.5 text-sm leading-relaxed text-[var(--text-muted)]">
          {t.auth.subheading}
        </p>
      </div>

      {/* Already Signed In Card */}
      {isAuthenticated ? (
        <section className="app-card space-y-5 p-6 text-center">
          <CheckCircle2 className="mx-auto h-10 w-10 text-[#87A96B]" />
          <div>
            <h2 className="font-editorial text-2xl text-[#5A3E2B] dark:text-[#F8F6EF]">
              {t.auth.alreadySignedInTitle}
            </h2>
            {(user?.phone || user?.id) && (
              <p className="mt-1 text-sm text-[var(--text-muted)]">
                {t.auth.signedInAs}{' '}
                <span className="font-technical font-semibold text-[var(--text-ink)]">
                  {user.phone || user.id}
                </span>
              </p>
            )}
          </div>
          <div className="flex flex-col gap-2.5 sm:flex-row sm:justify-center">
            <button
              type="button"
              onClick={() => navigate(redirectTo, { replace: true })}
              className="inline-flex min-h-[46px] items-center justify-center gap-2 rounded-xl bg-[#87A96B] px-5 py-2.5 text-sm font-bold text-[#252A22] transition hover:bg-[#77995b]"
            >
              <span>{t.auth.continueBtn}</span>
              <ArrowRight className="h-4 w-4" />
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={handleLogout}
              className="inline-flex min-h-[46px] items-center justify-center gap-2 rounded-xl border border-[#C7473B]/35 bg-[#C7473B]/10 px-5 py-2.5 text-sm font-semibold text-[#B5372C] transition hover:bg-[#C7473B]/20 disabled:opacity-60 dark:text-[#F28D83]"
            >
              <LogOut className="h-4 w-4" />
              <span>{t.auth.logoutBtn}</span>
            </button>
          </div>
        </section>
      ) : (
        <section className="app-card space-y-5 p-6">
          {/* Privileged Key Misconfiguration Warning */}
          {configError && (
            <div className="flex items-start gap-2.5 rounded-xl border border-[#C7473B]/40 bg-[#C7473B]/10 p-3.5 text-xs text-[#B5372C] dark:text-[#F28D83]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{t.auth.errPrivilegedKey}</span>
            </div>
          )}

          {/* Missing Supabase Public Env Vars Notice (Honest reporting) */}
          {!supabaseConfigured && !configError && (
            <div className="space-y-1 rounded-xl border border-[#D5851F]/40 bg-[#D5851F]/12 p-3.5 text-xs text-[#704006] dark:bg-[#D5851F]/20 dark:text-[#F7E7CE]">
              <div className="flex items-center gap-2 font-semibold">
                <AlertTriangle className="h-4 w-4 shrink-0 text-[#D5851F]" />
                <span>{t.auth.missingConfigTitle}</span>
              </div>
              <p className="leading-relaxed">{t.auth.missingConfigDesc}</p>
              <p className="font-technical text-[11px] opacity-90">{t.auth.missingConfigEnvList}</p>
            </div>
          )}

          {/* Feedback Banners */}
          {error && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-xl border border-[#C7473B]/40 bg-[#C7473B]/10 p-3.5 text-xs text-[#B5372C] dark:text-[#F28D83]"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {successMsg && !error && (
            <div
              role="status"
              className="flex items-start gap-2.5 rounded-xl border border-[#87A96B]/45 bg-[#DCE5D2]/70 p-3.5 text-xs text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]"
            >
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{successMsg}</span>
            </div>
          )}

          {/* Step 1: Phone Number Entry */}
          {step === 'phone' ? (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleSendOtp(false);
              }}
              className="space-y-4"
            >
              <div className="space-y-1.5">
                <label
                  htmlFor="login-phone-input"
                  className="block text-sm font-semibold text-[#252A22] dark:text-[#F8F6EF]"
                >
                  {t.auth.phoneLabel}
                </label>
                <div className="flex flex-col gap-2 sm:flex-row">
                  <select
                    value={countryCode}
                    onChange={(e) => setCountryCode(e.target.value)}
                    aria-label={t.auth.countryCodeLabel}
                    disabled={busy || !supabaseConfigured}
                    className="min-h-[46px] rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-2 text-sm font-semibold text-[var(--text-ink)] focus:border-[#87A96B] focus:outline-none disabled:opacity-60 sm:w-40"
                  >
                    {COUNTRY_CODES.map((c) => (
                      <option key={c.code} value={c.code}>
                        {c.label}
                      </option>
                    ))}
                  </select>
                  <div className="relative flex-1">
                    <Smartphone className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--text-muted)]" />
                    <input
                      id="login-phone-input"
                      type="tel"
                      inputMode="tel"
                      autoComplete="tel-national"
                      value={phoneDigits}
                      onChange={(e) => setPhoneDigits(e.target.value)}
                      placeholder={t.auth.phonePlaceholder}
                      disabled={busy || !supabaseConfigured}
                      className="min-h-[46px] w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] py-2 pl-10 pr-3 font-technical text-sm text-[var(--text-ink)] focus:border-[#87A96B] focus:outline-none disabled:opacity-60"
                    />
                  </div>
                </div>
                <p className="text-xs text-[var(--text-muted)]">{t.auth.phoneHint}</p>
              </div>

              <button
                type="submit"
                disabled={busy || !supabaseConfigured || !phoneDigits.trim()}
                className="inline-flex min-h-[48px] w-full items-center justify-center gap-2 rounded-xl bg-[#87A96B] px-5 py-3 text-sm font-bold text-[#252A22] transition hover:bg-[#77995b] disabled:cursor-not-allowed disabled:opacity-60"
              >
                {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                <span>{busy ? t.auth.sendingOtpBtn : t.auth.sendOtpBtn}</span>
              </button>
            </form>
          ) : (
            /* Step 2: OTP Verification */
            <form onSubmit={handleVerifyOtp} className="space-y-4">
              <div className="flex items-start justify-between gap-2 rounded-xl bg-[var(--bg-canvas)] p-3.5">
                <div>
                  <div className="text-xs font-semibold text-[#5A3E2B] dark:text-[#E2D4C0]">
                    {t.auth.otpStepTitle}
                  </div>
                  <p className="mt-0.5 text-xs text-[var(--text-muted)]">
                    {t.auth.otpSentTo}{' '}
                    <span className="font-technical font-semibold text-[var(--text-ink)]">
                      {fullPhone}
                    </span>
                  </p>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    setStep('phone');
                    setOtpInput('');
                    setError(null);
                    setSuccessMsg(null);
                  }}
                  className="shrink-0 text-xs font-semibold text-[#5A3E2B] underline underline-offset-2 hover:text-[#3d291b] dark:text-[#E2D4C0]"
                >
                  {t.auth.changeNumberBtn}
                </button>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="login-otp-input"
                  className="block text-sm font-semibold text-[#252A22] dark:text-[#F8F6EF]"
                >
                  {t.auth.otpLabel}
                </label>
                <input
                  id="login-otp-input"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={10}
                  value={otpInput}
                  onChange={(e) => setOtpInput(e.target.value.replace(/\D/g, ''))}
                  placeholder={t.auth.otpPlaceholder}
                  disabled={busy}
                  className="min-h-[48px] w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-4 py-2 text-center font-technical text-lg tracking-[0.3em] text-[var(--text-ink)] focus:border-[#87A96B] focus:outline-none disabled:opacity-60"
                />
              </div>

              <button
                type="submit"
                disabled={busy || otpInput.trim().length < 4}
                className="inline-flex min-h-[48px] w-full items-center justify-center gap-2 rounded-xl bg-[#5A3E2B] px-5 py-3 text-sm font-semibold text-[#F8F6EF] transition hover:bg-[#473021] disabled:cursor-not-allowed disabled:opacity-60"
              >
                {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                <span>{busy ? t.auth.verifyingOtpBtn : t.auth.verifyOtpBtn}</span>
              </button>

              <button
                type="button"
                disabled={busy || resendTimer > 0}
                onClick={() => handleSendOtp(true)}
                className="inline-flex min-h-[42px] w-full items-center justify-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2 text-xs font-semibold text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)] disabled:cursor-not-allowed disabled:opacity-60"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} />
                <span>
                  {resendTimer > 0
                    ? t.auth.resendCountdown.replace('{s}', String(resendTimer))
                    : t.auth.resendOtpBtn}
                </span>
              </button>
            </form>
          )}

          {/* Session Security & Protected Scope Notes */}
          <div className="space-y-2 border-t border-[var(--border-subtle)] pt-4 text-xs text-[var(--text-muted)]">
            <p className="flex items-start gap-2">
              <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#87A96B]" />
              <span>{t.auth.sessionPolicyNote}</span>
            </p>
            <p>{t.auth.protectedNotice}</p>
          </div>

          {/* Collapsible Backend URL & Session JWT Fallback */}
          <div className="border-t border-[var(--border-subtle)] pt-3">
            <button
              type="button"
              onClick={() => setShowAdvanced((prev) => !prev)}
              className="flex w-full items-center justify-between py-1 text-xs font-semibold text-[var(--text-muted)] hover:text-[var(--text-ink)]"
            >
              <span>{t.auth.advancedSectionLabel}</span>
              <ChevronDown
                className={`h-4 w-4 transition-transform ${showAdvanced ? 'rotate-180' : ''}`}
              />
            </button>

            {showAdvanced && (
              <div className="mt-3 space-y-3 rounded-2xl bg-[var(--bg-cream)]/55 p-4">
                <div className="space-y-1.5">
                  <label className="block text-xs font-semibold text-[var(--text-ink)]">
                    {t.auth.apiUrlLabel}
                  </label>
                  <div className="flex flex-col gap-2 sm:flex-row">
                    <input
                      type="url"
                      value={apiUrlInput}
                      onChange={(e) => setApiUrlInput(e.target.value)}
                      placeholder={t.auth.apiUrlPlaceholder}
                      className="min-h-[40px] flex-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 font-technical text-xs focus:border-[#87A96B] focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={handleSaveApiUrl}
                      className="min-h-[40px] rounded-xl bg-[#5A3E2B] px-3.5 py-2 text-xs font-semibold text-[#F8F6EF] hover:bg-[#473021]"
                    >
                      {t.auth.saveApiUrlBtn}
                    </button>
                  </div>
                </div>

                <form onSubmit={handleConnectToken} className="space-y-1.5">
                  <label className="block text-xs font-semibold text-[var(--text-ink)]">
                    {t.auth.tokenFallbackTitle}
                  </label>
                  <div className="flex flex-col gap-2 sm:flex-row">
                    <input
                      type="password"
                      value={tokenInput}
                      onChange={(e) => setTokenInput(e.target.value)}
                      placeholder={t.auth.tokenPlaceholder}
                      aria-label={t.auth.tokenLabel}
                      className="min-h-[40px] flex-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 font-technical text-xs focus:border-[#87A96B] focus:outline-none"
                    />
                    <button
                      type="submit"
                      disabled={busy || !tokenInput.trim()}
                      className="min-h-[40px] rounded-xl bg-[#87A96B] px-3.5 py-2 text-xs font-bold text-[#252A22] hover:bg-[#77995b] disabled:opacity-60"
                    >
                      {t.auth.connectTokenBtn}
                    </button>
                  </div>
                </form>
              </div>
            )}
          </div>
        </section>
      )}

      {/* Clear Public Access Footer */}
      <div className="space-y-2 text-center text-xs text-[var(--text-muted)]">
        <p>{t.auth.publicAccessHint}</p>
        <Link
          to="/"
          className="inline-flex items-center gap-1 font-semibold text-[#5A3E2B] hover:underline dark:text-[#E2D4C0]"
        >
          <span>{t.auth.backToHomeBtn}</span>
        </Link>
      </div>
    </div>
  );
};
