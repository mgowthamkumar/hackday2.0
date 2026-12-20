import React, { useEffect, useMemo, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Loader2,
  LogOut,
  RefreshCw,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useTranslation } from '../i18n/useTranslation';
import { useAppStore } from '../stores/appStore';
import { ApiClientError } from '../integrations/apiClient';

const COUNTRY_CODES = [
  { code: '+91', label: '+91 India' },
  { code: '+1', label: '+1 US / Canada' },
  { code: '+44', label: '+44 UK' },
  { code: '+65', label: '+65 Singapore' },
  { code: '+60', label: '+60 Malaysia' },
  { code: '+971', label: '+971 UAE' },
  { code: '+61', label: '+61 Australia' },
  { code: '+94', label: '+94 Sri Lanka' },
];

const RESEND_COOLDOWN_SECONDS = 30;
const OTP_LENGTH = 6;

function sanitizeRedirectTarget(raw: unknown): string {
  if (typeof raw !== 'string') return '/';
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/login')) {
    return '/';
  }
  return trimmed;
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

  const authUnavailable = !supabaseConfigured || Boolean(configError);

  useEffect(() => {
    if (import.meta.env.DEV && authUnavailable) {
      console.warn(
        configError
          ? '[LoanShield Auth] Invalid client authentication configuration.'
          : '[LoanShield Auth] Phone OTP client configuration is missing.'
      );
    }
  }, [authUnavailable, configError]);

  useEffect(() => {
    if (resendTimer <= 0) return;
    const id = window.setTimeout(() => setResendTimer((prev) => Math.max(0, prev - 1)), 1000);
    return () => window.clearTimeout(id);
  }, [resendTimer]);

  const combinedPhone = useMemo(() => {
    const raw = phoneDigits.trim();
    const digits = raw.replace(/\D/g, '');
    const ccDigits = countryCode.replace(/\D/g, '');
    // Handle pasted full E.164 numbers (e.g. "+91 9876543210") or leading "0" trunk prefix.
    if (raw.startsWith('+') && digits.startsWith(ccDigits)) {
      return `+${digits}`;
    }
    const stripped =
      countryCode === '+91' && digits.length === 11 && digits.startsWith('0')
        ? digits.slice(1)
        : digits.length > 10 && digits.startsWith(ccDigits)
          ? digits.slice(ccDigits.length)
          : digits;
    return `${countryCode}${stripped}`;
  }, [countryCode, phoneDigits]);

  const mapFriendlyError = (err: unknown, context: 'send' | 'verify'): string => {
    if (err instanceof ApiClientError) {
      if (err.code === 'not_configured') return t.auth.unavailableMsg;
      if (err.code === 'offline') return t.auth.errOffline;
      if (err.code === 'rate_limited') return t.auth.errTooManyAttempts;
      if (err.code === 'network_error' || err.code === 'timeout' || err.code === 'server_error') {
        return t.auth.unavailableMsg;
      }
      if (context === 'verify' && (err.code === 'auth_expired' || err.code === 'invalid_input')) {
        return t.auth.errInvalidOrExpiredOtp;
      }
      if (context === 'send' && err.code === 'invalid_input') {
        const lower = (err.message || '').toLowerCase();
        if (
          lower.includes('white-listed') ||
          lower.includes('whitelisted') ||
          lower.includes('whitelist') ||
          lower.includes('trial') ||
          lower.includes('unverified')
        ) {
          return 'SMS delivery to this number is blocked by the Vonage trial account. Upgrade the Vonage account (or add this test number to the Vonage whitelist) to send OTPs to all users.';
        }
        if (
          lower.includes('disabled') ||
          lower.includes('provider') ||
          lower.includes('twilio') ||
          lower.includes('vonage') ||
          lower.includes('not allowed') ||
          lower.includes('unsupported')
        ) {
          return 'Phone OTP delivery is currently unavailable due to SMS provider configuration in Supabase Authentication settings.';
        }
        if (lower.includes('e.164') || lower.includes('invalid phone') || lower.includes('phone number')) {
          return t.auth.errInvalidPhone;
        }
        return err.message || t.auth.errGeneric;
      }
    }
    return t.auth.errGeneric;
  };

  const handleSendOtp = async (isResend = false) => {
    setError(null);
    setSuccessMsg(null);

    if (authUnavailable) {
      setError(t.auth.unavailableMsg);
      return;
    }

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
      if (import.meta.env.DEV) {
        console.warn('[LoanShield Auth] OTP request failed:', err instanceof ApiClientError ? err.code : 'unknown');
      }
      setError(mapFriendlyError(err, 'send'));
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);

    const cleanOtp = otpInput.replace(/\D/g, '');
    if (cleanOtp.length !== OTP_LENGTH) {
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
      if (import.meta.env.DEV) {
        console.warn('[LoanShield Auth] OTP verification failed:', err instanceof ApiClientError ? err.code : 'unknown');
      }
      setError(mapFriendlyError(err, 'verify'));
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
    <div className="mx-auto w-full max-w-md space-y-6 py-4 sm:py-10">
      {/* Brand Header */}
      <div className="flex flex-col items-center text-center">
        <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-[#5A3E2B] text-[#F8F6EF] shadow-sm">
          <ShieldCheck className="h-7 w-7 text-[#87A96B]" />
        </div>
        <h1 className="mt-4 font-editorial text-3xl text-[#5A3E2B] dark:text-[#F8F6EF]">
          {step === 'otp' && !isAuthenticated ? t.auth.otpStepTitle : t.auth.heading}
        </h1>
        <p className="mt-1.5 text-sm leading-relaxed text-[var(--text-muted)]">
          {step === 'otp' && !isAuthenticated
            ? `${t.auth.otpSentTo} ${fullPhone}`
            : t.auth.subheading}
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
          {/* Friendly Unavailability Notice */}
          {authUnavailable && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-xl border border-[#D5851F]/40 bg-[#D5851F]/12 p-3.5 text-sm text-[#704006] dark:bg-[#D5851F]/20 dark:text-[#F7E7CE]"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#D5851F]" />
              <span>{t.auth.unavailableMsg}</span>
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

          {/* STEP 1: Phone Number Entry */}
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
                    disabled={busy || authUnavailable}
                    className="min-h-[48px] rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-2 text-sm font-semibold text-[#252A22] focus:border-[#87A96B] focus:outline-none disabled:opacity-60 dark:text-[#F8F6EF] sm:w-36"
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
                      disabled={busy || authUnavailable}
                      className="min-h-[48px] w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] py-2 pl-10 pr-3 font-technical text-sm text-[#252A22] focus:border-[#87A96B] focus:outline-none disabled:opacity-60 dark:text-[#F8F6EF]"
                    />
                  </div>
                </div>
              </div>

              <button
                type="submit"
                disabled={busy || authUnavailable || !phoneDigits.trim()}
                className="inline-flex min-h-[48px] w-full items-center justify-center gap-2 rounded-xl bg-[#87A96B] px-5 py-3 text-sm font-bold text-[#252A22] transition hover:bg-[#77995b] disabled:cursor-not-allowed disabled:opacity-60"
              >
                {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                <span>{busy ? t.auth.sendingOtpBtn : t.auth.continueBtn}</span>
              </button>
            </form>
          ) : (
            /* STEP 2: 6-Digit OTP Verification */
            <form onSubmit={handleVerifyOtp} className="space-y-4">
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
                  maxLength={OTP_LENGTH}
                  value={otpInput}
                  onChange={(e) => setOtpInput(e.target.value.replace(/\D/g, '').slice(0, OTP_LENGTH))}
                  placeholder={t.auth.otpPlaceholder}
                  disabled={busy}
                  className="min-h-[52px] w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-4 py-2 text-center font-technical text-xl tracking-[0.4em] text-[#252A22] focus:border-[#87A96B] focus:outline-none disabled:opacity-60 dark:text-[#F8F6EF]"
                />
              </div>

              <button
                type="submit"
                disabled={busy || otpInput.length !== OTP_LENGTH}
                className="inline-flex min-h-[48px] w-full items-center justify-center gap-2 rounded-xl bg-[#87A96B] px-5 py-3 text-sm font-bold text-[#252A22] transition hover:bg-[#77995b] disabled:cursor-not-allowed disabled:opacity-60"
              >
                {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                <span>{busy ? t.auth.verifyingOtpBtn : t.auth.verifyContinueBtn}</span>
              </button>

              <div className="flex flex-col gap-2 pt-1 sm:flex-row sm:items-center sm:justify-between">
                <button
                  type="button"
                  disabled={busy || resendTimer > 0}
                  onClick={() => handleSendOtp(true)}
                  className="inline-flex min-h-[42px] items-center justify-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2 text-xs font-semibold text-[#252A22] transition hover:bg-[var(--bg-cream)] disabled:cursor-not-allowed disabled:opacity-60 dark:text-[#F8F6EF]"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} />
                  <span>
                    {resendTimer > 0
                      ? t.auth.resendCountdown.replace('{s}', String(resendTimer))
                      : t.auth.resendOtpBtn}
                  </span>
                </button>

                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    setStep('phone');
                    setOtpInput('');
                    setError(null);
                    setSuccessMsg(null);
                  }}
                  className="min-h-[42px] px-2 text-xs font-semibold text-[#5A3E2B] underline underline-offset-2 transition hover:text-[#3d291b] dark:text-[#E2D4C0]"
                >
                  {t.auth.changeNumberBtn}
                </button>
              </div>
            </form>
          )}
        </section>
      )}

      {/* Subtle Demo Preview & Back to Home links */}
      <div className="flex flex-col items-center gap-2.5 text-center">
        <Link
          to="/demo-messages"
          className="inline-flex min-h-[42px] items-center justify-center rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2 text-xs font-semibold text-[#5A3E2B] transition hover:bg-[var(--bg-cream)] dark:text-[#E2D4C0]"
        >
          {t.demoMessages.tryDemoBtn}
        </Link>
        <Link
          to="/"
          className="inline-flex items-center gap-1 text-xs font-semibold text-[#5A3E2B] hover:underline dark:text-[#E2D4C0]"
        >
          <span>{t.auth.backToHomeBtn}</span>
        </Link>
      </div>
    </div>
  );
};
