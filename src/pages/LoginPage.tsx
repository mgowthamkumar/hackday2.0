import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Loader2,
  LogOut,
  Mail,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useTranslation } from '../i18n/useTranslation';
import { useAppStore } from '../stores/appStore';
import { ApiClientError } from '../integrations/apiClient';
import {
  EMAIL_OTP_RESEND_COOLDOWN_SECONDS,
  MAX_EMAIL_OTP_SENDS,
  getEmailOtpSendQuota,
  hasGoogleOAuthCallback,
  recordEmailOtpSend,
  syncEmailOtpLimitReached,
} from '../integrations/authIntegration';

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
    backendConfigured,
    configError,
    sendOtp,
    verifyOtp,
    signInWithGoogle,
    completeGoogleSignIn,
    signOut,
  } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const redirectTo = useMemo(() => {
    const state = location.state as { from?: unknown } | null;
    return sanitizeRedirectTarget(state?.from);
  }, [location.state]);

  const [email, setEmail] = useState('');
  const [targetEmail, setTargetEmail] = useState('');
  const [otpInput, setOtpInput] = useState('');
  const [step, setStep] = useState<'email' | 'otp'>('email');
  const [busy, setBusy] = useState(false);
  const [googleBusy, setGoogleBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [resendTimer, setResendTimer] = useState(0);
  const [quotaVersion, setQuotaVersion] = useState(0);

  const authUnavailable = (!supabaseConfigured && !backendConfigured) || Boolean(configError);
  const activeOtpEmail = (step === 'otp' && targetEmail ? targetEmail : email).trim();
  const otpQuota = useMemo(
    () => getEmailOtpSendQuota(activeOtpEmail),
    // quotaVersion intentionally refreshes sessionStorage-backed send quota
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [activeOtpEmail, quotaVersion]
  );

  useEffect(() => {
    if (import.meta.env.DEV && authUnavailable) {
      console.warn(
        configError
          ? '[LoanShield Auth] Invalid client authentication configuration.'
          : '[LoanShield Auth] Email OTP client configuration is missing.'
      );
    }
  }, [authUnavailable, configError]);

  useEffect(() => {
    if (resendTimer <= 0) return;
    const id = window.setTimeout(() => setResendTimer((prev) => Math.max(0, prev - 1)), 1000);
    return () => window.clearTimeout(id);
  }, [resendTimer]);

  const mapFriendlyError = useCallback((err: unknown, context: 'send' | 'verify' | 'google'): string => {
    if (context === 'google') {
      return err instanceof ApiClientError && err.code === 'not_configured'
        ? t.auth.googleNotConfigured
        : t.auth.googleError;
    }

    if (err instanceof ApiClientError) {
      if (err.code === 'not_configured') return t.auth.unavailableMsg;
      if (err.code === 'offline') return t.auth.errOffline;
      if (err.code === 'rate_limited') {
        if (err.serverErrorCode === 'otp_send_limit_reached') {
          const mins = Math.max(1, Math.ceil((err.retryAfterSeconds ?? 3600) / 60));
          return t.auth.errOtpLimitReached.replace('{m}', String(mins));
        }
        if (err.retryAfterSeconds && err.retryAfterSeconds > 0) {
          return t.auth.errRateLimitedWait.replace('{s}', String(err.retryAfterSeconds));
        }
        return t.auth.errTooManyAttempts;
      }
      if (err.code === 'server_error' || err.code === 'service_unavailable') {
        return t.auth.errEmailProvider;
      }
      if (err.code === 'network_error' || err.code === 'timeout') {
        return t.auth.errBackendUnreachable;
      }
      if (context === 'verify' && (err.code === 'auth_expired' || err.code === 'invalid_input')) {
        return t.auth.errInvalidOrExpiredOtp;
      }
      if (context === 'send' && err.code === 'invalid_input') {
        const lower = (err.message || '').toLowerCase();
        if (lower.includes('email')) {
          return t.auth.errInvalidEmail;
        }
        return err.message || t.auth.errGeneric;
      }
    }
    return t.auth.errGeneric;
  }, [t.auth]);

  useEffect(() => {
    if (!hasGoogleOAuthCallback()) return;
    let active = true;
    setBusy(true);
    setGoogleBusy(true);
    setError(null);
    void completeGoogleSignIn()
      .then(() => {
        if (!active) return;
        pushToast(t.auth.loginSuccessToast, 'success');
        navigate(redirectTo, { replace: true });
      })
      .catch((err: unknown) => {
        if (active) setError(mapFriendlyError(err, 'google'));
      })
      .finally(() => {
        if (active) {
          setBusy(false);
          setGoogleBusy(false);
        }
      });
    return () => {
      active = false;
    };
  }, [completeGoogleSignIn, mapFriendlyError, navigate, pushToast, redirectTo, t.auth.loginSuccessToast]);

  const handleGoogleSignIn = async () => {
    setError(null);
    setSuccessMsg(null);
    setBusy(true);
    setGoogleBusy(true);
    try {
      await signInWithGoogle(redirectTo);
    } catch (err) {
      setError(mapFriendlyError(err, 'google'));
      setBusy(false);
      setGoogleBusy(false);
    }
  };

  const handleSendOtp = async (isResend = false) => {
    setError(null);
    setSuccessMsg(null);

    if (authUnavailable) {
      setError(t.auth.unavailableMsg);
      return;
    }

    const target = (isResend && targetEmail ? targetEmail : email).trim();
    if (target.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(target)) {
      setError(t.auth.errInvalidEmail);
      return;
    }

    const currentQuota = getEmailOtpSendQuota(target);
    if (currentQuota.limitReached) {
      const mins = Math.max(1, Math.ceil(currentQuota.retryAfterSeconds / 60));
      setQuotaVersion((v) => v + 1);
      setError(t.auth.errOtpLimitReached.replace('{m}', String(mins)));
      return;
    }

    setBusy(true);
    try {
      const res = await sendOtp(target);
      recordEmailOtpSend(res.email);
      setQuotaVersion((v) => v + 1);
      setTargetEmail(res.email);
      setStep('otp');
      setResendTimer(EMAIL_OTP_RESEND_COOLDOWN_SECONDS);
      const msg = isResend ? t.auth.otpResentSuccess : t.auth.otpSentSuccess;
      setSuccessMsg(msg);
      pushToast(msg, 'success');
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'rate_limited') {
        if (err.serverErrorCode === 'otp_send_limit_reached') {
          syncEmailOtpLimitReached(target, err.retryAfterSeconds ?? 3600);
          setQuotaVersion((v) => v + 1);
        } else {
          const waitSec = Math.max(1, Math.min(3600, err.retryAfterSeconds ?? EMAIL_OTP_RESEND_COOLDOWN_SECONDS));
          setResendTimer((prev) => Math.max(prev, waitSec));
        }
      }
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
      await verifyOtp(targetEmail || email, cleanOtp);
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
      setStep('email');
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
            ? `${t.auth.otpSentTo} ${targetEmail}`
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
            {(user?.email || user?.phone || user?.id) && (
              <p className="mt-1 text-sm text-[var(--text-muted)]">
                {t.auth.signedInAs}{' '}
                <span className="font-technical font-semibold text-[var(--text-ink)]">
                  {user.email || user.phone || user.id}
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
              <span>{configError ? t.auth.configInvalidMsg : t.auth.configMissingMsg}</span>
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

          {/* STEP 1: Email Entry */}
          {step === 'email' ? (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleSendOtp(false);
              }}
              className="space-y-4"
            >
              <button
                type="button"
                onClick={handleGoogleSignIn}
                disabled={busy || authUnavailable}
                className="inline-flex min-h-[48px] w-full items-center justify-center gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-5 py-3 text-sm font-bold text-[#252A22] transition hover:bg-[var(--bg-cream)] disabled:cursor-not-allowed disabled:opacity-60 dark:text-[#F8F6EF]"
              >
                {googleBusy ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <svg aria-hidden="true" className="h-5 w-5" viewBox="0 0 48 48">
                    <path fill="#4285F4" d="M43.6 24.5c0-1.4-.1-2.8-.4-4.1H24v7.8h11c-.5 2.5-1.9 4.6-4 6l6.5 5c3.8-3.5 6.1-8.6 6.1-14.7Z" />
                    <path fill="#34A853" d="M24 44c5.4 0 9.9-1.8 13.2-4.8l-6.5-5c-1.8 1.2-4 2-6.7 2-5.2 0-9.6-3.5-11.2-8.2l-6.7 5.2C8.9 39.6 15.9 44 24 44Z" />
                    <path fill="#FBBC05" d="M12.8 28c-.4-1.2-.6-2.6-.6-4s.2-2.8.6-4l-6.7-5.2C4.7 17.6 4 20.7 4 24s.7 6.4 2.1 9.2l6.7-5.2Z" />
                    <path fill="#EA4335" d="M24 11.8c2.9 0 5.5 1 7.5 3l5.7-5.7C33.9 5.7 29.4 4 24 4 15.9 4 8.9 8.4 6.1 14.8l6.7 5.2c1.6-4.7 6-8.2 11.2-8.2Z" />
                  </svg>
                )}
                <span>{googleBusy ? t.auth.googleLoading : t.auth.googleBtn}</span>
              </button>

              <div className="flex items-center gap-3 py-1" aria-hidden="true">
                <span className="h-px flex-1 bg-[var(--border-subtle)]" />
                <span className="text-xs text-[var(--text-muted)]">{t.auth.emailContinueTitle}</span>
                <span className="h-px flex-1 bg-[var(--border-subtle)]" />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="login-email-input"
                  className="block text-sm font-semibold text-[#252A22] dark:text-[#F8F6EF]"
                >
                  {t.auth.emailLabel}
                </label>
                <div className="relative">
                  <Mail
                    className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--text-muted)]"
                    aria-hidden="true"
                  />
                  <input
                    id="login-email-input"
                    type="email"
                    inputMode="email"
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder={t.auth.emailPlaceholder}
                    disabled={busy || authUnavailable}
                    required
                    maxLength={254}
                    className="min-h-[48px] w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] py-2 pl-10 pr-3 text-sm text-[#252A22] focus:border-[#87A96B] focus:outline-none disabled:opacity-60 dark:text-[#F8F6EF]"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={busy || authUnavailable || !email.trim() || otpQuota.limitReached}
                className="inline-flex min-h-[48px] w-full items-center justify-center gap-2 rounded-xl bg-[#87A96B] px-5 py-3 text-sm font-bold text-[#252A22] transition hover:bg-[#77995b] disabled:cursor-not-allowed disabled:opacity-60"
              >
                {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                <span>{busy ? t.auth.sendingOtpBtn : t.auth.continueBtn}</span>
              </button>
              {activeOtpEmail && otpQuota.sent > 0 && (
                <p className="text-center text-xs text-[var(--text-muted)]">
                  {t.auth.otpAttemptsLeft
                    .replace('{remaining}', String(otpQuota.remaining))
                    .replace('{max}', String(MAX_EMAIL_OTP_SENDS))}
                </p>
              )}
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
                  disabled={busy || resendTimer > 0 || otpQuota.limitReached}
                  onClick={() => handleSendOtp(true)}
                  className="inline-flex min-h-[42px] items-center justify-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2 text-xs font-semibold text-[#252A22] transition hover:bg-[var(--bg-cream)] disabled:cursor-not-allowed disabled:opacity-60 dark:text-[#F8F6EF]"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} />
                  <span>
                    {otpQuota.limitReached
                      ? t.auth.otpAttemptsLeft
                          .replace('{remaining}', '0')
                          .replace('{max}', String(MAX_EMAIL_OTP_SENDS))
                      : resendTimer > 0
                        ? t.auth.resendCountdown.replace('{s}', String(resendTimer))
                        : t.auth.resendOtpBtn}
                  </span>
                </button>

                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    setStep('email');
                    setOtpInput('');
                    setTargetEmail('');
                    setError(null);
                    setSuccessMsg(null);
                  }}
                  className="min-h-[42px] px-2 text-xs font-semibold text-[#5A3E2B] underline underline-offset-2 transition hover:text-[#3d291b] dark:text-[#E2D4C0]"
                >
                  {t.auth.changeEmailBtn}
                </button>
              </div>
              <p className="text-center text-xs text-[var(--text-muted)]">
                {t.auth.otpAttemptsLeft
                  .replace('{remaining}', String(otpQuota.remaining))
                  .replace('{max}', String(MAX_EMAIL_OTP_SENDS))}
              </p>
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
