import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Eye, EyeOff, Lock, ShieldCheck } from 'lucide-react';
import { STORAGE_KEYS } from '../services/storageService';
import { useAppStore } from '../stores/appStore';

export const LoginPage: React.FC = () => {
  const navigate = useNavigate();
  const { pushToast } = useAppStore();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      setError('Enter a valid email address.');
      return;
    }
    if (!password) {
      setError('Password is required.');
      return;
    }
    setError(null);
    pushToast('Signed in to local workspace session.', 'success');
    navigate('/dashboard');
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[var(--bg-canvas)] p-4 paper-grain">
      <div className="editorial-card grid w-full max-w-4xl overflow-hidden md:grid-cols-2">
        <div className="flex flex-col justify-between bg-[#5A3E2B] p-8 text-[#F5F0E6]">
          <Link to="/" className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#F5F0E6]/10">
              <ShieldCheck className="h-5 w-5 text-[#87A96B]" />
            </div>
            <span className="font-editorial text-xl font-bold">LoanShield AI</span>
          </Link>

          <div className="my-8">
            <h2 className="font-editorial text-2xl font-semibold">Your messages stay yours.</h2>
            <p className="mt-2 text-sm text-[#EAE2D3]/85">
              All message scanning executes locally on your device — offline and private. No
              account is required to use the scanner.
            </p>
          </div>

          <div className="flex items-center gap-2 text-xs text-[#DCE5D2]">
            <Lock className="h-4 w-4" />
            <span>Zero message uploads</span>
          </div>
        </div>

        <div className="p-8">
          <h1 className="font-editorial text-2xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
            Sign In
          </h1>
          <p className="mt-1 text-xs text-[var(--text-muted)]">
            Optional session sign-in for your workspace.
          </p>

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            <div>
              <label htmlFor="login-email" className="block text-xs font-semibold">
                Email address
              </label>
              <input
                id="login-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
                className="mt-1.5 w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-sm"
              />
            </div>

            <div>
              <label htmlFor="login-pw" className="block text-xs font-semibold">
                Password
              </label>
              <div className="relative mt-1.5">
                <input
                  id="login-pw"
                  type={showPw ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 pr-10 text-sm"
                />
                <button
                  type="button"
                  onClick={() => setShowPw(!showPw)}
                  aria-label="Toggle password visibility"
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)]"
                >
                  {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {error && <p className="text-xs font-medium text-[#C7473B]">{error}</p>}

            <button
              type="submit"
              className="w-full rounded-xl bg-[#87A96B] py-2.5 text-sm font-semibold text-[#242B23] transition hover:bg-[#76985b]"
            >
              Sign In
            </button>
          </form>

          <div className="mt-6 border-t border-[var(--border-subtle)] pt-4 text-center text-xs text-[var(--text-muted)]">
            Don’t have an account?{' '}
            <Link to="/register" className="font-semibold text-[#5A3E2B] underline dark:text-[#A6BE8F]">
              Create account
            </Link>
            <div className="mt-3 rounded-xl bg-[var(--bg-cream)]/70 p-3">
              <strong>No account needed to scan.</strong>{' '}
              <Link to="/scanner" className="font-semibold underline">
                Open Scanner directly →
              </Link>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export const RegisterPage: React.FC = () => {
  const navigate = useNavigate();
  const { pushToast } = useAppStore();
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [accepted, setAccepted] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (name.trim().length < 2) return setError('Please enter your full name.');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) return setError('Enter a valid email.');
    if (password.length < 8) return setError('Password must be at least 8 characters.');
    if (password !== confirm) return setError('Passwords do not match.');
    if (!accepted) return setError('Please accept the privacy terms.');
    setError(null);
    pushToast('Local profile created.', 'success');
    navigate('/onboarding');
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[var(--bg-canvas)] p-4 paper-grain">
      <div className="editorial-card w-full max-w-lg p-8">
        <Link to="/" className="inline-flex items-center gap-2 text-xs font-semibold text-[var(--text-muted)]">
          ← Back to LoanShield AI
        </Link>
        <h1 className="mt-3 font-editorial text-2xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
          Create Optional Account
        </h1>
        <p className="mt-1 text-xs text-[var(--text-muted)]">
          Creating an account is optional. The core scanner works locally without registration.
        </p>

        <form onSubmit={handleSubmit} className="mt-5 space-y-3.5">
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Full name"
            className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-sm"
          />
          <input
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="Email address"
            className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-sm"
          />
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Password (min 8 chars)"
            className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-sm"
          />
          <input
            type="password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            placeholder="Confirm password"
            className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-sm"
          />
          <label className="flex items-center gap-2 text-xs">
            <input
              type="checkbox"
              checked={accepted}
              onChange={(e) => setAccepted(e.target.checked)}
              className="h-4 w-4 accent-[#87A96B]"
            />
            <span>I understand my scan data stays local on this device.</span>
          </label>
          {error && <p className="text-xs font-medium text-[#C7473B]">{error}</p>}
          <button
            type="submit"
            className="w-full rounded-xl bg-[#87A96B] py-2.5 text-sm font-semibold text-[#242B23]"
          >
            Create Account
          </button>
        </form>

        <div className="mt-4 text-center text-xs text-[var(--text-muted)]">
          Already registered?{' '}
          <Link to="/login" className="font-semibold underline">
            Sign in
          </Link>
        </div>
      </div>
    </div>
  );
};

export const OnboardingPage: React.FC = () => {
  const navigate = useNavigate();
  const { langPrefs, setLangPrefs, retentionEnabled, setRetentionEnabled, pushToast } =
    useAppStore();
  const [step, setStep] = useState(0);

  const finish = () => {
    try {
      localStorage.setItem(
        STORAGE_KEYS.ONBOARDING,
        JSON.stringify({
          lang: langPrefs.explanation,
          localHistory: retentionEnabled,
          completed: true,
          completedAt: new Date().toISOString(),
        })
      );
    } catch {
      // ignore
    }
    pushToast('Preferences saved on this device.', 'success');
    navigate('/dashboard');
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[var(--bg-canvas)] p-4 paper-grain">
      <div className="editorial-card w-full max-w-xl p-8">
        <div className="flex items-center justify-between text-xs text-[var(--text-muted)]">
          <span className="font-editorial font-semibold text-[var(--text-ink)]">
            LoanShield AI Setup
          </span>
          <span className="font-technical">Step {step + 1} / 3</span>
        </div>

        <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-[var(--bg-cream)]">
          <div
            className="h-full bg-[#87A96B] transition-all"
            style={{ width: `${((step + 1) / 3) * 100}%` }}
          />
        </div>

        {step === 0 && (
          <div className="mt-6 space-y-4">
            <h1 className="font-editorial text-2xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
              Choose Explanation Language
            </h1>
            <p className="text-sm text-[var(--text-muted)]">
              Select the language used for risk explanations and financial safety tips.
            </p>
            <div className="grid gap-3 sm:grid-cols-3">
              {([
                ['english', 'English', 'Plain English explanations'],
                ['tamil', 'தமிழ் (Tamil)', 'தமிழில் எளிய விளக்கம்'],
                ['tanglish', 'Tanglish', 'Mixed Tamil–English'],
              ] as const).map(([code, title, desc]) => (
                <button
                  key={code}
                  type="button"
                  onClick={() => setLangPrefs({ explanation: code })}
                  className={`rounded-2xl border p-4 text-left transition ${
                    langPrefs.explanation === code
                      ? 'border-[#87A96B] bg-[#DCE5D2]/50 dark:bg-[#87A96B]/20'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)]'
                  }`}
                >
                  <div className="text-sm font-semibold">{title}</div>
                  <div className="mt-1 text-xs text-[var(--text-muted)]">{desc}</div>
                </button>
              ))}
            </div>
          </div>
        )}

        {step === 1 && (
          <div className="mt-6 space-y-4">
            <h1 className="font-editorial text-2xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
              Privacy &amp; Message Retention
            </h1>
            <p className="text-sm text-[var(--text-muted)]">
              All analysis stays on-device. By default, saved reports strip your original pasted
              message text.
            </p>
            <label className="flex cursor-pointer items-start gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 text-sm">
              <input
                type="checkbox"
                checked={retentionEnabled}
                onChange={(e) => setRetentionEnabled(e.target.checked)}
                className="mt-1 h-4 w-4 accent-[#87A96B]"
              />
              <div>
                <div className="font-semibold">Retain original message text in saved history</div>
                <div className="text-xs text-[var(--text-muted)]">
                  Optional. Stays strictly in browser IndexedDB.
                </div>
              </div>
            </label>
          </div>
        )}

        {step === 2 && (
          <div className="mt-6 space-y-4">
            <h1 className="font-editorial text-2xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
              Ready to Protect Your Finances
            </h1>
            <p className="text-sm text-[var(--text-muted)]">
              Your language and privacy preferences are configured locally. Jump straight into the
              dashboard or message scanner.
            </p>
          </div>
        )}

        <div className="mt-8 flex items-center justify-between">
          <button
            type="button"
            onClick={() => (step > 0 ? setStep(step - 1) : navigate('/dashboard'))}
            className="rounded-xl border border-[var(--border-subtle)] px-4 py-2 text-xs font-medium"
          >
            {step > 0 ? '← Back' : 'Skip'}
          </button>
          {step < 2 ? (
            <button
              type="button"
              onClick={() => setStep(step + 1)}
              className="rounded-xl bg-[#87A96B] px-5 py-2.5 text-xs font-semibold text-[#242B23]"
            >
              Continue →
            </button>
          ) : (
            <button
              type="button"
              onClick={finish}
              className="rounded-xl bg-[#5A3E2B] px-5 py-2.5 text-xs font-semibold text-[#F5F0E6]"
            >
              Go to Dashboard
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
