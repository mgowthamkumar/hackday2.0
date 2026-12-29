import React, { useState } from 'react';
import { ChevronDown, Info, Lock, Server, Trash2, WifiOff } from 'lucide-react';
import { useTranslation } from '../i18n/useTranslation';
import { useAppStore } from '../stores/appStore';
import { useReports } from '../hooks/useReports';
import { useOnlineStatus } from '../hooks/useOnlineStatus';
import { useOnnxStatus } from '../hooks/useOnnxStatus';
import { MODEL_VERSION } from '../services/analysisService';
import {
  BackendRiskError,
  clearSessionAuthToken,
  getConfiguredBackendUrl,
  getSessionAuthToken,
  setConfiguredBackendUrl,
  setSessionAuthToken,
  validateBackendApiUrl,
} from '../services/backendRiskClient';
import { getIntegrationConfig, setCoreApiUrl } from '../integrations/apiClient';
import { clearAllLocalPreferences } from '../services/storageService';
import { TextSizeMode, ThemeMode, UILanguage } from '../types/analysis';
import { ConfirmDialog } from '../components/ui/ConfirmDialog';
import { InstallAppSection } from '../components/ui/InstallAppPrompt';

interface BackendEvalStatus {
  kind: 'supporting' | 'core';
  service?: string;
  version?: string;
  healthStatus?: string;
  dependencies?: Record<string, { status?: string }>;
  modelVersion?: string;
  accuracy?: number;
  numTestSamples?: number;
  acceptsUserMessages?: boolean;
}

export const SettingsPage: React.FC = () => {
  const { t, uiLang, setUiLang } = useTranslation();
  const isOnline = useOnlineStatus();
  const onnx = useOnnxStatus(false);
  const { reports, clearAll, refresh } = useReports();
  const {
    theme,
    setTheme,
    textSize,
    setTextSize,
    readAloudEnabled,
    setReadAloudEnabled,
    voiceInputEnabled,
    setVoiceInputEnabled,
    reducedMotion,
    setReducedMotion,
    retentionEnabled,
    setRetentionEnabled,
    pushToast,
  } = useAppStore();

  const [confirmClearReports, setConfirmClearReports] = useState(false);
  const [confirmClearAll, setConfirmClearAll] = useState(false);
  const [checkingBackend, setCheckingBackend] = useState(false);
  const [backendStatus, setBackendStatus] = useState<BackendEvalStatus | null>(null);
  const [backendError, setBackendError] = useState<string | null>(null);
  const [coreApiUrlInput, setCoreApiUrlInput] = useState(() => {
    try {
      return getIntegrationConfig().coreApiUrl;
    } catch {
      return '';
    }
  });
  const [coreApiConfigError, setCoreApiConfigError] = useState<string | null>(null);
  const [apiUrlInput, setApiUrlInput] = useState(() => getConfiguredBackendUrl());
  const [authTokenInput, setAuthTokenInput] = useState(() => getSessionAuthToken() || '');
  const [apiConfigError, setApiConfigError] = useState<string | null>(null);

  const largeTextOn = textSize === 'large' || textSize === 'xlarge';

  const handleDeleteReports = async () => {
    try {
      await clearAll();
      pushToast(t.history.clearedToast, 'success');
    } catch {
      pushToast(t.scanner.errFailed, 'error');
    } finally {
      setConfirmClearReports(false);
    }
  };

  const handleClearEverything = async () => {
    try {
      clearAllLocalPreferences();
      await clearAll();
      setTheme('light');
      setTextSize('medium');
      setReadAloudEnabled(true);
      setVoiceInputEnabled(true);
      setReducedMotion(false);
      setRetentionEnabled(false);
      setUiLang('en');
      await refresh();
      pushToast(t.settings.clearedAllToast, 'success');
    } catch {
      pushToast(t.scanner.errFailed, 'error');
    } finally {
      setConfirmClearAll(false);
    }
  };

  const handleSaveBackendConfig = () => {
    try {
      setConfiguredBackendUrl(apiUrlInput);
      setSessionAuthToken(authTokenInput);
      setApiConfigError(null);
      pushToast(t.settings.backendConfigSavedToast, 'success');
    } catch {
      setApiConfigError(t.settings.backendUrlInvalidErr);
    }
  };

  const handleSaveCoreApiUrl = () => {
    try {
      setCoreApiUrl(coreApiUrlInput);
      setCoreApiConfigError(null);
      pushToast(t.settings.coreApiUrlSavedToast, 'success');
    } catch {
      setCoreApiConfigError(t.settings.backendUrlInvalidErr);
    }
  };

  // Optional non-mutating check against FastAPI Core or Supporting backend (never sends user messages or secrets)
  const handleCheckSupportingBackend = async () => {
    const rawBase = apiUrlInput.trim() || getConfiguredBackendUrl() || 'http://127.0.0.1:8000';
    setCheckingBackend(true);
    setBackendError(null);
    let base: string;
    try {
      base = validateBackendApiUrl(rawBase).replace(/\/api\/v1$/i, '');
    } catch (err) {
      setBackendStatus(null);
      setBackendError(
        err instanceof BackendRiskError ? err.message : t.settings.backendUrlInvalidErr
      );
      setCheckingBackend(false);
      return;
    }

    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 15000);
    try {
      const hRes = await fetch(`${base}/health`, { signal: controller.signal });
      if (!hRes.ok) {
        setBackendStatus(null);
        setBackendError(
          `FastAPI backend returned HTTP ${hRes.status} on /health (local ONNX scanning still works).`
        );
        return;
      }

      const health = (await hRes.json()) as {
        status?: string;
        service?: string;
        version?: string;
        model_version?: string;
        accepts_user_messages?: boolean;
      };

      if (typeof health.model_version === 'string') {
        let summary: { num_test_samples?: number; overall?: { accuracy?: number } } | null = null;
        try {
          const sRes = await fetch(`${base}/api/v1/evaluation/summary`, {
            signal: controller.signal,
          });
          if (sRes.ok) {
            summary = (await sRes.json()) as {
              num_test_samples?: number;
              overall?: { accuracy?: number };
            };
          }
        } catch {
          summary = null;
        }
        setBackendStatus({
          kind: 'supporting',
          modelVersion: health.model_version,
          acceptsUserMessages: Boolean(health.accepts_user_messages),
          accuracy: summary?.overall?.accuracy,
          numTestSamples: summary?.num_test_samples,
        });
        return;
      }

      if (typeof health.service === 'string' || typeof health.version === 'string') {
        let ready: {
          status?: string;
          dependencies?: Record<string, { status?: string }>;
        } | null = null;
        try {
          const rRes = await fetch(`${base}/health/ready`, { signal: controller.signal });
          if (rRes.ok || rRes.status === 503) {
            ready = (await rRes.json()) as {
              status?: string;
              dependencies?: Record<string, { status?: string }>;
            };
          }
        } catch {
          ready = null;
        }
        setBackendStatus({
          kind: 'core',
          service: health.service || 'LoanShield AI API',
          version: health.version || 'v1',
          healthStatus: ready?.status || health.status || 'healthy',
          dependencies: ready?.dependencies,
        });
        return;
      }

      setBackendStatus(null);
      setBackendError(
        'Unexpected /health response format from backend (local ONNX scanning still works).'
      );
    } catch (err) {
      setBackendStatus(null);
      if (err instanceof DOMException && err.name === 'AbortError') {
        setBackendError(
          'Connection timed out after 15s waiting for FastAPI backend (Render may be waking from idle). Local ONNX scanning still works.'
        );
      } else {
        setBackendError(
          `${t.settings.backendEvalUnavailable} Check URL, HTTPS, network, or CORS_ORIGINS.`
        );
      }
    } finally {
      window.clearTimeout(timer);
      setCheckingBackend(false);
    }
  };

  return (
    <div className="space-y-6">
      <section>
        <h1 className="font-editorial text-3xl text-[#5A3E2B] dark:text-[#F8F6EF]">
          {t.settings.title}
        </h1>
        <p className="mt-1 text-base text-[var(--text-muted)]">{t.settings.subtitle}</p>
      </section>

      {/* LANGUAGE */}
      <section className="app-card p-5 sm:p-6">
        <h2 className="font-editorial text-xl text-[#5A3E2B] dark:text-[#F8F6EF]">
          {t.settings.languageTitle}
        </h2>
        <p className="mt-1 text-sm text-[var(--text-muted)]">{t.settings.languageDesc}</p>
        <div className="mt-4 grid gap-2.5 sm:grid-cols-3">
          {([
            ['en', 'English'],
            ['ta', 'தமிழ் (Tamil)'],
            ['hi', 'हिन्दी (Hindi)'],
          ] as [UILanguage, string][]).map(([code, label]) => (
            <button
              key={code}
              type="button"
              onClick={() => {
                setUiLang(code);
                pushToast(t.settings.savedToast, 'success');
              }}
              className={`min-h-[48px] rounded-xl border px-4 py-2.5 text-sm font-bold transition ${
                uiLang === code
                  ? 'border-[#87A96B] bg-[#DCE5D2] text-[#252A22] dark:bg-[#87A96B]/25 dark:text-[#F8F6EF]'
                  : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:bg-[var(--bg-cream)]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </section>

      {/* APPEARANCE */}
      <section className="app-card p-5 sm:p-6">
        <h2 className="font-editorial text-xl text-[#5A3E2B] dark:text-[#F8F6EF]">
          {t.settings.appearanceTitle}
        </h2>
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="settings-theme" className="block text-sm font-semibold">
              {t.settings.themeLabel}
            </label>
            <select
              id="settings-theme"
              value={theme}
              onChange={(e) => {
                setTheme(e.target.value as ThemeMode);
                pushToast(t.settings.savedToast, 'success');
              }}
              className="mt-1.5 min-h-[46px] w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2 text-sm font-medium"
            >
              <option value="light">{t.settings.themeLight}</option>
              <option value="dark">{t.settings.themeDark}</option>
              <option value="system">{t.settings.themeSystem}</option>
            </select>
          </div>

          <div>
            <label htmlFor="settings-font-size" className="block text-sm font-semibold">
              {t.settings.fontSizeLabel}
            </label>
            <select
              id="settings-font-size"
              value={textSize}
              onChange={(e) => {
                setTextSize(e.target.value as TextSizeMode);
                pushToast(t.settings.savedToast, 'success');
              }}
              className="mt-1.5 min-h-[46px] w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2 text-sm font-medium"
            >
              <option value="small">{t.settings.sizeSmall}</option>
              <option value="medium">{t.settings.sizeMedium}</option>
              <option value="large">{t.settings.sizeLarge}</option>
              <option value="xlarge">{t.settings.sizeXLarge}</option>
            </select>
          </div>
        </div>
      </section>

      {/* ACCESSIBILITY */}
      <section className="app-card p-5 sm:p-6">
        <h2 className="font-editorial text-xl text-[#5A3E2B] dark:text-[#F8F6EF]">
          {t.settings.accessibilityTitle}
        </h2>
        <div className="mt-4 space-y-3">
          {[
            {
              label: t.settings.readAloudLabel,
              desc: t.settings.readAloudDesc,
              checked: readAloudEnabled,
              onChange: (val: boolean) => setReadAloudEnabled(val),
            },
            {
              label: t.settings.voiceInputLabel,
              desc: t.settings.voiceInputDesc,
              checked: voiceInputEnabled,
              onChange: (val: boolean) => setVoiceInputEnabled(val),
            },
            {
              label: t.settings.largeTextLabel,
              desc: t.settings.largeTextDesc,
              checked: largeTextOn,
              onChange: (val: boolean) => setTextSize(val ? 'large' : 'medium'),
            },
            {
              label: t.settings.reducedMotionLabel,
              desc: t.settings.reducedMotionDesc,
              checked: reducedMotion,
              onChange: (val: boolean) => setReducedMotion(val),
            },
          ].map((item) => (
            <label
              key={item.label}
              className="flex min-h-[60px] cursor-pointer items-center justify-between gap-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4"
            >
              <div>
                <div className="text-sm font-bold">{item.label}</div>
                <div className="text-xs text-[var(--text-muted)]">{item.desc}</div>
              </div>
              <input
                type="checkbox"
                checked={item.checked}
                onChange={(e) => {
                  item.onChange(e.target.checked);
                  pushToast(t.settings.savedToast, 'success');
                }}
                className="h-5 w-5 shrink-0 accent-[#87A96B]"
              />
            </label>
          ))}
        </div>
      </section>

      {/* PRIVACY */}
      <section className="app-card p-5 sm:p-6">
        <div className="flex items-center gap-2">
          <Lock className="h-5 w-5 text-[#87A96B]" />
          <h2 className="font-editorial text-xl text-[#5A3E2B] dark:text-[#F8F6EF]">
            {t.settings.privacyTitle}
          </h2>
        </div>

        <label className="mt-4 flex min-h-[60px] cursor-pointer items-center justify-between gap-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4">
          <div>
            <div className="text-sm font-bold">{t.settings.retentionLabel}</div>
            <div className="text-xs text-[var(--text-muted)]">{t.settings.retentionDesc}</div>
          </div>
          <input
            type="checkbox"
            checked={retentionEnabled}
            onChange={(e) => {
              setRetentionEnabled(e.target.checked);
              pushToast(t.settings.savedToast, 'success');
            }}
            className="h-5 w-5 shrink-0 accent-[#87A96B]"
          />
        </label>

        <div className="mt-4 flex flex-wrap gap-3">
          <button
            type="button"
            disabled={reports.length === 0}
            onClick={() => setConfirmClearReports(true)}
            className="inline-flex min-h-[46px] items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-semibold hover:bg-[var(--bg-cream)] disabled:opacity-40"
          >
            <Trash2 className="h-4 w-4 text-[#C7473B]" />
            <span>{t.settings.deleteReportsBtn}</span>
          </button>

          <button
            type="button"
            onClick={() => setConfirmClearAll(true)}
            className="inline-flex min-h-[46px] items-center gap-2 rounded-xl border border-[#C7473B]/40 bg-[#C7473B]/10 px-4 py-2 text-sm font-semibold text-[#B5372C] hover:bg-[#C7473B]/20 dark:text-[#F28D83]"
          >
            <Trash2 className="h-4 w-4" />
            <span>{t.settings.clearAllDataBtn}</span>
          </button>
        </div>
      </section>

      {/* APPLICATION (Offline, Model, Help, About) */}
      <section className="app-card p-5 sm:p-6">
        <h2 className="font-editorial text-xl text-[#5A3E2B] dark:text-[#F8F6EF]">
          {t.settings.applicationTitle}
        </h2>

        <dl className="mt-4 space-y-3 text-sm">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-[var(--bg-canvas)] p-3.5">
            <dt className="flex items-center gap-2 font-medium text-[var(--text-muted)]">
              <WifiOff className="h-4 w-4 text-[#D5851F]" />
              <span>{t.settings.offlineStatusLabel}</span>
            </dt>
            <dd className="font-semibold">
              {isOnline ? t.settings.offlineReadyValue : t.app.offlineBadge}
            </dd>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-[var(--bg-canvas)] p-3.5">
            <dt className="font-medium text-[var(--text-muted)]">
              {t.settings.modelVersionLabel}
            </dt>
            <dd className="font-technical font-semibold">{MODEL_VERSION}</dd>
          </div>
        </dl>

        <div className="mt-5 grid gap-4 sm:grid-cols-2">
          <div className="rounded-xl bg-[var(--bg-cream)]/60 p-4">
            <h3 className="text-sm font-bold text-[#5A3E2B] dark:text-[#F8F6EF]">
              {t.settings.helpTitle}
            </h3>
            <ul className="mt-2 space-y-1.5 text-sm text-[var(--text-ink)]">
              {t.settings.helpSteps.map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ul>
          </div>

          <div className="rounded-xl bg-[var(--bg-cream)]/60 p-4">
            <h3 className="text-sm font-bold text-[#5A3E2B] dark:text-[#F8F6EF]">
              {t.settings.aboutTitle}
            </h3>
            <p className="mt-2 text-sm leading-relaxed text-[var(--text-ink)]">
              {t.settings.aboutBody}
            </p>
          </div>
        </div>
      </section>

      {/* ANDROID APP INSTALL (Install later / iOS & Desktop guidance) */}
      <InstallAppSection />

      {/* ADVANCED INFORMATION */}
      <details className="app-card p-5">
        <summary className="flex cursor-pointer items-center justify-between text-sm font-semibold text-[var(--text-muted)]">
          <span className="flex items-center gap-2">
            <Info className="h-4 w-4" />
            {t.settings.advancedTitle}
          </span>
          <ChevronDown className="h-4 w-4" />
        </summary>
        <div className="mt-3 space-y-3 border-t border-[var(--border-subtle)] pt-3 text-xs leading-relaxed text-[var(--text-muted)]">
          <p>{t.settings.advancedBody}</p>
          <p>
            ONNX Runtime Web status: <strong>{onnx.status}</strong> ·{' '}
            {onnx.metadata?.onnx_file || 'ml/models/loanshield_classifier.onnx'} (
            {onnx.metadata?.onnx_size_kb ?? 195.94} KB)
          </p>
          <p>
            {t.settings.storedReportsLabel}: <strong>{reports.length}</strong>
          </p>
          <p className="inline-flex items-center gap-1.5 rounded-lg bg-[#DCE5D2]/60 px-2.5 py-1 font-semibold text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
            <Lock className="h-3.5 w-3.5" />
            <span>{t.settings.androidPrivacyBadge}</span>
          </p>

          <div className="space-y-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5">
            <div>
              <label htmlFor="settings-core-api-url" className="block font-bold text-[var(--text-ink)]">
                {t.settings.coreApiUrlLabel}
              </label>
              <p className="mt-1 text-[11px] leading-relaxed text-[var(--text-muted)]">
                {t.settings.coreApiUrlHint}
              </p>
              <input
                id="settings-core-api-url"
                type="url"
                value={coreApiUrlInput}
                onChange={(e) => {
                  setCoreApiUrlInput(e.target.value);
                  if (coreApiConfigError) setCoreApiConfigError(null);
                }}
                placeholder={t.settings.coreApiUrlPlaceholder}
                className="mt-2 min-h-[40px] w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 font-technical text-xs text-[var(--text-ink)]"
              />
            </div>
            {coreApiConfigError && (
              <div role="alert" className="text-[11px] font-semibold text-[#B5372C] dark:text-[#F28D83]">
                {coreApiConfigError}
              </div>
            )}
            <button
              type="button"
              onClick={handleSaveCoreApiUrl}
              className="inline-flex min-h-[38px] items-center gap-1.5 rounded-lg bg-[#87A96B] px-3 py-1.5 text-xs font-bold text-[#252A22]"
            >
              {t.settings.saveCoreApiUrlBtn}
            </button>
          </div>

          <div className="space-y-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5">
            <div>
              <label htmlFor="settings-backend-url" className="block font-bold text-[var(--text-ink)]">
                {t.settings.backendApiUrlLabel}
              </label>
              <input
                id="settings-backend-url"
                type="url"
                value={apiUrlInput}
                onChange={(e) => {
                  setApiUrlInput(e.target.value);
                  if (apiConfigError) setApiConfigError(null);
                }}
                placeholder={t.settings.backendApiUrlPlaceholder}
                className="mt-1 min-h-[38px] w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 font-technical text-xs text-[var(--text-ink)]"
              />
            </div>

            <div>
              <label htmlFor="settings-backend-token" className="block font-bold text-[var(--text-ink)]">
                {t.settings.backendTokenLabel}
              </label>
              <input
                id="settings-backend-token"
                type="password"
                autoComplete="off"
                value={authTokenInput}
                onChange={(e) => setAuthTokenInput(e.target.value)}
                placeholder={t.settings.backendTokenPlaceholder}
                className="mt-1 min-h-[38px] w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 font-technical text-xs text-[var(--text-ink)]"
              />
            </div>

            {apiConfigError && (
              <div className="text-[11px] font-semibold text-[#B5372C] dark:text-[#F28D83]">
                {apiConfigError}
              </div>
            )}

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={handleSaveBackendConfig}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#87A96B] px-3 py-1.5 text-xs font-bold text-[#252A22]"
              >
                {t.settings.saveBackendConfigBtn}
              </button>
              <button
                type="button"
                onClick={() => {
                  clearSessionAuthToken();
                  setAuthTokenInput('');
                  pushToast(t.settings.savedToast, 'success');
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] px-3 py-1.5 text-xs font-semibold"
              >
                {t.settings.clearBackendTokenBtn}
              </button>
            </div>
          </div>

          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px]">{t.settings.backendEvalHint}</span>
              <button
                type="button"
                disabled={checkingBackend}
                onClick={handleCheckSupportingBackend}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#5A3E2B] px-3 py-1.5 text-xs font-semibold text-[#F8F6EF] hover:bg-[#473021] disabled:opacity-50"
              >
                <Server className="h-3.5 w-3.5" />
                <span>
                  {checkingBackend
                    ? t.settings.backendEvalChecking
                    : t.settings.checkBackendEvalBtn}
                </span>
              </button>
            </div>
            {backendStatus && (
              <div className="mt-2 font-technical text-[11px] text-[#425831] dark:text-[#A8C48E]">
                {backendStatus.kind === 'core' ? (
                  <>
                    API OK · service={backendStatus.service} · version={backendStatus.version} ·
                    status={backendStatus.healthStatus}
                    {backendStatus.dependencies
                      ? ` · deps: ${Object.entries(backendStatus.dependencies)
                          .map(([k, v]) => `${k}=${v?.status ?? 'unknown'}`)
                          .join(', ')}`
                      : ''}
                  </>
                ) : (
                  <>
                    API OK · model={backendStatus.modelVersion} · accepts_user_messages=
                    {String(backendStatus.acceptsUserMessages)}
                    {backendStatus.accuracy != null
                      ? ` · synthetic_test_acc=${Math.round(backendStatus.accuracy * 100)}% (${backendStatus.numTestSamples} samples)`
                      : ''}
                  </>
                )}
              </div>
            )}
            {backendError && (
              <div className="mt-2 text-[11px] text-[#8F5309] dark:text-[#F1AC4D]">
                {backendError}
              </div>
            )}
          </div>
        </div>
      </details>

      <ConfirmDialog
        open={confirmClearReports}
        title={t.history.confirmClearTitle}
        description={t.history.confirmClearDesc}
        confirmLabel={t.settings.deleteReportsBtn}
        destructive
        onConfirm={handleDeleteReports}
        onCancel={() => setConfirmClearReports(false)}
      />

      <ConfirmDialog
        open={confirmClearAll}
        title={t.settings.confirmClearTitle}
        description={t.settings.confirmClearDesc}
        confirmLabel={t.settings.clearAllDataBtn}
        destructive
        onConfirm={handleClearEverything}
        onCancel={() => setConfirmClearAll(false)}
      />
    </div>
  );
};
