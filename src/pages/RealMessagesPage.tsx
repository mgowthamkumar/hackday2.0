import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  Eye,
  History,
  Lock,
  LogOut,
  MessageSquareText,
  RefreshCw,
  Search,
  Smartphone,
  Trash2,
  Unlock,
} from 'lucide-react';
import { useTranslation } from '../i18n/useTranslation';
import { useAppStore } from '../stores/appStore';
import { formatDateTime } from '../utils/formatters';
import { ConfirmDialog } from '../components/ui/ConfirmDialog';
import { SkeletonCard } from '../components/ui/SkeletonCard';
import {
  ConsentPrivacyPanel,
  DeviceStatusPanel,
  RealMessageClassBadge,
  RealMessageDetailModal,
  RealMessagesAnalyticsPanel,
} from '../components/realMessages/RealMessagesPanels';
import {
  ApiClientError,
  getIntegrationConfig,
  setCoreApiUrl,
} from '../integrations/apiClient';
import {
  clearLocalAuthSession,
  getActiveAccessToken,
  logoutSession,
  requestPhoneOtp,
  verifyPhoneOtp,
} from '../integrations/authIntegration';
import { setSessionAuthToken } from '../services/backendRiskClient';
import {
  deleteRealMessage,
  getRealMessageDetail,
  getRealMessageDeviceStatuses,
  getRealMessagesAnalytics,
  getRealMessagesConsent,
  listRealMessages,
  releaseRealMessage,
  reviewRealMessage,
  updateRealMessageDeviceStatus,
  updateRealMessagesConsent,
  type RealDeviceSyncStatusItem,
  type RealMessageAnalyticsResponse,
  type RealMessageCategoryFilter,
  type RealMessageDetailResponse,
  type RealMessageListResponse,
  type ReviewAction,
  type SeparatedConsentStatusResponse,
  type SeparatedConsentUpdateRequest,
} from '../integrations/realMessagesIntegration';

type ActiveTab = 'messages' | 'analytics' | 'devices';
const PAGE_SIZE = 20;

export const RealMessagesPage: React.FC = () => {
  const { t, uiLang } = useTranslation();
  const { pushToast } = useAppStore();

  const [hasToken, setHasToken] = useState<boolean>(() => Boolean(getActiveAccessToken()));
  const [apiUrlInput, setApiUrlInput] = useState<string>(() => getIntegrationConfig().coreApiUrl);
  const [phoneInput, setPhoneInput] = useState('');
  const [otpInput, setOtpInput] = useState('');
  const [otpSent, setOtpSent] = useState(false);
  const [tokenInput, setTokenInput] = useState('');
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<ActiveTab>('messages');
  const [category, setCategory] = useState<RealMessageCategoryFilter>('ALL');
  const [searchInput, setSearchInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [offset, setOffset] = useState(0);

  const [listData, setListData] = useState<RealMessageListResponse | null>(null);
  const [analytics, setAnalytics] = useState<RealMessageAnalyticsResponse | null>(null);
  const [devices, setDevices] = useState<RealDeviceSyncStatusItem[]>([]);
  const [consent, setConsent] = useState<SeparatedConsentStatusResponse | null>(null);

  const [loadingList, setLoadingList] = useState(false);
  const [loadingSide, setLoadingSide] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [savingConsent, setSavingConsent] = useState(false);
  const [updatingDeviceId, setUpdatingDeviceId] = useState<string | null>(null);

  const [selectedDetail, setSelectedDetail] = useState<RealMessageDetailResponse | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [actionBusy, setActionBusy] = useState(false);

  const [deleteTargetId, setDeleteTargetId] = useState<string | null>(null);
  const [releaseTarget, setReleaseTarget] = useState<{ id: string; notes?: string } | null>(null);

  const listAbortRef = useRef<AbortController | null>(null);
  const sideAbortRef = useRef<AbortController | null>(null);
  const detailAbortRef = useRef<AbortController | null>(null);

  const supabaseConfigured = Boolean(
    getIntegrationConfig().supabaseUrl && getIntegrationConfig().supabaseAnonKey
  );

  // Debounce search input to prevent duplicate requests on rapid typing
  useEffect(() => {
    const timer = setTimeout(() => {
      setOffset(0);
      setSearchQuery(searchInput.trim());
    }, 300);
    return () => clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    return () => {
      listAbortRef.current?.abort();
      sideAbortRef.current?.abort();
      detailAbortRef.current?.abort();
    };
  }, []);

  const handleApiError = useCallback(
    (err: unknown, silentAuth = false): string => {
      if (err instanceof ApiClientError) {
        if (err.code === 'auth_expired' || err.code === 'auth_required') {
          clearLocalAuthSession();
          setHasToken(false);
          setListData(null);
          setAnalytics(null);
          setDevices([]);
          setConsent(null);
          setSelectedDetail(null);
          const msg = t.realMessages.authExpiredMsg;
          if (!silentAuth) setAuthError(msg);
          return msg;
        }
        return err.message;
      }
      return t.realMessages.actionErrorToast;
    },
    [t.realMessages.actionErrorToast, t.realMessages.authExpiredMsg]
  );

  const fetchMessages = useCallback(async () => {
    if (!hasToken) return;
    listAbortRef.current?.abort();
    const controller = new AbortController();
    listAbortRef.current = controller;
    setLoadingList(true);
    setLoadError(null);
    try {
      const data = await listRealMessages(
        { category, q: searchQuery || null, limit: PAGE_SIZE, offset },
        { signal: controller.signal }
      );
      if (listAbortRef.current === controller) {
        setListData(data);
      }
    } catch (err) {
      if ((err as Error)?.name === 'AbortError' || controller.signal.aborted) return;
      const msg = handleApiError(err);
      if (listAbortRef.current === controller) {
        setLoadError(msg);
      }
    } finally {
      if (listAbortRef.current === controller) {
        setLoadingList(false);
      }
    }
  }, [hasToken, category, searchQuery, offset, handleApiError]);

  const fetchSidePanels = useCallback(async () => {
    if (!hasToken) return;
    sideAbortRef.current?.abort();
    const controller = new AbortController();
    sideAbortRef.current = controller;
    setLoadingSide(true);
    try {
      const [anaRes, devRes, conRes] = await Promise.all([
        getRealMessagesAnalytics({ signal: controller.signal }),
        getRealMessageDeviceStatuses({ signal: controller.signal }),
        getRealMessagesConsent({}, { signal: controller.signal }),
      ]);
      if (sideAbortRef.current === controller) {
        setAnalytics(anaRes);
        setDevices(devRes.devices);
        setConsent(conRes);
      }
    } catch (err) {
      if ((err as Error)?.name === 'AbortError' || controller.signal.aborted) return;
      handleApiError(err);
    } finally {
      if (sideAbortRef.current === controller) {
        setLoadingSide(false);
      }
    }
  }, [hasToken, handleApiError]);

  useEffect(() => {
    if (!hasToken) return;
    fetchMessages();
  }, [hasToken, fetchMessages]);

  useEffect(() => {
    if (!hasToken) return;
    fetchSidePanels();
  }, [hasToken, fetchSidePanels]);

  const handleRefreshAll = () => {
    fetchMessages();
    fetchSidePanels();
  };

  const handleSaveApiUrl = () => {
    setAuthError(null);
    try {
      const saved = setCoreApiUrl(apiUrlInput);
      setApiUrlInput(saved);
      pushToast(t.realMessages.apiUrlSavedToast, 'success');
    } catch {
      setAuthError(t.realMessages.apiUrlInvalidErr);
    }
  };

  const handleSendOtp = async () => {
    setAuthError(null);
    setAuthBusy(true);
    try {
      await requestPhoneOtp(phoneInput);
      setOtpSent(true);
      pushToast(t.realMessages.otpSentToast, 'success');
    } catch (err) {
      setAuthError(err instanceof ApiClientError ? err.message : t.realMessages.actionErrorToast);
    } finally {
      setAuthBusy(false);
    }
  };

  const handleVerifyOtp = async () => {
    setAuthError(null);
    setAuthBusy(true);
    try {
      await verifyPhoneOtp(phoneInput, otpInput);
      setOtpInput('');
      setHasToken(true);
      pushToast(t.realMessages.authConnectedToast, 'success');
    } catch (err) {
      setAuthError(err instanceof ApiClientError ? err.message : t.realMessages.actionErrorToast);
    } finally {
      setAuthBusy(false);
    }
  };

  const handleConnectToken = () => {
    setAuthError(null);
    const clean = tokenInput.trim();
    if (!clean) return;
    try {
      if (apiUrlInput.trim()) {
        setCoreApiUrl(apiUrlInput);
      }
      setSessionAuthToken(clean);
      setTokenInput('');
      setHasToken(true);
      pushToast(t.realMessages.authConnectedToast, 'success');
    } catch {
      setAuthError(t.realMessages.apiUrlInvalidErr);
    }
  };

  const handleSignOut = async () => {
    try {
      await logoutSession('local');
    } catch {
      clearLocalAuthSession();
    }
    setHasToken(false);
    setListData(null);
    setAnalytics(null);
    setDevices([]);
    setConsent(null);
    setSelectedDetail(null);
    pushToast(t.realMessages.signedOutToast, 'info');
  };

  const handleOpenDetail = async (messageId: string) => {
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;
    setLoadingDetail(true);
    setSelectedDetail(null);
    try {
      const detail = await getRealMessageDetail(messageId, { signal: controller.signal });
      if (detailAbortRef.current === controller) {
        setSelectedDetail(detail);
      }
    } catch (err) {
      if ((err as Error)?.name === 'AbortError' || controller.signal.aborted) return;
      pushToast(handleApiError(err), 'error');
    } finally {
      if (detailAbortRef.current === controller) {
        setLoadingDetail(false);
      }
    }
  };

  const handleReview = async (messageId: string, action: ReviewAction, notes?: string) => {
    setActionBusy(true);
    try {
      const updated = await reviewRealMessage(messageId, { action, notes });
      setSelectedDetail(updated);
      pushToast(t.realMessages.reviewedToast, 'success');
      handleRefreshAll();
    } catch (err) {
      pushToast(handleApiError(err), 'error');
    } finally {
      setActionBusy(false);
    }
  };

  const handleConfirmRelease = async () => {
    if (!releaseTarget) return;
    setActionBusy(true);
    try {
      const updated = await releaseRealMessage(releaseTarget.id, { notes: releaseTarget.notes });
      if (selectedDetail?.message_id === releaseTarget.id) {
        setSelectedDetail(updated);
      }
      pushToast(t.realMessages.releasedToast, 'success');
      handleRefreshAll();
    } catch (err) {
      pushToast(handleApiError(err), 'error');
    } finally {
      setActionBusy(false);
      setReleaseTarget(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTargetId) return;
    setActionBusy(true);
    try {
      await deleteRealMessage(deleteTargetId);
      if (selectedDetail?.message_id === deleteTargetId) {
        setSelectedDetail(null);
      }
      pushToast(t.realMessages.deletedToast, 'success');
      handleRefreshAll();
    } catch (err) {
      pushToast(handleApiError(err), 'error');
    } finally {
      setActionBusy(false);
      setDeleteTargetId(null);
    }
  };

  const handleSaveConsent = async (payload: SeparatedConsentUpdateRequest) => {
    setSavingConsent(true);
    try {
      const saved = await updateRealMessagesConsent(payload);
      setConsent(saved);
      pushToast(t.realMessages.consentSavedToast, 'success');
      fetchMessages();
    } catch (err) {
      pushToast(handleApiError(err), 'error');
    } finally {
      setSavingConsent(false);
    }
  };

  const handlePingDevice = async (dev: RealDeviceSyncStatusItem) => {
    setUpdatingDeviceId(dev.device_id);
    try {
      await updateRealMessageDeviceStatus({
        device_id: dev.device_id,
        connection_status: dev.connection_status,
        registration_status: dev.registration_status,
        default_sms_role_held: dev.default_sms_role_held,
        receive_sms_permission_granted: dev.receive_sms_permission_granted,
        filtering_capability: dev.filtering_capability,
        last_heartbeat_at: new Date().toISOString(),
      });
      pushToast(t.realMessages.deviceUpdatedToast, 'success');
      fetchSidePanels();
    } catch (err) {
      pushToast(handleApiError(err), 'error');
    } finally {
      setUpdatingDeviceId(null);
    }
  };

  const filterOptions: Array<{ key: RealMessageCategoryFilter; label: string; count: number }> = [
    { key: 'ALL', label: t.realMessages.filterAll, count: listData?.category_counts.ALL ?? 0 },
    { key: 'SAFE', label: t.realMessages.filterSafe, count: listData?.category_counts.SAFE ?? 0 },
    { key: 'SUSPICIOUS', label: t.realMessages.filterSuspicious, count: listData?.category_counts.SUSPICIOUS ?? 0 },
    { key: 'SPAM', label: t.realMessages.filterSpam, count: listData?.category_counts.SPAM ?? 0 },
    { key: 'PENDING_ANALYSIS', label: t.realMessages.filterPending, count: listData?.category_counts.PENDING_ANALYSIS ?? 0 },
    { key: 'QUARANTINED', label: t.realMessages.filterQuarantined, count: listData?.category_counts.QUARANTINED ?? 0 },
    { key: 'BLOCKED', label: t.realMessages.filterBlocked, count: listData?.category_counts.BLOCKED ?? 0 },
  ];

  const currentPage = Math.floor(offset / PAGE_SIZE) + 1;

  return (
    <div className="space-y-5">
      {/* Header preserving existing Warm Ivory / Sage / Walnut aesthetic */}
      <section className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-[#DCE5D2] px-3.5 py-1.5 text-xs font-semibold text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
              <Smartphone className="h-3.5 w-3.5" />
              <span>{t.realMessages.distinctionBadge}</span>
            </span>
            <Link
              to="/history"
              className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-semibold text-[var(--text-muted)] transition hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)]"
            >
              <History className="h-3.5 w-3.5" />
              <span>{t.realMessages.manualHistoryLink}</span>
            </Link>
          </div>
          <h1 className="mt-3 font-editorial text-3xl text-[#5A3E2B] dark:text-[#F8F6EF]">
            {t.realMessages.title}
          </h1>
          <p className="mt-1 text-base text-[var(--text-muted)]">{t.realMessages.subtitle}</p>
        </div>

        {hasToken && (
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleRefreshAll}
              disabled={loadingList || loadingSide}
              className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs font-semibold text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)] disabled:opacity-60"
            >
              <RefreshCw
                className={`h-4 w-4 ${loadingList || loadingSide ? 'animate-spin' : ''}`}
              />
              <span>{t.realMessages.refreshBtn}</span>
            </button>
            <button
              type="button"
              onClick={handleSignOut}
              className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[#C7473B]/35 bg-[#C7473B]/10 px-3.5 py-2 text-xs font-semibold text-[#B5372C] transition hover:bg-[#C7473B]/20 dark:text-[#F28D83]"
            >
              <LogOut className="h-4 w-4" />
              <span>{t.realMessages.signOutBtn}</span>
            </button>
          </div>
        )}
      </section>

      {!hasToken ? (
        <section className="app-card space-y-5 p-6">
          <div className="space-y-1">
            <h2 className="font-editorial text-2xl text-[#5A3E2B] dark:text-[#F8F6EF]">
              {t.realMessages.authRequiredTitle}
            </h2>
            <p className="text-sm text-[var(--text-muted)]">{t.realMessages.authRequiredDesc}</p>
            <p className="inline-flex items-center gap-1.5 pt-1 text-xs font-medium text-[#425831] dark:text-[#A8C48E]">
              <Lock className="h-3.5 w-3.5" />
              <span>{t.realMessages.sessionStorageNote}</span>
            </p>
          </div>

          {authError && (
            <div className="flex items-start gap-2 rounded-xl border border-[#C7473B]/40 bg-[#C7473B]/10 p-3 text-xs text-[#B5372C] dark:text-[#F28D83]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{authError}</span>
            </div>
          )}

          {/* Core Backend API URL (HTTPS enforced) */}
          <div className="space-y-2 rounded-2xl bg-[var(--bg-canvas)] p-4">
            <label className="block text-xs font-semibold text-[var(--text-ink)]">
              {t.realMessages.apiUrlLabel}
            </label>
            <div className="flex flex-col gap-2 sm:flex-row">
              <input
                type="url"
                value={apiUrlInput}
                onChange={(e) => setApiUrlInput(e.target.value)}
                placeholder={t.realMessages.apiUrlPlaceholder}
                className="min-h-[42px] flex-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 font-technical text-xs focus:border-[#87A96B] focus:outline-none"
              />
              <button
                type="button"
                onClick={handleSaveApiUrl}
                className="min-h-[42px] rounded-xl bg-[#5A3E2B] px-4 py-2 text-xs font-semibold text-[#F8F6EF] hover:bg-[#473021]"
              >
                {t.realMessages.saveApiUrlBtn}
              </button>
            </div>
          </div>

          {/* Phone OTP Sign-In when Supabase public config exists */}
          {supabaseConfigured ? (
            <div className="space-y-3 rounded-2xl bg-[var(--bg-canvas)] p-4">
              <div className="flex flex-col gap-2 sm:flex-row">
                <input
                  type="tel"
                  value={phoneInput}
                  onChange={(e) => setPhoneInput(e.target.value)}
                  placeholder={t.realMessages.phonePlaceholder}
                  aria-label={t.realMessages.phoneLabel}
                  className="min-h-[42px] flex-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 text-sm focus:border-[#87A96B] focus:outline-none"
                />
                <button
                  type="button"
                  disabled={authBusy}
                  onClick={handleSendOtp}
                  className="min-h-[42px] rounded-xl bg-[#87A96B] px-4 py-2 text-sm font-bold text-[#252A22] hover:bg-[#77995b] disabled:opacity-60"
                >
                  {t.realMessages.sendOtpBtn}
                </button>
              </div>
              {otpSent && (
                <div className="flex flex-col gap-2 sm:flex-row">
                  <input
                    type="text"
                    inputMode="numeric"
                    value={otpInput}
                    onChange={(e) => setOtpInput(e.target.value)}
                    placeholder={t.realMessages.otpPlaceholder}
                    aria-label={t.realMessages.otpLabel}
                    className="min-h-[42px] flex-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 font-technical text-sm focus:border-[#87A96B] focus:outline-none"
                  />
                  <button
                    type="button"
                    disabled={authBusy}
                    onClick={handleVerifyOtp}
                    className="min-h-[42px] rounded-xl bg-[#5A3E2B] px-4 py-2 text-sm font-semibold text-[#F8F6EF] hover:bg-[#473021] disabled:opacity-60"
                  >
                    {t.realMessages.verifyOtpBtn}
                  </button>
                </div>
              )}
            </div>
          ) : (
            <div className="rounded-xl border border-[#D5851F]/35 bg-[#D5851F]/12 p-3 text-xs text-[#704006] dark:text-[#F7E7CE]">
              {t.realMessages.supabaseUnconfiguredNote}
            </div>
          )}

          {/* Active Session Bearer Token Fallback (volatile sessionStorage only) */}
          <div className="space-y-2 rounded-2xl bg-[var(--bg-cream)]/55 p-4">
            <label className="block text-xs font-semibold text-[var(--text-ink)]">
              {t.realMessages.orPasteTokenLabel}
            </label>
            <div className="flex flex-col gap-2 sm:flex-row">
              <input
                type="password"
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                placeholder={t.realMessages.sessionTokenPlaceholder}
                aria-label={t.realMessages.sessionTokenLabel}
                className="min-h-[42px] flex-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 font-technical text-xs focus:border-[#87A96B] focus:outline-none"
              />
              <button
                type="button"
                disabled={!tokenInput.trim()}
                onClick={handleConnectToken}
                className="min-h-[42px] rounded-xl bg-[#87A96B] px-4 py-2 text-xs font-bold text-[#252A22] hover:bg-[#77995b] disabled:opacity-60"
              >
                {t.realMessages.connectSessionBtn}
              </button>
            </div>
          </div>
        </section>
      ) : (
        <>
          {/* Compact Page Tabs */}
          <div
            role="tablist"
            className="inline-flex w-full rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1 sm:w-auto"
          >
            {(
              [
                { id: 'messages', label: t.realMessages.tabMessages },
                { id: 'analytics', label: t.realMessages.tabAnalytics },
                { id: 'devices', label: t.realMessages.tabDevicesConsent },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                role="tab"
                type="button"
                aria-selected={activeTab === tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`min-h-[40px] flex-1 rounded-xl px-4 py-1.5 text-xs font-semibold transition sm:flex-none ${
                  activeTab === tab.id
                    ? 'bg-[#DCE5D2] text-[#252A22] shadow-sm dark:bg-[#87A96B]/22 dark:text-[#F8F6EF]'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-ink)]'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {activeTab === 'analytics' && (
            <RealMessagesAnalyticsPanel analytics={analytics} loading={loadingSide} />
          )}

          {activeTab === 'devices' && (
            <div className="space-y-4">
              <DeviceStatusPanel
                devices={devices}
                onPingDevice={handlePingDevice}
                updatingId={updatingDeviceId}
              />
              <ConsentPrivacyPanel
                consent={consent}
                saving={savingConsent}
                onSave={handleSaveConsent}
              />
            </div>
          )}

          {activeTab === 'messages' && (
            <div className="space-y-4">
              {/* Filter & Search Bar */}
              <section className="app-card space-y-3 p-4">
                <div className="flex flex-col gap-3 sm:flex-row">
                  <div className="relative flex-1">
                    <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--text-muted)]" />
                    <input
                      type="text"
                      value={searchInput}
                      onChange={(e) => setSearchInput(e.target.value)}
                      placeholder={t.realMessages.searchPlaceholder}
                      className="min-h-[42px] w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] py-2 pl-10 pr-3 text-sm focus:border-[#87A96B] focus:outline-none"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap gap-2">
                  {filterOptions.map((opt) => (
                    <button
                      key={opt.key}
                      type="button"
                      onClick={() => {
                        setCategory(opt.key);
                        setOffset(0);
                      }}
                      className={`inline-flex min-h-[34px] items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold transition ${
                        category === opt.key
                          ? 'border-[#5A3E2B] bg-[#5A3E2B] text-[#F8F6EF]'
                          : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-muted)] hover:text-[var(--text-ink)]'
                      }`}
                    >
                      <span>{opt.label}</span>
                      <span className="font-technical opacity-80">{opt.count}</span>
                    </button>
                  ))}
                </div>
              </section>

              {loadError && (
                <section className="app-card border border-[#C7473B]/40 bg-[#C7473B]/8 p-5">
                  <div className="flex items-start gap-2.5 text-sm text-[#B5372C] dark:text-[#F28D83]">
                    <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" />
                    <div>
                      <div className="font-bold">{t.realMessages.loadErrorTitle}</div>
                      <p className="mt-0.5 text-xs">{loadError}</p>
                    </div>
                  </div>
                </section>
              )}

              {loadingList ? (
                <SkeletonCard lines={4} />
              ) : listData && listData.items.length === 0 ? (
                <section className="app-card p-10 text-center">
                  <MessageSquareText className="mx-auto h-10 w-10 text-[#87A96B]" />
                  <h2 className="mt-3 font-editorial text-2xl">{t.realMessages.emptyTitle}</h2>
                  <p className="mx-auto mt-1.5 max-w-md text-sm text-[var(--text-muted)]">
                    {category === 'ALL' && !searchQuery
                      ? t.realMessages.emptyDesc
                      : t.realMessages.noMatchesDesc}
                  </p>
                </section>
              ) : (
                <section className="space-y-3">
                  {listData?.items.map((item) => (
                    <article
                      key={item.message_id}
                      className="app-card flex flex-col justify-between gap-4 p-5 sm:flex-row sm:items-center"
                    >
                      <div className="min-w-0 flex-1 space-y-2">
                        <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--text-muted)]">
                          <span>{formatDateTime(item.received_at, uiLang)}</span>
                          <span>·</span>
                          <span className="font-technical text-[var(--text-ink)]">
                            {t.realMessages.senderLabel}:{' '}
                            {item.sender_display || t.realMessages.senderUnknown}
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          <RealMessageClassBadge classification={item.classification} />
                          <span className="rounded-lg bg-[var(--bg-cream)] px-2.5 py-1 font-technical text-xs font-semibold text-[var(--text-ink)]">
                            {t.realMessages.riskScoreLabel}: {item.risk_score}/100
                          </span>
                          {item.actually_quarantined_on_device && (
                            <span className="rounded-lg border border-[#C7473B]/35 bg-[#C7473B]/12 px-2 py-0.5 text-[11px] font-semibold text-[#B5372C] dark:text-[#F28D83]">
                              {t.realMessages.actuallyQuarantinedBadge}
                            </span>
                          )}
                        </div>
                        <p className="truncate text-xs text-[var(--text-muted)]">
                          {item.message_content_available && item.message_content
                            ? item.message_content
                            : item.content_unavailable_reason ||
                              t.realMessages.contentHiddenFallback}
                        </p>
                      </div>

                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleOpenDetail(item.message_id)}
                          className="inline-flex min-h-[42px] flex-1 items-center justify-center gap-1.5 rounded-xl bg-[#87A96B] px-4 py-2 text-xs font-bold text-[#252A22] transition hover:bg-[#77995b] sm:flex-none"
                        >
                          <Eye className="h-4 w-4" />
                          <span>{t.realMessages.viewDetailsBtn}</span>
                        </button>
                        {(item.filtering_status === 'QUARANTINED' ||
                          item.filtering_status === 'FLAGGED_SPAM') && (
                          <button
                            type="button"
                            onClick={() => setReleaseTarget({ id: item.message_id })}
                            aria-label={t.realMessages.releaseBtn}
                            className="inline-flex min-h-[42px] items-center justify-center rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 text-[var(--text-ink)] hover:bg-[var(--bg-cream)]"
                          >
                            <Unlock className="h-4 w-4" />
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setDeleteTargetId(item.message_id)}
                          aria-label={t.realMessages.deleteBtn}
                          className="inline-flex min-h-[42px] items-center justify-center rounded-xl border border-[#C7473B]/35 bg-[#C7473B]/10 px-3 text-[#B5372C] hover:bg-[#C7473B]/20 dark:text-[#F28D83]"
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      </div>
                    </article>
                  ))}

                  {/* Pagination */}
                  {listData && (offset > 0 || listData.has_more) && (
                    <div className="flex items-center justify-between pt-2">
                      <button
                        type="button"
                        disabled={offset === 0 || loadingList}
                        onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                        className="min-h-[40px] rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 text-xs font-semibold disabled:opacity-50"
                      >
                        {t.realMessages.prevPageBtn}
                      </button>
                      <span className="font-technical text-xs text-[var(--text-muted)]">
                        {t.realMessages.pageLabel} {currentPage}
                      </span>
                      <button
                        type="button"
                        disabled={!listData.has_more || loadingList}
                        onClick={() => setOffset(offset + PAGE_SIZE)}
                        className="min-h-[40px] rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 text-xs font-semibold disabled:opacity-50"
                      >
                        {t.realMessages.nextPageBtn}
                      </button>
                    </div>
                  )}
                </section>
              )}
            </div>
          )}
        </>
      )}

      <RealMessageDetailModal
        message={selectedDetail}
        loading={loadingDetail}
        busy={actionBusy}
        onClose={() => setSelectedDetail(null)}
        onReview={handleReview}
        onRequestRelease={(id, notes) => setReleaseTarget({ id, notes })}
        onRequestDelete={(id) => setDeleteTargetId(id)}
      />

      <ConfirmDialog
        open={releaseTarget !== null}
        title={t.realMessages.confirmReleaseTitle}
        description={t.realMessages.confirmReleaseDesc}
        onConfirm={handleConfirmRelease}
        onCancel={() => setReleaseTarget(null)}
      />

      <ConfirmDialog
        open={deleteTargetId !== null}
        destructive
        title={t.realMessages.confirmDeleteTitle}
        description={t.realMessages.confirmDeleteDesc}
        onConfirm={handleConfirmDelete}
        onCancel={() => setDeleteTargetId(null)}
      />
    </div>
  );
};
