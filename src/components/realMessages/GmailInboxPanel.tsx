import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Eye,
  HelpCircle,
  Link2,
  Loader2,
  Mail,
  Paperclip,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Tag,
  Trash2,
  Unlink,
  X,
} from 'lucide-react';
import { useTranslation } from '../../i18n/useTranslation';
import { useAppStore } from '../../stores/appStore';
import { formatDateTime } from '../../utils/formatters';
import { ScoreGauge } from '../ui/ScoreGauge';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { SkeletonCard } from '../ui/SkeletonCard';
import { ApiClientError } from '../../integrations/apiClient';
import {
  deleteGmailMessage,
  disconnectGmail,
  getGmailAnalytics,
  getGmailCategories,
  getGmailMessageDetail,
  getGmailStatus,
  listGmailMessages,
  reanalyzeGmailMessage,
  reclassifyGmailMessages,
  startGmailOAuth,
  syncGmailInbox,
  type GmailAnalyticsResponse,
  type GmailCategoryInfo,
  type GmailClassification,
  type GmailMessageDetailResponse,
  type GmailMessageListResponse,
  type GmailSecurityClassification,
  type GmailSecurityFilter,
  type GmailStatusResponse,
} from '../../integrations/gmailIntegration';
import type { RiskLevel } from '../../types/analysis';

const PAGE_SIZE = 20;

const RISK_BAND_ORDER: Array<{ key: string; label: string; barClass: string }> = [
  { key: '0-20', label: '0–20 Safe', barClass: 'bg-[#87A96B]' },
  { key: '21-40', label: '21–40 Low', barClass: 'bg-[#B2C99A]' },
  { key: '41-60', label: '41–60 Moderate', barClass: 'bg-[#D5851F]' },
  { key: '61-80', label: '61–80 High', barClass: 'bg-[#C76B3B]' },
  { key: '81-100', label: '81–100 Critical', barClass: 'bg-[#C7473B]' },
];

function effectiveSecurityLabel(
  securityCls: GmailSecurityClassification | null | undefined,
  legacyCls: GmailClassification
): GmailSecurityClassification {
  if (securityCls) return securityCls;
  if (legacyCls === 'SPAM') return 'MODERATE_RISK';
  return legacyCls;
}

function mapRiskLevel(securityCls: GmailSecurityClassification): RiskLevel {
  if (
    securityCls === 'CRITICAL_RISK' ||
    securityCls === 'HIGH_RISK' ||
    securityCls === 'MODERATE_RISK'
  ) {
    return securityCls === 'MODERATE_RISK' ? 'medium' : 'high';
  }
  if (securityCls === 'SUSPICIOUS' || securityCls === 'NEEDS_REVIEW' || securityCls === 'PENDING_ANALYSIS') {
    return 'medium';
  }
  return 'low';
}

function formatSubcategory(sub: string | null | undefined): string {
  if (!sub) return '';
  return sub
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

const SecurityBadge: React.FC<{ security: GmailSecurityClassification }> = ({ security }) => {
  const styles: Record<GmailSecurityClassification, string> = {
    CRITICAL_RISK: 'bg-[#C7473B]/18 text-[#9E261B] dark:text-[#F6A097] border-[#C7473B]/45',
    HIGH_RISK: 'bg-[#C7473B]/14 text-[#B5372C] dark:text-[#F28D83] border-[#C7473B]/35',
    MODERATE_RISK: 'bg-[#D5851F]/16 text-[#8F5309] dark:text-[#F1AC4D] border-[#D5851F]/40',
    SUSPICIOUS: 'bg-[#D5851F]/16 text-[#8F5309] dark:text-[#F1AC4D] border-[#D5851F]/40',
    NEEDS_REVIEW: 'bg-[#EAE2D3] text-[#5A3E2B] dark:bg-[#352419]/80 dark:text-[#E2D4C0] border-[#5A3E2B]/35',
    PENDING_ANALYSIS:
      'bg-[#EAE2D3] text-[#5A3E2B] dark:bg-[#352419]/70 dark:text-[#E2D4C0] border-[#5A3E2B]/30',
    LOW_RISK: 'bg-[#B2C99A]/25 text-[#384C28] dark:text-[#BBD3A4] border-[#87A96B]/40',
    SAFE: 'bg-[#87A96B]/20 text-[#384C28] dark:text-[#A8C48E] border-[#87A96B]/40',
  };
  const labels: Record<GmailSecurityClassification, string> = {
    CRITICAL_RISK: 'Critical Risk',
    HIGH_RISK: 'High Risk',
    MODERATE_RISK: 'Moderate Risk',
    SUSPICIOUS: 'Suspicious',
    NEEDS_REVIEW: 'Needs Review',
    PENDING_ANALYSIS: 'Pending Analysis',
    LOW_RISK: 'Low Risk',
    SAFE: 'Safe',
  };
  const Icon =
    security === 'CRITICAL_RISK' || security === 'HIGH_RISK'
      ? ShieldAlert
      : security === 'MODERATE_RISK' || security === 'SUSPICIOUS'
        ? AlertTriangle
        : security === 'NEEDS_REVIEW'
          ? HelpCircle
          : security === 'PENDING_ANALYSIS'
            ? Clock
            : CheckCircle2;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${styles[security]}`}
    >
      <Icon className="h-3.5 w-3.5" />
      <span>{labels[security]}</span>
    </span>
  );
};

const AuthVerdictChip: React.FC<{ mechanism: string; verdict: string }> = ({
  mechanism,
  verdict,
}) => {
  const v = verdict.toLowerCase();
  const tone =
    v === 'pass'
      ? 'border-[#87A96B]/40 bg-[#87A96B]/16 text-[#304024] dark:text-[#BBD3A4]'
      : v === 'fail'
        ? 'border-[#C7473B]/40 bg-[#C7473B]/14 text-[#B5372C] dark:text-[#F28D83]'
        : 'border-[#D5851F]/40 bg-[#D5851F]/14 text-[#8F5309] dark:text-[#F1AC4D]';
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-technical text-[11px] font-semibold ${tone}`}>
      <ShieldCheck className="h-3 w-3" />
      <span>{mechanism.toUpperCase()}: {verdict.toUpperCase()}</span>
    </span>
  );
};

export const GmailInboxPanel: React.FC<{
  autoSyncOnMount?: boolean;
  onAutoSyncConsumed?: () => void;
  oauthReturnError?: string | null;
  onAuthExpired: () => void;
}> = ({ autoSyncOnMount = false, onAutoSyncConsumed, oauthReturnError, onAuthExpired }) => {
  const { t, uiLang } = useTranslation();
  const { pushToast } = useAppStore();

  const [status, setStatus] = useState<GmailStatusResponse | null>(null);
  const [categories, setCategories] = useState<GmailCategoryInfo[]>([]);
  const [datasetVersion, setDatasetVersion] = useState<string>('gmail-v1.0');
  const [listData, setListData] = useState<GmailMessageListResponse | null>(null);
  const [analytics, setAnalytics] = useState<GmailAnalyticsResponse | null>(null);

  const [primaryCategory, setPrimaryCategory] = useState<string>('ALL');
  const [securityFilter, setSecurityFilter] = useState<GmailSecurityFilter>('ALL');
  const [searchInput, setSearchInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [offset, setOffset] = useState(0);

  const [loading, setLoading] = useState(true);
  const [connecting, setConnecting] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [reclassifying, setReclassifying] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(oauthReturnError ?? null);
  const [syncSummary, setSyncSummary] = useState<string | null>(null);

  const [selectedDetail, setSelectedDetail] = useState<GmailMessageDetailResponse | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [reanalyzing, setReanalyzing] = useState(false);
  const [deleteTargetId, setDeleteTargetId] = useState<string | null>(null);
  const [disconnectConfirm, setDisconnectConfirm] = useState(false);

  const autoSyncedRef = useRef(false);

  const categoryLabelByKey = useRef<Record<string, string>>({});
  useEffect(() => {
    const map: Record<string, string> = {};
    for (const c of categories) {
      map[c.key] = c.short_label || c.label;
    }
    categoryLabelByKey.current = map;
  }, [categories]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setOffset(0);
      setSearchQuery(searchInput.trim());
    }, 300);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    if (oauthReturnError) {
      setError(oauthReturnError);
    }
  }, [oauthReturnError]);

  const handleErr = useCallback(
    (err: unknown): string => {
      if (err instanceof ApiClientError) {
        if (err.code === 'auth_expired' && err.serverErrorCode !== 'gmail_auth_expired') {
          onAuthExpired();
        }
        if (err.code === 'network_error' || err.code === 'timeout') {
          return 'Gmail sync timed out or the server restarted mid-request. Please click Retry or Sync Gmail again.';
        }
        return err.message;
      }
      return 'Unable to reach Gmail sync service. Please retry.';
    },
    [onAuthExpired]
  );

  const refreshData = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!opts?.silent) setLoading(true);
      try {
        const [st, cats, list, ana] = await Promise.all([
          getGmailStatus(),
          getGmailCategories().catch(() => null),
          listGmailMessages({
            category: 'ALL',
            primaryCategory: primaryCategory === 'ALL' ? null : primaryCategory,
            securityFilter: securityFilter === 'ALL' ? null : securityFilter,
            q: searchQuery || null,
            limit: PAGE_SIZE,
            offset,
          }),
          getGmailAnalytics(),
        ]);
        setStatus(st);
        if (cats) {
          setCategories(cats.categories);
          setDatasetVersion(cats.dataset_version);
        }
        setListData(list);
        setAnalytics(ana);
        if (!oauthReturnError) setError(null);
      } catch (err) {
        setError(handleErr(err));
      } finally {
        setLoading(false);
      }
    },
    [handleErr, oauthReturnError, offset, primaryCategory, searchQuery, securityFilter]
  );

  useEffect(() => {
    void refreshData();
  }, [refreshData]);

  const runSync = useCallback(
    async (loadMore = false) => {
      if (loadMore) setLoadingMore(true);
      else setSyncing(true);
      setError(null);
      setSyncSummary(null);
      try {
        const res = await syncGmailInbox({ maxResults: 10, loadMore });
        const summary = `Synced ${res.synced_count} new email(s)${
          res.skipped_count > 0 ? `, skipped ${res.skipped_count} duplicate(s)` : ''
        }${res.failed_count > 0 ? `, ${res.failed_count} failed` : ''}.`;
        setSyncSummary(summary);
        pushToast(summary, res.failed_count > 0 ? 'info' : 'success');
        setOffset(0);
        await refreshData({ silent: true });
      } catch (err) {
        const msg = handleErr(err);
        setError(msg);
        if (err instanceof ApiClientError && err.serverErrorCode === 'gmail_auth_expired') {
          await refreshData({ silent: true });
        }
      } finally {
        setSyncing(false);
        setLoadingMore(false);
      }
    },
    [handleErr, pushToast, refreshData]
  );

  const handleReclassifyPending = async () => {
    setReclassifying(true);
    setError(null);
    setSyncSummary(null);
    try {
      const res = await reclassifyGmailMessages({ force: false, batchSize: 20 });
      const summary =
        res.processed_count === 0
          ? 'All synced emails already have categories and security ratings.'
          : `Reclassified ${res.updated_count} of ${res.processed_count} email(s)${
              res.failed_count > 0 ? `, ${res.failed_count} failed` : ''
            }${res.pending_remaining > 0 ? `, ${res.pending_remaining} remaining` : ''}.`;
      setSyncSummary(summary);
      pushToast(summary, res.failed_count > 0 ? 'info' : 'success');
      await refreshData({ silent: true });
    } catch (err) {
      setError(handleErr(err));
    } finally {
      setReclassifying(false);
    }
  };

  useEffect(() => {
    if (!autoSyncOnMount || autoSyncedRef.current) return;
    if (!status || status.status !== 'connected') return;
    autoSyncedRef.current = true;
    onAutoSyncConsumed?.();
    void runSync(false);
  }, [autoSyncOnMount, onAutoSyncConsumed, runSync, status]);

  const handleConnect = async () => {
    setConnecting(true);
    setError(null);
    try {
      const authUrl = await startGmailOAuth('/real-messages');
      window.location.assign(authUrl);
    } catch (err) {
      setError(handleErr(err));
      setConnecting(false);
    }
  };

  const handleDisconnect = async () => {
    setDisconnectConfirm(false);
    setSyncing(true);
    setError(null);
    try {
      await disconnectGmail();
      setSyncSummary(null);
      pushToast('Gmail inbox disconnected.', 'info');
      await refreshData({ silent: true });
    } catch (err) {
      setError(handleErr(err));
    } finally {
      setSyncing(false);
    }
  };

  const handleOpenDetail = async (id: string) => {
    setLoadingDetail(true);
    setSelectedDetail(null);
    try {
      const detail = await getGmailMessageDetail(id);
      setSelectedDetail(detail);
    } catch (err) {
      pushToast(handleErr(err), 'error');
    } finally {
      setLoadingDetail(false);
    }
  };

  const handleReanalyze = async (id: string) => {
    setReanalyzing(true);
    try {
      const updated = await reanalyzeGmailMessage(id);
      setSelectedDetail(updated);
      pushToast('Email re-analyzed with LoanShield AI.', 'success');
      await refreshData({ silent: true });
    } catch (err) {
      pushToast(handleErr(err), 'error');
    } finally {
      setReanalyzing(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTargetId) return;
    const id = deleteTargetId;
    setDeleteTargetId(null);
    try {
      await deleteGmailMessage(id);
      if (selectedDetail?.id === id) setSelectedDetail(null);
      pushToast('Gmail message removed.', 'info');
      await refreshData({ silent: true });
    } catch (err) {
      pushToast(handleErr(err), 'error');
    }
  };

  const securityCounts = listData?.security_counts ?? {};
  const securityFilterOptions: Array<{ key: GmailSecurityFilter; label: string; count: number }> = [
    { key: 'ALL', label: 'All', count: securityCounts.ALL ?? listData?.category_counts.ALL ?? 0 },
    { key: 'SAFE', label: 'Safe', count: securityCounts.SAFE ?? listData?.category_counts.SAFE ?? 0 },
    {
      key: 'SUSPICIOUS',
      label: 'Suspicious',
      count: securityCounts.SUSPICIOUS ?? listData?.category_counts.SUSPICIOUS ?? 0,
    },
    {
      key: 'HIGH_RISK',
      label: 'High Risk',
      count: securityCounts.HIGH_RISK ?? listData?.category_counts.HIGH_RISK ?? 0,
    },
    {
      key: 'CRITICAL_RISK',
      label: 'Critical Risk',
      count: securityCounts.CRITICAL_RISK ?? 0,
    },
    {
      key: 'NEEDS_REVIEW',
      label: 'Needs Review',
      count: securityCounts.NEEDS_REVIEW ?? 0,
    },
  ];

  const primaryCounts = listData?.primary_category_counts ?? {};
  const unreadCounts = listData?.unread_counts ?? {};
  const totalRiskDist = analytics?.risk_distribution
    ? Object.values(analytics.risk_distribution).reduce((a, b) => a + b, 0)
    : 0;
  const currentPage = Math.floor(offset / PAGE_SIZE) + 1;
  const isConnected = status?.status === 'connected';
  const needsReconnect = status?.status === 'auth_expired' || status?.status === 'error';

  return (
    <div className="space-y-4">
      {/* Gmail Connection Card */}
      <section className="app-card space-y-4 p-5">
        <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <Mail className="h-4 w-4 text-[#5A3E2B] dark:text-[#E2D4C0]" />
              <h2 className="font-editorial text-2xl text-[#5A3E2B] dark:text-[#F8F6EF]">
                Gmail Inbox Sync
              </h2>
              {isConnected && (
                <span className="inline-flex items-center gap-1 rounded-full border border-[#87A96B]/40 bg-[#DCE5D2] px-2.5 py-0.5 text-xs font-semibold text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
                  <CheckCircle2 className="h-3 w-3" />
                  <span>Connected</span>
                </span>
              )}
              {needsReconnect && (
                <span className="inline-flex items-center gap-1 rounded-full border border-[#C7473B]/35 bg-[#C7473B]/12 px-2.5 py-0.5 text-xs font-semibold text-[#B5372C] dark:text-[#F28D83]">
                  <AlertTriangle className="h-3 w-3" />
                  <span>Reconnect Needed</span>
                </span>
              )}
              <span className="rounded-full border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2 py-0.5 font-technical text-[10px] text-[var(--text-muted)]">
                16 Categories · {datasetVersion}
              </span>
            </div>
            <p className="text-xs text-[var(--text-muted)]">
              {isConnected && status?.gmail_email
                ? `Connected account: ${status.gmail_email}${
                    status.last_synced_at
                      ? ` · Last synced ${formatDateTime(status.last_synced_at, uiLang)}`
                      : ' · Not synced yet'
                  }`
                : 'Connect your Google account with read-only Gmail access to classify and analyze real inbox emails across 16 categories.'}
            </p>
            {status?.last_sync_error && (
              <p className="text-xs text-[#B5372C] dark:text-[#F28D83]">{status.last_sync_error}</p>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {isConnected ? (
              <>
                <button
                  type="button"
                  disabled={syncing || loadingMore || reclassifying}
                  onClick={() => runSync(false)}
                  className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl bg-[#87A96B] px-4 py-2 text-xs font-bold text-[#252A22] transition hover:bg-[#77995b] disabled:opacity-60"
                >
                  <RefreshCw className={`h-4 w-4 ${syncing ? 'animate-spin' : ''}`} />
                  <span>{syncing ? 'Syncing...' : 'Sync Gmail'}</span>
                </button>
                <button
                  type="button"
                  disabled={syncing || loadingMore || reclassifying}
                  onClick={() => void handleReclassifyPending()}
                  className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[#5A3E2B]/30 bg-[var(--bg-canvas)] px-3.5 py-2 text-xs font-semibold text-[#5A3E2B] transition hover:bg-[var(--bg-cream)] disabled:opacity-60 dark:text-[#E2D4C0]"
                >
                  {reclassifying ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Sparkles className="h-3.5 w-3.5" />
                  )}
                  <span>{reclassifying ? 'Classifying...' : 'Reclassify Pending'}</span>
                </button>
                <button
                  type="button"
                  disabled={syncing || loadingMore || reclassifying}
                  onClick={() => setDisconnectConfirm(true)}
                  className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[#C7473B]/35 bg-[#C7473B]/10 px-3.5 py-2 text-xs font-semibold text-[#B5372C] transition hover:bg-[#C7473B]/20 disabled:opacity-60 dark:text-[#F28D83]"
                >
                  <Unlink className="h-3.5 w-3.5" />
                  <span>Disconnect</span>
                </button>
              </>
            ) : (
              <button
                type="button"
                disabled={connecting}
                onClick={handleConnect}
                className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-[#87A96B] px-4 py-2 text-xs font-bold text-[#252A22] transition hover:bg-[#77995b] disabled:opacity-60"
              >
                {connecting ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Mail className="h-4 w-4" />
                )}
                <span>{needsReconnect ? 'Reconnect Gmail' : 'Connect Gmail Inbox'}</span>
              </button>
            )}
          </div>
        </div>

        {/* Real DB-Computed Analytics Summary & Risk Distribution */}
        {analytics && analytics.total_messages > 0 && (
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 lg:grid-cols-8">
              {[
                { label: 'Total', value: analytics.total_messages, tone: 'text-[var(--text-ink)]' },
                { label: 'Safe', value: analytics.safe_count, tone: 'text-[#384C28] dark:text-[#A8C48E]' },
                {
                  label: 'Suspicious',
                  value: analytics.suspicious_count,
                  tone: 'text-[#8F5309] dark:text-[#F1AC4D]',
                },
                {
                  label: 'High Risk',
                  value: analytics.high_risk_count,
                  tone: 'text-[#B5372C] dark:text-[#F28D83]',
                },
                {
                  label: 'Critical',
                  value: analytics.critical_risk_count ?? 0,
                  tone: 'text-[#9E261B] dark:text-[#F6A097]',
                },
                {
                  label: 'Needs Review',
                  value: analytics.needs_review_count ?? 0,
                  tone: 'text-[#5A3E2B] dark:text-[#E2D4C0]',
                },
                { label: 'Spam', value: analytics.spam_count, tone: 'text-[#B5372C] dark:text-[#F28D83]' },
                {
                  label: 'Avg Score',
                  value: `${analytics.average_risk_score}/100`,
                  tone: 'text-[var(--text-ink)]',
                },
              ].map((s) => (
                <div
                  key={s.label}
                  className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3"
                >
                  <div className="text-[11px] font-medium text-[var(--text-muted)]">{s.label}</div>
                  <div className={`mt-0.5 font-technical text-base font-bold ${s.tone}`}>
                    {s.value}
                  </div>
                </div>
              ))}
            </div>

            {totalRiskDist > 0 && analytics.risk_distribution && (
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3">
                <div className="mb-2 flex items-center justify-between text-[11px] font-semibold text-[var(--text-muted)]">
                  <span>Risk Score Distribution (Real Synced Messages)</span>
                  <span className="font-technical">{totalRiskDist} analyzed</span>
                </div>
                <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-[var(--bg-cream)]">
                  {RISK_BAND_ORDER.map((band) => {
                    const count = analytics.risk_distribution?.[band.key] ?? 0;
                    if (count <= 0) return null;
                    const pct = (count / totalRiskDist) * 100;
                    return (
                      <div
                        key={band.key}
                        title={`${band.label}: ${count}`}
                        className={`${band.barClass} h-full transition-all`}
                        style={{ width: `${pct}%` }}
                      />
                    );
                  })}
                </div>
                <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-[var(--text-muted)]">
                  {RISK_BAND_ORDER.map((band) => {
                    const count = analytics.risk_distribution?.[band.key] ?? 0;
                    return (
                      <span key={band.key} className="inline-flex items-center gap-1.5 font-technical">
                        <span className={`inline-block h-2 w-2 rounded-full ${band.barClass}`} />
                        <span>{band.label}: {count}</span>
                      </span>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        )}

        {syncSummary && (
          <div
            role="status"
            className="flex items-center gap-2 rounded-xl border border-[#87A96B]/40 bg-[#DCE5D2]/70 p-3 text-xs font-medium text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]"
          >
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>{syncSummary}</span>
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="flex items-start justify-between gap-3 rounded-xl border border-[#C7473B]/40 bg-[#C7473B]/10 p-3 text-xs text-[#B5372C] dark:text-[#F28D83]"
          >
            <div className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
            <button
              type="button"
              onClick={() => void refreshData()}
              className="shrink-0 font-semibold underline underline-offset-2"
            >
              Retry
            </button>
          </div>
        )}
      </section>

      {/* Search, Security Filter & 16-Category Filter */}
      <section className="app-card space-y-3 p-4">
        <div className="relative">
          <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--text-muted)]" />
          <input
            type="text"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Search sender, subject, domain, category, or snippet..."
            className="min-h-[42px] w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] py-2 pl-10 pr-3 text-sm focus:border-[#87A96B] focus:outline-none"
          />
        </div>

        {/* Security filter row */}
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[11px] font-bold uppercase tracking-wider text-[var(--text-muted)]">
            Security:
          </span>
          {securityFilterOptions.map((opt) => (
            <button
              key={opt.key}
              type="button"
              onClick={() => {
                setSecurityFilter(opt.key);
                setOffset(0);
              }}
              className={`inline-flex min-h-[32px] items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold transition ${
                securityFilter === opt.key
                  ? 'border-[#5A3E2B] bg-[#5A3E2B] text-[#F8F6EF]'
                  : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-muted)] hover:text-[var(--text-ink)]'
              }`}
            >
              <span>{opt.label}</span>
              <span className="font-technical opacity-80">{opt.count}</span>
            </button>
          ))}
        </div>

        {/* 16 Primary Categories filter row */}
        {categories.length > 0 && (
          <div className="space-y-1.5 border-t border-[var(--border-subtle)] pt-3">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1 text-[11px] font-bold uppercase tracking-wider text-[var(--text-muted)]">
                <Tag className="h-3 w-3" />
                <span>Inbox Categories (16)</span>
              </span>
              {primaryCategory !== 'ALL' && (
                <button
                  type="button"
                  onClick={() => {
                    setPrimaryCategory('ALL');
                    setOffset(0);
                  }}
                  className="text-[11px] font-semibold text-[#5A3E2B] underline underline-offset-2 dark:text-[#E2D4C0]"
                >
                  Clear category
                </button>
              )}
            </div>
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                onClick={() => {
                  setPrimaryCategory('ALL');
                  setOffset(0);
                }}
                className={`inline-flex min-h-[30px] items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold transition ${
                  primaryCategory === 'ALL'
                    ? 'border-[#87A96B] bg-[#87A96B] text-[#252A22]'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-muted)] hover:text-[var(--text-ink)]'
                }`}
              >
                <span>All Categories</span>
                <span className="font-technical opacity-80">{listData?.category_counts.ALL ?? 0}</span>
              </button>
              {categories.map((cat) => {
                const count = primaryCounts[cat.key] ?? cat.count ?? 0;
                const unread = unreadCounts[cat.key] ?? cat.unread_count ?? 0;
                return (
                  <button
                    key={cat.key}
                    type="button"
                    title={cat.description}
                    onClick={() => {
                      setPrimaryCategory(cat.key);
                      setOffset(0);
                    }}
                    className={`inline-flex min-h-[30px] items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold transition ${
                      primaryCategory === cat.key
                        ? 'border-[#87A96B] bg-[#87A96B] text-[#252A22]'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-muted)] hover:text-[var(--text-ink)]'
                    }`}
                  >
                    <span>{cat.short_label}</span>
                    <span className="font-technical opacity-80">{count}</span>
                    {unread > 0 && (
                      <span
                        title={`${unread} unread`}
                        className="rounded-full bg-[#5A3E2B] px-1.5 py-0.2 font-technical text-[9px] text-[#F8F6EF]"
                      >
                        {unread}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </section>

      {/* Message List */}
      {loading ? (
        <SkeletonCard lines={4} />
      ) : listData && listData.items.length === 0 ? (
        <section className="app-card p-10 text-center">
          <Mail className="mx-auto h-10 w-10 text-[#87A96B]" />
          <h3 className="mt-3 font-editorial text-2xl text-[#5A3E2B] dark:text-[#F8F6EF]">
            {isConnected ? 'No matching Gmail messages' : 'Gmail inbox not connected'}
          </h3>
          <p className="mx-auto mt-1.5 max-w-md text-sm text-[var(--text-muted)]">
            {primaryCategory !== 'ALL' || securityFilter !== 'ALL' || searchQuery
              ? 'No synced emails match the current category, security filter, or search query.'
              : isConnected
                ? 'Click Sync Gmail above to fetch and analyze your recent inbox messages.'
                : 'Connect your Gmail account above to retrieve and analyze your real inbox messages.'}
          </p>
        </section>
      ) : (
        <section className="space-y-3">
          {listData?.items.map((item) => {
            const security = effectiveSecurityLabel(
              item.security_classification,
              item.classification
            );
            const catLabel = item.primary_category
              ? categoryLabelByKey.current[item.primary_category] ||
                formatSubcategory(item.primary_category)
              : null;
            return (
              <article
                key={item.id}
                className="app-card flex flex-col justify-between gap-4 p-5 sm:flex-row sm:items-center"
              >
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--text-muted)]">
                    {item.is_unread && (
                      <span
                        title="Unread"
                        className="inline-block h-2 w-2 rounded-full bg-[#87A96B]"
                      />
                    )}
                    <span>{formatDateTime(item.received_at, uiLang)}</span>
                    <span>·</span>
                    <span className="font-semibold text-[var(--text-ink)]">
                      {item.sender_name || item.sender_email || 'Unknown sender'}
                    </span>
                    {item.sender_email && item.sender_name && (
                      <span className="font-technical text-[11px]">&lt;{item.sender_email}&gt;</span>
                    )}
                    {item.has_attachments && (
                      <span className="inline-flex items-center gap-1 rounded bg-[var(--bg-cream)] px-1.5 py-0.5 text-[11px]">
                        <Paperclip className="h-3 w-3" />
                        Attachment
                      </span>
                    )}
                  </div>
                  <div className="truncate text-sm font-bold text-[#5A3E2B] dark:text-[#F8F6EF]">
                    {item.subject || '(No subject)'}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <SecurityBadge security={security} />
                    {catLabel && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-cream)] px-2.5 py-0.5 text-[11px] font-semibold text-[#5A3E2B] dark:bg-[#352419]/60 dark:text-[#E2D4C0]">
                        <Tag className="h-3 w-3" />
                        <span>{catLabel}</span>
                        {item.subcategory && (
                          <span className="opacity-70">· {formatSubcategory(item.subcategory)}</span>
                        )}
                      </span>
                    )}
                    <span className="rounded-lg bg-[var(--bg-cream)] px-2.5 py-1 font-technical text-xs font-semibold text-[var(--text-ink)]">
                      Risk: {item.risk_score}/100
                    </span>
                    {typeof item.ai_confidence === 'number' && (
                      <span className="rounded-lg bg-[var(--bg-canvas)] px-2 py-0.5 font-technical text-[11px] text-[var(--text-muted)]">
                        {Math.round(item.ai_confidence * 100)}% conf.
                      </span>
                    )}
                    {item.suspicious_sender && (
                      <span className="rounded-lg border border-[#D5851F]/40 bg-[#D5851F]/12 px-2 py-0.5 text-[11px] font-semibold text-[#8F5309] dark:text-[#F1AC4D]">
                        Sender mismatch
                      </span>
                    )}
                    {item.suspicious_link_count > 0 && (
                      <span className="inline-flex items-center gap-1 rounded-lg border border-[#C7473B]/35 bg-[#C7473B]/10 px-2 py-0.5 text-[11px] font-semibold text-[#B5372C] dark:text-[#F28D83]">
                        <Link2 className="h-3 w-3" />
                        {item.suspicious_link_count} suspicious link(s)
                      </span>
                    )}
                  </div>
                  <p className="truncate text-xs text-[var(--text-muted)]">
                    {item.snippet || 'No preview available.'}
                  </p>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleOpenDetail(item.id)}
                    className="inline-flex min-h-[42px] flex-1 items-center justify-center gap-1.5 rounded-xl bg-[#87A96B] px-4 py-2 text-xs font-bold text-[#252A22] transition hover:bg-[#77995b] sm:flex-none"
                  >
                    <Eye className="h-4 w-4" />
                    <span>{t.realMessages.viewDetailsBtn}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setDeleteTargetId(item.id)}
                    aria-label="Delete email"
                    className="inline-flex min-h-[42px] items-center justify-center rounded-xl border border-[#C7473B]/35 bg-[#C7473B]/10 px-3 text-[#B5372C] hover:bg-[#C7473B]/20 dark:text-[#F28D83]"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </article>
            );
          })}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            <div className="flex items-center gap-2">
              {(offset > 0 || listData?.has_more) && (
                <>
                  <button
                    type="button"
                    disabled={offset === 0 || loading}
                    onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                    className="min-h-[40px] rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 text-xs font-semibold disabled:opacity-50"
                  >
                    Previous
                  </button>
                  <span className="font-technical text-xs text-[var(--text-muted)]">
                    Page {currentPage}
                  </span>
                  <button
                    type="button"
                    disabled={!listData?.has_more || loading}
                    onClick={() => setOffset(offset + PAGE_SIZE)}
                    className="min-h-[40px] rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 text-xs font-semibold disabled:opacity-50"
                  >
                    Next
                  </button>
                </>
              )}
            </div>

            {isConnected && status?.has_more && (
              <button
                type="button"
                disabled={loadingMore || syncing}
                onClick={() => runSync(true)}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 text-xs font-semibold text-[#5A3E2B] hover:bg-[var(--bg-cream)] disabled:opacity-60 dark:text-[#E2D4C0]"
              >
                {loadingMore && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                <span>Load Older Emails from Gmail</span>
              </button>
            )}
          </div>
        </section>
      )}

      {/* Detail Modal */}
      {(selectedDetail || loadingDetail) && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
        >
          <div
            className="fixed inset-0 bg-[#252A22]/55 backdrop-blur-sm"
            onClick={() => setSelectedDetail(null)}
          />
          <div className="app-card relative z-10 max-h-[90vh] w-full max-w-2xl overflow-y-auto p-6">
            <button
              type="button"
              onClick={() => setSelectedDetail(null)}
              aria-label="Close"
              className="absolute right-4 top-4 rounded-xl p-2 text-[var(--text-muted)] hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)]"
            >
              <X className="h-5 w-5" />
            </button>

            {loadingDetail && !selectedDetail ? (
              <div className="py-12 text-center text-sm text-[var(--text-muted)]">
                Loading message details...
              </div>
            ) : (
              selectedDetail && (() => {
                const detailSecurity = effectiveSecurityLabel(
                  selectedDetail.security_classification,
                  selectedDetail.classification
                );
                const authEntries = Object.entries(selectedDetail.auth_results ?? {});
                const match = selectedDetail.dataset_match_info;
                const extractedUrls = selectedDetail.extracted_urls ?? [];
                return (
                  <div className="space-y-4 pr-2">
                    <div>
                      <h3 className="font-editorial text-2xl text-[#5A3E2B] dark:text-[#F8F6EF]">
                        {selectedDetail.subject || '(No subject)'}
                      </h3>
                      <div className="mt-2 flex flex-wrap items-center gap-2">
                        <SecurityBadge security={detailSecurity} />
                        {selectedDetail.primary_category && (
                          <span className="inline-flex items-center gap-1 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-cream)] px-2.5 py-0.5 text-xs font-semibold text-[#5A3E2B] dark:bg-[#352419]/60 dark:text-[#E2D4C0]">
                            <Tag className="h-3 w-3" />
                            <span>
                              {categoryLabelByKey.current[selectedDetail.primary_category] ||
                                formatSubcategory(selectedDetail.primary_category)}
                            </span>
                            {selectedDetail.subcategory && (
                              <span className="opacity-70">
                                · {formatSubcategory(selectedDetail.subcategory)}
                              </span>
                            )}
                          </span>
                        )}
                        <span className="font-technical text-xs text-[var(--text-muted)]">
                          {formatDateTime(selectedDetail.received_at, uiLang)}
                        </span>
                      </div>
                    </div>

                    <div className="flex flex-col items-center gap-4 rounded-2xl bg-[var(--bg-canvas)] p-4 sm:flex-row">
                      <ScoreGauge
                        score={selectedDetail.risk_score}
                        level={mapRiskLevel(detailSecurity)}
                        size={112}
                      />
                      <div className="min-w-0 flex-1 space-y-1 text-xs">
                        <div>
                          <span className="font-semibold text-[var(--text-muted)]">Sender:</span>{' '}
                          <span className="font-technical text-[var(--text-ink)]">
                            {selectedDetail.sender_name ? `${selectedDetail.sender_name} ` : ''}
                            {selectedDetail.sender_email
                              ? `<${selectedDetail.sender_email}>`
                              : 'Unknown'}
                          </span>
                        </div>
                        {selectedDetail.sender_domain && (
                          <div>
                            <span className="font-semibold text-[var(--text-muted)]">Domain:</span>{' '}
                            <span className="font-technical text-[var(--text-ink)]">
                              {selectedDetail.sender_domain}
                            </span>
                          </div>
                        )}
                        <div>
                          <span className="font-semibold text-[var(--text-muted)]">Status:</span>{' '}
                          <span className="font-technical">{selectedDetail.analysis_status}</span>
                          {typeof selectedDetail.ai_confidence === 'number' && (
                            <span className="ml-2 font-technical text-[var(--text-muted)]">
                              · Confidence: {Math.round(selectedDetail.ai_confidence * 100)}%
                            </span>
                          )}
                        </div>
                        <div>
                          <span className="font-semibold text-[var(--text-muted)]">Model:</span>{' '}
                          <span className="font-technical">{selectedDetail.model_version}</span>
                        </div>
                        {match?.matched_dataset_id && (
                          <div>
                            <span className="font-semibold text-[var(--text-muted)]">
                              Dataset Match:
                            </span>{' '}
                            <span className="font-technical text-[var(--text-ink)]">
                              {match.matched_dataset_id}
                              {typeof match.similarity === 'number'
                                ? ` (${Math.round(match.similarity * 100)}% sim)`
                                : ''}
                            </span>
                          </div>
                        )}
                      </div>
                    </div>

                    {authEntries.length > 0 && (
                      <div className="space-y-1">
                        <div className="text-xs font-bold uppercase tracking-wider text-[var(--text-muted)]">
                          Email Authentication Headers
                        </div>
                        <div className="flex flex-wrap gap-2">
                          {authEntries.map(([mech, verdict]) => (
                            <AuthVerdictChip key={mech} mechanism={mech} verdict={verdict} />
                          ))}
                        </div>
                      </div>
                    )}

                    {selectedDetail.explanation_summary && (
                      <div className="rounded-xl bg-[var(--bg-cream)]/60 p-3.5 text-sm text-[var(--text-ink)]">
                        {selectedDetail.explanation_summary}
                      </div>
                    )}

                    <div className="space-y-1">
                      <div className="text-xs font-bold uppercase tracking-wider text-[var(--text-muted)]">
                        Detection Reasons
                      </div>
                      {selectedDetail.detection_reasons.length === 0 ? (
                        <p className="text-xs text-[var(--text-muted)]">
                          No specific fraud indicators recorded.
                        </p>
                      ) : (
                        <ul className="list-disc space-y-1 pl-5 text-sm text-[var(--text-ink)]">
                          {selectedDetail.detection_reasons.map((r, i) => (
                            <li key={i}>{r}</li>
                          ))}
                        </ul>
                      )}
                    </div>

                    {selectedDetail.suspicious_links.length > 0 && (
                      <div className="space-y-1">
                        <div className="text-xs font-bold uppercase tracking-wider text-[#B5372C] dark:text-[#F28D83]">
                          Suspicious Links (Plain Text — Not Clickable)
                        </div>
                        <ul className="space-y-1 rounded-xl border border-[#C7473B]/35 bg-[#C7473B]/8 p-3 font-technical text-xs text-[#B5372C] dark:text-[#F28D83]">
                          {selectedDetail.suspicious_links.map((link, i) => (
                            <li key={i} className="break-all select-all">
                              {link}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {extractedUrls.length > 0 && (
                      <div className="space-y-1">
                        <div className="text-xs font-bold uppercase tracking-wider text-[var(--text-muted)]">
                          All Extracted URLs (Plain Text — Not Clickable)
                        </div>
                        <ul className="max-h-32 space-y-1 overflow-y-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 font-technical text-[11px] text-[var(--text-muted)]">
                          {extractedUrls.map((url, i) => (
                            <li key={i} className="break-all select-all">
                              {url}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {selectedDetail.recommended_actions.length > 0 && (
                      <div className="space-y-1">
                        <div className="text-xs font-bold uppercase tracking-wider text-[var(--text-muted)]">
                          Recommended Action
                        </div>
                        <ul className="list-disc space-y-1 pl-5 text-sm text-[var(--text-ink)]">
                          {selectedDetail.recommended_actions.map((a, i) => (
                            <li key={i}>{a}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    <div className="space-y-1">
                      <div className="text-xs font-bold uppercase tracking-wider text-[var(--text-muted)]">
                        Email Body
                      </div>
                      <div className="max-h-60 overflow-y-auto whitespace-pre-wrap rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5 text-xs leading-relaxed text-[var(--text-ink)]">
                        {selectedDetail.body_text ||
                          selectedDetail.snippet ||
                          'No readable body found.'}
                      </div>
                    </div>

                    {selectedDetail.ai_failure_reason && (
                      <div className="rounded-xl border border-[#D5851F]/40 bg-[#D5851F]/12 p-3 text-xs text-[#704006] dark:text-[#F7E7CE]">
                        {selectedDetail.ai_failure_reason}
                      </div>
                    )}

                    <div className="flex flex-wrap gap-2 border-t border-[var(--border-subtle)] pt-4">
                      <button
                        type="button"
                        disabled={reanalyzing}
                        onClick={() => void handleReanalyze(selectedDetail.id)}
                        className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl bg-[#87A96B] px-4 py-2 text-xs font-bold text-[#252A22] hover:bg-[#77995b] disabled:opacity-60"
                      >
                        <RefreshCw className={`h-3.5 w-3.5 ${reanalyzing ? 'animate-spin' : ''}`} />
                        <span>{reanalyzing ? 'Analyzing...' : 'Re-analyze'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setDeleteTargetId(selectedDetail.id)}
                        className="ml-auto inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[#C7473B]/40 px-3.5 py-2 text-xs font-semibold text-[#B5372C] hover:bg-[#C7473B]/10 dark:text-[#F28D83]"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        <span>Delete</span>
                      </button>
                    </div>
                  </div>
                );
              })()
            )}
          </div>
        </div>
      )}

      <ConfirmDialog
        open={disconnectConfirm}
        destructive
        title="Disconnect Gmail inbox?"
        description="LoanShield AI will revoke Gmail access and erase stored encrypted OAuth tokens. Previously synced analysis results remain until deleted."
        onConfirm={() => void handleDisconnect()}
        onCancel={() => setDisconnectConfirm(false)}
      />

      <ConfirmDialog
        open={deleteTargetId !== null}
        destructive
        title="Delete synced Gmail message?"
        description="This permanently removes the message metadata, encrypted body, and analysis result from your account."
        onConfirm={() => void handleConfirmDelete()}
        onCancel={() => setDeleteTargetId(null)}
      />
    </div>
  );
};
