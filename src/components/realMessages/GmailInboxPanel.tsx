import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  DownloadCloud,
  Eye,
  HelpCircle,
  Link2,
  Loader2,
  Mail,
  Paperclip,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Square,
  Tag,
  Trash2,
  Unlink,
  Volume2,
  VolumeX,
  X,
} from 'lucide-react';
import { useTranslation } from '../../i18n/useTranslation';
import { useAppStore } from '../../stores/appStore';
import { formatDateTime } from '../../utils/formatters';
import { ScoreGauge } from '../ui/ScoreGauge';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { SkeletonCard } from '../ui/SkeletonCard';
import { ApiClientError } from '../../integrations/apiClient';
import { onnxWorkerClient, type OnnxPredictionResult } from '../../services/onnxWorkerClient';
import { useEmailVoicePlayer } from '../../hooks/useEmailVoicePlayer';
import {
  VOICE_LANG_OPTIONS,
  buildEmailVoiceExplanation,
  buildFullEmailReadText,
  type VoiceLanguage,
} from '../../services/emailVoiceExplainer';
import {
  deleteGmailMessage,
  disconnectGmail,
  getGmailAnalytics,
  getGmailCategories,
  getGmailMessageDetail,
  getGmailStatus,
  getGmailSyncProgress,
  listGmailMessages,
  reanalyzeGmailMessage,
  reclassifyGmailMessages,
  retryFailedGmailAnalysis,
  startGmailOAuth,
  syncGmailInbox,
  type GmailAnalysisStatus,
  type GmailAnalyticsResponse,
  type GmailCategoryInfo,
  type GmailClassification,
  type GmailMessageDetailResponse,
  type GmailMessageListResponse,
  type GmailSecurityClassification,
  type GmailSecurityFilter,
  type GmailStatusResponse,
  type GmailSyncProgressResponse,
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
  if (securityCls === 'CRITICAL_RISK' || securityCls === 'HIGH_RISK') {
    return 'high';
  }
  if (
    securityCls === 'MODERATE_RISK' ||
    securityCls === 'SUSPICIOUS' ||
    securityCls === 'NEEDS_REVIEW' ||
    securityCls === 'PENDING_ANALYSIS'
  ) {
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

function formatAnalysisStatusLabel(status: GmailAnalysisStatus): { label: string; tone: string } {
  switch (status) {
    case 'complete':
      return {
        label: 'Analyzed (Cloud AI)',
        tone: 'text-[#384C28] dark:text-[#A8C48E]',
      };
    case 'partial':
      return {
        label: 'Analyzed (Local Fallback)',
        tone: 'text-[#8F5309] dark:text-[#F1AC4D]',
      };
    case 'analyzing':
      return {
        label: 'Analyzing...',
        tone: 'text-[#5A3E2B] dark:text-[#E2D4C0]',
      };
    case 'failed':
      return {
        label: 'Analysis Failed',
        tone: 'text-[#B5372C] dark:text-[#F28D83]',
      };
    default:
      return {
        label: 'Pending Analysis',
        tone: 'text-[#8F5309] dark:text-[#F1AC4D]',
      };
  }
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
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-technical text-[11px] font-semibold ${tone}`}
    >
      <ShieldCheck className="h-3 w-3" />
      <span>
        {mechanism.toUpperCase()}: {verdict.toUpperCase()}
      </span>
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
  const voice = useEmailVoicePlayer();
  const lastVoiceModeRef = useRef<'explanation' | 'body'>('explanation');

  const [status, setStatus] = useState<GmailStatusResponse | null>(null);
  const [progress, setProgress] = useState<GmailSyncProgressResponse | null>(null);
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
  const [fetchingAll, setFetchingAll] = useState(false);
  const [reclassifying, setReclassifying] = useState(false);
  const [retryingFailed, setRetryingFailed] = useState(false);
  const [error, setError] = useState<string | null>(oauthReturnError ?? null);
  const [syncSummary, setSyncSummary] = useState<string | null>(null);

  const [selectedDetail, setSelectedDetail] = useState<GmailMessageDetailResponse | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [onnxPreview, setOnnxPreview] = useState<OnnxPredictionResult | null>(null);
  const [onnxRunning, setOnnxRunning] = useState(false);
  const [onnxError, setOnnxError] = useState<string | null>(null);
  const [reanalyzing, setReanalyzing] = useState(false);
  const [deleteTargetId, setDeleteTargetId] = useState<string | null>(null);
  const [disconnectConfirm, setDisconnectConfirm] = useState(false);

  const autoSyncedRef = useRef(false);
  const autoAnalyzedPendingRef = useRef(false);
  const prevSyncStatusRef = useRef<string>('idle');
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
        if (err.code === 'timeout') {
          return 'Gmail sync is taking longer than expected. Checking saved progress — or click Retry.';
        }
        if (err.code === 'network_error') {
          return err.message;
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
        const [st, cats, list, ana, prog] = await Promise.all([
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
          getGmailSyncProgress().catch(() => null),
        ]);
        setStatus(st);
        if (cats) {
          setCategories(cats.categories);
          setDatasetVersion(cats.dataset_version);
        }
        setListData(list);
        setAnalytics(ana);
        if (prog) {
          setProgress(prog);
          prevSyncStatusRef.current = prog.sync_status;
          if (prog.sync_status === 'running') {
            setFetchingAll(true);
          }
        }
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

  // Poll progress automatically while background sync or analysis is actively running
  useEffect(() => {
    const isActive =
      progress?.sync_status === 'running' || (progress?.analyzing ?? 0) > 0 || fetchingAll;
    if (!isActive) return;

    const interval = window.setInterval(async () => {
      try {
        const prog = await getGmailSyncProgress();
        setProgress(prog);
        const wasRunning = prevSyncStatusRef.current === 'running';
        prevSyncStatusRef.current = prog.sync_status;
        if (wasRunning && prog.sync_status !== 'running') {
          setFetchingAll(false);
          if (prog.sync_status === 'completed') {
            setSyncSummary(
              `Complete Gmail sync finished: discovered ${prog.total_discovered}, saved ${prog.saved}, analyzed ${prog.analyzed}, pending ${prog.pending}${
                prog.failed > 0 ? `, failed ${prog.failed}` : ''
              }.`
            );
          } else if (prog.last_error) {
            setError(prog.last_error);
          }
          await refreshData({ silent: true });
        } else if (prog.sync_status === 'running') {
          await refreshData({ silent: true });
        }
      } catch {
        // Silent retry on next tick while polling
      }
    }, 2500);
    return () => window.clearInterval(interval);
  }, [fetchingAll, progress?.analyzing, progress?.sync_status, refreshData]);

  const runSync = useCallback(
    async (opts: { syncAll?: boolean; background?: boolean } = {}) => {
      const syncAll = Boolean(opts.syncAll);
      if (syncAll) setFetchingAll(true);
      else setSyncing(true);
      setError(null);
      setSyncSummary(null);
      try {
        const res = await syncGmailInbox({
          maxResults: 500,
          loadMore: false,
          syncAll,
          background: Boolean(opts.background || syncAll),
          scope: 'all',
        });
        if (res.status === 'running' || res.status === 'already_running') {
          prevSyncStatusRef.current = 'running';
          setSyncSummary(
            res.status === 'already_running'
              ? 'Full Gmail historical sync is already running in the background.'
              : 'Started full Gmail historical sync across all pages and labels with automatic analysis.'
          );
          const prog = await getGmailSyncProgress().catch(() => null);
          if (prog) {
            setProgress(prog);
            prevSyncStatusRef.current = prog.sync_status;
            if (prog.sync_status === 'running') {
              setFetchingAll(true);
            }
          }
        } else {
          const summary = `Discovered ${res.total_discovered ?? res.synced_count + res.skipped_count} message(s): saved ${
            res.saved_count ?? res.synced_count
          } new, skipped ${res.skipped_count} duplicate(s), analyzed ${
            res.analyzed_count ?? 0
          }${res.pending_count ? `, pending ${res.pending_count}` : ''}.`;
          setSyncSummary(summary);
          pushToast(summary, res.failed_count > 0 ? 'info' : 'success');
          setOffset(0);
          await refreshData({ silent: true });
        }
      } catch (err) {
        // Recover real persisted progress after a timeout or Render restart instead of masking it.
        if (err instanceof ApiClientError && (err.code === 'timeout' || err.code === 'network_error')) {
          const recovered = await getGmailSyncProgress().catch(() => null);
          if (recovered) {
            setProgress(recovered);
            prevSyncStatusRef.current = recovered.sync_status;
            if (recovered.sync_status === 'running') {
              setSyncSummary(
                `Background Gmail sync is still running (${recovered.total_in_db} saved in DB, ${recovered.analyzed} analyzed, ${recovered.pending} pending).`
              );
              return;
            }
          }
        }
        const msg = handleErr(err);
        setError(msg);
        setFetchingAll(false);
        if (err instanceof ApiClientError && err.serverErrorCode === 'gmail_auth_expired') {
          await refreshData({ silent: true });
        }
      } finally {
        setSyncing(false);
      }
    },
    [handleErr, pushToast, refreshData]
  );

  const handleAnalyzePending = useCallback(
    async (silent = false) => {
      setReclassifying(true);
      if (!silent) {
        setError(null);
        setSyncSummary(null);
      }
      try {
        const res = await reclassifyGmailMessages({ force: false, batchSize: 50 });
        if (!silent || res.updated_count > 0) {
          const summary =
            res.processed_count === 0
              ? 'All synced emails already have categories and security ratings.'
              : `Analyzed ${res.updated_count} of ${res.processed_count} pending email(s)${
                  res.failed_count > 0 ? `, ${res.failed_count} failed` : ''
                }${res.pending_remaining > 0 ? `, ${res.pending_remaining} remaining` : ''}.`;
          setSyncSummary(summary);
          if (!silent) pushToast(summary, res.failed_count > 0 ? 'info' : 'success');
        }
        await refreshData({ silent: true });
      } catch (err) {
        if (!silent) setError(handleErr(err));
      } finally {
        setReclassifying(false);
      }
    },
    [handleErr, pushToast, refreshData]
  );

  const handleRetryFailed = async () => {
    setRetryingFailed(true);
    setError(null);
    setSyncSummary(null);
    try {
      const res = await retryFailedGmailAnalysis({ batchSize: 50 });
      const summary = `Retried ${res.retried_count} email(s): ${res.analyzed_count} analyzed, ${res.still_pending_count} still pending, ${res.failed_count} failed.`;
      setSyncSummary(summary);
      pushToast(summary, res.failed_count > 0 ? 'info' : 'success');
      await refreshData({ silent: true });
    } catch (err) {
      setError(handleErr(err));
    } finally {
      setRetryingFailed(false);
    }
  };

  // Auto-sync once immediately after Gmail OAuth callback connects
  useEffect(() => {
    if (!autoSyncOnMount || autoSyncedRef.current) return;
    if (!status || status.status !== 'connected') return;
    autoSyncedRef.current = true;
    onAutoSyncConsumed?.();
    void runSync({ syncAll: true, background: true });
  }, [autoSyncOnMount, onAutoSyncConsumed, runSync, status]);

  // Automatically trigger background analysis once on mount if previously pending emails exist
  useEffect(() => {
    if (autoAnalyzedPendingRef.current || loading || !status || status.status !== 'connected') return;
    if (progress?.sync_status === 'running') return;
    const pendingTotal = progress?.pending ?? analytics?.pending_count ?? 0;
    if (pendingTotal > 0) {
      autoAnalyzedPendingRef.current = true;
      void handleAnalyzePending(true);
    }
  }, [analytics?.pending_count, handleAnalyzePending, loading, progress?.pending, progress?.sync_status, status]);

  // Non-persistent browser ONNX fallback preview when opening an email still marked PENDING_ANALYSIS
  useEffect(() => {
    if (!selectedDetail) {
      setOnnxPreview(null);
      setOnnxError(null);
      setOnnxRunning(false);
      return;
    }
    if (
      selectedDetail.classification !== 'PENDING_ANALYSIS' &&
      selectedDetail.analysis_status !== 'unavailable' &&
      selectedDetail.analysis_status !== 'failed'
    ) {
      setOnnxPreview(null);
      setOnnxError(null);
      return;
    }
    const text = `${selectedDetail.subject || ''}\n${selectedDetail.body_text || selectedDetail.snippet || ''}`.trim();
    if (!text) return;

    const controller = new AbortController();
    setOnnxRunning(true);
    setOnnxError(null);
    onnxWorkerClient
      .analyze(text, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) setOnnxPreview(res);
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setOnnxError(err instanceof Error ? err.message : 'Local ONNX fallback unavailable.');
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setOnnxRunning(false);
      });
    return () => controller.abort();
  }, [selectedDetail]);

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

  const closeDetailModal = useCallback(() => {
    voice.stop();
    lastVoiceModeRef.current = 'explanation';
    setSelectedDetail(null);
  }, [voice]);

  const handleOpenDetail = async (id: string) => {
    voice.stop();
    lastVoiceModeRef.current = 'explanation';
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
    voice.stop();
    setReanalyzing(true);
    try {
      const updated = await reanalyzeGmailMessage(id);
      setSelectedDetail(updated);
      const isAnalyzed =
        updated.classification !== 'PENDING_ANALYSIS' &&
        updated.analysis_status !== 'unavailable' &&
        updated.analysis_status !== 'failed';
      if (isAnalyzed) {
        const explanation = buildEmailVoiceExplanation(updated, voice.voiceLang);
        lastVoiceModeRef.current = 'explanation';
        voice.play(explanation, { lang: voice.voiceLang, mode: 'explanation' });
        if (updated.analysis_status === 'complete') {
          pushToast('Email re-analyzed using Cloud AI.', 'success');
        } else {
          pushToast(
            updated.ai_failure_reason || 'Email re-analyzed using local fallback engine.',
            'info'
          );
        }
      } else {
        pushToast(
          updated.ai_failure_reason || 'AI analysis is still pending. Voice summary was skipped.',
          'info'
        );
      }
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
      if (selectedDetail?.id === id) {
        voice.stop();
        lastVoiceModeRef.current = 'explanation';
        setSelectedDetail(null);
      }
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
  const isSyncRunning = progress?.sync_status === 'running' || fetchingAll;
  const pendingOrFailedCount = (progress?.pending ?? analytics?.pending_count ?? 0) + (progress?.failed ?? analytics?.failed_count ?? 0);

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
                : 'Connect your Google account with read-only Gmail access to synchronize all emails and automatically classify them across 16 categories.'}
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
                  disabled={syncing || isSyncRunning || reclassifying || retryingFailed}
                  onClick={() => void runSync({ syncAll: false, background: false })}
                  className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl bg-[#87A96B] px-4 py-2 text-xs font-bold text-[#252A22] transition hover:bg-[#77995b] disabled:opacity-60"
                >
                  <RefreshCw className={`h-4 w-4 ${syncing ? 'animate-spin' : ''}`} />
                  <span>{syncing ? 'Syncing...' : 'Sync New Messages'}</span>
                </button>
                <button
                  type="button"
                  disabled={syncing || isSyncRunning || reclassifying || retryingFailed}
                  onClick={() => void runSync({ syncAll: true, background: true })}
                  className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[#87A96B]/50 bg-[#DCE5D2]/60 px-3.5 py-2 text-xs font-semibold text-[#304024] transition hover:bg-[#DCE5D2] disabled:opacity-60 dark:bg-[#87A96B]/18 dark:text-[#C5D5B4]"
                >
                  {isSyncRunning ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <DownloadCloud className="h-3.5 w-3.5" />
                  )}
                  <span>{isSyncRunning ? 'Syncing All...' : 'Fetch All Historical'}</span>
                </button>
                <button
                  type="button"
                  disabled={syncing || isSyncRunning || reclassifying || retryingFailed}
                  onClick={() => void handleAnalyzePending(false)}
                  className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[#5A3E2B]/30 bg-[var(--bg-canvas)] px-3.5 py-2 text-xs font-semibold text-[#5A3E2B] transition hover:bg-[var(--bg-cream)] disabled:opacity-60 dark:text-[#E2D4C0]"
                >
                  {reclassifying ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Sparkles className="h-3.5 w-3.5" />
                  )}
                  <span>{reclassifying ? 'Analyzing...' : 'Analyze Pending'}</span>
                </button>
                {pendingOrFailedCount > 0 && (
                  <button
                    type="button"
                    disabled={syncing || isSyncRunning || reclassifying || retryingFailed}
                    onClick={() => void handleRetryFailed()}
                    className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[#D5851F]/40 bg-[#D5851F]/12 px-3.5 py-2 text-xs font-semibold text-[#8F5309] transition hover:bg-[#D5851F]/22 disabled:opacity-60 dark:text-[#F1AC4D]"
                  >
                    {retryingFailed ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <RotateCcw className="h-3.5 w-3.5" />
                    )}
                    <span>Retry Failed ({pendingOrFailedCount})</span>
                  </button>
                )}
                <button
                  type="button"
                  disabled={syncing || isSyncRunning}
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

        {/* Live Gmail Sync & Auto-Analysis Progress (Real Gmail API + DB Counts) */}
        {isConnected && progress && (progress.total_discovered > 0 || progress.total_in_db > 0 || progress.sync_status === 'running') && (
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px] font-semibold text-[var(--text-muted)]">
              <span className="inline-flex items-center gap-1.5">
                {progress.sync_status === 'running' || progress.analyzing > 0 ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-[#87A96B]" />
                ) : (
                  <CheckCircle2 className="h-3.5 w-3.5 text-[#87A96B]" />
                )}
                <span>
                  Gmail Synchronization Progress
                  {progress.sync_status === 'running' ? ' (Running in background...)' : ''}
                </span>
              </span>
              {progress.ai_service_status && (
                <span className="font-technical text-[10px]">
                  Cloud AI: {progress.ai_service_status === 'healthy' ? 'online' : progress.ai_service_status === 'misconfigured' ? 'local engine active (cloud endpoint 404)' : `${progress.ai_service_status} (local engine active)`}
                </span>
              )}
            </div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
              {[
                { label: 'Discovered', value: progress.total_discovered },
                { label: 'Fetched', value: progress.fetched },
                { label: 'Saved in DB', value: progress.total_in_db },
                { label: 'Analyzed', value: progress.analyzed },
                { label: 'Analyzing', value: progress.analyzing },
                { label: 'Pending', value: progress.pending },
                { label: 'Failed', value: progress.failed },
              ].map((m) => (
                <div key={m.label} className="rounded-lg bg-[var(--bg-surface)] px-2.5 py-1.5">
                  <div className="text-[10px] text-[var(--text-muted)]">{m.label}</div>
                  <div className="font-technical text-sm font-bold text-[var(--text-ink)]">
                    {m.value}
                  </div>
                </div>
              ))}
            </div>
            {progress.retry_scheduled > 0 && (
              <p className="mt-1.5 text-[11px] text-[var(--text-muted)]">
                {progress.retry_scheduled} pending message(s) scheduled for automatic exponential retry (30s → 2m → 5m).
              </p>
            )}
          </div>
        )}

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
                        <span>
                          {band.label}: {count}
                        </span>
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
                ? 'Click Fetch All Historical above to synchronize every email from your authorized Gmail account.'
                : 'Connect your Gmail account above to retrieve and automatically analyze your real emails.'}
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
            const stMeta = formatAnalysisStatusLabel(item.analysis_status);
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
                    <span className={`font-technical text-[10px] font-semibold ${stMeta.tone}`}>
                      · {stMeta.label}
                    </span>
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
            onClick={closeDetailModal}
          />
          <div className="app-card relative z-10 max-h-[90vh] w-full max-w-2xl overflow-y-auto p-6">
            <button
              type="button"
              onClick={closeDetailModal}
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
                const stMeta = formatAnalysisStatusLabel(selectedDetail.analysis_status);
                const voiceExplanation = buildEmailVoiceExplanation(selectedDetail, voice.voiceLang);
                const fullEmailText = buildFullEmailReadText(selectedDetail, voice.voiceLang);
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
                          <span className={`font-technical font-semibold ${stMeta.tone}`}>
                            {stMeta.label}
                          </span>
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
                        {selectedDetail.next_retry_at && (
                          <div>
                            <span className="font-semibold text-[var(--text-muted)]">
                              Next Auto Retry:
                            </span>{' '}
                            <span className="font-technical text-[var(--text-ink)]">
                              {formatDateTime(selectedDetail.next_retry_at, uiLang)}
                            </span>
                          </div>
                        )}
                      </div>
                    </div>

                    {/* Multilingual Voice-Based Email Security Analysis (Browser Web Speech API — on-device) */}
                    <div className="space-y-2.5 rounded-2xl border border-[#87A96B]/35 bg-[#DCE5D2]/35 p-3.5 dark:bg-[#87A96B]/12">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-[#304024] dark:text-[#C5D5B4]">
                          {voice.canSpeak ? (
                            <Volume2 className="h-3.5 w-3.5" />
                          ) : (
                            <VolumeX className="h-3.5 w-3.5" />
                          )}
                          <span>Voice Analysis (On-Device)</span>
                        </div>
                        <label className="flex items-center gap-1.5 text-[11px] font-semibold text-[var(--text-muted)]">
                          <span>Voice Language:</span>
                          <select
                            value={voice.voiceLang}
                            onChange={(e) => voice.setVoiceLang(e.target.value as VoiceLanguage)}
                            aria-label="Voice explanation language"
                            className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1 text-xs font-semibold text-[var(--text-ink)] focus:border-[#87A96B] focus:outline-none"
                          >
                            {VOICE_LANG_OPTIONS.map((opt) => (
                              <option key={opt.code} value={opt.code}>
                                {opt.label}
                              </option>
                            ))}
                          </select>
                        </label>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={!voice.canSpeak}
                          onClick={() => {
                            lastVoiceModeRef.current = 'explanation';
                            voice.play(voiceExplanation, { lang: voice.voiceLang, mode: 'explanation' });
                          }}
                          className="inline-flex min-h-[36px] items-center gap-1.5 rounded-xl bg-[#87A96B] px-3 py-1.5 text-xs font-bold text-[#252A22] transition hover:bg-[#77995b] disabled:opacity-50"
                        >
                          <Volume2 className="h-3.5 w-3.5" />
                          <span>Play Voice</span>
                        </button>

                        {voice.playbackState === 'speaking' && (
                          <button
                            type="button"
                            onClick={voice.pause}
                            className="inline-flex min-h-[36px] items-center gap-1.5 rounded-xl border border-[#5A3E2B]/30 bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-semibold text-[#5A3E2B] hover:bg-[var(--bg-cream)] dark:text-[#E2D4C0]"
                          >
                            <Pause className="h-3.5 w-3.5" />
                            <span>Pause</span>
                          </button>
                        )}

                        {voice.playbackState === 'paused' && (
                          <button
                            type="button"
                            onClick={voice.resume}
                            className="inline-flex min-h-[36px] items-center gap-1.5 rounded-xl border border-[#87A96B]/50 bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-semibold text-[#304024] hover:bg-[var(--bg-cream)] dark:text-[#C5D5B4]"
                          >
                            <Play className="h-3.5 w-3.5" />
                            <span>Resume</span>
                          </button>
                        )}

                        {(voice.playbackState === 'speaking' || voice.playbackState === 'paused') && (
                          <button
                            type="button"
                            onClick={voice.stop}
                            className="inline-flex min-h-[36px] items-center gap-1.5 rounded-xl border border-[#C7473B]/35 bg-[#C7473B]/10 px-3 py-1.5 text-xs font-semibold text-[#B5372C] hover:bg-[#C7473B]/20 dark:text-[#F28D83]"
                          >
                            <Square className="h-3.5 w-3.5" />
                            <span>Stop</span>
                          </button>
                        )}

                        <button
                          type="button"
                          disabled={!voice.canSpeak}
                          onClick={() => {
                            const mode = lastVoiceModeRef.current;
                            const text = mode === 'body' ? fullEmailText : voiceExplanation;
                            voice.play(text, { lang: voice.voiceLang, mode });
                          }}
                          className="inline-flex min-h-[36px] items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-semibold text-[var(--text-ink)] hover:bg-[var(--bg-cream)] disabled:opacity-50"
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          <span>Replay</span>
                        </button>

                        <button
                          type="button"
                          disabled={!voice.canSpeak}
                          onClick={() => {
                            lastVoiceModeRef.current = 'body';
                            voice.play(fullEmailText, { lang: voice.voiceLang, mode: 'body' });
                          }}
                          className="inline-flex min-h-[36px] items-center gap-1.5 rounded-xl border border-[#5A3E2B]/30 bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-semibold text-[#5A3E2B] hover:bg-[var(--bg-cream)] disabled:opacity-50 dark:text-[#E2D4C0]"
                        >
                          <Mail className="h-3.5 w-3.5" />
                          <span>Read Full Email</span>
                        </button>
                      </div>

                      {!voice.canSpeak && (
                        <div className="rounded-lg border border-[#D5851F]/40 bg-[#D5851F]/12 p-2 text-[11px] text-[#704006] dark:text-[#F7E7CE]">
                          Voice playback is not supported in this browser. You can still read the generated explanation below.
                        </div>
                      )}

                      {voice.voiceNotice && (
                        <div className="rounded-lg border border-[#D5851F]/40 bg-[#D5851F]/12 p-2 text-[11px] text-[#704006] dark:text-[#F7E7CE]">
                          {voice.voiceNotice}
                        </div>
                      )}

                      <p className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/80 p-2.5 text-xs leading-relaxed text-[var(--text-ink)]">
                        {voiceExplanation}
                      </p>
                      <p className="text-[10px] text-[var(--text-muted)]">
                        Generated locally using your browser&apos;s Web Speech API — email text is never sent to any external speech service.
                        {voice.playbackState === 'speaking' && voice.activeMode === 'body'
                          ? ' Reading full email...'
                          : voice.playbackState === 'speaking'
                            ? ' Speaking security explanation...'
                            : voice.playbackState === 'paused'
                              ? ' Playback paused.'
                              : ''}
                      </p>
                    </div>

                    {/* Non-persistent browser ONNX fallback preview for pending/unavailable emails */}
                    {(onnxRunning || onnxPreview || onnxError) && (
                      <div className="rounded-xl border border-[#87A96B]/40 bg-[#DCE5D2]/40 p-3 text-xs dark:bg-[#87A96B]/14">
                        <div className="flex items-center gap-1.5 font-semibold text-[#304024] dark:text-[#C5D5B4]">
                          <Cpu className="h-3.5 w-3.5" />
                          <span>On-Device ONNX Fallback Check (Browser Only)</span>
                        </div>
                        {onnxRunning && (
                          <p className="mt-1 text-[var(--text-muted)]">Running local ONNX classifier...</p>
                        )}
                        {onnxPreview && (
                          <p className="mt-1 font-technical text-[var(--text-ink)]">
                            Category: {formatSubcategory(onnxPreview.categoryKey)} · Confidence:{' '}
                            {Math.round(onnxPreview.confidence * 100)}% · {onnxPreview.modelVersion} ({Math.round(onnxPreview.inferenceMs)} ms)
                          </p>
                        )}
                        {onnxError && <p className="mt-1 text-[#B5372C] dark:text-[#F28D83]">{onnxError}</p>}
                      </div>
                    )}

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
