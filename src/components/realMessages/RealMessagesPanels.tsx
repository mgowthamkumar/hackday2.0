import React, { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Lock,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Trash2,
  Unlock,
  X,
} from 'lucide-react';
import { useTranslation } from '../../i18n/useTranslation';
import { formatDateTime } from '../../utils/formatters';
import { ScoreGauge } from '../ui/ScoreGauge';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import type {
  RealDeviceSyncStatusItem,
  RealMessageAnalyticsResponse,
  RealMessageClassification,
  RealMessageDetailResponse,
  ReviewAction,
  SeparatedConsentStatusResponse,
  SeparatedConsentUpdateRequest,
} from '../../integrations/realMessagesIntegration';
import { RiskLevel } from '../../types/analysis';

export function mapClassificationToRiskLevel(classification: RealMessageClassification): RiskLevel {
  if (classification === 'SPAM') return 'high';
  if (classification === 'SUSPICIOUS' || classification === 'PENDING_ANALYSIS') return 'medium';
  return 'low';
}

export const RealMessageClassBadge: React.FC<{ classification: RealMessageClassification }> = ({
  classification,
}) => {
  const { t } = useTranslation();
  const styles: Record<RealMessageClassification, string> = {
    SPAM: 'bg-[#C7473B]/14 text-[#B5372C] dark:text-[#F28D83] border-[#C7473B]/35',
    SUSPICIOUS: 'bg-[#D5851F]/16 text-[#8F5309] dark:text-[#F1AC4D] border-[#D5851F]/40',
    PENDING_ANALYSIS: 'bg-[#EAE2D3] text-[#5A3E2B] dark:bg-[#352419]/70 dark:text-[#E2D4C0] border-[#5A3E2B]/30',
    SAFE: 'bg-[#87A96B]/20 text-[#384C28] dark:text-[#A8C48E] border-[#87A96B]/40',
  };
  const labels: Record<RealMessageClassification, string> = {
    SPAM: t.realMessages.filterSpam,
    SUSPICIOUS: t.realMessages.filterSuspicious,
    PENDING_ANALYSIS: t.realMessages.filterPending,
    SAFE: t.realMessages.filterSafe,
  };
  const Icon =
    classification === 'SPAM'
      ? ShieldAlert
      : classification === 'SUSPICIOUS'
        ? AlertTriangle
        : classification === 'PENDING_ANALYSIS'
          ? Clock
          : CheckCircle2;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${styles[classification]}`}
    >
      <Icon className="h-3.5 w-3.5" />
      <span>{labels[classification]}</span>
    </span>
  );
};

export const RealMessagesAnalyticsPanel: React.FC<{
  analytics: RealMessageAnalyticsResponse | null;
  loading: boolean;
}> = ({ analytics, loading }) => {
  const { t, uiLang } = useTranslation();

  if (loading && !analytics) {
    return (
      <section className="app-card p-6 text-sm text-[var(--text-muted)]">
        {t.app.modelLoading}
      </section>
    );
  }
  if (!analytics) return null;

  const statCards = [
    { label: t.realMessages.totalMessages, value: analytics.total_messages, tone: 'text-[var(--text-ink)]' },
    { label: t.realMessages.safeMessages, value: analytics.safe_count, tone: 'text-[#384C28] dark:text-[#A8C48E]' },
    { label: t.realMessages.suspiciousMessages, value: analytics.suspicious_count, tone: 'text-[#8F5309] dark:text-[#F1AC4D]' },
    { label: t.realMessages.spamMessages, value: analytics.spam_count, tone: 'text-[#B5372C] dark:text-[#F28D83]' },
    { label: t.realMessages.pendingMessages, value: analytics.pending_count, tone: 'text-[#5A3E2B] dark:text-[#E2D4C0]' },
    { label: t.realMessages.quarantinedMessages, value: analytics.quarantined_count, tone: 'text-[#B5372C] dark:text-[#F28D83]' },
    { label: t.realMessages.actuallyBlocked, value: analytics.actually_blocked_count, tone: 'text-[#B5372C] dark:text-[#F28D83]' },
    { label: t.realMessages.avgRiskScore, value: `${analytics.average_risk_score}/100`, tone: 'text-[var(--text-ink)]' },
    { label: t.realMessages.connectedDevices, value: analytics.connected_device_count, tone: 'text-[#384C28] dark:text-[#A8C48E]' },
  ];

  const chartData = [
    { name: t.realMessages.safeMessages, count: analytics.safe_count, color: '#87A96B' },
    { name: t.realMessages.suspiciousMessages, count: analytics.suspicious_count, color: '#D5851F' },
    { name: t.realMessages.spamMessages, count: analytics.spam_count, color: '#C7473B' },
    { name: t.realMessages.pendingMessages, count: analytics.pending_count, color: '#5A3E2B' },
    { name: t.realMessages.quarantinedMessages, count: analytics.quarantined_count, color: '#8F3228' },
  ];

  return (
    <div className="space-y-4">
      <section className="app-card p-5">
        <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
          <div>
            <h2 className="font-editorial text-2xl text-[#5A3E2B] dark:text-[#F8F6EF]">
              {t.realMessages.analyticsTitle}
            </h2>
            <p className="text-sm text-[var(--text-muted)]">{t.realMessages.analyticsSubtitle}</p>
          </div>
          <div className="rounded-xl bg-[var(--bg-cream)]/75 px-3 py-1.5 text-xs font-medium text-[var(--text-muted)]">
            {t.realMessages.lastSyncedLabel}:{' '}
            <span className="font-technical text-[var(--text-ink)]">
              {analytics.last_synced_at
                ? formatDateTime(analytics.last_synced_at, uiLang)
                : t.realMessages.neverSynced}
            </span>
          </div>
        </div>

        <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-3">
          {statCards.map((card) => (
            <div
              key={card.label}
              className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5"
            >
              <div className="text-xs font-medium text-[var(--text-muted)]">{card.label}</div>
              <div className={`mt-1 font-technical text-xl font-bold ${card.tone}`}>
                {card.value}
              </div>
            </div>
          ))}
        </div>
      </section>

      {analytics.total_messages > 0 && (
        <section className="app-card p-5">
          <h3 className="font-editorial text-lg text-[#5A3E2B] dark:text-[#F8F6EF]">
            {t.realMessages.chartTitle}
          </h3>
          <div className="mt-3 h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 8, right: 12, left: -12, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(90,62,43,0.12)" />
                <XAxis dataKey="name" tick={{ fontSize: 11, fill: 'var(--text-muted)' }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: 'var(--text-muted)' }} />
                <Tooltip
                  contentStyle={{
                    borderRadius: '0.75rem',
                    border: '1px solid var(--border-subtle)',
                    backgroundColor: 'var(--bg-surface)',
                    color: 'var(--text-ink)',
                  }}
                />
                <Bar dataKey="count" radius={[8, 8, 0, 0]}>
                  {chartData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      )}
    </div>
  );
};

export const DeviceStatusPanel: React.FC<{
  devices: RealDeviceSyncStatusItem[];
  onPingDevice: (device: RealDeviceSyncStatusItem) => Promise<void>;
  updatingId: string | null;
}> = ({ devices, onPingDevice, updatingId }) => {
  const { t, uiLang } = useTranslation();

  const renderConnectionBadge = (status: RealDeviceSyncStatusItem['connection_status']) => {
    const map = {
      connected: {
        label: t.realMessages.statusConnected,
        cls: 'bg-[#87A96B]/20 text-[#384C28] dark:text-[#A8C48E] border-[#87A96B]/40',
      },
      disconnected: {
        label: t.realMessages.statusDisconnected,
        cls: 'bg-[var(--bg-cream)] text-[var(--text-muted)] border-[var(--border-subtle)]',
      },
      auth_expired: {
        label: t.realMessages.statusAuthRequired,
        cls: 'bg-[#C7473B]/14 text-[#B5372C] dark:text-[#F28D83] border-[#C7473B]/35',
      },
      sync_error: {
        label: t.realMessages.statusSyncPending,
        cls: 'bg-[#D5851F]/16 text-[#8F5309] dark:text-[#F1AC4D] border-[#D5851F]/40',
      },
      revoked: {
        label: t.realMessages.statusRevoked,
        cls: 'bg-[#C7473B]/14 text-[#B5372C] dark:text-[#F28D83] border-[#C7473B]/35',
      },
    };
    const item = map[status] || map.disconnected;
    return (
      <span className={`inline-flex rounded-full border px-2.5 py-0.5 text-xs font-semibold ${item.cls}`}>
        {item.label}
      </span>
    );
  };

  return (
    <section className="app-card space-y-4 p-5">
      <div>
        <h2 className="font-editorial text-2xl text-[#5A3E2B] dark:text-[#F8F6EF]">
          {t.realMessages.devicesTitle}
        </h2>
        <p className="mt-1 text-xs leading-relaxed text-[var(--text-muted)]">
          {t.realMessages.capabilityNotice}
        </p>
      </div>

      {devices.length === 0 ? (
        <div className="rounded-xl border border-dashed border-[var(--border-subtle)] p-6 text-center text-sm text-[var(--text-muted)]">
          <Smartphone className="mx-auto mb-2 h-7 w-7 text-[#87A96B]" />
          <p>{t.realMessages.devicesEmpty}</p>
        </div>
      ) : (
        <div className="space-y-3">
          {devices.map((dev) => (
            <div
              key={dev.device_id}
              className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4"
            >
              <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <Smartphone className="h-4 w-4 text-[#5A3E2B] dark:text-[#E2D4C0]" />
                    <span className="text-sm font-bold text-[var(--text-ink)]">
                      {dev.device_name}
                    </span>
                    {renderConnectionBadge(dev.connection_status)}
                  </div>
                  <div className="flex flex-wrap gap-2 text-[11px] font-medium">
                    <span
                      className={`rounded-lg border px-2 py-0.5 ${
                        dev.receive_sms_permission_granted
                          ? 'border-[#87A96B]/40 bg-[#DCE5D2]/60 text-[#304024] dark:text-[#C5D5B4]'
                          : 'border-[#D5851F]/40 bg-[#D5851F]/12 text-[#8F5309] dark:text-[#F1AC4D]'
                      }`}
                    >
                      {dev.receive_sms_permission_granted
                        ? t.realMessages.permissionGranted
                        : t.realMessages.permissionUnavailable}
                    </span>
                    <span
                      className={`rounded-lg border px-2 py-0.5 ${
                        dev.default_sms_role_held
                          ? 'border-[#87A96B]/40 bg-[#DCE5D2]/60 text-[#304024] dark:text-[#C5D5B4]'
                          : 'border-[#D5851F]/40 bg-[#D5851F]/12 text-[#8F5309] dark:text-[#F1AC4D]'
                      }`}
                    >
                      {dev.default_sms_role_held
                        ? t.realMessages.roleHeld
                        : t.realMessages.roleUnavailable}
                    </span>
                  </div>
                  <div className="text-xs text-[var(--text-muted)]">
                    {t.realMessages.lastSyncedLabel}:{' '}
                    <span className="font-technical">
                      {dev.last_synced_at
                        ? formatDateTime(dev.last_synced_at, uiLang)
                        : t.realMessages.neverSynced}
                    </span>
                    {dev.last_sync_error && (
                      <span className="ml-2 text-[#B5372C] dark:text-[#F28D83]">
                        · {dev.last_sync_error}
                      </span>
                    )}
                  </div>
                </div>

                {dev.is_active && (
                  <button
                    type="button"
                    disabled={updatingId === dev.device_id}
                    onClick={() => onPingDevice(dev)}
                    className="inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3.5 py-1.5 text-xs font-semibold text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)] disabled:opacity-60"
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${updatingId === dev.device_id ? 'animate-spin' : ''}`}
                    />
                    <span>{t.realMessages.updateStatusBtn}</span>
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
};

export const ConsentPrivacyPanel: React.FC<{
  consent: SeparatedConsentStatusResponse | null;
  saving: boolean;
  onSave: (payload: SeparatedConsentUpdateRequest) => Promise<void>;
}> = ({ consent, saving, onSave }) => {
  const { t } = useTranslation();
  const [smsProc, setSmsProc] = useState(false);
  const [serverAi, setServerAi] = useState(false);
  const [fullStorage, setFullStorage] = useState(false);
  const [retentionDays, setRetentionDays] = useState(30);
  const [purgeOnRevoke, setPurgeOnRevoke] = useState(true);
  const [confirmFullStorage, setConfirmFullStorage] = useState(false);
  const [confirmRevoke, setConfirmRevoke] = useState(false);

  useEffect(() => {
    if (!consent) return;
    setSmsProc(consent.sms_processing_consented);
    setServerAi(consent.server_ai_analysis_consented);
    setFullStorage(consent.full_sms_storage_consented);
    setRetentionDays(consent.retention_days || 30);
  }, [consent]);

  const submit = async (next: SeparatedConsentUpdateRequest) => {
    await onSave(next);
  };

  return (
    <section className="app-card space-y-4 p-5">
      <div>
        <div className="inline-flex items-center gap-1.5 rounded-full bg-[#DCE5D2] px-3 py-1 text-xs font-semibold text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
          <Lock className="h-3.5 w-3.5" />
          <span>{t.realMessages.consentNoAutoNote}</span>
        </div>
        <h2 className="mt-2 font-editorial text-2xl text-[#5A3E2B] dark:text-[#F8F6EF]">
          {t.realMessages.consentTitle}
        </h2>
        <p className="mt-1 text-sm text-[var(--text-muted)]">{t.realMessages.consentSubtitle}</p>
      </div>

      <div className="space-y-3">
        <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5">
          <input
            type="checkbox"
            checked={smsProc}
            onChange={(e) => {
              const checked = e.target.checked;
              setSmsProc(checked);
              if (!checked) {
                setServerAi(false);
                setFullStorage(false);
              }
            }}
            className="mt-1 h-4 w-4 accent-[#87A96B]"
          />
          <div>
            <div className="text-sm font-semibold text-[var(--text-ink)]">
              {t.realMessages.consentSmsProcessingTitle}
            </div>
            <p className="text-xs text-[var(--text-muted)]">
              {t.realMessages.consentSmsProcessingDesc}
            </p>
          </div>
        </label>

        <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5">
          <input
            type="checkbox"
            disabled={!smsProc}
            checked={smsProc && serverAi}
            onChange={(e) => setServerAi(e.target.checked)}
            className="mt-1 h-4 w-4 accent-[#87A96B] disabled:opacity-50"
          />
          <div className={!smsProc ? 'opacity-60' : ''}>
            <div className="text-sm font-semibold text-[var(--text-ink)]">
              {t.realMessages.consentServerAiTitle}
            </div>
            <p className="text-xs text-[var(--text-muted)]">
              {t.realMessages.consentServerAiDesc}
            </p>
          </div>
        </label>

        <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5">
          <input
            type="checkbox"
            disabled={!smsProc}
            checked={smsProc && fullStorage}
            onChange={(e) => {
              if (e.target.checked) {
                setConfirmFullStorage(true);
              } else {
                setFullStorage(false);
              }
            }}
            className="mt-1 h-4 w-4 accent-[#D5851F] disabled:opacity-50"
          />
          <div className={!smsProc ? 'opacity-60' : ''}>
            <div className="text-sm font-semibold text-[var(--text-ink)]">
              {t.realMessages.consentFullStorageTitle}
            </div>
            <p className="text-xs text-[var(--text-muted)]">
              {t.realMessages.consentFullStorageDesc}
            </p>
          </div>
        </label>

        <div className="flex flex-col gap-3 rounded-xl bg-[var(--bg-cream)]/60 p-3.5 sm:flex-row sm:items-center sm:justify-between">
          <label className="flex items-center gap-2 text-xs font-medium text-[var(--text-ink)]">
            <span>{t.realMessages.retentionDaysLabel}</span>
            <input
              type="number"
              min={1}
              max={365}
              value={retentionDays}
              onChange={(e) => setRetentionDays(Math.max(1, Math.min(365, Number(e.target.value) || 30)))}
              className="w-20 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1 font-technical text-xs"
            />
          </label>
          <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-muted)]">
            <input
              type="checkbox"
              checked={purgeOnRevoke}
              onChange={(e) => setPurgeOnRevoke(e.target.checked)}
              className="h-4 w-4 accent-[#C7473B]"
            />
            <span>{t.realMessages.purgeOnRevokeLabel}</span>
          </label>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2.5">
        <button
          type="button"
          disabled={saving}
          onClick={() =>
            submit({
              device_id: consent?.device_id ?? null,
              sms_processing_consented: smsProc,
              server_ai_analysis_consented: smsProc && serverAi,
              full_sms_storage_consented: smsProc && fullStorage,
              retention_days: retentionDays,
              purge_stored_bodies_on_revoke: purgeOnRevoke,
            })
          }
          className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-[#87A96B] px-5 py-2 text-sm font-bold text-[#252A22] transition hover:bg-[#77995b] disabled:opacity-60"
        >
          <ShieldCheck className="h-4 w-4" />
          <span>{t.realMessages.saveConsentBtn}</span>
        </button>
        <button
          type="button"
          disabled={saving}
          onClick={() => setConfirmRevoke(true)}
          className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-[#C7473B]/40 bg-[#C7473B]/10 px-4 py-2 text-sm font-semibold text-[#B5372C] transition hover:bg-[#C7473B]/20 disabled:opacity-60 dark:text-[#F28D83]"
        >
          <span>{t.realMessages.revokeAllConsentBtn}</span>
        </button>
      </div>

      <ConfirmDialog
        open={confirmFullStorage}
        title={t.realMessages.confirmFullStorageTitle}
        description={t.realMessages.confirmFullStorageDesc}
        onConfirm={() => {
          setFullStorage(true);
          setConfirmFullStorage(false);
        }}
        onCancel={() => setConfirmFullStorage(false)}
      />

      <ConfirmDialog
        open={confirmRevoke}
        destructive
        title={t.realMessages.confirmRevokeTitle}
        description={t.realMessages.confirmRevokeDesc}
        onConfirm={async () => {
          setConfirmRevoke(false);
          await submit({
            device_id: consent?.device_id ?? null,
            sms_processing_consented: false,
            server_ai_analysis_consented: false,
            full_sms_storage_consented: false,
            retention_days: retentionDays,
            purge_stored_bodies_on_revoke: purgeOnRevoke,
          });
        }}
        onCancel={() => setConfirmRevoke(false)}
      />
    </section>
  );
};

export const RealMessageDetailModal: React.FC<{
  message: RealMessageDetailResponse | null;
  loading: boolean;
  busy: boolean;
  onClose: () => void;
  onReview: (messageId: string, action: ReviewAction, notes?: string) => Promise<void>;
  onRequestRelease: (messageId: string, notes?: string) => void;
  onRequestDelete: (messageId: string) => void;
}> = ({ message, loading, busy, onClose, onReview, onRequestRelease, onRequestDelete }) => {
  const { t, uiLang } = useTranslation();
  const [notes, setNotes] = useState('');

  useEffect(() => {
    setNotes('');
  }, [message?.message_id]);

  useEffect(() => {
    if (!message && !loading) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [message, loading, onClose]);

  if (!message && !loading) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
    >
      <div
        className="fixed inset-0 bg-[#252A22]/55 backdrop-blur-sm"
        onClick={onClose}
      />
      <div className="app-card relative z-10 max-h-[90vh] w-full max-w-2xl overflow-y-auto p-6">
        <button
          type="button"
          onClick={onClose}
          aria-label={t.app.close}
          className="absolute right-4 top-4 rounded-xl p-2 text-[var(--text-muted)] hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)]"
        >
          <X className="h-5 w-5" />
        </button>

        {loading && !message ? (
          <div className="py-12 text-center text-sm text-[var(--text-muted)]">
            {t.app.modelLoading}
          </div>
        ) : (
          message && (
            <div className="space-y-5 pr-2">
              <div>
                <h2 className="font-editorial text-2xl text-[#5A3E2B] dark:text-[#F8F6EF]">
                  {t.realMessages.detailsTitle}
                </h2>
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <RealMessageClassBadge classification={message.classification} />
                  {message.actually_quarantined_on_device ? (
                    <span className="rounded-full border border-[#C7473B]/40 bg-[#C7473B]/14 px-2.5 py-0.5 text-xs font-semibold text-[#B5372C] dark:text-[#F28D83]">
                      {t.realMessages.actuallyQuarantinedBadge}
                    </span>
                  ) : message.filtering_status === 'FLAGGED_SPAM' ? (
                    <span className="rounded-full border border-[#D5851F]/40 bg-[#D5851F]/15 px-2.5 py-0.5 text-xs font-medium text-[#8F5309] dark:text-[#F1AC4D]">
                      {t.realMessages.flaggedNotBlockedNote}
                    </span>
                  ) : null}
                </div>
              </div>

              <div className="flex flex-col items-center gap-4 rounded-2xl bg-[var(--bg-canvas)] p-4 sm:flex-row">
                <ScoreGauge
                  score={message.risk_score}
                  level={mapClassificationToRiskLevel(message.classification)}
                  size={120}
                />
                <div className="min-w-0 flex-1 space-y-1.5 text-xs">
                  <div>
                    <span className="font-semibold text-[var(--text-muted)]">
                      {t.realMessages.senderLabel}:
                    </span>{' '}
                    <span className="font-technical text-[var(--text-ink)]">
                      {message.sender_display || t.realMessages.senderUnknown}
                    </span>
                  </div>
                  <div>
                    <span className="font-semibold text-[var(--text-muted)]">
                      {t.realMessages.receivedLabel}:
                    </span>{' '}
                    {formatDateTime(message.received_at, uiLang)}
                  </div>
                  {message.analyzed_at && (
                    <div>
                      <span className="font-semibold text-[var(--text-muted)]">
                        {t.realMessages.analyzedLabel}:
                      </span>{' '}
                      {formatDateTime(message.analyzed_at, uiLang)}
                    </div>
                  )}
                  <div>
                    <span className="font-semibold text-[var(--text-muted)]">
                      {t.realMessages.modelVersionLabel}:
                    </span>{' '}
                    <span className="font-technical">{message.model_version}</span>
                  </div>
                  <div>
                    <span className="font-semibold text-[var(--text-muted)]">
                      {t.realMessages.analysisStatusLabel}:
                    </span>{' '}
                    <span className="font-technical">{message.analysis_status}</span>
                  </div>
                  <p className="pt-1 text-[11px] text-[var(--text-muted)]">
                    {t.realMessages.heuristicNote}
                  </p>
                </div>
              </div>

              {message.classification === 'PENDING_ANALYSIS' && (
                <div className="rounded-xl border border-[#D5851F]/40 bg-[#D5851F]/12 p-3 text-xs text-[#704006] dark:text-[#F7E7CE]">
                  {t.realMessages.pendingNotSafeNote}
                </div>
              )}

              <div className="space-y-1.5">
                <div className="text-xs font-bold uppercase tracking-wider text-[var(--text-muted)]">
                  {t.realMessages.messageBodyLabel}
                </div>
                {message.message_content_available && message.message_content ? (
                  <div className="whitespace-pre-wrap rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5 text-sm leading-relaxed text-[var(--text-ink)]">
                    {message.message_content}
                  </div>
                ) : (
                  <div className="rounded-xl border border-dashed border-[var(--border-subtle)] bg-[var(--bg-cream)]/40 p-3.5 text-xs text-[var(--text-muted)]">
                    <Lock className="mr-1.5 inline h-3.5 w-3.5" />
                    {message.content_unavailable_reason || t.realMessages.contentHiddenFallback}
                  </div>
                )}
                {message.retention_expires_at && (
                  <div className="text-[11px] text-[var(--text-muted)]">
                    {t.realMessages.retentionExpiresLabel}:{' '}
                    {formatDateTime(message.retention_expires_at, uiLang)}
                  </div>
                )}
              </div>

              {message.explanation_summary && (
                <div className="rounded-xl bg-[var(--bg-cream)]/60 p-3.5 text-sm text-[var(--text-ink)]">
                  {message.explanation_summary}
                </div>
              )}

              <div className="space-y-1.5">
                <div className="text-xs font-bold uppercase tracking-wider text-[var(--text-muted)]">
                  {t.realMessages.reasonsLabel}
                </div>
                {message.detection_reasons.length === 0 ? (
                  <p className="text-xs text-[var(--text-muted)]">{t.realMessages.noReasonsLabel}</p>
                ) : (
                  <ul className="list-disc space-y-1 pl-5 text-sm text-[var(--text-ink)]">
                    {message.detection_reasons.map((r, i) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                )}
              </div>

              {message.recommended_actions.length > 0 && (
                <div className="space-y-1.5">
                  <div className="text-xs font-bold uppercase tracking-wider text-[var(--text-muted)]">
                    {t.realMessages.actionsLabel}
                  </div>
                  <ul className="list-disc space-y-1 pl-5 text-sm text-[var(--text-ink)]">
                    {message.recommended_actions.map((a, i) => (
                      <li key={i}>{a}</li>
                    ))}
                  </ul>
                </div>
              )}

              {message.ai_failure_reason && (
                <div className="rounded-xl border border-[#C7473B]/35 bg-[#C7473B]/10 p-3 text-xs text-[#B5372C] dark:text-[#F28D83]">
                  <strong>{t.realMessages.aiFailureLabel}:</strong> {message.ai_failure_reason}
                </div>
              )}

              <div className="space-y-3 border-t border-[var(--border-subtle)] pt-4">
                <input
                  type="text"
                  maxLength={300}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder={t.realMessages.reviewNotesPlaceholder}
                  className="min-h-[40px] w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-2 text-xs focus:border-[#87A96B] focus:outline-none"
                />
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => onReview(message.message_id, 'confirm_spam', notes)}
                    className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl bg-[#C7473B]/12 px-3.5 py-2 text-xs font-semibold text-[#B5372C] hover:bg-[#C7473B]/20 disabled:opacity-60 dark:text-[#F28D83]"
                  >
                    <ShieldAlert className="h-3.5 w-3.5" />
                    <span>{t.realMessages.confirmSpamBtn}</span>
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => onReview(message.message_id, 'mark_safe', notes)}
                    className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl bg-[#87A96B]/25 px-3.5 py-2 text-xs font-semibold text-[#304024] hover:bg-[#87A96B]/35 disabled:opacity-60 dark:text-[#C5D5B4]"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>{t.realMessages.markSafeBtn}</span>
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => onReview(message.message_id, 'quarantine', notes)}
                    className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[#D5851F]/40 bg-[#D5851F]/12 px-3.5 py-2 text-xs font-semibold text-[#8F5309] hover:bg-[#D5851F]/20 disabled:opacity-60 dark:text-[#F1AC4D]"
                  >
                    <Shield className="h-3.5 w-3.5" />
                    <span>{t.realMessages.quarantineBtn}</span>
                  </button>
                  {(message.filtering_status === 'QUARANTINED' ||
                    message.filtering_status === 'FLAGGED_SPAM') && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onRequestRelease(message.message_id, notes)}
                      className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs font-semibold text-[var(--text-ink)] hover:bg-[var(--bg-cream)] disabled:opacity-60"
                    >
                      <Unlock className="h-3.5 w-3.5" />
                      <span>{t.realMessages.releaseBtn}</span>
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => onRequestDelete(message.message_id)}
                    className="ml-auto inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[#C7473B]/40 px-3.5 py-2 text-xs font-semibold text-[#B5372C] hover:bg-[#C7473B]/10 disabled:opacity-60 dark:text-[#F28D83]"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    <span>{t.realMessages.deleteBtn}</span>
                  </button>
                </div>
              </div>
            </div>
          )
        )}
      </div>
    </div>
  );
};
