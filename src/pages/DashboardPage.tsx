import React, { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  Cpu,
  Lightbulb,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
} from 'lucide-react';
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
import { useReports } from '../hooks/useReports';
import { useOnlineStatus } from '../hooks/useOnlineStatus';
import { analyzeMessage, MODEL_VERSION } from '../services/analysisService';
import { useAppStore } from '../stores/appStore';
import { formatDateTime } from '../utils/formatters';
import { CategoryBadge, RiskBadge } from '../components/ui/Badge';
import { SkeletonCard } from '../components/ui/SkeletonCard';

const AWARENESS_TIPS = [
  'Legitimate lenders never demand upfront processing or release fees via UPI before disbursing a loan.',
  'Never share an OTP, ATM PIN, CVV, or netbanking password — even if the caller claims to be from your bank.',
  'Shortened URLs (bit.ly, tinyurl) and .tk/.xyz links in loan SMS messages are common phishing vectors.',
  'Guaranteed instant loans with "no CIBIL or documents needed" are a hallmark of advance-fee scams.',
  'If you receive a Tanglish message claiming your loan is approved, verify directly on the bank’s official app.',
];

export const DashboardPage: React.FC = () => {
  const { reports, loading } = useReports();
  const isOnline = useOnlineStatus();
  const navigate = useNavigate();
  const { setCurrentResult, pushToast } = useAppStore();

  const [quickText, setQuickText] = useState('');
  const [quickScanning, setQuickScanning] = useState(false);
  const [tipIndex, setTipIndex] = useState(0);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setTipIndex((i) => (i + 1) % AWARENESS_TIPS.length);
    }, 9000);
    return () => window.clearInterval(timer);
  }, []);

  const stats = useMemo(() => {
    const total = reports.length;
    const high = reports.filter((r) => r.risk_level === 'high').length;
    const medium = reports.filter((r) => r.risk_level === 'medium').length;
    const low = reports.filter((r) => r.risk_level === 'low').length;
    return { total, high, medium, low };
  }, [reports]);

  const chartData = useMemo(
    () => [
      { name: 'Low Risk', count: stats.low, color: '#87A96B' },
      { name: 'Medium Risk', count: stats.medium, color: '#D5851F' },
      { name: 'High Risk', count: stats.high, color: '#C7473B' },
    ],
    [stats]
  );

  const handleQuickScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (quickText.trim().length < 10) {
      pushToast('Please paste at least 10 characters to analyze.', 'warning');
      return;
    }
    setQuickScanning(true);
    try {
      const res = await analyzeMessage(quickText, { detailDepth: 'detailed' });
      setCurrentResult(res);
      navigate('/results');
    } catch {
      pushToast('Could not complete local analysis.', 'error');
    } finally {
      setQuickScanning(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Welcome Banner */}
      <section className="editorial-card flex flex-col justify-between gap-5 p-6 md:flex-row md:items-center">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-[#DCE5D2] px-3 py-1 font-technical text-[11px] font-medium text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
              <Cpu className="h-3 w-3" />
              On-Device Engine · {MODEL_VERSION}
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-subtle)] px-3 py-1 font-technical text-[11px] text-[var(--text-muted)]">
              {!isOnline && <WifiOff className="h-3 w-3 text-[#D5851F]" />}
              {isOnline ? 'Local & Online Ready' : 'Offline Mode Active'}
            </span>
          </div>
          <h1 className="mt-3 font-editorial text-2xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6] sm:text-3xl">
            Financial Safety Overview
          </h1>
          <p className="mt-1 text-sm text-[var(--text-muted)]">
            All metrics below are computed directly from your local IndexedDB records. No sample
            counts are fabricated.
          </p>
        </div>

        <div className="flex flex-wrap gap-2.5">
          <Link
            to="/scanner"
            className="inline-flex items-center gap-2 rounded-xl bg-[#87A96B] px-4 py-2.5 text-sm font-semibold text-[#242B23] transition hover:bg-[#76985b]"
          >
            <ScanSearch className="h-4 w-4" />
            Open Full Scanner
          </Link>
          <Link
            to="/link-inspector"
            className="inline-flex items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2.5 text-sm font-medium text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)]"
          >
            Inspect a URL
          </Link>
        </div>
      </section>

      {/* Metrics Grid */}
      {loading ? (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <SkeletonCard lines={2} />
          <SkeletonCard lines={2} />
          <SkeletonCard lines={2} />
          <SkeletonCard lines={2} />
        </div>
      ) : (
        <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[
            {
              label: 'Total Local Scans',
              value: stats.total,
              accent: 'bg-[#5A3E2B]',
              textColor: 'text-[var(--text-ink)]',
              sub: 'Saved in IndexedDB',
            },
            {
              label: 'High-Risk Detections',
              value: stats.high,
              accent: 'bg-[#C7473B]',
              textColor: 'text-[#C7473B]',
              sub: 'Urgent caution flagged',
            },
            {
              label: 'Medium-Risk Detections',
              value: stats.medium,
              accent: 'bg-[#D5851F]',
              textColor: 'text-[#D5851F]',
              sub: 'Verification advised',
            },
            {
              label: 'Low-Risk Detections',
              value: stats.low,
              accent: 'bg-[#87A96B]',
              textColor: 'text-[#6E8F53]',
              sub: 'No clear indicators',
            },
          ].map((stat) => (
            <div key={stat.label} className="editorial-card relative overflow-hidden p-5">
              <div className={`absolute left-0 top-0 h-1 w-full ${stat.accent}`} />
              <div className="font-technical text-xs uppercase tracking-wider text-[var(--text-muted)]">
                {stat.label}
              </div>
              <div className={`mt-2 font-technical text-3xl font-semibold ${stat.textColor}`}>
                {stat.value}
              </div>
              <div className="mt-1 text-xs text-[var(--text-muted)]">{stat.sub}</div>
            </div>
          ))}
        </section>
      )}

      {/* Quick Scanner + Risk Distribution Chart */}
      <section className="grid gap-6 lg:grid-cols-12">
        <div className="editorial-card p-6 lg:col-span-6">
          <div className="flex items-center justify-between">
            <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
              Quick Message Scanner
            </h2>
            <span className="font-technical text-[11px] text-[var(--text-muted)]">
              Auto-classified
            </span>
          </div>
          <p className="mt-1 text-xs text-[var(--text-muted)]">
            Paste any loan message in English, Tamil, or Tanglish. AI identifies the fraud category
            automatically.
          </p>

          <form onSubmit={handleQuickScan} className="mt-4 space-y-3">
            <textarea
              value={quickText}
              onChange={(e) => setQuickText(e.target.value)}
              rows={5}
              placeholder="Paste suspicious loan SMS or WhatsApp offer here..."
              className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5 text-sm text-[var(--text-ink)] placeholder:text-[var(--text-muted)]/70 focus:border-[#87A96B] focus:outline-none"
            />
            <div className="flex items-center justify-between gap-3">
              <span className="font-technical text-xs text-[var(--text-muted)]">
                {quickText.length} chars · On-device
              </span>
              <button
                type="submit"
                disabled={quickScanning}
                className="inline-flex items-center gap-2 rounded-xl bg-[#87A96B] px-5 py-2.5 text-sm font-semibold text-[#242B23] transition hover:bg-[#76985b] disabled:opacity-60"
              >
                <ScanSearch className="h-4 w-4" />
                <span>{quickScanning ? 'Analysing...' : 'Analyse Message'}</span>
              </button>
            </div>
          </form>
        </div>

        <div className="editorial-card p-6 lg:col-span-6">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
                Risk Distribution
              </h2>
              <p className="mt-0.5 text-xs text-[var(--text-muted)]">
                Breakdown of locally saved reports
              </p>
            </div>
            <Link
              to="/history"
              className="text-xs font-semibold text-[#5A3E2B] hover:underline dark:text-[#A6BE8F]"
            >
              View History →
            </Link>
          </div>

          <div className="mt-4 h-56 w-full">
            {stats.total === 0 ? (
              <div className="flex h-full flex-col items-center justify-center rounded-xl border border-dashed border-[var(--border-subtle)] bg-[var(--bg-canvas)]/60 p-4 text-center">
                <ShieldCheck className="h-8 w-8 text-[#87A96B]" />
                <p className="mt-2 text-sm font-medium text-[var(--text-ink)]">
                  No saved scan records yet
                </p>
                <p className="mt-1 max-w-xs text-xs text-[var(--text-muted)]">
                  Analyse a message and save the report locally to populate your distribution chart.
                </p>
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData} margin={{ top: 10, right: 12, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(90,62,43,0.12)" />
                  <XAxis
                    dataKey="name"
                    tick={{ fill: 'var(--text-muted)', fontSize: 12 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: 'var(--text-muted)', fontSize: 12 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: 'rgba(135,169,107,0.08)' }}
                    contentStyle={{
                      backgroundColor: 'var(--bg-surface)',
                      border: '1px solid var(--border-subtle)',
                      borderRadius: '12px',
                      fontSize: '12px',
                      color: 'var(--text-ink)',
                    }}
                  />
                  <Bar dataKey="count" name="Saved Scans" radius={[8, 8, 0, 0]} maxBarSize={56}>
                    {chartData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </section>

      {/* Recent Analysis & Tips */}
      <section className="grid gap-6 lg:grid-cols-12">
        <div className="editorial-card p-6 lg:col-span-7">
          <div className="flex items-center justify-between">
            <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
              Recent Local Analyses
            </h2>
            <Link
              to="/history"
              className="text-xs font-semibold text-[#5A3E2B] hover:underline dark:text-[#A6BE8F]"
            >
              Manage All
            </Link>
          </div>

          {reports.length === 0 ? (
            <div className="mt-4 rounded-xl border border-dashed border-[var(--border-subtle)] p-8 text-center">
              <ShieldAlert className="mx-auto h-7 w-7 text-[var(--text-muted)]" />
              <p className="mt-2 text-sm font-medium">No saved reports in IndexedDB</p>
              <p className="mt-1 text-xs text-[var(--text-muted)]">
                Reports are only saved locally when you explicitly confirm saving on the Results
                page.
              </p>
            </div>
          ) : (
            <div className="mt-4 divide-y divide-[var(--border-subtle)]">
              {reports.slice(0, 5).map((item) => (
                <button
                  key={item.id ?? item.analysis_id}
                  type="button"
                  onClick={() => {
                    setCurrentResult(item);
                    navigate('/results');
                  }}
                  className="flex w-full flex-col gap-2 py-3.5 text-left transition hover:bg-[var(--bg-cream)]/40 sm:flex-row sm:items-center sm:justify-between sm:px-2"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-technical text-xs font-semibold text-[var(--text-muted)]">
                        {item.analysis_id}
                      </span>
                      <CategoryBadge category={item.fraud_category} />
                    </div>
                    <div className="text-xs text-[var(--text-muted)]">
                      {item.detected_language.label} · {formatDateTime(item.analyzed_at)}
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <RiskBadge level={item.risk_level} size="sm" />
                    <span className="font-technical text-xs font-semibold">
                      {item.risk_score}/100
                    </span>
                    <ArrowRight className="h-3.5 w-3.5 text-[var(--text-muted)]" />
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="space-y-6 lg:col-span-5">
          <div className="editorial-card-cream p-6">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 font-technical text-xs font-semibold uppercase tracking-wider text-[#5A3E2B] dark:text-[#D8C7AE]">
                <Lightbulb className="h-4 w-4 text-[#D5851F]" />
                Fraud Awareness Tip
              </div>
              <button
                type="button"
                onClick={() => setTipIndex((i) => (i + 1) % AWARENESS_TIPS.length)}
                aria-label="Next awareness tip"
                className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-xs font-medium text-[var(--text-muted)] hover:bg-[var(--bg-surface)] hover:text-[var(--text-ink)]"
              >
                <RefreshCw className="h-3 w-3" />
                Next ({tipIndex + 1}/{AWARENESS_TIPS.length})
              </button>
            </div>
            <p className="mt-3 text-sm leading-relaxed text-[var(--text-ink)]">
              {AWARENESS_TIPS[tipIndex]}
            </p>
            <Link
              to="/awareness"
              className="mt-4 inline-flex items-center gap-1 text-xs font-semibold text-[#5A3E2B] hover:underline dark:text-[#A6BE8F]"
            >
              Take the Scam Identification Quiz →
            </Link>
          </div>

          <div className="editorial-card p-5">
            <div className="font-technical text-xs uppercase tracking-wider text-[var(--text-muted)]">
              System &amp; Model Status
            </div>
            <dl className="mt-3 space-y-2 text-sm">
              <div className="flex justify-between">
                <dt className="text-[var(--text-muted)]">Processing Location</dt>
                <dd className="font-medium">Browser (On-Device)</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-[var(--text-muted)]">Model Version</dt>
                <dd className="font-technical font-medium">{MODEL_VERSION}</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-[var(--text-muted)]">Supported Scripts</dt>
                <dd className="font-medium">EN, தமிழ், Tanglish</dd>
              </div>
            </dl>
          </div>
        </div>
      </section>
    </div>
  );
};
