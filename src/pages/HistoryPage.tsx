import React, { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Download,
  Eye,
  History,
  Lock,
  RefreshCw,
  ScanSearch,
  Search,
  Trash2,
} from 'lucide-react';
import { useReports } from '../hooks/useReports';
import { useAppStore } from '../stores/appStore';
import { downloadJson, formatDateTime } from '../utils/formatters';
import { CategoryBadge, RiskBadge } from '../components/ui/Badge';
import { ConfirmDialog } from '../components/ui/ConfirmDialog';
import { SkeletonCard } from '../components/ui/SkeletonCard';

export const HistoryPage: React.FC = () => {
  const navigate = useNavigate();
  const { reports, loading, refresh, removeOne, clearAll } = useReports();
  const { retentionEnabled, setRetentionEnabled, setCurrentResult, pushToast } = useAppStore();

  const [searchQuery, setSearchQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState<'all' | 'high' | 'medium' | 'low'>('all');
  const [dateFilter, setDateFilter] = useState<'all' | 'today' | '7d' | '30d'>('all');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [sortBy, setSortBy] = useState<'newest' | 'oldest' | 'scoreDesc' | 'scoreAsc'>('newest');

  const [deleteTargetId, setDeleteTargetId] = useState<number | null>(null);
  const [confirmClearAll, setConfirmClearAll] = useState(false);

  const availableCategories = useMemo(() => {
    return Array.from(new Set(reports.map((r) => r.fraud_category))).sort();
  }, [reports]);

  const filteredReports = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const now = new Date();

    const list = reports.filter((r) => {
      if (riskFilter !== 'all' && r.risk_level !== riskFilter) return false;
      if (categoryFilter !== 'all' && r.fraud_category !== categoryFilter) return false;

      if (dateFilter !== 'all') {
        const d = new Date(r.analyzed_at);
        if (!Number.isNaN(d.getTime())) {
          if (dateFilter === 'today' && d.toDateString() !== now.toDateString()) return false;
          if (dateFilter === '7d') {
            const cut = new Date(now);
            cut.setDate(now.getDate() - 7);
            if (d < cut) return false;
          }
          if (dateFilter === '30d') {
            const cut = new Date(now);
            cut.setDate(now.getDate() - 30);
            if (d < cut) return false;
          }
        }
      }

      if (q) {
        const haystack = [
          r.analysis_id,
          r.fraud_category,
          r.detected_language.label,
          r.message || '',
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }

      return true;
    });

    const sorted = [...list];
    if (sortBy === 'newest') {
      sorted.sort((a, b) => new Date(b.analyzed_at).getTime() - new Date(a.analyzed_at).getTime());
    } else if (sortBy === 'oldest') {
      sorted.sort((a, b) => new Date(a.analyzed_at).getTime() - new Date(b.analyzed_at).getTime());
    } else if (sortBy === 'scoreDesc') {
      sorted.sort((a, b) => b.risk_score - a.risk_score);
    } else if (sortBy === 'scoreAsc') {
      sorted.sort((a, b) => a.risk_score - b.risk_score);
    }

    return sorted;
  }, [reports, riskFilter, categoryFilter, dateFilter, searchQuery, sortBy]);

  const handleConfirmDeleteOne = async () => {
    if (deleteTargetId == null) return;
    try {
      await removeOne(deleteTargetId);
      pushToast('Report deleted from local IndexedDB.', 'success');
    } catch {
      pushToast('Failed to delete report.', 'error');
    } finally {
      setDeleteTargetId(null);
    }
  };

  const handleConfirmClearAll = async () => {
    try {
      await clearAll();
      pushToast('All local detection history cleared.', 'success');
    } catch {
      pushToast('Failed to clear history.', 'error');
    } finally {
      setConfirmClearAll(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <section className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="inline-flex items-center gap-1.5 rounded-full bg-[#DCE5D2] px-3 py-1 font-technical text-[11px] font-medium text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
            <Lock className="h-3 w-3" />
            <span>IndexedDB Local Store</span>
          </div>
          <h1 className="mt-2.5 font-editorial text-3xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
            Detection History
          </h1>
          <p className="mt-1 text-sm text-[var(--text-muted)]">
            Saved analysis reports stored strictly on this device. Original messages are not saved
            by default.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => {
              if (!filteredReports.length) {
                pushToast('No reports match the current filter.', 'info');
                return;
              }
              downloadJson(
                filteredReports,
                `loanshield-history-${new Date().toISOString().slice(0, 10)}.json`
              );
              pushToast(`Exported ${filteredReports.length} report(s).`, 'success');
            }}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs font-semibold hover:bg-[var(--bg-cream)]"
          >
            <Download className="h-3.5 w-3.5" />
            Export Filtered
          </button>
          <button
            type="button"
            disabled={reports.length === 0}
            onClick={() => setConfirmClearAll(true)}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[#C7473B]/40 bg-[#C7473B]/10 px-3.5 py-2 text-xs font-semibold text-[#C7473B] transition hover:bg-[#C7473B]/20 disabled:opacity-40"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Clear History
          </button>
        </div>
      </section>

      {/* Retention Preference Strip */}
      <section className="editorial-card-cream flex flex-col justify-between gap-4 p-5 sm:flex-row sm:items-center">
        <div>
          <h2 className="text-sm font-semibold text-[var(--text-ink)]">
            Original Message Retention (Opt-In)
          </h2>
          <p className="mt-0.5 text-xs text-[var(--text-muted)]">
            Off by default. When disabled, saving a report stores only the category, risk score,
            language, and timestamps — never your original pasted text.
          </p>
        </div>
        <label className="inline-flex cursor-pointer items-center gap-2.5 text-xs font-semibold">
          <input
            type="checkbox"
            checked={retentionEnabled}
            onChange={(e) => {
              setRetentionEnabled(e.target.checked);
              pushToast(
                e.target.checked
                  ? 'Message retention enabled locally for future saves.'
                  : 'Message retention disabled (default).',
                'info'
              );
            }}
            className="h-4 w-4 accent-[#87A96B]"
          />
          <span>{retentionEnabled ? 'Retain original message' : 'Strip message text'}</span>
        </label>
      </section>

      {/* Filters */}
      <section className="editorial-card p-5">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <div className="lg:col-span-2">
            <label htmlFor="history-search" className="sr-only">
              Search reports
            </label>
            <div className="relative">
              <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--text-muted)]" />
              <input
                id="history-search"
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search ID, category, language, or message..."
                className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] py-2 pl-9 pr-3 text-xs text-[var(--text-ink)] focus:border-[#87A96B] focus:outline-none"
              />
            </div>
          </div>

          <select
            aria-label="Filter by risk"
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value as typeof riskFilter)}
            className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-2 text-xs font-medium"
          >
            <option value="all">All Risk Levels</option>
            <option value="high">High Risk</option>
            <option value="medium">Medium Risk</option>
            <option value="low">Low Risk</option>
          </select>

          <select
            aria-label="Filter by category"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-2 text-xs font-medium"
          >
            <option value="all">All Fraud Categories</option>
            {availableCategories.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>

          <div className="flex gap-2">
            <select
              aria-label="Filter by date"
              value={dateFilter}
              onChange={(e) => setDateFilter(e.target.value as typeof dateFilter)}
              className="flex-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2.5 py-2 text-xs font-medium"
            >
              <option value="all">All Time</option>
              <option value="today">Today</option>
              <option value="7d">Last 7 Days</option>
              <option value="30d">Last 30 Days</option>
            </select>
            <select
              aria-label="Sort reports"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as typeof sortBy)}
              className="flex-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2.5 py-2 text-xs font-medium"
            >
              <option value="newest">Newest</option>
              <option value="oldest">Oldest</option>
              <option value="scoreDesc">Score ↓</option>
              <option value="scoreAsc">Score ↑</option>
            </select>
          </div>
        </div>
      </section>

      {/* Records List */}
      <section className="editorial-card overflow-hidden p-5">
        <div className="mb-4 flex items-center justify-between">
          <div className="font-technical text-xs text-[var(--text-muted)]">
            Showing {filteredReports.length} of {reports.length} saved record(s)
          </div>
          <button
            type="button"
            onClick={refresh}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--text-muted)] hover:text-[var(--text-ink)]"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>

        {loading ? (
          <SkeletonCard lines={4} />
        ) : reports.length === 0 ? (
          <div className="rounded-xl border border-dashed border-[var(--border-subtle)] p-10 text-center">
            <History className="mx-auto h-9 w-9 text-[#87A96B]" />
            <h2 className="mt-3 font-editorial text-xl font-semibold">No Saved History Yet</h2>
            <p className="mx-auto mt-1.5 max-w-md text-xs text-[var(--text-muted)]">
              Reports are only stored locally when you click “Save Locally” and confirm consent on
              the Analysis Results page.
            </p>
            <Link
              to="/scanner"
              className="mt-5 inline-flex items-center gap-2 rounded-xl bg-[#87A96B] px-5 py-2.5 text-xs font-semibold text-[#242B23]"
            >
              <ScanSearch className="h-4 w-4" />
              Scan a Message
            </Link>
          </div>
        ) : filteredReports.length === 0 ? (
          <div className="rounded-xl border border-dashed border-[var(--border-subtle)] p-8 text-center text-xs text-[var(--text-muted)]">
            No records match your current search or filter settings.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[680px] text-left text-sm">
              <thead>
                <tr className="border-b border-[var(--border-subtle)] font-technical text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                  <th className="pb-3 pr-3">ID</th>
                  <th className="pb-3 pr-3">Date</th>
                  <th className="pb-3 pr-3">Category</th>
                  <th className="pb-3 pr-3">Language</th>
                  <th className="pb-3 pr-3">Risk</th>
                  <th className="pb-3 pr-3">Score</th>
                  <th className="pb-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {filteredReports.map((rec) => (
                  <tr key={rec.id ?? rec.analysis_id} className="hover:bg-[var(--bg-cream)]/30">
                    <td className="py-3.5 pr-3 font-technical text-xs font-semibold">
                      {rec.analysis_id}
                    </td>
                    <td className="py-3.5 pr-3 text-xs text-[var(--text-muted)]">
                      {formatDateTime(rec.analyzed_at)}
                    </td>
                    <td className="py-3.5 pr-3">
                      <CategoryBadge category={rec.fraud_category} />
                    </td>
                    <td className="py-3.5 pr-3 text-xs">{rec.detected_language.label}</td>
                    <td className="py-3.5 pr-3">
                      <RiskBadge level={rec.risk_level} size="sm" />
                    </td>
                    <td className="py-3.5 pr-3 font-technical text-xs font-semibold">
                      {rec.risk_score}/100
                    </td>
                    <td className="py-3.5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            setCurrentResult(rec);
                            navigate('/results');
                          }}
                          title="View full report"
                          className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] px-2.5 py-1.5 text-xs font-medium hover:bg-[var(--bg-cream)]"
                        >
                          <Eye className="h-3.5 w-3.5" />
                          View
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            downloadJson(rec, `loanshield-${rec.analysis_id}.json`);
                            pushToast('Report exported.', 'success');
                          }}
                          title="Export JSON"
                          className="rounded-lg border border-[var(--border-subtle)] p-1.5 hover:bg-[var(--bg-cream)]"
                        >
                          <Download className="h-3.5 w-3.5" />
                        </button>
                        {rec.id != null && (
                          <button
                            type="button"
                            onClick={() => setDeleteTargetId(rec.id!)}
                            title="Delete report"
                            className="rounded-lg border border-[#C7473B]/35 p-1.5 text-[#C7473B] hover:bg-[#C7473B]/10"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ConfirmDialog
        open={deleteTargetId != null}
        title="Delete Saved Report?"
        description="This will permanently remove the selected report from local IndexedDB storage."
        confirmLabel="Delete Report"
        destructive
        onConfirm={handleConfirmDeleteOne}
        onCancel={() => setDeleteTargetId(null)}
      />

      <ConfirmDialog
        open={confirmClearAll}
        title="Clear All Detection History?"
        description="All saved analysis reports in IndexedDB will be permanently deleted from this browser."
        confirmLabel="Clear All"
        destructive
        onConfirm={handleConfirmClearAll}
        onCancel={() => setConfirmClearAll(false)}
      />
    </div>
  );
};
