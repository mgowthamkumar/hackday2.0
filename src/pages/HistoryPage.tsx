import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Eye, History, Lock, ScanSearch, Trash2 } from 'lucide-react';
import { useTranslation } from '../i18n/useTranslation';
import { useReports } from '../hooks/useReports';
import { useAppStore } from '../stores/appStore';
import { formatDateTime } from '../utils/formatters';
import { CategoryBadge, RiskBadge } from '../components/ui/Badge';
import { ConfirmDialog } from '../components/ui/ConfirmDialog';
import { SkeletonCard } from '../components/ui/SkeletonCard';

export const HistoryPage: React.FC = () => {
  const { t, uiLang } = useTranslation();
  const navigate = useNavigate();
  const { reports, loading, removeOne, clearAll } = useReports();
  const { setCurrentResult, pushToast } = useAppStore();

  const [deleteTargetId, setDeleteTargetId] = useState<number | null>(null);
  const [confirmClearAll, setConfirmClearAll] = useState(false);

  const handleConfirmDeleteOne = async () => {
    if (deleteTargetId == null) return;
    try {
      await removeOne(deleteTargetId);
      pushToast(t.history.deletedToast, 'success');
    } catch {
      pushToast(t.scanner.errFailed, 'error');
    } finally {
      setDeleteTargetId(null);
    }
  };

  const handleConfirmClearAll = async () => {
    try {
      await clearAll();
      pushToast(t.history.clearedToast, 'success');
    } catch {
      pushToast(t.scanner.errFailed, 'error');
    } finally {
      setConfirmClearAll(false);
    }
  };

  return (
    <div className="space-y-5">
      <section className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full bg-[#DCE5D2] px-3.5 py-1.5 text-xs font-semibold text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
            <Lock className="h-3.5 w-3.5" />
            <span>{t.history.retentionNote}</span>
          </div>
          <h1 className="mt-3 font-editorial text-3xl text-[#5A3E2B] dark:text-[#F8F6EF]">
            {t.history.title}
          </h1>
          <p className="mt-1 text-base text-[var(--text-muted)]">{t.history.subtitle}</p>
        </div>

        {reports.length > 0 && (
          <button
            type="button"
            onClick={() => setConfirmClearAll(true)}
            className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl border border-[#C7473B]/40 bg-[#C7473B]/10 px-4 py-2 text-sm font-semibold text-[#B5372C] transition hover:bg-[#C7473B]/20 dark:text-[#F28D83]"
          >
            <Trash2 className="h-4 w-4" />
            <span>{t.history.clearAllBtn}</span>
          </button>
        )}
      </section>

      {loading ? (
        <SkeletonCard lines={4} />
      ) : reports.length === 0 ? (
        <section className="app-card p-10 text-center">
          <History className="mx-auto h-10 w-10 text-[#87A96B]" />
          <h2 className="mt-3 font-editorial text-2xl">{t.history.emptyTitle}</h2>
          <p className="mx-auto mt-1.5 max-w-md text-sm text-[var(--text-muted)]">
            {t.history.emptyDesc}
          </p>
          <Link
            to="/scanner"
            className="mt-6 inline-flex min-h-[48px] items-center gap-2 rounded-2xl bg-[#87A96B] px-6 py-3 text-sm font-bold text-[#252A22]"
          >
            <ScanSearch className="h-4 w-4" />
            <span>{t.history.scanNowBtn}</span>
          </Link>
        </section>
      ) : (
        <section className="space-y-3">
          {reports.map((rec) => {
            const categoryText =
              t.categories[rec.fraud_category_key] || rec.fraud_category;
            return (
              <article
                key={rec.id ?? rec.analysis_id}
                className="app-card flex flex-col justify-between gap-4 p-5 sm:flex-row sm:items-center"
              >
                <div className="space-y-2">
                  <div className="text-xs font-medium text-[var(--text-muted)]">
                    {formatDateTime(rec.analyzed_at, uiLang)}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <CategoryBadge
                      category={categoryText}
                      isClean={rec.fraud_category_key === 'no_clear_indicators'}
                    />
                    <RiskBadge level={rec.risk_level} size="sm" />
                  </div>
                </div>

                <div className="flex items-center gap-2.5">
                  <button
                    type="button"
                    onClick={() => {
                      setCurrentResult(rec);
                      navigate('/results');
                    }}
                    className="inline-flex min-h-[44px] flex-1 items-center justify-center gap-2 rounded-xl bg-[#87A96B] px-4 py-2 text-sm font-bold text-[#252A22] transition hover:bg-[#77995b] sm:flex-none"
                  >
                    <Eye className="h-4 w-4" />
                    <span>{t.history.viewReportBtn}</span>
                  </button>

                  {rec.id != null && (
                    <button
                      type="button"
                      onClick={() => setDeleteTargetId(rec.id!)}
                      aria-label={t.history.deleteBtn}
                      className="inline-flex min-h-[44px] items-center justify-center gap-1.5 rounded-xl border border-[#C7473B]/40 px-3.5 py-2 text-sm font-semibold text-[#C7473B] transition hover:bg-[#C7473B]/10"
                    >
                      <Trash2 className="h-4 w-4" />
                      <span className="sm:hidden">{t.history.deleteBtn}</span>
                    </button>
                  )}
                </div>
              </article>
            );
          })}
        </section>
      )}

      <ConfirmDialog
        open={deleteTargetId != null}
        title={t.history.confirmDeleteTitle}
        description={t.history.confirmDeleteDesc}
        confirmLabel={t.history.deleteBtn}
        destructive
        onConfirm={handleConfirmDeleteOne}
        onCancel={() => setDeleteTargetId(null)}
      />

      <ConfirmDialog
        open={confirmClearAll}
        title={t.history.confirmClearTitle}
        description={t.history.confirmClearDesc}
        confirmLabel={t.history.clearAllBtn}
        destructive
        onConfirm={handleConfirmClearAll}
        onCancel={() => setConfirmClearAll(false)}
      />
    </div>
  );
};
