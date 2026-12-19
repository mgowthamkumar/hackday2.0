import React from 'react';
import { AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';
import { RiskLevel } from '../../types/analysis';
import { useTranslation } from '../../i18n/useTranslation';

export const RiskBadge: React.FC<{ level: RiskLevel; size?: 'sm' | 'md' }> = ({
  level,
  size = 'md',
}) => {
  const { t } = useTranslation();

  const styles: Record<RiskLevel, string> = {
    high: 'bg-red-50 text-red-700 border-red-200 dark:bg-red-950/50 dark:text-red-300 dark:border-red-800/60',
    medium:
      'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-950/50 dark:text-amber-300 dark:border-amber-800/60',
    low: 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/50 dark:text-emerald-300 dark:border-emerald-800/60',
  };

  const Icon =
    level === 'high' ? ShieldAlert : level === 'medium' ? AlertTriangle : CheckCircle2;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-semibold ${
        size === 'sm' ? 'px-2.5 py-0.5 text-xs' : 'px-3.5 py-1 text-sm'
      } ${styles[level]}`}
    >
      <Icon className={size === 'sm' ? 'h-3.5 w-3.5' : 'h-4 w-4'} />
      <span>{t.risk[level]}</span>
    </span>
  );
};

export const CategoryBadge: React.FC<{ category: string; isClean?: boolean }> = ({
  category,
  isClean = false,
}) => (
  <span
    className={`inline-flex items-center rounded-lg border px-2.5 py-1 text-xs font-semibold ${
      isClean
        ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-800/60 dark:bg-emerald-950/40 dark:text-emerald-300'
        : 'border-slate-200 bg-slate-100 text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100'
    }`}
  >
    {category}
  </span>
);
