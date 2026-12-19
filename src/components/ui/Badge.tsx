import React from 'react';
import { RiskLevel } from '../../types/analysis';
import { AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';

export const RiskBadge: React.FC<{ level: RiskLevel; size?: 'sm' | 'md' }> = ({
  level,
  size = 'md',
}) => {
  const styles: Record<RiskLevel, string> = {
    high: 'bg-[#C7473B]/12 text-[#C7473B] dark:text-[#F08A80] border-[#C7473B]/30',
    medium: 'bg-[#D5851F]/14 text-[#9B5D0E] dark:text-[#F1AC4D] border-[#D5851F]/35',
    low: 'bg-[#87A96B]/18 text-[#425831] dark:text-[#A6BE8F] border-[#87A96B]/35',
  };
  const labels: Record<RiskLevel, string> = {
    high: 'High Risk',
    medium: 'Medium Risk',
    low: 'Low Risk',
  };
  const Icon =
    level === 'high' ? ShieldAlert : level === 'medium' ? AlertTriangle : CheckCircle2;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-medium ${
        size === 'sm' ? 'px-2.5 py-0.5 text-xs' : 'px-3 py-1 text-xs'
      } ${styles[level]}`}
    >
      <Icon className={size === 'sm' ? 'h-3 w-3' : 'h-3.5 w-3.5'} />
      <span>{labels[level]}</span>
    </span>
  );
};

export const CategoryBadge: React.FC<{ category: string }> = ({ category }) => {
  const isUnclassified = category.startsWith('Unclassified');
  const isClean = category === 'No Clear Fraud Indicators';
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1 text-xs font-semibold tracking-tight ${
        isClean
          ? 'border-[#87A96B]/40 bg-[#DCE5D2]/70 text-[#304024] dark:bg-[#87A96B]/15 dark:text-[#C5D5B4]'
          : isUnclassified
            ? 'border-[#D5851F]/40 bg-[#D5851F]/10 text-[#8B530B] dark:text-[#F1AC4D]'
            : 'border-[#5A3E2B]/25 bg-[#EAE2D3] text-[#5A3E2B] dark:border-[#D8C7AE]/20 dark:bg-[#352419]/60 dark:text-[#EAE2D3]'
      }`}
    >
      {category}
    </span>
  );
};
