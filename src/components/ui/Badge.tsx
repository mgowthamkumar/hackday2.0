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
    high: 'bg-[#C7473B]/14 text-[#B5372C] dark:text-[#F28D83] border-[#C7473B]/35',
    medium: 'bg-[#D5851F]/16 text-[#8F5309] dark:text-[#F1AC4D] border-[#D5851F]/40',
    low: 'bg-[#87A96B]/20 text-[#384C28] dark:text-[#A8C48E] border-[#87A96B]/40',
  };

  const Icon =
    level === 'high' ? ShieldAlert : level === 'medium' ? AlertTriangle : CheckCircle2;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-semibold ${
        size === 'sm' ? 'px-3 py-1 text-xs' : 'px-3.5 py-1.5 text-sm'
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
    className={`inline-flex items-center rounded-xl border px-3 py-1 text-xs font-semibold ${
      isClean
        ? 'border-[#87A96B]/45 bg-[#DCE5D2]/80 text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]'
        : 'border-[#5A3E2B]/25 bg-[#EAE2D3] text-[#5A3E2B] dark:border-[#D8C7AE]/25 dark:bg-[#352419]/70 dark:text-[#F8F6EF]'
    }`}
  >
    {category}
  </span>
);
