import React from 'react';
import { motion } from 'framer-motion';
import { RiskLevel } from '../../types/analysis';

interface ScoreGaugeProps {
  score: number;
  level: RiskLevel;
  size?: number;
}

export const ScoreGauge: React.FC<ScoreGaugeProps> = ({ score, level, size = 152 }) => {
  const strokeWidth = 12;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const targetOffset = circumference * (1 - clamped / 100);

  const strokeColor =
    level === 'high' ? '#C7473B' : level === 'medium' ? '#D5851F' : '#87A96B';

  return (
    <div
      className="relative inline-flex items-center justify-center"
      style={{ width: size, height: size }}
    >
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="var(--bg-cream)"
          strokeWidth={strokeWidth}
        />
        <motion.circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          initial={{ strokeDashoffset: circumference }}
          animate={{ strokeDashoffset: targetOffset }}
          transition={{ duration: 0.9, ease: [0.22, 1, 0.36, 1] }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-technical text-3xl font-semibold tracking-tight text-[var(--text-ink)]">
          {clamped}
        </span>
        <span className="font-technical text-xs uppercase tracking-wider text-[var(--text-muted)]">
          / 100
        </span>
      </div>
    </div>
  );
};
