import React from 'react';

export const SkeletonCard: React.FC<{ lines?: number }> = ({ lines = 3 }) => (
  <div className="editorial-card animate-pulse p-6">
    <div className="h-4 w-1/3 rounded bg-[var(--bg-cream)]" />
    <div className="mt-4 space-y-2.5">
      {Array.from({ length: lines }).map((_, idx) => (
        <div
          key={idx}
          className="h-3 rounded bg-[var(--bg-cream)]"
          style={{ width: `${92 - idx * 14}%` }}
        />
      ))}
    </div>
  </div>
);
