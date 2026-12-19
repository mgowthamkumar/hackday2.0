import React from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react';
import { useAppStore } from '../../stores/appStore';

export const ToastContainer: React.FC = () => {
  const { toasts, dismissToast } = useAppStore();

  return (
    <div
      className="pointer-events-none fixed bottom-20 right-4 z-50 flex flex-col gap-2 md:bottom-6 md:right-6"
      aria-live="polite"
    >
      <AnimatePresence>
        {toasts.map((t) => {
          const Icon =
            t.type === 'success'
              ? CheckCircle2
              : t.type === 'error' || t.type === 'warning'
                ? AlertCircle
                : Info;
          const borderClass =
            t.type === 'success'
              ? 'border-[#87A96B]/50'
              : t.type === 'error'
                ? 'border-[#C7473B]/50'
                : t.type === 'warning'
                  ? 'border-[#D5851F]/50'
                  : 'border-[var(--border-subtle)]';

          return (
            <motion.div
              key={t.id}
              initial={{ opacity: 0, y: 12, scale: 0.96 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: 8, scale: 0.96 }}
              className={`editorial-card pointer-events-auto flex max-w-sm items-center gap-3 border px-4 py-3 text-sm shadow-editorial-lg ${borderClass}`}
            >
              <Icon
                className={`h-4 w-4 shrink-0 ${
                  t.type === 'success'
                    ? 'text-[#6E8F53]'
                    : t.type === 'error'
                      ? 'text-[#C7473B]'
                      : t.type === 'warning'
                        ? 'text-[#D5851F]'
                        : 'text-[#5A3E2B] dark:text-[#D8C7AE]'
                }`}
              />
              <span className="flex-1 text-[var(--text-ink)]">{t.message}</span>
              <button
                type="button"
                onClick={() => dismissToast(t.id)}
                aria-label="Dismiss notification"
                className="rounded p-1 text-[var(--text-muted)] hover:text-[var(--text-ink)]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </motion.div>
          );
        })}
      </AnimatePresence>
    </div>
  );
};
