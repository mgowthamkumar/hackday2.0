import React from 'react';
import { Link } from 'react-router-dom';
import {
  BadgeIndianRupee,
  CheckCircle2,
  KeyRound,
  Link2,
  ScanSearch,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { useTranslation } from '../i18n/useTranslation';

const TOPIC_ICONS = [Sparkles, BadgeIndianRupee, KeyRound, ShieldAlert, Link2];

export const LearnPage: React.FC = () => {
  const { t } = useTranslation();

  return (
    <div className="space-y-6">
      <section>
        <h1 className="text-2xl font-bold tracking-tight text-[var(--text-ink)] sm:text-3xl">
          {t.learn.title}
        </h1>
        <p className="mt-1.5 text-sm leading-relaxed text-[var(--text-muted)] sm:text-base">
          {t.learn.subtitle}
        </p>
      </section>

      <section className="grid gap-4">
        {t.learn.topics.map((topic, idx) => {
          const Icon = TOPIC_ICONS[idx % TOPIC_ICONS.length];
          return (
            <article key={topic.id} className="app-card p-5 sm:p-6">
              <div className="flex items-start gap-4">
                <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300">
                  <Icon className="h-6 w-6" />
                </div>
                <div className="min-w-0 flex-1 space-y-3">
                  <h2 className="text-lg font-bold text-[var(--text-ink)]">{topic.title}</h2>
                  <p className="text-sm leading-relaxed text-[var(--text-ink)] sm:text-base">
                    {topic.summary}
                  </p>

                  <div className="rounded-xl border border-amber-200 bg-amber-50 p-3.5 dark:border-amber-800/50 dark:bg-amber-950/40">
                    <div className="text-xs font-bold uppercase tracking-wide text-amber-800 dark:text-amber-300">
                      {t.learn.exampleLabel}
                    </div>
                    <p className="mt-1 text-sm font-medium text-[var(--text-ink)]">
                      {topic.example}
                    </p>
                  </div>

                  <div className="flex items-start gap-2.5 rounded-xl border border-emerald-200 bg-emerald-50 p-3.5 dark:border-emerald-800/50 dark:bg-emerald-950/40">
                    <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                    <div className="text-sm">
                      <span className="font-bold">{t.learn.tipLabel}: </span>
                      <span>{topic.tip}</span>
                    </div>
                  </div>
                </div>
              </div>
            </article>
          );
        })}
      </section>

      <section className="app-card-cream flex flex-col items-center justify-between gap-4 p-6 text-center sm:flex-row sm:text-left">
        <div>
          <h2 className="text-lg font-bold text-[var(--text-ink)]">{t.home.heading}</h2>
        </div>
        <Link
          to="/scanner"
          className="inline-flex min-h-[48px] shrink-0 items-center gap-2 rounded-xl bg-blue-600 px-6 py-3 text-sm font-bold text-white hover:bg-blue-700"
        >
          <ScanSearch className="h-4 w-4" />
          <span>{t.learn.tryScannerBtn}</span>
        </Link>
      </section>
    </div>
  );
};
