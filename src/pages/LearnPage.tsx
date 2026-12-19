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

const TOPIC_ICONS = [
  Sparkles,
  BadgeIndianRupee,
  KeyRound,
  ShieldAlert,
  Link2,
];

export const LearnPage: React.FC = () => {
  const { t } = useTranslation();

  return (
    <div className="space-y-6">
      <section>
        <h1 className="font-editorial text-3xl text-[#5A3E2B] dark:text-[#F8F6EF]">
          {t.learn.title}
        </h1>
        <p className="mt-1.5 text-base leading-relaxed text-[var(--text-muted)]">
          {t.learn.subtitle}
        </p>
      </section>

      <section className="grid gap-4">
        {t.learn.topics.map((topic, idx) => {
          const Icon = TOPIC_ICONS[idx % TOPIC_ICONS.length];
          return (
            <article key={topic.id} className="app-card p-5 sm:p-6">
              <div className="flex items-start gap-4">
                <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl bg-[#EAE2D3] text-[#5A3E2B] dark:bg-[#352419] dark:text-[#E2D4C0]">
                  <Icon className="h-6 w-6" />
                </div>
                <div className="min-w-0 flex-1 space-y-3">
                  <h2 className="font-editorial text-xl text-[#5A3E2B] dark:text-[#F8F6EF]">
                    {topic.title}
                  </h2>
                  <p className="text-base leading-relaxed text-[var(--text-ink)]">
                    {topic.summary}
                  </p>

                  <div className="rounded-xl border border-[#D5851F]/35 bg-[#D5851F]/10 p-3.5">
                    <div className="text-xs font-bold uppercase tracking-wide text-[#8F5309] dark:text-[#F1AC4D]">
                      {t.learn.exampleLabel}
                    </div>
                    <p className="mt-1 text-sm font-medium text-[var(--text-ink)]">
                      {topic.example}
                    </p>
                  </div>

                  <div className="flex items-start gap-2.5 rounded-xl bg-[#DCE5D2]/60 p-3.5 dark:bg-[#87A96B]/15">
                    <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-[#425831] dark:text-[#A8C48E]" />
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
          <h2 className="font-editorial text-xl text-[#5A3E2B] dark:text-[#F8F6EF]">
            {t.home.heading}
          </h2>
        </div>
        <Link
          to="/scanner"
          className="inline-flex min-h-[48px] shrink-0 items-center gap-2 rounded-2xl bg-[#87A96B] px-6 py-3 text-sm font-bold text-[#252A22]"
        >
          <ScanSearch className="h-4 w-4" />
          <span>{t.learn.tryScannerBtn}</span>
        </Link>
      </section>
    </div>
  );
};
