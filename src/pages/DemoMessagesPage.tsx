import React, { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  Eye,
  FlaskConical,
  LogIn,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import { useTranslation } from '../i18n/useTranslation';
import { ScoreGauge } from '../components/ui/ScoreGauge';
import {
  mapClassificationToRiskLevel,
  RealMessageClassBadge,
} from '../components/realMessages/RealMessagesPanels';
import type { RealMessageClassification } from '../integrations/realMessagesIntegration';

type DemoFilter = 'ALL' | RealMessageClassification;

interface DemoSampleMessage {
  id: string;
  sender: string;
  languageLabel: string;
  receivedLabel: string;
  classification: RealMessageClassification;
  riskScore: number;
  categoryLabel: string;
  body: string;
  reasons: string[];
  recommendedActions: string[];
}

const DEMO_SAMPLE_MESSAGES: DemoSampleMessage[] = [
  {
    id: 'demo-1',
    sender: 'DEMO-LNFAST',
    languageLabel: 'English',
    receivedLabel: 'Sample #1 · English',
    classification: 'SPAM',
    riskScore: 92,
    categoryLabel: 'Advance Fee Loan Scam',
    body: '[SAMPLE] Congratulations! Your Rs 5,00,000 instant loan is pre-approved. Pay Rs 1,499 processing fee today via UPI to unlock immediate transfer.',
    reasons: [
      'Requests an upfront processing fee before disbursing a loan.',
      'Uses urgent approval wording to discourage verification.',
    ],
    recommendedActions: [
      'Do not pay any upfront fee or transfer money via UPI.',
      'Verify loan offers only inside your bank’s official app or branch.',
    ],
  },
  {
    id: 'demo-2',
    sender: 'DEMO-KYCALT',
    languageLabel: 'English',
    receivedLabel: 'Sample #2 · English',
    classification: 'SPAM',
    riskScore: 88,
    categoryLabel: 'OTP / Phishing Link',
    body: '[SAMPLE] Alert: Your loan KYC expires in 2 hours. Share your OTP and update details at https://kyc-verify-demo.example/update to avoid account freeze.',
    reasons: [
      'Requests an OTP or sensitive KYC credentials by SMS.',
      'Contains an unverified external link using urgency language.',
    ],
    recommendedActions: [
      'Never open unknown links or share OTP codes with anyone.',
      'Delete the message and check your loan status on the official lender portal.',
    ],
  },
  {
    id: 'demo-3',
    sender: 'DEMO-TMLOAN',
    languageLabel: 'Tamil',
    receivedLabel: 'Sample #3 · Tamil (தமிழ்)',
    classification: 'SUSPICIOUS',
    riskScore: 64,
    categoryLabel: 'Suspicious Loan Advertisement',
    body: '[SAMPLE] உடனடி கடன் ரூ.2,00,000! ஆவணம் எதுவும் தேவையில்லை. இன்று மாலைக்குள் WhatsApp-இல் தொடர்பு கொண்டு ஒப்புதல் பெறுங்கள்.',
    reasons: [
      'Promises instant approval with zero documentation.',
      'Directs communication to an unverified messaging channel.',
    ],
    recommendedActions: [
      'Check whether the lender is RBI-registered before responding.',
      'Avoid sending Aadhaar, PAN, or bank details over WhatsApp.',
    ],
  },
  {
    id: 'demo-4',
    sender: 'DEMO-TANGLS',
    languageLabel: 'Tanglish',
    receivedLabel: 'Sample #4 · Tanglish',
    classification: 'SUSPICIOUS',
    riskScore: 59,
    categoryLabel: 'Fake Loan Approval',
    body: '[SAMPLE] Sir unga personal loan 1 lakh approve aagiduchu. Verification complete panna callback number-ku immediate call pannunga.',
    reasons: [
      'Claims pre-approval from an unverified sender ID.',
      'Creates pressure for an immediate callback without official details.',
    ],
    recommendedActions: [
      'Do not share personal or banking details over an inbound callback.',
      'Confirm directly using your lender’s published customer-care number.',
    ],
  },
  {
    id: 'demo-5',
    sender: 'DEMO-HINBNK',
    languageLabel: 'Hindi',
    receivedLabel: 'Sample #5 · Hindi (हिन्दी)',
    classification: 'SAFE',
    riskScore: 12,
    categoryLabel: 'No Clear Fraud Indicators',
    body: '[SAMPLE] सूचना: आपके ऋण खाते की मासिक EMI 05 तारीख को देय है। कृपया अपने आधिकारिक बैंक ऐप के माध्यम से भुगतान स्थिति देखें।',
    reasons: [
      'No upfront fee, OTP request, or external phishing link detected.',
      'Directs the reader to check status inside the official bank app.',
    ],
    recommendedActions: [
      'Still confirm due dates directly in your official banking app.',
    ],
  },
  {
    id: 'demo-6',
    sender: 'DEMO-BANKIN',
    languageLabel: 'English',
    receivedLabel: 'Sample #6 · English',
    classification: 'SAFE',
    riskScore: 8,
    categoryLabel: 'No Clear Fraud Indicators',
    body: '[SAMPLE] Reminder: Your scheduled statement for Loan Account XXXX1234 is available in the official branch portal. No action is required.',
    reasons: [
      'No suspicious keywords, urgency threats, or clickable URLs present.',
    ],
    recommendedActions: [
      'Access statements by typing your bank’s official URL or opening its app directly.',
    ],
  },
  {
    id: 'demo-7',
    sender: 'DEMO-PENDING',
    languageLabel: 'English',
    receivedLabel: 'Sample #7 · Pending Example',
    classification: 'PENDING_ANALYSIS',
    riskScore: 50,
    categoryLabel: 'Needs Further Verification',
    body: '[SAMPLE] Your loan application reference #DEMO-0042 requires review. Please wait while analysis finishes — never assumed safe when pending.',
    reasons: [
      'Illustrative pending state: LoanShield never marks unanalyzed messages as SAFE.',
    ],
    recommendedActions: [
      'Wait for analysis to complete or verify directly with your lender.',
    ],
  },
];

export const DemoMessagesPage: React.FC = () => {
  const { t } = useTranslation();

  const [activeTab, setActiveTab] = useState<'messages' | 'analytics'>('messages');
  const [filter, setFilter] = useState<DemoFilter>('ALL');
  const [searchInput, setSearchInput] = useState('');
  const [selected, setSelected] = useState<DemoSampleMessage | null>(null);

  const counts = useMemo(() => {
    const map: Record<DemoFilter, number> = {
      ALL: DEMO_SAMPLE_MESSAGES.length,
      SAFE: 0,
      SUSPICIOUS: 0,
      SPAM: 0,
      PENDING_ANALYSIS: 0,
    };
    for (const msg of DEMO_SAMPLE_MESSAGES) {
      map[msg.classification] += 1;
    }
    return map;
  }, []);

  const filteredMessages = useMemo(() => {
    const q = searchInput.trim().toLowerCase();
    return DEMO_SAMPLE_MESSAGES.filter((msg) => {
      if (filter !== 'ALL' && msg.classification !== filter) return false;
      if (!q) return true;
      return (
        msg.sender.toLowerCase().includes(q) ||
        msg.body.toLowerCase().includes(q) ||
        msg.categoryLabel.toLowerCase().includes(q) ||
        msg.languageLabel.toLowerCase().includes(q)
      );
    });
  }, [filter, searchInput]);

  const avgScore = useMemo(() => {
    const total = DEMO_SAMPLE_MESSAGES.reduce((acc, m) => acc + m.riskScore, 0);
    return Math.round(total / DEMO_SAMPLE_MESSAGES.length);
  }, []);

  const filterChips: Array<{ key: DemoFilter; label: string; count: number }> = [
    { key: 'ALL', label: t.realMessages.filterAll, count: counts.ALL },
    { key: 'SAFE', label: t.realMessages.filterSafe, count: counts.SAFE },
    { key: 'SUSPICIOUS', label: t.realMessages.filterSuspicious, count: counts.SUSPICIOUS },
    { key: 'SPAM', label: t.realMessages.filterSpam, count: counts.SPAM },
    { key: 'PENDING_ANALYSIS', label: t.realMessages.filterPending, count: counts.PENDING_ANALYSIS },
  ];

  return (
    <div className="space-y-5">
      {/* Unmistakable Demo Mode Banner */}
      <section className="rounded-2xl border border-[#D5851F]/45 bg-[#D5851F]/12 p-4 text-xs text-[#704006] dark:bg-[#D5851F]/20 dark:text-[#F7E7CE]">
        <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
          <div className="flex items-start gap-2.5">
            <FlaskConical className="mt-0.5 h-4 w-4 shrink-0 text-[#D5851F]" />
            <div>
              <div className="font-bold">{t.demoMessages.bannerTitle}</div>
              <p className="mt-0.5 leading-relaxed">{t.demoMessages.bannerDesc}</p>
            </div>
          </div>
          <Link
            to="/login"
            state={{ from: '/real-messages' }}
            className="inline-flex min-h-[38px] shrink-0 items-center justify-center gap-1.5 rounded-xl bg-[#5A3E2B] px-3.5 py-1.5 text-xs font-semibold text-[#F8F6EF] transition hover:bg-[#473021]"
          >
            <LogIn className="h-3.5 w-3.5" />
            <span>{t.demoMessages.signInCta}</span>
          </Link>
        </div>
      </section>

      {/* Header */}
      <section>
        <span className="inline-flex items-center gap-1.5 rounded-full bg-[#DCE5D2] px-3.5 py-1.5 text-xs font-semibold text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
          <ShieldCheck className="h-3.5 w-3.5" />
          <span>{t.demoMessages.badge}</span>
        </span>
        <h1 className="mt-3 font-editorial text-3xl text-[#5A3E2B] dark:text-[#F8F6EF]">
          {t.demoMessages.heading}
        </h1>
        <p className="mt-1 text-base text-[var(--text-muted)]">{t.demoMessages.subheading}</p>
      </section>

      {/* Tabs */}
      <div
        role="tablist"
        className="inline-flex w-full rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1 sm:w-auto"
      >
        {(
          [
            { id: 'messages', label: t.realMessages.tabMessages },
            { id: 'analytics', label: t.realMessages.tabAnalytics },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            role="tab"
            type="button"
            aria-selected={activeTab === tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={`min-h-[40px] flex-1 rounded-xl px-4 py-1.5 text-xs font-semibold transition sm:flex-none ${
              activeTab === tab.id
                ? 'bg-[#DCE5D2] text-[#252A22] shadow-sm dark:bg-[#87A96B]/22 dark:text-[#F8F6EF]'
                : 'text-[var(--text-muted)] hover:text-[var(--text-ink)]'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeTab === 'analytics' ? (
        <section className="app-card space-y-4 p-6">
          <div>
            <h2 className="font-editorial text-2xl text-[#5A3E2B] dark:text-[#F8F6EF]">
              {t.demoMessages.analyticsTitle}
            </h2>
            <p className="mt-0.5 text-xs text-[var(--text-muted)]">
              {t.demoMessages.analyticsSubtitle}
            </p>
          </div>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
            {[
              { label: t.realMessages.totalMessages, value: counts.ALL, tone: 'text-[var(--text-ink)]' },
              { label: t.realMessages.safeMessages, value: counts.SAFE, tone: 'text-[#384C28] dark:text-[#A8C48E]' },
              { label: t.realMessages.suspiciousMessages, value: counts.SUSPICIOUS, tone: 'text-[#8F5309] dark:text-[#F1AC4D]' },
              { label: t.realMessages.spamMessages, value: counts.SPAM, tone: 'text-[#B5372C] dark:text-[#F28D83]' },
              { label: t.realMessages.pendingMessages, value: counts.PENDING_ANALYSIS, tone: 'text-[#5A3E2B] dark:text-[#E2D4C0]' },
              { label: t.realMessages.avgRiskScore, value: `${avgScore}/100`, tone: 'text-[var(--text-ink)]' },
            ].map((card) => (
              <div key={card.label} className="rounded-2xl bg-[var(--bg-canvas)] p-4">
                <div className="text-xs font-medium text-[var(--text-muted)]">{card.label}</div>
                <div className={`mt-1 font-technical text-2xl font-semibold ${card.tone}`}>
                  {card.value}
                </div>
              </div>
            ))}
          </div>
        </section>
      ) : (
        <div className="space-y-4">
          {/* Search & Filters */}
          <section className="app-card space-y-3 p-4">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--text-muted)]" />
              <input
                type="text"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder={t.demoMessages.searchPlaceholder}
                className="min-h-[42px] w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] py-2 pl-10 pr-3 text-sm focus:border-[#87A96B] focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap gap-2">
              {filterChips.map((chip) => (
                <button
                  key={chip.key}
                  type="button"
                  onClick={() => setFilter(chip.key)}
                  className={`inline-flex min-h-[34px] items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold transition ${
                    filter === chip.key
                      ? 'border-[#5A3E2B] bg-[#5A3E2B] text-[#F8F6EF]'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-muted)] hover:text-[var(--text-ink)]'
                  }`}
                >
                  <span>{chip.label}</span>
                  <span className="font-technical opacity-80">{chip.count}</span>
                </button>
              ))}
            </div>
          </section>

          {/* Sample Messages List */}
          {filteredMessages.length === 0 ? (
            <section className="app-card p-8 text-center text-sm text-[var(--text-muted)]">
              {t.realMessages.noMatchesDesc}
            </section>
          ) : (
            <section className="space-y-3">
              {filteredMessages.map((msg) => (
                <article
                  key={msg.id}
                  className="app-card flex flex-col justify-between gap-4 p-5 sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 flex-1 space-y-2">
                    <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--text-muted)]">
                      <span>{msg.receivedLabel}</span>
                      <span>·</span>
                      <span className="font-technical text-[var(--text-ink)]">
                        {t.realMessages.senderLabel}: {msg.sender}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <RealMessageClassBadge classification={msg.classification} />
                      <span className="rounded-lg bg-[var(--bg-cream)] px-2.5 py-1 font-technical text-xs font-semibold text-[var(--text-ink)]">
                        {t.realMessages.riskScoreLabel}: {msg.riskScore}/100
                      </span>
                      <span className="rounded-lg border border-[#D5851F]/35 bg-[#D5851F]/10 px-2 py-0.5 text-[11px] font-semibold text-[#8F5309] dark:text-[#F1AC4D]">
                        {t.demoMessages.sampleTag}
                      </span>
                    </div>
                    <p className="line-clamp-2 text-xs text-[var(--text-muted)]">{msg.body}</p>
                  </div>

                  <button
                    type="button"
                    onClick={() => setSelected(msg)}
                    className="inline-flex min-h-[42px] shrink-0 items-center justify-center gap-1.5 rounded-xl bg-[#87A96B] px-4 py-2 text-xs font-bold text-[#252A22] transition hover:bg-[#77995b]"
                  >
                    <Eye className="h-4 w-4" />
                    <span>{t.realMessages.viewDetailsBtn}</span>
                  </button>
                </article>
              ))}
            </section>
          )}
        </div>
      )}

      {/* Sample Detail Modal */}
      {selected && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="demo-detail-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-sm"
        >
          <div className="max-h-[90vh] w-full max-w-lg space-y-4 overflow-y-auto rounded-3xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-6 shadow-2xl">
            <div className="flex items-start justify-between gap-3">
              <div>
                <span className="inline-flex items-center gap-1 rounded-full border border-[#D5851F]/40 bg-[#D5851F]/12 px-2.5 py-0.5 text-[11px] font-semibold text-[#8F5309] dark:text-[#F1AC4D]">
                  {t.demoMessages.sampleTag}
                </span>
                <h2
                  id="demo-detail-title"
                  className="mt-2 font-editorial text-2xl text-[#5A3E2B] dark:text-[#F8F6EF]"
                >
                  {selected.categoryLabel}
                </h2>
                <p className="font-technical text-xs text-[var(--text-muted)]">
                  {t.realMessages.senderLabel}: {selected.sender} · {selected.languageLabel}
                </p>
              </div>
              <button
                type="button"
                aria-label={t.app.close}
                onClick={() => setSelected(null)}
                className="rounded-xl border border-[var(--border-subtle)] p-2 text-[var(--text-muted)] hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex flex-col items-center gap-3 rounded-2xl bg-[var(--bg-canvas)] p-4 sm:flex-row sm:justify-around">
              <ScoreGauge
                score={selected.riskScore}
                level={mapClassificationToRiskLevel(selected.classification)}
                size={128}
              />
              <div className="space-y-2 text-center sm:text-left">
                <RealMessageClassBadge classification={selected.classification} />
                <p className="max-w-xs text-xs text-[var(--text-muted)]">
                  {t.demoMessages.modalDisclaimer}
                </p>
              </div>
            </div>

            <div className="space-y-1.5 rounded-2xl bg-[var(--bg-cream)]/60 p-4">
              <div className="text-xs font-semibold text-[var(--text-ink)]">
                {t.realMessages.messageBodyLabel}
              </div>
              <p className="whitespace-pre-wrap text-sm leading-relaxed text-[var(--text-ink)]">
                {selected.body}
              </p>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-[var(--text-ink)]">
                {t.realMessages.reasonsLabel}
              </div>
              <ul className="space-y-1 text-xs text-[var(--text-muted)]">
                {selected.reasons.map((r) => (
                  <li key={r} className="flex items-start gap-2">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#D5851F]" />
                    <span>{r}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-[var(--text-ink)]">
                {t.realMessages.actionsLabel}
              </div>
              <ul className="space-y-1 text-xs text-[var(--text-muted)]">
                {selected.recommendedActions.map((a) => (
                  <li key={a} className="flex items-start gap-2">
                    <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#87A96B]" />
                    <span>{a}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="flex justify-end pt-1">
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="min-h-[42px] rounded-xl bg-[#5A3E2B] px-5 py-2 text-xs font-semibold text-[#F8F6EF] hover:bg-[#473021]"
              >
                {t.app.close}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
