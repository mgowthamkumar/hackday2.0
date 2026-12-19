import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import {
  ArrowRight,
  CheckCircle2,
  Cpu,
  EyeOff,
  Globe2,
  LayoutDashboard,
  Link2,
  Lock,
  Menu,
  Moon,
  ScanSearch,
  ShieldCheck,
  Sparkles,
  Sun,
  WifiOff,
  X,
} from 'lucide-react';
import { useAppStore } from '../stores/appStore';

interface HeroPreviewSample {
  id: string;
  label: string;
  lang: string;
  message: string;
  category: string;
  score: number;
  riskLabel: string;
  riskTone: 'high' | 'medium' | 'low';
  highlights: string[];
  explanationEn: string;
  explanationTa: string;
}

const PREVIEW_SAMPLES: HeroPreviewSample[] = [
  {
    id: 'en-fee',
    label: 'English · Advance Fee',
    lang: 'English',
    message:
      'Congratulations! Your ₹2 lakh loan is approved. Pay ₹999 processing charges immediately.',
    category: 'Advance Fee Loan Scam',
    score: 80,
    riskLabel: 'High Risk',
    riskTone: 'high',
    highlights: ['₹2 lakh loan', 'approved', 'Pay ₹999 processing charges', 'immediately'],
    explanationEn:
      'Requests an upfront processing payment before disbursement and creates immediate urgency.',
    explanationTa:
      'கடன் வழங்குவதற்கு முன் ₹999 கட்டணம் செலுத்த அவசரப்படுத்துகிறது. இது பொதுவான முன்பண மோசடி.',
  },
  {
    id: 'ta-otp',
    label: 'Tanglish · OTP Request',
    lang: 'Tanglish',
    message: 'Ungal loan approve aagiduchu. OTP share pannunga udane verify panna.',
    category: 'OTP Harvesting',
    score: 82,
    riskLabel: 'High Risk',
    riskTone: 'high',
    highlights: ['approve aagiduchu', 'OTP', 'share pannunga', 'udane'],
    explanationEn:
      'Asks you to share an OTP immediately after claiming loan approval. No lender needs your OTP.',
    explanationTa:
      'கடன் அனுமதி எனக் கூறி உடனே OTP பகிரக் கேட்கிறது. OTP-ஐ ஒருபோதும் பகிர வேண்டாம்.',
  },
  {
    id: 'safe-bank',
    label: 'English · Bank Notice',
    lang: 'English',
    message:
      'Our regulated bank offers personal loans at standard rates. Apply via our official app. No upfront fee.',
    category: 'No Clear Fraud Indicators',
    score: 0,
    riskLabel: 'Low Risk',
    riskTone: 'low',
    highlights: [],
    explanationEn:
      'No upfront fee or credential requests found. Still verify the official app independently.',
    explanationTa:
      'முன்பணம் அல்லது OTP கோரிக்கை இல்லை. இருப்பினும் அதிகாரப்பூர்வ ஆப் மூலம் சரிபார்க்கவும்.',
  },
];

export const LandingPage: React.FC = () => {
  const { theme, toggleTheme } = useAppStore();
  const [selectedPreview, setSelectedPreview] = useState<HeroPreviewSample>(PREVIEW_SAMPLES[0]);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-ink)] paper-grain">
      {/* Editorial Top Bar */}
      <header className="sticky top-0 z-40 border-b border-[var(--border-subtle)] bg-[var(--bg-canvas)]/90 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6">
          <Link to="/" className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#5A3E2B] text-[#F5F0E6] shadow-sm">
              <ShieldCheck className="h-5 w-5 text-[#87A96B]" />
            </div>
            <div>
              <div className="font-editorial text-lg font-bold leading-none text-[var(--text-ink)]">
                LoanShield AI
              </div>
              <div className="font-technical text-[10px] tracking-wider text-[var(--text-muted)]">
                DETECT BEFORE YOU TRUST
              </div>
            </div>
          </Link>

          <nav className="hidden items-center gap-7 text-sm font-medium text-[var(--text-muted)] md:flex">
            <a href="#how-it-works" className="transition hover:text-[var(--text-ink)]">
              How It Works
            </a>
            <a href="#features" className="transition hover:text-[var(--text-ink)]">
              Features
            </a>
            <a href="#languages" className="transition hover:text-[var(--text-ink)]">
              Languages
            </a>
            <a href="#privacy" className="transition hover:text-[var(--text-ink)]">
              Privacy
            </a>
          </nav>

          <div className="hidden items-center gap-2.5 md:flex">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle theme"
              className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2 text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)]"
            >
              {theme === 'light' ? (
                <Moon className="h-4 w-4" />
              ) : (
                <Sun className="h-4 w-4 text-[#D5851F]" />
              )}
            </button>
            <Link
              to="/dashboard"
              className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3.5 py-2 text-sm font-medium text-[var(--text-ink)] transition hover:bg-[var(--bg-cream)]"
            >
              Dashboard
            </Link>
            <Link
              to="/scanner"
              className="inline-flex items-center gap-1.5 rounded-xl bg-[#87A96B] px-4 py-2 text-sm font-semibold text-[#242B23] shadow-sm transition hover:bg-[#76985b]"
            >
              <ScanSearch className="h-4 w-4" />
              Scan Message
            </Link>
          </div>

          <div className="flex items-center gap-2 md:hidden">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle theme"
              className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2"
            >
              {theme === 'light' ? <Moon className="h-4 w-4" /> : <Sun className="h-4 w-4" />}
            </button>
            <button
              type="button"
              onClick={() => setMobileNavOpen(!mobileNavOpen)}
              aria-label="Toggle menu"
              className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2"
            >
              {mobileNavOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {mobileNavOpen && (
          <div className="border-t border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-4 md:hidden">
            <div className="flex flex-col gap-3 text-sm font-medium">
              <a href="#how-it-works" onClick={() => setMobileNavOpen(false)}>
                How It Works
              </a>
              <a href="#features" onClick={() => setMobileNavOpen(false)}>
                Features
              </a>
              <a href="#languages" onClick={() => setMobileNavOpen(false)}>
                Languages
              </a>
              <a href="#privacy" onClick={() => setMobileNavOpen(false)}>
                Privacy
              </a>
              <div className="flex gap-2 pt-2">
                <Link
                  to="/dashboard"
                  className="flex-1 rounded-xl border border-[var(--border-subtle)] py-2 text-center"
                >
                  Dashboard
                </Link>
                <Link
                  to="/scanner"
                  className="flex-1 rounded-xl bg-[#87A96B] py-2 text-center font-semibold text-[#242B23]"
                >
                  Scan Message
                </Link>
              </div>
            </div>
          </div>
        )}
      </header>

      {/* Hero Section */}
      <section className="mx-auto max-w-6xl px-4 pb-16 pt-12 sm:px-6 md:pb-24 md:pt-20">
        <div className="grid items-center gap-12 lg:grid-cols-12">
          <motion.div
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.5 }}
            className="lg:col-span-6"
          >
            <div className="inline-flex items-center gap-2 rounded-full border border-[#87A96B]/40 bg-[#DCE5D2]/70 px-3.5 py-1.5 text-xs font-semibold text-[#304024] dark:bg-[#87A96B]/15 dark:text-[#C5D5B4]">
              <Lock className="h-3.5 w-3.5" />
              <span>On-Device AI · English, Tamil &amp; Tanglish · Offline Ready</span>
            </div>

            <h1 className="mt-6 font-editorial text-4xl font-semibold leading-[1.1] tracking-tight text-[#5A3E2B] dark:text-[#F5F0E6] sm:text-5xl lg:text-[3.5rem]">
              Every Loan Offer Deserves a Second Look.
            </h1>

            <p className="mt-5 max-w-xl text-base leading-relaxed text-[var(--text-muted)] sm:text-lg">
              Understand suspicious loan messages before they put your financial safety at risk.
              Paste any SMS or WhatsApp offer — our local AI automatically identifies the fraud
              category, highlights warning phrases, and explains what to do next in plain language.
            </p>

            <div className="mt-8 flex flex-wrap items-center gap-3.5">
              <Link
                to="/scanner"
                className="inline-flex items-center gap-2 rounded-xl bg-[#87A96B] px-6 py-3.5 text-sm font-semibold text-[#242B23] shadow-editorial transition hover:-translate-y-0.5 hover:bg-[#76985b]"
              >
                <ScanSearch className="h-4 w-4" />
                <span>Scan Message</span>
                <ArrowRight className="h-4 w-4" />
              </Link>
              <a
                href="#features"
                className="inline-flex items-center gap-2 rounded-xl border border-[#5A3E2B]/25 bg-[var(--bg-surface)] px-6 py-3.5 text-sm font-semibold text-[#5A3E2B] transition hover:bg-[var(--bg-cream)] dark:border-[#D8C7AE]/25 dark:text-[#EAE2D3]"
              >
                <span>Explore Features</span>
              </a>
            </div>

            <div className="mt-8 grid grid-cols-3 gap-4 border-t border-[var(--border-subtle)] pt-6">
              <div>
                <div className="font-technical text-xs uppercase tracking-wider text-[var(--text-muted)]">
                  Processing
                </div>
                <div className="mt-1 text-sm font-semibold">100% On-Device</div>
              </div>
              <div>
                <div className="font-technical text-xs uppercase tracking-wider text-[var(--text-muted)]">
                  Languages
                </div>
                <div className="mt-1 text-sm font-semibold">EN · தமிழ் · Tanglish</div>
              </div>
              <div>
                <div className="font-technical text-xs uppercase tracking-wider text-[var(--text-muted)]">
                  Link Safety
                </div>
                <div className="mt-1 text-sm font-semibold">Never Opened</div>
              </div>
            </div>
          </motion.div>

          {/* Realistic Interactive Message Analysis Preview */}
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.55, delay: 0.1 }}
            className="lg:col-span-6"
          >
            <div className="editorial-card overflow-hidden p-5 sm:p-6">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] pb-4">
                <div>
                  <div className="font-technical text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                    Interactive Synthetic Preview
                  </div>
                  <div className="text-sm font-semibold text-[var(--text-ink)]">
                    Automatic Classification Engine
                  </div>
                </div>
                <span className="inline-flex items-center gap-1 rounded-full bg-[#DCE5D2]/80 px-2.5 py-1 font-technical text-[11px] font-medium text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
                  <Cpu className="h-3 w-3" />
                  Local Mode
                </span>
              </div>

              <div className="mt-4 flex flex-wrap gap-2">
                {PREVIEW_SAMPLES.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => setSelectedPreview(s)}
                    className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                      selectedPreview.id === s.id
                        ? 'bg-[#5A3E2B] text-[#F5F0E6]'
                        : 'bg-[var(--bg-cream)] text-[var(--text-muted)] hover:text-[var(--text-ink)]'
                    }`}
                  >
                    {s.label}
                  </button>
                ))}
              </div>

              <div className="mt-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4">
                <div className="flex items-center justify-between text-xs text-[var(--text-muted)]">
                  <span className="font-technical uppercase tracking-wider">Pasted Message</span>
                  <span className="font-technical">{selectedPreview.lang}</span>
                </div>
                <p className="mt-2 text-sm leading-relaxed text-[var(--text-ink)]">
                  “{selectedPreview.message}”
                </p>
              </div>

              <div className="mt-4 grid gap-3 sm:grid-cols-2">
                <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-cream)]/50 p-3.5">
                  <div className="font-technical text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                    Auto-Detected Category
                  </div>
                  <div className="mt-1 font-editorial text-base font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
                    {selectedPreview.category}
                  </div>
                </div>

                <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-cream)]/50 p-3.5">
                  <div className="font-technical text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                    Risk Score
                  </div>
                  <div className="mt-1 flex items-baseline justify-between">
                    <span
                      className={`font-technical text-xl font-semibold ${
                        selectedPreview.riskTone === 'high'
                          ? 'text-[#C7473B]'
                          : 'text-[#6E8F53]'
                      }`}
                    >
                      {selectedPreview.score}/100
                    </span>
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-xs font-semibold ${
                        selectedPreview.riskTone === 'high'
                          ? 'bg-[#C7473B]/15 text-[#C7473B]'
                          : 'bg-[#87A96B]/20 text-[#425831] dark:text-[#A6BE8F]'
                      }`}
                    >
                      {selectedPreview.riskLabel}
                    </span>
                  </div>
                </div>
              </div>

              <div className="mt-4 space-y-2 rounded-xl border border-[var(--border-subtle)] p-4 text-xs">
                <div className="font-semibold text-[var(--text-ink)]">
                  Plain-Language Explanation (EN &amp; தமிழ்)
                </div>
                <p className="leading-relaxed text-[var(--text-muted)]">
                  {selectedPreview.explanationEn}
                </p>
                <p className="leading-relaxed text-[#5A3E2B] dark:text-[#C5D5B4]">
                  {selectedPreview.explanationTa}
                </p>
              </div>

              <div className="mt-4 flex items-center justify-between pt-1">
                <span className="text-[11px] text-[var(--text-muted)]">
                  Synthetic demonstration example
                </span>
                <Link
                  to="/scanner"
                  className="inline-flex items-center gap-1 text-xs font-semibold text-[#5A3E2B] hover:underline dark:text-[#97B87B]"
                >
                  Analyse your own message
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </div>
            </div>
          </motion.div>
        </div>
      </section>

      {/* Privacy-first Flow Strip */}
      <section id="privacy" className="border-y border-[var(--border-subtle)] bg-[var(--bg-cream)]/60 py-14">
        <div className="mx-auto max-w-6xl px-4 sm:px-6">
          <div className="grid items-center gap-8 lg:grid-cols-12">
            <div className="lg:col-span-5">
              <div className="font-technical text-xs uppercase tracking-[0.16em] text-[#5A3E2B] dark:text-[#97B87B]">
                Privacy-First Architecture
              </div>
              <h2 className="mt-2 font-editorial text-3xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
                Your messages never leave your device.
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-[var(--text-muted)]">
                In the current client-side build, every check executes locally inside your browser.
                Original messages are never stored in history unless you explicitly opt in.
              </p>
              <Link
                to="/privacy"
                className="mt-4 inline-flex items-center gap-1.5 text-sm font-semibold text-[#5A3E2B] hover:underline dark:text-[#A6BE8F]"
              >
                Inspect Privacy Architecture
                <ArrowRight className="h-4 w-4" />
              </Link>
            </div>
            <div className="lg:col-span-7">
              <div className="grid gap-3 sm:grid-cols-4">
                {[
                  { step: '01', title: 'User Message', sub: 'Pasted locally' },
                  { step: '02', title: 'Local Processing', sub: 'Script & normalization' },
                  { step: '03', title: 'AI Detection', sub: 'On-device classification' },
                  { step: '04', title: 'Analysis Result', sub: 'Clear actions & Tamil' },
                ].map((node, i) => (
                  <div
                    key={node.step}
                    className="editorial-card relative p-4"
                  >
                    <div className="font-technical text-[11px] font-semibold text-[#87A96B]">
                      {node.step}
                    </div>
                    <div className="mt-1 text-sm font-semibold text-[var(--text-ink)]">
                      {node.title}
                    </div>
                    <div className="mt-0.5 text-xs text-[var(--text-muted)]">{node.sub}</div>
                    {i === 3 && (
                      <div className="mt-2 inline-flex items-center gap-1 text-[11px] font-medium text-[#425831] dark:text-[#A6BE8F]">
                        <CheckCircle2 className="h-3 w-3" /> Private
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* How It Works */}
      <section id="how-it-works" className="mx-auto max-w-6xl px-4 py-16 sm:px-6 md:py-20">
        <div className="max-w-2xl">
          <div className="font-technical text-xs uppercase tracking-[0.16em] text-[#87A96B]">
            How It Works
          </div>
          <h2 className="mt-2 font-editorial text-3xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6] sm:text-4xl">
            Three deliberate steps before you respond.
          </h2>
        </div>

        <div className="mt-10 grid gap-6 md:grid-cols-3">
          {[
            {
              num: '01',
              title: 'Paste the loan message',
              desc: 'Copy any SMS, WhatsApp forward, or loan offer in English, Tamil, or Tanglish. No category selection needed.',
            },
            {
              num: '02',
              title: 'Automatic AI classification',
              desc: 'The engine detects language, identifies the fraud category automatically, and inspects embedded URLs safely.',
            },
            {
              num: '03',
              title: 'Understand & verify safely',
              desc: 'Read plain-language English and Tamil explanations along with actionable next steps before taking any risk.',
            },
          ].map((item) => (
            <div key={item.num} className="editorial-card p-6">
              <div className="font-technical text-sm font-semibold text-[#D5851F]">{item.num}</div>
              <h3 className="mt-3 font-editorial text-xl font-semibold text-[var(--text-ink)]">
                {item.title}
              </h3>
              <p className="mt-2.5 text-sm leading-relaxed text-[var(--text-muted)]">{item.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Detection Features */}
      <section id="features" className="border-t border-[var(--border-subtle)] bg-[var(--bg-surface)]/50 py-16 md:py-20">
        <div className="mx-auto max-w-6xl px-4 sm:px-6">
          <div className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
            <div className="max-w-2xl">
              <div className="font-technical text-xs uppercase tracking-[0.16em] text-[#87A96B]">
                AI-Powered Detection
              </div>
              <h2 className="mt-2 font-editorial text-3xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6] sm:text-4xl">
                Crafted for clarity, not alarmism.
              </h2>
            </div>
            <Link
              to="/dashboard"
              className="inline-flex items-center gap-2 text-sm font-semibold text-[#5A3E2B] hover:underline dark:text-[#A6BE8F]"
            >
              <LayoutDashboard className="h-4 w-4" />
              Open Workspace Dashboard
            </Link>
          </div>

          <div className="mt-10 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
            {[
              {
                icon: Sparkles,
                title: 'Automatic Fraud Category',
                desc: 'Classifies Advance Fee Scams, OTP Harvesting, Fake Loan Approvals, Impersonation, and Phishing Links automatically.',
              },
              {
                icon: Globe2,
                title: 'Regional Language Native',
                desc: 'Handles Tamil Unicode, English, Tanglish, and mixed Tamil-English messages with bilingual explanations.',
              },
              {
                icon: Link2,
                title: 'Safe Link Inspector',
                desc: 'Parses URLs, flags shorteners, lookalike domains, and suspicious TLDs without ever opening or fetching the site.',
              },
              {
                icon: EyeOff,
                title: 'Consent-First History',
                desc: 'IndexedDB storage keeps reports local on your device and never retains original message text unless opted in.',
              },
              {
                icon: WifiOff,
                title: 'Offline Processing Ready',
                desc: 'Once loaded, scanning, language detection, and URL checks continue to operate cleanly without internet access.',
              },
              {
                icon: ShieldCheck,
                title: 'Honest Uncertainty',
                desc: 'Low risk is never presented as proof of legitimacy, and ambiguous inputs clearly recommend further verification.',
              },
            ].map((feat) => {
              const Icon = feat.icon;
              return (
                <div key={feat.title} className="editorial-card p-6 transition hover:-translate-y-0.5">
                  <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#DCE5D2] text-[#425831] dark:bg-[#87A96B]/20 dark:text-[#A6BE8F]">
                    <Icon className="h-5 w-5" />
                  </div>
                  <h3 className="mt-4 text-base font-semibold text-[var(--text-ink)]">
                    {feat.title}
                  </h3>
                  <p className="mt-2 text-sm leading-relaxed text-[var(--text-muted)]">
                    {feat.desc}
                  </p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Regional Language Showcase */}
      <section id="languages" className="mx-auto max-w-6xl px-4 py-16 sm:px-6 md:py-20">
        <div className="max-w-2xl">
          <div className="font-technical text-xs uppercase tracking-[0.16em] text-[#87A96B]">
            Regional Language Showcase
          </div>
          <h2 className="mt-2 font-editorial text-3xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
            Warnings in the language you read every day.
          </h2>
        </div>

        <div className="mt-8 grid gap-5 sm:grid-cols-2 lg:grid-cols-4">
          {[
            {
              lang: 'English',
              script: 'Latin script',
              sample: '“Pay ₹999 processing fee now to release your ₹5 lakh loan.”',
              status: 'Supported',
            },
            {
              lang: 'Tamil',
              script: 'தமிழ் எழுத்து',
              sample: '“உடனடி கடன் பெற செயல்பாட்டு கட்டணம் செலுத்தவும்.”',
              status: 'Supported',
            },
            {
              lang: 'Tanglish',
              script: 'Mixed Tamil–English',
              sample: '“Ungal loan approve aagiduchu. OTP share pannunga.”',
              status: 'Supported',
            },
            {
              lang: 'Expanding India',
              script: 'हिन्दी · తెలుగు · മലയാളം · ಕನ್ನಡ',
              sample: 'Architecture prepared for Hindi, Telugu, Malayalam, and Kannada.',
              status: 'Roadmap',
            },
          ].map((card) => (
            <div key={card.lang} className="editorial-card flex flex-col justify-between p-5">
              <div>
                <div className="flex items-center justify-between">
                  <span className="font-editorial text-lg font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
                    {card.lang}
                  </span>
                  <span
                    className={`rounded-full px-2.5 py-0.5 font-technical text-[10px] font-medium ${
                      card.status === 'Supported'
                        ? 'bg-[#DCE5D2] text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]'
                        : 'bg-[var(--bg-cream)] text-[var(--text-muted)]'
                    }`}
                  >
                    {card.status}
                  </span>
                </div>
                <div className="mt-1 font-technical text-xs text-[var(--text-muted)]">
                  {card.script}
                </div>
                <p className="mt-3 text-sm leading-relaxed text-[var(--text-ink)]">{card.sample}</p>
              </div>
              <Link
                to="/language-centre"
                className="mt-4 inline-flex items-center gap-1 text-xs font-semibold text-[#5A3E2B] hover:underline dark:text-[#A6BE8F]"
              >
                Try in Language Centre →
              </Link>
            </div>
          ))}
        </div>
      </section>

      {/* Offline & Safe Practices */}
      <section className="mx-auto max-w-6xl px-4 pb-16 sm:px-6">
        <div className="grid gap-6 md:grid-cols-2">
          <div className="editorial-card-cream p-7">
            <div className="flex items-center gap-2 font-technical text-xs uppercase tracking-wider text-[#5A3E2B] dark:text-[#D8C7AE]">
              <WifiOff className="h-4 w-4 text-[#D5851F]" />
              Offline Processing
            </div>
            <h3 className="mt-2 font-editorial text-2xl font-semibold text-[var(--text-ink)]">
              Protected even on weak connections.
            </h3>
            <p className="mt-2.5 text-sm leading-relaxed text-[var(--text-muted)]">
              Rural and semi-urban borrowers often receive scam SMS messages where connectivity is
              unreliable. Once LoanShield AI is loaded, analysis and URL inspection run locally
              with zero network dependency.
            </p>
            <Link
              to="/scanner"
              className="mt-5 inline-flex items-center gap-2 rounded-xl bg-[#5A3E2B] px-4 py-2.5 text-xs font-semibold text-[#F5F0E6] transition hover:bg-[#473021]"
            >
              Launch On-Device Scanner
            </Link>
          </div>

          <div className="editorial-card p-7">
            <div className="font-technical text-xs uppercase tracking-wider text-[#87A96B]">
              Safe Financial Practices
            </div>
            <h3 className="mt-2 font-editorial text-2xl font-semibold text-[var(--text-ink)]">
              Four habits that prevent loan fraud.
            </h3>
            <ul className="mt-4 space-y-2.5 text-sm text-[var(--text-muted)]">
              {[
                'Never pay an advance, processing, or GST fee to “release” a loan.',
                'Never share an OTP, UPI PIN, or banking password with any caller or chat.',
                'Verify lenders independently via the official RBI Sachet / regulated list.',
                'Never click shortened links or install APK files sent via WhatsApp.',
              ].map((tip) => (
                <li key={tip} className="flex items-start gap-2.5">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#87A96B]" />
                  <span>{tip}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-[var(--border-subtle)] bg-[var(--bg-surface)] py-12">
        <div className="mx-auto max-w-6xl px-4 sm:px-6">
          <div className="grid gap-8 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <div className="flex items-center gap-2">
                <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#5A3E2B] text-[#F5F0E6]">
                  <ShieldCheck className="h-4 w-4 text-[#87A96B]" />
                </div>
                <span className="font-editorial text-base font-bold">LoanShield AI</span>
              </div>
              <p className="mt-3 text-xs leading-relaxed text-[var(--text-muted)]">
                Detect Before You Trust. Privacy-first regional-language loan scam &amp; suspicious
                link analyzer.
              </p>
            </div>
            <div>
              <div className="font-technical text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Tools
              </div>
              <ul className="mt-3 space-y-2 text-sm">
                <li><Link to="/scanner" className="hover:underline">Message Scanner</Link></li>
                <li><Link to="/link-inspector" className="hover:underline">Link Inspector</Link></li>
                <li><Link to="/dashboard" className="hover:underline">Dashboard</Link></li>
                <li><Link to="/history" className="hover:underline">Detection History</Link></li>
              </ul>
            </div>
            <div>
              <div className="font-technical text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Knowledge &amp; Trust
              </div>
              <ul className="mt-3 space-y-2 text-sm">
                <li><Link to="/awareness" className="hover:underline">Fraud Awareness Centre</Link></li>
                <li><Link to="/language-centre" className="hover:underline">Regional Language Centre</Link></li>
                <li><Link to="/privacy" className="hover:underline">Privacy Centre</Link></li>
                <li><Link to="/evaluation" className="hover:underline">Model Evaluation</Link></li>
              </ul>
            </div>
            <div>
              <div className="font-technical text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Setup
              </div>
              <ul className="mt-3 space-y-2 text-sm">
                <li><Link to="/onboarding" className="hover:underline">Preferences Wizard</Link></li>
                <li><Link to="/settings" className="hover:underline">Settings &amp; Help</Link></li>
                <li><Link to="/login" className="hover:underline">Optional Sign In</Link></li>
                <li><Link to="/register" className="hover:underline">Create Account</Link></li>
              </ul>
            </div>
          </div>
          <div className="mt-10 flex flex-col items-start justify-between gap-2 border-t border-[var(--border-subtle)] pt-6 text-xs text-[var(--text-muted)] sm:flex-row sm:items-center">
            <span>© 2026 LoanShield AI · On-device financial safety project.</span>
            <span>Automated checks assist judgment and never replace independent verification.</span>
          </div>
        </div>
      </footer>
    </div>
  );
};
