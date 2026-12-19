import React, { useEffect, useState } from 'react';
import { BookOpen, CheckCircle2, ChevronDown, HelpCircle, RotateCcw, ShieldAlert } from 'lucide-react';
import { STORAGE_KEYS } from '../services/storageService';

interface AwarenessTopic {
  id: string;
  title: string;
  explanationEn: string;
  explanationTa: string;
  exampleEn: string;
  exampleTa: string;
  warnings: { en: string; ta: string }[];
  prevention: { en: string; ta: string }[];
}

const TOPICS: AwarenessTopic[] = [
  {
    id: 'advance-fee',
    title: '1. Advance-Fee Loan Scams',
    explanationEn:
      'Scammers demand a "processing", "GST", or "release" fee before disbursing a promised loan. Once paid, the loan never arrives.',
    explanationTa:
      'கடன் வழங்குவதற்கு முன் "செயல்பாட்டு கட்டணம்", "GST" அல்லது "வெளியேற்று கட்டணம்" செலுத்தக் கேட்கும் மோசடி.',
    exampleEn: '“Your ₹3,00,000 loan is approved. Pay ₹1,299 processing charge via UPI to release funds.”',
    exampleTa: '“உங்கள் ₹3,00,000 கடன் அனுமதிக்கப்பட்டது. பணத்தைப் பெற ₹1,299 கட்டணம் செலுத்தவும்.”',
    warnings: [
      { en: 'Requests payment before disbursement.', ta: 'பணம் வழங்கும் முன் கட்டணம் கேட்கிறது.' },
      { en: 'Uses vague fee labels like "file release".', ta: '"வெளியேற்று கட்டணம்" போன்ற தெளிவற்ற பெயர்கள்.' },
    ],
    prevention: [
      { en: 'Never pay upfront charges to receive a loan.', ta: 'கடன் பெற முன்பணம் செலுத்த வேண்டாம்.' },
      { en: 'Verify the lender on official RBI portals.', ta: 'RBI அதிகாரப்பூர்வ தளத்தில் சரிபார்க்கவும்.' },
    ],
  },
  {
    id: 'fake-approval',
    title: '2. Fake Loan Approval',
    explanationEn:
      'Unsolicited messages claim you have guaranteed or instant pre-approval for a large amount without credit checks.',
    explanationTa:
      'எந்த சரிபார்ப்பும் இல்லாமல் உடனடி மற்றும் உறுதியான பெரிய கடன் அனுமதி கிடைத்துவிட்டதாகக் கூறும் போலிச் செய்திகள்.',
    exampleEn: '“Instant ₹5,00,000 loan guaranteed in 5 minutes! No CIBIL needed.”',
    exampleTa: '“5 நிமிடங்களில் ₹5,00,000 உடனடி கடன் உறுதி! CIBIL தேவையில்லை.”',
    warnings: [
      { en: 'Promises guaranteed approval regardless of credit.', ta: 'உறுதியான அனுமதி என வாக்குறுதி.' },
      { en: 'Creates artificial urgency ("today only").', ta: '"இன்று மட்டுமே" என்ற நேர அழுத்தம்.' },
    ],
    prevention: [
      { en: 'Real underwriting requires verification.', ta: 'உண்மையான கடனுக்கு சரிபார்ப்பு கட்டாயம்.' },
      { en: 'Check terms directly on official lender apps.', ta: 'அதிகாரப்பூர்வ ஆப்பில் விவரங்களைப் பார்க்கவும்.' },
    ],
  },
  {
    id: 'otp-theft',
    title: '3. OTP & PIN Harvesting',
    explanationEn:
      'Attackers claim your bank account or loan KYC needs an OTP or PIN to verify or avoid blocking.',
    explanationTa:
      'வங்கி கணக்கு தடை செய்யப்படும் எனப் பயமுறுத்தி OTP அல்லது PIN கேட்கும் மோசடி.',
    exampleEn: '“Ungal loan approve aagiduchu. OTP share pannunga udane.”',
    exampleTa: '“உங்கள் கணக்கு தடை செய்யப்படும். பாதுகாக்க OTP-ஐப் பகிரவும்.”',
    warnings: [
      { en: 'Asks for OTP, UPI PIN, ATM PIN, or CVV.', ta: 'OTP, PIN அல்லது CVV கேட்கிறது.' },
      { en: 'Threatens immediate account suspension.', ta: 'உடனடி கணக்கு முடக்கம் என மிரட்டுகிறது.' },
    ],
    prevention: [
      { en: 'Never share OTPs or PINs with anyone.', ta: 'யாரிடமும் OTP அல்லது PIN பகிர வேண்டாம்.' },
      { en: 'Call your bank’s official helpline directly.', ta: 'வங்கியின் அதிகாரப்பூர்வ எண்ணில் தொடர்பு கொள்ளவும்.' },
    ],
  },
  {
    id: 'identity-theft',
    title: '4. Identity Theft',
    explanationEn:
      'Collecting Aadhaar, PAN, selfies, or bank statements over chat allows fraudsters to open accounts or take loans in your name.',
    explanationTa:
      'ஆதார், PAN மற்றும் வங்கி ஆவணங்களைப் பெற்று உங்கள் பெயரில் தவறாகப் பயன்படுத்தும் அடையாளத் திருட்டு.',
    exampleEn: '“Send your Aadhaar, PAN photo, and bank statement on WhatsApp for instant verification.”',
    exampleTa: '“சரிபார்ப்புக்காக வாட்ஸ்அப்பில் உங்கள் ஆதார், PAN மற்றும் வங்கி அறிக்கையை அனுப்பவும்.”',
    warnings: [
      { en: 'Requests sensitive IDs on personal chat numbers.', ta: 'தனிப்பட்ட வாட்ஸ்அப் எண்களில் ஆவணங்கள் கேட்கிறது.' },
    ],
    prevention: [
      { en: 'Upload KYC only inside verified lender portals.', ta: 'சரிபார்க்கப்பட்ட அதிகாரப்பூர்வ தளங்களில் மட்டுமே KYC வழங்கவும்.' },
    ],
  },
  {
    id: 'fake-apps',
    title: '5. Fake Financial Applications',
    explanationEn:
      'Unverified APK links ask you to install predatory loan apps that harvest contacts and gallery photos.',
    explanationTa:
      'தெரியாத APK இணைப்புகள் மூலம் போலி கடன் செயலிகளை நிறுவச் சொல்லி தனிப்பட்ட தரவைத் திருடும் ஆபத்து.',
    exampleEn: '“Download our QuickCash.apk now to activate your ₹50,000 credit limit.”',
    exampleTa: '“₹50,000 கடன் வரம்பைப் பெற எங்கள் APK செயலியைப் பதிவிறக்கவும்.”',
    warnings: [
      { en: 'Distributes APK files outside official app stores.', ta: 'அதிகாரப்பூர்வ ஸ்டோருக்கு வெளியே APK வழங்குகிறது.' },
    ],
    prevention: [
      { en: 'Install financial apps only from verified stores and regulated NBFCs.', ta: 'அங்கீகரிக்கப்பட்ட ஆப் ஸ்டோர்களில் இருந்து மட்டுமே நிறுவவும்.' },
    ],
  },
  {
    id: 'suspicious-links',
    title: '6. Suspicious Phishing Links',
    explanationEn:
      'Shortened URLs or lookalike domains mimic banks to capture netbanking credentials or card details.',
    explanationTa:
      'வங்கிப் பெயரைப் போலத் தோன்றும் போலி இணைப்புகள் மூலம் உள்நுழைவுத் தகவல்களைத் திருடும் ஃபிஷிங்.',
    exampleEn: '“Claim loan refund here: http://sbi-loan-refund.tk/login”',
    exampleTa: '“கடன் தொகையைப் பெற கிளிக் செய்யவும்: http://sbi-loan-refund.tk/login”',
    warnings: [
      { en: 'Uses shortened links or unusual TLDs (.tk, .xyz).', ta: 'குறுக்கிய இணைப்புகள் அல்லது .tk/.xyz முகவரி.' },
    ],
    prevention: [
      { en: 'Inspect URLs safely in Link Inspector without clicking.', ta: 'கிளிக் செய்யாமல் Link Inspector மூலம் சரிபார்க்கவும்.' },
    ],
  },
  {
    id: 'impersonation',
    title: '7. Institutional Impersonation',
    explanationEn:
      'Messages pretend to come from RBI, government loan schemes, or major banks to gain immediate trust.',
    explanationTa:
      'RBI, அரசுத் திட்டம் அல்லது பெரிய வங்கி அதிகாரி போல நடித்து நம்பிக்கையைப் பெறும் மோசடி.',
    exampleEn: '“Official RBI notice: Pay verification deposit to unlock subsidized loan.”',
    exampleTa: '“அதிகாரப்பூர்வ RBI அறிவிப்பு: மானியக் கடன் பெற கட்டணம் செலுத்தவும்.”',
    warnings: [
      { en: 'Uses official-sounding titles alongside payment demands.', ta: 'அரசு/வங்கிப் பெயருடன் பணம் கேட்கிறது.' },
    ],
    prevention: [
      { en: 'RBI never collects fees or offers direct retail loans.', ta: 'RBI ஒருபோதும் கட்டணம் வசூலிப்பதில்லை.' },
    ],
  },
];

interface QuizItem {
  id: string;
  prompt: string;
  answer: 'scam' | 'verify';
  explain: string;
}

const QUIZ_ITEMS: QuizItem[] = [
  {
    id: 'q1',
    prompt: '“Congratulations! Pay ₹750 verification charge to release your ₹2,00,000 loan.”',
    answer: 'scam',
    explain: 'Demanding an upfront fee before disbursing funds is a classic advance-fee scam.',
  },
  {
    id: 'q2',
    prompt: '“Ungal loan approve aagiduchu. Share OTP to complete disbursement.”',
    answer: 'scam',
    explain: 'Legitimate lenders never ask for your OTP over chat or calls.',
  },
  {
    id: 'q3',
    prompt: '“Apply through our regulated bank’s official app or nearest branch. No upfront fee.”',
    answer: 'verify',
    explain: 'No upfront fee or OTP is requested, though you should still use the official app directly.',
  },
  {
    id: 'q4',
    prompt: '“Your account will be blocked in 15 mins. Update PAN at http://bank-kyc-help.tk”',
    answer: 'scam',
    explain: 'Combines artificial urgency, account threats, and a suspicious .tk lookalike link.',
  },
];

export const AwarenessPage: React.FC = () => {
  const [langView, setLangView] = useState<'both' | 'en' | 'ta'>('both');
  const [openTopic, setOpenTopic] = useState<string>('advance-fee');
  const [answers, setAnswers] = useState<Record<string, 'scam' | 'verify'>>({});
  const [progress, setProgress] = useState<{ answered: number; correct: number }>(() => {
    try {
      return JSON.parse(
        localStorage.getItem(STORAGE_KEYS.AWARENESS_PROGRESS) || '{"answered":0,"correct":0}'
      );
    } catch {
      return { answered: 0, correct: 0 };
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.AWARENESS_PROGRESS, JSON.stringify(progress));
    } catch {
      // ignore
    }
  }, [progress]);

  const handleAnswer = (item: QuizItem, choice: 'scam' | 'verify') => {
    if (answers[item.id]) return;
    setAnswers((prev) => ({ ...prev, [item.id]: choice }));
    setProgress((p) => ({
      answered: p.answered + 1,
      correct: p.correct + (choice === item.answer ? 1 : 0),
    }));
  };

  const resetQuiz = () => {
    setAnswers({});
    setProgress({ answered: 0, correct: 0 });
  };

  const accuracyPct = progress.answered
    ? Math.round((progress.correct / progress.answered) * 100)
    : 0;

  return (
    <div className="space-y-6">
      <section className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="inline-flex items-center gap-1.5 rounded-full bg-[#DCE5D2] px-3 py-1 font-technical text-[11px] font-medium text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
            <BookOpen className="h-3 w-3" />
            <span>Bilingual Financial Literacy</span>
          </div>
          <h1 className="mt-2.5 font-editorial text-3xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
            Fraud Awareness Centre
          </h1>
          <p className="mt-1 text-sm text-[var(--text-muted)]">
            Learn how loan scams operate in English and Tamil, and test your recognition skills.
          </p>
        </div>

        <div className="inline-flex rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1 text-xs">
          {([
            ['both', 'EN + தமிழ்'],
            ['en', 'English'],
            ['ta', 'தமிழ்'],
          ] as const).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setLangView(key)}
              className={`rounded-lg px-3 py-1.5 font-medium transition ${
                langView === key
                  ? 'bg-[#5A3E2B] text-[#F5F0E6]'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-ink)]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </section>

      {/* Educational Topics */}
      <section className="space-y-3">
        {TOPICS.map((topic) => {
          const isOpen = openTopic === topic.id;
          return (
            <div key={topic.id} className="editorial-card overflow-hidden">
              <button
                type="button"
                onClick={() => setOpenTopic(isOpen ? '' : topic.id)}
                className="flex w-full items-center justify-between px-6 py-4 text-left"
              >
                <span className="font-editorial text-lg font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
                  {topic.title}
                </span>
                <ChevronDown
                  className={`h-4 w-4 text-[var(--text-muted)] transition-transform ${
                    isOpen ? 'rotate-180' : ''
                  }`}
                />
              </button>

              {isOpen && (
                <div className="space-y-4 border-t border-[var(--border-subtle)] px-6 py-5">
                  <div className="grid gap-4 md:grid-cols-2">
                    {(langView === 'both' || langView === 'en') && (
                      <div>
                        <div className="font-technical text-[10px] uppercase tracking-wider text-[#87A96B]">
                          English Explanation
                        </div>
                        <p className="mt-1 text-sm leading-relaxed text-[var(--text-ink)]">
                          {topic.explanationEn}
                        </p>
                      </div>
                    )}
                    {(langView === 'both' || langView === 'ta') && (
                      <div>
                        <div className="font-technical text-[10px] uppercase tracking-wider text-[#5A3E2B] dark:text-[#D8C7AE]">
                          தமிழ் விளக்கம்
                        </div>
                        <p className="mt-1 text-sm leading-relaxed text-[var(--text-ink)]">
                          {topic.explanationTa}
                        </p>
                      </div>
                    )}
                  </div>

                  <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4">
                    <div className="font-technical text-[10px] uppercase tracking-wider text-[#D5851F]">
                      Synthetic Example (Fictional)
                    </div>
                    <p className="mt-1 text-xs font-medium text-[var(--text-ink)]">
                      {langView === 'ta' ? topic.exampleTa : topic.exampleEn}
                    </p>
                  </div>

                  <div className="grid gap-4 sm:grid-cols-2">
                    <div className="rounded-xl bg-[#C7473B]/8 p-4">
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-[#C7473B]">
                        <ShieldAlert className="h-4 w-4" />
                        Warning Signs
                      </div>
                      <ul className="mt-2 space-y-1.5 text-xs text-[var(--text-ink)]">
                        {topic.warnings.map((w, i) => (
                          <li key={i}>• {langView === 'ta' ? w.ta : w.en}</li>
                        ))}
                      </ul>
                    </div>

                    <div className="rounded-xl bg-[#87A96B]/12 p-4">
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-[#425831] dark:text-[#A6BE8F]">
                        <CheckCircle2 className="h-4 w-4" />
                        Safe Prevention
                      </div>
                      <ul className="mt-2 space-y-1.5 text-xs text-[var(--text-ink)]">
                        {topic.prevention.map((p, i) => (
                          <li key={i}>• {langView === 'ta' ? p.ta : p.en}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </section>

      {/* Interactive Scam Identification Quiz */}
      <section className="editorial-card p-6">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
          <div>
            <div className="flex items-center gap-2 font-technical text-xs uppercase tracking-wider text-[#87A96B]">
              <HelpCircle className="h-4 w-4" />
              Scam Identification Quiz
            </div>
            <h2 className="mt-1 font-editorial text-2xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
              Spot the Warning Signs
            </h2>
          </div>

          <div className="flex items-center gap-3">
            <div className="rounded-xl bg-[var(--bg-cream)] px-3.5 py-2 font-technical text-xs">
              Score: <strong>{progress.correct}/{progress.answered}</strong> ({accuracyPct}%)
            </div>
            <button
              type="button"
              onClick={resetQuiz}
              className="inline-flex items-center gap-1 rounded-xl border border-[var(--border-subtle)] px-3 py-2 text-xs font-medium hover:bg-[var(--bg-cream)]"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset
            </button>
          </div>
        </div>

        <div className="mt-5 grid gap-4 md:grid-cols-2">
          {QUIZ_ITEMS.map((item, idx) => {
            const chosen = answers[item.id];
            const isCorrect = chosen === item.answer;
            return (
              <div
                key={item.id}
                className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4"
              >
                <div className="font-technical text-[11px] text-[var(--text-muted)]">
                  Question {idx + 1}
                </div>
                <p className="mt-1.5 text-sm font-medium text-[var(--text-ink)]">{item.prompt}</p>

                <div className="mt-3 flex gap-2">
                  <button
                    type="button"
                    disabled={Boolean(chosen)}
                    onClick={() => handleAnswer(item, 'scam')}
                    className={`flex-1 rounded-xl border px-3 py-2 text-xs font-semibold transition ${
                      chosen === 'scam'
                        ? item.answer === 'scam'
                          ? 'border-[#87A96B] bg-[#DCE5D2] text-[#242B23]'
                          : 'border-[#C7473B] bg-[#C7473B]/15 text-[#C7473B]'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:bg-[var(--bg-cream)]'
                    }`}
                  >
                    Likely Scam
                  </button>
                  <button
                    type="button"
                    disabled={Boolean(chosen)}
                    onClick={() => handleAnswer(item, 'verify')}
                    className={`flex-1 rounded-xl border px-3 py-2 text-xs font-semibold transition ${
                      chosen === 'verify'
                        ? item.answer === 'verify'
                          ? 'border-[#87A96B] bg-[#DCE5D2] text-[#242B23]'
                          : 'border-[#C7473B] bg-[#C7473B]/15 text-[#C7473B]'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:bg-[var(--bg-cream)]'
                    }`}
                  >
                    Standard / Verify
                  </button>
                </div>

                {chosen && (
                  <p
                    className={`mt-3 rounded-lg p-2.5 text-xs ${
                      isCorrect
                        ? 'bg-[#87A96B]/15 text-[#304024] dark:text-[#C5D5B4]'
                        : 'bg-[#C7473B]/12 text-[#C7473B]'
                    }`}
                  >
                    <strong>{isCorrect ? 'Correct: ' : 'Note: '}</strong>
                    {item.explain}
                  </p>
                )}
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
};
