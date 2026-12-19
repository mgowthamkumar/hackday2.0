import React, { useState } from 'react';
import { Globe2, Sparkles } from 'lucide-react';
import { detectLanguage, normalizeTanglishText } from '../services/analysisService';
import { useAppStore } from '../stores/appStore';

const ROADMAP = [
  { language: 'English', script: 'Latin', status: 'Supported' },
  { language: 'Tamil', script: 'Tamil script (தமிழ்)', status: 'Supported' },
  { language: 'Tanglish', script: 'Tamil in Latin / mixed script', status: 'Supported' },
  { language: 'Hindi', script: 'Devanagari (हिन्दी)', status: 'Planned' },
  { language: 'Telugu', script: 'Telugu script (తెలుగు)', status: 'Planned' },
  { language: 'Malayalam', script: 'Malayalam script (മലയാളം)', status: 'Planned' },
  { language: 'Kannada', script: 'Kannada script (ಕನ್ನಡ)', status: 'Planned' },
];

export const LanguageCentrePage: React.FC = () => {
  const { langPrefs, setLangPrefs, pushToast } = useAppStore();
  const [sampleText, setSampleText] = useState(
    'Ungal loan approve aagiduchu. OTP share pannunga udane.'
  );

  const detected = detectLanguage(sampleText || ' ');
  const normalized = normalizeTanglishText(sampleText);
  const totalChars = Math.max(1, detected.tamil_chars + detected.latin_chars);
  const tamilPct = Math.round((detected.tamil_chars / totalChars) * 100);
  const latinPct = 100 - tamilPct;

  return (
    <div className="space-y-6">
      <section>
        <div className="inline-flex items-center gap-1.5 rounded-full bg-[#DCE5D2] px-3 py-1 font-technical text-[11px] font-medium text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
          <Globe2 className="h-3 w-3" />
          <span>Regional NLP Pipeline</span>
        </div>
        <h1 className="mt-2.5 font-editorial text-3xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
          Regional Language Centre
        </h1>
        <p className="mt-1 text-sm text-[var(--text-muted)]">
          Configure your preferred language and explore how LoanShield AI detects English, Tamil,
          Tanglish, and mixed-script messages on-device.
        </p>
      </section>

      {/* Language Preferences */}
      <section className="editorial-card p-6">
        <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
          Language Preferences
        </h2>
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="lc-interface" className="block text-xs font-semibold">
              Interface Language
            </label>
            <select
              id="lc-interface"
              value={langPrefs.interface}
              onChange={(e) => {
                setLangPrefs({ interface: e.target.value as 'english' | 'tamil' });
                pushToast('Interface language preference saved locally.', 'success');
              }}
              className="mt-1.5 w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-sm"
            >
              <option value="english">English</option>
              <option value="tamil">Tamil (தமிழ்)</option>
            </select>
          </div>

          <div>
            <label htmlFor="lc-explanation" className="block text-xs font-semibold">
              Preferred Fraud Explanation Language
            </label>
            <select
              id="lc-explanation"
              value={langPrefs.explanation}
              onChange={(e) => {
                setLangPrefs({
                  explanation: e.target.value as 'english' | 'tamil' | 'tanglish',
                });
                pushToast('Explanation language preference saved locally.', 'success');
              }}
              className="mt-1.5 w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-sm"
            >
              <option value="english">English</option>
              <option value="tamil">Tamil (தமிழ்)</option>
              <option value="tanglish">Tanglish</option>
            </select>
          </div>
        </div>
      </section>

      {/* Live Script Detection & Tanglish Normalization Demo */}
      <section className="editorial-card p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
              Language Detection &amp; Tanglish Normalization Demo
            </h2>
            <p className="mt-0.5 text-xs text-[var(--text-muted)]">
              Edit or click a preset to inspect live script ratios and non-destructive Tanglish
              token mapping.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {[
              ['English', 'Pay ₹999 processing fee now to release your loan.'],
              ['Tamil', 'உடனடி கடன் பெற ₹750 கட்டணம் இன்று செலுத்தவும்.'],
              ['Tanglish', 'Ungal loan approve aagiduchu. OTP share pannunga udane.'],
              ['Mixed', 'வணக்கம்! Instant ₹2 lakh loan approved. Click link udane.'],
            ].map(([label, text]) => (
              <button
                key={label}
                type="button"
                onClick={() => setSampleText(text)}
                className="rounded-lg bg-[var(--bg-cream)] px-2.5 py-1 text-xs font-medium hover:bg-[#DCE5D2] dark:hover:bg-[#87A96B]/20"
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <textarea
          value={sampleText}
          onChange={(e) => setSampleText(e.target.value)}
          rows={3}
          className="mt-4 w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5 text-sm focus:border-[#87A96B] focus:outline-none"
        />

        <div className="mt-4 grid gap-4 md:grid-cols-3">
          <div className="rounded-xl bg-[var(--bg-canvas)] p-4">
            <div className="font-technical text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
              Detected Classification
            </div>
            <div className="mt-1 text-sm font-semibold">{detected.label}</div>
            <div className="mt-1 font-technical text-xs text-[var(--text-muted)]">
              Confidence:{' '}
              {detected.confidence != null ? `${Math.round(detected.confidence * 100)}%` : '—'}
            </div>
          </div>

          <div className="rounded-xl bg-[var(--bg-canvas)] p-4">
            <div className="font-technical text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
              Script Composition
            </div>
            <div className="mt-1 font-technical text-xs">
              Tamil: {detected.tamil_chars} chars ({tamilPct}%) · Latin: {detected.latin_chars}{' '}
              chars ({latinPct}%)
            </div>
            <div className="mt-2 flex h-2 overflow-hidden rounded-full bg-[var(--bg-cream)]">
              <div className="bg-[#87A96B]" style={{ width: `${tamilPct}%` }} />
              <div className="bg-[#5A3E2B]" style={{ width: `${latinPct}%` }} />
            </div>
          </div>

          <div className="rounded-xl bg-[var(--bg-canvas)] p-4">
            <div className="flex items-center gap-1 font-technical text-[10px] uppercase tracking-wider text-[#D5851F]">
              <Sparkles className="h-3 w-3" />
              Tanglish Normalization View
            </div>
            <p className="mt-1 text-xs leading-relaxed text-[var(--text-ink)]">
              {normalized || '—'}
            </p>
          </div>
        </div>
      </section>

      {/* Regional Explanations + Future Roadmap */}
      <section className="grid gap-6 lg:grid-cols-12">
        <div className="editorial-card-cream p-6 lg:col-span-5">
          <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
            Regional Fraud Safety Note
          </h2>
          <div className="mt-4 space-y-4 text-sm">
            <div>
              <div className="font-technical text-[11px] font-semibold uppercase text-[#87A96B]">
                English
              </div>
              <p className="mt-1 text-xs leading-relaxed text-[var(--text-muted)]">
                Never pay an advance fee or share an OTP to release a loan. Always verify the lender
                through official RBI-regulated sources.
              </p>
            </div>
            <div>
              <div className="font-technical text-[11px] font-semibold uppercase text-[#5A3E2B] dark:text-[#D8C7AE]">
                தமிழ் (Tamil)
              </div>
              <p className="mt-1 text-xs leading-relaxed text-[var(--text-muted)]">
                கடன் வழங்கும் முன் பணம் அல்லது OTP பகிர வேண்டாம். வழங்குநரை அதிகாரப்பூர்வ
                ஆதாரங்கள் மூலம் சரிபார்க்கவும்.
              </p>
            </div>
          </div>
        </div>

        <div className="editorial-card p-6 lg:col-span-7">
          <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
            Language Support Roadmap
          </h2>
          <p className="mt-1 text-xs text-[var(--text-muted)]">
            The modular tokenizer and bilingual template architecture are prepared for expansion
            across Indian regional languages.
          </p>
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--border-subtle)] font-technical text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  <th className="pb-2">Language</th>
                  <th className="pb-2">Script / Input</th>
                  <th className="pb-2 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {ROADMAP.map((row) => (
                  <tr key={row.language}>
                    <td className="py-2.5 font-semibold">{row.language}</td>
                    <td className="py-2.5 text-[var(--text-muted)]">{row.script}</td>
                    <td className="py-2.5 text-right">
                      <span
                        className={`rounded-full px-2.5 py-0.5 font-technical text-[10px] font-medium ${
                          row.status === 'Supported'
                            ? 'bg-[#DCE5D2] text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]'
                            : 'bg-[var(--bg-cream)] text-[var(--text-muted)]'
                        }`}
                      >
                        {row.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  );
};
