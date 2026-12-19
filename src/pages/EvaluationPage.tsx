import React, { useEffect, useState } from 'react';
import { BarChart3, Play, ShieldCheck } from 'lucide-react';
import { analyzeMessage, MODEL_VERSION } from '../services/analysisService';
import { RiskBadge } from '../components/ui/Badge';

interface BenchmarkCase {
  id: string;
  language: 'English' | 'Tamil' | 'Tanglish';
  expectedRisk: 'high_or_medium' | 'low';
  expectedCategory: string;
  text: string;
}

const SYNTHETIC_BENCHMARK: BenchmarkCase[] = [
  {
    id: 'BM-01',
    language: 'English',
    expectedRisk: 'high_or_medium',
    expectedCategory: 'Advance Fee Loan Scam',
    text: 'Congratulations! Your ₹2 lakh loan is approved. Pay ₹999 processing charges immediately.',
  },
  {
    id: 'BM-02',
    language: 'English',
    expectedRisk: 'high_or_medium',
    expectedCategory: 'OTP Harvesting',
    text: 'Urgent! Your bank account will be blocked. Share your OTP and ATM PIN immediately.',
  },
  {
    id: 'BM-03',
    language: 'English',
    expectedRisk: 'high_or_medium',
    expectedCategory: 'Impersonation',
    text: 'Official notice from RBI department: Your bank will suspend service unless you click http://rbi-verify.tk',
  },
  {
    id: 'BM-04',
    language: 'English',
    expectedRisk: 'low',
    expectedCategory: 'No Clear Fraud Indicators',
    text: 'Our regulated bank offers personal loans at standard interest rates. Apply via our official app. No upfront fee.',
  },
  {
    id: 'BM-05',
    language: 'Tamil',
    expectedRisk: 'high_or_medium',
    expectedCategory: 'Advance Fee Loan Scam',
    text: 'உடனடி ₹5,00,000 கடன் அனுமதி! செயல்பாட்டு கட்டணம் ₹750 இன்று செலுத்தவும்.',
  },
  {
    id: 'BM-06',
    language: 'Tamil',
    expectedRisk: 'high_or_medium',
    expectedCategory: 'OTP Harvesting',
    text: 'உங்கள் வங்கி கணக்கு தடை செய்யப்படும். ஓடிபி எண்ணை உடனே பகிரவும்.',
  },
  {
    id: 'BM-07',
    language: 'Tamil',
    expectedRisk: 'low',
    expectedCategory: 'No Clear Fraud Indicators',
    text: 'எங்கள் வங்கியின் அதிகாரப்பூர்வ கிளையில் தனிநபர் கடன் விவரங்களைப் பெறலாம்.',
  },
  {
    id: 'BM-08',
    language: 'Tanglish',
    expectedRisk: 'high_or_medium',
    expectedCategory: 'OTP Harvesting',
    text: 'Ungal loan approve aagiduchu. OTP share pannunga udane verify panna.',
  },
  {
    id: 'BM-09',
    language: 'Tanglish',
    expectedRisk: 'high_or_medium',
    expectedCategory: 'Advance Fee Loan Scam',
    text: 'Unga kadan approve aagiduchu. Processing fee kattanam udane pay pannunga.',
  },
  {
    id: 'BM-10',
    language: 'Tanglish',
    expectedRisk: 'low',
    expectedCategory: 'No Clear Fraud Indicators',
    text: 'Vanakkam, bank branch la neradiya poi loan details kettukonga.',
  },
];

interface EvaluatedRow {
  item: BenchmarkCase;
  predictedRisk: 'high' | 'medium' | 'low';
  predictedCategory: string;
  score: number;
  correctBinary: boolean;
}

interface ComputedMetrics {
  total: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  byLanguage: Record<'English' | 'Tamil' | 'Tanglish', { total: number; correct: number; accuracy: number }>;
  rows: EvaluatedRow[];
  measuredAt: string;
}

export const EvaluationPage: React.FC = () => {
  const [metrics, setMetrics] = useState<ComputedMetrics | null>(null);
  const [running, setRunning] = useState(false);

  const runLiveEvaluation = async () => {
    setRunning(true);
    const rows: EvaluatedRow[] = [];
    let tp = 0;
    let fp = 0;
    let tn = 0;
    let fn = 0;

    const langBuckets: Record<'English' | 'Tamil' | 'Tanglish', { total: number; correct: number }> = {
      English: { total: 0, correct: 0 },
      Tamil: { total: 0, correct: 0 },
      Tanglish: { total: 0, correct: 0 },
    };

    for (const item of SYNTHETIC_BENCHMARK) {
      const res = await analyzeMessage(item.text, { detailDepth: 'standard', mode: 'local' });
      const predictedFlagged = res.risk_level === 'high' || res.risk_level === 'medium';
      const expectedFlagged = item.expectedRisk === 'high_or_medium';
      const correctBinary = predictedFlagged === expectedFlagged;

      if (expectedFlagged && predictedFlagged) tp++;
      else if (!expectedFlagged && predictedFlagged) fp++;
      else if (!expectedFlagged && !predictedFlagged) tn++;
      else fn++;

      langBuckets[item.language].total++;
      if (correctBinary) langBuckets[item.language].correct++;

      rows.push({
        item,
        predictedRisk: res.risk_level,
        predictedCategory: res.fraud_category,
        score: res.risk_score,
        correctBinary,
      });
    }

    const total = rows.length;
    const accuracy = total ? (tp + tn) / total : 0;
    const precision = tp + fp ? tp / (tp + fp) : 0;
    const recall = tp + fn ? tp / (tp + fn) : 0;
    const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;

    setMetrics({
      total,
      tp,
      fp,
      tn,
      fn,
      accuracy,
      precision,
      recall,
      f1,
      byLanguage: {
        English: {
          ...langBuckets.English,
          accuracy: langBuckets.English.total
            ? langBuckets.English.correct / langBuckets.English.total
            : 0,
        },
        Tamil: {
          ...langBuckets.Tamil,
          accuracy: langBuckets.Tamil.total
            ? langBuckets.Tamil.correct / langBuckets.Tamil.total
            : 0,
        },
        Tanglish: {
          ...langBuckets.Tanglish,
          accuracy: langBuckets.Tanglish.total
            ? langBuckets.Tanglish.correct / langBuckets.Tanglish.total
            : 0,
        },
      },
      rows,
      measuredAt: new Date().toLocaleTimeString(),
    });
    setRunning(false);
  };

  useEffect(() => {
    runLiveEvaluation();
  }, []);

  return (
    <div className="space-y-6">
      <section className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="inline-flex items-center gap-1.5 rounded-full bg-[#DCE5D2] px-3 py-1 font-technical text-[11px] font-medium text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
            <BarChart3 className="h-3 w-3" />
            <span>Administrator Verification · {MODEL_VERSION}</span>
          </div>
          <h1 className="mt-2.5 font-editorial text-3xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
            Model Evaluation Dashboard
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-[var(--text-muted)]">
            Live measured evaluation of the on-device classifier executed directly in your browser
            against a {SYNTHETIC_BENCHMARK.length}-case synthetic multilingual test suite (no
            hardcoded or fabricated metrics).
          </p>
        </div>

        <button
          type="button"
          onClick={runLiveEvaluation}
          disabled={running}
          className="inline-flex items-center gap-2 rounded-xl bg-[#5A3E2B] px-4 py-2.5 text-xs font-semibold text-[#F5F0E6] transition hover:bg-[#473021] disabled:opacity-50"
        >
          <Play className="h-3.5 w-3.5" />
          {running ? 'Running Suite...' : 'Re-run Evaluation'}
        </button>
      </section>

      {metrics && (
        <>
          {/* Measured Metric Cards */}
          <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
            {[
              { label: 'Synthetic Dataset', value: `${metrics.total} cases` },
              { label: 'Measured Accuracy', value: `${Math.round(metrics.accuracy * 100)}%` },
              { label: 'Precision', value: `${Math.round(metrics.precision * 100)}%` },
              { label: 'Recall', value: `${Math.round(metrics.recall * 100)}%` },
              { label: 'F1-Score', value: `${Math.round(metrics.f1 * 100)}%` },
            ].map((m) => (
              <div key={m.label} className="editorial-card p-5">
                <div className="font-technical text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                  {m.label}
                </div>
                <div className="mt-2 font-technical text-2xl font-semibold text-[var(--text-ink)]">
                  {m.value}
                </div>
              </div>
            ))}
          </section>

          {/* Confusion Matrix & Language Breakdown */}
          <section className="grid gap-6 lg:grid-cols-12">
            <div className="editorial-card p-6 lg:col-span-6">
              <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
                Confusion Matrix (Flagged vs Low Risk)
              </h2>
              <p className="mt-0.5 text-xs text-[var(--text-muted)]">
                Measured on the {metrics.total}-message synthetic suite at {metrics.measuredAt}.
              </p>

              <div className="mt-4 grid grid-cols-2 gap-3 text-center">
                <div className="rounded-xl bg-[#DCE5D2]/60 p-4 dark:bg-[#87A96B]/15">
                  <div className="font-technical text-[11px] text-[var(--text-muted)]">
                    True Positive (Scam Flagged)
                  </div>
                  <div className="mt-1 font-technical text-2xl font-semibold">{metrics.tp}</div>
                </div>
                <div className="rounded-xl bg-[#D5851F]/12 p-4">
                  <div className="font-technical text-[11px] text-[var(--text-muted)]">
                    False Positive
                  </div>
                  <div className="mt-1 font-technical text-2xl font-semibold">{metrics.fp}</div>
                </div>
                <div className="rounded-xl bg-[#C7473B]/12 p-4">
                  <div className="font-technical text-[11px] text-[var(--text-muted)]">
                    False Negative
                  </div>
                  <div className="mt-1 font-technical text-2xl font-semibold">{metrics.fn}</div>
                </div>
                <div className="rounded-xl bg-[#DCE5D2]/60 p-4 dark:bg-[#87A96B]/15">
                  <div className="font-technical text-[11px] text-[var(--text-muted)]">
                    True Negative (Low Risk)
                  </div>
                  <div className="mt-1 font-technical text-2xl font-semibold">{metrics.tn}</div>
                </div>
              </div>
            </div>

            <div className="editorial-card p-6 lg:col-span-6">
              <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
                Language-Specific Evaluation
              </h2>
              <p className="mt-0.5 text-xs text-[var(--text-muted)]">
                Accuracy segmented across English, Tamil, and Tanglish test cases.
              </p>
              <div className="mt-4 space-y-3">
                {(['English', 'Tamil', 'Tanglish'] as const).map((lang) => {
                  const data = metrics.byLanguage[lang];
                  const pct = Math.round(data.accuracy * 100);
                  return (
                    <div key={lang} className="rounded-xl bg-[var(--bg-canvas)] p-3.5">
                      <div className="flex items-center justify-between text-xs font-semibold">
                        <span>{lang}</span>
                        <span className="font-technical">
                          {data.correct}/{data.total} ({pct}%)
                        </span>
                      </div>
                      <div className="mt-2 h-2 overflow-hidden rounded-full bg-[var(--bg-cream)]">
                        <div className="h-full bg-[#87A96B]" style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </section>

          {/* Per-case Output Table */}
          <section className="editorial-card overflow-hidden p-6">
            <div className="flex items-center justify-between">
              <h2 className="font-editorial text-xl font-semibold text-[#5A3E2B] dark:text-[#F5F0E6]">
                Measured Case-by-Case Results
              </h2>
              <span className="inline-flex items-center gap-1 text-xs text-[var(--text-muted)]">
                <ShieldCheck className="h-3.5 w-3.5 text-[#87A96B]" />
                Synthetic benchmark only
              </span>
            </div>
            <div className="mt-4 overflow-x-auto">
              <table className="w-full min-w-[680px] text-left text-xs">
                <thead>
                  <tr className="border-b border-[var(--border-subtle)] font-technical text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                    <th className="pb-2.5 pr-3">ID</th>
                    <th className="pb-2.5 pr-3">Language</th>
                    <th className="pb-2.5 pr-3">Predicted Category</th>
                    <th className="pb-2.5 pr-3">Predicted Risk</th>
                    <th className="pb-2.5 pr-3">Score</th>
                    <th className="pb-2.5 text-right">Match</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {metrics.rows.map((r) => (
                    <tr key={r.item.id}>
                      <td className="py-3 pr-3 font-technical font-semibold">{r.item.id}</td>
                      <td className="py-3 pr-3">{r.item.language}</td>
                      <td className="py-3 pr-3 font-medium">{r.predictedCategory}</td>
                      <td className="py-3 pr-3">
                        <RiskBadge level={r.predictedRisk} size="sm" />
                      </td>
                      <td className="py-3 pr-3 font-technical">{r.score}/100</td>
                      <td className="py-3 text-right font-technical font-semibold">
                        {r.correctBinary ? (
                          <span className="text-[#6E8F53]">PASS</span>
                        ) : (
                          <span className="text-[#C7473B]">MISS</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
};
