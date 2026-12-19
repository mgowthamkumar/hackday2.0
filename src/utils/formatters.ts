import { RiskLevel } from '../types/analysis';

export function formatDateTime(iso?: string): string {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return '—';
  }
}

export function formatShortDate(iso?: string): string {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleDateString(undefined, {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
    });
  } catch {
    return '—';
  }
}

export function riskLabel(level: RiskLevel): string {
  if (level === 'high') return 'High Risk';
  if (level === 'medium') return 'Medium Risk';
  return 'Low Risk';
}

export function downloadJson(data: unknown, filename: string): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function generateAnalysisId(): string {
  const stamp = Date.now().toString(36).toUpperCase().slice(-5);
  const rand = Math.random().toString(36).substring(2, 6).toUpperCase();
  return `LS-${stamp}-${rand}`;
}

export function buildTextReport(result: {
  analysis_id: string;
  fraud_category: string;
  risk_level: RiskLevel;
  risk_score: number;
  confidence?: number;
  detected_language: { label: string };
  analyzed_at: string;
  detected_indicators: { label: string; severity: RiskLevel }[];
  explanation_en: string;
  recommended_actions: string[];
  message?: string | null;
  transparency_note: string;
}): string {
  const lines: string[] = [
    'LoanShield AI — Analysis Report',
    `Analysis ID: ${result.analysis_id}`,
    `Fraud Category: ${result.fraud_category}`,
    `Risk Assessment: ${riskLabel(result.risk_level)} (${result.risk_score}/100)`,
    result.confidence != null ? `Model Confidence: ${Math.round(result.confidence * 100)}%` : '',
    `Detected Language: ${result.detected_language.label}`,
    `Analyzed At: ${formatDateTime(result.analyzed_at)}`,
    '',
    'Detected Warning Indicators:',
    ...(result.detected_indicators.length
      ? result.detected_indicators.map((i) => `- [${i.severity.toUpperCase()}] ${i.label}`)
      : ['- None detected']),
    '',
    'Explanation:',
    result.explanation_en,
    '',
    'Recommended Safe Actions:',
    ...result.recommended_actions.map((a) => `• ${a}`),
    '',
    result.message ? `Analyzed Message:\n${result.message}\n` : 'Original message was not retained.',
    result.transparency_note,
  ];
  return lines.filter((l) => l !== '').join('\n');
}
