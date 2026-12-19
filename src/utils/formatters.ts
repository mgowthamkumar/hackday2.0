import { RiskLevel, UILanguage } from '../types/analysis';

export function formatDateTime(iso?: string, lang: UILanguage = 'en'): string {
  if (!iso) return '—';
  const locale = lang === 'ta' ? 'ta-IN' : lang === 'hi' ? 'hi-IN' : 'en-IN';
  try {
    return new Date(iso).toLocaleString(locale, {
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

export function buildTextReport(params: {
  title: string;
  id: string;
  category: string;
  risk: string;
  score: number;
  language: string;
  explanation: string;
  actions: string[];
  message?: string | null;
}): string {
  return [
    params.title,
    `ID: ${params.id}`,
    `${params.category} · ${params.risk} (${params.score}/100)`,
    `Language: ${params.language}`,
    '',
    params.explanation,
    '',
    ...params.actions.map((a) => `• ${a}`),
    params.message ? `\nMessage:\n${params.message}` : '',
  ]
    .filter(Boolean)
    .join('\n');
}

export function riskLabelFromDict(
  level: RiskLevel,
  dict: Record<RiskLevel, string>
): string {
  return dict[level];
}
