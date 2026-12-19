export type RiskLevel = 'high' | 'medium' | 'low';

export type SupportedLanguageCode =
  | 'english'
  | 'tamil'
  | 'tanglish'
  | 'mixed'
  | 'unsupported';

export type KnownFraudCategory =
  | 'Advance Fee Loan Scam'
  | 'Fake Loan Approval'
  | 'OTP Harvesting'
  | 'Identity Theft Attempt'
  | 'Phishing Link'
  | 'Impersonation'
  | 'Suspicious Loan Advertisement'
  | 'No Clear Fraud Indicators'
  | 'Unclassified — Further Verification Recommended';

// Extensible category type so future backend classifications render cleanly
export type FraudCategory = KnownFraudCategory | (string & {});

export interface DetectedLanguageInfo {
  code: SupportedLanguageCode;
  label: string;
  supported: boolean;
  confidence?: number;
  tamil_chars: number;
  latin_chars: number;
}

export interface DetectedIndicator {
  key: string;
  label: string;
  severity: RiskLevel;
  matched_phrases: string[];
  what_en: string;
  why_en: string;
  understand_en: string;
  what_ta: string;
  why_ta: string;
  understand_ta: string;
}

export interface AnalysisResult {
  id?: number; // IndexedDB autoIncrement key when persisted
  analysis_id: string;
  detected_language: DetectedLanguageInfo;
  fraud_category: FraudCategory;
  risk_level: RiskLevel;
  risk_score: number;
  confidence?: number;
  detected_indicators: DetectedIndicator[];
  highlighted_phrases: string[];
  explanation_en: string;
  explanation_ta: string;
  recommended_actions: string[];
  model_version: string;
  analyzed_at: string;
  saved_at?: string;
  processing_mode: 'on-device' | 'backend-api' | 'synthetic-demo';
  detail_depth: 'standard' | 'detailed';
  message?: string | null;
  message_retained?: boolean;
  transparency_note: string;
}

export interface AnalyzeOptions {
  detailDepth?: 'standard' | 'detailed';
  mode?: 'auto' | 'local' | 'demo';
}

export interface LinkWarning {
  label: string;
  detail: string;
  severity: RiskLevel;
  weight: number;
}

export interface LinkInspectionResult {
  input: string;
  protocol: string;
  host: string;
  port: string;
  path: string;
  query: string;
  has_credentials: boolean;
  tld: string;
  effective_domain: string;
  subdomain_count: number;
  warnings: LinkWarning[];
  risk_score: number;
  risk_level: RiskLevel;
  explanation: string;
  next_steps: string[];
  inspected_at: string;
}

export type ThemeMode = 'light' | 'dark';
export type TextSizeMode = 'small' | 'medium' | 'large';
export type LanguagePreference = 'english' | 'tamil' | 'tanglish';
