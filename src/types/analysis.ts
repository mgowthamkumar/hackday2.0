export type UILanguage = 'en' | 'ta' | 'hi';

export type RiskLevel = 'high' | 'medium' | 'low';

export type SupportedLanguageCode =
  | 'english'
  | 'tamil'
  | 'tanglish'
  | 'hindi'
  | 'mixed'
  | 'unsupported';

export type FraudCategoryKey =
  | 'advance_fee'
  | 'fake_approval'
  | 'otp_harvesting'
  | 'identity_theft'
  | 'phishing_link'
  | 'impersonation'
  | 'suspicious_ad'
  | 'no_clear_indicators'
  | 'unclassified';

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

export type FraudCategory = KnownFraudCategory | (string & {});

export interface DetectedLanguageInfo {
  code: SupportedLanguageCode;
  label: string;
  supported: boolean;
  confidence?: number;
  tamil_chars: number;
  devanagari_chars: number;
  latin_chars: number;
}

export interface DetectedIndicator {
  key: string;
  label: string;
  label_ta: string;
  label_hi: string;
  severity: RiskLevel;
  matched_phrases: string[];
  what_en: string;
  why_en: string;
  what_ta: string;
  why_ta: string;
  what_hi: string;
  why_hi: string;
}

export interface AnalysisResult {
  id?: number;
  analysis_id: string;
  detected_language: DetectedLanguageInfo;
  fraud_category_key: FraudCategoryKey;
  fraud_category: FraudCategory;
  risk_level: RiskLevel;
  risk_score: number;
  confidence?: number;
  detected_indicators: DetectedIndicator[];
  highlighted_phrases: string[];
  explanation_en: string;
  explanation_ta: string;
  explanation_hi: string;
  recommended_actions: string[];
  recommended_actions_ta: string[];
  recommended_actions_hi: string[];
  model_version: string;
  analyzed_at: string;
  saved_at?: string;
  processing_mode: 'on-device' | 'onnx-runtime' | 'backend-api' | 'synthetic-demo';
  inference_ms?: number;
  message?: string | null;
  message_retained?: boolean;
  import_source?: 'manual' | 'share-intent' | 'messages-import';
  sms_sender?: string | null;
  transparency_note: string;
  /** Optional Unified AI Risk Engine + Explainability metadata (Implementation 5–7) */
  backend_risk_category?: 'Safe' | 'Low Risk' | 'Medium Risk' | 'High Risk' | 'Critical Risk';
  backend_analysis_status?: 'complete' | 'partial' | 'unavailable' | 'failed';
  backend_available_components?: string[];
  backend_unavailable_components?: string[];
  backend_limitation_statement?: string | null;
  backend_summary?: string;
  backend_explain_items?: Array<{
    indicator_code: string;
    category: string;
    severity: string;
    title: string;
    explanation: string;
    source: string;
    evidence_reference?: string | null;
    confidence_label?: string | null;
    recommended_action: string;
  }>;
}

export interface AnalyzeOptions {
  mode?: 'auto' | 'local' | 'demo';
}

export interface LinkWarning {
  key: string;
  label: string;
  label_ta: string;
  label_hi: string;
  detail: string;
  detail_ta: string;
  detail_hi: string;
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
  inspected_at: string;
}

export type ThemeMode = 'light' | 'dark' | 'system';
export type TextSizeMode = 'small' | 'medium' | 'large' | 'xlarge';
