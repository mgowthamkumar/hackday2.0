import {
  AnalysisResult,
  AnalyzeOptions,
  DetectedIndicator,
  DetectedLanguageInfo,
  FraudCategory,
  RiskLevel,
} from '../types/analysis';
import { generateAnalysisId } from '../utils/formatters';

export const MODEL_VERSION = 'v2.0.0-local';

export interface IndicatorDefinition {
  key: string;
  label: string;
  severity: RiskLevel;
  weight: number;
  patterns: RegExp[];
  what_en: string;
  why_en: string;
  understand_en: string;
  what_ta: string;
  why_ta: string;
  understand_ta: string;
}

export const INDICATOR_DEFINITIONS: IndicatorDefinition[] = [
  {
    key: 'upfront',
    label: 'Upfront payment request',
    severity: 'high',
    weight: 38,
    patterns: [
      /\b(?<!no\s)(?<!no\s+upfront\s)(?<!without\s)(?<!zero\s)(processing\s*fees?|registration\s*fees?|advance\s*fees?|release\s*fees?|guarantee\s*fees?|verification\s*fees?|service\s*charges?|charges?|upfront\s*fees?|pay\s*now|pay\s*first|pay\s*₹?\s*\d+|send\s*₹?\s*\d+)\b/i,
      /\b(kattanam|katnam|panam\s*anup|pay\s*pannunga|pay\s*pannu|fees?\s*kattunga|mudhal\s*kattanam)\b/i,
      /(கட்டணம்|செயல்பாட்டு\s*கட்டணம்|பணம்\s*செலுத்த|முன்பணம்)/,
    ],
    what_en:
      'The message requests an upfront payment (such as a processing, verification, or release fee) before loan disbursement.',
    why_en:
      'Regulated lenders do not demand advance transfers via chat or UPI before disbursing a loan. Advance-fee demands are a primary loan-scam pattern.',
    understand_en:
      'Treat any demand to pay money in order to receive a loan as a major warning sign and verify independently.',
    what_ta:
      'கடன் வழங்கப்படும் முன் செயல்பாட்டு கட்டணம் அல்லது முன்பணம் செலுத்தக் கேட்கிறது.',
    why_ta:
      'உரிமம் பெற்ற வங்கிகள் கடன் வழங்கும் முன் தனியாக பணம் செலுத்தக் கேட்காது. முன்பணக் கோரிக்கை பொதுவான கடன் மோசடியாகும்.',
    understand_ta:
      'கடன் பெற முன்பணம் செலுத்தச் சொன்னால் அதை எச்சரிக்கையாகக் கருதி நேரடியாகச் சரிபார்க்கவும்.',
  },
  {
    key: 'otp',
    label: 'OTP, PIN, or security code request',
    severity: 'high',
    weight: 45,
    patterns: [
      /\b(otp|pin|mpin|upi\s*pin|atm\s*pin|cvv|password|passcode|verification\s*code)\b/i,
      /\b(otp\s*share|otp\s*sollunga|otp\s*anuppunga|pin\s*share|share\s*pannunga|send\s*otp|verify\s*otp)\b/i,
      /(ஓடிபி|கடவுச்சொல்|பாஸ்வேர்ட்|பின்\s*எண்)/,
    ],
    what_en:
      'The message asks you to share or enter an OTP, PIN, CVV, or password.',
    why_en:
      'Security codes authorize transactions and account access. No legitimate bank or lender ever asks you to share an OTP or PIN.',
    understand_en:
      'Never share an OTP, PIN, or password with anyone under any circumstance.',
    what_ta:
      'OTP, PIN, CVV அல்லது கடவுச்சொல்லைப் பகிரக் கேட்கிறது.',
    why_ta:
      'OTP மற்றும் PIN உங்கள் கணக்கைப் பாதுகாக்கின்றன. எந்த வங்கியும் அல்லது உண்மையான கடன் வழங்குநரும் அவற்றைக் கேட்காது.',
    understand_ta:
      'யாரிடமும் OTP, PIN அல்லது கடவுச்சொல்லை ஒருபோதும் பகிர வேண்டாம்.',
  },
  {
    key: 'personal',
    label: 'Sensitive identity or banking data collection',
    severity: 'high',
    weight: 30,
    patterns: [
      /\b(aadhaar|aadhar|pan\s*card|pan\s*number|card\s*number|bank\s*details|account\s*details|banking\s*credentials|kyc\s*document|kyc\s*update|selfie|id\s*photo|bank\s*statement)\b/i,
      /\b(aadhaar\s*anup|pan\s*anup|kyc\s*pannunga|details\s*anuppunga|account\s*number\s*sollunga)\b/i,
      /(ஆதார்|பான்\s*கார்டு|வங்கி\s*விவரம்|கணக்கு\s*எண்|ஆவணம்)/,
    ],
    what_en:
      'The message asks for sensitive KYC documents, Aadhaar/PAN, card numbers, or banking credentials over an unverified channel.',
    why_en:
      'Collecting identity and banking records over messaging apps enables identity theft and unauthorized loan or account opening.',
    understand_en:
      'Only submit KYC or banking documents inside verified official banking portals or branches.',
    what_ta:
      'ஆதார், PAN, கார்டு எண் அல்லது வங்கி கணக்கு விவரங்களை பாதுகாப்பற்ற வழியில் கேட்கிறது.',
    why_ta:
      'தனிப்பட்ட மற்றும் வங்கி ஆவணங்களைச் சேகரிப்பது அடையாளத் திருட்டு மற்றும் மோசடிக்கு வழிவகுக்கும்.',
    understand_ta:
      'அதிகாரப்பூர்வ வங்கி தளம் அல்லது கிளை வழியாக மட்டுமே ஆவணங்களை வழங்கவும்.',
  },
  {
    key: 'url',
    label: 'Suspicious or unverified URL pattern',
    severity: 'high',
    weight: 28,
    patterns: [
      /(https?:\/\/[^\s]+|www\.[^\s]+|\bbit\.ly\b|\btinyurl\.com\b|\bcutt\.ly\b|\bshorturl\.at\b|\b[a-z0-9-]+\.(?:tk|ml|ga|cf|gq|xyz|loan|click|top|com|net|in|org)\b)/i,
      /\b(click\s*here|tap\s*here|open\s*link|download\s*app|install\s*apk|link\s*click)\b/i,
      /(லிங்க்|இணைப்பு|கிளிக்\s*செய்யவும்|ஆப்\s*நிறுவ)/,
    ],
    what_en:
      'The message includes a clickable link, URL shortener, or prompt to open an external page or install an app.',
    why_en:
      'Phishing links and unverified APK installers capture credentials, drain accounts, or harvest contacts. LoanShield AI never opens links automatically.',
    understand_en:
      'Do not click links inside unsolicited loan messages. Inspect the URL safely or visit the lender’s official site directly.',
    what_ta:
      'தெரியாத இணைப்பு (URL) அல்லது ஆப்பைப் பதிவிறக்கச் சொல்லும் வழிமுறை உள்ளது.',
    why_ta:
      'இத்தகைய இணைப்புகள் போலி உள்நுழைவுப் பக்கங்களுக்கும் தரவுத் திருட்டுக்கும் அழைத்துச் செல்லலாம்.',
    understand_ta:
      'செய்தியில் உள்ள இணைப்புகளைக் கிளிக் செய்யாமல், அதிகாரப்பூர்வ இணையதளத்தை நீங்களே திறந்து சரிபார்க்கவும்.',
  },
  {
    key: 'impersonation',
    label: 'Institutional impersonation cues',
    severity: 'high',
    weight: 28,
    patterns: [
      /\b(account\s*will\s*be\s*blocked|account\s*suspended|bank\s*will\s*suspend|official\s*(notice|department|alert)|reserve\s*bank|rbi\s*approved|govt\s*scheme|on\s*behalf\s*of)\b/i,
      /\b(account\s*block\s*aagum|bank\s*la\s*irundhu|rbi\s*la\s*irundhu|official\s*message)\b/i,
      /(உங்கள்\s*கணக்கு\s*தடை|வங்கி\s*அதிகாரி|அரசு\s*திட்டம்|ஆர்பிஐ)/,
    ],
    what_en:
      'The message claims to represent a bank, regulator (such as RBI), or government program, often paired with account-suspension warnings.',
    why_en:
      'Impersonating trusted institutions creates false authority and fear to pressure victims into acting quickly.',
    understand_en:
      'Verify institutional notices independently through your bank’s official phone number or branch, never via message links.',
    what_ta:
      'வங்கி, RBI அல்லது அரசு அமைப்பு போலக் காட்டிக்கொண்டு பயமுறுத்தும் அல்லது நம்பிக்கையூட்டும் சொற்களைப் பயன்படுத்துகிறது.',
    why_ta:
      'நம்பகமான நிறுவனங்களின் பெயரைப் பயன்படுத்தி அவசரமாகப் பணம் அல்லது தகவல் பெற முயற்சி செய்கிறார்கள்.',
    understand_ta:
      'வங்கியின் அதிகாரப்பூர்வ எண்ணை நேரடியாகத் தொடர்பு கொண்டு உறுதிப்படுத்தவும்.',
  },
  {
    key: 'unrealistic',
    label: 'Guaranteed or unrealistic loan offer',
    severity: 'medium',
    weight: 22,
    patterns: [
      /\b(guaranteed\s*approval|100%\s*approval|instant\s*loan|pre-?approved|no\s*cibil|without\s*documents|no\s*documents|zero\s*interest|within\s*\d+\s*minutes?|₹?\s*\d[\d,]*\s*(lakh|lakhs|crore|crores)|5,00,000|500000)\b/i,
      /\b(loan\s*approve\s*aagiduchu|loan\s*sanction\s*aagiduchu|instant\s*loan|udane\s*loan|confirm\s*loan|samdiyom)\b/i,
      /(உடனடி\s*கடன்|உறுதியான\s*அனுமதி|ஆவணம்\s*இல்லாமல்|லட்சம்\s*கடன்)/,
    ],
    what_en:
      'The message advertises guaranteed, instant, or no-documentation approval for a large loan amount.',
    why_en:
      'Legitimate underwriting requires credit and identity checks. Unrealistic promises are used as bait for advance fees or data harvesting.',
    understand_en:
      'Be cautious of any unsolicited message claiming pre-approved or instant loans without verification.',
    what_ta:
      'ஆவணம் இல்லாமல் உடனடி அல்லது 100% உறுதியான கடன் அனுமதி எனக் கூறுகிறது.',
    why_ta:
      'உண்மையான கடன்களுக்கு சரிபார்ப்பு அவசியம். நம்பமுடியாத சலுகைகள் பெரும்பாலும் மோசடி வலையாக இருக்கலாம்.',
    understand_ta:
      'உடனடி உறுதியான கடன் வாக்குறுதிகளை எப்போதும் சந்தேகத்துடன் அணுகவும்.',
  },
  {
    key: 'urgency',
    label: 'Artificial urgency & pressure language',
    severity: 'medium',
    weight: 18,
    patterns: [
      /\b(urgent|immediately|today\s*only|last\s*chance|act\s*now|hurry|limited\s*offer|expires?\s*today|within\s*\d+\s*(min|minutes|hrs|hours)|blocked)\b/i,
      /\b(udane|ippove|seekiram|last\s*chance|time\s*illa)\b/i,
      /(உடனே|அவசரம்|இன்று\s*மட்டுமே|கடைசி\s*வாய்ப்பு)/,
    ],
    what_en:
      'The message creates a strict deadline or fear of losing an offer or account access.',
    why_en:
      'Time pressure discourages careful inspection and independent verification.',
    understand_en:
      'Pause before acting. Legitimate financial institutions allow time to review terms.',
    what_ta:
      'உங்களை அவசரப்படுத்தும் வகையில் நேர வரம்பு அல்லது அச்சுறுத்தும் சொற்களைப் பயன்படுத்துகிறது.',
    why_ta:
      'நீங்கள் சிந்தித்து சரிபார்ப்பதைத் தடுக்க மோசடியாளர்கள் நேர அழுத்தத்தை உருவாக்குகிறார்கள்.',
    understand_ta:
      'அவசரப்படாமல் நிதானமாக அதிகாரப்பூர்வ ஆதாரங்களில் சரிபார்க்கவும்.',
  },
];

export const TANGLISH_MAP: Record<string, string> = {
  ungal: 'your',
  unga: 'your',
  loan: 'loan',
  approve: 'approved',
  aagiduchu: 'has been completed',
  sanction: 'sanctioned',
  udane: 'immediately',
  ippove: 'right now',
  seekiram: 'quickly',
  pannunga: 'please do',
  pannu: 'do',
  anuppunga: 'please send',
  anup: 'send',
  sollunga: 'tell',
  share: 'share',
  kattanam: 'fee',
  katnam: 'fee',
  panam: 'money',
  kadan: 'loan',
  kattunga: 'please pay',
  venumna: 'if needed',
  vanakkam: 'hello',
  samdiyom: 'approved',
  sammadi: 'approved',
  ketu: 'ask/give',
  ellarum: 'everyone',
  romba: 'very',
  enna: 'what',
  yaar: 'who',
  nalla: 'good',
  thadai: 'blocked',
  aagum: 'will happen',
  irundhu: 'from',
};

export function normalizeTanglishText(text: string): string {
  return text.replace(/\b[a-zA-Z]+\b/g, (word) => {
    const lower = word.toLowerCase();
    return TANGLISH_MAP[lower] ? `${word} [${TANGLISH_MAP[lower]}]` : word;
  });
}

export function detectLanguage(text: string): DetectedLanguageInfo {
  const tamilMatches = text.match(/[\u0B80-\u0BFF]/g);
  const latinMatches = text.match(/[A-Za-z]/g);
  const tamilChars = tamilMatches ? tamilMatches.length : 0;
  const latinChars = latinMatches ? latinMatches.length : 0;
  const hasTamilScript = tamilChars > 0;
  const hasLatin = latinChars > 0;
  const hasOtherScript = /[\u0900-\u097F\u0400-\u04FF\u4E00-\u9FFF\u3040-\u30FF]/.test(text);

  const tanglishMarkers =
    /\b(vanakkam|ungal|unga|aagiduchu|pannunga|pannu|anuppunga|sollunga|kattanam|katnam|panam|kadan|udane|ippove|seekiram|kattunga|venumna|samdiyom|sammadi|evlo|evla|romba|ellarum|enna|yaar|thadai|aagum|irundhu)\b/i;

  if (hasOtherScript && !hasTamilScript) {
    return {
      code: 'unsupported',
      label: 'Unsupported script',
      supported: false,
      confidence: 0,
      tamil_chars: tamilChars,
      latin_chars: latinChars,
    };
  }
  if (hasTamilScript && hasLatin) {
    return {
      code: 'mixed',
      label: 'Mixed Tamil–English',
      supported: true,
      confidence: 0.95,
      tamil_chars: tamilChars,
      latin_chars: latinChars,
    };
  }
  if (hasTamilScript) {
    return {
      code: 'tamil',
      label: 'Tamil (தமிழ்)',
      supported: true,
      confidence: 0.97,
      tamil_chars: tamilChars,
      latin_chars: latinChars,
    };
  }
  if (hasLatin && tanglishMarkers.test(text)) {
    return {
      code: 'tanglish',
      label: 'Tanglish (Tamil in Latin script)',
      supported: true,
      confidence: 0.86,
      tamil_chars: tamilChars,
      latin_chars: latinChars,
    };
  }
  return {
    code: 'english',
    label: 'English',
    supported: true,
    confidence: 0.92,
    tamil_chars: tamilChars,
    latin_chars: latinChars,
  };
}

function classifyFraudCategory(
  detectedKeys: Set<string>,
  score: number,
  text: string
): { category: FraudCategory; confidence?: number } {
  if (detectedKeys.size === 0 || score === 0) {
    return { category: 'No Clear Fraud Indicators', confidence: 0.88 };
  }

  // Priority-based automatic classification from observed signals
  if (detectedKeys.has('otp')) {
    return { category: 'OTP Harvesting', confidence: Math.min(0.96, 0.72 + score / 400) };
  }
  if (detectedKeys.has('upfront')) {
    return { category: 'Advance Fee Loan Scam', confidence: Math.min(0.96, 0.74 + score / 400) };
  }
  if (detectedKeys.has('personal')) {
    return { category: 'Identity Theft Attempt', confidence: Math.min(0.92, 0.68 + score / 400) };
  }
  if (detectedKeys.has('impersonation')) {
    return { category: 'Impersonation', confidence: Math.min(0.91, 0.66 + score / 400) };
  }
  if (detectedKeys.has('url') && (detectedKeys.has('urgency') || detectedKeys.has('unrealistic'))) {
    return { category: 'Phishing Link', confidence: Math.min(0.9, 0.65 + score / 400) };
  }
  if (detectedKeys.has('url')) {
    return { category: 'Phishing Link', confidence: 0.68 };
  }
  if (detectedKeys.has('unrealistic')) {
    // Distinguish explicit fake approval notice vs promotional loan advertisement
    const isApprovalClaim = /\b(approved|sanctioned|aagiduchu|pre-?approved|congratulations)\b/i.test(text) || /(அனுமதி)/.test(text);
    if (isApprovalClaim) {
      return { category: 'Fake Loan Approval', confidence: 0.78 };
    }
    return { category: 'Suspicious Loan Advertisement', confidence: 0.72 };
  }
  if (detectedKeys.has('urgency') && score < 25) {
    // Single weak urgency cue alone is ambiguous
    return { category: 'Unclassified — Further Verification Recommended' };
  }

  return { category: 'Unclassified — Further Verification Recommended' };
}

function buildExplanations(
  category: FraudCategory,
  riskLevel: RiskLevel,
  indicators: DetectedIndicator[]
): { en: string; ta: string } {
  if (indicators.length === 0) {
    return {
      en: 'No common loan-scam patterns were detected by our on-device analyzer. Because automated checks cannot guarantee a sender is legitimate, always confirm the lender independently through official channels.',
      ta: 'எங்கள் சாதனத்தில் உள்ள ஆய்வில் பொதுவான கடன் மோசடி அறிகுறிகள் எதுவும் கண்டறியப்படவில்லை. இருப்பினும், இது முழுமையான பாதுகாப்பு உத்தரவாதம் அல்ல என்பதால் அதிகாரப்பூர்வ வழிகளில் சரிபார்க்கவும்.',
    };
  }

  const names = indicators.map((i) => i.label.toLowerCase()).join(', ');
  if (riskLevel === 'high') {
    return {
      en: `Classified automatically as "${category}" with high risk due to: ${names}. Do not send money, share security codes, or open links from this message.`,
      ta: `இந்தச் செய்தி "${category}" வகையாக அதிக ஆபத்து நிலையில் அடையாளம் காணப்பட்டுள்ளது. இதில் உள்ள எச்சரிக்கைகள் காரணமாக பணம் அனுப்பவோ, OTP பகிரவோ, இணைப்புகளைத் திறக்கவோ வேண்டாம்.`,
    };
  }
  if (riskLevel === 'medium') {
    return {
      en: `Classified automatically as "${category}" with moderate caution signals (${names}). Verify the lender independently before responding or sharing details.`,
      ta: `இந்தச் செய்தி "${category}" வகையாக நடுத்தர எச்சரிக்கையுடன் வகைப்படுத்தப்பட்டுள்ளது. பதிலளிப்பதற்கு முன் அதிகாரப்பூர்வ வங்கி அல்லது நிறுவனத்திடம் நேரடியாகச் சரிபார்க்கவும்.`,
    };
  }
  return {
    en: `Limited warning signals were observed (${names}), classified as "${category}". Treat low risk with caution and verify the sender independently.`,
    ta: `சில சிறிய எச்சரிக்கை அறிகுறிகள் கண்டறியப்பட்டுள்ளன (${category}). குறைந்த ஆபத்து என்பது முழுப் பாதுகாப்பு அல்ல என்பதை நினைவில் கொண்டு சரிபார்க்கவும்.`,
  };
}

function recommendedActionsFor(category: FraudCategory, riskLevel: RiskLevel): string[] {
  const base = [
    'Verify the lender directly via the official RBI-regulated website or app.',
  ];
  if (category === 'OTP Harvesting') {
    return [
      'Never share your OTP, UPI PIN, ATM PIN, or password with anyone.',
      'If you already shared a code, contact your bank immediately to freeze access.',
      'Ignore threats of sudden account suspension via SMS or WhatsApp.',
      ...base,
    ];
  }
  if (category === 'Advance Fee Loan Scam') {
    return [
      'Do not pay any processing, registration, GST, or release fee before receiving funds.',
      'Legitimate lenders deduct approved charges from disbursement or state them in official agreements.',
      'Block and report the sender on WhatsApp / SMS or National Cybercrime Portal (1930).',
      ...base,
    ];
  }
  if (category === 'Phishing Link') {
    return [
      'Do not click or open the URL included in this message.',
      'Use LoanShield Link Inspector to inspect the URL structure safely without loading it.',
      'Never install APK files sent over chat.',
      ...base,
    ];
  }
  if (riskLevel === 'high' || riskLevel === 'medium') {
    return [
      'Do not transfer money or share Aadhaar, PAN, or banking details.',
      'Do not open links or call phone numbers listed inside the message.',
      ...base,
    ];
  }
  return [
    'Low risk is not proof of legitimacy — confirm the sender independently.',
    'Never pay upfront fees or share OTPs even for familiar-sounding offers.',
    ...base,
  ];
}

function runLocalHeuristicAnalysis(
  rawText: string,
  detailDepth: 'standard' | 'detailed',
  processingMode: 'on-device' | 'synthetic-demo' = 'on-device'
): AnalysisResult {
  const text = rawText.replace(/\s+/g, ' ').trim();
  const detectedLanguage = detectLanguage(text);
  const detectedIndicators: DetectedIndicator[] = [];
  const highlightedSet = new Set<string>();
  let score = 0;

  for (const def of INDICATOR_DEFINITIONS) {
    const matchedPhrases: string[] = [];
    for (const pattern of def.patterns) {
      const globalRe = new RegExp(
        pattern.source,
        pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`
      );
      let m: RegExpExecArray | null;
      while ((m = globalRe.exec(text)) !== null) {
        if (m[0]) {
          // Guard against explicit negations like "no upfront fee" or "without processing fee"
          const prefix = text.slice(Math.max(0, m.index - 22), m.index).toLowerCase();
          const negated = def.key === 'upfront' && /\b(no|without|zero)\s+(?:any\s+|upfront\s+|advance\s+)?$/.test(prefix);
          if (!negated) {
            matchedPhrases.push(m[0]);
            highlightedSet.add(m[0]);
          }
        }
        if (m.index === globalRe.lastIndex) globalRe.lastIndex++;
      }
    }

    if (matchedPhrases.length > 0) {
      score += def.weight;
      detectedIndicators.push({
        key: def.key,
        label: def.label,
        severity: def.severity,
        matched_phrases: Array.from(new Set(matchedPhrases)),
        what_en: def.what_en,
        why_en: def.why_en,
        understand_en: def.understand_en,
        what_ta: def.what_ta,
        why_ta: def.why_ta,
        understand_ta: def.understand_ta,
      });
    }
  }

  const riskScore = Math.min(100, score);
  let riskLevel: RiskLevel = 'low';
  if (riskScore >= 65) riskLevel = 'high';
  else if (riskScore >= 30) riskLevel = 'medium';

  const detectedKeys = new Set(detectedIndicators.map((i) => i.key));
  const { category, confidence } = classifyFraudCategory(detectedKeys, riskScore, text);
  const explanations = buildExplanations(category, riskLevel, detectedIndicators);

  return {
    analysis_id: generateAnalysisId(),
    detected_language: detectedLanguage,
    fraud_category: category,
    risk_level: riskLevel,
    risk_score: riskScore,
    confidence,
    detected_indicators: detectedIndicators,
    highlighted_phrases: Array.from(highlightedSet),
    explanation_en: explanations.en,
    explanation_ta: explanations.ta,
    recommended_actions: recommendedActionsFor(category, riskLevel),
    model_version: MODEL_VERSION,
    analyzed_at: new Date().toISOString(),
    processing_mode: processingMode,
    detail_depth: detailDepth,
    message: text,
    transparency_note:
      'On-device analysis identifies warning signs using transparent local rules. It cannot guarantee a sender is legitimate and is not a substitute for independent verification.',
  };
}

/**
 * Primary reusable frontend analysis service.
 * Never asks the user to select a fraud category; the AI engine infers it automatically.
 * If VITE_ANALYSIS_API_URL is configured and reachable, uses the agreed backend contract;
 * otherwise runs transparently on-device with zero external data transfer.
 */
export async function analyzeMessage(
  message: string,
  options: AnalyzeOptions = {}
): Promise<AnalysisResult> {
  const detailDepth = options.detailDepth ?? 'detailed';
  const apiUrl = import.meta.env.VITE_ANALYSIS_API_URL as string | undefined;

  if (apiUrl && options.mode !== 'local' && options.mode !== 'demo') {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 5000);
    try {
      const res = await fetch(`${apiUrl.replace(/\/$/, '')}/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message, detail_depth: detailDepth }),
        signal: controller.signal,
      });
      if (res.ok) {
        const data = (await res.json()) as AnalysisResult;
        return {
          ...data,
          processing_mode: 'backend-api',
          message,
        };
      }
    } catch {
      // Fall back to on-device engine transparently without fabricating a backend response
    } finally {
      window.clearTimeout(timeout);
    }
  }

  return runLocalHeuristicAnalysis(
    message,
    detailDepth,
    options.mode === 'demo' ? 'synthetic-demo' : 'on-device'
  );
}

export interface SyntheticSample {
  id: string;
  title: string;
  languageTag: string;
  expectedDemoCategory: string;
  text: string;
}

// Clearly labelled synthetic demonstration messages for testing & evaluation
export const SYNTHETIC_SAMPLES: SyntheticSample[] = [
  {
    id: 'demo-advance-fee-en',
    title: 'Advance Fee Offer (English)',
    languageTag: 'English',
    expectedDemoCategory: 'Advance Fee Loan Scam',
    text: 'Congratulations! Your ₹2 lakh loan is approved. Pay ₹999 processing charges immediately to release funds.',
  },
  {
    id: 'demo-otp-tanglish',
    title: 'OTP Request (Tanglish)',
    languageTag: 'Tanglish',
    expectedDemoCategory: 'OTP Harvesting',
    text: 'Ungal loan approve aagiduchu. OTP share pannunga udane verify panna.',
  },
  {
    id: 'demo-tamil-fee',
    title: 'Upfront Fee & Link (Tamil)',
    languageTag: 'தமிழ் (Tamil)',
    expectedDemoCategory: 'Advance Fee Loan Scam',
    text: 'உடனடி ₹5,00,000 கடன் அனுமதி! செயல்பாட்டு கட்டணம் ₹750 இன்று மட்டுமே செலுத்தவும்: http://loan-fast-claim.tk/apply',
  },
  {
    id: 'demo-impersonation-en',
    title: 'Bank Impersonation & Link',
    languageTag: 'English',
    expectedDemoCategory: 'Impersonation',
    text: 'Official notice: Your bank account will be blocked today. Click http://sbi-kyc-secure.xyz/login to update PAN and card number.',
  },
  {
    id: 'demo-mixed-ta-en',
    title: 'Mixed Tamil–English Offer',
    languageTag: 'Mixed Tamil–English',
    expectedDemoCategory: 'Fake Loan Approval',
    text: 'வணக்கம்! Guaranteed approval for ₹3 lakh instant loan without documents. Reply YES for pre-approved offer.',
  },
  {
    id: 'demo-low-risk-en',
    title: 'Standard Bank Reminder',
    languageTag: 'English',
    expectedDemoCategory: 'No Clear Fraud Indicators',
    text: 'Our regulated bank offers personal loans at standard interest rates. Apply only through our official app or nearest branch. No upfront fee is required.',
  },
];
