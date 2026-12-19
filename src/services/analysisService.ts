import {
  AnalysisResult,
  AnalyzeOptions,
  DetectedIndicator,
  DetectedLanguageInfo,
  FraudCategory,
  FraudCategoryKey,
  RiskLevel,
} from '../types/analysis';
import { generateAnalysisId } from '../utils/formatters';
import { onnxWorkerClient } from './onnxWorkerClient';

export const MODEL_VERSION = 'v2.1.0-onnx';

const CATEGORY_LABELS: Record<FraudCategoryKey, FraudCategory> = {
  advance_fee: 'Advance Fee Loan Scam',
  fake_approval: 'Fake Loan Approval',
  otp_harvesting: 'OTP Harvesting',
  identity_theft: 'Identity Theft Attempt',
  phishing_link: 'Phishing Link',
  impersonation: 'Impersonation',
  suspicious_ad: 'Suspicious Loan Advertisement',
  no_clear_indicators: 'No Clear Fraud Indicators',
  unclassified: 'Unclassified — Further Verification Recommended',
};

export interface IndicatorDefinition {
  key: string;
  label: string;
  label_ta: string;
  label_hi: string;
  severity: RiskLevel;
  weight: number;
  patterns: RegExp[];
  what_en: string;
  why_en: string;
  what_ta: string;
  why_ta: string;
  what_hi: string;
  why_hi: string;
}

export const INDICATOR_DEFINITIONS: IndicatorDefinition[] = [
  {
    key: 'upfront',
    label: 'Upfront payment request',
    label_ta: 'முன்பணம் செலுத்தக் கோரிக்கை',
    label_hi: 'पहले पैसे देने की माँग',
    severity: 'high',
    weight: 38,
    patterns: [
      /\b(?<!no\s)(?<!without\s)(?<!zero\s)(processing\s*fees?|registration\s*fees?|advance\s*fees?|release\s*fees?|guarantee\s*fees?|verification\s*fees?|service\s*charges?|charges?|upfront\s*fees?|pay\s*now|pay\s*first|pay\s*₹?\s*\d+|send\s*₹?\s*\d+)\b/i,
      /\b(kattanam|katnam|panam\s*anup|pay\s*pannunga|pay\s*pannu|fees?\s*kattunga|mudhal\s*kattanam|paisa\s*bhejo|fees?\s*bharo)\b/i,
      /(கட்டணம்|செயல்பாட்டு\s*கட்டணம்|பணம்\s*செலுத்த|முன்பணம்)/,
      /(प्रोसेसिंग\s*फ़ीस|प्रोसेसिंग\s*फीस|फ़ीस|फीस|अग्रिम\s*शुल्क|पंजीकरण\s*फ़ीस|वेरिफिकेशन\s*चार्ज|पैसे\s*भेजें)/,
    ],
    what_en: 'This message asks you to pay money before receiving a loan.',
    why_en: 'Real banks do not ask you to pay a fee upfront to release a loan.',
    what_ta: 'கடன் கொடுப்பதற்கு முன் பணம் அல்லது கட்டணம் செலுத்தக் கேட்கிறது.',
    why_ta: 'உண்மையான வங்கிகள் கடன் வழங்கும் முன் கட்டணம் செலுத்தக் கேட்காது.',
    what_hi: 'यह संदेश लोन देने से पहले आपसे पैसे या फ़ीस जमा करने को कहता है।',
    why_hi: 'असली बैंक लोन देने से पहले अलग से कोई प्रोसेसिंग फ़ीस नहीं माँगते।',
  },
  {
    key: 'otp',
    label: 'OTP, PIN, or password request',
    label_ta: 'OTP அல்லது PIN கோரிக்கை',
    label_hi: 'OTP या PIN माँगने का संकेत',
    severity: 'high',
    weight: 45,
    patterns: [
      /\b(otp|pin|mpin|upi\s*pin|atm\s*pin|cvv|password|passcode|verification\s*code)\b/i,
      /\b(otp\s*share|otp\s*sollunga|otp\s*anuppunga|otp\s*batao|otp\s*bhejo|pin\s*share|share\s*pannunga|send\s*otp)\b/i,
      /(ஓடிபி|கடவுச்சொல்|பாஸ்வேர்ட்|பின்\s*எண்)/,
      /(ओटीपी|पिन|पासवर्ड|सीवीवी)/,
    ],
    what_en: 'This message asks you to share an OTP, PIN, or password.',
    why_en: 'Sharing an OTP or PIN lets someone take money from your bank account.',
    what_ta: 'உங்கள் OTP, PIN அல்லது கடவுச்சொல்லைப் பகிரக் கேட்கிறது.',
    why_ta: 'OTP அல்லது PIN பகிர்ந்தால் உங்கள் வங்கி கணக்கிலிருந்து பணம் எடுக்கப்படலாம்.',
    what_hi: 'यह संदेश आपसे आपका OTP, PIN या पासवर्ड माँग रहा है।',
    why_hi: 'OTP या PIN बताने से कोई भी आपके बैंक खाते से पैसे निकाल सकता है।',
  },
  {
    key: 'personal',
    label: 'Identity or bank document request',
    label_ta: 'அடையாளம் அல்லது வங்கி ஆவணக் கோரிக்கை',
    label_hi: 'पहचान या बैंक दस्तावेज़ की माँग',
    severity: 'high',
    weight: 30,
    patterns: [
      /\b(aadhaar|aadhar|pan\s*card|pan\s*number|card\s*number|bank\s*details|account\s*details|banking\s*credentials|kyc\s*document|kyc\s*update|selfie|bank\s*statement)\b/i,
      /\b(aadhaar\s*anup|pan\s*anup|kyc\s*pannunga|details\s*anuppunga|account\s*number\s*sollunga)\b/i,
      /(ஆதார்|பான்\s*கார்டு|வங்கி\s*விவரம்|கணக்கு\s*எண்|ஆவணம்)/,
      /(आधार|पैन\s*कार्ड|बैंक\s*विवरण|खाता\s*संख्या|केवाईसी|बैंक\s*स्टेटमेंट)/,
    ],
    what_en: 'This message asks for Aadhaar, PAN, card numbers, or bank details over chat.',
    why_en: 'Sending ID photos to unknown numbers can lead to identity theft.',
    what_ta: 'ஆதார், PAN, கார்டு எண் அல்லது வங்கி விவரங்களைப் பகிரக் கேட்கிறது.',
    why_ta: 'தெரியாத எண்களுக்கு ஆவணங்களை அனுப்பினால் அடையாளத் திருட்டு நடக்கலாம்.',
    what_hi: 'यह संदेश चैट पर आधार, पैन कार्ड या बैंक की जानकारी माँग रहा है।',
    why_hi: 'अनजान नंबर पर पहचान पत्र भेजने से आपके नाम पर धोखाधड़ी हो सकती है।',
  },
  {
    key: 'url',
    label: 'Suspicious or unverified link',
    label_ta: 'சந்தேகத்திற்குரிய இணைய இணைப்பு',
    label_hi: 'संदिग्ध वेब लिंक',
    severity: 'high',
    weight: 28,
    patterns: [
      /(https?:\/\/\S+|www\.\S+|\bbit\.ly\b|\btinyurl\.com\b|\bcutt\.ly\b|\b[a-z0-9-]+\.(?:tk|ml|ga|cf|gq|xyz|loan|click|top)\b)/i,
      /\b(click\s*here|tap\s*here|open\s*link|download\s*app|install\s*apk|link\s*click)\b/i,
      /(லிங்க்|இணைப்பு|கிளிக்\s*செய்யவும்|ஆப்\s*நிறுவ)/,
      /(लिंक|क्लिक\s*करें|ऐप\s*डाउनलोड)/,
    ],
    what_en: 'This message includes an external link or asks you to install an app.',
    why_en: 'Unknown links can open fake login pages or harmful apps.',
    what_ta: 'தெரியாத இணைய இணைப்பு அல்லது ஆப்பைப் பதிவிறக்கச் சொல்கிறது.',
    why_ta: 'இத்தகைய இணைப்புகள் போலி பக்கங்களுக்கும் தரவுத் திருட்டுக்கும் வழிவகுக்கும்.',
    what_hi: 'इस संदेश में एक अनजान लिंक है या ऐप डाउनलोड करने को कहा गया है।',
    why_hi: 'अनजान लिंक नकली वेबसाइट खोल सकते हैं या पासवर्ड चुरा सकते हैं।',
  },
  {
    key: 'impersonation',
    label: 'Pretends to be a bank or government body',
    label_ta: 'வங்கி அல்லது அரசு போல நடித்தல்',
    label_hi: 'बैंक या सरकारी संस्था बनने का दिखावा',
    severity: 'high',
    weight: 28,
    patterns: [
      /\b(account\s*will\s*be\s*blocked|account\s*suspended|bank\s*will\s*suspend|official\s*(?:notice|department|alert)|reserve\s*bank|rbi\s*approved|govt\s*scheme|on\s*behalf\s*of)\b/i,
      /\b(account\s*block\s*aagum|bank\s*la\s*irundhu|rbi\s*la\s*irundhu|khata\s*band)\b/i,
      /(உங்கள்\s*கணக்கு\s*தடை|வங்கி\s*அதிகாரி|அரசு\s*திட்டம்|ஆர்பிஐ)/,
      /(खाता\s*बंद|बैंक\s*अधिकारी|सरकारी\s*योजना|आरबीआई)/,
    ],
    what_en: 'This message claims to be from a bank, RBI, or government office.',
    why_en: 'Scammers often use trusted names and account-block threats to scare people.',
    what_ta: 'வங்கி, RBI அல்லது அரசு அமைப்பு போலக் காட்டிக்கொண்டு பயமுறுத்துகிறது.',
    why_ta: 'நம்பிக்கையைப் பெறவும் பயமுறுத்தவும் பெரிய நிறுவனங்களின் பெயரைப் பயன்படுத்துவார்கள்.',
    what_hi: 'यह संदेश बैंक, RBI या सरकारी विभाग के नाम का इस्तेमाल कर रहा है।',
    why_hi: 'ठग लोगों को डराने या जल्दी भरोसा दिलाने के लिए बड़े नामों का सहारा लेते हैं।',
  },
  {
    key: 'unrealistic',
    label: 'Guaranteed or instant big loan promise',
    label_ta: 'உடனடி மற்றும் உறுதியான பெரிய கடன் வாக்குறுதி',
    label_hi: 'तुरंत और पक्के बड़े लोन का लालच',
    severity: 'medium',
    weight: 22,
    patterns: [
      /\b(guaranteed\s*approval|100%\s*approval|instant\s*loan|pre-?approved|no\s*cibil|without\s*documents|no\s*documents|zero\s*interest|within\s*\d+\s*minutes?|₹?\s*\d[\d,]*\s*(?:lakh|lakhs|crore|crores)|5,00,000|500000)\b/i,
      /\b(loan\s*approve\s*aagiduchu|loan\s*sanction\s*aagiduchu|udane\s*loan|confirm\s*loan|samdiyom)\b/i,
      /(உடனடி\s*கடன்|உறுதியான\s*அனுமதி|ஆவணம்\s*இல்லாமல்|லட்சம்\s*கடன்)/,
      /(तुरंत\s*लोन|गारंटीड|बिना\s*दस्तावेज़|बिना\s*कागज़ात|लाख\s*का|पक्का\s*लोन)/,
    ],
    what_en: 'This message promises an instant, guaranteed loan with little or no checks.',
    why_en: 'Genuine banks always verify your details before approving a loan.',
    what_ta: 'சரிபார்ப்பு இல்லாமல் உடனடியாக பெரிய கடன் கிடைக்கும் என வாக்குறுதி தருகிறது.',
    why_ta: 'உண்மையான கடன்களுக்கு வருமானம் மற்றும் அடையாளச் சரிபார்ப்பு கட்டாயம்.',
    what_hi: 'यह संदेश बिना जाँच के तुरंत और पक्के लोन मिलने का वादा कर रहा है।',
    why_hi: 'असली बैंक लोन पास करने से पहले हमेशा आपकी जानकारी और कागज़ात जाँचते हैं।',
  },
  {
    key: 'urgency',
    label: 'Pressure to act immediately',
    label_ta: 'உடனே செயல்பட அழுத்தம்',
    label_hi: 'जल्दबाज़ी करने का दबाव',
    severity: 'medium',
    weight: 18,
    patterns: [
      /\b(urgent|immediately|today\s*only|last\s*chance|act\s*now|hurry|limited\s*offer|blocked)\b/i,
      /\b(udane|ippove|seekiram|last\s*chance|time\s*illa|turant|abhi|jaldi)\b/i,
      /(உடனே|அவசரம்|இன்று\s*மட்டுமே|கடைசி\s*வாய்ப்பு)/,
      /(तुरंत|अति\s*आवश्यक|आज\s*ही|आखिरी\s*मौका|जल्दी)/,
    ],
    what_en: 'This message pushes you to act fast so you do not have time to verify.',
    why_en: 'Urgency is a common trick to stop you from checking with your family or bank.',
    what_ta: 'உங்களை சிந்திக்க விடாமல் உடனே செயல்பட அழுத்தம் கொடுக்கிறது.',
    why_ta: 'நீங்கள் விசாரித்துத் தெரிந்து கொள்வதைத் தடுக்க நேர அழுத்தம் தருவார்கள்.',
    what_hi: 'यह संदेश आपको सोचने का मौका दिए बिना तुरंत कदम उठाने का दबाव डालता है।',
    why_hi: 'ठग जल्दबाज़ी का माहौल बनाते हैं ताकि आप बैंक से पूछ न सकें।',
  },
];

export function detectLanguage(text: string): DetectedLanguageInfo {
  const cleaned = (text || '').trim();
  const tamilChars = (cleaned.match(/[\u0B80-\u0BFF]/g) || []).length;
  const devanagariChars = (cleaned.match(/[\u0900-\u097F]/g) || []).length;
  const latinChars = (cleaned.match(/[A-Za-z]/g) || []).length;

  const hasTamil = tamilChars > 0;
  const hasHindi = devanagariChars > 0;
  const hasLatin = latinChars > 0;
  const hasUnsupported = /[\u0400-\u04FF\u4E00-\u9FFF\u3040-\u30FF\u0600-\u06FF]/.test(cleaned);

  const tanglishMarkers =
    /\b(vanakkam|ungal|unga|aagiduchu|pannunga|pannu|anuppunga|sollunga|kattanam|katnam|panam|kadan|udane|ippove|seekiram|kattunga|venumna|samdiyom|sammadi|evlo|evla|romba|ellarum|enna|yaar|thadai|aagum|irundhu|kidaikkum|anuppu|vaanga)\b/i;

  const hinglishMarkers =
    /\b(aapka|aapko|turant|abhi|jaldi|paisa|paise|bhejo|bhejein|bharo|bharein|khata|band|ho\s+jayega|manzoor|kist|bina|kagaz|batao|batayein|kripya)\b/i;

  if (hasUnsupported && !hasTamil && !hasHindi) {
    return {
      code: 'unsupported',
      label: 'Unsupported script',
      supported: false,
      confidence: 0,
      tamil_chars: tamilChars,
      devanagari_chars: devanagariChars,
      latin_chars: latinChars,
    };
  }
  if ((hasTamil && hasLatin) || (hasHindi && hasLatin) || (hasTamil && hasHindi)) {
    return {
      code: 'mixed',
      label: hasTamil ? 'Mixed Tamil-English' : 'Mixed Hindi-English',
      supported: true,
      confidence: 0.94,
      tamil_chars: tamilChars,
      devanagari_chars: devanagariChars,
      latin_chars: latinChars,
    };
  }
  if (hasTamil) {
    return {
      code: 'tamil',
      label: 'Tamil (தமிழ்)',
      supported: true,
      confidence: 0.97,
      tamil_chars: tamilChars,
      devanagari_chars: devanagariChars,
      latin_chars: latinChars,
    };
  }
  if (hasHindi) {
    return {
      code: 'hindi',
      label: 'Hindi (हिन्दी)',
      supported: true,
      confidence: 0.97,
      tamil_chars: tamilChars,
      devanagari_chars: devanagariChars,
      latin_chars: latinChars,
    };
  }
  if (hasLatin && tanglishMarkers.test(cleaned)) {
    return {
      code: 'tanglish',
      label: 'Tanglish (Tamil in English script)',
      supported: true,
      confidence: 0.88,
      tamil_chars: tamilChars,
      devanagari_chars: devanagariChars,
      latin_chars: latinChars,
    };
  }
  if (hasLatin && hinglishMarkers.test(cleaned)) {
    return {
      code: 'mixed',
      label: 'Mixed Hindi-English (Hinglish)',
      supported: true,
      confidence: 0.85,
      tamil_chars: tamilChars,
      devanagari_chars: devanagariChars,
      latin_chars: latinChars,
    };
  }
  return {
    code: 'english',
    label: 'English',
    supported: true,
    confidence: 0.92,
    tamil_chars: tamilChars,
    devanagari_chars: devanagariChars,
    latin_chars: latinChars,
  };
}

export function extractIndicators(text: string): {
  indicators: DetectedIndicator[];
  highlightedPhrases: string[];
  indicatorScore: number;
} {
  const detected: DetectedIndicator[] = [];
  const highlighted = new Set<string>();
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
          const prefix = text.slice(Math.max(0, m.index - 24), m.index).toLowerCase();
          const negated =
            def.key === 'upfront' &&
            /\b(no|without|zero)\s+(?:any\s+|upfront\s+|advance\s+)?$/.test(prefix);
          if (!negated) {
            matchedPhrases.push(m[0]);
            highlighted.add(m[0]);
          }
        }
        if (m.index === globalRe.lastIndex) globalRe.lastIndex++;
      }
    }

    if (matchedPhrases.length > 0) {
      score += def.weight;
      detected.push({
        key: def.key,
        label: def.label,
        label_ta: def.label_ta,
        label_hi: def.label_hi,
        severity: def.severity,
        matched_phrases: Array.from(new Set(matchedPhrases)),
        what_en: def.what_en,
        why_en: def.why_en,
        what_ta: def.what_ta,
        why_ta: def.why_ta,
        what_hi: def.what_hi,
        why_hi: def.why_hi,
      });
    }
  }

  return {
    indicators: detected,
    highlightedPhrases: Array.from(highlighted),
    indicatorScore: Math.min(100, score),
  };
}

/**
 * Exact port of ml/training/indicators.py -> compute_risk_assessment
 */
export function computeRiskAssessment(
  categoryKey: FraudCategoryKey,
  modelConfidence: number,
  indicatorScore: number
): { riskLevel: RiskLevel; riskScore: number } {
  if (categoryKey === 'no_clear_indicators' && indicatorScore === 0) {
    const score = Math.max(0, Math.min(20, Math.trunc((1.0 - modelConfidence) * 25)));
    return { riskLevel: 'low', riskScore: score };
  }

  const mlComponent =
    categoryKey !== 'no_clear_indicators' ? Math.round(modelConfidence * 40) : 0;
  const combined = Math.min(
    100,
    Math.max(indicatorScore, Math.round(0.75 * indicatorScore + 0.65 * mlComponent))
  );
  if (combined >= 65) return { riskLevel: 'high', riskScore: combined };
  if (combined >= 30) return { riskLevel: 'medium', riskScore: combined };
  return { riskLevel: 'low', riskScore: combined };
}

function buildExplanations(
  key: FraudCategoryKey,
  riskLevel: RiskLevel
): { en: string; ta: string; hi: string } {
  if (key === 'no_clear_indicators') {
    return {
      en: 'No common warning signs were found in this message. Still, always check the lender on their official app or website before acting.',
      ta: 'இந்தச் செய்தியில் பொதுவான மோசடி அறிகுறிகள் எதுவும் தெரியவில்லை. ஆனாலும் வங்கியின் அதிகாரப்பூர்வ ஆப் அல்லது தளத்தில் உறுதிப்படுத்தவும்.',
      hi: 'इस संदेश में ठगी के आम संकेत नहीं मिले हैं। फिर भी, किसी भी कदम से पहले बैंक की आधिकारिक ऐप या वेबसाइट पर ज़रूर जाँच लें।',
    };
  }
  if (key === 'advance_fee') {
    return {
      en: 'This message asks you to pay money before receiving a loan. This is a strong warning sign of an advance-fee scam.',
      ta: 'கடன் பணம் கிடைக்கும் முன் கட்டணம் செலுத்தக் கேட்கிறது. இது முன்பணக் கடன் மோசடியின் முக்கிய எச்சரிக்கையாகும்.',
      hi: 'यह संदेश लोन मिलने से पहले पैसे देने को कह रहा है। यह एडवांस फ़ीस ठगी का एक बड़ा संकेत है।',
    };
  }
  if (key === 'otp_harvesting') {
    return {
      en: 'This message asks for an OTP, PIN, or secret code. Real banks never ask you to share these codes.',
      ta: 'உங்கள் OTP அல்லது PIN எண்ணைப் பகிரக் கேட்கிறது. உண்மையான வங்கிகள் இதை ஒருபோதும் கேட்காது.',
      hi: 'यह संदेश आपसे OTP या PIN माँग रहा है। असली बैंक कभी भी आपका OTP या PIN नहीं पूछते।',
    };
  }
  if (key === 'unclassified') {
    return {
      en: 'The model could not classify this message with high confidence. Please verify the sender independently before acting.',
      ta: 'இந்தச் செய்தியை உறுதியாக வகைப்படுத்த முடியவில்லை. செயல்படும் முன் வங்கியில் நேரடியாகச் சரிபார்க்கவும்.',
      hi: 'मॉडल इस संदेश की पूरी पुष्टि नहीं कर सका। आगे बढ़ने से पहले सीधे बैंक से जाँच करें।',
    };
  }
  if (riskLevel === 'high') {
    return {
      en: 'Multiple strong warning signs were found in this message. Do not pay money, share personal documents, or tap any links.',
      ta: 'இந்தச் செய்தியில் பல முக்கிய எச்சரிக்கை அறிகுறிகள் உள்ளன. பணம் அனுப்பவோ, ஆவணங்களைப் பகிரவோ, இணைப்புகளைத் திறக்கவோ வேண்டாம்.',
      hi: 'इस संदेश में ख़तरे के कई बड़े संकेत मिले हैं। पैसे न भेजें, दस्तावेज़ साझा न करें और किसी लिंक पर क्लिक न करें।',
    };
  }
  return {
    en: 'Some warning signs were found in this message. Slow down and verify directly with your bank before replying.',
    ta: 'இந்தச் செய்தியில் சில எச்சரிக்கை அறிகுறிகள் உள்ளன. பதிலளிப்பதற்கு முன் வங்கியில் நேரடியாகச் சரிபார்க்கவும்.',
    hi: 'इस संदेश में कुछ सावधानी वाले संकेत मिले हैं। जवाब देने से पहले सीधे अपने बैंक से पुष्टि करें।',
  };
}

function buildRecommendedActions(key: FraudCategoryKey, riskLevel: RiskLevel): {
  en: string[];
  ta: string[];
  hi: string[];
} {
  if (key === 'otp_harvesting') {
    return {
      en: [
        'Never share your OTP, UPI PIN, or ATM PIN with anyone.',
        'If you already shared a code, call your bank immediately.',
        "Verify any loan message on your bank's official app.",
      ],
      ta: [
        'OTP, UPI PIN அல்லது ATM PIN-ஐ யாரிடமும் பகிராதீர்கள்.',
        'ஏற்கனவே பகிர்ந்திருந்தால் உடனே வங்கியைத் தொடர்பு கொள்ளுங்கள்.',
        'வங்கியின் அதிகாரப்பூர்வ ஆப்பில் செய்தியைச் சரிபாருங்கள்.',
      ],
      hi: [
        'अपना OTP, UPI PIN या ATM PIN किसी के साथ साझा न करें।',
        'यदि आपने कोड बता दिया है, तो तुरंत अपने बैंक को कॉल करें।',
        'लोन की जानकारी बैंक की आधिकारिक ऐप पर जाँचें।',
      ],
    };
  }
  if (key === 'advance_fee') {
    return {
      en: [
        'Do not pay any processing, GST, or release fee before receiving the loan.',
        'Block and report the sender if they pressure you to pay via UPI.',
        'Check official RBI-registered lenders before applying.',
      ],
      ta: [
        'கடன் பணம் வரும் முன் எந்தக் கட்டணமும் செலுத்தாதீர்கள்.',
        'UPI மூலம் பணம் செலுத்த அழுத்தம் கொடுத்தால் அந்த எண்ணைத் தடுக்கவும்.',
        'அதிகாரப்பூர்வ வங்கி அல்லது RBI பதிவு பெற்ற நிறுவனமா எனச் சரிபார்க்கவும்.',
      ],
      hi: [
        'लोन मिलने से पहले कोई भी प्रोसेसिंग फ़ीस या चार्ज न भरें।',
        'अगर कोई UPI से पैसे भेजने का दबाव डाले, तो नंबर ब्लॉक करें।',
        'आवेदन करने से पहले RBI द्वारा मान्यता प्राप्त बैंक की पुष्टि करें।',
      ],
    };
  }
  if (riskLevel === 'high' || riskLevel === 'medium') {
    return {
      en: [
        'Do not click links or install apps sent in this message.',
        'Do not send Aadhaar, PAN, or bank card details over chat.',
        "Verify the offer directly through the bank's official number or branch.",
      ],
      ta: [
        'செய்தியில் உள்ள இணைப்புகளைத் தொடாதீர்கள்; செயலிகளை நிறுவாதீர்கள்.',
        'ஆதார், PAN அல்லது வங்கி விவரங்களை வாட்ஸ்அப்பில் அனுப்பாதீர்கள்.',
        'வங்கியின் அதிகாரப்பூர்வ எண் அல்லது கிளை வழியாக உறுதிப்படுத்தவும்.',
      ],
      hi: [
        'संदेश में दिए गए लिंक पर क्लिक न करें और न ही कोई ऐप डाउनलोड करें।',
        'चैट पर आधार, पैन कार्ड या बैंक कार्ड की जानकारी न भेजें।',
        'बैंक के आधिकारिक नंबर या शाखा से सीधे जानकारी की पुष्टि करें।',
      ],
    };
  }
  return {
    en: [
      'Even with low risk, verify the lender on their official app or website.',
      'Never pay upfront fees or share OTPs for any loan offer.',
    ],
    ta: [
      'குறைந்த ஆபத்து என்றாலும் வங்கியின் அதிகாரப்பூர்வ ஆப்பில் சரிபார்க்கவும்.',
      'எந்தக் கடன் சலுகைக்கும் முன்பணம் அல்லது OTP கொடுக்காதீர்கள்.',
    ],
    hi: [
      'कम ख़तरा होने पर भी बैंक की आधिकारिक ऐप या वेबसाइट पर जाँच करें।',
      'किसी भी लोन ऑफ़र के लिए कभी पहले फ़ीस या OTP न दें।',
    ],
  };
}

export interface AnalyzeMessageWithSignalOptions extends AnalyzeOptions {
  signal?: AbortSignal;
}

/**
 * Primary browser analysis service using Developer 1's ONNX model inside a Web Worker.
 * Original messages never leave the device.
 */
export async function analyzeMessage(
  message: string,
  options: AnalyzeMessageWithSignalOptions = {}
): Promise<AnalysisResult> {
  const text = (message || '').replace(/\s+/g, ' ').trim();
  const detectedLanguage = detectLanguage(text);
  if (!detectedLanguage.supported) {
    throw new Error('Unsupported language or script.');
  }

  const mlOut = await onnxWorkerClient.analyze(text, options.signal);
  const { indicators, highlightedPhrases, indicatorScore } = extractIndicators(text);

  let categoryKey = mlOut.categoryKey as FraudCategoryKey;
  const confidence = mlOut.confidence;

  // Match ml/export/infer_onnx.py fallback if explicit high-severity indicators triggered
  if (categoryKey === 'no_clear_indicators' && indicatorScore >= 38 && indicators.length > 0) {
    const indToCat: Record<string, FraudCategoryKey> = {
      otp: 'otp_harvesting',
      upfront: 'advance_fee',
      personal: 'identity_theft',
      impersonation: 'impersonation',
      url: 'phishing_link',
    };
    categoryKey = indToCat[indicators[0].key] || 'unclassified';
  }

  const { riskLevel, riskScore } = computeRiskAssessment(categoryKey, confidence, indicatorScore);
  const explanations = buildExplanations(categoryKey, riskLevel);
  const actions = buildRecommendedActions(categoryKey, riskLevel);

  return {
    analysis_id: generateAnalysisId(),
    detected_language: detectedLanguage,
    fraud_category_key: categoryKey,
    fraud_category: CATEGORY_LABELS[categoryKey] || 'Unclassified — Further Verification Recommended',
    risk_level: riskLevel,
    risk_score: riskScore,
    confidence,
    detected_indicators: indicators,
    highlighted_phrases: highlightedPhrases,
    explanation_en: explanations.en,
    explanation_ta: explanations.ta,
    explanation_hi: explanations.hi,
    recommended_actions: actions.en,
    recommended_actions_ta: actions.ta,
    recommended_actions_hi: actions.hi,
    model_version: mlOut.modelVersion || MODEL_VERSION,
    analyzed_at: new Date().toISOString(),
    processing_mode: 'onnx-runtime',
    inference_ms: mlOut.inferenceMs,
    message: text,
    transparency_note:
      'On-device ONNX classification identifies warning signs and cannot guarantee legitimacy. Always verify lenders independently.',
  };
}

export interface SyntheticSample {
  id: string;
  label_en: string;
  label_ta: string;
  label_hi: string;
  text: string;
}

export const SYNTHETIC_SAMPLES: SyntheticSample[] = [
  {
    id: 'demo-advance-fee-en',
    label_en: 'Advance Fee (English)',
    label_ta: 'முன்பண மோசடி (ஆங்கிலம்)',
    label_hi: 'एडवांस फ़ीस (अंग्रेज़ी)',
    text: 'Congratulations! Your ₹2 lakh loan is approved. Pay ₹999 processing charges immediately to release funds.',
  },
  {
    id: 'demo-otp-tanglish',
    label_en: 'OTP Request (Tanglish)',
    label_ta: 'OTP கோரிக்கை (தங்கிலீஷ்)',
    label_hi: 'OTP माँग (तंग्लिश)',
    text: 'Ungal loan approve aagiduchu. OTP share pannunga udane verify panna.',
  },
  {
    id: 'demo-tamil-fee',
    label_en: 'Fee & Link (Tamil)',
    label_ta: 'கட்டணம் & இணைப்பு (தமிழ்)',
    label_hi: 'फ़ीस और लिंक (तमिल)',
    text: 'உடனடி ₹5,00,000 கடன் அனுமதி! செயல்பாட்டு கட்டணம் ₹750 இன்று மட்டுமே செலுத்தவும்: http://loan-fast-claim.tk/apply',
  },
  {
    id: 'demo-hindi-otp',
    label_en: 'Account Threat & OTP (Hindi)',
    label_ta: 'கணக்கு மிரட்டல் & OTP (இந்தி)',
    label_hi: 'खाता बंद और OTP (हिन्दी)',
    text: 'तुरंत सूचना: आपका बैंक खाता बंद होने वाला है। सत्यापन के लिए अभी अपना ओटीपी बताएं।',
  },
  {
    id: 'demo-low-risk-en',
    label_en: 'Official Bank Reminder',
    label_ta: 'வழக்கமான வங்கி அறிவிப்பு',
    label_hi: 'बैंक का सामान्य संदेश',
    text: 'Our regulated bank offers personal loans at standard interest rates. Apply via our official app or nearest branch. No upfront fee is required.',
  },
];
