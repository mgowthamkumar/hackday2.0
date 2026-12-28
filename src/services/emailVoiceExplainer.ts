/**
 * LoanShield AI — Multilingual Voice Explanation Builder for Gmail Security Analysis
 *
 * Strictly grounded in actual email fields + actual Supabase analysis results.
 * Never fabricates facts, never sends email text to external TTS providers, and
 * preserves exact security scores and warnings across English, Tamil, and Hindi.
 */

import type {
  GmailClassification,
  GmailMessageDetailResponse,
  GmailSecurityClassification,
} from '../integrations/gmailIntegration';

export type VoiceLanguage = 'en' | 'ta' | 'hi';

export const VOICE_LANG_STORAGE_KEY = 'loanshield_voice_lang';

export const VOICE_LANG_OPTIONS: ReadonlyArray<{
  code: VoiceLanguage;
  label: string;
  locale: string;
}> = [
  { code: 'en', label: 'English (Default)', locale: 'en-IN' },
  { code: 'ta', label: 'தமிழ் (Tamil)', locale: 'ta-IN' },
  { code: 'hi', label: 'हिन्दी (Hindi)', locale: 'hi-IN' },
];

export function getSavedVoiceLang(): VoiceLanguage {
  try {
    if (typeof localStorage === 'undefined') return 'en';
    const raw = localStorage.getItem(VOICE_LANG_STORAGE_KEY);
    if (raw === 'ta' || raw === 'hi' || raw === 'en') return raw;
  } catch {
    // ignore storage restrictions
  }
  return 'en';
}

export function saveVoiceLang(lang: VoiceLanguage): void {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(VOICE_LANG_STORAGE_KEY, lang);
    }
  } catch {
    // ignore storage restrictions
  }
}

const CATEGORY_LABELS: Record<string, Record<VoiceLanguage, string>> = {
  website_login_security: {
    en: 'Website Login and Account Activity',
    ta: 'இணையதள உள்நுழைவு மற்றும் கணக்கு செயல்பாடு',
    hi: 'वेबसाइट लॉगिन और खाता गतिविधि',
  },
  google_security: {
    en: 'Google Security',
    ta: 'கூகுள் பாதுகாப்பு',
    hi: 'गूगल सुरक्षा',
  },
  otp_verification: {
    en: 'OTP and Verification Codes',
    ta: 'ஓடிபி மற்றும் சரிபார்ப்பு குறியீடுகள்',
    hi: 'ओटीपी और सत्यापन कोड',
  },
  banking_finance: {
    en: 'Banking and Financial Transactions',
    ta: 'வங்கி மற்றும் நிதி பரிவர்த்தனைகள்',
    hi: 'बैंकिंग और वित्तीय लेनदेन',
  },
  shopping_ecommerce: {
    en: 'Shopping and Orders',
    ta: 'ஷாப்பிங் மற்றும் ஆர்டர்கள்',
    hi: 'शॉपिंग और ऑर्डर',
  },
  social_media: {
    en: 'Social Media Notifications',
    ta: 'சமூக ஊடக அறிவிப்புகள்',
    hi: 'सोशल मीडिया सूचनाएं',
  },
  work_professional: {
    en: 'Work and Professional Communication',
    ta: 'பணி மற்றும் தொழில்முறை தகவல்',
    hi: 'कार्य और पेशेवर संदेश',
  },
  education_academic: {
    en: 'Education and Academic Messages',
    ta: 'கல்வி மற்றும் கல்லூரி தகவல்கள்',
    hi: 'शिक्षा और शैक्षणिक संदेश',
  },
  travel_booking: {
    en: 'Travel and Booking',
    ta: 'பயணம் மற்றும் முன்பதிவு',
    hi: 'यात्रा और बुकिंग',
  },
  subscription_billing: {
    en: 'Subscription and Billing',
    ta: 'சந்தா மற்றும் பில்லிங்',
    hi: 'सदस्यता और बिलिंग',
  },
  government_official: {
    en: 'Government and Official Services',
    ta: 'அரசு மற்றும் அதிகாரப்பூர்வ சேவைகள்',
    hi: 'सरकारी और आधिकारिक सेवाएं',
  },
  personal_general: {
    en: 'Personal and General Communication',
    ta: 'தனிப்பட்ட மற்றும் பொது தகவல்',
    hi: 'व्यक्तिगत और सामान्य संदेश',
  },
  promotions_marketing: {
    en: 'Promotions and Marketing',
    ta: 'விளம்பரங்கள் மற்றும் சலுகைகள்',
    hi: 'प्रचार और ऑफर',
  },
  spam_unwanted: {
    en: 'Spam and Unwanted Messages',
    ta: 'தேவையற்ற ஸ்பேம் செய்திகள்',
    hi: 'स्पैम और अवांछित संदेश',
  },
  suspicious_fraud: {
    en: 'Suspicious and Fraudulent Messages',
    ta: 'சந்தேகத்திற்குரிய மற்றும் மோசடி செய்திகள்',
    hi: 'संदिग्ध और धोखाधड़ी वाले संदेश',
  },
  documents_attachments: {
    en: 'Documents and Attachments',
    ta: 'ஆவணங்கள் மற்றும் இணைப்புகள்',
    hi: 'दस्तावेज़ और अटैचमेंट',
  },
};

const SECURITY_LABELS: Record<GmailSecurityClassification, Record<VoiceLanguage, string>> = {
  SAFE: { en: 'safe', ta: 'பாதுகாப்பானது', hi: 'सुरक्षित' },
  LOW_RISK: { en: 'low risk', ta: 'குறைந்த ஆபத்து', hi: 'कम जोखिम' },
  MODERATE_RISK: { en: 'moderate risk', ta: 'மிதமான ஆபத்து', hi: 'मध्यम जोखिम' },
  SUSPICIOUS: { en: 'suspicious', ta: 'சந்தேகத்திற்குரியது', hi: 'संदिग्ध' },
  HIGH_RISK: { en: 'high risk', ta: 'அதிக ஆபத்து', hi: 'उच्च जोखिम' },
  CRITICAL_RISK: { en: 'critical risk', ta: 'மிக அதிக ஆபத்து', hi: 'गंभीर जोखिम' },
  NEEDS_REVIEW: { en: 'needs manual review', ta: 'கைமுறை ஆய்வு தேவை', hi: 'समीक्षा आवश्यक' },
  PENDING_ANALYSIS: {
    en: 'pending analysis and not verified as safe',
    ta: 'ஆய்வு நிலுவையில் உள்ளது, பாதுகாப்பானது என உறுதி செய்யப்படவில்லை',
    hi: 'जाँच लंबित है और यह सुरक्षित प्रमाणित नहीं है',
  },
};

function effectiveSecurity(
  sec: GmailSecurityClassification | null | undefined,
  legacy: GmailClassification
): GmailSecurityClassification {
  if (sec) return sec;
  if (legacy === 'SPAM') return 'MODERATE_RISK';
  return legacy;
}

function cleanSnippetForSpeech(raw: string | null | undefined, maxLen = 190): string {
  if (!raw) return '';
  const withoutUrls = raw.replace(/https?:\/\/\S+/gi, ' link ').replace(/\s+/g, ' ').trim();
  if (!withoutUrls) return '';
  if (withoutUrls.length <= maxLen) return withoutUrls;
  const cut = withoutUrls.slice(0, maxLen);
  const lastSpace = cut.lastIndexOf(' ');
  return `${(lastSpace > 60 ? cut.slice(0, lastSpace) : cut).trim()}...`;
}

function defaultAdvice(sec: GmailSecurityClassification, lang: VoiceLanguage): string {
  const dangerous = sec === 'CRITICAL_RISK' || sec === 'HIGH_RISK';
  const moderate = sec === 'MODERATE_RISK' || sec === 'SUSPICIOUS';
  const pending = sec === 'PENDING_ANALYSIS' || sec === 'NEEDS_REVIEW';

  if (lang === 'ta') {
    if (dangerous) {
      return 'இதில் உள்ள இணைப்புகளைத் தொடாதீர்கள், பதில் அனுப்பாதீர்கள், ஓடிபி அல்லது வங்கி பின் எண்ணை யாரிடமும் பகிராதீர்கள். அதிகாரப்பூர்வ வங்கி செயலியில் மட்டுமே சரிபார்க்கவும்.';
    }
    if (moderate) {
      return 'அனுப்புநரின் முழு மின்னஞ்சல் முகவரியை கவனமாக சரிபார்க்கவும். முன்பணம் செலுத்தவோ இணைப்புகளைத் திறக்கவோ வேண்டாம்.';
    }
    if (pending) {
      return 'இந்த மின்னஞ்சல் முழுமையாக சரிபார்க்கப்படவில்லை. எச்சரிக்கையுடன் நடந்துகொள்ளவும்.';
    }
    return 'முக்கிய ஆபத்துகள் எதுவும் கண்டறியப்படவில்லை. இருப்பினும் எப்போதும் அனுப்புநரை சரிபார்த்து ஓடிபி குறியீடுகளைப் பகிராமல் இருக்கவும்.';
  }

  if (lang === 'hi') {
    if (dangerous) {
      return 'कृपया किसी भी लिंक पर क्लिक न करें, जवाब न दें और ओटीपी, पिन या पासवर्ड साझा न करें। सीधे आधिकारिक बैंक ऐप से पुष्टि करें।';
    }
    if (moderate) {
      return 'कृपया भेजने वाले का पूरा ईमेल पता ध्यान से जाँचें और किसी भी अनजान लिंक या अग्रिम भुगतान से बचें।';
    }
    if (pending) {
      return 'इस ईमेल की जाँच अभी पूरी नहीं हुई है, इसलिए सावधानी बरतें।';
    }
    return 'कोई बड़ा खतरा नहीं मिला, फिर भी हमेशा भेजने वाले की पुष्टि करें और अपना ओटीपी किसी को न बताएं।';
  }

  if (dangerous) {
    return 'Do not click any links, download attachments, or reply. Never share your OTP, PIN, or password. Verify directly inside the official app.';
  }
  if (moderate) {
    return 'Check the full sender email domain carefully before acting, and avoid clicking unverified links or paying upfront fees.';
  }
  if (pending) {
    return 'This message has not been fully verified yet, so treat unexpected requests cautiously.';
  }
  return 'However, always verify the sender and avoid sharing verification codes or passwords.';
}

export function buildEmailVoiceExplanation(
  detail: GmailMessageDetailResponse,
  lang: VoiceLanguage
): string {
  const sec = effectiveSecurity(detail.security_classification, detail.classification);
  const score = Math.max(0, Math.min(100, Math.round(detail.risk_score ?? 0)));
  const sender =
    detail.sender_name?.trim() ||
    detail.sender_email?.trim() ||
    detail.sender_domain?.trim() ||
    (lang === 'ta' ? 'அறியப்படாத அனுப்புநர்' : lang === 'hi' ? 'अज्ञात प्रेषक' : 'an unknown sender');
  const subject = detail.subject?.trim() || '';
  const summaryBody = cleanSnippetForSpeech(detail.snippet || detail.body_text, 160);
  const catKey = detail.primary_category || '';
  const catName =
    CATEGORY_LABELS[catKey]?.[lang] ||
    (catKey ? catKey.replace(/_/g, ' ') : lang === 'ta' ? 'வகைப்படுத்தப்படவில்லை' : lang === 'hi' ? 'अवर्गीकृत' : 'Unclassified');
  const secLabel = SECURITY_LABELS[sec][lang];
  const linkCount = Array.isArray(detail.suspicious_links) ? detail.suspicious_links.length : 0;
  const senderMismatch = Boolean(detail.suspicious_sender);
  const isPending = sec === 'PENDING_ANALYSIS';
  const topReasons = (detail.detection_reasons || []).filter(Boolean).slice(0, 2);

  if (lang === 'ta') {
    const parts: string[] = [
      `${sender} என்பவரிடமிருந்து ஒரு மின்னஞ்சல் வந்துள்ளது.`,
    ];
    if (subject) parts.push(`பொருள்: ${subject}.`);
    if (summaryBody) parts.push(`செய்தியின் சுருக்கம்: ${summaryBody}.`);
    parts.push(`இந்த மின்னஞ்சல் ${catName} வகையாக வகைப்படுத்தப்பட்டுள்ளது.`);
    if (isPending) {
      parts.push(`பாதுகாப்பு நிலை: ${secLabel}.`);
    } else {
      parts.push(`இதன் பாதுகாப்பு ஆபத்து மதிப்பெண் 100-க்கு ${score} ஆகும். இது ${secLabel} என்பதைக் குறிக்கிறது.`);
    }
    if (senderMismatch) {
      parts.push('எச்சரிக்கை: அனுப்புநர் மற்றும் பதில் முகவரி டொமைன் பொருந்தவில்லை.');
    }
    if (linkCount > 0) {
      parts.push(`${linkCount} சந்தேகத்திற்குரிய இணைப்புகள் கண்டறியப்பட்டுள்ளன.`);
    }
    if (topReasons.length > 0 && score >= 30) {
      parts.push(`காரணங்கள்: ${topReasons.join('. ')}.`);
    } else if (!isPending && score < 30 && linkCount === 0 && !senderMismatch) {
      parts.push('குறிப்பிடத்தக்க சந்தேக அறிகுறிகள் எதுவும் கண்டறியப்படவில்லை.');
    }
    parts.push(defaultAdvice(sec, 'ta'));
    return parts.join(' ');
  }

  if (lang === 'hi') {
    const parts: string[] = [
      `${sender} की ओर से एक ईमेल प्राप्त हुआ है।`,
    ];
    if (subject) parts.push(`विषय: ${subject}।`);
    if (summaryBody) parts.push(`संदेश का सार: ${summaryBody}।`);
    parts.push(`इस ईमेल को ${catName} श्रेणी में रखा गया है।`);
    if (isPending) {
      parts.push(`सुरक्षा स्थिति: ${secLabel}।`);
    } else {
      parts.push(`इसका सुरक्षा जोखिम स्कोर 100 में से ${score} है, जो ${secLabel} दर्शाता है।`);
    }
    if (senderMismatch) {
      parts.push('चेतावनी: भेजने वाले और रिप्लाई-टू डोमेन आपस में मेल नहीं खाते।');
    }
    if (linkCount > 0) {
      parts.push(`${linkCount} संदिग्ध लिंक पाए गए हैं।`);
    }
    if (topReasons.length > 0 && score >= 30) {
      parts.push(`मुख्य कारण: ${topReasons.join('. ')}।`);
    } else if (!isPending && score < 30 && linkCount === 0 && !senderMismatch) {
      parts.push('कोई बड़ा संदिग्ध संकेत नहीं मिला।');
    }
    parts.push(defaultAdvice(sec, 'hi'));
    return parts.join(' ');
  }

  // Default: clear, friendly English
  const parts: string[] = [`An email has been received from ${sender}.`];
  if (subject) parts.push(`The subject is ${subject}.`);
  if (summaryBody) parts.push(`It says: ${summaryBody}.`);
  parts.push(`The analysis classified this message as ${catName}.`);
  if (isPending) {
    parts.push(`Its security status is ${secLabel}.`);
  } else {
    parts.push(`Its security risk score is ${score} out of 100, indicating ${secLabel}.`);
  }
  if (senderMismatch) {
    parts.push('Warning: the reply-to domain does not match the sender domain.');
  }
  if (linkCount > 0) {
    parts.push(`${linkCount} suspicious link${linkCount === 1 ? ' was' : 's were'} detected.`);
  }
  if (topReasons.length > 0 && score >= 30) {
    parts.push(`Key reasons: ${topReasons.join('. ')}.`);
  } else if (!isPending && score < 30 && linkCount === 0 && !senderMismatch) {
    parts.push('No significant suspicious indicators were detected.');
  }
  parts.push(detail.recommended_actions?.[0] || defaultAdvice(sec, 'en'));
  return parts.join(' ');
}

export function buildFullEmailReadText(
  detail: GmailMessageDetailResponse,
  lang: VoiceLanguage
): string {
  const sender = detail.sender_name || detail.sender_email || 'Unknown sender';
  const subject = detail.subject || 'No subject';
  const body = (detail.body_text || detail.snippet || '').replace(/\s+/g, ' ').trim();
  if (lang === 'ta') {
    return `அனுப்புநர்: ${sender}. பொருள்: ${subject}. முழு செய்தி: ${body || 'உள்ளடக்கம் இல்லை.'}`;
  }
  if (lang === 'hi') {
    return `प्रेषक: ${sender}। विषय: ${subject}। पूरा संदेश: ${body || 'कोई सामग्री उपलब्ध नहीं है।'}`;
  }
  return `Email from ${sender}. Subject: ${subject}. Full message: ${body || 'No readable email body found.'}`;
}
