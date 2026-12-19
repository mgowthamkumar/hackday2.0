/* LoanShield AI — Local analysis engine (shared by scanner and results pages)
 * On-device heuristic engine. No network calls, no cloud API. */
(function (global) {
  'use strict';

  const MODEL_VERSION = 'v1.0.0';

  const INDICATOR_DEFS = [
    {
      key: 'upfront',
      label: 'Upfront payment request',
      severity: 'high',
      whatEn: 'The message asks for money before a loan is disbursed (e.g., a processing or "advance" fee).',
      whyEn: 'Legitimate lenders generally do not require payment before approval or disbursement. Advance-fee demands are a common loan-scam pattern.',
      understandEn: 'Treat any request to pay before receiving a loan as a warning and verify the lender independently.',
      whatTa: 'கடன் வழங்கப்படும் முன் பணம் கொடுக்கக் கேட்பது (செயல்பாட்டு கட்டணம் போன்றது).',
      whyTa: 'பட்டியலிடப்பட்ட வழங்குநர்கள் பொதுவாக அனுமதி அல்லது வழங்கலுக்கு முன் பணம் கேட்டதில்லை. முன்-கடன் கட்டணக் கோரிக்கை ஒரு பொதுவான மோசடி முன்னுருவமாகும்.',
      understandTa: 'கடன் பெறும் முன் பணம் செலுத்துவதை எச்சரிக்கையாகக் கருதி, வழங்குநரை செயலில் சரிபார்க்கவும்.'
    },
    {
      key: 'unrealistic',
      label: 'Unrealistic loan promises',
      severity: 'high',
      whatEn: 'The message promises instant, guaranteed, or unusually large loan amounts.',
      whyEn: 'Truly instant, guaranteed approval for very large sums is rare and often used to lure victims into paying fees or sharing data.',
      understandEn: 'Be skeptical of guaranteed instant approvals, especially for large amounts.',
      whatTa: 'உடனடி, உறுதியான அல்லது அதிகப்படியான கடன் தொகை கொடுக்கும் வாக்குறுதிகள்.',
      whyTa: 'மிகப் பெரிய தொகைகளுக்கு உடனடி உறுதிப்படுத்தப்பட்ட அனுமதி அரிததாகும் மற்றும் பெரும்பாலும் பணம் அல்லது தகவல் பங்கேட்க வலியுறுத்தப் பயன்படுத்தப்படுகிறது.',
      understandTa: 'பெரிய தொகைகளுக்கான உடனடி உறுதியான அனுமதிகளை சந்தேகத்துடன் பார்க்கவும்.'
    },
    {
      key: 'urgency',
      label: 'Urgency and pressure',
      severity: 'medium',
      whatEn: 'The message uses urgent, limited-time, or pressure language to rush you.',
      whyEn: 'Scammers create time pressure to prevent careful thinking and independent verification.',
      understandEn: 'Slow down. Real lenders do not rely on fear or artificial deadlines.',
      whatTa: 'உங்களை வேகமாக்க அவசரம், நேரடி நேரம் அல்லது அழுத்தப்படுத்தும் வார்த்தைகள்.',
      whyTa: 'மோசடியாளர்கள் கவலைப்படுத்தவும் செயலில் சரிபார்ப்பதைத் தடுக்கவும் நேர அழுத்தம் உருவாக்குகிறார்கள்.',
      understandTa: 'அதிகமாக ஆராயுங்கள். உண்மையான வழங்குநர்கள் பயம் அல்லது கொள்கலன் காலக்கெடு பொதுவாகக் கொண்டாடுவதில்லை.'
    },
    {
      key: 'otp',
      label: 'OTP or PIN requests',
      severity: 'high',
      whatEn: 'The message requests an OTP, PIN, password, or similar security code.',
      whyEn: 'OTP and PINs exist to protect your account. No legitimate lender or bank will ask you to share them.',
      understandEn: 'Never share OTPs, PINs, or passwords with anyone, even someone claiming to be your bank.',
      whatTa: 'OTP, PIN, கடவுச்சொல் அல்லது போன்ற பாதுகாப்பு குறியீடுகளைக் கேட்கிறது.',
      whyTa: 'OTP மற்றும் PIN உங்கள் கணக்கைப் பாதுகாக்கின்றன. நேர்மையான வழங்குநர் அல்லது வங்கி அவற்றைப் பகிரவும் கேட்டுக்கொள்ளாது.',
      understandTa: 'உங்கள் வங்கி என்று கூறுவோரிடமிருந்தும் OTP, PIN அல்லது கடவுச்சொற்களைப் பகிர வேண்டாம்.'
    },
    {
      key: 'personal',
      label: 'Personal information collection',
      severity: 'medium',
      whatEn: 'The message requests personal or banking details such as card numbers, passwords, or account data.',
      whyEn: 'Collecting sensitive personal or banking data through unsolicited messages can enable identity theft or fraud.',
      understandEn: 'Only provide sensitive information through verified, official channels — never through an unsolicited link or message.',
      whatTa: 'கார்டு எண், கடவுச்சொல் அல்லது கணக்கு தகவல் போன்ற தனிப்பட்ட அல்லது வங்கி விவரங்களைக் கேட்கிறது.',
      whyTa: 'தெரியாத செய்திகள் மூலம் உணர்திறன் உணர்வு அல்லது வங்கி தகவல்களைச் சேகரிப்பது அடையாள ஒப்படைப்பு அல்லது மோசடிக்கு உதவும்.',
      understandTa: 'உணர்திறன் தகவல்களை சரிபார்க்கப்பட்ட, அதிகாரப்பூர்வ வழிகள் மூலம் மட்டுமே வழங்குங்கள் — தெரியாத இணைப்பு அல்லது செய்தியில் அல்ல.'
    },
    {
      key: 'url',
      label: 'Suspicious URL patterns',
      severity: 'high',
      whatEn: 'The message contains a link or shortened URL that may lead to a phishing or fraudulent page.',
      whyEn: 'Links can direct you to fake login pages, malware, or payment harvesting sites. They were never opened for you.',
      understandEn: 'Do not click links in unsolicited messages. Navigate to the organization through its official website or app instead.',
      whatTa: '஫ிஷிங் அல்லது மோசடி பக்கங்களுக்குச் செல்லக்கூடிய இணைப்பு அல்லது குறுக்கிய URL உள்ளது.',
      whyTa: 'இணைப்புகள் போல்ட்-கைப்பிடி லாஜின் பக்கங்கள், மென்வெர் அல்லது கட்டண சேகரிப்பு தளங்களுக்கு வழிவகுக்கக்கூடியவை. அவை உங்களுக்கு ஒருபோதும் திறக்கப்படவில்லை.',
      understandTa: 'தெரியாத செய்திகளில் உள்ள இணைப்புகளைக் கிளிக் செய்ய வேண்டாம். அமைப்பை அதன் அதிகாரப்பூர்வ வெப்ஸைட் அல்லது ஆப்பின் மூலம் நேரடியாகத் திறக்கவும்.'
    },
    {
      key: 'impersonation',
      label: 'Impersonation indicators',
      severity: 'high',
      whatEn: 'The message impersonates a bank, government body, or official entity, often with threat language.',
      whyEn: 'Impersonation of trusted institutions is used to build false confidence and prompt compliance.',
      understandEn: 'Verify the sender independently through official channels. Do not trust contact details supplied in the message.',
      whatTa: 'வங்கி, அரசு அமைப்பு அல்லது அதிகாரப்பூர்வ நபரை நகலெடுத்து, அடிக்கடி அடையாளம் காட்டும் வார்த்தைகளுடன் எழுதப்பட்டுள்ளது.',
      whyTa: 'நம்பகமான நிறுவனங்களை நகலெடுத்தல் உண்மையான நம்பிக்கையை உருவாக்கவும் கட்டுப்பாட்டை ஊக்குவிக்கவும் பயன்படுத்தப்படுகிறது.',
      understandTa: 'அனுப்பியவரை அதிகாரப்பூர்வ வழிகள் மூலம் செயலில் சரிபார்க்கவும். செய்தியில் வழங்கப்பட்ட தொடர்பு விவரங்களை நம்ப வேண்டாம்.'
    }
  ];

  function detectLanguage(text) {
    const hasTamilScript = /[\u0B80-\u0BFF]/.test(text);
    const hasLatin = /[A-Za-z]/.test(text);
    const hasOtherScript = /[\u0900-\u097F\u0400-\u04FF\u4E00-\u9FFF\u3040-\u30FF]/.test(text);
    const tamlishMarkers = /\b(vanakkam|evlo|evla|saapteem|saapthi|ellarum|romba|ketu|pathaan|panraka|solli|innum|enna|yaar)\b/i;

    if (hasOtherScript && !hasTamilScript) {
      return { code: 'unsupported', label: 'Unsupported language', supported: false, confidence: 0 };
    }
    if (hasTamilScript && hasLatin) {
      return { code: 'mixed', label: 'Mixed Tamil-English', supported: true, confidence: 0.95 };
    }
    if (hasTamilScript) {
      return { code: 'tamil', label: 'Tamil (தமிழ்)', supported: true, confidence: 0.97 };
    }
    if (hasLatin && tamlishMarkers.test(text)) {
      return { code: 'tanglish', label: 'Tanglish (Tamil in English script)', supported: true, confidence: 0.8 };
    }
    return { code: 'english', label: 'English', supported: true, confidence: 0.9 };
  }

  function safeActionsFor(category) {
    if (category === 'high') {
      return [
        'Do not pay unverified advance fees.',
        'Do not share OTP or PIN.',
        'Do not download unknown applications.',
        'Do not open suspicious URLs.',
        'Verify the lender independently through official sources.'
      ];
    }
    if (category === 'medium') {
      return [
        'Do not pay unverified advance fees.',
        'Do not share OTP or PIN.',
        'Do not open suspicious URLs.',
        'Verify the lender independently through official sources.'
      ];
    }
    return [
      'Do not pay unverified advance fees.',
      'Do not share OTP or PIN.',
      'Verify the lender independently through official sources.'
    ];
  }

  function analyzeStructured(text, mode) {
    const lower = text.toLowerCase();
    const matches = [];
    let score = 0;

    const rules = [
      { key: 'upfront', re: /\b(fee|charges?|processing fee|pay now|advance|upfront)\b/i, weight: 35 },
      { key: 'unrealistic', re: /\b(guaranteed|instant|approval is certain|certain.*approval|pre-approved|\d+\s*(lakh|crore)|5,00,000|500000)\b/i, weight: 20 },
      { key: 'urgency', re: /\b(urgent|limited offer|act now|hurry|immediately|today only|last chance|blocked)\b/i, weight: 20 },
      { key: 'otp', re: /\b(otp|pin|password|cvv)\b/i, weight: 25 },
      { key: 'personal', re: /\b(card number|credentials|account details|banking details)\b/i, weight: 20 },
      { key: 'url', re: /(https?:\/\/|www\.|bit\.ly|\w+\.(com|net|in|org|co)\b)/i, weight: 25 },
      { key: 'impersonation', re: /\b(your account will be blocked|account will be blocked|bank will suspend|official (notice|department)|government|rbi|on behalf of)\b/i, weight: 20 }
    ];

    rules.forEach(rule => {
      const m = lower.match(rule.re);
      if (m) {
        matches.push({ key: rule.key, label: rule.label, phrase: m[0], weight: rule.weight });
        score += rule.weight;
      }
    });

    score = Math.min(100, score);
    let category = 'low';
    if (score >= 70) category = 'high';
    else if (score >= 40) category = 'medium';

    const detectedKeys = new Set(matches.map(m => m.key));
    const indicators = INDICATOR_DEFS.map(def => ({
      key: def.key,
      label: def.label,
      severity: def.severity,
      detected: detectedKeys.has(def.key),
      whatEn: def.whatEn,
      whyEn: def.whyEn,
      understandEn: def.understandEn,
      whatTa: def.whatTa,
      whyTa: def.whyTa,
      understandTa: def.understandTa
    }));

    const highlights = [...new Set(matches.map(m => m.phrase))];

    return {
      score,
      category,
      status: 'Completed',
      language: detectLanguage(text),
      analysisDate: new Date().toISOString(),
      modelVersion: MODEL_VERSION,
      mode: mode || 'standard',
      indicators,
      highlights,
      safeActions: safeActionsFor(category),
      message: text,
      transparency: 'Automated analysis identifies warning signs based on pattern rules. It cannot guarantee legitimacy and is not a substitute for independent verification.'
    };
  }

  global.LoanShieldEngine = {
    MODEL_VERSION,
    INDICATOR_DEFS,
    detectLanguage,
    safeActionsFor,
    analyzeStructured
  };
})(window);
