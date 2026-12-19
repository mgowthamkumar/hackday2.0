import { LinkInspectionResult, LinkWarning, RiskLevel } from '../types/analysis';

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rb.gy',
  'cutt.ly', 'shorturl.at', 'tiny.cc', 'rebrand.ly', 'bl.ink', 'lnkd.in',
]);

const SUSPICIOUS_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'mov', 'top', 'xyz', 'work', 'cam',
  'loan', 'click', 'link', 'country', 'kim', 'host', 'cyou', 'sbs', 'cfd', 'buzz',
]);

const BRANDS = [
  'paypal', 'rbi', 'reserve bank of india', 'google', 'microsoft', 'apple', 'amazon',
  'whatsapp', 'sbi', 'hdfc', 'icici', 'axis bank', 'kotak', 'bank', 'government', 'govt',
];

function normalizeLookalike(s: string): string {
  return s.toLowerCase().replace(/0/g, 'o').replace(/1/g, 'l').replace(/rn/g, 'm').replace(/vv/g, 'w');
}

function effectiveDomain(host: string): string {
  const labels = host.split('.');
  if (labels.length <= 2) return host;
  const secondLevel = new Set(['co', 'com', 'org', 'net', 'gov', 'ac', 'edu', 'in']);
  if (secondLevel.has(labels[labels.length - 2]) && labels.length >= 3) {
    return labels.slice(-3).join('.');
  }
  return labels.slice(-2).join('.');
}

export function extractUrlsFromText(text: string): string[] {
  if (!text) return [];
  const matches = text.match(
    /(https?:\/\/[^\s"'<>]+|www\.[^\s"'<>]+|\b[a-z0-9-]+\.(?:com|net|org|in|co\.in|io|ly|me|tk|ml|ga|cf|xyz|loan|click)(?:\/[^\s"'<>]*)?)/gi
  );
  return matches ? Array.from(new Set(matches)) : [];
}

export function inspectUrl(rawUrl: string): { result?: LinkInspectionResult; errorKey?: 'empty' | 'invalid' } {
  const input = rawUrl.trim();
  if (!input) return { errorKey: 'empty' };

  let candidate = input;
  if (!/^https?:\/\//i.test(candidate) && !/^[\w-]+(\.[^\s/:]+)+/.test(candidate)) {
    return { errorKey: 'invalid' };
  }
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `http://${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { errorKey: 'invalid' };
  }

  const protocol = parsed.protocol.replace(':', '');
  const host = parsed.hostname.toLowerCase();
  const port = parsed.port ? `:${parsed.port}` : '';
  const path = parsed.pathname || '/';
  const query = parsed.search || '';
  const hasCredentials = parsed.username !== '' || parsed.password !== '';

  const warnings: LinkWarning[] = [];
  const add = (w: LinkWarning) => warnings.push(w);

  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.startsWith('[') || host.includes(':')) {
    add({
      key: 'ip',
      label: 'Uses numbers (IP address) instead of a website name',
      label_ta: 'பெயருக்குப் பதிலாக எண்கள் (IP முகவரி) உள்ளது',
      label_hi: 'वेबसाइट नाम की जगह नंबर (IP पता) है',
      detail: 'Scam links often hide behind raw numbers so you cannot recognize the website.',
      detail_ta: 'உண்மையான தளத்தை மறைக்க எண்களைப் பயன்படுத்துவார்கள்.',
      detail_hi: 'असली वेबसाइट छुपाने के लिए अक्सर सीधे नंबरों का उपयोग किया जाता है।',
      severity: 'medium',
      weight: 40,
    });
  }

  const hostNoWww = host.replace(/^www\./, '');
  if (SHORTENERS.has(hostNoWww) || [...SHORTENERS].some((s) => host === s || host.endsWith(`.${s}`))) {
    add({
      key: 'shortener',
      label: 'Shortened link hides the real destination',
      label_ta: 'குறுக்கிய இணைப்பு உண்மையான தளத்தை மறைக்கிறது',
      label_hi: 'छोटा लिंक असली वेबसाइट को छुपाता है',
      detail: 'Short links do not show where they actually take you until clicked.',
      detail_ta: 'இதைத் தொடும் வரை எந்தத் தளத்திற்குப் போகும் என்பது தெரியாது.',
      detail_hi: 'क्लिक करने से पहले यह पता नहीं चलता कि यह किस वेबसाइट पर ले जाएगा।',
      severity: 'medium',
      weight: 30,
    });
  }

  const tld = host.split('.').pop() || '';
  if (SUSPICIOUS_TLDS.has(tld)) {
    add({
      key: 'tld',
      label: `Unusual domain ending (.${tld})`,
      label_ta: `வழக்கத்திற்கு மாறான இணைய முடிவு (.${tld})`,
      label_hi: `असामान्य वेबसाइट अंत (.${tld})`,
      detail: `Links ending in ".${tld}" are frequently used in temporary scam websites.`,
      detail_ta: `".${tld}" போன்ற முடிவுகள் தற்காலிக மோசடி தளங்களில் அதிகம் பயன்படும்.`,
      detail_hi: `".${tld}" जैसे पते अस्थायी नकली वेबसाइटों में ज़्यादा इस्तेमाल होते हैं।`,
      severity: 'medium',
      weight: 20,
    });
  }

  const eff = effectiveDomain(host);
  for (const brand of BRANDS) {
    if (host.includes(brand)) {
      if (!eff.replace(/^www\./, '').startsWith(brand)) {
        add({
          key: 'lookalike',
          label: `Imitates a trusted name ("${brand}")`,
          label_ta: `நம்பகமான பெயரைப் போலத் தோன்றுகிறது ("${brand}")`,
          label_hi: `भरोसेमंद नाम की नकल ("${brand}")`,
          detail: `Uses "${brand}" inside the address, but "${eff}" is not the official domain.`,
          detail_ta: `முகவரியில் "${brand}" இருந்தாலும் "${eff}" அதிகாரப்பூர்வ தளம் அல்ல.`,
          detail_hi: `पते में "${brand}" लिखा है, लेकिन "${eff}" आधिकारिक वेबसाइट नहीं है।`,
          severity: 'high',
          weight: 35,
        });
        break;
      }
    } else if (normalizeLookalike(host).includes(normalizeLookalike(brand)) && !host.includes(brand)) {
      add({
        key: 'homoglyph',
        label: `Spelling trick resembling "${brand}"`,
        label_ta: `"${brand}" போல எழுத்து மாற்றம்`,
        label_hi: `"${brand}" से मिलती-जुलती गलत वर्तनी`,
        detail: 'Uses lookalike letters or digits to imitate a known brand.',
        detail_ta: 'அறிந்த பெயரைப் போலக் காட்ட ஒத்த எழுத்துக்களைப் பயன்படுத்துகிறது.',
        detail_hi: 'ब्रांड जैसा दिखने के लिए मिलते-जुलते अक्षरों या अंकों का उपयोग किया गया है।',
        severity: 'medium',
        weight: 35,
      });
      break;
    }
  }

  const labels = host.split('.');
  const subdomainCount = Math.max(0, labels.length - 2);
  const suspiciousSubs = ['login', 'secure', 'verify', 'account', 'update', 'kyc', 'claim'];
  if (labels.slice(0, -2).some((l) => suspiciousSubs.includes(l))) {
    add({
      key: 'subdomain',
      label: 'Action words like "login" or "kyc" in subdomain',
      label_ta: 'முகவரியில் "login" அல்லது "kyc" போன்ற சொற்கள்',
      label_hi: 'पते में "login" या "kyc" जैसे शब्द',
      detail: 'Fake sites add words like verify or kyc to look official.',
      detail_ta: 'அதிகாரப்பூர்வ தளம் போலக் காட்ட kyc அல்லது verify எனச் சேர்ப்பார்கள்.',
      detail_hi: 'असली दिखने के लिए पते में verify या kyc जैसे शब्द जोड़े जाते हैं।',
      severity: 'medium',
      weight: 20,
    });
  }

  if (hasCredentials) {
    add({
      key: 'userinfo',
      label: 'Contains hidden "@" redirect trick',
      label_ta: '"@" குறியீட்டுடன் கூடிய குழப்பமான முகவரி',
      label_hi: 'पते में "@" वाला भ्रामक हिस्सा',
      detail: 'Text before "@" can trick you about which website actually opens.',
      detail_ta: '"@" குறியீட்டிற்கு முன் உள்ள பெயர் உண்மையான தளத்தை மறைக்கும்.',
      detail_hi: '"@" से पहले लिखा हिस्सा असली वेबसाइट को छुपा सकता है।',
      severity: 'high',
      weight: 40,
    });
  }

  if ((eff.match(/-/g) || []).length > 2) {
    add({
      key: 'hyphens',
      label: 'Many hyphens (-) in domain name',
      label_ta: 'பெயரில் அதிக கோடுகள் (-) உள்ளன',
      label_hi: 'वेबसाइट नाम में कई डैश (-) हैं',
      detail: 'Multiple hyphens are common in newly created lookalike sites.',
      detail_ta: 'போலி தளங்களில் பல கோடுகள் (-) பயன்படுத்தப்படும்.',
      detail_hi: 'नकली वेबसाइटों के नाम में अक्सर कई डैश (-) होते हैं।',
      severity: 'low',
      weight: 15,
    });
  }

  if (protocol !== 'https') {
    add({
      key: 'http',
      label: 'Unencrypted connection (HTTP instead of HTTPS)',
      label_ta: 'பாதுகாப்பற்ற இணைப்பு (HTTPS இல்லை)',
      label_hi: 'असुरक्षित कनेक्शन (HTTPS नहीं है)',
      detail: 'The link uses HTTP rather than HTTPS.',
      detail_ta: 'இந்த இணைப்பில் HTTPS பாதுகாப்பு இல்லை.',
      detail_hi: 'इस लिंक में HTTPS सुरक्षा नहीं है।',
      severity: 'medium',
      weight: 25,
    });
  }

  const riskScore = Math.min(100, warnings.reduce((s, w) => s + w.weight, 0));
  let riskLevel: RiskLevel = 'low';
  if (riskScore >= 60) riskLevel = 'high';
  else if (riskScore >= 25) riskLevel = 'medium';

  return {
    result: {
      input,
      protocol,
      host,
      port,
      path,
      query,
      has_credentials: hasCredentials,
      tld,
      effective_domain: eff,
      subdomain_count: subdomainCount,
      warnings,
      risk_score: riskScore,
      risk_level: riskLevel,
      inspected_at: new Date().toISOString(),
    },
  };
}
