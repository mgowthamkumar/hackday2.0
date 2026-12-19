import { LinkInspectionResult, LinkWarning, RiskLevel } from '../types/analysis';

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rb.gy',
  'cutt.ly', 'shorturl.at', 'tiny.cc', 'rebrand.ly', 'bl.ink', 'lnkd.in', 'soo.gd',
  's.id', 't.ly', 'v.gd', 'x.co', 'cli.re', 'clck.ru', 'db.tt', 'qr.ae', 'adf.ly',
]);

const SUSPICIOUS_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'mov', 'top', 'xyz', 'work', 'cam', 'ftp',
  'loan', 'click', 'link', 'country', 'kim', 'host', 'cyou', 'sbs', 'cfd', 'buzz', 'rest',
]);

const BRANDS = [
  'paypal', 'bank of america', 'wellsfargo', 'wells fargo', 'rbi', 'reserve bank of india',
  'google', 'microsoft', 'apple', 'amazon', 'netflix', 'whatsapp', 'instagram', 'facebook',
  'sbi', 'hdfc', 'icici', 'axis bank', 'kotak', 'idbi', 'bank', 'government', 'govt', 'official',
];

function normalizeLookalike(s: string): string {
  return s.toLowerCase().replace(/0/g, 'o').replace(/1/g, 'l').replace(/rn/g, 'm').replace(/vv/g, 'w');
}

function effectiveDomain(host: string): string {
  const labels = host.split('.');
  if (labels.length <= 2) return host;
  const secondLevel = new Set(['co', 'com', 'org', 'net', 'gov', 'ac', 'edu', 'firm', 'gen', 'res', 'in']);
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

export function inspectUrl(rawUrl: string): { result?: LinkInspectionResult; error?: string } {
  const input = rawUrl.trim();
  if (!input) return { error: 'Please enter a URL to inspect.' };

  let candidate = input;
  if (!/^https?:\/\//i.test(candidate) && !/^[\w-]+(\.[^\s/:]+)+/.test(candidate)) {
    return { error: 'Enter a valid URL (for example, https://example.com or a domain name).' };
  }
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `http://${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { error: 'The entered URL could not be parsed. Please check its format.' };
  }

  const protocol = parsed.protocol.replace(':', '');
  const host = parsed.hostname.toLowerCase();
  const port = parsed.port ? `:${parsed.port}` : '';
  const path = parsed.pathname || '/';
  const query = parsed.search || '';
  const hasCredentials = parsed.username !== '' || parsed.password !== '';

  const warnings: LinkWarning[] = [];
  const add = (label: string, detail: string, severity: RiskLevel, weight: number) =>
    warnings.push({ label, detail, severity, weight });

  const isIPv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
  const isIPv6 = host.startsWith('[') || host.includes(':');
  if (isIPv4 || isIPv6) {
    add(
      'IP-address-based URL',
      'The address uses a raw IP instead of a domain name, which can obscure the real destination.',
      'medium',
      40
    );
  }

  const hostNoWww = host.replace(/^www\./, '');
  const isShortener =
    SHORTENERS.has(hostNoWww) || [...SHORTENERS].some((s) => host === s || host.endsWith(`.${s}`));
  if (isShortener) {
    add(
      'URL shortener detected',
      'The link uses a shortening service, which hides the true destination without resolving it.',
      'medium',
      30
    );
  }

  const tld = host.split('.').pop() || '';
  if (SUSPICIOUS_TLDS.has(tld)) {
    add(
      'Unusual or high-risk TLD',
      `The domain uses ".${tld}", a top-level domain frequently seen in unsolicited scam links.`,
      'medium',
      20
    );
  }

  const eff = effectiveDomain(host);
  for (const brand of BRANDS) {
    const brandLower = brand.toLowerCase();
    if (host.includes(brandLower)) {
      const effNoWww = eff.replace(/^www\./, '');
      if (!effNoWww.startsWith(brandLower)) {
        add(
          'Lookalike domain pattern',
          `The term "${brand}" appears in the URL, but the registered domain "${eff}" does not belong to an official domain.`,
          'high',
          35
        );
        break;
      }
    } else if (normalizeLookalike(host).includes(normalizeLookalike(brandLower)) && !host.includes(brandLower)) {
      add(
        'Lookalike / misleading characters',
        `The hostname resembles "${brand}" using visually similar character substitutions.`,
        'medium',
        35
      );
      break;
    }
  }

  const labels = host.split('.');
  const subdomainCount = Math.max(0, labels.length - 2);
  if (subdomainCount > 3) {
    add(
      'Excessive subdomains',
      `The hostname contains ${subdomainCount} subdomain levels, which can hide the real registered domain.`,
      'low',
      15
    );
  }

  const suspiciousSubs = ['login', 'secure', 'verify', 'account', 'update', 'signin', 'auth', 'wallet', 'banking', 'claim', 'kyc'];
  if (labels.slice(0, -2).some((l) => suspiciousSubs.includes(l))) {
    add(
      'Phishing-style subdomain keywords',
      'A subdomain contains sensitive action words (such as login, verify, secure, or kyc).',
      'medium',
      20
    );
  }

  if (host.includes('xn--')) {
    add(
      'Punycode / encoded domain',
      'The domain uses punycode ("xn--"), which can disguise international characters to look like trusted brands.',
      'medium',
      30
    );
  }

  if (/[^\x00-\x7F]/.test(host)) {
    add(
      'Non-ASCII / mixed-script hostname',
      'The domain contains non-ASCII characters, which may indicate homoglyph impersonation.',
      'medium',
      30
    );
  }

  if (hasCredentials) {
    add(
      'Embedded userinfo before @',
      'The URL includes credentials or text before "@", a classic trick to disguise the real host.',
      'high',
      40
    );
  }

  const hyphenCount = (eff.match(/-/g) || []).length;
  if (hyphenCount > 2) {
    add(
      'Hyphenated domain structure',
      'The registered domain uses multiple hyphens, common in hastily created lookalike domains.',
      'low',
      15
    );
  }

  if (protocol !== 'https') {
    add(
      'Unencrypted HTTP protocol',
      'The URL uses HTTP instead of HTTPS. Note: HTTPS only encrypts transit and never guarantees legitimacy.',
      'medium',
      25
    );
  }

  const pct = (candidate.match(/%/g) || []).length;
  if (pct > 5 || /%2f|%2e|%00|%3c|%2525/i.test(candidate)) {
    add(
      'Heavily encoded URL pattern',
      'The URL uses unusual percent-encoding that can conceal redirects or destination paths.',
      'medium',
      25
    );
  }

  const riskScore = Math.min(100, warnings.reduce((s, w) => s + w.weight, 0));
  let riskLevel: RiskLevel = 'low';
  if (riskScore >= 60) riskLevel = 'high';
  else if (riskScore >= 25) riskLevel = 'medium';

  let explanation: string;
  if (warnings.length === 0) {
    explanation =
      'No elevated structural risk indicators were detected in this URL string. This is not proof of legitimacy — verify the domain independently before visiting.';
  } else if (riskLevel === 'high') {
    explanation =
      'Multiple high-risk URL characteristics were detected locally without opening the link. Do not open or enter personal details on this destination.';
  } else {
    explanation =
      'Some structural characteristics warrant caution. Review the indicators below and confirm the official website independently before proceeding.';
  }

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
      explanation,
      next_steps: [
        'Never click or open suspicious links directly from SMS or WhatsApp.',
        'Do not enter banking credentials, Aadhaar/PAN, UPI PIN, or OTPs.',
        'Type the lender’s official website address manually or use their verified app.',
        'If unsolicited, delete the message and report it via Chakshu / Cybercrime portal.',
      ],
      inspected_at: new Date().toISOString(),
    },
  };
}
