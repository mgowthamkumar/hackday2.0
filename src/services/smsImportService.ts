import { extractUrlsFromText } from './linkInspectorService';

export type SmsImportSource = 'share-intent' | 'messages-import';

export interface ImportedSmsPayload {
  /** Exact, unmodified original SMS content preserved for analysis and history */
  originalMessage: string;
  sender: string | null;
  extractedUrls: string[];
  source: SmsImportSource;
}

const GENERIC_SHARE_TITLES = new Set([
  'messages',
  'sms',
  'text message',
  'shared message',
  'whatsapp',
  'forward',
  'message',
  'share',
]);

function normalizeSenderCandidate(raw: string): string | null {
  const cleaned = raw.trim().replace(/^["'<(\[]+|[>"')\]]+$/g, '').trim();
  if (!cleaned || cleaned.length > 48) return null;
  if (GENERIC_SHARE_TITLES.has(cleaned.toLowerCase())) return null;
  return cleaned;
}

/**
 * Extracts sender metadata from Share Intent title or common SMS header prefixes
 * without altering the original SMS message text.
 */
export function extractSenderMetadata(
  rawText: string,
  shareTitle?: string | null
): string | null {
  if (shareTitle && shareTitle.trim()) {
    const strippedTitle = shareTitle
      .trim()
      .replace(/^(?:sms|message|text)\s+from\s*[:\-]?\s*/i, '')
      .trim();
    const candidate = normalizeSenderCandidate(strippedTitle);
    if (candidate) return candidate;
  }

  // Match explicit exported SMS headers (e.g. "From: AD-HDFCBK", "Sender: +919876543210")
  const explicitHeader = rawText.match(
    /(?:^|\r?\n)\s*(?:from|sender|address)\s*:\s*([^\r\n]{2,48})/i
  );
  if (explicitHeader?.[1]) {
    const candidate = normalizeSenderCandidate(explicitHeader[1]);
    if (candidate) return candidate;
  }

  // Match Indian DLT sender ID headers at start of message (e.g., "AD-HDFCBK:", "VM-SBIBNK -")
  const dltMatch = rawText.match(/^\s*([A-Z]{2}-[A-Z0-9]{3,12})(?=\s*[:\-|\n])/);
  if (dltMatch?.[1]) {
    return dltMatch[1];
  }

  // Match phone number prefix at start of copied SMS ("+91 98765 43210:")
  const phoneHeader = rawText.match(/^\s*(\+?\d[\d\s-]{7,15}\d)(?=\s*[:\n])/);
  if (phoneHeader?.[1]) {
    const candidate = normalizeSenderCandidate(phoneHeader[1]);
    if (candidate) return candidate;
  }

  return null;
}

/**
 * Builds an ImportedSmsPayload while keeping originalMessage verbatim.
 */
export function parseImportedSms(params: {
  rawText?: string | null;
  shareTitle?: string | null;
  shareUrl?: string | null;
  explicitSender?: string | null;
  source: SmsImportSource;
}): ImportedSmsPayload | null {
  const raw = (params.rawText ?? '').replace(/\0/g, '');
  const sharedUrlTrimmed = (params.shareUrl ?? '').trim();

  // Preserve exact original message text without rewriting wording or punctuation.
  let originalMessage = raw;
  if (!originalMessage.trim() && sharedUrlTrimmed) {
    originalMessage = sharedUrlTrimmed;
  } else if (sharedUrlTrimmed && !originalMessage.includes(sharedUrlTrimmed)) {
    originalMessage = `${originalMessage}\n${sharedUrlTrimmed}`;
  }

  if (!originalMessage.trim()) return null;

  const sender =
    normalizeSenderCandidate(params.explicitSender || '') ||
    extractSenderMetadata(originalMessage, params.shareTitle);

  const urls = extractUrlsFromText(originalMessage);
  if (sharedUrlTrimmed && !urls.includes(sharedUrlTrimmed)) {
    urls.push(sharedUrlTrimmed);
  }

  return {
    originalMessage,
    sender,
    extractedUrls: Array.from(new Set(urls)),
    source: params.source,
  };
}

/**
 * Reads Web Share Target / Android Intent query parameters from either window.location.search
 * or HashRouter hash query string (e.g. ./?text=... or #/scanner?text=...).
 */
export function extractShareIntentFromWindow(): ImportedSmsPayload | null {
  if (typeof window === 'undefined') return null;

  const searchParams = new URLSearchParams(window.location.search);
  const hashParts = window.location.hash.split('?');
  const hashParams = new URLSearchParams(hashParts.length > 1 ? hashParts.slice(1).join('?') : '');

  const pick = (key: string): string =>
    searchParams.get(key) ?? hashParams.get(key) ?? '';

  const rawText = pick('text') || pick('body') || pick('sms');
  const shareTitle = pick('title');
  const shareUrl = pick('url');
  const explicitSender = pick('sender') || pick('from');

  if (!rawText && !shareUrl) return null;

  return parseImportedSms({
    rawText,
    shareTitle,
    shareUrl,
    explicitSender,
    source: 'share-intent',
  });
}

/**
 * Removes share query params cleanly after intake so page refreshes do not re-prompt.
 */
export function clearShareIntentParamsFromUrl(): void {
  if (typeof window === 'undefined' || !window.history?.replaceState) return;
  const cleanHash = (window.location.hash || '#/scanner').split('?')[0] || '#/scanner';
  const cleanUrl = `${window.location.pathname}${cleanHash}`;
  window.history.replaceState(null, '', cleanUrl);
}

export function isAndroidDevice(): boolean {
  if (typeof navigator === 'undefined') return false;
  return /android/i.test(navigator.userAgent || '');
}

export function isStandalonePwa(): boolean {
  if (typeof window === 'undefined') return false;
  return (
    window.matchMedia?.('(display-mode: standalone)').matches === true ||
    (navigator as Navigator & { standalone?: boolean }).standalone === true
  );
}
