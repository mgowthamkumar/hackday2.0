/**
 * LoanShield AI — Public Android APK Detection, Persistence & Download Service
 *
 * Strictly user-initiated downloads only (zero automatic downloads, zero
 * notification permission prompts, zero fake/mock URLs).
 */

export type DevicePlatform = 'native-app' | 'android' | 'ios' | 'desktop';

export const APK_VERSION = '1.0';
export const APK_APPLICATION_ID = 'ai.loanshield.app';
export const APK_FILENAME = 'LoanShield-AI-v1.0.apk';
export const APK_SIZE_MB = '11.09';
export const APK_MIN_ANDROID_MAJOR = 6; // minSdkVersion 23 (Android 6.0 Marshmallow)

export const DEFAULT_GITHUB_RELEASE_URL =
  'https://github.com/mgowthamkumar/hackday2.0/releases/tag/v1.0';
export const DEFAULT_APK_DOWNLOAD_URL =
  'https://github.com/mgowthamkumar/hackday2.0/releases/download/v1.0/LoanShield-AI-v1.0.apk';

export const INSTALL_PROMPT_DISMISSED_KEY = 'loanshield_apk_prompt_dismissed_v1';

export function getApkDownloadUrl(): string {
  const configured = (import.meta.env.VITE_APK_DOWNLOAD_URL as string | undefined)?.trim();
  if (configured && /^https:\/\//i.test(configured)) {
    return configured;
  }
  return DEFAULT_APK_DOWNLOAD_URL;
}

export function getGitHubReleaseUrl(): string {
  const configured = (import.meta.env.VITE_APK_RELEASE_URL as string | undefined)?.trim();
  if (configured && /^https:\/\//i.test(configured)) {
    return configured;
  }
  return DEFAULT_GITHUB_RELEASE_URL;
}

export function isRunningInsideNativeApp(): boolean {
  if (typeof window === 'undefined') return false;
  const cap = (window as { Capacitor?: { isNativePlatform?: () => boolean } }).Capacitor;
  try {
    return Boolean(cap?.isNativePlatform?.());
  } catch {
    return false;
  }
}

export function detectDevicePlatform(
  userAgent?: string,
  maxTouchPoints?: number,
  uaDataPlatform?: string,
  uaDataMobile?: boolean
): DevicePlatform {
  if (userAgent === undefined && isRunningInsideNativeApp()) {
    return 'native-app';
  }
  if (typeof navigator === 'undefined' && userAgent === undefined) {
    return 'desktop';
  }
  const ua = userAgent ?? navigator.userAgent ?? '';
  const touch = maxTouchPoints ?? navigator.maxTouchPoints ?? 0;
  const navWithUaData = (typeof navigator !== 'undefined'
    ? (navigator as Navigator & { userAgentData?: { platform?: string; mobile?: boolean } })
    : undefined);
  const platformHint = uaDataPlatform ?? navWithUaData?.userAgentData?.platform ?? '';
  const mobileHint = uaDataMobile ?? navWithUaData?.userAgentData?.mobile ?? false;

  if (/iphone|ipad|ipod/i.test(ua)) return 'ios';
  // iPadOS 13+ desktop mode reports Macintosh with multi-touch points
  if (/macintosh/i.test(ua) && touch > 1) return 'ios';

  if (
    platformHint.toLowerCase() === 'android' ||
    /android/i.test(ua) ||
    (mobileHint && /linux/i.test(ua))
  ) {
    return 'android';
  }
  return 'desktop';
}

export function getAndroidMajorVersion(userAgent?: string): number | null {
  const ua = userAgent ?? (typeof navigator !== 'undefined' ? navigator.userAgent ?? '' : '');
  const match = ua.match(/Android\s+(\d+)(?:\.\d+)?/i);
  if (!match) return null;
  const major = Number.parseInt(match[1], 10);
  return Number.isFinite(major) ? major : null;
}

export function isSupportedAndroidDevice(userAgent?: string): boolean {
  const major = getAndroidMajorVersion(userAgent);
  // Modern Chromium reduced UA omits minor versions or reports Android 10+;
  // treat missing version string on an Android-platform hint as supported.
  if (major === null) return true;
  return major >= APK_MIN_ANDROID_MAJOR;
}

export function isAndroidPromptDismissed(): boolean {
  try {
    if (typeof localStorage === 'undefined') return false;
    return localStorage.getItem(INSTALL_PROMPT_DISMISSED_KEY) === '1';
  } catch {
    return false;
  }
}

export function dismissAndroidPrompt(): void {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(INSTALL_PROMPT_DISMISSED_KEY, '1');
    }
  } catch {
    // ignore storage errors
  }
}

export function triggerApkDownload(url?: string): boolean {
  if (typeof document === 'undefined') return false;
  const targetUrl = url && /^https:\/\//i.test(url) ? url : getApkDownloadUrl();
  const anchor = document.createElement('a');
  anchor.href = targetUrl;
  anchor.download = APK_FILENAME;
  anchor.rel = 'noopener noreferrer';
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  return true;
}
