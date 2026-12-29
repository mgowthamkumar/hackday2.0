import React, { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  CheckCircle2,
  Download,
  ExternalLink,
  Info,
  ShieldCheck,
  Smartphone,
  X,
} from 'lucide-react';
import {
  APK_APPLICATION_ID,
  APK_FILENAME,
  APK_MIN_ANDROID_MAJOR,
  APK_SIZE_MB,
  APK_VERSION,
  detectDevicePlatform,
  dismissAndroidPrompt,
  getAndroidMajorVersion,
  getApkDownloadUrl,
  getGitHubReleaseUrl,
  isAndroidPromptDismissed,
  isSupportedAndroidDevice,
  triggerApkDownload,
  type DevicePlatform,
} from '../../services/apkInstallService';

const LoanShieldLogo: React.FC<{ sizeClass?: string }> = ({ sizeClass = 'h-11 w-11' }) => {
  const [imgFailed, setImgFailed] = useState(false);
  const logoSrc = `${import.meta.env.BASE_URL}icon.svg`;

  if (imgFailed) {
    return (
      <div
        className={`flex ${sizeClass} shrink-0 items-center justify-center rounded-xl bg-[#5A3E2B] text-[#F8F6EF] shadow-sm`}
      >
        <ShieldCheck className="h-6 w-6 text-[#87A96B]" />
      </div>
    );
  }
  return (
    <img
      src={logoSrc}
      alt="LoanShield AI logo"
      onError={() => setImgFailed(true)}
      className={`${sizeClass} shrink-0 rounded-xl shadow-sm`}
    />
  );
};

const InstallInstructionsModal: React.FC<{
  open: boolean;
  onClose: () => void;
  onDownloadAgain: () => void;
  downloadUrl: string;
  releaseUrl: string;
}> = ({ open, onClose, onDownloadAgain, downloadUrl, releaseUrl }) => {
  if (!open || typeof document === 'undefined') return null;

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="loanshield-install-steps-title"
      className="fixed inset-0 z-[60] flex items-center justify-center p-4"
    >
      <div
        className="fixed inset-0 bg-[#252A22]/55 backdrop-blur-sm"
        onClick={onClose}
      />
      <div className="app-card relative z-10 max-h-[90vh] w-full max-w-md space-y-4 overflow-y-auto p-5 sm:p-6">
        <button
          type="button"
          onClick={onClose}
          aria-label="Close installation instructions"
          className="absolute right-3.5 top-3.5 rounded-xl p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)]"
        >
          <X className="h-5 w-5" />
        </button>

        <div className="flex items-center gap-3 pr-8">
          <LoanShieldLogo sizeClass="h-10 w-10" />
          <div>
            <h3
              id="loanshield-install-steps-title"
              className="font-editorial text-xl font-bold text-[#5A3E2B] dark:text-[#F8F6EF]"
            >
              Finish Installing LoanShield AI
            </h3>
            <p className="text-xs text-[var(--text-muted)]">
              v{APK_VERSION} · {APK_SIZE_MB} MB · Android {APK_MIN_ANDROID_MAJOR}.0+
            </p>
          </div>
        </div>

        <div className="rounded-xl border border-[#87A96B]/40 bg-[#DCE5D2]/50 p-3 text-xs text-[#304024] dark:bg-[#87A96B]/18 dark:text-[#C5D5B4]">
          Your browser started downloading <strong className="font-technical">{APK_FILENAME}</strong>.
          For security, Android browsers cannot install apps silently — follow these steps once the
          download completes.
        </div>

        <ol className="space-y-3 text-xs leading-relaxed text-[var(--text-ink)]">
          <li className="flex items-start gap-2.5">
            <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[#5A3E2B] text-[11px] font-bold text-[#F8F6EF]">
              1
            </span>
            <span>
              <strong>Open the downloaded APK:</strong> Tap the download notification in your
              browser, or open the <strong>Downloads</strong> / <strong>Files</strong> app and
              select <span className="font-technical">{APK_FILENAME}</span>.
            </span>
          </li>
          <li className="flex items-start gap-2.5">
            <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[#5A3E2B] text-[11px] font-bold text-[#F8F6EF]">
              2
            </span>
            <span>
              <strong>Allow install from your browser (if prompted):</strong> Android may show an
              &ldquo;Install unknown apps&rdquo; confirmation. Tap <strong>Settings</strong>, enable{' '}
              <strong>Allow from this source</strong> for Chrome/your browser, and go back.
            </span>
          </li>
          <li className="flex items-start gap-2.5">
            <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[#5A3E2B] text-[11px] font-bold text-[#F8F6EF]">
              3
            </span>
            <span>
              <strong>Install the signed app:</strong> Tap <strong>Install</strong> and wait a few
              seconds for Android to verify package{' '}
              <span className="font-technical">{APK_APPLICATION_ID}</span>.
            </span>
          </li>
          <li className="flex items-start gap-2.5">
            <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[#87A96B] text-[11px] font-bold text-[#252A22]">
              4
            </span>
            <span>
              <strong>Open LoanShield AI:</strong> Tap <strong>Open</strong> on the confirmation
              screen (or launch the <strong>LoanShield AI</strong> icon from your home screen).
            </span>
          </li>
        </ol>

        <div className="flex flex-wrap items-center gap-2 border-t border-[var(--border-subtle)] pt-3">
          <button
            type="button"
            onClick={onDownloadAgain}
            className="inline-flex min-h-[40px] flex-1 items-center justify-center gap-1.5 rounded-xl bg-[#87A96B] px-3.5 py-2 text-xs font-bold text-[#252A22] transition hover:bg-[#77995b]"
          >
            <Download className="h-4 w-4" />
            <span>Download Again</span>
          </button>
          <a
            href={releaseUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2 text-xs font-semibold text-[var(--text-ink)] hover:bg-[var(--bg-cream)]"
          >
            <ExternalLink className="h-3.5 w-3.5" />
            <span>GitHub Release</span>
          </a>
        </div>

        <p className="text-[10px] text-[var(--text-muted)]">
          Direct file URL:{' '}
          <a
            href={downloadUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="break-all underline underline-offset-2"
          >
            {downloadUrl}
          </a>
        </p>
      </div>
    </div>,
    document.body
  );
};

/**
 * Floating Android-only installation banner.
 * - Shown only on supported Android web browsers (hidden on iOS, Desktop, and inside native APK).
 * - Never auto-downloads; only downloads on explicit click of "Install App".
 * - Respects "Not Now" dismissal persistently via localStorage.
 * - Never requests browser notification permission.
 */
export const InstallAppPrompt: React.FC = () => {
  const [platform, setPlatform] = useState<DevicePlatform>('desktop');
  const [supportedAndroid, setSupportedAndroid] = useState(true);
  const [visible, setVisible] = useState(false);
  const [stepsOpen, setStepsOpen] = useState(false);

  const downloadUrl = getApkDownloadUrl();
  const releaseUrl = getGitHubReleaseUrl();

  useEffect(() => {
    const detected = detectDevicePlatform();
    setPlatform(detected);
    if (detected === 'android') {
      const ok = isSupportedAndroidDevice();
      setSupportedAndroid(ok);
      if (ok && !isAndroidPromptDismissed()) {
        setVisible(true);
      }
    }
  }, []);

  if (platform !== 'android') {
    return null;
  }

  const handleInstall = () => {
    triggerApkDownload(downloadUrl);
    setVisible(false);
    setStepsOpen(true);
  };

  const handleNotNow = () => {
    dismissAndroidPrompt();
    setVisible(false);
  };

  return (
    <>
      {visible && supportedAndroid && (
        <aside
          aria-label="Install LoanShield AI Android app"
          className="fixed bottom-24 left-3 right-3 z-50 mx-auto max-w-md md:bottom-5 md:left-auto md:right-5 md:mx-0 md:w-96"
        >
          <div className="app-card flex flex-col gap-3 border border-[#87A96B]/45 bg-[var(--bg-surface)] p-4 shadow-xl">
            <div className="flex items-start gap-3">
              <LoanShieldLogo />
              <div className="min-w-0 flex-1">
                <div className="flex items-start justify-between gap-2">
                  <h2 className="font-editorial text-lg font-bold leading-snug text-[#5A3E2B] dark:text-[#F8F6EF]">
                    Install LoanShield AI
                  </h2>
                  <button
                    type="button"
                    onClick={handleNotNow}
                    aria-label="Dismiss install banner"
                    className="rounded-lg p-1 text-[var(--text-muted)] hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)]"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>
                <p className="mt-0.5 text-xs leading-relaxed text-[var(--text-muted)]">
                  Protect against loan scams, phishing links &amp; suspicious SMS directly on your
                  phone. Signed Android app (v{APK_VERSION} · {APK_SIZE_MB} MB).
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleInstall}
                className="inline-flex min-h-[42px] flex-1 items-center justify-center gap-1.5 rounded-xl bg-[#87A96B] px-4 py-2 text-xs font-bold text-[#252A22] transition hover:bg-[#77995b]"
              >
                <Download className="h-4 w-4" />
                <span>Install App</span>
              </button>
              <button
                type="button"
                onClick={handleNotNow}
                className="inline-flex min-h-[42px] items-center justify-center rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-4 py-2 text-xs font-semibold text-[var(--text-muted)] transition hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)]"
              >
                Not Now
              </button>
            </div>
          </div>
        </aside>
      )}

      <InstallInstructionsModal
        open={stepsOpen}
        onClose={() => setStepsOpen(false)}
        onDownloadAgain={() => triggerApkDownload(downloadUrl)}
        downloadUrl={downloadUrl}
        releaseUrl={releaseUrl}
      />
    </>
  );
};

/**
 * Settings section giving dismissed Android users a way to install later,
 * and giving iPhone / Desktop visitors clear platform-appropriate guidance.
 */
export const InstallAppSection: React.FC = () => {
  const [platform, setPlatform] = useState<DevicePlatform>('desktop');
  const [supportedAndroid, setSupportedAndroid] = useState(true);
  const [androidMajor, setAndroidMajor] = useState<number | null>(null);
  const [stepsOpen, setStepsOpen] = useState(false);

  const downloadUrl = getApkDownloadUrl();
  const releaseUrl = getGitHubReleaseUrl();

  useEffect(() => {
    const detected = detectDevicePlatform();
    setPlatform(detected);
    if (detected === 'android') {
      setSupportedAndroid(isSupportedAndroidDevice());
      setAndroidMajor(getAndroidMajorVersion());
    }
  }, []);

  if (platform === 'native-app') {
    return (
      <section className="app-card p-5">
        <div className="flex items-center gap-3">
          <LoanShieldLogo sizeClass="h-10 w-10" />
          <div>
            <h2 className="flex items-center gap-1.5 font-editorial text-xl text-[#5A3E2B] dark:text-[#F8F6EF]">
              <CheckCircle2 className="h-4 w-4 text-[#87A96B]" />
              <span>LoanShield AI Android App</span>
            </h2>
            <p className="text-xs text-[var(--text-muted)]">
              You are already running the installed Android app (v{APK_VERSION}).
            </p>
          </div>
        </div>
      </section>
    );
  }

  return (
    <section className="app-card space-y-3 p-5">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div className="flex items-start gap-3">
          <LoanShieldLogo sizeClass="h-10 w-10" />
          <div className="space-y-0.5">
            <h2 className="flex items-center gap-1.5 font-editorial text-xl text-[#5A3E2B] dark:text-[#F8F6EF]">
              <Smartphone className="h-4 w-4 text-[#87A96B]" />
              <span>Install LoanShield AI App</span>
            </h2>
            {platform === 'android' ? (
              <p className="text-xs leading-relaxed text-[var(--text-muted)]">
                {supportedAndroid
                  ? `Download the signed Android release APK (v${APK_VERSION} · ${APK_SIZE_MB} MB · Android ${APK_MIN_ANDROID_MAJOR}.0+).`
                  : `Your device reports Android ${androidMajor}, which is older than the minimum supported Android ${APK_MIN_ANDROID_MAJOR}.0. You can continue using the website.`}
              </p>
            ) : platform === 'ios' ? (
              <p className="text-xs leading-relaxed text-[var(--text-muted)]">
                Android APK files cannot be installed on iPhone or iPad. To use LoanShield AI like
                an app on iOS, open this site in Safari and tap{' '}
                <strong>Share → Add to Home Screen</strong>.
              </p>
            ) : (
              <p className="text-xs leading-relaxed text-[var(--text-muted)]">
                The LoanShield AI APK is built for Android phones and tablets (Android{' '}
                {APK_MIN_ANDROID_MAJOR}.0+, v{APK_VERSION} · {APK_SIZE_MB} MB). Open this website on
                an Android device to install directly, or view the release on GitHub.
              </p>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {platform === 'android' && supportedAndroid && (
            <button
              type="button"
              onClick={() => {
                triggerApkDownload(downloadUrl);
                setStepsOpen(true);
              }}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl bg-[#87A96B] px-4 py-2 text-xs font-bold text-[#252A22] transition hover:bg-[#77995b]"
            >
              <Download className="h-4 w-4" />
              <span>Install App (APK)</span>
            </button>
          )}
          <a
            href={releaseUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2 text-xs font-semibold text-[var(--text-ink)] hover:bg-[var(--bg-cream)]"
          >
            <ExternalLink className="h-3.5 w-3.5" />
            <span>GitHub Release</span>
          </a>
        </div>
      </div>

      {platform === 'android' && supportedAndroid && (
        <button
          type="button"
          onClick={() => setStepsOpen(true)}
          className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#5A3E2B] underline underline-offset-2 dark:text-[#E2D4C0]"
        >
          <Info className="h-3.5 w-3.5" />
          <span>View Android installation steps</span>
        </button>
      )}

      <InstallInstructionsModal
        open={stepsOpen}
        onClose={() => setStepsOpen(false)}
        onDownloadAgain={() => triggerApkDownload(downloadUrl)}
        downloadUrl={downloadUrl}
        releaseUrl={releaseUrl}
      />
    </section>
  );
};

/**
 * Persistent "Install App" navigation button rendered in AppShell on both
 * GitHub Pages and Vercel (hidden inside the installed native Android APK).
 * Lets visitors install after dismissing the banner, and gives iOS/Desktop
 * visitors honest platform-appropriate instructions.
 */
export const InstallAppNavButton: React.FC<{ variant: 'sidebar' | 'header' }> = ({ variant }) => {
  const [platform, setPlatform] = useState<DevicePlatform>('desktop');
  const [supportedAndroid, setSupportedAndroid] = useState(true);
  const [modalOpen, setModalOpen] = useState(false);

  const downloadUrl = getApkDownloadUrl();
  const releaseUrl = getGitHubReleaseUrl();

  useEffect(() => {
    const detected = detectDevicePlatform();
    setPlatform(detected);
    if (detected === 'android') {
      setSupportedAndroid(isSupportedAndroidDevice());
    }
  }, []);

  if (platform === 'native-app') {
    return null;
  }

  const handleClick = () => {
    if (platform === 'android' && supportedAndroid) {
      triggerApkDownload(downloadUrl);
    }
    setModalOpen(true);
  };

  return (
    <>
      {variant === 'sidebar' ? (
        <button
          type="button"
          onClick={handleClick}
          className="mb-3 flex min-h-[42px] w-full items-center justify-center gap-2 rounded-xl bg-[#87A96B] px-3.5 py-2 text-xs font-bold text-[#252A22] shadow-sm transition hover:bg-[#77995b]"
        >
          <Download className="h-4 w-4 shrink-0" />
          <span>Install App</span>
        </button>
      ) : (
        <button
          type="button"
          onClick={handleClick}
          aria-label="Install LoanShield AI App"
          className="inline-flex min-h-[38px] items-center gap-1 rounded-xl bg-[#87A96B] px-2.5 py-1.5 text-[11px] font-bold text-[#252A22] transition hover:bg-[#77995b] md:hidden"
        >
          <Download className="h-3.5 w-3.5 shrink-0" />
          <span className="hidden sm:inline">Install App</span>
        </button>
      )}

      {platform === 'android' && supportedAndroid ? (
        <InstallInstructionsModal
          open={modalOpen}
          onClose={() => setModalOpen(false)}
          onDownloadAgain={() => triggerApkDownload(downloadUrl)}
          downloadUrl={downloadUrl}
          releaseUrl={releaseUrl}
        />
      ) : (
        modalOpen &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="loanshield-install-alt-title"
            className="fixed inset-0 z-[60] flex items-center justify-center p-4"
          >
            <div
              className="fixed inset-0 bg-[#252A22]/55 backdrop-blur-sm"
              onClick={() => setModalOpen(false)}
            />
            <div className="app-card relative z-10 w-full max-w-md space-y-4 p-5 sm:p-6">
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                aria-label="Close install dialog"
                className="absolute right-3.5 top-3.5 rounded-xl p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)]"
              >
                <X className="h-5 w-5" />
              </button>
              <div className="flex items-center gap-3 pr-8">
                <LoanShieldLogo sizeClass="h-10 w-10" />
                <div>
                  <h3
                    id="loanshield-install-alt-title"
                    className="font-editorial text-xl font-bold text-[#5A3E2B] dark:text-[#F8F6EF]"
                  >
                    Install LoanShield AI
                  </h3>
                  <p className="text-xs text-[var(--text-muted)]">
                    Android APK v{APK_VERSION} · {APK_SIZE_MB} MB · Android {APK_MIN_ANDROID_MAJOR}.0+
                  </p>
                </div>
              </div>
              <p className="text-xs leading-relaxed text-[var(--text-ink)]">
                {platform === 'ios'
                  ? 'Android APK files cannot be installed on iPhone or iPad. To use LoanShield AI like an app on iOS, open this website in Safari and tap Share → Add to Home Screen.'
                  : 'This signed APK is built for Android phones and tablets (Android 6.0+). Open this website on your Android device to install directly, or download the APK from the verified GitHub Release below to transfer it.'}
              </p>
              <div className="flex flex-wrap items-center gap-2 pt-1">
                {platform === 'desktop' && (
                  <a
                    href={downloadUrl}
                    download={APK_FILENAME}
                    rel="noopener noreferrer"
                    className="inline-flex min-h-[40px] flex-1 items-center justify-center gap-1.5 rounded-xl bg-[#87A96B] px-3.5 py-2 text-xs font-bold text-[#252A22] transition hover:bg-[#77995b]"
                  >
                    <Download className="h-4 w-4" />
                    <span>Download APK</span>
                  </a>
                )}
                <a
                  href={releaseUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex min-h-[40px] flex-1 items-center justify-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2 text-xs font-semibold text-[var(--text-ink)] hover:bg-[var(--bg-cream)]"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  <span>GitHub Release</span>
                </a>
              </div>
            </div>
          </div>,
          document.body
        )
      )}
    </>
  );
};
