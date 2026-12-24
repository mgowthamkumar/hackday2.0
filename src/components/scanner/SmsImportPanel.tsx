import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ClipboardPaste,
  Link2,
  Lock,
  MessageSquareText,
  ScanSearch,
  Share2,
  Upload,
  UserCheck,
  X,
} from 'lucide-react';
import { useTranslation } from '../../i18n/useTranslation';
import { useAppStore } from '../../stores/appStore';
import {
  extractSenderMetadata,
  ImportedSmsPayload,
  isAndroidDevice,
  isStandalonePwa,
  parseImportedSms,
  SmsImportSource,
} from '../../services/smsImportService';
import { extractUrlsFromText } from '../../services/linkInspectorService';
import {
  clearPendingShareRecovery,
  persistPendingShareForRecovery,
} from '../../services/androidShareBridge';
import { getConfiguredBackendUrl } from '../../services/backendRiskClient';

export type ImportAnalysisMode = 'local' | 'backend';

interface SmsImportPanelProps {
  open: boolean;
  initialPayload?: ImportedSmsPayload | null;
  analyzing?: boolean;
  onClose: () => void;
  onAnalyzeImported: (
    payload: ImportedSmsPayload,
    mode: ImportAnalysisMode
  ) => Promise<void> | void;
  onLoadIntoScanner: (payload: ImportedSmsPayload) => void;
}

const MAX_IMPORT_CHARS = 2000;
const MAX_MESSAGE_FILE_BYTES = 200 * 1024;

export const SmsImportPanel: React.FC<SmsImportPanelProps> = ({
  open,
  initialPayload,
  analyzing = false,
  onClose,
  onAnalyzeImported,
  onLoadIntoScanner,
}) => {
  const { t } = useTranslation();
  const { pushToast } = useAppStore();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [rawMessage, setRawMessage] = useState('');
  const [sender, setSender] = useState('');
  const [source, setSource] = useState<SmsImportSource>('messages-import');
  const [analysisMode, setAnalysisMode] = useState<ImportAnalysisMode>('local');
  const [consentChecked, setConsentChecked] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const hasBackendUrl = Boolean(getConfiguredBackendUrl());

  useEffect(() => {
    if (!initialPayload) return;
    setRawMessage(initialPayload.originalMessage.slice(0, MAX_IMPORT_CHARS));
    setSender(initialPayload.sender || '');
    setSource(initialPayload.source);
    setConsentChecked(false);
    setLocalError(null);
  }, [initialPayload]);

  const extractedUrls = useMemo(() => extractUrlsFromText(rawMessage), [rawMessage]);
  const isAndroid = useMemo(() => isAndroidDevice(), []);
  const isStandalone = useMemo(() => isStandalonePwa(), []);

  if (!open) return null;

  const buildCurrentPayload = (): ImportedSmsPayload | null => {
    if (!rawMessage.trim()) return null;
    const resolvedSender =
      sender.trim() || extractSenderMetadata(rawMessage, null) || null;
    return {
      originalMessage: rawMessage,
      sender: resolvedSender,
      extractedUrls,
      source,
    };
  };

  const applyParsedPayload = (parsed: ImportedSmsPayload | null) => {
    if (!parsed) {
      pushToast(t.home.toastClipboardEmpty, 'info');
      return;
    }
    setRawMessage(parsed.originalMessage.slice(0, MAX_IMPORT_CHARS));
    if (parsed.sender) setSender(parsed.sender);
    setSource(parsed.source);
    setLocalError(null);
    pushToast(t.smsImport.toastImported, 'success');
  };

  const handleClipboardImport = async () => {
    try {
      if (!navigator.clipboard?.readText) {
        pushToast(t.home.toastClipboardDenied, 'info');
        return;
      }
      const clip = await navigator.clipboard.readText();
      if (!clip.trim()) {
        pushToast(t.home.toastClipboardEmpty, 'info');
        return;
      }
      applyParsedPayload(
        parseImportedSms({ rawText: clip, source: 'messages-import' })
      );
    } catch {
      pushToast(t.home.toastClipboardDenied, 'warning');
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > MAX_MESSAGE_FILE_BYTES) {
      setLocalError(t.smsImport.errFileRead);
      return;
    }
    try {
      const content = await file.text();
      const parsed = parseImportedSms({
        rawText: content,
        source: 'messages-import',
      });
      if (!parsed) {
        setLocalError(t.smsImport.errFileRead);
        return;
      }
      applyParsedPayload(parsed);
    } catch {
      setLocalError(t.smsImport.errFileRead);
    }
  };

  const handleAnalyzeClick = async () => {
    const payload = buildCurrentPayload();
    if (!payload) {
      setLocalError(t.scanner.errEmpty);
      return;
    }
    if (payload.originalMessage.trim().length < 10) {
      setLocalError(t.scanner.errShort);
      return;
    }
    if (!consentChecked) return;
    setLocalError(null);
    persistPendingShareForRecovery(payload);
    await onAnalyzeImported(payload, analysisMode);
  };

  const handleLoadClick = () => {
    const payload = buildCurrentPayload();
    if (!payload) {
      setLocalError(t.scanner.errEmpty);
      return;
    }
    setLocalError(null);
    clearPendingShareRecovery();
    onLoadIntoScanner(payload);
  };

  const handleCancelClick = () => {
    clearPendingShareRecovery();
    setRawMessage('');
    setSender('');
    setConsentChecked(false);
    setLocalError(null);
    onClose();
  };

  return (
    <section
      aria-label={t.smsImport.title}
      className="app-card border-2 border-[#87A96B]/60 p-5 sm:p-6"
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <span className="mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-[#DCE5D2] text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
            <MessageSquareText className="h-5 w-5" aria-hidden="true" />
          </span>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-editorial text-xl text-[#5A3E2B] dark:text-[#F8F6EF]">
                {t.smsImport.title}
              </h2>
              {source === 'share-intent' && (
                <span className="inline-flex items-center gap-1 rounded-full bg-[#DCE5D2] px-2.5 py-0.5 text-xs font-semibold text-[#304024] dark:bg-[#87A96B]/20 dark:text-[#C5D5B4]">
                  <Share2 className="h-3 w-3" />
                  <span>{t.smsImport.shareActiveBadge}</span>
                </span>
              )}
            </div>
            <p className="mt-1 text-sm leading-relaxed text-[var(--text-muted)]">
              {t.smsImport.subtitle}
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={handleCancelClick}
          aria-label={t.app.close}
          className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[var(--border-subtle)] text-[var(--text-muted)] hover:bg-[var(--bg-cream)] hover:text-[var(--text-ink)]"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Android Share Intent & Fallback Info */}
      <div className="mt-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-cream)]/70 p-3.5 text-xs leading-relaxed">
        <div className="flex items-center gap-1.5 font-bold text-[#5A3E2B] dark:text-[#E2D4C0]">
          <Share2 className="h-3.5 w-3.5 text-[#87A96B]" />
          <span>{t.smsImport.shareGuideTitle}</span>
        </div>
        <p className="mt-1 text-[var(--text-ink)]">{t.smsImport.shareGuideBody}</p>
        {(!isAndroid || !isStandalone) && (
          <p className="mt-1 text-[var(--text-muted)]">{t.smsImport.shareBrowserNote}</p>
        )}
      </div>

      {/* Import Triggers */}
      <div className="mt-4 flex flex-wrap gap-2">
        <button
          type="button"
          onClick={handleClipboardImport}
          className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2 text-sm font-semibold transition hover:bg-[var(--bg-cream)]"
        >
          <ClipboardPaste className="h-4 w-4 text-[#87A96B]" />
          <span>{t.smsImport.pasteFromMessagesBtn}</span>
        </button>

        <button
          type="button"
          onClick={() => fileInputRef.current?.click()}
          className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2 text-sm font-semibold transition hover:bg-[var(--bg-cream)]"
        >
          <Upload className="h-4 w-4 text-[#5A3E2B] dark:text-[#E2D4C0]" />
          <span>{t.smsImport.uploadFileBtn}</span>
        </button>

        <input
          ref={fileInputRef}
          type="file"
          accept=".txt,.text,text/plain"
          onChange={handleFileChange}
          className="hidden"
        />
      </div>

      {/* Preserved Original Message Field */}
      <div className="mt-4 space-y-3">
        <div>
          <label htmlFor="message-import-text" className="text-xs font-bold text-[var(--text-ink)]">
            {t.smsImport.manualLabel}
          </label>
          <textarea
            id="message-import-text"
            rows={4}
            maxLength={MAX_IMPORT_CHARS}
            value={rawMessage}
            onChange={(e) => {
              const val = e.target.value;
              setRawMessage(val);
              if (!sender.trim()) {
                const autoSender = extractSenderMetadata(val, null);
                if (autoSender) setSender(autoSender);
              }
              if (localError) setLocalError(null);
            }}
            placeholder={t.smsImport.manualPlaceholder}
            className="mt-1.5 w-full rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5 text-sm leading-relaxed text-[var(--text-ink)] focus:border-[#87A96B] focus:outline-none"
          />
          <p className="mt-1 flex items-center gap-1.5 text-xs text-[var(--text-muted)]">
            <Lock className="h-3.5 w-3.5 text-[#87A96B]" />
            <span>{t.smsImport.preservedNotice}</span>
          </p>
        </div>

        {/* Sender Metadata Input (optional) */}
        <div>
          <label
            htmlFor="message-import-sender"
            className="flex items-center gap-1.5 text-xs font-bold text-[var(--text-ink)]"
          >
            <UserCheck className="h-3.5 w-3.5 text-[#5A3E2B] dark:text-[#E2D4C0]" />
            <span>{t.smsImport.senderLabel}</span>
          </label>
          <input
            id="message-import-sender"
            type="text"
            maxLength={48}
            value={sender}
            onChange={(e) => setSender(e.target.value)}
            placeholder={t.smsImport.senderPlaceholder}
            className="mt-1.5 min-h-[42px] w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2 text-sm text-[var(--text-ink)] focus:border-[#87A96B] focus:outline-none"
          />
        </div>

        {/* Extracted URLs (read-only preview — never clickable) */}
        {extractedUrls.length > 0 && (
          <div className="rounded-xl border border-[#D5851F]/35 bg-[#D5851F]/10 p-3">
            <div className="flex items-center gap-1.5 text-xs font-bold text-[#8F5309] dark:text-[#F1AC4D]">
              <Link2 className="h-3.5 w-3.5" />
              <span>{t.smsImport.extractedUrlsLabel}</span>
            </div>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {extractedUrls.map((u) => (
                <code
                  key={u}
                  className="break-all rounded-lg bg-[var(--bg-surface)] px-2.5 py-1 font-technical text-xs text-[var(--text-ink)]"
                >
                  {u}
                </code>
              ))}
            </div>
          </div>
        )}
      </div>

      {localError && (
        <div
          role="alert"
          className="mt-3 rounded-xl border border-[#C7473B]/40 bg-[#C7473B]/10 px-3.5 py-2.5 text-xs font-medium text-[#B5372C] dark:text-[#F28D83]"
        >
          {localError}
        </div>
      )}

      {/* Engine Mode & Explicit Consent before Analysis */}
      <div className="mt-4 space-y-3 border-t border-[var(--border-subtle)] pt-4">
        <div>
          <div className="text-xs font-bold text-[var(--text-ink)]">
            {t.smsImport.engineChoiceLabel}
          </div>
          <div className="mt-2 grid gap-2 sm:grid-cols-2">
            <button
              type="button"
              onClick={() => {
                setAnalysisMode('local');
                setConsentChecked(false);
              }}
              className={`rounded-xl border p-3 text-left transition ${
                analysisMode === 'local'
                  ? 'border-[#87A96B] bg-[#DCE5D2]/50 dark:bg-[#87A96B]/20'
                  : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)]'
              }`}
            >
              <div className="text-xs font-bold text-[#304024] dark:text-[#F8F6EF]">
                {t.smsImport.engineOnDeviceTitle}
              </div>
              <div className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
                {t.smsImport.engineOnDeviceDesc}
              </div>
            </button>

            <button
              type="button"
              disabled={!hasBackendUrl}
              onClick={() => {
                setAnalysisMode('backend');
                setConsentChecked(false);
              }}
              className={`rounded-xl border p-3 text-left transition disabled:opacity-50 ${
                analysisMode === 'backend'
                  ? 'border-[#87A96B] bg-[#DCE5D2]/50 dark:bg-[#87A96B]/20'
                  : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)]'
              }`}
            >
              <div className="text-xs font-bold text-[#5A3E2B] dark:text-[#F8F6EF]">
                {t.smsImport.engineBackendTitle}
              </div>
              <div className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
                {hasBackendUrl
                  ? t.smsImport.engineBackendDesc
                  : t.smsImport.engineBackendUnavailableHint}
              </div>
            </button>
          </div>
        </div>

        <label className="flex cursor-pointer items-start gap-3 text-sm font-medium">
          <input
            type="checkbox"
            checked={consentChecked}
            onChange={(e) => setConsentChecked(e.target.checked)}
            className="mt-0.5 h-5 w-5 shrink-0 accent-[#87A96B]"
          />
          <span>
            {analysisMode === 'backend'
              ? t.smsImport.consentBackendLabel
              : t.smsImport.consentLabel}
          </span>
        </label>

        <div className="mt-4 flex flex-wrap gap-2.5">
          <button
            type="button"
            disabled={!consentChecked || !rawMessage.trim() || analyzing}
            onClick={handleAnalyzeClick}
            className="inline-flex min-h-[48px] flex-1 items-center justify-center gap-2 rounded-2xl bg-[#87A96B] px-5 py-2.5 text-sm font-bold text-[#252A22] transition hover:bg-[#77995b] disabled:opacity-45 sm:flex-none"
          >
            <ScanSearch className="h-4 w-4" />
            <span>{analyzing ? t.scanner.analysingBtn : t.smsImport.analyseImportedBtn}</span>
          </button>

          <button
            type="button"
            disabled={!rawMessage.trim() || analyzing}
            onClick={handleLoadClick}
            className="inline-flex min-h-[48px] items-center justify-center gap-2 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-4 py-2.5 text-sm font-semibold transition hover:bg-[var(--bg-cream)] disabled:opacity-45"
          >
            <span>{t.smsImport.loadIntoBoxBtn}</span>
          </button>

          <button
            type="button"
            disabled={analyzing}
            onClick={handleCancelClick}
            className="inline-flex min-h-[48px] items-center justify-center gap-2 rounded-2xl border border-[var(--border-subtle)] px-4 py-2.5 text-sm font-semibold text-[var(--text-muted)] transition hover:bg-[var(--bg-cream)]"
          >
            <span>{t.smsImport.cancelImportBtn}</span>
          </button>
        </div>
      </div>
    </section>
  );
};
