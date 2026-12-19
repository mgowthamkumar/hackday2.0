import { useCallback, useEffect, useRef, useState } from 'react';
import { UILanguage } from '../types/analysis';

const SPEECH_LOCALE: Record<UILanguage, string> = {
  en: 'en-IN',
  ta: 'ta-IN',
  hi: 'hi-IN',
};

export interface VoiceListenOptions {
  onTranscript: (text: string, isFinal: boolean) => void;
  onError?: (reason: string) => void;
  onUnsupported?: () => void;
}

export function useSpeech(uiLang: UILanguage) {
  const [speaking, setSpeaking] = useState(false);
  const [listening, setListening] = useState(false);
  const recognitionRef = useRef<SpeechRecognitionInstance | null>(null);

  const canSpeak = typeof window !== 'undefined' && 'speechSynthesis' in window;
  const SpeechRecognitionCtor =
    typeof window !== 'undefined'
      ? (
          window as unknown as {
            SpeechRecognition?: new () => SpeechRecognitionInstance;
            webkitSpeechRecognition?: new () => SpeechRecognitionInstance;
          }
        ).SpeechRecognition ||
        (
          window as unknown as {
            webkitSpeechRecognition?: new () => SpeechRecognitionInstance;
          }
        ).webkitSpeechRecognition
      : undefined;
  const canListen = Boolean(SpeechRecognitionCtor);

  useEffect(() => {
    return () => {
      if (canSpeak) {
        window.speechSynthesis.cancel();
      }
      try {
        recognitionRef.current?.stop();
      } catch {
        // ignore cleanup error
      }
    };
  }, [canSpeak]);

  const stopSpeaking = useCallback(() => {
    if (!canSpeak) return;
    window.speechSynthesis.cancel();
    setSpeaking(false);
  }, [canSpeak]);

  const speak = useCallback(
    (text: string) => {
      if (!canSpeak || !text.trim()) return false;
      window.speechSynthesis.cancel();
      const utterance = new SpeechSynthesisUtterance(text);
      utterance.lang = SPEECH_LOCALE[uiLang];
      utterance.rate = 0.95;
      utterance.onend = () => setSpeaking(false);
      utterance.onerror = () => setSpeaking(false);
      setSpeaking(true);
      window.speechSynthesis.speak(utterance);
      return true;
    },
    [canSpeak, uiLang]
  );

  const stopListening = useCallback(() => {
    try {
      recognitionRef.current?.stop();
    } catch {
      // ignore
    }
    setListening(false);
  }, []);

  const startListening = useCallback(
    (
      onTranscriptOrOpts: ((text: string) => void) | VoiceListenOptions,
      onUnsupportedArg?: () => void
    ) => {
      const opts: VoiceListenOptions =
        typeof onTranscriptOrOpts === 'function'
          ? {
              onTranscript: (txt, isFinal) => {
                if (isFinal) onTranscriptOrOpts(txt);
              },
              onUnsupported: onUnsupportedArg,
            }
          : onTranscriptOrOpts;

      if (!SpeechRecognitionCtor) {
        opts.onUnsupported?.();
        return;
      }

      if (listening) {
        stopListening();
        return;
      }

      try {
        const recognition = new SpeechRecognitionCtor();
        recognitionRef.current = recognition;
        recognition.lang = SPEECH_LOCALE[uiLang];
        recognition.interimResults = true;
        recognition.maxAlternatives = 1;
        setListening(true);

        recognition.onresult = (event: SpeechRecognitionEventLike) => {
          if (!event.results) return;
          let combined = '';
          let hasFinal = false;
          for (let i = 0; i < event.results.length; i++) {
            const item = event.results[i];
            const part = item?.[0]?.transcript || '';
            combined += part;
            if (item?.isFinal) hasFinal = true;
          }
          if (combined.trim()) {
            opts.onTranscript(combined.trim(), hasFinal);
          }
        };

        recognition.onerror = (event: SpeechRecognitionErrorEventLike) => {
          setListening(false);
          opts.onError?.(event?.error || 'unknown');
        };
        recognition.onend = () => {
          setListening(false);
          recognitionRef.current = null;
        };
        recognition.start();
      } catch {
        setListening(false);
        opts.onUnsupported?.();
      }
    },
    [SpeechRecognitionCtor, listening, stopListening, uiLang]
  );

  return {
    canSpeak,
    canListen,
    speaking,
    listening,
    speak,
    stopSpeaking,
    startListening,
    stopListening,
  };
}

interface SpeechRecognitionResultItem {
  isFinal?: boolean;
  [index: number]: { transcript?: string } | undefined;
}

interface SpeechRecognitionEventLike {
  results?: ArrayLike<SpeechRecognitionResultItem>;
}

interface SpeechRecognitionErrorEventLike {
  error?: string;
}

interface SpeechRecognitionInstance {
  lang: string;
  interimResults: boolean;
  maxAlternatives: number;
  onresult: ((event: SpeechRecognitionEventLike) => void) | null;
  onerror: ((event: SpeechRecognitionErrorEventLike) => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
}
