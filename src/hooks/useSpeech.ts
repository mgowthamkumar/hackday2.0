import { useCallback, useEffect, useState } from 'react';
import { UILanguage } from '../types/analysis';

const SPEECH_LOCALE: Record<UILanguage, string> = {
  en: 'en-IN',
  ta: 'ta-IN',
  hi: 'hi-IN',
};

export function useSpeech(uiLang: UILanguage) {
  const [speaking, setSpeaking] = useState(false);
  const [listening, setListening] = useState(false);

  const canSpeak = typeof window !== 'undefined' && 'speechSynthesis' in window;
  const SpeechRecognitionCtor =
    typeof window !== 'undefined'
      ? (window as unknown as { SpeechRecognition?: new () => SpeechRecognitionInstance; webkitSpeechRecognition?: new () => SpeechRecognitionInstance }).SpeechRecognition ||
        (window as unknown as { webkitSpeechRecognition?: new () => SpeechRecognitionInstance }).webkitSpeechRecognition
      : undefined;
  const canListen = Boolean(SpeechRecognitionCtor);

  useEffect(() => {
    return () => {
      if (canSpeak) {
        window.speechSynthesis.cancel();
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

  const startListening = useCallback(
    (onTranscript: (text: string) => void, onUnsupported?: () => void) => {
      if (!SpeechRecognitionCtor) {
        onUnsupported?.();
        return;
      }
      try {
        const recognition = new SpeechRecognitionCtor();
        recognition.lang = SPEECH_LOCALE[uiLang];
        recognition.interimResults = false;
        recognition.maxAlternatives = 1;
        setListening(true);
        recognition.onresult = (event: SpeechRecognitionEventLike) => {
          const transcript = event.results?.[0]?.[0]?.transcript || '';
          if (transcript) onTranscript(transcript);
        };
        recognition.onerror = () => setListening(false);
        recognition.onend = () => setListening(false);
        recognition.start();
      } catch {
        setListening(false);
        onUnsupported?.();
      }
    },
    [SpeechRecognitionCtor, uiLang]
  );

  return { canSpeak, canListen, speaking, listening, speak, stopSpeaking, startListening };
}

interface SpeechRecognitionEventLike {
  results?: ArrayLike<ArrayLike<{ transcript?: string }>>;
}

interface SpeechRecognitionInstance {
  lang: string;
  interimResults: boolean;
  maxAlternatives: number;
  onresult: ((event: SpeechRecognitionEventLike) => void) | null;
  onerror: (() => void) | null;
  onend: (() => void) | null;
  start: () => void;
}
