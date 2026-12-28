import { useCallback, useEffect, useRef, useState } from 'react';
import {
  VOICE_LANG_OPTIONS,
  getSavedVoiceLang,
  saveVoiceLang,
  type VoiceLanguage,
} from '../services/emailVoiceExplainer';

export type VoicePlaybackState = 'idle' | 'speaking' | 'paused' | 'unsupported';

function pickBestVoice(
  voices: SpeechSynthesisVoice[],
  lang: VoiceLanguage
): { voice: SpeechSynthesisVoice | null; exactMatch: boolean } {
  if (!voices.length) return { voice: null, exactMatch: false };
  const targetLocale = VOICE_LANG_OPTIONS.find((v) => v.code === lang)?.locale || 'en-IN';
  const prefix = lang.toLowerCase();

  const exact = voices.find((v) => v.lang.toLowerCase() === targetLocale.toLowerCase());
  if (exact) return { voice: exact, exactMatch: true };

  const sameLang = voices.find((v) => v.lang.toLowerCase().startsWith(`${prefix}-`) || v.lang.toLowerCase() === prefix);
  if (sameLang) return { voice: sameLang, exactMatch: true };

  return { voice: null, exactMatch: false };
}

export function useEmailVoicePlayer() {
  const canSpeak =
    typeof window !== 'undefined' &&
    'speechSynthesis' in window &&
    typeof SpeechSynthesisUtterance !== 'undefined';

  const [voiceLang, setVoiceLangState] = useState<VoiceLanguage>(() => getSavedVoiceLang());
  const [playbackState, setPlaybackState] = useState<VoicePlaybackState>(
    canSpeak ? 'idle' : 'unsupported'
  );
  const [activeMode, setActiveMode] = useState<'explanation' | 'body' | null>(null);
  const [voices, setVoices] = useState<SpeechSynthesisVoice[]>([]);
  const [voiceNotice, setVoiceNotice] = useState<string | null>(null);

  const lastUtteranceTextRef = useRef<string>('');
  const lastModeRef = useRef<'explanation' | 'body'>('explanation');
  const lastLangRef = useRef<VoiceLanguage>(voiceLang);
  const utteranceIdRef = useRef<number>(0);

  useEffect(() => {
    if (!canSpeak) return;
    const refreshVoices = () => {
      try {
        setVoices(window.speechSynthesis.getVoices() || []);
      } catch {
        setVoices([]);
      }
    };
    refreshVoices();
    window.speechSynthesis.addEventListener?.('voiceschanged', refreshVoices);
    return () => {
      window.speechSynthesis.removeEventListener?.('voiceschanged', refreshVoices);
      try {
        window.speechSynthesis.cancel();
      } catch {
        // ignore cleanup errors
      }
    };
  }, [canSpeak]);

  const stop = useCallback(() => {
    utteranceIdRef.current += 1;
    if (!canSpeak) return;
    try {
      window.speechSynthesis.cancel();
    } catch {
      // ignore
    }
    setPlaybackState('idle');
    setActiveMode(null);
  }, [canSpeak]);

  const setVoiceLang = useCallback(
    (next: VoiceLanguage) => {
      saveVoiceLang(next);
      setVoiceLangState(next);
      setVoiceNotice(null);
      // Stop any ongoing speech so the next play uses the newly selected language cleanly.
      stop();
    },
    [stop]
  );

  const play = useCallback(
    (
      text: string,
      opts?: { lang?: VoiceLanguage; mode?: 'explanation' | 'body' }
    ): boolean => {
      const cleaned = text.trim();
      if (!canSpeak) {
        setPlaybackState('unsupported');
        setVoiceNotice('Voice playback is not supported in this browser.');
        return false;
      }
      if (!cleaned) return false;

      const lang = opts?.lang ?? voiceLang;
      const mode = opts?.mode ?? 'explanation';
      const targetLocale = VOICE_LANG_OPTIONS.find((v) => v.code === lang)?.locale || 'en-IN';
      const { voice, exactMatch } = pickBestVoice(voices, lang);

      try {
        const currentId = utteranceIdRef.current + 1;
        utteranceIdRef.current = currentId;
        window.speechSynthesis.cancel();
        const utterance = new SpeechSynthesisUtterance(cleaned);
        utterance.lang = targetLocale;
        utterance.rate = lang === 'en' ? 0.96 : 0.92;
        if (voice) {
          utterance.voice = voice;
        }
        utterance.onend = () => {
          if (utteranceIdRef.current !== currentId) return;
          setPlaybackState('idle');
          setActiveMode(null);
        };
        utterance.onerror = () => {
          if (utteranceIdRef.current !== currentId) return;
          setPlaybackState('idle');
          setActiveMode(null);
        };

        lastUtteranceTextRef.current = cleaned;
        lastModeRef.current = mode;
        lastLangRef.current = lang;
        setActiveMode(mode);
        setPlaybackState('speaking');

        if (!exactMatch && voices.length > 0 && (lang === 'ta' || lang === 'hi')) {
          const name = lang === 'ta' ? 'Tamil' : 'Hindi';
          setVoiceNotice(
            `${name} system voice is not installed on this device; browser fallback is used. Install the ${name} speech pack for natural pronunciation.`
          );
        } else {
          setVoiceNotice(null);
        }

        window.speechSynthesis.speak(utterance);
        return true;
      } catch {
        setPlaybackState('idle');
        setActiveMode(null);
        setVoiceNotice('Unable to start browser voice playback.');
        return false;
      }
    },
    [canSpeak, voiceLang, voices]
  );

  const pause = useCallback(() => {
    if (!canSpeak || playbackState !== 'speaking') return;
    try {
      window.speechSynthesis.pause();
      setPlaybackState('paused');
    } catch {
      // ignore
    }
  }, [canSpeak, playbackState]);

  const resume = useCallback(() => {
    if (!canSpeak || playbackState !== 'paused') return;
    try {
      window.speechSynthesis.resume();
      setPlaybackState('speaking');
    } catch {
      // ignore
    }
  }, [canSpeak, playbackState]);

  const replay = useCallback(() => {
    if (!lastUtteranceTextRef.current) return false;
    return play(lastUtteranceTextRef.current, {
      lang: lastLangRef.current,
      mode: lastModeRef.current,
    });
  }, [play]);

  const selectedVoiceAvailable =
    canSpeak && (voices.length === 0 || pickBestVoice(voices, voiceLang).exactMatch);

  return {
    canSpeak,
    voiceLang,
    setVoiceLang,
    playbackState,
    activeMode,
    voiceNotice,
    selectedVoiceAvailable,
    play,
    pause,
    resume,
    stop,
    replay,
  };
}
