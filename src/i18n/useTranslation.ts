import { useMemo } from 'react';
import { useAppStore } from '../stores/appStore';
import { en } from './en';
import { ta } from './ta';
import { hi } from './hi';
import { TranslationDictionary } from './types';
import { UILanguage } from '../types/analysis';

export const DICTIONARIES: Record<UILanguage, TranslationDictionary> = {
  en,
  ta,
  hi,
};

export function useTranslation() {
  const uiLang = useAppStore((s) => s.uiLang);
  const setUiLang = useAppStore((s) => s.setUiLang);

  const t = useMemo(() => DICTIONARIES[uiLang] ?? en, [uiLang]);

  return { t, uiLang, setUiLang };
}
