import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';

export type UiLanguage = 'zh' | 'en';

export const UI_LANG_STORAGE_KEY = 'claudedeck:ui-lang';

export interface UiLanguageContextValue {
  lang: UiLanguage;
  setLang: (next: UiLanguage) => void;
  isEn: boolean;
  t: (zh: string, en: string) => string;
}

function parseStoredUiLanguage(raw: string | null): UiLanguage {
  return raw === 'en' ? 'en' : 'zh';
}

function readStoredUiLanguage(): UiLanguage {
  try {
    if (typeof window === 'undefined' || !window.localStorage) {
      return 'zh';
    }
    return parseStoredUiLanguage(window.localStorage.getItem(UI_LANG_STORAGE_KEY));
  } catch {
    return 'zh';
  }
}

function writeStoredUiLanguage(lang: UiLanguage): void {
  try {
    if (typeof window === 'undefined' || !window.localStorage) {
      return;
    }
    window.localStorage.setItem(UI_LANG_STORAGE_KEY, lang);
  } catch {
    // Restricted storage environment: keep in-memory language selection active
  }
}

function syncDocumentLanguage(lang: UiLanguage): void {
  if (typeof document === 'undefined' || !document.documentElement) {
    return;
  }
  document.documentElement.lang = lang === 'en' ? 'en' : 'zh-CN';
}

const DEFAULT_UI_LANGUAGE_CONTEXT: UiLanguageContextValue = {
  lang: 'zh',
  setLang: () => undefined,
  isEn: false,
  t: (zh: string) => zh,
};

const LocaleContext = createContext<UiLanguageContextValue>(DEFAULT_UI_LANGUAGE_CONTEXT);

export interface LocaleProviderProps {
  children: ReactNode;
}

export function LocaleProvider({ children }: LocaleProviderProps) {
  const [lang, setLangState] = useState<UiLanguage>(() => readStoredUiLanguage());

  useEffect(() => {
    syncDocumentLanguage(lang);
  }, [lang]);

  useEffect(() => {
    const handleStorage = (event: StorageEvent) => {
      if (event.key !== null && event.key !== UI_LANG_STORAGE_KEY) {
        return;
      }
      const next: UiLanguage =
        event.key === null ? 'zh' : parseStoredUiLanguage(event.newValue);
      setLangState(next);
      syncDocumentLanguage(next);
    };
    window.addEventListener('storage', handleStorage);
    return () => {
      window.removeEventListener('storage', handleStorage);
    };
  }, []);

  const setLang = useCallback((next: UiLanguage) => {
    setLangState(next);
    writeStoredUiLanguage(next);
    syncDocumentLanguage(next);
  }, []);

  const t = useCallback(
    (zh: string, en: string): string => (lang === 'en' ? en : zh),
    [lang],
  );

  const value = useMemo<UiLanguageContextValue>(
    () => ({
      lang,
      setLang,
      isEn: lang === 'en',
      t,
    }),
    [lang, setLang, t],
  );

  return <LocaleContext.Provider value={value}>{children}</LocaleContext.Provider>;
}

export function useUiLanguage(): UiLanguageContextValue {
  return useContext(LocaleContext);
}
