import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import ar from './locales/ar.json';
import en from './locales/en.json';

export type AppLanguage = 'en' | 'ar';

const LANG_STORAGE_KEY = 'yemscan_ui_lang';

function getInitialLang(): AppLanguage {
  try {
    const saved = window.sessionStorage.getItem(LANG_STORAGE_KEY);
    if (saved === 'ar' || saved === 'en') return saved;
  } catch {
    // ignore storage errors
  }
  return 'en';
}

const initialLang = typeof window !== 'undefined' ? getInitialLang() : 'en';

if (typeof document !== 'undefined') {
  document.documentElement.lang = initialLang;
  document.documentElement.dir = initialLang === 'ar' ? 'rtl' : 'ltr';
}

i18n.use(initReactI18next).init({
  resources: {
    ar: { translation: ar },
    en: { translation: en },
  },
  lng: initialLang,
  fallbackLng: 'en',
  interpolation: {
    escapeValue: false,
  },
});

interface LanguageContextValue {
  lang: AppLanguage;
  isAr: boolean;
  dir: 'ltr' | 'rtl';
  setLang: (next: AppLanguage) => void;
  toggleLanguage: () => void;
  tr: (enText: string, arText: string) => string;
}

const LanguageContext = createContext<LanguageContextValue>({
  lang: 'en',
  isAr: false,
  dir: 'ltr',
  setLang: () => {},
  toggleLanguage: () => {},
  tr: (enText) => enText,
});

export const LanguageProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [lang, setLangState] = useState<AppLanguage>(initialLang);

  const applyLang = useCallback((next: AppLanguage) => {
    setLangState(next);
    try {
      window.sessionStorage.setItem(LANG_STORAGE_KEY, next);
    } catch {
      // ignore
    }
    if (typeof document !== 'undefined') {
      document.documentElement.lang = next;
      document.documentElement.dir = next === 'ar' ? 'rtl' : 'ltr';
    }
    void i18n.changeLanguage(next);
  }, []);

  useEffect(() => {
    if (typeof document !== 'undefined') {
      document.documentElement.lang = lang;
      document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
    }
  }, [lang]);

  const toggleLanguage = useCallback(() => {
    applyLang(lang === 'en' ? 'ar' : 'en');
  }, [applyLang, lang]);

  const tr = useCallback(
    (enText: string, arText: string) => (lang === 'ar' ? arText : enText),
    [lang]
  );

  const value = useMemo<LanguageContextValue>(
    () => ({
      lang,
      isAr: lang === 'ar',
      dir: lang === 'ar' ? 'rtl' : 'ltr',
      setLang: applyLang,
      toggleLanguage,
      tr,
    }),
    [applyLang, lang, toggleLanguage, tr]
  );

  return React.createElement(LanguageContext.Provider, { value }, children);
};

export function useLanguage(): LanguageContextValue {
  return useContext(LanguageContext);
}

export default i18n;
