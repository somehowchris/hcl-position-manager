"use client";

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";
import type { ColorScheme, ContrastMode, CvdMode, DensityMode } from "@/styles/tokens";
import type { AppLocale } from "@/lib/format/amount";
import {
  getLoadedDeChCatalog,
  loadDeChCatalog,
  registerDeChCatalog,
  translate,
  type MessageCatalog,
  type MessageKey,
} from "@/lib/i18n/messages";

export interface PreferenceState {
  readonly scheme: ColorScheme;
  readonly cvd: CvdMode;
  readonly contrast: ContrastMode;
  readonly density: DensityMode;
  readonly locale: AppLocale;
  readonly baseCurrency: string;
}

export interface ChangeMeta {
  readonly reason: string;
  readonly source: "mouse" | "keyboard" | "programmatic" | "agent";
}

interface PreferencesContextValue extends PreferenceState {
  setScheme: (scheme: ColorScheme, meta?: ChangeMeta) => void;
  setCvd: (cvd: CvdMode, meta?: ChangeMeta) => void;
  setContrast: (contrast: ContrastMode, meta?: ChangeMeta) => void;
  setDensity: (density: DensityMode, meta?: ChangeMeta) => void;
  setLocale: (locale: AppLocale, meta?: ChangeMeta) => void;
  t: (key: MessageKey) => string;
  lastChange: (ChangeMeta & { readonly field: string }) | null;
}

const PreferencesContext = createContext<PreferencesContextValue | null>(null);

function setCookie(name: string, value: string): void {
  if (typeof document === "undefined") return;
  document.cookie = `${name}=${encodeURIComponent(value)}; path=/; max-age=31536000; samesite=lax`;
}

function htmlLangFor(locale: AppLocale): string {
  if (locale === "de-CH") return "de-CH";
  if (locale === "pseudo") return "en-XA";
  return "en-US";
}

export interface PreferencesProviderProps {
  readonly initial: PreferenceState;
  readonly initialDeChMessages?: MessageCatalog;
  readonly children: React.ReactNode;
}

export function PreferencesProvider({
  initial,
  initialDeChMessages,
  children,
}: PreferencesProviderProps) {
  const [scheme, setSchemeState] = useState<ColorScheme>(initial.scheme);
  const [cvd, setCvdState] = useState<CvdMode>(initial.cvd);
  const [contrast, setContrastState] = useState<ContrastMode>(initial.contrast);
  const [density, setDensityState] = useState<DensityMode>(initial.density);
  const [locale, setLocaleState] = useState<AppLocale>(initial.locale);
  const [deChMessages, setDeChMessages] = useState<MessageCatalog | null>(() => {
    if (initialDeChMessages) {
      registerDeChCatalog(initialDeChMessages);
      return initialDeChMessages;
    }
    return getLoadedDeChCatalog();
  });
  const [lastChange, setLastChange] = useState<(ChangeMeta & { readonly field: string }) | null>(
    null,
  );

  // A direct or quick selection may still be waiting for the catalog.
  useEffect(() => {
    if (locale !== "de-CH" || deChMessages !== null) return;
    let active = true;
    void loadDeChCatalog().then((catalog) => {
      if (active) setDeChMessages(catalog);
    }).catch(() => {
      // Keep the English fallback and retry when de-CH is selected again.
    });
    return () => {
      active = false;
    };
  }, [locale, deChMessages]);

  useEffect(() => {
    const root = document.documentElement;
    // Rewriting unchanged palette attributes makes Fleet redraw its canvas on locale changes.
    if (root.dataset.scheme !== scheme) root.dataset.scheme = scheme;
    if (root.dataset.cvd !== cvd) root.dataset.cvd = cvd;
    if (root.dataset.contrast !== contrast) root.dataset.contrast = contrast;
    if (root.dataset.density !== density) root.dataset.density = density;
    root.lang = htmlLangFor(locale);
  }, [scheme, cvd, contrast, density, locale]);

  // Honor OS prefers-contrast: more automatically without coupling to CVD (SPEC-10 §3.4)
  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia("(prefers-contrast: more)");
    if (mq.matches) {
      setContrastState("more");
    }
    const handler = (ev: MediaQueryListEvent) => {
      setContrastState(ev.matches ? "more" : "standard");
    };
    mq.addEventListener("change", handler);
    return () => mq.removeEventListener("change", handler);
  }, []);

  const setScheme = useCallback((next: ColorScheme, meta?: ChangeMeta) => {
    setSchemeState(next);
    setCookie("hpm_scheme", next);
    if (meta) setLastChange({ ...meta, field: "scheme" });
  }, []);

  const setCvd = useCallback((next: CvdMode, meta?: ChangeMeta) => {
    setCvdState(next);
    setCookie("hpm_cvd", next);
    if (meta) setLastChange({ ...meta, field: "cvd" });
  }, []);

  const setContrast = useCallback((next: ContrastMode, meta?: ChangeMeta) => {
    setContrastState(next);
    setCookie("hpm_contrast", next);
    if (meta) setLastChange({ ...meta, field: "contrast" });
  }, []);

  const setDensity = useCallback((next: DensityMode, meta?: ChangeMeta) => {
    setDensityState(next);
    setCookie("hpm_density", next);
    if (meta) setLastChange({ ...meta, field: "density" });
  }, []);

  const setLocale = useCallback((next: AppLocale, meta?: ChangeMeta) => {
    if (next === "de-CH") setDeChMessages(getLoadedDeChCatalog());
    setLocaleState(next);
    setCookie("hpm_locale", next);
    if (meta) setLastChange({ ...meta, field: "locale" });
  }, []);

  const t = useCallback(
    (key: MessageKey) => translate(locale, key, deChMessages),
    [locale, deChMessages],
  );

  const value = useMemo<PreferencesContextValue>(
    () => ({
      scheme,
      cvd,
      contrast,
      density,
      locale,
      baseCurrency: initial.baseCurrency,
      setScheme,
      setCvd,
      setContrast,
      setDensity,
      setLocale,
      t,
      lastChange,
    }),
    [
      scheme,
      cvd,
      contrast,
      density,
      locale,
      initial.baseCurrency,
      setScheme,
      setCvd,
      setContrast,
      setDensity,
      setLocale,
      t,
      lastChange,
    ],
  );

  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>;
}

export function usePreferences(): PreferencesContextValue {
  const ctx = useContext(PreferencesContext);
  if (!ctx) {
    throw new Error("usePreferences must be called inside PreferencesProvider");
  }
  return ctx;
}
