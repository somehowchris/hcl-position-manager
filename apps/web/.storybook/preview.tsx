import type { Preview } from "@storybook/nextjs-vite";
import { useLayoutEffect, useRef, type ReactNode } from "react";
import { GlowProvider } from "@/components/glacier/GlowProvider";
import { GlyphSetProvider } from "@/components/glacier/StatusGlyph";
import { PreferencesProvider, usePreferences, type PreferenceState } from "@/components/providers/PreferencesProvider";
import "@/styles/tokens.css";
import "@/styles/visualizations.css";
import "../src/styles/studio-tokens.css";
import "./preview.css";

function StudioCanvas({ children }: { children: ReactNode }) {
  // PreferencesProvider writes to this same root. Include portals and clean up on story change.
  useLayoutEffect(() => {
    const root = document.documentElement;
    root.dataset.studioTheme = "swiss-panelo-lonser";
    return () => { delete root.dataset.studioTheme; };
  }, []);
  return <div className="studio-canvas">{children}</div>;
}

let storyRenderSeq = 0;

function StoryRenderMarker({ storyId }: { storyId: string }) {
  useLayoutEffect(() => {
    const root = document.documentElement;
    root.dataset.storyId = storyId;
    const current = Number(root.dataset.storyRenderSeq ?? "0");
    storyRenderSeq = Math.max(storyRenderSeq, Number.isFinite(current) ? current : 0) + 1;
    root.dataset.storyRenderSeq = String(storyRenderSeq);
  });
  return null;
}

/**
 * Syncs Storybook toolbar/channel global updates into an already-mounted
 * PreferencesProvider for Compare stories without remounting the three child
 * candidate iframes. Only fields that actually changed in `initial` are pushed
 * so OS media-query effects (such as `prefers-contrast: more`) are respected.
 */
function PreferencesGlobalSync({ initial }: { initial: PreferenceState }) {
  const { setScheme, setCvd, setContrast, setDensity, setLocale } = usePreferences();
  const prevRef = useRef(initial);
  useLayoutEffect(() => {
    const prev = prevRef.current;
    if (prev.scheme !== initial.scheme) setScheme(initial.scheme);
    if (prev.cvd !== initial.cvd) setCvd(initial.cvd);
    if (prev.contrast !== initial.contrast) setContrast(initial.contrast);
    if (prev.density !== initial.density) setDensity(initial.density);
    if (prev.locale !== initial.locale) setLocale(initial.locale);
    prevRef.current = initial;
  }, [
    initial.scheme,
    initial.cvd,
    initial.contrast,
    initial.density,
    initial.locale,
    setScheme,
    setCvd,
    setContrast,
    setDensity,
    setLocale,
  ]);
  return null;
}

const preview: Preview = {
  globalTypes: {
    scheme: {
      description: "Workbench color scheme",
      toolbar: { title: "Scheme", items: ["light", "dark"], dynamicTitle: true },
    },
    cvd: {
      description: "Color-vision accessibility mode",
      toolbar: { title: "Color vision", items: ["off", "plus"], dynamicTitle: true },
    },
    contrast: {
      description: "Workbench contrast",
      toolbar: { title: "Contrast", items: ["standard", "more"], dynamicTitle: true },
    },
    locale: {
      description: "Workbench locale",
      toolbar: { title: "Locale", items: ["en-US", "de-CH", "pseudo"], dynamicTitle: true },
    },
    density: {
      description: "Studio density",
      toolbar: { title: "Density", items: ["calm", "standard", "dense"], dynamicTitle: true },
    },
  },
  initialGlobals: { scheme: "light", cvd: "off", contrast: "standard", locale: "en-US", density: "standard" },
  parameters: {
    layout: "fullscreen",
    nextjs: { appDirectory: true },
    viewport: {
      options: {
        narrow: { name: "Narrow phone", styles: { width: "320px", height: "568px" } },
        studioPhone: { name: "Studio phone", styles: { width: "375px", height: "812px" } },
        phone: { name: "Phone", styles: { width: "390px", height: "844px" } },
        tablet: { name: "Tablet", styles: { width: "768px", height: "1024px" } },
        laptop: { name: "Small laptop", styles: { width: "1024px", height: "768px" } },
        desktop: { name: "Desktop", styles: { width: "1440px", height: "900px" } },
      },
    },
  },
  decorators: [
    (Story, { id, globals, parameters }) => {
      const studio = parameters.studio === true;
      const isCompare = studio && id.endsWith("--compare");
      const initial: PreferenceState = {
        scheme: globals.scheme === "dark" ? "dark" : "light",
        cvd: globals.cvd === "plus" ? "plus" : "off",
        contrast: globals.contrast === "more" ? "more" : "standard",
        density: studio && (globals.density === "calm" || globals.density === "dense") ? globals.density : "standard",
        locale: globals.locale === "de-CH" || globals.locale === "pseudo" ? globals.locale : "en-US",
        baseCurrency: "USDC",
      };
      const preferenceKey = [initial.scheme, initial.cvd, initial.contrast, initial.locale, initial.density].join("/");
      const providerKey = isCompare ? "studio-compare" : studio ? id : preferenceKey;
      return (
        <div className="viz-workbench min-h-dvh bg-paper text-ink font-sans">
          <PreferencesProvider key={providerKey} initial={initial}>
            {studio ? <PreferencesGlobalSync initial={initial} /> : null}
            <StoryRenderMarker storyId={id} />
            <GlowProvider>
              <GlyphSetProvider variant="outlined">
                {studio ? (
                  <StudioCanvas><Story /></StudioCanvas>
                ) : (
                  <main className="mx-auto max-w-6xl min-w-0 px-4 py-6 sm:px-6">
                    <Story />
                  </main>
                )}
              </GlyphSetProvider>
            </GlowProvider>
          </PreferencesProvider>
        </div>
      );
    },
  ],
};

export default preview;
