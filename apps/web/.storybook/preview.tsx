import type { Preview } from "@storybook/nextjs-vite";
import { useLayoutEffect, type ReactNode } from "react";
import { GlowProvider } from "@/components/glacier/GlowProvider";
import { GlyphSetProvider } from "@/components/glacier/StatusGlyph";
import { PreferencesProvider, type PreferenceState } from "@/components/providers/PreferencesProvider";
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
    (Story, { globals, parameters }) => {
      const studio = parameters.studio === true;
      const initial: PreferenceState = {
        scheme: globals.scheme === "dark" ? "dark" : "light",
        cvd: globals.cvd === "plus" ? "plus" : "off",
        contrast: globals.contrast === "more" ? "more" : "standard",
        density: studio && (globals.density === "calm" || globals.density === "dense") ? globals.density : "standard",
        locale: globals.locale === "de-CH" || globals.locale === "pseudo" ? globals.locale : "en-US",
        baseCurrency: "USDC",
      };
      const preferenceKey = [initial.scheme, initial.cvd, initial.contrast, initial.locale, initial.density].join("/");
      return (
        <div className="viz-workbench min-h-dvh bg-paper text-ink font-sans">
          <PreferencesProvider key={preferenceKey} initial={initial}>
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
