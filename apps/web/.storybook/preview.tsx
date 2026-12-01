import type { Preview } from "@storybook/nextjs-vite";
import { GlowProvider } from "@/components/glacier/GlowProvider";
import { GlyphSetProvider } from "@/components/glacier/StatusGlyph";
import { PreferencesProvider, type PreferenceState } from "@/components/providers/PreferencesProvider";
import "@/styles/tokens.css";
import "@/styles/visualizations.css";
import "./preview.css";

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
  },
  initialGlobals: { scheme: "light", cvd: "off", contrast: "standard", locale: "en-US" },
  parameters: {
    layout: "fullscreen",
    nextjs: { appDirectory: true },
    viewport: {
      options: {
        narrow: { name: "Narrow phone", styles: { width: "320px", height: "568px" } },
        phone: { name: "Phone", styles: { width: "390px", height: "844px" } },
        tablet: { name: "Tablet", styles: { width: "768px", height: "1024px" } },
        desktop: { name: "Desktop", styles: { width: "1440px", height: "900px" } },
      },
    },
  },
  decorators: [
    (Story, { globals }) => {
      const initial: PreferenceState = {
        scheme: globals.scheme === "dark" ? "dark" : "light",
        cvd: globals.cvd === "plus" ? "plus" : "off",
        contrast: globals.contrast === "more" ? "more" : "standard",
        density: "standard",
        locale: globals.locale === "de-CH" || globals.locale === "pseudo" ? globals.locale : "en-US",
        baseCurrency: "USDC",
      };
      const preferenceKey = [initial.scheme, initial.cvd, initial.contrast, initial.locale].join("/");
      return (
        <div className="viz-workbench min-h-dvh bg-paper text-ink font-sans">
          <PreferencesProvider key={preferenceKey} initial={initial}>
            <GlowProvider>
              <GlyphSetProvider variant="outlined">
                <main className="mx-auto max-w-6xl min-w-0 px-4 py-6 sm:px-6">
                  <Story />
                </main>
              </GlyphSetProvider>
            </GlowProvider>
          </PreferencesProvider>
        </div>
      );
    },
  ],
};

export default preview;
