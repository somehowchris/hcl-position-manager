import type { Metadata } from "next";
import { cookies } from "next/headers";
import { GeistSans } from "geist/font/sans";
import { GeistMono } from "geist/font/mono";
import "@/styles/tokens.css";
import "@/styles/visualizations.css";
import {
  PreferencesProvider,
  type PreferenceState,
} from "@/components/providers/PreferencesProvider";
import { AppShell } from "@/components/shell/AppShell";
import type { ColorScheme, ContrastMode, CvdMode, DensityMode } from "@/styles/tokens";
import type { AppLocale } from "@/lib/format/amount";

export const metadata: Metadata = {
  title: "Glacier — HCL Position Manager",
  description:
    "Institutional multi-chain DeFi position workstation with local REVM simulation, Firn & Ice dual valuation, and zero key custody.",
};

function parseScheme(v?: string): ColorScheme {
  return v === "dark" ? "dark" : "light";
}
function parseCvd(v?: string): CvdMode {
  return v === "plus" ? "plus" : "off";
}
function parseContrast(v?: string): ContrastMode {
  return v === "more" ? "more" : "standard";
}
function parseDensity(v?: string): DensityMode {
  if (v === "calm" || v === "dense") return v;
  return "standard";
}
function parseLocale(v?: string): AppLocale {
  if (v === "de-CH" || v === "pseudo") return v;
  return "en-US";
}
function htmlLang(locale: AppLocale): string {
  if (locale === "de-CH") return "de-CH";
  if (locale === "pseudo") return "en-XA";
  return "en-US";
}

export default async function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  const cookieStore = await cookies();
  const initial: PreferenceState = {
    scheme: parseScheme(cookieStore.get("hpm_scheme")?.value),
    cvd: parseCvd(cookieStore.get("hpm_cvd")?.value),
    contrast: parseContrast(cookieStore.get("hpm_contrast")?.value),
    density: parseDensity(cookieStore.get("hpm_density")?.value),
    locale: parseLocale(cookieStore.get("hpm_locale")?.value),
    baseCurrency: cookieStore.get("hpm_base_currency")?.value || "USDC",
  };

  const initialDeChMessages =
    initial.locale === "de-CH"
      ? (await import("@/lib/i18n/messages.de-ch")).DE_CH_MESSAGES
      : undefined;

  return (
    <html
      lang={htmlLang(initial.locale)}
      data-scheme={initial.scheme}
      data-cvd={initial.cvd}
      data-contrast={initial.contrast}
      data-density={initial.density}
      className={`${GeistSans.variable} ${GeistMono.variable}`}
      suppressHydrationWarning
    >
      <head>
        <link
          rel="preload"
          href="/fonts/instrument-serif-400-latin.woff2"
          as="font"
          type="font/woff2"
          crossOrigin="anonymous"
        />
      </head>
      <body className="viz-workbench font-sans bg-paper text-ink">
        <PreferencesProvider initial={initial} initialDeChMessages={initialDeChMessages}>
          <AppShell>{children}</AppShell>
        </PreferencesProvider>
      </body>
    </html>
  );
}
