"use client";

/**
 * Firn & Ice Workstation App Shell (ADR-026 / SPEC-10 §4, §5.2).
 *
 * - Warm sunlit bone paper with Dune micro-dot field (`.firn-paper-dots`).
 * - Minimal 56px editorial top bar: <AlpineBrandMark /> + Instrument Serif "Glacier" wordmark,
 *   honest live/offline snapshot pill, and quiet desktop utility controls (moved inside the
 *   slide-down mobile drawer on `< sm` so 390px mobile headers stay crisp and spacious).
 * - Clean 224px (`lg:w-56`) left NavRail: ink text + 1px Cobalt hairline under the active label
 *   (no pill wash), quiet text Light/Dark + CVD+ switches, 3-strata brand mark in the footer.
 */

import React, { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { GlowProvider } from "@/components/glacier/GlowProvider";
import { GlyphSetProvider, StatusGlyph } from "@/components/glacier/StatusGlyph";
import { AlpineBrandMark } from "@/components/glacier/BrandArt";
import { QuietToggleGroup, ToggleDivider } from "@/components/glacier/Surfaces";
import { useSseStore } from "@/lib/api/sse-store";
import { formatInteger, type AppLocale } from "@/lib/format/amount";
import type { MessageKey } from "@/lib/i18n/messages";

interface NavItem {
  readonly href: string;
  readonly labelKey: MessageKey;
  readonly icon: React.ReactNode;
}

const NAV_ITEMS: readonly NavItem[] = [
  {
    href: "/",
    labelKey: "nav.reviewDesk",
    icon: (
      <svg width="16" height="16" viewBox="0 0 20 20" fill="none" aria-hidden="true">
        <rect x="2.5" y="3.5" width="15" height="13" rx="2.5" stroke="currentColor" strokeWidth="1.5" />
        <line x1="6" y1="8" x2="14" y2="8" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
        <line x1="6" y1="12" x2="11" y2="12" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
      </svg>
    ),
  },
  {
    href: "/rails",
    labelKey: "nav.railMap",
    icon: (
      <svg width="16" height="16" viewBox="0 0 20 20" fill="none" aria-hidden="true">
        <circle cx="4.5" cy="5.5" r="2" stroke="currentColor" strokeWidth="1.5" />
        <circle cx="15.5" cy="5.5" r="2" stroke="currentColor" strokeWidth="1.5" />
        <circle cx="15.5" cy="14.5" r="2" stroke="currentColor" strokeWidth="1.5" />
        <path
          d="M6.5 5.5H13.5M10 5.5V14.5H13.5"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    ),
  },
  {
    href: "/positions",
    labelKey: "nav.strata",
    icon: (
      <svg width="16" height="16" viewBox="0 0 20 20" fill="none" aria-hidden="true">
        <path d="M3 5.5H17M5 10H17M7.5 14.5H17" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
        <circle cx="3" cy="10" r="1" fill="currentColor" />
        <circle cx="5" cy="14.5" r="1" fill="currentColor" />
      </svg>
    ),
  },
  {
    href: "/fleet",
    labelKey: "nav.ledgerWall",
    icon: (
      <svg width="16" height="16" viewBox="0 0 20 20" fill="none" aria-hidden="true">
        <rect x="2.5" y="3.5" width="15" height="13" rx="2" stroke="currentColor" strokeWidth="1.5" />
        <line x1="2.5" y1="8" x2="17.5" y2="8" stroke="currentColor" strokeWidth="1.25" />
        <line x1="2.5" y1="12.2" x2="17.5" y2="12.2" stroke="currentColor" strokeWidth="1.25" />
        <line x1="8.5" y1="8" x2="8.5" y2="16.5" stroke="currentColor" strokeWidth="1.25" />
      </svg>
    ),
  },
  {
    href: "/analytics/history",
    labelKey: "nav.history",
    icon: (
      <svg width="16" height="16" viewBox="0 0 20 20" fill="none" aria-hidden="true">
        <path
          d="M3 15.5H17M4 12.5L7.8 9L11.5 11L16 5.5"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    ),
  },
  {
    href: "/score",
    labelKey: "nav.score",
    icon: (
      <svg width="16" height="16" viewBox="0 0 20 20" fill="none" aria-hidden="true">
        <path
          d="M7 6L3.5 10L7 14M13 6L16.5 10L13 14M11 4.5L9 15.5"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    ),
  },
];

export function AppShell({ children }: { readonly children: React.ReactNode }) {
  const pathname = usePathname();
  const { scheme, cvd, locale, setScheme, setCvd, setLocale, t } = usePreferences();
  const sse = useSseStore();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const renderUtilityControls = (isMobileDrawer: boolean) => (
    <div
      className={
        isMobileDrawer
          ? "flex flex-wrap items-center gap-3 pt-3 mt-3 border-t border-rule"
          : "hidden sm:flex items-center gap-3 shrink-0"
      }
      data-slot="toolbar"
    >
      {/* Light / Dark: quiet ink-weight text switch (no pill well) */}
      <QuietToggleGroup
        label={t("topbar.schemeLabel")}
        value={scheme === "dark" ? "dark" : "light"}
        onChange={(next) => setScheme(next, { reason: "user-toggle", source: "mouse" })}
        options={[
          {
            value: "light",
            label: t("topbar.schemeLight"),
            testId: isMobileDrawer ? undefined : "scheme-light-btn",
          },
          {
            value: "dark",
            label: t("topbar.schemeDark"),
            testId: isMobileDrawer ? undefined : "scheme-dark-btn",
          },
        ]}
      />

      <ToggleDivider />

      {/* CVD+ colour-blind-safe mode: quiet text switch */}
      <button
        type="button"
        data-testid={isMobileDrawer ? undefined : "cvd-toggle-btn"}
        aria-pressed={cvd === "plus"}
        aria-label={t("topbar.cvdLabel")}
        data-text={t("topbar.cvdShort")}
        onClick={() =>
          setCvd(cvd === "plus" ? "off" : "plus", {
            reason: "user-toggle",
            source: "mouse",
          })
        }
        className="firn-toggle type-caption"
      >
        {t("topbar.cvdShort")}
      </button>

      <ToggleDivider />

      {/* Locale Selector (en-US / de-CH / pseudo) */}
      <label
        className="sr-only"
        htmlFor={isMobileDrawer ? "glacier-locale-select-mobile" : "glacier-locale-select"}
      >
        {t("topbar.localeLabel")}
      </label>
      <select
        id={isMobileDrawer ? "glacier-locale-select-mobile" : "glacier-locale-select"}
        data-testid={isMobileDrawer ? undefined : "locale-select"}
        aria-label={t("topbar.localeLabel")}
        value={locale}
        onChange={(ev) =>
          setLocale(ev.target.value as AppLocale, {
            reason: "user-select",
            source: "mouse",
          })
        }
        className="h-8 border-0 border-b border-rule bg-transparent px-1 type-caption font-medium text-ink"
      >
        <option value="en-US">en-US</option>
        <option value="de-CH">de-CH</option>
        <option value="pseudo">pseudo</option>
      </select>
    </div>
  );

  return (
    <GlowProvider>
      <GlyphSetProvider variant="outlined">
        <div className="min-h-dvh flex flex-col bg-paper text-ink">
          {/* WCAG 2.4.1 Skip to Main Content */}
          <a
            href="#main-content"
            className="sr-only focus:not-sr-only focus:fixed focus:start-3 focus:top-3 focus:z-50 focus:rounded-full focus:bg-raised focus:px-4 focus:py-2 focus:text-ink focus:firn-popover"
          >
            {t("app.skipToContent")}
          </a>

          {/* Editorial 56px Top Bar */}
          <header
            data-slot="topbar"
            className="sticky top-0 z-30 h-14 shrink-0 border-b border-rule bg-sheet"
          >
            <div className="flex h-full items-center justify-between gap-3 px-4 sm:px-6">
              {/* Brand & Snapshot Status */}
              <div className="flex items-center gap-3 min-w-0">
                <button
                  type="button"
                  onClick={() => setMobileNavOpen((prev) => !prev)}
                  aria-expanded={mobileNavOpen}
                  aria-controls="mobile-nav-drawer"
                  aria-label={t("topbar.menuToggle")}
                  className="lg:hidden inline-flex h-11 w-11 items-center justify-center rounded-full border border-rule bg-sheet text-ink hover:bg-well transition-colors transition-quick"
                >
                  <svg width="16" height="16" viewBox="0 0 20 20" fill="none" aria-hidden="true">
                    <path
                      d="M3.5 6H16.5M3.5 10H16.5M3.5 14H16.5"
                      stroke="currentColor"
                      strokeWidth="1.5"
                      strokeLinecap="round"
                    />
                  </svg>
                </button>

                <Link
                  href="/"
                  aria-label={t("app.brandFull")}
                  className="flex items-center gap-2.5 rounded-lg py-1 text-ink shrink-0"
                >
                  <AlpineBrandMark size={22} />
                  <span className="type-brand text-ink whitespace-nowrap">
                    {t("app.brand")}
                  </span>
                </Link>

                {/* Honest Live / Offline Snapshot Status Pill */}
                <div
                  data-slot="snapshot-pin"
                  className="hidden md:flex flex-col justify-center gap-1 rounded-full border border-rule bg-paper px-3.5 py-1.5 min-w-0"
                >
                  <div className="flex items-center gap-2 type-caption text-ink-2 whitespace-nowrap">
                    <StatusGlyph
                      state={sse.connected ? "live" : "not-started"}
                      size={16}
                      decorative
                    />
                    {sse.latestBlock !== null ? (
                      <span className="text-ink font-medium" data-ui-number="true">
                        {t("topbar.snapshotAt")} #{formatInteger(sse.latestBlock, locale)}
                        {sse.latestChain ? ` · ${sse.latestChain}` : ""}
                      </span>
                    ) : (
                      <span className="text-ink-2">{t("app.subtitle")}</span>
                    )}
                    <span className="text-ink-3">·</span>
                    <span className="text-ink-2" data-testid="sse-mode-label">
                      {sse.connected ? t("topbar.live") : t("topbar.offline")}
                    </span>
                  </div>
                </div>
              </div>

              {/* Mobile status indicator on < sm */}
              <div className="flex sm:hidden items-center gap-1.5 type-caption text-ink-2">
                <StatusGlyph
                  state={sse.connected ? "live" : "not-started"}
                  size={16}
                  decorative
                />
                <span>{sse.connected ? t("topbar.live") : t("topbar.offline")}</span>
              </div>

              {/* Desktop Utility Controls */}
              {renderUtilityControls(false)}
            </div>
          </header>

          {/* Mobile Drawer Nav (includes Scheme/CVD+/Locale on < sm) */}
          {mobileNavOpen && (
            <nav
              id="mobile-nav-drawer"
              aria-label={t("nav.primaryLabel")}
              className="lg:hidden border-b border-rule bg-sheet px-4 py-3"
            >
              <ul className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
                {NAV_ITEMS.map((item) => {
                  const active = pathname === item.href;
                  return (
                    <li key={item.href}>
                      <Link
                        href={item.href}
                        aria-current={active ? "page" : undefined}
                        onClick={() => setMobileNavOpen(false)}
                        className="firn-nav-link flex items-center gap-2 px-1 py-2 type-body-sm font-medium"
                      >
                        <span className="firn-nav-icon shrink-0">{item.icon}</span>
                        <span className="firn-nav-label truncate">{t(item.labelKey)}</span>
                      </Link>
                    </li>
                  );
                })}
              </ul>
              <div className="sm:hidden">{renderUtilityControls(true)}</div>
            </nav>
          )}

          {/* Body: Desktop NavRail + Dune Micro-Dot Editorial Main Stage */}
          <div className="flex flex-1 min-w-0">
            <aside className="hidden lg:flex lg:w-56 shrink-0 flex-col justify-between border-e border-rule bg-sheet px-3.5 py-5">
              <nav aria-label={t("nav.primaryLabel")}>
                <ul className="space-y-1">
                  {NAV_ITEMS.map((item) => {
                    const active = pathname === item.href;
                    return (
                      <li key={item.href}>
                        <Link
                          href={item.href}
                          data-slot="sidebar-row"
                          aria-current={active ? "page" : undefined}
                          className="firn-nav-link flex items-center gap-2.5 px-2 py-2.5 type-body-sm font-medium"
                        >
                          <span className="firn-nav-icon icon shrink-0">{item.icon}</span>
                          <span className="firn-nav-label label truncate">{t(item.labelKey)}</span>
                        </Link>
                      </li>
                    );
                  })}
                </ul>
              </nav>

              <div className="border-t border-rule pt-4 px-1 space-y-1.5">
                <div className="flex items-center gap-1.5 type-caption font-medium text-ink">
                  <AlpineBrandMark size={16} />
                  <span>{t("app.brandFull")}</span>
                </div>
                <p className="type-caption text-ink-2 leading-snug">
                  {t("fin.zeroCustodyNote")}
                </p>
              </div>
            </aside>

            <main
              id="main-content"
              data-app-ready="true"
              className="firn-paper-dots flex-1 min-w-0 px-4 py-6 sm:px-8 lg:px-10 lg:py-8"
            >
              <div className="mx-auto w-full max-w-7xl min-w-0">{children}</div>
            </main>
          </div>
        </div>
      </GlyphSetProvider>
    </GlowProvider>
  );
}
