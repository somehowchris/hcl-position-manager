"use client";

import React, { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { GlowProvider } from "@/components/glacier/GlowProvider";
import { GlyphSetProvider, StatusGlyph } from "@/components/glacier/StatusGlyph";
import { AlpineBrandMark } from "@/components/glacier/BrandArt";
import { QuietToggleGroup, ToggleDivider } from "@/components/glacier/Surfaces";
import { fetchProtocolCatalog } from "@/lib/api/client";
import {
  fetchProtocolCatalogCached,
  getCachedProtocolCatalog,
  isWorkbenchCacheSseDegraded,
} from "@/lib/api/workbenchCache";
// Avoid another blocking stylesheet fetch after the route chunks have loaded.
import "@/features/score/graph/score-graph.css";
import "@/features/score/score-workspace.css";
import { useSseStore } from "@/lib/api/sse-store";
import { formatInteger, type AppLocale } from "@/lib/format/amount";
import { loadDeChCatalog, type MessageKey } from "@/lib/i18n/messages";

// Let the catalog load while the native picker is open. Tabbing past it,
// hovering and rendering an English page still incur no catalog request.
function prepareLocalePicker(): void {
  void loadDeChCatalog().catch(() => {
    // Selection can retry if the speculative request failed.
  });
}

// Only warm the editor for a usable live catalog. The same tab cache handles
// a click during the request and drops the result if SSE invalidates it.
async function prepareScoreEditor(): Promise<void> {
  if (!getCachedProtocolCatalog()) await fetchProtocolCatalogCached(fetchProtocolCatalog);
  if (getCachedProtocolCatalog()) await import("@/features/score/HclCodeMirror");
}

// A deliberate hover or keyboard pause gives the route and catalog a head
// start. Merely displaying the menu or moving through it costs no requests.
function useScoreIntent(pathname: string) {
  const router = useRouter();
  const timer = useRef<number | null>(null);
  function cancel() {
    if (timer.current !== null) window.clearTimeout(timer.current);
    timer.current = null;
  }
  useEffect(() => cancel, [pathname]);
  function schedule() {
    if (timer.current !== null) return;
    timer.current = window.setTimeout(() => {
      timer.current = null;
      const connection = (navigator as Navigator & { connection?: { saveData?: boolean } }).connection;
      if (document.hidden || !navigator.onLine || connection?.saveData || isWorkbenchCacheSseDegraded()) return;
      router.prefetch("/score");
      void prepareScoreEditor().catch(() => {
        // Score can retry on demand if speculative loading failed.
      });
    }, 240);
  }
  return { onMouseEnter: schedule, onMouseLeave: cancel, onFocus: schedule, onBlur: cancel, onClick: cancel };
}

interface NavItem {
  readonly href: string;
  readonly group: "execution" | "portfolio";
  readonly labelKey: MessageKey;
  readonly icon: React.ReactNode;
}

const NAV_ITEMS: readonly NavItem[] = [
  {
    href: "/",
    group: "execution",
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
    group: "execution",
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
    group: "portfolio",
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
    group: "portfolio",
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
    group: "portfolio",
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
    group: "execution",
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

const ALIASES: Record<string, string> = { "/rail": "/rails", "/history": "/analytics/history", "/strata": "/positions" };

const NAV_GROUPS = ["execution", "portfolio"] as const;
const NAV_GROUP_LABELS = {
  execution: "nav.group.execution",
  portfolio: "nav.group.portfolio",
} as const;

const ConnectionStatusGlyph = React.memo(function ConnectionStatusGlyph({
  connected,
  className,
}: {
  readonly connected: boolean;
  readonly className?: string;
}) {
  return (
    <StatusGlyph
      state={connected ? "live" : "not-started"}
      size={16}
      decorative
      className={className}
    />
  );
});

/**
 * Isolated SSE connection status leaf so high-frequency Flashblock / SSE ticks
 * never reconcile root `<AppShell>`, its navigation links, toolbars, or `{children}`.
 */
export const TopbarConnectionStatus = React.memo(function TopbarConnectionStatus({
  variant,
}: {
  readonly variant: "desktop" | "mobile";
}) {
  const { locale, t } = usePreferences();
  const sse = useSseStore();
  const desktop = variant === "desktop";

  const connectionLabel = (
    <span className="workbench-connection-label">
      <span
        aria-hidden={!sse.connected}
        data-testid={desktop && sse.connected ? "sse-mode-label" : undefined}
      >
        {t("topbar.live")}
      </span>
      <span
        aria-hidden={sse.connected}
        data-testid={desktop && !sse.connected ? "sse-mode-label" : undefined}
      >
        {t("topbar.offline")}
      </span>
    </span>
  );

  if (desktop) {
    return (
      <div
        data-slot="snapshot-pin"
        className="hidden md:flex min-w-0 items-center gap-1.5 type-caption text-ink-2"
      >
        <ConnectionStatusGlyph connected={sse.connected} />
        {connectionLabel}
        {sse.latestBlock !== null && (
          <span className="sr-only" data-ui-number="true">
            {t("topbar.snapshotAt")} #{formatInteger(sse.latestBlock, locale)}
            {sse.latestChain ? ` · ${sse.latestChain}` : ""}
          </span>
        )}
      </div>
    );
  }

  return (
    <div className="flex md:hidden min-w-0 items-center gap-1.5 type-caption text-ink-2">
      <ConnectionStatusGlyph connected={sse.connected} className="shrink-0" />
      {connectionLabel}
    </div>
  );
});

export function AppShell({ children }: { readonly children: React.ReactNode }) {
  const pathname = usePathname();
  const scoreIntent = useScoreIntent(pathname);
  const { scheme, cvd, locale, setScheme, setCvd, setLocale, t } = usePreferences();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const headerRef = useRef<HTMLElement>(null);
  const menuRef = useRef<HTMLButtonElement>(null);
  const navRef = useRef<HTMLElement>(null);

  useEffect(() => {
    setMobileNavOpen(false);
  }, [pathname]);

  useEffect(() => {
    if (!mobileNavOpen) return;

    const panel = navRef.current;
    const active = panel?.querySelector<HTMLAnchorElement>('a[aria-current="page"]');
    (active ?? panel?.querySelector<HTMLAnchorElement>("a"))?.focus();

    const onEscape = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      setMobileNavOpen(false);
      menuRef.current?.focus();
    };
    const onOutsideInteraction = (event: Event) => {
      if (event.target instanceof Node && !headerRef.current?.contains(event.target)) {
        setMobileNavOpen(false);
      }
    };
    const desktop = window.matchMedia("(min-width: 64rem)");
    const onDesktop = () => {
      if (desktop.matches) setMobileNavOpen(false);
    };
    document.addEventListener("keydown", onEscape);
    document.addEventListener("pointerdown", onOutsideInteraction);
    document.addEventListener("focusin", onOutsideInteraction);
    desktop.addEventListener("change", onDesktop);
    return () => {
      document.removeEventListener("keydown", onEscape);
      document.removeEventListener("pointerdown", onOutsideInteraction);
      document.removeEventListener("focusin", onOutsideInteraction);
      desktop.removeEventListener("change", onDesktop);
    };
  }, [mobileNavOpen]);

  // The default partial prefetch returns no page content on these dynamic
  // routes. A click would wait for it and then fetch the route again.
  const renderNavigation = (compact: boolean) => (
    <div className={compact ? "grid grid-cols-1 gap-5 min-[24rem]:grid-cols-2" : "workbench-nav-groups"}>
      {NAV_GROUPS.map((group) => (
        <section key={group} aria-labelledby={`${compact ? "mobile" : "desktop"}-nav-${group}`}>
          <h2
            id={`${compact ? "mobile" : "desktop"}-nav-${group}`}
            className={compact ? "px-2 pb-1 type-caption font-medium text-ink-3" : "sr-only"}
          >
            {t(NAV_GROUP_LABELS[group])}
          </h2>
          <ul className="space-y-0.5">
            {NAV_ITEMS.filter((item) => item.group === group).map((item) => (
              <li key={item.href}>
                <Link
                  href={item.href}
                  prefetch={false}
                  aria-current={(ALIASES[pathname] ?? pathname) === item.href ? "page" : undefined}
                  {...(compact
                    ? { onClick: () => setMobileNavOpen(false) }
                    : item.href === "/score" && pathname !== "/score" ? scoreIntent : {})}
                  className="firn-nav-link workbench-route flex min-h-11 items-center gap-2.5 px-2 py-2 type-body-sm font-medium"
                >
                  <span className="firn-nav-icon icon shrink-0">{item.icon}</span>
                  <span className="firn-nav-label label">{t(item.labelKey)}</span>
                </Link>
              </li>
            ))}
          </ul>
        </section>
      ))}
    </div>
  );

  const renderUtilityControls = (isMobileDrawer: boolean) => (
    <div
      className={
        isMobileDrawer
          ? "flex flex-wrap items-center gap-3 pt-3 mt-3 border-t border-rule"
          : "hidden md:flex items-center gap-2 shrink-0"
      }
      data-slot="toolbar"
    >
      <div className={isMobileDrawer ? "flex flex-wrap items-center gap-3" : "workbench-utility-outline flex items-center gap-2"}>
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
      </div>

      <ToggleDivider />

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
        onPointerDown={(ev) => {
          if (ev.button === 0) prepareLocalePicker();
        }}
        onKeyDown={(ev) => {
          if (ev.key === "Enter" || ev.key === " " || ev.key === "F4" ||
              (ev.altKey && ev.key === "ArrowDown")) prepareLocalePicker();
        }}
        onChange={(ev) =>
          setLocale(ev.target.value as AppLocale, {
            reason: "user-select",
            source: "mouse",
          })
        }
        className={
          isMobileDrawer
            ? "min-h-11 border-0 border-b border-rule bg-transparent px-2 type-caption font-medium text-ink"
            : "workbench-utility-solid min-h-8 px-1.5 type-caption font-medium"
        }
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
        <div className="workbench-root min-h-dvh flex flex-col bg-paper text-ink">
          {/* WCAG 2.4.1 Skip to Main Content */}
          <a
            href="#main-content"
            className="workbench-skip sr-only focus:not-sr-only focus:fixed focus:start-3 focus:top-3 focus:z-50 focus:rounded-action focus:bg-raised focus:px-4 focus:py-2 focus:text-ink focus:firn-popover"
          >
            {t("app.skipToContent")}
          </a>

          <header
            ref={headerRef}
            data-slot="topbar"
            data-review={pathname === "/"}
            className="workbench-header sticky top-0 z-30 shrink-0 border-b border-rule bg-sheet"
          >
            <div className="workbench-topbar">
              <div className="workbench-identity flex items-center gap-3 min-w-0">
                <button
                  ref={menuRef}
                  type="button"
                  onClick={() => setMobileNavOpen((prev) => !prev)}
                  aria-expanded={mobileNavOpen}
                  aria-controls="mobile-nav-drawer"
                  aria-label={t("topbar.menuToggle")}
                  className="lg:hidden inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-action border border-rule bg-sheet text-ink hover:bg-well transition-colors transition-quick"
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
                  prefetch={false}
                  aria-label={t("app.brandFull")}
                  className="flex items-center gap-2.5 rounded-lg py-1 text-ink shrink-0"
                >
                  <AlpineBrandMark size={22} />
                  <span className="type-brand text-ink whitespace-nowrap">
                    {t("app.brand")}
                  </span>
                </Link>

                <TopbarConnectionStatus variant="desktop" />
              </div>

              <nav aria-label={t("nav.primaryLabel")} className="workbench-desktop-nav">
                {renderNavigation(false)}
              </nav>

              <div className="workbench-utilities">
                <TopbarConnectionStatus variant="mobile" />
                {renderUtilityControls(false)}
              </div>
            </div>
            <nav
              id="mobile-nav-drawer"
              ref={navRef}
              hidden={!mobileNavOpen}
              aria-label={t("nav.primaryLabel")}
              className="workbench-menu lg:hidden absolute inset-x-0 top-full border-b border-rule bg-sheet px-4 py-4"
            >
              {renderNavigation(true)}
              <div className="md:hidden">{renderUtilityControls(true)}</div>
            </nav>
          </header>

          <main id="main-content" data-app-ready="true" className="workbench-canvas">
            {children}
          </main>
          {pathname !== "/" && (
            <footer className="workbench-content workbench-footer type-caption text-ink-2">
              {t("fin.zeroCustodyNote")}
            </footer>
          )}
        </div>
      </GlyphSetProvider>
    </GlowProvider>
  );
}
