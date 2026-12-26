import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import type { HclDiagnosticItem, ProtocolModuleEntry } from "@/lib/api/types";
import type { MessageKey } from "@/lib/i18n/messages";
import { ScoreCatalogDrawer, ScoreDiagnosticsList } from "./ScoreEditorView";

const identityT = (key: MessageKey) => key;

function makeModules(count: number): readonly ProtocolModuleEntry[] {
  return Array.from({ length: count }, (_, i) => ({
    id: i === 0 ? "provider_aave_v3" : `mod_${i}`,
    kind: i === 0 ? ("provider" as const) : ("protocol" as const),
    path: `protocols/mod_${i}/protocol.hcl`,
    version: "1.0.0",
    sha256: `${String(i).padStart(8, "0")}${"a".repeat(56)}`,
    dependsOn: [],
    protocols: ["aave_v3"],
  }));
}

function makeDiagnostics(count: number): readonly HclDiagnosticItem[] {
  return Array.from({ length: count }, (_, i) => ({
    id: `diag-${i}`,
    code: `HPM-E${1000 + i}`,
    severity: i % 2 === 0 ? "error" : "warning",
    message: `Validation error #${i}`,
    help: `Fix line ${i + 1}`,
    line: i + 1,
    col: 3,
    length: 8,
  }));
}

test("ScoreCatalogDrawer keeps search input mounted when closed with 0 module rows and virtualizes > 40 open modules", () => {
  const mods400 = makeModules(400);

  // Closed SSR: 0 module <li>s, but search input & filter group remain in DOM for Playwright toBeHidden()
  const closedHtml = renderToStaticMarkup(
    React.createElement(ScoreCatalogDrawer, {
      modulesCount: mods400.length,
      filteredModules: mods400,
      catalogSearch: "",
      catalogKind: "all",
      copiedId: null,
      locale: "en-US",
      t: identityT,
      onSearchChange: () => {},
      onKindChange: () => {},
      onInsertModule: () => {},
      onCopyModule: async () => {},
    }),
  );
  assert.ok(closedHtml.includes('data-testid="adr025-catalog-drawer"'));
  assert.ok(closedHtml.includes('data-testid="catalog-search-input"'));
  assert.equal((closedHtml.match(/class="score-module"/g) ?? []).length, 0);

  // Open small catalog (<= 40): renders every module unvirtualized with provider v2 disabled guard
  const mods8 = makeModules(8);
  const openSmallHtml = renderToStaticMarkup(
    React.createElement(ScoreCatalogDrawer, {
      modulesCount: mods8.length,
      filteredModules: mods8,
      catalogSearch: "",
      catalogKind: "all",
      copiedId: null,
      locale: "en-US",
      t: identityT,
      initialOpen: true,
      onSearchChange: () => {},
      onKindChange: () => {},
      onInsertModule: () => {},
      onCopyModule: async () => {},
    }),
  );
  assert.equal((openSmallHtml.match(/class="score-module"/g) ?? []).length, 8);
  assert.ok(openSmallHtml.includes('data-testid="module-v2-badge-provider_aave_v3"'));
  assert.ok(openSmallHtml.includes('data-testid="insert-module-provider_aave_v3" disabled=""'));
  assert.equal(openSmallHtml.includes("aria-setsize"), false);

  // Open large catalog (> 40): virtualizes into bounded slice with aria-setsize & aria-posinset
  const openBigHtml = renderToStaticMarkup(
    React.createElement(ScoreCatalogDrawer, {
      modulesCount: mods400.length,
      filteredModules: mods400,
      catalogSearch: "",
      catalogKind: "all",
      copiedId: null,
      locale: "en-US",
      t: identityT,
      initialOpen: true,
      onSearchChange: () => {},
      onKindChange: () => {},
      onInsertModule: () => {},
      onCopyModule: async () => {},
    }),
  );
  const openBigRows = (openBigHtml.match(/class="score-module"/g) ?? []).length;
  assert.ok(openBigRows > 0 && openBigRows <= 20, `expected virtualized catalog slice, got ${openBigRows}`);
  assert.ok(openBigHtml.includes('aria-setsize="400"'));
  assert.ok(openBigHtml.includes('aria-posinset="1"'));
  // Must use inner presentation spacer <li> (NEVER padding-top/padding-bottom on border-box scroll <ul>!)
  assert.equal(openBigHtml.includes("padding-top:"), false);
  assert.equal(openBigHtml.includes("padding-bottom:"), false);
  assert.ok(
    /<li aria-hidden="true" role="presentation" data-virtual-spacer="bottom" style="height:\d+px;border-top-width:0"/.test(
      openBigHtml,
    ),
    "expected inner bottom spacer <li> inside virtualized catalog <ul>",
  );
});

test("ScoreDiagnosticsList preserves unvirtualized list <= 40 items and virtualizes > 40 items with jump-to-line buttons", () => {
  const wrapPrefs = (child: React.ReactElement) =>
    React.createElement(PreferencesProvider, {
      initial: {
        scheme: "light",
        cvd: "off",
        contrast: "standard",
        density: "standard",
        locale: "en-US",
        baseCurrency: "USDC",
      },
      children: child,
    });

  const smallHtml = renderToStaticMarkup(
    wrapPrefs(
      React.createElement(ScoreDiagnosticsList, {
        diagnostics: makeDiagnostics(6),
        jumpToLineLabel: "Jump to line",
        lineLabel: "Line",
        onJumpToDiagnostic: () => {},
      }),
    ),
  );
  assert.equal((smallHtml.match(/class="score-diag-jump/g) ?? []).length, 6);
  assert.ok(smallHtml.includes('aria-label="Jump to line 1:3"'));
  assert.equal(smallHtml.includes("aria-setsize"), false);

  const bigHtml = renderToStaticMarkup(
    wrapPrefs(
      React.createElement(ScoreDiagnosticsList, {
        diagnostics: makeDiagnostics(400),
        jumpToLineLabel: "Jump to line",
        lineLabel: "Line",
        onJumpToDiagnostic: () => {},
      }),
    ),
  );
  const bigRows = (bigHtml.match(/class="score-diag-jump/g) ?? []).length;
  assert.ok(bigRows > 0 && bigRows <= 20, `expected virtualized diag slice, got ${bigRows}`);
  assert.ok(bigHtml.includes('aria-setsize="400"'));
  assert.ok(bigHtml.includes('aria-posinset="1"'));
  // Regression guard: border-box scroll <ul> must NEVER carry virtual paddingTop/paddingBottom
  assert.equal(bigHtml.includes("padding-top:"), false);
  assert.equal(bigHtml.includes("padding-bottom:"), false);
  assert.ok(
    /<li aria-hidden="true" role="presentation" data-virtual-spacer="bottom" style="height:\d+px;border-top-width:0"/.test(
      bigHtml,
    ),
    "expected inner bottom spacer <li> inside virtualized diagnostics <ul>",
  );
});
