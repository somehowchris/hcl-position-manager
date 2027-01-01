import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import { normalizePortfolioResponse } from "@/lib/api/adapters";
import { StrataView } from "./StrataView";

function renderPositions(count: number) {
  const data = normalizePortfolioResponse({
    base_currency: "USDC",
    positions: Array.from({ length: count }, (_, index) => ({
      position_id: `deposit-${index}`,
      label: `Deposit ${index}`,
    })),
  });
  return renderToStaticMarkup(
    React.createElement(PreferencesProvider, {
      initial: {
        scheme: "light",
        cvd: "off",
        contrast: "standard",
        density: "standard",
        locale: "en-US",
        baseCurrency: "USDC",
      },
      children: React.createElement(StrataView, {
        initialResult: { ok: true, source: "live", data },
      }),
    }),
  );
}

test("Positions SSR shows a bounded first window before measuring the virtual tree", () => {
  const html = renderPositions(520);
  assert.match(html, /aria-rowcount="521"/);
  assert.match(html, /data-testid="strata-select-deposit-0"/);
  assert.match(html, /data-testid="strata-select-deposit-11"/);
  assert.match(html, /strata-virtual-spacer/);
  assert.doesNotMatch(html, /data-testid="strata-select-deposit-519"/);
});

test("Positions SSR still renders all rows at the virtualization threshold", () => {
  const html = renderPositions(80);
  assert.match(html, /data-testid="strata-select-deposit-79"/);
  assert.doesNotMatch(html, /strata-virtual-spacer/);
});
