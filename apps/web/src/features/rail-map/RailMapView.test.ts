import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { GlowProvider } from "@/components/glacier/GlowProvider";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import { normalizeRailDag } from "@/lib/api/adapters";
import type { RailDagData } from "@/lib/api/types";
import { RailMapView } from "./RailMapView";

function renderRailMapHtml(dag: RailDagData): string {
  const railMap = React.createElement(RailMapView, {
    initialResult: {
      ok: true,
      source: "live",
      data: {
        status: "ready",
        passed: true,
        signable: false,
        serverUnixSecs: 1795876200,
        review: null,
        railDag: dag,
      },
    },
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
      children: React.createElement(GlowProvider, { children: railMap }),
    }),
  );
}

function extractDefinitionHtml(html: string, term: string): string {
  const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = new RegExp(`<dt[^>]*>${escaped}</dt><dd[^>]*>([\\s\\S]*?)</dd>`).exec(html);
  assert.ok(match && match[1] !== undefined, `expected <dt>${term}</dt><dd>...</dd> in SSR HTML`);
  return match[1];
}

function stripTags(fragment: string): string {
  return fragment.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
}

test("RailMapView SSR never mislabels unknown output minOut as input token USDC or guesses 18 decimals", () => {
  const arbUsdc = "42161:0xaf88d065e77c8cC2239327C5EDb3A432268e5831";
  const unknownOut = "42161:0x1111111111111111111111111111111111111111";
  const dag = normalizeRailDag({
    plan_id: "0xrail-unknown-out",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "swap.arb_usdc_to_unknown",
          kind: "convex_swap",
          chain: "arbitrum",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [{ asset: arbUsdc, amount_raw: "1000000000", display: "in 1000000000" }],
          token_out: [],
          min_amount_out: {
            asset: unknownOut,
            amount_raw: "2900000000",
            display: "min_out 2900000000",
          },
          abi_call:
            "SwapRouter.exactInput(tokenIn: 0xaf88d065e77c8cC2239327C5EDb3A432268e5831, tokenOut: 0x1111111111111111111111111111111111111111, amountIn: 1000000000, minOut: 2900000000, outputAmount: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dag);

  const html = renderRailMapHtml(dag);

  const minOutputRow = stripTags(extractDefinitionHtml(html, "Minimum output"));
  assert.equal(minOutputRow, "min 2900000000 raw 0x1111…1111");

  const minOutArg = stripTags(extractDefinitionHtml(html, "minOut"));
  assert.equal(minOutArg, "2900000000");
  assert.ok(!minOutArg.includes("USDC"));
  assert.ok(!minOutArg.includes("2,900.00"));
  assert.ok(!minOutArg.includes("base units"));

  const outputAmountArg = stripTags(extractDefinitionHtml(html, "output<wbr/>Amount"));
  assert.equal(outputAmountArg, "2900000000000000000");
  assert.ok(!outputAmountArg.includes("wei"));
  assert.ok(!outputAmountArg.includes("2.90"));

  const amountInArg = stripTags(extractDefinitionHtml(html, "amountIn"));
  assert.equal(amountInArg, "1,000.00 USDC 1000000000 base units");
});

test("RailMapView SSR formats verified Ex 14 native ETH minOut accurately with raw wei underneath", () => {
  const wbtc = "1:0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599";
  const dag = normalizeRailDag({
    plan_id: "0xrail-ex14-eth",
    base_currency: "WETH",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "swap.emergency_swap_wbtc_to_eth",
          kind: "convex_swap",
          chain: "mainnet",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [{ asset: wbtc, amount_raw: "13965668", display: "in 13965668" }],
          token_out: [],
          min_amount_out: {
            asset: "1:native",
            amount_raw: "5000000203156720707",
            display: "min_out 5000000203156720707",
          },
          abi_call:
            "UniversalRouter.execute(tokenIn: 0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599, amountIn: 13965668, minOut: 5000000203156720707)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dag);

  const html = renderRailMapHtml(dag);

  const minOutputRow = stripTags(extractDefinitionHtml(html, "Minimum output"));
  assert.equal(minOutputRow, "min 5.000000203156720707 ETH");

  const minOutArg = stripTags(extractDefinitionHtml(html, "minOut"));
  assert.equal(minOutArg, "5.00 ETH 5000000203156720707 wei");

  const amountInArg = stripTags(extractDefinitionHtml(html, "amountIn"));
  assert.equal(amountInArg, "0.1397 WBTC 13965668 base units");
});

test("RailMapView SSR never borrows output token for explicitly unknown input amountIn", () => {
  const unknownIn = "42161:0x1111111111111111111111111111111111111111";
  const arbUsdc = "42161:0xaf88d065e77c8cC2239327C5EDb3A432268e5831";
  const dag = normalizeRailDag({
    plan_id: "0xrail-unknown-in",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "swap.unknown_to_arb_usdc",
          kind: "convex_swap",
          chain: "arbitrum",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [{ asset: unknownIn, amount_raw: "2900000000", display: "in 2900000000" }],
          token_out: [],
          min_amount_out: {
            asset: arbUsdc,
            amount_raw: "1500000000",
            display: "min_out 1500000000",
          },
          abi_call:
            "SwapRouter.exactInput(tokenIn: 0x1111111111111111111111111111111111111111, tokenOut: 0xaf88d065e77c8cC2239327C5EDb3A432268e5831, amountIn: 2900000000, minOut: 1500000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dag);

  const html = renderRailMapHtml(dag);

  const amountInArg = stripTags(extractDefinitionHtml(html, "amountIn"));
  assert.equal(amountInArg, "2900000000");
  assert.ok(!amountInArg.includes("USDC"));

  const minOutArg = stripTags(extractDefinitionHtml(html, "minOut"));
  assert.equal(minOutArg, "1,500.00 USDC 1500000000 base units");
});

test("RailMapView SSR renders raw minOut when abi_call omits tokenOut or node lacks minAmountOutAsset", () => {
  const arbUsdc = "42161:0xaf88d065e77c8cC2239327C5EDb3A432268e5831";
  const unknownOut = "42161:0x1111111111111111111111111111111111111111";

  const withAssetDag = normalizeRailDag({
    plan_id: "0xrail-minout-only",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "swap.minout_only_arg",
          kind: "convex_swap",
          chain: "arbitrum",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [{ asset: arbUsdc, amount_raw: "1000000000", display: "in 1000000000" }],
          token_out: [],
          min_amount_out: {
            asset: unknownOut,
            amount_raw: "2900000000",
            display: "min_out 2900000000",
          },
          abi_call: "Router.swap(minOut: 2900000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(withAssetDag);
  const html1 = renderRailMapHtml(withAssetDag);
  assert.equal(stripTags(extractDefinitionHtml(html1, "Minimum output")), "min 2900000000 raw 0x1111…1111");
  assert.equal(stripTags(extractDefinitionHtml(html1, "minOut")), "2900000000");

  const noAssetDag = normalizeRailDag({
    plan_id: "0xrail-no-out-meta",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "swap.no_out_meta",
          kind: "convex_swap",
          chain: "arbitrum",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [{ asset: arbUsdc, amount_raw: "1000000000", display: "in 1000000000" }],
          token_out: [],
          min_amount_out: null,
          abi_call: "Router.swap(minOut: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(noAssetDag);
  const html2 = renderRailMapHtml(noAssetDag);
  assert.equal(stripTags(extractDefinitionHtml(html2, "minOut")), "2900000000000000000");
});

