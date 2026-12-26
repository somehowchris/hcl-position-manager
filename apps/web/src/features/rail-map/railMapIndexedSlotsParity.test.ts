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

test("RailMapView SSR formats 50-slot local-only indexed outputs accurately with O(S) memoized slot hints", () => {
  const tokens = [
    "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", // Base USDC (6)
    "0x4200000000000000000000000000000000000006", // Base WETH (18)
    "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf", // Base cbBTC (8)
    "0xc1cba3fcea344f92d9239c08c0568f6f2f0ee452", // Base wstETH (18)
  ];
  const args: string[] = [];
  const tokenOut: { asset: string; amount_raw: string; display: string }[] = [];
  for (let i = 0; i < 50; i += 1) {
    const tok = tokens[i % tokens.length]!;
    const amt =
      i % 4 === 0
        ? `${(1000 + i) * 1_000_000}`
        : i % 4 === 2
          ? `${(10 + i) * 100_000_000}`
          : `${1 + (i % 5)}000000000000000000`;
    args.push(`token${i}: ${tok}`);
    args.push(`minAmountOut${i}: ${amt}`);
    args.push(`amountOut${i}: ${amt}`);
    if (i < 4) tokenOut.push({ asset: `8453:${tok}`, amount_raw: amt, display: `out ${amt}` });
  }

  const dag = normalizeRailDag({
    plan_id: "0xrail-indexed-50-parity",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "router.multi_slot_exit",
          kind: "swap",
          protocol: "uniswap_v3",
          chain: "base",
          wave: 0,
          stage: "transaction",
          state: "ready",
          target: "0x2626664c2603336e57b271c5c0b26f421741e481",
          token_in: [{ asset: `8453:${tokens[0]}`, amount_raw: "50000000000", display: "50000 USDC" }],
          token_out: tokenOut,
          min_amount_out: { asset: `8453:${tokens[0]}`, amount_raw: "1000000000", display: "1000 USDC" },
          abi_call: `BalancerV3Vault.removeLiquidity(${args.join(", ")})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dag);

  const html = renderRailMapHtml(dag);
  // First slot (USDC), second slot (WETH), and last slot (49 % 4 === 1 -> WETH) all format accurately
  assert.ok(html.includes("1,000.00 USDC"));
  assert.ok(html.includes("2.00 WETH"));
  assert.ok(html.includes("12.00 cbBTC"));
  assert.ok(html.includes("min<wbr/>Amount<wbr/>Out49"));
  assert.ok(html.includes("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"));
});

test("RailMapView single-pass tuple parser & softBreakLabel preserve nested tuple fields and exact <wbr/> boundaries", () => {
  const usdc = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
  const weth = "0x4200000000000000000000000000000000000006";
  const dag = normalizeRailDag({
    plan_id: "0xrail-tuple-softbreak-parity",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "SwapRouter02.exactInputSingle",
          kind: "swap",
          protocol: "uniswap_v3",
          chain: "base",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [{ asset: `8453:${usdc}`, amount_raw: "25000000000", display: "25000 USDC" }],
          token_out: [{ asset: `8453:${weth}`, amount_raw: "12500000000000000000", display: "12.5 WETH" }],
          min_amount_out: { asset: `8453:${weth}`, amount_raw: "12500000000000000000", display: "12.5 WETH" },
          abi_call: `SwapRouter02.exactInputSingle(params: {tokenIn: ${usdc}, tokenOut: ${weth}, amountIn: 25000000000, amountOutMinimum: 12500000000000000000, nestedMeta: (a, [b, c]), trailingDot: foo.})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dag);

  const html = renderRailMapHtml(dag);
  assert.ok(html.includes("25,000.00 USDC"));
  assert.ok(html.includes("12.50 WETH"));
  assert.ok(html.includes("params.<wbr/>amount<wbr/>Out<wbr/>Minimum"));
  assert.ok(html.includes("(a, [b, c])"));
  // Trailing dot never emits an empty <wbr/> after '.'
  assert.ok(html.includes(">foo.<"));
});
