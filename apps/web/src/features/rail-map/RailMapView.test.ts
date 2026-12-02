import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import railMapFixture from "../../../../../fixtures/ui/02-rail-map-multiwave-fc07.json";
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

test("RailMapView SSR resolves unqualified Across bridge outputToken against destinationChainId", () => {
  const mainnetWeth = "1:0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";

  // 1. Real Base WETH address on Mainnet -> Base bridge resolves via destinationChainId 8453 even with empty token_out
  const baseWethBridge = normalizeRailDag({
    plan_id: "0xrail-across-base-weth",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Across v3 depositV3 (Mainnet -> Base)",
          kind: "bridge",
          chain: "mainnet",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: mainnetWeth, amount_raw: "12500000000000000000", display: "12.500000 WETH" }],
          token_out: [],
          abi_call:
            "AcrossV3SpokePool.depositV3(depositor: 0x7a93...2A38, recipient: 0x7a93...2A38, inputToken: 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2, outputToken: 0x4200000000000000000000000000000000000006, inputAmount: 12500000000000000000, outputAmount: 12498100000000000000, destinationChainId: 8453)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(baseWethBridge);
  const htmlBaseWeth = renderRailMapHtml(baseWethBridge);
  assert.equal(
    stripTags(extractDefinitionHtml(htmlBaseWeth, "output<wbr/>Amount")),
    "12.4981 WETH 12498100000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(htmlBaseWeth, "input<wbr/>Amount")),
    "12.50 WETH 12500000000000000000 wei",
  );

  // 2. Mainnet USDC address placed on destinationChainId 8453 (Base) MUST fail closed to raw
  const wrongChainUsdcBridge = normalizeRailDag({
    plan_id: "0xrail-across-wrong-chain-usdc",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Across v3 depositV3 (Mainnet -> Base unknown output)",
          kind: "bridge",
          chain: "mainnet",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: mainnetWeth, amount_raw: "12500000000000000000", display: "12.500000 WETH" }],
          token_out: [
            {
              asset: "8453:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
              amount_raw: "2900000000",
              display: "2900000000",
            },
          ],
          abi_call:
            "AcrossV3SpokePool.depositV3(depositor: 0x7a93...2A38, recipient: 0x7a93...2A38, inputToken: 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2, outputToken: 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48, inputAmount: 12500000000000000000, outputAmount: 2900000000, destinationChainId: 8453)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(wrongChainUsdcBridge);
  const htmlWrongChain = renderRailMapHtml(wrongChainUsdcBridge);
  const wrongOutArg = stripTags(extractDefinitionHtml(htmlWrongChain, "output<wbr/>Amount"));
  assert.equal(wrongOutArg, "2900000000");
  assert.ok(!wrongOutArg.includes("USDC"));
  assert.ok(!wrongOutArg.includes("2,900.00"));

  // 3. Checked-in symbolic outputToken: WETH_BASE continues rendering 12.4981 WETH + raw wei
  const fixtureDag = normalizeRailDag(railMapFixture.parallel_pre_async);
  assert.ok(fixtureDag);
  const htmlFixtureBridge = renderRailMapHtml(fixtureDag);
  assert.equal(
    stripTags(extractDefinitionHtml(htmlFixtureBridge, "output<wbr/>Amount")),
    "12.4981 WETH 12498100000000000000 wei",
  );
});

test("RailMapView SSR formats checked-in Beefy minShares and Pendle minPyOut with verified receipt tokens", () => {
  const fixtureDag = normalizeRailDag(railMapFixture.parallel_pre_async);
  assert.ok(fixtureDag);

  // Select nodes[4] (BeefyClmVault.deposit) via live-node initial selection
  const beefySelected: RailDagData = {
    ...fixtureDag,
    nodes: fixtureDag.nodes.map((n, idx) => ({ ...n, status: idx === 4 ? "live" : "simulated" })),
  };
  const beefyHtml = renderRailMapHtml(beefySelected);
  const minSharesArg = stripTags(extractDefinitionHtml(beefyHtml, "minShares"));
  assert.equal(minSharesArg, "11.4281 mooAeroCLM 11428100000000000000 wei");
  assert.ok(!minSharesArg.includes("WETH"));
  // Dual-token pair args without explicit token0/token1 stay raw rather than mislabeling amount1 as WETH
  assert.equal(stripTags(extractDefinitionHtml(beefyHtml, "amount0")), "6249050000000000000");
  assert.equal(stripTags(extractDefinitionHtml(beefyHtml, "amount1")), "5179050000000000000");

  // Select nodes[5] (PendleRouterV4.mintPyFromToken) via live-node initial selection
  const pendleSelected: RailDagData = {
    ...fixtureDag,
    nodes: fixtureDag.nodes.map((n, idx) => ({ ...n, status: idx === 5 ? "live" : "simulated" })),
  };
  const pendleHtml = renderRailMapHtml(pendleSelected);
  const minPyOutArg = stripTags(extractDefinitionHtml(pendleHtml, "minPyOut"));
  assert.equal(minPyOutArg, "11.4281 PT-mooAeroCLM 11428100000000000000 wei");
});

test("RailMapView SSR renders raw minShares for vault deposits with unknown receipt token and WETH input", () => {
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const unknownVaultReceipt = "8453:0x1111111111111111111111111111111111111111";

  const unknownReceiptDag = normalizeRailDag({
    plan_id: "0xrail-vault-unknown-receipt",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Enter unknown CLM vault",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseWeth, amount_raw: "12498100000000000000", display: "12.498100 WETH" }],
          token_out: [{ asset: unknownVaultReceipt, amount_raw: "11428100000000000000", display: "11428100000000000000" }],
          abi_call:
            "BeefyClmVault.deposit(amount0: 6249050000000000000, amount1: 5179050000000000000, minShares: 11428100000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(unknownReceiptDag);
  const html1 = renderRailMapHtml(unknownReceiptDag);
  const minShares1 = stripTags(extractDefinitionHtml(html1, "minShares"));
  assert.equal(minShares1, "11428100000000000000");
  assert.ok(!minShares1.includes("WETH"));
  assert.ok(!minShares1.includes("wei"));

  const nullReceiptDag = normalizeRailDag({
    plan_id: "0xrail-vault-null-receipt",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Enter vault without receipt output metadata",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseWeth, amount_raw: "12498100000000000000", display: "12.498100 WETH" }],
          token_out: [],
          abi_call:
            "BeefyClmVault.deposit(amount0: 6249050000000000000, amount1: 5179050000000000000, minShares: 11428100000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(nullReceiptDag);
  const html2 = renderRailMapHtml(nullReceiptDag);
  const minShares2 = stripTags(extractDefinitionHtml(html2, "minShares"));
  assert.equal(minShares2, "11428100000000000000");
  assert.ok(!minShares2.includes("WETH"));
  assert.ok(!minShares2.includes("wei"));
});

test("RailMapView SSR formats indexed pair amounts strictly from matching token0/token1 args", () => {
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const dag = normalizeRailDag({
    plan_id: "0xrail-indexed-pair",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Mint CLMM position",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseWeth, amount_raw: "1000000000000000000", display: "1.000000 WETH" }],
          token_out: [],
          abi_call:
            "PositionManager.mint(token0: 0x4200000000000000000000000000000000000006, token1: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, amount0Desired: 1000000000000000000, amount1Desired: 3000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dag);
  const html = renderRailMapHtml(dag);
  assert.equal(
    stripTags(extractDefinitionHtml(html, "amount0<wbr/>Desired")),
    "1.00 WETH 1000000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(html, "amount1<wbr/>Desired")),
    "3,000.00 USDC 3000000000 base units",
  );
});

test("RailMapView SSR never borrows downstream edge asset for minShares when node token_out is empty", () => {
  for (const strategy of ["parallel_pre_async", "sequential_source_first"] as const) {
    const cloned = structuredClone(railMapFixture[strategy]);
    const beefyNode = cloned.dag.nodes[4];
    assert.ok(beefyNode);
    beefyNode.token_out = [];

    const dag = normalizeRailDag(cloned);
    assert.ok(dag);
    assert.deepEqual(dag.nodes[4]?.explicitTokenOutAssets, []);

    const beefySelected: RailDagData = {
      ...dag,
      nodes: dag.nodes.map((n, idx) => ({ ...n, status: idx === 4 ? "live" : "simulated" })),
    };
    const html = renderRailMapHtml(beefySelected);
    const minSharesArg = stripTags(extractDefinitionHtml(html, "minShares"));
    assert.equal(minSharesArg, "11428100000000000000");
    assert.ok(!minSharesArg.includes("wstETH"));
    assert.ok(!minSharesArg.includes("WETH"));
    assert.ok(!minSharesArg.includes("wei"));
    assert.equal(stripTags(extractDefinitionHtml(html, "amount0")), "6249050000000000000");
    assert.equal(stripTags(extractDefinitionHtml(html, "amount1")), "5179050000000000000");
  }
});

test("RailMapView SSR keeps BeefyClmVault.withdraw minAmount0/minAmount1 raw while formatting shares as mooAeroCLM", () => {
  const mooAeroClm = "8453:0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41";
  const dag = normalizeRailDag({
    plan_id: "0xrail-beefy-withdraw",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Exit Beefy CLM Vault",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [
            {
              asset: mooAeroClm,
              amount_raw: "11428100000000000000",
              display: "11.428100 mooAeroCLM",
            },
          ],
          token_out: [],
          abi_call:
            "BeefyClmVault.withdraw(shares: 11428100000000000000, minAmount0: 6249050000000000000, minAmount1: 5179050000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dag);

  const html = renderRailMapHtml(dag);
  assert.equal(
    stripTags(extractDefinitionHtml(html, "shares")),
    "11.4281 mooAeroCLM 11428100000000000000 wei",
  );

  const minAmount0Arg = stripTags(extractDefinitionHtml(html, "min<wbr/>Amount0"));
  assert.equal(minAmount0Arg, "6249050000000000000");
  assert.ok(!minAmount0Arg.includes("mooAeroCLM"));
  assert.ok(!minAmount0Arg.includes("wei"));

  const minAmount1Arg = stripTags(extractDefinitionHtml(html, "min<wbr/>Amount1"));
  assert.equal(minAmount1Arg, "5179050000000000000");
  assert.ok(!minAmount1Arg.includes("mooAeroCLM"));
  assert.ok(!minAmount1Arg.includes("wei"));
});

test("RailMapView SSR resolves amount0Min/amount1Min and minAmount0 strictly from explicit slot token/currency args", () => {
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

  // 1. amount0Min / amount1Min without token0/token1/currency0/currency1 fail closed to raw
  const noSlotTokensDag = normalizeRailDag({
    plan_id: "0xrail-amount-min-raw",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Decrease CLMM liquidity",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseWeth, amount_raw: "1000000000000000000", display: "1.00 WETH" }],
          token_out: [{ asset: baseUsdc, amount_raw: "3000000000", display: "3000 USDC" }],
          abi_call:
            "PositionManager.decreaseLiquidity(amount0Min: 6249050000000000000, amount1Min: 3000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(noSlotTokensDag);
  const htmlRaw = renderRailMapHtml(noSlotTokensDag);
  assert.equal(stripTags(extractDefinitionHtml(htmlRaw, "amount0<wbr/>Min")), "6249050000000000000");
  assert.equal(stripTags(extractDefinitionHtml(htmlRaw, "amount1<wbr/>Min")), "3000000000");

  // 2. minAmount0 / minAmount1 WITH explicit token0 / token1 resolve each slot independently
  const withTokenSlotsDag = normalizeRailDag({
    plan_id: "0xrail-min-amount-with-token0",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Remove liquidity with explicit pair tokens",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call:
            "Router.removeLiquidity(token0: 0x4200000000000000000000000000000000000006, token1: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, minAmount0: 1000000000000000000, minAmount1: 3000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(withTokenSlotsDag);
  const htmlSlots = renderRailMapHtml(withTokenSlotsDag);
  assert.equal(
    stripTags(extractDefinitionHtml(htmlSlots, "min<wbr/>Amount0")),
    "1.00 WETH 1000000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(htmlSlots, "min<wbr/>Amount1")),
    "3,000.00 USDC 3000000000 base units",
  );

  // 3. amount0Min / amount1Min with explicit currency0 / currency1 (Uniswap v4)
  const withCurrencySlotsDag = normalizeRailDag({
    plan_id: "0xrail-currency-slots",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Uniswap v4 modify liquidity",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call:
            "PoolModify.remove(currency0: 0x4200000000000000000000000000000000000006, currency1: 0x1111111111111111111111111111111111111111, amount0Min: 2500000000000000000, amount1Min: 4000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(withCurrencySlotsDag);
  const htmlCurrency = renderRailMapHtml(withCurrencySlotsDag);
  assert.equal(
    stripTags(extractDefinitionHtml(htmlCurrency, "amount0<wbr/>Min")),
    "2.50 WETH 2500000000000000000 wei",
  );
  assert.equal(stripTags(extractDefinitionHtml(htmlCurrency, "amount1<wbr/>Min")), "4000000000");
});

test("RailMapView SSR fails closed to raw when explicitTokenOutAssets or explicitTokenInAssets has multiple assets", () => {
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

  const multiAssetDag = normalizeRailDag({
    plan_id: "0xrail-multi-asset-fail-closed",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Multi-asset vault rebalance",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [
            { asset: baseWeth, amount_raw: "1000000000000000000", display: "1.00 WETH" },
            { asset: baseUsdc, amount_raw: "3000000000", display: "3,000.00 USDC" },
          ],
          token_out: [
            { asset: baseWeth, amount_raw: "500000000000000000", display: "0.50 WETH" },
            { asset: baseUsdc, amount_raw: "1500000000", display: "1,500.00 USDC" },
          ],
          abi_call:
            "MultiVault.rebalance(amount: 1000000000000000000, minOut: 1500000000, minShares: 11428100000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(multiAssetDag);
  assert.equal(multiAssetDag.nodes[0]?.explicitTokenInAssets?.length, 2);
  assert.equal(multiAssetDag.nodes[0]?.explicitTokenOutAssets?.length, 2);

  const html = renderRailMapHtml(multiAssetDag);
  assert.equal(stripTags(extractDefinitionHtml(html, "amount")), "1000000000000000000");
  assert.equal(stripTags(extractDefinitionHtml(html, "minOut")), "1500000000");
  assert.equal(stripTags(extractDefinitionHtml(html, "minShares")), "11428100000000000000");
});

test("RailMapView SSR never borrows upstream edge asset for input args when node token_in is empty", () => {
  const baseWstEth = "8453:0xc1CBa3fCea344f92D9239c08C0568f6F2F0ee452";
  const dag = normalizeRailDag({
    plan_id: "0xrail-edge-in-isolated",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Upstream step",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseWstEth, amount_raw: "11428100000000000000", display: "11.4281 wstETH" }],
        },
        {
          idx: 1,
          label: "Downstream vault with empty token_in",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "live",
          token_in: [],
          token_out: [],
          abi_call: "Vault.redeem(shares: 11428100000000000000, amountIn: 11428100000000000000)",
        },
      ],
      edges: [
        {
          from: 0,
          to: 1,
          kind: "runtime_binding",
          asset: baseWstEth,
          amount_raw: "11428100000000000000",
        },
      ],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dag);
  assert.deepEqual(dag.nodes[1]?.explicitTokenInAssets, []);

  const html = renderRailMapHtml(dag);
  assert.equal(stripTags(extractDefinitionHtml(html, "shares")), "11428100000000000000");
  assert.equal(stripTags(extractDefinitionHtml(html, "amountIn")), "11428100000000000000");
});
