import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import railMapFixture from "../../../../../fixtures/ui/02-rail-map-multiwave-fc07.json";
import { GlowProvider } from "@/components/glacier/GlowProvider";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import { normalizeAssetChainKey, normalizeRailDag } from "@/lib/api/adapters";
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
  return fragment
    .replace(/<wbr\s*\/?>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

test("RailMapView SSR limits distant detail but keeps every named step and the selected card", () => {
  for (const count of [128, 129]) {
    const dag = normalizeRailDag({
      dag: {
        nodes: Array.from({ length: count }, (_, idx) => ({
          idx, chain: "base", label: `Deposit ${idx + 1}`, state: idx === count - 1 ? "live" : "ready",
        })),
        edges: [
          { from: 0, to: 1, kind: "token_flow" },
          { from: 1, to: count - 2, kind: "snapshot_guard" },
          { from: count - 3, to: count - 2, kind: "resource_order" },
        ],
        atomic_bundles: [
          { bundle_id: 1, node_indices: [0, 1] },
          { bundle_id: 2, node_indices: [count - 3, count - 2] },
        ],
      },
    });
    assert.ok(dag);
    const html = renderRailMapHtml(dag);
    const buttons = html.match(/<button[^>]*data-testid="rail-node-[^>]*>/g) ?? [];
    assert.equal(buttons.length, count);
    buttons.forEach((button, i) => {
      assert.ok(button.includes(`aria-label="Step ${i + 1} of ${count}, Deposit ${i + 1} on Base,`));
      assert.ok(button.includes(`tabindex="${i === count - 1 ? 0 : -1}"`));
    });
    assert.match(buttons[0]!, /data-tier="full"/);
    assert.match(buttons.at(-1)!, /data-tier="full"/);
    assert.match(buttons.at(-1)!, /aria-pressed="true"/);
    assert.match(html, /data-kind="data"/);
    assert.match(html, /data-kind="guard"/);
    assert.match(html, /data-bundle-label-id="B1"/);
    assert.equal(html.includes('data-kind="order"'), count === 128);
    assert.equal(html.includes('data-bundle-label-id="B2"'), count === 128);
    assert.equal(buttons.at(-2)!.includes('data-tier="full"'), count === 128);
  }
});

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

test("RailMapView SSR routes minAmountOut/min_amount_out/minamountout to output token while keeping input keys on input token", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  const balancerDag = normalizeRailDag({
    plan_id: "0xrail-balancer-word-boundary",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Balancer v3 USDC -> WETH swap",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "10000000000", display: "10,000.00 USDC" }],
          token_out: [],
          min_amount_out: {
            asset: baseWeth,
            amount_raw: "2900000000000000000",
            display: "min_out 2900000000000000000",
          },
          abi_call:
            "BalancerV3Router.swapSingleTokenExactIn(tokenIn: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, tokenOut: 0x4200000000000000000000000000000000000006, exactAmountIn: 10000000000, inputAmount: 10000000000, amountIn: 10000000000, amount_in: 10000000000, inAmount: 10000000000, in_amount: 10000000000, maxAmountIn: 10000000000, minAmountOut: 2900000000000000000, min_amount_out: 2900000000000000000, minamountout: 2900000000000000000, amountInOut: 2900000000000000000, inOutAmount: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(balancerDag);
  const html = renderRailMapHtml(balancerDag);

  assert.equal(
    stripTags(extractDefinitionHtml(html, "min<wbr/>Amount<wbr/>Out")),
    "2.90 WETH 2900000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(html, "min_<wbr/>amount_<wbr/>out")),
    "2.90 WETH 2900000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(html, "minamountout")),
    "2.90 WETH 2900000000000000000 wei",
  );

  for (const inTerm of [
    "exact<wbr/>Amount<wbr/>In",
    "input<wbr/>Amount",
    "amountIn",
    "amount_<wbr/>in",
    "inAmount",
    "in_<wbr/>amount",
    "max<wbr/>Amount<wbr/>In",
  ]) {
    assert.equal(
      stripTags(extractDefinitionHtml(html, inTerm)),
      "10,000.00 USDC 10000000000 base units",
      `expected input arg ${inTerm} to format as USDC`,
    );
  }

  // Ambiguous combined in+out direction keys fail closed to raw
  assert.equal(stripTags(extractDefinitionHtml(html, "amount<wbr/>In<wbr/>Out")), "2900000000000000000");
  assert.equal(stripTags(extractDefinitionHtml(html, "in<wbr/>Out<wbr/>Amount")), "2900000000000000000");
});

test("RailMapView SSR validates chain-qualified token hints (USDC_MAINNET, 1:0x...) against target chain", () => {
  assert.equal(normalizeAssetChainKey("mainnet"), "1");
  assert.equal(normalizeAssetChainKey("ethereum"), "1");
  assert.equal(normalizeAssetChainKey("Ethereum Mainnet"), "1");
  assert.equal(normalizeAssetChainKey("ETH"), "1");
  assert.equal(normalizeAssetChainKey("1"), "1");
  assert.equal(normalizeAssetChainKey("Base"), "8453");
  assert.equal(normalizeAssetChainKey("8453"), "8453");
  assert.equal(normalizeAssetChainKey("Optimism"), "10");
  assert.equal(normalizeAssetChainKey("op"), "10");
  assert.equal(normalizeAssetChainKey("10"), "10");
  assert.equal(normalizeAssetChainKey("Arbitrum One"), "42161");
  assert.equal(normalizeAssetChainKey("arb"), "42161");
  assert.equal(normalizeAssetChainKey("42161"), "42161");
  assert.equal(normalizeAssetChainKey(" Polygon "), "polygon");

  const mainnetWeth = "1:0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";
  const makeBridgeDag = (outputTokenArg: string, outputAmountRaw: string) =>
    normalizeRailDag({
      plan_id: `0xrail-bridge-chain-${outputTokenArg}`,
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
            token_in: [{ asset: mainnetWeth, amount_raw: "12500000000000000000", display: "12.50 WETH" }],
            token_out: [],
            abi_call: `AcrossV3SpokePool.depositV3(inputToken: 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2, outputToken: ${outputTokenArg}, inputAmount: 12500000000000000000, outputAmount: ${outputAmountRaw}, destinationChainId: 8453)`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });

  // Wrong-chain symbolic and explicit CAIP-like tokens on Base destination MUST fail closed to raw
  for (const wrongOutputToken of [
    "USDC_MAINNET",
    "1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
    "mainnet:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
  ]) {
    const dag = makeBridgeDag(wrongOutputToken, "2900000000");
    assert.ok(dag);
    const html = renderRailMapHtml(dag);
    const renderedOut = stripTags(extractDefinitionHtml(html, "output<wbr/>Amount"));
    assert.equal(renderedOut, "2900000000");
    assert.ok(!renderedOut.includes("USDC"));
    assert.ok(!renderedOut.includes("2,900.00"));
  }

  // Matching-chain symbolic, chain-qualified, and bare Base WETH all render accurately
  for (const validOutputToken of [
    "WETH_BASE",
    "8453:0x4200000000000000000000000000000000000006",
    "0x4200000000000000000000000000000000000006",
  ]) {
    const dag = makeBridgeDag(validOutputToken, "12498100000000000000");
    assert.ok(dag);
    const html = renderRailMapHtml(dag);
    assert.equal(
      stripTags(extractDefinitionHtml(html, "output<wbr/>Amount")),
      "12.4981 WETH 12498100000000000000 wei",
    );
  }

  // Same-chain Base swap with wrong-chain tokenIn hints (USDC_MAINNET / 1:0x...) fails closed to raw
  for (const wrongInputToken of [
    "USDC_MAINNET",
    "1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
  ]) {
    const baseSwapDag = normalizeRailDag({
      plan_id: `0xrail-base-wrong-in-${wrongInputToken}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: "Base swap with wrong-chain input token hint",
            kind: "convex_swap",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [],
            abi_call: `Router.swap(tokenIn: ${wrongInputToken}, amountIn: 2900000000)`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(baseSwapDag);
    const html = renderRailMapHtml(baseSwapDag);
    assert.equal(stripTags(extractDefinitionHtml(html, "amountIn")), "2900000000");
  }
});

test("RailMapView SSR fails closed to raw when ABI token args contradict structured node assets (Rule B & Rule C)", () => {
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

  // 1. Rule B: tokenOut: <Base USDC> contradicts min_amount_out (Base WETH)
  const outContradictionDag = normalizeRailDag({
    plan_id: "0xrail-contradiction-out",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Swap with contradictory tokenOut",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "10000000000", display: "10,000.00 USDC" }],
          token_out: [],
          min_amount_out: {
            asset: baseWeth,
            amount_raw: "2900000000000000000",
            display: "min_out 2900000000000000000",
          },
          abi_call:
            "Router.swap(tokenOut: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, minOut: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(outContradictionDag);
  const outHtml = renderRailMapHtml(outContradictionDag);
  assert.equal(stripTags(extractDefinitionHtml(outHtml, "Minimum output")), "min 2.9 WETH");
  const minOutRendered = stripTags(extractDefinitionHtml(outHtml, "minOut"));
  assert.equal(minOutRendered, "2900000000000000000");
  assert.ok(!minOutRendered.includes("USDC"));
  assert.ok(!minOutRendered.includes("WETH"));

  // 2. Rule B: structured min_amount_out (Base WETH) contradicts structured token_out (Base USDC)
  const structOutConflictDag = normalizeRailDag({
    plan_id: "0xrail-struct-out-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Swap with conflicting structured output metadata",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2900000000", display: "2,900.00 USDC" }],
          min_amount_out: {
            asset: baseWeth,
            amount_raw: "2900000000000000000",
            display: "min_out 2900000000000000000",
          },
          abi_call: "Router.swap(minOut: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(structOutConflictDag);
  const structConflictHtml = renderRailMapHtml(structOutConflictDag);
  assert.equal(stripTags(extractDefinitionHtml(structConflictHtml, "minOut")), "2900000000000000000");

  // 3. Rule C: tokenIn: <Base USDC> contradicts structured token_in (Base WETH)
  const inContradictionDag = normalizeRailDag({
    plan_id: "0xrail-contradiction-in",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Swap with contradictory tokenIn",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseWeth, amount_raw: "1000000000000000000", display: "1.00 WETH" }],
          token_out: [{ asset: baseUsdc, amount_raw: "2900000000", display: "2,900.00 USDC" }],
          abi_call:
            "Router.swap(tokenIn: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, amountIn: 1000000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(inContradictionDag);
  const inHtml = renderRailMapHtml(inContradictionDag);
  const amountInRendered = stripTags(extractDefinitionHtml(inHtml, "amountIn"));
  assert.equal(amountInRendered, "1000000000000000000");
  assert.ok(!amountInRendered.includes("USDC"));
  assert.ok(!amountInRendered.includes("WETH"));
});

test("RailMapView SSR audits all 7x2 nodes of 02-rail-map-multiwave-fc07.json with zero mislabeled args", () => {
  for (const strategy of ["parallel_pre_async", "sequential_source_first"] as const) {
    const dag = normalizeRailDag(railMapFixture[strategy]);
    assert.ok(dag);
    assert.equal(dag.nodes.length, 7);

    const renderNode = (nodeIdx: number) =>
      renderRailMapHtml({
        ...dag,
        nodes: dag.nodes.map((n, idx) => ({ ...n, status: idx === nodeIdx ? "live" : "simulated" })),
      });

    // node[0]: WETH9.deposit{value: 12500000000000000000}()
    const html0 = renderNode(0);
    assert.equal(stripTags(extractDefinitionHtml(html0, "Input")), "12.50 ETH");
    assert.equal(stripTags(extractDefinitionHtml(html0, "Output")), "12.50 WETH");

    // node[1]: ConvexRouteMerger.executeBatch
    const html1 = renderNode(1);
    assert.equal(stripTags(extractDefinitionHtml(html1, "legs")), "3");
    assert.equal(stripTags(extractDefinitionHtml(html1, "minOut")), "12.50 WETH 12500000000000000000 wei");

    // node[2]: AcrossV3SpokePool.depositV3
    const html2 = renderNode(2);
    assert.equal(
      stripTags(extractDefinitionHtml(html2, "input<wbr/>Amount")),
      "12.50 WETH 12500000000000000000 wei",
    );
    assert.equal(
      stripTags(extractDefinitionHtml(html2, "output<wbr/>Amount")),
      "12.4981 WETH 12498100000000000000 wei",
    );
    assert.equal(stripTags(extractDefinitionHtml(html2, "destination<wbr/>Chain<wbr/>Id")), "8453");

    // node[3]: AerodromeCLGauge.getReward
    const html3 = renderNode(3);
    assert.equal(stripTags(extractDefinitionHtml(html3, "Output")), "148.20 AERO");
    assert.equal(stripTags(extractDefinitionHtml(html3, "account")), "0x7a93…2A38");

    // node[4]: BeefyClmVault.deposit
    const html4 = renderNode(4);
    assert.equal(stripTags(extractDefinitionHtml(html4, "amount0")), "6249050000000000000");
    assert.equal(stripTags(extractDefinitionHtml(html4, "amount1")), "5179050000000000000");
    assert.equal(
      stripTags(extractDefinitionHtml(html4, "minShares")),
      "11.4281 mooAeroCLM 11428100000000000000 wei",
    );

    // node[5]: PendleRouterV4.mintPyFromToken
    const html5 = renderNode(5);
    assert.equal(
      stripTags(extractDefinitionHtml(html5, "minPyOut")),
      "11.4281 PT-mooAeroCLM 11428100000000000000 wei",
    );

    // node[6]: HpmPostConditionGuard.verifyAll
    const html6 = renderNode(6);
    assert.equal(stripTags(extractDefinitionHtml(html6, "deadline")), "1795876320");
    assert.equal(stripTags(extractDefinitionHtml(html6, "code<wbr/>Checks")), "7");
    assert.equal(stripTags(extractDefinitionHtml(html6, "balance<wbr/>Floors")), "2");
    assert.equal(stripTags(extractDefinitionHtml(html6, "health<wbr/>Checks")), "1");
  }
});

test("RailMapView SSR classifies compact output/input forms before minimum and slot suffixes (amountoutminimum, amountout0)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1. Compact output/input forms on USDC -> WETH swap
  const swapDag = normalizeRailDag({
    plan_id: "0xrail-compact-min-suffixes",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "SwapRouter USDC -> WETH compact keys",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "10000000000", display: "10,000.00 USDC" }],
          token_out: [],
          min_amount_out: {
            asset: baseWeth,
            amount_raw: "2900000000000000000",
            display: "min_out 2900000000000000000",
          },
          abi_call:
            "SwapRouter.exactInputSingle(tokenIn: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, tokenOut: 0x4200000000000000000000000000000000000006, amountoutminimum: 2900000000000000000, outputamount: 2900000000000000000, amountinmaximum: 10000000000, inputOutputAmount: 2900000000000000000, amount_in_out: 2900000000000000000, amountinout: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(swapDag);
  const swapHtml = renderRailMapHtml(swapDag);
  assert.equal(
    stripTags(extractDefinitionHtml(swapHtml, "amountoutminimum")),
    "2.90 WETH 2900000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(swapHtml, "outputamount")),
    "2.90 WETH 2900000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(swapHtml, "amountinmaximum")),
    "10,000.00 USDC 10000000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(swapHtml, "input<wbr/>Output<wbr/>Amount")),
    "2900000000000000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(swapHtml, "amount_<wbr/>in_<wbr/>out")),
    "2900000000000000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(swapHtml, "amountinout")),
    "2900000000000000000",
  );

  // 2. amountout0 on Across bridge nodes[2] uses destinationChainId (8453) so Mainnet USDC fails closed to raw
  const clonedWrong = structuredClone(railMapFixture.parallel_pre_async);
  assert.ok(clonedWrong.dag.nodes[2]);
  clonedWrong.dag.nodes[2].abi_call =
    "AcrossV3SpokePool.depositV3(token0: 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48, amountout0: 2900000000, destinationChainId: 8453)";
  const dagWrongSlot = normalizeRailDag(clonedWrong);
  assert.ok(dagWrongSlot);
  const htmlWrongSlot = renderRailMapHtml(dagWrongSlot);
  assert.equal(stripTags(extractDefinitionHtml(htmlWrongSlot, "amountout0")), "2900000000");

  // 3. amountout0 with Base USDC resolves on Base, while amountin0 with Mainnet USDC resolves on source chain Mainnet
  const clonedMatch = structuredClone(railMapFixture.parallel_pre_async);
  assert.ok(clonedMatch.dag.nodes[2]);
  clonedMatch.dag.nodes[2].abi_call =
    "AcrossV3SpokePool.depositV3(token0: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, token1: 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48, amountout0: 2900000000, amountin1: 2900000000, destinationChainId: 8453)";
  const dagMatchSlot = normalizeRailDag(clonedMatch);
  assert.ok(dagMatchSlot);
  const htmlMatchSlot = renderRailMapHtml(dagMatchSlot);
  assert.equal(
    stripTags(extractDefinitionHtml(htmlMatchSlot, "amountout0")),
    "2,900.00 USDC 2900000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(htmlMatchSlot, "amountin1")),
    "2,900.00 USDC 2900000000 base units",
  );
});

test("RailMapView SSR enforces symbolic hint chain (WETH_BASE vs Optimism floor) and fails closed on zero address", () => {
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const opWeth = "10:0x4200000000000000000000000000000000000006";

  // 1. tokenOut: WETH_BASE (chain 8453) contradicts Optimism floor 10:0x4200...0006 -> fails closed to raw
  const symbolicChainConflictDag = normalizeRailDag({
    plan_id: "0xrail-weth-base-vs-op",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Swap with WETH_BASE vs Optimism floor",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: {
            asset: opWeth,
            amount_raw: "2900000000000000000",
            display: "min_out 2900000000000000000",
          },
          abi_call: "Router.swap(tokenOut: WETH_BASE, minOut: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(symbolicChainConflictDag);
  const symbolicHtml = renderRailMapHtml(symbolicChainConflictDag);
  assert.equal(stripTags(extractDefinitionHtml(symbolicHtml, "minOut")), "2900000000000000000");

  // 2. currencyOut: 0x000...000 fails closed to raw instead of inheriting Base WETH floor
  const zeroAddrOutDag = normalizeRailDag({
    plan_id: "0xrail-zero-addr-out",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Swap with zero currencyOut",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "10000000000", display: "10,000.00 USDC" }],
          token_out: [],
          min_amount_out: {
            asset: baseWeth,
            amount_raw: "2900000000000000000",
            display: "min_out 2900000000000000000",
          },
          abi_call:
            "Router.swap(tokenIn: 0x0000000000000000000000000000000000000000, currencyOut: 0x0000000000000000000000000000000000000000, amountIn: 10000000000, minOut: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(zeroAddrOutDag);
  const zeroHtml = renderRailMapHtml(zeroAddrOutDag);
  assert.equal(stripTags(extractDefinitionHtml(zeroHtml, "minOut")), "2900000000000000000");
  assert.equal(stripTags(extractDefinitionHtml(zeroHtml, "amountIn")), "10000000000");
});

test("RailMapView SSR recognizes Across V3 canonical wrapped-native encoding on matching chains and fails closed otherwise", () => {
  // 1. Across V3 Mainnet native ETH -> Base native ETH using canonical WETH addresses
  const acrossNativeEthDag = normalizeRailDag({
    plan_id: "0xrail-across-native-eth",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Across v3 depositV3 (Mainnet ETH -> Base ETH)",
          kind: "bridge",
          protocol: "across_v3",
          chain: "mainnet",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: "1:native", amount_raw: "12500000000000000000", display: "12.500000 ETH" }],
          token_out: [{ asset: "8453:native", amount_raw: "12498100000000000000", display: "12.498100 ETH" }],
          abi_call:
            "AcrossV3SpokePool.depositV3(depositor: 0x7a93...2A38, recipient: 0x7a93...2A38, inputToken: 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2, outputToken: 0x4200000000000000000000000000000000000006, inputAmount: 12500000000000000000, outputAmount: 12498100000000000000, destinationChainId: 8453)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(acrossNativeEthDag);
  const acrossNativeHtml = renderRailMapHtml(acrossNativeEthDag);
  assert.equal(
    stripTags(extractDefinitionHtml(acrossNativeHtml, "input<wbr/>Amount")),
    "12.50 WETH 12500000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(acrossNativeHtml, "output<wbr/>Amount")),
    "12.4981 WETH 12498100000000000000 wei",
  );

  // 2. Across V3 Optimism native ETH -> Arbitrum native ETH using canonical OP/Arb WETH addresses
  const acrossOpArbDag = normalizeRailDag({
    plan_id: "0xrail-across-op-arb-native",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Across v3 depositV3 (Optimism ETH -> Arbitrum ETH)",
          kind: "bridge",
          protocol: "across_v3",
          chain: "optimism",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: "10:native", amount_raw: "4000000000000000000", display: "4.000000 ETH" }],
          token_out: [{ asset: "42161:native", amount_raw: "3998000000000000000", display: "3.998000 ETH" }],
          abi_call:
            "SpokePool.depositV3(inputToken: 0x4200000000000000000000000000000000000006, outputToken: 0x82aF49447D8a07e3bd95BD0d56f35241523fBab1, inputAmount: 4000000000000000000, outputAmount: 3998000000000000000, destinationChainId: 42161)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(acrossOpArbDag);
  const acrossOpArbHtml = renderRailMapHtml(acrossOpArbDag);
  assert.equal(
    stripTags(extractDefinitionHtml(acrossOpArbHtml, "input<wbr/>Amount")),
    "4.00 WETH 4000000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(acrossOpArbHtml, "output<wbr/>Amount")),
    "3.998 WETH 3998000000000000000 wei",
  );

  // 3. Across V3 with WRONG-CHAIN WETH (Mainnet WETH on destinationChainId: 8453 with 8453:native) MUST fail closed
  const acrossWrongChainWethDag = normalizeRailDag({
    plan_id: "0xrail-across-wrong-chain-weth",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Across v3 depositV3 with wrong-chain WETH",
          kind: "bridge",
          protocol: "across_v3",
          chain: "mainnet",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: "1:native", amount_raw: "12500000000000000000", display: "12.500000 ETH" }],
          token_out: [{ asset: "8453:native", amount_raw: "12498100000000000000", display: "12.498100 ETH" }],
          abi_call:
            "AcrossV3SpokePool.depositV3(inputToken: 0x4200000000000000000000000000000000000006, outputToken: 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2, inputAmount: 12500000000000000000, outputAmount: 12498100000000000000, destinationChainId: 8453)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(acrossWrongChainWethDag);
  const acrossWrongHtml = renderRailMapHtml(acrossWrongChainWethDag);
  assert.equal(
    stripTags(extractDefinitionHtml(acrossWrongHtml, "input<wbr/>Amount")),
    "12500000000000000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(acrossWrongHtml, "output<wbr/>Amount")),
    "12498100000000000000",
  );

  // 4. Non-Across swap with 1:native and Mainnet WETH tokenOut/tokenIn MUST STILL fail closed to raw
  const nonAcrossNativeVsWethDag = normalizeRailDag({
    plan_id: "0xrail-non-across-native-vs-weth",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "SwapRouter with native vs WETH contradiction",
          kind: "convex_swap",
          chain: "mainnet",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: "1:native", amount_raw: "1000000000000000000", display: "1.00 ETH" }],
          token_out: [],
          min_amount_out: {
            asset: "1:native",
            amount_raw: "2900000000000000000",
            display: "min_out 2900000000000000000",
          },
          abi_call:
            "SwapRouter.exactInput(tokenIn: 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2, tokenOut: 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2, amountIn: 1000000000000000000, minOut: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(nonAcrossNativeVsWethDag);
  const nonAcrossHtml = renderRailMapHtml(nonAcrossNativeVsWethDag);
  assert.equal(stripTags(extractDefinitionHtml(nonAcrossHtml, "amountIn")), "1000000000000000000");
  assert.equal(stripTags(extractDefinitionHtml(nonAcrossHtml, "minOut")), "2900000000000000000");
});

test("RailMapView SSR classifies Pendle/ABI compact tokenout/sy/pt/yt/py/lp/net keys accurately across USDC (6) vs WETH (18)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  const cases: readonly { readonly fn: string; readonly outKey: string; readonly includeTokenOut: boolean }[] = [
    { fn: "PendleStandardizedYield.redeem", outKey: "mintokenout", includeTokenOut: true },
    { fn: "PendleStandardizedYield.redeem", outKey: "amounttokenout", includeTokenOut: true },
    { fn: "PendleStandardizedYield.redeem", outKey: "nettokenout", includeTokenOut: true },
    { fn: "PendleRouterV4.mintSyFromToken", outKey: "minsyout", includeTokenOut: false },
    { fn: "PendleRouterV4.swapExactTokenForPt", outKey: "minptout", includeTokenOut: false },
    { fn: "PendleRouterV4.swapExactTokenForYt", outKey: "minytout", includeTokenOut: false },
    { fn: "PendleRouterV4.mintPyFromToken", outKey: "minpyout", includeTokenOut: false },
    { fn: "PendleRouterV4.addLiquiditySingleToken", outKey: "minlpout", includeTokenOut: false },
    { fn: "PendleRouterV4.mintSyFromToken", outKey: "netsyout", includeTokenOut: false },
  ];

  for (const tc of cases) {
    const tokenOutArg = tc.includeTokenOut
      ? "tokenOut: 0x4200000000000000000000000000000000000006, "
      : "";
    const pendleCompactDag = normalizeRailDag({
      plan_id: `0xrail-pendle-compact-${tc.outKey}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Pendle single-output compact ABI key ${tc.outKey} (USDC -> WETH)`,
            kind: "convex_swap",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: baseUsdc, amount_raw: "10000000000", display: "10,000.00 USDC" }],
            token_out: [],
            min_amount_out: {
              asset: baseWeth,
              amount_raw: "2900000000000000000",
              display: "min_out 2900000000000000000",
            },
            abi_call: `${tc.fn}(tokenIn: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, ${tokenOutArg}nettokenin: 10000000000, ${tc.outKey}: 2900000000000000000)`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(pendleCompactDag);
    const html = renderRailMapHtml(pendleCompactDag);

    assert.equal(
      stripTags(extractDefinitionHtml(html, "nettokenin")),
      "10,000.00 USDC 10000000000 base units",
    );
    const rendered = stripTags(extractDefinitionHtml(html, tc.outKey));
    assert.equal(
      rendered,
      "2.90 WETH 2900000000000000000 wei",
      `expected compact output arg ${tc.outKey} to render WETH`,
    );
    assert.ok(!rendered.includes("USDC"), `${tc.outKey} must never borrow input USDC`);
  }
});

test("RailMapView SSR structural fail-closed guard keeps unrecognized amount/min/out keys raw instead of borrowing input USDC", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  const unknownKeysDag = normalizeRailDag({
    plan_id: "0xrail-unrecognized-keys-fail-closed",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Swap with unrecognized compound keys",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "10000000000", display: "10,000.00 USDC" }],
          token_out: [],
          min_amount_out: {
            asset: baseWeth,
            amount_raw: "2900000000000000000",
            display: "min_out 2900000000000000000",
          },
          abi_call:
            "Router.swap(tokenIn: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, tokenOut: 0x4200000000000000000000000000000000000006, minfoobar: 2900000000000000000, minfoobaramount: 2900000000000000000, minFoobarAmount: 2900000000000000000, exoticamountout: 2900000000000000000, minfooout: 2900000000000000000, amountInA: 10000000000, amountInUSD: 10000000000, amount: 10000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(unknownKeysDag);
  const html = renderRailMapHtml(unknownKeysDag);

  for (const [term, expected] of [
    ["minfoobar", "2900000000000000000"],
    ["minfoobaramount", "2900000000000000000"],
    ["min<wbr/>Foobar<wbr/>Amount", "2900000000000000000"],
    ["exoticamountout", "2900000000000000000"],
    ["minfooout", "2900000000000000000"],
    ["amountInA", "10000000000"],
    ["amount<wbr/>In<wbr/>USD", "10000000000"],
  ] as const) {
    const rendered = stripTags(extractDefinitionHtml(html, term));
    assert.equal(rendered, expected, `expected unrecognized key ${term} to fail closed to raw`);
    assert.ok(!rendered.includes("USDC"));
    assert.ok(!rendered.includes("WETH"));
  }

  // Explicit single-asset generic input key (`amount`) continues formatting on input USDC
  assert.equal(
    stripTags(extractDefinitionHtml(html, "amount")),
    "10,000.00 USDC 10000000000 base units",
  );
});

test("RailMapView SSR restricts Across V3 wrapped-native exception strictly to SpokePool contract, non-conflicting protocol, and bridge kind", () => {
  const makeNativeBridgeDag = (opts: {
    planId: string;
    kind: string;
    protocol?: string | null;
    fn: string;
  }) =>
    normalizeRailDag({
      plan_id: opts.planId,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `${opts.fn} (${opts.protocol ?? "null"} / ${opts.kind})`,
            kind: opts.kind,
            ...(opts.protocol !== undefined ? { protocol: opts.protocol } : {}),
            chain: "mainnet",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: "1:native", amount_raw: "12500000000000000000", display: "12.500000 ETH" }],
            token_out: [{ asset: "8453:native", amount_raw: "12498100000000000000", display: "12.498100 ETH" }],
            abi_call: `${opts.fn}(depositor: 0x7a93...2A38, recipient: 0x7a93...2A38, inputToken: 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2, outputToken: 0x4200000000000000000000000000000000000006, inputAmount: 12500000000000000000, outputAmount: 12498100000000000000, destinationChainId: 8453)`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });

  // 1. Third-party wrapper (`RelayAcrossV3Adapter.depositV3` with `protocol: "relay"` or null) fails closed to raw
  for (const protocol of ["relay", null] as const) {
    const dag = makeNativeBridgeDag({
      planId: `0xrail-relay-adapter-${protocol ?? "null"}`,
      kind: "bridge",
      protocol,
      fn: "RelayAcrossV3Adapter.depositV3",
    });
    assert.ok(dag);
    const html = renderRailMapHtml(dag);
    assert.equal(stripTags(extractDefinitionHtml(html, "input<wbr/>Amount")), "12500000000000000000");
    assert.equal(stripTags(extractDefinitionHtml(html, "output<wbr/>Amount")), "12498100000000000000");
  }

  // 2. Conflicting protocol (`protocol: "relay"`) suppresses exception even for literal `AcrossV3SpokePool.depositV3`
  const relayProtocolDag = makeNativeBridgeDag({
    planId: "0xrail-relay-protocol-suppresses",
    kind: "bridge",
    protocol: "relay",
    fn: "AcrossV3SpokePool.depositV3",
  });
  assert.ok(relayProtocolDag);
  const relayProtocolHtml = renderRailMapHtml(relayProtocolDag);
  assert.equal(
    stripTags(extractDefinitionHtml(relayProtocolHtml, "input<wbr/>Amount")),
    "12500000000000000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(relayProtocolHtml, "output<wbr/>Amount")),
    "12498100000000000000",
  );

  // 3. Non-bridge `kind` suppresses exception even for `AcrossV3SpokePool.depositV3` with `protocol: "across_v3"`
  const nonBridgeKindDag = makeNativeBridgeDag({
    planId: "0xrail-across-non-bridge-kind",
    kind: "convex_swap",
    protocol: "across_v3",
    fn: "AcrossV3SpokePool.depositV3",
  });
  assert.ok(nonBridgeKindDag);
  const nonBridgeHtml = renderRailMapHtml(nonBridgeKindDag);
  assert.equal(
    stripTags(extractDefinitionHtml(nonBridgeHtml, "input<wbr/>Amount")),
    "12500000000000000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(nonBridgeHtml, "output<wbr/>Amount")),
    "12498100000000000000",
  );

  // 4. Genuine `AcrossV3SpokePool.depositV3` (`kind: "bridge"`, `protocol: null` or `"across_v3"`) formats WETH + wei
  for (const protocol of [null, "across_v3"] as const) {
    const genuineDag = makeNativeBridgeDag({
      planId: `0xrail-across-genuine-${protocol ?? "null"}`,
      kind: "bridge",
      protocol,
      fn: "AcrossV3SpokePool.depositV3",
    });
    assert.ok(genuineDag);
    const genuineHtml = renderRailMapHtml(genuineDag);
    assert.equal(
      stripTags(extractDefinitionHtml(genuineHtml, "input<wbr/>Amount")),
      "12.50 WETH 12500000000000000000 wei",
    );
    assert.equal(
      stripTags(extractDefinitionHtml(genuineHtml, "output<wbr/>Amount")),
      "12.4981 WETH 12498100000000000000 wei",
    );
  }
});

test("RailMapView SSR uses exact closed key sets so inputAmountUSD and exoticAmountOut stay raw", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  const dag = normalizeRailDag({
    plan_id: "0xrail-closed-key-sets",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Swap with camelCase/snake_case unrecognized keys",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "10000000000", display: "10,000.00 USDC" }],
          token_out: [],
          min_amount_out: {
            asset: baseWeth,
            amount_raw: "2900000000000000000",
            display: "min_out 2900000000000000000",
          },
          abi_call:
            "Router.swap(tokenIn: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, tokenOut: 0x4200000000000000000000000000000000000006, inputAmount: 10000000000, outputAmount: 2900000000000000000, inputAmountUSD: 10000000000, input_amount_usd: 10000000000, exoticAmountOut: 2900000000000000000, exotic_amount_out: 2900000000000000000, outputAmountUSD: 2900000000000000000, amountOutMinB: 2900000000000000000, amountInOut0: 2900000000000000000, exoticAmountOut0: 2900000000000000000)",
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
    stripTags(extractDefinitionHtml(html, "input<wbr/>Amount")),
    "10,000.00 USDC 10000000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(html, "output<wbr/>Amount")),
    "2.90 WETH 2900000000000000000 wei",
  );

  for (const [term, expected] of [
    ["input<wbr/>Amount<wbr/>USD", "10000000000"],
    ["input_<wbr/>amount_<wbr/>usd", "10000000000"],
    ["exotic<wbr/>Amount<wbr/>Out", "2900000000000000000"],
    ["exotic_<wbr/>amount_<wbr/>out", "2900000000000000000"],
    ["output<wbr/>Amount<wbr/>USD", "2900000000000000000"],
    ["amount<wbr/>Out<wbr/>Min<wbr/>B", "2900000000000000000"],
    ["amount<wbr/>In<wbr/>Out0", "2900000000000000000"],
    ["exotic<wbr/>Amount<wbr/>Out0", "2900000000000000000"],
  ] as const) {
    const rendered = stripTags(extractDefinitionHtml(html, term));
    assert.equal(rendered, expected, `expected unrecognized key ${term} to fail closed to raw`);
    assert.ok(!rendered.includes("USDC"));
    assert.ok(!rendered.includes("WETH"));
  }
});

test("RailMapView SSR isolates role-specific Pendle keys (minptout/netptin) on multi-output and multi-input calls", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const basePt = "8453:0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81";

  // 1. Dual-output removeLiquidityDualTokenAndPt without `pt` arg (both without and with scalar min_amount_out):
  // `mintokenout` formats USDC, while `minptout` MUST fail closed to raw instead of borrowing `tokenOut: USDC`!
  for (const withScalarMinOut of [false, true] as const) {
    const dualOutDag = normalizeRailDag({
      plan_id: `0xrail-pendle-dual-out-${withScalarMinOut}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: "Pendle removeLiquidityDualTokenAndPt",
            kind: "withdraw",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [
              { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
              { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
            ],
            ...(withScalarMinOut
              ? {
                  min_amount_out: {
                    asset: baseUsdc,
                    amount_raw: "2000000",
                    display: "min_out 2000000",
                  },
                }
              : {}),
            abi_call:
              "PendleRouterV4.removeLiquidityDualTokenAndPt(tokenOut: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, mintokenout: 2000000, minptout: 2900000000000000000)",
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dualOutDag);
    const html = renderRailMapHtml(dualOutDag);
    assert.equal(
      stripTags(extractDefinitionHtml(html, "mintokenout")),
      "2.00 USDC 2000000 base units",
    );
    const minPtOutRendered = stripTags(extractDefinitionHtml(html, "minptout"));
    assert.equal(minPtOutRendered, "2900000000000000000");
    assert.ok(!minPtOutRendered.includes("USDC"));
  }

  // 2. Dual-output WITH explicit `pt` arg matching `token_out` formats `minptout` as PT-mooAeroCLM
  const dualOutWithPtDag = normalizeRailDag({
    plan_id: "0xrail-pendle-dual-out-with-pt",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle removeLiquidityDualTokenAndPt (explicit pt arg)",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
          ],
          abi_call:
            "PendleRouterV4.removeLiquidityDualTokenAndPt(tokenOut: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, pt: 0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81, mintokenout: 2000000, minptout: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dualOutWithPtDag);
  const dualOutWithPtHtml = renderRailMapHtml(dualOutWithPtDag);
  assert.equal(
    stripTags(extractDefinitionHtml(dualOutWithPtHtml, "mintokenout")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(dualOutWithPtHtml, "minptout")),
    "2.90 PT-mooAeroCLM 2900000000000000000 wei",
  );

  // 3. Dual-output where `tokenOut` contradicts all explicit `token_out` assets fails closed to raw
  const dualOutContradictDag = normalizeRailDag({
    plan_id: "0xrail-pendle-dual-out-contradict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle dual-output with non-matching tokenOut",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
          ],
          abi_call:
            `PendleRouterV4.removeLiquidityDualTokenAndPt(tokenOut: ${baseWeth.slice(5)}, mintokenout: 2000000, minptout: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dualOutContradictDag);
  const contradictHtml = renderRailMapHtml(dualOutContradictDag);
  assert.equal(stripTags(extractDefinitionHtml(contradictHtml, "mintokenout")), "2000000");
  assert.equal(stripTags(extractDefinitionHtml(contradictHtml, "minptout")), "2900000000000000000");

  // 4. Symmetric dual-input Pendle call: `nettokenin` formats USDC, while `netptin` without `pt` arg stays raw
  const dualInDag = normalizeRailDag({
    plan_id: "0xrail-pendle-dual-in",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle dual-input liquidity add",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
          ],
          token_out: [],
          abi_call:
            "PendleRouterV4.addLiquidityDualTokenAndPt(tokenIn: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, nettokenin: 2000000, netptin: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dualInDag);
  const dualInHtml = renderRailMapHtml(dualInDag);
  assert.equal(
    stripTags(extractDefinitionHtml(dualInHtml, "nettokenin")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(stripTags(extractDefinitionHtml(dualInHtml, "netptin")), "2900000000000000000");
});

test("RailMapView SSR accepts AcrossV3 spaced alias and {value: 12.5 ETH} suffix while still rejecting wrappers and wrong protocols", () => {
  const makeNativeBridgeDag = (opts: {
    planId: string;
    kind: string;
    protocol?: string | null;
    fn: string;
  }) =>
    normalizeRailDag({
      plan_id: opts.planId,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `${opts.fn} (${opts.protocol ?? "null"} / ${opts.kind})`,
            kind: opts.kind,
            ...(opts.protocol !== undefined ? { protocol: opts.protocol } : {}),
            chain: "mainnet",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: "1:native", amount_raw: "12500000000000000000", display: "12.500000 ETH" }],
            token_out: [{ asset: "8453:native", amount_raw: "12498100000000000000", display: "12.498100 ETH" }],
            abi_call: `${opts.fn}(depositor: 0x7a93...2A38, recipient: 0x7a93...2A38, inputToken: 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2, outputToken: 0x4200000000000000000000000000000000000006, inputAmount: 12500000000000000000, outputAmount: 12498100000000000000, destinationChainId: 8453)`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });

  // 1. Accepted genuine Across V3 aliases and `{value: ...}` suffixes format WETH + wei
  for (const fn of [
    "AcrossV3 SpokePool.depositV3",
    "AcrossV3SpokePool.depositV3{value: 12.5 ETH}",
    "AcrossV3 SpokePool.depositV3{value: 12.5 ETH}",
    "AcrossV3SpokePool.depositV3{value: 12500000000000000000}",
  ] as const) {
    for (const protocol of [null, "across_v3"] as const) {
      const dag = makeNativeBridgeDag({
        planId: `0xrail-across-alias-${fn}-${protocol ?? "null"}`,
        kind: "bridge",
        protocol,
        fn,
      });
      assert.ok(dag);
      const html = renderRailMapHtml(dag);
      assert.equal(
        stripTags(extractDefinitionHtml(html, "input<wbr/>Amount")),
        "12.50 WETH 12500000000000000000 wei",
        `expected ${fn} (${protocol ?? "null"}) inputAmount to render WETH`,
      );
      assert.equal(
        stripTags(extractDefinitionHtml(html, "output<wbr/>Amount")),
        "12.4981 WETH 12498100000000000000 wei",
        `expected ${fn} (${protocol ?? "null"}) outputAmount to render WETH`,
      );
    }
  }

  // 2. Third-party wrappers, conflicting protocols, and non-bridge kinds stay strictly raw
  for (const tc of [
    { fn: "RelayAcrossV3Adapter.depositV3{value: 12.5 ETH}", kind: "bridge", protocol: null },
    { fn: "AcrossV3 SpokePool.depositV3", kind: "bridge", protocol: "relay" },
    { fn: "AcrossV3SpokePool.depositV3{value: 12.5 ETH}", kind: "bridge", protocol: "relay" },
    { fn: "AcrossV3SpokePool.depositV3{value: 12.5 ETH}", kind: "convex_swap", protocol: "across_v3" },
  ] as const) {
    const dag = makeNativeBridgeDag({
      planId: `0xrail-across-reject-${tc.fn}-${tc.protocol ?? "null"}-${tc.kind}`,
      kind: tc.kind,
      protocol: tc.protocol,
      fn: tc.fn,
    });
    assert.ok(dag);
    const html = renderRailMapHtml(dag);
    assert.equal(
      stripTags(extractDefinitionHtml(html, "input<wbr/>Amount")),
      "12500000000000000000",
    );
    assert.equal(
      stripTags(extractDefinitionHtml(html, "output<wbr/>Amount")),
      "12498100000000000000",
    );
  }
});

test("RailMapView SSR detects multi-output and multi-input calls from ABI args/method even with single-element or empty DAG assets", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const basePt = "8453:0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81";

  // 1a. removeLiquidityDualTokenAndPt with single-element token_out: [USDC] -> minTokenOut formats USDC, minPtOut stays raw
  const singleOutDualDag = normalizeRailDag({
    plan_id: "0xrail-r14-dual-single-token-out",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle removeLiquidityDualTokenAndPt (single token_out USDC)",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call:
            "PendleRouterV4.removeLiquidityDualTokenAndPt(tokenOut: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, minTokenOut: 2000000, minPtOut: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(singleOutDualDag);
  const singleOutDualHtml = renderRailMapHtml(singleOutDualDag);
  assert.equal(
    stripTags(extractDefinitionHtml(singleOutDualHtml, "min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );
  const singleOutMinPt = stripTags(extractDefinitionHtml(singleOutDualHtml, "minPtOut"));
  assert.equal(singleOutMinPt, "2900000000000000000");
  assert.ok(!singleOutMinPt.includes("USDC"));

  // 1b. Same call with empty token_out: [] and USDC min_amount_out -> minTokenOut formats USDC, minPtOut stays raw
  const emptyOutScalarFloorDag = normalizeRailDag({
    plan_id: "0xrail-r14-dual-empty-out-scalar-min",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle removeLiquidityDualTokenAndPt (empty token_out + USDC min_amount_out)",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: {
            asset: baseUsdc,
            amount_raw: "2000000",
            display: "min_out 2000000",
          },
          abi_call:
            "PendleRouterV4.removeLiquidityDualTokenAndPt(tokenOut: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, minTokenOut: 2000000, minPtOut: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(emptyOutScalarFloorDag);
  const emptyOutScalarHtml = renderRailMapHtml(emptyOutScalarFloorDag);
  assert.equal(
    stripTags(extractDefinitionHtml(emptyOutScalarHtml, "min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );
  const emptyOutMinPt = stripTags(extractDefinitionHtml(emptyOutScalarHtml, "minPtOut"));
  assert.equal(emptyOutMinPt, "2900000000000000000");
  assert.ok(!emptyOutMinPt.includes("USDC"));

  // 1c. Dual method name with ONLY minPtOut (no minTokenOut arg) and token_out: [USDC] -> minPtOut STILL stays raw
  const dualOnlyMinPtDag = normalizeRailDag({
    plan_id: "0xrail-r14-dual-only-minptout",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle removeLiquidityDualTokenAndPt (minPtOut alone)",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: "PendleRouterV4.removeLiquidityDualTokenAndPt(minPtOut: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dualOnlyMinPtDag);
  const dualOnlyMinPtHtml = renderRailMapHtml(dualOnlyMinPtDag);
  assert.equal(stripTags(extractDefinitionHtml(dualOnlyMinPtHtml, "minPtOut")), "2900000000000000000");

  // 1d. Dual method with minTokenOut + minPtOut but NO tokenOut arg -> BOTH fail closed to raw (never blind fallback)
  const dualNoTokenOutArgDag = normalizeRailDag({
    plan_id: "0xrail-r14-dual-no-tokenout-arg",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle removeLiquidityDualTokenAndPt (omitted tokenOut arg)",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call:
            "PendleRouterV4.removeLiquidityDualTokenAndPt(minTokenOut: 2000000, minPtOut: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dualNoTokenOutArgDag);
  const dualNoTokenOutHtml = renderRailMapHtml(dualNoTokenOutArgDag);
  assert.equal(stripTags(extractDefinitionHtml(dualNoTokenOutHtml, "min<wbr/>Token<wbr/>Out")), "2000000");
  assert.equal(stripTags(extractDefinitionHtml(dualNoTokenOutHtml, "minPtOut")), "2900000000000000000");

  // 1e. Non-dual method name with 2 distinct output args + single token_out: [USDC] -> distinctOutputAmountArgCount > 1 guards minPtOut
  const nonDualTwoOutsDag = normalizeRailDag({
    plan_id: "0xrail-r14-non-dual-two-outs",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Custom multi-output call without Dual in name",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call:
            "PendleRouterV4.exitPosition(tokenOut: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, minTokenOut: 2000000, minPtOut: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(nonDualTwoOutsDag);
  const nonDualTwoOutsHtml = renderRailMapHtml(nonDualTwoOutsDag);
  assert.equal(
    stripTags(extractDefinitionHtml(nonDualTwoOutsHtml, "min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(stripTags(extractDefinitionHtml(nonDualTwoOutsHtml, "minPtOut")), "2900000000000000000");

  // 1f. Symmetric multi-input guard: single-element token_in: [USDC] on Dual call & exitPostExpToToken
  const dualSingleInDag = normalizeRailDag({
    plan_id: "0xrail-r14-dual-single-in",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle addLiquidityDualTokenAndPt (single token_in USDC)",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call:
            "PendleRouterV4.addLiquidityDualTokenAndPt(tokenIn: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, netTokenIn: 2000000, netPtDesired: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dualSingleInDag);
  const dualSingleInHtml = renderRailMapHtml(dualSingleInDag);
  assert.equal(
    stripTags(extractDefinitionHtml(dualSingleInHtml, "net<wbr/>Token<wbr/>In")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(dualSingleInHtml, "net<wbr/>Pt<wbr/>Desired")),
    "2900000000000000000",
  );

  const dualOnlyExactPtInDag = normalizeRailDag({
    plan_id: "0xrail-r14-dual-only-exactptin",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle addLiquidityDualTokenAndPt (exactPtIn alone)",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: "PendleRouterV4.addLiquidityDualTokenAndPt(exactPtIn: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dualOnlyExactPtInDag);
  const dualOnlyExactPtInHtml = renderRailMapHtml(dualOnlyExactPtInDag);
  assert.equal(stripTags(extractDefinitionHtml(dualOnlyExactPtInHtml, "exactPtIn")), "2900000000000000000");

  const exitPostExpDag = normalizeRailDag({
    plan_id: "0xrail-r14-exit-post-exp-multi-in",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle exitPostExpToToken (multi-input PT + LP)",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" }],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call:
            "PendleRouterV4.exitPostExpToToken(netPtIn: 2900000000000000000, netLpIn: 1000000000000000000, tokenOut: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, minTokenOut: 2000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(exitPostExpDag);
  const exitPostExpHtml = renderRailMapHtml(exitPostExpDag);
  assert.equal(stripTags(extractDefinitionHtml(exitPostExpHtml, "netPtIn")), "2900000000000000000");
  assert.equal(stripTags(extractDefinitionHtml(exitPostExpHtml, "netLpIn")), "1000000000000000000");
  assert.equal(
    stripTags(extractDefinitionHtml(exitPostExpHtml, "min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );
});

test("RailMapView SSR covers pinned 112-ABI keys (Pendle exactPtIn, Stargate amountLD/minAmountLD, Curve _dx/_min_dy, WETH9 wad) while keeping non-ABI keys raw", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const basePt = "8453:0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81";
  const mainnetUsdc = "1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";

  // 1. PendleRouterV4.swapExactPtForToken -> exactPtIn formats as PT-mooAeroCLM and minTokenOut formats as USDC
  const swapExactPtDag = normalizeRailDag({
    plan_id: "0xrail-r14-pendle-exact-pt-in",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle swapExactPtForToken",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" }],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call:
            "PendleRouterV4.swapExactPtForToken(exactPtIn: 2900000000000000000, tokenOut: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, minTokenOut: 2000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(swapExactPtDag);
  const swapExactPtHtml = renderRailMapHtml(swapExactPtDag);
  assert.equal(
    stripTags(extractDefinitionHtml(swapExactPtHtml, "exactPtIn")),
    "2.90 PT-mooAeroCLM 2900000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(swapExactPtHtml, "min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );

  // 2. StargateV2Pool.sendToken (Base USDC -> Mainnet USDC, NO destinationChainId arg) -> amountLD & minAmountLD both format cleanly
  const stargateDag = normalizeRailDag({
    plan_id: "0xrail-r14-stargate-send-token",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Stargate V2 sendToken (Base -> Mainnet USDC)",
          kind: "bridge",
          protocol: "stargate_v2",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [{ asset: mainnetUsdc, amount_raw: "1990000", display: "1.99 USDC" }],
          abi_call: "StargateV2Pool.sendToken(dstEid: 30101, amountLD: 2000000, minAmountLD: 1990000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(stargateDag);
  const stargateHtml = renderRailMapHtml(stargateDag);
  assert.equal(
    stripTags(extractDefinitionHtml(stargateHtml, "amountLD")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(stargateHtml, "min<wbr/>Amount<wbr/>LD")),
    "1.99 USDC 1990000 base units",
  );

  // 3. Curve StableSwap NG (_dx / _min_dy) & WETH9 (wad)
  const curveDag = normalizeRailDag({
    plan_id: "0xrail-r14-curve-exchange",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Curve StableSwapNG exchange",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "10000000000", display: "10,000.00 USDC" }],
          token_out: [{ asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" }],
          abi_call: "CurveStableSwapNGPool.exchange(i: 0, j: 1, _dx: 10000000000, _min_dy: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(curveDag);
  const curveHtml = renderRailMapHtml(curveDag);
  assert.equal(
    stripTags(extractDefinitionHtml(curveHtml, "_<wbr/>dx")),
    "10,000.00 USDC 10000000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(curveHtml, "_<wbr/>min_<wbr/>dy")),
    "2.90 WETH 2900000000000000000 wei",
  );

  const wethWithdrawDag = normalizeRailDag({
    plan_id: "0xrail-r14-weth9-wad",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "WETH9 withdraw",
          kind: "unwrap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseWeth, amount_raw: "12500000000000000000", display: "12.50 WETH" }],
          token_out: [{ asset: "8453:native", amount_raw: "12500000000000000000", display: "12.50 ETH" }],
          abi_call: "WETH9.withdraw(wad: 12500000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(wethWithdrawDag);
  const wethWithdrawHtml = renderRailMapHtml(wethWithdrawDag);
  assert.equal(
    stripTags(extractDefinitionHtml(wethWithdrawHtml, "wad")),
    "12.50 WETH 12500000000000000000 wei",
  );

  // 4. Direction-ambiguous ABI params (amountGivenRaw, limitRaw, liquidity, maxFee) stay strictly raw
  const ambiguousAbiDag = normalizeRailDag({
    plan_id: "0xrail-r14-ambiguous-abi-raw",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Direction-ambiguous / fee ABI params stay raw",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "10000000000", display: "10,000.00 USDC" }],
          token_out: [{ asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" }],
          abi_call:
            "BalancerV3Vault.swap(amountGivenRaw: 10000000000, limitRaw: 2900000000000000000, liquidity: 5000000000000000000, maxFee: 100000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(ambiguousAbiDag);
  const ambiguousAbiHtml = renderRailMapHtml(ambiguousAbiDag);
  assert.equal(stripTags(extractDefinitionHtml(ambiguousAbiHtml, "amount<wbr/>Given<wbr/>Raw")), "10000000000");
  assert.equal(stripTags(extractDefinitionHtml(ambiguousAbiHtml, "limitRaw")), "2900000000000000000");
  assert.equal(stripTags(extractDefinitionHtml(ambiguousAbiHtml, "liquidity")), "5000000000000000000");
  assert.equal(stripTags(extractDefinitionHtml(ambiguousAbiHtml, "maxFee")), "100000");
});

test("RailMapView SSR keeps Stargate shared-decimal amountSD/minAmountSD and Across speedUp updatedOutputAmount strictly raw", () => {
  const mainnetWeth = "1:0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1. Stargate LayerZero Shared Decimals (always 6 decimals even on 18-decimal WETH pools) MUST stay raw
  const stargateSdDag = normalizeRailDag({
    plan_id: "0xrail-r14-stargate-sd-raw",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Stargate V2 WETH bridge (SD params stay raw)",
          kind: "bridge",
          protocol: "stargate_v2",
          chain: "mainnet",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: mainnetWeth, amount_raw: "12500000000000000000", display: "12.50 WETH" }],
          token_out: [{ asset: baseWeth, amount_raw: "12490000000000000000", display: "12.49 WETH" }],
          abi_call:
            "StargateV2Pool.receiveTokenBus(amountSD: 1000000000000000, minAmountSD: 1000000000000000, amountLD: 12500000000000000000, minAmountLD: 12490000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(stargateSdDag);
  const stargateSdHtml = renderRailMapHtml(stargateSdDag);
  assert.equal(stripTags(extractDefinitionHtml(stargateSdHtml, "amountSD")), "1000000000000000");
  assert.equal(stripTags(extractDefinitionHtml(stargateSdHtml, "min<wbr/>Amount<wbr/>SD")), "1000000000000000");
  assert.equal(
    stripTags(extractDefinitionHtml(stargateSdHtml, "amountLD")),
    "12.50 WETH 12500000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(stargateSdHtml, "min<wbr/>Amount<wbr/>LD")),
    "12.49 WETH 12490000000000000000 wei",
  );

  // 2. Across speedUpV3Deposit runs on origin chain without destinationChainId -> updatedOutputAmount stays raw
  const acrossSpeedUpDag = normalizeRailDag({
    plan_id: "0xrail-r14-across-speedup-raw",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Across speedUpV3Deposit",
          kind: "bridge",
          protocol: "across_v3",
          chain: "mainnet",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: mainnetWeth, amount_raw: "12500000000000000000", display: "12.50 WETH" }],
          token_out: [{ asset: baseWeth, amount_raw: "12490000000000000000", display: "12.49 WETH" }],
          abi_call: "AcrossV3SpokePool.speedUpV3Deposit(depositId: 123456, updatedOutputAmount: 12480000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(acrossSpeedUpDag);
  const acrossSpeedUpHtml = renderRailMapHtml(acrossSpeedUpDag);
  assert.equal(
    stripTags(extractDefinitionHtml(acrossSpeedUpHtml, "updated<wbr/>Output<wbr/>Amount")),
    "12480000000000000000",
  );
});

test("RailMapView SSR enforces strict symbol matching for token-named keys (_stETHAmount / _wstETHAmount)", () => {
  const mainnetStEth = "1:0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84";
  const mainnetWstEth = "1:0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0";
  const mainnetUsdc = "1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
  const mainnetWeth = "1:0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";

  // 1. Matching WstETH.wrap(_stETHAmount) with canonical chain-qualified Mainnet stETH -> formats stETH
  const stEthMatchDag = normalizeRailDag({
    plan_id: "0xrail-r14-steth-match",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Wrap stETH to wstETH",
          kind: "deposit",
          chain: "mainnet",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: mainnetStEth, amount_raw: "1000000000000000000", display: "1.00 stETH" }],
          token_out: [{ asset: mainnetWstEth, amount_raw: "850000000000000000", display: "0.85 wstETH" }],
          abi_call: "WstETH.wrap(_stETHAmount: 1000000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(stEthMatchDag);
  const stEthMatchHtml = renderRailMapHtml(stEthMatchDag);
  assert.equal(
    stripTags(extractDefinitionHtml(stEthMatchHtml, "_<wbr/>st<wbr/>ETHAmount")),
    "1.00 stETH 1000000000000000000 wei",
  );

  // 2. Matching WstETH.unwrap(_wstETHAmount) with canonical wstETH -> formats wstETH
  const wstEthMatchDag = normalizeRailDag({
    plan_id: "0xrail-r14-wsteth-match",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Unwrap wstETH to stETH",
          kind: "withdraw",
          chain: "mainnet",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: mainnetWstEth, amount_raw: "1000000000000000000", display: "1.00 wstETH" }],
          token_out: [],
          abi_call: "WstETH.unwrap(_wstETHAmount: 1000000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(wstEthMatchDag);
  const wstEthMatchHtml = renderRailMapHtml(wstEthMatchDag);
  assert.equal(
    stripTags(extractDefinitionHtml(wstEthMatchHtml, "_<wbr/>wst<wbr/>ETHAmount")),
    "1.00 wstETH 1000000000000000000 wei",
  );

  // 3. Mismatched token_in (USDC or wstETH for _stETHAmount; USDC or WETH for _wstETHAmount) -> MUST stay raw
  for (const wrongAsset of [mainnetUsdc, mainnetWstEth] as const) {
    const mismatchStEthDag = normalizeRailDag({
      plan_id: `0xrail-r14-steth-mismatch-${wrongAsset}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: "Mismatched _stETHAmount input",
            kind: "deposit",
            chain: "mainnet",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: wrongAsset, amount_raw: "1000000000000000000", display: "wrong" }],
            token_out: [],
            abi_call: "WstETH.wrap(_stETHAmount: 1000000000000000000)",
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(mismatchStEthDag);
    const html = renderRailMapHtml(mismatchStEthDag);
    const rendered = stripTags(extractDefinitionHtml(html, "_<wbr/>st<wbr/>ETHAmount"));
    assert.equal(rendered, "1000000000000000000");
    assert.ok(!rendered.includes("USDC"));
    assert.ok(!rendered.includes("wstETH"));
  }

  for (const wrongAsset of [mainnetUsdc, mainnetWeth] as const) {
    const mismatchWstEthDag = normalizeRailDag({
      plan_id: `0xrail-r14-wsteth-mismatch-${wrongAsset}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: "Mismatched _wstETHAmount input",
            kind: "withdraw",
            chain: "mainnet",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: wrongAsset, amount_raw: "1000000000000000000", display: "wrong" }],
            token_out: [],
            abi_call: "WstETH.unwrap(_wstETHAmount: 1000000000000000000)",
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(mismatchWstEthDag);
    const html = renderRailMapHtml(mismatchWstEthDag);
    assert.equal(
      stripTags(extractDefinitionHtml(html, "_<wbr/>wst<wbr/>ETHAmount")),
      "1000000000000000000",
    );
  }
});

test("RailMapView SSR makes dual/multi method predicates direction-aware for removeLiquidityDual and addLiquidityDual", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseLp = "8453:0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41";

  // 1. removeLiquidityDualTokenAndPt: SINGLE-INPUT (netLpToRemove formats as LP), DUAL-OUTPUT (minPtOut guarded raw)
  const removeDualDag = normalizeRailDag({
    plan_id: "0xrail-r14-remove-dual-single-in",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle removeLiquidityDualTokenAndPt",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseLp, amount_raw: "1500000000000000000", display: "1.50 mooAeroCLM" }],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call:
            "PendleRouterV4.removeLiquidityDualTokenAndPt(netLpToRemove: 1500000000000000000, tokenOut: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, minTokenOut: 2000000, minPtOut: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(removeDualDag);
  const removeDualHtml = renderRailMapHtml(removeDualDag);
  assert.equal(
    stripTags(extractDefinitionHtml(removeDualHtml, "net<wbr/>Lp<wbr/>To<wbr/>Remove")),
    "1.50 mooAeroCLM 1500000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(removeDualHtml, "min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(stripTags(extractDefinitionHtml(removeDualHtml, "minPtOut")), "2900000000000000000");

  // 2. addLiquidityDualTokenAndPt: DUAL-INPUT (netPtDesired guarded raw), SINGLE-OUTPUT (minLpOut formats as LP)
  const addDualDag = normalizeRailDag({
    plan_id: "0xrail-r14-add-dual-single-out",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle addLiquidityDualTokenAndPt",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [{ asset: baseLp, amount_raw: "1500000000000000000", display: "1.50 mooAeroCLM" }],
          abi_call:
            "PendleRouterV4.addLiquidityDualTokenAndPt(tokenIn: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, netTokenIn: 2000000, netPtDesired: 2900000000000000000, minLpOut: 1500000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(addDualDag);
  const addDualHtml = renderRailMapHtml(addDualDag);
  assert.equal(
    stripTags(extractDefinitionHtml(addDualHtml, "net<wbr/>Token<wbr/>In")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(addDualHtml, "net<wbr/>Pt<wbr/>Desired")),
    "2900000000000000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(addDualHtml, "minLpOut")),
    "1.50 mooAeroCLM 1500000000000000000 wei",
  );
});

test("RailMapView SSR counts distinct semantic roles (same-role expected/min pair allowed, mixed assets/shares blocked, MorphoBlue virtual shares excluded)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // (a) Single-output swap with expectedAmountOut + minAmountOut (no tokenOut arg) -> both share "generic" role -> BOTH format WETH
  // (b) Single-input swap with amountIn + maxAmountIn (no tokenIn arg) -> both share "generic" role -> BOTH format USDC
  const sameRoleSwapDag = normalizeRailDag({
    plan_id: "0xrail-r14-same-role-pairs",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Single-input / single-output swap with expected+min and amount+max",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "10000000000", display: "10,000.00 USDC" }],
          token_out: [{ asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" }],
          abi_call:
            "Router.swap(amountIn: 10000000000, maxAmountIn: 10100000000, expectedAmountOut: 2950000000000000000, minAmountOut: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(sameRoleSwapDag);
  const sameRoleHtml = renderRailMapHtml(sameRoleSwapDag);
  assert.equal(
    stripTags(extractDefinitionHtml(sameRoleHtml, "amountIn")),
    "10,000.00 USDC 10000000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(sameRoleHtml, "max<wbr/>Amount<wbr/>In")),
    "10,100.00 USDC 10100000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(sameRoleHtml, "expected<wbr/>Amount<wbr/>Out")),
    "2.95 WETH 2950000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(sameRoleHtml, "min<wbr/>Amount<wbr/>Out")),
    "2.90 WETH 2900000000000000000 wei",
  );

  // (c) Non-Morpho call with 2 distinct input roles ("assets" + "shares") blocks unlabeled fallback for both
  const mixedRolesDag = normalizeRailDag({
    plan_id: "0xrail-r14-mixed-assets-shares-two-roles",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "CustomVault mixed assets+shares rebalance",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "10000000000", display: "10,000.00 USDC" }],
          token_out: [],
          abi_call: "CustomVault.rebalance(assets: 10000000000, shares: 9900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(mixedRolesDag);
  const mixedRolesHtml = renderRailMapHtml(mixedRolesDag);
  assert.equal(stripTags(extractDefinitionHtml(mixedRolesHtml, "assets")), "10000000000");
  const mixedShares = stripTags(extractDefinitionHtml(mixedRolesHtml, "shares"));
  assert.equal(mixedShares, "9900000000000000000");
  assert.ok(!mixedShares.includes("USDC"));

  // (d) MorphoBlue.supply excludes virtual `shares` completely so `assets` formats as USDC while `shares` stays raw
  const morphoSupplyDag = normalizeRailDag({
    plan_id: "0xrail-r15-morpho-supply-assets-vs-virtual-shares",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "MorphoBlue supply",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "10000000000", display: "10,000.00 USDC" }],
          token_out: [],
          abi_call: "MorphoBlue.supply(assets: 10000000000, shares: 9900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(morphoSupplyDag);
  const morphoHtml = renderRailMapHtml(morphoSupplyDag);
  assert.equal(
    stripTags(extractDefinitionHtml(morphoHtml, "assets")),
    "10,000.00 USDC 10000000000 base units",
  );
  const morphoShares = stripTags(extractDefinitionHtml(morphoHtml, "shares"));
  assert.equal(morphoShares, "9900000000000000000");
  assert.ok(!morphoShares.includes("USDC"));
});

test("RailMapView SSR suppresses other-leg scalar min_amount_out on Rule B1 multi-output calls", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const basePt = "8453:0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1. Dual-output with token_out: [USDC, PT] and scalar min_amount_out on PT:
  // explicit tokenOut: USDC MUST still format minTokenOut as USDC rather than failing against PT's scalar floor!
  const otherLegFloorDag = normalizeRailDag({
    plan_id: "0xrail-r14-b1-other-leg-floor",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle dual-output with scalar min_amount_out on PT leg",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
          ],
          min_amount_out: {
            asset: basePt,
            amount_raw: "2900000000000000000",
            display: "min_out 2900000000000000000",
          },
          abi_call:
            "PendleRouterV4.removeLiquidityDualTokenAndPt(tokenOut: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, minTokenOut: 2000000, minPtOut: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(otherLegFloorDag);
  const otherLegHtml = renderRailMapHtml(otherLegFloorDag);
  assert.equal(
    stripTags(extractDefinitionHtml(otherLegHtml, "min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(stripTags(extractDefinitionHtml(otherLegHtml, "minPtOut")), "2900000000000000000");

  // 2. Contradictory tokenOut: WETH on the same dual-output node STILL fails closed to raw
  const contradictOtherLegDag = normalizeRailDag({
    plan_id: "0xrail-r14-b1-other-leg-contradict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle dual-output with contradictory tokenOut",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
          ],
          min_amount_out: {
            asset: basePt,
            amount_raw: "2900000000000000000",
            display: "min_out 2900000000000000000",
          },
          abi_call: `PendleRouterV4.removeLiquidityDualTokenAndPt(tokenOut: ${baseWeth.slice(5)}, minTokenOut: 2000000, minPtOut: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(contradictOtherLegDag);
  const contradictOtherLegHtml = renderRailMapHtml(contradictOtherLegDag);
  assert.equal(
    stripTags(extractDefinitionHtml(contradictOtherLegHtml, "min<wbr/>Token<wbr/>Out")),
    "2000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(contradictOtherLegHtml, "minPtOut")),
    "2900000000000000000",
  );
});

test("RailMapView SSR routes direction-sensitive ERC-4626/Spectra/Compound keys (assets on withdraw/borrow, shares on mint, borrowAmount/withdrawAmount)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const basePt = "8453:0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81";
  const mooAeroClm = "8453:0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41";

  // 1. SpectraPrincipalToken.withdraw(assets, maxShares): assets -> OUTPUT underlying USDC, maxShares -> INPUT PT shares
  const spectraWithdrawDag = normalizeRailDag({
    plan_id: "0xrail-r14-spectra-withdraw",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Spectra withdraw",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" }],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: "SpectraPrincipalToken.withdraw(assets: 2000000, maxShares: 2900000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(spectraWithdrawDag);
  const spectraWithdrawHtml = renderRailMapHtml(spectraWithdrawDag);
  assert.equal(
    stripTags(extractDefinitionHtml(spectraWithdrawHtml, "assets")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(spectraWithdrawHtml, "maxShares")),
    "2.90 PT-mooAeroCLM 2900000000000000000 wei",
  );

  // 2. ERC4626.mint(shares): shares -> OUTPUT vault shares mooAeroCLM (never borrows input USDC)
  const erc4626MintDag = normalizeRailDag({
    plan_id: "0xrail-r14-erc4626-mint",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "ERC4626 mint",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "10000000000", display: "10,000.00 USDC" }],
          token_out: [{ asset: mooAeroClm, amount_raw: "11428100000000000000", display: "11.4281 mooAeroCLM" }],
          abi_call: "ERC4626.mint(shares: 11428100000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(erc4626MintDag);
  const erc4626MintHtml = renderRailMapHtml(erc4626MintDag);
  assert.equal(
    stripTags(extractDefinitionHtml(erc4626MintHtml, "shares")),
    "11.4281 mooAeroCLM 11428100000000000000 wei",
  );

  // 3. MErc20Delegator.borrow(borrowAmount) & Vault.withdraw(withdrawAmount): both route to OUTPUT token_out
  const borrowDag = normalizeRailDag({
    plan_id: "0xrail-r14-moonwell-borrow",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Moonwell borrow",
          kind: "borrow",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "5000000000", display: "5,000.00 USDC" }],
          abi_call: "MErc20Delegator.borrow(borrowAmount: 5000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(borrowDag);
  const borrowHtml = renderRailMapHtml(borrowDag);
  assert.equal(
    stripTags(extractDefinitionHtml(borrowHtml, "borrow<wbr/>Amount")),
    "5,000.00 USDC 5000000000 base units",
  );

  const withdrawAmountDag = normalizeRailDag({
    plan_id: "0xrail-r14-withdraw-amount",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Vault withdrawAmount",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: mooAeroClm, amount_raw: "11428100000000000000", display: "11.4281 mooAeroCLM" }],
          token_out: [{ asset: baseUsdc, amount_raw: "5000000000", display: "5,000.00 USDC" }],
          abi_call: "Vault.withdraw(withdrawAmount: 5000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(withdrawAmountDag);
  const withdrawAmountHtml = renderRailMapHtml(withdrawAmountDag);
  assert.equal(
    stripTags(extractDefinitionHtml(withdrawAmountHtml, "withdraw<wbr/>Amount")),
    "5,000.00 USDC 5000000000 base units",
  );
});

test("RailMapView SSR excludes Morpho Blue virtual shares on supply/repay/borrow/withdraw even with explicit tokenIn/tokenOut while preserving MetaMorphoVault/ERC4626 shares", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const mooAeroClm = "8453:0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41";

  // 1. Exact Round-15 repro: MorphoBlue.supply(tokenIn: USDC, assets: 0, shares: 990000000000) -> shares raw
  const zeroAssetsSupplyDag = normalizeRailDag({
    plan_id: "0xrail-r15-morpho-supply-zero-assets",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "MorphoBlue supply by shares",
          kind: "deposit",
          protocol: "morpho_blue",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: "MorphoBlue.supply(tokenIn: USDC, assets: 0, shares: 990000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(zeroAssetsSupplyDag);
  const zeroAssetsHtml = renderRailMapHtml(zeroAssetsSupplyDag);
  assert.equal(stripTags(extractDefinitionHtml(zeroAssetsHtml, "assets")), "0");
  const zeroAssetsShares = stripTags(extractDefinitionHtml(zeroAssetsHtml, "shares"));
  assert.equal(zeroAssetsShares, "990000000000");
  assert.ok(!zeroAssetsShares.includes("USDC"));

  // 2. supply / repay (input) and borrow / withdraw (output) across Morpho Blue contract aliases + bare method w/ protocol
  const morphoCases: readonly {
    readonly fn: string;
    readonly protocol: string | null;
    readonly tokenArg: string;
    readonly isOutput: boolean;
  }[] = [
    { fn: "MorphoBlue.supply", protocol: "morpho_blue", tokenArg: "tokenIn: USDC", isOutput: false },
    { fn: "Morpho.repay", protocol: null, tokenArg: "tokenIn: USDC", isOutput: false },
    { fn: "IMorpho.borrow", protocol: null, tokenArg: "tokenOut: USDC", isOutput: true },
    { fn: "Morpho Blue.withdraw{value: 0}", protocol: null, tokenArg: "tokenOut: USDC", isOutput: true },
    { fn: "supply", protocol: "morpho_blue", tokenArg: "tokenIn: USDC", isOutput: false },
    { fn: "withdraw", protocol: "morpho_blue", tokenArg: "tokenOut: USDC", isOutput: true },
  ];
  for (const tc of morphoCases) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r15-morpho-${tc.fn}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `${tc.fn} virtual shares`,
            kind: tc.isOutput ? "withdraw" : "deposit",
            ...(tc.protocol ? { protocol: tc.protocol } : {}),
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: tc.isOutput ? [] : [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            token_out: tc.isOutput ? [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }] : [],
            abi_call: `${tc.fn}(${tc.tokenArg}, assets: 2000000, shares: 990000000000)`,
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
      stripTags(extractDefinitionHtml(html, "assets")),
      "2.00 USDC 2000000 base units",
      `expected ${tc.fn} assets to format as USDC`,
    );
    const sharesText = stripTags(extractDefinitionHtml(html, "shares"));
    assert.equal(sharesText, "990000000000", `expected ${tc.fn} virtual shares to stay raw`);
    assert.ok(!sharesText.includes("USDC"));
  }

  // 3. MetaMorphoVault / ERC4626 / SpectraPrincipalToken / BeefyClmVault MUST NOT be excluded even if protocol === "morpho_blue"
  for (const vaultContract of ["MetaMorphoVault", "ERC4626", "BeefyClmVault", "SpectraPrincipalToken"] as const) {
    const vaultDag = normalizeRailDag({
      plan_id: `0xrail-r15-non-morpho-blue-${vaultContract}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `${vaultContract} withdraw shares`,
            kind: "withdraw",
            protocol: "morpho_blue",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: mooAeroClm, amount_raw: "11428100000000000000", display: "11.4281 mooAeroCLM" }],
            token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            abi_call: `${vaultContract}.withdraw(shares: 11428100000000000000)`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(vaultDag);
    const vaultHtml = renderRailMapHtml(vaultDag);
    assert.equal(
      stripTags(extractDefinitionHtml(vaultHtml, "shares")),
      "11.4281 mooAeroCLM 11428100000000000000 wei",
      `expected ${vaultContract}.withdraw shares to still format as vault share token`,
    );
  }
});

test("RailMapView SSR never discards sole scalar min_amount_out evidence on multi-output calls with empty token_out", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const basePt = "8453:0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81";

  // 1. token_out: [], min_amount_out: Base USDC, tokenOut: Base WETH -> contradiction MUST keep BOTH raw (never 2.90 WETH!)
  const contradictSoleFloorDag = normalizeRailDag({
    plan_id: "0xrail-r15-multi-out-sole-floor-contradict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle dual-out contradictory tokenOut against sole min_amount_out",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: {
            asset: baseUsdc,
            amount_raw: "2000000",
            display: "min_out 2000000",
          },
          abi_call: `PendleRouterV4.removeLiquidityDualTokenAndPt(tokenOut: ${baseWeth.slice(5)}, minTokenOut: 2900000000000000000, minPtOut: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(contradictSoleFloorDag);
  const contradictHtml = renderRailMapHtml(contradictSoleFloorDag);
  const minTokenOutText = stripTags(extractDefinitionHtml(contradictHtml, "min<wbr/>Token<wbr/>Out"));
  assert.equal(minTokenOutText, "2900000000000000000");
  assert.ok(!minTokenOutText.includes("WETH"));
  assert.equal(stripTags(extractDefinitionHtml(contradictHtml, "minPtOut")), "2900000000000000000");

  // 2. token_out: [USDC, PT], min_amount_out: PT, tokenOut: USDC -> minTokenOut formats USDC, minPtOut stays raw
  const multiOutFloorPtDag = normalizeRailDag({
    plan_id: "0xrail-r15-multi-out-floor-pt",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle dual-out token_out [USDC, PT] + min_amount_out PT",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
          ],
          min_amount_out: {
            asset: basePt,
            amount_raw: "2900000000000000000",
            display: "min_out 2900000000000000000",
          },
          abi_call: `PendleRouterV4.removeLiquidityDualTokenAndPt(tokenOut: ${baseUsdc.slice(5)}, minTokenOut: 2000000, minPtOut: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(multiOutFloorPtDag);
  const floorPtHtml = renderRailMapHtml(multiOutFloorPtDag);
  assert.equal(
    stripTags(extractDefinitionHtml(floorPtHtml, "min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(stripTags(extractDefinitionHtml(floorPtHtml, "minPtOut")), "2900000000000000000");

  // 3. token_out: [USDC, PT], min_amount_out: USDC, pt: <PT> -> Rule B2 suppresses USDC floor and formats PT-mooAeroCLM
  const multiOutFloorUsdcWithPtDag = normalizeRailDag({
    plan_id: "0xrail-r15-multi-out-floor-usdc-with-pt",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle dual-out token_out [USDC, PT] + min_amount_out USDC + pt arg",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
          ],
          min_amount_out: {
            asset: baseUsdc,
            amount_raw: "2000000",
            display: "min_out 2000000",
          },
          abi_call: `PendleRouterV4.removeLiquidityDualTokenAndPt(tokenOut: ${baseUsdc.slice(5)}, pt: ${basePt.slice(5)}, minTokenOut: 2000000, minPtOut: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(multiOutFloorUsdcWithPtDag);
  const floorUsdcWithPtHtml = renderRailMapHtml(multiOutFloorUsdcWithPtDag);
  assert.equal(
    stripTags(extractDefinitionHtml(floorUsdcWithPtHtml, "min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(floorUsdcWithPtHtml, "minPtOut")),
    "2.90 PT-mooAeroCLM 2900000000000000000 wei",
  );
});

test("RailMapView SSR routes Stargate V2 amountLD/minAmountLD to source pool on send/sendToken/redeemSend and local destination on retryReceiveToken", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const mainnetUsdc = "1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";

  // 1. sendToken / send / redeemSend with empty token_out AND with Mainnet token_out -> both format source Base USDC
  for (const method of ["sendToken", "send", "redeemSend"] as const) {
    for (const includeDestOut of [false, true] as const) {
      const sendDag = normalizeRailDag({
        plan_id: `0xrail-r15-stargate-${method}-${includeDestOut}`,
        base_currency: "USDC",
        async_strategy: "parallel_pre_async",
        dag: {
          nodes: [
            {
              idx: 0,
              label: `Stargate V2 ${method} (${includeDestOut ? "with" : "without"} token_out)`,
              kind: "bridge",
              protocol: "stargate_v2",
              chain: "base",
              wave: 0,
              stage: "Transaction",
              state: "ready",
              token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
              token_out: includeDestOut
                ? [{ asset: mainnetUsdc, amount_raw: "1990000", display: "1.99 USDC" }]
                : [],
              abi_call: `StargateV2Pool.${method}(dstEid: 30101, amountLD: 2000000, minAmountLD: 1990000)`,
            },
          ],
          edges: [],
          atomic_bundles: [],
          async_boundaries: [],
        },
      });
      assert.ok(sendDag);
      const html = renderRailMapHtml(sendDag);
      assert.equal(
        stripTags(extractDefinitionHtml(html, "amountLD")),
        "2.00 USDC 2000000 base units",
        `expected ${method} amountLD to format Base USDC`,
      );
      assert.equal(
        stripTags(extractDefinitionHtml(html, "min<wbr/>Amount<wbr/>LD")),
        "1.99 USDC 1990000 base units",
        `expected ${method} minAmountLD to format Base USDC`,
      );
    }
  }

  // 2. retryReceiveToken with local Base USDC token_out -> formats Base USDC
  const retryOkDag = normalizeRailDag({
    plan_id: "0xrail-r15-stargate-retry-ok",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Stargate V2 retryReceiveToken (Base local)",
          kind: "bridge",
          protocol: "stargate_v2",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: "StargateV2Pool.retryReceiveToken(_index: 0, _amountLD: 2000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(retryOkDag);
  const retryOkHtml = renderRailMapHtml(retryOkDag);
  assert.equal(
    stripTags(extractDefinitionHtml(retryOkHtml, "_<wbr/>amount<wbr/>LD")),
    "2.00 USDC 2000000 base units",
  );

  // 3. retryReceiveToken with wrong-chain Mainnet USDC on Base node -> fails closed to raw!
  const retryWrongChainDag = normalizeRailDag({
    plan_id: "0xrail-r15-stargate-retry-wrong-chain",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Stargate V2 retryReceiveToken (wrong-chain token_out)",
          kind: "bridge",
          protocol: "stargate_v2",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: mainnetUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: "StargateV2Pool.retryReceiveToken(_index: 0, _amountLD: 2000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(retryWrongChainDag);
  const retryWrongChainHtml = renderRailMapHtml(retryWrongChainDag);
  assert.equal(stripTags(extractDefinitionHtml(retryWrongChainHtml, "_<wbr/>amount<wbr/>LD")), "2000000");
});

test("RailMapView SSR expands exact-allowlist ABI tuple fields before lookup/formatting while keeping unlisted tuples, rogue fields, and conflicting keys raw", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const basePt = "8453:0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81";
  const mooAeroClm = "8453:0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41";
  const refundAddr = "0x7a93000000000000000000000000000000002A38";

  // 1. StargateV2Pool.sendToken(_sendParam: {...}, _fee: {...}, _refundAddress: 0x...)
  const stargateTupleDag = normalizeRailDag({
    plan_id: "0xrail-r15-tuple-stargate",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Stargate V2 sendToken tuple",
          kind: "bridge",
          protocol: "stargate_v2",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: `StargateV2Pool.sendToken(_sendParam: {dstEid: 30101, amountLD: 2000000, minAmountLD: 1990000}, _fee: {nativeFee: 100000, lzTokenFee: 0}, _refundAddress: ${refundAddr})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(stargateTupleDag);
  const stargateTupleHtml = renderRailMapHtml(stargateTupleDag);
  assert.equal(
    stripTags(extractDefinitionHtml(stargateTupleHtml, "_<wbr/>send<wbr/>Param.<wbr/>amount<wbr/>LD")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(stargateTupleHtml, "_<wbr/>send<wbr/>Param.<wbr/>min<wbr/>Amount<wbr/>LD")),
    "1.99 USDC 1990000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(stargateTupleHtml, "_<wbr/>send<wbr/>Param.<wbr/>dst<wbr/>Eid")),
    "30101",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(stargateTupleHtml, "_<wbr/>fee")),
    "{nativeFee: 100000, lzTokenFee: 0}",
  );

  // 2. PendleRouterV4.swapExactPtForToken(..., output: {tokenOut, minTokenOut, swapData})
  const pendleSwapTupleDag = normalizeRailDag({
    plan_id: "0xrail-r15-tuple-pendle-swap",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle swapExactPtForToken tuple",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" }],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: `PendleRouterV4.swapExactPtForToken(exactPtIn: 2900000000000000000, output: {tokenOut: ${baseUsdc.slice(5)}, minTokenOut: 2000000, swapData: {swapType: 0}})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(pendleSwapTupleDag);
  const pendleSwapTupleHtml = renderRailMapHtml(pendleSwapTupleDag);
  assert.equal(
    stripTags(extractDefinitionHtml(pendleSwapTupleHtml, "exactPtIn")),
    "2.90 PT-mooAeroCLM 2900000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(pendleSwapTupleHtml, "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(pendleSwapTupleHtml, "output.<wbr/>swap<wbr/>Data")),
    "{swapType: 0}",
  );

  // 3. PendleRouterV4.removeLiquidityDualTokenAndPt(..., output: {tokenOut, minTokenOut}, minPtOut)
  const pendleDualTupleDag = normalizeRailDag({
    plan_id: "0xrail-r15-tuple-pendle-dual",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle removeLiquidityDualTokenAndPt tuple",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: mooAeroClm, amount_raw: "1000000000000000000", display: "1.00 mooAeroCLM" }],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
          ],
          abi_call: `PendleRouterV4.removeLiquidityDualTokenAndPt(netLpToRemove: 1000000000000000000, output: {tokenOut: ${baseUsdc.slice(5)}, minTokenOut: 2000000}, minPtOut: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(pendleDualTupleDag);
  const pendleDualTupleHtml = renderRailMapHtml(pendleDualTupleDag);
  assert.equal(
    stripTags(extractDefinitionHtml(pendleDualTupleHtml, "net<wbr/>Lp<wbr/>To<wbr/>Remove")),
    "1.00 mooAeroCLM 1000000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(pendleDualTupleHtml, "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(stripTags(extractDefinitionHtml(pendleDualTupleHtml, "minPtOut")), "2900000000000000000");

  // 4. UniswapV3SwapRouter02.exactInputSingle(params: {tokenIn, tokenOut, fee, amountIn, amountOutMinimum})
  const uniV3TupleDag = normalizeRailDag({
    plan_id: "0xrail-r15-tuple-univ3-exact-in-single",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Uniswap V3 exactInputSingle tuple",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "10000000000", display: "10,000.00 USDC" }],
          token_out: [{ asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" }],
          abi_call: `UniswapV3SwapRouter02.exactInputSingle(params: {tokenIn: ${baseUsdc.slice(5)}, tokenOut: ${baseWeth.slice(5)}, fee: 500, amountIn: 10000000000, amountOutMinimum: 2900000000000000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(uniV3TupleDag);
  const uniV3TupleHtml = renderRailMapHtml(uniV3TupleDag);
  assert.equal(
    stripTags(extractDefinitionHtml(uniV3TupleHtml, "params.<wbr/>amount<wbr/>In")),
    "10,000.00 USDC 10000000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(uniV3TupleHtml, "params.<wbr/>amount<wbr/>Out<wbr/>Minimum")),
    "2.90 WETH 2900000000000000000 wei",
  );
  assert.equal(stripTags(extractDefinitionHtml(uniV3TupleHtml, "params.<wbr/>fee")), "500");

  // 5. UniswapV3NFPM.mint + BalancerV3Vault.addLiquidity + Permit2.permitTransferFrom allowlisted tuples
  const nfpmTupleDag = normalizeRailDag({
    plan_id: "0xrail-r15-tuple-nfpm-mint",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Uniswap V3 NFPM mint tuple",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `UniswapV3NFPM.mint(params: {token0: ${baseUsdc.slice(5)}, token1: ${baseWeth.slice(5)}, fee: 500, amount0Desired: 2000000, amount1Desired: 2900000000000000000, amount0Min: 1990000, amount1Min: 2800000000000000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(nfpmTupleDag);
  const nfpmTupleHtml = renderRailMapHtml(nfpmTupleDag);
  assert.equal(
    stripTags(extractDefinitionHtml(nfpmTupleHtml, "params.<wbr/>amount0<wbr/>Desired")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(nfpmTupleHtml, "params.<wbr/>amount1<wbr/>Min")),
    "2.80 WETH 2800000000000000000 wei",
  );
  assert.equal(stripTags(extractDefinitionHtml(nfpmTupleHtml, "params.<wbr/>fee")), "500");

  const balPermitTupleDag = normalizeRailDag({
    plan_id: "0xrail-r15-tuple-permit2",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 permitTransferFrom tuple",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: `Permit2.permitTransferFrom(transferDetails: {to: ${refundAddr}, requestedAmount: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(balPermitTupleDag);
  const balPermitHtml = renderRailMapHtml(balPermitTupleDag);
  assert.equal(
    stripTags(extractDefinitionHtml(balPermitHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2.00 USDC 2000000 base units",
  );

  const pendleInputTupleDag = normalizeRailDag({
    plan_id: "0xrail-r15-tuple-pendle-input",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle addLiquiditySingleToken input tuple",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [{ asset: mooAeroClm, amount_raw: "1500000000000000000", display: "1.50 mooAeroCLM" }],
          abi_call: `PendleRouterV4.addLiquiditySingleToken(minLpOut: 1500000000000000000, input: {tokenIn: ${baseUsdc.slice(5)}, netTokenIn: 2000000, tokenMintSy: ${baseWeth.slice(5)}})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(pendleInputTupleDag);
  const pendleInputHtml = renderRailMapHtml(pendleInputTupleDag);
  assert.equal(
    stripTags(extractDefinitionHtml(pendleInputHtml, "input.<wbr/>net<wbr/>Token<wbr/>In")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(pendleInputHtml, "minLpOut")),
    "1.50 mooAeroCLM 1500000000000000000 wei",
  );

  const balancerAddTupleDag = normalizeRailDag({
    plan_id: "0xrail-r15-tuple-balancer-add",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Balancer V3 addLiquidity params tuple",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: mooAeroClm, amount_raw: "1500000000000000000", display: "1.50 mooAeroCLM" }],
          abi_call:
            "BalancerV3Vault.addLiquidity(params: {minBptAmountOut: 1500000000000000000, wethIsEth: false})",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(balancerAddTupleDag);
  const balancerAddHtml = renderRailMapHtml(balancerAddTupleDag);
  assert.equal(
    stripTags(extractDefinitionHtml(balancerAddHtml, "params.<wbr/>min<wbr/>Bpt<wbr/>Amount<wbr/>Out")),
    "1.50 mooAeroCLM 1500000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(balancerAddHtml, "params.<wbr/>weth<wbr/>Is<wbr/>Eth")),
    "false",
  );

  // 6. Arbitrary/unlisted tuple stays untouched raw
  const unlistedTupleDag = normalizeRailDag({
    plan_id: "0xrail-r15-tuple-unlisted",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "CustomRouter unlisted tuple",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: `CustomRouter.swap(output: {tokenOut: ${baseUsdc.slice(5)}, minTokenOut: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(unlistedTupleDag);
  const unlistedTupleHtml = renderRailMapHtml(unlistedTupleDag);
  assert.equal(
    stripTags(extractDefinitionHtml(unlistedTupleHtml, "output")),
    `{tokenOut: ${baseUsdc.slice(5)}, minTokenOut: 2000000}`,
  );
  assert.ok(!unlistedTupleHtml.includes("output.<wbr/>min"));

  // 7. Non-allowlisted / rogue fields inside an allowlisted tuple stay strictly raw (even if named like an amount key)
  const rogueFieldTupleDag = normalizeRailDag({
    plan_id: "0xrail-r15-tuple-rogue-field",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Stargate V2 sendToken rogue field",
          kind: "bridge",
          protocol: "stargate_v2",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call:
            "StargateV2Pool.sendToken(_sendParam: {amountLD: 2000000, rogueAmount: 1990000, amount: 1990000})",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(rogueFieldTupleDag);
  const rogueHtml = renderRailMapHtml(rogueFieldTupleDag);
  assert.equal(
    stripTags(extractDefinitionHtml(rogueHtml, "_<wbr/>send<wbr/>Param.<wbr/>amount<wbr/>LD")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(rogueHtml, "_<wbr/>send<wbr/>Param.<wbr/>rogue<wbr/>Amount")),
    "1990000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(rogueHtml, "_<wbr/>send<wbr/>Param.<wbr/>amount")),
    "1990000",
  );

  // 8. Duplicate conflicting token arg across top-level + tuple fails closed via "__conflict__" sentinel
  const conflictArgDag = normalizeRailDag({
    plan_id: "0xrail-r15-tuple-arg-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Conflicting tokenOut across top-level and output tuple",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: `PendleRouterV4.swapExactPtForToken(tokenOut: ${baseWeth.slice(5)}, output: {tokenOut: ${baseUsdc.slice(5)}, minTokenOut: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(conflictArgDag);
  const conflictHtml = renderRailMapHtml(conflictArgDag);
  assert.equal(
    stripTags(extractDefinitionHtml(conflictHtml, "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2000000",
  );
});

test("RailMapView SSR formats Spectra ibts, Compound redeemUnderlying redeemAmount, and Uniswap V2 / Aero / Velo pair liquidity minimums", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const mainnetUsdc = "1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
  const mainnetWeth = "1:0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";
  const mainnetDai = "1:0x6b175474e89094c44da98b954eedeac495271d0f";
  const mainnetWbtc = "1:0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599";

  // 1. SpectraPrincipalToken.depositIBT & withdrawIBT (`ibts`), plus non-IBT method stays raw
  const depositIbtDag = normalizeRailDag({
    plan_id: "0xrail-r15-spectra-deposit-ibt",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Spectra depositIBT",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseWeth, amount_raw: "1000000000000000000", display: "1.00 WETH" }],
          token_out: [],
          abi_call: "SpectraPrincipalToken.depositIBT(ibts: 1000000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(depositIbtDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(depositIbtDag), "ibts")),
    "1.00 WETH 1000000000000000000 wei",
  );

  const withdrawIbtDag = normalizeRailDag({
    plan_id: "0xrail-r15-spectra-withdraw-ibt",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Spectra withdrawIBT",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseWeth, amount_raw: "1000000000000000000", display: "1.00 WETH" }],
          abi_call: "SpectraPrincipalToken.withdrawIBT(ibts: 1000000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(withdrawIbtDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(withdrawIbtDag), "ibts")),
    "1.00 WETH 1000000000000000000 wei",
  );

  const nonIbtMethodDag = normalizeRailDag({
    plan_id: "0xrail-r15-spectra-other-ibt-raw",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Spectra non-IBT method ibts stays raw",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseWeth, amount_raw: "1000000000000000000", display: "1.00 WETH" }],
          token_out: [],
          abi_call: "SpectraPrincipalToken.preview(ibts: 1000000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(nonIbtMethodDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(nonIbtMethodDag), "ibts")),
    "1000000000000000000",
  );

  // 2. MErc20Delegator.redeemUnderlying(redeemAmount) -> formats Base USDC; non-redeemUnderlying stays raw
  const redeemUnderlyingDag = normalizeRailDag({
    plan_id: "0xrail-r15-moonwell-redeem-underlying",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Moonwell redeemUnderlying",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: "MErc20Delegator.redeemUnderlying(redeemAmount: 2000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(redeemUnderlyingDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(redeemUnderlyingDag), "redeem<wbr/>Amount")),
    "2.00 USDC 2000000 base units",
  );

  const redeemNonUnderlyingDag = normalizeRailDag({
    plan_id: "0xrail-r15-moonwell-redeem-non-underlying",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Moonwell non-redeemUnderlying redeemAmount stays raw",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: "MErc20Delegator.redeem(redeemAmount: 2000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(redeemNonUnderlyingDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(redeemNonUnderlyingDag), "redeem<wbr/>Amount")),
    "2000000",
  );

  // 3. UniswapV2Router02.removeLiquidity (with token_out: [USDC, WETH] and token_out: [])
  for (const includeTokenOut of [true, false] as const) {
    const v2RemoveDag = normalizeRailDag({
      plan_id: `0xrail-r15-v2-remove-${includeTokenOut}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: "Uniswap V2 removeLiquidity",
            kind: "withdraw",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: includeTokenOut
              ? [
                  { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
                  { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
                ]
              : [],
            abi_call: `UniswapV2Router02.removeLiquidity(tokenA: ${baseUsdc.slice(5)}, tokenB: ${baseWeth.slice(5)}, liquidity: 1000000000000000000, amountAMin: 2000000, amountBMin: 2900000000000000000)`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(v2RemoveDag);
    const html = renderRailMapHtml(v2RemoveDag);
    assert.equal(
      stripTags(extractDefinitionHtml(html, "amount<wbr/>AMin")),
      "2.00 USDC 2000000 base units",
    );
    assert.equal(
      stripTags(extractDefinitionHtml(html, "amount<wbr/>BMin")),
      "2.90 WETH 2900000000000000000 wei",
    );
    assert.equal(stripTags(extractDefinitionHtml(html, "liquidity")), "1000000000000000000");
  }

  // 4. Contradiction test: token_out: [DAI, WBTC] contradicts tokenA: USDC / tokenB: WETH -> BOTH fail closed to raw!
  const v2ContradictDag = normalizeRailDag({
    plan_id: "0xrail-r15-v2-remove-contradict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Uniswap V2 removeLiquidity contradictory token_out",
          kind: "withdraw",
          chain: "mainnet",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: mainnetDai, amount_raw: "2000000000000000000", display: "2.00 DAI" },
            { asset: mainnetWbtc, amount_raw: "10000000", display: "0.10 WBTC" },
          ],
          abi_call: `UniswapV2Router02.removeLiquidity(tokenA: ${mainnetUsdc.slice(2)}, tokenB: ${mainnetWeth.slice(2)}, liquidity: 1000000000000000000, amountAMin: 2000000, amountBMin: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(v2ContradictDag);
  const v2ContradictHtml = renderRailMapHtml(v2ContradictDag);
  assert.equal(stripTags(extractDefinitionHtml(v2ContradictHtml, "amount<wbr/>AMin")), "2000000");
  assert.equal(
    stripTags(extractDefinitionHtml(v2ContradictHtml, "amount<wbr/>BMin")),
    "2900000000000000000",
  );

  // 5. Missing tokenA -> amountAMin stays raw (never borrows tokenOut or token_out[0]), while amountBMin still formats WETH
  const v2MissingADag = normalizeRailDag({
    plan_id: "0xrail-r15-v2-remove-missing-a",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Uniswap V2 removeLiquidity missing tokenA",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          ],
          abi_call: `UniswapV2Router02.removeLiquidity(tokenB: ${baseWeth.slice(5)}, tokenOut: ${baseUsdc.slice(5)}, amountAMin: 2000000, amountBMin: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(v2MissingADag);
  const v2MissingAHtml = renderRailMapHtml(v2MissingADag);
  assert.equal(stripTags(extractDefinitionHtml(v2MissingAHtml, "amount<wbr/>AMin")), "2000000");
  assert.equal(
    stripTags(extractDefinitionHtml(v2MissingAHtml, "amount<wbr/>BMin")),
    "2.90 WETH 2900000000000000000 wei",
  );

  // 6. addLiquidity with amountADesired/amountBDesired/amountAMin/amountBMin
  const v2AddDag = normalizeRailDag({
    plan_id: "0xrail-r15-v2-add-liquidity",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Aerodrome Router addLiquidity",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          ],
          token_out: [],
          abi_call: `AerodromeRouter.addLiquidity(tokenA: ${baseUsdc.slice(5)}, tokenB: ${baseWeth.slice(5)}, amountADesired: 2000000, amountBDesired: 2900000000000000000, amountAMin: 1990000, amountBMin: 2850000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(v2AddDag);
  const v2AddHtml = renderRailMapHtml(v2AddDag);
  assert.equal(
    stripTags(extractDefinitionHtml(v2AddHtml, "amount<wbr/>ADesired")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(v2AddHtml, "amount<wbr/>BDesired")),
    "2.90 WETH 2900000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(v2AddHtml, "amount<wbr/>AMin")),
    "1.99 USDC 1990000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(v2AddHtml, "amount<wbr/>BMin")),
    "2.85 WETH 2850000000000000000 wei",
  );

  // 7. addLiquidityETH / removeLiquidityETH* (token + native ETH; unsupported chain stays raw)
  const v2AddEthDag = normalizeRailDag({
    plan_id: "0xrail-r15-v2-add-liquidity-eth",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Uniswap V2 addLiquidityETH",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: "8453:native", amount_raw: "1500000000000000000", display: "1.50 ETH" },
          ],
          token_out: [],
          abi_call: `UniswapV2Router02.addLiquidityETH(token: ${baseUsdc.slice(5)}, amountTokenDesired: 2000000, amountTokenMin: 1990000, amountETHMin: 1500000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(v2AddEthDag);
  const v2AddEthHtml = renderRailMapHtml(v2AddEthDag);
  assert.equal(
    stripTags(extractDefinitionHtml(v2AddEthHtml, "amount<wbr/>Token<wbr/>Desired")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(v2AddEthHtml, "amount<wbr/>Token<wbr/>Min")),
    "1.99 USDC 1990000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(v2AddEthHtml, "amount<wbr/>ETHMin")),
    "1.50 ETH 1500000000000000000 wei",
  );

  const v2RemoveEthPermitDag = normalizeRailDag({
    plan_id: "0xrail-r15-v2-remove-liquidity-eth-permit",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Uniswap V2 removeLiquidityETHWithPermit",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: "8453:native", amount_raw: "1500000000000000000", display: "1.50 ETH" },
          ],
          abi_call: `UniswapV2Router02.removeLiquidityETHWithPermit(token: ${baseUsdc.slice(5)}, liquidity: 1000000000000000000, amountTokenMin: 2000000, amountETHMin: 1500000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(v2RemoveEthPermitDag);
  const v2RemoveEthPermitHtml = renderRailMapHtml(v2RemoveEthPermitDag);
  assert.equal(
    stripTags(extractDefinitionHtml(v2RemoveEthPermitHtml, "amount<wbr/>Token<wbr/>Min")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(v2RemoveEthPermitHtml, "amount<wbr/>ETHMin")),
    "1.50 ETH 1500000000000000000 wei",
  );
  assert.equal(stripTags(extractDefinitionHtml(v2RemoveEthPermitHtml, "liquidity")), "1000000000000000000");

  const v2RemoveEthUnsupportedChainDag = normalizeRailDag({
    plan_id: "0xrail-r15-v2-remove-eth-unsupported",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Unsupported chain removeLiquidityETH stays raw",
          kind: "withdraw",
          chain: "polygon",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call:
            "UniswapV2Router02.removeLiquidityETH(token: USDC, liquidity: 1000000000000000000, amountTokenMin: 2000000, amountETHMin: 1500000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(v2RemoveEthUnsupportedChainDag);
  const v2UnsupportedHtml = renderRailMapHtml(v2RemoveEthUnsupportedChainDag);
  assert.equal(stripTags(extractDefinitionHtml(v2UnsupportedHtml, "amount<wbr/>Token<wbr/>Min")), "2000000");
  assert.equal(
    stripTags(extractDefinitionHtml(v2UnsupportedHtml, "amount<wbr/>ETHMin")),
    "1500000000000000000",
  );

  // 8. Router.swap(amountInA, amountOutMinB) MUST stay strictly raw
  const swapLetterKeysDag = normalizeRailDag({
    plan_id: "0xrail-r15-router-swap-letter-raw",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Router.swap letter-suffixed keys stay raw",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [{ asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" }],
          abi_call: `Router.swap(tokenA: ${baseUsdc.slice(5)}, tokenB: ${baseWeth.slice(5)}, amountInA: 2000000, amountOutMinB: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(swapLetterKeysDag);
  const swapLetterHtml = renderRailMapHtml(swapLetterKeysDag);
  assert.equal(stripTags(extractDefinitionHtml(swapLetterHtml, "amountInA")), "2000000");
  assert.equal(
    stripTags(extractDefinitionHtml(swapLetterHtml, "amount<wbr/>Out<wbr/>Min<wbr/>B")),
    "2900000000000000000",
  );
});

test("RailMapView SSR gates Stargate V2 amountLD/minAmountLD direction overrides strictly on Stargate V2 contract identity (R16 P2 #1)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const mainnetUsdc = "1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";

  // 1. CustomBridge.sendToken MUST NOT get Stargate V2 minAmountLD-as-input override (even if protocol is stargate_v2)
  for (const protocol of [undefined, "stargate_v2"] as const) {
    const customBridgeDag = normalizeRailDag({
      plan_id: `0xrail-r16-p2-1-custom-send-${protocol ?? "none"}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: "CustomBridge sendToken",
            kind: "bridge",
            ...(protocol ? { protocol } : {}),
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            token_out: [{ asset: baseWeth, amount_raw: "1990000000000000000", display: "1.99 WETH" }],
            abi_call: "CustomBridge.sendToken(amountLD: 2000000, minAmountLD: 1990000000000000000)",
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(customBridgeDag);
    const html = renderRailMapHtml(customBridgeDag);
    assert.equal(
      stripTags(extractDefinitionHtml(html, "amountLD")),
      "2.00 USDC 2000000 base units",
    );
    assert.equal(
      stripTags(extractDefinitionHtml(html, "min<wbr/>Amount<wbr/>LD")),
      "1.99 WETH 1990000000000000000 wei",
    );
  }

  // 2. CustomBridge.retryReceiveToken MUST NOT get Stargate V2 amountLD-as-output override
  const customRetryDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-1-custom-retry",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "CustomBridge retryReceiveToken",
          kind: "bridge",
          protocol: "stargate_v2",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [{ asset: baseWeth, amount_raw: "2000000000000000000", display: "2.00 WETH" }],
          abi_call: "CustomBridge.retryReceiveToken(_index: 0, _amountLD: 2000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(customRetryDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(customRetryDag), "_<wbr/>amount<wbr/>LD")),
    "2.00 USDC 2000000 base units",
  );

  // 3. Bare method with protocol stargate_v2 retains Stargate V2 overrides; bare method without Stargate protocol does not
  const bareStargateSendDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-1-bare-stargate-send",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Bare sendToken with stargate_v2 protocol",
          kind: "bridge",
          protocol: "stargate_v2",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [{ asset: mainnetUsdc, amount_raw: "1990000", display: "1.99 USDC" }],
          abi_call: "sendToken(amountLD: 2000000, minAmountLD: 1990000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(bareStargateSendDag);
  const bareSendHtml = renderRailMapHtml(bareStargateSendDag);
  assert.equal(stripTags(extractDefinitionHtml(bareSendHtml, "amountLD")), "2.00 USDC 2000000 base units");
  assert.equal(
    stripTags(extractDefinitionHtml(bareSendHtml, "min<wbr/>Amount<wbr/>LD")),
    "1.99 USDC 1990000 base units",
  );

  const bareStargateRetryDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-1-bare-stargate-retry",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Bare retryReceiveToken with stargate_v2 protocol",
          kind: "bridge",
          protocol: "stargate_v2",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: "retryReceiveToken(_index: 0, _amountLD: 2000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(bareStargateRetryDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(bareStargateRetryDag), "_<wbr/>amount<wbr/>LD")),
    "2.00 USDC 2000000 base units",
  );
});

test("RailMapView SSR binds local non-bridge output amounts strictly to selectedNode.chain and ignores spoofed destinationChainId (R16 P2 #2)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const mainnetUsdc = "1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
  const mainnetWeth = "1:0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";

  const wrongChainCases: readonly {
    readonly id: string;
    readonly kind: string;
    readonly protocol?: string;
    readonly tokenOutAsset: string;
    readonly abiCall: string;
    readonly term: string;
    readonly raw: string;
  }[] = [
    {
      id: "stargate-retry-spoofed-dest",
      kind: "bridge",
      protocol: "stargate_v2",
      tokenOutAsset: mainnetUsdc,
      abiCall: "StargateV2Pool.retryReceiveToken(_index: 0, _amountLD: 2000000, destinationChainId: 1)",
      term: "_<wbr/>amount<wbr/>LD",
      raw: "2000000",
    },
    {
      id: "spectra-withdraw-ibt-wrong-chain",
      kind: "withdraw",
      tokenOutAsset: mainnetWeth,
      abiCall: "SpectraPrincipalToken.withdrawIBT(ibts: 1000000000000000000)",
      term: "ibts",
      raw: "1000000000000000000",
    },
    {
      id: "moonwell-redeem-underlying-wrong-chain",
      kind: "withdraw",
      tokenOutAsset: mainnetUsdc,
      abiCall: "MErc20Delegator.redeemUnderlying(redeemAmount: 2000000)",
      term: "redeem<wbr/>Amount",
      raw: "2000000",
    },
    {
      id: "spectra-claim-min-ibt-wrong-chain",
      kind: "withdraw",
      tokenOutAsset: mainnetWeth,
      abiCall: "SpectraRouter.claimYieldInIBT(minIBT: 1000000000000000000, destinationChainId: 1)",
      term: "minIBT",
      raw: "1000000000000000000",
    },
    {
      id: "spectra-redeem-min-ibts-wrong-chain",
      kind: "withdraw",
      tokenOutAsset: mainnetWeth,
      abiCall: "SpectraRouter.redeemForIBT(minIBTs: 1000000000000000000, destinationChainId: 1)",
      term: "minIBTs",
      raw: "1000000000000000000",
    },
    {
      id: "balancer-min-bpt-wrong-chain",
      kind: "deposit",
      tokenOutAsset: mainnetWeth,
      abiCall:
        "BalancerV3Vault.addLiquidity(params: {minBptAmountOut: 1500000000000000000}, destinationChainId: 1)",
      term: "params.<wbr/>min<wbr/>Bpt<wbr/>Amount<wbr/>Out",
      raw: "1500000000000000000",
    },
    {
      id: "erc4626-withdraw-assets-wrong-chain",
      kind: "withdraw",
      tokenOutAsset: mainnetUsdc,
      abiCall: "SpectraPrincipalToken.withdraw(assets: 2000000, destinationChainId: 1)",
      term: "assets",
      raw: "2000000",
    },
    {
      id: "erc4626-mint-shares-wrong-chain",
      kind: "deposit",
      tokenOutAsset: mainnetWeth,
      abiCall: "ERC4626.mint(shares: 11428100000000000000, destinationChainId: 1)",
      term: "shares",
      raw: "11428100000000000000",
    },
    {
      id: "moonwell-borrow-amount-wrong-chain",
      kind: "borrow",
      tokenOutAsset: mainnetUsdc,
      abiCall: "MErc20Delegator.borrow(borrowAmount: 5000000000, destinationChainId: 1)",
      term: "borrow<wbr/>Amount",
      raw: "5000000000",
    },
    {
      id: "vault-withdraw-amount-wrong-chain",
      kind: "withdraw",
      tokenOutAsset: mainnetUsdc,
      abiCall: "Vault.withdraw(withdrawAmount: 5000000000, destinationChainId: 1)",
      term: "withdraw<wbr/>Amount",
      raw: "5000000000",
    },
  ];

  for (const tc of wrongChainCases) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r16-p2-2-${tc.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: tc.id,
            kind: tc.kind,
            ...(tc.protocol ? { protocol: tc.protocol } : {}),
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [{ asset: tc.tokenOutAsset, amount_raw: tc.raw, display: tc.raw }],
            abi_call: tc.abiCall,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(dag), tc.term)),
      tc.raw,
      `expected ${tc.id} to fail closed to raw when token_out is on Mainnet for a Base node`,
    );
  }

  // Same 3 primary calls with matching Base token_out format cleanly (even with spoofed destinationChainId on retryReceiveToken)
  const sameChainCases: readonly {
    readonly id: string;
    readonly kind: string;
    readonly protocol?: string;
    readonly tokenOutAsset: string;
    readonly abiCall: string;
    readonly term: string;
    readonly expected: string;
  }[] = [
    {
      id: "stargate-retry-base-ok",
      kind: "bridge",
      protocol: "stargate_v2",
      tokenOutAsset: baseUsdc,
      abiCall: "StargateV2Pool.retryReceiveToken(_index: 0, _amountLD: 2000000, destinationChainId: 1)",
      term: "_<wbr/>amount<wbr/>LD",
      expected: "2.00 USDC 2000000 base units",
    },
    {
      id: "spectra-withdraw-ibt-base-ok",
      kind: "withdraw",
      tokenOutAsset: baseWeth,
      abiCall: "SpectraPrincipalToken.withdrawIBT(ibts: 1000000000000000000)",
      term: "ibts",
      expected: "1.00 WETH 1000000000000000000 wei",
    },
    {
      id: "moonwell-redeem-underlying-base-ok",
      kind: "withdraw",
      tokenOutAsset: baseUsdc,
      abiCall: "MErc20Delegator.redeemUnderlying(redeemAmount: 2000000)",
      term: "redeem<wbr/>Amount",
      expected: "2.00 USDC 2000000 base units",
    },
  ];

  for (const tc of sameChainCases) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r16-p2-2-${tc.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: tc.id,
            kind: tc.kind,
            ...(tc.protocol ? { protocol: tc.protocol } : {}),
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [{ asset: tc.tokenOutAsset, amount_raw: "2000000", display: tc.expected }],
            abi_call: tc.abiCall,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    assert.equal(stripTags(extractDefinitionHtml(renderRailMapHtml(dag), tc.term)), tc.expected);
  }

  // Missing node chain (`!sourceChainKey`) fails closed to raw on localOutputOnly keys
  const missingChainDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-2-empty-chain",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "retryReceiveToken without chain",
          kind: "bridge",
          protocol: "stargate_v2",
          chain: "",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: "StargateV2Pool.retryReceiveToken(_index: 0, _amountLD: 2000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(missingChainDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(missingChainDag), "_<wbr/>amount<wbr/>LD")),
    "2000000",
  );
});

test("RailMapView SSR resolves all token and destination-chain aliases together and fails closed on conflicts (R16 P2 #3)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const basePt = "8453:0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81";
  const mainnetWeth = "1:0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";
  const unknownAddr = "0x1111111111111111111111111111111111111111";

  // 1. Output alias conflict: outputToken (Base USDC) vs output.tokenOut (Base WETH) -> raw 2000000
  const outConflictDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-3-out-alias-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle conflicting outputToken and output.tokenOut",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `PendleRouterV4.swapExactPtForToken(outputToken: ${baseUsdc.slice(5)}, output: {tokenOut: ${baseWeth.slice(5)}, minTokenOut: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(outConflictDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(outConflictDag), "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2000000",
  );

  // 2. Symmetric input alias conflict: inputToken (Base USDC) vs input.tokenIn (Base WETH) -> raw 2000000
  const inConflictDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-3-in-alias-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle conflicting inputToken and input.tokenIn",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `PendleRouterV4.addLiquiditySingleToken(inputToken: ${baseUsdc.slice(5)}, input: {tokenIn: ${baseWeth.slice(5)}, netTokenIn: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(inConflictDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(inConflictDag), "input.<wbr/>net<wbr/>Token<wbr/>In")),
    "2000000",
  );

  // 3. Agreeing aliases (bare symbol + canonical address) keep canonical specificity and format cleanly
  const agreeingAliasDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-3-out-alias-agree",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle agreeing outputToken and output.tokenOut",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: `PendleRouterV4.swapExactPtForToken(outputToken: USDC, output: {tokenOut: ${baseUsdc.slice(5)}, minTokenOut: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(agreeingAliasDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(agreeingAliasDag), "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );

  // 4. Known alias + unknown alias propagates explicitUnknown -> raw
  const unknownAliasDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-3-out-alias-unknown",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle known outputToken + unknown output.tokenOut",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: `PendleRouterV4.swapExactPtForToken(outputToken: ${baseUsdc.slice(5)}, output: {tokenOut: ${unknownAddr}, minTokenOut: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(unknownAliasDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(unknownAliasDag), "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2000000",
  );

  // 5. Role, indexed slot, and pair-letter alias conflicts all fail closed to raw
  const roleConflictDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-3-role-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Role token alias conflict",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `PendleRouterV4.swapExactPtForToken(pt: ${basePt.slice(5)}, ptToken: ${baseUsdc.slice(5)}, exactPtIn: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(roleConflictDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(roleConflictDag), "exactPtIn")),
    "2900000000000000000",
  );

  const indexedConflictDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-3-indexed-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Indexed slot alias conflict",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `Pool.swap(token0: ${baseUsdc.slice(5)}, asset0: ${baseWeth.slice(5)}, amount0: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(indexedConflictDag);
  assert.equal(stripTags(extractDefinitionHtml(renderRailMapHtml(indexedConflictDag), "amount0")), "2000000");

  const pairConflictDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-3-pair-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pair-letter alias conflict",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `UniswapV2Router02.removeLiquidity(tokenA: ${baseUsdc.slice(5)}, token_a: ${baseWeth.slice(5)}, amountAMin: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(pairConflictDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(pairConflictDag), "amount<wbr/>AMin")),
    "2000000",
  );

  // 6. Destination-chain alias conflict (8453 vs 10) & unparseable alias fail closed on cross-chain output,
  // while agreeing aliases (8453 + base) still format cleanly
  for (const destConflictPair of [
    "destinationChainId: 8453, destChainId: 10",
    "destinationChainId: 8453, dstChain: 0",
  ] as const) {
    const destConflictDag = normalizeRailDag({
      plan_id: `0xrail-r16-p2-3-dest-conflict-${destConflictPair}`,
      base_currency: "WETH",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: "Across conflicting destination chain aliases",
            kind: "bridge",
            protocol: "across_v3",
            chain: "mainnet",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: mainnetWeth, amount_raw: "12500000000000000000", display: "12.50 WETH" }],
            token_out: [{ asset: baseWeth, amount_raw: "12498100000000000000", display: "12.4981 WETH" }],
            abi_call: `AcrossV3SpokePool.depositV3(inputToken: ${mainnetWeth.slice(2)}, outputToken: ${baseWeth.slice(5)}, inputAmount: 12500000000000000000, outputAmount: 12498100000000000000, ${destConflictPair})`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(destConflictDag);
    const destConflictHtml = renderRailMapHtml(destConflictDag);
    assert.equal(
      stripTags(extractDefinitionHtml(destConflictHtml, "output<wbr/>Amount")),
      "12498100000000000000",
    );
    assert.equal(
      stripTags(extractDefinitionHtml(destConflictHtml, "input<wbr/>Amount")),
      "12.50 WETH 12500000000000000000 wei",
    );
  }

  const destAgreeDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-3-dest-agree",
    base_currency: "WETH",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Across agreeing destination chain aliases",
          kind: "bridge",
          protocol: "across_v3",
          chain: "mainnet",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: mainnetWeth, amount_raw: "12500000000000000000", display: "12.50 WETH" }],
          token_out: [{ asset: baseWeth, amount_raw: "12498100000000000000", display: "12.4981 WETH" }],
          abi_call: `AcrossV3SpokePool.depositV3(inputToken: ${mainnetWeth.slice(2)}, outputToken: ${baseWeth.slice(5)}, inputAmount: 12500000000000000000, outputAmount: 12498100000000000000, destinationChainId: 8453, destChain: base)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(destAgreeDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(destAgreeDag), "output<wbr/>Amount")),
    "12.4981 WETH 12498100000000000000 wei",
  );
});

test("RailMapView SSR renders unlisted tuple address fields verbatim raw without AddressChip truncation or Copy button (R16 P2 #4)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const basePt = "8453:0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81";
  const tokenRedeemSy = "0x4200000000000000000000000000000000000006";

  const dag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-4-unlisted-tuple-addr",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle swapExactPtForToken unlisted address field",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" }],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: `PendleRouterV4.swapExactPtForToken(exactPtIn: 2900000000000000000, output: {tokenOut: ${baseUsdc.slice(5)}, minTokenOut: 2000000, tokenRedeemSy: ${tokenRedeemSy}})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(dag);
  const html = renderRailMapHtml(dag);

  const unlistedHtml = extractDefinitionHtml(html, "output.<wbr/>token<wbr/>Redeem<wbr/>Sy");
  assert.equal(stripTags(unlistedHtml), tokenRedeemSy);
  assert.ok(!unlistedHtml.includes("…"), "unlisted tuple address must not be truncated");
  assert.ok(!unlistedHtml.includes("Copy"), "unlisted tuple address must not render AddressChip Copy button");
  assert.ok(!unlistedHtml.includes("<button"), "unlisted tuple address must not render AddressChip button");

  const allowlistedHtml = extractDefinitionHtml(html, "output.<wbr/>token<wbr/>Out");
  assert.ok(allowlistedHtml.includes("…"), "allowlisted output.tokenOut should still render AddressChip");
  assert.ok(allowlistedHtml.includes("Copy"), "allowlisted output.tokenOut should still have Copy button");

  assert.equal(
    stripTags(extractDefinitionHtml(html, "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );
});

test("RailMapView SSR validates Permit2 permit.permitted.token and Balancer V3 params.pool token identity hints (R16 P2 #5)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const mooAeroClm = "8453:0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41";
  const unknownAddr = "0x1111111111111111111111111111111111111111";
  const recipient = "0x7a93000000000000000000000000000000002A38";

  // 1. Permit2 permitTransferFrom & permitWitnessTransferFrom: contradicting permit.permitted.token -> BOTH amounts raw
  for (const method of ["permitTransferFrom", "permitWitnessTransferFrom"] as const) {
    const contradictDag = normalizeRailDag({
      plan_id: `0xrail-r16-p2-5-permit2-contradict-${method}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Permit2 ${method} contradicting permitted.token`,
            kind: "deposit",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            token_out: [],
            abi_call: `Permit2.${method}(permit: {permitted: {token: ${baseWeth.slice(5)}, amount: 2000000}, nonce: 1, deadline: 1795876320}, transferDetails: {to: ${recipient}, requestedAmount: 2000000})`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(contradictDag);
    const html = renderRailMapHtml(contradictDag);
    assert.equal(stripTags(extractDefinitionHtml(html, "permit.<wbr/>permitted.<wbr/>amount")), "2000000");
    assert.equal(
      stripTags(extractDefinitionHtml(html, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
      "2000000",
    );
    const transferToHtml = extractDefinitionHtml(html, "transfer<wbr/>Details.<wbr/>to");
    assert.equal(stripTags(transferToHtml), recipient);
    assert.ok(!transferToHtml.includes("Copy"), "unlisted transferDetails.to stays raw");
    const permittedTokenHtml = extractDefinitionHtml(html, "permit.<wbr/>permitted.<wbr/>token");
    assert.ok(permittedTokenHtml.includes("Copy"), "allowlisted permit.permitted.token renders AddressChip");
  }

  // 2. Permit2 matching permitted.token -> BOTH permit.permitted.amount & transferDetails.requestedAmount format USDC
  const permitMatchDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-5-permit2-match",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 matching permitted.token",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: `Permit2.permitTransferFrom(permit: {permitted: {token: ${baseUsdc.slice(5)}, amount: 2000000}, nonce: 1, deadline: 1795876320}, transferDetails: {to: ${recipient}, requestedAmount: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(permitMatchDag);
  const permitMatchHtml = renderRailMapHtml(permitMatchDag);
  assert.equal(
    stripTags(extractDefinitionHtml(permitMatchHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(permitMatchHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2.00 USDC 2000000 base units",
  );

  // 3. Permit2 unknown permitted.token -> BOTH stay raw
  const permitUnknownDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-5-permit2-unknown",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 unknown permitted.token",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: `Permit2.permitTransferFrom(permit: {permitted: {token: ${unknownAddr}, amount: 2000000}, nonce: 1, deadline: 1795876320}, transferDetails: {to: ${recipient}, requestedAmount: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(permitUnknownDag);
  const permitUnknownHtml = renderRailMapHtml(permitUnknownDag);
  assert.equal(
    stripTags(extractDefinitionHtml(permitUnknownHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(permitUnknownHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2000000",
  );

  // 4. Permit2 batch array permitted: [...] stays raw (not expanded) & flat dotted permit.permitted.token works
  const permitBatchDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-5-permit2-batch",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 batch permitted array stays raw",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: `Permit2.permitTransferFrom(permit: {permitted: [{token: ${baseUsdc.slice(5)}, amount: 2000000}], nonce: 1, deadline: 1795876320})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(permitBatchDag);
  const permitBatchHtml = renderRailMapHtml(permitBatchDag);
  assert.equal(
    stripTags(extractDefinitionHtml(permitBatchHtml, "permit.<wbr/>permitted")),
    `[{token: ${baseUsdc.slice(5)}, amount: 2000000}]`,
  );

  const flatDottedPermitDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-5-permit2-flat-dotted",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 flat dotted permit.permitted.token",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: `Permit2.permitTransferFrom(permit.permitted.token: ${baseWeth.slice(5)}, requestedAmount: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(flatDottedPermitDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(flatDottedPermitDag), "requested<wbr/>Amount")),
    "2000000",
  );

  // 5. Balancer V3 addLiquidity & removeLiquidity params.pool validation
  const balancerCases: readonly {
    readonly id: string;
    readonly method: "addLiquidity" | "removeLiquidity";
    readonly poolArg: string;
    readonly structAsset: string;
    readonly amountKey: "minBptAmountOut" | "maxBptAmountIn";
    readonly term: string;
    readonly raw: string;
    readonly expected: string;
  }[] = [
    {
      id: "add-unknown-pool",
      method: "addLiquidity",
      poolArg: unknownAddr,
      structAsset: baseUsdc,
      amountKey: "minBptAmountOut",
      term: "params.<wbr/>min<wbr/>Bpt<wbr/>Amount<wbr/>Out",
      raw: "2000000",
      expected: "2000000",
    },
    {
      id: "add-contradict-pool",
      method: "addLiquidity",
      poolArg: mooAeroClm.slice(5),
      structAsset: baseUsdc,
      amountKey: "minBptAmountOut",
      term: "params.<wbr/>min<wbr/>Bpt<wbr/>Amount<wbr/>Out",
      raw: "2000000",
      expected: "2000000",
    },
    {
      id: "add-match-pool",
      method: "addLiquidity",
      poolArg: mooAeroClm.slice(5),
      structAsset: mooAeroClm,
      amountKey: "minBptAmountOut",
      term: "params.<wbr/>min<wbr/>Bpt<wbr/>Amount<wbr/>Out",
      raw: "1500000000000000000",
      expected: "1.50 mooAeroCLM 1500000000000000000 wei",
    },
    {
      id: "remove-unknown-pool",
      method: "removeLiquidity",
      poolArg: unknownAddr,
      structAsset: baseUsdc,
      amountKey: "maxBptAmountIn",
      term: "params.<wbr/>max<wbr/>Bpt<wbr/>Amount<wbr/>In",
      raw: "2000000",
      expected: "2000000",
    },
    {
      id: "remove-contradict-pool",
      method: "removeLiquidity",
      poolArg: mooAeroClm.slice(5),
      structAsset: baseUsdc,
      amountKey: "maxBptAmountIn",
      term: "params.<wbr/>max<wbr/>Bpt<wbr/>Amount<wbr/>In",
      raw: "2000000",
      expected: "2000000",
    },
    {
      id: "remove-match-pool",
      method: "removeLiquidity",
      poolArg: mooAeroClm.slice(5),
      structAsset: mooAeroClm,
      amountKey: "maxBptAmountIn",
      term: "params.<wbr/>max<wbr/>Bpt<wbr/>Amount<wbr/>In",
      raw: "1500000000000000000",
      expected: "1.50 mooAeroCLM 1500000000000000000 wei",
    },
  ];

  for (const tc of balancerCases) {
    const isAdd = tc.method === "addLiquidity";
    const dag = normalizeRailDag({
      plan_id: `0xrail-r16-p2-5-bal-${tc.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `BalancerV3 ${tc.id}`,
            kind: isAdd ? "deposit" : "withdraw",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: isAdd ? [] : [{ asset: tc.structAsset, amount_raw: tc.raw, display: tc.raw }],
            token_out: isAdd ? [{ asset: tc.structAsset, amount_raw: tc.raw, display: tc.raw }] : [],
            abi_call: `BalancerV3Vault.${tc.method}(params: {pool: ${tc.poolArg}, ${tc.amountKey}: ${tc.raw}})`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    const html = renderRailMapHtml(dag);
    assert.equal(stripTags(extractDefinitionHtml(html, tc.term)), tc.expected, `failed case ${tc.id}`);
  }
});

test("RailMapView SSR validates expanded Uniswap V3 liquidity tuple indexed slots against structured assets (R16 P2 #6)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const basePt = "8453:0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81";

  // 1. NFPM.mint with mismatched token0 (USDC not in [PT-mooAeroCLM, WETH]) -> amount0Desired raw, amount1Desired WETH
  const nfpmMismatchDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-6-nfpm-mint-mismatch",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "UniswapV3NFPM mint partial mismatch",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          ],
          token_out: [],
          abi_call: `UniswapV3NFPM.mint(params: {token0: ${baseUsdc.slice(5)}, token1: ${baseWeth.slice(5)}, amount0Desired: 2000000, amount1Desired: 2900000000000000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(nfpmMismatchDag);
  const nfpmMismatchHtml = renderRailMapHtml(nfpmMismatchDag);
  assert.equal(stripTags(extractDefinitionHtml(nfpmMismatchHtml, "params.<wbr/>amount0<wbr/>Desired")), "2000000");
  assert.equal(
    stripTags(extractDefinitionHtml(nfpmMismatchHtml, "params.<wbr/>amount1<wbr/>Desired")),
    "2.90 WETH 2900000000000000000 wei",
  );

  // 2. NFPM.mint with matching [Base USDC, Base WETH] and empty [] both format cleanly
  for (const tokenIn of [
    [
      { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
      { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
    ],
    [],
  ]) {
    const okDag = normalizeRailDag({
      plan_id: `0xrail-r16-p2-6-nfpm-mint-ok-${tokenIn.length}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `UniswapV3NFPM mint ok (${tokenIn.length})`,
            kind: "deposit",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: tokenIn,
            token_out: [],
            abi_call: `UniswapV3NFPM.mint(params: {token0: ${baseUsdc.slice(5)}, token1: ${baseWeth.slice(5)}, amount0Desired: 2000000, amount1Desired: 2900000000000000000})`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(okDag);
    const html = renderRailMapHtml(okDag);
    assert.equal(
      stripTags(extractDefinitionHtml(html, "params.<wbr/>amount0<wbr/>Desired")),
      "2.00 USDC 2000000 base units",
    );
    assert.equal(
      stripTags(extractDefinitionHtml(html, "params.<wbr/>amount1<wbr/>Desired")),
      "2.90 WETH 2900000000000000000 wei",
    );
  }

  // 3. NFPM.decreaseLiquidity and collect output slots validate against token_out AND scalar min_amount_out
  const nfpmDecreaseConflictDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-6-nfpm-decrease-floor-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "UniswapV3NFPM decreaseLiquidity contradictory min_amount_out",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          ],
          min_amount_out: { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
          abi_call: `UniswapV3NFPM.decreaseLiquidity(token0: ${baseUsdc.slice(5)}, token1: ${baseWeth.slice(5)}, params: {amount0Min: 2000000, amount1Min: 2900000000000000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(nfpmDecreaseConflictDag);
  const decreaseConflictHtml = renderRailMapHtml(nfpmDecreaseConflictDag);
  assert.equal(stripTags(extractDefinitionHtml(decreaseConflictHtml, "params.<wbr/>amount0<wbr/>Min")), "2000000");
  assert.equal(
    stripTags(extractDefinitionHtml(decreaseConflictHtml, "params.<wbr/>amount1<wbr/>Min")),
    "2900000000000000000",
  );

  const nfpmCollectOkDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-6-nfpm-collect-partial",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "UniswapV3NFPM collect validated against token_out",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          ],
          abi_call: `UniswapV3NFPM.collect(token0: ${baseUsdc.slice(5)}, token1: ${baseWeth.slice(5)}, params: {amount0Max: 2000000, amount1Max: 2900000000000000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(nfpmCollectOkDag);
  const collectHtml = renderRailMapHtml(nfpmCollectOkDag);
  assert.equal(stripTags(extractDefinitionHtml(collectHtml, "params.<wbr/>amount0<wbr/>Max")), "2000000");
  assert.equal(
    stripTags(extractDefinitionHtml(collectHtml, "params.<wbr/>amount1<wbr/>Max")),
    "2.90 WETH 2900000000000000000 wei",
  );
});

test("RailMapView SSR validates V2 pair output minimums against scalar min_amount_out floor (R16 P2 #7)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const basePt = "8453:0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81";

  // 1. Empty token_out + contradictory min_amount_out (Base USDC vs tokenA WETH / tokenB PT) -> BOTH raw
  const emptyOutFloorConflictDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-7-v2-empty-out-floor-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "V2 removeLiquidity empty token_out + USDC floor",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          abi_call: `UniswapV2Router02.removeLiquidity(tokenA: ${baseWeth.slice(5)}, tokenB: ${basePt.slice(5)}, liquidity: 1000000000000000000, amountAMin: 2900000000000000000, amountBMin: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(emptyOutFloorConflictDag);
  const emptyConflictHtml = renderRailMapHtml(emptyOutFloorConflictDag);
  assert.equal(stripTags(extractDefinitionHtml(emptyConflictHtml, "amount<wbr/>AMin")), "2900000000000000000");
  assert.equal(stripTags(extractDefinitionHtml(emptyConflictHtml, "amount<wbr/>BMin")), "2900000000000000000");

  // 2. Populated token_out [WETH, PT] + contradictory min_amount_out (USDC) -> BOTH raw
  const popOutFloorConflictDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-7-v2-pop-out-floor-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "V2 removeLiquidity [WETH, PT] + contradictory USDC floor",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
          ],
          min_amount_out: { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          abi_call: `UniswapV2Router02.removeLiquidity(tokenA: ${baseWeth.slice(5)}, tokenB: ${basePt.slice(5)}, liquidity: 1000000000000000000, amountAMin: 2900000000000000000, amountBMin: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(popOutFloorConflictDag);
  const popConflictHtml = renderRailMapHtml(popOutFloorConflictDag);
  assert.equal(stripTags(extractDefinitionHtml(popConflictHtml, "amount<wbr/>AMin")), "2900000000000000000");
  assert.equal(stripTags(extractDefinitionHtml(popConflictHtml, "amount<wbr/>BMin")), "2900000000000000000");

  // 3. Populated token_out [WETH, PT] + matching min_amount_out (WETH) -> BOTH format cleanly
  const popOutFloorMatchDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-7-v2-pop-out-floor-match",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "V2 removeLiquidity [WETH, PT] + matching WETH floor",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
          ],
          min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          abi_call: `UniswapV2Router02.removeLiquidity(tokenA: ${baseWeth.slice(5)}, tokenB: ${basePt.slice(5)}, liquidity: 1000000000000000000, amountAMin: 2900000000000000000, amountBMin: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(popOutFloorMatchDag);
  const popMatchHtml = renderRailMapHtml(popOutFloorMatchDag);
  assert.equal(
    stripTags(extractDefinitionHtml(popMatchHtml, "amount<wbr/>AMin")),
    "2.90 WETH 2900000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(popMatchHtml, "amount<wbr/>BMin")),
    "2.90 PT-mooAeroCLM 2900000000000000000 wei",
  );

  // 4. Symmetric removeLiquidityETH against contradictory & matching scalar min_amount_out
  const ethConflictDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-7-v2-eth-floor-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "V2 removeLiquidityETH contradictory WETH floor",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: "8453:native", amount_raw: "1500000000000000000", display: "1.50 ETH" },
          ],
          min_amount_out: { asset: baseWeth, amount_raw: "1500000000000000000", display: "1.50 WETH" },
          abi_call: `UniswapV2Router02.removeLiquidityETH(token: ${baseUsdc.slice(5)}, liquidity: 1000000000000000000, amountTokenMin: 2000000, amountETHMin: 1500000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(ethConflictDag);
  const ethConflictHtml = renderRailMapHtml(ethConflictDag);
  assert.equal(stripTags(extractDefinitionHtml(ethConflictHtml, "amount<wbr/>Token<wbr/>Min")), "2000000");
  assert.equal(stripTags(extractDefinitionHtml(ethConflictHtml, "amount<wbr/>ETHMin")), "1500000000000000000");

  const ethMatchDag = normalizeRailDag({
    plan_id: "0xrail-r16-p2-7-v2-eth-floor-match",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "V2 removeLiquidityETH matching native ETH floor",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: "8453:native", amount_raw: "1500000000000000000", display: "1.50 ETH" },
          ],
          min_amount_out: { asset: "8453:native", amount_raw: "1500000000000000000", display: "1.50 ETH" },
          abi_call: `UniswapV2Router02.removeLiquidityETH(token: ${baseUsdc.slice(5)}, liquidity: 1000000000000000000, amountTokenMin: 2000000, amountETHMin: 1500000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(ethMatchDag);
  const ethMatchHtml = renderRailMapHtml(ethMatchDag);
  assert.equal(
    stripTags(extractDefinitionHtml(ethMatchHtml, "amount<wbr/>Token<wbr/>Min")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(ethMatchHtml, "amount<wbr/>ETHMin")),
    "1.50 ETH 1500000000000000000 wei",
  );
});

test("RailMapView SSR unifies Stargate V2 identity check across direction classification and tuple expansion with versioned bare protocol only (R17 P2 #1)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1. Bare sendToken with unversioned protocol "stargate" MUST NOT get Stargate V2 direction override
  const unversionedBareDag = normalizeRailDag({
    plan_id: "0xrail-r17-p2-1-unversioned-stargate-bare",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Bare sendToken with unversioned stargate protocol",
          kind: "bridge",
          protocol: "stargate",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [{ asset: baseWeth, amount_raw: "1990000000000000000", display: "1.99 WETH" }],
          abi_call: "sendToken(amountLD: 2000000, minAmountLD: 1990000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(unversionedBareDag);
  const unversionedHtml = renderRailMapHtml(unversionedBareDag);
  assert.equal(stripTags(extractDefinitionHtml(unversionedHtml, "amountLD")), "2.00 USDC 2000000 base units");
  assert.equal(
    stripTags(extractDefinitionHtml(unversionedHtml, "min<wbr/>Amount<wbr/>LD")),
    "1.99 WETH 1990000000000000000 wei",
  );

  // 2. Bare sendToken tuple with unversioned protocol "stargate" MUST NOT expand _sendParam
  const unversionedTupleDag = normalizeRailDag({
    plan_id: "0xrail-r17-p2-1-unversioned-stargate-tuple",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Bare sendToken tuple with unversioned stargate protocol",
          kind: "bridge",
          protocol: "stargate",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: "sendToken(_sendParam: {amountLD: 2000000, minAmountLD: 1990000})",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(unversionedTupleDag);
  const unversionedTupleHtml = renderRailMapHtml(unversionedTupleDag);
  assert.equal(
    stripTags(extractDefinitionHtml(unversionedTupleHtml, "_<wbr/>send<wbr/>Param")),
    "{amountLD: 2000000, minAmountLD: 1990000}",
  );

  // 3. Bare sendToken tuple with versioned protocol "stargate_v2" / "stargatev2" expands & formats source pool USDC
  for (const protocol of ["stargate_v2", "stargatev2"] as const) {
    const versionedTupleDag = normalizeRailDag({
      plan_id: `0xrail-r17-p2-1-bare-stargate-v2-tuple-${protocol}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Bare sendToken tuple with ${protocol}`,
            kind: "bridge",
            protocol,
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            token_out: [],
            abi_call: "sendToken(_sendParam: {amountLD: 2000000, minAmountLD: 1990000})",
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(versionedTupleDag);
    const versionedHtml = renderRailMapHtml(versionedTupleDag);
    assert.equal(
      stripTags(extractDefinitionHtml(versionedHtml, "_<wbr/>send<wbr/>Param.<wbr/>amount<wbr/>LD")),
      "2.00 USDC 2000000 base units",
    );
    assert.equal(
      stripTags(extractDefinitionHtml(versionedHtml, "_<wbr/>send<wbr/>Param.<wbr/>min<wbr/>Amount<wbr/>LD")),
      "1.99 USDC 1990000 base units",
    );
  }
});

test("RailMapView SSR stores repeated alias values for post-resolution comparison and checks scoped dotted paths (R17 P2 #2)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1. Pendle dotted output.tokenOut vs outputToken conflict (empty flows) -> raw
  const pendleDottedOutConflict = normalizeRailDag({
    plan_id: "0xrail-r17-p2-2-pendle-dotted-out-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle dotted output.tokenOut conflict",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `PendleRouterV4.swapExactPtForToken(output.tokenOut: ${baseWeth.slice(5)}, outputToken: ${baseUsdc.slice(5)}, output: {minTokenOut: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(pendleDottedOutConflict);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(pendleDottedOutConflict), "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2000000",
  );

  // 2. Symmetric Pendle dotted input.tokenIn vs inputToken conflict (empty flows) -> raw
  const pendleDottedInConflict = normalizeRailDag({
    plan_id: "0xrail-r17-p2-2-pendle-dotted-in-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle dotted input.tokenIn conflict",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `PendleRouterV4.addLiquiditySingleToken(input.tokenIn: ${baseWeth.slice(5)}, inputToken: ${baseUsdc.slice(5)}, input: {netTokenIn: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(pendleDottedInConflict);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(pendleDottedInConflict), "input.<wbr/>net<wbr/>Token<wbr/>In")),
    "2000000",
  );

  // 3. Equivalent repeated alias (tokenOut: USDC + output.tokenOut: <Base USDC>, empty flows) -> formats USDC
  const equivalentRepeatedAlias = normalizeRailDag({
    plan_id: "0xrail-r17-p2-2-equivalent-repeated-alias",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle equivalent repeated tokenOut alias",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `PendleRouterV4.swapExactPtForToken(tokenOut: USDC, output: {tokenOut: ${baseUsdc.slice(5)}, minTokenOut: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(equivalentRepeatedAlias);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(equivalentRepeatedAlias), "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );

  // 4. Uniswap V3 single swap params.tokenIn / params.tokenOut & NFPM params.token0 conflict checks
  const v3SingleConflict = normalizeRailDag({
    plan_id: "0xrail-r17-p2-2-v3-single-dotted-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "UniswapV3 exactInputSingle dotted conflict",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `UniswapV3SwapRouter02.exactInputSingle(params.tokenIn: ${baseWeth.slice(5)}, params.tokenOut: ${baseUsdc.slice(5)}, params: {tokenIn: ${baseUsdc.slice(5)}, tokenOut: ${baseWeth.slice(5)}, amountIn: 2000000, amountOutMinimum: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(v3SingleConflict);
  const v3SingleHtml = renderRailMapHtml(v3SingleConflict);
  assert.equal(stripTags(extractDefinitionHtml(v3SingleHtml, "params.<wbr/>amount<wbr/>In")), "2000000");
  assert.equal(
    stripTags(extractDefinitionHtml(v3SingleHtml, "params.<wbr/>amount<wbr/>Out<wbr/>Minimum")),
    "2000000",
  );

  const nfpmDottedConflict = normalizeRailDag({
    plan_id: "0xrail-r17-p2-2-nfpm-dotted-token0-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "UniswapV3NFPM dotted params.token0 conflict",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `UniswapV3NFPM.mint(params.token0: ${baseWeth.slice(5)}, params: {token0: ${baseUsdc.slice(5)}, amount0Desired: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(nfpmDottedConflict);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(nfpmDottedConflict), "params.<wbr/>amount0<wbr/>Desired")),
    "2000000",
  );

  // 5. Equivalent repeated destinationChainId (8453 + base) agrees while conflicting (8453 + 10) fails closed
  const mainnetWeth = "1:0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";
  const destRepeatAgree = normalizeRailDag({
    plan_id: "0xrail-r17-p2-2-dest-repeat-agree",
    base_currency: "WETH",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Across repeated equivalent destinationChainId",
          kind: "bridge",
          protocol: "across_v3",
          chain: "mainnet",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: mainnetWeth, amount_raw: "12500000000000000000", display: "12.50 WETH" }],
          token_out: [{ asset: baseWeth, amount_raw: "12498100000000000000", display: "12.4981 WETH" }],
          abi_call: `AcrossV3SpokePool.depositV3(inputToken: ${mainnetWeth.slice(2)}, outputToken: ${baseWeth.slice(5)}, inputAmount: 12500000000000000000, outputAmount: 12498100000000000000, destinationChainId: 8453, destinationChainId: base)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(destRepeatAgree);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(destRepeatAgree), "output<wbr/>Amount")),
    "12.4981 WETH 12498100000000000000 wei",
  );
});

test("RailMapView SSR binds allowlisted local DeFi contract outputs strictly to selectedNode.chain even with spoofed destinationChainId (R17 P2 #3)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const mainnetUsdc = "1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";

  // 1. Base PendleRouterV4.swapExactPtForToken with destinationChainId: 1 + Mainnet USDC -> raw
  const pendleSpoofedWrong = normalizeRailDag({
    plan_id: "0xrail-r17-p2-3-pendle-spoofed-mainnet",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle spoofed destinationChainId=1 + Mainnet USDC",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: mainnetUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: `PendleRouterV4.swapExactPtForToken(destinationChainId: 1, output: {tokenOut: ${mainnetUsdc.slice(2)}, minTokenOut: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(pendleSpoofedWrong);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(pendleSpoofedWrong), "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2000000",
  );

  // 2. Base PendleRouterV4.swapExactPtForToken with destinationChainId: 1 + Base USDC -> formats cleanly
  const pendleSpoofedBaseOk = normalizeRailDag({
    plan_id: "0xrail-r17-p2-3-pendle-spoofed-base-ok",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle spoofed destinationChainId=1 + Base USDC",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: `PendleRouterV4.swapExactPtForToken(destinationChainId: 1, output: {tokenOut: ${baseUsdc.slice(5)}, minTokenOut: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(pendleSpoofedBaseOk);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(pendleSpoofedBaseOk), "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );

  // 3. Base UniswapV3SwapRouter02.exactInputSingle with destinationChainId: 1 + Mainnet USDC -> raw
  const uniV3SpoofedWrong = normalizeRailDag({
    plan_id: "0xrail-r17-p2-3-univ3-spoofed-mainnet",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "UniswapV3 spoofed destinationChainId=1 + Mainnet USDC",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: mainnetUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: `UniswapV3SwapRouter02.exactInputSingle(destinationChainId: 1, params: {tokenOut: ${mainnetUsdc.slice(2)}, amountOutMinimum: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(uniV3SpoofedWrong);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(uniV3SpoofedWrong), "params.<wbr/>amount<wbr/>Out<wbr/>Minimum")),
    "2000000",
  );

  // 4. Rule B2 (role_out) on Base PendleRouterV4 with destinationChainId: 1 + Mainnet USDC -> raw
  const pendleRoleOutSpoofed = normalizeRailDag({
    plan_id: "0xrail-r17-p2-3-pendle-role-out-spoofed",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle role_out spoofed destinationChainId=1 + Mainnet USDC",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: mainnetUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: `PendleRouterV4.swapExactTokenForPt(destinationChainId: 1, pt: ${mainnetUsdc.slice(2)}, minPtOut: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(pendleRoleOutSpoofed);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(pendleRoleOutSpoofed), "minPtOut")),
    "2000000",
  );
});

test("RailMapView SSR scopes Permit2 and Balancer V3 token hints strictly to their matching contracts and methods (R17 P2 #4)", () => {
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  const scopedCases: readonly {
    readonly id: string;
    readonly abiCall: string;
    readonly term: string;
    readonly raw: string;
  }[] = [
    {
      id: "custom-vault-permit2-hint",
      abiCall: `CustomVault.deposit(permit.permitted.token: ${baseWeth.slice(5)}, amount: 1500000000000000000)`,
      term: "amount",
      raw: "1500000000000000000",
    },
    {
      id: "custom-vault-bpt-add-pool-hint",
      abiCall: `CustomVault.addLiquidity(params.pool: ${baseWeth.slice(5)}, minBptAmountOut: 1500000000000000000)`,
      term: "min<wbr/>Bpt<wbr/>Amount<wbr/>Out",
      raw: "1500000000000000000",
    },
    {
      id: "custom-vault-bpt-remove-pool-hint",
      abiCall: `CustomVault.removeLiquidity(params.pool: ${baseWeth.slice(5)}, maxBptAmountIn: 1500000000000000000)`,
      term: "max<wbr/>Bpt<wbr/>Amount<wbr/>In",
      raw: "1500000000000000000",
    },
  ];

  for (const tc of scopedCases) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r17-p2-4-${tc.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: tc.id,
            kind: "deposit",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [],
            abi_call: tc.abiCall,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    assert.equal(stripTags(extractDefinitionHtml(renderRailMapHtml(dag), tc.term)), tc.raw);
  }
});

test("RailMapView SSR treats present opaque Permit2 permit tuples as unknown token hints (R17 P2 #5)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1. Positional permitted tuple -> transferDetails.requestedAmount stays raw despite Base USDC token_in
  const opaqueCases: readonly { readonly id: string; readonly abiCall: string }[] = [
    {
      id: "positional-permitted",
      abiCall: `Permit2.permitTransferFrom(permit: {permitted: {${baseWeth.slice(5)}, 2000000}}, transferDetails: {requestedAmount: 2000000})`,
    },
    {
      id: "batch-array-permitted",
      abiCall: `Permit2.permitTransferFrom(permit: {permitted: [{token: ${baseUsdc.slice(5)}, amount: 2000000}]}, transferDetails: {requestedAmount: 2000000})`,
    },
    {
      id: "unparseable-permit",
      abiCall: `Permit2.permitWitnessTransferFrom(permit: 0xdeadbeef, transferDetails: {requestedAmount: 2000000})`,
    },
    {
      id: "missing-permitted-token",
      abiCall: `Permit2.permitTransferFrom(permit: {permitted: {amount: 2000000}}, transferDetails: {requestedAmount: 2000000})`,
    },
  ];

  for (const tc of opaqueCases) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r17-p2-5-${tc.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Permit2 opaque ${tc.id}`,
            kind: "deposit",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            token_out: [],
            abi_call: tc.abiCall,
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
      stripTags(extractDefinitionHtml(html, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
      "2000000",
      `failed Permit2 opaque case ${tc.id}`,
    );
    if (tc.id === "missing-permitted-token") {
      assert.equal(stripTags(extractDefinitionHtml(html, "permit.<wbr/>permitted.<wbr/>amount")), "2000000");
    }
  }

  // 2. Valid single-struct permit with Base USDC still formats both permit.permitted.amount & transferDetails.requestedAmount
  const validPermitDag = normalizeRailDag({
    plan_id: "0xrail-r17-p2-5-valid-single-struct",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 valid single-struct",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: `Permit2.permitTransferFrom(permit: {permitted: {token: ${baseUsdc.slice(5)}, amount: 2000000}}, transferDetails: {requestedAmount: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(validPermitDag);
  const validHtml = renderRailMapHtml(validPermitDag);
  assert.equal(
    stripTags(extractDefinitionHtml(validHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(validHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2.00 USDC 2000000 base units",
  );
});

test("RailMapView SSR requires scalar min_amount_out floor to match at least one ABI output slot on pair/V3 outputs (R17 P2 #6)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const basePt = "8453:0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81";

  // 1. V2 removeLiquidity with token_out: [WETH, PT, USDC] and min_amount_out: USDC -> BOTH raw
  const v2NonSlotFloor = normalizeRailDag({
    plan_id: "0xrail-r17-p2-6-v2-nonslot-floor",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "V2 removeLiquidity non-slot USDC floor",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          ],
          min_amount_out: { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          abi_call: `UniswapV2Router02.removeLiquidity(tokenA: ${baseWeth.slice(5)}, tokenB: ${basePt.slice(5)}, liquidity: 1000000000000000000, amountAMin: 2900000000000000000, amountBMin: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(v2NonSlotFloor);
  const v2NonSlotHtml = renderRailMapHtml(v2NonSlotFloor);
  assert.equal(stripTags(extractDefinitionHtml(v2NonSlotHtml, "amount<wbr/>AMin")), "2900000000000000000");
  assert.equal(stripTags(extractDefinitionHtml(v2NonSlotHtml, "amount<wbr/>BMin")), "2900000000000000000");

  // 2. Same call with min_amount_out: WETH (matches tokenA slot) -> BOTH format cleanly
  const v2SlotMatchFloor = normalizeRailDag({
    plan_id: "0xrail-r17-p2-6-v2-slot-match-floor",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "V2 removeLiquidity matching WETH slot floor",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          ],
          min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          abi_call: `UniswapV2Router02.removeLiquidity(tokenA: ${baseWeth.slice(5)}, tokenB: ${basePt.slice(5)}, liquidity: 1000000000000000000, amountAMin: 2900000000000000000, amountBMin: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(v2SlotMatchFloor);
  const v2SlotMatchHtml = renderRailMapHtml(v2SlotMatchFloor);
  assert.equal(
    stripTags(extractDefinitionHtml(v2SlotMatchHtml, "amount<wbr/>AMin")),
    "2.90 WETH 2900000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(v2SlotMatchHtml, "amount<wbr/>BMin")),
    "2.90 PT-mooAeroCLM 2900000000000000000 wei",
  );

  // 3. Symmetric removeLiquidityETH with token_out: [WETH, 8453:native, USDC] and min_amount_out: USDC -> BOTH raw
  const ethNonSlotFloor = normalizeRailDag({
    plan_id: "0xrail-r17-p2-6-eth-nonslot-floor",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "V2 removeLiquidityETH non-slot USDC floor",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            { asset: "8453:native", amount_raw: "1500000000000000000", display: "1.50 ETH" },
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          ],
          min_amount_out: { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          abi_call: `UniswapV2Router02.removeLiquidityETH(token: ${baseWeth.slice(5)}, liquidity: 1000000000000000000, amountTokenMin: 2900000000000000000, amountETHMin: 1500000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(ethNonSlotFloor);
  const ethNonSlotHtml = renderRailMapHtml(ethNonSlotFloor);
  assert.equal(
    stripTags(extractDefinitionHtml(ethNonSlotHtml, "amount<wbr/>Token<wbr/>Min")),
    "2900000000000000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(ethNonSlotHtml, "amount<wbr/>ETHMin")),
    "1500000000000000000",
  );

  // 4. Symmetric UniswapV3NFPM.decreaseLiquidity with token_out: [WETH, PT, USDC] and min_amount_out: USDC -> BOTH raw
  const v3NonSlotFloor = normalizeRailDag({
    plan_id: "0xrail-r17-p2-6-v3-nonslot-floor",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "UniswapV3NFPM decreaseLiquidity non-slot USDC floor",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          ],
          min_amount_out: { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          abi_call: `UniswapV3NFPM.decreaseLiquidity(token0: ${baseWeth.slice(5)}, token1: ${basePt.slice(5)}, params: {amount0Min: 2900000000000000000, amount1Min: 2900000000000000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(v3NonSlotFloor);
  const v3NonSlotHtml = renderRailMapHtml(v3NonSlotFloor);
  assert.equal(
    stripTags(extractDefinitionHtml(v3NonSlotHtml, "params.<wbr/>amount0<wbr/>Min")),
    "2900000000000000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(v3NonSlotHtml, "params.<wbr/>amount1<wbr/>Min")),
    "2900000000000000000",
  );
});

test("RailMapView SSR preserves blank values in argLookup and rejects blank+populated alias conflicts (R18 P2 #1)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

  const conflictCalls: readonly { readonly id: string; readonly abiCall: string }[] = [
    {
      id: "blank-and-populated-outputToken",
      abiCall: `AcrossV3SpokePool.depositV3(outputToken: , outputToken: ${baseUsdc.slice(5)}, outputAmount: 2000000, destinationChainId: 8453)`,
    },
    {
      id: "blank-and-populated-destinationChainId",
      abiCall: `AcrossV3SpokePool.depositV3(outputToken: ${baseUsdc.slice(5)}, outputAmount: 2000000, destinationChainId: , destinationChainId: 8453)`,
    },
    {
      id: "cross-alias-blank-outputToken-tokenOut",
      abiCall: `AcrossV3SpokePool.depositV3(outputToken: , tokenOut: ${baseUsdc.slice(5)}, outputAmount: 2000000, destinationChainId: 8453)`,
    },
    {
      id: "cross-alias-populated-then-blank-outputToken",
      abiCall: `AcrossV3SpokePool.depositV3(tokenOut: ${baseUsdc.slice(5)}, outputToken: , outputAmount: 2000000, destinationChainId: 8453)`,
    },
    {
      id: "cross-alias-populated-then-blank-destChainId",
      abiCall: `AcrossV3SpokePool.depositV3(outputToken: ${baseUsdc.slice(5)}, outputAmount: 2000000, destinationChainId: 8453, dest_chain_id: )`,
    },
  ];

  for (const tc of conflictCalls) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r18-p2-1-${tc.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Across blank conflict ${tc.id}`,
            kind: "bridge",
            protocol: "across_v3",
            chain: "mainnet",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            abi_call: tc.abiCall,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(dag), "output<wbr/>Amount")),
      "2000000",
      `expected raw outputAmount for ${tc.id}`,
    );
  }
});

test("RailMapView SSR normalizes segments of dotted paths consistently with tuple fields (R18 P2 #2)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const mooAeroClm = "8453:0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41";

  // 1. Pendle output.token_out vs outputToken conflict (empty flows) -> raw
  const pendleOutDag = normalizeRailDag({
    plan_id: "0xrail-r18-p2-2-pendle-out-snake",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle output.token_out conflict",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `PendleRouterV4.swapExactPtForToken(output.token_out: ${baseWeth.slice(5)}, outputToken: ${baseUsdc.slice(5)}, output: {minTokenOut: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(pendleOutDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(pendleOutDag), "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2000000",
  );

  // 2. Pendle input.token_in vs inputToken conflict (empty flows) -> raw
  const pendleInDag = normalizeRailDag({
    plan_id: "0xrail-r18-p2-2-pendle-in-snake",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle input.token_in conflict",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `PendleRouterV4.addLiquiditySingleToken(input.token_in: ${baseWeth.slice(5)}, inputToken: ${baseUsdc.slice(5)}, input: {netTokenIn: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(pendleInDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(pendleInDag), "input.<wbr/>net<wbr/>Token<wbr/>In")),
    "2000000",
  );

  // 3. Direct symmetries: params.token_in, params.token_out, params.token_0, params._pool, permit.permitted._token
  const v3SingleSnake = normalizeRailDag({
    plan_id: "0xrail-r18-p2-2-v3-single-snake",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "UniswapV3 exactInputSingle snake dotted conflict",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `UniswapV3SwapRouter02.exactInputSingle(params.token_in: ${baseWeth.slice(5)}, params.token_out: ${baseUsdc.slice(5)}, params: {tokenIn: ${baseUsdc.slice(5)}, tokenOut: ${baseWeth.slice(5)}, amountIn: 2000000, amountOutMinimum: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(v3SingleSnake);
  const v3SingleHtml = renderRailMapHtml(v3SingleSnake);
  assert.equal(stripTags(extractDefinitionHtml(v3SingleHtml, "params.<wbr/>amount<wbr/>In")), "2000000");
  assert.equal(
    stripTags(extractDefinitionHtml(v3SingleHtml, "params.<wbr/>amount<wbr/>Out<wbr/>Minimum")),
    "2000000",
  );

  const nfpmSnake = normalizeRailDag({
    plan_id: "0xrail-r18-p2-2-nfpm-token0-snake",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "UniswapV3NFPM params.token_0 conflict",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `UniswapV3NFPM.mint(params.token_0: ${baseWeth.slice(5)}, params: {token0: ${baseUsdc.slice(5)}, amount0Desired: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(nfpmSnake);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(nfpmSnake), "params.<wbr/>amount0<wbr/>Desired")),
    "2000000",
  );

  const balancerSnake = normalizeRailDag({
    plan_id: "0xrail-r18-p2-2-balancer-pool-underscore",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "BalancerV3Vault params._pool contradiction",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: mooAeroClm, amount_raw: "1500000000000000000", display: "1.50 mooAeroCLM" }],
          abi_call: `BalancerV3Vault.addLiquidity(params._pool: ${baseWeth.slice(5)}, minBptAmountOut: 1500000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(balancerSnake);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(balancerSnake), "min<wbr/>Bpt<wbr/>Amount<wbr/>Out")),
    "1500000000000000000",
  );

  const permit2Snake = normalizeRailDag({
    plan_id: "0xrail-r18-p2-2-permit2-underscore-token",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 permit.permitted._token contradiction",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: `Permit2.permitTransferFrom(permit.permitted._token: ${baseWeth.slice(5)}, transferDetails: {requestedAmount: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(permit2Snake);
  assert.equal(
    stripTags(
      extractDefinitionHtml(renderRailMapHtml(permit2Snake), "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount"),
    ),
    "2000000",
  );

  // Contract gating preserved: CustomVault ignores permit.permitted._token
  const customVaultSnake = normalizeRailDag({
    plan_id: "0xrail-r18-p2-2-custom-vault-gating",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "CustomVault ignores permit.permitted._token",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `CustomVault.deposit(permit.permitted._token: ${baseWeth.slice(5)}, amount: 1500000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(customVaultSnake);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(customVaultSnake), "amount")),
    "1500000000000000000",
  );
});

test("RailMapView SSR extends opaque Permit2 permit check to flattened permit.permitted and positional first arg (R18 P2 #3)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1. Opaque flattened permit.permitted (positional, batch array) & positional first arg -> raw
  const opaqueCases: readonly { readonly id: string; readonly abiCall: string }[] = [
    {
      id: "flattened-positional-permitted",
      abiCall: `Permit2.permitTransferFrom(permit.permitted: {${baseWeth.slice(5)}, 2000000}, transferDetails: {requestedAmount: 2000000})`,
    },
    {
      id: "positional-first-arg-transfer",
      abiCall: `Permit2.permitTransferFrom({{${baseWeth.slice(5)}, 2000000}, 1, 1795876320}, transferDetails: {requestedAmount: 2000000})`,
    },
    {
      id: "positional-first-arg-witness",
      abiCall: `Permit2.permitWitnessTransferFrom({{${baseWeth.slice(5)}, 2000000}, 1, 1795876320}, transferDetails: {requestedAmount: 2000000})`,
    },
    {
      id: "flattened-batch-array-permitted",
      abiCall: `Permit2.permitTransferFrom(permit.permitted: [{token: ${baseUsdc.slice(5)}, amount: 2000000}], transferDetails: {requestedAmount: 2000000})`,
    },
  ];

  for (const tc of opaqueCases) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r18-p2-3-${tc.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Permit2 ${tc.id}`,
            kind: "deposit",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            token_out: [],
            abi_call: tc.abiCall,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    assert.equal(
      stripTags(
        extractDefinitionHtml(renderRailMapHtml(dag), "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount"),
      ),
      "2000000",
      `expected raw requestedAmount for ${tc.id}`,
    );
  }

  // 2. Flattened named permit.permitted with Base USDC -> BOTH format USDC
  const flattenedValidDag = normalizeRailDag({
    plan_id: "0xrail-r18-p2-3-flattened-named-usdc",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 flattened named USDC",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: `Permit2.permitTransferFrom(permit.permitted: {token: ${baseUsdc.slice(5)}, amount: 2000000}, transferDetails: {requestedAmount: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(flattenedValidDag);
  const validHtml = renderRailMapHtml(flattenedValidDag);
  assert.equal(
    stripTags(extractDefinitionHtml(validHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(validHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2.00 USDC 2000000 base units",
  );

  // 3. Flattened named permit.permitted with Base WETH vs token_in Base USDC -> BOTH stay raw
  const flattenedMismatchDag = normalizeRailDag({
    plan_id: "0xrail-r18-p2-3-flattened-named-weth-mismatch",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 flattened named WETH mismatch",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: `Permit2.permitTransferFrom(permit.permitted: {token: ${baseWeth.slice(5)}, amount: 2000000}, transferDetails: {requestedAmount: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(flattenedMismatchDag);
  const mismatchHtml = renderRailMapHtml(flattenedMismatchDag);
  assert.equal(stripTags(extractDefinitionHtml(mismatchHtml, "permit.<wbr/>permitted.<wbr/>amount")), "2000000");
  assert.equal(
    stripTags(extractDefinitionHtml(mismatchHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2000000",
  );
});

test("RailMapView SSR cross-checks local indexed outputs and inputs against structured assets on sourceChainKey (R18 P2 #4)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const mainnetUsdc = "1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1. Foreign token_out [1:USDC] on Base local indexed output -> raw
  const foreignOutDag = normalizeRailDag({
    plan_id: "0xrail-r18-p2-4-foreign-out",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle local indexed output foreign token_out",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: mainnetUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: `PendleRouterV4.swapExactPtForToken(destinationChainId: 1, token0: ${baseUsdc.slice(5)}, amountOut0: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(foreignOutDag);
  assert.equal(stripTags(extractDefinitionHtml(renderRailMapHtml(foreignOutDag), "amount<wbr/>Out0")), "2000000");

  // 2. Empty token_out + contradicting min_amount_out Base WETH -> raw
  const mismatchFloorDag = normalizeRailDag({
    plan_id: "0xrail-r18-p2-4-mismatch-floor",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle local indexed output mismatched min_amount_out",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          abi_call: `PendleRouterV4.swapExactPtForToken(destinationChainId: 1, token0: ${baseUsdc.slice(5)}, amountOut0: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(mismatchFloorDag);
  assert.equal(stripTags(extractDefinitionHtml(renderRailMapHtml(mismatchFloorDag), "amount<wbr/>Out0")), "2000000");

  // 3. Matching token_out [8453:USDC] -> formats USDC
  const matchingOutDag = normalizeRailDag({
    plan_id: "0xrail-r18-p2-4-matching-out",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle local indexed output matching token_out",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: `PendleRouterV4.swapExactPtForToken(destinationChainId: 1, token0: ${baseUsdc.slice(5)}, amountOut0: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(matchingOutDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(matchingOutDag), "amount<wbr/>Out0")),
    "2.00 USDC 2000000 base units",
  );

  // 4. Symmetric local indexed input: foreign token_in [1:USDC] -> raw; matching [8453:USDC] -> USDC
  const foreignInDag = normalizeRailDag({
    plan_id: "0xrail-r18-p2-4-foreign-in",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle local indexed input foreign token_in",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: mainnetUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: `PendleRouterV4.swapExactPtForToken(token0: ${baseUsdc.slice(5)}, amountIn0: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(foreignInDag);
  assert.equal(stripTags(extractDefinitionHtml(renderRailMapHtml(foreignInDag), "amountIn0")), "2000000");

  const matchingInDag = normalizeRailDag({
    plan_id: "0xrail-r18-p2-4-matching-in",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle local indexed input matching token_in",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: `PendleRouterV4.swapExactPtForToken(token0: ${baseUsdc.slice(5)}, amountIn0: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(matchingInDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(matchingInDag), "amountIn0")),
    "2.00 USDC 2000000 base units",
  );
});

test("RailMapView SSR applies Uniswap V3 liquidity pair checks to flat calls as well as tuple-expanded calls (R18 P2 #5)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const basePt = "8453:0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81";

  // 1. Flat decreaseLiquidity with non-slot min_amount_out Base USDC -> BOTH stay raw
  const flatDecreaseRaw = normalizeRailDag({
    plan_id: "0xrail-r18-p2-5-flat-decrease-raw",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Flat UniswapV3NFPM decreaseLiquidity non-slot floor",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          ],
          min_amount_out: { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          abi_call: `UniswapV3NFPM.decreaseLiquidity(token0: ${baseWeth.slice(5)}, token1: ${basePt.slice(5)}, amount0Min: 2900000000000000000, amount1Min: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(flatDecreaseRaw);
  const flatDecreaseRawHtml = renderRailMapHtml(flatDecreaseRaw);
  assert.equal(stripTags(extractDefinitionHtml(flatDecreaseRawHtml, "amount0<wbr/>Min")), "2900000000000000000");
  assert.equal(stripTags(extractDefinitionHtml(flatDecreaseRawHtml, "amount1<wbr/>Min")), "2900000000000000000");

  // 2. Flat collect with non-slot min_amount_out Base USDC -> BOTH stay raw
  const flatCollectRaw = normalizeRailDag({
    plan_id: "0xrail-r18-p2-5-flat-collect-raw",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Flat UniswapV3NFPM collect non-slot floor",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          ],
          min_amount_out: { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          abi_call: `UniswapV3NFPM.collect(token0: ${baseWeth.slice(5)}, token1: ${basePt.slice(5)}, amount0Max: 2900000000000000000, amount1Max: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(flatCollectRaw);
  const flatCollectRawHtml = renderRailMapHtml(flatCollectRaw);
  assert.equal(stripTags(extractDefinitionHtml(flatCollectRawHtml, "amount0<wbr/>Max")), "2900000000000000000");
  assert.equal(stripTags(extractDefinitionHtml(flatCollectRawHtml, "amount1<wbr/>Max")), "2900000000000000000");

  // 3. Flat decreaseLiquidity with matching min_amount_out Base WETH -> BOTH format cleanly
  const flatDecreaseOk = normalizeRailDag({
    plan_id: "0xrail-r18-p2-5-flat-decrease-ok",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Flat UniswapV3NFPM decreaseLiquidity matching floor",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          ],
          min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          abi_call: `UniswapV3NFPM.decreaseLiquidity(token0: ${baseWeth.slice(5)}, token1: ${basePt.slice(5)}, amount0Min: 2900000000000000000, amount1Min: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(flatDecreaseOk);
  const flatDecreaseOkHtml = renderRailMapHtml(flatDecreaseOk);
  assert.equal(
    stripTags(extractDefinitionHtml(flatDecreaseOkHtml, "amount0<wbr/>Min")),
    "2.90 WETH 2900000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(flatDecreaseOkHtml, "amount1<wbr/>Min")),
    "2.90 PT-mooAeroCLM 2900000000000000000 wei",
  );

  // 4. Flat mint with token_in [PT-mooAeroCLM, WETH] -> slot 0 raw, slot 1 WETH
  const flatMintPartial = normalizeRailDag({
    plan_id: "0xrail-r18-p2-5-flat-mint-partial",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Flat UniswapV3NFPM mint partial mismatch",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          ],
          token_out: [],
          abi_call: `UniswapV3NFPM.mint(token0: ${baseUsdc.slice(5)}, token1: ${baseWeth.slice(5)}, amount0Desired: 2000000, amount1Desired: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(flatMintPartial);
  const flatMintHtml = renderRailMapHtml(flatMintPartial);
  assert.equal(stripTags(extractDefinitionHtml(flatMintHtml, "amount0<wbr/>Desired")), "2000000");
  assert.equal(
    stripTags(extractDefinitionHtml(flatMintHtml, "amount1<wbr/>Desired")),
    "2.90 WETH 2900000000000000000 wei",
  );
});

test("RailMapView SSR includes UniversalRouter.execute on swap nodes and lowered local swap routers in local-output predicate (R18 P2 #6)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const mainnetUsdc = "1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";

  // 1. Base convex_swap & swap with UniversalRouter.execute + spoofed destinationChainId=1 + 1:USDC -> raw
  for (const nodeKind of ["convex_swap", "swap"] as const) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r18-p2-6-universal-router-${nodeKind}-spoofed`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `UniversalRouter.execute ${nodeKind} spoofed dest`,
            kind: nodeKind,
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [{ asset: mainnetUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            abi_call: `UniversalRouter.execute(destinationChainId: 1, tokenOut: ${mainnetUsdc.slice(2)}, minOut: 2000000)`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(dag), "minOut")),
      "2000000",
      `expected raw minOut for UniversalRouter.execute kind=${nodeKind}`,
    );
  }

  // 2. Base convex_swap with UniversalRouter.execute + Base USDC -> formats cleanly
  const urBaseOk = normalizeRailDag({
    plan_id: "0xrail-r18-p2-6-universal-router-base-ok",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "UniversalRouter.execute Base USDC",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          abi_call: `UniversalRouter.execute(tokenOut: ${baseUsdc.slice(5)}, minOut: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(urBaseOk);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(urBaseOk), "minOut")),
    "2.00 USDC 2000000 base units",
  );

  // 3. Lowered local swap routers (AerodromeRouter, VelodromeRouter, AerodromeCLSwapRouter, BalancerV3Router, ConvexRouteMerger)
  for (const router of [
    "AerodromeRouter",
    "VelodromeRouter",
    "AerodromeCLSwapRouter",
    "BalancerV3Router",
    "ConvexRouteMerger",
  ] as const) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r18-p2-6-${router.toLowerCase()}-spoofed`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `${router} spoofed destinationChainId=1`,
            kind: "convex_swap",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [{ asset: mainnetUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            abi_call: `${router}.swap(destinationChainId: 1, tokenOut: ${mainnetUsdc.slice(2)}, minOut: 2000000)`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(dag), "minOut")),
      "2000000",
      `expected raw minOut for ${router}`,
    );
  }
});

test("RailMapView SSR rejects empty or malformed dotted path segments in normalizeDottedKey (R19 P2 #1)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

  // 1. Malformed dotted output paths must never collapse into `output.tokenout`
  for (const malformedKey of [
    "output..token_out",
    ".output.token_out",
    "output.token_out.",
    "output._.token_out",
  ] as const) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r19-p2-1-out-${malformedKey.replace(/[^a-z0-9]/gi, "_")}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Pendle malformed ${malformedKey}`,
            kind: "convex_swap",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [],
            abi_call: `PendleRouterV4.swapExactPtForToken(${malformedKey}: ${baseUsdc.slice(5)}, output: {minTokenOut: 2000000})`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(dag), "output.<wbr/>min<wbr/>Token<wbr/>Out")),
      "2000000",
      `expected raw output.minTokenOut for malformed key ${malformedKey}`,
    );
  }

  // 2. Malformed dotted input paths must never collapse into `input.tokenin`
  for (const malformedKey of ["input..token_in", ".input.token_in", "input.token_in.", "input._.token_in"] as const) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r19-p2-1-in-${malformedKey.replace(/[^a-z0-9]/gi, "_")}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Pendle malformed ${malformedKey}`,
            kind: "deposit",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [],
            abi_call: `PendleRouterV4.addLiquiditySingleToken(${malformedKey}: ${baseUsdc.slice(5)}, input: {netTokenIn: 2000000})`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(dag), "input.<wbr/>net<wbr/>Token<wbr/>In")),
      "2000000",
      `expected raw input.netTokenIn for malformed key ${malformedKey}`,
    );
  }

  // 3. Malformed Permit2 flattened `permit..permitted` must not expand or supply token
  const malformedPermit2Dag = normalizeRailDag({
    plan_id: "0xrail-r19-p2-1-permit2-double-dot",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 malformed permit..permitted",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `Permit2.permitTransferFrom(permit..permitted: {token: ${baseUsdc.slice(5)}, amount: 2000000}, transferDetails: {requestedAmount: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(malformedPermit2Dag);
  assert.equal(
    stripTags(
      extractDefinitionHtml(renderRailMapHtml(malformedPermit2Dag), "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount"),
    ),
    "2000000",
  );

  // 4. Positive control: well-formed `output.token_out` still resolves
  const wellFormedOutDag = normalizeRailDag({
    plan_id: "0xrail-r19-p2-1-out-valid",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle valid output.token_out",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `PendleRouterV4.swapExactPtForToken(output.token_out: ${baseUsdc.slice(5)}, output: {minTokenOut: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(wellFormedOutDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(wellFormedOutDag), "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );
});

test("RailMapView SSR stores compactFieldKey as semanticKey for accepted tuple fields and Permit2 permitted fields (R19 P2 #2)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1. Pendle output.token_out vs output.token__out conflict (empty flows) -> raw, displayKey preserved
  const pendleOutDag = normalizeRailDag({
    plan_id: "0xrail-r19-p2-2-pendle-out-double-underscore",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle output.token__out conflict",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `PendleRouterV4.swapExactPtForToken(output.token_out: ${baseUsdc.slice(5)}, output: {token__out: ${baseWeth.slice(5)}, minTokenOut: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(pendleOutDag);
  const pendleOutHtml = renderRailMapHtml(pendleOutDag);
  assert.equal(
    stripTags(extractDefinitionHtml(pendleOutHtml, "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2000000",
  );
  assert.ok(pendleOutHtml.includes("output.<wbr/>token_<wbr/>_<wbr/>out"));

  // 2. Symmetric Pendle input.token_in vs input.token__in conflict (empty flows) -> raw
  const pendleInDag = normalizeRailDag({
    plan_id: "0xrail-r19-p2-2-pendle-in-double-underscore",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle input.token__in conflict",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `PendleRouterV4.addLiquiditySingleToken(input.token_in: ${baseUsdc.slice(5)}, input: {token__in: ${baseWeth.slice(5)}, netTokenIn: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(pendleInDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(pendleInDag), "input.<wbr/>net<wbr/>Token<wbr/>In")),
    "2000000",
  );

  // 3. Direct symmetry: UniswapV3NFPM params.token_0 vs params.token__0 -> raw
  const nfpmDag = normalizeRailDag({
    plan_id: "0xrail-r19-p2-2-nfpm-token0-double-underscore",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "UniswapV3NFPM params.token__0 conflict",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `UniswapV3NFPM.mint(params.token_0: ${baseUsdc.slice(5)}, params: {token__0: ${baseWeth.slice(5)}, amount0Desired: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(nfpmDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(nfpmDag), "params.<wbr/>amount0<wbr/>Desired")),
    "2000000",
  );

  // 4. Direct symmetry: Permit2 permitted internal underscore `to_ken` conflict & valid formatting
  const permit2ConflictDag = normalizeRailDag({
    plan_id: "0xrail-r19-p2-2-permit2-underscore-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 to_ken conflict",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `Permit2.permitTransferFrom(permit.permitted._token: ${baseUsdc.slice(5)}, permit.permitted: {to_ken: ${baseWeth.slice(5)}, amount: 2000000}, transferDetails: {requestedAmount: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(permit2ConflictDag);
  const permit2ConflictHtml = renderRailMapHtml(permit2ConflictDag);
  assert.equal(
    stripTags(extractDefinitionHtml(permit2ConflictHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(permit2ConflictHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2000000",
  );

  const permit2OkDag = normalizeRailDag({
    plan_id: "0xrail-r19-p2-2-permit2-underscore-ok",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 to_ken valid",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `Permit2.permitTransferFrom(permit.permitted: {to_ken: ${baseUsdc.slice(5)}, amount: 2000000}, transferDetails: {requestedAmount: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(permit2OkDag);
  const permit2OkHtml = renderRailMapHtml(permit2OkDag);
  assert.equal(
    stripTags(extractDefinitionHtml(permit2OkHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(permit2OkHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2.00 USDC 2000000 base units",
  );
  assert.ok(permit2OkHtml.includes("permit.<wbr/>permitted.<wbr/>to_<wbr/>ken"));
});

test("RailMapView SSR flags permit2OpaqueToken when permitted or permit contains any unnamed positional field (R19 P2 #3)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1. Unnamed positional field inside flattened `permit.permitted` alongside named `token` + `amount`
  // 2. Unnamed positional field inside outer `permit` alongside named `permitted`
  // 3. Unnamed positional field inside nested `permit.permitted`
  // 4. Same on `permitWitnessTransferFrom` even with populated `token_in`
  const opaqueCases: readonly {
    readonly id: string;
    readonly abiCall: string;
    readonly withTokenIn?: boolean;
  }[] = [
    {
      id: "flattened-permitted-unnamed",
      abiCall: `Permit2.permitTransferFrom(permit.permitted: {${baseWeth.slice(5)}, token: ${baseUsdc.slice(5)}, amount: 2000000}, transferDetails: {requestedAmount: 2000000})`,
    },
    {
      id: "outer-permit-unnamed",
      abiCall: `Permit2.permitTransferFrom(permit: {${baseWeth.slice(5)}, permitted: {token: ${baseUsdc.slice(5)}, amount: 2000000}}, transferDetails: {requestedAmount: 2000000})`,
    },
    {
      id: "nested-permitted-unnamed",
      abiCall: `Permit2.permitTransferFrom(permit: {permitted: {${baseWeth.slice(5)}, token: ${baseUsdc.slice(5)}, amount: 2000000}, nonce: 1}, transferDetails: {requestedAmount: 2000000})`,
    },
    {
      id: "witness-outer-permit-unnamed-with-token-in",
      abiCall: `Permit2.permitWitnessTransferFrom(permit: {${baseWeth.slice(5)}, permitted: {token: ${baseUsdc.slice(5)}, amount: 2000000}}, transferDetails: {requestedAmount: 2000000})`,
      withTokenIn: true,
    },
  ];

  for (const tc of opaqueCases) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r19-p2-3-${tc.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Permit2 ${tc.id}`,
            kind: "deposit",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: tc.withTokenIn
              ? [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }]
              : [],
            token_out: [],
            abi_call: tc.abiCall,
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
      stripTags(extractDefinitionHtml(html, "permit.<wbr/>permitted.<wbr/>amount")),
      "2000000",
      `expected raw permit.permitted.amount for ${tc.id}`,
    );
    assert.equal(
      stripTags(extractDefinitionHtml(html, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
      "2000000",
      `expected raw transferDetails.requestedAmount for ${tc.id}`,
    );
  }

  // 5. Positive control: fully named `permit` with extra named `nonce`/`deadline` still formats cleanly
  const cleanNamedDag = normalizeRailDag({
    plan_id: "0xrail-r19-p2-3-clean-named",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 fully named permit",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `Permit2.permitTransferFrom(permit: {permitted: {token: ${baseUsdc.slice(5)}, amount: 2000000}, nonce: 1, deadline: 1795876320}, transferDetails: {requestedAmount: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(cleanNamedDag);
  const cleanHtml = renderRailMapHtml(cleanNamedDag);
  assert.equal(
    stripTags(extractDefinitionHtml(cleanHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(cleanHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2.00 USDC 2000000 base units",
  );
});

test("RailMapView SSR validates local indexed outputs against present indexed output slots via resolvePairSlotOutputTokenMeta (R19 P2 #4)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1. Pendle local indexed output: only slot 0 (`amountOut0`) present + `min_amount_out: Base WETH` -> raw
  const nonSlotFloorDag = normalizeRailDag({
    plan_id: "0xrail-r19-p2-4-non-slot-floor",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle local indexed output non-slot floor",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          ],
          min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          abi_call: `PendleRouterV4.swapExactPtForToken(destinationChainId: 1, token0: ${baseUsdc.slice(5)}, amountOut0: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(nonSlotFloorDag);
  assert.equal(stripTags(extractDefinitionHtml(renderRailMapHtml(nonSlotFloorDag), "amount<wbr/>Out0")), "2000000");

  // 2. Unused `token1: WETH` without `amountOut1` must not count as a present output slot -> still raw
  const unusedToken1Dag = normalizeRailDag({
    plan_id: "0xrail-r19-p2-4-unused-token1",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle local indexed output unused token1",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          ],
          min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          abi_call: `PendleRouterV4.swapExactPtForToken(destinationChainId: 1, token0: ${baseUsdc.slice(5)}, token1: ${baseWeth.slice(5)}, amountOut0: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(unusedToken1Dag);
  assert.equal(stripTags(extractDefinitionHtml(renderRailMapHtml(unusedToken1Dag), "amount<wbr/>Out0")), "2000000");

  // 3. Matching `min_amount_out: Base USDC` -> formats cleanly
  const matchingFloorDag = normalizeRailDag({
    plan_id: "0xrail-r19-p2-4-matching-floor",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle local indexed output matching floor",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          ],
          min_amount_out: { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
          abi_call: `PendleRouterV4.swapExactPtForToken(destinationChainId: 1, token0: ${baseUsdc.slice(5)}, amountOut0: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(matchingFloorDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(matchingFloorDag), "amount<wbr/>Out0")),
    "2.00 USDC 2000000 base units",
  );

  // 4. Both `amountOut0` and `amountOut1` present + `min_amount_out: Base WETH` -> BOTH format cleanly
  const bothSlotsDag = normalizeRailDag({
    plan_id: "0xrail-r19-p2-4-both-slots",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle local indexed output both slots present",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          ],
          min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          abi_call: `PendleRouterV4.swapExactPtForToken(destinationChainId: 1, token0: ${baseUsdc.slice(5)}, token1: ${baseWeth.slice(5)}, amountOut0: 2000000, amountOut1: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(bothSlotsDag);
  const bothSlotsHtml = renderRailMapHtml(bothSlotsDag);
  assert.equal(
    stripTags(extractDefinitionHtml(bothSlotsHtml, "amount<wbr/>Out0")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(bothSlotsHtml, "amount<wbr/>Out1")),
    "2.90 WETH 2900000000000000000 wei",
  );

  // 5. Direct symmetry on UniswapV3NFPM.decreaseLiquidity: only `amount0Min` present -> non-slot floor stays raw
  const v3SingleSlotDag = normalizeRailDag({
    plan_id: "0xrail-r19-p2-4-v3-single-slot",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "UniswapV3NFPM decreaseLiquidity single slot",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          ],
          min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          abi_call: `UniswapV3NFPM.decreaseLiquidity(token0: ${baseUsdc.slice(5)}, token1: ${baseWeth.slice(5)}, amount0Min: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(v3SingleSlotDag);
  assert.equal(stripTags(extractDefinitionHtml(renderRailMapHtml(v3SingleSlotDag), "amount0<wbr/>Min")), "2000000");
});

test("RailMapView SSR classifies Beefy CLM deposit/withdraw/withdrawAll indexed slots through pair slot validators (R19 P2 #5)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const mainnetUsdc = "1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";
  const basePt = "8453:0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81";
  const mooAeroClm = "8453:0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41";

  // 1. Beefy CLM deposit: foreign token_in [1:USDC] -> raw; matching [8453:USDC] -> USDC
  for (const contract of ["BeefyClmVault", "BeefyVaultConcLiq", "BeefyVaultV7"] as const) {
    const foreignDepositDag = normalizeRailDag({
      plan_id: `0xrail-r19-p2-5-deposit-foreign-${contract.toLowerCase()}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `${contract}.deposit foreign token_in`,
            kind: "deposit",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: mainnetUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            token_out: [],
            abi_call: `${contract}.deposit(token0: ${baseUsdc.slice(5)}, amount0: 2000000)`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(foreignDepositDag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(foreignDepositDag), "amount0")),
      "2000000",
      `expected raw amount0 for ${contract}.deposit foreign token_in`,
    );

    const matchingDepositDag = normalizeRailDag({
      plan_id: `0xrail-r19-p2-5-deposit-match-${contract.toLowerCase()}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `${contract}.deposit matching token_in`,
            kind: "deposit",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            token_out: [],
            abi_call: `${contract}.deposit(token0: ${baseUsdc.slice(5)}, amount0: 2000000)`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(matchingDepositDag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(matchingDepositDag), "amount0")),
      "2.00 USDC 2000000 base units",
      `expected formatted amount0 for ${contract}.deposit matching token_in`,
    );
  }

  // 2. Beefy CLM withdraw & withdrawAll: non-slot min_amount_out Base USDC -> BOTH raw; matching Base WETH -> BOTH formatted
  for (const contract of ["BeefyClmVault", "BeefyVaultConcLiq", "BeefyVaultV7"] as const) {
    for (const method of ["withdraw", "withdrawAll"] as const) {
      const rawWithdrawDag = normalizeRailDag({
        plan_id: `0xrail-r19-p2-5-${contract.toLowerCase()}-${method.toLowerCase()}-raw`,
        base_currency: "USDC",
        async_strategy: "parallel_pre_async",
        dag: {
          nodes: [
            {
              idx: 0,
              label: `${contract}.${method} non-slot USDC floor`,
              kind: "withdraw",
              chain: "base",
              wave: 0,
              stage: "Transaction",
              state: "ready",
              token_in: [],
              token_out: [
                { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
                { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
                { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
              ],
              min_amount_out: { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
              abi_call: `${contract}.${method}(token0: ${baseWeth.slice(5)}, token1: ${basePt.slice(5)}, minAmount0: 2900000000000000000, minAmount1: 2900000000000000000)`,
            },
          ],
          edges: [],
          atomic_bundles: [],
          async_boundaries: [],
        },
      });
      assert.ok(rawWithdrawDag);
      const rawHtml = renderRailMapHtml(rawWithdrawDag);
      assert.equal(
        stripTags(extractDefinitionHtml(rawHtml, "min<wbr/>Amount0")),
        "2900000000000000000",
        `expected raw minAmount0 for ${contract}.${method}`,
      );
      assert.equal(
        stripTags(extractDefinitionHtml(rawHtml, "min<wbr/>Amount1")),
        "2900000000000000000",
        `expected raw minAmount1 for ${contract}.${method}`,
      );

      const okWithdrawDag = normalizeRailDag({
        plan_id: `0xrail-r19-p2-5-${contract.toLowerCase()}-${method.toLowerCase()}-ok`,
        base_currency: "USDC",
        async_strategy: "parallel_pre_async",
        dag: {
          nodes: [
            {
              idx: 0,
              label: `${contract}.${method} matching WETH floor`,
              kind: "withdraw",
              chain: "base",
              wave: 0,
              stage: "Transaction",
              state: "ready",
              token_in: [],
              token_out: [
                { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
                { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
                { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
              ],
              min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
              abi_call: `${contract}.${method}(token0: ${baseWeth.slice(5)}, token1: ${basePt.slice(5)}, minAmount0: 2900000000000000000, minAmount1: 2900000000000000000)`,
            },
          ],
          edges: [],
          atomic_bundles: [],
          async_boundaries: [],
        },
      });
      assert.ok(okWithdrawDag);
      const okHtml = renderRailMapHtml(okWithdrawDag);
      assert.equal(
        stripTags(extractDefinitionHtml(okHtml, "min<wbr/>Amount0")),
        "2.90 WETH 2900000000000000000 wei",
        `expected WETH minAmount0 for ${contract}.${method}`,
      );
      assert.equal(
        stripTags(extractDefinitionHtml(okHtml, "min<wbr/>Amount1")),
        "2.90 PT-mooAeroCLM 2900000000000000000 wei",
        `expected PT-mooAeroCLM minAmount1 for ${contract}.${method}`,
      );
    }
  }

  // 3. BeefyClmVault.withdraw keeps `shares` single-input while formatting both output slots
  const withdrawWithSharesDag = normalizeRailDag({
    plan_id: "0xrail-r19-p2-5-withdraw-shares-single-input",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "BeefyClmVault withdraw shares + verified token0/token1",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: mooAeroClm, amount_raw: "11428100000000000000", display: "11.4281 mooAeroCLM" }],
          token_out: [
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            { asset: basePt, amount_raw: "2900000000000000000", display: "2.90 PT-mooAeroCLM" },
          ],
          abi_call: `BeefyClmVault.withdraw(shares: 11428100000000000000, token0: ${baseWeth.slice(5)}, token1: ${basePt.slice(5)}, minAmount0: 2900000000000000000, minAmount1: 2900000000000000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(withdrawWithSharesDag);
  const withdrawWithSharesHtml = renderRailMapHtml(withdrawWithSharesDag);
  assert.equal(
    stripTags(extractDefinitionHtml(withdrawWithSharesHtml, "shares")),
    "11.4281 mooAeroCLM 11428100000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(withdrawWithSharesHtml, "min<wbr/>Amount0")),
    "2.90 WETH 2900000000000000000 wei",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(withdrawWithSharesHtml, "min<wbr/>Amount1")),
    "2.90 PT-mooAeroCLM 2900000000000000000 wei",
  );
});

test("RailMapView SSR compacts non-dotted flat token and chain keys in argLookup to catch internal-underscore conflicts (R20 P2 #1)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1. Flat token__out contradicts tuple output.token__out (empty flows on Base) -> raw
  const outConflictDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-1-flat-token-out-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle flat token__out vs tuple output.token__out conflict",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call:
            "PendleRouterV4.swapExactPtForToken(token__out: WETH_BASE, output: {token__out: USDC_BASE, minTokenOut: 2000000})",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(outConflictDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(outConflictDag), "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2000000",
  );

  // 2. Symmetric flat token__in contradicts tuple input.token__in (empty flows on Base) -> raw
  const inConflictDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-1-flat-token-in-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle flat token__in vs tuple input.token__in conflict",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call:
            "PendleRouterV4.addLiquiditySingleToken(token__in: WETH_BASE, input: {token__in: USDC_BASE, netTokenIn: 2000000})",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(inConflictDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(inConflictDag), "input.<wbr/>net<wbr/>Token<wbr/>In")),
    "2000000",
  );

  // 3. Blank flat token__out vs populated tuple output.token__out -> raw (blank-vs-populated preserved)
  const blankConflictDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-1-flat-token-out-blank-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle blank flat token__out vs tuple output.token__out",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call:
            "PendleRouterV4.swapExactPtForToken(token__out: , output: {token__out: USDC_BASE, minTokenOut: 2000000})",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(blankConflictDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(blankConflictDag), "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2000000",
  );

  // 4. Flat destination__chain__id conflict on Across bridge -> raw
  const destChainConflictDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-1-dest-chain-conflict",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Across conflicting destination__chain__id",
          kind: "bridge",
          protocol: "across_v3",
          chain: "mainnet",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `AcrossV3SpokePool.depositV3(destinationChainId: 8453, destination__chain__id: 1, outputToken: ${baseUsdc.slice(5)}, outputAmount: 2000000)`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(destChainConflictDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(destChainConflictDag), "output<wbr/>Amount")),
    "2000000",
  );

  // 5. Agreeing flat token__out + tuple output.token__out formats cleanly; malformed dotted never strips dots
  const agreeDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-1-flat-token-out-agree",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle agreeing flat token__out and tuple output.token__out",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `PendleRouterV4.swapExactPtForToken(token__out: ${baseUsdc.slice(5)}, output: {token__out: USDC_BASE, minTokenOut: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(agreeDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(agreeDag), "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2.00 USDC 2000000 base units",
  );

  // 6. Malformed dotted key output..token__out does not strip dots and never collides with tokenout
  const malformedDotDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-1-malformed-dotted-untouched",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Pendle malformed dotted output..token__out",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: `PendleRouterV4.swapExactPtForToken(output..token__out: ${baseWeth.slice(5)}, output: {minTokenOut: 2000000})`,
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(malformedDotDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(malformedDotDag), "output.<wbr/>min<wbr/>Token<wbr/>Out")),
    "2000000",
  );
});

test("RailMapView SSR recognizes relative dotted permitted.token and permitted.amount inside Permit2 permit tuple (R20 P2 #2)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1. Conflicting relative permitted.token vs nested permitted.to_ken (empty flows) -> BOTH raw
  for (const method of ["permitTransferFrom", "permitWitnessTransferFrom"] as const) {
    const conflictDag = normalizeRailDag({
      plan_id: `0xrail-r20-p2-2-conflict-${method.toLowerCase()}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Permit2 ${method} relative permitted.token vs nested permitted.to_ken`,
            kind: "approve",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [],
            abi_call: `Permit2.${method}(permit: {permitted.token: WETH_BASE, permitted: {to_ken: USDC_BASE, amount: 2000000}}, transferDetails: {requestedAmount: 2000000})`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(conflictDag);
    const conflictHtml = renderRailMapHtml(conflictDag);
    assert.equal(
      stripTags(extractDefinitionHtml(conflictHtml, "permit.<wbr/>permitted.<wbr/>amount")),
      "2000000",
    );
    assert.equal(
      stripTags(extractDefinitionHtml(conflictHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
      "2000000",
    );
  }

  // 2. Valid relative dotted permitted.token + permitted.amount (empty flows) -> BOTH format USDC
  const validDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-2-valid-relative-dotted",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 relative permitted.token and permitted.amount",
          kind: "approve",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call:
            "Permit2.permitTransferFrom(permit: {permitted.token: USDC_BASE, permitted.amount: 2000000}, transferDetails: {requestedAmount: 2000000})",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(validDag);
  const validHtml = renderRailMapHtml(validDag);
  assert.equal(
    stripTags(extractDefinitionHtml(validHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(validHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2.00 USDC 2000000 base units",
  );

  // 3. Same call with contradicting token_in: [Base WETH] -> BOTH stay raw
  const contradictDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-2-contradict-token-in",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 relative permitted.token contradicting token_in WETH",
          kind: "approve",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseWeth, amount_raw: "2000000", display: "in 2000000" }],
          token_out: [],
          abi_call:
            "Permit2.permitTransferFrom(permit: {permitted.token: USDC_BASE, permitted.amount: 2000000}, transferDetails: {requestedAmount: 2000000})",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(contradictDag);
  const contradictHtml = renderRailMapHtml(contradictDag);
  assert.equal(
    stripTags(extractDefinitionHtml(contradictHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(contradictHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2000000",
  );

  // 4. Blank relative permitted.token with token_in: [Base USDC] -> opaque token, BOTH stay raw
  const blankTokenDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-2-blank-relative-token",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 blank relative permitted.token stays opaque",
          kind: "approve",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call:
            "Permit2.permitTransferFrom(permit: {permitted.token: , permitted.amount: 2000000}, transferDetails: {requestedAmount: 2000000})",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(blankTokenDag);
  const blankTokenHtml = renderRailMapHtml(blankTokenDag);
  assert.equal(
    stripTags(extractDefinitionHtml(blankTokenHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(blankTokenHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2000000",
  );

  // 5. Malformed relative permitted..token does not extract token -> opaque, BOTH stay raw
  const malformedRelDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-2-malformed-relative-token",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 malformed relative permitted..token stays opaque",
          kind: "approve",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call:
            "Permit2.permitTransferFrom(permit: {permitted..token: USDC_BASE, permitted.amount: 2000000}, transferDetails: {requestedAmount: 2000000})",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(malformedRelDag);
  const malformedRelHtml = renderRailMapHtml(malformedRelDag);
  assert.equal(
    stripTags(extractDefinitionHtml(malformedRelHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(malformedRelHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2000000",
  );
});

test("RailMapView SSR preserves empty top-level comma entries in parseTupleFields so Permit2 fails closed (R20 P2 #3)", () => {
  const emptyCommaCalls = [
    {
      id: "middle-empty",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted: {token: USDC_BASE, , amount: 2000000}, transferDetails: {requestedAmount: 2000000})",
    },
    {
      id: "trailing-comma",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted: {token: USDC_BASE, amount: 2000000, }, transferDetails: {requestedAmount: 2000000})",
    },
    {
      id: "leading-comma",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted: {, token: USDC_BASE, amount: 2000000}, transferDetails: {requestedAmount: 2000000})",
    },
    {
      id: "outer-permit-trailing-comma",
      abiCall:
        "Permit2.permitTransferFrom(permit: {permitted: {token: USDC_BASE, amount: 2000000}, }, transferDetails: {requestedAmount: 2000000})",
    },
  ];

  for (const probe of emptyCommaCalls) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r20-p2-3-${probe.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Permit2 empty tuple comma entry (${probe.id})`,
            kind: "approve",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [],
            abi_call: probe.abiCall,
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
      stripTags(extractDefinitionHtml(html, "permit.<wbr/>permitted.<wbr/>amount")),
      "2000000",
      `expected raw permit.permitted.amount for ${probe.id}`,
    );
    assert.equal(
      stripTags(extractDefinitionHtml(html, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
      "2000000",
      `expected raw transferDetails.requestedAmount for ${probe.id}`,
    );
  }

  // Positive sanity check: valid tuple without empty comma entries still formats USDC
  const cleanDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-3-clean-tuple",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 clean flattened permit.permitted",
          kind: "approve",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call:
            "Permit2.permitTransferFrom(permit.permitted: {token: USDC_BASE, amount: 2000000}, transferDetails: {requestedAmount: 2000000})",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(cleanDag);
  const cleanHtml = renderRailMapHtml(cleanDag);
  assert.equal(
    stripTags(extractDefinitionHtml(cleanHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(cleanHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2.00 USDC 2000000 base units",
  );
});

test("RailMapView SSR requires unsigned decimal values before corroborating output-floor slots (R20 P2 #4)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1-3. Pendle local indexed output with amountOut1: ... (raw), blank (raw), and 0 (formatted USDC)
  const pendleCases = [
    { id: "ellipsis", amountOut1: "...", expected: "2000000" },
    { id: "blank", amountOut1: "", expected: "2000000" },
    { id: "zero", amountOut1: "0", expected: "2.00 USDC 2000000 base units" },
  ] as const;

  for (const c of pendleCases) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r20-p2-4-pendle-${c.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Pendle local indexed output amountOut1=${c.id}`,
            kind: "convex_swap",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [
              { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
              { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            ],
            min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            abi_call: `PendleRouterV4.swapExactPtForToken(destinationChainId: 1, token0: USDC_BASE, amountOut0: 2000000, token1: WETH_BASE, amountOut1: ${c.amountOut1})`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(dag), "amount<wbr/>Out0")),
      c.expected,
      `unexpected amountOut0 for Pendle amountOut1=${c.id}`,
    );
  }

  // 4. Symmetric V2 removeLiquidity: amountBMin: ... -> amountAMin raw; amountBMin: 0 -> formatted USDC
  for (const c of [
    { id: "ellipsis", amountBMin: "...", expected: "2000000" },
    { id: "blank", amountBMin: "", expected: "2000000" },
    { id: "zero", amountBMin: "0", expected: "2.00 USDC 2000000 base units" },
  ] as const) {
    const v2Dag = normalizeRailDag({
      plan_id: `0xrail-r20-p2-4-v2-pair-${c.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `UniswapV2Router02 removeLiquidity amountBMin=${c.id}`,
            kind: "withdraw",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [
              { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
              { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            ],
            min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            abi_call: `UniswapV2Router02.removeLiquidity(tokenA: USDC_BASE, tokenB: WETH_BASE, amountAMin: 2000000, amountBMin: ${c.amountBMin})`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(v2Dag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(v2Dag), "amount<wbr/>AMin")),
      c.expected,
      `unexpected amountAMin for V2 removeLiquidity amountBMin=${c.id}`,
    );
  }

  // 5. Symmetric V2 removeLiquidityETH: amountETHMin: ... -> amountTokenMin raw; amountETHMin: 0 -> formatted USDC
  for (const c of [
    { id: "ellipsis", amountEthMin: "...", expected: "2000000" },
    { id: "zero", amountEthMin: "0", expected: "2.00 USDC 2000000 base units" },
  ] as const) {
    const v2EthDag = normalizeRailDag({
      plan_id: `0xrail-r20-p2-4-v2-eth-${c.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `UniswapV2Router02 removeLiquidityETH amountETHMin=${c.id}`,
            kind: "withdraw",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [
              { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
              { asset: "8453:native", amount_raw: "1500000000000000000", display: "1.50 ETH" },
            ],
            min_amount_out: { asset: "8453:native", amount_raw: "1500000000000000000", display: "1.50 ETH" },
            abi_call: `UniswapV2Router02.removeLiquidityETH(token: USDC_BASE, amountTokenMin: 2000000, amountETHMin: ${c.amountEthMin})`,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(v2EthDag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(v2EthDag), "amount<wbr/>Token<wbr/>Min")),
      c.expected,
      `unexpected amountTokenMin for V2 removeLiquidityETH amountETHMin=${c.id}`,
    );
  }
});

test("RailMapView SSR normalizes allowlisted dotted tuple leaf keys in both slot scan and formatting while rejecting malformed or unlisted keys (R20 P2 #5)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1. Base UniswapV3NFPM.decreaseLiquidity with mixed flat dotted params.amount1Min + tuple params: {amount0Min} -> BOTH format cleanly
  const v3MixedDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-5-v3-mixed-dotted-params",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "UniswapV3NFPM decreaseLiquidity mixed dotted params.amount1Min and tuple params",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          ],
          min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          abi_call:
            "UniswapV3NFPM.decreaseLiquidity(token0: USDC_BASE, token1: WETH_BASE, params.amount1Min: 2900000000000000000, params: {amount0Min: 2000000})",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(v3MixedDag);
  const v3MixedHtml = renderRailMapHtml(v3MixedDag);
  assert.equal(
    stripTags(extractDefinitionHtml(v3MixedHtml, "params.<wbr/>amount0<wbr/>Min")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(v3MixedHtml, "params.<wbr/>amount1<wbr/>Min")),
    "2.90 WETH 2900000000000000000 wei",
  );

  // 2. Malformed params..amount1Min stays raw AND does not corroborate Base WETH floor for params.amount0Min
  const malformedDotDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-5-malformed-dotted-params",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "UniswapV3NFPM decreaseLiquidity malformed params..amount1Min",
          kind: "withdraw",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [
            { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
            { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          ],
          min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
          abi_call:
            "UniswapV3NFPM.decreaseLiquidity(token0: USDC_BASE, token1: WETH_BASE, params..amount1Min: 2900000000000000000, params: {amount0Min: 2000000})",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(malformedDotDag);
  const malformedDotHtml = renderRailMapHtml(malformedDotDag);
  assert.equal(
    stripTags(extractDefinitionHtml(malformedDotHtml, "params.<wbr/>.<wbr/>amount1<wbr/>Min")),
    "2900000000000000000",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(malformedDotHtml, "params.<wbr/>amount0<wbr/>Min")),
    "2000000",
  );

  // 3. Unlisted contract CustomVault.addLiquidity(params.minBptAmountOut: ...) stays strictly raw
  const unlistedVaultDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-5-unlisted-custom-vault",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "CustomVault unlisted dotted params.minBptAmountOut",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: baseWeth, amount_raw: "1500000000000000000", display: "1.50 WETH" }],
          abi_call: "CustomVault.addLiquidity(params.minBptAmountOut: 1500000000000000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(unlistedVaultDag);
  assert.equal(
    stripTags(
      extractDefinitionHtml(renderRailMapHtml(unlistedVaultDag), "params.<wbr/>min<wbr/>Bpt<wbr/>Amount<wbr/>Out"),
    ),
    "1500000000000000000",
  );

  // 4. Flat 3-segment Permit2 permit.permitted.amount & 2-segment transferDetails.requestedAmount format on Permit2, stay raw on CustomVault
  const flatPermit2Dag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-5-flat-permit2-dotted",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 flat dotted permit.permitted.amount and transferDetails.requestedAmount",
          kind: "approve",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call:
            "Permit2.permitTransferFrom(permit.permitted.token: USDC_BASE, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(flatPermit2Dag);
  const flatPermit2Html = renderRailMapHtml(flatPermit2Dag);
  assert.equal(
    stripTags(extractDefinitionHtml(flatPermit2Html, "permit.<wbr/>permitted.<wbr/>amount")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(flatPermit2Html, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2.00 USDC 2000000 base units",
  );

  const unlistedPermitDag = normalizeRailDag({
    plan_id: "0xrail-r20-p2-5-unlisted-permit-dotted",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "CustomVault ignores permit.permitted.amount",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call:
            "CustomVault.deposit(permit.permitted.token: USDC_BASE, permit.permitted.amount: 2000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(unlistedPermitDag);
  assert.equal(
    stripTags(
      extractDefinitionHtml(renderRailMapHtml(unlistedPermitDag), "permit.<wbr/>permitted.<wbr/>amount"),
    ),
    "2000000",
  );
});

test("RailMapView SSR tracks flattened Permit2 permit.* args and requires non-blank canonical token without malformed permit.* keys (R21 P2 #1)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

  // 1-4. Blank token, omitted token, malformed permit.permitted..token alone, and malformed sibling alongside valid token -> all fail closed to raw
  const failClosedCases = [
    {
      id: "blank-token",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted.token: , permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "omitted-token",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "malformed-double-dot-only",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted..token: WETH_BASE, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "malformed-double-dot-sibling",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted.token: USDC_BASE, permit.permitted..token: WETH_BASE, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "malformed-permit-double-dot",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted.token: USDC_BASE, permit..token: WETH_BASE, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "malformed-trailing-dot",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted.token: USDC_BASE, permit.permitted.token.: WETH_BASE, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "witness-blank-token",
      abiCall:
        "Permit2.permitWitnessTransferFrom(permit.permitted.token: , permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "nested-permit-malformed-dotted-field",
      abiCall:
        "Permit2.permitTransferFrom(permit: {permitted.token: USDC_BASE, permitted..token: WETH_BASE, permitted.amount: 2000000}, transferDetails.requestedAmount: 2000000)",
    },
  ] as const;

  for (const c of failClosedCases) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r21-p2-1-${c.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Permit2 flattened permit.* fail-closed (${c.id})`,
            kind: "approve",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            token_out: [],
            abi_call: c.abiCall,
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
      stripTags(extractDefinitionHtml(html, "permit.<wbr/>permitted.<wbr/>amount")),
      "2000000",
      `expected raw permit.permitted.amount for ${c.id}`,
    );
    assert.equal(
      stripTags(extractDefinitionHtml(html, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
      "2000000",
      `expected raw transferDetails.requestedAmount for ${c.id}`,
    );
  }

  // 5. Structured-input fallback preserved when NO permit or permit.* arg is supplied at all
  const transferDetailsOnlyDag = normalizeRailDag({
    plan_id: "0xrail-r21-p2-1-transfer-details-only",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 transferDetails-only fallback",
          kind: "approve",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: "Permit2.permitTransferFrom(transferDetails: {requestedAmount: 2000000})",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(transferDetailsOnlyDag);
  assert.equal(
    stripTags(
      extractDefinitionHtml(
        renderRailMapHtml(transferDetailsOnlyDag),
        "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount",
      ),
    ),
    "2.00 USDC 2000000 base units",
  );

  // 6. Clean flattened permit.permitted.token + permit.permitted.amount + transferDetails.requestedAmount still formats both
  const cleanFlatDag = normalizeRailDag({
    plan_id: "0xrail-r21-p2-1-clean-flat",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 clean flattened permit.permitted.token",
          kind: "approve",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call:
            "Permit2.permitTransferFrom(permit.permitted.token: USDC_BASE, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(cleanFlatDag);
  const cleanFlatHtml = renderRailMapHtml(cleanFlatDag);
  assert.equal(
    stripTags(extractDefinitionHtml(cleanFlatHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(cleanFlatHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2.00 USDC 2000000 base units",
  );

  // 7. Clean permit.permitted tuple + extra permit.nonce sibling still formats both
  const tupleWithNonceDag = normalizeRailDag({
    plan_id: "0xrail-r21-p2-1-tuple-with-nonce",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 permit.permitted tuple with permit.nonce sibling",
          kind: "approve",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call:
            "Permit2.permitTransferFrom(permit.permitted: {token: USDC_BASE, amount: 2000000}, permit.nonce: 1, transferDetails.requestedAmount: 2000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(tupleWithNonceDag);
  const tupleWithNonceHtml = renderRailMapHtml(tupleWithNonceDag);
  assert.equal(
    stripTags(extractDefinitionHtml(tupleWithNonceHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(tupleWithNonceHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2.00 USDC 2000000 base units",
  );
});

test("RailMapView SSR groups output amount aliases per normalized field and requires all aliases to be valid and numerically equal before corroborating a floor (R21 P2 #2)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const baseWeth = "8453:0x4200000000000000000000000000000000000006";

  // 1-4. UniswapV3NFPM.decreaseLiquidity alias corroboration checks
  const v3Cases = [
    {
      id: "elided-alias",
      abiCall:
        "UniswapV3NFPM.decreaseLiquidity(token0: USDC_BASE, token1: WETH_BASE, params.amount0Min: 2000000, params.amount1Min: 0, _params.amount_1_min: ...)",
      expected: "2000000",
    },
    {
      id: "conflicting-alias",
      abiCall:
        "UniswapV3NFPM.decreaseLiquidity(token0: USDC_BASE, token1: WETH_BASE, params.amount0Min: 2000000, params.amount1Min: 0, _params.amount_1_min: 2900000000000000000)",
      expected: "2000000",
    },
    {
      id: "agreeing-alias-leading-zeros",
      abiCall:
        "UniswapV3NFPM.decreaseLiquidity(token0: USDC_BASE, token1: WETH_BASE, params.amount0Min: 2000000, params.amount1Min: 0, _params.amount_1_min: 00)",
      expected: "2.00 USDC 2000000 base units",
    },
    {
      id: "single-zero",
      abiCall:
        "UniswapV3NFPM.decreaseLiquidity(token0: USDC_BASE, token1: WETH_BASE, params.amount0Min: 2000000, params.amount1Min: 0)",
      expected: "2.00 USDC 2000000 base units",
    },
    {
      id: "mixed-tuple-and-conflicting-flat-alias",
      abiCall:
        "UniswapV3NFPM.decreaseLiquidity(token0: USDC_BASE, token1: WETH_BASE, params: {amount0Min: 2000000, amount1Min: 0}, _params.amount_1_min: 2900000000000000000)",
      expected: "2000000",
    },
  ] as const;

  for (const c of v3Cases) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r21-p2-2-v3-${c.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `UniswapV3NFPM decreaseLiquidity (${c.id})`,
            kind: "withdraw",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [
              { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
              { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            ],
            min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            abi_call: c.abiCall,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(dag), "params.<wbr/>amount0<wbr/>Min")),
      c.expected,
      `unexpected params.amount0Min for V3 ${c.id}`,
    );
  }

  // 5. Symmetric V2 UniswapV2Router02.removeLiquidity conflicting / agreeing aliases
  for (const c of [
    {
      id: "conflicting",
      abiCall:
        "UniswapV2Router02.removeLiquidity(tokenA: USDC_BASE, tokenB: WETH_BASE, amountAMin: 2000000, amountBMin: 0, amount_b_min: 2900000000000000000)",
      expected: "2000000",
    },
    {
      id: "agreeing",
      abiCall:
        "UniswapV2Router02.removeLiquidity(tokenA: USDC_BASE, tokenB: WETH_BASE, amountAMin: 2000000, amountBMin: 0, amount_b_min: 00)",
      expected: "2.00 USDC 2000000 base units",
    },
  ] as const) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r21-p2-2-v2-${c.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `UniswapV2Router02 removeLiquidity (${c.id})`,
            kind: "withdraw",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [
              { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
              { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            ],
            min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            abi_call: c.abiCall,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(dag), "amount<wbr/>AMin")),
      c.expected,
      `unexpected amountAMin for V2 removeLiquidity ${c.id}`,
    );
  }

  // 6. Symmetric PendleRouterV4.swapExactPtForToken elided / agreeing aliases
  for (const c of [
    {
      id: "elided",
      abiCall:
        "PendleRouterV4.swapExactPtForToken(destinationChainId: 1, token0: USDC_BASE, amountOut0: 2000000, token1: WETH_BASE, amountOut1: 0, amount_out_1: ...)",
      expected: "2000000",
    },
    {
      id: "agreeing",
      abiCall:
        "PendleRouterV4.swapExactPtForToken(destinationChainId: 1, token0: USDC_BASE, amountOut0: 2000000, token1: WETH_BASE, amountOut1: 0, amount_out_1: 00)",
      expected: "2.00 USDC 2000000 base units",
    },
  ] as const) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r21-p2-2-pendle-${c.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `PendleRouterV4 swapExactPtForToken (${c.id})`,
            kind: "convex_swap",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [
              { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
              { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            ],
            min_amount_out: { asset: baseWeth, amount_raw: "2900000000000000000", display: "2.90 WETH" },
            abi_call: c.abiCall,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(dag), "amount<wbr/>Out0")),
      c.expected,
      `unexpected amountOut0 for Pendle ${c.id}`,
    );
  }

  // 7. Symmetric V2 UniswapV2Router02.removeLiquidityETH conflicting / agreeing aliases
  for (const c of [
    {
      id: "conflicting",
      abiCall:
        "UniswapV2Router02.removeLiquidityETH(token: USDC_BASE, amountTokenMin: 2000000, amountETHMin: 0, amount_eth_min: 1500000000000000000)",
      expected: "2000000",
    },
    {
      id: "elided",
      abiCall:
        "UniswapV2Router02.removeLiquidityETH(token: USDC_BASE, amountTokenMin: 2000000, amountETHMin: 0, amount_eth_min: ...)",
      expected: "2000000",
    },
    {
      id: "agreeing",
      abiCall:
        "UniswapV2Router02.removeLiquidityETH(token: USDC_BASE, amountTokenMin: 2000000, amountETHMin: 0, amount_eth_min: 00)",
      expected: "2.00 USDC 2000000 base units",
    },
  ] as const) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r21-p2-2-v2-eth-${c.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `UniswapV2Router02 removeLiquidityETH (${c.id})`,
            kind: "withdraw",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [],
            token_out: [
              { asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" },
              { asset: "8453:native", amount_raw: "1500000000000000000", display: "1.50 ETH" },
            ],
            min_amount_out: { asset: "8453:native", amount_raw: "1500000000000000000", display: "1.50 ETH" },
            abi_call: c.abiCall,
          },
        ],
        edges: [],
        atomic_bundles: [],
        async_boundaries: [],
      },
    });
    assert.ok(dag);
    assert.equal(
      stripTags(extractDefinitionHtml(renderRailMapHtml(dag), "amount<wbr/>Token<wbr/>Min")),
      c.expected,
      `unexpected amountTokenMin for V2 removeLiquidityETH ${c.id}`,
    );
  }
});

test("RailMapView SSR marks malformed dotted keys inside expandPermit2Permitted opaque so Permit2 amounts stay raw (R22 P2 #1)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

  const failClosedCases = [
    {
      id: "flat-permitted-trailing-dot",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted: {token: USDC_BASE, token.: WETH_BASE, amount: 2000000}, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "nested-permit-permitted-trailing-dot",
      abiCall:
        "Permit2.permitTransferFrom(permit: {permitted: {token: USDC_BASE, token.: WETH_BASE, amount: 2000000}}, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "witness-permitted-double-dot",
      abiCall:
        "Permit2.permitWitnessTransferFrom(permit.permitted: {token: USDC_BASE, token..alt: WETH_BASE, amount: 2000000}, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "nested-permit-permitted-ellipsis-dots",
      abiCall:
        "Permit2.permitTransferFrom(permit: {permitted: {token: USDC_BASE, token...: WETH_BASE, amount: 2000000}}, transferDetails.requestedAmount: 2000000)",
    },
  ] as const;

  for (const c of failClosedCases) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r22-p2-1-${c.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Permit2 malformed dotted key in permitted (${c.id})`,
            kind: "approve",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            token_out: [],
            abi_call: c.abiCall,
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
      stripTags(extractDefinitionHtml(html, "permit.<wbr/>permitted.<wbr/>amount")),
      "2000000",
      `expected raw permit.permitted.amount for ${c.id}`,
    );
    assert.equal(
      stripTags(extractDefinitionHtml(html, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
      "2000000",
      `expected raw transferDetails.requestedAmount for ${c.id}`,
    );
  }
});

test("RailMapView SSR parses abiCall before tidyEllipsis, flags unnamed permit.* args at any position, and preserves ellipsis typography (R22 P2 #2)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

  // 1-4. ASCII triple-dot and literal Unicode ellipsis permit.* siblings at argIdx > 0 fail closed to raw
  const failClosedCases = [
    {
      id: "ascii-ellipsis-key-arg1",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted.token: USDC_BASE, permit.permitted...token: WETH_BASE, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "unicode-ellipsis-key-arg1",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted.token: USDC_BASE, permit.permitted…token: WETH_BASE, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "unicode-ellipsis-after-permit-arg1",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted.token: USDC_BASE, permit…token: WETH_BASE, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "witness-unicode-ellipsis-key-arg1",
      abiCall:
        "Permit2.permitWitnessTransferFrom(permit.permitted.token: USDC_BASE, _permit.permitted…token: WETH_BASE, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
  ] as const;

  for (const c of failClosedCases) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r22-p2-2-${c.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Permit2 ellipsis permit key (${c.id})`,
            kind: "approve",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            token_out: [],
            abi_call: c.abiCall,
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
      stripTags(extractDefinitionHtml(html, "permit.<wbr/>permitted.<wbr/>amount")),
      "2000000",
      `expected raw permit.permitted.amount for ${c.id}`,
    );
    assert.equal(
      stripTags(extractDefinitionHtml(html, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
      "2000000",
      `expected raw transferDetails.requestedAmount for ${c.id}`,
    );
    if (c.id === "ascii-ellipsis-key-arg1") {
      // Term key still renders with true Unicode ellipsis typography
      assert.equal(
        stripTags(extractDefinitionHtml(html, "permit.<wbr/>permitted…token")),
        "WETH_BASE",
      );
    }
  }

  // 5. Render-time tidyEllipsis preserves typography across rawOnly fields, plain args, fn name, and unparseable fallback
  const typographyDag = normalizeRailDag({
    plan_id: "0xrail-r22-p2-2-typography",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 elided address typography",
          kind: "approve",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call:
            "Permit2.permitTransferFrom(permit: {permitted: {token: USDC_BASE, amount: 2000000}, owner: 0x7a93...2A38}, 0xabcd...ef01, transferDetails.requestedAmount: 2000000)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(typographyDag);
  const typographyHtml = renderRailMapHtml(typographyDag);
  assert.equal(
    stripTags(extractDefinitionHtml(typographyHtml, "permit.<wbr/>owner")),
    "0x7a93…2A38",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(typographyHtml, "Argument 4")),
    "0xabcd…ef01",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(typographyHtml, "permit.<wbr/>permitted.<wbr/>amount")),
    "2.00 USDC 2000000 base units",
  );
  assert.equal(
    stripTags(extractDefinitionHtml(typographyHtml, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
    "2.00 USDC 2000000 base units",
  );

  // 6. Unparseable call fallback and elided fn head preserve tidyEllipsis typography
  const unparseableDag = normalizeRailDag({
    plan_id: "0xrail-r22-p2-2-unparseable-ellipsis",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Unparseable abiCall ellipsis",
          kind: "approve",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          abi_call: "raw_call...0x7a93...2A38",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(unparseableDag);
  assert.equal(
    stripTags(extractDefinitionHtml(renderRailMapHtml(unparseableDag), "Function")),
    "raw_call…0x7a93…2A38",
  );
});

test("RailMapView SSR flags unnamed Permit2 permit arguments without '=' or ':' at any position while leaving non-permit trailing args unaffected (R23 P2)", () => {
  const baseUsdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

  const failClosedCases = [
    {
      id: "unicode-ellipsis-no-colon",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted.token: USDC_BASE, permit.permitted…token WETH_BASE, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "ascii-triple-dot-no-colon",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted.token: USDC_BASE, permit.permitted...token WETH_BASE, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "space-separated-permit",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted.token: USDC_BASE, permit WETH_BASE, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "bracketed-permit",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted.token: USDC_BASE, permit[0] WETH_BASE, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
    {
      id: "braced-permit",
      abiCall:
        "Permit2.permitTransferFrom(permit.permitted.token: USDC_BASE, permit{token: WETH_BASE}, permit.permitted.amount: 2000000, transferDetails.requestedAmount: 2000000)",
    },
  ] as const;

  for (const c of failClosedCases) {
    const dag = normalizeRailDag({
      plan_id: `0xrail-r23-p2-${c.id}`,
      base_currency: "USDC",
      async_strategy: "parallel_pre_async",
      dag: {
        nodes: [
          {
            idx: 0,
            label: `Permit2 unnamed permit arg without separator (${c.id})`,
            kind: "approve",
            chain: "base",
            wave: 0,
            stage: "Transaction",
            state: "ready",
            token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
            token_out: [],
            abi_call: c.abiCall,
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
      stripTags(extractDefinitionHtml(html, "permit.<wbr/>permitted.<wbr/>amount")),
      "2000000",
      `expected raw permit.permitted.amount for ${c.id}`,
    );
    assert.equal(
      stripTags(extractDefinitionHtml(html, "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount")),
      "2000000",
      `expected raw transferDetails.requestedAmount for ${c.id}`,
    );
  }

  // Control: trailing unnamed non-permit signature arg without any permit arg still formats transferDetails.requestedAmount
  const controlDag = normalizeRailDag({
    plan_id: "0xrail-r23-p2-control-trailing-sig",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "Permit2 transferDetails with trailing unnamed signature",
          kind: "approve",
          chain: "base",
          wave: 0,
          stage: "Transaction",
          state: "ready",
          token_in: [{ asset: baseUsdc, amount_raw: "2000000", display: "2.00 USDC" }],
          token_out: [],
          abi_call: "Permit2.permitTransferFrom(transferDetails: {requestedAmount: 2000000}, 0xdeadbeef)",
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });
  assert.ok(controlDag);
  assert.equal(
    stripTags(
      extractDefinitionHtml(renderRailMapHtml(controlDag), "transfer<wbr/>Details.<wbr/>requested<wbr/>Amount"),
    ),
    "2.00 USDC 2000000 base units",
  );
});
