import assert from "node:assert/strict";
import test from "node:test";
import { assetLabelFromId, formatExactDecimalWithGrouping, formatTokenQtyFromRaw, normalizeRailDag, normalizeAnalyzeResponse, normalizeLatestReviewResponse, normalizePortfolioResponse } from "./adapters";
import { formatDecimalString, scaleRawToDecimalString } from "../format/amount";

test("normalizeRailDag preserves exact lossless Ex 14 swap min_amount_out without rounding or fabricating tokenOut", () => {
  const dag = normalizeRailDag({
    plan_id: "0xex14",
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
          token_in: [
            {
              asset: "1:0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599",
              amount_raw: "13965668",
              display: "in 13965668",
            },
          ],
          token_out: [],
          min_amount_out: {
            asset: "1:native",
            amount_raw: "5000000203156720707",
            display: "min_out 5000000203156720707",
          },
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });

  assert.ok(dag, "expected normalized RailDagData");
  assert.equal(dag.nodes.length, 1);
  const swapNode = dag.nodes[0];
  assert.ok(swapNode);
  assert.equal(swapNode.tokenIn, "0.1397 WBTC");
  assert.equal(swapNode.tokenOut, null);
  assert.equal(swapNode.minAmountOut, "min 5.000000203156720707 ETH");
  assert.equal(swapNode.minAmountOutRaw, "5000000203156720707");
  assert.equal(swapNode.minAmountOutAsset, "1:native");
});

test("normalizeRailDag formats canonical 4-chain assets accurately and falls back to raw for unknown ERC-20s", () => {
  const arbUsdc = "42161:0xaf88d065e77c8cC2239327C5EDb3A432268e5831";
  const unknownErc20 = "42161:0x1111111111111111111111111111111111111111";
  const opUsdt = "10:0x94b008aA00579c1307B0EF2c499aD98a8ce58e58";
  const wrongChainArbUsdc = "1:0xaf88d065e77c8cC2239327C5EDb3A432268e5831";
  const dag = normalizeRailDag({
    plan_id: "0xassets",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "swap.arb_usdc",
          kind: "convex_swap",
          chain: "arbitrum",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: { asset: arbUsdc, amount_raw: "2900000000", display: "min_out 2900000000" },
        },
        {
          idx: 1,
          label: "swap.unknown_erc20",
          kind: "convex_swap",
          chain: "arbitrum",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [{ asset: unknownErc20, amount_raw: "4200000", display: "in 4200000" }],
          token_out: [],
          min_amount_out: { asset: unknownErc20, amount_raw: "2900000000", display: "min_out 2900000000" },
        },
        {
          idx: 2,
          label: "swap.op_usdt",
          kind: "convex_swap",
          chain: "optimism",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: { asset: opUsdt, amount_raw: "1500250000", display: "min_out 1500250000" },
        },
        {
          idx: 3,
          label: "swap.wrong_chain_address",
          kind: "convex_swap",
          chain: "mainnet",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: { asset: wrongChainArbUsdc, amount_raw: "2900000000", display: "min_out 2900000000" },
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });

  assert.ok(dag);
  assert.equal(dag.nodes[0]?.minAmountOut, "min 2,900 USDC");
  assert.equal(dag.nodes[0]?.minAmountOutRaw, "2900000000");
  assert.equal(dag.nodes[0]?.minAmountOutAsset, arbUsdc);
  assert.equal(dag.nodes[0]?.tokenOut, null);

  assert.equal(dag.nodes[1]?.tokenIn, "4200000 raw 0x1111…1111");
  assert.equal(dag.nodes[1]?.minAmountOut, "min 2900000000 raw 0x1111…1111");
  assert.equal(dag.nodes[1]?.minAmountOutRaw, "2900000000");
  assert.equal(dag.nodes[1]?.minAmountOutAsset, unknownErc20);
  assert.equal(dag.nodes[1]?.tokenOut, null);

  assert.equal(dag.nodes[2]?.minAmountOut, "min 1,500.25 USDT");
  assert.equal(dag.nodes[3]?.minAmountOut, "min 2900000000 raw 0xaf88…5831");
});

test("normalizeRailDag never fabricates swap tokenOut from single or split downstream outgoing edges", () => {
  const usdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const weth = "8453:0x4200000000000000000000000000000000000006";
  const dag = normalizeRailDag({
    plan_id: "0xroutefill-split",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "route_fill:q0:leg0:uniswap_v3",
          kind: "convex_swap",
          chain: "base",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [{ asset: weth, amount_raw: "1000000000000000000", display: "in 1000000000000000000" }],
          token_out: [],
          min_amount_out: { asset: usdc, amount_raw: "2900000000", display: "min_out 2900000000" },
        },
        {
          idx: 1,
          label: "deposit.consumer_a",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: null,
        },
        {
          idx: 2,
          label: "deposit.consumer_b",
          kind: "deposit",
          chain: "base",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: null,
        },
      ],
      edges: [
        {
          from: 0,
          to: 1,
          kind: "token_flow",
          asset: usdc,
          amount_raw: "1000000000",
        },
        {
          from: 0,
          to: 2,
          kind: "token_flow",
          asset: usdc,
          amount_raw: "1900000000",
        },
      ],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });

  assert.ok(dag, "expected normalized RailDagData");
  const swapNode = dag.nodes[0];
  assert.ok(swapNode);
  assert.equal(swapNode.tokenOut, null);
  assert.equal(swapNode.minAmountOut, "min 2,900 USDC");
  assert.equal(swapNode.minAmountOutRaw, "2900000000");
  assert.equal(swapNode.minAmountOutAsset, usdc);
  assert.equal(dag.nodes[1]?.tokenIn, "1,000.00 USDC");
  assert.equal(dag.nodes[2]?.tokenIn, "1,900.00 USDC");
});

test("normalizeRailDag keeps outgoingEdge fallback for nodes without min_amount_out", () => {
  const usdc = "42161:0xaf88d065e77c8cC2239327C5EDb3A432268e5831";
  const dag = normalizeRailDag({
    plan_id: "0xwithdraw-edge",
    base_currency: "USDC",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "withdraw.aave_usdc",
          kind: "withdraw",
          chain: "arbitrum",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: null,
        },
        {
          idx: 1,
          label: "deposit.vault",
          kind: "deposit",
          chain: "arbitrum",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: null,
        },
      ],
      edges: [
        {
          from: 0,
          to: 1,
          kind: "token_flow",
          asset: usdc,
          amount_raw: "2900000000",
        },
      ],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });

  assert.ok(dag);
  assert.equal(dag.nodes[0]?.minAmountOut, null);
  assert.equal(dag.nodes[0]?.minAmountOutRaw, null);
  assert.equal(dag.nodes[0]?.minAmountOutAsset, null);
  assert.equal(dag.nodes[0]?.tokenOut, "2,900.00 USDC");
  assert.deepEqual(dag.nodes[0]?.explicitTokenInAssets, []);
  assert.deepEqual(dag.nodes[0]?.explicitTokenOutAssets, []);
  assert.equal(dag.nodes[1]?.tokenIn, "2,900.00 USDC");
  assert.deepEqual(dag.nodes[1]?.explicitTokenInAssets, []);
  assert.deepEqual(dag.nodes[1]?.explicitTokenOutAssets, []);
});

test("normalizeRailDag preserves distinct tokenOut and minAmountOut, tiny, display-only, and full-width 2^128 floors", () => {
  const twoTo128 = "340282366920938463463374607431768211456";
  assert.equal(
    formatExactDecimalWithGrouping(twoTo128, 18),
    "340,282,366,920,938,463,463.374607431768211456",
  );
  assert.equal(formatExactDecimalWithGrouping("2900000000", 6), "2,900");
  assert.equal(formatExactDecimalWithGrouping("5000000203156720707", 18), "5.000000203156720707");

  const dag = normalizeRailDag({
    plan_id: "0xfloors",
    base_currency: "WETH",
    async_strategy: "parallel_pre_async",
    dag: {
      nodes: [
        {
          idx: 0,
          label: "swap.with_estimate",
          kind: "convex_swap",
          chain: "mainnet",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [],
          token_out: [{ asset: "1:native", amount_raw: "5021220047898076847", display: "out 5021220047898076847" }],
          min_amount_out: { asset: "1:native", amount_raw: "5000000203156720707", display: "min_out 5000000203156720707" },
        },
        {
          idx: 1,
          label: "swap.tiny_floor",
          kind: "convex_swap",
          chain: "mainnet",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: { asset: "1:native", amount_raw: "358711408500", display: "min_out 358711408500" },
        },
        {
          idx: 2,
          label: "swap.display_only",
          kind: "convex_swap",
          chain: "mainnet",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: { asset: "1:native", amount_raw: "", display: "5.00 ETH" },
        },
        {
          idx: 3,
          label: "swap.u128_floor",
          kind: "convex_swap",
          chain: "mainnet",
          wave: 0,
          stage: "transaction",
          state: "ready",
          token_in: [],
          token_out: [],
          min_amount_out: { asset: "1:native", amount_raw: twoTo128, display: `min_out ${twoTo128}` },
        },
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });

  assert.ok(dag);
  assert.equal(dag.nodes[0]?.tokenOut, "5.0212 ETH");
  assert.equal(dag.nodes[0]?.minAmountOut, "min 5.000000203156720707 ETH");
  assert.equal(dag.nodes[0]?.minAmountOutRaw, "5000000203156720707");
  assert.equal(dag.nodes[0]?.minAmountOutAsset, "1:native");

  assert.equal(dag.nodes[1]?.tokenOut, null);
  assert.equal(dag.nodes[1]?.minAmountOut, "min 0.0000003587114085 ETH");

  assert.equal(dag.nodes[2]?.minAmountOut, "min 5.00 ETH");
  assert.equal(dag.nodes[2]?.minAmountOutRaw, null);
  assert.equal(dag.nodes[2]?.minAmountOutAsset, "1:native");

  assert.equal(dag.nodes[3]?.tokenOut, null);
  assert.equal(
    dag.nodes[3]?.minAmountOut,
    "min 340,282,366,920,938,463,463.374607431768211456 ETH",
  );
  assert.equal(dag.nodes[3]?.minAmountOutRaw, twoTo128);
  assert.equal(dag.nodes[3]?.minAmountOutAsset, "1:native");
});

test("assetLabelFromId resolves canonical Ethereum Mainnet stETH with 18 decimals while staying chain-isolated", () => {
  assert.deepEqual(assetLabelFromId("1:0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84"), {
    symbol: "stETH",
    decimals: 18,
  });
  assert.deepEqual(assetLabelFromId("mainnet:0xae7ab96520de3a18e5e111b5eaab095312d7fe84"), {
    symbol: "stETH",
    decimals: 18,
  });
  // Wrong chain must still fail closed (`decimals: null`)
  assert.equal(
    assetLabelFromId("8453:0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84").decimals,
    null,
  );
});

test("one unit retains the asset precision through review, fees, portfolio, Rail and History", () => {
  for (const [asset, symbol, places] of [
    ["8453:native", "ETH", 18], ["WETH", "WETH", 18], ["WBTC", "WBTC", 8],
    ["8453:0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf", "cbBTC", 8],
    ["USDT", "USDT", 6], ["USDC", "USDC", 6],
  ] as const) {
    const raw = (10n ** BigInt(places)).toString();
    const dv = { base_currency: asset, onchain_mark_base: raw, swap_realizable_base: raw,
      mark_outcome: "valued", unwind_outcome: "valued" };
    const review = normalizeLatestReviewResponse({
      simulation: { dual_valuation: dv, report: { gas_breakdown: { total_fee_base_raw: raw } } },
    }).review;
    assert.equal(review?.baseCurrency, symbol);
    assert.equal(review?.onchainMarkBase, "1");
    assert.equal(review?.absoluteValueBase, 1);
    assert.equal(review?.gasBreakdown.totalFeeBase, "1");
    const portfolio = normalizePortfolioResponse({
      base_currency: asset, total_dual_valuation: dv, positions: [
        { dual_valuation: dv, principal_base: { raw_signed: raw }, children: [
          { is_look_through_only: true, accrued_yield_base: { raw_signed: "-" + raw } },
        ] },
      ],
    });
    assert.equal(portfolio.valuation.exitBase, "1");
    assert.equal(portfolio.strataTree[0]?.principalBase, "1");
    assert.equal(portfolio.strataTree[0]?.children[0]?.yieldBase, "-1");
    const rail = normalizeRailDag({ base_currency: asset, dag: {
      nodes: [{ idx: 0 }, { idx: 1 }], edges: [{ from: 0, to: 1, base_value_raw: raw }],
    } });
    assert.equal(rail?.nodes[0]?.valueBase, "1");
    const history = normalizeAnalyzeResponse({ export: { base_currency: asset,
      series: [{ onchain_mark_base_raw: raw, swap_realizable_base_raw: raw }],
      summary: { end_nav_base_raw: raw } }, lots: [{ cost_basis_base_raw: raw }] });
    assert.equal(history?.payload.summary.endNavBase, 1);
    assert.equal(history?.payload.checkpoints[0]?.swapRealizableBase, 1);
    assert.equal(history?.payload.lots[0]?.costBasisBase, 1);
  }
});

test("History visible lots and full fallback JSON share the same immutable inputs", () => {
  const known = {
    lot_id: 4,
    acquired_unix_secs: 86_400,
    asset: "8453:native",
    original_quantity_raw: "1000000000000000000",
    remaining_quantity_raw: "1",
    cost_basis_base_raw: "2500000",
  };
  const legacy = {
    lot_id: "7",
    asset: "99:native",
    original_quantity_raw: "9007199254740993",
    disposed_unix_secs: "172800",
    protocol: "sample",
    proceeds_base_raw: "1000000",
    realized_pnl_base_raw: "0",
    unrealized_pnl_base_raw: "-500000",
  };
  const lots = [known, ...Array.from({ length: 100 }, () => known), legacy];
  const history = normalizeAnalyzeResponse({
    export: { base_currency: "USDC", series: [], summary: {} },
    reconciliation_json: "{}",
    lots,
  });
  assert.ok(history);
  const { lotSource, payload } = history;
  known.remaining_quantity_raw = "0";
  legacy.protocol = "changed";
  lots.length = 0;
  assert.equal(lotSource.length, 102);
  assert.equal(lotSource.at(lotSource.length), undefined);
  const first = lotSource.at(0);
  const last = lotSource.at(-1);
  assert.deepEqual(first, {
    lotId: "LOT-4", acquiredUtc: "1970-01-02", disposedUtc: null, asset: "ETH",
    protocol: "", qty: "0.000000000000000001", costBasisBase: 2.5,
    proceedsBase: null, realizedPnlBase: null, unrealizedPnlBase: null,
  });
  assert.deepEqual(last, {
    lotId: "LOT-7", acquiredUtc: "—", disposedUtc: "1970-01-03", asset: "native",
    protocol: "sample", qty: "9007199254740993 raw", costBasisBase: 0,
    proceedsBase: 1, realizedPnlBase: 0, unrealizedPnlBase: -0.5,
  });
  const exported = JSON.parse(JSON.stringify(payload));
  assert.equal(exported.lots.length, 102);
  assert.deepEqual(exported.lots[0], first);
  assert.deepEqual(exported.lots[101], last);
  assert.deepEqual(lotSource.at(101), last);
  assert.equal(payload.lots, payload.lots);
});

test("History prepares complete fallback lots on load when export JSON is missing", () => {
  const lots = Array.from({ length: 100 }, (_, i) => ({
    lot_id: i + 1, asset: "USDC", remaining_quantity_raw: "2500000", cost_basis_base_raw: "1000000",
  }));
  for (const reconciliation_json of [undefined, "", null]) {
    const history = normalizeAnalyzeResponse({
      export: { base_currency: "USDC", series: [], summary: {} },
      lots,
      reconciliation_json,
    });
    assert.ok(history);
    const { lotSource, payload } = history;
    assert.equal(payload.reconciliationJson, undefined);
    const last = lotSource.at(99);
    assert.equal(last, payload.lots[99]);
    const fallback = JSON.parse(JSON.stringify(payload, null, 2));
    assert.equal(fallback.lots.length, 100);
    assert.deepEqual(fallback.lots[99], last);
    assert.equal(last?.qty, "2.5000");
    assert.equal(last?.costBasisBase, 1);
  }
});

test("unknown asset IDs cannot masquerade as USDC or use another chain's decimals", () => {
  for (const id of ["not-a-currency", "99:native", "1:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"]) {
    const review = normalizeLatestReviewResponse({ simulation: {
      dual_valuation: { base_currency: id, onchain_mark_base: "1000000" },
    } }).review;
    assert.notEqual(review?.baseCurrency, "USDC");
    assert.equal(review?.onchainMarkBase, null);
    assert.equal(review?.signable, false);
  }
});

test("atom-sized quantities retain exact wire digits and reject conflicting denominations", () => {
  const review = normalizeLatestReviewResponse({ simulation: {
    dual_valuation: { base_currency: "ETH", onchain_mark_base: "1000000000000000001", swap_realizable_base: "1" },
    report: { token_deltas: [{ asset: "cbBTC", delta_raw_signed: "+1", display: "+0.00 cbBTC" }] },
  } }).review;
  assert.equal(review?.onchainMarkBase, "1.000000000000000001");
  assert.equal(review?.swapRealizableBase, "0.000000000000000001");
  assert.equal(review?.flows[0]?.formattedQty, "+0.00000001");
  const portfolio = normalizePortfolioResponse({ base_currency: "ETH",
    positions: [{ principal_base: { denom: "USDC", raw_signed: "1000000" } }] });
  assert.equal(portfolio.strataTree[0]?.principalBase, "—");
});

test("sub-cent native ETH mark/exit/gap/gas preserve non-zero precision and never round to 0.00 or 1.00", () => {
  const review = normalizeLatestReviewResponse({
    simulation: {
      dual_valuation: {
        base_currency: "1:native",
        onchain_mark_base: "1000000000000000000",
        swap_realizable_base: "999000000000000000",
        mark_outcome: "valued",
        unwind_outcome: "valued",
      },
      report: {
        gas_breakdown: {
          total_fee_base_raw: "1000000000000000",
          execution_fee_wei: "700000000000000",
          l1_data_fee_wei: "300000000000000",
          total_native_fee_wei: "1000000000000000",
        },
      },
    },
  }).review;

  assert.ok(review);
  assert.equal(review.baseCurrency, "ETH");
  assert.equal(formatDecimalString(review.onchainMarkBase ?? "0", { locale: "en-US" }), "1.00");
  assert.equal(formatDecimalString(review.swapRealizableBase ?? "0", { locale: "en-US" }), "0.999");
  const gap = Number((Number(review.swapRealizableBase) - Number(review.onchainMarkBase)).toFixed(6)).toString();
  assert.equal(formatDecimalString(gap, { locale: "en-US", signed: true }), "\u22120.001");
  assert.equal(formatDecimalString(review.gasBreakdown.totalFeeBase, { locale: "en-US" }), "0.001");
  assert.equal(formatDecimalString(review.gasBreakdown.executionFeeBase, { locale: "en-US" }), "0.0007");
  assert.equal(formatDecimalString(review.gasBreakdown.l1DataFeeBase, { locale: "en-US" }), "0.0003");
});

test("portfolio fallback refuses to sum mixed denominations when total_dual_valuation is absent", () => {
  const portfolio = normalizePortfolioResponse({
    base_currency: "USDC",
    positions: [
      {
        position_id: "pos-eth",
        dual_valuation: {
          base_currency: "1:native",
          onchain_mark_base: "1000000000000000000",
          swap_realizable_base: "1000000000000000000",
          mark_outcome: "valued",
          unwind_outcome: "valued",
        },
      },
      {
        position_id: "pos-usdc",
        dual_valuation: {
          base_currency: "USDC",
          onchain_mark_base: "1000000",
          swap_realizable_base: "1000000",
          mark_outcome: "valued",
          unwind_outcome: "valued",
        },
      },
    ],
  });

  assert.equal(portfolio.valuation.markBase, null);
  assert.equal(portfolio.valuation.exitBase, null);
});

test("formatTokenQtyFromRaw cached Intl.NumberFormat matches uncached formatting character-for-character", () => {
  const uncachedReference = (raw: string, decimals: number, fixedFractionDigits?: number): string => {
    const dec = scaleRawToDecimalString(raw, decimals);
    if (dec.startsWith("0.0000")) return dec;
    return new Intl.NumberFormat("en-US", {
      minimumFractionDigits: fixedFractionDigits ?? (Number(dec) < 10 ? 4 : 2),
      maximumFractionDigits: fixedFractionDigits ?? 4,
    }).format(dec as unknown as number);
  };

  const cases: readonly [string, number, number | undefined][] = [
    ["0", 6, undefined],
    ["0", 18, 4],
    ["1", 6, undefined],
    ["1", 18, undefined],
    ["1234", 8, undefined],
    ["9999999", 6, undefined],
    ["10000000", 6, undefined],
    ["10000001", 6, undefined],
    ["1234567890123", 6, undefined],
    ["-5500000", 6, undefined],
    ["-123456789000", 6, undefined],
    ["-123456789000", 6, 4],
    ["11600000000000000000", 18, 4],
    ["7120000000000000000", 18, 4],
    ["340282366920938463463374607431768211456", 18, undefined],
    ["340282366920938463463374607431768211456", 18, 4],
    ["5000000203156720707", 18, 0],
    ["5000000203156720707", 18, 2],
    ["5000000203156720707", 18, 6],
    ["5000000203156720707", 18, 8],
  ];

  for (const [raw, decimals, fixed] of cases) {
    assert.equal(
      formatTokenQtyFromRaw(raw, decimals, fixed),
      uncachedReference(raw, decimals, fixed),
      `mismatch for raw=${raw}, decimals=${decimals}, fixed=${String(fixed)}`,
    );
  }

  // Exercise bounded cache eviction across all valid Intl fraction-digit settings (0..20)
  for (let d = 0; d <= 20; d++) {
    assert.equal(
      formatTokenQtyFromRaw("12345678901234567890", 18, d),
      uncachedReference("12345678901234567890", 18, d),
    );
  }
});
