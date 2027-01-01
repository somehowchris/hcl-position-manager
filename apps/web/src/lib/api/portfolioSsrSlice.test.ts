import assert from "node:assert/strict";
import test from "node:test";
import { normalizePortfolioResponse } from "./adapters";
import {
  COMPACT_SSR_STRATA_THRESHOLD,
  countStrataNodes,
  deriveFleetRowsFromStrata,
  packStrataPortfolioSsr,
  prepareStrataPageSsrProps,
  stripStrataForFleetSsr,
  unpackStrataPortfolioSsr,
} from "./portfolioSsrSlice";
import { resetWorkbenchSseForTest } from "./sse-store";
import type { ApiResult, FleetPositionRow, PortfolioData, StrataNodeData } from "./types";
import {
  getCachedPortfolio,
  invalidatePortfolioCache,
  reconcileInitialPortfolio,
  resetWorkbenchCache,
} from "./workbenchCache";

function makeNode(id: string, depth: number, children: readonly StrataNodeData[] = []): StrataNodeData {
  return {
    positionId: id,
    label: `AAVE_V3 base Vault #${id} -> WETH/USDC`,
    chain: "base",
    protocol: "aave_v3",
    layerDepth: depth,
    layerKind: depth === 0 ? "funding_root" : "look_through",
    isLookThroughOnly: depth > 0,
    receiptAsset: "WETH",
    receiptQty: "1.2500",
    baseCurrency: "USDC",
    markBase: "1234.56",
    exitBase: "1230.00",
    markOutcome: "valued",
    unwindOutcome: "valued",
    gapBps: 37,
    principalBase: "1000.00",
    yieldBase: "200.00",
    incentivesBase: "34.56",
    feesBase: "1.25",
    realizedPnlBase: "12.50",
    unrealizedPnlBase: "222.06",
    debtBase: "-50.00",
    healthFactorBps: 18500,
    maturityDate: "pendle_maturity_27d",
    riskFlags: ["clmm_narrow_tick_band", "variable_borrow_rate_450bps"],
    provenance: {
      source: "Onchain Aave V3 pool",
      block: "Base #64,184,800",
      method: "Dual valuation (mark + realizable unwind)",
      freshness: "Pinned snapshot",
    },
    children,
  };
}

function makeFleetRow(id: string): FleetPositionRow {
  return {
    positionId: id,
    label: `Row ${id}`,
    chain: "base",
    protocol: "aave_v3",
    archetype: "lending",
    strategy: "supply",
    riskBand: "nominal",
    status: "succeeded",
    markBase: 1234.56,
    exitBase: 1230.0,
    markOutcome: "valued",
    unwindOutcome: "valued",
    gapBps: 37,
    principalBase: 1000,
    yieldBase: 200,
    incentivesBase: 34.56,
    feesBase: 1.25,
    debtBase: -50,
    accruedYieldBps: 2345,
    healthFactorBps: 18500,
    reasonCodes: [],
    exceptionNote: null,
  };
}

function makePortfolioResult(
  nodeCount: number,
  blockNumber = 64_184_800,
  source: "live" | "demo" = "live",
): Extract<ApiResult<PortfolioData>, { readonly ok: true }> {
  const roots: StrataNodeData[] = [];
  const fleetRows: FleetPositionRow[] = [];
  for (let i = 0; i < nodeCount; i += 2) {
    const child = i + 1 < nodeCount ? [makeNode(`pos_${i + 1}`, 1)] : [];
    roots.push(makeNode(`pos_${i}`, 0, child));
    fleetRows.push(makeFleetRow(`pos_${i}`));
  }
  return {
    ok: true,
    source,
    data: {
      owner: "0x1111111111111111111111111111111111111111",
      baseCurrency: "USDC",
      completeness: "complete",
      blockRefs: [{ chain: "base", number: blockNumber, hash: "0x" + "ab".repeat(32), timestamp: 1_764_000_000 }],
      valuation: { markBase: "100000.00", exitBase: "99500.00", gapBps: 50, unvaluedCount: 0 },
      strataTree: roots,
      fleetRows,
    },
  };
}

function withBrowserWindow(fn: () => void): void {
  const g = globalThis as { window?: unknown };
  const prevWindow = g.window;
  g.window = {};
  try {
    resetWorkbenchCache();
    resetWorkbenchSseForTest();
    fn();
  } finally {
    resetWorkbenchCache();
    resetWorkbenchSseForTest();
    if (prevWindow === undefined) delete g.window;
    else g.window = prevWindow;
  }
}

test("packStrataPortfolioSsr / unpackStrataPortfolioSsr preserves 100% bit-exact parity across adversarial delimiters, nulls, undefineds, empty strings, Unicode, and deep trees", () => {
  const leaf: StrataNodeData = {
    positionId: "id~a|b^c~N~U",
    label: 'Quoted "WETH|USDC^~0" — Zürich naïve 🚀\t\nline2',
    chain: "base|op^~",
    protocol: "pendle_v4",
    layerDepth: 2,
    layerKind: "look_through",
    isLookThroughOnly: true,
    receiptAsset: "",
    receiptQty: "~N",
    baseCurrency: "USDC",
    markBase: null,
    exitBase: "",
    markOutcome: "unpriced",
    unwindOutcome: "no_executable_route",
    gapBps: null,
    principalBase: "~U",
    yieldBase: "0.00",
    incentivesBase: "~a~b~c",
    feesBase: "0.00",
    realizedPnlBase: null,
    // unrealizedPnlBase intentionally omitted (undefined)
    debtBase: "0.00",
    healthFactorBps: null,
    // maturityDate intentionally omitted (undefined)
    riskFlags: [],
    provenance: {
      source: "src|with^tildes~",
      block: "",
      method: "dual",
      freshness: "live",
    },
    children: [],
  };

  const { realizedPnlBase: _omittedRealized, ...midBase } = makeNode("mid_1", 1, [leaf]);
  void _omittedRealized;
  const mid: StrataNodeData = {
    ...midBase,
    unrealizedPnlBase: null,
    maturityDate: "",
    riskFlags: ["", "flag|one^two~three"],
  };

  const root: StrataNodeData = {
    ...makeNode("root_0", 0, [mid]),
    gapBps: 0,
    healthFactorBps: 0,
  };

  const input: Extract<ApiResult<PortfolioData>, { readonly ok: true }> = {
    ok: true,
    source: "live",
    data: {
      owner: "0x1111111111111111111111111111111111111111",
      baseCurrency: "USDC",
      completeness: "partial",
      blockRefs: [{ chain: "base", number: 42, hash: "0x" + "11".repeat(32), timestamp: 100 }],
      valuation: { markBase: null, exitBase: "10.00", gapBps: null, unvaluedCount: 1 },
      strataTree: [root],
      fleetRows: [makeFleetRow("root_0")],
    },
  };

  const packed = packStrataPortfolioSsr(input);
  // Ensure wire payload is valid JSON-round-tripped (exact RSC Flight boundary simulation)
  const overWire = JSON.parse(JSON.stringify(packed));
  const unpacked = unpackStrataPortfolioSsr(overWire);

  assert.equal(unpacked.ok, true);
  assert.equal(unpacked.source, "live");
  assert.equal(unpacked.data.hydratedSlices, "strata");
  assert.deepEqual(unpacked.data.fleetRows, []);
  assert.deepEqual(unpacked.data.strataTree, input.data.strataTree);
  assert.equal("unrealizedPnlBase" in unpacked.data.strataTree[0]!.children[0]!.children[0]!, false);
  assert.equal("maturityDate" in unpacked.data.strataTree[0]!.children[0]!.children[0]!, false);
  assert.equal(unpacked.data.strataTree[0]!.children[0]!.maturityDate, "");
  assert.equal(unpacked.data.strataTree[0]!.children[0]!.unrealizedPnlBase, null);
  assert.equal("realizedPnlBase" in unpacked.data.strataTree[0]!.children[0]!, false);
  assert.equal(countStrataNodes(unpacked.data.strataTree), 3);
});

test("threshold guard leaves small portfolios (<= 80 nodes) and non-ok results untouched on both /fleet and /positions", () => {
  const small = makePortfolioResult(COMPACT_SSR_STRATA_THRESHOLD);
  assert.equal(stripStrataForFleetSsr(small), small);
  const smallStrataProps = prepareStrataPageSsrProps(small);
  assert.equal(smallStrataProps.initialResult, small);
  assert.equal(smallStrataProps.initialCompactPortfolio, null);

  const offline: ApiResult<PortfolioData> = {
    ok: false,
    offline: true,
    status: 503,
    code: "HPM-API-OFFLINE",
    title: "Offline",
    detail: "Unavailable",
  };
  assert.equal(stripStrataForFleetSsr(offline), offline);
  assert.deepEqual(prepareStrataPageSsrProps(offline), {
    initialResult: offline,
    initialCompactPortfolio: null,
  });

  const large = makePortfolioResult(COMPACT_SSR_STRATA_THRESHOLD + 20);
  const stripped = stripStrataForFleetSsr(large);
  assert.ok(stripped && stripped.ok);
  assert.equal(stripped.data.hydratedSlices, "fleet");
  assert.equal(stripped.data.strataTree.length, 0);
  assert.equal(stripped.data.fleetRows.length, large.data.fleetRows.length);

  const largeStrataProps = prepareStrataPageSsrProps(large);
  assert.equal(largeStrataProps.initialResult, null);
  assert.ok(largeStrataProps.initialCompactPortfolio !== null);
  const roundTripped = unpackStrataPortfolioSsr(largeStrataProps.initialCompactPortfolio!);
  assert.deepEqual(roundTripped.data.strataTree, large.data.strataTree);
});

test("workbenchCache merges complementary /fleet <-> /positions SSR slices cleanly and never serves an empty peer slice", () => {
  withBrowserWindow(() => {
    const full = makePortfolioResult(120, 64_184_800);
    const fleetSlice = stripStrataForFleetSsr(full)!;
    const strataSlice = unpackStrataPortfolioSsr(prepareStrataPageSsrProps(full).initialCompactPortfolio!);

    // 1. Cold load /fleet -> seeds "fleet" slice without refetch
    const r1 = reconcileInitialPortfolio(fleetSlice);
    assert.equal(r1.shouldFetch, false);
    assert.equal(r1.result?.ok && r1.result.data.fleetRows.length, full.data.fleetRows.length);
    assert.equal(getCachedPortfolio()?.data.hydratedSlices, "fleet");

    // 2. Client <Link> nav to /positions -> merges same-snapshot "strata" slice into "full" without refetch
    const r2 = reconcileInitialPortfolio(strataSlice, "strata");
    assert.equal(r2.shouldFetch, false);
    assert.ok(r2.result && r2.result.ok);
    assert.equal(r2.result.data.hydratedSlices, "full");
    assert.equal(r2.result.data.strataTree.length, full.data.strataTree.length);
    assert.equal(r2.result.data.fleetRows.length, full.data.fleetRows.length);

    // 3. Subsequent <Link> back to /fleet hits warm "full" cache directly
    const r3 = reconcileInitialPortfolio(fleetSlice);
    assert.equal(r3.shouldFetch, false);
    assert.equal(r3.result, getCachedPortfolio());

    // 4. After SSE invalidation, stale restored SSR slices are rejected (shouldFetch: true)
    invalidatePortfolioCache();
    const r4 = reconcileInitialPortfolio(strataSlice, "strata");
    assert.equal(r4.result, null);
    assert.equal(r4.shouldFetch, true);
  });

  // 5. Cold load /positions -> <Link> to /fleet merges in reverse direction too;
  //    diverged older Back-button slice never downgrades a newer cached block!
  withBrowserWindow(() => {
    const newerFull = makePortfolioResult(120, 64_184_900);
    const olderFull = makePortfolioResult(120, 64_184_800);
    const newerStrata = unpackStrataPortfolioSsr(prepareStrataPageSsrProps(newerFull).initialCompactPortfolio!);
    const olderFleet = stripStrataForFleetSsr(olderFull)!;

    const s1 = reconcileInitialPortfolio(newerStrata, "strata");
    assert.equal(s1.shouldFetch, false);

    // Cold `/positions` -> `<Link href="/fleet">` (null RSC prop) lazily derives fleetRows
    // from cached strataTree and promotes cache to "full" with ZERO network fetches!
    const promoted = reconcileInitialPortfolio(null, "fleet");
    assert.equal(promoted.shouldFetch, false);
    assert.ok(promoted.result && promoted.result.ok);
    assert.equal(promoted.result.data.hydratedSlices, "full");
    assert.equal(promoted.result.data.fleetRows.length, newerFull.data.fleetRows.length);
    assert.equal(promoted.result.data.strataTree.length, newerFull.data.strataTree.length);

    // Diverged older Back-button /fleet SSR prop never downgrades the newer cached snapshot
    const backRes = reconcileInitialPortfolio(olderFleet);
    assert.equal(backRes.shouldFetch, false);
    assert.equal(backRes.result, getCachedPortfolio());
    assert.equal(backRes.result?.ok && backRes.result.data.blockRefs[0]?.number, 64_184_900);
  });

  // 6. Diverged older Back-button /positions SSR prop after newer /fleet forces fresh fetch
  withBrowserWindow(() => {
    const newerFleet = stripStrataForFleetSsr(makePortfolioResult(120, 64_184_900))!;
    const olderStrata = unpackStrataPortfolioSsr(
      prepareStrataPageSsrProps(makePortfolioResult(120, 64_184_800)).initialCompactPortfolio!,
    );
    assert.equal(reconcileInitialPortfolio(newerFleet).shouldFetch, false);
    const staleBack = reconcileInitialPortfolio(olderStrata, "strata");
    assert.equal(staleBack.result, null);
    assert.equal(staleBack.shouldFetch, true);
  });
});

test("deriveFleetRowsFromStrata matches adapters.ts::normalizePortfolioResponse fleetRows bit-for-bit across all risk bands and edge cases", () => {
  const raw = {
    owner: "0x1111111111111111111111111111111111111111",
    base_currency: "USDC",
    completeness: "complete",
    block_refs: [{ chain: "base", number: 64_184_800, hash: "0x" + "11".repeat(32), timestamp: 1_764_000_000 }],
    positions: [
      {
        position_id: "pos_nominal",
        label: "Nominal Aave",
        chain: "base",
        protocol: "aave_v3",
        layer_depth: 0,
        layer_kind: "funding_root",
        is_look_through_only: false,
        receipt_asset: "USDC",
        receipt_qty: "1000",
        dual_valuation: {
          base_currency: "USDC",
          mark_outcome: "valued",
          unwind_outcome: "valued",
          onchain_mark_base: "1000.00",
          swap_realizable_base: "998.00",
          inefficiency_gap_bps: 20,
        },
        principal_base: "900.00",
        accrued_yield_base: "80.00",
        incentives_base: "20.00",
        fees_base: "1.50",
        debt_base: "0.00",
        health_factor_bps: 22000,
        risk_flags: [],
        children: [
          {
            position_id: "pos_lt_skip",
            label: "Look-through child",
            chain: "base",
            protocol: "aave_v3",
            layer_depth: 1,
            layer_kind: "look_through",
            is_look_through_only: true,
            receipt_asset: "aUSDC",
            receipt_qty: "1000",
            dual_valuation: {
              base_currency: "USDC",
              mark_outcome: "valued",
              unwind_outcome: "valued",
              onchain_mark_base: "1000.00",
              swap_realizable_base: "998.00",
            },
            children: [],
          },
        ],
      },
      {
        position_id: "pos_critical",
        label: "Critical Borrow",
        chain: "ethereum",
        protocol: "morpho_blue",
        layer_depth: 0,
        layer_kind: "leveraged_loop",
        is_look_through_only: false,
        receipt_asset: "WETH",
        receipt_qty: "2.5",
        dual_valuation: {
          base_currency: "USDC",
          mark_outcome: "valued",
          unwind_outcome: "valued",
          onchain_mark_base: "5000.00",
          swap_realizable_base: "4700.00",
        },
        principal_base: "4500.00",
        accrued_yield_base: "100.00",
        incentives_base: "0.00",
        fees_base: "5.00",
        debt_base: "-2000.00",
        health_factor_bps: 11800,
        risk_flags: ["clmm_narrow_tick_band", "custom_spread_alert", "custom_health_warn"],
        children: [],
      },
      {
        position_id: "pos_elevated",
        label: "Elevated Slippage",
        chain: "arbitrum",
        protocol: "uniswap_v3",
        layer_depth: 0,
        layer_kind: "clmm_position",
        is_look_through_only: false,
        receipt_asset: "LP",
        receipt_qty: "1",
        dual_valuation: {
          base_currency: "USDC",
          mark_outcome: "valued",
          unwind_outcome: "valued",
          onchain_mark_base: "1000.00",
          swap_realizable_base: "985.00",
          inefficiency_gap_bps: 150,
        },
        principal_base: "1000.00",
        accrued_yield_base: "0.00",
        incentives_base: "0.00",
        fees_base: "0.00",
        debt_base: "0.00",
        health_factor_bps: 14200,
        risk_flags: [],
        children: [],
      },
      {
        position_id: "pos_unassessed",
        label: "Unpriced Vault",
        chain: "optimism",
        protocol: "pendle_v4",
        layer_depth: 0,
        layer_kind: "pt_vault",
        is_look_through_only: false,
        receipt_asset: "PT",
        receipt_qty: "10",
        dual_valuation: {
          base_currency: "USDC",
          mark_outcome: "unpriced",
          unwind_outcome: "no_executable_route",
        },
        principal_base: "0.00",
        accrued_yield_base: "0.00",
        incentives_base: "0.00",
        fees_base: "0.00",
        debt_base: "0.00",
        health_factor_bps: null,
        risk_flags: [],
        children: [],
      },
    ],
  };

  const normalized = normalizePortfolioResponse(raw);
  const derived = deriveFleetRowsFromStrata(normalized.strataTree);
  assert.deepEqual(derived, normalized.fleetRows);
});
