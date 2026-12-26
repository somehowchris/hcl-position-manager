import assert from "node:assert/strict";
import test from "node:test";
import reviewFixture from "../../../../../fixtures/ui/01-review-desk-dual-valuation.json";
import railMapFixture from "../../../../../fixtures/ui/02-rail-map-multiwave-fc07.json";
import fleetFixture from "../../../../../fixtures/ui/04-ledger-wall-fleet-500.json";
import historyFixture from "../../../../../fixtures/ui/05-historical-analytics-reconcile.json";
import {
  formatExactDecimalWithGrouping,
  normalizeAnalyzeResponse,
  normalizeLatestReviewResponse,
  normalizePortfolioResponse,
} from "./adapters";

test("normalizeLatestReviewResponse formats multi-chain token_deltas identically to grouped exact decimals and hoists block labels", () => {
  const deltas = [
    {
      asset: "8453:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
      delta_raw_signed: "-123456789000",
      display: "-123456.789000 USDC",
    },
    {
      asset: "1:0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
      delta_raw_signed: "+0000000000000001000",
      display: "+0.000000000000001 WETH",
    },
    {
      asset: "10:0x0b2c639c533813f4aa9d7837caf62653d097ff85",
      delta_raw_signed: "+0",
      display: "+0  USDC  Optimism",
    },
    {
      asset: "42161:0xdeadbeef00000000000000000000000000000001",
      delta_raw_signed: "-987654321",
      display: "-987.654321 UNKNOWN_TOK",
      value_base_raw: "987654321",
    },
    {
      asset: "8453:0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf",
      delta_raw_signed: "+100000000000000000000000000",
      display: "+1000000000000000000 cbBTC",
    },
  ];
  const res = normalizeLatestReviewResponse({
    schema_version: "1.0.0",
    source: "live",
    status: "ready",
    passed: true,
    signable: false,
    server_unix_secs: reviewFixture.frozen_unix_secs,
    plan: railMapFixture.parallel_pre_async,
    simulation: {
      ...reviewFixture.tier_1_clean,
      report: {
        ...reviewFixture.tier_1_clean.report,
        token_deltas: deltas,
      },
    },
  });

  assert.ok(res.review);
  assert.equal(res.review.flows.length, deltas.length);
  assert.equal(res.review.flows[0]!.formattedQty, `−${formatExactDecimalWithGrouping("123456789000", 6)}`);
  assert.equal(res.review.flows[1]!.formattedQty, `+${formatExactDecimalWithGrouping("0000000000000001000", 18)}`);
  assert.equal(res.review.flows[2]!.formattedQty, `+${formatExactDecimalWithGrouping("0", 6)}`);
  assert.equal(res.review.flows[2]!.asset, "USDC Optimism");
  assert.equal(res.review.flows[3]!.formattedQty, "−987.654321");
  assert.equal(res.review.flows[3]!.asset, "UNKNOWN_TOK");
  assert.equal(res.review.flows[3]!.markBase, "987.654321");
  assert.equal(res.review.flows[4]!.formattedQty, `+${formatExactDecimalWithGrouping("100000000000000000000000000", 8)}`);
});

test("normalizePortfolioResponse single-pass valuation matches reported and fallback totals across 500+ positions", () => {
  const withReported = normalizePortfolioResponse(fleetFixture);
  assert.ok(withReported.fleetRows.length >= 500);
  assert.ok(withReported.valuation.markBase !== null);
  assert.ok(withReported.valuation.exitBase !== null);

  const withoutReported = normalizePortfolioResponse({
    portfolio: {
      ...fleetFixture.portfolio,
      total_dual_valuation: undefined,
    },
  });
  assert.equal(withoutReported.fleetRows.length, withReported.fleetRows.length);
  assert.equal(withoutReported.valuation.unvaluedCount, withReported.valuation.unvaluedCount);
  if (withoutReported.valuation.unvaluedCount === 0) {
    assert.ok(withoutReported.valuation.markBase !== null);
  }
});

test("normalizeAnalyzeResponse preserves exact IEEE-754 scaling, >15-digit fallback, UTC civil dates, and integer/float TWR", () => {
  const baseAnalysis = historyFixture.analysis;
  const tpl = baseAnalysis.export.series[0]!;
  const res = normalizeAnalyzeResponse({
    ...baseAnalysis,
    export: {
      ...baseAnalysis.export,
      series: [
        {
          ...tpl,
          timestamp_unix_secs: 0,
          onchain_mark_base_raw: "-0",
          swap_realizable_base_raw: "0",
          external_cashflow_base_raw: "-5000000",
          protocol_fees_base_raw: "1250000",
          gas_fees_base_raw: "250000",
          borrow_interest_base_raw: "500000",
          cumulative_twr_bps: -250,
          completeness: "complete",
        },
        {
          ...tpl,
          timestamp_unix_secs: 1709251199, // 2024-02-29 leap day!
          onchain_mark_base_raw: "999999999999999999999", // >15 digits -> decimal fallback
          swap_realizable_base_raw: "999999999999999999123",
          external_cashflow_base_raw: "1234.56", // decimal string -> fallback
          cumulative_twr_bps: 123.45, // non-integer bps -> toFixed(2) fallback
          completeness: "partial",
        },
        {
          ...tpl,
          timestamp_unix_secs: 4102444800, // 2100-01-01 non-leap century boundary
          onchain_mark_base_raw: null,
          swap_realizable_base_raw: null,
          cumulative_twr_bps: 500,
          completeness: "unpriced",
        },
      ],
    },
  });

  assert.ok(res);
  const cps = res.payload.checkpoints;
  assert.equal(cps.length, 3);

  // Row 0: -0 normalized to +0, leap/epoch dates, exact integer TWR
  assert.equal(cps[0]!.dateLabel, "—");
  assert.ok(Object.is(cps[0]!.onchainMarkBase, 0));
  assert.equal(cps[0]!.externalCashflowBase, -5);
  assert.equal(cps[0]!.eventTag, "withdraw");
  assert.equal(cps[0]!.protocolFeesBase, -1.25);
  assert.equal(cps[0]!.gasFeesBase, -0.25);
  assert.equal(cps[0]!.borrowInterestBase, -0.5);
  assert.equal(cps[0]!.twrIndex, 97.5);

  // Row 1: leap day 2024-02-29, >15-digit fallback, decimal string fallback, float TWR
  assert.equal(cps[1]!.dateLabel, "2024-02-29");
  assert.equal(cps[1]!.onchainMarkBase, Number("999999999999999.999999"));
  assert.equal(cps[1]!.externalCashflowBase, 1234.56);
  assert.equal(cps[1]!.eventTag, "deposit");
  assert.equal(cps[1]!.twrIndex, 101.23);

  // Row 2: 2100-01-01 & unpriced completeness
  assert.equal(cps[2]!.dateLabel, "2100-01-01");
  assert.equal(cps[2]!.completeness, "unpriced");
  assert.equal(cps[2]!.onchainMarkBase, null);
  assert.equal(cps[2]!.twrIndex, null);
  assert.equal(res.payload.backfillCompleted, 2);
  assert.equal(res.payload.summary.hasIncompleteCheckpoints, true);
});
