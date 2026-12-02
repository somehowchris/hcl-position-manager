import assert from "node:assert/strict";
import test from "node:test";
import { normalizeRailDag } from "./adapters";

test("normalizeRailDag preserves swap min_amount_out when token_out is empty without fabricating tokenOut", () => {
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
  assert.equal(swapNode.minAmountOut, "min 5.0000 ETH");
});

test("normalizeRailDag does not duplicate route-filled swap min_amount_out into tokenOut", () => {
  const usdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const weth = "8453:0x4200000000000000000000000000000000000006";
  const dag = normalizeRailDag({
    plan_id: "0xroutefill",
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
          label: "deposit.consumer",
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
          amount_raw: "2900000000",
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
  assert.equal(swapNode.minAmountOut, "min 2,900.00 USDC");
});

test("normalizeRailDag preserves both distinct tokenOut and minAmountOut plus tiny and display-only floors", () => {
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
      ],
      edges: [],
      atomic_bundles: [],
      async_boundaries: [],
    },
  });

  assert.ok(dag);
  assert.equal(dag.nodes[0]?.tokenOut, "5.0212 ETH");
  assert.equal(dag.nodes[0]?.minAmountOut, "min 5.0000 ETH");
  assert.equal(dag.nodes[1]?.tokenOut, null);
  assert.equal(dag.nodes[1]?.minAmountOut, "min 0.0000003587114085 ETH");
  assert.equal(dag.nodes[2]?.minAmountOut, "min 5.00 ETH");
});
