# HCL strategy returns experiment

Change the [strategy definitions](strategies.hcl) to change the trigger, allocation destinations, reporting asset, minimum advantage, or debt limits. The [observations](observations.json) supply balances, attributed proceeds, prices, costs, and rate forecasts independently. The same evaluator runs all three strategies.

From the repository root:

```sh
cargo run --locked --manifest-path examples/strategy-returns/Cargo.toml -- \
  examples/strategy-returns/strategies.hcl examples/strategy-returns/observations.json
cargo test --locked --manifest-path examples/strategy-returns/Cargo.toml
```

## What the HCL expresses

The backing strategy uses `funded_by = leg.credit` to identify the interest attributable to the USDC sleeve. Its `allocate` rule sends eligible returns to the NVDAc backing leg. The independent `finance` rule permits a bounded, incremental borrow into the same sleeve. The trigger requires eligible proceeds of at least 0.50 NVDAc and either seven days elapsed since settlement or a compatible execution to piggyback on. The economics and risk checks still apply when that trigger fires.

The layered strategy divides LP returns between a new yield exposure and a reserve, then sends tranche returns to the same yield exposure. It demonstrates shared conversions while keeping source and receipt attribution. The repayment strategy uses a settled borrowing incentive to reduce debt. An `allocate` edge can fund any of these destinations without a change to the evaluator.

## Observed results

| Case | Decision and result |
| --- | --- |
| Grow backing and redeploy | From 200 USDC of sleeve yield, reserve 50 USDC for accrued interest. Post 1.498500 NVDAc of backing and propose 67.432500 USDC of matched borrowing and deployment. |
| Higher financing rate | Post the same backing. The financing step fails its independent minimum advantage. |
| Collateral stress | Post the same backing. The stressed health bound leaves no additional borrowing capacity. |
| Before the trigger | Defer despite eligible proceeds. A test also changes only the HCL interval and observes the decision change on identical inputs. |
| Trigger due, higher execution cost | Defer. The whole round loses to waiting even though the isolated incremental financing step has positive modeled carry. |
| Compatible execution | Lower marginal cost makes the compound round qualify before the scheduled interval. |
| Layered returns | Batch six fills into two asset-pair conversions. Preserve LP and tranche attribution and account for all rounding residuals. Settled rewards enter the budget. Pending and reported incentives remain informational. |
| Borrow incentives | Use 100 USDC from a settled incentive to repay debt. The modeled advantage of avoided interest after execution cost is 1 USDC. |

The tests also apply the first round’s deltas to a second observation. Newly deployed borrowed principal does not reopen the trigger, even after cooldown ends. Other tests cover wrong units, missing references, excess weights, duplicate receipts, stale state, and already-compounding yield for which a same-leg redeposit adds only cost.

## Below the HCL

1. Parse with the same pinned `hcl-edit` version as HPM. Resolve typed asset and leg references, check units, and compile the trigger into a closed expression tree.
2. Form spendable lots from withdrawable, cash-flow-adjusted yield and settled receipts. Reserve financing interest from the funded sleeve. Group allocations by asset pair and conserve each fill and rounding remainder with `hpm-kernel` integer arithmetic.
3. Score the proposed uses against leaving each lot where it is over the declared horizon. Use one terminal-value scenario with a discount factor of one. Compute financing as a separate, matched debt and deployment increment. Size it by incremental collateral headroom, total debt, oracle-based stress, capacity and policy limits.
4. Emit the decision, the reason financing was skipped, and the attributed conversion and fill preview. Only `allocate` and `allocate_and_finance` qualify. Other decisions preserve all available proceeds. `remaining_if_executed` describes the preview.

These are synthetic deterministic fixtures in a standalone package. Asset aliases and rate forecasts are illustrative, including the modeled return on eligible NVDAc backing. The evaluator uses checked `u64` native atoms, full-width kernel intermediates, a fixed conversion fee, and one financing relationship per strategy. HPM integration needs canonical provider observations, wider monetary types, durable reservations, route and risk-account simulation, and receipt-backed settlement. [Production integration plan](../../plan/STRATEGY_RETURN_ALLOCATION.md)
