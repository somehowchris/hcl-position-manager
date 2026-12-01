# Specification 04: Nested Position Accounting, Dual Valuation, Historical Analytics & Creusot Formal Proofs

- **Spec ID**: `SPEC-04`
- **Status**: `DRAFT (Phase 1 — OpenSpec Normative Contract)`
- **Owner**: `@lang-sim-architect`
- **Primary Crate(s)**: `crates/hpm-accounting`, `crates/hpm-kernel`, `crates/hpm-domain`
- **Amended**: 2026-11-30 by owner decision D6 (§4.1, held-out exception for one example file) and [ADR-028](../adr/028-declarative-desired-state-model.md) (§4.3a, desired-state flows)
- **Consumed Interfaces**: `crates/hpm-protocols` (`ProtocolAdapter`), `crates/hpm-routing` (`RouteRequest`/`RoutePlan`), `crates/hpm-sim` (`SimulationReport`), `crates/hpm-rpc` (`ErpcClient`)
- **Related Specifications**:
  - [01-hcl-language.md](./01-hcl-language.md) (Nested `position` declarations & semantic types)
  - [02-flow-graph-and-execution.md](./02-flow-graph-and-execution.md) (Netting attribution & optimization provenance)
  - [03-revm-and-fork-verification.md](./03-revm-and-fork-verification.md) (Local REVM unwind simulation & scam/drain alerts)
  - [06-convex-routing-and-indexing.md](./06-convex-routing-and-indexing.md) (Local convex multi-hop unwind router)
  - [08-erpc-and-data-layer.md](./08-erpc-and-data-layer.md) (RPC-only archive state & `redb`/`rkyv` checkpoint storage)
  - [09-cli-and-api.md](./09-cli-and-api.md) & [10-ui-ux-design-system.md](./10-ui-ux-design-system.md) (Historical Analytics Dashboard, `PortfolioSnapshot`, `PositionNode`)

---

## 1. Base Denominator Currency & Four-Graph Ledger Model (`REQ-E01`)

### 1.1 Explicit Base Denominator Currency

Every logical position and portfolio declares an explicit `base_currency: AssetId` (chain + native/EIP-55 token address — NEVER an ambiguous string symbol). Examples:

| Position / Strategy | Base Denominator Currency | Economic Rationale |
|---|---|---|
| Usual `USD0` / `USD0++` vault or LP | `1:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` (`USDC` Mainnet) | Measures yield & depeg risk strictly in redeemable USDC, NOT assuming `1 USD0 == 1 USDC` |
| Lombard `LBTC` restaking / Pendle PT | `8453:0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf` (`cbBTC` Base) | Measures BTC-denominated alpha & exit liquidity without USD/BTC price noise |
| Lido `wstETH` -> Aerodrome LP -> Pendle | `8453:0x4200000000000000000000000000000000000006` (`WETH` Base) | Separates ETH staking + LP + Pendle yield cleanly from ETH/USD spot fluctuations |

- **Cross-Chain Denomination Families**: When a portfolio spans Ethereum Mainnet and Base (e.g., `WETH` on Mainnet and `WETH` on Base), the portfolio declares a single `portfolio_base_currency` (`AssetId`) plus explicit `DenominationBridgeLink`s. Cross-chain assets are converted into `portfolio_base_currency` via actual bridge/swap pricing (including bridge fee and depeg spread) — NEVER silently equated `1:1` across chains in Realizable Unwind Valuation!
- **No Monetary Floating Point**: All balances, prices, NAVs, spreads, PnLs, and returns use checked full-width integer/fixed-point arithmetic (`U256`, `I256` / `SignedBaseValue`, `Ratio`, `Bps`) in `crates/hpm-kernel` with explicit `Rounding::Down` (conservative payout/valuation) or `Rounding::Up` (conservative cost/liability).

### 1.2 Four Linked Graphs & Anti-Double-Counting Architecture

HPM separates concerns cleanly across four linked graphs rather than overloading one mutable table:

1. **Intent Graph** — Desired positions, target base currency, risk mandates, and cost budgets (`hpm-hcl`).
2. **Execution Graph** — Dependency DAG, atomic bundles, internal netting edges, and async bridge boundaries (`hpm-flow`).
3. **Ownership & Exposure Graph** — Observed onchain claims (`OwnershipClaim`), deterministic attribution to logical positions (`ClaimAttribution`), first-class liabilities (`Debt`), and look-through decomposition trees (`hpm-accounting`).
4. **Evidence & Provenance Graph** — Pinned `BlockRef`s, RPC observations, oracle sources, quotes, REVM `SimulationCertificate`s, mined receipts, and diagnostics (`hpm-domain`).

#### Strict `Known<T>` Semantics
To prevent stale observations from ever being silently promoted to fresh values, `hpm-domain` enforces monotonic staleness preservation across all `Known::and_then` combinators:
- `Known<T>` has variants `Known(T)`, `Stale { value, at, older_than }`, `Unknown(UnknownReason)`, `Unsupported(UnsupportedReason)`, and `Unavailable(UnavailableReason)`.
- `Known<T>` implements **NO `Default`** and **NO `unwrap_or(zero)`**.
- Chaining over a `Stale` input MUST preserve `Stale` (taking the worst staleness) unless the caller explicitly invokes `accept_stale(max_age_blocks)` under policy! Missing prices make a valuation `ValuationCompleteness::Incomplete`, NEVER zero.

---

## 2. Recursive Nested Position Tree ("Positions Within Positions") (`REQ-E02`)

DeFi positions frequently wrap receipt tokens recursively across multiple protocols and chains — for example:

```text
Layer 0 (Base Capital):   WETH (10.000 WETH)
  └─ Layer 1 (LST):       wstETH (wrapped staking yield: ~3.1% APR exchange rate appreciation)
       └─ Layer 2 (CLMM): Aerodrome Slipstream wstETH/WETH LP (swap fees + AERO emissions)
            └─ Layer 2b:  Verified Fungible Wrapper (e.g., Beefy CLM ERC-20 vault over Slipstream ERC-721, OR Aero v2 fungible LP)
                 └─ Layer 3: Pendle v2 SY -> PT / YT / LP (fixed PT discount + YT yield + PENDLE/AERO incentives)
```

### 2.1 Strict Anti-Double-Counting & Unique Custody-Root Claim Graph

- **Claim Graph with Unique Custody Roots (GPT-6.2-sol Failure Case #9)**:
  - Every onchain entitlement is keyed by a **unique custody root** `(chain, custodian_or_owner, protocol_key, receipt_asset, token_id_opt)`.
  - Even if a pledged receipt appears in two analytical branches (e.g., both a nested yield-tree view and a collateralized-borrowing view), portfolio aggregation deduplicates strictly by custody root so **every entitlement is counted at most once**, and its realizable valuation is bounded by the actual exit liquidity capacity!
  - Only the **outermost actually held custody root** (e.g., Layer 3 Pendle LP/PT/YT balance) PLUS any **actual unconsumed wallet residuals** (e.g., leftover dust WETH, uncollected LP fees, or claimable AERO/PENDLE reward balances) are counted in Portfolio NAV.
  - Parent/underlying layers (Layer 2b Beefy CLM, Layer 2 Aerodrome LP, Layer 1 wstETH, Layer 0 WETH equivalence) are stored as **Look-Through Exposure Decomposition** (`is_look_through_only = true`) so users see full nested exposure and layer-by-layer yield attribution WITHOUT ever double-counting capital!
- **Principal & Cost Basis Require a Cash-Flow / Lot Ledger**: A single point-in-time onchain position snapshot CANNOT recover original principal or cost basis. `principal_base` and `realized_pnl_base` MUST come from the explicit Cash-Flow & Lot Ledger (`FIFO` / `WeightedAverage` / `SpecificId`) reconstructed from historical receipts/events (Section 4), while `accrued_yield_base` and `incentives_base` come from protocol state and price/conversion effects are displayed separately!
- **Shared Fungible Receipt Attribution**: When two logical positions share one onchain ERC-20 receipt token balance (e.g., two strategies holding the same `wstETH` or Beefy vault token in the same EOA), `hpm-accounting` maintains ONE `OwnershipClaim` per `(chain, owner, receipt_asset)` and attributes fractions/quantities via `ClaimAttribution` rows subject to the Creusot-verified conservation law:
  $$\sum_{j} \text{attributed}_j + \text{rounding\_residual} = \text{observed\_claim\_qty}$$
- **First-Class Liabilities**: Protocol debts (Aave v2/v3/v4, Moonwell, Morpho Blue) reconcile at `(chain, owner, protocol, risk_account)` scope. Zero debt is explicitly `Health::NoDebt` (never division by zero or synthetic `999.99`). A position CANNOT close while liabilities or pending async bridge settlements remain open.

### 2.2 Per-Layer Yield, Incentive, Fee & PnL Attribution Schema (`XSPEC-02`)

Aligned 1:1 with `@ui-ux-architect` (`SPEC-09`/`SPEC-10`) and `@defi-routing-lead` (`SPEC-05`):

```rust
/// Explicit yield/cost classification separating organic yield from emissions and fees.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YieldComponentKind {
    Principal,
    /// Native protocol yield (e.g., wstETH staking accrual, ERC-4626 share price growth, Pendle PT convergence).
    NativeYield,
    /// AMM / CLMM trading fees earned (e.g., Aerodrome Slipstream / UniV3 uncollected + collected fees).
    SwapFees,
    /// External protocol token emissions (e.g., AERO, WELL, PENDLE, OP, MORPHO).
    IncentiveEmissions,
    /// Variable or fixed borrow interest paid on debt legs.
    BorrowInterestPaid,
    /// Protocol entry/exit/management/performance fees & bridge relayer fees.
    ProtocolFeesPaid,
    /// Onchain EVM execution gas + L2 L1-DA & operator fees converted to base currency.
    GasFeesPaid,
    /// Spot price / exchange-rate movement relative to `base_currency` (incl. IL on LPs).
    PriceMoveAndIl,
}

/// Signed exact base-currency quantity (`sign` + magnitude in smallest base unit; zero floats).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignedBaseAmountDto {
    pub denom: hpm_domain::AssetId,
    /// Signed decimal string (e.g., `"-125000000000000000"` or `"420000000000000000"`).
    pub raw_signed: String,
    pub display: String,
}

/// Top-level snapshot consumed by CLI `hpm analyze` and Next.js Fleet/Tree views (`SPEC-09`/`10`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PortfolioSnapshot {
    pub schema_version: String,
    pub owner: alloy_primitives::Address,
    pub base_currency: hpm_domain::AssetId,
    pub block_refs: Vec<hpm_domain::BlockRef>,
    pub observed_unix_ms: u64,
    pub total_dual_valuation: DualValuation,
    pub total_principal_base: SignedBaseAmountDto,
    pub total_accrued_yield_base: SignedBaseAmountDto,
    pub total_incentives_base: SignedBaseAmountDto,
    pub total_fees_base: SignedBaseAmountDto,
    pub total_realized_pnl_base: SignedBaseAmountDto,
    pub total_unrealized_pnl_base: SignedBaseAmountDto,
    pub positions: Vec<PositionNode>,
    pub completeness: ValuationCompleteness,
}

/// Recursive tree node representing one layer in a nested position stack.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PositionNode {
    pub position_id: hpm_domain::PositionId,
    pub label: String,
    pub chain: hpm_domain::Chain,
    pub protocol: String,
    pub layer_depth: u8,
    pub layer_kind: String,
    /// True for decomposed inner layers (explained exposure, NOT double-counted in parent NAV).
    pub is_look_through_only: bool,
    pub receipt_asset: hpm_domain::AssetId,
    pub receipt_quantity_raw: String,
    pub base_currency: hpm_domain::AssetId,
    pub principal_base: SignedBaseAmountDto,
    pub accrued_yield_base: SignedBaseAmountDto,
    pub incentives_base: SignedBaseAmountDto,
    pub fees_base: SignedBaseAmountDto,
    pub realized_pnl_base: SignedBaseAmountDto,
    pub unrealized_pnl_base: SignedBaseAmountDto,
    pub yield_breakdown: Vec<YieldBreakdownItem>,
    pub dual_valuation: DualValuation,
    pub health_factor_bps: Option<u32>,
    pub risk_flags: Vec<String>,
    /// Nested inner or wrapper positions; collapsed UI parents MUST retain child risk_flags & debt.
    pub children: Vec<PositionNode>,
}
```

#### Requirement: `ACCT-001` Layer-Explicit Nested Position Accounting Without Double Counting
For any nested position stack (such as `WETH -> wstETH -> Aerodrome Slipstream LP -> Pendle LP`), `hpm-accounting` SHALL report each layer's individual principal, native yield, swap fees, incentive emissions (e.g., `AERO`, `PENDLE`), protocol/gas fees, and realized/unrealized PnL in `base_currency`, while enforcing that total portfolio NAV equals the sum of **held outermost receipts + unconsumed residuals − liabilities** and NEVER sums a receipt with its own look-through underlying decomposition.

##### Scenario: Valuing a 4-layer WETH -> wstETH -> Aerodrome -> Pendle stack
- **GIVEN** an EOA holding `9.85` Pendle LP tokens backed by Aerodrome Slipstream `wstETH/WETH` LP plus `42.0 AERO` claimable incentives and `0.05 WETH` wallet dust, all denominated in `WETH`
- **WHEN** `hpm analyze` constructs `PortfolioSnapshot`
- **THEN** the tree displays Layer 0 (`WETH`), Layer 1 (`wstETH` staking yield), Layer 2 (`Aerodrome Slipstream` swap fees + `AERO` incentives), and Layer 3 (`Pendle v2` fixed/variable yield + LP fees)
- **AND** Layer 0..2 carry `is_look_through_only = true` so `PortfolioSnapshot.total_dual_valuation` equals `Layer 3 held Pendle LP + 42.0 AERO claimable + 0.05 WETH dust` (zero double counting!).

---

## 3. Dual Valuation Engine & Market-Inefficiency Detector (`REQ-E03`)

Every position, nested subtree, and full portfolio is valued through **two independent engines simultaneously** at the exact same pinned `BlockRef`:

### 3.1 Engine A — Onchain Mark-to-Model / Accounting Worth (`onchain_mark_base`)
- Uses **pure onchain math and verifiable onchain exchange rates / oracles** (ZERO swap simulation, ZERO assumed execution):
  - **ERC-4626 / Beefy / LST (`wstETH`, `weETH`, `rETH`, `sUSDS`, `sUSDe`)**: `convertToAssets(shares)` / `getStETHByWstETH(shares)` / protocol exchange rate at pinned `BlockRef`.
  - **CLMM (`Aerodrome Slipstream`, `UniV3`, `UniV4`)**: Exact tick-range liquidity math (`getAmountsForLiquidity(sqrtPriceX96, sqrtRatioAX96, sqrtRatioBX96, liquidity)`) + `tokensOwed0/1` + live feeGrowthInside delta — priced via manipulation-aware oracle/TWAP feeds (NOT naive manipulable spot reserves alone!).
  - **Pendle v2 / Spectra (`SY`/`PT`/`YT`/`LP`)**: Onchain Pendle `PYIndex` + `PendleOracle.getPtToAssetRate(market, twapDuration)` + `SY.exchangeRate()` + accrued SY/LP rewards.
  - **Lending (`Aave v2/v3/v4`, `Moonwell`, `Morpho Blue`)**: Scaled collateral balance $\times$ liquidity index − variable debt $\times$ borrow index using protocol oracle prices converted to `base_currency`.
- Every price input records `PriceEvidence { source_contract, block_ref, oracle_updated_at, confidence, freshness }`. Any missing or stale oracle price marks `onchain_mark` as `Known::Unavailable` / `Known::Stale` (never zero).

### 3.2 Engine B — Realizable Liquidation / Swap Worth (`swap_realizable_base`)
- Synthesizes a **complete, legal, size-specific full unwind plan** converting the position (or entire portfolio) all the way into `base_currency`:
  1. **Unwind Steps (`ProtocolAdapter::build_unwind`)**: Withdraw from outer wrapper (e.g., Pendle `removeLiquiditySingleToken` or redeem PT+YT), collect fees & claim rewards, burn CLMM liquidity, repay any debt legs **first** (via flashloan or collateral-swap path; **NEVER subtract debt twice** once repaid inside the unwind!).
  2. **Convex Multi-Hop Routing (`hpm-routing`)**: Route all unwound non-base tokens through `RouteRequest` across the local CSR pool hypergraph (`SPEC-06`) — gas-aware, tick-accurate, multi-hop.
  3. **100% Local REVM Verification (`hpm-sim`)**: Simulate the exact synthesized unwind bundle locally in `revm` at the pinned `BlockRef` (`SPEC-03`), measuring **actual post-tx `base_currency` balance delta minus exact gas cost** (L2 execution + Base L1 DA + operator fee, converted to `base_currency`).
- **Isolated vs. Joint Portfolio Unwind**:
  - `isolated_unwind_base`: Unwinding position $i$ alone.
  - `joint_unwind_base`: Unwinding the whole portfolio together through ONE unified `RouteRequest` (captures both shared liquidity depth slippage AND intra-portfolio netting benefits!).
  - Explicitly partitions `immediate_liquid_base` vs. `delayed_exit_base` (e.g., Lido unstaking queue or locked PT pre-maturity without pool liquidity) vs. `unsellable_residual_assets`.

### 3.3 Dual-Valuation Spread (`inefficiency_gap_bps`) as Scam / Exit-Friction Detector

$$\text{inefficiency\_gap\_base} = \text{onchain\_mark\_base} - \text{swap\_realizable\_base}$$
$$\text{inefficiency\_gap\_bps} = \left\lceil \frac{\max(0,\; \text{onchain\_mark\_base} - \text{swap\_realizable\_base}) \times 10{,}000}{\text{onchain\_mark\_base}} \right\rceil$$

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValuationOutcome {
    /// Both value and executable exit path are established at the pinned BlockRef.
    Valued,
    /// Asset is subject to a lockup, unstaking queue, or pre-maturity redemption restriction.
    Locked,
    /// Missing or stale oracle/mark price for one or more underlying assets (never zero).
    Unpriced,
    /// No legal executable unwind route exists (e.g., paused contract, zero liquidity, REVM revert).
    NoExecutableRoute,
    /// Partial valuation: some leaf claims succeeded while others are Locked/Unpriced/NoExecutableRoute.
    Incomplete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InefficiencyStatus {
    /// Spread <= 50 bps: healthy liquid exit.
    Nominal,
    /// 50 < spread <= 200 bps: noticeable AMM slippage, exit fee, or gas drag.
    ElevatedFriction,
    /// 200 < spread <= 500 bps: thin exit liquidity or depeg risk.
    HighIlliquidity,
    /// Spread > 500 bps OR > risk_mandate.max_drain_bps OR unwind REVM reverts:
    /// potential honeypot, trapped vault, transfer tax, or severe exit leak!
    CriticalAnomalyOrTrap,
    /// Either onchain mark or realizable unwind is `Locked`, `Unpriced`, `NoExecutableRoute`, or `Incomplete`.
    Incomplete,
}

/// Shared Dual Valuation DTO (`XSPEC-02`, aligned 1:1 with `#10` & `SPEC-03`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DualValuation {
    pub base_currency: hpm_domain::AssetId,
    /// Explicit typed outcome for mark-to-model valuation (`Valued` | `Unpriced` | `Incomplete`).
    pub mark_outcome: ValuationOutcome,
    /// Explicit typed outcome for realizable exit (`Valued` | `Locked` | `NoExecutableRoute` | `Incomplete`).
    pub unwind_outcome: ValuationOutcome,
    /// Mark-to-model / onchain accounting worth (exact smallest base unit decimal string, or null if Unpriced).
    pub onchain_mark_base: Option<String>,
    /// Realizable REVM-simulated full unwind worth net of slippage, exit fees & gas (null if Locked/NoExecutableRoute).
    pub swap_realizable_base: Option<String>,
    /// Joint portfolio unwind share (differs from isolated when pools are shared).
    pub joint_realizable_base: Option<String>,
    /// `onchain_mark_base - swap_realizable_base` (signed decimal string).
    pub inefficiency_gap_base: Option<String>,
    /// Exit friction / scam-leak spread in basis points (rounded conservatively Up).
    pub inefficiency_gap_bps: Option<u32>,
    /// Explicit decomposition of the spread (slippage + exit fees + gas + depeg/unexplained).
    pub friction_breakdown: FrictionBreakdown,
    pub status: InefficiencyStatus,
    pub completeness: ValuationCompleteness,
}
```

#### Requirement: `ACCT-002` Dual Valuation Spread Surfaces Exit Friction & Traps
Every pre-execution preview and portfolio view SHALL compute and display both `onchain_mark_base` and `swap_realizable_base`, explicitly decomposing the gap into `slippage_base`, `protocol_exit_fees_base`, `gas_cost_base`, and `unexplained_leak_base`, and SHALL raise a `CriticalAnomalyOrTrap` alert whenever `inefficiency_gap_bps` exceeds `risk_mandate.max_drain_bps` or the unwind simulation reverts.

##### Scenario: Vault reporting high onchain share price with illiquid/trapped exit
- **GIVEN** a position whose onchain `convertToAssets` marks at `100,000 USDC`, while local convex unwind + REVM simulation nets only `91,200 USDC` due to a thin curve pool and 3% hidden withdrawal fee
- **WHEN** the Dual Valuation Engine runs
- **THEN** `DualValuation` reports `onchain_mark_base = "100000000000"`, `swap_realizable_base = "91200000000"`, `inefficiency_gap_base = "8800000000"`, `inefficiency_gap_bps = 880`, and `status = CriticalAnomalyOrTrap`
- **AND** `SPEC-03` attaches `AnomalyKind::ValuationSpreadAnomaly` blocking uninformed deposits.

---

## 4. Historical Time-Series Accounting, Attribution & Held-Out Benchmarks (Board #14)

### 4.1 Strict Held-Out Benchmark Discipline (Anti-Overfitting Rule)

The user designated three real onchain EVM addresses as **held-out end-to-end validation references** for benchmarking our Historical Analytics Dashboard against external analytics tooling:
- `0x28e05904f9508eada06207dab8841420e6aa6e45`
- `0xa7c03283e48e1bcd70f7c648ea8781fe0f343ae4`
- `0x583fd6d3006cb29031b728c7737eefd7d1cde2e9`

> **NON-NEGOTIABLE HELD-OUT RULE**: No crate, protocol adapter, test helper, or UI component MAY hardcode, special-case, cache static precomputed outputs for, or branch on any of these three addresses. Every discovery, log replay, state reconstruction, valuation, and PnL computation MUST be **100% general for ANY arbitrary EVM address** and driven **exclusively via RPC-only queries through `erpc`** (`SPEC-08`).

> **Owner exception D6 (2026-11-30, `ADR-010` row in `STATE.md` §4).** The desired-state example `examples/desired-state/04-saero-revenue-split.hcl` names held-out account `HO-02` as its holder, together with its stake ids, so that the DS-4b read-only proof exercises import and planning on a real account. It is the only file outside the governance documents that may carry that address or those ids. The proof reads the holder and the stake ids from the example's `# hpm:import` markers at run time and never names them, CI masks them in logs, and every discovery, import, valuation and plan path stays fully general: no crate, test helper, fixture, public doc or ADR names the address or branches on it. `xtask check-heldout` enforces this over every tracked text file against an explicit allowlist (the example plus the governance files that already carry the addresses). The rule above is otherwise unchanged.

### 4.2 RPC-Only Historical Position Reconstruction Pipeline

Given any `(address: Address, chains: &[Chain], from: TimeOrBlock, to: TimeOrBlock, cadence: CheckpointCadence)`:

1. **Block-by-Timestamp Resolution**: Binary-search block headers via `ErpcClient` (`eth_getBlockByNumber`, cached immutably in `redb`) to construct deterministic checkpoint blocks $B = [b_0, b_1, \dots, b_M]$ (hourly, daily, or event-triggered at every balance-changing tx block!).
2. **General Protocol & Position Discovery (Zero Hardcoding)**:
   - Scan chunked `eth_getLogs` via `ErpcClient` for `address` as topic1/topic2 on ERC-20 `Transfer`, ERC-721 `Transfer` (CLMM LP NFTs), ERC-4626 `Deposit`/`Withdraw`, Aave/Moonwell/Morpho `Supply`/`Borrow`/`Repay`/`Withdraw`, Aerodrome/Velodrome `Deposit`/`Withdraw`/`ClaimRewards`, and Pendle `Mint`/`Burn`/`Swap`/`RedeemRewards`.
   - Combine discovered contracts with `contracts/manifest.toml` (`hpm-registry`) to dynamically instantiate the relevant closed-enum `ProtocolAdapter`s for that address at each checkpoint $b_k$.
3. **Immutable Historical Checkpoint Evaluation (`redb` + `rkyv`)**:
   - At every historical block $b_k \in B$, execute archive `eth_call` (Multicall3 batched via eRPC archive upstream tier, `SPEC-08`) to reconstruct the full recursive `PortfolioSnapshot(b_k)` and **Historical Dual Valuation**:
     - **Historical Onchain Mark** at $b_k$: onchain exchange rates & oracle reads at $b_k$.
     - **Historical Realizable Unwind** at $b_k$: pool reserves fetched at $b_k$ -> local convex router -> local REVM simulation pinned to block hash `hash(b_k)`!
   - Persist completed checkpoints immutably in `redb` (`rkyv`-archived structs keyed by `(chain_id, address, block_hash, schema_version)`) so historical re-runs are sub-millisecond cache hits.

### 4.3 Cashflow-Adjusted Performance & PnL Mathematics

External capital inflows/outflows ($\text{CF}_k$: wallet deposits into tracked scope minus withdrawals to external addresses) MUST be separated strictly from organic investment performance (internal swaps, rebalances, and reward claims have $\text{CF}_k = 0$!):

1. **Accounting PnL Conservation Identity** (Creusot-verified in Section 5):
   $$\text{TotalPnL}_{[0, M]} = \text{NAV}_M - \text{NAV}_0 - \sum_{k=1}^{M} \text{CF}_k$$
   $$\text{TotalPnL}_{[0, M]} = \text{RealizedPnL} + \text{UnrealizedPnL} = \text{NativeYield} + \text{SwapFees} + \text{Incentives} + \text{PriceMoveAndIL} - \text{BorrowInterest} - \text{ProtocolFees} - \text{GasFees}$$
2. **Time-Weighted Return (TWR)** — eliminates external cashflow timing bias, computed over sub-periods split at every external cashflow block using exact scaled fixed-point arithmetic (`SCALE = 10^18`, zero floats!):
   $$1 + R_{\text{TWR}} = \prod_{k=1}^{M} \frac{\text{NAV}_k}{\text{NAV}_{k-1} + \text{CF}_k^{\text{start}}} \quad (\text{when } \text{NAV}_{k-1} + \text{CF}_k^{\text{start}} > 0)$$
   *(Sub-periods with zero starting capital are cleanly skipped rather than dividing by zero; full-exit -> re-entry periods chain cleanly via explicit `ActiveSegment` spans.)*
3. **Money-Weighted Return (MWR / XIRR)** — dollar-weighted return solving $\text{NPV}(r) = \sum_{j} \text{CF}_j \cdot (1 + r)^{-(t_j - t_0)/T} + \text{NAV}_M \cdot (1 + r)^{-1} = 0$ via deterministic fixed-point bisection in `[-99.99%, +10,000%]` (exact convergence criterion $\Delta r \le 1\text{ bps}$, zero NaN/Inf).
4. **Cost-Basis Lot Tracking**: Supports explicit configurable `CostBasisMethod::Fifo | WeightedAverage | SpecificId` tracking tax/accounting lots per `(PositionId, AssetId)` across partial withdrawals (`withdraw { mode = "partial" }`) and nested migrations.

### 4.3a Desired-State Flows (schema 2.0.0, `ADR-028`)

The desired-state engine moves value between managed positions and to declared recipients. Its ledger entries are classified from the state records of `hpm-runtime` ([SPEC-13](./13-desired-state-engine.md) §4), never from memo text:

1. **Claimed income is in the PnL identity (DS-0).** `LotLedger` keeps `cumulative_ordinary_income_base`, incremented on every `YieldOrIncentiveClaim`; `verify_pnl_conservation` checks `NAV_end − NAV_start − external flows = ordinary income claimed + realised capital PnL + unrealised capital PnL`.
2. **Distributions are not losses (DS-0).** A transfer to a mandate-listed recipient is `CashFlowKind::Distribution`, an external outflow with a typed `counterparty: Option<Address>`. The distributed value is never recorded as a loss: the payout is an external outflow at its value and leaves total PnL unchanged. The price change of the relieved lots since they were acquired is realised capital PnL, which is zero for proceeds held in the base currency (booking the payout at the relieved basis instead would make the external cash flow differ from what left the portfolio, so MWR and TWR would use a wrong amount).
3. **Internal transfers move basis (DS-0).** A transfer between two managed positions of one holder moves cost basis without realising PnL (`record_internal_transfer`).
4. **Earmark-backed inflows are claims (DS-4).** Proceeds recorded as earmarks are claims with lot id `txhash:logIndex`, so processing the same receipt twice changes nothing.
5. **Basis is carried into reinvested positions (DS-4b).** A vault deposit from a stake's revenue moves the earmark's basis into the share lot; a stake increase from its own revenue moves the reward basis into the stake position.
6. **Price movement is never earnings.** A distribution leg moves only realised proceeds measured from receipts; a rise in a position's mark value creates no earmark.

### 4.4 External-Tooling Reconciliation Export Format (`HistoricalAnalyticsExport`)

To enable rigorous, objective side-by-side comparison against external analytics tools on the 3 held-out addresses (and any arbitrary user wallet), `hpm analyze --reconcile-export <PATH.csv|PATH.json>` (matching `SPEC-09 §3.2`) produces a deterministic schema:

```rust
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HistoricalAnalyticsExport {
    pub schema_version: String,
    pub address: alloy_primitives::Address,
    pub base_currency: hpm_domain::AssetId,
    pub cost_basis_method: CostBasisMethod,
    pub from_unix_secs: u64,
    pub to_unix_secs: u64,
    pub summary: HistoricalPerformanceSummary,
    pub series: Vec<HistoricalCheckpointRow>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HistoricalCheckpointRow {
    pub timestamp_unix_secs: u64,
    pub chain: hpm_domain::Chain,
    pub block_number: u64,
    pub block_hash: alloy_primitives::B256,
    pub position_id: Option<hpm_domain::PositionId>, // None = portfolio aggregate row
    pub protocol: Option<String>,
    pub layer_depth: Option<u8>,
    pub onchain_mark_base_raw: Option<String>,
    pub swap_realizable_base_raw: Option<String>,
    pub inefficiency_gap_bps: Option<u32>,
    pub external_cashflow_base_raw: String,
    pub principal_base_raw: String,
    pub native_yield_base_raw: String,
    pub swap_fees_base_raw: String,
    pub incentives_base_raw: String,
    pub protocol_fees_base_raw: String,
    pub gas_fees_base_raw: String,
    pub realized_pnl_base_raw: String,
    pub unrealized_pnl_base_raw: String,
    pub cumulative_twr_bps: Option<i64>,
    pub cumulative_mwr_bps: Option<i64>,
    pub completeness: ValuationCompleteness,
}
```

- **CSV Export Columns (RFC 4180, UTF-8, deterministic sort by `(timestamp_unix_secs, chain, position_id)`)**:
  `timestamp_utc,chain_id,block_number,block_hash,position_id,protocol,layer_depth,base_currency,onchain_mark_base,swap_realizable_base,spread_bps,external_cashflow_base,principal_base,native_yield_base,swap_fees_base,incentives_base,protocol_fees_base,gas_fees_base,realized_pnl_base,unrealized_pnl_base,twr_bps,mwr_bps,completeness`

#### Requirement: `ACCT-003` Generalized RPC-Only Historical Reconstruction
`hpm-accounting` SHALL reconstruct complete time-series `HistoricalAnalyticsExport` reports for ANY arbitrary EVM address purely via `ErpcClient` archive RPCs and chunked `eth_getLogs`, accurately distinguishing external cashflows from yield/incentives/fees, and SHALL pass reconciliation validation on the 3 held-out benchmark addresses without any address-specific branching or hardcoded data.

##### Scenario: Reconstructing historical performance across deposit, yield, claim, and partial exit
- **GIVEN** an arbitrary wallet address that deposited `10 WETH`, accrued `0.25 WETH` staking/LP yield, claimed `0.10 WETH` worth of `AERO` incentives, paid `0.02 WETH` gas, and withdrew `4 WETH` externally over a 90-day window
- **WHEN** `hpm analyze --address <addr> --from <t0> --to <t1> --reconcile-export report.csv` executes via eRPC
- **THEN** external cashflow totals `-4 WETH` (net of `+10` initial principal), `TotalPnL == +0.33 WETH` (`+0.25` yield `+ 0.10` incentives `- 0.02` gas), and `TWR` accurately reflects percentage return independent of the `-4 WETH` external withdrawal timing.

---

## 5. Creusot (`creusot.rs`) Formal Verification Specification (`REQ-E04`)

### 5.1 Verification Boundary & Isolated `verification/` Workspace Architecture

Deductive verification with **Creusot** (Pearlite -> Why3 -> Alt-Ergo / Z3 / CVC5 SMT solvers) targets **three concrete production kernels** in `crates/hpm-kernel` (aligned with GPT-6.2-sol §5):

| Verification Layer | Scope | Tooling | Guarantees |
|---|---|---|---|
| **Layer 1: Deductive Formal Proofs (3 Production Kernels)** | `crates/hpm-kernel`: **(A)** Checked `mul_div` & slippage/drain/health bounds; **(B)** Allocation conservation, unique custody-root tree sum & `RewriteWitness` flow netting; **(C)** DAG topological schedule, receipt-gated availability & `ExecutionId` approval digest validator | **Creusot (`creusot-contracts` + Why3 + Z3/Alt-Ergo)** in isolated `verification/` workspace | Mathematical proof over **ALL possible inputs** (panic-freedom, overflow-freedom, exact rounding & conservation) |
| **Layer 2: Bounded Bit-Vector & Concurrency Proofs** | 256-bit/512-bit limb carries (`U256`/`U512`) & cross-chain saga crash/reorg/message-interleaving safety | **Kani** (bounded bit-vectors) + **TLA+/TLC** (cross-chain saga safety/liveness) | Exhaustive bounded bit-level & distributed interleaving guarantees |
| **Layer 3: Property, Fuzz & Differential Testing** | `hpm-hcl` parser recovery, `hpm-flow` optimizer heuristics, `hpm-routing` solver convergence, protocol adapter math vs deployed Solidity | `proptest` + `cargo-fuzz` + `miri` + REVM/Solidity differential tests | Counterexample search & adapter parity |
| **Layer 4: Concrete EVM & Signed Fork Proofs** | Full lowered artifacts (`Weiroll`, `Makina`, `Multicall3`, `RawCalldata`) on Ethereum Mainnet & Base | `hpm-sim` (`revm 43.0.3`) + Foundry Anvil and base-anvil real-EOA signed forks (`SPEC-03`) | 100% real-world onchain execution parity |

**Isolated `verification/` Workspace Architecture (Stable Rust 1.100 Compatibility)**:
- The root workspace stays strictly on **stable Rust `1.100.0`** with a checked `Cargo.lock` and `cargo-nextest`.
- An excluded `verification/` workspace maintains its **own `Cargo.lock`, target directory, pinned Creusot revision, dated nightly toolchain, and Why3/SMT prover configuration**, referencing the **exact same `crates/hpm-kernel/src/*.rs` source files** (gated cleanly via `#[cfg_attr(creusot, ...)]` so stable builds compile the exact same executable Rust bodies!).
- Every `#[trusted]` external specification (e.g., wide 4-limb arithmetic boundary if delegated outside a direct limb-carry proof) is inventoried and audited explicitly; ZERO `#[trusted]` escapes are permitted inside kernel business logic.

### 5.2 Exact Creusot-Verified Kernel Modules & Pearlite Contracts

#### Kernel A (`hpm_kernel::fixed_point` & `risk_guards`) — Checked `mul_div` & Slippage/Drain Bounds
Proves panic-freedom, overflow-freedom, exact floor/ceil inequalities in unbounded mathematical `Int`, and conservation under basis-point scaling (`u128` kernel representation lifted cleanly to `U256` limb arithmetic via `DeepModel -> Int`):

```rust
use creusot_contracts::prelude::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Rounding {
    Down,
    Up,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KernelMathError {
    DivisionByZero,
    Overflow,
    Underflow,
}

/// Checked `a * b / d` over `u64` -> `u128` exact intermediate (lifted identically to 4-limb U256/U512).
#[ensures(d@ == 0 ==> result == Err(KernelMathError::DivisionByZero))]
#[ensures(match result {
    Ok(q) => d@ > 0 && match rounding {
        Rounding::Down => q@ * d@ <= a@ * b@ && a@ * b@ < (q@ + 1) * d@,
        Rounding::Up   => (q@ == 0 && a@ * b@ == 0)
                       || ((q@ - 1) * d@ < a@ * b@ && a@ * b@ <= q@ * d@),
    },
    Err(KernelMathError::DivisionByZero) => d@ == 0,
    Err(KernelMathError::Overflow)       => d@ > 0 && match rounding {
        Rounding::Down => a@ * b@ / d@ > u64::MAX@,
        Rounding::Up   => a@ * b@ > u64::MAX@ * d@,
    },
    Err(KernelMathError::Underflow)      => false,
})]
pub fn checked_mul_div_u64(
    a: u64,
    b: u64,
    d: u64,
    rounding: Rounding,
) -> Result<u64, KernelMathError> {
    if d == 0 {
        return Err(KernelMathError::DivisionByZero);
    }
    let prod: u128 = u128::from(a) * u128::from(b);
    let den: u128 = u128::from(d);
    let q: u128 = prod / den;
    let rem: u128 = prod % den;
    let rounded: u128 = match rounding {
        Rounding::Down => q,
        Rounding::Up => {
            if rem == 0 {
                q
            } else {
                match q.checked_add(1) {
                    Some(v) => v,
                    None => return Err(KernelMathError::Overflow),
                }
            }
        }
    };
    u64::try_from(rounded).map_err(|_| KernelMathError::Overflow)
}
```

#### Kernel B (`hpm_kernel::allocation_and_rewrites`) — Attribution Conservation, Custody-Root Aggregation & Flow Netting
Proves that:
1. Pro-rata claim attribution across $N$ logical positions NEVER exceeds observed onchain balance and leaves an exact non-negative residual summing to `observed_claim`.
2. Recursive nested tree valuation sums ONLY held nodes (`is_look_through_only == false`), proving double-counting of wrapped layers (`WETH -> wstETH -> Aerodrome -> Pendle`) is mathematically impossible.

```rust
use creusot_contracts::prelude::*;

#[logic]
#[variant(slice.len())]
pub fn sum_seq(slice: Seq<u128>) -> Int {
    pearlite! {
        if slice.len() == 0 {
            0
        } else {
            slice[0]@ + sum_seq(slice.subsequence(1, slice.len()))
        }
    }
}

/// Verifies `sum(attributions) + residual == observed_claim` with zero overflow.
#[requires(sum_seq(attributions@) <= u128::MAX@)]
#[ensures(match result {
    Ok(residual) => sum_seq(attributions@) + residual@ == observed_claim@
                 && sum_seq(attributions@) <= observed_claim@,
    Err(KernelMathError::Underflow) => sum_seq(attributions@) > observed_claim@,
    Err(KernelMathError::Overflow)  => true,
    Err(KernelMathError::DivisionByZero) => false,
})]
pub fn verify_claim_attribution(
    observed_claim: u128,
    attributions: &[u128],
) -> Result<u128, KernelMathError> {
    let mut total: u128 = 0;
    let mut i: usize = 0;
    #[invariant(i@ <= attributions@.len())]
    #[invariant(total@ == sum_seq(attributions@.subsequence(0, i@)))]
    while i < attributions.len() {
        let item = match attributions.get(i) {
            Some(&v) => v,
            None => return Err(KernelMathError::Overflow),
        };
        total = match total.checked_add(item) {
            Some(s) => s,
            None => return Err(KernelMathError::Overflow),
        };
        i += 1;
    }
    observed_claim
        .checked_sub(total)
        .ok_or(KernelMathError::Underflow)
}

/// Tree node valuation summary proving look-through layers are NEVER added to held NAV.
pub struct FlatTreeNode {
    pub nav_base: u128,
    pub is_look_through_only: bool,
}

#[logic]
#[variant(nodes.len())]
pub fn held_nav_spec(nodes: Seq<FlatTreeNode>) -> Int {
    pearlite! {
        if nodes.len() == 0 {
            0
        } else {
            let head = if nodes[0].is_look_through_only { 0 } else { nodes[0].nav_base@ };
            head + held_nav_spec(nodes.subsequence(1, nodes.len()))
        }
    }
}

#[ensures(match result {
    Ok(nav) => nav@ == held_nav_spec(nodes@),
    Err(KernelMathError::Overflow) => held_nav_spec(nodes@) > u128::MAX@,
    Err(_) => false,
})]
pub fn aggregate_tree_nav(nodes: &[FlatTreeNode]) -> Result<u128, KernelMathError> {
    let mut acc: u128 = 0;
    let mut i: usize = 0;
    #[invariant(i@ <= nodes@.len())]
    #[invariant(acc@ == held_nav_spec(nodes@.subsequence(0, i@)))]
    while i < nodes.len() {
        if let Some(node) = nodes.get(i) {
            if !node.is_look_through_only {
                acc = match acc.checked_add(node.nav_base) {
                    Some(v) => v,
                    None => return Err(KernelMathError::Overflow),
                };
            }
        }
        i += 1;
    }
    Ok(acc)
}
```

#### Kernel C (`hpm_kernel::schedule_and_approval`) — DAG Acyclicity, Receipt-Gated Availability, Netting & Approval Validator
Proves:
1. **DAG Acyclicity Certificate (`verify_topo_order`)**: Given an adjacency edge list `edges: &[(u32, u32)]` and proposed rank map `rank: &[u32]`, returns `true` if and only if $\forall (u, v) \in E: \text{rank}[u] < \text{rank}[v]$ (producers strictly precede consumers; no cycles).
2. **Opposing-Flow Netting Conservation (`net_opposing_flows`)**: Given supply $S$ and demand $D$ of identical `(Chain, AccountScope, AssetId)`, computes `(netted, rem_supply, rem_demand)` proving $0 \le \text{netted} = \min(S, D)$, exact raw-unit conservation, and maximal netting ($\text{rem\_supply} = 0 \lor \text{rem\_demand} = 0$).
3. **Approval Digest & Receipt-Availability Gate (`verify_approval_gate`)**: Proves that an `ExecutionId` approval matches the exact candidate digest, has not expired (`now_secs <= expires_at_secs`), satisfies all policy limits, and rejects any bundle consuming an `AfterReceipt` inventory slot whose settlement flag is `false` (GPT-6.2-sol Failure Cases #1 & #7).

```rust
use creusot_contracts::prelude::*;

pub struct NettingResult {
    pub netted: u128,
    pub remaining_supply: u128,
    pub remaining_demand: u128,
}

#[ensures(result.netted@ == if supply@ <= demand@ { supply@ } else { demand@ })]
#[ensures(result.remaining_supply@ + result.netted@ == supply@)]
#[ensures(result.remaining_demand@ + result.netted@ == demand@)]
#[ensures(result.remaining_supply@ == 0 || result.remaining_demand@ == 0)]
#[ensures(result.remaining_supply@ - result.remaining_demand@ == supply@ - demand@)]
pub fn net_opposing_flows(supply: u128, demand: u128) -> NettingResult {
    if supply <= demand {
        NettingResult {
            netted: supply,
            remaining_supply: 0,
            remaining_demand: demand - supply,
        }
    } else {
        NettingResult {
            netted: demand,
            remaining_supply: supply - demand,
            remaining_demand: 0,
        }
    }
}

/// Verifies a topological rank assignment proves strict acyclicity across all DAG edges.
#[ensures(result == forall<k: Int> 0 <= k && k < edges@.len() ==>
    (edges@[k].0@ < rank@.len() && edges@[k].1@ < rank@.len()
     && rank@[edges@[k].0@]@ < rank@[edges@[k].1@]@))]
pub fn verify_topo_order(edges: &[(u32, u32)], rank: &[u32]) -> bool {
    let mut i: usize = 0;
    #[invariant(i@ <= edges@.len())]
    #[invariant(forall<k: Int> 0 <= k && k < i@ ==>
        (edges@[k].0@ < rank@.len() && edges@[k].1@ < rank@.len()
         && rank@[edges@[k].0@]@ < rank@[edges@[k].1@]@))]
    while i < edges.len() {
        let edge = match edges.get(i) {
            Some(&e) => e,
            None => return false,
        };
        let from_idx = match usize::try_from(edge.0) {
            Ok(idx) => idx,
            Err(_) => return false,
        };
        let to_idx = match usize::try_from(edge.1) {
            Ok(idx) => idx,
            Err(_) => return false,
        };
        let r_from = match rank.get(from_idx) {
            Some(&r) => r,
            None => return false,
        };
        let r_to = match rank.get(to_idx) {
            Some(&r) => r,
            None => return false,
        };
        if r_from >= r_to {
            return false;
        }
        i += 1;
    }
    true
}
```

#### Kernel A & C Extension (`hpm_kernel::risk_guards` & `verify_approval_gate`) — Slippage/Drain Guard & Approval Digest Binding
Proves exact cross-multiplied drain detection with ZERO rounding bypass (an attacker CANNOT sneak past `max_drain_bps` via integer division truncation!) AND exact `ExecutionId` + receipt-availability approval gating:

```rust
use creusot_contracts::prelude::*;

/// Exact cross-multiplied scam/drain check: returns `true` (BREACH / BLOCK)
/// iff `post_base < pre_base` AND `(pre_base - post_base) * 10_000 > pre_base * max_drain_bps`.
#[requires(max_drain_bps@ <= 10_000)]
#[requires(pre_base@ <= u64::MAX@)]
#[requires(post_base@ <= u64::MAX@)]
#[ensures(result == (post_base@ < pre_base@
    && (pre_base@ - post_base@) * 10_000 > pre_base@ * max_drain_bps@))]
pub fn exceeds_drain_guard(pre_base: u64, post_base: u64, max_drain_bps: u32) -> bool {
    if post_base >= pre_base {
        return false;
    }
    let loss: u128 = u128::from(pre_base - post_base);
    let lhs: u128 = loss * 10_000u128;
    let rhs: u128 = u128::from(pre_base) * u128::from(max_drain_bps);
    lhs > rhs
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReceiptGate {
    NotRequired,
    Pending,
    Settled,
}

/// Verifies an execution candidate matches its approved ExecutionId, is unexpired,
/// and has settled any required AfterReceipt dependency before broadcast
/// (zero boolean parameters, adhering to `clippy.toml` `max-fn-params-bools = 0`).
#[ensures(result == (candidate_exec_id == approved_exec_id
    && now_secs@ <= expires_at_secs@
    && receipt_gate != ReceiptGate::Pending))]
pub fn verify_approval_gate(
    candidate_exec_id: [u8; 32],
    approved_exec_id: [u8; 32],
    now_secs: u64,
    expires_at_secs: u64,
    receipt_gate: ReceiptGate,
) -> bool {
    candidate_exec_id == approved_exec_id
        && now_secs <= expires_at_secs
        && receipt_gate != ReceiptGate::Pending
}
```

#### Kernel D (`hpm_kernel::policy_math`) and the Kernel C Extension `evaluate_gate_freshness` — Desired-State Policy Math (`ADR-028`)
Added by the `declarative-desired-state` change (design §5.6, PR-08). Kernel D ships as Kernels A to C do: production code in `crates/hpm-kernel/src/policy_math.rs`, the Creusot mirror `verification/creusot/src/kernel_d_policy_math.rs` with Pearlite contracts, `check-kernel-sync.py` parity with `--self-test` mutations, and hand-written Z3 VCs in `verification/smt/kernel_d_policy_math.smt2` (`VC-D01` to `VC-D11` and the negative `NEG-D01`); `cargo creusot prove` is not run in CI (design DD-17). All arguments are `u128` or `u64`; no function divides where a cross-multiplication suffices.

| Function | Contract (proved shape) | Errors and edges |
|---|---|---|
| `split_exact_u128(total, weights, out)` | `Σ out = total`; `out[i] = ⌊total·wᵢ/W⌋` for `i < n−1`; the last entry gets the remainder (`< n`) | `InvalidInput` for empty weights, a zero weight or a length mismatch; `Overflow` when `Σ weights > u128::MAX`; the remainder can lift a zero floor on the last entry only, so callers check the last floor themselves |
| `check_exact_allocation(total, amounts, max)` | `Exact` iff `0 < len ≤ max`, every amount `> 0` and `Σ = total` | first failure in the order `Empty → TooManyEntries → ZeroEntry → Overflow / SumMismatch` |
| `share_within_tolerance(amount, total, share_bps, tol)` | `|amount·10⁴ − total·share| ≤ total·tol` (256-bit cross products) | `InvalidBps` above `10_000`; every split entry is inside the band whenever `total · tol ≥ (n − 1) · 10⁴` |
| `deviation_exceeds(observed, target, tol, min_change)` | `|o − t|·10⁴ > t·tol` and `|o − t| ≥ min_change` | `InvalidBps` above `10_000`; `target = 0` makes every non-zero observation a deviation |
| `verify_round_conservation(received, moved, carried)` (`INV-POL-02`) | `Ok` iff `received = Σ moved + carried` | `Overflow` (Σ moved > `u128::MAX`), `Underflow` (Σ moved > received), `InvalidInput` otherwise |
| `fee_drag_within_bps(value, cost, max_bps)` (`INV-POL-01`) | `cost·10⁴ ≤ value·max_bps` | `InvalidBps` above `10_000` |
| `min_economic_amount(cost, max_bps)` | `⌈cost·10⁴ / max_bps⌉`, the exact dual of `fee_drag_within_bps` for every valid cap (`VC-D09`) | `Ok(0)` at zero cost; `Overflow` when no `u128` value is economic (the ceiling exceeds `u128::MAX`, or `max_bps = 0` with a positive cost); never divides by zero |
| `compound_threshold_met(accrued, cost, principal)` | `accrued² ≥ cost·(2·principal + cost)` over U256 limb pairs; a right side above 256 bits gives `false`, which is exact | none; `true` at zero cost, so the due rule adds `accrued > 0` (SPEC-12 §2.4) |
| `evaluate_time_gate(now, last, cooldown)` | `Open` iff `now ≥ last + cooldown`, else `Deferred { earliest = last + cooldown }` | `Overflow` when `last + cooldown > u64::MAX` |
| `evaluate_gate_freshness(plan_block, gate_block, gate_ts, now, max_age)` (Kernel C, `VC-D11`) | `BeforePlanBlock` iff `gate_block < plan_block` (checked first); else `Stale` iff `|now − gate_ts| > max_age`; else `Fresh` | two-sided: a gate timestamp more than `max_age` ahead of `now` fails closed like an old one; `gate_block = plan_block` is allowed; `evaluate_approval_gate` is unchanged |

#### Requirement: `ACCT-004` Mandatory Creusot Proof CI Gate
All three production kernels inside `crates/hpm-kernel` (`fixed_point`/`risk_guards`, `allocation_and_rewrites`, `schedule_and_approval`) SHALL maintain 100% proved Why3/SMT Verification Conditions inside the excluded `verification/` workspace under `cargo creusot` with zero `#[trusted]` escapes on arithmetic, conservation, or approval bodies.

##### Scenario: Subtle rounding bug introduced into drain guard
- **GIVEN** a regression changing `lhs > rhs` in `exceeds_drain_guard` to truncated division `(loss * 10_000) / pre_base > max_drain_bps`
- **WHEN** CI runs `cargo xtask creusot-check`
- **THEN** the SMT solver produces a counterexample where fractional basis points exceed `max_drain_bps` while truncated integer division rounds down, failing the VC and blocking the merge.

---

## 6. Failure Modes & Completeness Guarantees

| Failure Mode | System Behavior |
|---|---|
| Missing or stale oracle price during valuation | Marks `DualValuation.completeness = Incomplete`, preserves `Known::Stale` / `Known::Unavailable` (NEVER substitutes `0`) |
| Unwind route reverts in local REVM | Sets `swap_realizable_base = None`, `status = CriticalAnomalyOrTrap`, attaches decoded revert & blocks approval |
| Archive RPC node rate-limited or pruned during historical scan | `ErpcClient` fails over to archive-tier upstream (`SPEC-08`); unrecoverable checkpoints emit `completeness = Partial` with explicit missing block list (never interpolated silently!) |
| Debt repaid inside full unwind | Gross/repayment/fees/net bridge ensures debt is NOT subtracted a second time from net proceeds |
| Shared fungible receipt rounding remainder | Explicit `RoundingResidual` attribution entry satisfies Creusot `sum(attributions) + residual == observed_claim` |
