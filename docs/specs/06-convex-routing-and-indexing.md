# SPEC-06: Onchain Pool Indexer & Convex Multi-Hop Gas-Aware Swap Optimizer

**Status:** Draft (Phase 1 — Architecture & Formal Specifications)  
**Schema Version:** `1.0.0`  
**Amended:** 2026-11-30 by [ADR-028](../adr/028-declarative-desired-state-model.md) (desired-state routing: flow-only netting, routes at the observation block, fail-closed hydration, §5.6) and design DD-15 (`--compare-1inch` leaves `hpm plan` in DS-3)\
**Owned Crates:** `crates/hpm-pool-state` (pure state structures), `crates/hpm-indexer` (RPC-only hydration & persistence), `crates/hpm-routing` (pure deterministic solver — **zero `hpm-rpc` dependency**)  
**Upstream Dependencies:** `crates/hpm-domain`, `crates/hpm-kernel`, `crates/hpm-protocols`, `crates/hpm-rpc` (`hpm-indexer` only)  
**Cross-Spec Interfaces:** `02-flow-graph-and-execution.md`, `03-revm-and-fork-verification.md`, `04-position-accounting.md`, `05-protocols-and-contracts.md`, `08-erpc-and-data-layer.md`, `13-desired-state-engine.md`

---

## 1. Mathematical Foundation & Prohibited Router Anti-Patterns

`hpm-routing` is designed 100% clean-room from Angeris et al. CFMM convex trading-set theory and enforces five hard mathematical invariants that eliminate the classic failure modes of naive DeFi routing prototypes:

| Prohibited Router Anti-Pattern | Fatal Mathematical / Engineering Flaw | Mandatory Corrective Rule in `hpm-routing` |
|---|---|---|
| Single scalar flow variable across input/output tokens or uncoupled pairwise `x*y=k` | **1:1 Token-Unit Conservation Bug**: Treating distinct assets with one unitless flow variable fabricates arbitrage value, and quoting multi-token pools pairwise without updating reserves violates physical state conservation. | Every pool $i$ MUST maintain distinct input vector $\Delta_i \in \mathbb{R}_+^{n_i}$ and output vector $\Lambda_i \in \mathbb{R}_+^{n_i}$ in native token units, linked strictly by pool $i$'s physical trading invariant $\phi_i$. |
| Bilinear per-user product constraints (`x_out * X_in == x_in * X_out`) & synthetic curves | **Non-Convexity (`DCPError`) & Fake Curves**: Bilinear products are rejected by conic solvers, and applying fixed synthetic curves or raw token-count weights ignores real decimals and liquidity depth. | Net all opposing user/position demands into a single aggregate net-trade vector $\Psi$ BEFORE calling the CFMM solver (CoW internal netting at zero AMM fee). Allocate exact integer proceeds back to positions deterministically in `hpm-kernel`. |
| Smooth zero-intercept gas penalty & independent per-user pool copies | **Zero-Intercept Gas Fallacy & Shared-Pool Double-Quoting**: Smooth gas through `(0, 0)` permits microscopic unprofitable dust splits, adding quadratic penalties atop concave curves distorts KKT equalization, and quoting shared pools from initial reserves overestimates realized output. | Model gas as a **discontinuous fixed step cost** $g_i z_i + g_{\text{tick}} \cdot k_{\text{ticks}}$ ($z_i \in \{0,1\}$) solved via active-set selection; NEVER double-count curvature; NEVER quote a shared pool twice from initial reserves! |
| Unverified solver APIs or unitless dimensional sums (`sum(*->WBTC) = s_eth`) | **Dimensional Corruption & Non-Compiling FFI**: Mixing units across assets or depending on brittle C/Fortran solver bindings breaks reproducibility and safety. | Pin verified pure-Rust `clarabel` (`Apache-2.0`, zero C/Fortran BLAS) behind a dedicated conic builder + dual-decomposition solver with dimensional unit tests. |
| Raw ERC-20 slot guessing & unpinned wall-clock RPC queries | **Broken Storage Proofs & Torn Reads**: Hardcoded storage slot assumptions fail on non-standard tokens/proxies, and wall-clock RPC queries mix state across blocks. | All state reads flow exclusively through `hpm-rpc` -> `erpc` pinned to EIP-1898 `block_hash`; all simulations run in local `revm` (`hpm-sim`; `=43.0.3` since decision D4, `=42.0.1` before, [SPEC-03](./03-revm-and-fork-verification.md) §5.1). |

**What we keep & License Firewall**: We adopt pure-Rust **`clarabel`** (`Apache-2.0`, LP/QP/SOCP/PowerCone/ExpCone, zero C/Fortran BLAS) as one solver backend inside a clean-room routing engine running on a dedicated CPU threadpool (`rayon`/bounded worker threads, never blocking Tokio async executors), using **`scc`** over `dashmap` for async-safe snapshot publication. Per the project license firewall (`docs/research/skills-and-prior-art/PRIOR_ART_REVIEW.md`), third-party source-available routers (`propeller-heads/fynd` under Fynd License 1.0 and `tycho` requiring proprietary APIs) are strictly banned; Path Frank-Wolfe, Dual Decomposition, and hybrid REVM ranking are implemented 100% clean-room.

---

## 2. Crate Separation & Zero-`dyn` Data Architecture

Following the GPT-6.2 architectural review, pool state, RPC indexing, and mathematical routing are strictly separated:

```mermaid
flowchart LR
    ERPC["Local eRPC Proxy"] --> RPC["hpm-rpc (Multicall3 + eth_getLogs)"]
    RPC --> IDX["hpm-indexer (Delta Sync + redb/rkyv)"]
    PROTO["hpm-protocols (Exact U256 Swap Math)"] --> IDX
    PROTO --> RT["hpm-routing (Pure Convex + Exact Replay)"]
    IDX -->|"Immutable Arc<PoolSnapshot>"| STATE["hpm-pool-state (CSR + SoA + Roaring)"]
    STATE --> RT
    KERNEL["hpm-kernel (Creusot Checked Math)"] --> RT
    RT -->|"Top-M Candidate RoutePlans"| LOWER["hpm-lowering -> hpm-sim (REVM 43)"]
```

- **`hpm-pool-state`** depends ONLY on `hpm-domain`. Contains cache-aligned, immutable, zero-copy-deserializable snapshot buffers.
- **`hpm-routing`** depends ONLY on `hpm-pool-state`, `hpm-protocols`, `hpm-kernel`, and `hpm-domain`. It has **ZERO network or RPC dependencies** — guaranteeing deterministic replay, reproducible fuzzing, and sub-50ms warm solve benchmarks!
- **`hpm-indexer`** owns RPC hydration via `hpm-rpc` (`erpc`), factory discovery, log delta application, reorg rollback, and disk persistence (`redb` + `rkyv`).

---

## 3. Non-Traditional High-Performance Data Structures (`hpm-pool-state`)

Every hot-path lookup and solver inner loop avoids pointer-chasing (`HashMap<Address, Box<dyn Pool>>`), `dyn` trait objects, heap allocations, and panics:

### 3.1 Dense Integer Interning
- `TokenId(u32)` and `PoolId(u32)` replace 20-byte `Address` keys across the graph and solver.
- Bidirectional lookup tables (`Address -> TokenId` via `hashbrown::HashMap` with `foldhash` built once at snapshot load; `TokenId -> TokenMeta` via flat `Vec` slice indexing with checked `.get()`).
- `TokenMeta` stores `address`, `decimals`, compact bitflags `flags: TokenFlags(u8)` (bit 0: `FEE_ON_TRANSFER`, bit 1: `REBASING`, bit 2: `PAUSABLE` — keeping struct bool count at `0`, compliant with `max-struct-bools = 2`), `base_price_hint`, and `custody_kind` (`Native | FungibleErc20 | VaultShare`).

### 3.2 Compressed Sparse Row (CSR) Token-Pool Hypergraph
Multi-token pools (Curve 3pool, Balancer 4-token weighted, Uniswap v4 singleton pairs) form a **bipartite hypergraph** stored in two flat CSR arrays (zero `Vec<Vec<_>>` indirection, single L1/L2 cache line per hub token):

```rust
pub struct PoolGraphCsr {
    pub num_tokens: u32,
    pub num_pools: u32,
    /// Length = num_tokens + 1. Pools touching token `t` are at
    /// `token_pool_indices[token_offsets[t]..token_offsets[t + 1]]`.
    pub token_offsets: Box<[u32]>,
    pub token_pool_indices: Box<[PoolId]>,
    /// Length = num_pools + 1. Tokens belonging to pool `p` are at
    /// `pool_token_indices[pool_offsets[p]..pool_offsets[p + 1]]`.
    pub pool_offsets: Box<[u32]>,
    pub pool_token_indices: Box<[TokenId]>,
    /// Flat lookup from PoolId -> (ProtocolTag, dense row index inside protocol's SoA table).
    pub pool_locator: Box<[PoolLocator]>,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PoolLocator {
    pub protocol_tag: PoolKindTag, // u8 enum: UniV2, AeroStable, ClmmV3, AeroCl, UniV4, CurveNg, BalancerV3, Pendle, Erc4626
    pub flags: u8,                 // bit 0: active, bit 1: verified_codehash, bit 2: hook_safe, bit 3: paused
    pub row_index: u32,            // dense index in protocol-partitioned SoA array
}
```

### 3.3 Protocol-Partitioned Structure-of-Arrays (SoA) State Buffers
Instead of a heterogeneous `Vec<PoolEnum>` padded to the largest variant (wasting cache lines on Curve/Pendle arrays during UniV2 scans), each pool family owns its own contiguous SoA table:
- **`UniV2SoA`**: `reserve0: Box<[u128]>`, `reserve1: Box<[u128]>`, `fee_bps: Box<[u16]>`, `gas_overhead: Box<[u32]>`.
- **`AeroStableSoA`**: `reserve0: Box<[U256]>`, `reserve1: Box<[U256]>`, `dec0_scale: Box<[U256]>`, `dec1_scale: Box<[U256]>`, `fee_ppm: Box<[u32]>`.
- **`ClmmSoA`** (Uniswap v3, Aerodrome/Velodrome Slipstream, PancakeSwap v3):
  - Hot header arrays: `sqrt_price_x96: Box<[U256]>`, `tick: Box<[i32]>`, `liquidity: Box<[u128]>`, `fee_ppm: Box<[u32]>`, `tick_spacing: Box<[i32]>`, `tick_page_range: Box<[RangeU32]>`.
  - **Sparse Initialized-Tick Pages**: Contiguous sorted `tick_idx: Box<[i32]>` and `liquidity_net: Box<[i128]>` arrays covering the hydrated active window (default $\pm 20\%$ spot price around `tick`, dynamically expandable on demand via batched `Multicall3` `tickBitmap` reads). Out-of-window trades enforce a strict **hydrated capacity bound** — never extrapolating unhydrated liquidity!
- **`UniV4SoA`**: `pool_keys: Box<[PoolKey]>`, `hook_policy: Box<[HookPolicy]>`, plus shared CLMM tick-page representation.
- **`CurveNgSoA`**: `n_coins`, `balances`, `stored_rates`, `initial_a`, `future_a`, `initial_a_time`, `future_a_time`, `fee`, `offpeg_fee_multiplier`, `admin_fee`.
- **`BalancerSoA`**: `balances`, `weights_wad`, `scaling_factors`, `rate_providers`, `swap_fee_wad`, `amplification`.
- **`PendleLogitSoA`**: `total_pt`, `total_sy`, `total_lp`, `expiry`, `scalar_root`, `initial_anchor`, `ln_fee_rate_root`, `last_ln_implied_rate`, `py_index_stored`, `py_index_last_updated`.
- **`Erc4626EdgeSoA`**: Directed conversion edges `(asset -> share, share -> asset)` with `total_assets`, `total_supply`, `max_deposit`, `max_redeem`, `entry_fee_bps`, `exit_fee_bps`, `is_paused`.

### 3.4 Roaring Bitmaps for O(1) Subgraph Filtering
Each `PoolSnapshot` carries pre-built **`roaring::RoaringBitmap`** indices over `PoolId`:
- `active_pools`: verified bytecode, non-paused, non-zero liquidity.
- `by_protocol[ProtocolTag]`: instant protocol allow/deny (`exclude_protocols` bitmask).
- `hook_safe_pools`: excludes `DeniedHook` UniV4 pools.
- `liquid_tier_pools`: pools whose approximate base-currency TVL reached `HydrationConfig::min_liquid_tier_e18` at their first read (default `0`: every pool with liquidity). After every applied block the `ACTIVE` flag, `active_pools` and this bitmap follow the reserves and liquidity in the snapshot: an emptied pool leaves all three, and a pool that is funded later enters all three without a second check of its value.
- `touching_hubs`: pools incident to chain hub tokens (`WETH`, `USDC`, `USDT`, `DAI`, `wstETH`, `cbBTC`, `WBTC`).

Subgraph pruning intersects bitmaps via SIMD bitwise `AND` in `< 5 µs`!

### 3.5 Zero-Copy Persistence (`rkyv` mmap + `redb` ACID Journal)
- **Warm Snapshots (`rkyv`)**: Serialized to `data/snapshots/<chain_id>/<block_number>_<block_hash>.rkyv` with aligned byte layout (`rkyv::check_archived_root` validated on open — zero unsafe unchecked casts!). Cold process startup maps the latest snapshot into memory in `< 2 ms`.
- **Incremental State & Reorg Journal (`redb`)**: Pure-Rust ACID embedded B-tree database (`data/index.redb`) storing:
  - `blocks(chain_id, block_num) -> BlockHeaderMeta { block_hash, parent_hash, timestamp, base_fee }`
  - `pool_registry(chain_id, pool_address) -> PoolDiscoveryMeta { protocol, codehash, verified_block, tokens }`
  - `block_deltas(chain_id, block_num, block_hash) -> CompressedPoolDeltas` (stores exact before/after pool state diffs so any L1/L2 reorg up to `max_reorg_depth` (default 128) unwinds cleanly in reverse block order without a full resync!).
  - Retention: each append also deletes, in the same transaction, that chain's rows older than `2 × (max_reorg_depth + 63)` blocks (default 382; `max_reorg_depth` is that chain's own, and nothing is deleted before it is known) in all four journal tables, but never a row at or above the last on-disk snapshot. Rollbacks do not bring deleted rows back, so the window covers two maximum-depth reorgs in a row, each unwinding up to 63 blocks below its common ancestor to the last block whose pool state was read (one read covers at most 64 blocks); a third before the journal has regrown fails closed. Any reorg past the kept rows or `max_reorg_depth` is refused with `DeepReorgBeyondJournal` (`E7003`), and `hpm index` then rehydrates the chain.
  - `ts_to_block(chain_id, timestamp_bucket) -> block_num` (monotonic index supporting `SPEC-08` historical analytics!).
  - Refreshed and log-only rows: a `block_deltas` row that applied only logs is marked as such. A rollback never stops there, and the last row of the journal is always a refreshed one (see §4, `M10`).
  - Commit order of a sync: discovery records and refresh bindings of new pools, then the journal rows, then factory watermarks, then the snapshot file. While the discovery records and the journal may disagree, a marker in the discovery database says so. The next sync, or the next open, then drops every record above the journal tip. A chain without a marker, as older versions leave it, is cleaned the same way once. A rollback sets the same marker before it cuts the journal.
- **Arena-Allocated Solver Scratchpads**: Each `RouteRequest` allocates its candidate graph, CSR sub-matrices (`clarabel::algebra::CscMatrix`), and tick-walk scratch vectors inside a pre-sized `bumpalo::Bump` arena reset between solves — zero global allocator contention and zero per-iteration heap thrash.

---

## 4. Pre-Execution Pool State Hydration (RPC-Only via eRPC)

1. **Discovery Bootstrap**:
   - Deterministic bootstrap from verified factories in `contracts/manifest.toml` (UniV2/V3/V4 `PoolCreated`/`Initialize`, Aerodrome/Velodrome `PoolCreated`, Curve NG `PlainPoolDeployed`, Pendle `CreateNewMarket`, explicit ERC-4626/Morpho/Beefy registry entries).
   - Every newly discovered pool MUST pass `eth_getCode` verification (matching expected factory pool clone/codehash or verified registry entry) and non-zero reserve sanity check before entering `active_pools`.
2. **Continuous & Pre-Execution Delta Sync**:
   - **Background mode (`hpm-indexer` daemon)**: Tails head blocks via `erpc` (`eth_getBlockByNumber` + chunked `eth_getLogs` for `Swap`, `Sync`, `Mint`, `Burn`, `ModifyLiquidity`, `TokenExchange`, `Transfer` events), checks `parent_hash == local_tip.block_hash` (rolling back `block_deltas` on reorg!), and refreshes the pools whose state logs do not carry via batched `Multicall3.aggregate3` at the exact pinned `block_hash`.
   - **Refresh rule (`M10`)**: a snapshot that is published, or that can be recovered from disk or from the journal, never carries pinned state (Curve NG, Balancer, Pendle, ERC-4626, pool fees, extended AMMs) older than its own block. The engine has three modes (`NonLogRefreshMode`):
     - `EveryBlock` (engine default) refreshes at every synced block, so every journal row describes the pinned state of its block.
     - `PublishedBlockOnly` (`hpm index`) applies the logs of every block but refreshes once, at the last block of the sync call, and at one block per snapshot cadence (at most 56 blocks) in a longer catch-up. If such an intermediate block cannot be read, up to four later ones are tried, within 64 blocks of the previous refresh; the last block of the sync call is never replaced. The blocks in between are committed in one transaction with the refreshed block that follows them. If that refresh fails, or the process stops, none of them is kept and the previous refreshed block stays published. A reorg rolls back to the newest refreshed common ancestor and syncs the blocks above it again. A pool created in between is hydrated at its own block and committed with the same refreshed block. If its own block cannot be read, it is hydrated at one of the next blocks of the window instead (up to six tries, the last at the window's end), and starts from its state there. `EveryBlock` has no such way out: it has to publish the creation block itself, and waits until that block can be read.
     - `TouchedByLogsOnly` refreshes only the pools that emitted a log in the block. It does not meet the rule for a pool whose state changes without a log, such as accruing yield.
     - Header, parent-hash and log `blockHash` checks are the same in every mode.
   - **Eligibility**: whether a pool can be routed through is decided from the balances that the same snapshot publishes, after the block's logs and pinned reads are applied. A pool drained in block `n` is out of routing in the snapshot of block `n`, and one created empty and funded in block `n` is in. This needs no request and no journal row: a rollback, a journal replay and the loading of a snapshot file derive it again. Two cases remain that only a full re-index picks up: a Pendle market or a classic (pre-NG) Curve pool that is empty at its first read is rejected and not tried again, and a Uniswap v3 pool created without a price stays out until its first `Swap`, because `Initialize` is not followed.
   - **Lost Pendle router**: a market reports its fee per router and answers for any address, so it is never read without a known one. If its saved router is missing, the manifest's router is used (the one swaps go through), or without a manifest the router that all other markets of the chain share. The router is saved once a sync has succeeded with it. If neither exists, the sync fails.
   - **Failed reads**: if an optional read of a routable pool (a fee, a fee cap, a metapool price) fails inside a good response, it is repeated once at the same pin. If it fails again, the pool leaves routing until a refresh succeeds; an old value never stands in for it. A failed required read (balances, reserves) still fails the whole block.
   - **Pre-execution JIT refresh (`hpm plan` / `hpm simulate`)**: Before solving a `RouteRequest`, `hpm-indexer` pins the latest head `SnapshotHeader { block_number, block_hash, timestamp, base_fee }`, runs 1–2 batched `Multicall3` calls via `erpc` to hydrate the exact live reserves, `slot0`, active `tickBitmap` words, and ERC-4626 exchange rates of the top-`K` candidate pools (plus any pool touched by the user's HCL positions), producing a fresh atomic `Arc<PoolSnapshot>` in `~40–120 ms` over public RPCs (`< 5 ms` over local Reth).
3. **Desired-state hydration (schema 2.0.0, fail closed)**:
   - The snapshot is taken at the **observation block** of the plan, not at the latest head: a stored snapshot is advanced to that block before routing, and the router's result carries the snapshot's block hash, which must equal the observation's (`E6100`, `INV-DS-03`).
   - No seed fallbacks: a pool whose fee, curve kind or tick spacing cannot be read at the pinned block is left out, never given a default.
   - Every pool carries a **fee cap** stored in the pool archive (an archive format bump). The cap is read through the `fee_cap_ppm` template of the provider venue that names the pool's kind and is passed to hydration as data; a pool without a known cap is left out.
   - **Seeds come from providers.** The pools that seed a desired-state snapshot are the provider library's venue pools and the pools a strategy names; `hpm index` stops seeding the single pre-merger Aerodrome pool it seeds today (decision D5).
   - **Import discovery lists candidates only.** `hpm import --discover` lists candidates from wallet discovery and binds none; a staked NFT is offered only with the pinned gauge-membership check (discovery treats an NFT transferred to a gauge as closed), and empty stakes are skipped.

---

## 5. Mathematical Formulation & Hybrid 5-Stage Solver Pipeline (`hpm-routing`)

**Core Principle (GPT-6.2 Advisory)**: *Convex optimization generates candidate allocations; protocol-exact `U256`/`I256` execution math and local REVM simulation decide what gets signed. Zero `f64` quantities ever reach execution calldata.*

### 5.1 Stage 1 — Candidate Subgraph Extraction & CoW Portfolio Netting
Given `RouteRequest { chain_id, demands: SmallVec<[TokenDemand; 8]>, max_hops, max_splits, gas_price_wei, base_currency, exclude_protocols }`:
1. **Internal Portfolio Netting (Zero-Fee CoW)**: When `hpm-flow` batches multiple position transitions (`Position A` selling `USDC` for `WETH`, `Position B` selling `WETH` for `USDC`), net opposing flows within the same custody domain and availability epoch first (subject to `hpm-flow` rewrite witness confirming per-position claim invariants, Failure Case #6). Only the net residual demand vector $d \in \mathbb{R}^{|T|}$ enters onchain AMM routing! **Schema 2.0.0 (`NettingMode::FlowOnly`):** netting happens once, in the `hpm-flow` passes ([SPEC-02](./02-flow-graph-and-execution.md) §2.2), so the router skips its own opposite-pair netting for desired-state requests and keeps only residual aggregation and the allocation of proceeds back to demands. Schema-1.x requests keep `NettingMode::RouterCow` until DS-6.
2. **Roaring Bitmap Pruning & Bounded Beam Enumeration**:
   - Filter `active_pools & hook_safe_pools & liquid_tier_pools & !excluded_protocols`.
   - Run bidirectional bounded-hop BFS/beam search (`max_hops <= 4`, default `3`) from source tokens to target tokens through chain hub tokens, pruning dominated parallel pools via spot marginal rate + depth heuristics to retain at most `|P_cand| <= 32` candidate pools and `|E_paths| <= 24` simple candidate routes.

### 5.2 Stage 2 — Continuous Convex CFMM Relaxation (Angeris et al. 2022 / Diamandis et al. 2023)
Let each candidate pool $i \in \mathcal{P}_{\text{cand}}$ have local token index map $A_i \in \{0,1\}^{|T| \times n_i}$, pinned reserves $R_i$, fee factor $\gamma_i \in (0, 1]$, input vector $\Delta_i \in \mathbb{R}_+^{n_i}$, and output vector $\Lambda_i \in \mathbb{R}_+^{n_i}$ (normalized by $10^{-\text{decimals}}$ during `f64` solve for $\kappa \sim 1$ numerical conditioning).

$$\begin{aligned}
\max_{\{\Delta_i, \Lambda_i\}, \Psi} \quad & U(\Psi) \;-\; \text{GasCost}(S) \\
\text{s.t.} \quad & \Psi = \sum_{i \in S} A_i (\Lambda_i - \Delta_i) \\
& \phi_i(R_i + \gamma_i \Delta_i - \Lambda_i) \ge \phi_i(R_i) \qquad \forall i \in S \\
& 0 \le \Delta_i \le \Delta_i^{\max}, \quad 0 \le \Lambda_i \le \Lambda_i^{\max} \\
& \Psi_t + d_t^{\text{in}} \ge 0 \quad \forall t \in T_{\text{src}}, \qquad \Psi_t = 0 \quad \forall t \in T_{\text{mid}}
\end{aligned}$$

where $U(\Psi) = \sum_{t \in T_{\text{dst}}} w_t \Psi_t$ maximizes net terminal output in the chosen base denomination (or minimizes exact input spend for exact-out demands).

**Exact Convex Representation per Protocol Archetype**:

| Venue Archetype | Continuous Convex Constraint ($\phi_i$) | Exact Discrete Execution Oracle (`U256`/`I256`) |
|---|---|---|
| **UniV2 / Aero Volatile / SushiV2** | Exact rotated SOCP in `clarabel`: $\left\| \begin{bmatrix} 2\sqrt{x_i y_i} \\ (x'_i - y'_i) \end{bmatrix} \right\|_2 \le x'_i + y'_i$ (zero approximation error!). | Exact integer `getAmountOut` with deployment fee (`997/1000`, custom Aero bps) and floor division. |
| **Aerodrome / Velodrome Stable** | Concave upper-envelope hypograph cuts $\Lambda_i \le f_i(x_k) + f'_i(x_k)(\Delta_i - x_k)$ from $x^3 y + y^3 x \ge k$ (1–2 outer cutting-plane refinements). | Exact 18-decimal Newton iteration solving $y^3 x + y x^3 = k$ matching `Pool.sol::_get_y` rounding. |
| **UniV3 / AeroCL / VeloCL / PancakeV3** | Decompose hydrated active tick ranges $[P_a, P_b]$ into bounded constant-product SOCP segments (or exact piecewise concave hypograph at initialized tick boundaries — strictly concave because marginal price decreases monotonically across ticks!). Enforces hydrated window capacity cap $\Delta_i^{\max}$. | Exact `SwapMath.computeSwapStep` tick walk over `sqrtPriceX96` + signed `liquidityNet` + exact directional rounding (`mulDivRoundingUp`) + per-crossed-tick gas counter. |
| **Uniswap v4** | Same as CLMM for `Hookless` & `AllowlistedDeterministicHook`; `SimulationBoundedHook` uses local REVM-sampled concave probe points bounded to probed max size; `DeniedHook` excluded. | `PoolManager` flash-accounting `SwapParams` verified exclusively via local REVM simulation. |
| **Curve StableSwap-NG & CryptoSwap** | Concave tangent hypograph cuts from `get_dy(i, j, dx)` with current ramped $A(t)$, stored rates, and dynamic off-peg fee $\gamma(x)$. | Exact Vyper-parity integer Newton solver (`get_D`, `get_y`) with 255-iteration convergence bound; non-convergence returns explicit `Err(CurveNoConvergence)` and disqualifies pool. |
| **Balancer v2/v3 Weighted & Stable** | Native **`PowerConeT`** in `clarabel` for $\prod_k R_k^{w_k} \ge k$ (exact!); tangent cuts for ComposableStable / Gyro E-CLP. | Exact Balancer v3 Vault scaling factors, rate providers, and directional rounding up/down. |
| **Pendle v3/v4 Logit AMM** | Pre-maturity: concave tangent cuts from logit curve $p_{\text{imp}} = \frac{1}{\text{rateScalar}} \ln\left(\frac{p}{1-p}\right) + \text{rateAnchor}$ bounded strictly to domain $p \in (0, 1)$ and `expiry - now > 0`. Post-maturity: swaps disabled, directed 1:1 redemption edge only. | Exact `MarketMathCore.sol` fixed-point `LogExpMath` parity (checked `I256`/`U256`); explicit maturity transition error if `now >= expiry`. |
| **ERC-4626 / Spectra / wstETH** | Directed linear conversion edge $\Lambda_i = r_i \Delta_i$ bounded by onchain `maxDeposit` / `maxRedeem` capacity caps and entry/exit fees. | Exact `previewDeposit` / `previewRedeem` integer share rounding (down on deposit/redeem, up on mint/withdraw). |

**Dual Solver Strategy (Speed + Generality)**:
- **Fast Path (Single-Pair / Independent Concave Paths)**: When candidate paths are edge-disjoint, solve optimal split via **bracketed marginal-price equalization** (1D bisection/Brent root-finding on KKT shadow price $\lambda$ such that $f'_p(\Delta_p(\lambda)) = \lambda$ across active paths) in **`< 0.5 ms`**!
- **General Path (Shared Pools / Multi-Hop Cycles / Multi-Asset Portfolio Rebalance)**:
  - Primary: **Dual Decomposition (Diamandis et al. 2023)** solving smooth concave dual $\min_{\nu \ge 0} \sum_i \tilde{g}_i(\nu) - \langle \nu, d \rangle$ using **L-BFGS-B** calling exact closed-form pool-local arbitrage oracles $\tilde{g}_i(\nu)$ (typically 15–40 iterations, **`3–15 ms`**!).
  - Exact Conic Fallback / Cross-Check: Pure-Rust **`clarabel`** sparse CSC interior-point solver (`SecondOrderConeT`, `PowerConeT`, `NonnegativeConeT`, `ZeroConeT`) for tightly constrained multi-asset ratio / limit problems (`10–40 ms`).

### 5.3 Stage 3 — Gas-Aware Discrete Hop Selection (Fixed Step-Cost MIP)
Introducing binary pool activation $z_i \in \{0, 1\}$ with linking constraint $0 \le \Delta_i \le M_i z_i$ and discontinuous gas cost $G(S) = g_{\text{tx\_base}} + \sum_{i \in S} g_i z_i + \sum_{i \in S} g_{\text{tick}} \cdot k_{\text{ticks}}(i) + G_{\text{L1\_DA}}(\text{calldata\_bytes})$ turns routing into a non-convex MINLP. We solve it deterministically within a strict time budget:
1. **Continuous Relaxation + Iterative Reweighted $\ell_1$ Pruning**: Solve continuous relaxation with linearized gas shadow penalty $\frac{g_i}{\text{capacity}_i} \Delta_i$; prune edges with marginal net-of-gas contribution $\le 0$.
2. **Bounded Active-Set Search (`|S| <= max_splits`, default `4`)**:
   - Evaluate cardinality $k = 1$ (every best single-path candidate — establishes an immediate executable **incumbent** within `2 ms`!).
   - Expand $k = 2, 3, 4$ via greedy marginal-gain addition + pairwise swap refinement (beam width `B = 8`), deducting the **exact protocol gas table + Base Fjord/Jovian L1 DA + operator fee** converted into base currency for each subset $S$.
   - **Anytime Guarantee**: Maintains the best verified incumbent at every step and returns immediately upon hitting the solver budget (default `150 ms`).
3. **Small-Graph Exact Branch-and-Bound Oracle (Test/Benchmark Only)**: On test graphs (`|P_cand| <= 12`), a branch-and-bound solver using concave upper bounds verifies optimality gap (`< 1 bps` target) in CI benchmarks.

### 5.4 Stage 4 — Exact `U256`/`I256` Sequential Replay & Integer Remainder Repair
1. Quantize `f64` split proportions $\{\alpha_p\}$ into exact `U256` input amounts summing **exactly** to `total_amount_in` (using checked `hpm-kernel::mul_div_floor` and *(rev 5)* distributing the `< K` wei remainder by highest averages (D'Hondt), ties to the best-scored leg and then the lower index, so that no leg's input falls when the total rises). *(rev 6)* The 512-bit `mul_div` kernel is Creusot-verified; conservation, the quota bounds, house monotonicity and scale invariance of the allocation are property-tested over `u64` and `u128` weights (`replay::tests`), not proven.
2. **Sequential Mutable-Pool Replay (Failure Case #5 Guard)**:
   - Construct a lightweight mutable overlay of the touched pools in `PoolSnapshot`.
   - Replay every swap leg **in exact execution order**, mutating the overlay's reserves / `sqrtPriceX96` / `liquidity` / `Curve` balances / `ERC-4626` capacities after each leg!
   - Thus, if Path 1 and Path 2 share an intermediate pool (e.g. `USDC/WETH`), Path 2 sees the **post-Path-1 pool state**, guaranteeing we **NEVER quote shared liquidity twice from initial reserves**!
   - Reject any leg whose exact `U256` output falls below `0`, hits an unhydrated tick boundary, or triggers Curve non-convergence; re-run Stage 3 excluding the failing leg if needed.

### 5.5 Stage 5 — Local REVM Finalist Ranking & Optional 1inch CLI Comparison
1. Take the top `M = 3` discrete `RoutePlan` finalists from Stage 4, lower each to concrete executable bytes (`hpm-lowering`: UniversalRouter / direct multi-call / Weiroll / Makina), and simulate each locally in `hpm-sim` (REVM 43 / `BaseEvmFactory`) against the pinned snapshot block.
2. Rank finalists strictly by **REVM-observed net-of-gas recipient value** in `base_currency`:
   $$\text{NetValue}_{\text{base}} = V_{\text{base}}(\Delta \text{recipient}_{\text{out}}) - V_{\text{base}}(\Delta \text{sender}_{\text{in}}) - V_{\text{base}}(\text{L2\_gas} \cdot p_{\text{gas}} + \text{L1\_DA\_fee} + \text{operator\_fee})$$
   This automatically captures fee-on-transfer tokens, rebasing share rounding, warm vs cold SLOAD sharing, approval costs, and UniV4 hook deltas!
3. **Optional 1inch CLI Candidate (`SwapRouter::ExternalOneInchV6`)** — *schema 1.x and tooling only.* `hpm plan` and `hpm apply` never call an external quote or simulation API for schema-2.0.0 plans; `--compare-1inch`, `--one-inch-url` and `--one-inch-api-key-file` are removed with the `--swap-*` flags in DS-3 (design DD-15, *owner-confirmed 2026-11-30*), while `benches/router_vs_1inch.rs` and `hpm-sim`'s offline external-quote verifier stay as tooling:
   - Disabled by default (`E4021` if invoked without opt-in); enabled ONLY via explicit CLI opt-in (`--allow-external-quote 1inch`, requiring `ONEINCH_API_KEY` env var — never bundled).
   - Validated against strict router allowlist (`AggregationRouterV6`), verified spender, exact recipient pin, and `minReturnAmount` check, then simulated in local REVM on the **exact same pinned snapshot block**.
   - Selected ONLY if REVM simulation succeeds cleanly, passes all scam/drain invariants (`E5010`), and beats the best local convex finalist net of gas & approval costs! If no feasible route exists across indexed pools, `hpm-routing` returns `E6010` (`ConvexRouterInfeasible`).

### 5.6 Desired-State Route Requests (schema 2.0.0)

The flow passes send the router only residual deficits (`RouteQuery`s of kind `SpendBucket` or `CoverDeficit`), and `ConvexRouter::route_v2` answers on the snapshot of the observation block. The rules below are normative for schema-2.0.0 requests; references (§, `DD-nn`) point to the change [design](../../openspec/changes/declarative-desired-state/design.md) §5.5.

1. **Deterministic solve budget.** The solver is bounded by iteration counts (`SolveBudget::Iterations`), never wall-clock time, so equal inputs give equal legs, amounts and minimums on any machine; wall-clock time appears only in telemetry.
2. **Eligible venue pools only.** A pool is a candidate only if every applicable venue's eligibility read accepts it at the pinned block (for the aero.xyz Metarouter: registered with the factory registry).
3. **Single-pool-kind paths on command-batch venues.** A routed path on a command-batch venue never mixes pool kinds (for aero.xyz, CL and V2 pools), because mixed chaining is unproven there. Pool kinds are opaque slugs that the venue's provider names; new routing and lowering code never matches on a specific pool kind (`ADR-028`).
4. **Exact-output deficits.** The router searches each shape for its least gross cover in at most 128 steps after the first probe. A separate search can advance to the first larger input that also clears the rounded reference floor. Capped paths can fill partially in the bounded allocation search. The router ranks complete exact replays by input and gas. With no admissible route, exhaustion of the split or floor probe budget is reported as `CoverSearchIncomplete`. An optional candidate's local replay or gas-pricing failure leaves verified candidates available.
5. **Swap floors.** Each leg's minimum output is `floor(replayed output at the fee cap · (10000 − max_slippage_bps) / 10000)` and must be at least the reference value less `max_price_deviation_bps`; the reference value comes from a TWAP read the venue's provider declares, over `twap_window_secs`. The expected output shown to the user is the simulated output of the exact swap bytes at the pinned block; no protocol quoter is called.
6. **Unroutable trades carry over.** A trade with no eligible path, or whose floor fails the price-deviation check, returns as `TradeOutcome::Unroutable` with its reason; its bucket carries to a later plan and the other buckets of the round are still routed.
7. **Legs return as swap intents.** Each routed leg becomes a swap intent with exact-sum approvals to the venue's spender. All swaps of one venue in one round form one group whose balance-check floor per output asset is the holder's observed balance minus earlier spends in the round plus the leg minimums.

#### Requirement: `ROUTE-001` Routes Are Solved at the Observation Block (`INV-DS-03`)
The router SHALL solve desired-state requests on a pool snapshot whose block hash equals the observation block of that chain, with flow-only netting and an iteration-bounded budget, and its result SHALL carry that hash. The runtime's `snapshot_at` advances a stored snapshot to the observation block and MUST fail with `E6100` if the hashes still differ; a request whose pin differs from its snapshot's is refused by the router as `InvalidRequest` (`E3020`).

##### Scenario: Stored snapshot is older than the observation block
- **GIVEN** a stored pool snapshot 30 blocks behind the plan's observation block on Base
- **WHEN** `hpm plan` routes a residual deficit
- **THEN** `snapshot_at` advances the snapshot to the observation block before routing
- **AND** planning fails with `E6100` if the hashes still differ.

#### Requirement: `ROUTE-002` Fail-Closed Hydration and Unroutable Carry-Over
Desired-state hydration SHALL leave out any pool whose fee, curve kind, tick spacing or fee cap cannot be read; a trade without an eligible path or whose floor fails the price-deviation check SHALL be returned as unroutable with its reason and its bucket SHALL carry over.

##### Scenario: Pool far from its TWAP
- **GIVEN** a stock token's pool that trades 3 % below its 30-minute TWAP and a mandate allowing 50 bps of price deviation
- **WHEN** a vault bucket needs that token
- **THEN** the leg is unroutable for price deviation, its bucket waits, and the other buckets of the round are routed.

---

## 6. Rust Public Contract (`crates/hpm-routing`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapRouter {
    LocalConvex,
    ExternalOneInchV6,
}

#[derive(Debug, Clone)]
pub struct RouteRequest {
    pub chain_id: ChainId,
    pub snapshot_block: BlockRef,
    pub demands: SmallVec<[TokenDemand; 8]>,
    pub base_currency: AssetId,
    pub max_hops: u8,           // default 3, hard cap 4
    pub max_splits: u8,         // default 4, hard cap 6
    pub max_slippage_bps: u16,
    pub gas_price_wei: u128,
    pub l1_base_fee_wei: Option<u128>, // Base L1 DA fee model
    pub exclude_protocols: ProtocolMask,
    pub budget: SolveBudget,    // default WallClock { ms: 150 }; desired-state: Iterations
    pub netting: NettingMode,   // default RouterCow; desired-state: FlowOnly
    pub allowed_pools: Option<RoaringBitmap>, // venue eligibility, intersected in Stage 1
    pub path_families: PathFamilies,          // Single for command-batch venues
}

pub enum SolveBudget { Iterations { conic: u32, dual: u32, active_sets: u32 }, WallClock { ms: u64 } }
pub enum NettingMode { FlowOnly, RouterCow }
pub enum PathFamilies { Mixed, Single }
pub enum SwapDemandKind { SpendBucket, CoverDeficit { amount_out: U256 } } // TokenDemand::kind

impl ConvexRouter {
    pub fn route(&mut self, snapshot: &PoolSnapshot, req: &RouteRequest) -> Result<RoutingResult, RoutingError>;
    pub fn route_v2(&mut self, snapshot: &PoolSnapshot, req: &RouteRequest) -> Result<RoutingResultV2, RoutingError>; // FlowOnly + Iterations
}
pub enum TradeOutcome { Routed(Box<RoutedTrade>), Unroutable { contributors: SmallVec<[u16; 4]>, reason: RoutingError } }
pub struct RoutingResultV2 { pub trades: Vec<TradeOutcome>, pub snapshot_block_hash: B256 }

#[derive(Debug, Clone)]
pub struct SwapLeg {
    pub pool_id: PoolId,
    pub pool_address: Address,
    pub protocol: ProtocolAdapter,
    pub token_in: AssetId,
    pub token_out: AssetId,
    pub amount_in: U256,
    pub expected_amount_out: U256,
    pub min_amount_out: U256,
    pub estimated_gas: u64,
    pub crossed_ticks: u16,
}

#[derive(Debug, Clone)]
pub struct RoutePlan {
    pub source: SwapRouter,
    pub snapshot_block_hash: B256,
    pub legs: Vec<SwapLeg>,
    pub net_in_by_token: SmallVec<[(AssetId, U256); 4]>,
    pub net_out_by_token: SmallVec<[(AssetId, U256); 4]>,
    pub expected_gas_units: u64,
    pub gas_cost_base: U256,
    pub price_impact_bps: u32,
    pub telemetry: SolverTelemetry,
}
```

---

## 7. Performance SLOs & 1inch Benchmarking Methodology

All latency budgets are measured and reported across **three strictly separated phases** (never conflating network RPC time with solver math time):

| Pipeline Phase | Target SLO (p50 / p95) | Hardware / Scope |
|---|---|---|
| **Warm In-Memory Convex + Exact Replay Solve** (`hpm-routing`) | **`< 25 ms` / `< 120 ms`** (hard cap `200 ms`) | Single-core release build, `|P_cand| <= 32`, `10,000+` indexed pools in `rkyv` snapshot |
| **Pre-Execution Delta RPC Hydration** (`hpm-indexer` via `erpc`) | `< 90 ms` (public RPC) / `< 8 ms` (local Reth) | 1–2 batched `Multicall3` calls at pinned `block_hash` |
| **Top-3 Finalist Local REVM Ranking** (`hpm-sim`) | `< 45 ms` / `< 110 ms` | Warm `CacheDB` overlay on `revm` (measured on `=42.0.1`; `=43.0.3` since D4) / `BaseEvmFactory` |

### Empirical Benchmark Suite vs 1inch Classic Swap API
- **Trade Size Grid**: `$1k`, `$10k`, `$100k`, `$500k`, `$2M` across Ethereum Mainnet & Base pairs (`WETH/USDC`, `wstETH/WETH`, `USDC/USDT`, `cbBTC/WETH`, `AERO/USDC`, `PT-sUSDe/USDC`, multi-hop `AERO -> wstETH`).
- **Metrics Compared on Identical Pinned Block State in REVM**:
  1. Gross token output delta (`bps` vs 1inch).
  2. **Net-of-gas + L1 DA + approval-amortized value** in base currency (`bps` vs 1inch — target: match or beat 1inch on `>= 75%` of medium/large trades via multi-protocol convex splits + zero aggregator fee!).
  3. End-to-end quote latency (`local_solve + revm` vs `1inch HTTP + revm`), recording quote age (`block_delta`).
  4. Revert rate on delayed inclusion (`+1`, `+2`, `+3` blocks).
- **Mandatory Adversarial Benchmarks**:
  - High-degree hub tokens (`WETH`/`USDC` touching `> 2,000` indexed pools).
  - Shared-pool split conflict test (Failure Case #5 — verify exact aggregate output matches sequential REVM execution to `<= 2 wei`).
  - Extreme CLMM tick-crossing stress (`>= 50` initialized ticks crossed in one trade).
  - Curve pool near extreme imbalance (triggering `get_y` convergence guard cleanly without panic).
