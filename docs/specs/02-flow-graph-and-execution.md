# Specification 02: Terraform-Style Flow Graph, Optimization & Multi-Backend Execution

- **Spec ID**: `SPEC-02`
- **Status**: `DRAFT (Phase 1 — OpenSpec Normative Contract)`
- **Owner**: `@lang-sim-architect`
- **Primary Crate(s)**: `crates/hpm-flow`, `crates/hpm-lowering`, `crates/hpm-execution-ir`, `crates/hpm-runtime`, `crates/hpm-domain`, `crates/hpm-kernel`
- **Consumed Interfaces**: `crates/hpm-protocols` (`ProtocolAdapter`), `crates/hpm-routing` (`RouteRequest`/`RoutePlan`/`ExternalQuoteProvider` over pure `hpm-pool-state`), `crates/hpm-bridge` (`BridgeProtocol`/`BridgeQuote`/`ArrivalVerifier`), `crates/hpm-sim` (`SimulationReport`), `crates/hpm-registry` (`ContractRegistry`)
- **Related Specifications**:
  - [01-hcl-language.md](./01-hcl-language.md) (Staged SSA IR input & diagnostic taxonomy)
  - [03-revm-and-fork-verification.md](./03-revm-and-fork-verification.md) (Mandatory local REVM simulation of lowered artifacts)
  - [04-position-accounting.md](./04-position-accounting.md) (Dual valuation & Creusot DAG/netting proofs)
  - [06-convex-routing-and-indexing.md](./06-convex-routing-and-indexing.md) (Multi-hop convex swap solver)
  - [07-cross-chain-bridging.md](./07-cross-chain-bridging.md) (Cross-chain bridges & RPC-only `ArrivalVerifier`)
  - [09-cli-and-api.md](./09-cli-and-api.md) & [10-ui-ux-design-system.md](./10-ui-ux-design-system.md) (CLI/UI `PlanResponse` & visualization contracts)

---

## 1. Purpose & Terraform-Like Plan/Apply Semantics (`REQ-C01`)

HPM treats a portfolio of **one to hundreds of DeFi positions** across multiple chains the same way Terraform treats cloud infrastructure: users declare desired position states and actions in `.hcl`, and `hpm-flow` computes a **deterministic, content-addressed, diff-driven Execution DAG (`ExecutionDag`)** from observed onchain state (`PortfolioSnapshot`) to target state.

### 1.1 Lifecycle Phases (`plan` / `diff` / `simulate` / `apply`)

1. **`observe` (State Refresh)**: Observe current holdings, active LP ranges, debt balances, and pending rewards across all target chains at pinned `BlockRef`s via `ErpcClient` (`SPEC-08`). Missing or unavailable RPC data yields `Known::Unavailable` and blocks approval (`E6001`), never defaulting to zero.
2. **`diff` (Declarative Reconciliation)**: Compare desired HCL `position` / action specs against observed `PortfolioSnapshot` to classify each position change:
   - `Create` — deploy new position (`deposit { mode = "create" }`)
   - `Increase` / `Decrease` — adjust existing position size (`deposit` / `withdraw`)
   - `UpdateInPlace` — modify protocol parameters (e.g., CLMM tick range rebalance, eMode toggle, collateralization tweak via `update`)
   - `Destroy` — full exit (`withdraw { mode = "full" }`) with residual & debt-closure verification
   - `NoOp` — observed state matches desired state within hysteresis threshold
3. **`plan` (Flow Graph Construction & Optimization)**: Build the multi-position `ExecutionDag`, verify acyclicity via Kahn's algorithm + Tarjan SCCs (`E2003` on cycle), run the 5 deterministic optimization passes (Section 2), partition into `AtomicBundle`s and `AsyncBoundary` waves (Section 4), and lower to target-specific payloads (Section 3).
4. **`lower` (BEFORE Simulation & Approval — Execution Contract Invariant)**: `crates/hpm-lowering` emits the **exact final executable bytes** (`Weiroll` commands+state, `Makina` proof-wrapped calldata, `Multicall3` batch, or `RawCalldata` envelope) and computes each bundle's immutable `ExecutionId` (strictly distinct from `ProgramId`) **BEFORE** simulation and approval.
5. **`simulate` (Exact Local REVM Verification)**: `crates/hpm-sim` simulates those **exact lowered bytes** in their real `sender`/`executor` context locally (`SPEC-03`), producing `SimulationReport` with dual valuation, gas breakdown, and `AnomalyAlert`s.
6. **`apply` / `execute` (Human-Gated Submission)**: Render the full pre-execution safety preview (Section 5) and require explicit user confirmation bound to each wave's cryptographic `ExecutionId` / `approval_digest` before handing the signed intent to `hpm-exec`. Any late rewrite mutating spender, native value, recipient, or calldata changes `ExecutionId` and **halts submission** (GPT-6.2-sol Failure Case #1).

### 1.2 Zero-Panic Arena DAG Representation (`crates/hpm-flow`)

Audit of `.reference/hcl-parser-inline/crates/domain/src/graph.rs` identified panicky `assert!`, direct slice indexing `&self.nodes[idx.i()]`, and `.clone()` inside BFS traversal. `hpm-flow` eliminates ALL of these:

```rust
/// Dense, 4-byte node handle into `ExecutionDag` (flat arena, zero trait objects).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
pub struct GraphIdx(pub u32);

/// Error returned on out-of-bounds handle, capacity overflow, or dependency cycle.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FlowGraphError {
    #[error("graph capacity exceeded u32::MAX")]
    CapacityExceeded,
    #[error("node index {0:?} out of bounds (len {1})")]
    InvalidNode(GraphIdx, usize),
    #[error("dependency cycle detected through {0} nodes")]
    CycleDetected(usize),
}

/// Typed node categories aligned 1:1 with `SPEC-09` and `SPEC-10`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowNodeKind {
    CompilePure,
    OffchainRead,
    ConvexSwap,
    ExternalQuote,
    Deposit,
    Update,
    Withdraw,
    Claim,
    Borrow,
    Repay,
    Bridge,
    Assert,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyKind {
    /// Output token/share quantity flows from producer to consumer.
    TokenFlow,
    /// Runtime return value wired inside an atomic backend (`RuntimeBinding`).
    RuntimeBinding,
    /// Ordering constraint preserving allowance, nonce, or account health factor.
    ResourceOrder,
    /// Cross-chain bridge arrival dependency crossing an `AsyncBoundary`.
    AsyncBridgeArrival,
    /// Snapshot observation read before state mutation.
    SnapshotGuard,
}
```

#### Requirement: `FLOW-001` Deterministic Multi-Position DAG Construction & Scale
`hpm-flow` SHALL construct and topologically order an `ExecutionDag` containing at least `500` logical positions (`>= 4,000` IR/flow nodes) in under `50 ms` on a single vCPU without panicking, without `dyn` dispatch, and with deterministic canonical tie-breaking (smallest `GraphIdx` / canonical node hash first).

##### Scenario: Independent branch failure propagation on a 200-position portfolio
- **GIVEN** a portfolio DAG with 200 independent positions where Position #42 references an unavailable RPC oracle (`Known::Unavailable`)
- **WHEN** `hpm plan` evaluates the DAG
- **THEN** Position #42 and ONLY its transitive descendants transition to `NodeState::Failed` / `NodeState::Blocked`
- **AND** the remaining 199 independent positions continue through planning and diagnostic collection, while overall plan approval is denied (`exit_code = 1`) because a mandatory branch failed.

---

## 2. Five Flow-Graph Optimization Passes (`REQ-C02`)

Optimizations execute sequentially in a fixed, reproducible pipeline on the normalized `ExecutionDag`. Every pass emits structured metrics into `OptimizationSummary` so the user can audit *exactly* what was pooled, netted, merged, or eliminated.

> **Creusot Formal Boundary (`SPEC-04 §5`)**: The netting conservation law, child-minimum fairness preservation, and DAG acyclicity invariant are formally proven in `crates/hpm-kernel` via Creusot Pearlite contracts.

```mermaid
flowchart LR
  Raw["Raw Multi-Position DAG"] --> P1["Pass 1: Action & Read Pooling<br/>(Dedupe reads, coalesce approvals/claims)"]
  P1 --> P2["Pass 2: Intra-Portfolio Netting<br/>(Cancel opposing flows, Creusot-verified)"]
  P2 --> P3["Pass 3: Unified Convex Swap Merge<br/>(Single RouteRequest vs isolated check)"]
  P3 --> P4["Pass 4: Race & Resource Serialization<br/>(Health-factor order, nonce/balance leases)"]
  P4 --> P5["Pass 5: Min-Movement Bridge Opt<br/>(Cancel reverse bridges, consolidate legs)"]
  P5 --> Out["Optimized DAG + OptimizationSummary"]
```

### 2.1 Pass 1 — Redundant Action, Read & Approval Pooling
- **Snapshot Read Deduplication**: Two `OffchainRead` nodes with identical `(BlockRef, target_address, selector, encoded_args)` merge into one node, provided NO `OnchainWrite` node lies on any path between them.
- **Approval Coalescing**: Multiple `ERC20::approve(spender, amount_i)` calls for the exact same `(Chain, AccountScope, token, spender)` within one `AtomicBundle` coalesce into a single exact-sum `approve(spender, sum_i)` (with zero-first reset `approve(spender, 0)` automatically prepended for non-standard tokens such as Ethereum Mainnet USDT `0xdAC17F958D2ee523a2206206994597C13D831ec7`, flagged in `contracts/manifest.toml`). Infinite `U256::MAX` approvals are **never** emitted unless explicitly requested and permitted by `RiskMandate`.
- **Shared Gauge Claim Pooling**: Identical `claim` actions targeting the same `(chain, owner, gauge)` merge into one claim with deterministic reward attribution across logical positions.

### 2.2 Pass 2 — Opposing Token Flow Netting (Pre-Market)
- **Compatibility Guard**: Two opposing token demands `(Position A supplies +Q_A of Asset X)` and `(Position B requires -Q_B of Asset X)` MAY be netted ONLY IF:
  1. Same `Chain` and same `AccountScope` (same beneficial owner; cross-owner netting is strictly forbidden without an explicit multi-owner settlement mandate);
  2. Same execution wave (not separated by an `AsyncBoundary`);
  3. Neither flow is locked inside an immutable Makina Merkle leaf that requires onchain execution of its original commands;
  4. Reordering preserves every `HealthBand` intermediate floor.
- **Netting Rule & Mandatory `RewriteWitness`**: Let $Q_{\text{net}} = \min(Q_A, Q_B)$. Then $Q_{\text{net}}$ bypasses external DEXs completely with **zero swap fee and zero price impact**; Position A's residual supply becomes $Q_A - Q_{\text{net}}$, Position B's residual demand becomes $Q_B - Q_{\text{net}}$, and an explicit `InternalNettingTransfer` edge records provenance so `hpm-accounting` (`SPEC-04`) preserves exact per-position cost basis.
- **Reward-Checkpoint & Claim-Equivalence Guard (GPT-6.2-sol Failure Case #6)**: Because withdrawing and depositing the same nominal token amount can still alter vault share minting, reward checkpoints, or distinct per-position share minimums, Pass 2 MUST emit a verified `RewriteWitness` proving: (a) signed raw-unit conservation, (b) deterministic remainder allocation, (c) satisfaction of every child's individual share/output minimum, (d) intermediate funding availability, and (e) preservation of reward checkpoints / distinct user entitlements. If no valid `RewriteWitness` exists, the opposing flows stay separate!

#### Requirement: `FLOW-002` Strict Conservation, Rewrite Witness & No Cross-Subsidy Under Netting
Token flow netting SHALL emit a Creusot-validated `RewriteWitness` (`hpm-kernel::allocation_and_rewrites`), SHALL preserve exact token conservation per asset ($\sum \text{external\_in} - \sum \text{external\_out} = \sum \text{position\_net\_deltas}$), and SHALL NEVER reduce any child position's guaranteed `min_amount_out`, alter a required reward checkpoint, or breach its `RiskMandate`.

##### Scenario: Opposing USDC flows across two positions on Base
- **GIVEN** Position A withdraws `50,000 USDC` to buy `WETH`, and Position B sells `WETH` to deposit `35,000 USDC` into Moonwell under the same `AccountScope` on Base
- **WHEN** Pass 2 (Netting) runs
- **THEN** `35,000 USDC` is netted internally at zero DEX fee
- **AND** only the residual `15,000 USDC -> WETH` trade enters Pass 3 (Convex Swap Merge), with `OptimizationSummary.netted_flows` reporting `35,000 USDC` saved from market impact.

### 2.3 Pass 3 — Unified Multi-Position Convex Swap Consolidation
- All remaining swap demands within the same `(Chain, AccountScope, Wave, SlippagePolicy)` are aggregated into a single multi-token `RouteRequest` dispatched to `crates/hpm-routing` (`SPEC-06`):
  ```rust
  // Consumes `hpm_routing::RouteRequest` -> `hpm_routing::RoutePlan` (static enum dispatch, zero trait objects).
  // `demands: SmallVec<[TokenDemand; 8]>` captures net supply (>0) and demand (<0) per AssetId.
  ```
- **Joint vs. Isolated Optimality Gate**: Because larger trades can occasionally cross disadvantageous concentrated-liquidity ticks or trigger different aggregator splits, `hpm-flow` compares the unified `RoutePlan` net-of-gas output against isolated routes when `demands.len() > 1`. The merged route is accepted ONLY IF:
  1. $\text{NetBaseOut}(\text{merged}) - \text{GasBase}(\text{merged}) \ge \sum_i (\text{NetBaseOut}_i - \text{GasBase}_i)$; AND
  2. Deterministic pro-rata attribution of proceeds & rounding residuals satisfies **every individual child's** `min_amount_out` (never just the portfolio sum!).
- **Optional External Quote Comparison (`1inch` CLI opt-in)**: If `--allow-external-quote one_inch_v6` is enabled by the user, `ExternalQuoteProvider` returns the identical `RoutePlan` struct. Both local `ConvexRouter` and `ExternalQuoteProvider` candidates are simulated locally in `hpm-sim` (`SPEC-03`); the highest **REVM-verified net-of-gas realizable output** wins, and opaque third-party calldata is NEVER patched silently if an upstream amount changes (`E4005` / requote barrier).

### 2.4 Pass 4 — Intra-Batch Race Condition & Resource Conflict Elimination
- **Resource Keys**: Every node declares its read/write lock set over `ResourceKey`:
  - `WalletBalance { chain, owner, asset }`
  - `Allowance { chain, owner, token, spender }`
  - `ProtocolRiskAccount { chain, owner, protocol, market }` (e.g., Aave v3/v4 account sharing collateral & health factor across multiple logical positions)
  - `NonceDomain { chain, sender }`
  - `ClmmTokenId { chain, nft_manager, token_id }`
- **Conflict Resolution Rules**:
  1. **No Double-Spend Reservations**: Total reserved wallet spend for `(chain, owner, asset)` across parallel branches MUST NOT exceed observed balance (`E6005` `InsufficientBalanceReservation`).
  2. **Lending Safety Ordering**: Within a shared `ProtocolRiskAccount`, `repay` and `deposit` (collateral additions) are automatically ordered **before** `borrow` and collateral `withdraw` via `DependencyKind::ResourceOrder` edges so intermediate health factor stays $\ge \text{intermediate\_floor\_bps}$ at every step.
  3. **Allowance Race Elimination**: Conflicting allowance mutations on the same `(token, spender)` are strictly serialized (never interleaved across parallel bundles).

### 2.5 Pass 5 — Minimum-Movement Cross-Chain Bridge Optimization
- Aggregates all cross-chain transfer intents across the entire portfolio before invoking `hpm-bridge` (`SPEC-07`):
  1. **Bidirectional Cancellation**: If Position A bridges `20 WETH` Mainnet $\to$ Base while Position B bridges `12 WETH` Base $\to$ Mainnet (same `AccountScope` owner on both chains), Pass 5 cancels `12 WETH` on both chains (using local inventory on each chain) and emits a single `8 WETH` Mainnet $\to$ Base bridge — eliminating 60% of bridge fees, slippage, and finality exposure!
  2. **Dust & Multi-Position Consolidation**: Multiple same-direction, same-asset-family bridges (`Mainnet -> Base` WETH from 4 positions) merge into a **single** bridge transaction on the source chain, followed by atomic local distribution on the destination chain post-arrival.
  3. **Round-Trip Prohibition**: Any sequence `Chain A -> Chain B -> Chain A` for the same fungible asset within one plan without an explicit intermediate yield requirement is collapsed onto `Chain A` and flagged in `OptimizationSummary.eliminated_bridges`.

---

## 3. Multi-Backend Execution Target Abstraction (`REQ-C03`)

Execution backends are modeled as a **closed enum** `ExecutionTarget` (zero `dyn`). Every backend exposes an explicit `BackendCapabilities` struct; if an IR construct requires a capability the selected backend lacks, lowering fails deterministically with `E4005` (`UnsupportedCapability`) rather than silently approximating.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionTarget {
    /// Stateful atomic command chaining VM (Enso/standard Weiroll dialect).
    Weiroll,
    /// Merkle-guarded permissioned Weiroll execution (`MediciV1` | `MakinaCoreV2` | `MakinaX`).
    Makina { dialect: MakinaDialect },
    /// Canonical Multicall3 (`0xcA11bde05977b3631167028862bE2a173976CA11`).
    Multicall3,
    /// Sequential raw EIP-1559 EOA calldata transactions.
    RawCalldata,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MakinaDialect {
    /// Legacy Medici / scripts-registry executor (`executeAndReturnData11818653`, leaf = keccak(cmdHash || stateHash || abi.encode(uint128))).
    MediciV1,
    /// MakinaCore Caliber verifier (commits command/state hashes, uint128 bitmap, and instruction/position metadata).
    MakinaCoreV2,
    /// MakinaX Safe-module executor (distinct ABI and Safe account context).
    MakinaX,
}

/// Typed capability bitset (zero boolean fields, compliant with `max-struct-bools = 2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BackendCapFlags(u8);

impl BackendCapFlags {
    pub const ATOMIC_MULTI_CALL: u8 = 1 << 0;
    pub const RUNTIME_RETURN_WIRING: u8 = 1 << 1;
    pub const SUPPORTS_NATIVE_VALUE: u8 = 1 << 2;
    pub const SUPPORTS_DELEGATECALL: u8 = 1 << 3;
    pub const PRESERVES_ORIGIN_MSG_SENDER: u8 = 1 << 4;
    pub const REQUIRES_MERKLE_PROOF: u8 = 1 << 5;

    #[must_use]
    pub const fn new(bits: u8) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn contains(self, flag: u8) -> bool {
        (self.0 & flag) != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendCapabilities {
    pub flags: BackendCapFlags,
    pub max_state_slots: u8,
}
```

### 3.1 Capability Matrix Across All Backends

| Backend | Atomic Multi-Call | `Transaction<T>` Return Wiring | Native ETH Value | `DELEGATECALL` | `msg.sender` Seen by Target | Merkle Proof Required |
|---|---|---|---|---|---|---|
| `Weiroll` | Yes (1 tx) | **Yes** (`0x00..0x7f` state slots) | Yes (`flags = 0x03`) | Yes (`flags = 0x00`, allowlisted) | Weiroll VM / Smart Account | No |
| `Makina` (`MediciV1` / `MakinaCoreV2` / `MakinaX`) | Yes (1 tx) | **Yes** (within approved instruction) | Dialect-dependent (golden-tested) | Dialect-restricted | Caliber / Safe Module | **Yes** (verified vs onchain root) |
| `Multicall3` | Yes (1 tx) | **No** (`E4005` if `Transaction<T>` wired!) | Yes (`aggregate3Value`) | No | Multicall3 contract (`0xcA11...`) | No |
| `RawCalldata` | **No** (sequential txs) | **No** (requires Receipt/Replan Barrier) | Yes (`tx.value`) | No | Originating EOA | No |

### 3.2 Exact Weiroll Command, Enso Safety Rules & State Layout

Verified directly against `.reference/scripts-registry/registry-merkletree/src/weiroll_builder/mod.rs` test vectors and upstream `EnsoBuild/enso-weiroll` (`VM.sol`, `CommandBuilder.sol`):

```text
Standard 32-byte Weiroll Command Word (MSB -> LSB):
┌──────────────┬────────┬───────────────────────────┬────────┬──────────────────────────────┐
│ selector (4B)│flags(1)│    input_slots (6B)       │out (1B)│     target_address (20B)     │
└──────────────┴────────┴───────────────────────────┴────────┴──────────────────────────────┘
Bytes: 0..4       4..5           5..11                 11..12            12..32
```

- **`flags` byte (`byte[4]`)**:
  - Bits `0..=1`: `0x00` = `DELEGATECALL`, `0x01` = `CALL`, `0x02` = `STATICCALL`, `0x03` = `CALL_WITH_VALUE` (first input slot provides `uint256 value`)
  - Bit `6` (`0x40`): `EXTENDED_COMMAND` — when a function takes $> 6$ inputs, `commands[i+1]` stores up to 32 packed 1-byte state slot descriptors.
  - Bit `7` (`0x80`): `TUPLE_RETURN` / raw return capture into output slot without ABI unwrapping.
- **State Slot Descriptors (`input_slots[0..6]`, `out`)**:
  - `0xFF`: `END_OF_ARGS` (unused input) or `NO_OUTPUT` (discard return value).
  - Bit `7 = 0` (`0x00..=0x7E`): Fixed 32-byte value at `state[idx]`.
  - Bit `7 = 1` (`0x80..=0xFE`): Dynamic ABI-encoded `bytes` at `state[idx & 0x7F]`.
  - Maximum state slots: `127` (`0..=126`); exceeding `127` triggers `E4008` (`WeirollStateCapacityExceeded`) and splits or rejects lowering.
- **Enso Weiroll Raw-Data Prohibition (GPT-6.2-sol Failure Case #3)**: Enso Weiroll's raw-data mode reads full calldata directly from a state slot, meaning the command word's 4-byte `selector` does **NOT** constrain the effective invoked selector! `hpm-lowering` **STRICTLY FORBIDS** unchecked raw-data mode, pins recipients, spenders, and effective selectors in the actual data path, and rejects any permissive raw calldata outside `RiskMandate` before signing (`E5005`).
- **Multicall3 & ERC-20 Semantics**: `hpm-lowering` sets `allowFailure = false` on all mandatory `Multicall3` subcalls (explicitly flagging any optional `allowFailure = true` claim legs because `allowFailure` alters rollback atomicity), checks caller context (`msg.sender == Multicall3`), and inserts explicit return-value verification for non-reverting `ERC-20` `false` returns.

### 3.3 Makina Merkle-Guarded Execution & Clean-Room Rules

1. **Clean-Room Interoperability (ADR 0002)**: Because upstream Makina transpilers may carry BUSL-1.1 licenses, `hpm-lowering` implements Weiroll/Makina binary encoding and Merkle proof generation **clean-room from public verifier specifications** (`Caliber.sol`) and validates byte-for-byte against golden fixtures derived from deployed onchain verifiers.
2. **Exact Slot-Index Bitmap & Double-Hashed Caliber Leaf (Fixing Legacy Bug)**:
   - In `.reference/scripts-registry/src/lib.rs:172`, `bitmap_from_checked_parameters` matched checked slots by *encoded byte equality* (`checked.contains(s)`), which accidentally locked unchecked slots whenever two parameters shared the same value (e.g., `0` or an address).
   - `hpm-lowering` fixes this permanently: the Weiroll slot allocator tracks a `SlotCommitment { slot_index: u8, checked: bool }` vector directly from IR nodes, setting MSB-first bit `i`:
     $$\text{bitmap} = \bigvee_{\substack{i \in [0, |S|-1] \\ \text{checked}[i] = \text{true}}} \left(1\text{u128} \ll (127 - i)\right)$$
   - `commands_hash = keccak256(commands[0] || ... || commands[m-1])`
   - `state_hash = if bitmap == 0 { B256::ZERO } else { keccak256(concat(state[i] for i where bit (127 - i) == 1)) }`
   - For `MediciV1`: `leaf = keccak256(commands_hash || state_hash || abi.encode(uint128(bitmap)))`.
   - For `MakinaCoreV2` (`Caliber.sol`) / `MakinaX`: hashes commands, masked state, position & token metadata, and instruction type using the exact **double-hashed Merkle leaf** + MSB-first bitmap verified against deployed golden vectors, permitting mutable (`unchecked`) slots ONLY for typed numeric/bound fields with enforceable onchain limits while pinning recipients, spenders, and effective selectors. Active onchain Merkle root is fetched via eRPC (`eth_call`) at Stage 2 and verified **before** REVM simulation (`E5015` if leaf proof does not match active onchain root!).
3. **Immutability Under Optimization**: Optimizer passes MUST NOT fuse, reorder, or mutate commands inside an approved Makina leaf; approved instructions are opaque verified units.

---

## 4. Cross-Chain Async Orchestration (`REQ-C04`, `XSPEC-08`)

Cross-chain bridges (Across v3, CCTP v2, Stargate v2, CCIP, Everclear, Relay, Hyperlane, SuperchainERC20 — `SPEC-07`) settle asynchronously across seconds to minutes. HPM preserves **strict per-chain atomicity** while cleanly orchestrating multi-chain waves with **zero blind execution** after an async wait.

### 4.1 Explicit Dual Execution Strategies

```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsyncExecutionStrategy {
    /// DEFAULT: Execute source-chain atomics (incl. bridge dispatch) AND all
    /// bridge-independent destination-chain atomics now (Wave 0); execute
    /// bridge-dependent post-async atomics in Wave 1+ after RPC-verified arrival,
    /// fresh local REVM re-simulation, and explicit user approval.
    #[default]
    ParallelPreAsync,
    /// ALTERNATIVE: Execute source-chain atomics + bridge dispatch ONLY in Wave 0;
    /// hold ALL destination-chain atomics until bridge settlement, fresh local
    /// REVM re-simulation, and explicit user approval.
    SequentialSourceFirst,
}
```

```mermaid
flowchart TB
  subgraph StrategyA["DEFAULT: parallel_pre_async"]
    direction TB
    W0A["Wave 0 (Now — Approval #1)<br/>Chain A Atomic Bundle + Bridge Dispatch"]
    W0B["Wave 0 (Now — Approval #1)<br/>Chain B Independent Pre-Async Bundle"]
    AB1{"AsyncBoundary<br/>RPC-Only ArrivalVerifier (eRPC)<br/>+ Fresh Local REVM Re-Sim<br/>+ Explicit User Approval #2"}
    W1B["Wave 1 (Post-Arrival)<br/>Chain B Bridge-Dependent Atomic Bundle"]
    W0A --> AB1
    W0B --> AB1
    AB1 --> W1B
  end

  subgraph StrategyB["ALTERNATIVE: sequential_source_first"]
    direction TB
    S0A["Wave 0 (Now — Approval #1)<br/>Chain A Atomic Bundle + Bridge Dispatch"]
    AB2{"AsyncBoundary<br/>RPC-Only ArrivalVerifier (eRPC)<br/>+ Fresh Local REVM Re-Sim<br/>+ Explicit User Approval #2"}
    S1B["Wave 1 (Post-Arrival)<br/>ALL Chain B Atomic Bundles"]
    S0A --> AB2
    AB2 --> S1B
  end
```

### 4.2 Wave Partitioning & `parallel_pre_async` Safety Preconditions

Given an optimized DAG $G = (V, E)$ with bridge edges $E_{\text{bridge}} \subseteq E$:
1. Compute the **Bridge-Dependent Set** $D = \{ v \in V \mid \exists u \xrightarrow{\text{AsyncBridgeArrival}} w \rightsquigarrow^* v \}$ (all nodes reachable from any bridge arrival).
2. Under **`parallel_pre_async` (Default)**:
   - A destination-chain node $v \notin D$ is admitted to **Wave 0** ONLY IF ALL of the following hold (disjoint input tokens alone are **insufficient**!):
     1. It executes strictly using **pre-existing destination inventory and reserved native gas**;
     2. It remains economically safe and policy-compliant if the source-chain bridge fails, reverts, or refunds;
     3. It shares NO conflicting resource locks with Wave 1+ post-async nodes across **allowances, executor nonce lanes, policy cooldowns, shared pool state, or portfolio-wide risk/health limits** (note: a destination-chain approval itself creates lasting allowance exposure and MUST be scoped tightly!).
   - **Wave $k \ge 1$** contains nodes at async bridge depth $k$, held behind an `AsyncBoundary`.
3. Under **`sequential_source_first` (Alternative)**:
   - **Wave 0** contains ONLY nodes on `source_chain` that do not depend on incoming bridges.
   - **ALL** destination-chain nodes (both independent and bridge-dependent) are assigned to **Wave 1+** behind the `AsyncBoundary`, reducing cross-chain coordination conflicts while noting the tradeoff of higher latency / stranded-inventory exposure if approval is withheld.

### 4.3 Cross-Chain Settlement as a Durable Saga (TLA+/TLC Verified)

Cross-chain settlement is modeled strictly as a **durable saga** persisted in `redb` journal storage BEFORE any network broadcast (`crates/hpm-runtime` + `crates/hpm-exec`):
1. **Journal-Before-Broadcast**: Persist canonical source intent + `ExecutionId` + nonce lease BEFORE calling `eth_sendRawTransaction`. Reconcile ambiguous network timeouts strictly by `(sender, nonce)` and canonical receipt lookup — NEVER blindly re-submit a fresh economic action!
2. **Independent Evidence Ledgers**: Track `source_sent`, `dest_delivered`, and `refund_received` independently in their respective token units; record partial settlements ONLY for bridge adapters that natively support them; recognize refunds exclusively through canonical onchain refund events/receipts.
3. **At-Most-Once Proceeding Reservation (GPT-6.2-sol Failure Case #7)**: Settled bridge proceeds carry a unique `(bridge_protocol, intent_id, dest_tx_hash, log_index)` credit token reserved **atomically at most once**; duplicate log observations, out-of-order deliveries, or destination block reorgs CANNOT credit or spend the same proceeds twice!
4. **CCTP Attestation Transport Honesty**: For Circle CCTP v2 (`SPEC-07`), the RPC-only observer tracks an external relayer's onchain `receiveMessage` transaction; if a user opts into self-relaying, the spec explicitly records that signed Circle attestation retrieval is an external attestation transport step separate from RPC-only state observation.
5. **Formal Safety & Liveness Modeling (TLA+/TLC)**: The saga protocol (`DuplicateEvent`, `SourceReorg`, `DestReorg`, `CrashBeforeBroadcast`, `CrashAfterBroadcast`, `OutOfOrderArrival`, `WithheldOrExpiredApproval`) is model-checked in **TLA+/TLC** proving three safety invariants:
   - **S1**: Every settled bridge credit is reserved **at most once**.
   - **S2**: No post-async bundle can spend unreserved or reorg-invalidated inventory.
   - **S3**: Every broadcasted transaction has a live, unexpired human authorization matching its exact `ExecutionId`.
   *(Liveness is stated separately under explicit assumptions on relayers, finality, user approval, and operator recovery.)*

### 4.4 Formal Orchestration State Machine & Recovery

```mermaid
stateDiagram-v2
  [*] --> Draft
  Draft --> Planned : hpm plan (DAG + Opts + Lowering)
  Planned --> Simulated : hpm sim (Local REVM all Wave 0 bundles)
  Simulated --> AwaitingWaveApproval : Zero blocking errors
  AwaitingWaveApproval --> WaveExecuting : User signs exact approval_digest
  AwaitingWaveApproval --> Aborted : User rejects / digest expired
  WaveExecuting --> Finalized : No pending AsyncBoundary
  WaveExecuting --> AwaitingBridgeArrival : Source tx finalized (BridgeTxId recorded)
  AwaitingBridgeArrival --> DestResimulating : RPC ArrivalVerifier confirms funds/proofs
  AwaitingBridgeArrival --> RefundRecovery : Bridge timeout / expired intent
  DestResimulating --> AwaitingWaveApproval : Fresh local REVM sim passes (new approval_digest!)
  DestResimulating --> ReplanRequired : Drift > slippage_bps or REVM revert
  ReplanRequired --> Planned : User triggers fresh replan on post-arrival state
  WaveExecuting --> ReorgInvalidated : Canonical block reorg detected via eRPC
  ReorgInvalidated --> Planned : Re-observe & re-simulate from common ancestor
```

#### Requirement: `FLOW-003` Mandatory Re-Simulation & Explicit Approval at Every Async Boundary
The orchestrator SHALL NEVER pre-sign or auto-execute post-async destination bundles using pre-bridge simulation evidence. Upon RPC-verified arrival (`ArrivalVerifier::Confirmed`), the engine MUST:
1. Pin a fresh destination `BlockRef` via `ErpcClient`;
2. Re-run local convex routing if arrival amount differs from predicted amount (e.g., bridge relayer fee delta) or re-bind actual arrived balance;
3. Re-execute a **full local REVM simulation** (`SPEC-03`) producing a fresh `SimulationReport` and `SimulationCertificate`;
4. Present updated deltas, dual valuation, gas, slippage, and `AnomalyAlert`s and obtain **explicit human approval** on the new `approval_digest` before dispatching to `hpm-exec`.

##### Scenario: Destination market shifts during a 90-second bridge transfer
- **GIVEN** a `parallel_pre_async` plan bridging `5 WETH` from Mainnet to Base via Across v3 to enter an Aerodrome Slipstream LP
- **WHEN** `ArrivalVerifier` confirms `4.997 WETH` arrived on Base 90 seconds later, and Base's wstETH/WETH pool tick moved outside the planned slippage tolerance
- **THEN** fresh local REVM re-simulation detects the slippage breach (`E7001` / `AnomalyAlert::ExcessiveSlippage`)
- **AND** the orchestrator transitions to `ReplanRequired` without submitting the stale destination bundle, prompting the user to inspect and approve a refreshed plan.

---

## 5. Pre-Execution Visualization & JSON Contract (`REQ-C05`, `XSPEC-02`)

This schema is the authoritative contract shared 1:1 between `crates/hpm-flow`, `crates/hpm-sim`, `crates/hpm-api` (`SPEC-09`), `bins/hpm-cli` (`SPEC-09`), and `apps/web` (`SPEC-10`). All monetary quantities serialize as **exact decimal strings** (full 256-bit integers — NEVER JSON floats!) alongside display-formatted helpers.

```rust
pub const PLAN_SCHEMA_VERSION: &str = "1.0.0";

/// Top-level response rendered by CLI pre-execution safety screen and Web UI (`SPEC-09`/`10`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PlanResponse {
    pub schema_version: String,
    pub plan_id: hpm_domain::PlanId,
    pub async_strategy: AsyncExecutionStrategy,
    pub base_currency: hpm_domain::AssetId,
    pub dag: ExecutionDag,
    pub optimization_summary: OptimizationSummary,
    pub simulations: Vec<BundleSimulationRef>,
    pub diagnostics: hpm_domain::DiagnosticEnvelope,
    pub can_approve: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExecutionDag {
    pub nodes: Vec<FlowNode>,
    pub edges: Vec<FlowEdge>,
    pub atomic_bundles: Vec<AtomicBundle>,
    pub async_boundaries: Vec<AsyncBoundary>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FlowNode {
    pub idx: GraphIdx,
    pub label: String,
    pub kind: FlowNodeKind,
    pub chain: hpm_domain::Chain,
    pub position_id: Option<hpm_domain::PositionId>,
    pub wave: u16,
    pub bundle_id: Option<u32>,
    pub stage: hpm_domain::Stage,
    pub state: NodeStateDto,
    pub token_in: Vec<TokenAmountDto>,
    pub token_out: Vec<TokenAmountDto>,
    pub source_span: Option<hpm_domain::SourceSpan>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FlowEdge {
    pub from: GraphIdx,
    pub to: GraphIdx,
    pub kind: DependencyKind,
    pub asset: Option<hpm_domain::AssetId>,
    pub amount_raw: Option<String>,
    pub base_value_raw: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AtomicBundle {
    pub bundle_id: u32,
    pub execution_id: alloy_primitives::B256,
    pub wave: u16,
    pub chain: hpm_domain::Chain,
    pub target: ExecutionTarget,
    pub sender: alloy_primitives::Address,
    pub executor: alloy_primitives::Address,
    pub node_indices: Vec<GraphIdx>,
    pub calldata_hash: alloy_primitives::B256,
    pub approval_digest: alloy_primitives::B256,
    pub simulation: Option<SimulationReport>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AsyncBoundary {
    pub boundary_id: u32,
    pub from_wave: u16,
    pub to_wave: u16,
    pub source_chain: hpm_domain::Chain,
    pub dest_chain: hpm_domain::Chain,
    pub bridge_protocol: String,
    pub source_bundle_id: u32,
    pub dependent_bundle_ids: Vec<u32>,
    pub expected_arrival_p50_secs: u64,
    pub expected_arrival_p95_secs: u64,
    pub requires_fresh_resimulation: bool,
    pub requires_explicit_approval: bool,
    pub status: AsyncBoundaryStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OptimizationSummary {
    pub pooled_reads_count: u32,
    pub coalesced_approvals_count: u32,
    pub netted_flows: Vec<NettedFlowRecord>,
    pub merged_swap_groups: u32,
    pub eliminated_bridges_count: u32,
    pub estimated_gas_saved_units: u64,
    pub estimated_slippage_saved_base_raw: String,
}
```

### 5.1 Mandatory Pre-Execution Safety Screen Fields (`REQ-C05`)

Every CLI `hpm plan` / `hpm simulate` / `hpm execute` prompt and Next.js execution drawer MUST surface all 6 dimensions from `PlanResponse` + `SimulationReport`:
1. **Exact Token In/Out Deltas**: Per-asset raw `U256` + human-scaled net inflows and outflows per bundle and across the whole portfolio.
2. **Base-Currency Delta & Dual Valuation**: Net portfolio value delta in `base_currency`, comparing `onchain_mark_base` vs `swap_realizable_base`, plus `inefficiency_gap_base` and `inefficiency_gap_bps`.
3. **Gas & Bridge Cost Breakdown**: Per-chain EVM execution gas, EIP-1559 effective fee, Base L1 data fee + operator fee, bridge relayer fee, and total cost in `base_currency`.
4. **Slippage & Inefficiency Attribution**: Separate display of swap price impact, aggregator/protocol fee, slippage tolerance, and gas drag (never double-counting impact).
5. **Interactive / ASCII Flow DAG**: Nodes, token-flow edges, pooled/netted badges, `AtomicBundle` containers (`Weiroll` / `Makina` / `Multicall3` / `RawCalldata`), and explicit `AsyncBoundary` barriers showing `parallel_pre_async` vs `sequential_source_first` waves.
6. **Anomaly & Scam-Drain Warnings (`risk_alerts: Vec<AnomalyAlert>`)**: Hard-blocking or explicit-override alerts for net base value drain $> \text{max\_drain\_bps}$, unexpected approvals, unverified codehashes, or recipient mismatches.

---

## 6. Failure Modes & Invariant Summary

| Failure Mode | Trigger | System Response |
|---|---|---|
| Dependency cycle in HCL / DAG | Position or action cycle | `FlowGraphError::CycleDetected` -> `E2003` with minimal canonical cycle path |
| Unsupported runtime wiring | `Transaction<T>` passed to `Multicall3` or `RawCalldata` without barrier | `E4005` (`CallArgTransactionUnbound`) suggesting `Weiroll` or explicit Receipt Barrier |
| Makina proof invalidated | Optimizer attempts to merge/reorder approved Makina leaf | Optimizer forbids mutation of Makina leaf nodes; `E5015` if root check fails |
| Async bridge stall / timeout | `ArrivalVerifier` exceeds `timeout_secs` | Transition to `RefundRecovery`, never auto-submit Wave 1, surface bridge refund instructions (`SPEC-07`) |
| Reorg after Wave 0 broadcast | Canonical block hash changes on source or dest chain | Transition to `ReorgInvalidated`, invalidate all `SimulationCertificate`s, re-observe from common ancestor |
| Post-arrival state drift | Destination pool moved during bridge latency | Fresh REVM re-sim fails guard -> `ReplanRequired`; Wave 1 blocked until user approves refreshed plan |
