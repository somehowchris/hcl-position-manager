# SPEC-14: Reth ExEx #1 — Live Mempool/Sequencer Simulation, Position Protection & Raw-Bytes ONNX Malicious-Action Sentinel

- **Spec ID**: `SPEC-14`
- **Status**: `DRAFT (Phase 7 — Normative Architecture & Implementation Specification)`
- **Owner**: `@sentinel-architect`
- **Established by**: [ADR-030](../adr/030-reth-exex-live-simulation-and-state-indexing.md) (Dual Reth ExEx architecture, Nitro adapter parity, zero-custody protection dispatch, and out-of-process ONNX safety boundary)
- **Primary Crate(s)**:
  - **Root workspace (Reth-free, zero `dyn`, zero `unsafe`, zero monetary floats, zero `hpm-exec` reachability)**: `crates/hpm-exex-core`, `crates/hpm-exex-sentinel`, `crates/hpm-nitro-adapter`, `crates/hpm-kernel` (`protection_math`), `crates/hpm-sim`, `crates/hpm-accounting`, `crates/hpm-routing`, `crates/hpm-lowering`
  - **Isolated standalone workspaces (`integrations/`, separate `Cargo.lock` per chain/runtime)**: `integrations/hpm-reth-mainnet`, `integrations/hpm-reth-base`, `integrations/hpm-op-reth`, `integrations/hpm-onnx-sidecar`
  - **Out-of-process isolated execution consumer (`INV-CLI-06`)**: `crates/hpm-exec` (standalone guardian daemon, never linked into any ExEx crate)
- **Stack Qualification Basis**: Single unified EVM dependency family (`ADR-013`, amended by D4 & `evm2 =1.0.0` migration: `evm2 =1.0.0` with `default-features = false, features = ["std", "map-foldhash", "parse", "asm-keccak", "c-kzg", "blst", "portable"]`, engine-neutral `base-common-{genesis,l1-fees,flz,consensus}@990694f`, quarantined single-file `crates/hpm-sim/src/base_b20_fallback.rs` on `base-common-evm` / `base-common-chains` @ `https://github.com/base/base` rev `990694fce8f1358b71cf0854e871f74e2a3e2cb9` + transitive `revm =43.0.3` / `alloy-evm =0.39.0`, `alloy-* =2.5.0` / `1.7.3`, `alloy-eip7928 =0.4.13`, `ruint 1.21.1`, `rkyv 0.8.18`, `redb 5.0.0`, `roaring 0.12.0`, `scc 3.9.3`, zero `revm-inspectors`, zero `secp256k1`, zero `gmp-mpfr-sys`, zero `op-revm`)
- **Related Specifications & ADRs**:
  - [01-hcl-language.md](./01-hcl-language.md) (HCL schema, `risk_mandate`, stage availability)
  - [02-flow-graph-and-execution.md](./02-flow-graph-and-execution.md) (Lower-before-simulation, atomic batch guards)
  - [03-revm-and-fork-verification.md](./03-revm-and-fork-verification.md) (Local `evm2 =1.0.0`, `Evm2ReplaySession`, `LayeredOverlayDb`, `CoWStateDelta`, `OpBaseEvmTypes`, quarantined `base_b20_fallback.rs`, `HpmInspector`, `FC-08`, isolated `integrations/` Reth rule)
  - [04-position-accounting.md](./04-position-accounting.md) (`DualValuation`, `hpm-kernel` exact arithmetic)
  - [06-convex-routing-and-indexing.md](./06-convex-routing-and-indexing.md) (`PoolSnapshot` v8, `ConvexRouter`, fee-aware routing)
  - [08-erpc-and-data-layer.md](./08-erpc-and-data-layer.md) (`ADR-001` self-hosted RPC/node data plane, Reth swap-in)
  - [12-versioned-policy-and-autocompounding.md](./12-versioned-policy-and-autocompounding.md) (Versioned off-chain policy model, `HpmPostConditionGuardV2`)
  - [13-desired-state-engine.md](./13-desired-state-engine.md) (`INV-DS-06` enforcement modes, `INV-DS-11` approval gate, `state.redb`)
  - [15-reth-exex-state-discovery-and-indexer.md](./15-reth-exex-state-discovery-and-indexer.md) (Companion ExEx #2: Universal State Discovery & Indexer, shared `hpm-exex-core` & IPC bus)
  - [ADR-003](../adr/003-real-eoa-ephemeral-fork-proofs.md) · [ADR-027](../adr/027-versioned-offchain-policy-protocol.md) · [ADR-028](../adr/028-declarative-desired-state-model.md) · [ADR-029](../adr/029-accounts-enforcement-approval-and-state.md)

---

## 1. Executive Architecture, Design Goals & Non-Negotiable Invariants

### 1.1 Purpose & Dual-Subsystem Scope

`hpm-exex-sentinel` (**Reth ExEx #1**) is HPM's low-latency, self-hosted defensive execution extension and live transaction sentinel. Running directly adjacent to local node execution state (via native Reth Execution Extensions on Ethereum Mainnet, Base, and Optimism, and via a shared Nitro sequencer-feed adapter on Arbitrum One), it combines exact current-block + preconfirmation/mempool state tracking with local **`evm2 =1.0.0`** (`Evm2ReplaySession` + `LayeredOverlayDb` / `CoWStateDelta`, with quarantined single-file `base_b20_fallback.rs` for Base B20 precompiles) counterfactual simulation to deliver two tightly integrated defensive subsystems:

1. **Subsystem A — Real-Time Position Protection & Cost-Optimized Preemptive Exit (§3):** Continuously evaluates pending mempool transactions (Ethereum L1), 200 ms canonical blocks (Base post-Denim), 200 ms append-only Flashblocks/subblocks (Optimism), 125 ms Priority Gas Auction (PGA) / Fast Feed streams (Arbitrum One), and real-time `ProtocolRiskSignal` alerts from ExEx #2 (`SPEC-15`) against declarative HCL `protect` policies. When a deterministic threshold breaches, it runs exact zero-float fixed-point cost-optimization (`hpm-kernel::protection_math`, landed & Creusot/Z3-proven) comparing expected avoided loss against full exit + gas + L1 DA + operator + priority-fee + re-entry costs, enforces 4-layer anti-bait defenses (including landed `HpmPostConditionGuardV2`), and dispatches an authenticated `ProtectionTriggerIntent` to an **isolated out-of-process `hpm-exec` guardian** without ever holding private keys.
2. **Subsystem B — Two-Tier Raw-Bytes ONNX Malicious-Action Classifier (§4):** Classifies unknown, zero-day, and wrapper-obfuscated exploits (flashloan drains, oracle manipulations, reentrancy attacks, proxy-upgrade rugs, governance hijacks, approval drains, and toxic sandwiches) from raw calldata/bytecode bytes (Tier A, pre-execution, `< 0.5 ms` p99 budget — measured `63 µs` p99 release live UDS RTT) and post-`evm2` deep internal `CallFrame` raw bytes + `StateDiffSummary` (Tier B, `< 2.0 ms` p99 budget — measured `117 µs`–`163 µs` p99 release live UDS RTT) inside an OS-isolated, zero-network-egress ONNX sidecar (`integrations/hpm-onnx-sidecar`, landed with dual `tract-onnx` + `ort` verification). ML verdicts remain strictly policy-bounded and never bypass `evm2` simulation, `hpm-kernel` economics, `hpm-exec::gate`, or `HpmPostConditionGuardV2`.

### 1.2 Non-Negotiable HPM Invariants (`INV-SENT-01`..`INV-SENT-08`)

Every crate, workspace boundary, wire format, and runtime path in `SPEC-14` strictly upholds `AGENTS.md`:

| Invariant | Binding Rule | Enforcement Gate |
| :--- | :--- | :--- |
| **`INV-SENT-01`** | **Zero first-party `dyn`, zero `Any`, zero `unsafe` in root `crates/`:** `hpm-exex-core`, `hpm-exex-sentinel`, and `hpm-nitro-adapter` use closed enums and static generics only (`unsafe_code = "forbid"`). Reth's `Box<dyn StateProvider + Send>` is wrapped inside isolated `integrations/hpm-reth-*`; ONNX C++ FFI (`ort-sys`) and `tract-onnx` internal `dyn` ops are isolated inside `integrations/hpm-onnx-sidecar`. | `cargo run --locked -p xtask -- no-dyn`, `[workspace.lints.rust]` |
| **`INV-SENT-02`** | **Zero non-test `unwrap`/`expect`/`panic!`/`as` casts & zero monetary floats:** All trigger thresholds, counterfactual loss deltas, L1/L2 gas + DA + operator + bribe calculations, and ONNX IPC probability scores (`[u16; 8]` summing to `10_000` bps) use checked integer/fixed-point arithmetic (`#![deny(clippy::arithmetic_side_effects)]`). | `cargo clippy --workspace --all-targets -- -D warnings`, `hpm-kernel` Creusot/Z3 proofs (47 VCs) |
| **`INV-SENT-03`** | **Strict Signer Custody Isolation (`INV-CLI-06`):** `hpm-exex-core`, `hpm-exex-sentinel`, `hpm-nitro-adapter`, `integrations/hpm-reth-*`, and `integrations/hpm-onnx-sidecar` MUST NEVER appear in `WORKSPACE_SIGNER_REACHABLE_ALLOWLIST` (`xtask/src/signer_isolation.rs`), MUST NEVER depend on `hpm-exec`, `alloy-signer-local`, or `eth-keystore`, and MUST NEVER link any permanently banned crate (`secp256k1`, `gmp-mpfr-sys`, `alloy-signer-{ledger,trezor,aws,gcp}`, `yubihsm`, `op-revm`, `ethers`, `rhai`, `alloy` meta-crate). | `cargo run --locked -p xtask -- check-signer-isolation`, `cargo deny check` |
| **`INV-SENT-04`** | **Strictly Self-Hosted Data Plane (`ADR-001` / `INV-CLI-04`):** Zero third-party indexers, analytics APIs, or external simulation services (no Tenderly, Blowfish, Blocknative, Alchemy Simulate, Etherscan). All state comes from local Reth/Nitro nodes, local eRPC, and local `SPEC-15` snapshots. The ONNX sidecar runs under seccomp-bpf with **zero network egress**. | `hpm-rpc` allowlist, K8s/Calico `NetworkPolicy`, Linux seccomp profile |
| **`INV-SENT-05`** | **Isolated Reth & ONNX Workspaces (`ADR-009` / `ADR-013`):** `reth` MUST NEVER enter root `Cargo.toml`. Combining `paradigmxyz/reth` and `base/reth` in one workspace causes duplicate `libmdbx` C symbol link collisions (`reth-mdbx-sys` has no Cargo `links` key) and couples root crate pins (`evm2 =1.0.0`, `alloy-* =2.5.0`) to upstream Reth crate churn. | Separate `Cargo.lock` per `integrations/hpm-reth-*` and `integrations/hpm-onnx-sidecar` |
| **`INV-SENT-06`** | **Non-Blocking Reth Node Health:** Sidecar crashes, OOMs, IPC timeouts, slow `evm2` simulations (bounded by `Version::memory_limit = 64 MiB` -> `SimError::ResourceBudgetExceeded`), or builder submission errors MUST NEVER panic the host Reth process and MUST NEVER block `ExExEvent::FinishedHeight` past bounded fail-safe deadlines. | Separate OS sidecar cgroups + bounded Tokio blocking pool + deadline circuit-breakers |
| **`INV-SENT-07`** | **ML Never Bypasses Deterministic Safety (`ADR-029` D1):** ONNX verdicts NEVER synthesize arbitrary calldata, NEVER alter recipients or slippage floors, and NEVER skip `evm2` counterfactual simulation, `hpm-kernel` integer cost bounds, `hpm-exec::gate`, or `HpmPostConditionGuardV2`. | Type-level separation (`OnnxVerdict` feeds queue priority / alerts / bounded `p_material_bps` only) |
| **`INV-SENT-08`** | **Zero Hardcoded User Addresses & Public Docs Isolation (`ADR-010`):** Zero real or held-out wallet addresses in specs, tests, fixtures, or models; `apps/docs/` remains untouched by internal specs. | `cargo run --locked -p xtask -- check-heldout`, `xtask docs check` |

### 1.3 End-to-End Architecture Diagram

```mermaid
flowchart TD
    subgraph Ingestion["Multi-Chain Live Ingestion Layer (Isolated Hosts)"]
        ETH["ETH L1: integrations/hpm-reth-mainnet (ExEx + P2P Pool + MEV-Share SSE)"]
        BASE["Base: integrations/hpm-reth-base (base-reth-node v1.5.1+ Denim 200ms Canonical Blocks)"]
        OP["Optimism: integrations/hpm-op-reth (ExEx + 200ms Flashblocks WS)"]
        ARB["Arbitrum One: crates/hpm-nitro-adapter (Local Nitro Feed :9642 + Fast Feed + 125ms PGA)"]
    end

    ETH -->|"ChainFeedEvent"| CORE["crates/hpm-exex-core: StateOverlayStack (L0 Canonical / L1 Preconf / L2 Mempool)"]
    BASE -->|"ChainFeedEvent"| CORE
    OP -->|"ChainFeedEvent"| CORE
    ARB -->|"ChainFeedEvent"| CORE

    EXEX2["ExEx #2: crates/hpm-exex-indexer (SPEC-15)"] <-->|"UDS /run/hpm/exex-indexer.sock (HPMX rkyv + PoolSnapshot v8 + ProtocolRiskSignal + SentinelWatchlistSync)"| SENT

    CORE -->|"OverlayPin + Candidate Tx"| SENT["crates/hpm-exex-sentinel: Stage 1 Pre-Filter (Bloom + RoaringBitmap + Unknown-Wrapper Gate)"]

    SENT -->|"Fresh/Unverified Target or Escalated Tx"| ONNXA["integrations/hpm-onnx-sidecar: Tier A Pre-Exec INT8 (< 0.5 ms budget, 63 us p99, Safe UDS HPMX, Zero Net)"]
    ONNXA -->|"OnnxVerdict (u16 bps)"| SENT

    SENT -->|"Matched or Tier-A Escalated Tx"| EVM2["Stage 2: Bounded evm2 Pool (hpm-sim evm2 1.0.0 + Evm2ReplaySession + LayeredOverlayDb + HpmInspector + hpm-accounting)"]
    EVM2 -->|"CallFrame Trace + StateDiffSummary"| ONNXB["integrations/hpm-onnx-sidecar: Tier B Deep Frame Encoder (< 2.0 ms budget, 117-163 us p99, Anti-Wrapper)"]
    ONNXB -->|"OnnxVerdict (u16 bps + top_frames)"| OPT

    EVM2 -->|"Counterfactual Delta-L + 7 Triggers"| OPT["Subsystem A: hpm-kernel::protection_math (Zero-Float Cost Optimizer + 4-Layer Anti-Bait)"]
    HOT["HotExitCache (Pre-Solved hpm-routing + hpm-lowering + HpmPostConditionGuardV2)"] -->|"Pre-Computed Exit Candidate"| OPT

    OPT -->|"AlertOnly / Shadow Log"| OBS["Telemetry, Audit WAL (redb) & Operator Webhooks"]
    OPT -->|"Authenticated ProtectionTriggerIntent (UDS /run/hpm/sentinel-exec.sock, ZERO KEYS)"| EXEC["Out-of-Process Isolated hpm-exec Guardian Daemon (Re-Sim + verify_executable_gate + Sign)"]

    EXEC -->|"ETH L1: eth_sendBundle / mev_sendBundle"| L1RAIL["BuilderNet / Flashbots / Titan / Beaverbuild (canRevert: false)"]
    EXEC -->|"Base: 200ms PGA"| BASERAIL["Base Sequencer / base-reth-node"]
    EXEC -->|"OP: 200ms Subblock PGA"| OPRAIL["OP Sequencer / op-reth"]
    EXEC -->|"Arb: 125ms PGA"| ARBRAIL["Arbitrum Nitro Sequencer / Local Nitro Node"]
```

### 1.4 End-to-End Execution Sequence Diagram (L1 Pre-Inclusion & L2 Sub-Second Reactive)

```mermaid
sequenceDiagram
    autonumber
    participant Feed as "Chain Feed (Reth ExEx / Mempool / Flashblocks / Nitro)"
    participant Core as "hpm-exex-core (StateOverlayStack)"
    participant Idx as "ExEx #2 (hpm-exex-indexer)"
    participant Sent as "hpm-exex-sentinel (Stage 1 + evm2 + Optimizer)"
    participant Onnx as "hpm-onnx-sidecar (Tier A / B, Zero Net)"
    participant Exec as "Isolated hpm-exec Guardian (Custody Boundary)"
    participant Rail as "Inclusion Rail (Builders / L2 Sequencer)"

    Note over Feed,Rail: Path 1 — Ethereum L1 Unconfirmed Mempool Exploit (Pre-Inclusion Target < 45 ms)
    Feed->>Core: PendingMempoolTx(T_threat)
    Core->>Sent: OverlayPin(L0 canonical + L2 CoWStateDelta)
    Sent->>Sent: Stage 1 Bloom/RoaringBitmap check (unknown wrapper detected)
    Sent->>Onnx: UDS HPMX Lane 0 Tier A (calldata_tokens + target_code_tokens + 32 meta ints)
    Onnx-->>Sent: OnnxVerdict(flashloan_drain=8400 bps, ~0.06 ms)
    Sent->>Sent: Stage 2 Evm2ReplaySession counterfactual(T_threat) via HpmInspector (< 6 ms)
    Sent->>Onnx: UDS HPMX Lane 1 Tier B (32 CallFrames + 64 state_diff ints)
    Onnx-->>Sent: OnnxVerdict(flashloan_drain=9650 bps, top_frames=[2,5], ~0.12 ms)
    Sent->>Sent: hpm-kernel cost-opt (I1/I2/I3) + Anti-Bait Bundle Check + HotExitCache
    Sent->>Exec: ProtectionTriggerIntent (HMAC/mTLS over UDS, ZERO private keys)
    Exec->>Exec: Re-verify block pin + fresh evm2 sim + verify_executable_gate + redb WAL + sign
    Exec->>Rail: Multiplexed eth_sendBundle([T_threat, T_exit] or [T_exit, T_threat], canRevert: false)

    Note over Feed,Rail: Path 2 — Base Denim 200ms Canonical / OP 200ms Subblock Reactive Exit (< 35 ms)
    Feed->>Core: CanonicalCommitted(block N) or PreconfDelta(subblock k)
    Feed->>Idx: Same notification -> BundleState + Logs + Selective evm2
    Idx-->>Sent: ProtocolRiskSignal(ProxyImplementationChanged) + SnapshotPublished(v8)
    Core->>Sent: Updated OverlayPin(L0 / L1 exact state)
    Sent->>Sent: Stage 2 Evm2ReplaySession counterfactual + HotExitCache + hpm-kernel (Tier 1/2 M_tier)
    Sent->>Exec: ProtectionTriggerIntent (expires_at = now + 2s, C_bribe_max)
    Exec->>Exec: verify_executable_gate + fresh evm2 sim + sign outer submitter tx
    Exec->>Rail: eth_sendRawTransaction (PGA priority tip for block N+1 / subblock k+1)
```

---

## 2. Multi-Chain Live Ingestion & Exact Current-Block State Tracking

### 2.1 Canonical Reth ExEx Lifecycle, `FinishedHeight` Barrier & Reorg WAL

On **Ethereum Mainnet (`1`)**, **Base (`8453`)**, and **Optimism (`10`)**, thin chain-specific ExEx host binaries live in isolated standalone Cargo workspaces (`integrations/hpm-reth-mainnet`, `integrations/hpm-reth-base`, `integrations/hpm-op-reth`), each with its own `Cargo.lock` so `reth` and `reth-mdbx-sys` never enter root `Cargo.toml` (`ADR-009` / `ADR-013`).

Each host installs the sentinel adapter at node construction via `NodeBuilder::install_exex("hpm-sentinel", init)` receiving `ExExContext<Node: FullNodeComponents>`:

1. **Startup Checkpoint Alignment:** On initialization, the sentinel opens its local `redb` checkpoint store (`sentinel_state.redb`, `Durability::Immediate`), reads its last committed `ExExCheckpoint { chain_id, block_number, block_hash, parent_hash, state_root, reorg_epoch, wal_generation, finished_height, rkyv_snapshot_file, watchlist_revision }`, and calls `ctx.notifications.set_with_head(ExExHead { block: BlockNumHash::new(ckpt.block_number, ckpt.block_hash.to_b256()) })`. Reth's `ExExManager` automatically streams any missed reverts or catch-up commits before live tip delivery.
2. **Notification Consumption:** The ExEx consumes `ctx.notifications` yielding `ExExNotification`:
   - `ExExNotification::ChainCommitted { new: Arc<Chain> }` -> translated to `ChainFeedEvent::CanonicalCommitted` carrying block headers, transactions, and a Reth-agnostic `BundleDiffView` extracted from `new.execution_outcome()` (`BundleState` + `receipts`).
   - `ExExNotification::ChainReorged { old: Arc<Chain>, new: Arc<Chain> }` -> translated to `ChainFeedEvent::CanonicalReorged` carrying both the reverted range (`old`) and replacement range (`new`).
   - `ExExNotification::ChainReverted { old: Arc<Chain> }` -> translated to `ChainFeedEvent::CanonicalReverted`.
3. **Strict `ExExEvent::FinishedHeight` Ordering (Durability & Pruning Barrier):**
   - Reth's `ExExManager` uses `min(FinishedHeight)` across all registered ExExes (`hpm-sentinel` and `hpm-indexer`) as its **hard pruning barrier** and WAL garbage-collection watermark.
   - **Normative Rule:** `hpm-sentinel` SHALL emit `ctx.events.send(ExExEvent::FinishedHeight(tip.num_hash()))` **ONLY AFTER**:
     1. `StateOverlayStack` Layer 0 has advanced atomically to `tip.num_hash()`,
     2. Layer 1 / Layer 2 overlays and stale `HotExitCache` entries from superseded blocks have been flushed/rebased, and
     3. The sentinel's local `redb` audit/checkpoint transaction (`ExExCheckpoint` + active cooldowns/24h griefing counters) has completed durable `fsync` (`Durability::Immediate`).
   - On `ChainReverted { old }`, `hpm-sentinel` MUST roll back its `ExExCheckpoint` to `old.first().parent_num_hash()` and MUST NOT advance `FinishedHeight` past the reverted height.
4. **Zero-`dyn` Translation Boundary:** Reth's `ctx.provider()` (`StateProviderFactory::state_by_block_hash(hash)`) returns `Box<dyn StateProvider + Send>` inside Reth's own API. That trait object is strictly confined inside `integrations/hpm-reth-*` behind a concrete zero-`dyn` channel/snapshot bridge (`MdbxLocal` variant of `CanonicalStateReader`), keeping every root `crates/hpm-*` crate 100% compliant with `xtask no-dyn`.
5. **Reth Executor Insulation & `evm2 =1.0.0` Replay Boundary:** The isolated ExEx host extracts only canonical `Chain` headers, `BundleState` transitions, receipts, and raw MDBX account/storage/bytecode lookups — NEVER passing Reth's internal block executor into `crates/hpm-*`. All speculative simulations inside `hpm-exex-sentinel` execute deterministically on HPM's qualified **`evm2 =1.0.0`** stack (`hpm_sim::Evm2ReplaySession`, `LayeredOverlayDb`, `CoWStateDelta`, `OpBaseEvmTypes`, active `Version::memory_limit = 64 MiB`, and quarantined single-file `base_b20_fallback.rs` at `base/base@990694f` strictly for Base B20 precompiles; `SPEC-03 §5.1`).

### 2.2 Three-Layer Copy-on-Write `StateOverlayStack`

To simulate transactions against the **exact current state** without mutating canonical storage or duplicating megabytes of state per candidate, `hpm-exex-core` implements a strictly layered, zero-clone Copy-on-Write (CoW) `StateOverlayStack` backed directly by `hpm_sim::{SimStateRead, CoWStateDelta, LayeredOverlayDb}`:

| Layer | Name | Lifetime & Backing | Active Chains | Pinning & Eviction Rule |
| :---: | :--- | :--- | :--- | :--- |
| **Layer 0** | **Canonical State** (`CanonicalStateReader`) | Reth local MDBX (`MdbxLocal` via `state_by_block_hash` inside isolated `integrations/`), local Nitro node IPC + hot `CoWStateDelta` cache (`NitroLocalIpc`), EIP-1898 `ErpcPinned`, or `InMemoryFixture` — all implementing `hpm_sim::SimStateRead`. | All 4 chains (`ETH`, `Base`, `OP`, `Arb`) | Strictly pinned to `OverlayPin` (`preconf_index: None`, binding `chain`, `canonical_block_number`, `canonical_block_hash`, `canonical_parent_hash`, `canonical_state_root`, `effective_timestamp`, `effective_timestamp_ms`, `effective_base_fee_wei`, `prevrandao` — `FC-08`). Replaced atomically on `CanonicalCommitted` / `CanonicalReorged` / `CanonicalReverted`. |
| **Layer 1** | **Preconfirmation / Subblock Overlay** (`PreconfOverlay`) | Immutable `Arc<hpm_sim::CoWStateDelta>` accumulating sequential `evm2` execution of preconfirmed subblock transactions on top of Layer 0 via `hpm_sim::derive_subblock_overlay`. | **Optimism** (200 ms Flashblocks `index 0..10`), **Arbitrum One** (optional Nitro Fast Feed). **Empty / pass-through** on **Base post-Denim** & **ETH L1**. | Keyed by `(canonical_parent_hash, payload_id, preconf_index)`. **Mandatory local `evm2` derivation:** OP Flashblocks `ExecutionPayloadFlashblockDeltaV1` zeroes `state_root`, `block_hash`, and `withdrawals_root`, so Layer 1 MUST derive exact post-subblock state via `hpm_sim::derive_subblock_overlay` over Layer 0! Flushed/rebased immediately when canonical block `N+1` arrives or parent hash changes. |
| **Layer 2** | **Pending Mempool Speculative Overlay** (`MempoolOverlay`) | Ephemeral zero-clone `LayeredOverlayDb<'a, CanonicalStateReader>` + candidate `CoWStateDelta` executed via `Evm2ReplaySession` (`ReplayCommitMode::Discard` or multi-tx mini-bundle `[T_threat, T_exit]` / `[T_exit, T_threat]`). | **Ethereum L1** (`ctx.pool().new_transactions_listener()` + optional MEV-Share SSE hints). | Never writes back to Layer 0 or Layer 1; enforces `TMPO19-13`/`19` explicit `None` deletion & storage-wipe shadowing and `TMPO19-24` epoch cache invalidation. Resets account/slot warmth, gas refunds, and EIP-1153 transient storage cleanly between multi-tx bundle steps. Discarded on any Layer 0 or Layer 1 advancement. |

**Read Resolution Order (`LayeredOverlayDb` -> `SimStateRead`):** `active` -> `Layer 2 (candidate scratch)` -> `Layer 1 (preconf cumulative diff)` -> `Layer 0 (hash-pinned canonical MDBX / Nitro / eRPC)`. Missing canonical witnesses ALWAYS return `Err(SimError::MissingWitness)` — NEVER a fabricated zero slot or empty account (`SPEC-03 §1`, `TMPO19-13`/`19`).

**`FC-08` Block-Context Pinning Invariant:** Every simulation constructs `SimulationBlockMode::HypotheticalChildBlock` (for mempool / next-block exits) or `SimulationBlockMode::HistoricalReplay` (for already-included canonical/preconf transactions) using the exact `OverlayPin`. On Base post-Denim, `ChainSimulator::BaseMainnet` resolves `BaseUpgradeId` up to `BaseUpgradeId::Denim` (`BASE_DENIM_TIMESTAMP = 1_793_901_600`), executes natively on `evm2 1.0.0` (`OpBaseEvmTypes` reloading `L1Block` `0x4200000000000000000000000000000000000015` via `OpBaseTxHooks`), and transparently dispatches Base B20 native precompiles to quarantined `base_b20_fallback.rs`; any upgrade above the supported ceiling fails closed with `E7103`.

### 2.3 Multi-Chain Reality Truth Table & Adapters (Verified December 2026)

`SPEC-14` explicitly rejects false assumptions about L2 mempools, retired preconfirmation protocols, or non-Reth execution clients. Each of HPM's four chains operates under its verified late-2026 architecture:

| Chain (`chain_id`) | Execution Client & Host | Block / Preconf Cadence (Dec 2026) | Mempool & Ordering Truth | Pre-Inclusion vs Reactive Honesty | Fee & Rollup DA Model (Pinned to Codebase) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Ethereum Mainnet (`1`)** | `paradigmxyz/reth` -> native ExEx (`integrations/hpm-reth-mainnet`) | `12 s` canonical slots; no L2 subblocks. | **Public P2P mempool** (`ctx.pool()`) + MEV-Share SSE hints + multi-builder PBS auction. | **ONLY HPM chain with true pre-inclusion mempool visibility.** Supports atomic backrun `[T_threat, T_exit]`, conditional frontrun `[T_exit, T_threat]`, and private revert-protected standalone exit. | `gas * (base_fee + tip)`; `L1 DA = 0`, `Operator = 0`; Osaka/BPO2 `BlobParams` (`SPEC-03 §2.2`). Builder priority paid via EIP-1559 `maxPriorityFeePerGas` + `canRevert: false` (honoring `ADR-029` D1 with zero custom bribe contract). |
| **Base (`8453`)** | `base-reth-node` / `base-node-runner` (`base/base v1.5.1+`, rev `990694f`) -> native ExEx (`integrations/hpm-reth-base`) | **Native `200 ms` canonical blocks** (`5 blocks/s`) since **Denim upgrade** (Nov 5, 2026, `BASE_DENIM_TIMESTAMP = 1_793_901_600`). **Flashblocks retired on Base** (`wss://mainnet.flashblocks.base.org/ws` silent; `--flashblocks-url` removed in `v1.5.1+`). `BaseTime` predeploy (`0x4200...0030`) exposes `timestampMs`. | **No public P2P mempool.** Sequencer snapshots tx pool at each 200 ms block boundary and orders strictly by `maxPriorityFeePerGas` (PGA). Late arrivals miss the cutoff and wait for block `N+1`. | **Cannot frontrun unsequenced Base txs.** Delivers **200 ms deterministic reaction** on canonical `ChainCommitted` into block `N+1` via PGA tip, plus pre-inclusion reaction to L1-originating oracle/governance/bridge shocks observed on ETH L1. Layer 1 `PreconfOverlay` is pass-through. | `gas * (base_fee + tip) + FjordL1Da(FastLZ(tx_rlp)) + JovianOperatorFee(gas * scalar * 100 + const)` (`crates/hpm-rpc/src/fees.rs`, `crates/hpm-routing/src/gas.rs:881-934`, vaults `0x4200...0019/1a/1b`). |
| **Optimism (`10`)** | `op-reth` -> native ExEx (`integrations/hpm-op-reth`; `op-geth` EOS) | `2 s` canonical blocks + live **`~200 ms` append-only Flashblocks / Subblocks** (`index 0..10`, `wss://op-mainnet-fb-ws-pub.optimism.io/ws`, Flashbots `rollup-boost` / `op-rbuilder`). | **No public P2P mempool.** Private sequencer orders each 200 ms subblock by EIP-1559 priority fee (PGA); once emitted in subblock `k`, txs are append-only until the 2 s canonical seal. | **Cannot frontrun unsequenced OP txs.** `op-reth` ExEx maintains Layer 1 `PreconfOverlay` by locally executing `FlashblocksPayloadV1.diff.transactions`, enabling **200 ms reactive exit** into subblock `k+1` (9× faster than 2 s canonical blocks). | OP Stack Fjord L1 DA + Isthmus (`gas * scalar / 1e6 + const`) / Jovian (`gas * scalar * 100 + const`) operator fee (`crates/hpm-routing/src/gas.rs:912-934`). |
| **Arbitrum One (`42161`)** | **Arbitrum Nitro (Go — NOT Reth, NO native ExEx)** -> standalone `crates/hpm-nitro-adapter` | `250 ms` blocks (two `125 ms` ordering rounds). **Timeboost retired Sep 23, 2026** (ArbOS 60+) and replaced by **125 ms PGA rounds** + optional paid authenticated **Fast Feed** WebSocket. | **No public P2P mempool.** Sequencer runs EIP-1559 PGA (`ArbOwnerPublic.getCollectTips() == true`, already modeled in `crates/hpm-rpc/src/fees.rs:129-134`) with anti-starvation boost; graceful FCFS fallback if `collects_tips == false`. | **Strictly post-sequencer reaction** (neither standard feed `wss://arb1.arbitrum.io/feed` via local relay `:9642` nor paid Fast Feed exposes unsequenced txs). Reacts in **125 ms–250 ms** into the next PGA round. | `l2_gas * (perArbGasTotal + collects_tips * tip) + perL1CalldataByteWei * nitro_brotli_size(tx_rlp, brotli_level)` (`crates/hpm-rpc/src/fees.rs:110-155`, `ArbGasInfo` `0x0000...006c`, `ArbOwnerPublic` `0x0000...006b`, `ArbSys` `0x0000...0064`). |

**Arbitrum Nitro Adapter Parity (`crates/hpm-nitro-adapter`):**
Because Arbitrum One executes on Go-based Arbitrum Nitro rather than Reth, `SPEC-14` NEVER claims native Reth ExEx execution on Arbitrum. Instead, `crates/hpm-nitro-adapter` connects strictly to a self-hosted local Nitro node / feed relay (`ws://127.0.0.1:9642` mirroring `wss://arb1.arbitrum.io/feed` and optional local Fast Feed relay), verifies sequencer signatures on `BroadcastMessage { version: 1, messages: [BroadcastFeedMessage { sequenceNumber, message: { header, l2Msg }, delayedMessagesRead, signature }] }`, decodes base64 `l2Msg` payloads, executes or fetches canonical state from the local Nitro node (`CanonicalStateReader::NitroLocalIpc`), and emits the **exact same `ChainFeedEvent` enum** into `hpm-exex-core`. Both ExEx #1 (`hpm-exex-sentinel`) and ExEx #2 (`hpm-exex-indexer`) run 100% shared state-overlay, `evm2` (`ChainSimulator::ArbitrumOne`), protection-optimizer, ONNX, and discovery code across all four chains.

### 2.4 Reorg Handling, Subblock Rebasing & ExEx #2 (`SPEC-15`) Synchronization

1. **Deterministic Reorg Protocol (`ChainReorged` / `ChainReverted`):**
   - Immediately increment the monotonic `reorg_epoch: u64` and **enter fail-closed trigger suspension** for the affected chain.
   - Atomically discard Layer 1 (`PreconfOverlay`), Layer 2 (`MempoolOverlay`), and all `HotExitCache` entries pinned to any orphaned block hash.
   - Emit `ProtectionIntentCancel { chain, orphaned_block_hash, replacement_uuids }` over the guardian IPC channel so `hpm-exec` cancels any unmined builder bundles (via `replacementUuid` / `replacementSeqNumber`) or replaces stale unconfirmed EOA txs.
   - Roll back `ExExCheckpoint` and revert any uncommitted cooldowns/griefing-budget charges recorded at orphaned blocks inside `sentinel_state.redb`.
   - Apply replacement canonical blocks (for `ChainReorged`), wait until ExEx #2 (`SPEC-15`) publishes `IndexerIpcEvent::SnapshotPublished` matching the exact new `(chain_id, block_number, block_hash)`, verify `OverlayPin.canonical_block_hash == PublishedSnapshotHeader.block_hash.to_b256()`, and only then lift trigger suspension.
2. **OP Flashblocks Subblock Rebasing:**
   - When OP `FlashblocksPayloadV1` arrives with `index == 0`, verify `base.parent_hash == Layer0.canonical_block_hash`; if mismatched (e.g., race with canonical seal), buffer up to `500 ms` awaiting `CanonicalCommitted` or discard with `W9152` (`SentinelPreconfBaseMismatch`).
   - For `index == k > 0`, assert contiguous `payload_id` and `index == prev_index + 1`; gap/out-of-order subblocks invalidate Layer 1 cleanly (falling back to Layer 0 without corrupting state).
   - When canonical block `N+1` commits via `ChainCommitted`, drop Layer 1 subblocks for `block_number <= N+1` atomically.
3. **Bi-Directional Synchronization with ExEx #2 (`SPEC-15`):**
   - On startup and whenever the operator updates HCL strategies or watchlists, `hpm-exex-sentinel` sends `SentinelWatchlistSync { chain_id, watchlist_revision, watched_pools, watched_singleton_pool_ids, watched_protocols_and_proxies, watched_oracles, watched_bridges, watched_custody_accounts }` to `hpm-exex-indexer` over `/run/hpm/exex-indexer.sock`.
   - `hpm-exex-indexer` forces `TickHydrationMode::Full` and Channel-3 selective `evm2` tracing on every registered address and replies on high-priority `lane_id = 0` with `IndexerIpcEvent::WatchlistAck { chain_id, revision }`.
   - Until `WatchlistAck.revision == active_watchlist_revision`, `hpm-exex-sentinel` operates in degraded/fail-closed alert mode (`W9153` `SentinelWatchlistUnsynced`) and refuses automated exits dependent on unhydrated pools.
   - High-priority `IndexerIpcEvent::ProtocolRiskSignal` events (proxy upgrades, beacon swaps, diamond cuts, pause events, metamorphic `SELFDESTRUCT` `E3033`, unexpected EIP-7702 delegation `E3034`) arrive on dedicated `lane_id = 0` (never dropped, bypassing bulk `lane_id = 1` pool deltas) and immediately enter Subsystem A's trigger evaluator.

---

## 3. Subsystem A: Real-Time Position Protection & Cost-Optimized Preemptive Exit

### 3.1 Declarative HCL `policy "protect"` Schema (Planned / Roadmap — Schema 2.1)

> [!NOTE]
> **Roadmap / Planned Syntax (Not Yet Implemented in Schema 2.0.0):** Consistent with [SPEC-12 §2](./12-versioned-policy-and-autocompounding.md#L55-L88) and `ADR-028`, `policy "protect"` is reserved (`E1212`) in schema `2.0.0` and ships in Phase 7 (`S-3`). Every `policy "protect"` MUST reference the strategy's single `risk_mandate` (`E5050`), and Stage-1 static validation (`E9100`–`E9109`) enforces strict mandate subsumption (no protection policy may weaken slippage ceilings, add undeclared recipients, or enable unauthorized custody).

```ebnf
ProtectPolicy ::= "policy" "\"protect\"" Label "{"
                    "version"      "=" SemVerString
                    "risk_mandate" "=" MandateRef
                    "scope"        "{" ScopeAttr+ "}"
                    "triggers"     "{" TriggerRule+ "}"
                    "economics"    "{" EconAttr+ "}"
                    "anti_griefing""{" AntiGriefAttr+ "}"
                    [ "onnx_assist""{" OnnxAssistAttr+ "}" ]
                    "custody"      "{" CustodyAttr+ "}"
                    "action_ladder""{" LadderStep+ "}"
                  "}"
```

**Planned / Roadmap Reference Composition** (zero floats; all thresholds in integer basis points `bps(...)`, ticks, or seconds; zero hardcoded user addresses):

```hcl roadmap
# Planned / Roadmap: schema 2.1 protection policy (reserved E1212 in schema 2.0.0)
policy "protect" "base_clmm_and_vault_shield" {
  version      = "1.0.0"
  risk_mandate = risk_mandate.guard

  scope {
    positions         = [position.aero_cl_usdc_weth, position.morpho_usdc]
    base_currency     = asset.usdc_base
    exit_sink_asset   = asset.usdc_base
    exit_recipient    = "holder"                # MUST equal holder or mandate-listed recipient
  }

  triggers {
    pool_reserve_drain       { max_reserve_drain_bps = bps(1500) }            # >15% instant reserve drop
    spot_twap_depeg          { max_depeg_bps = bps(250), twap_window_secs = 1800 }
    lp_out_of_range_cliff    { buffer_ticks = 60, max_skew_bps = bps(9000) }
    lending_health_drop      { trigger_hf_bps = 11500, critical_hf_bps = 10600 }
    vault_share_price_drop   { max_share_drop_bps = bps(150), mark_window_secs = 3600 }
    oracle_shock             { max_jump_bps = bps(500), max_heartbeat_secs = 3600, require_l2_sequencer_up = true }
    protocol_pause_or_upgrade { on_proxy_impl_change = true, on_pause_event = true, on_timelock_queue = true, on_codehash_drift = true }
  }

  economics {
    max_exit_cost_bps          = bps(200)       # Hard cost ceiling (I2): <= 2.00% of V_pre
    reentry_slippage_bps       = bps(35)        # Included in C_reentry_buf
    forgone_yield_horizon_secs = 86400          # 24h forgone yield buffer
    tier0_safety_mult_bps      = 30000          # 3.00x unconfirmed L1 mempool
    tier1_safety_mult_bps      = 15000          # 1.50x OP subblock / Arb Fast Feed
    tier2_safety_mult_bps      = 11500          # 1.15x canonical block (ETH / Base 200ms)
    allow_catastrophic_override = true
    catastrophic_loss_bps      = bps(2500)      # Override (I2) ONLY if Delta-L >= 25% AND C_total < Delta-L
  }

  anti_griefing {
    cooldown_secs                    = 600
    hysteresis_reenter_margin_bps    = bps(50)  # Re-entry strictly safer than exit threshold
    max_protection_cost_bps_per_24h  = bps(300) # Rolling 24h griefing budget cap
    require_atomic_l1_bundle_cond    = true
    require_guard_v2_precondition    = true
  }

  onnx_assist {
    mode                 = "policy_assisted"    # "disabled" | "shadow" | "alert_only" | "policy_assisted"
    tier_a_escalate_bps  = 6500
    tier_b_alert_bps     = 7500
    p_material_floor_bps = 2500                 # ML can only modulate p_material inside [floor, ceil]
    p_material_ceil_bps  = 9500
    max_uncertainty_bps  = 2500                 # Above this -> force AlertOnly
  }

  custody {
    tier = "tier0_unsigned_webhook"             # "tier0_unsigned_webhook" | "tier1_makina_leaf" | "tier2_safe_presigned" | "tier2_safe_module" | "tier2_eoa_guardian"
  }

  action_ladder {
    tier0_unconfirmed_default_pct_bps = bps(5000) # Partial 50% de-risk on unconfirmed L1 mempool
    tier0_severe_full_exit_loss_bps   = bps(500)  # Full 100% exit if evm2-proven Delta-L >= 5% or codehash drift
    tier1_and_tier2_pct_bps           = bps(10000)
  }
}
```

### 3.2 Two-Stage Simulation Pipeline (Microsecond Pre-Filter -> Exact `evm2` Counterfactual)

Evaluating every transaction on Ethereum/Base/OP/Arbitrum in `evm2` would exceed latency budgets during traffic spikes (Base post-Denim produces 5 blocks/sec). `hpm-exex-sentinel` uses a strict two-stage funnel:

#### Stage 1 — Microsecond Pre-Filter (`< 50 μs` p99, Zero Allocations)
For every incoming `PendingMempoolTx`, `PreconfDelta` tx, or `CanonicalCommitted` tx:
1. **Address & Selector Match (`O(1)`):** Check `tx.to`, `tx.from`, EIP-2930 `access_list` addresses/storage keys, and `tx.input[0..4]` against two hot structures updated atomically from ExEx #2 (`SPEC-15`):
   - A 64 KiB cache-resident **Blocked Bloom Filter** + exact `RoaringBitmap` / `hashbrown::HashSet<Address>` containing all watched positions, LP pools, vaults, lending markets, oracles, proxies/beacons/facets, bridges, underlying tokens, and `approved`/`spender` contracts.
   - A `u32` selector set covering critical admin/exploit-adjacent functions (`upgradeTo`, `upgradeToAndCall`, `diamondCut`, `pause`, `unpause`, `setOracle`, `setPriceFeed`, `flashLoan`, `swap`, `burn`, `withdraw`, `redeem`, `liquidate*`, `approve`, `setApprovalForAll`, `execTransaction*`).
2. **Direct-Hit Admission:** Any transaction matching the watched contract set is admitted immediately to Stage 2 (and tagged `FilterReason::WatchedContractHit`).
3. **Unknown-Wrapper Bypass Defense (Tier A Promotion):** A sophisticated attacker deploys a fresh unverified contract `A` (NOT in the watched set) and invokes `A` with empty calldata `0x` or an arbitrary selector, calling watched protocols deeply at call depth 2–6. Therefore, any transaction that misses the Bloom filter **AND** satisfies `(is_create_tx || (!is_manifest_pinned(tx.to) && target_code_len > 0 && target_age_blocks <= 50_000))` AND `gas_limit >= 150_000` is routed to **ONNX Tier A** (§4.2, `< 0.5 ms` p99). If `10_000 - verdict.class_probs_bps[0] >= policy.onnx_assist.tier_a_escalate_bps`, Stage 1 promotes the transaction to Stage 2 (`FilterReason::OnnxTierAEscalated`).

#### Stage 2 — Exact Local `evm2` Speculative Simulation (`< 8 ms` p99 per Candidate)
1. **Isolated Thread Pool:** Runs synchronously on a bounded blocking thread pool (`max_concurrent_sims = min(available_parallelism, 4)`, matching `SPEC-03 §2.2` — never calling `block_on` on Tokio reactor workers). Queues are strictly priority-ordered (`ProtocolRiskSignal` > `WatchedContractHit` > `OnnxTierAEscalated`) with hard drop-oldest backpressure if queue depth exceeds `64` items (emitting `W9154` `SentinelSimQueueBackpressure`, never stalling `ExExEvent::FinishedHeight`).
2. **Counterfactual Execution:** Layer a zero-clone `LayeredOverlayDb` + ephemeral `CoWStateDelta` over `StateOverlayStack` (`OverlayPin`) and execute `T_threat` via `hpm_sim::Evm2ReplaySession::execute_raw_eip2718_tx` (`ChainSimulator` on native `evm2 =1.0.0` across L1, Base Denim / Optimism `OpBaseEvmTypes`, and Arbitrum One, transparently routing Base B20 precompiles to quarantined `base_b20_fallback.rs`) with `Version::memory_limit = 64 MiB` (`DEFAULT_SIM_MEMORY_LIMIT_BYTES` -> `SimError::ResourceBudgetExceeded`), `HpmInspector` (`InspectorConfig::without_steps()` — zero per-opcode overhead), and `AccessListMode::Disabled`.
3. **Deterministic 7-Trigger Evaluation:** Before and after `T_threat` (on the isolated candidate `CoWStateDelta` via warm `Evm2ReplaySession::static_view_call`), read exact position state via `hpm-protocols` + `hpm-accounting::dual_valuation`:
   - **`PoolReserveDrain`**: `hpm_kernel::exceeds_drain_guard_u128(reserve_pre, reserve_post, max_reserve_drain_bps)` (exact cross-product `(pre - post) * 10_000 > pre * max_bps`).
   - **`SpotTwapDepeg`**: `|spot_wad - twap_wad| * 10_000 > twap_wad * max_depeg_bps` (wide `U256` product, zero division truncation).
   - **`LpOutOfRangeCliff`**: `tick_post <= tick_lower + buffer_ticks || tick_post >= tick_upper - buffer_ticks` OR post-tx single-sided inventory skew `>= max_skew_bps`.
   - **`LendingHealthDrop`**: `!hpm_kernel::health_ratio_ge_bps(risk_adj_collateral_base, debt_base, trigger_hf_bps)`.
   - **`VaultSharePriceDrop`**: ERC-4626 `convertToAssets(10^decimals)` post-tx vs high-water / window mark checked via `exceeds_drain_guard_u128`.
   - **`OracleShock`**: `|answer_new - answer_prev| * 10_000 > answer_prev * max_jump_bps` OR `block_ts.saturating_sub(updated_at) > max_heartbeat_secs` OR L2 sequencer uptime feed down (`answer != 0` or grace period active).
   - **`ProtocolPauseOrUpgrade`**: Any committed write to EIP-1967 implementation/admin/beacon slots (`0x3608...`, `0xb531...`, `0xa3f0...`), EIP-2535 `DiamondCut`, `EXTCODEHASH` change on a pinned contract, `Paused` event, timelock `Queue`/`Execute` targeting a watched dependency, `SELFDESTRUCT` (`E3033`), or unexpected EIP-7702 (`0xef0100`) delegation (`E3034`).
4. **Tier B Deep-Trace Classification:** If any trigger fires, any watched-asset balance drops, or `FilterReason::OnnxTierAEscalated` is set, extract the `HpmInspector` `CallFrame` list + `ReplayTxOutcome::diff_summary` (`StateDiffSummary`) and invoke **ONNX Tier B** (§4.2, `< 2.0 ms` p99).
5. **Counterfactual Exit Simulation:** Select the pre-computed hot exit plan from `HotExitCache` (§3.4) and simulate it in `Evm2ReplaySession` against the exact post-condition ordering (`[T_exit]` before threat, `[T_threat, T_exit]` backrun, or `[T_exit, T_threat]` frontrun-preserving check) to measure exact `V_evm2_exit_out`, `tx_gas_used`, `l1_data_fee_wei`, `operator_fee_wei`, and zero `AnomalyAlert`s (`SPEC-03 §3.2`).

### 3.3 Exact Zero-Float Fixed-Point Cost-Optimization Model (`hpm-kernel::protection_math`)

All protection economics execute in the **landed, formally verified** `#![no_std]`, zero-dependency, `0`-clone module `crates/hpm-kernel/src/protection_math.rs` (Kernel E — zero `f32`/`f64`, zero `unsafe`/`dyn`/`as`/panics, zero division-truncation bypasses). It exports both a Creusot-mirrored `u128` API (`ProtectionCostInputsU128`, `ProtectionDecisionU128`, `BidTierCandidateU128`, `SelectedBidTierU128`, `evaluate_protection_trigger_u128`, `select_optimal_bid_tier_u128`, `griefing_budget_exceeded_u128`, plus conservative conversion helpers) and a full 256-bit `U256Limbs` (`[u64; 4]`) API (`ProtectionCostInputs`, `ProtectionDecision`, `BidTierCandidate`, `SelectedBidTier`, `evaluate_protection_trigger`, `select_optimal_bid_tier`, `griefing_budget_exceeded`), verified by:
- **Creusot Pearlite mirror (`verification/creusot/src/kernel_e_protection_math.rs`):** `verification/creusot/check-kernel-sync.py` confirms `0 drift` across `41 public + 13 internal fns`, `54 pinned contracts`, `23 logic specs`, `0 #[trusted]`, with `--self-test` rejecting `77/77` mutations (including 7 Kernel E mutations).
- **Z3 SMT proofs (`verification/smt/kernel_e_protection_math.smt2`):** `verification/smt/verify-z3.sh` proves **`47/47 VCs unsat` (premises sat) + `3/3 NEG sat` (witnesses verified), `56/56 digests`** (Kernel E: `9/9 VCs + NEG-E01` in `71 ms`), with `--self-test` rejecting `26/26` mutations (including 3 Kernel E mutations).

#### Conservative Rounding Convention
- Every **cost component** converts from native wei to `base_currency` smallest integer units with **`Rounding::Up`** (`wei_to_base_units_ceil`, never understating costs).
- Every **expected loss saved** rounds **`Rounding::Down`** (never overstating benefit).

#### Variable Definitions (All Integer `U256Limbs` / `U256` Base-Currency Units or `u16`/`u32` Basis Points)
- $V_{\text{pre}}$: Pre-threat realizable position value in `base_currency` (`hpm-accounting::DualValuation::swap_realizable_base`).
- $V_{\text{post,unprotected}}$: Counterfactual `evm2` realizable value after `T_threat` (or post-liquidation/post-depeg valuation).
- **Avoidable Loss:**
  $$\Delta L = \operatorname{sat\_sub}(V_{\text{pre}},\; V_{\text{post,unprotected}})$$
- **Total Exit Cost ($C_{\text{total}}$):**
  $$C_{\text{total}} = C_{\text{slippage}} + C_{\text{exec\_gas}} + C_{\text{l1\_da}} + C_{\text{operator}} + C_{\text{bribe}} + C_{\text{reentry\_buf}}$$
  where each term is computed in exact integers:
  1. $C_{\text{slippage}} = \operatorname{sat\_sub}(V_{\text{mark,pre}},\; V_{\text{evm2\_exit\_out}})$ — exact `evm2` swap/unwind impact against pinned pre-state mark.
  2. $C_{\text{exec\_gas}} = \text{ceil\_base}(\text{gas\_limit} \cdot \text{base\_fee\_wei})$ — L1/L2 execution base fee (`perArbGasTotal` on Arbitrum).
  3. $C_{\text{l1\_da}} = \text{ceil\_base}(\text{RollupDaModel::estimate\_l1\_da\_fee\_wei}(\text{tx\_rlp}))$:
     - Ethereum Mainnet: `0`.
     - Base / Optimism (OP Stack Fjord, `crates/hpm-routing/src/gas.rs:881-908`): exact `FastLZ` compressed byte count $\to$ scaled `(l1_base_fee * 16 * base_fee_scalar + blob_base_fee * blob_fee_scalar) * max(100_000_000, bytes * 836_500 - 42_585_600) / 10^{12}`.
     - Arbitrum One (`crates/hpm-rpc/src/fees.rs:110-155`): `per_l1_calldata_byte_wei * nitro_brotli_size(tx_rlp, brotli_level)`.
  4. $C_{\text{operator}} = \text{ceil\_base}(\text{operator\_fee\_wei})$:
     - Base / Optimism post-Jovian (`timestamp >= 1_764_691_201`): `gas_limit * operator_fee_scalar * 100 + operator_fee_constant` (`crates/hpm-routing/src/gas.rs:912-934`).
     - Ethereum Mainnet & Arbitrum One: `0`.
  5. $C_{\text{bribe}} = \text{ceil\_base}(\text{gas\_limit} \cdot \text{priority\_fee\_wei} \cdot \text{collects\_tips\_bit} + \text{coinbase\_bribe\_wei})$ (note: under `ADR-029` D1, `coinbase_bribe_wei = 0` and L1 builder bidding uses EIP-1559 `priority_fee_wei` with `canRevert: false`).
  6. $C_{\text{reentry\_buf}} = \lceil V_{\text{exit}} \cdot \text{reentry\_slippage\_bps} / 10\,000 \rceil + C_{\text{reentry\_gas}} + C_{\text{forgone\_yield}}$.

#### Exact Cross-Multiplied Firing Inequalities (Zero Division Truncation)
Let:
- $p_{\text{material}} \in [0, 10\,000]$ bps: calibrated threat materialization probability (`10_000` for Tier 2 canonical blocks; `9_800` for Tier 1 OP append-only subblocks / Arb Fast Feed; policy-bounded Tier B/credibility probability for Tier 0 unconfirmed L1 mempool).
- $p_{\text{incl}} \in [0, 10\,000]$ bps: calibrated inclusion probability for the chosen bid tier & rail.
- $M_{\text{tier}} \ge 10\,000$ bps: tier safety margin multiplier (`11_500` = `1.15×` Tier 2; `15_000` = `1.50×` Tier 1; `30_000` = `3.00×` Tier 0).

A protection exit is authorized **if and only if** all three conditions hold:

- **(I1) Economic Margin (exact wide `U512` comparison — zero division):**
  $$\Delta L \cdot p_{\text{material}} \cdot p_{\text{incl}} \cdot 10\,000 \;>\; C_{\text{total}} \cdot M_{\text{tier}} \cdot 10\,000 \cdot 10\,000$$
- **(I2) Hard Cost Ceiling:**
  $$C_{\text{total}} \cdot 10\,000 \;\le\; V_{\text{pre}} \cdot \text{max\_exit\_cost\_bps}$$
  *Catastrophic Override Exception:* Permitted ONLY when `allow_catastrophic_override == true` AND $\Delta L \cdot 10\,000 \ge V_{\text{pre}} \cdot \text{catastrophic\_loss\_bps}$ AND strictly $C_{\text{total}} < \Delta L$.
- **(I3) Optimal Priority-Fee / Bribe Ceiling ($C_{\text{bribe,max}}$):**
  Let $P = \Delta L \cdot p_{\text{material}} \cdot p_{\text{incl}}$ (exact wide `U512` product) and $C_{\text{fixed}} = C_{\text{total}} - C_{\text{bribe}}$. To enforce **both** strict `(I1)` (never allowing zero-remainder `LHS == RHS`) **and** `(I2)`'s hard cost ceiling simultaneously, compute:
  $$C_{\max,I1} = \begin{cases} 0 & \text{if } P = 0 \\ \left\lfloor \dfrac{P - 1}{M_{\text{tier}} \cdot 10\,000} \right\rfloor & \text{if } P > 0 \end{cases}$$
  $$C_{\max,I2} = \begin{cases} \operatorname{sat\_sub}(\Delta L,\; 1) & \text{if catastrophic override is active } (\text{allow\_catastrophic\_override} \land \Delta L \cdot 10\,000 \ge V_{\text{pre}} \cdot \text{catastrophic\_loss\_bps}) \\ \left\lfloor \dfrac{V_{\text{pre}} \cdot \text{max\_exit\_cost\_bps}}{10\,000} \right\rfloor & \text{otherwise} \end{cases}$$
  $$C_{\text{bribe,max}} = \min\!\left(\text{policy\_fee\_ceiling},\;\operatorname{sat\_sub}\!\left(\min(C_{\max,I1},\; C_{\max,I2}),\; C_{\text{fixed}}\right)\right)$$
  The optimizer selects the **minimum competitive bid tier** (`p90_tip`, `p99_tip`, or `attacker_tip + 1 wei`) satisfying $C_{\text{bribe}} \le C_{\text{bribe,max}}$. Any bid $\le C_{\text{bribe,max}}$ is guaranteed by construction to satisfy both `(I1)` (strict `>`) and `(I2)`. If no competitive bid tier fits under $C_{\text{bribe,max}}$, the trigger suppresses to `AlertOnly`.

#### Concrete Worked Integer Examples (USDC 6-Decimal Base Units: `1 USDC = 1_000_000`)

**Example 1 — Base Post-Denim 200 ms Canonical Block (Tier 2 -> FIRE):**
- Position: `V_pre = 100_000_000_000` (`$100,000.00`), `max_exit_cost_bps = 200` (`2.00%`), `catastrophic_loss_bps = 2_500`.
- Trigger: Canonical block `N` triggers `VaultSharePriceDrop` / `PoolReserveDrain`; counterfactual `evm2` proves `ΔL = 12_000_000_000` (`$12,000.00`, `1,200 bps < 2,500 bps`, so standard `(I2)` ceiling applies).
- Parameters: `p_material = 10_000`, `p_incl = 9_500`, `M_tier = 11_500`.
- Costs (`Rounding::Up` at `$3,000/ETH`, `500,000` gas limit):
  - `C_slippage = 350_000_000` (`$350.00`)
  - `C_exec_gas = 75_000` (`$0.075`: `500k × 0.05 gwei`)
  - `C_l1_da = 25_000` (`$0.025`: Fjord FastLZ DA fee)
  - `C_operator = 1` (`$0.000001`: Jovian operator fee rounded up to 1 micro-USDC)
  - `C_bribe = 3_000_000` (`$3.00`: `500k × 2 gwei` p99 Base PGA tip)
  - `C_reentry_buf = 400_000_000` (`$400.00`)
  - **`C_total = 753_100_001`** (`$753.100001`, `75.31 bps <= 200 bps` -> **(I2) PASS**).
- **(I1) Check:**
  - `LHS = 12_000_000_000 × 10_000 × 9_500 × 10_000 = 11_400_000_000_000_000_000_000` (`1.14 × 10^22`, expected loss saved `$11,400.00`).
  - `RHS = 753_100_001 × 11_500 × 100_000_000 = 866_065_001_150_000_000_000` (`8.6606500115 × 10^20`, hurdle `$866.06500115`).
  - `LHS > RHS` (`13.16×` margin) -> **(I1) PASS -> FIRE**.
- **(I3) Joint Bribe Ceiling:**
  - `C_fixed = 753_100_001 - 3_000_000 = 750_100_001`.
  - `C_max_I1 = floor((1_140_000_000_000_000_000 - 1) / 115_000_000) = 9_913_043_478`.
  - `C_max_I2 = floor(100_000_000_000 × 200 / 10_000) = 2_000_000_000` (`$2,000.00` — binds tighter than `C_max_I1`).
  - `C_bribe_max = min(policy_fee_ceiling, sat_sub(min(9_913_043_478, 2_000_000_000), 750_100_001)) = min(policy_fee_ceiling, 1_249_899_999)` (`$1,249.899999`). Actual bid pays `$3.00`.

**Example 2 — Unconfirmed Ethereum L1 Mempool Bait (Tier 0 -> SUPPRESS):**
- Position: `V_pre = 100_000_000_000` (`$100,000.00`).
- Trigger: Unconfirmed mempool tx (`Tier 0`), `ΔL = 2_000_000_000` (`$2,000.00`), `p_material = 4_000`, `p_incl = 8_000`, `M_tier = 30_000`.
- Costs: `C_slippage = 150_000_000`, `C_exec_gas = 45_000_000` (`500k × 30 gwei`), `C_l1_da = 0`, `C_operator = 0`, `C_bribe = 120_000_000` (`80 gwei` priority tip), `C_reentry_buf = 200_000_000` -> **`C_total = 515_000_000`** (`$515.00`).
- **(I1) Check:**
  - `LHS = 2_000_000_000 × 4_000 × 8_000 × 10_000 = 640_000_000_000_000_000_000` (`6.40 × 10^20`, ELS `$640.00`).
  - `RHS = 515_000_000 × 30_000 × 100_000_000 = 1_545_000_000_000_000_000_000` (`1.545 × 10^21`, hurdle `$1,545.00`).
  - `LHS < RHS` -> **(I1) FAIL -> SUPPRESS (`AlertOnly`)**. Zero gas wasted on bait.

**Example 3 — Arbitrum One 125 ms PGA Reactive Exit via Fast Feed (Tier 1 -> FIRE):**
- Position: `V_pre = 50_000_000_000` (`$50,000.00`), `max_exit_cost_bps = 200` (`2.00%`); Fast Feed tx pushes `LendingHealthDrop` (`HF = 10_800 < 11_500`, liquidation penalty `ΔL = 4_000_000_000` = `$4,000.00`, `800 bps < 2,500 bps`).
- Parameters: `p_material = 9_800`, `p_incl = 9_500`, `M_tier = 15_000`, `collects_tips = true`.
- Costs (`$3,000/ETH`, `1_500_000` ArbGas):
  - `C_slippage = 120_000_000` (`$120.00`), `C_exec_gas = 45_000` (`1.5M × 0.01 gwei`), `C_l1_da = 60_000` (`400 B` Brotli × `50 gwei/B`), `C_operator = 0`, `C_bribe = 4_500_000` (`1.5M × 1.0 gwei` PGA tip), `C_reentry_buf = 150_000_000` (`$150.00`) -> **`C_total = 274_605_000`** (`$274.605`, `54.92 bps <= 200 bps`).
- **(I1) Check:**
  - `LHS = 4_000_000_000 × 9_800 × 9_500 × 10_000 = 3_724_000_000_000_000_000_000` (`3.724 × 10^21`, ELS `$3,724.00`).
  - `RHS = 274_605_000 × 15_000 × 100_000_000 = 411_907_500_000_000_000_000` (`4.119075 × 10^20`, hurdle `$411.9075`).
  - `LHS > RHS` (`9.04×` margin) -> **FIRE**.
- **(I3) Joint Bribe Ceiling:**
  - `C_fixed = 270_105_000`.
  - `C_max_I1 = floor((372_400_000_000_000_000 - 1) / 150_000_000) = 2_482_666_666`.
  - `C_max_I2 = floor(50_000_000_000 × 200 / 10_000) = 1_000_000_000` (`$1,000.00` — binds tighter than `C_max_I1`).
  - `C_bribe_max = min(policy_fee_ceiling, sat_sub(min(2_482_666_666, 1_000_000_000), 270_105_000)) = min(policy_fee_ceiling, 729_895_000)` (`$729.895000`). Actual bid pays `$4.50`.

### 3.4 Pre-Computed Hot Exit Plans (`HotExitCache`) & Chain-Specific Inclusion Rails

Running full 5-stage convex routing (`hpm-routing::ConvexRouter`) from scratch after detecting a threat adds `10–25 ms` on the critical path. To achieve sub-35 ms trigger-to-submission latency:
1. **`HotExitCache` (Background Pre-Computation):** For every protected position and action-ladder step (`25%`, `50%`, `100%` unwind or lending debt repay), a background worker pre-solves Top-N exit routes via `hpm-routing` over the latest ExEx #2 `Arc<PoolSnapshot>` (`FORMAT_VERSION = 8`), lowers the exact unsigned exit artifact via `hpm-lowering` (with `HpmPostConditionGuardV2` bounds and strict `recipient == holder`), and pins the cached `HotExitPlan` to `(chain, block_hash, pool_snapshot_generation, touched_pool_ids)`.
2. **Incremental Invalidation:** On every `IndexerIpcEvent::SnapshotPublished` delta, only `HotExitPlan` entries whose `touched_pool_ids` intersect the mutated pools are asynchronously refreshed. On a live trigger, Sentinel selects the matching pre-computed exit plan in `< 50 μs`, recomputes only `min_amount_out` / `deadline` for the post-threat state if needed, and validates it in `Evm2ReplaySession` (or falls back to live `ConvexRouter` if the cache entry was invalidated by the threat itself).
3. **Chain-Specific Inclusion Rails (Executed Strictly by Out-of-Process `hpm-exec`):**
   - **Ethereum Mainnet (`1`):** Multiplex concurrent `eth_sendBundle` & `mev_sendBundle` (`v0.1`) submissions to **BuilderNet** (`rpc.buildernet.org`), **Flashbots** (`relay.flashbots.net` / Protect `rpc.flashbots.net`), **Titan** (`rpc.titanbuilder.xyz`), and **Beaverbuild** (`rpc.beaverbuild.org`), passing `revertingTxHashes`, `droppingTxHashes`, `replacementUuid`/`replacementSeqNumber`, `refundPercent`/`refundRecipient`, and `canRevert: false`. Paying builders via EIP-1559 `maxPriorityFeePerGas` with `canRevert: false` guarantees **0 gas cost on revert** while honoring `ADR-029` D1 (no custom bribe/glue contract).
   - **Base (`8453`):** Direct `eth_sendRawTransaction` to Base sequencer (`https://mainnet-sequencer.base.org`) or via local `base-reth-node` tx forwarding with competitive PGA `maxPriorityFeePerGas` timed ahead of the next 200 ms block snapshot cutoff.
   - **Optimism (`10`):** Direct `eth_sendRawTransaction` to OP sequencer / local `op-reth` tx forwarding targeting append-only Flashblock `k+1` via PGA `maxPriorityFeePerGas`.
   - **Arbitrum One (`42161`):** Direct `eth_sendRawTransaction` to Arbitrum sequencer / local Nitro node with competitive `maxPriorityFeePerGas` targeting the next 125 ms PGA round (automatically degrading to FCFS min-gas submission if `ArbOwnerPublic.getCollectTips() == false`).

### 3.5 Four-Layer Anti-Bait & Anti-Griefing Defense

Adversaries routinely broadcast reverting or soon-cancelled mempool transactions (`T_bait`) to coerce automated protectors into paying exit slippage and priority fees. `SPEC-14` mandates four independent defensive layers:

1. **Layer 1 — L1 Atomic Bundle Conditioning & Credibility Gate:**
   - *Backrun-safe triggers* (oracle push, governance execution, parameter change, spot shock before third-party liquidators): submit atomic bundle `[T_threat, T_exit]` with `T_threat` **omitted** from `revertingTxHashes` and `droppingTxHashes` (`canRevert: false`). If `T_bait` reverts or is replaced/cancelled before inclusion, every honest builder drops the bundle at **0 gas cost**.
   - *Frontrun-required triggers* (active pool/vault drain): first simulate `[T_exit, T_threat]` in `Evm2ReplaySession` to test whether `T_threat` still succeeds after our exit (commonly true when our position is a modest fraction of pool TVL). If yes, submit atomic `[T_exit, T_threat]` (`revertingTxHashes: []`) so our exit lands **only if** `T_threat` executes!
   - *Standalone private frontrun fallback* (only when our exit invalidates `T_threat`): strictly gated on a 5-point credibility proof: (i) `T_threat.nonce == onchain_nonce(from)`, (ii) `balance(from) >= gas_limit * max_fee + value`, (iii) `T_threat.max_priority_fee >= p75_recent_block_tip`, (iv) zero prior nonce-replacement churn from `from` in the last 5 blocks, and (v) a counterfactual `evm2` bait-probe varying `block.coinbase` and `tx.gasprice` confirms `T_threat` does not conditionally revert under builder execution.
2. **Layer 2 — On-Chain Protocol-Free Inclusion-Time Preconditions (`HpmPostConditionGuardV2`, Landed in `contracts/src/HpmPostConditionGuardV2.sol`):**
   - Additive CREATE2 deployment through deterministic proxy `0x4e59b44847b379578588920cA78FbF26c0B4956C` compiled reproducibly with **`solc 0.8.39`** (`cancun`, `optimizer_runs=200`, `via_ir=false`, `bytecode_hash=none`, `cbor_metadata=false`), preserving **zero persistent storage (`0` `SLOAD`/`SSTORE`), exact `1` `TLOAD` + `1` `TSTORE` (inherited v1 snapshot only), zero held funds (`0` `payable`/`receive`/`fallback`), zero privileged roles, and all 15 v1 selectors inherited verbatim via `is HpmPostConditionGuard`**:
     - **Runtime size:** `11,672 B` (`12,904 B` margin under EIP-170 `24,576 B`; initcode `11,700 B`; v1 untouched at `8,134 B`)
     - **Runtime codehash:** `0x21aac58892de87a30297c16112d4c94e3fc9cdffaf2987765fabdb4e066e5fd4`
     - **Initcode keccak:** `0xbf4f9c2f5550db4805c2d386ab015ec5bc7a14d4f221897cac7918a8bdd30c4d`
     - **Salt (`keccak256("hpm.HpmPostConditionGuard.v2")`):** `0xd0b98bacd2d26d04e596869a8756faa4fd3de7866bc02ce96c1745de0e398495`
     - **Predicted CREATE2 address:** `0xfbdDE09c03A02449384592A24C4E40D1DAB99698`
     - **Verification:** Forge `139/139` tests passing (`41/41` in `HpmPostConditionGuardV2Test`, including `8 × 2,048 = 16,384` fuzz runs and 512 KiB return-bomb DoS tests) and Slither `0.11.6` `0` High / `0` Medium.
   - **Protocol-Free Core (`ADR-028`) — Exact Landed V2 Function Selectors** (`wordOffset`/`offA`/`offB` are 0-based 32-byte word indices, `byteOffset = uint256(wordOffset) * 32`; exact overflow-free signed `|a - b|` via sign-bit bijection `raw ^ (1 << 255)`):
     1. `0x3bc996c5` — `assertCodehashChanged(address target, bytes32 expectedOldCodehash)`
     2. `0x75e8fcc4` — `assertErc20BalanceAtMost(address token, address account, uint256 maxBalance)`
     3. `0xd90d90dc` — `assertErc4626ShareRateAtMost(address vault, uint256 scaleShares, uint256 maxAssetsOut)`
     4. `0xa439a450` — `assertStaticCallUintLe(address target, bytes calldata callData, uint16 wordOffset, uint256 maxValue)` (generic reserve drain / lending HF / oracle floor check across any protocol ABI, including singleton `extsload` / `getPosition`)
     5. `0xda5271c5` — `assertStaticCallUintGe(address target, bytes calldata callData, uint16 wordOffset, uint256 minValue)` (generic pause flag / debt / rate ceiling check)
     6. `0xfa7e7f1c` — `assertStaticCallIntAbsDiffGe(address targetA, bytes calldata callA, uint16 offA, address targetB, bytes calldata callB, uint16 offB, uint256 minAbsDiff)` (generic spot-vs-TWAP tick/price divergence and oracle jump check)
     7. `0xf04f06a7` — `assertPreconditions(PreconditionBundle calldata bundle)` (atomic batch helper checking `deadline` first and rejecting empty bundles fail-closed with `EmptyPreconditionBundle()`)
   - Invoked at the opening of Safe/Makina emergency unwind batches (before `guard.snapshotBalances`). If the triggering condition vanished before block inclusion, the precondition reverts cleanly (`0` gas cost under private L1 builder `canRevert: false`).
3. **Layer 3 — Confirmation Tiers & Partial De-Risk Ladder:**
   - **Tier 0 (Unconfirmed L1 Mempool):** `M_tier = 30_000` (`3.00×`) AND defaults to **partial de-risk** (`25%–50%` unwind or debt repayment) unless counterfactual `evm2` proves catastrophic drain `>= 500 bps` OR confirmed proxy/codehash mutation.
   - **Tier 1 (OP 200 ms Append-Only Subblock / Arb 125 ms Fast Feed):** `T_threat` is already sequenced/executed (zero cancel-bait risk); `M_tier = 15_000` (`1.50×`) + full unwind + `HpmPostConditionGuardV2` precondition.
   - **Tier 2 (Base 200 ms Canonical / ETH L1 Canonical):** `M_tier = 11_500` (`1.15×`) + full unwind + `HpmPostConditionGuardV2` precondition.
4. **Layer 4 — Economic Rate Limiter, Cooldown, Hysteresis & 24h Griefing Budget (`hpm-kernel`):**
   - Persisted in `sentinel_state.redb`: per-position `cooldown_secs`, re-entry hysteresis margin (`reenter_threshold` strictly safer than `exit_threshold`), and a rolling 24-hour cumulative protection-cost cap (`max_protection_cost_bps_per_24h`). Once exhausted, automated exits pause cleanly (`E9112` `SentinelGriefingBudgetExhausted`) and escalate to operator alert only.

### 3.6 Strict Signer Custody Isolation (`INV-CLI-06`, `ADR-027`, `ADR-029`)

`hpm-exex-sentinel` **NEVER** holds private keys, keystores, mnemonics, or signing handles.
- **IPC Dispatch Boundary:** When Subsystem A authorizes an exit, `hpm-exex-sentinel` emits an immutable `ProtectionTriggerIntent` over a local Unix domain socket (`/run/hpm/sentinel-exec.sock`, `0600` permissions, verified `SO_PEERCRED` UID/GID, HMAC-SHA256 session tag with monotonic sequence counter, and strict short expiry `expires_at <= now + 12s`).
- **Independent Verification by Out-of-Process `hpm-exec` Guardian:** The standalone `hpm-exec` guardian daemon NEVER blindly trusts an incoming intent. Before signing, it:
  1. Verifies HMAC/peer credentials, monotonic sequence (anti-replay), and `now <= intent.expires_at`.
  2. Verifies the referenced exit artifact matches a pre-authorized policy digest and recipient allowlist (`recipient == holder` or mandate recipient).
  3. Runs a fresh local `evm2` simulation on its own pinned state (`hpm-sim`), executes `hpm_exec::verify_executable_gate` (bounds, codehashes, fee ceilings, `MAX_GATE_AGE_SECS`), writes the durable `redb` `ExecutionJournal` (`Durability::Immediate`) + `NonceLease` BEFORE broadcast, signs inside `ZeroizeOnDrop` custody, and broadcasts to the selected rail.
- **Three Custody Tiers (Reconciling `ADR-027` & `ADR-029`):**
  1. **Tier 0 — Zero-Custody Default:** `hpm-exex-sentinel` emits unsigned `SealedExecutable` + `SimulationCertificate` + trigger evidence to operator webhooks / `hpm apply --unsigned-out` / external hardware-wallet workflow.
  2. **Tier 1 — Makina Caliber Merkle Leaves (`ADR-029` DS-2b):** Governance pre-commits bounded emergency unwind/repay leaves (with paired accounting instructions) into the Caliber's on-chain Merkle root. The isolated `hpm-exec` submitter proves the pre-approved leaf and broadcasts in `< 100 ms`; even a fully compromised submitter key cannot alter targets, selectors, or recipients.
  3. **Tier 2 — Opt-In Automated Safe / EOA Guardian:**
     - **Safe Path A (Zero Safe Modules — Preserves `ADR-029` `E7106` Unchanged):** Safe owners periodically pre-sign short-TTL rolling EIP-712 `SafeTx` emergency unwinds strictly to the Safe itself, gated by `HpmPostConditionGuardV2` `PreconditionBundle` + `deadline`, stored exclusively inside the isolated `hpm-exec` daemon. On trigger, `hpm-exec` re-simulates, verifies `verify_executable_gate`, signs only the outer submitter EOA transaction, and submits.
     - **Safe Path B (Opt-In Codehash-Pinned Zodiac Roles v2 / Sentinel Exit Module):** Requires an **explicit `ADR-030` manifest-pinned allowlist carve-out to `E7106`** governed by four hard invariants:
       1. *Disabled by default:* active ONLY when explicitly enabled in the strategy's `risk_mandate` + `policy "protect"` (`custody.tier = "tier2_safe_module"`).
       2. *Manifest-pinned identity:* `allowed_sentinel_module` address, runtime `codehash`, and (if proxy) implementation/beacon codehash MUST be pinned in `contracts/manifest.toml` and verified on-chain at plan time and at every `hpm-exec` gate.
       3. *On-chain least-privilege boundary:* the module contract itself enforces on-chain that the guardian key may invoke ONLY pre-declared unwind/repay `(target, selector)` entries with `recipient == safe` and mandatory opening `HpmPostConditionGuardV2` precondition + closing post-condition calls.
       4. *Fail-closed `E7106` preserved everywhere else:* any Safe carrying any other enabled module, any unpinned transaction guard, or any drifted module codehash continues to fail closed with `E7106` unchanged.
     - **EOA Path (`tier2_eoa_guardian`):** Isolated `hpm-exec` daemon (or external Web3Signer/HSM over local UDS/mTLS — never linking banned hardware-wallet crates into HPM) executing strictly `NativeArg`-bounded (`recipient == holder`, `minOut`, `deadline`) exits after full `hpm-exec::gate` + `evm2` verification. **Enforcement Honesty (`ADR-029 §3`):** Plain EOAs cannot atomically batch `HpmPostConditionGuardV2` preconditions or post-conditions; therefore, automated EOA protection fails closed with **`E7100`** for any exit action lacking protocol-native `NativeArg` bounds (for example, variable-rate ERC-4626 `withdraw`/`redeem` exits are refused on EOAs per `SPEC-13 §2.3` and require a Safe or Makina Caliber holder).

---

## 4. Subsystem B: Raw-Bytes ONNX Malicious-Action Classifier

### 4.1 Runtime Architecture Decision (Zero `unsafe`, Zero `dyn`, Full Crash/OOM Isolation)

Integrating ONNX inference directly into a Reth node poses two severe risks to HPM's constitution: C++ FFI (`ort-sys`) violates zero-FFI / `unsafe_code = "forbid"` discipline and can segfault/OOM the host Reth process, while pure-Rust `tract-onnx` uses internal `Box<dyn TypedOp>` and `unsafe` SIMD kernels on the Reth heap.

| Candidate Architecture | `unsafe_code = "forbid"` & Zero `dyn` in `crates/hpm-*` | Reth Node Crash / OOM Isolation | CPU INT8 Latency (p99) | Architectural Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **1. In-process `ort` (`v2.0.0-rc.15` / C++ `libonnxruntime`)** | Violates zero-C-FFI posture inside Reth/HPM workspace | **None** — C++ segfault or arena OOM terminates Reth | Fast (`< 0.40 ms` Tier A; `< 1.5 ms` Tier B) | **REJECTED in-process** |
| **2. In-process `tract-onnx` (`0.23.11`, pure Rust)** | Pure Rust (no C++), **but** `SimplePlan<TypedFact, Box<dyn TypedOp>, TypedModel>` relies on `dyn TypedOp` and `tract-linalg` uses internal `unsafe` SIMD | **None** — heap spike or panic stalls Reth block import | Fast in release, isolated only inside sidecar | **SECONDARY / DEFAULT SIDECAR ENGINE ONLY** (pure-Rust air-gapped backend + golden-vector reference verifier inside sidecar) |
| **3. Out-of-Process ONNX Inference Sidecar (`integrations/hpm-onnx-sidecar`, LANDED) over Local Safe-Rust UDS (`tokio::net::UnixStream` + `HPMX` `rkyv 0.8.18` frames)** | **100% COMPLIANT:** `hpm-exex-sentinel` has **0 `unsafe`, 0 `dyn`, 0 `memmap2`/SHM `unsafe`, 0 C/C++ FFI, 0 ML crates, 0 `f32`/`f64`** — streams exact fixed-layout integer frames (`6,272 B` Tier A, `18,688 B` Tier B) over `UnixStream` (`0600`, `SO_PEERCRED` checked) and receives `60 B` `[u16; 8]` bps `OnnxVerdict`s | **FULL:** Separate OS process (`#![forbid(unsafe_code)]`) under systemd/Linux cgroups v2 (`512 MiB` RAM cap, `2` CPUs, `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`) + seccomp-bpf (`socket(AF_UNIX)` only — **zero network egress**, `ADR-001`) + K8s `NetworkPolicy` | **Budget `< 500 µs` Tier A / `< 2,000 µs` Tier B; Verified Live UDS RTT (50-iter warmed release):** `tract-onnx` (`0.23.11` default): Tier A `p50=49 µs / p95=58 µs / p99=63 µs`, Tier B `p50=107 µs / p95=127 µs / p99=163 µs`; `ort-backend` (`ort 2.0.0-rc.15`): Tier A `p50=46 µs / p95=53 µs / p99=63 µs`, Tier B `p50=91 µs / p95=103 µs / p99=117 µs` | **ACCEPTED & LANDED** (`tract-onnx` default offline + optional `ort-backend` / `ort-dynamic` w/ mandatory dual-engine startup parity, measured `max_ort_tract_parity_drift_bps = 1 bps <= 15 bps`) |

> **Why Safe `UnixStream` Over `memfd`/`mmap` SHM:** Memory-mapped shared memory requires `unsafe` mapping/aliasing invariants incompatible with `[workspace.lints.rust] unsafe_code = "forbid"` in `crates/hpm-exex-sentinel`. Because Tier A (`6,272 B` archived) and Tier B (`18,688 B` archived) payloads are compact fixed-size integer frames, a pre-connected `tokio::net::UnixStream` over `/run/hpm/onnx-sidecar.sock` (`HPMX` 16-byte header + Castagnoli CRC32C + `rkyv 0.8.18` `bytecheck`) achieves `63 µs` Tier A and `117 µs`–`163 µs` Tier B end-to-end p99 RTT (including inference and Hamilton quantization) in 100% safe Rust.

**Exact Landed `HPMX` Wire Contract (`integrations/hpm-onnx-sidecar/src/wire.rs`):**
- Header (`HPMX_HEADER_LEN = 16` B): `[magic: *b"HPMX" (4B)][wire_ver: u16 LE = 1][lane_id: u8][flags: u8][payload_len: u32 LE][crc32c: u32 LE][rkyv_payload]`.
- Constants: `HPMX_MAGIC = *b"HPMX"`, `HPMX_WIRE_VERSION = 1u16`, `MAX_ONNX_FRAME_BYTES = 262_144u32` (`256 KiB`; `payload_len == 0` rejected), `CRC32C_CASTAGNOLI_POLY = 0x82F6_3B78u32` (RFC 3720 / iSCSI reflected CRC32C; `crc32c(b"123456789") == 0xE306_9283`).
- Lanes: `ONNX_LANE_TIER_A = 0` (`TierAInferenceRequest` `6,272 B` -> `OnnxVerdict` `60 B`), `ONNX_LANE_TIER_B = 1` (`TierBInferenceRequest` `18,688 B` -> `OnnxVerdict` `60 B`), `ONNX_LANE_HEALTH = 2` (`SidecarHealthRequest` `8 B` -> `SidecarHealthResponse` `96 B`).
- Flags: `HPMX_FLAG_NONE = 0x00`, `HPMX_FLAG_REQUEST = 0x01`, `HPMX_FLAG_RESPONSE = 0x02`, `HPMX_FLAG_ERROR = 0x04` (OR'd with `RESPONSE` -> `0x06` carrying `SidecarErrorResponse { code: u16 /* 9007|9120|9121|9122 */, message: String }`).

**Fail-Safe Degradation Contract:** `hpm-exex-sentinel` enforces hard non-blocking IPC deadlines (`1.0 ms` Tier A, `3.0 ms` Tier B). If `integrations/hpm-onnx-sidecar` crashes, restarts, or exceeds deadline, Sentinel immediately degrades to deterministic Bloom + `evm2` + 7-trigger threshold mode, emits `W9151` (`SentinelOnnxSidecarDegraded`), and **never blocks `ExExEvent::FinishedHeight`**.

### 4.2 Neutralizing Wrapper-Contract Evasion: Two-Tier Raw-Bytes Tensor Specification

**Why Top-Level Calldata Bytes Alone Are Trivially Bypassed:**
Production DeFi exploiters almost never submit raw flashloan or reentrancy sequences from an EOA directly to victim pools. Instead, they deploy an unverified single-use wrapper contract `A` and invoke `A` with empty calldata (`0x`) or an opaque 4-byte trigger (`0xdeadbeef()`). All flashloan borrows, price manipulations, `DELEGATECALL`s, and token drains execute inside nested internal frames (depth `1..8`). Any model consuming only top-level `tx.input` bytes has near-zero recall against thin wrappers.

`SPEC-14` solves this with a **Two-Tier Raw-Bytes Architecture**:

#### Byte Vocabulary & Padding Rule (Shared by Tier A and Tier B)
- Fixed discrete vocabulary size `BYTE_VOCAB_SIZE = 258`:
  - `0..=255`: raw unsigned byte value (`u8` widened to `u16`).
  - `BYTE_VOCAB_PAD = 256`: `PAD` token.
  - `BYTE_VOCAB_TRUNC_SEP = 257`: `TRUNC_SEP` separator token placed between head and tail windows (any token `>= 258` is rejected fail-closed with `E9120`).
- **Dual-Window Head+Tail Extraction (Defeats Middle-Padding Evasion):** Whenever a byte buffer exceeds window length `L`, extract `[head: L_head bytes] || [TRUNC_SEP (1 token)] || [tail: L_tail bytes]` where `L_head + 1 + L_tail = L`. Attackers cannot push malicious selectors, addresses, or bytecode gadgets past a naive prefix cutoff by prepending NOP sleds or dummy zero bytes.

#### Tier A — Pre-Execution Fast Triage (`< 0.5 ms` p99 Budget; `63 µs` p99 Verified Release RTT)
- **Trigger:** Runs pre-`evm2` on unknown/fresh contract calls (§3.2 Stage 1) and high-value mempool txs.
- **Model Architecture:** Static-shape INT8 QDQ Multi-Scale 1D Depthwise-Separable CNN (MalConv-style byte kernels `{3, 5, 8}`) over `calldata_tokens` and `target_code_tokens`, concatenated with a tabular MLP/GBDT fusion head (`< 350K` parameters, `~350 KB` INT8 weights — fits entirely in L2 CPU cache).
- **Exact Static Input Tensors (`TierAInferenceRequest`, `6,272 B` archived, Zero Floats in Rust):**
  1. `calldata_tokens`: `uint16[1, 1024]` — dual-window `tx.input` (`768 B` head + `TRUNC_SEP` + `255 B` tail; right-padded with `256`).
  2. `target_code_tokens`: `uint16[1, 2048]` — dual-window runtime bytecode of `tx.to` (or resolved EIP-1967 / Beacon implementation bytecode when `tx.to` is a known proxy, or deployment initcode when `tx.to == None`): `1536 B` head + `TRUNC_SEP` + `511 B` tail. **Directly exposes unverified attacker wrapper bytecode even when `tx.input == 0x`!**
  3. `tier_a_meta`: `int32[1, 32]` — 32 deterministic integer/fixed-point features (strictly zero `as` casts per `[workspace.lints.clippy] as_conversions = "deny"`: `selector_u32` packs losslessly via `i32::from_be_bytes(sel)` and byte lengths saturate via `i32::try_from(len).unwrap_or(i32::MAX)`):
     - Slots `0..14` (tx & target context): `calldata_len`, `nonzero_byte_ratio_bps`, `byte_entropy_bps` (fixed-point scaled Shannon entropy `0..=80_000` via 256-entry integer LUT), `selector_u32` (`i32::from_be_bytes(tx.input[0..4])`, `0` if `< 4 B`), `tx_value_log2_q8`, `gas_limit_log2_q8`, `priority_fee_ratio_bps`, `sender_nonce_log2_q8`, `target_code_len`, `target_age_blocks_capped`, `is_create_tx`, `is_eip7702_delegated`, `is_manifest_pinned_target`, `touches_watched_pool_bitmap`.
     - Slots `14..32` (18 linear-scan EVM opcode counts over `target_code`, skipping `PUSH1..PUSH32` immediate operands): `DELEGATECALL`, `CALLCODE`, `STATICCALL`, `CALL`, `CREATE`, `CREATE2`, `SELFDESTRUCT`, `SSTORE`, `TSTORE`, `SLOAD`, `EXTCODEHASH`, `GASPRICE`, `COINBASE`, `ORIGIN`, `PREVRANDAO`, `JUMP/JUMPI`, `PUSH4`, `REVERT`.

#### Tier B — Post-`evm2` Deep Call-Frame + State-Diff Classifier (`< 2.0 ms` p99 Budget; `117 µs`–`163 µs` p99 Verified Release RTT)
- **Trigger:** Runs immediately after Stage 2 `Evm2ReplaySession` simulation using the exact `HpmInspector` call tree (`crates/hpm-sim/src/inspector.rs:171-200`) and `ReplayTxOutcome::diff_summary` (`StateDiffSummary`) + post-state economic diff. **Neutralizes thin wrapper contracts 100%** by inspecting every executed internal frame regardless of top-level calldata obfuscation.
- **Model Architecture:** Static-shape INT8 QDQ Hierarchical Byte-Frame Encoder (shared 1D byte CNN per internal frame -> 2-layer multi-head self-attention across `K = 32` prioritized frames) fused with a 64-feature State-Diff MLP/GBDT (`~1.2M` parameters, `~1.2 MB` INT8 weights).
- **Deterministic Frame Prioritization (Top `K = 32` Frames):** When `HpmInspector::frames().len() > 32`, select deterministically by descending lexicographic priority: `(touches_watched_asset, state_mutating_frame, nonzero_value, !is_read_only, ascending_execution_order)`.
- **Exact Static Input Tensors (`TierBInferenceRequest`, `18,688 B` archived, Zero Floats in Rust):**
  1. `frame_calldata_tokens`: `uint16[1, 32, 256]` — per-frame raw input bytes (`192 B` head + `TRUNC_SEP` + `63 B` tail; unused frames padded with `256`).
  2. `frame_meta`: `int32[1, 32, 16]` — 16 integer descriptors per frame mapped directly from `hpm_sim::CallFrame` (zero `as` casts: `selector_u32` via `i32::from_be_bytes(sel)`, `input_len`/`output_len` via `i32::try_from(len).unwrap_or(i32::MAX)`):
     `[depth, kind_id (CallFrameKind 0..5), input_len, output_len, value_log2_q8, gas_used_ratio_bps, succeeded (0/1), committed (0/1), is_reentrant_target (same (target, selector) active on ancestor stack), is_delegatecall_unpinned_codehash, is_watched_protocol, selector_u32, caller_is_fresh_contract, target_is_proxy, emitted_logs_count, reverted_child_count]`.
  3. `state_diff_features`: `int32[1, 64]` — 64 aggregated `evm2` execution & economic diff integers covering:
     - Call-graph structure: total frames, max call depth, max reentrancy cycle depth, unique touched contracts, `CREATE`/`CREATE2`/`SELFDESTRUCT` counts, unpinned `DELEGATECALL` count, `HpmInspector::safe_module_failures` count, inspector step/memory `budget_exceeded` flag.
     - Admin / security mutations: EIP-1967 impl/admin/beacon slot write flags, EIP-2535 `DiamondCut` flag, EIP-7702 delegation write flag, unlimited ERC-20 `Approval` (`>= 2^255`) count, ERC-721/1155 `setApprovalForAll(true)` count, `Paused` event flag.
     - Economic & DeFi anomalies: max watched-pool reserve drop bps, post-tx spot-vs-TWAP divergence bps, ERC-4626 share-rate delta bps, lending health-factor drop bps, same-tx flashloan borrow+repay cycle detector flag, multi-pool same-block cyclic swap flag, net attacker-cluster ERC-20 profit ratio (`bps` of touched pool TVL), and watched-position counterfactual `ΔL / V_pre` in bps (remaining reserved slots zero-initialized for forward-compatible schema evolution).

#### Fixed-Point Output Contract (`OnnxVerdict`, `60 B` Archived — Zero Floats Across IPC)
The sidecar applies offline-calibrated temperature/isotonic scaling internally and Hamilton-quantizes probabilities into exact integer basis points before writing the response frame:
- `class_probs_bps: [u16; 8]` (invariant checked by client: `sum == 10_000`, else reject verdict with `E9122` `SentinelOnnxInvalidVerdict`):
  - `0`: `benign`
  - `1`: `flashloan_drain`
  - `2`: `oracle_manipulation`
  - `3`: `reentrancy_exploit`
  - `4`: `proxy_upgrade_rug`
  - `5`: `governance_hijack`
  - `6`: `approval_drain`
  - `7`: `toxic_sandwich`
- `uncertainty_bps: u16` (`0..=10_000` normalized predictive entropy / OOD distance; values `> max_uncertainty_bps` force fail-safe `AlertOnly`).
- `top_frame_indices: [u8; 4]` (explainability pointers into `HpmInspector::frames()` for operator triage & audit logs).
- `model_sha256: [u8; 32]` (layout-identical to `B256Bytes`) & `inference_us: u32`.

### 4.3 Model Lifecycle (`models/manifest.toml`), Quantization, Calibration & Shadow Mode

Mirroring `ADR-025` (`protocols/manifest.toml`) and `contracts/manifest.toml`, every ONNX model artifact is content-addressed and cryptographically pinned in the **landed `models/manifest.toml`** (verified at sidecar startup and in CI by `xtask verify-models`):

```toml
schema_version = "1.0.0"

[[models]]
model_id = "hpm-sentinel-tier-a-v1"
tier = "tier_a"
onnx_path = "models/fixtures/tier_a_sentinel_v1.onnx"
onnx_sha256 = "52e06862c79c787e60f1c0e1bedaab09e486dcc5c36382dcd38bca1668f4b817"
opset = 21
quantization = "int8_qdq_static"
input_shapes = { calldata_tokens = [1, 1024], target_code_tokens = [1, 2048], tier_a_meta = [1, 32] }
class_labels = ["benign", "flashloan_drain", "oracle_manipulation", "reentrancy_exploit", "proxy_upgrade_rug", "governance_hijack", "approval_drain", "toxic_sandwich"]
temperature_q16 = 65536
calibration_corpus_path = "models/fixtures/calibration_corpus.json"
calibration_corpus_sha256 = "03860da65c81e1ded878dc51d00820a35c9ebe6444bddb096006d0344bd85d12"
golden_vectors_path = "models/fixtures/golden_vectors.json"
golden_vectors_sha256 = "31901d132c2a15269237547b563a2938ae4bc27b804faabd0718fa16354c932d"
max_fpr_bps = 5
max_fp32_drift_bps = 15
rollout_mode = "shadow"

[[models]]
model_id = "hpm-sentinel-tier-b-v1"
tier = "tier_b"
onnx_path = "models/fixtures/tier_b_sentinel_v1.onnx"
onnx_sha256 = "d2c268f8f51dfca871244a55be4bccdc587d0e912be6e9c644a926c79f6176b9"
opset = 21
quantization = "int8_qdq_static"
input_shapes = { frame_calldata_tokens = [1, 32, 256], frame_meta = [1, 32, 16], state_diff_features = [1, 64] }
class_labels = ["benign", "flashloan_drain", "oracle_manipulation", "reentrancy_exploit", "proxy_upgrade_rug", "governance_hijack", "approval_drain", "toxic_sandwich"]
temperature_q16 = 65536
calibration_corpus_path = "models/fixtures/calibration_corpus.json"
calibration_corpus_sha256 = "03860da65c81e1ded878dc51d00820a35c9ebe6444bddb096006d0344bd85d12"
golden_vectors_path = "models/fixtures/golden_vectors.json"
golden_vectors_sha256 = "31901d132c2a15269237547b563a2938ae4bc27b804faabd0718fa16354c932d"
max_fpr_bps = 5
max_fp32_drift_bps = 15
rollout_mode = "shadow"
```

1. **Deterministic Quantization & Startup Self-Test:** Landed opset-21 INT8 QDQ fixtures (`tier_a_sentinel_v1.onnx` `14,919 B`, `tier_b_sentinel_v1.onnx` `5,212 B`, `golden_vectors.json` `18,085 B` covering 4 Tier A + 5 Tier B vectors including `SENT-004` empty-calldata thin-wrapper depth-3 drain, and `calibration_corpus.json` `516 B`) enforce `<= 15 bps` max probability drift vs FP32 under single-thread deterministic execution (`intra_op_num_threads = 1`, `inter_op_num_threads = 1`, `deterministic_compute(true)`). On startup, `integrations/hpm-onnx-sidecar` hashes every `.onnx` and fixture file against `models/manifest.toml` and runs the pinned golden-vector self-test (`tract-onnx` `max_tract_golden_drift_bps = 0`; when built with `--features ort-backend` / `ort-dynamic`, mandatory dual-engine `ort` vs `tract-onnx` parity measured at `max_ort_tract_parity_drift_bps = 1 bps <= 15 bps` with `0` frame-ranking drift); any mismatch fails closed with `E9121` (`SentinelOnnxManifestMismatch`).
2. **Mandatory Shadow-Mode Graduation:** Every new model version MUST ship with `rollout_mode = "shadow"` (logging predictions and counterfactual outcomes to `sentinel_state.redb` with **zero execution effect**) for at least **7 consecutive days AND 50,000 live blocks** (per target chain) until empirical telemetry confirms `FPR <= 5 bps` (`0.05%`) and Expected Calibration Error `ECE <= 200 bps` (`2.0%`), before promotion to `alert_only` and finally `policy_assisted`.
3. **Strict Policy-Bounded Action Invariant (`INV-SENT-07`):**
   - `shadow`: Telemetry logging only.
   - `alert_only`: Operator webhook/Glacier Ledger UI alerts + Stage-1 `evm2` queue prioritization only; NEVER triggers automated exits.
   - `policy_assisted`: May ONLY (a) prioritize Stage-2 `evm2` queue slots, (b) raise operator alerts, and (c) supply a calibrated `p_material_bps` clamped strictly inside the HCL policy's `[p_material_floor_bps, p_material_ceil_bps]` interval (and forced to `AlertOnly` whenever `uncertainty_bps > max_uncertainty_bps`). Every automated exit STILL requires `evm2` counterfactual proof, `hpm-kernel` inequalities `(I1)/(I2)/(I3)`, 4-layer anti-bait checks, `hpm-exec::gate`, and `HpmPostConditionGuardV2`.

---

## 5. Crate Topology, Core Zero-`dyn` Rust Types & Cross-Spec IPC Contract

### 5.1 Workspace Topology & Dependency Isolation

```text
hcl-position-manager/
├── Cargo.toml                            # Root workspace (ZERO reth, ZERO ort/C++ ML FFI)
├── crates/
│   ├── hpm-kernel/                       # #![no_std] + LANDED protection_math.rs (Creusot + Z3 47 VCs)
│   ├── hpm-domain/                       # LANDED DiagSchema::V21 (34 E9xxx/W9xxx codes), BlockRef, Chain
│   ├── hpm-sim/                          # LANDED evm2 =1.0.0, Evm2ReplaySession, LayeredOverlayDb, CoWStateDelta,
│   │                                     # HpmInspector, derive_subblock_overlay, quarantined base_b20_fallback.rs
│   ├── hpm-pool-state/                   # PoolSnapshot FORMAT_VERSION = 8 (14 SoA partitions, RoaringBitmaps)
│   ├── hpm-exex-core/                    # Shared zero-dyn types: ChainFeedEvent, StateOverlayStack,
│   │                                     # BundleDiffView, ExExCheckpoint, HPMX rkyv frames (SPEC-14 + SPEC-15)
│   ├── hpm-nitro-adapter/                # Arbitrum One Go Nitro feed (:9642) + Fast Feed -> ChainFeedEvent
│   ├── hpm-exex-sentinel/                # SPEC-14 engine (Stage 1/2, HotExitCache, ONNX UDS client,
│   │                                     # ProtectionTriggerIntent emitter) — ZERO hpm-exec reachability!
│   ├── hpm-exex-indexer/                 # SPEC-15 engine (Logs + BundleState + Selective evm2 -> PoolSnapshot v8)
│   └── hpm-exec/                         # SOLE signer custody crate (INV-CLI-06); isolated guardian daemon
├── contracts/
│   └── src/HpmPostConditionGuardV2.sol   # LANDED CREATE2 v2 guard (11,851 B, 7 v2 + 15 v1 selectors)
├── models/
│   └── manifest.toml                     # LANDED SHA-256 pinned ONNX opset-21 INT8 artifacts & golden vectors
└── integrations/                         # Standalone workspaces excluded from root Cargo.toml
    ├── hpm-reth-mainnet/                 # paradigmxyz/reth ExEx host (embeds hpm-exex-sentinel + hpm-exex-indexer)
    ├── hpm-reth-base/                    # base/base base-reth-node v1.5.1+ (Denim 200ms canonical ExEx host)
    ├── hpm-op-reth/                      # op-reth ExEx host + 200ms Flashblocks WS adapter
    └── hpm-onnx-sidecar/                 # LANDED isolated OS process (tract-onnx default + ort parity, HPMX UDS)
```

**Dependency Direction Proof (Acyclic & Custody-Clean):**
- `hpm-exex-core` -> `hpm-domain`, `hpm-pool-state`, `hpm-sim`, `hpm-rpc` (no `hpm-exec`, no `reth`).
- `hpm-nitro-adapter` -> `hpm-exex-core`, `hpm-domain`, `hpm-rpc`, `hpm-sim` (no `hpm-exec`, no `reth`).
- `hpm-exex-sentinel` -> `hpm-exex-core`, `hpm-kernel`, `hpm-domain`, `hpm-pool-state`, `hpm-protocols`, `hpm-routing`, `hpm-lowering`, `hpm-sim`, `hpm-accounting`, `hpm-registry` (**strictly ZERO path to `hpm-exec` or `alloy-signer-local`**).
- `integrations/hpm-reth-*` -> `reth-*` (chain-matched) + `hpm-exex-core` + `hpm-exex-sentinel` + `hpm-exex-indexer` (each with its own `Cargo.lock`).
- `integrations/hpm-onnx-sidecar` -> `tract-onnx` (`0.23.11`, default) + optional `ort` (`2.0.0-rc.15`, `ort-backend`/`ort-dynamic`) + fixed-layout `HPMX` integer IPC schema only (zero `hpm-exec`, zero `reth`, zero network stack).

### 5.2 Shared `hpm-exex-core` & Cross-Spec IPC Contract (`SPEC-14` <-> `SPEC-15`)

All symbols below are locked verbatim across `SPEC-14` and `SPEC-15` (zero `dyn`, zero `unsafe`, zero floats). Out-of-process IPC uses local Unix domain stream sockets (`/run/hpm/exex-indexer.sock` and `/run/hpm/onnx-sidecar.sock`, `0600` permissions, `SO_PEERCRED` UID/GID verification) framed with the landed `HPMX` 16-byte header (`HPMX_HEADER_LEN = 16`, `HPMX_MAGIC = *b"HPMX"`, `HPMX_WIRE_VERSION = 1`, `CRC32C_CASTAGNOLI_POLY = 0x82F6_3B78`) `[magic: "HPMX" (4B)][wire_ver: u16 LE][lane_id: u8][flags: u8][payload_len: u32 LE][crc32c: u32 LE][rkyv_payload: payload_len B]` validated via Castagnoli `crc32c` + `rkyv::access` (`bytecheck`, zero `unsafe`):
- **`/run/hpm/exex-indexer.sock` lanes:**
  - **`lane_id = 0` (High-Priority Control & Risk Lane, capacity `4_096`, NEVER dropped):** carries `ProtocolRiskSignal`, `EntityReorged`, and `WatchlistAck`.
  - **`lane_id = 1` (Snapshot & Discovery Lane, capacity `1_024`, coalesce-on-lag):** carries `SnapshotPublished`, `EntityDiscovered`, and `BlockDelta`.
- **`/run/hpm/onnx-sidecar.sock` lanes:** `ONNX_LANE_TIER_A = 0`, `ONNX_LANE_TIER_B = 1`, `ONNX_LANE_HEALTH = 2`.

Out-of-process snapshots (`/run/hpm/snapshots/<chain>-<generation>.rkyv`) are written atomically via `PoolSnapshot::write_rkyv_file` (`sync_all` + rename) and read in 100% safe Rust via `PoolSnapshot::read_aligned_file` + `PoolSnapshot::access_archived` (zero `unsafe` `memmap2` in `crates/hpm-*`). Co-located in-process ExExes share `Arc<PublishedSnapshot>` (`Arc<PoolSnapshot>` + `Arc<BridgeStateSnapshot>` + `Arc<ProtocolStateSnapshot>`) via `tokio::sync::watch::Receiver<Arc<PublishedSnapshot>>` and `scc::HashMap<Chain, Arc<PublishedSnapshot>>`.

```rust
use alloy_primitives::{Address, B256, Bytes, U256};
use hpm_domain::{BlockRef, Chain};
use hpm_pool_state::{AddressBytes, B256Bytes, PoolSnapshot, U256Bytes};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use smallvec::SmallVec;
use std::sync::Arc;

/// Normalized Reth-free chain ingestion event shared verbatim by `hpm-exex-sentinel` (`SPEC-14`),
/// `hpm-exex-indexer` (`SPEC-15`), and `hpm-nitro-adapter` (Arbitrum One).
#[derive(Clone, Debug)]
pub enum ChainFeedEvent {
    /// One or more canonical blocks committed (`ExExNotification::ChainCommitted` or Nitro canonical).
    CanonicalCommitted {
        chain: Chain,
        blocks: Vec<CanonicalBlockFrame>,
        diff: Arc<BundleDiffView>,
    },
    /// Canonical chain reorganized (`ExExNotification::ChainReorged`).
    CanonicalReorged {
        chain: Chain,
        reverted_blocks: Vec<BlockRef>,
        committed_blocks: Vec<CanonicalBlockFrame>,
        new_diff: Arc<BundleDiffView>,
    },
    /// Canonical chain reverted without immediate replacement (`ExExNotification::ChainReverted`).
    CanonicalReverted {
        chain: Chain,
        reverted_blocks: Vec<BlockRef>,
        reverted_to: BlockRef,
    },
    /// Preconfirmation / subblock delta (OP 200ms FlashblocksPayloadV1 or Arbitrum Fast Feed;
    /// unused/pass-through on Base post-Denim 200ms canonical blocks and Ethereum L1).
    PreconfDelta {
        chain: Chain,
        parent_block_hash: B256,
        payload_id: B256,
        preconf_index: u32,
        timestamp_ms: u64,
        txs_raw_rlp: Vec<Bytes>,
    },
    /// Unconfirmed pending transaction (Ethereum Mainnet P2P TransactionPool / MEV-Share hint).
    PendingMempoolTx {
        chain: Chain,
        tx_hash: B256,
        raw_eip2718: Bytes,
        seen_at_unix_ms: u64,
        from: Address,
        to: Option<Address>,
        nonce: u64,
        max_fee_per_gas: u128,
        max_priority_fee_per_gas: u128,
        gas_limit: u64,
    },
}

/// Canonical block header & transaction frame carried inside `ChainFeedEvent::CanonicalCommitted`
/// and `CanonicalReorged`.
#[derive(Clone, Debug)]
pub struct CanonicalBlockFrame {
    pub header: BlockRef,
    pub base_fee_per_gas: u128,
    pub excess_blob_gas: Option<u64>,
    pub prevrandao: B256,
    /// Populated on Base Denim (`BaseTime`) and OP Flashblocks.
    pub timestamp_ms: Option<u64>,
    pub transactions: Vec<RawCommittedTx>,
}

/// Canonical committed transaction metadata retained for selective `evm2` replay.
#[derive(Clone, Debug)]
pub struct RawCommittedTx {
    pub tx_index: u32,
    pub tx_hash: B256,
    pub sender: Address,
    pub to: Option<Address>,
    pub raw_eip2718: Bytes,
    pub status_code: TxExecutionStatus,
    pub gas_used: u64,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TxExecutionStatus {
    Succeeded = 1,
    Reverted = 0,
}

/// Reth-agnostic view of `ExecutionOutcome` (`BundleState` + committed receipt logs).
#[derive(Clone, Debug)]
pub struct BundleDiffView {
    pub first_block: u64,
    pub account_diffs: Vec<AccountDiff>,
    pub storage_diffs: Vec<StorageSlotDiff>,
    pub deployed_codes: Vec<DeployedCodeDiff>,
    pub receipt_logs: Vec<CommittedReceiptLog>,
}

#[derive(Clone, Debug)]
pub struct AccountDiff {
    pub address: Address,
    pub status: AccountTransitionKind,
    pub prev_nonce: u64,
    pub next_nonce: u64,
    pub prev_balance: U256,
    pub next_balance: U256,
    pub prev_codehash: B256,
    pub next_codehash: B256,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccountTransitionKind {
    Changed = 0,
    Created = 1,
    Destroyed = 2,
    DestroyedChanged = 3,
    DestroyedAgain = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageSlotDiff {
    pub address: Address,
    pub slot: U256,
    pub prev_value: U256,
    pub next_value: U256,
}

#[derive(Clone, Debug)]
pub struct DeployedCodeDiff {
    pub codehash: B256,
    pub bytecode: Bytes,
}

/// Channel-1 committed receipt event log (reverted sub-frame logs already stripped by EVM).
#[derive(Clone, Debug)]
pub struct CommittedReceiptLog {
    pub block_number: u64,
    pub tx_index: u32,
    pub tx_hash: B256,
    pub log_index: u32,
    pub address: Address,
    pub topics: SmallVec<[B256; 4]>,
    pub data: Bytes,
}

/// Exact `FC-08` execution pin binding overlay state to header & preconf metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OverlayPin {
    pub chain: Chain,
    pub canonical_block_number: u64,
    pub canonical_block_hash: B256,
    pub canonical_parent_hash: B256,
    pub canonical_state_root: B256,
    /// `None` for canonical L0; `Some(k)` for OP Flashblock / Arb Fast Feed index `k`.
    pub preconf_index: Option<u32>,
    pub effective_timestamp: u64,
    /// Sub-second Unix timestamp in milliseconds (populated on Base Denim `BaseTime` and OP Flashblocks).
    pub effective_timestamp_ms: Option<u64>,
    pub effective_base_fee_wei: u128,
    pub prevrandao: B256,
}

/// Closed zero-`dyn` canonical state reader backing Layer 0 of `StateOverlayStack`.
/// Reth's upstream `Box<dyn StateProvider + Send>` stays strictly inside `integrations/hpm-reth-*`
/// behind `MdbxSnapshotHandle`.
#[derive(Debug)]
pub enum CanonicalStateReader {
    /// Local zero-network-RPC MDBX state handle exported by `integrations/hpm-reth-*`.
    MdbxLocal(MdbxSnapshotHandle),
    /// Local Go Arbitrum Nitro IPC/RPC state reader (`crates/hpm-nitro-adapter`).
    NitroLocalIpc(NitroStateHandle),
    /// EIP-1898 block-hash-pinned fallback via `hpm_rpc::ErpcClient` (`SPEC-08`).
    ErpcPinned(hpm_sim::ErpcForkDb),
    /// Air-gapped deterministic witness for offline tests and replay (`SPEC-03`).
    InMemoryFixture(hpm_sim::OfflineWitnessDb),
}

/// Shared 3-layer Copy-on-Write state stack (`SPEC-14` & `SPEC-15`), read zero-clone via
/// `hpm_sim::LayeredOverlayDb`.
#[derive(Debug)]
pub struct StateOverlayStack {
    /// Exact `FC-08` header & preconf pin matching Layer 0/1 state.
    pub pin: OverlayPin,
    /// Layer 0: Canonical state reader (`hpm_sim::SimStateRead`).
    pub canonical: CanonicalStateReader,
    /// Layer 1: Ephemeral subblock overlay derived via `hpm_sim::derive_subblock_overlay`
    /// (OP 200ms Flashblocks / Arbitrum Fast Feed; empty pass-through on post-Denim Base 200ms
    /// canonical blocks and Ethereum L1).
    pub preconf: Option<hpm_sim::CoWStateDelta>,
    /// Layer 2: Pending mempool speculative overlay (populated exclusively by ExEx #1 `SPEC-14`).
    pub mempool: Option<hpm_sim::CoWStateDelta>,
}

/// Unified durable ExEx checkpoint committed atomically in `redb` (`Durability::Immediate`)
/// strictly BEFORE emitting `ExExEvent::FinishedHeight` (shared by `SPEC-14` & `SPEC-15`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ExExCheckpoint {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256Bytes,
    pub parent_hash: B256Bytes,
    pub state_root: B256Bytes,
    pub reorg_epoch: u64,
    pub wal_generation: u64,
    pub finished_height: u64,
    pub rkyv_snapshot_file: String,
    pub watchlist_revision: u64,
}

/// Versioned header emitted on every immutable `SPEC-15` snapshot publication (`PoolSnapshot` v8).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PublishedSnapshotHeader {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256Bytes,
    pub parent_hash: B256Bytes,
    pub state_root: B256Bytes,
    pub timestamp: u64,
    pub generation: u64,
    /// Always `PoolSnapshot::FORMAT_VERSION` (`8`).
    pub format_version: u32,
    /// BLAKE3 integrity digest of the serialized `PoolSnapshot` archive at `rkyv_snapshot_path`.
    pub pool_snapshot_blake3: B256Bytes,
    /// Crash-atomic `.rkyv` file path read safely via `PoolSnapshot::read_aligned_file`
    /// + `PoolSnapshot::access_archived` (zero `unsafe` mmap).
    pub rkyv_snapshot_path: String,
    pub bridge_snapshot_path: Option<String>,
    pub protocol_snapshot_path: Option<String>,
}

/// In-process bundle published via `tokio::sync::watch` and `scc::HashMap<Chain, Arc<PublishedSnapshot>>`.
#[derive(Clone, Debug)]
pub struct PublishedSnapshot {
    pub header: PublishedSnapshotHeader,
    pub pools: Arc<PoolSnapshot>,
    pub bridges: Arc<BridgeStateSnapshot>,
    pub protocols: Arc<ProtocolStateSnapshot>,
}

/// Trust classification preventing unknown heuristic pools from poisoning automated routing.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum DiscoveryTrustTier {
    /// Bytecode-pinned in `contracts/manifest.toml`.
    ManifestPinned = 0,
    /// Enumerated from a live-RPC-verified venue in `hpm_protocols::amm_registry::AMM_VENUES`.
    RegistryVerified = 1,
    /// Discovered via Tier-2 `CREATE`/`CREATE2` bytecode fingerprinting (analytics/discovery only;
    /// NEVER admitted to `PoolBitmaps::active_pools` without explicit pin/allowlist).
    UnverifiedHeuristic = 2,
}

/// Compact discovery notification emitted on `lane_id = 1` when ExEx #2 indexes a new entity.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct DiscoveredEntityEvent {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256Bytes,
    pub entity_key: B256Bytes,
    pub address: AddressBytes,
    pub kind_tag: u16,
    pub trust_tier: DiscoveryTrustTier,
}

/// Incremental per-block state delta frame streamed on `lane_id = 1` so long-lived consumers
/// apply `ReversibleBlockDelta` + `ReversibleAuxiliaryDelta` and invalidate `HotExitCache`
/// entries in `< 0.5 ms` without re-reading full `.rkyv` snapshots on every 200ms block.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BlockStateDeltaHeader {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256Bytes,
    pub parent_hash: B256Bytes,
    pub generation: u64,
    pub touched_pool_ids: Vec<u32>,
    pub block_delta_rkyv: Vec<u8>,
    pub aux_delta_rkyv: Vec<u8>,
    pub payload_blake3: B256Bytes,
}

/// Risk severity mapped to `hpm_domain::AlertSeverity` at the `hpm-api` / CLI boundary.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum RiskSeverity {
    Info = 0,
    Warning = 1,
    High = 2,
    Critical = 3,
}

/// High-priority structural/admin risk alert emitted on `lane_id = 0` from ExEx #2 -> ExEx #1.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ProtocolRiskSignal {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256Bytes,
    pub tx_hash: B256Bytes,
    pub tx_index: u32,
    pub severity: RiskSeverity,
    pub kind: ProtocolRiskKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum ProtocolRiskKind {
    ProxyImplementationChanged {
        contract: AddressBytes,
        proxy_kind: u8,
        old_impl: AddressBytes,
        new_impl: AddressBytes,
        old_codehash: B256Bytes,
        new_codehash: B256Bytes,
    },
    BeaconImplementationChanged {
        beacon: AddressBytes,
        affected_proxies_count: u32,
        old_impl: AddressBytes,
        new_impl: AddressBytes,
    },
    DiamondFacetCut {
        diamond: AddressBytes,
        affected_selectors: Vec<[u8; 4]>,
    },
    ProtocolPausedOrCapChanged {
        protocol_id: u8,
        target: AddressBytes,
        pause_mask: u16,
        new_supply_cap: Option<U256Bytes>,
        new_borrow_cap: Option<U256Bytes>,
    },
    GovernanceTimelockEvent {
        timelock: AddressBytes,
        op_id: B256Bytes,
        stage: TimelockStage,
        eta_unix_secs: u64,
        target: AddressBytes,
        selector: [u8; 4],
    },
    OracleAnomaly {
        oracle: AddressBytes,
        feed_id: Option<B256Bytes>,
        old_answer_e18: U256Bytes,
        new_answer_e18: U256Bytes,
        deviation_bps: u32,
        stale_secs: u64,
    },
    BridgeRiskStateChanged {
        protocol_tag: u8,
        contract: AddressBytes,
        pause_mask: u8,
        rate_limit_remaining_bps: u16,
        disputed_root: Option<B256Bytes>,
    },
    MetamorphicOrSelfdestructDetected {
        contract: AddressBytes,
        codehash: B256Bytes,
    },
    UnexpectedEip7702Delegation {
        account: AddressBytes,
        delegate: AddressBytes,
    },
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum TimelockStage {
    Queued = 0,
    Executed = 1,
    Cancelled = 2,
    MinDelayChanged = 3,
}

/// Top-level IPC event stream from ExEx #2 (`SPEC-15`) -> ExEx #1 (`SPEC-14`) over `/run/hpm/exex-indexer.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum IndexerIpcEvent {
    SnapshotPublished(PublishedSnapshotHeader),
    EntityDiscovered(DiscoveredEntityEvent),
    EntityReorged {
        chain_id: u64,
        reverted_to_block: u64,
        reverted_to_hash: B256Bytes,
        entity_keys: Vec<B256Bytes>,
    },
    ProtocolRiskSignal(ProtocolRiskSignal),
    WatchlistAck {
        chain_id: u64,
        revision: u64,
    },
    BlockDelta(BlockStateDeltaHeader),
}

/// Reverse IPC control message from ExEx #1 (`SPEC-14`) -> ExEx #2 (`SPEC-15`) forcing
/// `TickHydrationMode::Full` and Channel-3 contention tracing on watched addresses.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct SentinelWatchlistSync {
    pub chain_id: u64,
    pub watchlist_revision: u64,
    pub watched_pools: Vec<AddressBytes>,
    pub watched_singleton_pool_ids: Vec<B256Bytes>,
    pub watched_protocols_and_proxies: Vec<AddressBytes>,
    pub watched_oracles: Vec<AddressBytes>,
    pub watched_bridges: Vec<AddressBytes>,
    pub watched_custody_accounts: Vec<AddressBytes>,
}
```

### 5.3 Core `hpm-kernel::protection_math` & `hpm-exex-sentinel` Types (Zero `dyn`, Zero Floats)

Landed in `crates/hpm-kernel/src/protection_math.rs` (`#![no_std]`, zero dependencies, `0` clones; mirrored 1:1 with Creusot-verified `*U128` twins `ProtectionCostInputsU128`, `ProtectionDecisionU128`, `BidTierCandidateU128`, `SelectedBidTierU128`, plus `CatastrophicOverride`, `BPS_SQUARED_DENOMINATOR = 100_000_000`, `TIER0_DEFAULT_SAFETY_MULT_BPS = 30_000`, `TIER1_DEFAULT_SAFETY_MULT_BPS = 15_000`, `TIER2_DEFAULT_SAFETY_MULT_BPS = 11_500`):

```rust
use alloy_primitives::{Address, B256};
use hpm_domain::Chain;
use hpm_kernel::U256Limbs;

/// Confirmation confidence tier governing anti-bait safety multiplier `M_tier_bps`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConfirmationTier {
    /// Unconfirmed Ethereum L1 mempool tx (default `M_tier = 30_000` = 3.00x).
    Tier0UnconfirmedMempool,
    /// Append-only OP 200ms Flashblock or Arbitrum 125ms Fast Feed (`M_tier = 15_000` = 1.50x).
    Tier1SequencerPreconf,
    /// Canonical sealed block — ETH L1 or Base post-Denim 200ms (`M_tier = 11_500` = 1.15x).
    Tier2CanonicalBlock,
}

/// Exact 4-limb 256-bit integer inputs to the `#![no_std]` Z3/Creusot-verified cost optimizer (`hpm-kernel`).
/// (`ProtectionCostInputsU128` provides the Creusot-mirrored `u128` twin.)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProtectionCostInputs {
    pub v_pre_base: U256Limbs,
    pub v_post_unprotected_base: U256Limbs,
    pub c_slippage_base: U256Limbs,
    pub c_exec_gas_base: U256Limbs,
    pub c_l1_da_base: U256Limbs,
    pub c_operator_base: U256Limbs,
    pub c_bribe_base: U256Limbs,
    pub c_reentry_buf_base: U256Limbs,
    pub p_material_bps: u16,
    pub p_incl_bps: u16,
    pub m_tier_bps: u32,
    pub max_exit_cost_bps: u16,
    pub allow_catastrophic_override: bool,
    pub catastrophic_loss_bps: u16,
    pub policy_fee_ceiling_base: U256Limbs,
}

/// Deterministic decision returned by `hpm_kernel::protection_math::evaluate_protection_trigger`.
/// (`ProtectionDecisionU128` provides the Creusot-mirrored `u128` twin.)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtectionDecision {
    Fire {
        delta_loss_base: U256Limbs,
        c_total_base: U256Limbs,
        c_bribe_max_base: U256Limbs,
        used_catastrophic_override: bool,
    },
    SuppressAlertOnly {
        delta_loss_base: U256Limbs,
        c_total_base: U256Limbs,
        reason: SuppressReason,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SuppressReason {
    ZeroAvoidableLoss,
    EconomicMarginBelowHurdle,
    CostExceedsHardCeiling,
    BribeExceedsOptimalCeiling,
    GriefingBudgetExhausted,
    HighOnnxUncertainty,
}

/// Closed enum selecting ONNX inference dispatch (zero `dyn`, zero `unsafe` in `hpm-exex-sentinel`).
#[derive(Debug)]
pub enum OnnxInferenceBackend {
    /// Out-of-process OS-isolated sidecar over `/run/hpm/onnx-sidecar.sock` (`tokio::net::UnixStream` + `HPMX` `rkyv`).
    UdsSidecar(OnnxSidecarClient),
    /// Deterministic-only mode (no ML invocation).
    Disabled,
}

/// Fixed-point verdict returned by `integrations/hpm-onnx-sidecar` (`60 B` archived, zero floats).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnnxVerdict {
    /// Calibrated probabilities in basis points (`sum == 10_000`):
    /// `[benign, flashloan_drain, oracle_manipulation, reentrancy_exploit,
    ///   proxy_upgrade_rug, governance_hijack, approval_drain, toxic_sandwich]`.
    pub class_probs_bps: [u16; 8],
    pub uncertainty_bps: u16,
    pub top_frame_indices: [u8; 4],
    /// Layout-identical to `B256Bytes` on the wire (`[u8; 32]`).
    pub model_sha256: [u8; 32],
    pub inference_us: u32,
}

/// Authenticated, zero-custody intent emitted by `hpm-exex-sentinel` to the isolated
/// out-of-process `hpm-exec` guardian daemon over `/run/hpm/sentinel-exec.sock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectionTriggerIntent {
    pub intent_seq: u64,
    pub chain: Chain,
    pub overlay_pin: OverlayPin,
    pub policy_id: B256,
    pub holder: Address,
    pub position_key: B256,
    pub confirmation_tier: ConfirmationTier,
    pub trigger_evidence_blake3: B256,
    pub threat_tx_hash: Option<B256>,
    /// Exact digest of the pre-computed `HotExitPlan` / `SealedExecutable` artifact.
    pub exit_plan_digest: B256,
    pub unwind_pct_bps: u16,
    pub c_bribe_max_wei: u128,
    pub expires_at_unix_secs: u64,
    pub bundle_conditioning: BundleConditioningMode,
    /// Session-scoped HMAC-SHA256 authentication tag (NOT an EVM private-key signature).
    pub ipc_auth_hmac: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleConditioningMode {
    L1AtomicBackrun,
    L1AtomicFrontrunIfPreserving,
    L1PrivateStandaloneCredible,
    L2SequencerPga,
}
```

### 5.4 Diagnostic Code Registry Allocation (`DiagSchema::V21` — 34 Landed `E9xxx` / `W9xxx` Codes)

Landed in `crates/hpm-domain/src/diag.rs` under **`DiagSchema::V21`** (`"2.1.0"`, category `"ExEx Live Protection & Indexing"`, preserving existing `V1`/`V2` registry invariants), `SPEC-14` and `SPEC-15` partition all **34** `9xxx` codes cleanly with zero overlap:

| Range | Owning Crate / Spec | Exact Landed Codes (34 Total) |
| :--- | :--- | :--- |
| **`E9001..=E9007`** (7 errors) | `hpm-exex-core` & `hpm-nitro-adapter` (shared) | `E9001` (`ExExWalOrCheckpointCorrupt`), `E9002` (`ExExReorgDepthExceeded`), `E9003` (`OverlayPinContinuityMismatch`), `E9004` (`NitroFeedSequenceGapOrDisconnect`), `E9005` (`ExExFinishedHeightStalled`), `E9006` (`NitroFeedSignatureInvalid`), `E9007` (`ExExIpcFramingOrBytecheckError`) |
| **`E9100..=E9130`** (10 errors) | `hpm-exex-sentinel` (`SPEC-14` hard errors) | `E9100` (`ProtectPolicyMandateViolation`), `E9101` (`ProtectPolicyInvalidThresholdBps`), `E9102` (`ProtectPolicyForeignRecipient`), `E9110` (`SentinelHotExitRouteUnavailable`), `E9111` (`SentinelAntiBaitCredibilityFailed`), `E9112` (`SentinelGriefingBudgetExhausted`), `E9120` (`SentinelOnnxSidecarProtocolError`), `E9121` (`SentinelOnnxManifestMismatch`), `E9122` (`SentinelOnnxInvalidVerdict`), `E9130` (`SentinelGuardianIpcAuthFailed`) |
| **`W9150..=W9155`** (6 warnings) | `hpm-exex-sentinel` (`SPEC-14` non-blocking warnings) | `W9150` (`SentinelShadowModeAlert`), `W9151` (`SentinelOnnxSidecarDegraded`), `W9152` (`SentinelPreconfBaseMismatch`), `W9153` (`SentinelWatchlistUnsynced`), `W9154` (`SentinelSimQueueBackpressure`), `W9155` (`SentinelHighUncertaintyAlertOnly`) |
| **`E9201..=E9207` / `W9250..=W9253`** (7 errors + 4 warnings) | `hpm-exex-indexer` (`SPEC-15`) | Dedicated exclusively to ExEx #2 discovery, slot materialization, and snapshot publication (`SPEC-15 §5.5`). |

---

## 6. Threat Model, Latency Budgets, Normative Requirements & Phased Rollout

### 6.1 Adversarial Threat Model (`STM-01`–`STM-12`)

| ID | Threat / Attack Vector | Mitigation & Binding Control |
| :--- | :--- | :--- |
| **`STM-01`** | **Mempool Bait / Griefing Tx (`T_bait`)** triggers unnecessary exits to burn slippage + gas. | 4-layer defense (§3.5): L1 atomic bundle conditioning (`canRevert: false`, omitting `T_threat` from `revertingTxHashes`), `HpmPostConditionGuardV2` on-chain precondition revert, Tier-0 `3.00×` margin + partial de-risk ladder, and rolling 24h `max_protection_cost_bps_per_24h` budget (`E9112`). |
| **`STM-02`** | **Thin Wrapper Contract Evasion** (`tx.input == 0x` calling victim pools inside nested frames). | Stage-1 unknown-wrapper gate promotes fresh/unverified contracts to Tier A (inspecting `target_code_tokens` + 18 opcodes); Stage-2 `Evm2ReplaySession` + Tier B inspects all 32 prioritized deep `CallFrame`s + 64 state-diff features (§4.2). |
| **`STM-03`** | **Middle-Padding Bytecode / Calldata Evasion** pushes malicious payload past prefix truncation. | Dual-window `[head \|\| TRUNC_SEP \|\| tail]` extraction on `calldata_tokens`, `target_code_tokens`, and `frame_calldata_tokens` (§4.2). |
| **`STM-04`** | **ONNX Runtime Crash, Memory Leak, or OOM** kills the host Reth node. | Out-of-process `integrations/hpm-onnx-sidecar` under Linux cgroups v2 (`512 MiB` RAM cap) + hard `1 ms` / `3 ms` IPC timeouts + automatic fail-safe degradation (`W9151`); Reth never sees ML memory or FFI (§4.1). |
| **`STM-05`** | **Malicious or Tampered `.onnx` Model File / Data Exfiltration** from ML sidecar. | `models/manifest.toml` SHA-256 weight + golden-vector verification at startup (`E9121`); seccomp-bpf profile denies all `socket(AF_INET/AF_INET6)` syscalls (**zero network egress**, `ADR-001`). |
| **`STM-06`** | **Spoofed or Replayed `ProtectionTriggerIntent`** on local IPC socket. | `0600` UDS permissions + `SO_PEERCRED` UID/GID check + session HMAC-SHA256 + monotonic `intent_seq` + short `expires_at` + mandatory independent `evm2` re-simulation & `verify_executable_gate` inside isolated `hpm-exec` (§3.6). |
| **`STM-07`** | **Guardian Execution Key Compromise** attempts to drain holder funds. | `INV-CLI-06`: ExEx holds zero keys. Even if out-of-process `hpm-exec` submitter key is compromised: Tier 1 Makina Merkle leaves pin `(target, selector, recipient == holder)`; Tier 2 Safe Path A only executes pre-signed `SafeTx`s to the Safe itself; Safe Path B module restricts selectors & `recipient == safe` on-chain (§3.6). |
| **`STM-08`** | **Chain Reorg Causes Stale Protection Exit** against orphaned state. | `ChainReorged` / `ChainReverted` immediately increments `reorg_epoch`, suspends triggers, flushes L1/L2/`HotExitCache`, cancels pending bundles (`replacementUuid`), awaits matching `SPEC-15` `SnapshotPublished` block hash, and `HpmPostConditionGuardV2` reverts onchain if precondition no longer holds (§2.4). |
| **`STM-09`** | **Stale `HotExitCache` Route During Liquidity Shock** causes revert or bad fill. | Incremental pool-level invalidation on every `SnapshotPublished` delta + mandatory post-threat `evm2` exit re-simulation + `HpmPostConditionGuardV2` `SnapshotBalanceDelta` / `NativeArg` `min_amount_out` (§3.4). |
| **`STM-10`** | **Base 200 ms Block Cutoff Miss** delays reaction by an extra block. | End-to-end Base Denim critical path budgeted at `< 35 ms` p99 (leaving `> 165 ms` margin before the next 200 ms sequencer snapshot cutoff) via pre-computed `HotExitCache` + direct sequencer/local-node tx forwarding (§6.2). |
| **`STM-11`** | **Adversarial ML False Positive Forces Unintended Action.** | Mandatory `>= 7 d` / `50k` block shadow mode (`FPR <= 5 bps`, `ECE <= 200 bps`); `INV-SENT-07` forbids ML from bypassing `evm2` counterfactual loss proof or `hpm-kernel` `(I1)/(I2)/(I3)` inequalities; high uncertainty forces `AlertOnly` (`W9155`). |
| **`STM-12`** | **Unsupported L1/L2 Hardfork Upgrade During Live Monitoring.** | `ChainSimulator` enforces strict `is_supported_base_upgrade` ceiling (`BaseUpgradeId::Denim`) and L1 `EthSpec` timestamp ladder; unknown forks fail closed with `E7103` rather than mis-simulating fees or precompiles (`SPEC-03 §1`). |

### 6.2 End-to-End Latency & Resource Budgets

Target budgets measured on dedicated local node hardware (and verified proportionally on 2-vCPU CI benchmarks where applicable):

| Pipeline Stage | ETH L1 (12 s slot, p99) | Base Denim (200 ms canonical, p99) | OP Flashblocks (200 ms subblock, p99) | Arb One (125 ms PGA, p99) |
| :--- | :---: | :---: | :---: | :---: |
| Feed Ingest + Overlay Advance (`L0` / `L1`) | `< 1.0 ms` | `< 2.0 ms` | `< 4.0 ms` (`derive_subblock_overlay`) | `< 3.0 ms` (Nitro decode) |
| Stage 1 Pre-Filter (Bloom + RoaringBitmap) | `< 0.05 ms` | `< 0.05 ms` | `< 0.05 ms` | `< 0.05 ms` |
| ONNX Tier A (only if fresh/unknown target) | `< 0.50 ms` *(63 µs verified)* | `< 0.50 ms` *(63 µs verified)* | `< 0.50 ms` *(63 µs verified)* | `< 0.50 ms` *(63 µs verified)* |
| Stage 2 Counterfactual `Evm2ReplaySession` + `HpmInspector` | `< 8.0 ms` | `< 6.0 ms` | `< 6.0 ms` | `< 6.0 ms` |
| ONNX Tier B (deep 32-frame + 64-diff INT8) | `< 2.0 ms` *(117–163 µs verified)* | `< 2.0 ms` *(117–163 µs verified)* | `< 2.0 ms` *(117–163 µs verified)* | `< 2.0 ms` *(117–163 µs verified)* |
| `HotExitCache` Lookup + Exit `evm2` Check + `hpm-kernel` | `< 6.0 ms` | `< 5.0 ms` | `< 5.0 ms` | `< 5.0 ms` |
| Guardian IPC -> `hpm-exec` Re-Gate + `redb` WAL + Sign | `< 15.0 ms` | `< 12.0 ms` | `< 12.0 ms` | `< 12.0 ms` |
| Builder / Sequencer Wire Dispatch | `< 10.0 ms` | `< 7.0 ms` | `< 8.0 ms` | `< 6.0 ms` |
| **Total Critical Path (End-to-End p99)** | **`< 43 ms`** (`0.36%` of 12 s slot) | **`< 35 ms`** (`17.5%` of 200 ms block) | **`< 38 ms`** (`19.0%` of 200 ms subblock) | **`< 35 ms`** (`28.0%` of 125 ms PGA round) |

**Resource Ceilings:**
- `hpm-exex-sentinel` resident heap: `<= 512 MiB` (excluding MDBX pages owned by Reth and shared `Arc<PublishedSnapshot>` owned by ExEx #2; per-frame `evm2` execution bounded by `Version::memory_limit = 64 MiB`).
- `integrations/hpm-onnx-sidecar` hard cgroup v2 cap: `512 MiB` RAM, `2` CPU cores, `0` network interfaces.
- `xtask alloc-budget`: Zero clones in `hpm-kernel::protection_math`, zero hot-path allocations in Stage-1 Bloom/RoaringBitmap filter.

### 6.3 Normative Requirements (`SENT-001`–`SENT-008`)

#### Requirement: `SENT-001` Zero-Custody ExEx Isolation (`INV-CLI-06`)
`hpm-exex-core`, `hpm-exex-sentinel`, `hpm-nitro-adapter`, `integrations/hpm-reth-*`, and `integrations/hpm-onnx-sidecar` SHALL have zero dependency path to `hpm-exec`, `alloy-signer-local`, or `eth-keystore`, and SHALL dispatch exits exclusively as authenticated unsigned `ProtectionTriggerIntent` messages over local IPC.

##### Scenario: Signer crate added to `hpm-exex-sentinel`
- **GIVEN** a PR adding `hpm-exec` or `alloy-signer-local` to `crates/hpm-exex-sentinel/Cargo.toml`
- **WHEN** `cargo run --locked -p xtask -- check-signer-isolation` executes in CI
- **THEN** the gate fails closed because `hpm-exex-sentinel` is absent from `WORKSPACE_SIGNER_REACHABLE_ALLOWLIST`.

#### Requirement: `SENT-002` Exact Zero-Float Cost Optimization (`hpm-kernel`)
The protection optimizer SHALL evaluate `(I1)` using exact wide cross-multiplied integer arithmetic (`U512`), SHALL round all cost terms `Rounding::Up` and expected loss saved `Rounding::Down`, and SHALL suppress exits whenever `(I1)`, `(I2)` (absent qualifying catastrophic override), or `(I3)` fails.

##### Scenario: Unconfirmed L1 mempool bait suppressed
- **GIVEN** a `$100,000` position facing a Tier-0 unconfirmed L1 mempool tx with `ΔL = $2,000`, `p_material = 4_000`, `p_incl = 8_000`, `M_tier = 30_000`, and `C_total = $515`
- **WHEN** `evaluate_protection_trigger` runs
- **THEN** `LHS = 6.40 × 10^20 < RHS = 1.545 × 10^21`, returning `ProtectionDecision::SuppressAlertOnly { reason: EconomicMarginBelowHurdle }` with zero dispatch to `hpm-exec`.

#### Requirement: `SENT-003` Anti-Bait L1 Bundle Conditioning & `HpmPostConditionGuardV2`
On Ethereum L1, backrun-safe triggers SHALL be conditioned atomically on `T_threat` (`canRevert: false`, omitted from `revertingTxHashes`/`droppingTxHashes`), and state-confirmed Safe/Makina exits SHALL open with an on-chain `HpmPostConditionGuardV2` precondition (`assertPreconditions` or individual v2 selector).

##### Scenario: Reverting mempool bait tx on L1
- **GIVEN** an attacker broadcasts a bait tx `T_bait` that triggers a simulated depeg but reverts on-chain via `block.coinbase` gating
- **WHEN** Sentinel runs the Layer-1 bait probe or dispatches `[T_bait, T_exit]` with `canRevert: false`
- **THEN** either the Layer-1 probe rejects standalone frontrunning (`E9111`) or the builder drops `[T_bait, T_exit]` cleanly with `0` gas paid by the holder.

#### Requirement: `SENT-004` Wrapper-Contract Evasion Neutralization (Two-Tier ONNX)
An unknown fresh contract called with empty calldata `0x` that internally drains a watched pool at call depth `>= 2` SHALL be escalated by Tier A (`target_code_tokens` + opcode summary), executed in Stage-2 `evm2` with `HpmInspector`, and classified by Tier B on its internal `CallFrame` bytes and economic state diffs.

##### Scenario: Thin attacker wrapper with empty top-level calldata
- **GIVEN** a freshly deployed unverified contract `A` invoked with `tx.input = 0x` that executes a flashloan and drains `30%` of a watched Base pool at frame depth `3`
- **WHEN** the transaction enters Stage 1
- **THEN** the unknown-wrapper gate invokes Tier A (`target_code_tokens`), promotes `T` to Stage 2 `evm2`, Tier B classifies `flashloan_drain` with `top_frame_indices` pointing to depth `3`, and Subsystem A evaluates the `evm2`-proven reserve drain.

#### Requirement: `SENT-005` Out-of-Process ONNX Isolation & Fail-Safe Degradation
`integrations/hpm-onnx-sidecar` SHALL run as an isolated zero-network OS process and SHALL NOT stall `ExExEvent::FinishedHeight` or crash the host Reth process upon OOM, crash, or timeout.

##### Scenario: ONNX sidecar SIGKILL mid-block
- **GIVEN** `integrations/hpm-onnx-sidecar` receives `SIGKILL` during peak Base 200 ms block processing
- **WHEN** the Tier A/B IPC call exceeds its `1 ms`/`3 ms` deadline
- **THEN** `hpm-exex-sentinel` emits `W9151` (`SentinelOnnxSidecarDegraded`), continues deterministic Bloom + `evm2` + 7-trigger evaluation uninterrupted, and advances `ExExEvent::FinishedHeight` normally.

#### Requirement: `SENT-006` `FinishedHeight` Durability & Reorg Atomicity
`hpm-exex-sentinel` SHALL NOT emit `ExExEvent::FinishedHeight` before durable `redb` `ExExCheckpoint` fsync and SHALL suspend automated triggers across `ChainReorged`/`ChainReverted` until `OverlayPin` and `SPEC-15`'s `PublishedSnapshotHeader` match the new canonical block hash.

##### Scenario: 2-block reorg on Ethereum Mainnet
- **GIVEN** a pending `ProtectionTriggerIntent` pinned to block hash `H_old` when `ExExNotification::ChainReorged` replaces `H_old` with `H_new`
- **WHEN** `hpm-exex-sentinel` processes the reorg
- **THEN** Layer 1/2 and `HotExitCache` flush, `ProtectionIntentCancel` cancels the unmined builder bundle, triggers remain suspended until ExEx #2 publishes `SnapshotPublished` at `H_new`, and `FinishedHeight` reflects only the durably checkpointed canonical tip.

#### Requirement: `SENT-007` Multi-Chain Architectural Honesty
Base post-Denim (`>= 1_793_901_600`) SHALL consume 200 ms canonical blocks directly without retired Base Flashblocks; Optimism SHALL derive Layer-1 state via `hpm_sim::derive_subblock_overlay` over `FlashblocksPayloadV1` transactions; Arbitrum One SHALL run via `crates/hpm-nitro-adapter` using 125 ms PGA / Fast Feed (with FCFS fallback when `collects_tips == false`) and zero claim of native Reth ExEx execution.

##### Scenario: Arbitrum One Nitro feed ingestion with `collects_tips == true`
- **GIVEN** a local Nitro feed message on Arbitrum One (`chain_id = 42161`) triggering `LendingHealthDrop`
- **WHEN** `hpm-nitro-adapter` emits `ChainFeedEvent::PreconfDelta` / `CanonicalCommitted`
- **THEN** `hpm-exex-sentinel` computes exact Nitro Brotli L1 DA fee + PGA priority tip via `RollupDaModel::ArbitrumNitro` and dispatches an `L2SequencerPga` intent targeting the next 125 ms round.

#### Requirement: `SENT-008` ML Policy-Bounded Safety Invariant (`INV-SENT-07`)
ONNX verdicts SHALL NEVER alter exit recipients, disable `HpmPostConditionGuardV2`, or bypass `evm2` counterfactual simulation and `hpm-kernel` inequalities, and every new model SHALL complete shadow-mode validation (`>= 7 d`, `>= 50k` blocks, `FPR <= 5 bps`, `ECE <= 200 bps`) before `policy_assisted` activation.

##### Scenario: High-uncertainty Tier B verdict
- **GIVEN** a model in `policy_assisted` mode returns `flashloan_drain = 9_200 bps` with `uncertainty_bps = 4_100 > max_uncertainty_bps (2_500)`
- **WHEN** Subsystem A evaluates the combined trigger
- **THEN** the ML contribution is forced to `AlertOnly` (`W9155`) and cannot elevate `p_material_bps` to trigger an automated exit.

### 6.4 Phased Rollout & Verification Plan (`S-1` -> `S-5`)

| Phase | Core Deliverables | Mandatory Exit & Verification Gates |
| :---: | :--- | :--- |
| **`S-1`** | **LANDED:** `crates/hpm-kernel/src/protection_math.rs` (Creusot Pearlite mirror + Z3 SMT 47 VCs + proptests) & `crates/hpm-domain/src/diag.rs` `DiagSchema::V21` (34 `E9xxx`/`W9xxx` codes) & `hpm-sim` `evm2 =1.0.0` (`Evm2ReplaySession`, `LayeredOverlayDb`, `CoWStateDelta`, `derive_subblock_overlay`). **NEXT:** `crates/hpm-exex-core` (`ChainFeedEvent`, `StateOverlayStack`, `OverlayPin`, `BundleDiffView`, `HPMX` `rkyv` frames); `crates/hpm-nitro-adapter` (Arbitrum Nitro feed + Fast Feed + 125 ms PGA). | `cargo nextest run --workspace --locked`, `xtask no-dyn`, `xtask check-signer-isolation`, `xtask alloc-budget --fail-on-regression`, Z3 `47/47 unsat` + `check-kernel-sync.py` 0 drift. |
| **`S-2`** | Standalone `integrations/hpm-reth-{mainnet,base,op-reth}` ExEx hosts (separate `Cargo.lock`s); MDBX zero-`dyn` bridge (`SimStateRead`); OP Flashblocks local `derive_subblock_overlay` Layer-1 derivation; `redb` `ExExCheckpoint` WAL + `FinishedHeight` ordering; live IPC integration with `SPEC-15` (`hpm-exex-indexer`). | Deterministic reorg replay tests (`ChainReorged` / `ChainReverted` 1..64 depth); Base Denim `200 ms` sustained 5 blocks/s throughput bench; OP subblock parity vs sealed block `0-wei` diff. |
| **`S-3`** | **LANDED:** `contracts/src/HpmPostConditionGuardV2.sol` (`11,851 B`, 7 v2 + 15 v1 selectors, Forge `136/136`, Slither `0` H/M). **NEXT:** `crates/hpm-exex-sentinel` Subsystem A: HCL `policy "protect"` parser/validator (`E9100..E9102`), Stage-1 Bloom/RoaringBitmap filter, Stage-2 bounded `evm2` counterfactual pool, `HotExitCache`, 4-layer anti-bait engine, and **Tier-0 zero-custody unsigned webhook/export** mode. | Synthetic bait-tx replay suite (100% suppression of reverting/coinbase-gated baits); `xtask check-signer-isolation` PASS. |
| **`S-4`** | **LANDED:** `integrations/hpm-onnx-sidecar` (`tract-onnx 0.23.11` default + optional `ort 2.0.0-rc.15` dual-engine startup parity, safe UDS `HPMX` `rkyv`, seccomp zero-network + cgroups v2, `15/15` E2E tests, `63 µs` Tier A / `117–163 µs` Tier B p99 release RTT) & `models/manifest.toml` (opset-21 INT8 fixtures). **NEXT:** `xtask verify-models`, Tier A & Tier B raw-bytes tensor extractors in `hpm-exex-sentinel`, and **mandatory `shadow` mode** (`>= 7 d` & `>= 50k` blocks). | Golden-vector deterministic parity (`<= 15 bps` vs FP32); `SIGKILL` / OOM fault-injection proving `0` Reth downtime & clean `W9151` degradation; live shadow telemetry verifying `FPR <= 5 bps`, `ECE <= 200 bps`. |
| **`S-5`** | Isolated out-of-process `hpm-exec` guardian daemon (`/run/hpm/sentinel-exec.sock`, HMAC + `SO_PEERCRED` + independent `evm2` re-gate); Tier 1 Makina Caliber emergency leaves; Tier 2 Safe Path A (pre-signed rolling guarded `SafeTx`) & optional Path B (`ADR-030` pinned module carve-out) & EOA guardian; L1 multi-builder & L2 PGA dispatch; Prometheus/OTel metrics. | Real-EOA ephemeral fork proofs (`ADR-003`, zero `vm.prank`, zero state cheats) on Mainnet & `base-anvil` Denim proving end-to-end threat -> Sentinel -> isolated `hpm-exec` -> mined exit with `0-wei` `evm2` parity + reverted stale-precondition proof. |
