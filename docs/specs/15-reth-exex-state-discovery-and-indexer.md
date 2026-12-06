# SPEC-15: Reth ExEx #2 — Universal On-Chain State Discovery & Live Indexer (`hpm-exex-indexer`)

- **Spec ID:** `SPEC-15`
- **Status:** Draft (Architecture & Formal Specification — Paired with [SPEC-14](./14-reth-exex-live-protection-and-onnx.md) & [ADR-030](../adr/030-reth-exex-live-simulation-and-state-indexing.md))
- **Schema Version:** `1.0.0` (Snapshot Format `PoolSnapshot::FORMAT_VERSION = 8`)
- **Owned Crates (Root Workspace — Reth-Free):** `crates/hpm-exex-core` (shared with `SPEC-14`), `crates/hpm-exex-indexer`, `crates/hpm-nitro-adapter` (shared with `SPEC-14`)
- **Isolated Reth Host Workspaces (`ADR-009` / `ADR-013`):** `integrations/hpm-reth-mainnet`, `integrations/hpm-reth-base`, `integrations/hpm-op-reth`
- **Upstream Dependencies:** `crates/hpm-domain`, `crates/hpm-kernel`, `crates/hpm-registry`, `crates/hpm-pool-state`, `crates/hpm-protocols`, `crates/hpm-sim`, `crates/hpm-indexer`, `crates/hpm-bridge`, `crates/hpm-rpc` (**ZERO reachability to `crates/hpm-exec` or any signing/custody crate per `INV-CLI-06`**)
- **Cross-Spec Interfaces:** [SPEC-03](./03-revm-and-fork-verification.md), [SPEC-05](./05-protocols-and-contracts.md), [SPEC-06](./06-convex-routing-and-indexing.md), [SPEC-07](./07-cross-chain-bridging.md), [SPEC-08](./08-erpc-and-data-layer.md), [SPEC-13](./13-desired-state-engine.md), [SPEC-14](./14-reth-exex-live-protection-and-onnx.md), [ADR-028](../adr/028-declarative-desired-state-model.md), [ADR-029](../adr/029-accounts-enforcement-approval-and-state.md), [ADR-030](../adr/030-reth-exex-live-simulation-and-state-indexing.md)

---

## 1. Executive Architecture, Design Goals & Non-Negotiable Invariants

### 1.1 Motivation & Architectural Scope

In RPC-only deployment mode ([SPEC-06](./06-convex-routing-and-indexing.md) §4, [SPEC-08](./08-erpc-and-data-layer.md) §3), `crates/hpm-indexer` maintains live pool state via periodic `eth_getLogs` polling and batched `Multicall3` RPC calls over local `erpc`. While this preserves zero-infrastructure portability across free public RPCs, polling introduces three structural limits under sub-second L2 block production (200 ms canonical blocks on Base post-Denim, 200 ms Flashblocks on Optimism, 250 ms blocks on Arbitrum One) and live adversarial protection ([SPEC-14](./14-reth-exex-live-protection-and-onnx.md)):

1. **Polling & Log-Filter Blind Spots:** Standard `eth_getLogs` only sees events emitted by *already-known* addresses or *already-known* `topic0` signatures. Non-emitting state mutations (direct storage writes, proxy implementation slot changes without events, silent factory-of-factory `CREATE`/`CREATE2` deployments, EIP-7702 delegation mutations, or internal calls through routers/aggregators/Safes) require expensive traces or separate scans.
2. **Network Round-Trip Hydration Tax:** Re-hydrating hundreds of touched pools, bridge liquidity buffers, lending reserve indices, and oracle answers via HTTP `Multicall3` consumes `40–120 ms` per pass — too slow for a `200 ms` Base block cadence or sub-50 ms hot exit route pre-computation.
3. **Fragmented Protocol Coverage:** Routing needs `PoolSnapshot` v8 (`14` `PoolKindTag` SoA partitions / `29` `SwapWireAbi` variants), cross-chain settlement needs live bridge liquidity/nonces/pauses (`SPEC-07` / `hpm-bridge`), and ExEx #1 Sentinel needs live lending health parameters, vault share rates, oracle heartbeats, and instant governance/proxy-upgrade alerts (`SPEC-14`).

**Reth ExEx #2 (`hpm-exex-indexer`)** solves all three by attaching directly to self-hosted execution nodes (`paradigmxyz/reth` on Ethereum Mainnet, `base/base` `base-reth-node` `v1.5.1+` on Base, `op-reth` on Optimism) — and sharing the identical Reth-free core engine with a standalone **Arbitrum Go Nitro sequencer-feed adapter (`crates/hpm-nitro-adapter`)** on Arbitrum One — to provide:

- **100% Direct + Deep-Call Coverage:** Combines (i) canonical **Receipt Event Logs**, (ii) Reth **`BundleState` Account/Storage/Bytecode Transitions** (every committed `SSTORE`, `CREATE`/`CREATE2`, `SELFDESTRUCT`/EIP-6780, and EIP-7702 code write at arbitrary call depth with zero re-execution), and (iii) **Selective Targeted `evm2` `HpmInspector` Deep-Call Replay** (`hpm_sim::Evm2ReplaySession`, `InspectorConfig::without_steps()`, `AccessListMode::Disabled`, `Version::memory_limit = 64 MiB`, bounded to `< 5%` of transactions) within strict `< 50 ms` L1/OP and `< 20 ms` Base Denim per-block latency budgets.
- **Universal State Discovery & Live Materialization:** Automatically discovers and materializes state across **all 29 HPM AMM wire ABIs (14 SoA curve families) + unknown/new pools**, **all 9 HPM bridges plus canonical rollup bridges & Wormhole**, and **extended protocol state** (lending markets, ERC-4626/Convex/Makina vaults, veAERO/sAERO staking, Chainlink/Pyth/Chronicle oracles, and governance/timelock/proxy-upgrade detectors).
- **Direct `PoolSnapshot` v8 Integration & Reorg-Proof Persistence:** Publishes invariant-validated, immutable `Arc<PoolSnapshot>` (`FORMAT_VERSION = 8`), `Arc<BridgeStateSnapshot>`, and `Arc<ProtocolStateSnapshot>` backed by a single-transaction `redb` reversible undo WAL and strict `ExExEvent::FinishedHeight` barrier ordering.
- **High-Priority Risk Signal Plumbing to ExEx #1:** Routes structural/admin security mutations (`E3032` proxy drift, `E3033` `SELFDESTRUCT`, `E3034` EIP-7702 delegation, timelocks, oracle anomalies, protocol/bridge pauses) on a dedicated high-priority IPC lane directly into ExEx #1 (`SPEC-14`).

### 1.2 Non-Negotiable HPM Engineering & Security Invariants

Every component of `SPEC-15` strictly obeys the repository constitution (`AGENTS.md`, `Cargo.toml`, `xtask`):

| Invariant | Enforcement Mechanism | `SPEC-15` Architectural Compliance |
| :--- | :--- | :--- |
| **Zero first-party `dyn` & `Any`** | `cargo run --locked -p xtask -- no-dyn` across `crates/hpm-*`, `bins/hpm-cli`, `examples/rust` | All core types in `crates/hpm-exex-core`, `crates/hpm-exex-indexer`, and `crates/hpm-nitro-adapter` use closed static enums (`ChainFeedEvent`, `CanonicalStateReader`, `SlotLayoutKind`, `DiscoveredEntityKind`, `ProtocolRiskKind`, `IndexerIpcEvent`). Reth's upstream `Box<dyn StateProvider + Send>` is strictly confined to thin translation shims inside isolated `integrations/hpm-reth-*` workspaces! |
| **Zero `unsafe`, zero panics, zero unchecked casts** | `[workspace.lints.rust] unsafe_code = "forbid"`, Clippy denies `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `as_conversions`, `await_holding_lock` | Zero `unsafe` anywhere in `crates/hpm-*`. Out-of-process `rkyv` snapshots are read via safe `PoolSnapshot::read_aligned_file` + `PoolSnapshot::access_archived` (`rkyv 0.8.18` `bytecheck`, zero `unsafe` `memmap2` UB). Zero locks held across `.await`; live snapshots published via lock-free `tokio::sync::watch` and `scc::HashMap`. |
| **Zero monetary floats** | Clippy `float_cmp = "deny"`, `lossy_float_literal = "deny"`, `#![deny(clippy::arithmetic_side_effects)]` | All reserve, balance, liquidity, fee-ppm, oracle deviation bps, rate-limit, and TVL calculations use checked `U256`/`I256`/`u128` and `hpm-kernel` verified integer math. |
| **Strict signer custody isolation (`INV-CLI-06`)** | `cargo run --locked -p xtask -- check-signer-isolation` | `hpm-exex-core`, `hpm-exex-indexer`, `hpm-nitro-adapter`, and all `integrations/hpm-reth-*` hosts are **strictly read-only observers** with **ZERO dependency reachability** to `crates/hpm-exec`, `alloy-signer-local`, or any keystore/signing crate. |
| **Self-hosted RPC/node data plane (`ADR-001` / `INV-CLI-04`)** | `cargo-deny`, Opengrep, K8s `--cni=calico` `NetworkPolicy` | Zero third-party indexers, subgraphs, Etherscan/Basescan, DefiLlama, Alchemy, Tenderly, or bridge explorer APIs. Local Reth/`base-reth-node`/`op-reth` MDBX, local Nitro feed relay (`:9642`), and local `erpc` (`SPEC-08`) are the sole permitted data planes. |
| **Isolated Reth Workspaces (`ADR-009` / `ADR-013`)** | Separate `Cargo.lock` per chain under `integrations/` | Reth crates NEVER enter root `Cargo.toml`: prevents duplicate `reth-mdbx-sys` `libmdbx` C symbol link collisions between `paradigmxyz/reth` and `base/base` and insulates HPM's pinned `evm2 =1.0.0` / `alloy-* =2.5.0` / `base-common-*@990694f` (with quarantined single-file `base_b20_fallback.rs` for Base B20) stack from upstream Reth crate churn. |
| **Zero hardcoded held-out addresses (`ADR-010`) & Public Docs Isolation** | `xtask check-heldout`, `xtask docs check` | Zero real user wallet addresses anywhere in `SPEC-15`, fixtures, or code; `apps/docs/` remains strictly untouched. |

### 1.3 End-to-End Architecture Diagram

```mermaid
flowchart TD
    subgraph Nodes["Self-Hosted Execution Nodes (ADR-001 / ADR-009 / ADR-013)"]
        RETH_L1["integrations/hpm-reth-mainnet (Ethereum L1 12s ExEx)"]
        RETH_BASE["integrations/hpm-reth-base (Base Denim 200ms ExEx)"]
        RETH_OP["integrations/hpm-op-reth (Optimism 2s ExEx + 200ms Flashblocks)"]
        NITRO_ARB["crates/hpm-nitro-adapter (Arbitrum One Go Nitro Feed + Local IPC)"]
    end

    RETH_L1 --> FEED["hpm-exex-core::ChainFeedEvent (CanonicalCommitted / Reorged / Reverted / PreconfDelta)"]
    RETH_BASE --> FEED
    RETH_OP --> FEED
    NITRO_ARB --> FEED

    subgraph ExEx2["crates/hpm-exex-indexer (Reth ExEx #2 Core — Zero dyn / Zero unsafe)"]
        FEED --> EXTRACT["3-Channel Signal Extractor"]
        EXTRACT --> CH1["Channel 1: Receipt Event Logs (Arbitrary Depth, Reverted Stripped)"]
        EXTRACT --> CH2["Channel 2: BundleState Account, Storage & Bytecode Diffs (Zero Re-Exec)"]
        EXTRACT --> CH3["Channel 3: Selective evm2 HpmInspector Deep-Call Replay (<5% Txs, 64 MiB Cap)"]

        CH1 --> DISC["Universal Discovery Engine"]
        CH2 --> DISC
        CH3 --> DISC

        DISC --> DISC_AMM["Exchanges: 29 Wire ABIs / 14 SoA + Unknown CREATE/CREATE2 Fingerprinting"]
        DISC --> DISC_BR["Bridges: OP/Arb Canonical + Across/CCTP/Stargate/CCIP/Everclear/Relay/Hyperlane/Wormhole"]
        DISC --> DISC_EXT["Extended State: Lending + ERC-4626/Convex/Makina + ve/sAERO + Oracles + Gov/Proxy"]

        DISC_AMM --> MAT["Hybrid State Materializer (Codehash-Pinned Slot Decoder + Local MDBX evm2 View)"]
        DISC_BR --> MAT
        DISC_EXT --> MAT

        MAT --> VAL["Fail-Closed Validation Gate (validate_invariants + E3032/E3033/E3034 + HOOK_SAFE)"]
        VAL --> WAL["Single-Txn Reversible Undo WAL (redb ACID) + Atomic rkyv Snapshot Write"]
        WAL --> BARRIER["ExExEvent::FinishedHeight Barrier (Strictly Post-fsync)"]
        WAL --> PUB["Zero-Copy Lock-Free Publisher (tokio::sync::watch + scc::HashMap + Unix Socket rkyv)"]
    end

    subgraph Consumers["Downstream HPM Consumers (Zero Private Keys in ExEx)"]
        PUB -->|"High-Priority Lane: ProtocolRiskSignal + WatchlistAck"| EXEX1["ExEx #1: hpm-exex-sentinel (SPEC-14)"]
        EXEX1 -.->|"SentinelWatchlistSync (watchlist_revision)"| EXTRACT
        PUB -->|"PoolSnapshot v8 (FORMAT_VERSION=8)"| ROUTE["hpm-routing (Pure Convex + Exact U256 Solver)"]
        PUB -->|"Pinned Block Observation + ProtocolStateSnapshot"| RUNTIME["hpm-runtime (Desired-State Engine / INV-DS-03)"]
        PUB -->|"BridgeStateSnapshot + Verified Correlation Events"| BRIDGE["hpm-bridge (ArrivalVerifier + TLA+ Saga Store)"]
        PUB -->|"Live Snapshot / Delta Stream (Local IPC / Internal gRPC)"| API["hpm-api (Axum / Utoipa SSE & WS :8787)"]
    end
```

### 1.4 Block Commit, Reorg Unwind & Risk-Alert Handoff Sequence

```mermaid
sequenceDiagram
    participant Node as "Reth / Base-Reth / OP-Reth (ExExManager)"
    participant Core as "hpm-exex-indexer (Single-Writer Chain Actor)"
    participant MDBX as "CanonicalStateReader (Local MDBX / Nitro IPC)"
    participant Store as "redb Undo WAL + Atomic rkyv Files"
    participant Sent as "ExEx #1: hpm-exex-sentinel (SPEC-14)"

    Note over Node,Sent: Happy Path — Canonical Block Commit
    Node->>Core: ExExNotification::ChainCommitted (blocks, BundleState, receipts)
    Core->>Core: Ch1 Logs + Ch2 BundleState Diffs (all depths, zero re-exec)
    opt Selective Trigger Fired (Non-emitting / Singleton / Watchlist Contention / Unknown CREATE2)
        Core->>MDBX: Load parent-block state (pre-tx via SimStateRead)
        Core->>Core: Ch3 Targeted Evm2ReplaySession + HpmInspector replay (strict tx & ms budget)
    end
    Core->>Core: Direct Slot Decode (pinned impl_codehash)
    opt Unpinned Codehash / Vyper Curve / Proxy Upgrade Fallback
        Core->>MDBX: In-process local Evm2ReplaySession::static_view_call (zero network RPC)
    end
    Core->>Core: PoolSnapshot::validate_invariants() + E3032/E3033/E3034 checks
    Core->>Store: Single ACID redb txn (blocks + deltas + aux + discovery/bridge/protocol undo + checkpoint)
    Core->>Store: Crash-atomic rkyv write (tmp -> sync_all -> rename -> parent dir sync_all)
    Core-->>Sent: High-Priority IPC: ProtocolRiskSignal (if proxy/pause/timelock/oracle anomaly)
    Core-->>Sent: IPC: SnapshotPublished (PublishedSnapshotHeader v8) + EntityDiscovered
    Core->>Node: ExExEvent::FinishedHeight(tip.num_hash())

    Note over Node,Sent: Reorg Path — ChainReorged (old, new)
    Node->>Core: ExExNotification::ChainReorged (old, new)
    Core->>Store: Read reverse undo records (old.tip ..= old.first)
    Core->>Store: Single ACID redb unwind txn (restore PoolSnapshot / Bridge / Protocol / Registry to common_ancestor)
    Core-->>Sent: IPC: EntityReorged (reverted_to_block, entity_keys)
    Note over Core,Node: NEVER emit FinishedHeight for reverted blocks!
    Core->>Core: Process new canonical chain (same pipeline as ChainCommitted)
    Core->>Store: Commit ACID redb txn + atomic rkyv for new tip
    Core-->>Sent: IPC: SnapshotPublished (new generation) + EntityDiscovered + ProtocolRiskSignal
    Core->>Node: ExExEvent::FinishedHeight(new.tip().num_hash())
```

---

## 2. Direct & Deep-Call Capture Model (Zero Missed Internal Mutations)

### 2.1 Formal Completeness Analysis of the 3-Channel Signal Extractor

A common failure mode of EVM indexers is assuming that transactions interact directly with pools, bridges, or lending contracts (`tx.to == target`) or that every state change emits a canonical ABI event. In modern DeFi, `> 75%` of volume routes through multi-hop aggregators (`UniversalRouter`, Aero.xyz `MetaRouter`, 1inch, Odos), smart accounts (Gnosis Safe `MultiSendCallOnly`, EIP-7702 delegates), flashloan callbacks, Weiroll VM scripts, and Makina `Caliber` vaults — nesting mutations `3–12` call frames deep.

Let $\sigma_{\text{pre}} \xrightarrow{B} \sigma_{\text{post}}$ denote the deterministic EVM state transition of canonical block $B = (T_0, \dots, T_{m-1})$ executed by the host node. Every committed execution frame $f$ at arbitrary call depth $d \in [0, 1024]$ can leave persistent observable effects in exactly three EVM state domains:

1. **Committed Event Logs (`Channel 1` — `ExecutionOutcome.receipts`):**
   - By Yellow Paper execution semantics, every `LOG0..LOG4` executed inside any non-reverted sub-frame at depth $d \ge 0$ is appended in exact execution order to the transaction receipt; logs from reverted sub-frames are discarded atomically by the EVM journal.
   - **Cost:** $O(|L(B)|)$ linear scan over already-executed receipt logs — **zero re-execution**.
   - **Coverage Gap Alone:** Misses any silent `SSTORE` (e.g., proxy upgrade without `Upgraded`, direct admin parameter overwrite, Curve/Balancer internal accounting change without event, token balance donation via `SELFDESTRUCT` or direct transfer, `CREATE`/`CREATE2` factory-of-factory deployments that emit no factory event, and EIP-7702 authorization list writes).

2. **Post-Execution State & Bytecode Transitions (`Channel 2` — `ExecutionOutcome.bundle: BundleState`):**
   - Reth's `ExecutionOutcome.bundle` exposes the exact consolidated post-block state delta across every transaction in $B$ with **zero re-execution**:
     - `bundle.state: HashMap<Address, BundleAccount>`: Every touched account with `original_info`, `info`, `status` (`Created`, `Changed`, `Destroyed`, `DestroyedChanged`, `DestroyedAgain`), and `storage: HashMap<U256, StorageSlot { previous_or_original_value, present_value }>`.
     - `bundle.contracts: HashMap<B256, Bytecode>`: Every newly deployed runtime bytecode keyed by `keccak256(code)` — capturing every committed `CREATE` and `CREATE2` at **any call depth**.
     - `bundle.reverts: Reverts`: Per-block exact pre-values for every mutated account and storage slot (used for fast undo journaling).
   - **Why `DELEGATECALL` Cannot Evade Channel 2:** Under EVM semantics, `DELEGATECALL(target_logic, ...)` executed by contract $P$ reads and writes storage slots in **$P$'s storage trie**, never `target_logic`'s. Therefore, every storage write executed through an EIP-1967 proxy, Beacon proxy, EIP-1167 clone, EIP-2535 Diamond facet, Compound `Unitroller`, or Aero `MetaRouter` library surfaces in `bundle.state[P].storage` directly under the proxy's address $P$!
   - **Soundness & Completeness Theorem (Persistent End-of-Block State):**
     $$\forall a \in \mathcal{A},\ \forall k \in \mathbb{B}_{32}:\quad \sigma_{\text{post}}[a].\text{storage}[k] \ne \sigma_{\text{pre}}[a].\text{storage}[k] \implies (a, k, \sigma_{\text{pre}}[a].\text{storage}[k], \sigma_{\text{post}}[a].\text{storage}[k]) \in \text{Channel 2}$$
     $$\forall a \in \mathcal{A}:\quad \sigma_{\text{post}}[a].\text{codehash} \ne \sigma_{\text{pre}}[a].\text{codehash} \implies (a, \text{info}_{\text{old}}, \text{info}_{\text{new}}, \text{code}) \in \text{Channel 2}$$
     Thus, **Channel 1 + Channel 2 achieves 100% completeness for all persistent on-chain state mutations and contract deployments at arbitrary call depth with zero EVM re-execution**.

3. **Selective Targeted `evm2` `HpmInspector` Deep-Call Replay (`Channel 3` — Bounded `< 5%` of Txs):**
   - Channel 2's net block diff intentionally collapses four *ephemeral / intra-block* phenomena. Channel 3 replays individual transactions using HPM's landed **`evm2 =1.0.0`** engine (`hpm_sim::Evm2ReplaySession`, `LayeredOverlayDb`, `CoWStateDelta`, `OpBaseEvmTypes`, quarantined single-file `base_b20_fallback.rs` for Base B20 precompiles, `HpmInspector` `InspectorConfig::without_steps()`, `AccessListMode::Disabled`, and `Version::memory_limit = 64 MiB` -> `SimError::ResourceBudgetExceeded`) over local MDBX parent-block state (`SimStateRead`) **strictly when one of five deterministic trigger predicates fires**:

| Trigger Variant (`Channel3TriggerReason`) | Exact Condition Firing Channel 3 | What Channel 3 Extracts Beyond Channels 1 & 2 | Hard Budget Guard |
| :--- | :--- | :--- | :--- |
| **`IntraBlockWatchlistContention`** | `>= 2` txs in block $B$ mutate the same `SentinelWatchlistSync`-protected pool/vault/lending contract and ExEx #1 requested per-tx attribution. | Exact per-tx intermediate slot deltas & execution ordering (`tx_index` attribution). | Max `8` contended txs/block. |
| **`TransientFlashAccounting`** | Tx touches a watched EIP-1153 singleton (`UniV4 PoolManager`, `Balancer V3 Vault`, `Ekubo Core`, `PancakeSwap Infinity`, `HpmPostConditionGuard` / landed `HpmPostConditionGuardV2` predicted CREATE2 `0xfbdDE09c03A02449384592A24C4E40D1DAB99698`, runtime codehash `0x21aac58892de87a30297c16112d4c94e3fc9cdffaf2987765fabdb4e066e5fd4`) AND Channel 1 logs alone are ambiguous (e.g., custom hook callback or non-standard unlock flow). | Inner `TLOAD`/`TSTORE` lock-callback sequence, hook `beforeSwap`/`afterSwap` return deltas, and exact inner token transfers. | Max `8` singleton txs/block. |
| **`SilentWatchedStorageMutation`** | Channel 2 reports a modified storage slot on a watched AMM, bridge, lending market, oracle, proxy, or Safe **with zero corresponding Channel 1 log** from that address in block $B$. | Exact offending `(tx_index, caller, bytecode_address, selector)` and inner call frame for silent proxy/admin tamper or direct reserve skew attribution. | Priority lane (always admitted first up to cap). |
| **`UnknownDeepFactoryCreate`** | Channel 2 reports a newly created contract (`AccountStatus::Created*`) matching a heuristic AMM/vault/bridge selector fingerprint **without** a recognized parent factory log in Channel 1. | `CREATE`/`CREATE2` caller address, salt, initcode constructor arguments, and parent factory-of-factory provenance. | Max `8` unknown deployments/block. |
| **`CustodyOrBridgeDeepWrapper`** | Tx touches a monitored holder custody account (Safe/Caliber/EOA) or watched bridge relayer via nested wrapper/aggregator and requires `SafeModuleFailure` (`bool(false)`) or inner relayer calldata inspection. | Full `CallFrame` tree (`CallFrameKind`, `bytecode_address`, `codehash`, `input`, `output`, `committed`) and `HpmInspector::safe_module_failures`. | Max `8` custody/bridge txs/block. |

- **Strict Budget Cap & Non-Stalling Fail-Safe:** Every block enforces `MAX_CH3_TXS_PER_BLOCK = 32` and `MAX_CH3_TIME_BUDGET_MS` (`15 ms` on Ethereum/Optimism/Arbitrum, `5 ms` on 200 ms Base Denim). If a hostile block triggers more than the cap (adversarial Channel-3 DoS), Channel 3 prioritizes `SilentWatchedStorageMutation` > `CustodyOrBridgeDeepWrapper` > `IntraBlockWatchlistContention` > `TransientFlashAccounting` > `UnknownDeepFactoryCreate`, sheds excess traces with warning `W9251` (`SelectiveTraceBudgetTrimmed`), and still produces **100% exact end-of-block state** via Channel 2 + local-MDBX view materialization!

### 2.2 Proxy, Clone, Diamond, Singleton & Wrapper Handling Matrix

Aligned 1:1 with `crates/hpm-registry/src/verify.rs` and [SPEC-05](./05-protocols-and-contracts.md) §2–§3, ExEx #2 handles every deployed EVM delegation pattern natively:

| Pattern | Detection Channel & Exact Fingerprint / Storage Slot | Resolution & Indexer Behavior | Risk Alert Emitted on Mutation |
| :--- | :--- | :--- | :--- |
| **EIP-1967 Transparent / UUPS Proxy** | **Ch2** storage diff on `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc` (`EIP1967_IMPLEMENTATION_SLOT`) or admin slot `0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103`; corroborated by **Ch1** `Upgraded(address)`. | Extract low 20 bytes as `new_impl`; read `new_impl` bytecode from `BundleState.contracts` or `MdbxLocal`; invalidate cached `SlotDecoderBinding` for proxy; run `E3033` `SELFDESTRUCT` scan on `new_impl`. | `ProtocolRiskKind::ProxyImplementationChanged` (`E3032`, `Critical`) |
| **EIP-1967 Beacon Proxy** | **Ch2** storage diff on `0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50` (`EIP1967_BEACON_SLOT`) on proxy OR any `SSTORE` on a tracked Beacon contract (`reverse_beacon_index: BTreeMap<Address, SmallVec<[Address; 8]>>`). | Re-query `beacon.implementation()` (`0x5c60da1b`) via local MDBX `Evm2ReplaySession::static_view_call`; verify beacon & new impl bytecode; fan out invalidation to all dependent child proxies in $O(k)$. | `ProtocolRiskKind::BeaconImplementationChanged` (`E3032`, `Critical`) |
| **EIP-1167 Minimal Clone & CWIA** | **Ch2** `BundleState.contracts` exact 45-byte check (`363d3d373d3d3d363d73<20B>5af43d82803e903d91602b57fd5bf3` via `extract_eip1167_clone_target`) + Solady/ClonesWithImmutableArgs prefix scan. | Deduplicate implementation verification in `VERIFIED_CODEHASHES_TABLE` (`0` repeated scans for Aero/Aerodrome/Velodrome Slipstream CL pools & gauges); attach `clone_of` provenance; watch implementation for `SELFDESTRUCT`. | `ProtocolRiskKind::MetamorphicOrSelfdestructDetected` (`E3033`) if impl compromised |
| **EIP-2535 Diamond Proxy** | **Ch1** `DiamondCut(FacetCut[],address,bytes)` + **Ch2** storage diffs on watched Diamond (`PendleRouterV4` `0x8888...8F946`, etc.). | Query local MDBX `facetAddress(bytes4)` (`0xcdffacc6`) for every pinned selector in `DiamondFacetPin` and added/replaced selectors; verify every facet codehash. | `ProtocolRiskKind::DiamondFacetCut` (`E3032`, `Critical`) |
| **Compound `Unitroller` & `MErc20Delegator`** | **Ch2** slot `2` (`COMPOUND_UNITROLLER_IMPL_SLOT`) diff on `Unitroller` + **Ch1** `NewImplementation(old,new)`; local MDBX `comptrollerImplementation()` (`0xbb82aa5e`) / `implementation()` (`0x5c60da1b`) cross-check. | Verify slot 2 matches `comptrollerImplementation()`; re-verify impl bytecode; invalidate cached lending slot layout. | `ProtocolRiskKind::ProxyImplementationChanged` (`E3032`, `Critical`) |
| **Gnosis Safe (`SafeProxy`)** | **Ch2** slot `0` (Safe singleton mastercopy) + guard slot `0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8` + fallback handler slot `0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5`; **Ch1** `EnabledModule`/`DisabledModule`/`ChangedGuard`/`AddedOwner`. | Track owner set, threshold, guard, and modules for monitored custody Safes (`ADR-029` `E7106` drift check). | `ProtocolRiskKind::ProxyImplementationChanged` / `GovernanceTimelockEvent` (`High`/`Critical`) |
| **EIP-7702 Delegated EOA** | **Ch2** `BundleAccount.info.code_hash` change where bytecode is exact 23 bytes `0xef0100 || <20B-delegate>` (`extract_eip7702_delegate`). | Record active delegate; reject if unpinned (`E3034` / `E7107`). | `ProtocolRiskKind::UnexpectedEip7702Delegation` (`E3034`, `Critical`) |
| **Base B20 Native Precompiles** | **Ch2** single-byte `0xef` (`NATIVE_PRECOMPILE_CODEHASH = 0x309b8896...`) at `PrecompileClass::B20` (`0xb2` + 9 zero bytes + `0x00\|0x01`). | Recognize as native Base token precompile (`ProxyKind::NativePrecompile`), never misclassify as malformed/empty code. | Network-upgrade pin check only |

**Singleton Pool Managers (`SINGLETON_GROUP_*` `1..=6` in `crates/hpm-protocols/src/amm_registry.rs`):**
- **`SINGLETON_GROUP_UNIV4 (1)` (`Uniswap v4 PoolManager`) & `SINGLETON_GROUP_PANCAKE_INFINITY (6)` (`CLPoolManager` / `BinPoolManager`):** Maintain reverse slot index `BTreeMap<B256 /* base_state_slot */, PoolId>` plus `PoolId -> UniV4PoolKey` / `PancakeInfinityPoolKey`. Channel 1 `Initialize` registers new `PoolId`s and inserts `keccak256(abi.encode(poolId, uint256(6)))` into the reverse slot index; Channel 1 `Swap`/`ModifyLiquidity`/`Donate` + Channel 2 slot diffs immediately update `UniV4SoA` or `DiscreteBinSoA` without scanning unrelated pools!
- **`SINGLETON_GROUP_BALANCER_V2 (2)` & `SINGLETON_GROUP_BALANCER_V3 (3)`:** Track `PoolRegistered` (V2 `0xBA122222...`) and `PoolInitialized` (V3 `0xbA133333...`), automatically discovering V3 ERC-4626 buffers (`tokenType >= 1`) and Gyroscope V3 pools (disambiguating via `getECLPParams`/`getSqrtParameters`/`getRoot3Alpha` selector check matching `hpm-indexer`).
- **`SINGLETON_GROUP_AMBIENT (4)` (`CrocSwapDex`) & `SINGLETON_GROUP_EKUBO (5)` (`Core`):** Index `PoolInit` / `PoolInitialized` / `PositionUpdated` / packed swap events, pairing Channel 2 slot invalidation with local-MDBX `CrocQuery` (`0xCA00926b...`) / Ekubo `Core` view hydration.

**Nested Routers, Aggregators, Safes & Weiroll:** Because Channels 1 and 2 observe leaf contract logs and storage writes directly regardless of call depth, swaps routed through `UniversalRouter`, Aero `MetaRouter` (and its 7 `DELEGATECALL` libraries), 1inch `AggregationRouterV6`, Odos, Safe `MultiSendCallOnly`, Weiroll VM, or Makina `Caliber` require **zero router-specific calldata parsers** for state indexing.

---

## 3. Universal Discovery Engine

### 3.1 Exchanges — All 29 HPM Wire ABIs / 14 `PoolKindTag` Partitions + Unknown/New Pools

ExEx #2 composes the exact canonical venue table from `hpm_indexer::composed_venues_for_chain(&registry, chain)` — uniting manifest-pinned factories (`contracts/manifest.toml`) with all **29 live-RPC-verified AMM protocols** (`hpm_protocols::amm_registry::AMM_VENUES`, `33` `DiscoveryAdapterKind` variants, `14` `PoolKindTag` SoA partitions, `29` `SwapWireAbi` variants) — and extends it with a live **2-Tier Discovery Pipeline**:

#### Tier 1 — Verified Factory, Registry & Singleton Event Listeners (Sub-Millisecond, Zero Misses)

Every block inspects Channel 1 logs against the full set of `factory_creation_topic0s()` plus dynamic registry-expansion events:

| Pool Partition (`PoolKindTag`) | Covered Protocol Families (`SwapWireAbi`) | Live Creation / Registry Events Watched | Dynamic Child-Factory Expansion |
| :--- | :--- | :--- | :--- |
| **`UniV2`** (`0`) | Uniswap v2, SushiSwap v2, PancakeSwap v2, Camelot v2, BaseSwap v2, AlienBase v2, SwapBased v2, Fraxswap TWAMM (`UniV2`) | `PairCreated(address,address,address,uint256)` | Static manifest + `amm_registry` factories |
| **`AeroV2`** (`1`) | Aero.xyz MetaDEX v2, Aerodrome v2, Velodrome v2, Ramses v1, Equalizer (`SolidlyV2`, `AeroMetaRouter`) | `PoolCreated(address,address,bool,address,uint256)` + `FactoryRegistry.Approve(address,address,address)` | **Dynamic:** new child factories approved in `FactoryRegistry` (`0x7b2A2c12...` Aero.xyz, `0x5C3F18F0...` Aerodrome) are auto-watched from the very next block! |
| **`UniV3`** (`2`) | Uniswap v3, PancakeSwap v3, SushiSwap v3, AlienBase v3, BaseSwap v3, SwapBased v3, Ramses CL, Algebra/Camelot v3, KyberSwap Elastic, Ambient, Ekubo (`UniV3Router02`, `UniV3RouterV1`, `AlgebraV3`, `AmbientCroc`, `EkuboCore`) | `PoolCreated(address,address,uint24,int24,address)`, Algebra `Pool(address,address,address)`, Ambient `PoolInit`, Ekubo `PoolInitialized` | Dynamic `FeeAmountEnabled` / `TickSpacingEnabled` tracking |
| **`AeroCl`** (`3`) | Aero.xyz Slipstream CL, Aerodrome Slipstream v1/v2, Velodrome Slipstream (`SlipstreamCl`, `AeroMetaRouter`) | `PoolCreated(address,address,int24,address)` + `FactoryRegistry.Approve` + `DynamicSwapFeeHook` config updates | Auto-verifies EIP-1167 clone target against `cl_pool_impl` (`0x1642634C...` Aero.xyz) |
| **`UniV4`** (`4`) | Uniswap v4, PancakeSwap Infinity CL (`UniV4Singleton`, `PancakeInfinity`) | `Initialize(bytes32,address,address,uint24,int24,address,uint160,int24)` + Infinity CL `Initialize` | Computes `PoolId = keccak256(abi.encode(PoolKey))`, classifies `HookPolicy`, binds `POOLS_SLOT` reverse index |
| **`CurveNg`** (`5`) & **`CurveCrypto`** (`9`) | Curve v1, StableSwap-NG, MetaPool, TwoCrypto-NG, TriCrypto-NG, PancakeSwap StableSwap, Spectra v2 (`CurveV1Int128`, `CurveV2Uint256`, `CurveNgReceiver`, `CurveCryptoReceiver`, `CurveUnderlying`) | `PlainPoolDeployed`, `MetaPoolDeployed`, `TwocryptoPoolDeployed`, `TricryptoPoolDeployed`, `AddressModified` on `AddressProviderNG` (`0x5ffe7FB8...`) | **Dynamic:** watches `AddressProviderNG` & `MetaRegistry` registrations to auto-watch newly added Curve factories! |
| **`Balancer`** (`6`) & **`GyroElliptic`** (`10`) | Balancer v2/v3 Weighted, ComposableStable, StableSurge, ReClamm, CoW AMM, Gyroscope 2-CLP/3-CLP/E-CLP (`BalancerV2Vault`, `BalancerV3Router`, `CowAmmPool`) | V2 `PoolRegistered`, V3 `PoolInitialized`, `BCoWFactory.LOG_NEW_POOL`, Gyro `PoolCreated` | Auto-disambiguates Gyro V3 via `getECLPParams`/`getSqrtParameters`/`getRoot3Alpha`; auto-discovers V3 ERC-4626 buffers (`tokenType >= 1`) |
| **`Pendle`** (`7`) | Pendle v3/v4 Logit AMM (`PendleV4`) | `CreateNewMarket(address,address,int256,int256,uint256)` | Reads `(SY, PT, YT)` & `expiry` via local MDBX; marks expired markets post-maturity (`now >= expiry`) |
| **`Erc4626`** (`8`) | MetaMorpho, sUSDS, sUSDe, Yearn v3, Fluid fTokens, Spark sDAI, LSTs (wstETH/rETH/cbETH/weETH), Balancer V3 buffers, Convex `Booster`/`CrvDepositor` (`Erc4626Vault`, `ConvexBooster`) | Convex `PoolAdded`, MetaMorpho `CreateMetaMorpho`, Yearn `NewVault`, Balancer V3 buffer registration | Links Convex `Booster` Curve-LP wrappers to underlying Curve pools via `MetaRegistry` |
| **`DiscreteBin`** (`11`) | Trader Joe / LFJ Liquidity Book v2.1/v2.2, Maverick v1/v2, PancakeSwap Infinity Bin (`LiquidityBook`, `MaverickV2`, `PancakeInfinityBin`) | `LBPairCreated`, Maverick `PoolCreated`, Infinity Bin `Initialize` | Hydrates `±32` active bins (`DEFAULT_ACTIVE_BIN_WINDOW`) directly from local MDBX |
| **`ProactivePmm`** (`12`) | DODO v2 DVM/DPP/DSP, WOOFi v2 sPMM (`DodoProxy`, `WooFiRouter`) | `NewDVM`, `NewDPP`, `NewDSP`, `WooPPV2` pool/oracle updates | Tracks Wooracle price/spread/coeff slots alongside `WooPPV2` reserves |
| **`ShiftedCp`** (`13`) | Instadapp Fluid DEX, KyberSwap Classic DMM, SmarDex, Bancor v3, Bancor Carbon DeFi (`FluidDex`, `ShiftedDirect`) | `DexDeployed`, `PairCreated`, `StrategyCreated`/`StrategyUpdated`, `PoolCreated` | Captures Fluid dual curves, SmarDex fictitious reserves, Carbon orders (`PoolSnapshot` v8 columns) |

#### Tier 2 — Deep `CREATE`/`CREATE2` Bytecode Fingerprinting & Selector Probing (Unknown / New Pools)

Whenever `BundleState` reports ANY newly deployed account (`AccountStatus::Created*`) not already claimed by Tier 1, ExEx #2 runs a deterministic, zero-network-RPC 4-stage classifier (capped at `MAX_UNKNOWN_PROBES_PER_BLOCK = 16`):

1. **Exact Codehash & Clone Deduplication ($O(1)$):** Lookup `keccak256(runtime_code)` (or extracted EIP-1167 clone target codehash) against `KNOWN_POOL_CODEHASHES` and `VERIFIED_CODEHASHES_TABLE`. An exact match classifies the contract in `< 1 µs`.
2. **Static Bytecode Selector Dispatch Fingerprint (`SelectorFingerprint(u128)`):** Single linear pass over executable opcodes (reusing the same `PUSH1..PUSH32` + Solidity CBOR metadata stripper as `hpm_registry::scan_evm_bytecode_for_selfdestruct`) extracting all `PUSH4 <sel> ... EQ` function selectors into a bitmask:
   - **Constant-Product Pair:** `{0x0902f1ac getReserves(), 0x0dfe1681 token0(), 0xd21220a7 token1(), 0x022c0d9f swap(...)}` (plus `0x22be3de1 stable()` -> Solidly v2).
   - **CLMM Pool:** `{0x3850c7bd slot0(), 0x1a686502 liquidity(), 0xd0c93a7c tickSpacing(), 0xf30dba93 ticks(int24), 0x5339c296 tickBitmap(int16)}`.
   - **ERC-4626 Vault:** `{0x38d52e0f asset(), 0x01e1d114 totalAssets(), 0x07a2d13a convertToAssets(uint256), 0xef8b30f7 previewDeposit(uint256), 0x4cdad506 previewRedeem(uint256)}`.
   - **Curve-Compatible Pool:** `{0xc6610657 coins(uint256), 0x4903b0d1 balances(uint256), 0xf446c1d0 A()}` + `exchange`/`get_dy` selector family.
   - **Discrete-Bin Pool:** `{getActiveId(), getBinStep(), getBin(uint24)}`.
3. **Local-MDBX Bounded `STATICCALL` Probe (`gas_limit = 200_000`):** Execute read-only view probes in-process against local post-block MDBX state to verify return ABI shapes, non-zero tokens, valid ERC-20 `decimals()`, and non-reverting reserve/price reads.
4. **Fail-Closed Safety & Trust-Tier Gating (`E3033` / `E3034` / `HOOK_SAFE`):**
   - **Metamorphic / `SELFDESTRUCT` Scan (`E3033`):** Every newly discovered pool AND its resolved proxy/clone implementation MUST pass `hpm_registry::scan_evm_bytecode_for_selfdestruct`. Any hit is rejected fail-closed, recorded in `rejected_pools`, and emits `ProtocolRiskKind::MetamorphicOrSelfdestructDetected`.
   - **EIP-7702 Guard (`E3034`):** Reject any 23-byte `0xef0100` designator masquerading as a pool/vault contract.
   - **Hook Policy Classification (`HOOK_SAFE`):** For Uniswap v4 and PancakeSwap Infinity pools, extract hook permission flags and match against `allowlisted_v4_hooks`:
     - `hooks == Address::ZERO` -> `HookPolicy::Hookless` (`PoolFlags::HOOK_SAFE` set).
     - `hooks ∈ allowlisted_v4_hooks` -> `HookPolicy::AllowlistedDeterministic` (`PoolFlags::HOOK_SAFE` set, `dynamic_lp_fee_ppm` + `fee_cap_ppm` validated via `FeeCaps::check_cap`).
     - Any unknown non-zero hook -> `HookPolicy::Denied` (`PoolFlags::HOOK_SAFE` **cleared**, excluded from `hook_safe_pools` RoaringBitmap fail-closed!).
   - **Anti-Honeypot Trust Isolation (`DiscoveryTrustTier`):**
     - `ManifestPinned`: Factory/contract bytecode-pinned in `contracts/manifest.toml` (eligible for `active_pools` and schema-2.0.0 desired-state routing once venue eligibility & fee cap pass).
     - `RegistryVerified`: Factory in `hpm_protocols::amm_registry::AMM_VENUES` (eligible for `active_pools` after clean bytecode + non-zero liquidity + fee-cap verification).
     - `UnverifiedHeuristic`: Discovered via Tier-2 bytecode fingerprinting from an unknown deployer/factory. Persisted in `EXEX_DISCOVERED_ENTITIES_TABLE` and exposed to analytics/operator discovery (`hpm index` / `hpm-api`), **NEVER admitted into `PoolBitmaps::active_pools` for automated execution** until explicitly pinned or allowlisted (preventing fake-pool / malicious-token poisoning of `hpm-routing`!).

### 3.2 Bridges & Cross-Chain State (`BridgeStateSnapshot`)

Aligned 1:1 with [SPEC-07](./07-cross-chain-bridging.md) and `crates/hpm-bridge/` (`adapters.rs`, `abi.rs`, `verifier.rs`, `saga.rs`), ExEx #2 indexes BOTH **canonical rollup bridges** and **liquidity/intent/messaging bridges** into an immutable, reorg-reversible `BridgeStateSnapshot`:

| Bridge Protocol | Watched Contracts (Verified Manifest / Predeploys) | Tracked Events (Ch1) & Storage Slots (Ch2) | Materialized Live State (`BridgeCorridorState` & `InFlightBridgeMessage`) |
| :--- | :--- | :--- | :--- |
| **Canonical OP Stack (`NativeOpStack`)** | L1 `OptimismPortal` / `OptimismPortal2`, `L1CrossDomainMessenger`, `L1StandardBridge` (Base L1 `0x3154Cf16...`), `DisputeGameFactory`; L2 `L2ToL1MessagePasser` (`0x4200...0016`), `L2CrossDomainMessenger` (`0x4200...0007`), `L2StandardBridge` (`0x4200...0010`) | `TransactionDeposited`, `MessagePassed`, `WithdrawalProven`, `WithdrawalProvenExtension1`, `WithdrawalFinalized`, `DisputeGameCreated`, `ETHBridgeInitiated`/`Finalized`, `ERC20BridgeInitiated`/`Finalized`, `RelayedMessage`, `FailedRelayedMessage`, `Paused` | Pending L2->L1 withdrawal hashes + `proven_timestamp` + exact `7-day` (`604_800s`) challenge-window expiry, fault-proof dispute-game status, `successfulMessages` bitmap, bridge escrow balances, emergency pause flag -> feeds `OpStackMessageHash` to `ArrivalVerifier`! |
| **OP Superchain (`SuperchainErc20`)** | L2 `SuperchainTokenBridge` (`0x4200...0028`), `L2ToL2CrossDomainMessenger` (`0x4200...0023`) | `SendERC20`, `RelayERC20`, `SentMessage`, `RelayedMessage` | In-flight `SuperchainMessageHash`, destination relay status, Superchain interop pause state. |
| **Canonical Arbitrum (`ArbitrumCanonical`)** | L1 `DelayedInbox`, `Bridge`, `Outbox`, `RollupCore`, `L1GatewayRouter`; L2 `ArbSys` (`0x0000...0064`), `L2GatewayRouter` | L1 `MessageDelivered`, `NodeCreated`, `NodeConfirmed`, `OutBoxTransactionExecuted`; L2 `L2ToL1Tx` | L2->L1 merkle leaf index, assertion confirmation status, 7-day challenge window countdown, gateway escrow liquidity & pause flags. |
| **Across v3 (`AcrossV3`)** | L1 `HubPool`; per-chain `SpokePool` (ETH `0x5c7BCd6E...`, Base `0x09aea4b2...`, OP, Arb) | `V3FundsDeposited`, `FilledV3Relay`, `RequestedSlowFill`, `ExecutedRelayerRefundRoot`, `RootBundleProposed`/`Executed`/`Disputed`, `PausedDeposits`/`PausedFills` | Live SpokePool & HubPool token liquidity, utilization-derived fee parameters, in-flight `(originChainId, depositId)` (`AcrossDepositId`) fill/refund state, `fillDeadline`, dispute/pause risk flags. |
| **Circle CCTP v2 (`CctpV2`)** | `TokenMessengerV2` (`0x28b5a0e9...`), `MessageTransmitterV2` (`0x81D40F21...`) across ETH/Base/OP/Arb | `DepositForBurn`, `MessageSent`, `MessageReceived`, `MintAndWithdraw`, `MaxBurnAmountPerMessageSet`, `Paused`/`Unpaused` + `usedNonces[nonce]` slot transitions | Per-message `maxBurnAmountPerMessage`, fast-transfer fee caps, `usedNonces` consumption (`CctpMessageNonce`), pause state. Strictly preserves `SPEC-07 §1.4` irreversible-burn semantics (never fabricates source refund!). |
| **Stargate v2 (`StargateV2`) & LayerZero v2** | `StargatePool` (ETH USDC `0xc0263958...`, Base USDC `0x27a16dc7...`), `EndpointV2` (`0x1a440760...`) | `OFTSent`, `OFTReceived`, `CreditSent`, `CreditsReceived`, `PacketSent`, `PacketVerified`, `PacketDelivered`, `FeeLibSet` | Destination pool `tvlSD` / available liquidity credit, dynamic equilibrium fee parameters, DVN verification progress, `StargateGuid` delivery state, stuck-nonce alerts. |
| **Chainlink CCIP (`ChainlinkCcip`)** | `Router` (ETH `0x80226fc0...`, Base `0x881e3A65...`), OnRamp, OffRamp, `TokenPool`, ARM Proxy | `CCIPSendRequested`, `ExecutionStateChanged` (v1.5 & v1.6 topics), `ConfigChanged` (rate limiter), `Cursed`/`Uncursed` (ARM) | Live token-bucket rate-limit state (`tokens`, `capacity`, `rate` per corridor), `CcipMessageId` execution state (`Untouched`/`InProgress`/`Success`/`Failure`), ARM anomaly/curse alerts! |
| **Everclear (`Everclear`)** | `EverclearSpoke` (`0xa05A3380...`) | `IntentAdded`, `IntentFilled`, `IntentSettled`, `IntentExpired`, `Paused` | In-flight `EverclearIntentId`, `ttl` countdown, settlement epoch status, solver liquidity/discount telemetry. |
| **Relay (`Relay`)** | `RelayRouter` (`0xF5042e6f...`) / Depository | `RelaySolverCallExecuted` (v2 & v3), native transfer logs | `RelayRequestId` fulfillment status, solver fill latency, pause state. |
| **Hyperlane (`Hyperlane`)** | Chain `Mailbox`, allowlisted `HypCollateral`/`HypSynthetic` Warp Routes | `DispatchId`, `ProcessId`, `SentTransferRemote`, `ReceivedTransferRemote`, `IsmSet` | `HyperlaneMessageId` delivery (`delivered[id]`), Warp Route collateral balances, **instant `BridgeRiskStateChanged` if ISM address changes!** |
| **Wormhole (`WormholeExtended`)** | Core Bridge, TokenBridge, NTT (`NativeTokenTransfer`) Managers | `LogMessagePublished`, `TransferSent`, `TransferRedeemed`, `InboundQueued`, `GuardianSetAdded`, `Paused` | NTT inbound/outbound rate-limit buckets, queued transfers awaiting rate-limit release, guardian-set upgrades, pause flags. |

- **Zero Weakening of `SPEC-07` Settlement Safety:** ExEx #2 supplies low-latency canonical bridge events and live corridor state to `hpm-bridge` and `hpm-flow` (enabling accurate min-cost flow sizing in `SPEC-07 §6.1` without stale liquidity assumptions). However, destination credit release inside `CrossChainSagaStore` STILL enforces the TLA+-verified `ConfirmationPolicy` (`SafeWithDepth` / `Finalized`) and global single-transaction `receipt_res` CAS — an unfinalized ExEx block transitions a saga only to `DestObservedUnfinalized` and rolls back cleanly to `SourceConfirmed` on `ChainReorged`/`ChainReverted`!

### 3.3 Extended Protocol State (`ProtocolStateSnapshot`)

To power real-time position valuation, health-factor monitoring, auto-compounding (`SPEC-12`), desired-state observation (`SPEC-13`), and sub-second exploit defense (`SPEC-14`), ExEx #2 indexes five extended protocol verticals:

1. **Lending Markets (`LendingMarketState`):**
   - **Aave v3 / SparkLend / Seamless:** Tracks every reserve's `liquidityIndex`, `currentLiquidityRate`, `variableBorrowIndex`, `currentVariableBorrowRate`, `lastUpdateTimestamp`, and decoded `ReserveConfigurationMap` bitfields (`ltv_bps`, `liquidation_threshold_bps`, `liquidation_bonus_bps`, `supply_cap`, `borrow_cap`, `is_active`, `is_frozen`, `is_paused`, `borrowing_enabled`) updated on `ReserveDataUpdated` / `Supply` / `Withdraw` / `Borrow` / `Repay` / `LiquidationCall` / `PoolConfigurator` events + Channel 2 `_reserves` slot diffs.
   - **Aave v4:** Tracks Liquidity `Hub` total drawn/premium liquidity, per-`Spoke` supply/borrow caps, risk premium slopes, and `PositionManager` collateral factor changes.
   - **Morpho Blue:** Directly decodes `Morpho.sol` slot `3` (`mapping(Id => Market)`) from Channel 2 `BundleState` diffs (`totalSupplyAssets`, `totalSupplyShares`, `totalBorrowAssets`, `totalBorrowShares`, `lastUpdate`, `fee`) for zero-latency utilization & rate tracking across every isolated market!
   - **Compound v3 (`Comet`):** Tracks `baseSupplyIndex`, `baseBorrowIndex`, `totalSupplyBase`, `totalBorrowBase`, per-collateral `totalsCollateral`, and all 5 pause bits (`supplyPaused`, `transferPaused`, `withdrawPaused`, `absorbPaused`, `buyPaused`).
   - **Euler v2 (EVK + EVC) & Compound v2 / Moonwell Core:** Tracks `EVault` cash/borrows/supplyCap/borrowCap/LTVs, EVC account controllers, and Moonwell `Comptroller` collateral factors + `mintGuardianPaused`/`borrowGuardianPaused` flags + `mToken` exchange rates.
2. **ERC-4626, Convex & Makina Vaults (`VaultProtocolState`):**
   - Tracks `totalAssets`, `totalSupply`, exact `U256` share price (`assets_per_wad_share`), `maxDeposit`, `maxRedeem`, entry/exit fees, withdrawal queue backlog & `finalizationDelay` (Makina `Machine`/`Redeemer` queued exits, Yearn v3, MetaMorpho queues), share caps (`E6103`), and pause/recovery flags (`VaultPauseState`).
   - Any sudden single-block share-price drop exceeding configured `vault_share_drop_bps` emits `ProtocolRiskSignal` immediately!
3. **Staking, Vote-Escrow & Gauges (`StakingGaugeState`):**
   - **Aero.xyz Post-Merger (`SPEC-05 §4.2a`):** Watches `sAERO` escrow (`0xBF7977E1...`), root `Voter` (`0x49d7d4f1...`), `LeafVoter` (`0x382409fa...`), and `FactoryRegistry` (`0x7b2A2c12...`) for epoch flips, `allocationCooldown`, `maxGauges`, `chainStatus`, per-gauge activation/kill (`GaugeCreated`/`GaugeKilled`), emission caps, and `gaugeToRewards` updates.
   - **Legacy Aerodrome/Velodrome, Convex/Aura & LSTs:** Tracks `veAERO`/`veVELO` total locked supply, Convex `BaseRewardPool` reward rates, and Lido `wstETH` (`getPooledEthByShares`) / RocketPool `rETH` / Ether.fi `weETH` exchange rates.
4. **Price Oracles (`OracleFeedState`):**
   - **Chainlink (`AggregatorV3Interface` / OCR2):** Watches `AnswerUpdated(int256 current, uint256 roundId, uint256 updatedAt)` + latest transmission storage slot -> records exact `answer: I256`, `decimals: u8`, `round_id`, `updated_at`, `heartbeat_secs`, `min_answer`, `max_answer`.
   - **Pyth (`IPyth`):** Watches `PriceFeedUpdate(bytes32 id, uint64 publishTime, int64 price, uint64 conf)` -> computes integer confidence ratio `conf_bps = mul_div_ceil(conf, 10_000, |price|)`.
   - **Chronicle (`IChronicle`):** Watches `OpPoked` / packed `(uint128 val, uint128 age)` slot.
   - **AMMs / Venue TWAPs:** Indexes `slot0` oracle observation ring updates on watched CLMM pools so TWAP deviation checks (`ROUTE-002`) run locally in microseconds.
   - **Anomaly Trigger:** If `|new_answer - old_answer| / old_answer` (in exact `U256` bps) exceeds `oracle_jump_alert_bps`, or `block.timestamp - updated_at > heartbeat_secs`, or `answer <= min_answer || answer >= max_answer` (circuit breaker hit!), ExEx #2 immediately emits `ProtocolRiskKind::OracleAnomaly` to ExEx #1!
5. **Governance, Timelock & Admin Security Detectors (`GovernanceSecurityState`):**
   - Watches all registered protocol admin/timelock/Safe/proxy contracts for:
     - OpenZeppelin `TimelockController` (`CallScheduled`, `CallExecuted`, `Cancelled`, `MinDelayChange`)
     - Compound-style `Timelock` (`QueueTransaction`, `ExecuteTransaction`, `CancelTransaction`)
     - `AccessControl` (`RoleGranted`, `RoleRevoked` for `DEFAULT_ADMIN_ROLE` / `UPGRADER_ROLE` / `PAUSER_ROLE`)
     - Protocol emergency `Paused(address)` / `Unpaused(address)` / `EmergencyShutdown` / cap-to-zero mutations
     - Proxy/Beacon/Diamond/Unitroller/Safe slot mutations (Section 2.2)
   - Every detected governance/admin mutation persists to `redb` (reorg-reversible) AND fires a `ProtocolRiskSignal` over the dedicated high-priority IPC lane to ExEx #1 (`SPEC-14`), enabling proactive de-risking *during* the timelock countdown before execution!

---

## 4. Storage-Slot Direct Materialization & Exact `hpm-pool-state` / `hpm-indexer` Integration

### 4.1 Hybrid Two-Tier Materializer (Codehash-Pinned Direct Slot Decoder + Local-MDBX `evm2` View Fallback)

Hardcoding EVM storage slot numbers blindly across upgradeable proxies or heterogeneous Solidity/Vyper forks is a classic source of silent state corruption. `hpm-exex-indexer` eliminates that hazard with a strict **Codehash-Pinned Two-Tier Materializer**:

- **Tier A — Direct `BundleState` Slot Decoder (`< 2 µs` per pool, zero EVM execution):**
  - Invoked **ONLY** when `(contract_address, verified_impl_codehash)` binds to a known variant of the closed enum `SlotLayoutKind`.
  - Reads the post-block slot value directly from `BundleState.state[addr].storage[slot].present_value` (or `MdbxLocal` for unchanged companion slots).
  - **Self-Verifying Ground-Truth Cross-Check (`E9201`):** On first registration of any `(chain, impl_codehash)` binding — and deterministically every `1,000` blocks on a sampled pool per binding — ExEx #2 executes the equivalent Tier B local-MDBX view call and asserts **0-wei exact equality**. Any discrepancy emits `E9201` (`SlotDecoderDriftDetected`), permanently disables Tier A for that `impl_codehash`, and fails over seamlessly to Tier B!
- **Tier B — In-Process Local-MDBX `evm2` View Materializer (`20–80 µs` per pool, zero network RPC):**
  - Invoked automatically for (a) unpinned/unknown forks, (b) newly upgraded proxy implementations, (c) heterogeneous Vyper/dynamic-layout contracts (Curve legacy/metapools, custom hooks, complex lending rate models), and (d) any binding flagged by `E9201`.
  - Executes the exact clean-room `alloy-sol-types` ABI calls already defined in `crates/hpm-protocols/src/abi.rs` and `crates/hpm-indexer/src/abi_ext.rs` directly inside a warm in-process `hpm_sim::Evm2ReplaySession::static_view_call` (`evm2 =1.0.0`, `Evm::call_tx`, `LOG_COLLECTION` off, zero Base L1/operator fees, transparent Base B20 read fallback via quarantined `base_b20_fallback.rs`, `Version::memory_limit = 64 MiB`) backed by `CanonicalStateReader::MdbxLocal` (`SimStateRead`, pinned strictly to the committed block's state — zero HTTP, zero JSON-RPC, zero torn reads!).

#### Verified Direct Storage-Slot Decoding Table (Tier A Fast Paths vs Tier B Fallback)

| Protocol Family | `SlotLayoutKind` | Exact Verified Storage Slot & Bit Layout (Pinned Immutable / Impl Codehashes) | Tier B Local-MDBX Fallback Condition |
| :--- | :--- | :--- | :--- |
| **Uniswap v2 / SushiV2 / PancakeV2** | `UniV2PackedSlot8` | Slot `8`: `reserve0` (`uint112`, bits `0..112`), `reserve1` (`uint112`, bits `112..224`), `blockTimestampLast` (`uint32`, bits `224..256`). | Camelot v2 asymmetric fees, Fraxswap TWAMM virtual orders (`getReserveAfterTwamm`), or non-canonical fork codehash. |
| **Aerodrome / Velodrome / Aero.xyz v2** | `SolidlyV2Pinned` | Verified pinned `V2Volatile` (`0x0526cF03...`) & `V2Stable` (`0xf525988f...`) clone layouts (`reserve0`, `reserve1`, `blockTimestampLast`) + factory fee slot. | Any unpinned Solidly fork or dynamic fee factory (`getReserves()` + `factory.getFee(pool, stable)`). |
| **Uniswap v3 / PancakeV3 / SushiV3** | `UniV3Canonical` | Slot `0` (`slot0`: `sqrtPriceX96` `[0..160]`, `tick` `[160..184]`, `obsIdx` `[184..200]`, `obsCard` `[200..216]`, `obsCardNext` `[216..232]`, `feeProtocol` `[232..240]`, `unlocked` `[240..248]`); Slot `4` (`liquidity: u128`); Slot `5` (`ticks[t]` at `keccak256(abi.encode(t, uint256(5)))`: word `+0` = `liquidityGross: u128` `[0..128]` + `liquidityNet: i128` `[128..256]`, word `+3` = `tickCumulativeOutside: int56` `[0..56]` + `secondsPerLiquidityOutsideX128: uint160` `[56..216]` + `secondsOutside: uint32` `[216..248]` + `initialized: bool` `[248..256]`); Slot `6` (`tickBitmap[w]` at `keccak256(abi.encode(w, uint256(6)))`). | Algebra Integral dynamic fees (`globalState()`/`fee()`), Kyber Elastic, or custom fork codehash. |
| **Aero.xyz / Aerodrome / Velodrome Slipstream CL** | `SlipstreamClPinned` | Verified EIP-1167 clone of pinned `cl_pool_impl` (`0x1642634C...` Aero.xyz, `0xeC8E5342...` Aerodrome): 6-field `slot0` (no `feeProtocol`), `liquidity`, `ticks` (includes `stakedLiquidityNet`), `tickBitmap`, plus `DynamicSwapFeeHook` (`0xC0ed888A...`) fee/cap check. | Any upgraded or unknown Slipstream implementation, AND whenever `DynamicSwapFeeHook` dynamic fees are active on the pool (falls back to Tier-B local-MDBX `slot0()` + `liquidity()` + `ticks()` + `dynamicFeeConfig()` view execution). |
| **Uniswap v4 `PoolManager`** | `UniV4PoolManagerSlot6` | `POOLS_SLOT = uint256(6)`, `stateSlot = keccak256(abi.encode(poolId, uint256(6)))` (64-byte ABI-encoded mapping key matching `hpm-protocols/src/math/univ4.rs` and `StateLibrary.sol`): `+0` `slot0` (`sqrtPriceX96` `[0..160]`, `tick` `[160..184]`, `protocolFee` `[184..208]`, `lpFee` `[208..232]`), `+3` `liquidity`, `+4` `ticks` mapping base (`keccak256(abi.encode(t, uint256(stateSlot) + 4))`), `+5` `tickBitmap` mapping base (`keccak256(abi.encode(w, uint256(stateSlot) + 5))`). Matches `StateLibrary.sol` / `extsload` bit-for-bit! | Dynamic-fee hooks (`fee & 0x800000 != 0`), allowlisted hooks requiring runtime fee query, or PancakeSwap Infinity `CLPoolManager` (uses its own pinned `POOLS_SLOT` binding). |
| **Trader Joe / LFJ Liquidity Book v2.1/v2.2** | `LbPairPinned` | Codehash-pinned `_parameters` (`bytes32`: `activeId: u24`, `vtyAcc`, `vtyRef`, `idRef`, `timeOfLastUpdate`, static fee fields), `_reserves`, `_bins[id]` (`keccak256(abi.encode(id, binsSlot))`: packed `reserveX: u128`, `reserveY: u128`). | Unpinned LB forks, Maverick v1/v2, or Infinity Bin (`getActiveId()` / `getBin()` / `getState()`). |
| **Curve StableSwap-NG & CryptoSwap-NG** | `LocalViewFallback` (or `CurveNgBlueprintPinned`) | Channel 2 detects any `SSTORE` on watched Curve pool -> Tier B local-MDBX `Evm2ReplaySession::static_view_call` executes `balances(i)`, `A_precise()`, `future_A()`, `future_A_time()`, `fee()`, `offpeg_fee_multiplier()`, `stored_rates()`, `price_scale()`, `D()`, `gamma()` (`< 60 µs` local). Optional pinned slot fast-path strictly for verified NG blueprint codehashes. | Default Tier B for all Vyper blueprints / metapools / v1 pools (zero Vyper compiler slot fragility!). |
| **Balancer V2 & V3 Vault** | `BalancerV3PackedBalances` / `LocalViewFallback` | V3 Vault (`0xbA133333...`, codehash-pinned): `_poolTokenBalances[pool][idx]` packed `bytes32` (`rawBalance: u128` `[0..128]`, `scaledBalance: u128` `[128..256]`) + local-MDBX `getPoolTokenInfo`/`getStaticSwapFeePercentage`. V2 Vault (`0xBA122222...`): Channel 1/2 dirty trigger -> local-MDBX `getPoolTokens(poolId)` + pool weights/amp/fee. | Always Tier B for Gyroscope 2-CLP/3-CLP/E-CLP, `StableSurge`, `ReClamm`, and Balancer V2 pools. |
| **Morpho Blue (`Morpho.sol`)** | `MorphoBlueSlot3` | Immutable `Morpho.sol` `market` mapping at slot `3`: `base = keccak256(abi.encode(marketId, uint256(3)))` (64-byte ABI-encoded mapping key) -> `+0` `(totalSupplyAssets: u128, totalSupplyShares: u128)`, `+1` `(totalBorrowAssets: u128, totalBorrowShares: u128)`, `+2` `(lastUpdate: u128, fee: u128)`. | IRM borrow-rate calculation via local-MDBX `borrowRateView(marketParams, market)`. |
| **ERC-4626, Pendle, Fluid, DODO, WOOFi, Aave, Bridges** | `LocalViewFallback` (w/ codehash-pinned proxy fast-paths) | Because ERC-4626 vaults, Aave v3 `Pool`, Across `SpokePool`, and CCTP `MessageTransmitterV2` are upgradeable proxies or diverse implementations, slot fast-paths (e.g., CCTP `usedNonces[nonce]` at codehash-pinned base slot) are **strictly keyed by `(proxy_address, verified_impl_codehash)`**; otherwise Tier B local-MDBX executes `totalAssets`/`totalSupply`/`maxDeposit`/`maxRedeem`/`usedNonces`/`getReserveData`/`readState` in `< 50 µs`! | Automatic immediate Tier B failover on any `E3032` proxy upgrade or unpinned `impl_codehash`. |

### 4.2 Direct Atomic Updates to `PoolSnapshot` v8 & Zero-Copy Publication

`hpm-exex-indexer` integrates directly with the existing `crates/hpm-pool-state` (`PoolSnapshot::FORMAT_VERSION = 8`) and `crates/hpm-indexer` types — introducing **zero schema bifurcation** between RPC-mode indexing and ExEx-mode indexing:

1. **Single-Writer Copy-on-Write Mutation Pipeline:**
   - Each chain runs a dedicated single-writer `IndexerChainActor` owning the mutable working `PoolSnapshot` (plus `BridgeStateSnapshot` and `ProtocolStateSnapshot`).
   - **Fast Path (Numeric-Only Block — `> 98%` of blocks):** Mutates ONLY touched rows across the `14` SoA tables (`uni_v2`, `aero_v2`, `uni_v3`, `aero_cl`, `uni_v4`, `curve_ng`, `balancer`, `pendle`, `erc4626`, `curve_crypto`, `gyro`, `discrete_bin`, `proactive_pmm`, `shifted_cp`), refreshes in-window `TickPageStore`/`BinPageStore` entries, updates `PoolBitmaps` (`active_pools`, `liquid_tier_pools`, `hook_safe_pools`) incrementally, and advances `PoolSnapshotHeader` (`block_number`, `block_hash`, `parent_hash`, `state_root`, `timestamp`). **Zero CSR rebuild!**
   - **Structural Path (New Pool / New Token / Out-of-Window Tick-Bitmap Word Expansion):** Batched once at end-of-block commit. Appends new `TokenMeta` and `PoolVenueMeta` (enforcing strict 1:1 parity with `csr.pool_locator`), rebuilds `PoolGraphCsr` + `PoolBitmaps`, records `StructuralSnapshotSwap` inside `AUX_DELTAS_TABLE` so any reorg cleanly restores the exact pre-block CSR/SoA structure!
   - **Watchlist-Driven Full Tick Hydration (`SentinelWatchlistSync`):** For every pool registered in ExEx #1's active watchlist (protected LP/collateral/exit pools), ExEx #2 enforces `TickHydrationMode::Full` (active tick window continuously maintained inside `TickPageStore` on every `Mint`/`Burn`/`ModifyLiquidity`/`Swap` crossing, never left `HeaderOnly`!) and emits `IndexerIpcEvent::WatchlistAck { chain, revision }` only after every watchlisted pool is hydrated and validated.
2. **Fail-Closed Pre-Publication Validation Gate (`E9205`):**
   - Before any snapshot becomes visible to consumers, ExEx #2 calls `working.validate_invariants()` (verifying chain ID, unique tokens, CSR offset monotonicity/bounds, 1:1 `venue_meta` length, all 14 SoA column lengths, `FeeCaps::check` across dynamic-fee tables, CSR locator <-> SoA `pool_ids` bijection, and RoaringBitmap bounds).
   - If validation fails, ExEx #2 aborts publication with `E9205`, preserves the prior healthy generation, halts `FinishedHeight` advancement, and raises a critical alert!
3. **Zero-`unsafe` Versioned Publication (`PublishedSnapshot`):**
   - **In-Process Consumers (`hpm-exex-sentinel` co-hosted in the same Reth binary):**
     - Published atomically via `tokio::sync::watch::Sender<Arc<PublishedSnapshot>>` AND indexed in lock-free `scc::HashMap<Chain, Arc<PublishedSnapshot>>` (both already pinned in root `Cargo.toml`; zero `dashmap`, zero `arc-swap`, zero `.await` holding locks).
   - **Out-of-Process Consumers (`hpm-routing`, `hpm-runtime`, `hpm-api`, external Sentinel process):**
     - Persisted crash-atomically via existing `PoolSnapshot::write_rkyv_file` (`create_new` sibling temp file -> `write_all` -> `sync_all()` -> atomic `fs::rename` -> parent-directory `sync_all()`) to `/run/hpm/snapshots/<chain>-<generation>.rkyv` (with durable cold-restart copy under `data/snapshots/<chain_id>/`, retaining `N = 4` rolling generations so readers mid-load never hit `ENOENT`).
     - Consumers load with **zero `unsafe`** via `PoolSnapshot::read_aligned_file(&header.rkyv_snapshot_path)` + `PoolSnapshot::access_archived(&aligned)` (`rkyv 0.8.18` `bytecheck` + `validate_archived_snapshot`), verifying `header.pool_snapshot_blake3` before trusting bytes.
     - In addition, ExEx #2 streams compact per-block `IndexerIpcEvent::BlockDelta(BlockStateDeltaHeader)` messages over local Unix domain socket `/run/hpm/exex-indexer.sock` (and optional cluster-internal loopback gRPC) so long-lived consumers apply incremental `ReversibleBlockDelta` + `ReversibleAuxiliaryDelta` in-memory in `< 0.5 ms` without re-reading full `.rkyv` files on every `200 ms` Base block!

### 4.3 Exact Reorg Safety, Undo WAL, `FinishedHeight` Barrier, Cold-Start Backfill & Multi-Chain Parity

#### 4.3.1 Unified `redb` Reversible Undo WAL

All ExEx #2 state is persisted inside `data/exex-indexer.redb` (extending the exact `hpm-pool-state::RedbJournal` + `hpm-indexer::IndexerStore` schema) with **every table mutated inside a single `redb` ACID write transaction (`Durability::Immediate`) per committed or reverted block**:

| `redb` Table | Key | Value (`rkyv`-Archived) | Reorg Unwind Rule |
| :--- | :--- | :--- | :--- |
| `blocks` | `(chain_id: u64, block_num: u64)` | `BlockHeaderRecord` (`block_hash`, `parent_hash`, `state_root`, `timestamp`, `base_fee_per_gas`) | Deleted for `block_num >= reorg_from`; tip continuity verified on every commit (`ParentHashMismatch` fail-closed). |
| `block_deltas` | `(chain_id: u64, block_num: u64)` | `ReversibleBlockDelta` (before/after `UniV2` & `CLMM` diffs) | Applied in strict reverse order via `apply_reverse_deltas`, then deleted. |
| `aux_deltas` | `(chain_id: u64, block_num: u64)` | `ReversibleAuxiliaryDelta` (all remaining 10 `PoolKindTag` partitions, tick/bin net diffs, `StructuralSnapshotSwap`) | Mandatory 1:1 pairing enforced via `AuxDeltaPresencePolicy::RequirePresent`! |
| `ts_to_block` | `(chain_id: u64, timestamp_secs: u64)` | `block_num: u64` | Pruned for reverted timestamps (`SPEC-08 §4.1` historical analytics parity). |
| `exex_discovery_undo` | `(chain_id: u64, block_num: u64)` | `DiscoveryBlockUndo` (newly inserted pools/tokens/venues/codehashes + overwritten proxy impl bindings) | Removes newly created entities and restores exact prior proxy/codehash rows atomically. |
| `exex_bridge_undo` | `(chain_id: u64, block_num: u64)` | `BridgeBlockUndo` (before/after corridor liquidity, pause flags, nonces, in-flight messages) | Restores exact pre-block `BridgeStateSnapshot`. |
| `exex_protocol_undo` | `(chain_id: u64, block_num: u64)` | `ProtocolBlockUndo` (before/after lending reserves, vault totals, staking/gauges, oracle answers, timelock ops) | Restores exact pre-block `ProtocolStateSnapshot`. |
| `exex_checkpoints` | `chain_id: u64` | `ExExCheckpoint` (`block_number`, `block_hash`, `parent_hash`, `wal_generation`, `finished_height`, `rkyv_snapshot_file`, `watchlist_revision`) | Updated atomically in the SAME transaction as the deltas and headers! |

- **Undo Retention Depth:** Retained for `DEFAULT_EXEX_UNDO_DEPTH = 256` unfinalized blocks (strictly `>= DEFAULT_MAX_REORG_DEPTH = 128`, covering > 8 Ethereum finality epochs and deep L2 sequencer reorgs). Blocks older than `tip - 256` are pruned asynchronously in bounded batches during quiet periods.

#### 4.3.2 Exact `ExExNotification` Handling & `FinishedHeight` Commit Barrier

1. **`ExExNotification::ChainCommitted { new }`:**
   - Assert `new.first_block == checkpoint.block_number + 1` and `new.first_header.parent_hash == checkpoint.block_hash` (otherwise halt with `E9003` `OverlayPinContinuityMismatch` and trigger recovery).
   - For each block in `new.blocks_iter()` (in ascending height order): run 3-channel extraction -> discovery -> hybrid materialization -> `validate_invariants()` -> accumulate deltas.
   - Commit ONE `redb` ACID write transaction (`Durability::Immediate`) writing all tables + updated `ExExCheckpoint`.
   - Write crash-atomic `.rkyv` snapshot file (every block on Ethereum L1 `12s` and Optimism `2s`; configurable cadence e.g. every `5` blocks / `1s` on `200 ms` Base Denim and `250 ms` Arbitrum One, while **every single block** is committed to `redb` WAL so restart recovery replays `<= 4` deltas from `redb` in `< 2 ms`!).
   - Publish `Arc<PublishedSnapshot>` to in-process `watch`/`scc` and broadcast `IndexerIpcEvent` over Unix socket.
   - **Commit Barrier (Hard Invariant):** Call `ctx.events.send(ExExEvent::FinishedHeight(new.tip().num_hash()))` **STRICTLY AFTER** `redb` `write_txn.commit()` (and `.rkyv` `sync_all` when checkpointing) succeeds! Reth's `ExExManager` uses `min(FinishedHeight)` across installed ExExes as its WAL garbage-collection and database pruning floor; emitting it early risks irrecoverable state loss on crash.
2. **`ExExNotification::ChainReverted { old }`:**
   - Compute `revert_target = old.first_block.saturating_sub(1)`. If `checkpoint.block_number - revert_target > retained_undo_depth`, fail closed with `E9002` (`ExExReorgDepthExceeded`) and trigger local-MDBX snapshot rebuild at `revert_target`!
   - Unwind every block from `checkpoint.block_number` down to `old.first_block` in **strict descending order** inside ONE `redb` ACID transaction, reversing `block_deltas`, `aux_deltas`, `exex_discovery_undo`, `exex_bridge_undo`, and `exex_protocol_undo`, and restoring `ExExCheckpoint` to `revert_target`.
   - Publish reverted snapshots + `IndexerIpcEvent::EntityReorged { chain_id, reverted_to_block: revert_target, reverted_to_hash, entity_keys }`.
   - **NEVER advance `FinishedHeight` on a revert!** Hold/rewind durable watermark to `revert_target` so Reth preserves WAL history across the fork boundary.
3. **`ExExNotification::ChainReorged { old, new }`:**
   - Execute `ChainReverted(old)` atomically -> assert restored `checkpoint.block_hash == new.first_header.parent_hash` -> execute `ChainCommitted(new)` -> publish post-reorg snapshot generation + `EntityReorged` + new `EntityDiscovered`/`ProtocolRiskSignal` -> emit `ExExEvent::FinishedHeight(new.tip().num_hash())` strictly after durable commit.

#### 4.3.3 Cold-Start, Warm-Restart & Historical Backfill Modes

- **Warm Restart (Zero Data Loss):** Read `ExExCheckpoint` from `redb`, run `reconcile_snapshot_with_journal` to replay any WAL blocks ahead of the latest `.rkyv` file (`< 5 ms`), and call `ctx.notifications.set_with_head(ExExHead { block: checkpoint.num_hash() })` during ExEx initialization. Reth's `ExExManager` automatically streams any missed `ChainCommitted` or `ChainReorged` notifications from `checkpoint` to node tip before switching to live notifications!
- **Cold-Start Local-MDBX Bootstrap (Primary — Zero Network RPC):**
  1. Pin `bootstrap_header = provider.latest_header()` and open `StateProviderFactory::state_by_block_hash(bootstrap_header.hash)`.
  2. Enumerate all manifest + `amm_registry` factories, Curve `AddressProviderNG`/`MetaRegistry`, Balancer V2/V3 Vaults, Convex `Booster`, bridge registries, Aave/Morpho/Compound/Oracle directories in-process via parallel local `Evm2ReplaySession::static_view_call` workers over read-only mmap MDBX (`< 2 s` for `10,000+` pools, zero HTTP traffic).
  3. For log-only factories/singletons (`UniV4 Initialize`, `Balancer PoolRegistered`/`PoolInitialized`, `Pendle CreateNewMarket`, `Ambient PoolInit`, `Ekubo PoolInitialized`, in-flight bridge deposits within the lookback window), scan Reth's local static-files / MDBX receipt store directly from `max(first_block, bootstrap_height - lookback)` up to `bootstrap_height` (`~100k` blocks/sec on NVMe!).
  4. Validate `PoolSnapshot::validate_invariants()`, commit baseline `ExExCheckpoint` + `.rkyv` snapshot, and call `set_with_head(bootstrap_header.num_hash())` to seamlessly join the live tip!
- **Pruned-Node / RPC Fallback Bootstrap (`ADR-001` Parity):** If the local node is pruned (lacking historical receipts beyond recent blocks) or during initial Arbitrum Nitro cold-start, `hpm-exex-indexer` invokes existing `hpm_indexer::discover_chain_pools` + `hydrate_pool_snapshot_with_store` via local `erpc` (`SPEC-06`/`SPEC-08`), verifies block-hash parity against the local node (`E9206` on mismatch), commits the baseline checkpoint, and hands off live tailing to the ExEx / Nitro stream.

#### 4.3.4 Multi-Chain Parity Matrix (Verified Late-2026 Node & Sequencer Truth)

| Chain (`chain_id`) | Host Runtime & Crate | Block Cadence & Preconfirmations (Dec 2026) | Channel 1 / 2 / 3 Source | Live Mode & Backfill Behavior |
| :--- | :--- | :--- | :--- | :--- |
| **Ethereum Mainnet (`1`)** | `paradigmxyz/reth` via `integrations/hpm-reth-mainnet` (native ExEx) | `12 s` canonical blocks; no L2 subblock preconfirmations | Native Reth `ExExNotification` (`receipts` + `BundleState`) + local MDBX `StateProvider` | Full 3-channel extraction every block; `.rkyv` persisted every block; `< 50 ms` total block budget. |
| **Base (`8453`)** | `base/base` `base-reth-node` `v1.5.1+` (`rev 990694f`) via `integrations/hpm-reth-base` (native ExEx) | **Post-Denim (activated Nov 5, 2026, `BASE_DENIM_TIMESTAMP = 1_793_901_600`):** native **200 ms canonical blocks** (5 blocks/sec) + `BaseTime` (`0x4200..0030`). Flashblocks retired on Base! | Native `base-reth-node` `ExExNotification` every 200 ms + local MDBX `StateProvider` (`SimStateRead`) + native `evm2 1.0.0` `OpBaseEvmTypes` (Fjord/Jovian fees + quarantined `base_b20_fallback.rs` for B20 precompiles) | Layer-1 preconf overlay is pass-through on Base; every 200 ms block commits to `redb` WAL + in-memory `watch`/IPC (`< 20 ms` p95 budget); `.rkyv` disk checkpoint every 5 blocks (`1 s`). |
| **Optimism (`10`)** | `op-reth` via `integrations/hpm-op-reth` (native ExEx) | `2 s` canonical blocks + active **200 ms Flashblocks / Subblocks** (`--flashblocks-url`, `wss://op-mainnet-fb-ws-pub.optimism.io/ws`, `FlashblocksPayloadV1` `index 0..10`) | Canonical state from 2s `ExExNotification`; optional Layer-1 preconf projection via `hpm_sim::derive_subblock_overlay` over Layer 0 (since raw OP subblock `diff` zeroes `state_root`/`block_hash`) | Canonical WAL & `FinishedHeight` advance ONLY on 2s `ChainCommitted`; ephemeral preconf pool deltas project into `StateOverlayStack` Layer 1 (`CoWStateDelta`) for ExEx #1 and are discarded/replaced on canonical block seal. |
| **Arbitrum One (`42161`)** | **Go Arbitrum Nitro (NOT Reth — NO native ExEx!)** -> standalone `crates/hpm-nitro-adapter` | `250 ms` blocks (two `125 ms` PGA ordering rounds; **Timeboost sunset Sep 2026**, replaced by PGA + `ArbOS v60+` `ArbOwnerPublic.getCollectTips()`) + optional Fast Feed | Self-hosted Nitro feed relay (`:9642` <- `wss://arb1.arbitrum.io/feed`) decodes `BroadcastFeedMessage` (`l2Msg`) and runs speculative local `ChainSimulator::ArbitrumOne` execution for low-latency EVM Ch2 diffs; **canonical WAL advancement** reconciles every block against local Nitro IPC `eth_getBlockReceipts` (Ch1) + `debug_traceBlockByHash(prestateTracer { diffMode: true })` (Ch2) for Stylus WASM, ArbOS precompiles & delayed L1->L2 inbox messages! | Normalizes 1:1 into `ChainFeedEvent` feeding the **exact same `hpm-exex-indexer` core**, `redb` WAL, `PoolSnapshot` v8, `BridgeStateSnapshot`, `ProtocolStateSnapshot`, and IPC bus! |

> **Arbitrum Nitro Stylus WASM & Delayed-Inbox Honesty Rule:** Local `ChainSimulator::ArbitrumOne` (`evm2 =1.0.0`, `ARBITRUM_TX_GAS_LIMIT_CAP = 32_000_000`) executes standard EVM bytecode for low-latency speculative Layer-1 preconf diffs, but does **not** embed Arbitrum's Stylus WASM runtime or full ArbOS state-transition machine. Therefore, `crates/hpm-nitro-adapter` MUST reconcile any transaction invoking Stylus WASM contracts (`0xEFF000` bytecode prefix), custom ArbOS precompiles, or delayed L1->L2 inbox messages (`Header.kind` / `delayedMessagesRead`) against the self-hosted Nitro node's canonical `eth_getBlockReceipts` and `debug_traceBlockByHash` (`prestateTracer { diffMode: true }`) **before** committing the canonical `redb` WAL checkpoint (`ExExCheckpoint`)!

---

## 5. Crate Topology, Core Rust Traits/Types & Shared IPC Contract with `SPEC-14`

### 5.1 Workspace Crate Topology & Isolation Boundaries

```mermaid
flowchart LR
    subgraph Root["Root Workspace crates/ (Reth-Free, Zero dyn, Zero unsafe, Zero hpm-exec)"]
        DOM["hpm-domain (+ DiagSchema::V21 34 E9xxx/W9xxx)"]
        KERN["hpm-kernel (Landed Kernel E protection_math, 47 Z3 VCs)"]
        REG["hpm-registry"]
        PS["hpm-pool-state (PoolSnapshot v8 + RedbJournal)"]
        PROTO["hpm-protocols (29-Protocol amm_registry)"]
        SIM["hpm-sim (evm2 1.0.0 + Evm2ReplaySession + HpmInspector + base_b20_fallback)"]
        RPC["hpm-rpc (ErpcClient + OpStack/Nitro Fees)"]
        RT["hpm-routing"]
        LOW["hpm-lowering"]
        ACC["hpm-accounting"]
        IDX_RPC["hpm-indexer (RPC Hydration + Store)"]
        BR["hpm-bridge (9 Bridges + ArrivalVerifier + Saga)"]
        EX_CORE["hpm-exex-core (ChainFeedEvent + StateOverlayStack + BundleDiffView + IPC Types)"]
        EX_IDX["hpm-exex-indexer (SPEC-15 Core Engine)"]
        EX_SENT["hpm-exex-sentinel (SPEC-14 Core Engine)"]
        NITRO["hpm-nitro-adapter (Arbitrum One Go Nitro Adapter)"]

        EX_CORE --> DOM
        EX_CORE --> PS
        EX_CORE --> SIM
        EX_CORE --> RPC

        EX_IDX --> EX_CORE
        EX_IDX --> DOM
        EX_IDX --> KERN
        EX_IDX --> REG
        EX_IDX --> PS
        EX_IDX --> PROTO
        EX_IDX --> SIM
        EX_IDX --> IDX_RPC
        EX_IDX --> BR
        EX_IDX --> RPC

        EX_SENT --> EX_CORE
        EX_SENT --> KERN
        EX_SENT --> DOM
        EX_SENT --> PS
        EX_SENT --> PROTO
        EX_SENT --> RT
        EX_SENT --> LOW
        EX_SENT --> SIM
        EX_SENT --> ACC
        EX_SENT --> REG

        NITRO --> EX_CORE
        NITRO --> DOM
        NITRO --> RPC
        NITRO --> SIM
    end

    subgraph Isolated["Standalone Reth Host Workspaces integrations/ (Separate Cargo.lock per Chain)"]
        HOST_L1["integrations/hpm-reth-mainnet (paradigmxyz/reth)"]
        HOST_BASE["integrations/hpm-reth-base (base-reth-node v1.5.1+)"]
        HOST_OP["integrations/hpm-op-reth (op-reth + Flashblocks)"]
    end

    HOST_L1 --> EX_IDX
    HOST_L1 --> EX_SENT
    HOST_BASE --> EX_IDX
    HOST_BASE --> EX_SENT
    HOST_OP --> EX_IDX
    HOST_OP --> EX_SENT

    subgraph Custody["Strictly Isolated Signer Plane (INV-CLI-06)"]
        EXEC["crates/hpm-exec (Sole alloy-signer-local Owner — Zero ExEx Dependency!)"]
    end

    EX_SENT -.->|"Authenticated ProtectionTriggerIntent IPC Only"| EXEC
```

**Canonical Workspace Dependency Edges (1:1 with `SPEC-14 §5.1`):**
- `hpm-exex-core` -> `hpm-domain`, `hpm-pool-state`, `hpm-sim`, `hpm-rpc` (no `hpm-exec`, no `reth`).
- `hpm-nitro-adapter` -> `hpm-exex-core`, `hpm-domain`, `hpm-rpc`, `hpm-sim` (no `hpm-exec`, no `reth`).
- `hpm-exex-sentinel` -> `hpm-exex-core`, `hpm-kernel`, `hpm-domain`, `hpm-pool-state`, `hpm-protocols`, `hpm-routing`, `hpm-lowering`, `hpm-sim`, `hpm-accounting`, `hpm-registry` (**zero reachability to `hpm-exec` or `alloy-signer-local`**).
- `hpm-exex-indexer` -> `hpm-exex-core`, `hpm-domain`, `hpm-kernel`, `hpm-registry`, `hpm-pool-state`, `hpm-protocols`, `hpm-sim`, `hpm-indexer`, `hpm-bridge`, `hpm-rpc` (**zero reachability to `hpm-exec` or `alloy-signer-local`**).
- `integrations/hpm-reth-*` -> chain-matched `reth-*` + `hpm-exex-core` + `hpm-exex-sentinel` + `hpm-exex-indexer` (separate `Cargo.lock` per chain).

**Critical Isolation Guarantees:**
1. `xtask no-dyn` scans `crates/` and passes with **0 `dyn` / 0 `Any` / 0 `unsafe`**. Reth's `Box<dyn StateProvider + Send>` is converted into a concrete `MdbxLocalReader` wrapper strictly inside `integrations/hpm-reth-*`, implementing the closed enum `CanonicalStateReader` in `hpm-exex-core` via a zero-`dyn` callback/channel or generic type parameter `S: CanonicalStateSource`!
2. `xtask check-signer-isolation` verifies **0 transitive paths** from `hpm-exex-core`, `hpm-exex-indexer`, `hpm-exex-sentinel`, or `hpm-nitro-adapter` to `hpm-exec` or `alloy-signer-local`.
3. Every Reth host under `integrations/` has its own `Cargo.toml` + `Cargo.lock` so `paradigmxyz/reth` and `base/base` NEVER link into the same binary (`libmdbx` collision impossible) and root workspace builds require zero Reth compilation!

### 5.2 Shared Core Primitives (`crates/hpm-exex-core` — Locked 1:1 with `SPEC-14`)

All definitions below are locked **100% identically** across [SPEC-14](./14-reth-exex-live-protection-and-onnx.md) §5.2 and `SPEC-15`, enforcing zero `dyn`, zero `unsafe`, zero monetary floats, and zero excessive `bool` struct fields:

```rust
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes, U256};
use hpm_domain::{BlockRef, Chain};
use hpm_pool_state::{AddressBytes, B256Bytes, I256Bytes, PoolSnapshot, U256Bytes};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use smallvec::SmallVec;

/// Normalized multi-chain ingestion event emitted identically by Reth ExEx hosts
/// (`integrations/hpm-reth-{mainnet,base,op-reth}`) and `crates/hpm-nitro-adapter`.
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
    /// Preconfirmation / subblock delta (OP 200ms FlashblocksPayloadV1 or Arbitrum Fast Feed).
    /// Unused (pass-through) on Base post-Denim and Ethereum Mainnet.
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
/// and `CanonicalReorged` (enabling selective Channel-3 `evm2` replay).
#[derive(Clone, Debug)]
pub struct CanonicalBlockFrame {
    pub header: BlockRef,
    pub base_fee_per_gas: u128,
    pub excess_blob_gas: Option<u64>,
    pub prevrandao: B256,
    pub timestamp_ms: Option<u64>, // Populated on Base Denim (`BaseTime`) and OP Flashblocks
    pub transactions: Vec<RawCommittedTx>,
}

/// Canonical committed transaction metadata (retained for selective Channel-3 `evm2` replay).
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
    /// Sub-second millisecond timestamp populated on Base Denim (`BaseTime`) and OP Flashblocks.
    pub effective_timestamp_ms: Option<u64>,
    pub effective_base_fee_wei: u128,
    pub prevrandao: B256,
}

/// Unified durable ExEx checkpoint committed atomically in `redb` (`Durability::Immediate`)
/// strictly BEFORE emitting `ExExEvent::FinishedHeight` (shared 1:1 with `SPEC-14`).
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

/// Closed enum abstracting Layer-0 canonical state reads with zero `dyn` in root `crates/`.
/// Reth's `Box<dyn StateProvider + Send>` stays strictly inside `integrations/hpm-reth-*`
/// behind `MdbxSnapshotHandle`.
#[derive(Debug)]
pub enum CanonicalStateReader {
    /// Direct local Reth MDBX snapshot wrapped behind a concrete channel/handle inside `integrations/`.
    MdbxLocal(MdbxSnapshotHandle),
    /// Local self-hosted Arbitrum Nitro node IPC/RPC + pinned local hot cache (`hpm-nitro-adapter`).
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
    /// Exact `FC-08` execution pin for the current stack head.
    pub pin: OverlayPin,
    /// Layer 0: Canonical state pinned to `pin.canonical_block_hash` (`hpm_sim::SimStateRead`).
    pub canonical: CanonicalStateReader,
    /// Layer 1: Ephemeral subblock overlay derived via `hpm_sim::derive_subblock_overlay`
    /// (OP 200ms Flashblocks / Arbitrum Fast Feed; empty pass-through on post-Denim Base 200ms
    /// canonical blocks and Ethereum L1).
    pub preconf: Option<hpm_sim::CoWStateDelta>,
    /// Layer 2: Pending mempool speculative overlay (populated exclusively by ExEx #1 `SPEC-14`).
    pub mempool: Option<hpm_sim::CoWStateDelta>,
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

/// Versioned `rkyv`-archived header emitted on every atomic `SPEC-15` snapshot publication
/// (`PoolSnapshot` v8). Locked 1:1 with `SPEC-14 §5.2`.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PublishedSnapshotHeader {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256Bytes,
    pub parent_hash: B256Bytes,
    pub state_root: B256Bytes,
    pub timestamp: u64,
    pub generation: u64,
    /// Must equal `hpm_pool_state::PoolSnapshot::FORMAT_VERSION` (`8`).
    pub format_version: u32,
    pub pool_snapshot_blake3: B256Bytes,
    /// Safe-Rust `rkyv` snapshot path (`/run/hpm/snapshots/<chain>-<generation>.rkyv`),
    /// read via `PoolSnapshot::read_aligned_file` + `access_archived` (zero `unsafe` mmap).
    pub rkyv_snapshot_path: String,
    pub bridge_snapshot_path: Option<String>,
    pub protocol_snapshot_path: Option<String>,
}

/// Compact `rkyv`-archived discovery notification carried on IPC `lane_id = 1`.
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

/// Compact `rkyv`-archived incremental per-block delta frame streamed on IPC `lane_id = 1`
/// so long-lived subscribers update `PoolSnapshot` in-memory without re-reading `.rkyv` files.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BlockStateDeltaHeader {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256Bytes,
    pub parent_hash: B256Bytes,
    pub generation: u64,
    pub touched_pool_ids: Vec<u32>,
    /// `rkyv`-archived `ReversibleBlockDelta` bytes.
    pub block_delta_rkyv: Vec<u8>,
    /// `rkyv`-archived `ReversibleAuxiliaryDelta` bytes.
    pub aux_delta_rkyv: Vec<u8>,
    pub payload_blake3: B256Bytes,
}

/// `rkyv`-archived risk severity carried on IPC `lane_id = 0` (mapped to
/// `hpm_domain::AlertSeverity` at the `hpm-api` boundary).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum RiskSeverity {
    Info = 0,
    Warning = 1,
    High = 2,
    Critical = 3,
}

/// High-priority structural/admin risk alert emitted on dedicated IPC `lane_id = 0` from
/// ExEx #2 (`SPEC-15`) -> ExEx #1 (`SPEC-14`). Locked 1:1 with `SPEC-14 §5.2`.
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

/// Top-level `rkyv`-archived IPC event stream from ExEx #2 (`SPEC-15`) -> ExEx #1 (`SPEC-14`)
/// and downstream consumers over `/run/hpm/exex-indexer.sock`. Locked 1:1 with `SPEC-14 §5.2`.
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

/// Reverse `rkyv`-archived IPC control message from ExEx #1 (`SPEC-14`) -> ExEx #2 (`SPEC-15`)
/// forcing `TickHydrationMode::Full` + Channel-3 contention tracing on watched targets.
/// Locked 1:1 with `SPEC-14 §5.2`.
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

### 5.3 Indexer-Specific Types (`crates/hpm-exex-indexer`)

```rust
/// Closed enum selecting Tier-A direct slot decoder vs Tier-B local-MDBX `evm2` view hydration.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SlotLayoutKind {
    UniV2PackedSlot8 = 0,
    SolidlyV2Pinned = 1,
    UniV3Canonical = 2,
    SlipstreamClPinned = 3,
    UniV4PoolManagerSlot6 = 4,
    LbPairPinned = 5,
    BalancerV3PackedBalances = 6,
    MorphoBlueSlot3 = 7,
    CctpV2PinnedNonces = 8,
    LocalViewFallback = 9,
}

/// In-process bundle published via `tokio::sync::watch` and `scc::HashMap<Chain, Arc<PublishedSnapshot>>`.
#[derive(Clone, Debug)]
pub struct PublishedSnapshot {
    pub header: PublishedSnapshotHeader,
    pub pools: Arc<PoolSnapshot>,
    pub bridges: Arc<BridgeStateSnapshot>,
    pub protocols: Arc<ProtocolStateSnapshot>,
}

/// Rich discovery record persisted in `redb` (`exex_discovery_undo` & provenance registry).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum DiscoveredEntityKind {
    AmmPool {
        address: AddressBytes,
        singleton_pool_id: Option<B256Bytes>,
        pool_kind_tag: u8,
        wire_abi: u8,
        tokens: Vec<AddressBytes>,
        trust_tier: DiscoveryTrustTier,
    },
    BridgeContract {
        protocol_tag: u8,
        address: AddressBytes,
        role: BridgeContractRole,
    },
    LendingMarket {
        protocol_id: u8,
        market_address: AddressBytes,
        market_id: Option<B256Bytes>,
        collateral_asset: AddressBytes,
        debt_asset: AddressBytes,
    },
    VaultContract {
        address: AddressBytes,
        underlying_asset: AddressBytes,
        share_token: AddressBytes,
    },
    OracleFeed {
        address: AddressBytes,
        feed_id: Option<B256Bytes>,
        base_asset: AddressBytes,
        quote_asset: AddressBytes,
    },
    GovernanceOrTimelock {
        address: AddressBytes,
        min_delay_secs: u64,
    },
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum BridgeContractRole {
    CanonicalPortal = 0,
    CanonicalBridge = 1,
    SpokeOrRouter = 2,
    TokenMessenger = 3,
    MessageTransmitter = 4,
    LiquidityPool = 5,
    WarpRouteOrIsm = 6,
}

/// Durable provenance record stored in `redb` for every discovered entity (indexed by `kind_tag: u16`
/// matching `DiscoveredEntityEvent`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct DiscoveredEntityRecord {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256Bytes,
    pub tx_hash: B256Bytes,
    pub codehash: B256Bytes,
    pub impl_address: Option<AddressBytes>,
    pub impl_codehash: Option<B256Bytes>,
    pub safety_flags: u8, // bit 0: clean_no_selfdestruct, bit 1: hook_safe, bit 2: non_7702
    pub entity: DiscoveredEntityKind,
}

/// Deterministic Channel-3 selective `evm2` replay trigger taxonomy (`§2.1`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Channel3TriggerReason {
    SilentWatchedStorageMutation = 0,
    CustodyOrBridgeDeepWrapper = 1,
    IntraBlockWatchlistContention = 2,
    TransientFlashAccounting = 3,
    UnknownDeepFactoryCreate = 4,
}

/// Immutable, `rkyv`-archivable bridge state snapshot published alongside `PoolSnapshot` v8.
#[derive(Clone, Debug, Default, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BridgeStateSnapshot {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256Bytes,
    pub corridors: Vec<BridgeCorridorState>,
    pub in_flight_messages: Vec<InFlightBridgeMessage>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BridgeCorridorState {
    pub protocol_tag: u8,
    pub src_chain_id: u64,
    pub dst_chain_id: u64,
    pub contract: AddressBytes,
    pub token: AddressBytes,
    pub available_liquidity: U256Bytes,
    pub rate_limit_remaining: U256Bytes,
    pub rate_limit_capacity: U256Bytes,
    pub dynamic_fee_bps: u32,
    pub pause_mask: u8, // bit 0: deposits_paused, bit 1: fills_paused, bit 2: arm_cursed
    pub challenge_window_secs: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct InFlightBridgeMessage {
    pub protocol_tag: u8,
    pub correlation_key: B256Bytes, // 1:1 with `hpm_bridge::SourceBridgeCorrelationId`
    pub src_chain_id: u64,
    pub dst_chain_id: u64,
    pub token: AddressBytes,
    pub amount: U256Bytes,
    pub recipient: AddressBytes,
    pub observed_block: u64,
    pub observed_block_hash: B256Bytes,
    pub deadline_or_challenge_unix_secs: u64,
    pub stage: u8, // 0: SourceObserved, 1: DestObservedUnfinalized, 2: Finalized, 3: Refunded
}

/// Immutable, `rkyv`-archivable extended protocol state snapshot (lending, vaults, staking, oracles).
#[derive(Clone, Debug, Default, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ProtocolStateSnapshot {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: B256Bytes,
    pub lending_markets: Vec<LendingMarketState>,
    pub vaults: Vec<VaultProtocolState>,
    pub staking_gauges: Vec<StakingGaugeState>,
    pub oracles: Vec<OracleFeedState>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct LendingMarketState {
    pub protocol_id: u8,
    pub market_address: AddressBytes,
    pub market_id: Option<B256Bytes>,
    pub asset: AddressBytes,
    pub total_supply_assets: U256Bytes,
    pub total_borrow_assets: U256Bytes,
    pub liquidity_index_ray: U256Bytes,
    pub borrow_index_ray: U256Bytes,
    pub supply_rate_ray: U256Bytes,
    pub borrow_rate_ray: U256Bytes,
    pub supply_cap: U256Bytes,
    pub borrow_cap: U256Bytes,
    pub ltv_bps: u16,
    pub liquidation_threshold_bps: u16,
    pub status_flags: u16, // bit 0: active, bit 1: paused, bit 2: frozen, bit 3: borrowing_enabled
    pub last_update_ts: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct VaultProtocolState {
    pub protocol_id: u8,
    pub vault: AddressBytes,
    pub underlying_asset: AddressBytes,
    pub total_assets: U256Bytes,
    pub total_supply: U256Bytes,
    pub share_price_wad: U256Bytes,
    pub max_deposit: U256Bytes,
    pub max_redeem: U256Bytes,
    pub queued_exit_delay_secs: u64,
    pub pause_flags: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct StakingGaugeState {
    pub protocol_id: u8,
    pub gauge_or_escrow: AddressBytes,
    pub pool_or_token: AddressBytes,
    pub total_staked_or_locked: U256Bytes,
    pub reward_rate_per_sec: U256Bytes,
    pub emission_cap: U256Bytes,
    pub cooldown_secs: u64,
    pub status_flags: u8, // bit 0: alive, bit 1: killed, bit 2: chain_active
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct OracleFeedState {
    pub oracle_kind: u8, // 0: Chainlink, 1: Pyth, 2: Chronicle, 3: ClmmTwap
    pub contract: AddressBytes,
    pub feed_id: Option<B256Bytes>,
    pub answer: I256Bytes,
    pub decimals: u8,
    pub confidence_bps: u16,
    pub updated_at_secs: u64,
    pub heartbeat_secs: u64,
    pub min_answer: I256Bytes,
    pub max_answer: I256Bytes,
}
```

### 5.4 IPC Wire Protocol, Lane Separation & Security

- **Local Socket Path & Permissions:** `/run/hpm/exex-indexer.sock` (Unix domain stream socket, filesystem permissions `0600`, same UID/GID as `hpm` service user `65532` verified via `SO_PEERCRED` on accept).
- **Framing (Shared 1:1 with `integrations/hpm-onnx-sidecar/src/wire.rs`):** Fixed `HPMX_HEADER_LEN = 16`-byte header (`HPMX_MAGIC = *b"HPMX"`, `HPMX_WIRE_VERSION = 1u16`, `CRC32C_CASTAGNOLI_POLY = 0x82F6_3B78u32`, RFC 3720 reflected CRC32C, `crc32c(b"123456789") == 0xE306_9283`; flags `HPMX_FLAG_NONE = 0x00`, `REQUEST = 0x01`, `RESPONSE = 0x02`, `ERROR = 0x04`): `[magic: "HPMX" (4B)][wire_ver: u16 LE][lane_id: u8][flags: u8][payload_len: u32 LE][crc32c: u32 LE][rkyv_payload: payload_len B]`. Every incoming frame is validated with Castagnoli `crc32c` AND `rkyv::access` (`bytecheck`, zero `unsafe`); malformed frames fail with `E9007` and disconnect the offending client cleanly without panicking.
- **Dual-Lane Priority Isolation:**
  - `lane_id = 0` (**High-Priority Control & Risk Lane**, bounded capacity `4_096`, NEVER dropped): carries `ProtocolRiskSignal`, `EntityReorged`, and `WatchlistAck`.
  - `lane_id = 1` (**Snapshot, Delta & Discovery Lane**, bounded capacity `1_024`, coalesce-on-lag): carries `SnapshotPublished`, `BlockDelta(BlockStateDeltaHeader)`, and `EntityDiscovered`. If a slow downstream consumer lags behind `200 ms` Base blocks, older `SnapshotPublished` / `BlockDelta` headers coalesce to the latest generation while `lane_id = 0` risk signals and Reth's `ExExManager` NEVER block!
- **Optional Cluster-Internal Read-Only Stream:** Inside Kubernetes (`SPEC-08 §6.2`), `hpm-api` and `hpm-runtime` may connect over mTLS loopback/cluster-internal gRPC strictly permitted by Calico `NetworkPolicy` (zero external ingress/egress).

### 5.5 Diagnostic Codes (`DiagSchema::V21` — 34 Landed `E9xxx` / `W9xxx` Codes — Locked with `SPEC-14`)

Landed in `crates/hpm-domain/src/diag.rs` under **`DiagSchema::V21`** (`"2.1.0"`, category `"ExEx Live Protection & Indexing"`), `SPEC-14` and `SPEC-15` partition all **34** `9xxx` codes across disjoint bands:

| Code Band | Owner Crate / Spec | Exact Landed Codes (34 Total) |
| :--- | :--- | :--- |
| **`E9001..=E9007`** (7 errors) | `hpm-exex-core` & `hpm-nitro-adapter` (Shared — 1:1 with `SPEC-14 §5.4`) | `E9001` (`ExExWalOrCheckpointCorrupt`); `E9002` (`ExExReorgDepthExceeded`); `E9003` (`OverlayPinContinuityMismatch`); `E9004` (`NitroFeedSequenceGapOrDisconnect`); `E9005` (`ExExFinishedHeightStalled`); `E9006` (`NitroFeedSignatureInvalid`); `E9007` (`ExExIpcFramingOrBytecheckError`). |
| **`E9100..=E9130` / `W9150..=W9155`** (10 errors + 6 warnings) | `hpm-exex-sentinel` (`SPEC-14`) | Dedicated exclusively to Sentinel protection optimizer, preconf simulation, and ONNX classifier (`SPEC-14 §5.4`). |
| **`E9201..=E9207`** (7 errors) | `hpm-exex-indexer` (`SPEC-15` Errors) | `E9201` (`SlotDecoderDriftDetected` — direct slot decoder fell back to Tier-B local MDBX `evm2` view); `E9202` (`SelectiveTraceRequiredTargetFailed`); `E9203` (`FactoryCreationLogCorrupt`); `E9204` (`UndoJournalAuxDeltaMissing`); `E9205` (`PoolSnapshotV8InvariantViolation`); `E9206` (`BackfillBootstrapStateRootMismatch`); `E9207` (`BridgeCriticalRiskAnomaly`). |
| **`W9250..=W9253`** (4 warnings) | `hpm-exex-indexer` (`SPEC-15` Warnings) | `W9250` (`UnknownContractQuarantinedHeuristic`); `W9251` (`SelectiveTraceBudgetTrimmed` — fell back to exact post-block `BundleState`); `W9252` (`SlowIpcSubscriberCoalesced`); `W9253` (`PrunedNodeErpcBootstrapFallback`). |

### 5.6 Downstream Consumer Integration Contracts

| Consumer | Exact Integration Mechanism | Preserved Invariant |
| :--- | :--- | :--- |
| **ExEx #1 (`hpm-exex-sentinel`, `SPEC-14`)** | Subscribes to `tokio::sync::watch<Arc<PublishedSnapshot>>` (in-process) or `/run/hpm/exex-indexer.sock` (out-of-process); receives `ProtocolRiskSignal` on `lane_id = 0`; sends `SentinelWatchlistSync` and waits fail-closed for `WatchlistAck`. | Hot exit routing uses exact current-block `PoolSnapshot` v8 matching `StateOverlayStack` Layer 0; zero key custody (`INV-CLI-06`). |
| **`hpm-routing`** | Consumes immutable `Arc<PoolSnapshot>` (`FORMAT_VERSION = 8`) directly via existing `ConvexRouter::route` / `route_v2` (zero changes required to `hpm-routing`'s RPC-free contract!). | Preserves zero-RPC purity of `hpm-routing` (`SPEC-06 §2`) and `ROUTE-001` observation-block hash pinning. |
| **`hpm-runtime`** | Reads `PublishedSnapshot` pinned at exact observation block `BlockRef` (advancing/verifying `block_hash` equality with `E6100`), plus `ProtocolStateSnapshot` for zero-RPC-latency lending/vault/staking observation. | Preserves `INV-DS-03` (single pinned block per chain) and fail-closed hydration (`ROUTE-002`). |
| **`hpm-bridge`** | Receives `BridgeStateSnapshot` for min-cost corridor selection (`SPEC-07 §6.1`) + canonical source/destination bridge events into `ArrivalVerifier`. | Preserves `ConfirmationPolicy` finality depth and TLA+-verified `CrossChainSagaStore` global `receipt_res` CAS (`FC-07`). |
| **`hpm-api`** | Reads `PublishedSnapshot` + subscribes to live delta stream for `GET /v1/positions`, `GET /v1/review/latest`, and WebSocket/SSE telemetry (`SPEC-09`). | Preserves zero-custody POST guard (`INV-CLI-06`) and K8s `NetworkPolicy` isolation (`SPEC-08 §6.2`). |

---

## 6. Performance, Memory & Backpressure Budgets

### 6.1 Per-Block Processing Latency SLOs (2-vCPU Dedicated Indexer Core Budget)

| Pipeline Stage | Ethereum Mainnet (`12 s` block) p50 / p99 | Base Post-Denim (`200 ms` block) p50 / p99 | Optimism (`2 s` block + `200 ms` FB) p50 / p99 | Arbitrum One (`250 ms` Nitro) p50 / p99 |
| :--- | :---: | :---: | :---: | :---: |
| **Ch1 Logs + Ch2 `BundleState` Extraction** | `1.2 ms` / `4.0 ms` | `0.4 ms` / `1.5 ms` | `0.8 ms` / `2.5 ms` | `0.6 ms` / `2.5 ms` |
| **Discovery Classification (Tier 1 + Tier 2)** | `0.5 ms` / `2.5 ms` | `0.2 ms` / `1.0 ms` | `0.3 ms` / `1.5 ms` | `0.3 ms` / `1.5 ms` |
| **Ch3 Selective `evm2` Replay (Bounded `< 5%` txs)** | `2.0 ms` / `15.0 ms` (hard cap) | `0.5 ms` / `5.0 ms` (hard cap) | `1.0 ms` / `10.0 ms` (hard cap) | `0.8 ms` / `6.0 ms` (hard cap) |
| **Hybrid Materialization (Slot Decode + MDBX View)** | `1.5 ms` / `8.0 ms` | `0.5 ms` / `3.5 ms` | `1.0 ms` / `5.0 ms` | `1.2 ms` / `6.0 ms` |
| **`validate_invariants()` + CoW SoA Update** | `0.4 ms` / `1.5 ms` | `0.3 ms` / `1.2 ms` | `0.4 ms` / `1.5 ms` | `0.4 ms` / `1.5 ms` |
| **Single ACID `redb` Commit (`Durability::Immediate`)** | `1.5 ms` / `5.0 ms` | `1.2 ms` / `4.0 ms` | `1.5 ms` / `5.0 ms` | `1.5 ms` / `5.0 ms` |
| **In-Memory `watch`/IPC Broadcast + `FinishedHeight`** | `0.2 ms` / `0.8 ms` | `0.2 ms` / `0.8 ms` | `0.2 ms` / `0.8 ms` | `0.2 ms` / `0.8 ms` |
| **Total End-to-End Block Budget (Excl. Async `.rkyv` Disk)** | **`7.3 ms` / `< 37 ms` (SLO `< 50 ms`)** | **`3.3 ms` / `< 17 ms` (SLO `< 20 ms`)** | **`5.2 ms` / `< 26 ms` (SLO `< 40 ms`)** | **`5.0 ms` / `< 24 ms` (SLO `< 35 ms`)** |
| **Crash-Atomic `.rkyv` Disk Flush (NVMe, Background/Cadenced)** | Every block (`4–12 ms`) | Every `5` blocks / `1 s` (WAL every block!) | Every block (`4–10 ms`) | Every `4` blocks / `1 s` (WAL every block!) |

### 6.2 Memory & Storage Footprints (Per Chain, `25,000` Indexed Pools + Bridges + Protocols)

- **Working `PoolSnapshot` v8 + `BridgeStateSnapshot` + `ProtocolStateSnapshot`:** `~48–96 MiB` RSS (contiguous SoA + RoaringBitmaps + CSR; 2 generations resident during atomic swap -> `< 200 MiB` peak).
- **Reverse Slot & Proxy Indices (`slot_to_pool`, `beacon_to_proxies`, `factory_watch`):** `< 32 MiB` RSS.
- **Channel-3 `evm2` Scratchpad (`Evm2ReplaySession` + zero-clone `LayeredOverlayDb` / `CoWStateDelta`):** `< 64 MiB` RSS (reset every block; active `evm2::Version::memory_limit = 64 MiB` `DEFAULT_SIM_MEMORY_LIMIT_BYTES` -> `SimError::ResourceBudgetExceeded`).
- **`redb` Undo WAL (256-block rolling window + persisted discovery/codehash registry):** `~150–400 MiB` on NVMe PVC.
- **Total ExEx #2 Overhead Inside Reth Host Process:** **`< 350 MiB` RSS** (never starving Reth's MDBX page cache!).

### 6.3 Backpressure & Node-Safety Controls

- **Zero Node Stalling:** ExEx #2 MUST NEVER hold up Reth's `ExExManager` pruning barrier indefinitely. If disk I/O or IPC latency causes `ExExHead` lag `> 16` blocks (Ethereum) or `> 50` blocks (Base 200 ms), ExEx #2 enters **Catch-Up Fast Mode**: disables Channel-3 non-critical tracing (retaining `SilentWatchedStorageMutation` only), defers `.rkyv` disk writes to tip catch-up (keeping `redb` WAL intact), and emits `W9251`/`E9005` (`ExExFinishedHeightStalled`) Prometheus telemetry (`hpm_exex_indexer_head_lag_blocks`, `hpm_exex_indexer_block_duration_ms`, `hpm_exex_indexer_ch3_trimmed_total`, `hpm_exex_indexer_reorgs_total`).

---

## 7. Threat Model, Verification Matrix & Phased Rollout Plan

### 7.1 Adversarial Threat Model & Concrete Defenses

| Threat ID | Attack Vector / Failure Mode | Mandatory Defense in `SPEC-15` |
| :--- | :--- | :--- |
| **`T15-01`** | **Fake-Pool / Honeypot `CREATE2` Flood** — Attacker deploys hundreds of spoofed UniV2/CLMM contracts in one block to bloat `PoolSnapshot` or poison `hpm-routing`. | Tier-2 unknown deployments capped at `MAX_UNKNOWN_PROBES_PER_BLOCK = 16`, scanned for `SELFDESTRUCT` (`E3033`) and EIP-7702 (`E3034`), and strictly quarantined as `DiscoveryTrustTier::UnverifiedHeuristic` (excluded from `PoolBitmaps::active_pools`!). |
| **`T15-02`** | **Silent Proxy Implementation Upgrade / Storage Slot Drift** — Upgradeable proxy changes storage layout without emitting `Upgraded`, causing direct slot decoder to return corrupted reserves/nonces. | Channel 2 watches EIP-1967/Beacon/Unitroller/Safe slots directly with zero log dependency; `SlotDecoderBinding` is strictly keyed by `verified_impl_codehash`; any change invalidates Tier A immediately, falls back to Tier B local MDBX view, and fires `E3032` `ProtocolRiskSignal`; periodic ground-truth cross-check catches drift with `E9201`. |
| **`T15-03`** | **Channel-3 Selective Trace DoS Block** — Hostile block packs 200 deeply nested non-emitting txs to exhaust per-block CPU and stall `FinishedHeight`. | Strict `MAX_CH3_TXS_PER_BLOCK = 32` + `MAX_CH3_TIME_BUDGET_MS` priority scheduler sheds excess traces (`W9251`) while preserving 100% exact post-block state via Channel 2 + Tier B view materialization. |
| **`T15-04`** | **Deep L1/L2 Reorg or Process Crash Mid-Commit** — Torn snapshot/WAL state or leaked phantom pools/bridge fills from orphaned fork. | Single ACID `redb` write transaction pairs `blocks`, `block_deltas`, `aux_deltas` (`RequirePresent`), discovery/bridge/protocol undo tables, and `exex_checkpoints`; `FinishedHeight` sent strictly post-`fsync`; `ChainReverted`/`ChainReorged` unwinds in reverse order and emits `EntityReorged`. |
| **`T15-05`** | **Premature Cross-Chain Bridge Credit on Unfinalized Block** — L2 sequencer reorg drops an observed `FilledV3Relay`/`MintAndWithdraw` fill. | ExEx #2 tags every bridge event with `(block_number, block_hash)` and never bypasses `hpm-bridge::ArrivalVerifier` `ConfirmationPolicy` (`SafeWithDepth`/`Finalized`) or `CrossChainSagaStore` global `receipt_res` CAS. |
| **`T15-06`** | **Local IPC Spoofing or Memory-Safety Bug in Zero-Copy Reader** — Malicious local process injects malformed `rkyv` bytes or triggers `mmap` SIGBUS/UB. | Unix socket `0600` + `SO_PEERCRED` UID verification; `crc32c` + `rkyv::access` (`bytecheck`); zero `unsafe` `memmap2` in `crates/hpm-*` (safe `PoolSnapshot::read_aligned_file` + `validate_archived_snapshot`). |

### 7.2 Acceptance & Verification Gate Matrix

| Gate ID | Verification Target | Executable Test / Proof Method |
| :--- | :--- | :--- |
| **`I15-01`** | **Workspace Policy & Isolation Gates** | `xtask no-dyn` (0 `dyn`/0 `unsafe`), `xtask check-signer-isolation` (0 path from ExEx crates to `hpm-exec`), `xtask check-heldout` (0 held-out addresses), `cargo clippy --workspace --all-targets -- -D warnings`. |
| **`I15-02`** | **Direct vs Deep-Call Equivalence** | Synthetic & Anvil-fork replay executing UniV2/UniV3/UniV4/Solidly/Curve/Balancer/Morpho/Across mutations through 5-level nested router + Safe + Weiroll + `DELEGATECALL` proxy -> assert 0-wei difference between ExEx #2 `PoolSnapshot` v8 and fresh pinned `hpm-indexer` RPC hydration! |
| **`I15-03`** | **Silent Non-Emitting Mutation Detection** | Custom contract mutating EIP-1967 slot and reserve slot with **zero `LOG` opcodes** -> assert Channel 2 detects both, emits `ProxyImplementationChanged` (`E3032`), triggers Channel-3 `SilentWatchedStorageMutation`, and invalidates Tier-A slot decoder cleanly. |
| **`I15-04`** | **Tier-A Slot Decoder Ground-Truth Parity** | Differential fuzz/fork test comparing every `SlotLayoutKind` variant (`UniV2`, `SolidlyV2`, `UniV3`, `SlipstreamCl`, `UniV4`, `LBPair`, `BalancerV3`, `MorphoBlue`) against Tier-B local-MDBX `Evm2ReplaySession::static_view_call` views -> `0-wei` parity, plus injected mismatch proving `E9201` automatic failover! |
| **`I15-05`** | **Metamorphic `E3033`, EIP-7702 `E3034` & `HOOK_SAFE` Enforcement** | Deploy malicious pool with `SELFDESTRUCT`, EIP-7702 delegated EOA, and unknown UniV4 hook -> assert `E3033`/`E3034` rejection, `HookPolicy::Denied`, and exclusion from `active_pools` & `hook_safe_pools`. |
| **`I15-06`** | **Adversarial Reorg & Crash-Recovery Proof** | Inject multi-block `ChainReorged` + `ChainReverted` spanning structural new-pool creation, tick expansion, proxy upgrade, and bridge fill -> assert bit-for-bit restoration of `PoolSnapshot` v8, `BridgeStateSnapshot`, `ProtocolStateSnapshot`, and `redb` tables, with zero premature `FinishedHeight` emission! |
| **`I15-07`** | **Cross-Spec IPC Contract Parity (`SPEC-14` <-> `SPEC-15`)** | Integration test running `hpm-exex-indexer` + `hpm-exex-sentinel` over `/run/hpm/exex-indexer.sock`: verify `SentinelWatchlistSync` -> `WatchlistAck` revision lock, `ProtocolRiskSignal` delivery on `lane_id = 0` under `lane_id = 1` flood, and `PublishedSnapshotHeader` (`format_version = 8`) zero-copy read. |
| **`I15-08`** | **Arbitrum One Nitro Adapter Parity** | Replay recorded Nitro `BroadcastFeedMessage` (`l2Msg`) frames + local Nitro trace diffs through `hpm-nitro-adapter` -> `hpm-exex-indexer` -> assert identical `PoolSnapshot` v8 and `BridgeStateSnapshot` output as RPC baseline. |
| **`I15-09`** | **2-vCPU Latency & Memory Benchmark Gate** | 2-vCPU pinned `criterion` benchmark over `25,000`-pool Base Denim `200 ms` synthetic block stream + Channel-3 DoS block -> assert p99 `< 20 ms` (Base), `< 50 ms` (Mainnet), RSS `< 350 MiB`, and `W9251` graceful shedding with 0 state drift. |

### 7.3 Phased Implementation Rollout Plan

1. **Phase A — Reth-Free Core & Offline Differential Parity (`crates/hpm-exex-core`, `crates/hpm-exex-indexer`):**
   - Implement `ChainFeedEvent`, `BundleDiffView`, `CanonicalStateReader`, `StateOverlayStack`, 3-channel extractor, all `SlotLayoutKind` decoders + `E9201` cross-check, discovery fingerprinting, `redb` undo WAL, and `/run/hpm/exex-indexer.sock` `rkyv` IPC.
   - Prove `I15-01`–`I15-06` and `I15-09` in CI using deterministic `InMemoryFixture` + real-EOA Anvil fork replays (zero Reth node required in standard CI!).
2. **Phase B — Base Denim (`200 ms`) & Ethereum L1 Reth Hosts (`integrations/hpm-reth-base`, `integrations/hpm-reth-mainnet`):**
   - Stand up isolated Reth host workspaces with separate `Cargo.lock`s, wiring `ExExNotification` + `ExExEvent::FinishedHeight` + local MDBX `StateProvider` adapter.
   - Run in **Shadow Verification Mode** alongside existing `hpm-indexer` `erpc` sync for `>= 50,000` Base blocks and `>= 7,200` Ethereum blocks, asserting `0-wei` pool/bridge/lending parity and `< 20 ms` / `< 50 ms` latency SLOs.
3. **Phase C — ExEx #1 Sentinel Integration & Optimism Flashblocks (`integrations/hpm-op-reth`):**
   - Enable live `ProtocolRiskSignal` (`lane_id = 0`), `SentinelWatchlistSync` <-> `WatchlistAck`, and OP Stack `op-reth` 200 ms Flashblocks Layer-1 projection.
   - Connect `hpm-bridge::ArrivalVerifier` and `hpm-runtime` (`INV-DS-03`) to consume live `PublishedSnapshot` streams with automatic fallback to `erpc` (`SPEC-08`) on local node maintenance.
4. **Phase D — Arbitrum One Nitro Parity (`crates/hpm-nitro-adapter`) & Production Cutover:**
   - Deploy `hpm-nitro-adapter` consuming self-hosted Nitro sequencer feed relay (`:9642`) + local Nitro IPC, verifying `I15-08` parity across Arbitrum One AMMs, bridges, and lending markets.
   - Promote `hpm-exex-indexer` to primary local data plane across all 4 chains with `erpc` (`SPEC-08`) retained as automatic failover and zero-infrastructure portable mode.
