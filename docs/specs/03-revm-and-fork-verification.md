# Specification 03: Local `evm2` Simulation & Foundry Ephemeral Fork Verification

- **Spec ID**: `SPEC-03`
- **Status**: `IMPLEMENTED (Phase 1–6 Core + evm2 1.0.0 Migration)`
- **Owner**: `@lang-sim-architect`
- **Primary Crate(s)**: `crates/hpm-sim`, `crates/hpm-rpc`, `crates/hpm-domain`, `crates/hpm-registry`
- **Stack Qualification Basis**: Qualified single-family Rust/EVM dependency pins (`ADR-013`, amended by decision D4 on 2026-11-30 and `evm2 =1.0.0` migration on 2026-12-03: `evm2 =1.0.0` with `default-features = false, features = ["std", "map-foldhash", "parse", "asm-keccak", "c-kzg", "blst", "portable"]`, engine-neutral `base-common-{genesis,l1-fees,flz,consensus}@990694f`, quarantined single-file `base_b20_fallback.rs` on `base-common-evm@990694f`, zero `revm-inspectors`, zero `secp256k1`, zero `gmp-mpfr-sys`, zero duplicate core crates)
- **Amended**: 2026-11-30 by [ADR-003](../adr/003-real-eoa-ephemeral-fork-proofs.md) Amendment 1 (D7, fork-proof clock control), D4 (Base Denim rules in-process), [ADR-029](../adr/029-accounts-enforcement-approval-and-state.md) (sealed executables); 2026-12-03/04 by `evm2 =1.0.0` engine migration and [ADR-030](../adr/030-reth-exex-live-simulation-and-state-indexing.md) (`Evm2ReplaySession`, `LayeredOverlayDb`, `CoWStateDelta`, `derive_subblock_overlay`)
- **Related Specifications**:
  - [01-hcl-language.md](./01-hcl-language.md) (Compiled IR & contract verification)
  - [02-flow-graph-and-execution.md](./02-flow-graph-and-execution.md) (Lowered `AtomicBundle`s & async boundary re-simulation)
  - [04-position-accounting.md](./04-position-accounting.md) (Realizable unwind valuation & scam/drain guards)
  - [05-protocols-and-contracts.md](./05-protocols-and-contracts.md) (Verified ABIs & codehashes for revert/event decoding)
  - [08-erpc-and-data-layer.md](./08-erpc-and-data-layer.md) (eRPC RPC-only gateway)
  - [13-desired-state-engine.md](./13-desired-state-engine.md) (gate before each signature, state lifecycle and crash points of the schema-2.0.0 engine)
  - [14-reth-exex-live-protection-and-onnx.md](./14-reth-exex-live-protection-and-onnx.md) (ExEx #1 live counterfactual replay over `Evm2ReplaySession` & `LayeredOverlayDb`)
  - [15-reth-exex-state-discovery-and-indexer.md](./15-reth-exex-state-discovery-and-indexer.md) (ExEx #2 selective Channel-3 deep-call replay & Tier-B local views over `Evm2ReplaySession`)

---

## 1. Non-Negotiable Simulation & Fork Proof Invariants

1. **100% Local EVM Execution (`REQ-D01`)**: Every transaction simulation runs **100% locally in-process** inside **`evm2` (`=1.0.0`)** (`default-features = false, features = ["std", "map-foldhash", "parse", "asm-keccak", "c-kzg", "blst", "portable"]` — zero `revm-inspectors`, zero `secp256k1`, zero `gmp-mpfr-sys`, zero `op-revm`) across **Ethereum Mainnet**, **Optimism Mainnet**, **Arbitrum One**, and all **standard Base DeFi transactions** (via native `OpBaseEvmTypes` + `TxHandlerHooks` and engine-neutral `base-common-{genesis,l1-fees,flz,consensus}@990694f`). Base Beryl/Cobalt/Denim native precompile calls (`B20_FACTORY`, `ACTIVATION_REGISTRY`, `POLICY_REGISTRY`, `NONCE_MANAGER`, `TX_CONTEXT`, and dynamic `0xb2...` / `[0xef]` B20 tokens) transparently dispatch through a **single quarantined crate-private file** (`crates/hpm-sim/src/base_b20_fallback.rs` backed by `base-common-evm@990694f` / `revm =43.0.3` / `alloy-evm =0.39.0`, matching `base-anvil` v1.5.1 byte-for-byte under decision D4) until `base/base` PR `#6268` and `base-anvil` land on `evm2 1.0.0`. Zero `evm2`, `revm`, `alloy-evm`, or `base-common-evm` types leak into `hpm-sim`'s public API, and active `evm2::Version::memory_limit` (`64 MiB` default `DEFAULT_SIM_MEMORY_LIMIT_BYTES`) maps OOM halts (`InstrStop::MemoryLimitOOG`) cleanly to `SimError::ResourceBudgetExceeded`. Base upgrades are whitelisted up to **Denim** (`BaseUpgradeId::Denim`, `BASE_DENIM_TIMESTAMP = 1_793_901_600`); B20 precompile tokens execute in-process; no static activation admin is wired. A step is refused with `E7103` when the block's Base upgrade is above the supported ceiling, the approval window crosses a scheduled upgrade, a pinned Base predeploy's codehash differs from the manifest, or the B20 canary (one version-sensitive read by `eth_call` and by `hpm-sim` at the same block) disagrees; a daily `base-upgrade-watch` job reports upstream upgrades the pin does not schedule, and from DS-1 (task 26.2) v2 certification also requires live L1 `ProtocolVersions` schedule evidence. External simulation APIs (Tenderly, Alchemy Simulate, Blowfish, Blocknative, MetaMask Simulation) are **strictly forbidden** in all production and CLI paths.
2. **RPC-Only State Backing**: Remote chain state is fetched exclusively via `ErpcClient` (`crates/hpm-rpc`) pointed at the local eRPC gateway (`http://127.0.0.1:4000/main/evm/{chain_id}`), pinned to an explicit **block hash** (`BlockRef`). Missing RPC state returns `SimError::MissingWitness` / `RpcUnavailable` — NEVER an empty account or zero storage slot.
3. **Final Lowered Artifact Fidelity**: Simulation MUST execute the **exact final lowered artifact** (`Weiroll` payload, `Makina` proof-wrapped calldata, `Multicall3` batch, or `RawCalldata` sequence) from the exact `sender` / `executor` context after all flow-graph optimizations (netting, approval coalescing, swap consolidation) have completed. Simulating individual pre-optimization fragments does NOT qualify a plan for approval. On the schema-2.0.0 path the exact final artefact is the `SealedExecutable` (an EOA transaction or a SafeTx): its unsigned bytes are simulated as a sequence at the plan block and again at every gate block, and its exact signed envelope is simulated from the real submitter before broadcast ([SPEC-13](./13-desired-state-engine.md) §3).
4. **Untrusted External Swap Quotes Verified Locally (`XSPEC-07`)**: When a user explicitly opts into a CLI external swap quote provider (e.g., 1inch v6), the returned opaque calldata is treated as untrusted bytes and MUST execute inside local `evm2` as part of the composed bundle before approval (preserving the wire-compatible receipt domain `EXTERNAL_QUOTE_RECEIPT_DOMAIN = "hpm.dev/v1/external-quote-revm-receipt"`).
5. **ZERO Account Impersonation on Ephemeral Fork Proofs (`REQ-D03`)**: End-to-end Foundry fork proofs on **Ethereum Mainnet** and **Base** MUST NEVER use sender-impersonation cheatcodes or RPC impersonation methods (specifically, `vm.prank`, `vm.startPrank`, and `anvil_impersonateAccount` are **strictly prohibited** in execution proofs). Proofs MUST fund a real derived ephemeral EOA on the local fork and broadcast **real ECDSA-signed EIP-1559 transactions** through the exact compiled calldata/Weiroll/Multicall3 pipeline. State cheats (`anvil_setBalance`, `anvil_setStorageAt`, `anvil_setCode`, `anvil_setNonce`, `anvil_dealERC20`, `anvil_setERC20Allowance`, `vm.deal`, `vm.store`, `vm.etch`) and the other impersonation methods (`anvil_autoImpersonateAccount`, `hardhat_impersonateAccount`, `--auto-impersonate`) are equally prohibited, and so is every other `anvil_*`, `hardhat_*` or `evm_*` method and Forge `vm.*` cheatcode except the clock pair below (closed allowlist, ADR-003 C8; the pinned `base-anvil` also accepts the `hardhat_*` aliases of the state cheats (`hardhat_setBalance`, `hardhat_setStorageAt`, `hardhat_setCode`, `hardhat_setNonce`), `hardhat_mine`, `evm_snapshot`/`evm_revert`, `anvil_snapshot`/`anvil_revert`, `anvil_reset`, `anvil_loadState` and `anvil_setBlockTimestampInterval`). The node's genesis account #0 is the single permitted funding source and only ever sends signed transfers and swaps to fresh keys; no genesis account is a holder, owner, submitter, trader or recipient. **Permitted clock control (ADR-003 Amendment 1, D7):** a fork proof MAY advance a local fork's clock forward only, with `evm_increaseTime` immediately followed by `evm_mine` (and `evm_mine` alone to reach a confirmation depth), issued only by `ChainClock` in the fork-proof crate's clock module, never through eRPC, and only across a named gate shown from both sides (conditions C1 to C7 of ADR-003; requirement `SIM-003`).

---

## 2. Local `evm2` Simulation Engine Architecture (`REQ-D01`)

### 2.1 Engine-Agnostic State Backends, Zero-Clone Overlays & Replay Session (Zero `dyn`)

All public `hpm-sim` types are engine-neutral (zero `evm2`, `revm`, `alloy-evm`, or `base-common-evm` types in public signatures):

```rust
use alloy_primitives::{Address, B256, Bytes, U256};

/// Static-dispatch read trait (zero `dyn`) bridged into `evm2` via `LayeredOverlayDb`.
/// Enforces `TMPO19-13`/`19` (absent accounts return `Ok(None)`) and `TMPO19-29` (`code: None`).
pub trait SimStateRead {
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError>;
    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError>;
    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError>;
    fn block_hash(&self, block_number: u64) -> Result<B256, SimError>;
}

/// Closed enum selecting the local `evm2` database backing — static enum dispatch, zero trait objects.
#[derive(Clone, Debug)]
pub enum SimBackendDb {
    /// 100% offline air-gapped witness database loaded from `fixtures/witnesses/<chain>/<block_hash>/`.
    OfflineWitness(OfflineWitnessDb),
    /// Hash-pinned JSON-RPC fork backed strictly by local eRPC (`http://127.0.0.1:4000/main/evm/{id}`).
    ErpcFork(ErpcForkDb),
}

/// Zero-clone Copy-on-Write layered read stack (`active -> l2 -> l1 -> base`).
/// Replaces all `CacheDB::clone()` calls in `hpm-sim` and backs `hpm-exex-core::StateOverlayStack`.
pub struct LayeredOverlayDb<'a, B: SimStateRead> { /* base, l1, l2, active: Option<&'a CoWStateDelta> */ }

/// Closed enum dispatching chain-specific local `evm2` rules without trait objects (`FC-08`).
#[derive(Clone, Debug)]
pub enum ChainSimulator {
    /// Ethereum Mainnet (`chain_id = 1`, `evm2` Cancun/Prague/Osaka + BPO1/BPO2 `BlobParams`).
    EthereumMainnet(MainnetSimContext),
    /// Base Mainnet (`chain_id = 8453`, native `evm2` `OpBaseEvmTypes` + quarantined `base_b20_fallback.rs`).
    BaseMainnet(BaseSimContext),
    /// Optimism Mainnet (`chain_id = 10`, native `evm2` `OpBaseEvmTypes` + OP Stack L1 DA/operator fees).
    Optimism(BaseSimContext),
    /// Arbitrum One (`chain_id = 42161`, native `evm2` + 32M gas cap + Nitro Brotli posting fees).
    ArbitrumOne(ArbitrumSimContext),
}

/// Exact simulation failure taxonomy (zero panics, zero silent zero fallbacks).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SimError {
    #[error("missing state witness for key: {key}")]
    MissingWitness { key: String },
    #[error("eRPC state fetch failed on {chain} at block {block_hash}: {reason}")]
    RpcUnavailable {
        chain: hpm_domain::Chain,
        block_hash: B256,
        reason: String,
    },
    #[error("block hash mismatch / reorg detected: expected {expected}, observed {observed}")]
    ReorgDetected { expected: B256, observed: B256 },
    #[error("invalid EVM transaction envelope: {0}")]
    InvalidTxEnv(String),
    #[error("EVM halt or internal execution error: {0}")]
    EvmExecutionError(String),
    #[error("simulation memory or step budget exceeded")]
    ResourceBudgetExceeded,
    #[error("unsupported hardfork rules for chain {chain} at timestamp {timestamp} (pinned adapter cannot match chain rules)")]
    UnsupportedFork {
        chain: hpm_domain::Chain,
        timestamp: u64,
    },
    // Plus ScheduleUnverified, VerificationFailed, ExecutionIdMismatch, ContextMismatch, Math, Domain.
}
```

- **Unified Warm Replay Surface (`crates/hpm-sim/src/replay.rs`):** `Evm2ReplaySession<'a, B: SimStateRead>` retains `evm2`'s warm `InterpreterPool` and `StoragePool` across multi-tx execution (`execute_tx`, `execute_eth_tx`, `execute_raw_eip2718_tx` including OP `0x7e` deposits), zero-fee static reads (`static_view_call` / `static_view_bytes` via `Evm::call_tx` with `EvmFeatures::LOG_COLLECTION` disabled and zero Base L1/operator fees), and counterfactual rollback (`ReplayCommitMode::Commit` vs `ReplayCommitMode::Discard`). The free function `derive_subblock_overlay(&ChainSimulator, &B, &[Bytes], memory_limit_bytes) -> Result<CoWStateDelta, SimError>` executes OP 200 ms Flashblocks transactions on the fast uninspected `evm2` path for Layer-1 preconfirmation overlays (`SPEC-14` / `SPEC-15`).

### 2.2 Chain-Specific Execution Context Rules & `evm2` Audit Invariants (`TMPO19-*`)

1. **Ethereum Mainnet (`chain_id = 1`)**:
   - Executes 100% natively on `evm2 1.0.0` (`BaseEvmTypes`, `SpecId::CANCUN..=AMSTERDAM`) via `ExecutionConfig::for_spec_and_version(spec_id, version)` with `Version::memory_limit = 64 MiB` (`DEFAULT_SIM_MEMORY_LIMIT_BYTES`, configurable via `Simulator::with_memory_limit_bytes`) and EIP-7825 `tx_gas_limit_cap = Some(16_777_216)` from Osaka onward.
   - **BPO1/BPO2 Blob Pricing Rule**: Execution remains on `SpecId::OSAKA` while block-timestamp-derived `BlobParams` (`EthSpec::mainnet()`, e.g., `BlobParams::bpo2()` with target 14, max 21, update fraction `11_684_671`, `max_blobs_per_tx = 6`) explicitly populate `BlockEnv` blob fee parameters so `BLOBBASEFEE` and EIP-4844 pricing match Mainnet exactly.
   - **Gas Accounting**: Reports `tx_gas_used`, EIP-8037 `state_gas_spent`, and EIP-7623 `floor_gas` directly from `evm2::TxResult`. Effective gas price $= \min(\text{max\_fee\_per\_gas}, \text{base\_fee} + \text{max\_priority\_fee\_per\_gas})$. Base fee is burned; priority fee credits `block.beneficiary`.

2. **Base Mainnet (`chain_id = 8453`) & Optimism Mainnet (`chain_id = 10`)**:
   - **100% Native `evm2 1.0.0` Path (`crates/hpm-sim/src/op_base_evm.rs`)**: All Optimism transactions and all standard Base DeFi transactions execute natively on `evm2 1.0.0` using custom `OpBaseEvmTypes`, `OpBaseTxHooks` (`TxHandlerHooks<OpBaseEvmTypes>`), `OpBasePrecompileProvider` (`PrecompileProvider<OpBaseEvmTypes>`), and engine-neutral `base-common-{genesis,l1-fees,flz,consensus}@990694f` — **WITHOUT** linking `reth` or touching `revm`:
     - **Hardfork Resolution (`BaseUpgradeId`):** Resolves `Fjord..=Denim` (`BASE_DENIM_TIMESTAMP = 1_793_901_600`, `resolve_base_upgrade`) and fails closed (`SimError::UnsupportedFork`) on unknown/future upgrades (`Everest`, `Zenith`) or pre-Fjord blocks. Enforces Fjord..=Jovian `P256VERIFY` (`3,450` gas; Azul/Osaka uses `P256VERIFY_OSAKA` `6,900` gas), Granite (`112,687 B`) / Jovian (`81,984 B`) BN254 pairing input caps, and Isthmus/Jovian BLS12-381 input caps.
     - **L1 Data Fee, Operator Fee & Fee Vaults:** Over forked state (`BaseL1FeeConfig::LoadFromPredeploy`), `OpBaseTxHooks` reads `L1Block` (`0x4200000000000000000000000000000000000015`) slots `1, 5, 7, 8` via `evm.state_mut().storage_slot_untracked(...)`; over offline witness DBs, `BaseL1BlockInfo` maps directly to `base_common_l1_fees::L1FeeParams`. `OpBaseTxHooks::settle_transaction` refunds unused operator fee and credits `BaseFeeVault` (`0x4200...0019`), `L1FeeVault` (`0x4200...001a`), and `OperatorFeeVault` (`0x4200...001b`). `GasBreakdown` reports L2 execution gas fee, Fjord/Ecotone L1 DA fee (`L1FeeParams::calculate_tx_l1_cost`), and Jovian operator fee as **distinct line items** alongside total cost in `base_currency`. On `OpBaseFeeMode::StaticView` (`Evm::call_tx`), all L1/operator fees and fee-vault credits are skipped with zero dummy EIP-1559 envelope overhead.
   - **Quarantined Single-File Base B20 Fallback (`crates/hpm-sim/src/base_b20_fallback.rs`)**: Because `base/base@990694f` (`base-anvil v1.5.1`) still binds B20/policy/activation precompiles (`base-common-precompiles`) to `revm 43.0.3` + `alloy-evm 0.39.0` until upstream Draft PR `#6268` lands on `evm2 1.0.0`, `base-common-evm@990694f` + `base-common-chains@990694f` are strictly quarantined inside this single `pub(crate)` file. Any Base `>= Beryl` transaction or static view touching `B20_FACTORY` (`0xB20F...0000`), `ACTIVATION_REGISTRY` (`0x8453...0001`), `POLICY_REGISTRY` (`0x8453...0002`), `NONCE_MANAGER` (`0x8130...aa01`), `TX_CONTEXT` (`0x8130...aa02`), or a dynamic `0xb2...` / `[0xef]` B20 token is transparently routed through `base_b20_fallback.rs` (preserving exact `252,941` / `54,758` B20 gas parity with `base-anvil v1.5.1`) and its state diff is committed cleanly back into `CoWStateDelta`. Bit-for-bit `0-gas`, `0-wei` differential parity between native `OpBaseEvmTypes` and `base_b20_fallback.rs` is asserted in CI across Jovian & Denim (`pipeline::base_differential_parity_tests`).

3. **Arbitrum One (`chain_id = 42161`)**:
   - Executes natively on `evm2 1.0.0` (`CANCUN`/`PRAGUE`/`OSAKA`) with `ARBITRUM_TX_GAS_LIMIT_CAP = 32_000_000` and `ArbitrumSimContext` Nitro Brotli posting-fee accounting (plus `collects_tips` priority-tip support).

4. **Async Runtime Isolation, Zero-Clone Overlays & Concurrency**:
   - `evm2` execution is synchronous CPU-bound work; `hpm-sim` executes on a bounded dedicated blocking thread pool (`max_concurrent_sims = min(available_parallelism, 4)`, or `1` under the 1-vCPU benchmark envelope) and bridges `ErpcForkDb` misses through a dedicated runtime channel (parallelizing cold-account `get_balance`/`get_transaction_count`/`get_code` fetches via `tokio::try_join!`) — NEVER calling `block_on` directly on a single-threaded Tokio reactor worker.
   - Candidate simulations share ONE immutable `&SimBackendDb` read cache (with `Arc`-shared `SimBytecode` and lazily analyzed SIMD jump tables) layered under zero-clone `LayeredOverlayDb` / `CoWStateDelta` overlays (zero `CacheDB::clone()`, zero `HpmInspector::clone()`), resetting transaction warmth, refunds, and EIP-1153 transient storage cleanly between multi-tx steps.

5. **Enforced `evm2` Security & Sigma Prime Audit Invariants (`TMPO19-*`)**:
   - **Active Memory Ceiling (`Version::memory_limit`):** Default `64 MiB` (`DEFAULT_SIM_MEMORY_LIMIT_BYTES`) enforced inside `Memory::resize_evm`; `InstrStop::MemoryLimitOOG` maps deterministically to `SimError::ResourceBudgetExceeded` across Mainnet, Base/OP, Arbitrum, and `static_view_call`.
   - **`TMPO19-02` (Drop-Safe Scratch & Scoped Inspection):** `ExecutedTx` auto-discards uncommitted scratch state on `Drop` and forbids swapping inspectors mid-frame.
   - **`TMPO19-08` (Legacy Flat `gasPrice`):** Legacy envelopes never zero `max_priority_fee_per_gas` on flat `gasPrice`.
   - **`TMPO19-13` & `TMPO19-19` (Absent vs Empty & Deletion Shadowing):** Absent/destroyed accounts return `Ok(None)`, never fabricated `Ok(Some(empty))`; `CoWStateDelta` shadows deletions with explicit `None` and wipes storage (`AccountStorageOverlay { wiped: true, .. }`) across recreate boundaries.
   - **`TMPO19-16` & `TMPO19-20` (Full `U256` `BlockEnv`):** Block environment preserves full-width `U256` fields without lossy narrowing.
   - **`TMPO19-24` (Epoch Cache Hygiene):** `Evm2ReplaySession` invalidates internal read caches on every overlay mutation or block/chain context reset.
   - **`TMPO19-25` (Precompile Warmth Delegation):** `OpBasePrecompileProvider` delegates `precompile_ids()` faithfully to `evm2`'s prewarming logic.
   - **`TMPO19-29` (Code-Stripped Account Info):** `SimStateRead::basic_account` returns `SimAccountInfo { code: None, .. }`; bytecode is loaded strictly through `code_by_hash` (with fail-closed rejection of malformed EIP-7702 bytecodes and balanced `CallFrame` accounting on top-level runtime OOG).

---

## 3. State Diffing, Asset Deltas, Decoding & Scam/Drain Guards (`REQ-D02`)

### 3.1 Seven-Step Mandatory Local Simulation Pipeline

For every `AtomicBundle` (or sequential `RawCalldata` batch):
1. **Pin & Verify Context**: Pin `BlockRef(chain, number, hash, parent_hash, state_root, timestamp)` via eRPC using **EIP-1898 block-hash parameters** wherever supported (explicitly distinguishing a **hypothetical child block** for pre-submission simulation vs. **historical pre-tx replay** starting from parent block state plus preceding transactions and required system transitions); verify all referenced `ContractSource` runtime codehashes across all **6 live proxy kinds** (`Eip1967`, `Eip1967Beacon`, `Eip1167Clone`, `Eip2535Diamond` per-selector facets, `CompoundMTokenDelegator`, `CompoundUnitroller`), check for CREATE2 metamorphic `SELFDESTRUCT` (`E3033`), and detect unexpected EIP-7702 (`0xef0100`) EOA delegations on senders/targets/recipients (`E3034` / `AnomalyKind::UntrustedCodeExecution`) against `contracts/manifest.toml` (`E3031`/`E3032` on drift — GPT-6.2-sol Failure Case #2). If the pinned EVM adapter cannot match the block's hardfork rules, fail closed with `SimError::UnsupportedFork` (GPT-6.2-sol Failure Case #8).
2. **Pre-State Observation**: Inside the pinned `evm2` state (before state mutation), observe exact pre-state native ETH balance, ERC-20 `balanceOf` and `allowance` for all touched `(owner, token, spender)` tuples, ERC-721/1155 ownership, and protocol-level debt/collateral/health-factor readings via warm `Evm2ReplaySession::static_view_call` / `static_view_bytes` (`Evm::call_tx`, `LOG_COLLECTION` disabled, zero Base L1/operator fees, transparent B20 read fallback) and `ProtocolAdapter::observe`. (Never guess ERC-20 storage slot layouts!)
3. **Exact Artifact Execution with Inspector**: Execute the compiled artifact (`Weiroll` / `Makina` / `Multicall3` / `RawCalldata`) with concrete static-dispatch `HpmInspector` (`InspectorConfig::without_steps()` — zero per-opcode stepping overhead) composed via `evm2`'s tuple combinator with the native `SparseTable` `HpmAccessListInspector` (`ACCESS_LIST_OPCODES` = 11 account/storage opcodes when `AccessListMode::Enabled` for final certification; zero-overhead `AccessListMode::Disabled` during `simulate_candidates` top-N screening; zero `revm-inspectors`, zero `evm2-inspectors`, zero inspector cloning) recording:
   - Full internal call tree (`CallFrame`: depth, call type `CALL`/`STATICCALL`/`DELEGATECALL`/`CREATE`/`CREATE2`, caller, target, bytecode_address, codehash, value, gas_used, input, output, succeeded, committed)
   - Every emitted EVM log (`address`, `topics`, `data`) — **including mandatory detection of Gnosis Safe `ExecutionFromModuleFailure(address)` (`MODULE_FAILURE_SIG`, `keccak256("ExecutionFromModuleFailure(address)")`)** and committed ERC-20 silent `false` returns (`E7002-ERC20-FALSE`) so a Safe module or silent-false ERC-20 call whose top-level transaction returned `true` is NEVER misclassified as `success = true`!
   - Touched accounts, storage slot reads/writes (`slot -> (pre_val, post_val)`), `SELFDESTRUCT` records, and code deployments/modifications.
4. **Post-State Observation & Reconciliation**: Commit the simulated state onto the isolated `CoWStateDelta` overlay (never onchain!) and re-run `balanceOf`, `allowance`, and `ProtocolAdapter::observe` on the post-state via the same warm `Evm2ReplaySession`. Reconcile log-derived `Transfer` deltas against actual post-minus-pre `balanceOf` deltas (catches fee-on-transfer, rebasing tokens like `stETH`, and silent non-standard transfers that omit `Transfer` logs!).
5. **Revert & Event Decoding**:
   - On revert: decode standard `Error(string)` (`0x08c379a0`), Solidity `Panic(uint256)` (`0x4e487b71` with exact panic reason name), and custom errors against `hpm-registry` verified ABIs via `alloy-dyn-abi`, attaching the deepest failing `CallFrame` and HCL `SourceSpan`.
   - On success: decode all logs against verified ABIs into typed `DecodedEvent` entries.
6. **Economic Dual Valuation & Scam/Drain Invariant Check**:
   - Compute pre-state and post-state `DualValuation` (`onchain_mark_base` vs `swap_realizable_base`, `SPEC-04`).
   - Run all 7 mandatory `AnomalyGuard` assertions (Section 3.2).
7. **Issue `SimulationCertificate`**: Bind the exact **`ExecutionId`**, artifact calldata hash, `BlockRef`, verified codehashes & proxy implementations, compiler/lowering version, policy hash, quote expiries, and assertion results into an immutable `SimulationCertificate` with cryptographic `approval_digest`. Any late mutation or state drift invalidates `ExecutionId` (GPT-6.2-sol Failure Case #1).

### 3.2 Scam / Drain & Safety Invariant Assertions (`AnomalyAlert`)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    /// Informational telemetry (e.g. minor rounding dust).
    Info,
    /// Requires explicit user acknowledgement before signing.
    Warning,
    /// Hard fail-closed block: plan CANNOT be approved under current RiskMandate.
    Critical,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Net post-execution base-currency value dropped beyond `risk_mandate.max_drain_bps`.
    NetBaseValueDrain {
        pre_base_raw: String,
        post_base_raw: String,
        loss_base_raw: String,
        loss_bps: u32,
        threshold_bps: u32,
    },
    /// Realizable swap worth diverges sharply from onchain accounting mark (exit trap / honeypot / illiquidity).
    ValuationSpreadAnomaly {
        onchain_mark_base_raw: String,
        swap_realizable_base_raw: String,
        spread_bps: u32,
        threshold_bps: u32,
    },
    /// Approval granted for `U256::MAX` or to a spender outside allowlisted contracts.
    UnexpectedApproval {
        token: hpm_domain::AssetId,
        spender: Address,
        allowance_raw: String,
        is_unlimited: bool,
    },
    /// Call or DELEGATECALL targeted an unverified or unexpected codehash.
    UntrustedCodeExecution {
        target: Address,
        call_type: String,
        observed_codehash: B256,
    },
    /// Positive output tokens/shares exited to an address outside declared recipients / AccountScope.
    RecipientMismatch {
        asset: hpm_domain::AssetId,
        expected_recipient: Address,
        actual_recipient: Address,
        amount_raw: String,
    },
    /// Account-level lending health factor violated `intermediate_floor_bps` or `final_band`.
    HealthFactorViolation {
        protocol: String,
        observed_hf_bps: u32,
        required_min_bps: u32,
    },
    /// Balance change did not match emitted ERC-20 Transfer logs (hidden fee-on-transfer or tax token).
    HiddenTransferTax {
        asset: hpm_domain::AssetId,
        logged_delta_raw: String,
        actual_delta_raw: String,
        unexplained_bps: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AnomalyAlert {
    pub alert_id: String,
    pub severity: AlertSeverity,
    pub kind: AnomalyKind,
    pub summary: String,
    pub blocks_approval: bool,
}
```

### 3.3 Unified `SimulationReport` DTO (`XSPEC-02`, aligned with `#10`)

```rust
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SimulationReport {
    pub schema_version: String,
    pub plan_id: hpm_domain::PlanId,
    pub bundle_id: u32,
    pub block_ref: hpm_domain::BlockRef,
    pub success: bool,
    pub revert_reason: Option<DecodedRevert>,
    pub token_deltas: Vec<TokenDeltaDto>,
    pub approval_deltas: Vec<ApprovalDeltaDto>,
    pub dual_valuation: hpm_domain::DualValuation,
    pub gas_breakdown: GasBreakdown,
    pub decoded_events: Vec<DecodedEventDto>,
    pub state_diff_summary: StateDiffSummary,
    pub risk_alerts: Vec<AnomalyAlert>,
    pub approval_digest: B256,
    pub certificate: Option<SimulationCertificate>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GasBreakdown {
    pub chain: hpm_domain::Chain,
    pub tx_gas_used: u64,
    pub gas_limit: u64,
    pub base_fee_wei: String,
    pub priority_fee_wei: String,
    pub effective_gas_price_wei: String,
    pub execution_fee_wei: String,
    /// Non-zero on Base / Optimism (Fjord/Ecotone L1 DA cost via `base_common_l1_fees::L1FeeParams::calculate_tx_l1_cost`).
    pub l1_data_fee_wei: String,
    /// Non-zero on Base / Optimism (Jovian operator fee).
    pub operator_fee_wei: String,
    pub total_native_fee_wei: String,
    pub total_fee_base_raw: String,
}
```

#### Requirement: `SIM-001` Honeypot & Drain Detection Before Signing
If a simulated bundle (including an external 1inch swap route) transfers out `10,000 USDC` of base value and leaves the account with tokens whose realizable unwind value is `< 9,925 USDC` under a `max_drain_bps = 75` mandate, `hpm-sim` SHALL emit a `Critical` `AnomalyAlert::NetBaseValueDrain` (or `ValuationSpreadAnomaly`) with `blocks_approval = true`, omit `SimulationCertificate`, and block execution.

##### Scenario: Malicious external quote draining funds to attacker address
- **GIVEN** an opt-in external swap quote whose returned calldata sends `90%` of output tokens to an unauthorized address `0xBAD0...`
- **WHEN** `hpm simulate` executes the exact returned calldata locally in `evm2`
- **THEN** post-state `balanceOf` reconciliation detects both `AnomalyKind::RecipientMismatch` and `AnomalyKind::NetBaseValueDrain` (`9,000 bps > 75 bps`)
- **AND** `SimulationReport.certificate` is `None`, `can_approve` is `false`, and CLI/UI display a blocking Critical Scam/Drain Warning.

---

## 4. End-to-End Foundry Ephemeral Fork Proofs Without Sender Impersonation (`REQ-D03`)

Local `evm2` simulation proves deterministic EVM semantics inside our simulator; **Foundry Ephemeral Fork Proofs** independently prove end-to-end real-world execution (real RLP-encoded EIP-1559 envelopes, real secp256k1 ECDSA signatures, real `ecrecover`, real nonces, real mempool/mining inclusion, and real onchain contract interactions) on live **Ethereum Mainnet** and **Base** forks using Foundry `anvil`, `forge`, and `cast` (`v1.10.0`).

### 4.1 Strict Anti-Fake-Execution Policy

> **HARD PROHIBITION**: Execution proofs MUST NEVER impersonate accounts or spoof `msg.sender`. Neither Forge `vm.prank` / `vm.startPrank` nor Anvil `anvil_impersonateAccount` / `--auto-impersonate` may be used to execute plan transactions. Nor may any state cheat (`anvil_setBalance`, `anvil_setStorageAt`, `anvil_setCode`, `anvil_setNonce`, `anvil_dealERC20`, `anvil_setERC20Allowance`, `vm.deal`, `vm.store`, `vm.etch`) be used in an execution proof. Any test using sender impersonation or a state cheat is **automatically rejected by CI** (checked by the opengrep rules in `.opengrep/rules/`, run by the `sast-opengrep` job; extended in DS-0 to a closed allowlist: every `anvil_*`, `hardhat_*` and `evm_*` method and every `vm.*` cheatcode except `evm_increaseTime` and `evm_mine`, which in Rust only the fork-proof clock module may issue, also in `scripts/**/*.sh`; ADR-003 C8).

**Permitted clock control (ADR-003 Amendment 1).** A fork proof may advance the clock of a local fork node under all of these conditions:

| # | Condition |
|---|---|
| C1 | Only `evm_increaseTime(seconds)` immediately followed by `evm_mine`, and `evm_mine` alone to produce empty blocks. |
| C2 | Forward only (`seconds > 0`); `evm_setNextBlockTimestamp`, `evm_setTime`, `anvil_setTime` and `anvil_mine` with a timestamp interval stay forbidden, as do `anvil_setBlockTimestampInterval` (it jumps the clock on a plain `evm_mine`), `hardhat_mine` with an interval, and `evm_snapshot`/`evm_revert`, `anvil_snapshot`/`anvil_revert`, `anvil_reset` and `anvil_loadState` (each can move the clock and the state backwards). |
| C3 | Only on the loopback RPC of a node the harness spawned (stock `anvil` or the pinned `base-anvil`), never through eRPC or a shared endpoint. |
| C4 | One call site: in Rust only `ChainClock` in the fork-proof crate's clock module issues clock RPCs; production crates never do. |
| C5 | Every advance crosses a named gate with evidence from both sides: (a) a protocol time gate fails before and succeeds after; (b) an approval deadline holds before and reverts after; (c) for rewards that accrue per second, `hpm plan` shows no harvest due before and a due harvest after, and the advance is no longer than the fact proofs measured. The proof log records the gate kind, the seconds advanced and the block number and timestamp before and after. |
| C6 | Certificates made on a warped fork are evidence for that fork only. Only an explicit local-fork configuration (`[runtime] mode = "local-fork"`, loopback URLs, `web3_clientVersion` `anvil/…`, matching chain id) makes the runtime read time from the chain head; it is never inferred from a URL. |
| C7 | Trading-fee accrual comes from real swaps signed by a second funded key and mined blocks, never from a clock jump. |
| C8 | Closed allowlist: in fork-proof code and in `scripts/**/*.sh` and `scripts/**/*.py`, every `anvil_*`, `hardhat_*`, `tenderly_*` and `evm_*` method and every Forge `vm.*` cheatcode is forbidden except `evm_increaseTime` and `evm_mine` under C1 to C5; the pinned `base-anvil` also accepts the `hardhat_*` and `tenderly_*` aliases of the state cheats (`hardhat_setBalance`, `tenderly_setBalance`, `anvil_addBalance`, `hardhat_setStorageAt`, `hardhat_setCode`, `hardhat_setNonce`, `evm_setAccountNonce`, `anvil_setERC20Balance`, `anvil_impersonateSignature`), `hardhat_mine`, `evm_mine_detailed`, `anvil_increaseTime`, `evm_snapshot`/`evm_revert`, `anvil_snapshot`/`anvil_revert`, `anvil_reset`, `anvil_loadState` and `anvil_setBlockTimestampInterval`. `eth_sendUnsignedTransaction` (an unsigned send from any account) is forbidden everywhere. |

#### Requirement: `SIM-003` Forward-Only Gate-Tied Clock Advances
A fork proof SHALL advance a local fork's clock only through the fork-proof clock module, forward only, with `evm_increaseTime` followed by `evm_mine`, and only across a named gate whose state it asserts before and after the advance; production crates SHALL NOT issue clock RPCs, and no proof SHALL use impersonation or a balance, storage, code or nonce cheat.

##### Scenario: Allocation cooldown
- **GIVEN** a staked-AERO allocation that was changed less than the voter's 47-hour cooldown ago on a `base-anvil` fork
- **WHEN** the proof asserts that a second allocation reverts with the cooldown error, calls `ChainClock::advance` past the cooldown with that gate as evidence, and retries
- **THEN** the retry succeeds and the proof log records the gate, the seconds advanced and the block before and after.

##### Scenario: Clock RPC outside the clock module
- **GIVEN** a change that issues `evm_mine` from `crates/hpm-runtime`
- **WHEN** the `sast-opengrep` CI job runs
- **THEN** the job fails on that line.

##### Scenario: Deadline after a clock advance
- **GIVEN** a signed Safe batch whose guard deadline is the approval's `expires_at`
- **WHEN** the proof advances the clock past `expires_at` (gate kind (b)) and submits the batch
- **THEN** the batch reverts with the guard's `DeadlineExpired` and the Safe nonce is unchanged.

### 4.2 Real Local EOA Ephemeral Fork Protocol (Mainnet & Base)

Every end-to-end fork proof executes this exact 6-step protocol:

1. **Launch Isolated Ephemeral Anvil Fork via eRPC**:
   - Ethereum Mainnet:
     ```sh
     anvil --fork-url http://127.0.0.1:4000/main/evm/1 \
           --fork-block-number <PINNED_BLOCK> \
           --chain-id 1 \
           --port 0 \
           --balance 100 \
           --steps-tracing
     ```
   - Base Mainnet:
     ```sh
     anvil --fork-url http://127.0.0.1:4000/main/evm/8453 \
           --fork-block-number <PINNED_BLOCK> \
           --chain-id 8453 \
           --port 0 \
           --balance 100 \
           --steps-tracing
     ```
   - `--auto-impersonate` is explicitly OFF (default `false`).
   - **Desired-state Base proofs** run the pinned `base-anvil` v1.5.1 (installed by `scripts/base-anvil/install.sh`, checked by version, commit and SHA-256 before spawn) as `anvil --base denim --optimism --chain-id 8453 --fork-url <url> --fork-block-number <n> --cache-path <dir>`, so B20 precompile tokens execute on the fork; the legacy proofs stay on stock `anvil`. The default Base fork RPC is `https://mainnet.base.org`, overridable with `HPM_BASE_FORK_URL`; the owner declined a CI secret (O2, 2026-11-30), so live fork proofs run on agents' machines and the CI fork job skips with a notice. The node is stopped with SIGTERM so Foundry's RPC cache (`~/.foundry/cache/rpc/<chain>/<block>`) is written; `--cache-path` is anvil's states directory and warms nothing.
2. **Real Ephemeral Test EOA Keypair**:
   - The proof harness (strictly inside `crates/hpm-fork-proofs` dev/test binary, isolated from passive workspace crates) derives a real local EOA private key from the Anvil ephemeral mnemonic (`account[0]`, funded at Anvil genesis with `100 ETH`) and signs every transaction with real ECDSA (`k256` / EIP-1559 `TxEnvelope`).
   - **Desired-state proofs (ADR-003 as amended):** account #0 only funds. Holders, Safe owners, submitters and traders are fresh keys written as encrypted keystores by `hpm_exec::write_encrypted_keystore` and funded by signed transfers and swaps; every other genesis account is refused in every role (on a Base mainnet fork they carry EIP-7702 delegations, and `base-anvil`'s activation admin defaults to account #5).
3. **Authentic On-Fork Initial Asset Acquisition**:
   - **Native ETH -> WETH**: Send a real signed EIP-1559 transaction calling `WETH9.deposit{value: 20 ether}()` on Mainnet (`0xC02aaA...`) or Base (`0x4200...0006`).
   - **WETH -> ERC-20s (`USDC`, Base `AERO`, Mainnet `wstETH`)**: Acquire `USDC` and Base `AERO` via real signed swaps against validated liquid pools (Uniswap v3 / Aerodrome), and acquire Mainnet `wstETH` via a signed swap OR signed Lido `submit` + `wstETH.wrap` calls — ZERO storage-slot tampering for execution proofs! (Storage mutation belongs strictly in explicitly labeled synthetic unit fixtures, NEVER in production fork settlement proofs, because it bypasses token accounting and can mask proxy/share invariants.)
   - **Gated Makina Paths**: For permissioned Makina Caliber execution proofs, deploy a fresh local Caliber/verifier instance on the fork with real local roles authorized to the ephemeral EOA so real signed transactions execute end-to-end; report read-only live deployed-contract Merkle proof & root checks separately from locally authorized execution tests.
4. **Compile, Lower & Simulate Against Fork Block**:
   - Run the full HPM pipeline (`hpm-hcl` -> `hpm-flow` -> `hpm-routing` -> `hpm-lowering` -> `hpm-sim`) pinned to the post-funding fork block hash, generating the lowered `AtomicBundle` (`ExecutionId`) and `SimulationReport`.
5. **Broadcast Real Signed Transaction(s) to Anvil & Verify Failure Guards**:
   - Sign the exact compiled transaction envelope(s) with the ephemeral EOA key, broadcast via `eth_sendRawTransaction`, and await mined `TransactionReceipt` (`status == 1`, exact nonce progression, approvals, native and token deltas).
   - **Mandatory Post-Approval Drift Revert Test (GPT-6.2-sol Failure Case #10)**: For every core strategy, also execute a negative fork test where an intervening swap moves the pool/lending state between approval and inclusion, proving the compiled onchain `min_amount_out` / `deadline` / health-factor guard reverts cleanly onchain with the expected revert reason and bounded gas cost!
6. **Bit-for-Bit Parity Assertion (`evm2 == Real Fork`)**:
   - Assert exact equality between `hpm-sim`'s predicted `SimulationReport` and the actual mined Anvil post-state:
     - `mined_receipt.status == sim.success`
     - `mined_receipt.gas_used == sim.gas_breakdown.tx_gas_used` (within exact deterministic tolerance `0` gas for pinned identical block header!)
     - Every post-state ERC-20 `balanceOf(eoa)` and native ETH balance matches `sim.token_deltas` to the **exact wei** (`delta == 0`).
     - Decoded receipt logs match `sim.decoded_events` 1:1.
   - **Parity by re-execution (desired-state Base proofs, design DD-23):** anvil stamps local blocks with wall-clock time and gauge, reward and fee paths read the timestamp, so a pre-signing prediction is checked only against its step bounds. After a signed transaction is mined, `hpm-sim` re-executes the same signed bytes on the parent block's state with the mined block's header environment (number, timestamp, base fee, coinbase, prevrandao) and must match the receipt's status, `gasUsed` and token deltas exactly. The Base L1 fee is checked exactly against `GasPriceOracle.getL1Fee` read by `eth_call` at the same block, because `base-anvil` receipts carry no `l1Fee` field. The stock-anvil 0-wei parity proofs stay as above.

#### Requirement: `SIM-002` Mainnet & Base End-to-End Fork Proof Suite
The verification suite SHALL maintain reproducible ephemeral fork proofs covering both Ethereum Mainnet (`chain_id = 1`) and Base (`chain_id = 8453`) across all 4 execution backends (`RawCalldata`, `Multicall3`, `Weiroll`, `Makina` golden verifier), executing exclusively real signed transactions from a funded ephemeral EOA.

##### Scenario: Base nested WETH -> wstETH -> Aerodrome Slipstream LP fork proof
- **GIVEN** an ephemeral Base fork pinned via eRPC at block `B`, with ephemeral EOA funded with `10 ETH` at genesis
- **WHEN** the harness wraps ETH to WETH via a real signed tx, compiles the HCL strategy (`swap` WETH->wstETH via local convex router + `deposit` Aerodrome Slipstream LP via Weiroll), simulates in `hpm-sim`, and broadcasts the real signed Weiroll tx to Anvil
- **THEN** the transaction mines with `status = 1`, the EOA holds a real Aerodrome Slipstream LP NFT with exact predicted liquidity & tick range, and post-tx balances match `hpm-sim`'s predicted `SimulationReport` to the exact wei.

---

## 5. Alloy, `evm2`, Base EVM & Reth Compatibility Plan (`REQ-D04`)

All pinned crate versions below are qualified as a single unified dependency family (`evm2 =1.0.0` from crates.io + `base/base` commit `990694f` per decision D4 and the 2026-12-03 `evm2` migration amending `ADR-013`; verified on `rustc 1.100.0`, `forge/anvil/cast 1.10.0`). The CI gate "Zero Duplicate EVM Crates" (`DUP_EVM`) forces the stack to move atomically, and `xtask check-base-rev` asserts that every `base/base` pin equals `BASE_NODE_COMMIT` in `scripts/base-anvil/install.sh`.

### 5.1 Qualified Crate Matrix (Single Unified Family — Zero Splits)

All crates declare `default-features = false` unless noted, eliminating `secp256k1`, `gmp-mpfr-sys`, `op-revm`, and `revm-inspectors` completely while keeping exactly ONE version of `alloy-primitives`, `ruint`, `evm2*`, `revm*`, and `alloy-evm` across the entire dependency graph:

| Crate | Pinned Requirement | Qualified Locked Version | Required Features | Notes |
|---|---|---|---|---|
| `evm2` | `=1.0.0` | `1.0.0` | `std`, `map-foldhash`, `parse`, `asm-keccak`, `c-kzg`, `blst`, `portable` | Primary local EVM engine for Mainnet, Optimism, Arbitrum One, and standard Base DeFi (Sigma Prime audited, `rust-version = 1.100`, pure-Rust `k256/p256 0.14`, `ark-bn254`, `aurora-engine-modexp`; drops default `secp256k1`, `gmp`, `p256-aws-lc-rs`, `bn254-mcl`) |
| `base-common-genesis`, `base-common-l1-fees`, `base-common-flz`, `base-common-consensus` | git `base/base` rev `990694fce8f1358b71cf0854e871f74e2a3e2cb9` | *(git)* | *(none; `default-features = false`)* | Engine-neutral Base/OP crates powering native `evm2 1.0.0` `OpBaseEvmTypes` + `OpBaseTxHooks` (upgrades up to Denim `1_793_901_600`, Fjord FastLZ L1 DA, Jovian operator fees, `0x7e` deposits) |
| `base-common-evm`, `base-common-chains` *(quarantined)* | git `base/base` same rev `990694f...` | *(git)* | *(none; `default-features = false`)* | Strictly quarantined inside `crates/hpm-sim/src/base_b20_fallback.rs` ONLY for Base Beryl/Cobalt/Denim B20 & native registry precompiles (`base-anvil v1.5.1` parity) until `base/base` PR `#6268` + `base-anvil` land on `evm2 1.0.0` |
| `revm` / `alloy-evm` *(quarantined)* | `=43.0.3` / `=0.39.0` | `43.0.3` / `0.39.0` | `std`, `c-kzg`, `blst`, `portable`, `memory_limit` / `std` | Transitive dependency of quarantined `base_b20_fallback.rs` only; zero public API exposure; deleted in Stage-2 once `base/base` PR `#6268` lands |
| `revm-inspectors` / `evm2-inspectors` | *(REMOVED / SKIPPED)* | — | — | `revm-inspectors` removed completely from workspace; `evm2-inspectors 1.0.0` skipped (requires `alloy-rpc-types-trace ^2.7.0`); replaced by native `SparseTable` `HpmAccessListInspector` |
| `alloy-primitives` | `1.7.3` | `1.7.3` | `std`, `serde` | `U256`/`U512` (`ruint 1.21.1`), `Address`, `B256` |
| `alloy-json-abi` / `alloy-dyn-abi` | `1.7.3` | `1.7.3` | `std`, `serde_json` (json-abi) | Zero-`dyn` runtime ABI enums |
| `alloy-sol-types` | `1.7.3` | `1.7.3` | `std` | Static `sol!` bindings in adapters & tests |
| `alloy-consensus`, `alloy-eips`, `alloy-rpc-types-eth`, `alloy-rpc-client`, `alloy-transport-http`, `alloy-json-rpc` | `=2.5.0` | `2.5.0` | narrow (`std`, `serde`, `reqwest` on rpc-client; NO `alloy` meta-crate) | Single alloy 2.5 family |
| `alloy-eip7928` | `=0.4.13` | `0.4.13` | *(none)* | Bumped from `0.4.11` -> `0.4.13` for `evm2 1.0.0` (`^0.4.12`) & `alloy-eips 2.5.0` compatibility |
| `alloy-rlp` / `alloy-trie` / `alloy-hardforks` | `0.3.16` / `0.9.8` / `0.4.9` | `0.3.16` / `0.9.8` / `0.4.9` | `std` | Mainnet Osaka/BPO1/BPO2 fork timestamps |

### 5.2 Why `op-revm`, `gmp-mpfr-sys`, `secp256k1`, `evm2-inspectors`, and `evm2-jit` Are Excluded
- **`op-revm`**: Crates.io `op-revm` releases target incompatible older `revm` versions and do not track Base's independent protocol upgrades (**Azul**, **Beryl**, **Cobalt**, **Denim**); HPM runs OP Stack & Base natively on `evm2 1.0.0` via `OpBaseEvmTypes` + engine-neutral `base-common-*@990694f` (with quarantined `base_b20_fallback.rs` for Base B20).
- **`secp256k1` & `gmp-mpfr-sys` & `p256-aws-lc-rs` & `bn254-mcl`**: `evm2` default features pull C `secp256k1` (banned), `gmp-mpfr-sys` (LGPL-3.0+ banned in `deny.toml`), `p256-aws-lc-rs` (`MIT-0` + CMake), and C++ `bn254-mcl`. Pinning `default-features = false` keeps the dependency graph 100% policy-clean (`k256/p256 0.14`, `ark-bn254`, `aurora-engine-modexp`, Apache-2.0 `blst`/`c-kzg`).
- **`evm2-inspectors`**: `evm2-inspectors 1.0.0` requires `alloy-rpc-types-trace ^2.7.0`, conflicting with HPM's locked `alloy-* =2.5.0` family; HPM's native `SparseTable` `HpmAccessListInspector` delivers deterministic EIP-2930 access lists with zero extra crates.
- **`evm2-jit`**: Excluded from default builds because it requires system LLVM 23 (`llvm-sys = "231"`) and `Evm::run_interpreter` bypasses JIT whenever an `Inspector` (`HpmInspector`) is attached.

### 5.3 Qualified Hardfork Timestamp Ladder

| Chain | Fork | Unix Timestamp | UTC | Verification Source |
|---|---|---:|---|---|
| Ethereum Mainnet | Osaka | `1,764,798,551` | `2025-12-03T21:49:11Z` | `EthSpec::mainnet()` (`alloy-hardforks 0.4.9`) |
| Ethereum Mainnet | BPO1 | `1,765,290,071` | `2025-12-09T14:21:11Z` | `EthSpec::mainnet()` (`BlobParams::bpo1()`) |
| Ethereum Mainnet | BPO2 | `1,767,747,671` | `2026-01-07T01:01:11Z` | `EthSpec::mainnet()` (`BlobParams::bpo2()`) |
| Ethereum Mainnet | Amsterdam | Unscheduled | — | `ForkCondition::Never` |
| Base Mainnet | Jovian | `1,764,691,201` | `2025-12-02T16:00:01Z` | `base-common-genesis` (`base/base` rev `990694f`) |
| Base Mainnet | Azul | `1,779,991,200` | `2026-05-28T18:00:00Z` | `base-common-genesis` (`base/base` rev `990694f`) |
| Base Mainnet | Beryl | `1,782,410,400` | `2026-06-25T18:00:00Z` | `base-common-genesis` (`base/base` rev `990694f`) |
| Base Mainnet | Cobalt | `1,790,791,200` | `2026-09-30T18:00:00Z` | `base-common-genesis` (`base/base` rev `990694f`) |
| Base Mainnet | Denim | `1,793,901,600` | `2026-11-05T18:00:00Z` | `base-common-genesis` (`base/base` rev `990694f`, `BASE_DENIM_TIMESTAMP`) |

- **Post-Yank Lock Hygiene**: `yoke-derive` is pinned at `0.8.4` (avoiding yanked `0.8.3`).
- **Base `990694f` Git Provenance (D4)**: All `base-common-*` crates are pinned to `https://github.com/base/base` commit SHA `990694fce8f1358b71cf0854e871f74e2a3e2cb9` (the exact commit `base-anvil` v1.5.1 is built from, verified by `xtask check-base-rev`; prior pre-D4 pin was `5034ef8` / `v1.4.2`).

### 5.4 Isolated Reth Integration Workspaces (`integrations/`) & Upstream `evm2` Alignment

Per `ADR-009`, `ADR-013`, and [ADR-030](../adr/030-reth-exex-live-simulation-and-state-indexing.md):
- `reth` MUST NEVER enter the root workspace or `crates/*`:
  1. `reth-mdbx-sys` declares no Cargo `links` key, so combining `paradigmxyz/reth` (Mainnet) and `base/reth` (Base) in one workspace causes duplicate `libmdbx` C symbol link collisions!
  2. Although both `hpm-sim` and upstream Ethereum Reth (`v2.9.0`–`v2.11.0+`) now execute on `evm2`, keeping Reth strictly behind eRPC (`SPEC-08`) and isolated standalone ExEx host workspaces (`integrations/`) insulates root workspace dependency pins (`alloy-* =2.5.0`, `evm2 =1.0.0`) from upstream Reth crate churn and confines Reth's `Box<dyn StateProvider + Send>` outside `crates/`.
  3. Reth compilation requires $\ge 40$ GiB disk and heavy clang/bindgen toolchains unnecessary for core CLI/API/simulation workflows.
- Optional self-hosted Reth ExEx hosts live in **isolated standalone workspaces** excluded from root `Cargo.toml` (each with its own `Cargo.lock`):
  - `integrations/hpm-reth-mainnet` (`paradigmxyz/reth`)
  - `integrations/hpm-reth-base` (`base/base` `base-reth-node` `v1.5.1+`, rev `990694f`)
  - `integrations/hpm-op-reth` (`op-reth` + 200 ms Flashblocks WS)

### 5.5 Automated CI Compatibility & Qualification Gates

Any dependency bump MUST pass all qualification checks before updating root `Cargo.toml`:
1. `cargo nextest run -p hpm-sim --locked` (Mainnet BPO2, Base Jovian/Denim differential parity, B20 gas parity, `Version::memory_limit` OOM -> `SimError::ResourceBudgetExceeded`, and `TMPO19-*` security invariants)
2. `cargo deny check` (`advisories ok, bans ok, licenses ok, sources ok`; `gmp-mpfr-sys`, `secp256k1`, `op-revm` banned; `allow-git` restricted strictly to `https://github.com/base/base`)
3. **Zero Duplicate Core Family Check (`DUP_EVM`)** (version-aware, handles host proc-macro features cleanly):
   ```sh
   cargo tree -d -e normal --locked --depth 0 --prefix none --format '{p}' | sort -u > dup.txt
   awk '{print $1}' dup.txt | uniq -d > dup-names.txt
   ! grep -E '^(alloy-primitives|ruint|revm[a-z-]*|alloy-evm|evm2[a-z-]*)$' dup-names.txt
   ```
4. **Forbidden Crate Check (`secp256k1`, `op-revm`, `gmp-mpfr-sys`)**:
   ```sh
   cargo tree -e all --locked --target all --prefix none --format '{p}' > all.txt
   ! grep -E '^(secp256k1|op-revm|gmp-mpfr-sys) ' all.txt
   ```
5. **Base Commit & SAST Gates**: `cargo run --locked -p xtask -- check-base-rev` asserts all `base/base` pins match `BASE_NODE_COMMIT`; `.opengrep/rules/hpm-rust-security.yaml` (`hpm-rust-no-global-revm-check-disabling`, `TM-22`) forbids stripping `EvmFeatures::(EIP3607|BASE_FEE_CHECK|BALANCE_CHECK|BLOCK_GAS_LIMIT_CHECK)` across `crates/hpm-sim/**`, `crates/hpm-runtime/**`, and `crates/hpm-exex-*/**`.
6. **Signer Isolation Gate**: `cargo run --locked -p xtask -- check-signer-isolation` verifies `alloy-signer-local` and key-custody crates appear ONLY in `crates/hpm-exec` (and test-only `crates/hpm-fork-proofs`), NEVER in `hpm-domain`, `hpm-hcl`, `hpm-flow`, `hpm-sim`, `hpm-accounting`, `hpm-routing`, `hpm-api`, or `hpm-exex-*`.
