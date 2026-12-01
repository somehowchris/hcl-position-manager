# Specification 03: Local REVM Simulation & Foundry Ephemeral Fork Verification

- **Spec ID**: `SPEC-03`
- **Status**: `DRAFT (Phase 1 — OpenSpec Normative Contract)`
- **Owner**: `@lang-sim-architect`
- **Primary Crate(s)**: `crates/hpm-sim`, `crates/hpm-rpc`, `crates/hpm-domain`, `crates/hpm-registry`
- **Stack Qualification Basis**: Qualified single-family Rust/EVM dependency pins (`ADR-013`, amended by decision D4 on 2026-11-30: revm `43.0.3` with Base commit `990694f`) verified with zero duplicate core crates and zero `secp256k1`
- **Amended**: 2026-11-30 by [ADR-003](../adr/003-real-eoa-ephemeral-fork-proofs.md) Amendment 1 (D7, fork-proof clock control), D4 (Base Denim rules in-process) and [ADR-029](../adr/029-accounts-enforcement-approval-and-state.md) (sealed executables)
- **Related Specifications**:
  - [01-hcl-language.md](./01-hcl-language.md) (Compiled IR & contract verification)
  - [02-flow-graph-and-execution.md](./02-flow-graph-and-execution.md) (Lowered `AtomicBundle`s & async boundary re-simulation)
  - [04-position-accounting.md](./04-position-accounting.md) (Realizable unwind valuation & scam/drain guards)
  - [05-protocols-and-contracts.md](./05-protocols-and-contracts.md) (Verified ABIs & codehashes for revert/event decoding)
  - [08-erpc-and-data-layer.md](./08-erpc-and-data-layer.md) (eRPC RPC-only gateway)
  - [13-desired-state-engine.md](./13-desired-state-engine.md) (gate before each signature, state lifecycle and crash points of the schema-2.0.0 engine)

---

## 1. Non-Negotiable Simulation & Fork Proof Invariants

1. **100% Local EVM Execution (`REQ-D01`)**: Every transaction simulation runs **100% locally in-process** inside `revm` (`=43.0.3` since the DS-0 bump of decision D4; `=42.0.1` before it) via `alloy-evm` (`=0.39.0`) and `base-common-evm` at `base/base` commit `990694f` (the commit `base-anvil` v1.5.1 is built from; decision D4 amends `ADR-013`, fallback commit `a9f6cc9` on revm 42 with the same Denim whitelist). Base upgrades are whitelisted up to **Denim**; B20 precompile tokens execute in-process; no static activation admin is wired. A step is refused with `E7103` when the block's Base upgrade is above the supported ceiling, the approval window crosses a scheduled upgrade, a pinned Base predeploy's codehash differs from the manifest, or the B20 canary (one version-sensitive read by `eth_call` and by `hpm-sim` at the same block) disagrees; a daily `base-upgrade-watch` job reports upstream upgrades the pin does not schedule, and from DS-1 (task 26.2) v2 certification also requires live L1 `ProtocolVersions` schedule evidence. External simulation APIs (Tenderly, Alchemy Simulate, Blowfish, Blocknative, MetaMask Simulation) are **strictly forbidden** in all production and CLI paths.
2. **RPC-Only State Backing**: Remote chain state is fetched exclusively via `ErpcClient` (`crates/hpm-rpc`) pointed at the local eRPC gateway (`http://127.0.0.1:4000/main/evm/{chain_id}`), pinned to an explicit **block hash** (`BlockRef`). Missing RPC state returns `SimError::MissingWitness` / `RpcUnavailable` — NEVER an empty account or zero storage slot.
3. **Final Lowered Artifact Fidelity**: Simulation MUST execute the **exact final lowered artifact** (`Weiroll` payload, `Makina` proof-wrapped calldata, `Multicall3` batch, or `RawCalldata` sequence) from the exact `sender` / `executor` context after all flow-graph optimizations (netting, approval coalescing, swap consolidation) have completed. Simulating individual pre-optimization fragments does NOT qualify a plan for approval. On the schema-2.0.0 path the exact final artefact is the `SealedExecutable` (an EOA transaction or a SafeTx): its unsigned bytes are simulated as a sequence at the plan block and again at every gate block, and its exact signed envelope is simulated from the real submitter before broadcast ([SPEC-13](./13-desired-state-engine.md) §3).
4. **Untrusted External Swap Quotes Verified Locally (`XSPEC-07`)**: When a user explicitly opts into a CLI external swap quote provider (e.g., 1inch v6), the returned opaque calldata is treated as untrusted bytes and MUST execute inside local REVM as part of the composed bundle before approval.
5. **ZERO Account Impersonation on Ephemeral Fork Proofs (`REQ-D03`)**: End-to-end Foundry fork proofs on **Ethereum Mainnet** and **Base** MUST NEVER use sender-impersonation cheatcodes or RPC impersonation methods (specifically, `vm.prank`, `vm.startPrank`, and `anvil_impersonateAccount` are **strictly prohibited** in execution proofs). Proofs MUST fund a real derived ephemeral EOA on the local fork and broadcast **real ECDSA-signed EIP-1559 transactions** through the exact compiled calldata/Weiroll/Multicall3 pipeline. State cheats (`anvil_setBalance`, `anvil_setStorageAt`, `anvil_setCode`, `anvil_setNonce`, `anvil_dealERC20`, `anvil_setERC20Allowance`, `vm.deal`, `vm.store`, `vm.etch`) and the other impersonation methods (`anvil_autoImpersonateAccount`, `hardhat_impersonateAccount`, `--auto-impersonate`) are equally prohibited, and so is every other `anvil_*`, `hardhat_*` or `evm_*` method and Forge `vm.*` cheatcode except the clock pair below (closed allowlist, ADR-003 C8; the pinned `base-anvil` also accepts the `hardhat_*` aliases of the state cheats (`hardhat_setBalance`, `hardhat_setStorageAt`, `hardhat_setCode`, `hardhat_setNonce`), `hardhat_mine`, `evm_snapshot`/`evm_revert`, `anvil_snapshot`/`anvil_revert`, `anvil_reset`, `anvil_loadState` and `anvil_setBlockTimestampInterval`). The node's genesis account #0 is the single permitted funding source and only ever sends signed transfers and swaps to fresh keys; no genesis account is a holder, owner, submitter, trader or recipient. **Permitted clock control (ADR-003 Amendment 1, D7):** a fork proof MAY advance a local fork's clock forward only, with `evm_increaseTime` immediately followed by `evm_mine` (and `evm_mine` alone to reach a confirmation depth), issued only by `ChainClock` in the fork-proof crate's clock module, never through eRPC, and only across a named gate shown from both sides (conditions C1 to C7 of ADR-003; requirement `SIM-003`).

---

## 2. Local REVM Simulation Engine Architecture (`REQ-D01`)

### 2.1 Dual Concrete Database Backends (Zero `dyn`)

```rust
use alloy_primitives::{Address, B256, U256};

/// Closed enum selecting the local REVM database backing — static enum dispatch, zero trait objects.
#[derive(Debug)]
pub enum SimBackendDb {
    /// Hash-pinned JSON-RPC fork backed strictly by local eRPC (`http://127.0.0.1:4000/main/evm/{id}`).
    ErpcFork(ErpcCacheDb),
    /// 100% offline air-gapped witness database loaded from `fixtures/witnesses/<chain>/<block_hash>/`.
    OfflineWitness(WitnessCacheDb),
}

/// Closed enum dispatching chain-specific EVM execution without trait objects.
#[derive(Debug)]
pub enum ChainSimulator {
    /// Ethereum Mainnet (`EthEvmFactory`, `SpecId::OSAKA`, explicit `BlobParams` from `EthSpec::mainnet()`).
    EthereumMainnet(MainnetSimContext),
    /// Base L2 (`BaseEvmFactory`, `BaseSpecId::from_timestamp`, Fjord/Jovian L1 data fee + operator fee).
    BaseMainnet(BaseSimContext),
}

/// Exact simulation failure taxonomy (zero panics, zero silent zero fallbacks).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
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
}
```

### 2.2 Chain-Specific Execution Context Rules (Qualified Stack Rules)

1. **Ethereum Mainnet (`chain_id = 1`)**:
   - Constructed via `EthEvmFactory::default().create_evm(db, EvmEnv::for_eth_block(header, EthSpec::mainnet(), 1, Some(blob_params)))`.
   - **Critical `revm` BPO Rule** (stated for `revm 42`; `revm 43.0.3` still has no BPO `SpecId`): `revm` has NO distinct `SpecId` for BPO1/BPO2 — execution remains on `SpecId::OSAKA` while blob schedules travel in `EvmEnv` via `BlobParams` (`BlobParams::bpo2()` gives target 14, max 21, update fraction `11_684_671`, `max_blobs_per_tx = 6`, and EIP-7825 `tx_gas_limit_cap = Some(16_777_216)`). Because `revm 42` ignored `CfgEnv::blob_base_fee_update_fraction`, `hpm-sim` MUST ALWAYS pass the block-timestamp-derived `BlobParams` to `EvmEnv::for_eth_block` so `BlockEnv::blob_excess_gas_and_price` is priced accurately.
   - **Gas Accounting**: Use `result.tx_gas_used()` (NOT deprecated `result.gas_used()` under EIP-8037). Effective gas price $= \min(\text{max\_fee\_per\_gas}, \text{base\_fee} + \text{max\_priority\_fee\_per\_gas})$. Base fee is burned; priority fee credits `block.beneficiary`.

2. **Base Mainnet (`chain_id = 8453`)**:
   - Constructed via `BaseEvmFactory::default().create_evm(db, EvmEnv::new(cfg, block))` through the exact same `alloy_evm::EvmFactory` / `Evm` traits as Ethereum Mainnet — **WITHOUT** linking `reth` (`BaseEvmEnvBuilder` is mirrored directly: `chain_id = 8453`, EIP-7825 gas cap from Azul onward, constant L2 blob price `{ excess_blob_gas: 0, blob_gasprice: 1 }`).
   - **Hardfork Resolution**: `BaseSpecId::from_timestamp(&ChainUpgrades::mainnet(), header.timestamp)` (supports Jovian, Azul, Beryl, Cobalt, and future upgrades).
   - **L1 Data Fee & Operator Fee**: Over forked state, `BaseEvm` reloads `L1BlockInfo` from the OP Stack L1Block predeploy (`0x4200000000000000000000000000000000000015`) automatically; over offline witness DBs, `L1BlockInfo` slots are captured in the witness or injected explicitly with `l2_block = Some(U256::from(block_number))`.
   - **Fee Vault Accounting**: Unlike Mainnet, Base credits `BaseFeeVault` (`0x4200...0019`), `L1FeeVault` (`0x4200...001a`), and `OperatorFeeVault` (`0x4200...001b`). `GasBreakdown` reports L2 execution gas fee, Fjord/Ecotone L1 DA fee (`L1BlockInfo::calculate_tx_l1_cost`), and Jovian operator fee as **distinct line items** alongside total cost in `base_currency`.

3. **Async Runtime Isolation & Concurrency**:
   - `revm` execution is synchronous CPU-bound work; `hpm-sim` MUST execute REVM on a bounded dedicated blocking thread pool (`max_concurrent_sims = min(available_parallelism, 4)`, or `1` under the 1-vCPU benchmark envelope) and bridge `ErpcForkDb` misses through a dedicated runtime channel — NEVER calling `block_on` directly on a single-threaded Tokio reactor worker (prevents deadlock!).
   - Candidate simulations share an immutable base `Arc<ReadOnlySnapshot>` with lightweight per-candidate `CacheDB` overlays, resetting transaction warmth, refunds, and EIP-1153 transient storage cleanly between transactions inside a multi-tx sequence.

---

## 3. State Diffing, Asset Deltas, Decoding & Scam/Drain Guards (`REQ-D02`)

### 3.1 Seven-Step Mandatory Local Simulation Pipeline

For every `AtomicBundle` (or sequential `RawCalldata` batch):
1. **Pin & Verify Context**: Pin `BlockRef(chain, number, hash, parent_hash, state_root, timestamp)` via eRPC using **EIP-1898 block-hash parameters** wherever supported (explicitly distinguishing a **hypothetical child block** for pre-submission simulation vs. **historical pre-tx replay** starting from parent block state plus preceding transactions and required system transitions); verify all referenced `ContractSource` runtime codehashes across all **6 live proxy kinds** (`Eip1967`, `Eip1967Beacon`, `Eip1167Clone`, `Eip2535Diamond` per-selector facets, `CompoundMTokenDelegator`, `CompoundUnitroller`), check for CREATE2 metamorphic `SELFDESTRUCT` (`E3033`), and detect unexpected EIP-7702 (`0xef0100`) EOA delegations on senders/targets/recipients (`E3034` / `AnomalyKind::UntrustedCodeExecution`) against `contracts/manifest.toml` (`E3031`/`E3032` on drift — GPT-6.2-sol Failure Case #2). If the pinned EVM adapter cannot match the block's hardfork rules, fail closed with `SimError::UnsupportedFork` (GPT-6.2-sol Failure Case #8).
2. **Pre-State Observation**: Inside the pinned REVM DB (before state mutation), observe exact pre-state native ETH balance, ERC-20 `balanceOf` and `allowance` for all touched `(owner, token, spender)` tuples, ERC-721/1155 ownership, and protocol-level debt/collateral/health-factor readings via `ProtocolAdapter::observe`. (Never guess ERC-20 storage slot layouts!)
3. **Exact Artifact Execution with Inspector**: Execute the compiled artifact (`Weiroll` / `Makina` / `Multicall3` / `RawCalldata`) with a concrete static-dispatch `HpmInspector` (optionally paired with `revm_inspectors::access_list::AccessListInspector` `0.42.2` for gas-accurate EIP-2930 access lists) recording:
   - Full internal call tree (`CallFrame`: depth, call type `CALL`/`STATICCALL`/`DELEGATECALL`/`CREATE`, caller, target, value, gas_used, input, output, success/revert)
   - Every emitted EVM log (`address`, `topics`, `data`) — **including mandatory detection of Gnosis Safe `ExecutionFromModuleFailure(address)` (`MODULE_FAILURE_SIG`, `keccak256("ExecutionFromModuleFailure(address)")`)** so a Safe module execution whose top-level call returned `true` while emitting `ExecutionFromModuleFailure` is NEVER misclassified as `success = true`!
   - Touched accounts, storage slot reads/writes (`slot -> (pre_val, post_val)`), and code deployments/modifications.
4. **Post-State Observation & Reconciliation**: Commit the simulated state onto the candidate overlay (never onchain!) and re-run `balanceOf`, `allowance`, and `ProtocolAdapter::observe` on the post-state. Reconcile log-derived `Transfer` deltas against actual post-minus-pre `balanceOf` deltas (catches fee-on-transfer, rebasing tokens like `stETH`, and silent non-standard transfers that omit `Transfer` logs!).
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
    /// Non-zero on Base (Fjord/Ecotone L1 DA cost via `L1BlockInfo::calculate_tx_l1_cost`).
    pub l1_data_fee_wei: String,
    /// Non-zero on Base (Jovian operator fee).
    pub operator_fee_wei: String,
    pub total_native_fee_wei: String,
    pub total_fee_base_raw: String,
}
```

#### Requirement: `SIM-001` Honeypot & Drain Detection Before Signing
If a simulated bundle (including an external 1inch swap route) transfers out `10,000 USDC` of base value and leaves the account with tokens whose realizable unwind value is `< 9,925 USDC` under a `max_drain_bps = 75` mandate, `hpm-sim` SHALL emit a `Critical` `AnomalyAlert::NetBaseValueDrain` (or `ValuationSpreadAnomaly`) with `blocks_approval = true`, omit `SimulationCertificate`, and block execution.

##### Scenario: Malicious external quote draining funds to attacker address
- **GIVEN** an opt-in external swap quote whose returned calldata sends `90%` of output tokens to an unauthorized address `0xBAD0...`
- **WHEN** `hpm simulate` executes the exact returned calldata locally in REVM
- **THEN** post-state `balanceOf` reconciliation detects both `AnomalyKind::RecipientMismatch` and `AnomalyKind::NetBaseValueDrain` (`9,000 bps > 75 bps`)
- **AND** `SimulationReport.certificate` is `None`, `can_approve` is `false`, and CLI/UI display a blocking Critical Scam/Drain Warning.

---

## 4. End-to-End Foundry Ephemeral Fork Proofs Without Sender Impersonation (`REQ-D03`)

Local REVM simulation proves deterministic EVM semantics inside our simulator; **Foundry Ephemeral Fork Proofs** independently prove end-to-end real-world execution (real RLP-encoded EIP-1559 envelopes, real secp256k1 ECDSA signatures, real `ecrecover`, real nonces, real mempool/mining inclusion, and real onchain contract interactions) on live **Ethereum Mainnet** and **Base** forks using Foundry `anvil`, `forge`, and `cast` (`v1.10.0`).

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
6. **Bit-for-Bit Parity Assertion (`REVM == Real Fork`)**:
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

## 5. Alloy, REVM, Base EVM & Reth Compatibility Plan (`REQ-D04`)

All pinned crate versions below are qualified as a single unified dependency family (qualified against `base/base` commit `990694f` per decision D4, which amends `ADR-013`; verified on `rustc 1.100.0`, `forge/anvil/cast 1.10.0`). The CI gate "Zero Duplicate EVM Crates" forces the stack to move atomically, and an xtask check asserts that the Base rev equals `BASE_NODE_COMMIT` in `scripts/base-anvil/install.sh`. The matrix is the D4 pin, which the DS-0 bump (PR-03) put in place; before it, the workspace pinned `revm =42.0.1`, `revm-inspectors 0.42`, `alloy-evm =0.38.0` and `base/base` `5034ef8`:

### 5.1 Qualified Crate Matrix (Single Unified Family — Zero Splits)

All crates declare `default-features = false` unless noted, eliminating `secp256k1` completely and keeping exactly ONE version of `alloy-primitives`, `ruint`, `revm*`, and `alloy-evm` across the entire dependency graph:

| Crate | Pinned Requirement | Qualified Locked Version | Required Features | Notes |
|---|---|---|---|---|
| `revm` | `=43.0.3` | `43.0.3` | `std`, `c-kzg`, `blst`, `portable`, `memory_limit` | Drops default `secp256k1` & `tracer` (D4; was `=42.0.1`) |
| `revm-inspectors` | `=0.43.0` | `0.43.0` | `std` | Call/log/state-diff inspectors; access-list output byte-identical |
| `alloy-evm` | `=0.39.0` | `0.39.0` | `std` | Unified `EvmFactory`/`Evm` for Mainnet & Base |
| `base-common-evm` | git `base/base` rev `990694fce8f1358b71cf0854e871f74e2a3e2cb9` | *(git)* | *(none)* | Base Azul/Beryl/Cobalt/**Denim** + Fjord/Jovian fees and `base-common-precompiles` (B20); the commit `base-anvil` v1.5.1 is built from (`BASE_NODE_COMMIT` in `scripts/base-anvil/install.sh`); was `5034ef8` (`1.4.2`), which lacked the Denim schedule |
| `base-common-chains` | git `base/base` same rev | *(git)* | *(none)* | `ChainUpgrades::mainnet()` timestamp ladder including Denim (`1_793_901_600`) |
| `alloy-primitives` | `1.7.3` | `1.7.3` | `std`, `serde` | `U256`/`U512` (`ruint 1.20.1`), `Address`, `B256` |
| `alloy-json-abi` / `alloy-dyn-abi` | `1.7.3` | `1.7.3` | `std`, `serde_json` (json-abi) | Zero-`dyn` runtime ABI enums |
| `alloy-sol-types` | `1.7.3` | `1.7.3` | `std` | Static `sol!` bindings in adapters & tests |
| `alloy-consensus`, `alloy-eips`, `alloy-rpc-types-eth`, `alloy-rpc-client`, `alloy-transport-http`, `alloy-json-rpc` | `2.5` | `2.5.0` | narrow (`std`, `serde`, `reqwest` on rpc-client; NO `alloy` meta-crate) | Single alloy 2.5 family |
| `alloy-rlp` / `alloy-trie` / `alloy-hardforks` | `0.3.16` / `0.9.8` / `0.4.9` | `0.3.16` / `0.9.8` / `0.4.9` | `std` | Mainnet Osaka/BPO1/BPO2 fork timestamps |

### 5.2 Why `op-revm` Is Explicitly Rejected
- Crates.io `op-revm` releases depend on `revm ^38`, which cannot coexist in the same graph as the qualified `revm` (`43.0.3` required by `alloy-evm 0.39.0` and `base/base` `990694f` since D4; `42.0.1` with `alloy-evm 0.38.0` and `reth v2.5.2` before).
- Base ships independent protocol upgrades (**Azul**, **Beryl**, **Cobalt**, **Denim**) tracked directly in `base/base` (`base-common-evm`), NOT generic Optimism specs.

### 5.3 Qualified Hardfork Timestamp Ladder

| Chain | Fork | Unix Timestamp | UTC | Verification Source |
|---|---|---:|---|---|
| Ethereum Mainnet | Osaka | `1,764,798,551` | `2025-12-03T21:49:11Z` | `EthSpec::mainnet()` (`alloy-hardforks 0.4.9`) |
| Ethereum Mainnet | BPO1 | `1,765,290,071` | `2025-12-09T14:21:11Z` | `EthSpec::mainnet()` (`BlobParams::bpo1()`) |
| Ethereum Mainnet | BPO2 | `1,767,747,671` | `2026-01-07T01:01:11Z` | `EthSpec::mainnet()` (`BlobParams::bpo2()`) |
| Ethereum Mainnet | Amsterdam | Unscheduled | — | `ForkCondition::Never` |
| Base Mainnet | Jovian | `1,764,691,201` | `2025-12-02T16:00:01Z` | `ChainUpgrades::mainnet()` (`base/base` rev `5034ef8`) |
| Base Mainnet | Azul | `1,779,991,200` | `2026-05-28T18:00:00Z` | `ChainUpgrades::mainnet()` |
| Base Mainnet | Beryl | `1,782,410,400` | `2026-06-25T18:00:00Z` | `ChainUpgrades::mainnet()` |
| Base Mainnet | Cobalt | `1,790,791,200` | `2026-09-30T18:00:00Z` | `ChainUpgrades::mainnet()` |
| Base Mainnet | Denim | Unscheduled | — | `ChainUpgrades::mainnet()` |

- **Post-Yank Lock Hygiene**: `yoke-derive` is pinned at `0.8.4` (avoiding yanked `0.8.3`).
- **Base `v1.4.2` Git Provenance** (the pin before D4): `base-common-evm 1.4.2` and `base-common-chains 1.4.2` are workspace packages from `https://github.com/base/base` at exact commit SHA `5034ef80bc90261ff6c4841fdf4baed34283abad` (`v1.4.2`, whose own lockfile locks `revm 42.0.1` and `alloy-evm 0.38.0`).

### 5.4 Isolated Reth Integration Workspaces (`integrations/`) & Upstream `evm2` Evolution

Per `ADR-009`, `ADR-013`, and GPT-6.2-sol §4:
- `reth` MUST NEVER enter the root workspace or `crates/*`:
  1. `reth-mdbx-sys` declares no Cargo `links` key, so combining `paradigmxyz/reth` (Mainnet) and `base/reth` (Base) in one workspace causes duplicate `libmdbx` C symbol link collisions!
  2. Upstream **Ethereum Reth switched from `revm` to `evm2` in `v2.9.0` and moved block execution into `evm2::block` in `v2.11.0`**. Keeping Reth strictly behind eRPC (`SPEC-08`) in the main application and isolating optional ExEx observers in standalone workspaces cleanly insulates `hpm-sim` (`revm 43.0.3`) from upstream Reth execution-engine transitions!
  3. Reth compilation requires $\ge 40$ GiB disk and heavy clang/bindgen toolchains unnecessary for core CLI/API/simulation workflows.
- Optional self-hosted Reth ExEx state observers live in **two isolated standalone workspaces** excluded from root `Cargo.toml` (CI-only verification; status `UNVERIFIED` until first CI workflow dispatch):
  - `integrations/hpm-reth-mainnet` (`paradigmxyz/reth` tag `v2.5.2`, rev `5a6940e351fed80458fe6c9da8581cbe4b8bd036` — or qualified `v2.11+` behind RPC/ExEx boundary in Phase 5)
  - `integrations/hpm-reth-base` (`base/base` `base-node-runner` rev `5034ef8...` + `base/reth` `reth-exex` tag `base-v2.5.2.6`, rev `5877708bbf9219c44758cd2ce28a365f738661f7`)

### 5.5 Automated CI Compatibility & Qualification Gates

Any dependency bump MUST pass all 4 qualification checks inside `compat/stack-qualification` before updating root `Cargo.toml`:
1. `cargo test --locked` (Mainnet BPO2 + Base Beryl/Cobalt deterministic transfer & fee-vault parity tests)
2. `cargo deny check` (`advisories ok, bans ok, licenses ok, sources ok`; `allow-git` restricted strictly to `https://github.com/base/base`)
3. **Zero Duplicate Core Family Check** (version-aware, handles host proc-macro features cleanly):
   ```sh
   cargo tree -d -e normal --locked --depth 0 --prefix none --format '{p}' | sort -u > dup.txt
   awk '{print $1}' dup.txt | uniq -d > dup-names.txt
   ! grep -E '^(alloy-primitives|ruint|revm[a-z-]*|alloy-evm)$' dup-names.txt
   ```
4. **Zero `secp256k1` Check**:
   ```sh
   cargo tree -e all --locked --target all --prefix none --format '{p}' > all.txt
   ! grep -E '^secp256k1' all.txt
   ```
5. **Signer Isolation Gate**: `cargo xtask check-signer-isolation` verifies `alloy-signer-local` and key-custody crates appear ONLY in `crates/hpm-exec` (and test-only `crates/hpm-fork-proofs`), NEVER in `hpm-domain`, `hpm-hcl`, `hpm-flow`, `hpm-sim`, `hpm-accounting`, `hpm-routing`, or `hpm-api`.
