# SPEC-07: Cross-Chain Liquidity Bridging, Durable Settlement Saga & Async Orchestration

**Status:** Draft (Phase 1 — Architecture & Formal Specifications)  
**Schema Version:** `1.0.0`  
**Owned Crate:** `crates/hpm-bridge`  
**Upstream Dependencies:** `crates/hpm-domain`, `crates/hpm-execution-ir`, `crates/hpm-protocols`, `crates/hpm-rpc`  
**Cross-Spec Interfaces:** `02-flow-graph-and-execution.md`, `03-revm-and-fork-verification.md`, `05-protocols-and-contracts.md`, `06-convex-routing-and-indexing.md`, `08-erpc-and-data-layer.md`, `09-cli-and-api.md`

---

## 1. Architectural Principles & Security Invariants

1. **RPC-Only Arrival & Refund Verification**: Bridge state transitions, destination fills, delivered amounts, and source refunds MUST be verified directly onchain via `hpm-rpc` -> `erpc` (event logs + storage/balance deltas at canonical finalized/confirmed blocks). Offchain bridge explorer REST APIs are NEVER trusted as settlement truth.
2. **Closed Static `BridgeProtocol` Enum (Zero `dyn`)**: All supported bridge adapters dispatch statically through a closed Rust enum with checked `U256` math and zero panics.
3. **Durable Settlement Saga (Failure Case #7)**: Every cross-chain transfer is persisted as a state-machine saga in `redb` BEFORE source transaction broadcast. Under duplicate RPC logs, chain reorgs, out-of-order observations, competing workers, or process crashes, the saga enforces three formally verified safety invariants (TLA+/TLC model-checked):
   - **At-Most-Once Reservation**: Settled destination proceeds from saga $s$ can be reserved by at most one downstream batch.
   - **No Spend of Unreserved Inventory**: No post-async batch may be lowered or signed against funds lacking a committed atomic reservation.
   - **Live Authorization per `ExecutionId`**: Every broadcast requires an unexpired, user-approved digest matching the exact lowered executable bytes.
4. **Honest Attestation Transport Boundary (Circle CCTP v2)**: We explicitly separate pure **RPC-only observer mode** (tracking an external relayer's `receiveMessage` tx on destination) from optional **self-relay mode** (which requires Circle's signed Iris attestation and is gated behind an explicit opt-in CLI flag + local REVM verification).

---

## 2. Production Cross-Chain Bridge Protocol Matrix

All core Ethereum Mainnet (`1`) and Base (`8453`) contracts below are live-verified via `cast codehash` in [`contracts/manifest.toml`](../../contracts/manifest.toml).

| Bridge (`BridgeProtocol`) | Mechanism & Standard | Verified Mainnet / Base Contracts | Supported Assets | Typical Latency (`p50` / `p95` / Worst) | Fee Structure | Finality & Refund Semantics |
|---|---|---|---|---|---|---|
| **`AcrossV3`** | Relayer intent fills (ERC-7683 `SpokePool`) + UMA optimistic hub settlement | ETH `0x5c7BCd6E...` (impl `0x456Ac26E...`)<br>Base `0x09aea4b2...` (impl `0xf23C6C04...`) | WETH/ETH, USDC, USDT, WBTC, cbBTC, wstETH, DAI | `4–15 s` / `45 s` / `fillDeadline` (`~1–6 h`) | Relayer LP + gas fee (`inputAmount - outputAmount`) | Instant optimistic relayer fill (`FilledV3Relay`); if unfilled by `fillDeadline`, permissionless UMA root refunds full `inputAmount` on source chain! |
| **`CctpV2`** | Canonical Circle native USDC burn-and-mint (`TokenMessengerV2` + `MessageTransmitterV2`) | ETH & Base `0x28b5a0e9...` (`TokenMessengerV2`)<br>ETH & Base `0x81D40F21...` (`MessageTransmitterV2`) | Native USDC (zero wrapped risk, zero liquidity cap!) | **Fast**: `10–30 s` / `90 s`<br>**Standard**: `13–19 min` (L1 finality) | Fast: `1–14 bps` Circle fast-burn fee + dest gas<br>Standard: `0 bps` protocol fee + dest gas | Irreversible once burned on source; no source refund (funds remain mintable forever on destination once attested via `receiveMessage`). |
| **`StargateV2`** | LayerZero v2 OFT / unified liquidity pools (Taxi fast vs Bus batched) | ETH USDC `0xc0263958...`<br>Base USDC `0x27a16dc7...`<br>LZ v2 `0x1a440760...` | ETH, USDC, USDT, wstETH, mETH | **Taxi**: `30–90 s` / `3 min`<br>**Bus**: `2–10 min` | `quoteSend()` native gas fee + pool equilibrium fee (bps) | DVN + Executor verified on destination (`OFTReceived`); stuck messages recoverable via LZ nonce retry/manual execute; credit capped by destination pool liquidity. |
| **`ChainlinkCcip`** | DON + Risk Management Network (ARM) token pools & programmable messaging | ETH `0x80226fc0...`<br>Base `0x881e3A65...` | USDC (CCTP-backed), WETH, cbBTC, LINK, burn/mint tokens | `15–22 min` (L1 finalized) / `35 min` | `getFee(destSelector, msg)` exact RPC quote in ETH or LINK | Hard-finality DON quorum + ARM anti-anomaly pause; manual execution available on destination if `ccipReceive` reverts (`ExecutionStateChanged`). |
| **`Everclear`** | Intent netting / clearing layer (institutional low-cost rebalancing) | ETH & Base `0xa05A3380...` (`EverclearSpoke`) | USDC, USDT, WETH, WBTC, wstETH | `5–45 min` (epoch clearing) / `ttl` (`6–24 h`) | Auction/clearing discount bps (`maxFee`) + solver tip | Netted across opposite institutional flows via Hyperlane/Everclear Hub (`IntentFilled` / `IntentSettled`); unfilled intents revert/refund after `ttl`. |
| **`Relay`** | Solver-backed instant intent fills (`RelayRouter` v2) | ETH & Base `0xF5042e6f...` | ETH, WETH, USDC, major ERC-20s | `3–12 s` / `45 s` / `15 min` | Solver spread + destination gas | Direct solver settlement on destination; deterministic solver refund on source if destination fill fails within timeout window. |
| **`Hyperlane`** | Permissionless Warp Routes (`HypCollateral` / `HypSynthetic`) + modular ISM | Chain `Mailbox` + verified per-token Warp Route contracts | Modular ERC-20 Warp assets | `30 s–5 min` (ISM-dependent) | `quoteDispatch()` native interchain gas payment (IGP) | Security strictly bounded by token's configured ISM (must pass manifest allowlist before quoting!). |
| **`SuperchainErc20`** | Native OP Stack interop burn/mint (`ERC-7802`, `SuperchainTokenBridge`) | Base/OP predeploy `0x4200...0028` | SuperchainERC20-compliant tokens (L2 <-> L2) | `2–6 s` (inter-L2 Superchain block) | L2 gas only (`0 bps` liquidity fee) | Native cross-L2 message passing between Base, Optimism, Ink, Mode; zero bridge LP slippage. |
| **`NativeOpStack`** | Canonical Rollup `L1StandardBridge` <-> `L2StandardBridge` | ETH `0x3154Cf16...`<br>Base `0x4200...0010` | ETH, WETH, wstETH, canonical ERC-20s | **L1 -> L2**: `2–3 min`<br>**L2 -> L1**: **`7 days`** (fault-proof challenge window!) | L1/L2 gas only (`0 bps` protocol fee) | Maximum canonical rollup security; L2->L1 tagged `LatencyClass::SevenDayChallenge` and excluded from fast rebalances unless explicitly requested in HCL! |

---

## 3. Rust Public Contract (`crates/hpm-bridge`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BridgeProtocol {
    AcrossV3,
    CctpV2,
    StargateV2,
    ChainlinkCcip,
    Everclear,
    Relay,
    Hyperlane,
    SuperchainErc20,
    NativeOpStack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CctpRelayMode {
    /// Default (100% RPC-only): burns on source with `maxFee` / external relayer incentive
    /// and watches destination chain via eRPC for `MessageReceived` + `MintAndWithdraw`.
    RpcOnlyExternalRelayerObserver,
    /// Explicit opt-in (`--enable-cctp-self-relay`): polls Circle Iris signed attestation
    /// endpoint after source finality, lowers `MessageTransmitterV2.receiveMessage`,
    /// simulates locally in REVM, and requires user approval before destination broadcast.
    OptInSelfRelayWithIrisAttestation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeLatencyClass {
    InstantIntent,       // <= 60s (Across v3, Relay, CCTP v2 Fast, SuperchainERC20)
    RollupDeposit,       // 2-5 min (Native L1->L2, Stargate Taxi)
    FinalityBacked,      // 15-30 min (CCTP v2 Standard, Chainlink CCIP, Everclear)
    SevenDayChallenge,   // 7 days (Native OP Stack L2->L1 withdrawal)
}

#[derive(Debug, Clone)]
pub struct BridgeQuoteRequest {
    pub src_chain: ChainId,
    pub dst_chain: ChainId,
    pub src_asset: AssetId,
    pub dst_asset: AssetId,
    pub amount_in: U256,
    pub sender: Address,
    pub recipient: Address,
    pub max_fee_bps: u16,
    pub max_latency_secs: u64,
    pub allowed_bridges: BridgeMask,
    pub cctp_mode: CctpRelayMode,
}

#[derive(Debug, Clone)]
pub struct BridgeQuote {
    pub protocol: BridgeProtocol,
    pub src_chain: ChainId,
    pub dst_chain: ChainId,
    pub src_contract: VerifiedContractRef,
    pub dst_contract: VerifiedContractRef,
    pub amount_in: U256,
    pub expected_amount_out: U256,
    pub min_amount_out: U256,
    pub protocol_fee_asset: U256,
    pub native_msg_fee_wei: U256,
    pub src_gas_estimate: u64,
    pub dst_claim_gas_estimate: u64,
    pub latency_class: BridgeLatencyClass,
    pub p50_secs: u64,
    pub p95_secs: u64,
    pub fill_deadline_ts: u64,
    pub refund_semantics: RefundSemantics,
    pub execution_calls: Vec<CallSpec>, // lowered for REVM pre-sim BEFORE approval!
}
```

### 3.1 Pure-RPC Fee & Capacity Quoting Rules
- **Stargate v2 / CCIP / Hyperlane / Native OP Stack / Superchain**: Fee and capacity quotes are read **100% onchain via `erpc`** (`quoteOFT`/`quoteSend`, `Router.getFee`, `quoteDispatch`, destination pool liquidity `balanceOf` / `poolCap`).
- **Across v3 / Everclear / CCTP v2 Fast**: Base bridge fees, caps, and minimum output bounds are computed deterministically from onchain `SpokePool` / `HubPool` utilization & fee parameters read via `erpc` (with optional CLI relayer-fee hint strictly bounded by user `max_fee_bps` and enforced onchain by `outputAmount` inside `depositV3`!).
- Every `BridgeQuote` includes exact lowered `execution_calls` so `hpm-sim` simulates the source lock/burn transaction locally in REVM 42 **before** presenting the pre-execution screen to the user.

---

## 4. Formal RPC-Only Arrival & Refund Verification (`ArrivalVerifier`)

`ArrivalVerifier` polls destination and source chains exclusively through `hpm-rpc` -> `erpc`, pinning every log read to `(block_number, block_hash)` and enforcing adapter-specific confirmation depth (preventing premature action on reorged L2 unsafe heads!).

| Bridge | Canonical Source Identity Key | Canonical Destination Fill Evidence (RPC-Only) | Canonical Refund / Failure Evidence (RPC-Only) | Required Confirmation Policy |
|---|---|---|---|---|
| **Across v3** | `(originChainId, depositId)` from `V3FundsDeposited` log | `FilledV3Relay(depositId, originChainId, outputToken, outputAmount, recipient, ...)` on dst `SpokePool` + `dst_token.balanceOf(recipient)` delta check | `block.timestamp > fillDeadline` on dst AND `RequestedSlowFill` absent AND source `ExecutedRelayerRefundRoot` / `TokensClaimed` event crediting `depositor` | Dst `safe` (Base `>= 6` blocks / ETH `>= 2` epochs or user `fast_safe` opt-in with reorg rollback) |
| **CCTP v2** | `(srcDomain, nonce, keccak256(messageBytes))` from `MessageSent` log | `MessageReceived(caller, sourceDomain, nonce, ...)` on dst `MessageTransmitterV2` AND `MintAndWithdraw(mintRecipient, amount, ...)` on dst `TokenMessengerV2` + `usedNonces(sourceAndNonce) == 1` | N/A (burn is permanent); if relayer stalls past `sla_timeout`, state transitions to `NeedsManualRelay` (offering user opt-in self-relay or retry) | Dst `safe` + `usedNonces` storage slot verified |
| **Stargate v2** | `guid: B256` from `OFTSent(guid, dstEid, from, amountSentLD, amountReceivedLD)` | `OFTReceived(guid, srcEid, toAddress, amountReceivedLD)` on dst `StargatePool` | LZ `PacketVerified` timeout -> `NeedsReconciliation` (retry LZ executor delivery) | Dst `safe` |
| **Chainlink CCIP** | `messageId: B256` from `CCIPSendRequested` | `ExecutionStateChanged(seqNum, messageId, state=2 /*SUCCESS*/, ...)` on dst OffRamp + recipient balance check | `ExecutionStateChanged(..., state=3 /*FAILURE*/)` -> `NeedsManualExecute` on dst OffRamp | Dst `finalized` / `safe` |
| **Everclear** | `intentId: B256` from `IntentAdded` | `IntentFilled(intentId, ...)` or `IntentSettled(intentId, receiver, asset, amount)` on dst `EverclearSpoke` | Source `IntentExpired` / hub settlement refund back to `sender` after `ttl` | Dst `safe` |
| **Native OP Stack** | `withdrawalHash` / L1 `TransactionDeposited` hash | L2 `DepositFinalized` (L1->L2) or L1 `WithdrawalFinalized` (L2->L1) + recipient balance delta | N/A (canonical rollup state transition) | Finalized |

---

## 5. Durable Cross-Chain Settlement Saga (State Machine & TLA+ Verification)

All cross-chain transfers persist into `redb` table `bridge_sagas(saga_id: B256) -> BridgeSagaRecord` using ACID write-ahead commits:

```mermaid
stateDiagram-v2
    [*] --> Planned
    Planned --> IntentJournaled: Persist ExecutionId + Nonce Lease (BEFORE broadcast)
    IntentJournaled --> SourceBroadcast: hpm-exec submits signed source tx
    SourceBroadcast --> SourceConfirmed: Source receipt + canonical bridge event observed
    SourceBroadcast --> NeedsReconciliation: Broadcast timeout / ambiguous RPC error
    NeedsReconciliation --> SourceConfirmed: Nonce + receipt found onchain
    NeedsReconciliation --> SourceFailed: Nonce consumed by other tx or tx reverted
    SourceConfirmed --> DestObservedUnfinalized: Dest fill log observed (block_hash recorded)
    DestObservedUnfinalized --> SourceConfirmed: Reorg detected (block_hash evicted!)
    DestObservedUnfinalized --> SettledReserved: Finality met + actual_out >= min_out + atomic reservation
    SourceConfirmed --> TimeoutReconcile: Now > fill_deadline_ts
    TimeoutReconcile --> Refunded: Canonical source refund log verified
    TimeoutReconcile --> SettledReserved: Late fill observed & finalized
    SettledReserved --> PostAsyncApproved: Fresh dst REVM sim + user approves dst ExecutionId
    SettledReserved --> RecoverableCustodyHold: Approval withheld or expired (funds safe on dst)
    PostAsyncApproved --> Completed: Post-async dst bundle confirmed
```

### 5.1 TLA+/TLC Formal Verification Obligations (`verification/tla/BridgeSaga.tla`)
The saga protocol is specified in TLA+ and exhaustively model-checked via TLC over adversarial interleavings (`duplicate_event_delivery`, `dst_chain_reorg`, `process_crash_before_and_after_broadcast`, `competing_worker_poll`, `out_of_order_source_and_dest_logs`, `approval_expiry`):
1. **Safety — At-Most-Once Reservation**: $\forall s \in \text{Sagas}: |\text{Reservations}[s]| \le 1$, and once `SettledReserved` transitions to `Completed` or `RecoverableCustodyHold`, replayed `FilledV3Relay`/`OFTReceived` logs are idempotent no-ops.
2. **Safety — Inventory Conservation**: $\forall b \in \text{PostAsyncBatches}: \text{Lowered}(b) \implies \text{ReservedAmount}(b) \le \text{VerifiedDeliveredAmount}(s)$. Never spend nominal quoted `expected_amount_out` — ALWAYS size downstream batches from `actual_verified_delivered_amount` observed on destination!
3. **Safety — Broadcast Authorization**: Every transition to `SourceBroadcast` or `PostAsyncBroadcast` requires a live, unexpired `ApprovalCertificate` matching the exact byte digest `ExecutionId`.
4. **Liveness (Conditional)**: Stated explicitly under fairness assumptions: *(a)* RPC eventually surfaces canonical blocks, *(b)* relayer fills within deadline OR refund root finalizes, and *(c)* operator approves or cancels post-async boundaries.

---

## 6. Minimum-Movement Cross-Chain Flow Optimization & Async DAG Integration

### 6.1 Avoiding Unnecessary Bridges (Min-Cost Multi-Chain Inventory Transport)
Before planning bridges, `hpm-flow` + `hpm-bridge` formulate cross-chain inventory movement across all user positions on Chains $\mathcal{C} = \{\text{ETH}, \text{Base}, \text{OP}, \text{Arb}\}$:
1. **Chain-Local Netting First**: Compute net asset surplus/deficit $\delta_{c, a}$ on every chain $c \in \mathcal{C}$ for every fungible asset $a$. Match surplus and deficit on the **same chain** at zero bridge cost.
2. **Local Swap vs Cross-Chain Bridge Tradeoff**: If chain $c$ has excess `WETH` and needs `USDC`, compare:
   - *(Option A — Local Swap)*: `hpm-routing` swap `WETH -> USDC` on chain $c$ (atomic, zero async boundary, zero bridge fee).
   - *(Option B — Bridge Surplus)*: Bridge idle `USDC` from chain $c'$ to chain $c$ (cheaper if local swap price impact exceeds bridge fee + async delay cost).
3. **Linear Min-Cost Flow + Fixed-Charge Bridge Selection**:
   - Represent each verified bridge corridor $(c_1 \to c_2, a, b \in \text{BridgeProtocol})$ with capacity cap $U_e$, linear fee $f_e$, fixed native gas $g_e$, and latency weight $\tau_e$.
   - Solve min-cost flow over candidate active bridge sets (`|S_bridges| <= 3`) using exact checked `U256` verification to eliminate round trips (e.g., never simultaneously bridging `USDC` `ETH -> Base` and `Base -> ETH` across two positions in one plan!).

### 6.2 Integration with Both Async Execution Modes (`SPEC-02` Parity)

Every bridge edge introduces an explicit **`AsyncBoundary(BoundaryId)`** in `ExecutionDag` (`crates/hpm-flow`):

1. **`AsyncExecutionStrategy::ParallelPreAsync` (DEFAULT)**:
   - Partition destination chain atomic bundles into **Pre-Async Independent Bundles** (do not depend on `AfterReceipt(BoundaryId)`) and **Post-Async Dependent Bundles**.
   - A destination bundle is eligible for `ParallelPreAsync` **ONLY IF ALL FIVE preconditions hold** (GPT-6.2 strict check — disjoint input tokens alone are NOT sufficient!):
     1. Passes local REVM simulation against **pre-existing destination inventory** and reserved native gas.
     2. Safe to remain committed even if the source chain bundle fails or the bridge refunds/never delivers.
     3. Zero overlapping ERC-20 approval slots or `Permit2` nonces with post-async bundles.
     4. Zero shared executor nonce lane or Makina policy cooldown conflict.
     5. Zero shared AMM pool slippage collision or cross-position portfolio health-factor violation.
   - Source chain atomics + bridge tx AND verified Pre-Async destination atomics execute concurrently now; Post-Async destination bundles wait for `SettledReserved`.
2. **`AsyncExecutionStrategy::SequentialSourceFirst` (ALTERNATIVE)**:
   - Execute ONLY source chain atomics + bridge tx now; hold ALL destination chain atomics until `SettledReserved`. Eliminates cross-leg coordination conflicts at the cost of higher end-to-end latency.
3. **Mandatory Post-Async Re-Simulation & Re-Approval Gate (BOTH Modes)**:
   - When `ArrivalVerifier` commits `SettledReserved { actual_delivered_amount, dst_block_hash }`, `hpm-runtime` hydrates fresh destination state via `erpc`, re-optimizes downstream swaps for `actual_delivered_amount`, lowers exact destination bytes (`new ExecutionId`), simulates locally in REVM 42 (`BaseEvmFactory` / `EthEvmFactory`), and pauses for **explicit user approval** before `hpm-exec` broadcasts!
   - If the user declines or the approval expires (`E8010`), the saga transitions cleanly to `RecoverableCustodyHold` (delivered funds remain safely in the user's destination custody account, resumable anytime via `hpm status --resume <run_id>`). If no bridge corridor meets `max_fee_bps` and `max_latency_secs`, `hpm-bridge` returns `E6020`.

---

## 7. Acceptance & Security Verification Matrix

| Gate ID | Scenario / Invariant | Verification Method |
|---|---|---|
| `B07-01` | Duplicate Bridge Event & Reorg Resilience (GPT-6.2 #7) | TLA+/TLC exhaustive check + Rust integration test injecting duplicate `FilledV3Relay` logs and unwinding destination `block_hash` -> proves at-most-once reservation and zero double-spend! |
| `B07-02` | Minimum-Movement Round-Trip Elimination | Multi-position plan needing `+100k USDC` on Base (Pos A) and `-80k USDC` on Base (Pos B) -> nets locally on Base and bridges ONLY `20k USDC` from Mainnet. |
| `B07-03` | `ParallelPreAsync` Shared-Conflict Rejection | Test with disjoint tokens sharing a single EOA nonce lane or shared `USDC` allowance -> planner MUST refuse parallel scheduling or serialize cleanly. |
| `B07-04` | Post-Async Fresh Lower + REVM + Approval | Simulate destination pool price move during bridge transit -> verify post-async step re-simulates against fresh block and requires new `ExecutionId` approval. |
| `B07-05` | Native OP Stack 7-Day Withdrawal Guard | Request fast Base -> Mainnet rebalance (`max_latency_secs = 3600`) -> `NativeOpStack` MUST be filtered out; `AcrossV3`/`CctpV2` selected. |
| `B07-06` | CCTP v2 Transport Honesty | Default RPC-only config makes ZERO outbound HTTP calls to Circle Iris; observes destination `MintAndWithdraw` purely via `erpc`. |
