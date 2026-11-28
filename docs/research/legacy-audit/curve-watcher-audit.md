# Audit: `curve-watcher` (Thestral Event-Driven Watcher & Recovery Bot)

**Audited Path:** `.reference/curve-watcher/`  
**Size & Scope:** 5 workspace crates (`bin/thestral`, `crates/thestral-core`, `crates/strategies/{amm-watcher,lending-watcher,hypernative-watcher}`, plus `bin/example`), 118 non-lib `.rs` files (`31,304` LOC), Solidity helper contracts under `amm-watcher/contracts/` and `lending-watcher/contracts/`.  
**Note on `medici-contracts`:** Listed under `crates/strategies/amm-watcher/contracts/lib/medici-contracts`, which is an **empty git submodule directory** in the archive (only `.git/refs/remotes/...` metadata remains).  
**Era & Stack:** March 2025, `ethers 2.0.14`, `ethers-flashbots 0.15.0`, `ethers-gcp-kms-signer 0.1.5`, `revm 19.6.0`, `revm-inspectors` (git rev `ceef3f3`), `tokio`, `sqlx` (PostgreSQL), `async-trait`, `governor 0.8`.

**Rust Code-Smell Telemetry (118 non-lib `.rs` files):**
- **`.unwrap()`**: `156` | **`.expect()`**: `200` | **`panic!`**: `11` (367 panic sites — **paired with `panic = 'abort'` in both `dev` and `release` profiles!**)
- **`dyn`**: `19` | **`Box<`**: `20` | **`.clone()`**: `212` | **`Arc<`**: `111` | **`ethers::`**: `4,601`

---

## 1. Architecture & Core Runtime (`crates/thestral-core`)

`thestral-core` is an Artemis-style `Collector -> EventHandler -> Executor` pipeline (`crates/thestral-core/src/{engine.rs,types.rs}`). While the conceptual separation of observation, strategy evaluation, and submission is familiar, the concrete implementation fails nearly every reliability, determinism, and custody standard of our project:

### 1.1 Critical Architectural & Reliability Defects (MUST REJECT!)

1. **Lossy `tokio::sync::broadcast::channel(512)` as the sole event and action bus (`thestral-core/src/engine.rs:60-61`):**
   - Both `event_sender` and `action_sender` are 512-slot `tokio::sync::broadcast` channels. Under mempool burst load, slow consumers get `RecvError::Lagged` and **silently drop events or recovery actions** (`engine.rs:78, 103` only log `tracing::error!`).
   - Zero persistence/outbox, zero priority lanes (a mempool flood can evict a canonical block or emergency Hypernative alert!), zero backpressure, zero deduplication. (Directly explains why `hcl-parser-inline/ADR 0004` explicitly forbids `tokio::broadcast` as an authoritative bus.)
2. **Lethal combination of `panic = 'abort'` (`Cargo.toml:13, 23`) + ubiquitous `.unwrap()` on I/O:**
   Because `panic = 'abort'` terminates the entire OS process immediately on *any* panic in *any* spawned task:
   - `engine.rs:116`: `collector.get_event_stream().await.unwrap()` aborts the bot if a single collector fails to start.
   - `amm-watcher/src/strategy.rs:118` & `lending-watcher/src/strategy.rs:134`: `notifier.notify(msg).await.unwrap()` inside `tokio::spawn` — **a transient Slack API timeout immediately kills the live fund-recovery bot!**
   - `amm-watcher/src/strategy.rs:140`: `self.client.get_transaction_count(...).await.unwrap()` — transient RPC hiccup aborts process mid-recovery.
   - `amm-watcher/src/strategy.rs:331`: `latest_block.number.as_u64() - 25` — underflows on block `< 25`.
   - `mempool_collector.rs:198-210, 261, 270, 293`: `.unwrap()` on `get_block`, `subscribe_blocks`, `subscribe_pending_txs`, `BlockInfo::from_block`, `ThestralEvm::new_at`, and `transactions_tx.send().await`.
   - `hypernative-watcher/src/strategy.rs:107, 193-195, 211`: `.unwrap()`/`.expect()` on untrusted external HTTP response fields (`resp.target.parse().unwrap()`, `resp.chain_id.try_into().unwrap()`, `self.endpoints.get(&chain).expect(...)`).
3. **Heavy `Box<dyn ...>` + `#[async_trait]` + `Pin<Box<dyn Stream>>` dispatch (`engine.rs:10-16`, `types.rs:16-99`):**
   Every collector, handler, executor, and notifier is heap-allocated behind trait objects (`Box<dyn Collector<E>>`, `Box<dyn EventHandler<E, A>>`, `Box<dyn Executor<A>>`, `Arc<dyn Notifier<...>>`), violating our static enum/monomorphized dispatch standard.
4. **Synchronous REVM (`EthersDB`) called directly on async Tokio worker threads (`mempool_collector.rs:270-272`, `amm-watcher/src/strategy.rs:153-170`, `lending-watcher/src/strategy.rs:148-161`, `recovery.rs:75-78`):**
   `revm 19.6.0`'s `EthersDB` internally performs synchronous `Handle::current().block_on(...)` RPC calls during EVM execution. Invoking `ThestralEvm` directly inside `async fn` without `spawn_blocking` (and on a 1-vCPU budget without permit bounding) starves the Tokio reactor and risks deadlocks under single-threaded/low-worker runtimes.
5. **Global EVM safety checks disabled in `ThestralEvm::new_at` (`thestral-core/src/revm/thestral.rs:49-56`):**
   Sets `disable_eip3607 = true`, `disable_base_fee = true`, `disable_balance_check = true`, `disable_block_gas_limit = true`, and hardcodes `SpecId::LATEST` (`revm 19.6.0` + `ethers 2.0.14`, with no Osaka/BPO2 or Base L1/operator fee accounting). Plus `EthersDB::new(...).unwrap()` (`:58`) and `to.as_address().unwrap()` (`env.rs:35, 56, 93` — panics on ENS `NameOrAddress::Name`).
6. **Signing custody mixed directly into strategies (`amm-watcher:494, 675`, `lending-watcher:341, 514`, `hypernative-watcher:307`):**
   Every strategy holds a live `S: Signer` and signs EIP-1559 transactions and Flashbots bundles inline with no policy gate, no spend/slippage mandate verification, no simulation certificate, and no nonce-domain lease.
7. **Broken unit test that always passes (`mempool_collector.rs:468`):**
   `assert_eq!(new_transaction.topics.sort(), topics.sort());` — `Vec::sort()` returns `()`, so the test asserts `() == ()` and silently passes regardless of whether `topics` matched!

---

## 2. Strategy & Smart-Contract Audit (`amm-watcher`, `lending-watcher`, `hypernative-watcher`)

### 2.1 Strategy-Level Defects (MUST REJECT!)

- **Floating-point (`f64`) monetary comparisons everywhere:**
  - `amm-watcher/src/strategy.rs:273`: `let min_out = s.position.principal * (1f64 - s.position.max_impact);` compared against `f64` `recovery_transaction.amount_out` (`curve_pool.rs:367`: `format_ether(denominated_out).parse::<f64>()?`).
  - `lending-watcher/src/markets.rs:184-190, 275-282`: converts `U256` balances/liquidity through `format_ether(...).parse::<f64>().unwrap()`.
- **Comment vs code discrepancy on liquidity safety threshold (`lending-watcher/src/markets.rs:188-190, 279-282`):**
  Comment states *"We discount the available liquidity by 20% for safety"*, while the code computes `liquidity * 0.65` (a **35%** discount!). Also hardcodes exactly 3 Silos, 3 Fraxlend pairs, and fund `"chronograph"` in static arrays (`markets.rs:21-72, 203-204, 295-296`).
- **Hardcoded mainnet chain ID & naive gas/bribe math:**
  - `amm-watcher/src/strategy.rs:153, 237, 505`: hardcodes chain ID `1` (`Chain::Mainnet`), gas multiplier `gas * 10 / 4` (2.5×!), and `FLASHBOTS_BRIBE / gas_using_access_list` (panics if `gas_using_access_list == 0`).
  - `lending-watcher/src/strategy.rs:322, 474`: uses `gas_used * 10 / 7` (1.43×), inconsistent with `amm-watcher`'s 2.5× and `hypernative-watcher`'s 2.5×.
- **Static 6-router mempool filter (`mempool_collector.rs:22-29, 166`):**
  Only simulates pending transactions whose `to` matches 6 hardcoded addresses (1inch v4/v5 — missing v6, Uniswap Universal Router, CoW Settlement, Pendle Router, custom MEV contracts). Misses indirect swaps through any unlisted router or aggregator.
- **Unvalidated oracle & spot-balance pricing in `PricingLib.sol` (`amm-watcher/contracts/src/PricingLib.sol`):**
  - `_chainlinkPrice` (`:272-280`) ignores `roundId`, `startedAt`, `updatedAt`, and `answeredInRound` (zero staleness check!), never checks `price > 0` before casting `uint256(price)` (a negative Chainlink answer wraps to `~2^256`!), and computes `10 ** (18 - decimals)` (underflows/reverts if `decimals > 18`).
  - `tripoolPrice()`, `fraxbpPrice()`, `fraxpyusdPrice()` (`:142-197`) divide spot `balances(i)` by `totalSupply()` — naive spot-reserve decomposition susceptible to in-block flashloan/imbalance distortion rather than invariant/virtual-price-aware valuation.

---

## 3. Security & Repository Hygiene Findings (CRITICAL — Hard Reject)

1. **[CRITICAL] Live GitHub Personal Access Token committed in plaintext (`curve-watcher/t.yaml:3`):**
   `github_token: github_pat_11AFAF...wFom` *(REDACTED — never reproduce full secret!)* committed inside a stray Actions Runner Controller Helm values file at repo root, alongside `sry.yaml` (Kubernetes RBAC `ClusterRole`) and `temp.json` (Kubernetes `longhorn-system` namespace dump).
2. **[HIGH] Hardcoded live Tenderly Mainnet Gateway URL token (`crates/thestral-core/src/collectors/mempool_collector.rs:380`):**
   `"https://mainnet.gateway.tenderly.co/<REDACTED>"` embedded directly in test code, alongside Anvil `--auto-impersonate`.

---

## 4. Five Genuinely Valuable Patterns to ADAPT

Despite rejecting 100% of `curve-watcher`'s Rust/Solidity code, the repo encodes five hard-won operational DeFi lessons that our new architecture SHOULD adapt cleanly:

1. **Safe `ExecutionFromModuleFailure` Log Inspection (`amm-watcher:174-205`, `lending-watcher:164-198`, `hypernative-watcher:105-138`):**
   Gnosis Safe's `execTransactionFromModule` catches inner reverts and emits `ExecutionFromModuleFailure(address)` while the outer EVM call still returns `ExecutionResult::Success`! Our REVM simulation verifier (`crates/chain`) MUST inspect emitted logs and inner call frames (not just top-level `ExecutionResult::Success`) to catch silent Safe/smart-account module failures.
2. **Ephemeral In-REVM Read Adapters & Curve Dual-ABI Handling (`FraxLendAdapter.sol`, `SiloAdapter.sol`, `CalcAmountOut.sol`, `CurveRouter.sol`):**
   - `CalcAmountOut.sol` captures a real Curve quirk: older Curve pools use `int128` coin indices while newer pools/ng-factories use `uint256` indices for `get_dy` / `calc_withdraw_one_coin`.
   - Deploying stateless read-only helper bytecode onto an ephemeral local REVM fork (`thestral_evm.deploy(...)`) lets you compute complex multi-step protocol queries (e.g., optimal Curve single-hop vs multi-hop exit paths, Convex staking layers across LP + Gauge + Convex Rewards + f(x) vaults in `curve_pool.rs:153-235`) in one deterministic EVM call without deploying anything onchain. **Adaptation rule:** prefer pure Alloy multicall / Rust clean-room math where possible; when ephemeral fork helpers are needed, use a dedicated isolated simulation overlay (never mutating the approval simulation state and never disabling EVM checks).
3. **EIP-2930 Access-List Generation via `revm_inspectors::access_list::AccessListInspector` (`thestral.rs:168-199`):**
   Running a pass with `AccessListInspector` (upgraded to `revm-inspectors 0.42.2`) and re-simulating with the generated access list produces exact EIP-2930 gas estimates and cold-access savings for lowered transactions.
4. **`SensitiveValue<T>` Wrapper Concept (`bin/thestral/src/config/sensitive.rs`):**
   Redacting `Debug`, `Display`, and `Serialize` to `"<SENSITIVE>"` prevents accidental secret logging. **Adaptation rule:** drop `Clone` and `Default`, wrap inner bytes with `zeroize::ZeroizeOnDrop`, and never let secrets enter domain crates or CLI `argv`.
5. **Pending-Transaction-Prefix Impact Simulation & Alert Rate-Limiting (`recovery.rs:65-93`, `curve_pool.rs:237-305`, `lending-watcher/src/strategy.rs:81-84`):**
   - Simulating a pending mempool tx (and downstream Convex booster withdrawals via `WITHDRAWN_SIG` log decoding) on a fork overlay before computing position exit impact is the exact workflow for stress/pending-impact signals — adapted under ADR 0006 with explicit snapshot/ordering uncertainty labels and strict CPU budgets.
   - Keyed `governor::RateLimiter` per market label prevents alert storms during sustained depeg/high-utilization events.

---

## 5. Summary Verdict for `curve-watcher`

| Component | Verdict | Action |
|---|---|---|
| `thestral-core` (`engine.rs`, `revm/thestral.rs`, `collectors/`, `executors/`) | **REJECT** | Lossy `broadcast(512)`, `Box<dyn>`, `panic = 'abort'` + `.unwrap()`, blocking `EthersDB`, `ethers 2.0`/`revm 19.6`, disabled EVM checks. |
| `amm-watcher`, `lending-watcher`, `hypernative-watcher`, `PricingLib.sol` | **REJECT** | Inline signing, `f64` monetary math, unchecked Chainlink oracles, spot LP pricing, hardcoded markets/chains, comment-vs-code `0.65` bug. |
| Safe `MODULE_FAILURE_SIG` check, `AccessListInspector`, `SensitiveValue` (with `zeroize`), Curve `int128`/`uint256` & multi-layer LP balance accounting, keyed rate-limiter | **ADAPT** | Re-implement cleanly on `revm 42.0.1` + `revm-inspectors 0.42.2` + `alloy 2.5.0` with zero `dyn`, zero `.unwrap()`, and strict `U256` arithmetic. |
| Repo root `t.yaml`, `sry.yaml`, `temp.json` | **REJECT (Security Incident)** | Leaked GitHub PAT & k8s manifests; enforce `gitleaks` in CI/pre-commit on our new repo. |
