# Phase 3 Independent Verification Report — DeFi Protocols, HCL Protocol Modules (`ADR-025`), Convex Routing, Execution/Bridge, RPC-Only Indexing, Runtime & Live Fork Proofs

- **Verifier:** `rust-verifier` (Independent Verification Gatekeeper)
- **Repository:** `/vol/md1/hcl-position-manager`
- **Active Branch:** `feat/phase3-defi-routing-fork-proofs` (PR #4 Post-Red-Team + `ADR-025` Final Verification Sweep)
- **Status:** **PHASE 3 FULL PASS (`0` Blockers, `0` Majors, `0` Minors — Wave 3A + Wave 3B + All 24 GPT-6.2-sol `xhigh` Red-Team Findings + 3 Codex P1s + Linux CI Base Parity + `ADR-025` Terraform-Style `.hcl` Protocol Modules Verified)**
- **Last Verified:** `2026-11-29T01:49Z` · Base Commit `352fee677eb3b15a34db71f6297e74815fa8b1bb` + verified PR #4 remediation & `ADR-025` working tree · Toolchain `rustc 1.100.0 (0ef1bc386 2026-11-09)` · `forge 1.10.0-Homebrew` · `cargo-nextest 0.9.143` · `opengrep 2.1.0`

---

## 1. Executive Gate Verdict (Full 20-Crate Workspace + `protocols/` + Solidity + Palette + SAST)

| Gate Category | Command / Tool | Final Result | Verified Evidence |
| :--- | :--- | :--- | :--- |
| Rust Formatting | `cargo fmt --all -- --check` | **PASS** | `0` diffs across all 20 crates + `bins/hpm-cli` + `xtask` |
| Rust Lints | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | `0` warnings across all 20 crates + `hpm-cli` + `xtask` + `0` Cargo manifest warnings (unused `alloy-network`/`reqwest` pruned) |
| Rustdoc | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` | **PASS** | `0` broken intra-doc links, `0` missing-docs warnings |
| Workspace Tests (Default) | `cargo nextest run --workspace` | **PASS** | **370/370 passed** (`0` failed; `+35` new red-team & HCL dogfooding tests since `352fee6`, `+136` over Phase 2 baseline, `0` regressions) |
| Live Public RPC Fork Proofs | `cargo nextest run -p hpm-fork-proofs --run-ignored ignored-only` | **PASS** | **2/2 passed** (`live_mainnet_rpc_fork_real_eoa_weth_wrap_and_guard` & `live_base_rpc_fork_real_eoa_weth_wrap_and_guard`; **`BaseL1FeeConfig::LoadFromPredeploy`**, **0-wei ETH + 0-wei WETH + 0-gas REVM vs live Anvil parity**, **`372/372`** combined workspace tests) |
| 2-vCPU Reproducible Benchmarks | `./bench/run-2vcpu.sh --mode host -p hpm-routing -p hpm-hcl -- --warm-up-time 0.5 --measurement-time 1.0 --sample-size 20` + bench `--test` | **PASS** | **5/5 `hpm-routing` + 2/2 `hpm-hcl` bench tests PASS**; `e2e_warm_solve_10k_pools_split` = **`16.117 ms` median** (`35.5%` under `SPEC-06 §7` `< 25 ms` p50 SLO); `hpm-hcl` 100-position compile = **`2.473 ms` median** (`0` regression; artifact `bench/results/bench-20261129T014859Z.{json,md}`) |
| Zero First-Party `dyn` | `cargo run -p xtask -- no-dyn` | **PASS** | **175** first-party `.rs` files scanned across `crates/hpm-*` & `bins/hpm-cli`: `0 dyn / 0 Any / 0 downcasts` |
| Key-Custody & Boundary Isolation | `cargo run -p xtask -- check-signer-isolation` | **PASS** | **437** active packages (all targets, all dep kinds): `alloy-signer-local` isolated strictly to `hpm-exec`; `0 secp256k1`, `0 op-revm`, `0 dashmap`, `0` hardware-wallet SDKs; `hpm-kernel` zero-dep; `hpm-routing`/`hpm-pool-state` RPC-free |
| Contract Registry Integrity | `cargo run -p xtask -- verify-contracts` | **PASS** | `manifest.toml == manifest.json` (**118/118** contracts, **3/3** standards), **80/80** ABI SHA-256 & `JsonAbi`, all EIP-55 addresses valid |
| Declarative HCL Protocol Library (`ADR-025`) | `cargo run -p xtask -- verify-protocols` | **PASS** | **35/35** `.hcl` modules verified & compiled cleanly via `hpm-hcl` (**13** archetypes, **21** protocol modules, **1** catalog), **58** protocols declared, **130** verified contract bindings, acyclic DAG, `0` SHA-256 mismatches, `0` symlinks/unpinned files |
| Allocation & Clone Budget (`m2` Hardened) | `cargo run -p xtask -- alloc-budget --fail-on-regression` | **PASS** | **144** non-test source files across **20** crates (`clones=300`, `total=891` — improved below `897` even with UFCS/qualified `Foo::clone(...)` counting enabled!); **`0 clones / 0 total`** in `hpm-protocols` (21 files), `hpm-runtime` (4 files), `hpm-fork-proofs` (4 files), `hpm-kernel` (5 files) |
| Solidity Guard & Fuzz Suite | `(cd contracts && forge test --summary)` | **PASS** | **30/30 passed** (incl. 10 fuzz suites x 1,024 runs = 10,240 fuzz runs), `0` `vm.prank`; `hpm-fork-proofs` creation (`7,280 B`) & runtime (`7,252 B`) bytecodes match `contracts/out/HpmPostConditionGuard.sol/HpmPostConditionGuard.json` bit-for-bit |
| UI Spec & Palette Gate | `./scripts/verify-palette.sh` | **PASS** | `0` violations, **60/60** sRGB in-gamut tokens, WCAG 2.2 AA/AAA + 1.4.11 + CVD+ + Machado-2009 + `--json` parity pass |
| Multi-Lang SAST (`opengrep v2.1.0`) | SHA-256-verified `opengrep scan --config .opengrep/rules/ --no-git-ignore --error crates/ bins/ xtask/` | **PASS** | **158 files · 9 rules · 0 findings** (caught & closed `broadcaster.rs:121` comment-string `dyn ` hit prior to PR push) |
| Supply-Chain (`cargo-deny` / `cargo-audit`) | Enforced in `.github/workflows/ci.yml` (`deny.toml`, `.cargo/audit.toml`) | **CI-ENFORCED** | `cargo-deny` / `cargo-audit` not pre-installed in local container; pinned in PR #4 GitHub Actions CI |
| Privacy (`#111`), `ADR-010`, Cheatcodes & Process Hygiene | Full-repo Python scan across `crates/`, `bins/`, `xtask/`, `protocols/`, `contracts/`, `docs/`, `.github/`, `PLAN.md`, `STATE.md` + `pgrep -a anvil` | **PASS** | `0` private-archive hits, `0` hardcoded held-out benchmark wallet/vault addresses, `0` `vm.prank`/`anvil_impersonateAccount`/`--auto-impersonate`/`anvil_setBalance` hits, `0` third-party indexer/price API calls in prod (4 negative-rejection test URLs in `hpm-rpc` only), `0` stray `anvil` processes |

---

## 2. Per-Crate Test & Allocation Telemetry (`372/372` Tests, `144` Prod Files)

| Crate | Nextest Passing | Live / Ignored | Bench Tests | Prod `.rs` Files | Prod Clones | Prod Total (`clone`/`to_owned`/`to_string`) | Audit Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `hpm-protocols` | 40 | 0 | — | 21 | **0** | **0** | **PASS** (`#266`, `#276`) |
| `hpm-routing` | 19 | 0 | 5/5 | 12 | 22 | 40 | **PASS** (`#267`) |
| `hpm-exec` | 15 | 0 | — | 6 | 7 | 15 | **PASS** (`#272`, `#278`) |
| `hpm-bridge` | 21 | 0 | — | 6 | 11 | 40 | **PASS** (`#272`) |
| `hpm-indexer` | 23 | 0 | — | 8 | 21 | 21 | **PASS** (`#274`) |
| `hpm-runtime` | 6 | 0 | — | 4 | **0** | **0** | **PASS** (`#272`) |
| `hpm-fork-proofs` | 7 | 2/2 PASS | — | 4 | **0** | **0** | **PASS** (`#272`, `#280`) |
| `hpm-hcl` *(upgraded for `ADR-025`)* | 46 | 0 | 2/2 | 9 | 41 | 138 | **PASS** (`#276`, `-13` allocs) |
| `xtask` | 6 | 0 | — | — | — | — | **PASS** (`#266`, `#276`) |
| *Unchanged Phase 2 Crates (10 crates)* | 187 | 0 | — | 72 | 198 | 637 | **PASS** (`0` regressions) |
| `hpm-api` / `hpm-cli` (scaffolds) | 0 | 0 | — | 2 | 0 | 0 | **PASS** (Phase 4 scope) |
| **Workspace Total** | **370** | **2/2** | **7/7** | **144** | **300** | **891** | **FULL PASS** |

*(Unchanged Phase 2 crate test breakdown: `hpm-kernel` 17, `hpm-domain` 9, `hpm-registry` 10, `hpm-execution-ir` 10, `hpm-rpc` 6, `hpm-pool-state` 5, `hpm-flow` 44, `hpm-lowering` 28, `hpm-sim` 38, `hpm-accounting` 20.)*

---

## 3. GPT-6.2-sol (`xhigh`) Red-Team (`352fee6`), Codex P1 & CI Remediation Closure Matrix

All **2 Blockers**, **19 Majors**, **3 Minors** from `docs/reviews/gpt62-phase3-redteam.md`, all **3 Codex P1** findings on PR #4, the Linux CI Base Anvil parity failure, and the Opengrep `broadcaster.rs:121` string match have been resolved, line-by-line audited, and verified with targeted regression tests:

| Finding | Owning Crate(s) | Independent Line-by-Line Verification Evidence |
| :--- | :--- | :--- |
| **`B1` (FC-07 Live Reservation & Actual Spend)** | `hpm-exec`, `hpm-bridge`, `hpm-runtime`, `hpm-fork-proofs` | Removed detached caller `boundary_envelopes` from `ExecuteApprovedRequest`; `HpmRuntime::execute_approved` reads live `CrossChainSagaStore` (`verify_live_post_async_boundary` inside a single `redb` read txn over `bridge_sagas` + `receipt_res`), derives actual bundle spend debit from `(bundle, certified SimulationReport)`, aligns 13-field BLAKE3 `"hpm.dev/v1/boundary-reservation-proof"` digest 1:1 across `hpm-bridge` & `hpm-exec`, and enforces intrinsic native/ERC-20 (`approve`/`transfer`/`transferFrom`) bundle debit bounds inside `hpm-exec::gate`. |
| **`B2` (Cross-Saga Source Correlation)** | `hpm-bridge`, `hpm-runtime` | Added closed 9-protocol `SourceBridgeCorrelationId` + `expected_dst_asset` + `expected_dst_emitter` persisted on `SagaRecord`, bound immutably on `record_source_confirmed`, enforced upfront before RPC in `validate_arrival_request_against_saga`, enforced in `record_dest_fill_observed` (`ObservedDestFill`), and enforced in `finalize_and_reserve_credit`. |
| **`M1` (Live-Clock Pre-Send Expiry)** | `hpm-exec` | Added closed `BroadcastClock` (`SystemWallClock` default in `Broadcaster::new`, `Deterministic(Arc<AtomicU64>)` via `with_clock`); `effective_now_unix_secs` takes `max(clock_now, caller_now)` and re-checks BOTH certificate & boundary-approval deadlines before journaling AND immediately before every `eth_sendRawTransaction` (and inside `resume_pending_broadcast`). |
| **`M2` (Verified Destination Settlement)** | `hpm-bridge`, `hpm-runtime`, `hpm-fork-proofs` | `commit_post_async_settled` requires `ConfirmedDestExecutionProof` (`DestReceiptStatus::Succeeded`, `CanonicalVerificationStatus::VerifiedCanonical`, non-zero hashes, `dst_chain`, `dst_block_number >= arrival_block`, BLAKE3 `journal_confirmation_digest`). `HpmRuntime::commit_post_async_settlement` (async) verifies `ExecutionJournal`, reconciles `evm_succeeded == true`, and confirms canonical block inclusion via `erpc` (proven live on Anvil in `b1_m2_live_anvil_wave1_cross_chain_saga_live_store_and_verified_settlement`). |
| **`M3` (Crash-Before-Send Recovery)** | `hpm-exec` | Persists exact `raw_eip2718: Vec<u8>` in `JournalEntry` under `ReservedPendingBroadcast` prior to RPC send, enables idempotent identical-tx resume (`check_same_execution_resume`), and exposes `Broadcaster::resume_pending_broadcast` verifying `keccak256(raw_eip2718) == raw_tx_digest`, absent receipt, `onchain_nonce <= entry.nonce`, and live expiry. |
| **`M4` (OP Stack Single Canonical Key)** | `hpm-bridge` | Made `ArrivalProtocolProbe::NativeOpStack.expected_msg_hash` mandatory non-zero `B256` (removed `Option` & `tx_hash` fallback), deriving `receipt_key` strictly from `expected_msg_hash`. |
| **`M5` (CCTP v2 Raw Nonce Probe)** | `hpm-bridge` | Queries `MessageTransmitterV2.usedNonces(nonce)` directly with raw `bytes32` `nonce` per `MessageTransmitterV2.sol:194-209`, while domain-scoping saga CAS `receipt_key` by `(CctpV2, src_chain, dst_chain, cctp_domain(src_chain), nonce)`. |
| **`M6` (Superchain `L2ToL2CrossDomainMessenger`)** | `hpm-bridge` | Decodes canonical 4-topic `RelayedMessage(uint256 indexed source, uint256 indexed nonce, bytes32 indexed messageHash, bytes32 returnDataHash)`, verifying topics 1–3 and skipping non-matching concurrent `RelayERC20` txs cleanly. |
| **`M7` (CCIP v1.5/v1.6+ & Retry Precedence)** | `hpm-bridge` | Queries both v1.5 & v1.6+ `ExecutionStateChanged` topics (verifying `sourceChainSelector` on v1.6+) and scans the entire window (`summarize_ccip_logs`) so a later manual retry `SUCCESS` overrides an earlier `FAILURE`. |
| **`Codex P1 #3` (Relay `request_id` Binding)** | `hpm-bridge` | `ArrivalProtocolProbe::Relay` requires non-zero `request_id: B256` verified against a same-`(block_number, tx_hash)` `dst_router` fulfillment log (`SolverCallExecuted` v2/v3 or indexed topic) and binds source refunds by `request_id`. |
| **`M8` + `Codex P1 #1` (Crash-Safe Indexer Recovery)** | `hpm-indexer` | Crash-safe per-block commit ordering (`put_auxiliary_delta` -> `append_block_delta` -> `write_snapshot_files`) + `reconcile_snapshot_with_journal` / `replay_ahead_of_snapshot_journal` truncating orphan aux rows above `journal_tip` and replaying ahead-of-snapshot journal deltas forward on both `IndexerStore::open` and `DeltaSyncEngine::sync_to_block`. |
| **`M9` (Header-First Reorg-Safe Log Pinning)** | `hpm-indexer` | `fetch_verified_headers_and_logs` pins contiguous headers FIRST, scans logs AFTER, verifies `verify_header_canonical` on every header AND exact `log.block_hash == Some(hdr.block_hash)` post-scan, with bounded reorg rollback & retry. |
| **`M10` (Non-Log Pool Pinned Refresh)** | `hpm-indexer` | Added `POOL_REFRESH_META_TABLE` + batched EIP-1898-pinned `Multicall3` per-block refresh for CurveNg, Balancer V2/V3, Pendle, and ERC-4626 (capturing zero-log yield/donations) with full reversible `AuxDelta` rollback. |
| **`M11` + `Codex P1 #2` (CLMM Dynamic Ticks & Fail-Closed Hydration)** | `hpm-indexer` | Dynamic sorted insertion of newly initialized hydrated-window ticks into `TickPageStore` with symmetric forward/reverse `tick_page_range` shifting (`ClmmTickNetAuxDelta { existed_before, .. }`); hydration evicts pools into `rejected_pools` fail-closed on any failed/undecodable `tickBitmap` or `ticks`/`getTickInfo` read. |
| **`M12` (History Canonical Cache Validation)** | `hpm-indexer` | Live `verify_header_canonical` on cached `ts_to_block`, bracket bounds, `fetch_or_cached_header`, post-scan anchor, and cached historical checkpoints; purges stale `redb` history caches (`>= block`) via `invalidate_history_caches_from_block` on reorg. |
| **`M13` (Internal Protocol Leg Exclusion)** | `hpm-indexer` | Marks `ERC4626.Deposit`/`Withdraw` (`amount: ev.shares`), `Aave.*`, and `SolidlyGauge.*` as `Neutral`; filters non-`ERC20.Transfer`, lifecycle-tx transfers, opposing ERC-20 pairs, and registered WETH wraps/unwraps from `all_cashflows`. |
| **`M14` (Pendle `[PT, SY]` Order, Treasury Fee & Post-Trade Implied Rate)** | `hpm-protocols`, `hpm-indexer` | Aligned Pendle hydration (`hydration.rs`) to canonical `[PT, SY]` matching `hpm-protocols::math`; deducted `DEFAULT_RESERVE_FEE_PERCENT = 80%` treasury fee from post-state `total_sy` and evaluated `last_ln_implied_rate` strictly from post-trade `(total_pt_after, total_sy_after)`. |
| **`M15` (Aerodrome `PoolFees` Exclusion)** | `hpm-protocols` | Matched `Aerodrome Pool.sol:339-352` for both `Volatile` and `Stable` curves: fees are floored and transferred out (`new_reserve_in == reserve_in + (amount_in - fee_paid)` across `PoolOverlay`). |
| **`M16` (Balancer V2/V3 Vault Interfaces)** | `hpm-indexer` | Replaced bogus `pool.getBalances()` with `BalancerVaultBinding::{V2, V3}` querying `IVault.getPoolTokens(poolId)` (V2) and `IVaultExtension.getPoolTokenInfo(pool)` + `getPoolTokenRates` (exact WAD `decimalScalingFactors * tokenRates`) + `getStaticSwapFeePercentage` (V3). |
| **`M17` (ERC-4626 Vault-Wide Redeem Capacity)** | `hpm-protocols`, `hpm-indexer` | Replaced `maxRedeem(address(0))` with `asset.balanceOf(vault)` delegated to `hpm_protocols::math::erc4626::vault_wide_max_redeem_shares`. |
| **`M18` (Bound REVM Evidence for External Quotes)** | `hpm-routing`, `hpm-runtime` | Replaced caller-set `Verified` with `VerifiedExternalQuoteReceipt` (`target`, `calldata_hash`, `snapshot_block_hash`, `simulation_outcome_digest`, `revm_amount_out`, `revm_gas_used`, `revm_gas_cost_out_token`); added `HpmRuntime::simulate_and_compare_external_quote` executing real REVM 42 over `(target, calldata)`, checking committed `CallFrame` bytes, converting fees via `convert_wei_fee_to_token_units_ceil`, and comparing strictly on REVM net output. |
| **`M19` (Enforceable Post-Slippage Leg Floors)** | `hpm-routing` | Enforces every demand's `min_amount_out` strictly against conservative `cow_received_out + floor(total_min_amount_out * weight / total_in)` (`RoutingError::InsufficientOutput`) across single-trade, batched, multi-trade, and CoW-only paths. |
| **`m1` + CI Base Parity (Live Fork Wei Parity & `LoadFromPredeploy`)** | `hpm-fork-proofs` | Replaced `zero_l1_fee_base_config` with `BaseL1FeeConfig::LoadFromPredeploy` in both `e2e_base_chain_real_eoa_guarded_execution` (eliminating the exact `7_148_270_400_000` wei official Foundry `1.10.0` `L1Block` CI mismatch) AND `run_live_rpc_fork_proof`; asserted full REVM `token_deltas` 0-wei ETH + 0-wei WETH + 0-gas parity on live Mainnet & Base forks. |
| **`m2` (`alloc-budget` Qualified Clone Detection)** | `xtask`, `hpm-runtime` | Extended `xtask/src/alloc_budget.rs` (`visit_expr_call` + `scan_macro_tokens`) to count UFCS/qualified `Foo::clone(...)`, `Clone::clone`, `ToOwned::to_owned`, `ToString::to_string`, `Iterator::cloned` (preserving O(1) `Arc`/`Rc`/`Bytes` refcount exemptions); eliminated all qualified clones in `hpm-runtime` (`0/0` verified). |
| **`m3` (CLMM Tick-Bitmap Word-Boundary Rounding)** | `hpm-protocols` | Added `next_word_boundary_tick` matching `TickBitmap.sol` and stepped `quote_clmm_exact_in` at intermediate empty bitmap word boundaries per `UniswapV3Pool.sol:588-619` (verified 0-wei parity in both directions). |
| **Opengrep CI Gate (`broadcaster.rs:121`)** | `hpm-exec` | Replaced `"zero-dyn"` attribute reason string with `"static-dispatch"`; full-repo Opengrep `v2.1.0 --no-git-ignore --error` now passes **158 files · 9 rules · 0 findings**. |

---

## 4. `ADR-025` Declarative Terraform-Style `.hcl` Protocol Library Verification (`#268` + `#280`)

- **Architecture Fidelity:** Zero hardcoded per-protocol Rust action/calldata encoders remain in `crates/hpm-protocols/src/` (`actions.rs` / `lending.rs` / `vaults.rs` / `yield_tokens.rs` / `makina.rs` stripped to strictly Rust-dependent integer math kernels, ABI selectors, and discovery helpers; zero `rhai` in core).
- **Content-Addressed Library (`protocols/`):** `xtask verify-protocols` verified **35/35** `.hcl` modules (`13` reusable archetypes under `protocols/archetypes/*.hcl`, `21` concrete protocol modules under `protocols/<slug>/protocol.hcl`, `1` `protocols/catalog.hcl`), **58** declared protocols, **130** verified `contracts/manifest.toml` bindings, strictly acyclic `depends_on` DAG, `0` SHA-256 mismatches, `0` symlinks, and `0` unpinned files.
- **Dogfooding & Zero-Rust Extensibility Proofs:**
  - `crates/hpm-protocols/tests/hcl_dogfooding.rs` (**8/8 PASS**): 4-layer nested composition (`ETH -> WETH -> Beefy CLM -> Pendle v4 PT`), `FC-04` `E3023` rejection on raw `Aerodrome Slipstream` ERC-721 -> `Pendle v4`, zero-Rust custom third-party protocol `acme_delta_vault` compiling cleanly through `hpm-hcl` to ERC-4626 `deposit` (`0x6e553f65`) while enforcing `E3023`, diamond dedup, cycle detection (`E2003`), and SHA-256 tamper rejection (`E2011`).
  - `crates/hpm-fork-proofs/tests/fork_proofs.rs::hcl_protocol_module_dogfooding_live_anvil_weth_wrap_and_guard` (**PASS**): Full E2E live-Anvil dogfooding proof compiling `module "weth" { source = "protocols/weth/protocol.hcl", sha256 = "..." }` + `use "wrap_eth" { template = "weth.wrap_mainnet" }` -> `hpm-flow` -> `hpm-lowering` (`HpmPostConditionGuard`) -> local REVM 42 (`ErpcForkDb`) -> real ephemeral EOA broadcast via `hpm-exec::Broadcaster` on live Anvil with exact **0-wei ETH, 0-wei WETH, and 0-gas parity**.

---

## 5. Failure Cases (`FC-01`..`FC-10`) & OpenSpec (`SPEC-01`..`SPEC-08`) Phase 3 Coverage

| Failure Case / Spec | Verified Phase 3 Proof Coverage | Status |
| :--- | :--- | :--- |
| **`FC-01`** | Byte-identical `ExecutionId`, `SimulationCertificate`, live-clock per-tx pre-send expiry (`BroadcastClock`), live Anvil non-broadcast proof (`e2e_fc01_tampered_or_expired_bundle_never_reaches_anvil_mempool`). | **VERIFIED** |
| **`FC-02`** | `HpmPostConditionGuard.sol` (`30/30` Foundry tests) + `hpm-registry` (`118/118`) + `protocols/` (`130` verified bindings) + live Anvil codehash assertions. | **VERIFIED** |
| **`FC-03`** | `ExecutionJournal` (`redb` Journal-Before-Broadcast, persisted `raw_eip2718`, `resume_pending_broadcast`, exclusive `NonceLease`, `validate_receipt_identity`). | **VERIFIED** |
| **`FC-04`** | `alloy-signer-local` isolated strictly to `hpm-exec` (`437` pkgs verified), `ZeroizeOnDrop` + `b256.0.zeroize()`, declarative `requires_fungible_input = true` (`E3023`) in HCL protocol modules. | **VERIFIED** |
| **`FC-05`** | `#![deny(clippy::arithmetic_side_effects)]`, `f64` confined strictly to Clarabel continuous relaxation (`convex.rs`/`num.rs`), exact `U256` replay + Uniswap v3 word-boundary rounding + Pendle/Aerodrome/Balancer/ERC-4626 exact math. | **VERIFIED** |
| **`FC-06`** | Exact CFMM/vault/CoW conservation (`hpm-protocols` + `hpm-routing`), post-slippage enforceable leg floors (`M19`), REVM-bound external quote verification (`M18`). | **VERIFIED** |
| **`FC-07`** | Live `CrossChainSagaStore` boundary proof + actual bundle spend debit verification (`B1`), `SourceBridgeCorrelationId` correlation (`B2`), verified canonical settlement (`M2`), `M4`–`M7` + Relay `request_id` probes, fresh post-arrival REVM re-sim + explicit re-approval, live-Anvil Wave-1 proof. | **VERIFIED** |
| **`FC-08`** | Crash-safe journal reconciliation (`M8`), header-first + post-scan canonical pinning (`M9`), pinned non-log pool refreshes (`M10`), dynamic reversible CLMM tick insertion (`M11`), live canonical history cache validation (`M12`). | **VERIFIED** |
| **`FC-09`** | 100% RPC-only wallet discovery/history (`ADR-010`, zero third-party APIs, zero held-out addresses), internal protocol leg exclusion (`M13`), live Anvil fresh-EOA history analytics proof. | **VERIFIED** |
| **`FC-10` / `ADR-003`** | Live Anvil front-run guard revert proof (`e2e_fc10_competing_eoa_frontrun_triggers_onchain_guard_revert`), **7/7** deterministic live-Anvil + **2/2** live public Mainnet/Base RPC fork proofs with zero cheatcodes/prank/impersonation and **0-wei ETH + 0-wei WETH + 0-gas parity**. | **VERIFIED** |

---

## 6. 2-vCPU Reproducible Benchmarks (`hpm-routing` 10k Pools + `hpm-hcl` 100 Positions)

- **Command:** `./bench/run-2vcpu.sh --mode host -p hpm-routing -p hpm-hcl -- --warm-up-time 0.5 --measurement-time 1.0 --sample-size 20`
- **Recorded At:** `20261129T014859Z` · **Envelope:** `host-taskset-2vcpu` (`vcpu_limit=2`, `cpuset=0,1`) · **Artifact:** `bench/results/bench-20261129T014859Z.{json,md}`
- **Hardware / Toolchain:** `AMD Ryzen 9 7950X3D 16-Core Processor` (`x86_64`) · `rustc 1.100.0 (0ef1bc386 2026-11-09)`

| Benchmark | Median | Mean | 95% CI | Std Dev | SLO / Regression Comparison |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `hpm_routing_10k/stage1_roaring_and_csr_prune_10k_pools` | **77.915 µs** | 77.923 µs | [77.794 µs, 78.063 µs] | 314.91 ns | **PASS** (`0.078 ms` across 10k pools / 1,024 tokens) |
| `hpm_routing_10k/stage2_clarabel_conic_multi_pool_split` | **2.284 ms** | 2.287 ms | [2.284 ms, 2.290 ms] | 7.237 µs | **PASS** (`SPEC-06 §5.2` `10–40 ms` target — **4.4×–17.5× faster**) |
| `hpm_routing_10k/stage3_fixed_gas_active_set_prune` | **8.639 ms** | 8.657 ms | [8.637 ms, 8.680 ms] | 50.116 µs | **PASS** (well within `< 25 ms` warm-solve p50 SLO) |
| `hpm_routing_10k/stage4_exact_u256_sequential_replay` | **2.869 µs** | 2.868 µs | [2.864 µs, 2.872 µs] | 10.03 ns | **PASS** (`0.003 ms` exact `U256` verification) |
| `hpm_routing_10k/e2e_warm_solve_10k_pools_split` | **16.117 ms** | 16.172 ms | [16.093 ms, 16.279 ms] | 221.107 µs | **PASS** (`SPEC-06 §7` `< 25 ms` p50 / `< 120 ms` p95 / `200 ms` cap — **35.5% under p50 SLO**) |
| `hpm_hcl/100_position_nested_portfolio/parse_to_arena` | **1.395 ms** | 1.399 ms | [1.395 ms, 1.404 ms] | 10.569 µs | **PASS** (zero regression post-`ADR-025`, vs `1.398 ms`) |
| `hpm_hcl/100_position_nested_portfolio/compile_typecheck_and_ssa_lower` | **2.473 ms** | 2.474 ms | [2.472 ms, 2.478 ms] | 6.950 µs | **PASS** (improved post-`ADR-025`, vs `2.489 ms`) |
