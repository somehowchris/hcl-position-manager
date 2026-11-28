# Phase 2 Independent Verification Report — Rust Core, Solidity, TLA+, UI Spec & DevSecOps

- **Verifier:** `rust-verifier` (Independent Verification Gatekeeper)
- **Repository:** `/vol/md1/hcl-position-manager`
- **Active Branch:** `feat/phase2-rust-core-engine`
- **Status:** **PHASE 2 FULL PASS (`0` Blockers, `0` Majors, `0` Minors — Wave 2A Committed + Wave 2B Verified)**
- **Last Verified:** `2026-11-28T18:41Z` · Toolchain `rustc 1.100.0 (0ef1bc386 2026-11-09)` · `forge 1.10.0-Homebrew` · `cargo-nextest 0.9.143` · `opengrep 2.1.0` · `TLC 1.7.4`

---

## 1. Executive Gate Verdict (Unified Wave 2A + Wave 2B Workspace)

| Gate Category | Command / Tool | Final Result | Verified Evidence |
| :--- | :--- | :--- | :--- |
| Rust Formatting | `cargo fmt --all -- --check` | **PASS** | `0` diffs across entire 19-crate + `hpm-cli` + `xtask` workspace |
| Rust Lints | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | `0` warnings under strict workspace lints + `clippy.toml` bans |
| Rustdoc | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | **PASS** | `0` broken intra-doc links, `0` missing-docs warnings |
| Workspace Tests | `cargo nextest run --workspace --locked` + `cargo test --doc --workspace --locked` | **PASS** | **126/126 passed** (`hpm-kernel` 16, `hpm-domain` 7, `hpm-registry` 6, `hpm-execution-ir` 4, `hpm-rpc` 4, `hpm-pool-state` 2, `hpm-hcl` 28, `hpm-flow` 21, `hpm-lowering` 15, `hpm-sim` 12, `hpm-accounting` 10, `xtask` 1), `0` failed, `0` skipped |
| Zero First-Party `dyn` | `cargo run --locked -p xtask -- no-dyn` | **PASS** | **107** first-party `.rs` files scanned across `crates/hpm-*` & `bins/hpm-cli`: `0 dyn / 0 Any / 0 downcasts` |
| Key-Custody & Boundary Isolation | `cargo run --locked -p xtask -- check-signer-isolation` | **PASS** | **428** active packages: `alloy-signer-local` -> `hpm-exec` only; `eth-keystore` -> `alloy-signer-local` only; `0 secp256k1`, `0 op-revm`, `0` hardware-wallet SDKs; `hpm-kernel` 0 deps; `hpm-routing`/`hpm-pool-state` RPC-free |
| Contract Registry Integrity | `cargo run --locked -p xtask -- verify-contracts` | **PASS** | `manifest.toml == manifest.json` (118/118 contracts, 3/3 standards), 80/80 ABI SHA-256 & `JsonAbi`, EIP-55 valid |
| EVM Stack Unification | Version-aware `cargo tree -d -e normal --locked` + `cargo tree -e all --target all` | **PASS** | `0` duplicate core EVM/Alloy/REVM/ruint crates (`revm v42.0.1`, `revm-inspectors v0.42.2`, `alloy-evm v0.38.0`, `alloy-primitives v1.7.3`, `ruint v1.21.1`, `base-common-{evm,chains} v1.4.2`, `yoke-derive v0.8.4`); `0 secp256k1`, `0 op-revm` |
| Rust Craft & Held-Out Scan | Automated AST/source scan across all non-test `crates/*/src`, `bins/*/src` + repo held-out grep | **PASS** | `0` code `dyn`, `0` `Box<`/`Box::new`, `0` code `unsafe`, `0` non-test `.unwrap()`/`.expect()`/`panic!`/`todo!`/`unimplemented!`, `0` primitive `as` numeric casts, `0` `f32`/`f64`, `0` `rhai`, `0` held-out benchmark addresses across `crates/`/`bins/`/`contracts/` |
| Solidity Post-Condition Guard | `(cd contracts && forge fmt --check && forge lint && forge test --summary)` | **PASS** | **23/23 passed** (10 fuzz suites x 1,024 runs), `6,030 B` runtime (< 24,576 B EIP-170), `0` lints, `0` `vm.prank`/`impersonate` |
| TLA+ Formal Saga Model | `java -cp tla2tools.jar tlc2.TLC -config CrossChainSaga.cfg CrossChainSaga.tla` | **PASS** | **4,617,777** states generated, **726,388** distinct states, depth **24**, **0 errors** across all 8 safety invariants (`FC-07`, incl. post-observation source reorg) |
| Multi-Lang SAST (`opengrep v2.1.0`) | SHA-256-verified `--validate` + full-repo CI `--error .` scan | **PASS** | `--validate`: `0 fatal, 0 skippable, 23 rules`; CI scan: **`114 files · 18 active rules` -> `0 findings`** |
| UI Spec & Palette Gate | `./scripts/verify-palette.sh` + JSON/link/weight validation | **PASS** | **60/60** sRGB in-gamut tokens (`0` out-of-gamut allow-lists), light/dark/well/raised WCAG 2.2 AA/AAA + 1.4.11 + CVD+ + Machado-2009 + `--json` parity pass; `0/25` broken links; `SPEC-11` weights sum `100` |
| 2-vCPU Reproducible Benchmarks | `./bench/run-2vcpu.sh --mode host -p hpm-kernel -p hpm-pool-state -p hpm-hcl -p hpm-flow -p hpm-lowering -p hpm-sim -p hpm-accounting` | **PASS** | All **24/24** Criterion benchmarks across 7 crates recorded under `host-taskset-2vcpu` (`cpuset=0,1`) |

---

## 2. Wave 2A Line-by-Line Audit Summary (Committed at `4cec84a`)

### 2.1 Rust Foundation (`@rust-foundation`)
- **Workspace & DAG Compliance:** All 19 crates (`hpm-kernel`, `hpm-domain`, `hpm-registry`, `hpm-execution-ir`, `hpm-rpc`, `hpm-pool-state`, plus Wave 2B–4 crates) and `bins/hpm-cli` match `plan/ARCHITECTURE_OVERVIEW.md §3` strictly. `hpm-kernel` has **0** Cargo dependencies and builds `#![no_std]`-clean. `hpm-pool-state` and `hpm-routing` have zero RPC/network dependencies.
- **Zero Recurrence of Legacy Bugs (`docs/research/legacy-audit/hcl-parser-audit.md`) & `G0.md` Invariants:**
  1. `Known::and_then` (`crates/hpm-domain/src/stage.rs:354-384`): monotonically preserves `Known::Stale` (retaining worst-case `min(observed_at)` and `max(older_than_blocks)`) and serializes all 5 variants cleanly via adjacent tagging (`#[serde(tag = "state", content = "payload", rename_all = "snake_case")]`), verified for primitive `Known<u64>`.
  2. `SourceFile::line_col` (`crates/hpm-domain/src/source.rs`): UTF-8 char-boundary-safe lookup verified on mid-codepoint byte offsets (`source_file_line_col_never_panics_on_mid_utf8_offsets`).
  3. `ActionGraph::topo_order` (`crates/hpm-execution-ir/src/graph.rs:233-284`): panic-free Kahn's algorithm with `BinaryHeap<Reverse<usize>>` for canonical smallest-`NodeId` tie-breaking, zero unchecked indexing, zero BFS vector clones (`action_graph_topo_order_and_cycle_rejection`, `action_graph_topo_order_breaks_ties_by_smallest_node_id`).
  4. `Ratio` (`G0.md` F6/F18): GCD-normalized `(num, den)` guaranteeing mathematically consistent `Eq`/`Hash`/`Ord`, with serde deserialization rejecting `den == 0` (`ratio_normalizes_eq_hash_ord_and_rejects_zero_den_serde`).
  5. `checked_mul_div_u256` (`crates/hpm-kernel/src/fixed_point.rs:441-537`): Fast Path 1 ceiling carry (`quot == u128::MAX && rem != 0 && Rounding::Up`) returns exact `Ok([0, 0, 1, 0])` (`2^128`) with unit regression + `u128`/`u256` boundary proptest (`prop_u128_and_u256_ceiling_boundary_consistency`).
- **RPC-Only & Storage Safety:**
  - `crates/hpm-rpc/src/guard.rs:16-32,167-180`: 15 banned third-party data/simulation vendors (including `llama.fi`, `defillama`, `thegraph`, `etherscan`, `tenderly`, `coingecko`, `propellerheads`) rejected fail-closed even under `AllowlistedHosts`; cluster-internal host check strictly admits only `erpc`, `erpc.<ns>.svc`, and `<name>.svc.cluster.local`.
  - `crates/hpm-rpc/src/client.rs`: EIP-1898 `blockHash` + `requireCanonical: true` pinning, `scc::HashMap` async coalescing with `CoalesceCleanupGuard` (`O(in_flight)` memory) and bounded `code_cache` (`MAX_CODE_CACHE_ENTRIES = 4_096`), fail-closed `resolve_block_by_timestamp`, and AIMD adaptive log cursor (`logs.rs`).
  - `crates/hpm-pool-state/src/{journal,snapshot}.rs`: `append_block_delta` enforces parent-hash tip continuity strictly inside the `redb` ACID `write_txn` (zero TOCTOU); `write_rkyv_file` performs sibling temp-file creation (`create_new(true)`), `sync_all()`, and atomic `fs::rename()`.
  - `crates/hpm-registry/src/verify.rs`: `CompoundUnitroller` fails closed (`E3032`) when `unitroller_slot2_address` is absent; `verify_eip7702` rejects empty delegate bytecode (`E3031`); metamorphic scanner skips `PUSH1..PUSH32` immediates.

### 2.2 Solidity Guard, TLA+ & DevSecOps (`@sol-devsecops-builder`)
- **`contracts/src/HpmPostConditionGuard.sol` (`6,030 B`) & `contracts/test/HpmPostConditionGuard.t.sol`:** ABI-verified against `contracts/abis/aave/{AaveV2LendingPool,AaveV3Pool}.json` and `contracts/abis/moonwell/Comptroller.json`. Zero `vm.prank`/`startPrank`/`impersonate`; real EOA/contract actors throughout; 23/23 tests pass including 10 fuzz suites x 1,024 runs covering `FC-02`, `FC-06`, `FC-10`, Aave health/debt caps, Compound liquidity invariants, and zero-allowance enforcement.
- **`verification/tla/CrossChainSaga.tla` (`FC-07`):** Exhaustively checked with SHA-256-verified `tla2tools.jar v1.7.4` (`4,617,777` generated / `726,388` distinct states, depth `24`, `0` violations across all 8 safety invariants including post-observation source-chain reorg).
- **CI, SAST & Benchmarking Infrastructure:** `.github/workflows/{ci,evm-security}.yml`, `.opengrep/rules/hpm-{rust,solidity,web}-*.yaml`, `.gitleaks.toml`, `.github/PULL_REQUEST_TEMPLATE.md`, and `bench/{Dockerfile,run-2vcpu.sh}` all verified clean.

---

## 3. Wave 2B Line-by-Line Audit Summary

### 3.1 UI Spec & Palette Reconciliation (`@ui-spec-reconciler` — `#82`, Verified PASS)
- **Files Audited:** `docs/specs/{09-cli-and-api,10-ui-ux-design-system,11-ux-validation-framework}.md`, `docs/reviews/palette-validator.py`, `scripts/verify-palette.sh`.
- **Verification:**
  - `./scripts/verify-palette.sh` exited `0` with **60/60 sRGB in-gamut tokens** (`0` out-of-gamut allow-lists), all light/dark/`--well`/`--raised` WCAG 2.2 AA/AAA text + 1.4.11 non-text marks + ramp hierarchy + signal exclusivity + per-scheme CVD+ + advisory APCA + Machado-2009 checks + structured `--json` parity verified.
  - Negative out-of-gamut injection test exited `1` with `OUT-OF-GAMUT` (fail-closed verified).
  - `3/3` JSON blocks valid, `25/25` relative markdown links valid (`0` broken), `SPEC-11` category weights sum strictly to `100` (`A:10 + B:18 + C:10 + D:10 + E:14 + F:18 + G:5 + H:5 + I:5 + J:5 = 100`), `SPEC-09` diff strictly surgical and non-breaking on Rust DTO/CLI contracts.

### 3.2 HCL Compiler, Typechecker & SSA Lowerer (`@rust-hcl-compiler` — `#86`, `#93`, Verified PASS)
- **Crate:** `crates/hpm-hcl/` (`src/{ast,parser,schema,eval,contracts,template,compiler,render,lib}.rs`, `tests/compiler_suite.rs`, `benches/hcl_compile_bench.rs`) — **28/28** nextest PASS (incl. 128-case arbitrary-UTF-8 panic-free proptest).
- **Verification Highlights:**
  - Zero-`Box` arena AST (`AstArena`), total panic-free recursive-descent parser with multi-block error recovery and UTF-8 safe `miette` rendering (`render.rs`, zero first-party `dyn`).
  - Zero `rhai`, zero floats; pure checked compile-time evaluator (`eval.rs`) backed by `hpm-kernel::checked_mul_div_u256` / `apply_bps_u256`; symbolic expressions emit real `IrOp::CheckedMath` SSA nodes with fresh `ValueId`s, materialized `ConstLiteral` inputs, `SnapshotGuard`/`TokenFlow` edges, and proper `join_availability` (zero silent math erasure, zero `None == None` symbolic equality folding).
  - Full `FC-04` economic-unit & receipt-standard typing: rejects cross-chain `Base WETH` vs `Mainnet WETH` (`E3020`), rejects raw `ERC-721` Aerodrome NFT directly into `Pendle SY` (`E3023`), accepts `Beefy CLM` ERC-20 wrapper, validates `swap.amount_out` against `asset_out` and rejects dual `amount_in`+`amount_out` (`E1004`), scales CLI `--var` `quantity<...>` decimals consistently unless explicitly `raw:`-prefixed.
  - Full closed-availability lattice (`Const`, `Snapshot`, `InTx`, `AfterReceipt`): `E4002`, `E4003`, `E4005`, `E4007`; strict `RiskMandate` enforcement (`chains`/`protocols` `E5002`, `max_slippage_bps` `E5001`, unknown explicit `mandate` `E2002`, `allow_raw_calldata` `E5005`, `borrow` `E5002`, opt-in external quote `E4021`).
  - All 3 contract modes (`JsonAbi` with fail-closed `abi_sha256`, `InlineBytecode` with `E8003` UTF-8 & `SELFDESTRUCT` guard `E3033`, `RegistryRef`), EIP-55 enforcement (zero `0x...` bypass), content-addressed module SHA-256 pinning, and template-expanded `asset` blocks.

### 3.3 Flow Graph Optimizer & Multi-Backend Lowering (`@rust-flow-lowering` — `#84`, `#87`, Verified PASS)
- **Crates:** `crates/hpm-flow/` (21/21 nextest) & `crates/hpm-lowering/` (15/15 nextest) — **36/36** nextest PASS (incl. 256-case conservation & Makina Merkle proptests).
- **Verification Highlights:**
  - `hpm-flow`: Arena-indexed `FlowDag` (`NodeId(u32)`), all 5 optimization passes (`dead_ops`, `netting`, `approvals`, `swaps`, `cross_chain`) producing `RewriteWitness`es cross-checked against `hpm_kernel::verify_flow_rewrite` and `verify_topo_order`.
  - Pass 2 (`netting.rs`) enforces `FC-06` dual-sided `VaultShare` witness preservation with domain-separated digest combination; Pass 5 (`cross_chain.rs`) prevents eliminating round-trip bridges across intervening writes, preserves causal ordering, assigns `AsyncBridgeArrival` strictly to destination-chain edges, and supports both `ParallelPreAsync` and `SequentialSourceFirst` (`FLOW-001`, `FLOW-002`).
  - `hpm-lowering`: Exact 1:1 ABI parity verified against `contracts/abis/makina/Caliber.json` (`CaliberInstruction`, `accountForPosition`, `managePosition`, `manageFlashLoan`), MSB-first slot-index `uint128` bitmap (fixing legacy byte-equality bugs), `MediciV1`/`MakinaCoreV2`/`MakinaX` golden vectors, strict `FC-03` ban on Enso Weiroll `0x3C` raw-data bits (`E5005`), `Multicall3` `aggregate3`/`aggregate3Value` + non-reverting ERC-20 `false`-return verification, native-value conservation & `PRESERVES_ORIGIN_MSG_SENDER` capability guards, and `FC-01` `SealedBundle` committing `encoded_envelope`, `policy_proof_hash`, and `approval_digest`.

### 3.4 Local REVM Simulation & Nested Accounting (`@rust-sim-accounting` — `#89`, `#91`, `#95`, Verified PASS)
- **Crates:** `crates/hpm-sim/` (12/12 nextest) & `crates/hpm-accounting/` (10/10 nextest) — **22/22** nextest PASS (incl. 256-case FIFO conservation & signed-math proptests).
- **Verification Highlights (`hpm-sim`):**
  - 100% local REVM (`=42.0.1`) + `alloy-evm` (`=0.38.0`) + `base-common-evm` (`1.4.2`) with zero external simulation APIs, zero `dyn`, zero global REVM check disabling (`disable_eip3607`/`disable_base_fee`/`disable_balance_check`/`disable_block_gas_limit`).
  - Closed-enum `SimBackendDb::{OfflineWitness, ErpcFork}` (fail-closed missing witness, deadlock-free dedicated OS-thread Tokio bridge) and `ChainSimulator::{EthereumMainnet, BaseMainnet}` (`FC-08`: verified exact Mainnet BPO2 vs Base Beryl divergence `l1_data_fee_wei=7366376200`, `operator_fee_wei=4201000`, fail-closed `SimError::UnsupportedFork` on unsupported chains/pre-Fjord timestamps).
  - Full 7-step pipeline: pre-state codehash/proxy verification across all 6 proxy kinds (`Eip1967`, `Eip1967Beacon` with compiled `MockBeacon`, `Eip1167Clone`, `CompoundMTokenDelegator`, `CompoundUnitroller`, `Eip2535Diamond`) + EIP-7702 detection across `sender`/`executor`/`target_address`/`allowed_recipients` (`E3034`), verbatim `encoded_envelope` execution (and `aggregate3`/`aggregate3Value` parity + fail-closed `MakinaCoreV2`/`MakinaX` without envelope), Safe `ExecutionFromModuleFailure` interception, real compiled `HpmPostConditionGuard` (`FC-10`) revert decoding, untracked ERC-20 `Approval` log reconciliation, real EVM `DELEGATECALL` untrusted-code guard, hidden transfer-tax reconciliation, all 7 `AnomalyKind` scam/drain guards (`SIM-001`), and `SimulationCertificate` binding (`FC-01`).
- **Verification Highlights (`hpm-accounting`):**
  - `#![deny(clippy::arithmetic_side_effects)]`, zero floats, zero hardcoded/held-out addresses (`0` hits).
  - Unique custody-root `ClaimGraph` (`FC-09`) cross-checked with `hpm_kernel::verify_claim_attribution` & `aggregate_tree_nav`, order-independent 2-pass `build_portfolio_snapshot` with attribution deduplication and exit-capacity bounding, all 8 `YieldComponentKind` components (`ACCT-001`), Dual Valuation (`onchain_mark_base` vs `swap_realizable_base`, `Locked`/`Unpriced`/`NoExecutableRoute`/reverted trap, `Known::Stale` preservation, `DebtRepaymentMode` preventing double subtraction, `ACCT-002`), `LotLedger` (`Fifo`, `WeightedAverage`, `SpecificId`, duplicate `lot_id` guard, exact PnL conservation), and generalized historical time-series with `10^18` TWR, pure checked `i128` fixed-point `ln`/`exp` bisection MWR/XIRR (returning `None` on zero-duration windows), max drawdown, RFC 4180 CSV, and canonical JSON export (`ACCT-003`).

---

## 4. Complete Defect Resolution Ledger (Wave 2A + Wave 2B)

| Round | Board Ref | Owner | Severity | Defect Summary | Resolution Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| R1 | `#63` | `@sol-devsecops-builder` | Blocker/Major | `evm-security.yml` missing `pyyaml` & `TM-15`/`TM-20` checks; naive `cargo tree -d`; Opengrep Rust comment FPs & case-sensitive `hevm`; Gitleaks bare match; `run-2vcpu.sh --help` leak; `CrossChainSaga.tla` missing post-observation source reorg | **RESOLVED & VERIFIED** (`#64`, `#66`) |
| R2 | `#65` | `@sol-devsecops-builder` | Blocker | Real `opengrep v2.1.0 --validate` reported 8 errors (`tsx` unsupported + Solidity parser errors) | **RESOLVED & VERIFIED** (`#66`) |
| R3 | `#69` | `@sol-devsecops-builder` | Blocker | `hpm-rust-rpc-only-no-third-party-indexers` triggered 4 ERRORs on negative test vectors in `rpc_client_tests.rs` | **RESOLVED & VERIFIED** (`#70`) |
| R3 | `#69` | `@rust-foundation` | Blocker x2 / Major x3 / Minor x5 | `checked_mul_div_u256` `2^128` ceiling carry; `Known<u64>` serde tag; `guard.rs` host suffix & vendor gaps; `journal.rs` TOCTOU & `snapshot.rs` atomicity; `deny.toml` wrappers; Unitroller/EIP-7702/AIMD/tie-break minors | **RESOLVED & VERIFIED** (`#71`) |
| R4 | `#85` | `@rust-flow-lowering` | Major x4 / Minor x2 | `seal.rs` `encoded_envelope` unbound in `approval_digest`; `makina.rs` missing native-value sum & `PRESERVES_ORIGIN_MSG_SENDER` checks; `netting.rs` single-sided `FC-06` witness bypass; `cross_chain.rs` round-trip bridge intervening-write & same-chain `AsyncBridgeArrival` bugs; `compute_plan_id` & reachability minors | **RESOLVED & VERIFIED** (`#87`) |
| R5 | `#88` | `@rust-hcl-compiler` | Blocker x2 / Major x4 / Minor x3 | Symbolic math silent erasure, `None == None` equality fold, & ternary availability drop (`eval.rs`); `swap.amount_out` checked against `asset_in` & dual-amount omission (`compiler.rs`); CLI `--var` `10^18` decimal footgun; missing mandate `chains`/`protocols`/`max_slippage_bps`/`E2002` checks, `0x...` bypass, & `raw_data` type/availability checks; `abi_sha256` fail-open (`contracts.rs`); template-defined `asset` blocks skipped; 3 diagnostic minors | **RESOLVED & VERIFIED** (`#93`) |
| R6 | `#90` | `@rust-sim-accounting` | Major x5 / Minor x2 | Untracked ERC-20 `Approval` logs discarded (`pipeline.rs:417`); fabricated `executeMakina(...)` selector & `Multicall3` `aggregate3` mismatch + zero `approval_digest` + missing `DELEGATECALL` test; fail-closed gaps in `observe_eth_balances`, EIP-7702 watch scope, `verified_impl_codehashes`, & `CompoundUnitroller`; pledge-order `FC-09` double-counting & duplicate-branch yield sum (`portfolio.rs`); zero-duration MWR returning `-9999 bps` (`timeseries.rs`); duplicate `lot_id` & unused `MOCK_BEACON_HEX` fixture | **RESOLVED & VERIFIED** (`#91`) |
| R7 | `#94` | `@rust-sim-accounting` | Blocker | `crates/hpm-sim/Cargo.toml` & `crates/hpm-accounting/Cargo.toml` missing `[lib] bench = false`, causing `./bench/run-2vcpu.sh` (`--noplot`) to fail in libtest harness | **RESOLVED & VERIFIED** (`#95`, `task-523`) |

---

## 5. Reproducible 2-vCPU Benchmark Baseline (Full Phase 2 — 7 Crates, 24 Benchmarks)

Recorded via `./bench/run-2vcpu.sh --mode host -p hpm-kernel -p hpm-pool-state -p hpm-hcl -p hpm-flow -p hpm-lowering -p hpm-sim -p hpm-accounting -- --warm-up-time 0.5 --measurement-time 1.0 --sample-size 20`:
- **Recorded At:** `20261128T184059Z`
- **Envelope:** `host-taskset-2vcpu` (`vcpu_limit=2`, `cpuset=0,1`, `RAYON_NUM_THREADS=2`, `TOKIO_WORKER_THREADS=2`)
- **Hardware / Toolchain:** `AMD Ryzen 9 7950X3D 16-Core Processor` (`x86_64`) · `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- **Base Commit:** `4cec84a1a59c1be9502076c2df955b5ea672955e` + verified Wave 2B working tree

| Benchmark | Median | Mean | 95% CI | Std Dev | Notes / Budget |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `hpm_kernel/mul_div/u64_ceil` | `2.46 ns` | `2.46 ns` | `[2.46 ns, 2.46 ns]` | `0.00 ns` | Zero-dep exact fixed-point |
| `hpm_kernel/mul_div/u256_single_limb_bps` | `16.20 ns` | `16.24 ns` | `[16.19 ns, 16.31 ns]` | `0.15 ns` | Fast path 2 (BPS scaling) |
| `hpm_kernel/mul_div/u128_wide_ceil` | `25.96 ns` | `25.98 ns` | `[25.95 ns, 26.02 ns]` | `0.08 ns` | Exact 256-bit intermediate |
| `hpm_kernel/mul_div/u256_full_4limb_div` | `425.57 ns` | `425.75 ns` | `[425.47 ns, 426.07 ns]` | `0.70 ns` | Full 512-by-256 bit exact div |
| `hpm_kernel/validators/drain_guard_u128` | `2.62 ns` | `2.63 ns` | `[2.61 ns, 2.64 ns]` | `0.04 ns` | `FC-05` fractional BPS guard |
| `hpm_kernel/validators/verify_flow_rewrite_32` | `31.47 ns` | `31.44 ns` | `[31.32 ns, 31.56 ns]` | `0.28 ns` | Conservation & child-min check |
| `hpm_kernel/validators/aggregate_tree_nav_512` | `165.78 ns` | `165.83 ns` | `[165.41 ns, 166.23 ns]` | `0.96 ns` | Look-through exclusion NAV |
| `hpm_kernel/validators/verify_topo_order_1024` | `429.66 ns` | `429.51 ns` | `[428.77 ns, 430.15 ns]` | `1.63 ns` | Zero-alloc DAG verification |
| `hpm_pool_state/csr_hub_traverse_10k_pools` | `1.063 µs` | `1.063 µs` | `[1.062 µs, 1.065 µs]` | `3.15 ns` | SoA CSR hub traversal |
| `hpm_pool_state/roaring_eligible_10k_pools` | `1.591 µs` | `1.592 µs` | `[1.585 µs, 1.600 µs]` | `17.53 ns` | `< 5 µs` target (**3.14x** headroom) |
| `hpm_pool_state/rkyv_zero_copy_access_10k_pools` | `13.607 µs` | `13.616 µs` | `[13.603 µs, 13.629 µs]` | `30.24 ns` | Checked zero-copy archive validation |
| `hpm_hcl/100_position_nested_portfolio/parse_to_arena` | `1.346 ms` | `1.349 ms` | `[1.345 ms, 1.354 ms]` | `10.685 µs` | Arena-backed HCL parse (100 positions) |
| `hpm_hcl/100_position_nested_portfolio/compile_typecheck_and_ssa_lower` | `2.465 ms` | `2.469 ms` | `[2.462 ms, 2.478 ms]` | `18.820 µs` | Full typecheck + SSA lower (100 pos) |
| `hpm_flow/250_positions/parallel_pre_async_5_passes` | `1.489 ms` | `1.490 ms` | `[1.487 ms, 1.494 ms]` | `7.124 µs` | 5 optimization passes (250 pos, parallel) |
| `hpm_flow/250_positions/sequential_source_first_5_passes` | `1.491 ms` | `1.492 ms` | `[1.489 ms, 1.494 ms]` | `6.319 µs` | 5 optimization passes (250 pos, seq) |
| `hpm_lowering/backends/execution_id_byte_identity_verify` | `961.76 ns` | `961.79 ns` | `[960.63 ns, 962.98 ns]` | `2.77 ns` | `FC-01` full-artifact BLAKE3 verify |
| `hpm_lowering/backends/weiroll_lower_and_seal` | `2.323 µs` | `2.324 µs` | `[2.321 µs, 2.326 µs]` | `6.21 ns` | Weiroll 32B encode + `FC-03` + seal |
| `hpm_lowering/backends/multicall3_8_calls_lower_and_seal` | `5.752 µs` | `5.752 µs` | `[5.746 µs, 5.757 µs]` | `13.30 ns` | Multicall3 8-call lower + seal |
| `hpm_lowering/backends/makina_caliber_v2_lower_verify_and_seal` | `6.926 µs` | `6.930 µs` | `[6.921 µs, 6.941 µs]` | `23.50 ns` | Caliber v2 bitmap + Merkle proof + seal |
| `hpm_sim/local_revm/mainnet_bpo2_transfer_pipeline` | `7.741 µs` | `7.744 µs` | `[7.733 µs, 7.757 µs]` | `28.54 ns` | Full 7-step local REVM Osaka/BPO2 |
| `hpm_sim/local_revm/base_beryl_transfer_l1_fee_pipeline` | `11.306 µs` | `11.308 µs` | `[11.293 µs, 11.324 µs]` | `36.33 ns` | Full 7-step local REVM Base Beryl + L1/op fees |
| `hpm_accounting/fifo_lot_ledger_365_acquisitions_and_disposals` | `209.984 µs` | `210.063 µs` | `[209.409 µs, 210.729 µs]` | `1.546 µs` | 365 lots + 180 partial disposals (FIFO) |
| `hpm_accounting/claim_graph_dual_valuation_500_positions` | `2.672 ms` | `2.670 ms` | `[2.665 ms, 2.675 ms]` | `12.475 µs` | 500 nested positions + ClaimGraph + DualVal |
| `hpm_accounting/historical_365d_twr_mwr_csv_export` | `3.892 ms` | `3.892 ms` | `[3.888 ms, 3.897 ms]` | `10.151 µs` | 365-day TWR + fixed-point MWR/XIRR + CSV |

---

## 6. Failure Cases (`FC-01`..`FC-10`) & OpenSpec `01`–`04` Coverage Matrix

### 6.1 Failure Cases `FC-01`..`FC-10`

| ID | Invariant / Threat | Verified Phase 2 Test & Formal Proof Coverage | Phase 3+ Scope |
| :--- | :--- | :--- | :--- |
| **FC-01** | Approve-vs-execute byte identity (`ExecutionId`, `approval_digest`, `encoded_envelope`) | `hpm-execution-ir::program_id_ignores_spans_and_execution_id_catches_single_byte_tampering`; `hpm-kernel::approval_gate_blocks_mismatch_expiry_and_pending_receipt`; `hpm-lowering::{fc01_execution_id_detects_single_byte_mutation_and_gates_broadcast,fc01_sealed_envelope_tamper_rejected_by_broadcast_gate}`; `hpm-sim::{fc01_certificate_rejects_late_bundle_mutation_and_expiry,multicall3_aggregate3_vs_value_encoded_envelope_and_makina_fail_closed}` | `hpm-exec` pre-broadcast gate (Phase 4) |
| **FC-02** | Proxy / beacon / diamond / Unitroller / EIP-7702 codehash drift between quote & inclusion | `hpm-registry::{enforces_e3031_e3033_and_e3034_bytecode_guards,enforces_unitroller_slot2_and_empty_eip7702_delegate_guards,verifies_eip2535_diamond_facets_and_drift_e3032,verifies_single_impl_and_clone_proxies_and_drift_e3032}`; `hpm-hcl::all_three_contract_modes_abi_overload_and_proxy_verification`; `hpm-sim::{fc02_pre_state_eip1967_proxy_upgrade_drift_and_eip7702_rejection,fc02_eip1967_beacon_proxy_verification_with_compiled_mock_beacon,unverified_delegatecall_triggers_untrusted_code_execution_guard}`; `HpmPostConditionGuardTest::{testBeaconUpgradeBetweenQuoteAndInclusionRevertsFC02,testDiamondFacetSwapBetweenQuoteAndInclusionRevertsFC02,testCodehashRevertsOnDirectDrift}` | Live fork proof wiring (Phase 4) |
| **FC-03** | Zero Weiroll unchecked raw-data mode (`0x3C`); selector & slot-index pinning | `.opengrep/rules/hpm-rust-security.yaml` (`hpm-rust-no-weiroll-raw-data-mode`); `hpm-execution-ir::backend_capabilities_match_spec_matrix`; `hpm-lowering::{weiroll_rejects_enso_unchecked_raw_data_bits_fc03_e5005,weiroll_pins_selectors_recipients_spenders_and_delegatecall_allowlist,makina_slot_index_bitmap_avoids_duplicate_literal_bug_and_enforces_fc03,makina_caliber_v2_and_makina_x_oz_double_hash_and_abi_parity}` | Live Caliber fork proof (Phase 4) |
| **FC-04** | Economic-unit typing, receipt-standard compatibility (`ERC-721` vs `ERC-20`), & availability lattice | `hpm-domain::availability_symbolic_handles_string_pool_and_diagnostics`; `hpm-hcl::{fc04_rejects_base_weth_in_mainnet_weth_slot_with_e3020,fc04_rejects_raw_aerodrome_erc721_into_pendle_sy_with_e3023,fc04_accepts_beefy_clm_erc20_wrapper_into_pendle_sy,deposit_single_amount_enforces_fc04_chain_and_erc721_checks,availability_lattice_rejects_after_receipt_in_tx_e4007,availability_lattice_rejects_multicall3_wiring_e4005_and_host_math_e4002,availability_lattice_rejects_read_on_tx_e4003,availability_lattice_separates_cross_batch_intx_e4007_from_post_receipt_wave,symbolic_math_emits_checked_math_ssa_and_never_folds_symbolic_equality}` | Protocol adapter integration (Phase 3) |
| **FC-05** | Exact fixed-point arithmetic (zero float, conservative rounding, fractional BPS drain guard) | `hpm-kernel::{bps_and_gcd_semantics,def_ls_01_u64_ceiling_overflow_boundary,prop_mul_div_u64_satisfies_pearlite_postconditions,prop_u128_and_u256_agree_with_u64_subdomain,prop_u128_and_u256_ceiling_boundary_consistency,u128_and_u256_exact_boundaries,drain_and_slippage_u128_high_values_no_overflow,drain_guard_catches_fractional_bps_without_truncation_bypass,inefficiency_spread_rounds_up_conservatively}`; `hpm-hcl::{exact_decimal_and_raw_u256_scaling_without_floats,pure_evaluator_rejects_floats_and_computes_hpm_kernel_math,cli_var_quantity_scales_decimals_consistently_with_explicit_raw_prefix}`; `hpm-accounting::{lot_ledger_fifo_weighted_avg_specific_id_and_pnl_conservation,prop_fifo_cost_basis_conserved_across_partial_disposals,prop_signed_u256_add_sub_roundtrip,acct003_historical_twr_mwr_pnl_and_rfc4180_csv_json_export}`; Opengrep `hpm-rust-no-float-in-accounting-or-execution` | Creusot SMT proof run in `verification/` (Phase 5) |
| **FC-06** | Hidden transfer-tax / rebasing / VaultShare netting conservation & balance-delta drift | `HpmPostConditionGuardTest::{testBalanceDeltaCatchesHiddenTransferTaxDrift,testFuzzBalanceDeltaGain,testFuzzBalanceDeltaSpend}`; `hpm-flow::{netting_blocks_cross_custody_and_fee_on_transfer_or_rebasing_assets_fc06,netting_vault_share_requires_both_sides_witness_when_both_have_min_outputs_fc06,prop_netting_rewrite_always_passes_hpm_kernel_conservation}`; `hpm-sim::{hidden_transfer_tax_detected_by_log_vs_balance_of_reconciliation,scam_drain_approval_recipient_spread_health_and_tax_guards_all_block,untracked_erc20_approval_log_blocks_even_with_empty_tracked_allowances}` | Live tax/rebasing token tests (Phase 3/4) |
| **FC-07** | Cross-chain saga reservation exclusivity, idempotency, crash & source-reorg safety | `verification/tla/CrossChainSaga.tla` (TLC exhaustive: 4,617,777 generated / 726,388 distinct states, depth 24, 0 errors across all 8 safety invariants); `hpm-flow::{flow002_parallel_pre_async_vs_sequential_source_first_wave_partitioning,pass5_preserves_round_trip_bridges_with_intervening_writes_and_causal_pairs}` | `hpm-bridge` durable saga runtime (Phase 3) |
| **FC-08** | Chain-rule parity (Mainnet Osaka/BPO2 vs Base Beryl L1 DA/operator fees), unsupported fork fail-closed, & reorg rollback | `hpm-pool-state::redb_acid_journal_reorg_detection_and_reversible_rollback`; `hpm-rpc::mock_erpc_verifies_eip1898_pinning_archive_calls_and_adaptive_logs`; `hpm-sim::{mainnet_and_base_chain_rule_divergence_fc08,offline_witness_fail_closed_rejects_unwitnessed_account}` | Live Mainnet/Base Anvil fork parity (`SIM-002`, Phase 4) |
| **FC-09** | Unique custody-root anti-double-counting, exit-capacity bound, & zero silent `Known::Stale` promotion | `hpm-domain::{known_and_then_monotonically_preserves_stale,known_json_roundtrip_all_five_variants}`; `hpm-accounting::{fc09_pledged_receipt_deduplicated_across_branches_and_bounded_by_exit_capacity,fc09_portfolio_snapshot_is_order_independent_and_deduplicates_duplicate_branch_yield,acct001_four_layer_nested_stack_reports_all_8_yield_kinds_without_double_counting,acct002_dual_valuation_detects_exit_trap_locked_unpriced_and_non_usd_denoms}` | Live RPC-only multi-protocol indexing (Phase 3) |
| **FC-10** | Atomic bundle revert on inclusion-time state drift / deadline / Safe silent failure / health-factor violation | `HpmPostConditionGuardTest::{testAtomicBundlePassesWhenAllInvariantsHold,testAtomicBundleRevertsOnInclusionDriftFC10,testFuzzAaveHealthAndDebtInvariants,testFuzzCompoundLiquidityInvariants,testFuzzZeroAllowanceCheck}`; `hpm-sim::{fc10_real_compiled_hpm_post_condition_guard_reverts_and_decodes_custom_errors,safe_execution_from_module_failure_prevents_false_success}` | End-to-end signed Anvil drift revert proofs (Phase 4) |

### 6.2 OpenSpec `01`–`04` & UI Reconciliation (`09`–`11`) Status

| Spec | Phase 2 Delivered Crates / Files | Phase 2 Verification Status |
| :--- | :--- | :--- |
| **SPEC-01 — HCL Language** (`docs/specs/01-hcl-language.md`) | `crates/hpm-domain`, `crates/hpm-hcl` (28 tests + 2 benches) | **PASS** (0 blockers / 0 majors) |
| **SPEC-02 — Flow Graph & Execution** (`docs/specs/02-flow-graph-and-execution.md`) | `crates/hpm-execution-ir`, `crates/hpm-flow` (21 tests + 2 benches), `crates/hpm-lowering` (15 tests + 4 benches), `contracts/src/HpmPostConditionGuard.sol` (23 Foundry tests) | **PASS** (0 blockers / 0 majors) |
| **SPEC-03 — REVM & Fork Verification** (`docs/specs/03-revm-and-fork-verification.md`) | `crates/hpm-rpc`, `crates/hpm-registry`, `crates/hpm-sim` (12 tests + 2 benches), `.opengrep/rules/*`, `.github/workflows/evm-security.yml` | **PASS** (0 blockers / 0 majors; live Anvil fork proofs `hpm-fork-proofs` scheduled in Phase 4) |
| **SPEC-04 — Position Accounting** (`docs/specs/04-position-accounting.md`) | `crates/hpm-kernel` (16 tests + 8 benches), `crates/hpm-accounting` (10 tests + 3 benches) | **PASS** (0 blockers / 0 majors; RPC-only live historical indexing scheduled in Phase 3) |
| **SPEC-09 / 10 / 11 — CLI, UI/UX & Palette** (`docs/specs/{09,10,11}-*.md`) | Reconciled tokens, rubric weights, `docs/reviews/palette-validator.py`, `scripts/verify-palette.sh` (60/60 sRGB in-gamut, 0 violations) | **PASS** (0 blockers / 0 majors) |
