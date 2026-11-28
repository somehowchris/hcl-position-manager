# Phase 2 Independent Verification Report — Rust Core, Solidity, TLA+ & DevSecOps

- **Verifier:** `rust-verifier` (Independent Verification Gatekeeper)
- **Repository:** `/vol/md1/hcl-position-manager`
- **Active Branch:** `feat/phase2-rust-core-engine`
- **Status:** **Wave 2A PASS (`0` Blockers, `0` Majors, `0` Minors)** · Wave 2B Pending Launch
- **Last Verified:** `2026-11-28T17:28Z` · Toolchain `rustc 1.100.0 (0ef1bc386 2026-11-09)` · `forge 1.10.0-Homebrew` · `cargo-nextest 0.9.143` · `opengrep 2.1.0` · `TLC 1.7.4`

---

## 1. Executive Gate Verdict

| Gate Category | Command / Tool | Wave 2A Result | Notes |
| :--- | :--- | :--- | :--- |
| Rust Formatting | `cargo fmt --all -- --check` | **PASS** | 0 diffs across entire 19-crate + 1-bin + `xtask` workspace |
| Rust Lints | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | 0 warnings (strict workspace lints + `clippy.toml` bans) |
| Rustdoc | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | **PASS** | 0 broken intra-doc links, 0 missing-docs warnings |
| Workspace Tests | `cargo nextest run --workspace --locked` + `cargo test --doc --workspace --locked` | **PASS** | **40/40 passed**, 0 skipped, 0 failed |
| Zero First-Party `dyn` | `cargo run --locked -p xtask -- no-dyn` | **PASS** | 58 first-party `.rs` files scanned: `0 dyn / 0 Any / 0 downcasts` |
| Key-Custody & Boundary Isolation | `cargo run --locked -p xtask -- check-signer-isolation` | **PASS** | 428 active packages: `alloy-signer-local` -> `hpm-exec` only; `eth-keystore` -> `alloy-signer-local` only; `0 secp256k1`, `0 op-revm`; `hpm-kernel` 0 deps; `hpm-routing`/`hpm-pool-state` RPC-free |
| Contract Registry Integrity | `cargo run --locked -p xtask -- verify-contracts` | **PASS** | `manifest.toml == manifest.json` (118/118 contracts, 3/3 standards), 80/80 ABI SHA-256 & `JsonAbi`, EIP-55 valid |
| EVM Stack Unification | Version-aware `cargo tree -d --target all` | **PASS** | 0 multi-version duplicates (`revm v42.0.1`, `revm-inspectors v0.42.2`, `alloy-evm v0.38.0`, `alloy-primitives v1.7.3`, `ruint v1.21.1`, `base-common-{evm,chains} v1.4.2`, `yoke-derive v0.8.4`) |
| Rust Craft Manual & AST Scan | Line-by-line + regex audit (`crates/`, `bins/` non-test) | **PASS** | `0` first-party `dyn`, `0` `Box<`, `0` `unsafe`, `0` non-test `.unwrap()`/`.expect()`/`panic!`/`todo!`/`unreachable!`, `0` primitive `as` casts, `0` `.clone()` in `hpm-kernel`/`hpm-domain` |
| Solidity Post-Condition Guard | `forge fmt --check && forge build --sizes && forge lint && forge test -vvv` | **PASS** | **23/23 passed** (10 fuzz suites x 1,024 runs), `6,030 B` runtime (< 24,576 B EIP-170), `0` lints, `0` `vm.prank`/`impersonate` |
| TLA+ Formal Saga Model | `java -cp tla2tools.jar tlc2.TLC -config CrossChainSaga.cfg CrossChainSaga.tla` | **PASS** | **4,617,777** states generated, **726,388** distinct states, depth **24**, **0 errors** across all 8 safety invariants (`FC-07`, incl. post-observation source reorg) |
| Multi-Lang SAST (`opengrep v2.1.0`) | SHA-256-verified `--validate` + full-repo `--error .` scan | **PASS** | `--validate`: `0 fatal, 0 skippable, 23 rules`; CI scan: `65 files · 18 active rules` -> **`0 findings`** |
| Config & Policy Hygiene | `yaml.safe_load` / `tomllib.loads` across CI, Opengrep, Gitleaks, `deny.toml`, Cargo, Foundry | **PASS** | All YAML/TOML valid; `contracts/manifest.*`/`abis/*`/`interfaces/*` and `.reference/` untouched |
| Palette Accessibility Gate | `./scripts/verify-palette.sh` | **PASS** | WCAG AA `>=4.5:1`, non-text `>=3.0:1`, Machado-2009 CVD `>=0.090` |
| 2-vCPU Reproducible Benchmarks | `./bench/run-2vcpu.sh --mode host -p hpm-kernel -p hpm-pool-state` | **PASS** | All 11 Criterion benchmarks recorded under `host-taskset-2vcpu` (`cpuset=0,1`) |

---

## 2. Wave 2A Line-by-Line Audit Summary

### 2.1 Rust Foundation (`@rust-foundation`)
- **Workspace & DAG Compliance:** All 19 crates (`hpm-kernel`, `hpm-domain`, `hpm-registry`, `hpm-execution-ir`, `hpm-rpc`, `hpm-pool-state`, plus 13 Wave 2B–4 stubs) and `bins/hpm-cli` match `plan/ARCHITECTURE_OVERVIEW.md §3` strictly. `hpm-kernel` has **0** Cargo dependencies and builds `#![no_std]`-clean. `hpm-pool-state` and `hpm-routing` have zero RPC/network dependencies.
- **Zero Recurrence of Legacy Bugs (`docs/research/legacy-audit/hcl-parser-audit.md`) & `G0.md` Invariants:**
  1. `Known::and_then` (`crates/hpm-domain/src/stage.rs:354-384`): monotonically preserves `Known::Stale` (retaining worst-case `min(observed_at)` and `max(older_than_blocks)`) and serializes all 5 variants cleanly via adjacent tagging (`#[serde(tag = "state", content = "payload", rename_all = "snake_case")]`), verified for primitive `Known<u64>`.
  2. `SourceFile::line_col` (`crates/hpm-domain/src/source.rs`): UTF-8 char-boundary-safe lookup verified on mid-codepoint byte offsets (`source_file_line_col_never_panics_on_mid_utf8_offsets`).
  3. `ActionGraph::topo_order` (`crates/hpm-execution-ir/src/graph.rs:233-284`): panic-free Kahn's algorithm with `BinaryHeap<Reverse<usize>>` for canonical smallest-`NodeId` tie-breaking, zero unchecked indexing, zero BFS vector clones (`action_graph_topo_order_and_cycle_rejection`, `action_graph_topo_order_breaks_ties_by_smallest_node_id`).
  4. `Ratio` (`G0.md` F6/F18): GCD-normalized `(num, den)` guaranteeing mathematically consistent `Eq`/`Hash`/`Ord`, with serde deserialization rejecting `den == 0` (`ratio_normalizes_eq_hash_ord_and_rejects_zero_den_serde`).
  5. `checked_mul_div_u256` (`crates/hpm-kernel/src/fixed_point.rs:441-537`): Fast Path 1 ceiling carry (`quot == u128::MAX && rem != 0 && Rounding::Up`) returns exact `Ok([0, 0, 1, 0])` (`2^128`) with unit regression + `u128`/`u256` boundary proptest (`prop_u128_and_u256_ceiling_boundary_consistency`).
- **RPC-Only & Storage Safety:**
  - `crates/hpm-rpc/src/guard.rs:16-32,167-180`: 15 banned third-party data/simulation vendors (including `llama.fi`, `defillama`, `thegraph`, `etherscan`, `tenderly`, `coingecko`, `propellerheads`) rejected fail-closed even under `AllowlistedHosts`; cluster-internal host check strictly admits only `erpc`, `erpc.<ns>.svc`, and `<name>.svc.cluster.local` (rejecting `erpc.attacker.com`).
  - `crates/hpm-rpc/src/client.rs`: EIP-1898 `blockHash` + `requireCanonical: true` pinning, `scc::HashMap` async coalescing with `CoalesceCleanupGuard` (`O(in_flight)` memory) and bounded `code_cache` (`MAX_CODE_CACHE_ENTRIES = 4_096`), fail-closed `resolve_block_by_timestamp` when `low_block.timestamp > target_unix_secs`, genuine AIMD log cursor (`logs.rs`) eliminating `-32005` ping-pong thrash.
  - `crates/hpm-pool-state/src/{journal,snapshot}.rs`: `append_block_delta` enforces parent-hash tip continuity strictly inside the `redb` ACID `write_txn` (zero TOCTOU); `write_rkyv_file` performs sibling temp-file creation (`create_new(true)`), `sync_all()`, and atomic `fs::rename()`.
  - `crates/hpm-registry/src/verify.rs`: `CompoundUnitroller` fails closed (`E3032`) when `unitroller_slot2_address` is absent; `verify_eip7702` rejects empty delegate bytecode (`E3031`); metamorphic scanner skips `PUSH1..PUSH32` immediates (`selfdestruct_scanner_skips_push_immediates_and_catches_real_opcode`).

### 2.2 Solidity Guard, TLA+ & DevSecOps (`@sol-devsecops-builder`)
- **`contracts/src/HpmPostConditionGuard.sol` (`6,030 B`) & `contracts/test/HpmPostConditionGuard.t.sol`:** ABI-verified against `contracts/abis/aave/{AaveV2LendingPool,AaveV3Pool}.json` and `contracts/abis/moonwell/Comptroller.json`. Zero `vm.prank`/`startPrank`/`impersonate`; real EOA/contract actors throughout; 23/23 tests pass including 10 fuzz suites x 1,024 runs covering `FC-02` (beacon upgrade & diamond facet drift), `FC-06`/`FC-10` (hidden transfer tax, inclusion drift, atomic bundle abort), Aave health/debt caps, Compound liquidity invariants, and zero-allowance enforcement.
- **`verification/tla/CrossChainSaga.tla` (`FC-07`):** Exhaustively checked with SHA-256-verified `tla2tools.jar v1.7.4` (`4,617,777` generated / `726,388` distinct states, depth `24`, `0` violations across all 8 safety invariants including post-observation source-chain reorg).
- **CI & SAST Hardening:**
  - `.github/workflows/ci.yml`: version-aware `cargo tree -d --target all` duplicate check + `revm`/`secp256k1`/`op-revm` ban, `xtask` gates, nextest, Foundry, and TLC check.
  - `.github/workflows/evm-security.yml`: Gitleaks, SHA-256 + Cosign-verified `opengrep v2.1.0` with empty `.semgrepignore` override (ensuring `contracts/test/` is scanned), Slither + deep Foundry fuzzing, and `uvx --with pyyaml` `erpc.yaml` `TM-15`/`TM-20` policy verifier.
  - `.opengrep/rules/hpm-{rust,solidity,web}-*.yaml`: all 23 rules pass `opengrep --validate` (`0` fatal, `0` skippable) and full-repo scan (`0` findings across 65 files).
  - `.github/PULL_REQUEST_TEMPLATE.md` & `bench/{Dockerfile,run-2vcpu.sh}`: enforces `ADR-021` simplification, hot-path benchmark reporting, and reproducible 2-vCPU runs.

---

## 3. Defect Resolution Ledger (Wave 2A)

| Round | Board Ref | Owner | Severity | Defect Summary | Resolution Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| R1 | `#63` | `@sol-devsecops-builder` | Blocker/Major | `evm-security.yml` missing `pyyaml` & `TM-15`/`TM-20` assertions; naive `cargo tree -d` false-positive on proc-macro feature splits; Opengrep Rust comment false-positives & case-sensitive `hevm`; Gitleaks bare header match; `run-2vcpu.sh --help` line leak; `CrossChainSaga.tla` missing post-observation source reorg | **RESOLVED & VERIFIED** (`#64`, `#66`) |
| R2 | `#65` | `@sol-devsecops-builder` | Blocker | Real `opengrep v2.1.0 --validate` reported 8 errors (`tsx` unsupported in `hpm-web-guards.yaml` + Solidity parser errors in `hpm-solidity-security.yaml`) | **RESOLVED & VERIFIED** (`#66`) |
| R3 | `#69` | `@sol-devsecops-builder` | Blocker | `hpm-rust-rpc-only-no-third-party-indexers` triggered 4 ERRORs on negative test vectors in `crates/hpm-rpc/tests/rpc_client_tests.rs` | **RESOLVED & VERIFIED** (`#70`, 0 findings) |
| R3 | `#69` | `@rust-foundation` | Blocker x2 | `checked_mul_div_u256` Fast Path 1 false `Overflow` at `2^128` ceiling carry; `Known<T>` internal serde tag failed on primitive `Known<u64>` | **RESOLVED & VERIFIED** (`#71`) |
| R3 | `#69` | `@rust-foundation` | Major x3 | `guard.rs` `starts_with("erpc.")` accepted `erpc.attacker.com` & missed `llama.fi`/`propellerheads`; `journal.rs` TOCTOU outside `write_txn` & `snapshot.rs` non-atomic `fs::write`; `deny.toml` missing `alloy-signer-local`/`eth-keystore` wrappers | **RESOLVED & VERIFIED** (`#71`) |
| R3 | `#69` | `@rust-foundation` | Minor x5 | `CompoundUnitroller` fail-open on `None` slot-2 & empty EIP-7702 delegate; `logs.rs` 2x doubling thrash; `resolve_block_by_timestamp` underflow + unbounded `read_coalescer`/`code_cache`; `graph.rs` FIFO tie-breaking; `lowered.rs` unhashed `block_ref.chain` | **RESOLVED & VERIFIED** (`#71`) |

---

## 4. Reproducible 2-vCPU Benchmark Baseline (Wave 2A)

Recorded via `./bench/run-2vcpu.sh --mode host -p hpm-kernel -p hpm-pool-state -- --warm-up-time 0.5 --measurement-time 1.0 --sample-size 20`:
- **Envelope:** `host-taskset-2vcpu` (`vcpu_limit=2`, `cpuset=0,1`)
- **Hardware / Toolchain:** `AMD Ryzen 9 7950X3D 16-Core Processor` (`x86_64`) · `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- **Recorded At:** `20261128T172654Z`

| Benchmark | Median | Mean | 95% CI | Std Dev | Spec Budget / Note |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `hpm_kernel/mul_div/u64_ceil` | `2.47 ns` | `2.47 ns` | `[2.47 ns, 2.47 ns]` | `0.01 ns` | Zero-dep exact fixed-point |
| `hpm_kernel/mul_div/u256_single_limb_bps` | `16.34 ns` | `16.35 ns` | `[16.32 ns, 16.38 ns]` | `0.06 ns` | Fast path 2 (BPS scaling) |
| `hpm_kernel/mul_div/u128_wide_ceil` | `26.05 ns` | `26.06 ns` | `[26.01 ns, 26.12 ns]` | `0.13 ns` | Exact 256-bit intermediate |
| `hpm_kernel/mul_div/u256_full_4limb_div` | `425.02 ns` | `425.15 ns` | `[424.48 ns, 425.88 ns]` | `1.64 ns` | Full 512-by-256 bit exact div |
| `hpm_kernel/validators/drain_guard_u128` | `2.64 ns` | `2.64 ns` | `[2.64 ns, 2.64 ns]` | `0.01 ns` | `FC-05` fractional BPS guard |
| `hpm_kernel/validators/verify_flow_rewrite_32` | `31.16 ns` | `31.12 ns` | `[30.98 ns, 31.24 ns]` | `0.31 ns` | Conservation & child-min check |
| `hpm_kernel/validators/aggregate_tree_nav_512` | `160.31 ns` | `160.58 ns` | `[160.34 ns, 160.88 ns]` | `0.63 ns` | Look-through exclusion NAV |
| `hpm_kernel/validators/verify_topo_order_1024` | `430.46 ns` | `431.44 ns` | `[429.51 ns, 433.91 ns]` | `5.23 ns` | Zero-alloc DAG verification |
| `hpm_pool_state/csr_hub_traverse_10k_pools` | `1.055 µs` | `1.057 µs` | `[1.054 µs, 1.061 µs]` | `8.35 ns` | SoA CSR hub traversal |
| `hpm_pool_state/roaring_eligible_10k_pools` | `1.580 µs` | `1.584 µs` | `[1.580 µs, 1.588 µs]` | `8.41 ns` | `< 5 µs` target (**3.16x** headroom) |
| `hpm_pool_state/rkyv_zero_copy_access_10k_pools` | `13.605 µs` | `13.602 µs` | `[13.590 µs, 13.613 µs]` | `27.38 ns` | Checked zero-copy archive validation |

---

## 5. Failure Cases (`FC-01`..`FC-10`) & OpenSpec `01`–`04` Coverage Matrix

### 5.1 Failure Cases `FC-01`..`FC-10`

| ID | Invariant / Threat | Wave 2A Verified Coverage | Wave 2B+ Remaining Scope |
| :--- | :--- | :--- | :--- |
| **FC-01** | Approve-vs-execute byte identity (`ExecutionId`) | `hpm-execution-ir::program_id_ignores_spans_and_execution_id_catches_single_byte_tampering`; `hpm-kernel::approval_gate_blocks_mismatch_expiry_and_pending_receipt` | Lowering & REVM preflight binding (`@rust-flow-lowering`, `@rust-sim-accounting`) |
| **FC-02** | Proxy/diamond/EIP-7702 codehash drift between quote & inclusion | `hpm-registry::{enforces_e3031_e3033_and_e3034_bytecode_guards,enforces_unitroller_slot2_and_empty_eip7702_delegate_guards,verifies_eip2535_diamond_facets_and_drift_e3032,verifies_single_impl_and_clone_proxies_and_drift_e3032}`; `HpmPostConditionGuardTest::{testBeaconUpgradeBetweenQuoteAndInclusionRevertsFC02,testDiamondFacetSwapBetweenQuoteAndInclusionRevertsFC02,testCodehashRevertsOnDirectDrift}` | REVM live-codehash verification hook (`@rust-sim-accounting`) |
| **FC-03** | Zero Weiroll unchecked raw-data mode; command-word selector pinning | `.opengrep/rules/hpm-rust-security.yaml` (`hpm-rust-no-weiroll-raw-data-mode`); `hpm-execution-ir::backend_capabilities_match_spec_matrix` | Weiroll/Makina/Multicall3/RawCalldata lowering tests (`@rust-flow-lowering`) |
| **FC-04** | Multi-hop symbolic availability & dynamic output wiring | `hpm-domain::availability_symbolic_handles_string_pool_and_diagnostics`; `hpm-execution-ir::action_graph_topo_order_*` | HCL typechecker + FlowGraph lowering & symbol wiring (`@rust-hcl-compiler`, `@rust-flow-lowering`) |
| **FC-05** | Exact fixed-point arithmetic (zero float, conservative rounding, fractional BPS drain guard) | `hpm-kernel::{bps_and_gcd_semantics,def_ls_01_u64_ceiling_overflow_boundary,prop_mul_div_u64_satisfies_pearlite_postconditions,prop_u128_and_u256_agree_with_u64_subdomain,prop_u128_and_u256_ceiling_boundary_consistency,u128_and_u256_exact_boundaries,drain_and_slippage_u128_high_values_no_overflow,drain_guard_catches_fractional_bps_without_truncation_bypass,inefficiency_spread_rounds_up_conservatively}`; Opengrep `hpm-rust-no-float-in-accounting-or-execution` | Position accounting & P&L conservation (`@rust-sim-accounting`) |
| **FC-06** | Hidden transfer-tax / rebasing / balance-delta drift | `HpmPostConditionGuardTest::{testBalanceDeltaCatchesHiddenTransferTaxDrift,testFuzzBalanceDeltaGain,testFuzzBalanceDeltaSpend}` | REVM pre/post balance-delta trace verification (`@rust-sim-accounting`) |
| **FC-07** | Cross-chain saga reservation exclusivity, idempotency, crash & source-reorg safety | `verification/tla/CrossChainSaga.tla` (TLC exhaustive: 726,388 distinct states, 0 errors across 8 invariants) | `hpm-bridge` runtime saga integration (Phase 3) |
| **FC-08** | Reorg detection & reversible journal rollback | `hpm-pool-state::redb_acid_journal_reorg_detection_and_reversible_rollback`; `hpm-rpc::mock_erpc_verifies_eip1898_pinning_archive_calls_and_adaptive_logs` | Multi-block REVM reorg replay (`@rust-sim-accounting`) |
| **FC-09** | Zero silent stale promotion (`Known::Stale` monotonicity, no zero fallback) | `hpm-domain::{known_and_then_monotonically_preserves_stale,known_json_roundtrip_all_five_variants}` | HCL compiler & accounting freshness propagation (`@rust-hcl-compiler`, `@rust-sim-accounting`) |
| **FC-10** | Atomic bundle revert on inclusion-time state drift / health-factor violation | `HpmPostConditionGuardTest::{testAtomicBundlePassesWhenAllInvariantsHold,testAtomicBundleRevertsOnInclusionDriftFC10,testFuzzAaveHealthAndDebtInvariants,testFuzzCompoundLiquidityInvariants,testFuzzZeroAllowanceCheck}` | End-to-end guard injection & REVM simulation (`@rust-flow-lowering`, `@rust-sim-accounting`) |

### 5.2 OpenSpec `01`–`04` Phase 2 Tracking

| OpenSpec | Wave 2A Foundation Coverage | Wave 2B Owning Engineer | Wave 2B Status |
| :--- | :--- | :--- | :--- |
| **01 — HCL Language** (`docs/specs/01-hcl-language.md`) | `hpm-domain` spans/UTF-8 `SourceFile`, `AssetId`, `Quantity`, `Ratio`, `Known<T>`, `DiagCode`, `RiskMandate` | `@rust-hcl-compiler` (`crates/hpm-hcl`) | Pending Wave 2B |
| **02 — Flow Graph & Execution** (`docs/specs/02-flow-graph-and-execution.md`) | `hpm-execution-ir` `ActionGraph`, Kahn topo sort, `ProgramId`, `ExecutionId`, backend capability matrix; `HpmPostConditionGuard.sol` | `@rust-flow-lowering` (`crates/hpm-flow`, `crates/hpm-lowering`) | Pending Wave 2B |
| **03 — REVM & Fork Verification** (`docs/specs/03-revm-and-fork-verification.md`) | `revm 42.0.1` + `revm-inspectors 0.42.2` + `alloy-evm 0.38.0` + `base-common-evm 1.4.2` pinned; `hpm-rpc` EIP-1898 client; `hpm-registry` live verifier; Opengrep `TM-22`/`ADR-003` guards | `@rust-sim-accounting` (`crates/hpm-sim`, `crates/hpm-fork-proofs`) | Pending Wave 2B |
| **04 — Position Accounting** (`docs/specs/04-position-accounting.md`) | `hpm-kernel` exact fixed-point, pro-rata attribution, look-through NAV exclusion, risk guards; `hpm-domain` `Known<T>` & `Ratio` | `@rust-sim-accounting` (`crates/hpm-accounting`) | Pending Wave 2B |

---

## 6. Wave 2B Audit Section (Reserved)

*(To be populated as `@rust-hcl-compiler`, `@rust-flow-lowering`, and `@rust-sim-accounting` submit Wave 2B deliverables for verification.)*
