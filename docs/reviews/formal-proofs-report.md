# Phase 5 Formal Verification Report (`M5`: Creusot + Z3 SMT-LIB2 + TLA+/TLAPS)

- **Branch:** `feat/phase5-creusot-minikube-release`
- **Owner:** `@formal-proofs`
- **Specs & Requirements Covered:** [`SPEC-04 §5`](../specs/04-position-accounting.md) (`REQ-E04`, `ACCT-004`), [`SPEC-02 §2.2 & §4`](../specs/02-flow-graph-and-execution.md) (`FLOW-002`), [`SPEC-07 §5`](../specs/07-cross-chain-bridging.md), `DEF-LS-01`, `FC-01`, `FC-06`, `FC-07`, `BL-301b`
- **Date:** `2026-11-29`

---

## 1. Executive Summary & Honest Execution Boundary

This report strictly separates **live machine-checked proofs executed on this host** from **unexecuted offline proof harnesses** whose external prover toolchains (`cargo-creusot` and `tlapm`) are not installed on this host. Neither `cargo creusot` nor `tlapm` proof discharge has been executed yet; those harnesses are validated strictly for manifest resolution, Rust compilation / SANY parsing, algorithmic parity, and finite-model invariant checking.

| Verification Pillar | Status | Execution Mode | Exact Tool & Live Result |
| :--- | :--- | :--- | :--- |
| **Z3 SMT-LIB2 Unbounded Kernel Proofs** ([`verification/smt/`](../../verification/smt/verify-z3.sh)) | **PROVED LIVE** | Machine-checked on host | **Z3 `5.4.1`** — **27/27** positive VCs `unsat` (hardcoded fail-closed manifest `15 + 7 + 5 = 27`, 0 `sat`, 0 `unknown`, **27/27** non-vacuous `sat` hypotheses) + **1/1** `ACCT-004` negative mutation refuted (`sat` counterexample) in **35,211 ms** |
| **TLA+ / SANY Semantic & Level Check** ([`CrossChainSagaProofs.tla`](../../verification/tla/CrossChainSagaProofs.tla)) | **VERIFIED LIVE** | Machine-checked on host | **`tla2sany.SANY 2.1`** (`tla2tools.jar v1.7.4`, SHA-256 verified) — **0 errors, 0 warnings** across all 6 theorems/lemmas & 32-action proof structure |
| **TLC Exhaustive Check of `IndInv`** ([`CrossChainSagaProofs.tla`](../../verification/tla/CrossChainSagaProofs.tla)) | **VERIFIED LIVE** | Machine-checked on host | **`tlc2.TLC 2.19`** — **26,839,159** states generated, **2,878,081** distinct states, depth **33**, **0 errors** (19s) |
| **TLC Baseline Safety & Liveness** ([`CrossChainSaga.tla`](../../verification/tla/CrossChainSaga.tla)) | **VERIFIED LIVE** | Machine-checked on host | Safety (`CrossChainSaga.cfg`): **26,839,159** states / **2,878,081** distinct / depth **33** / **0 errors** (20s); Liveness (`CrossChainSagaLiveness.cfg`): **3,360,323** states / **507,887** distinct / depth **30** / **0 errors** (53s) |
| **Creusot Workspace Resolution, Compilation & Body Parity** ([`verification/creusot/`](../../verification/creusot/README.md)) | **VERIFIED LIVE** | Machine-checked on host | Resolves crates.io **`creusot-contracts = "0.8.0"`** (`creusot-contracts-proc 0.8.0`) in isolated [`Cargo.lock`](../../verification/creusot/Cargo.lock); `cargo +stable metadata --locked` & `cargo +stable check --locked` exit **0**; [`check-kernel-sync.py`](../../verification/creusot/check-kernel-sync.py): **0 drift** across **20 public + 6 internal fns** (`20` direct exact token-for-token bodies incl. Knuth Algorithm D + `6` loop-canonicalized exact token-for-token bodies, strict proof/lint attribute allowlist rejecting `#[cfg]`/`#[cfg_attr]`/spaced `# [...]`/comment-gap `#/*...*/[`/path-qualified `#[... :: ...]`, `--self-test` **12/12** negative mutations rejected), **0 `#[trusted]`**; `rustfmt --edition 2024 --check` exit **0** |
| **Rust Kernel Regression & Isolation** ([`crates/hpm-kernel/`](../../crates/hpm-kernel/src/lib.rs)) | **VERIFIED LIVE** | Machine-checked on host | `cargo nextest run -p hpm-kernel --locked`: **17/17 PASS** (0.040s); `cargo clippy -p hpm-kernel --all-targets --locked -- -D warnings`: **0 warnings**; root workspace isolation: `21` members (`has_creusot: False`) |
| **`cargo creusot` Why3/Pearlite VC Discharge** ([`verification/creusot/`](../../verification/creusot/Cargo.toml)) | **UNEXECUTED** | Offline harness (toolchain absent) | **`cargo-creusot` is NOT installed on this host.** Manifest (`creusot-contracts = "0.8.0"`), stable compilation, `rustfmt`, and algorithmic body parity are verified live, but Why3/SMT proof discharge under `cargo creusot` has **not** been run. |
| **`tlapm` Unbounded Deductive Proof Discharge** ([`CrossChainSagaProofs.tla`](../../verification/tla/CrossChainSagaProofs.tla)) | **UNEXECUTED** | Offline harness (toolchain absent) | **`tlapm` is NOT installed on this host.** SANY parsing/level checking and finite TLC `IndInv` checking over 26.8M states are verified live, but unbounded `tlapm` (Zenon/SMT/PTL) proof discharge has **not** been run. |

---

## 2. Deliverable 1 — Isolated Creusot Proof Workspace (`verification/creusot/`)

### 2.1 Standalone Workspace Isolation & Verified `crates.io` Resolution
- [`verification/creusot/Cargo.toml`](../../verification/creusot/Cargo.toml) declares an independent `[workspace]` table (`resolver = "2"`, `edition = "2024"`, `unsafe_code = "forbid"`) pinning **`creusot-contracts = "0.8.0"`** (the latest crates.io release under that crate name, resolving `creusot-contracts 0.8.0` + `creusot-contracts-proc 0.8.0` cleanly into its own isolated [`verification/creusot/Cargo.lock`](../../verification/creusot/Cargo.lock)).
- [`verification/creusot/rust-toolchain.toml`](../../verification/creusot/rust-toolchain.toml) pins `nightly-2026-10-26` (`rustc-dev`, `llvm-tools-preview`, `rust-src`) strictly inside `verification/creusot/`.
- Root [`Cargo.toml`](../../Cargo.toml) and `Cargo.lock` remain completely untouched (`cargo metadata --format-version 1 --no-deps --locked` confirms `workspace_members: 21`, `has_creusot: False`).

### 2.2 Complete Pearlite Contract & Algorithmic Body Parity (Zero `#[trusted]` Escapes)

| Module | Production Source | Mirrored Functions (20 Public + 6 Internal) | Pearlite Contracts (`creusot-contracts 0.8.0`) & Parity Mode |
| :--- | :--- | :--- | :--- |
| [`kernel_a_fixed_point_guards.rs`](../../verification/creusot/src/kernel_a_fixed_point_guards.rs) | [`fixed_point.rs`](../../crates/hpm-kernel/src/fixed_point.rs), [`risk_guards.rs`](../../crates/hpm-kernel/src/risk_guards.rs) | `checked_mul_div_u64`, `mul_div_floor_u64`, `mul_div_ceil_u64`, `checked_mul_div_u128`, `mul_div_floor_u128`, `mul_div_ceil_u128`, `exceeds_drain_guard`, `exceeds_drain_guard_u128`, `exceeds_slippage_guard_u128`, `inefficiency_gap_bps_u128`, `health_ratio_ge_bps`, plus internal `mul_u128_wide`, `div_u256_by_u128_unchecked_bounds`, `div_step_knuth`, `gt_u256_pair`, `ge_u256_pair` | **16/16 exact token-for-token bodies** matching production verbatim (including normalized 2-digit base-`2^64` Knuth Algorithm D in `div_u256_by_u128_unchecked_bounds` + `div_step_knuth`), `#[logic(open)]`, `#[requires]`, `#[ensures]`, `#[invariant]`, `#[variant(q@)]`, **0 `#[trusted]`** |
| [`kernel_b_allocation_nav.rs`](../../verification/creusot/src/kernel_b_allocation_nav.rs) | [`allocation_and_rewrites.rs`](../../crates/hpm-kernel/src/allocation_and_rewrites.rs) | `verify_claim_attribution`, `pro_rata_allocate_u128`, `aggregate_tree_nav`, `net_opposing_flows`, `verify_flow_rewrite`, `verify_netting_rewrite`, plus internal `checked_sum_u128` | `net_opposing_flows` & `verify_netting_rewrite` **direct exact token-for-token bodies**; 5 slice-iterating functions (`checked_sum_u128`, `verify_claim_attribution`, `pro_rata_allocate_u128`, `aggregate_tree_nav`, `verify_flow_rewrite`) canonicalize ONLY the `for` <-> indexed-`while` loop header (verifying pure OOB early-return fallback) and enforce **exact token-for-token equality** on the entire body |
| [`kernel_c_schedule_approval.rs`](../../verification/creusot/src/kernel_c_schedule_approval.rs) | [`schedule_and_approval.rs`](../../crates/hpm-kernel/src/schedule_and_approval.rs) | `verify_topo_order`, `evaluate_approval_gate`, `verify_approval_gate` | `evaluate_approval_gate` & `verify_approval_gate` **direct exact token-for-token bodies**; `verify_topo_order` enforces **loop-canonicalized exact token-for-token equality** |

### 2.3 Live Resolution, Compilation & Body-Parity Output
```text
$ cargo +stable metadata --manifest-path verification/creusot/Cargo.toml --locked --format-version 1 >/dev/null
(exit code 0 — resolves creusot-contracts 0.8.0 + creusot-contracts-proc 0.8.0)

$ cargo +stable check --manifest-path verification/creusot/Cargo.toml --locked
    Checking hpm-kernel-creusot v0.1.0 (/vol/md1/hcl-position-manager/verification/creusot)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.92s

$ python3 -B verification/creusot/check-kernel-sync.py
OK: 0 drift — verified 20 public + 6 internal functions (20 direct exact token-for-token bodies incl. Knuth Algorithm D, 6 loop-canonicalized exact token-for-token bodies), 6 enums, 3 structs, `BPS_DENOMINATOR=10_000`, `creusot-contracts=0.8.0` locked, 0 `#[trusted]` escapes, all loops annotated.

$ python3 -B verification/creusot/check-kernel-sync.py --self-test
SELF-TEST OK: 12/12 negative mutations (extra Err branch, mutated arith op, mutated rounding, mutated error variant, hidden OOB else code, mutated comparison, Knuth algorithm swap, #[cfg] guard disable, #[cfg_attr] guard disable, spaced #[allow :: ...], spaced # [allow(...)], comment-gap #/* gap */[allow(...)]) REJECTED as expected.

$ rustfmt --edition 2024 --check verification/creusot/src/*.rs
(exit code 0)
```

---

## 3. Deliverable 2 — LIVE Machine-Checked Z3 SMT-LIB2 Proofs (`verification/smt/`)

### 3.1 Fail-Closed Live Execution Output (`./verification/smt/verify-z3.sh`)
`verify-z3.sh` hardcodes exact expected VC counts per file (`kernel_a:15`, `kernel_b:7`, `kernel_c:5`, `EXPECTED_TOTAL=27`) and fails non-zero immediately if ANY VC is dropped, skipped, `sat`, `unknown`, or solver-errored.

```text
=== HPM Formal Kernel Z3 SMT-LIB2 Verification ===
Solver : Z3 version 5.4.1 - 64 bit (/home/linuxbrew/.linuxbrew/bin/z3)

[PASS] kernel_a_fixed_point_and_guards.smt2      15/15 VCs unsat  (35085 ms)
[PASS] kernel_b_allocation_and_nav.smt2           7/ 7 VCs unsat  (21 ms)
[PASS] kernel_c_schedule_and_approval.smt2        5/ 5 VCs unsat  (72 ms)

[PASS] negative_mutation_drain_guard.smt2        sat counterexample emitted (15 ms)
--- ACCT-004 Negative Mutation Counterexample ---
NEG-MUT-01: Searching for ACCT-004 truncated-division bypass counterexample
sat
((pre_base 18446744073709551615)
 (post_base 1)
 (max_drain_bps 9999)
 (loss 18446744073709551614)
 (exact_lhs 184467440737095516140000)
 (exact_rhs 184448993993021806598385)
 (truncated_bps 9999)
 (exact_breach true)
 (mutated_breach false))

SUMMARY: 27/27 positive VCs proved (unsat) + 1/1 negative mutation refuted (sat) in 35211 ms.
```

### 3.2 Complete Verification Condition Ledger (27 Positive + 1 Negative Mutation)

Every positive VC was additionally audited for **non-vacuity** by dropping the negated theorem conclusion and confirming Z3 returns `sat` on the hypotheses alone (**27/27** hypotheses strictly satisfiable).

| VC ID | File | Target Function & Exact Proof Scope | Domain | Hypothesis Check | Verdict |
| :--- | :--- | :--- | :--- | :---: | :---: |
| `VC-A01` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | `checked_mul_div_u64` (`Rounding::Down`) floor soundness, no `u128` overflow, exact overflow iff | All `u64` | `sat` | **`unsat`** |
| `VC-A02` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | `checked_mul_div_u64` (`Rounding::Up`) `DEF-LS-01` ceiling soundness & exact overflow iff (`a*b > u64::MAX*d`) | All `u64` | `sat` | **`unsat`** |
| `VC-A03` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | `mul_div_floor_u64` vs `mul_div_ceil_u64` gap (`0 <= ceil - floor <= 1`, equal iff `rem == 0`) | All `u64` | `sat` | **`unsat`** |
| `VC-A04` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | `mul_u128_wide` exact 4-limb schoolbook reconstruction `hi*2^128 + lo == a*b` & zero `wrapping_add` wrap | All `u128` | `sat` | **`unsat`** |
| `VC-A05` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | `checked_mul_div_u128` overflow gate equivalence (`hi >= d <=> a*b >= 2^128 * d`) | All `u128` | `sat` | **`unsat`** |
| `VC-A06a` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | **Production Knuth Algorithm D (128-bit `QF_BV`):** bit-exact `d.leading_zeros()` normalization, 256-bit `(hi, lo) << shift` without top-bit loss, `top_word < norm_div`, `div_hi >= 2^63`, 64-bit limb splits, and `(rem_norm >> shift) < d` (`fixed_point.rs:159-174, 189`) | Exact `BV128`/`BV256` | `sat` | **`unsat`** |
| `VC-A06a2` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | **Production Knuth Algorithm D (128-bit `QF_BV`):** bit-exact quotient recombination `(quot_hi << 64) | quot_lo == (quot_hi << 64) + quot_lo` (`fixed_point.rs:188`) | Exact `BV128` | `sat` | **`unsat`** |
| `VC-A06b` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | **Production Knuth Algorithm D (`div_step_knuth`, `fixed_point.rs:195-209`):** zero `wrapping_mul`/shift/add overflow (`q0*d0 <= 2^128-1`), Knuth Theorem B termination in `<= 2` iterations, exact 64-bit Euclidean quotient digit | All normalized `u128` | `sat` | **`unsat`** |
| `VC-A06c` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | **Production Knuth Algorithm D (`fixed_point.rs:176-190`):** chains `VC-A06a` + `VC-A06b` (zero assumed div postcondition!) to prove modular `u128` `wrapping_sub` remainders match exact remainders, exact divisibility `rem_norm == rem_true * 2^shift` (zero bit loss), and final `quot * d + rem_true == hi * 2^128 + lo` with `0 <= rem_true < d` | All `u128` (`hi < d`) | `sat` | **`unsat`** |
| `VC-A06d` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | `checked_mul_div_u128` fast-path (`hi == 0`) + Knuth general-path floor/ceil soundness & `DEF-LS-01` `u128` ceiling overflow iff (`a*b > u128::MAX*d`) | All `u128` | `sat` | **`unsat`** |
| `VC-A07` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | `exceeds_drain_guard` (`u64`) exact cross-multiplication, zero `u128` overflow, monotonicity, 100% cap non-breach | All `u64` | `sat` | **`unsat`** |
| `VC-A08` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | `gt_u256_pair` & `ge_u256_pair` lexicographic order equivalence to `hi*2^128 + lo` | All `u256` | `sat` | **`unsat`** |
| `VC-A09` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | `exceeds_drain_guard_u128` & `exceeds_slippage_guard_u128` exact 256-bit soundness & monotonicity | All `u128` | `sat` | **`unsat`** |
| `VC-A10` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | `health_ratio_ge_bps` exact 256-bit cross-product, zero-debt safety (`debt == 0 => true`), collateral/debt monotonicity | All `u128` x `u32` | `sat` | **`unsat`** |
| `VC-A11` | [`kernel_a_fixed_point_and_guards.smt2`](../../verification/smt/kernel_a_fixed_point_and_guards.smt2) | `inefficiency_gap_bps_u128` ceiling conservation (`gap_bps * mark >= max(0, mark - real) * 10000`), tightness, `<= 10_000 <= u32::MAX` | All `u128` | `sat` | **`unsat`** |
| `VC-B01` | [`kernel_b_allocation_and_nav.smt2`](../../verification/smt/kernel_b_allocation_and_nav.smt2) | `net_opposing_flows` conservation (`netted == min(S, D)`, `rem_s + netted == S`, `rem_d + netted == D`, maximal netting, signed balance) | All `u128` | `sat` | **`unsat`** |
| `VC-B02` | [`kernel_b_allocation_and_nav.smt2`](../../verification/smt/kernel_b_allocation_and_nav.smt2) | `pro_rata_allocate_u128` inductive step over arbitrary length `n` (`alloc <= total <= u128::MAX`, floor bounds, remainder bound) | Unbounded `n`, `u128` | `sat` | **`unsat`** |
| `VC-B03` | [`kernel_b_allocation_and_nav.smt2`](../../verification/smt/kernel_b_allocation_and_nav.smt2) | `pro_rata_allocate_u128` completion conservation (`alloc_n + residual == total` and `0 <= residual < n`) | Unbounded `n`, `u128` | `sat` | **`unsat`** |
| `VC-B04` | [`kernel_b_allocation_and_nav.smt2`](../../verification/smt/kernel_b_allocation_and_nav.smt2) | `verify_claim_attribution` exact conservation & anti-over-attribution rejection | All `u128` | `sat` | **`unsat`** |
| `VC-B05` | [`kernel_b_allocation_and_nav.smt2`](../../verification/smt/kernel_b_allocation_and_nav.smt2) | `aggregate_tree_nav` `Held` vs `LookThroughOnly` anti-double-counting & nested decomposition invariance | All `u128` | `sat` | **`unsat`** |
| `VC-B06` | [`kernel_b_allocation_and_nav.smt2`](../../verification/smt/kernel_b_allocation_and_nav.smt2) | `verify_flow_rewrite` (`allocation_and_rewrites.rs:205-243`): exact slice-length/emptiness guards, per-slice + `lhs`/`rhs` overflow checks, degenerate zero-flow rejection, signed conservation, and **unbounded N-child array fairness** (`forall i in 0..N-1`) rejecting any single-child cross-subsidy | Unbounded `N` arrays, `u128` | `sat` | **`unsat`** |
| `VC-B07` | [`kernel_b_allocation_and_nav.smt2`](../../verification/smt/kernel_b_allocation_and_nav.smt2) | `verify_netting_rewrite` (`FC-06`) exact pre-to-post reduction => balance conservation, commitment & checkpoint soundness (modeled over pre-summed slice totals) | All `u128` | `sat` | **`unsat`** |
| `VC-C01` | [`kernel_c_schedule_and_approval.smt2`](../../verification/smt/kernel_c_schedule_and_approval.smt2) | `verify_topo_order` loop invariant, OOB fail-closed, strict rank monotonicity `rank[u] < rank[v]` | Unbounded graph | `sat` | **`unsat`** |
| `VC-C02` | [`kernel_c_schedule_and_approval.smt2`](../../verification/smt/kernel_c_schedule_and_approval.smt2) | Unbounded DAG acyclicity theorem (no directed cycle of ANY length `L >= 1` satisfies strict rank monotonicity) | Unbounded `L >= 1` | `sat` | **`unsat`** |
| `VC-C03` | [`kernel_c_schedule_and_approval.smt2`](../../verification/smt/kernel_c_schedule_and_approval.smt2) | Explicit 2-cycle, 3-cycle, and 4-cycle impossibility sanity check | Unbounded ranks | `sat` | **`unsat`** |
| `VC-C04` | [`kernel_c_schedule_and_approval.smt2`](../../verification/smt/kernel_c_schedule_and_approval.smt2) | `evaluate_approval_gate` & `verify_approval_gate` exact priority & `FC-01` / `FC-07` non-approval guarantees | Exact `BV256` x `BV64` | `sat` | **`unsat`** |
| `VC-C05` | [`kernel_c_schedule_and_approval.smt2`](../../verification/smt/kernel_c_schedule_and_approval.smt2) | `FC-01` arbitrary non-zero bit tamper (incl. any 1-bit flip) on 256-bit `ExecutionId` forces `DigestMismatch` | Exact `BV256` | `sat` | **`unsat`** |
| `NEG-MUT-01` | [`negative_mutation_drain_guard.smt2`](../../verification/smt/negative_mutation_drain_guard.smt2) | **`ACCT-004` Negative Mutation:** replacing `lhs > rhs` with `(loss * 10_000) / pre > max_drain_bps` misses a real breach | Unconstrained `u64` | N/A | **`sat` (Bypass Witness)** |

### 3.3 Exact Scope Note on Chained Proofs
- **Knuth Algorithm D (`VC-A06a` + `VC-A06a2` + `VC-A06b` + `VC-A06c` + `VC-A06d`):** Full 128-bit `div_u256_by_u128_unchecked_bounds` is proved end-to-end without assuming any quotient/remainder postcondition via four chained lemmas: 128-bit `QF_BV` shift/limb normalization (`VC-A06a`) + 128-bit `QF_BV` quotient bit-OR recombination (`VC-A06a2`) + full-domain `div_step_knuth` soundness & Knuth Theorem B `<= 2`-iteration bound (`VC-A06b`) + 2-digit modular `u128` `wrapping_sub` equivalence & exact `2^shift` remainder divisibility (`VC-A06c`) + `checked_mul_div_u128` rounding (`VC-A06d`). Note that `VC-A06a`/`VC-A06a2` operate over exact `BV128`/`BV256` bit-vectors while `VC-A06b`–`VC-A06d` operate over unbounded `Int` constrained to exact `[0, 2^128)` bounds.
- **Slice Sums (`VC-B04`, `VC-B06`, `VC-B07`):** Slice accumulation (`checked_sum_u128`) is proved inductively per step in `VC-B04`; `VC-B06` models exact slice lengths, per-slice & combined `u128` overflow conditions, signed conservation, and unbounded `N`-child fairness via SMT arrays `(Array Int Int)`.

### 3.4 `ACCT-004` Counterexample Analysis
In `NEG-MUT-01`, Z3 refuted the mutated truncated-division implementation over the unconstrained `u64` domain with concrete counterexample:
- `pre_base = 18_446_744_073_709_551_615` (`u64::MAX`), `post_base = 1`, `max_drain_bps = 9999` (`99.99%`).
- Exact loss is `18_446_744_073_709_551_614` (`99.9999999999999999945%` = `9999.99999999999999945 bps > 9999 bps`).
- Cross-multiplication blocks: `exact_lhs = 184467440737095516140000 > exact_rhs = 184448993993021806598385` (`exact_breach = true`).
- Truncated division silently truncates down to `9999` and **misses the breach** (`mutated_breach = false`).

---

## 4. Deliverable 3 — TLAPS Unbounded Inductive Proof Module (`verification/tla/CrossChainSagaProofs.tla`)

### 4.1 Inductive Strengthening Architecture (`BL-301b`)
[`CrossChainSagaProofs.tla`](../../verification/tla/CrossChainSagaProofs.tla) extends [`CrossChainSaga.tla`](../../verification/tla/CrossChainSaga.tla) (`EXTENDS CrossChainSaga, TLAPS`) with structured `<1>`/`<2>` proofs targeting `THEOREM UnboundedSafety == Spec => []SafetyInvariants` and `THEOREM UnboundedBroadcastAuth == Spec => BroadcastMatchesLiveApproval` for arbitrary finite `Sagas`, `Receipts`, `Workers` and natural horizons (`MaxTime`, `FillDeadline`, `MaxDelivered`, `MaxSrcReorgs`, `MaxDstReorgs`, `MaxCrashes`).

`IndInv` strengthens all 8 `SafetyInvariants` with five structural coupling invariants required to close `IndInv /\ [Next]_vars => IndInv'` across all 32 concrete actions:
1. **`ReceiptCountCoupling`**: Exact `0`/`1` bijection between `receiptOwner[r] = None` / `receiptClaimCount[r] = 0` and `sagaReceipt[s] = None` / `reserveCount[s] = 0`.
2. **`ChainFillRefundExclusivity`**: Mutual exclusion between destination fill (`chainReceiptFill[r] /= "None"`) and source refund (`chainReceiptRefund[r]`), plus exact positivity of `chainReceiptDeliv[r]`.
3. **`ReservationChainCoupling`**: Every reserved saga binds to its target receipt, which is canonically `"Finalized"`, unrefunded, and equals `verifiedDelivered[s] > 0`.
4. **`StateLifecycleCoupling`**: Bidirectional invariants linking `sagaState[s]` to `nonceLeased[s]`, all 3 `broadcastExec` leg flags, `PostReservationStates`, and `postAsyncSpent[s] > 0`.
5. **`ApprovalSpendCoupling`**: Fixes `approvedExec[s]["src"].spendAmt = 0` and `approvedExec[s]["pre_dst"].spendAmt = 0`.

### 4.2 Live SANY & TLC Verification Results (`tla2tools.jar v1.7.4` / `TLC2 Version 2.19`)
- **Artifact integrity:** `sha256sum --check` on `/tmp/tla2tools.jar` (`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`) -> **`OK`**.
- **SANY semantic & TLA+2 proof-level check:** `tla2sany.SANY` parsed and semantically processed `CrossChainSagaProofs.tla` with **0 errors, 0 warnings**.
- **TLC exhaustive invariant check of `IndInv`:** Verified across all reachable states of `CrossChainSaga.cfg` (`Sagas={s1,s2}`, `Receipts={r1}`, `Workers={w1,w2}`, both strategies, independent source/dest reorgs, worker crashes):
  - **26,839,159** states generated, **2,878,081** distinct states, depth **33**, **0 errors** in **19s**.
- **TLC baseline regression checks (`CrossChainSaga.tla` untouched):**
  - `CrossChainSaga.cfg` (`Spec`, 8 safety invariants): **26,839,159** states generated, **2,878,081** distinct states, depth **33**, **0 errors** in **20s**.
  - `CrossChainSagaLiveness.cfg` (`LiveSpec`, 3 temporal properties + 8 safety invariants): **3,360,323** states generated, **507,887** distinct states, depth **30**, 4 temporal tableau branches (`2,031,548` branch states), **0 errors** in **53s**.
- **Unexecuted `tlapm` command (requires `tlapm` installation not present on this host):**
  ```bash
  tlapm --threads auto --stretch 2 -I verification/tla verification/tla/CrossChainSagaProofs.tla
  ```

---

## 5. Hygiene, Link Integrity & Non-Regression Checks

| Check | Command | Outcome |
| :--- | :--- | :--- |
| Git whitespace & patch hygiene | `git diff --check -- verification/ docs/reviews/formal-proofs-report.md` | **0 errors** |
| Creusot manifest & lockfile resolution | `cargo +stable metadata --manifest-path verification/creusot/Cargo.toml --locked` | **PASS** (`creusot-contracts 0.8.0`) |
| Creusot crate compilation | `cargo +stable check --manifest-path verification/creusot/Cargo.toml --locked` | **PASS** (`0` warnings, `0` errors) |
| Creusot 0-drift signature + body parity | `python3 -B verification/creusot/check-kernel-sync.py` (+ `--self-test`) | **0 drift** (`20` direct + `6` loop-canonicalized exact token bodies, strict attr allowlist, `12/12` mutations rejected, `0` `#[trusted]`) |
| Creusot Rust 2024 syntax/fmt | `rustfmt --edition 2024 --check verification/creusot/src/*.rs` | **exit 0** |
| Z3 SMT-LIB2 live suite (fail-closed) | `./verification/smt/verify-z3.sh` | **27/27 `unsat` + 1/1 `sat` mutation (35,211 ms)** |
| Rust kernel unit + proptest suite | `cargo nextest run -p hpm-kernel --locked` | **17/17 PASS** (0.040s) |
| Rust kernel strict lints | `cargo clippy -p hpm-kernel --all-targets --locked -- -D warnings` | **0 warnings, 0 errors** |
| Forbidden dark-hex token scan | Scan all owned files for disallowed dark-gray shorthand hex token | **0 matches** |
| Relative Markdown links | Verify every relative Markdown link target in owned `.md` files | **0 broken links** |
| Strict disjoint ownership | `git status --short` | Only owned paths modified/added; root `Cargo.toml` / `Cargo.lock` untouched |
