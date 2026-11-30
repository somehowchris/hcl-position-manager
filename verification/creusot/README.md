# Isolated Creusot / Pearlite Deductive Verification Workspace (`SPEC-04 §5`, `ACCT-004`)

This directory is a **standalone Cargo workspace** (`[workspace]` in [`Cargo.toml`](./Cargo.toml), locked in [`Cargo.lock`](./Cargo.lock) against crates.io `creusot-contracts = "0.8.0"`) completely excluded from the root `hcl-position-manager` workspace (`Cargo.toml` / `Cargo.lock` remain pinned to stable Rust `1.100.0`).

It mirrors all four production financial kernels from [`crates/hpm-kernel/src/`](../../crates/hpm-kernel/src/) with exact algorithmic body parity (including normalized 2-digit base-`2^64` Knuth Algorithm D), complete `creusot-contracts 0.8.0` **Pearlite** contracts (`#[requires]`, `#[ensures]`, `#[invariant]`, `#[variant]`, `#[logic(open)]`), and **zero `#[trusted]` escapes** on arithmetic, conservation, or approval logic.

## Proof Kernel Coverage (`SPEC-04 §5`)

| Creusot Module | Production Source Mirror | Verified Functions | Core Mathematical Contracts |
| :--- | :--- | :--- | :--- |
| [`src/kernel_a_fixed_point_guards.rs`](./src/kernel_a_fixed_point_guards.rs) | [`fixed_point.rs`](../../crates/hpm-kernel/src/fixed_point.rs) + [`risk_guards.rs`](../../crates/hpm-kernel/src/risk_guards.rs) | `checked_mul_div_u64`, `mul_div_floor_u64`, `mul_div_ceil_u64`, `checked_mul_div_u128`, `mul_div_floor_u128`, `mul_div_ceil_u128`, `exceeds_drain_guard`, `exceeds_drain_guard_u128`, `exceeds_slippage_guard_u128`, `inefficiency_gap_bps_u128`, `health_ratio_ge_bps` (+ internal `mul_u128_wide`, `div_u256_by_u128_unchecked_bounds`, `div_step_knuth`, `gt_u256_pair`, `ge_u256_pair`) | Exact floor/ceil bounds (`DEF-LS-01`), wide 256-bit product soundness (`mul_u128_wide`), production Knuth Algorithm D `div_step_knuth` invariants, zero-truncation cross-multiplied drain/slippage/health guards, conservative ceiling spread in `[1, 10_000]` bps |
| [`src/kernel_b_allocation_nav.rs`](./src/kernel_b_allocation_nav.rs) | [`allocation_and_rewrites.rs`](../../crates/hpm-kernel/src/allocation_and_rewrites.rs) | `verify_claim_attribution`, `pro_rata_allocate_u128`, `aggregate_tree_nav`, `net_opposing_flows`, `verify_flow_rewrite`, `verify_netting_rewrite` (+ internal `checked_sum_u128`) | Claim conservation (`sum + residual == observed_claim`), pro-rata floor allocation + strict remainder bound (`0 <= residual < len`), `CustodyNodeMode::LookThroughOnly` exclusion (zero double-counting), maximal opposing-flow netting, `FC-06` flow & netting rewrite conservation + per-child fairness |
| [`src/kernel_c_schedule_approval.rs`](./src/kernel_c_schedule_approval.rs) | [`schedule_and_approval.rs`](../../crates/hpm-kernel/src/schedule_and_approval.rs) | `verify_topo_order`, `evaluate_approval_gate`, `verify_approval_gate`, `evaluate_gate_freshness` | Strict rank monotonicity (`rank[u] < rank[v]`, proving DAG acyclicity), `FC-01` exact 32-byte `ExecutionId` binding, expiry enforcement (`now_secs <= expires_at_secs`), `FC-07` `ReceiptGate::Pending` blocking, gate-block freshness (`Fresh` / `BeforePlanBlock` / `Stale`, with a two-sided clock-skew bound) |
| [`src/kernel_d_policy_math.rs`](./src/kernel_d_policy_math.rs) | [`policy_math.rs`](../../crates/hpm-kernel/src/policy_math.rs) | `split_exact_u128`, `check_exact_allocation`, `deviation_exceeds`, `share_within_tolerance`, `verify_round_conservation`, `evaluate_time_gate`, `fee_drag_within_bps`, `min_economic_amount`, `compound_threshold_met` (+ internal `le_u256_pair`, `add_u128_wide`, `contains_zero_u128`) | Exact splits of positive weights (floor shares, remainder to the last entry, `Σ out == total`), explicit-allocation validation, tolerance bands as 256-bit cross products, bucket-round conservation (`received == Σ moved + carried`), cooldown time gates, harvest economics (`accrued² ≥ cost·(2·principal + cost)` over limbs, no division) |

## Source-Parity, Body-Parity & Compilation Checks (Live on Any Host)

```bash
# 1. Signature, canonicalized exact token-stream body, binding, contract, and zero-#[trusted] parity verifier
python3 -B verification/creusot/check-kernel-sync.py
python3 -B verification/creusot/check-kernel-sync.py --self-test
# After a reviewed contract change: print the digests to pin in check-kernel-sync.py
python3 -B verification/creusot/check-kernel-sync.py --print-digests

# 2. Verify crates.io manifest/lockfile resolution & stable compilation against creusot-contracts 0.8.0
cargo +stable metadata --manifest-path verification/creusot/Cargo.toml --locked --format-version 1 >/dev/null
cargo +stable check --manifest-path verification/creusot/Cargo.toml --locked
```

`check-kernel-sync.py` enforces:
1. All 30 public + 9 internal helper functions match `crates/hpm-kernel/src/*.rs` in signature and body (`32` direct exact token-for-token bodies including production Knuth Algorithm D `div_u256_by_u128_unchecked_bounds` + `div_step_knuth`, and `7` loop-canonicalized exact token-for-token bodies where ONLY the `for` <-> indexed-`while` header and pure OOB early-return fallback are normalized before exact token comparison; only an explicit bare-name adjacent `#[...]` proof/lint attribute allowlist is stripped and comments are replaced with whitespace so `#[cfg]`/`#[cfg_attr]`/spaced `# [...]`/comment-gap `#/*...*/[`/path-qualified `#[... :: ...]` fail closed; `--self-test` confirms 70/70 negative mutations fail, each for its stated reason: 35 body mutations across 20 functions, 32 whole-source mutations covering items 4 to 6 and 3 crate-manifest mutations covering item 6).
2. All 9 shared enums, 3 structs, and `BPS_DENOMINATOR = 10_000` match identically (the enums and structs with the same `#[derive]` list), and `Cargo.toml` / `Cargo.lock` resolve `creusot-contracts = "0.8.0"`.
3. **Zero `#[trusted]`**, zero deprecated `#[open]`/`#[predicate]`, zero `unsafe`, and zero panicking escapes (`.unwrap()`, `.expect()`, `panic!`).
4. Structural checks over parsed items, against the production source where it carries the information. Every helper, type and constant a mirrored body names resolves, through its file's own items and imports, to the checked item production uses: no same-signature stub, import alias, glob import or shadowed primitive. A mirrored function assumes exactly the listed preconditions: none on a public, total function, and only the private Knuth helpers assume their documented bounds, so `#[requires(false)]` fails. It carries no attribute production lacks (no `#[logic]` on a program function). Every `while` loop carries its own `#[invariant(...)]`s and exactly one `#[variant(...)]`, and a slice loop's variant is the `<slice>@.len() - <idx>@` measure its header implies. The mirror files hold no `impl`, `trait`, `mod` or `macro_rules!`, no type or constant production lacks, and define each mirrored function once.
5. Pinned contracts. Production carries no Pearlite contracts to compare against, so a weakened `#[ensures]`, invariant or variant, or a weakened `#[logic]` specification such as `all_positive`, would pass every parity check above. The checker therefore pins a digest of each mirrored function's requires/ensures/invariant/variant clauses (39) and of each `#[logic]` function (15). A deliberate contract change updates the digests in the same diff (`--print-digests`), so the reviewer sees the contract change rather than a silent pass.
6. The checked files are the compiled files, on both sides. Only `#[cfg(test)]` test modules (and `extern crate`) are stripped, found on string-aware tokens so a `"{"` in a test cannot swallow the code after the module, and that code is checked. No other `cfg`/`cfg_attr`, `cfg!`, `#[path]` or `include!` appears; each `lib.rs` declares exactly its sibling files as plain `pub mod <name>;`; every mirrored function, type and constant is defined only in its expected file, and the crate root re-exports it from there, so no same-named or aliased wrapper stands in for it in the public API. Production attributes on mirrored items are limited to `doc`, `must_use`, `inline`, `expect` and `allow` (and `derive` on types). Neither crate sets `[lib] path`, has a build script or takes a library dependency beyond the mirror's `creusot-contracts` (hpm-kernel has none, so no proc-macro attribute can rewrite it). Raw strings and raw identifiers, which the checker's tokenizer does not model, fail closed.

A parity check cannot see an identical edit made to production and mirror together; the hpm-kernel unit and property tests (and, once run, `cargo creusot prove` against the pinned contracts) are the layer for those.

## Running `cargo creusot` (Not Executed Locally — Requires Creusot + Why3 + SMT Provers)

> **Honest Status:** `cargo-creusot` is **not** installed on this host, so Why3 VC generation and deductive proof discharge under `cargo creusot` have **not** yet been executed. On a host/CI runner with Creusot installed (matching [`rust-toolchain.toml`](./rust-toolchain.toml) + Why3 + Z3/CVC5/Alt-Ergo):

```bash
cd verification/creusot
cargo creusot
cargo creusot prove
```

> **Live Machine-Checked SMT Proofs:** All 38 mathematical Verification Conditions for Kernels A, B, C and D (including production Knuth Algorithm D `div_u256_by_u128_unchecked_bounds` + `div_step_knuth`, unbounded N-child `verify_flow_rewrite`, Kernel D's `VC-D01` to `VC-D11` with Kernel C's gate freshness as `VC-D11`, and the two negative mutation witnesses `ACCT-004` and `NEG-D01`) are discharged **live** by Z3 via [`verification/smt/verify-z3.sh`](../smt/verify-z3.sh). The runner checks each file in layers that all report, none returning early:
>
> 1. **Structure, before z3.** Only declarations, `assert`, `push`/`pop 1`, `echo`, `check-sat`, `get-value` and `(set-option :produce-models true)` are allowed, so no `check-sat-assuming`, `reset`, `exit` or literal `(assert false)`. Every `echo` is one single-line `VC-…:` or `NEG-…:` label that opens a block with exactly one `check-sat`. In a file with VCs only definitions sit outside the blocks, and every block is `(push 1) … (check-sat) (pop 1)`. So no echo can print a verdict, no scope leaks into the next block, and no top-level assertion reaches every VC.
> 2. **Pinned content, before z3.** `PROOF_DIGESTS` pins a digest of each file's preamble and of each labelled block (45), over the s-expressions with comments dropped. A changed model, specification, constant or bound fails until the reviewed change updates the digest (`--print-digests`).
> 3. **Non-vacuity.** Each VC's premises, all its assertions but the final goal, must be `sat`.
> 4. **Ids and verdicts.** Every file's proof ids are pinned: each is echoed and answered exactly once, and there is no proof file outside the manifest. Each verdict is bound to its label.
> 5. **Witnesses.** Every `NEG-*` witness (`NEG-MUT-01`, `NEG-D01`) is re-checked in exact integer arithmetic.
>
> `./verification/smt/verify-z3.sh --self-test` confirms 23/23 runner mutations are rejected for their expected reason: a duplicated, relabelled or swapped VC; a dropped or non-violating witness; a `VC-D03` that reports `SumMismatch` on overflow, in the model alone or with its specification; a changed constant or comparison; a verdict printed by an `echo`; a leaked scope; `check-sat-assuming`; a contradictory premise or preamble; an unlisted proof file.
