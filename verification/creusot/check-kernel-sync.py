#!/usr/bin/env python3
"""Source-parity, exact canonicalized token-stream body parity, and hygiene verifier
between crates/hpm-kernel/src/*.rs and verification/creusot/src/*.rs (SPEC-04 §5 / ACCT-004,
openspec/changes/declarative-desired-state/design.md §5.6 Kernel D).

Verifies with zero external Python dependencies:
  1. Every required Kernel A/B/C/D public function (`EXPECTED_PUBLIC_FUNCTIONS`) AND core
     internal helper (`EXPECTED_INTERNAL_FUNCTIONS`, incl. Knuth Algorithm D
     `div_u256_by_u128_unchecked_bounds` + `div_step_knuth`) exists in both production
     `crates/hpm-kernel` and `verification/creusot` with identical normalized parameter names,
     parameter types, and return type.
  2. Function BODY / algorithmic parity across ALL of them:
     - direct-body functions: 100% EXACT normalized Rust token-stream equality
       (after stripping comments & Pearlite attributes `#[requires]`, `#[ensures]`,
       `#[invariant]`, `#[variant]`, `#[logic]`).
     - slice-loop functions (`SLICE_LOOP_FUNCTIONS`): canonicalizes ONLY the single mechanical
       loop header
       `for <pat> in <slice> { <body> }` <-> `let mut <idx>: usize = 0; while <idx> < <slice>.len()
       { let Some(<pat>) = <slice>.get(<idx>) else { return <err>; }; <body> <idx> += 1; }`
       (and exact 2-slice `.iter().zip(.iter[_mut]())` <-> `.get(<idx>)` + `.get[_mut](<idx>)`),
       then enforces 100% EXACT token-stream equality on the ENTIRE canonicalized body!
       Any added/removed error variant, arithmetic op, branch, guard, or mutability
       mismatch fails immediately!
  3. Built-in `--self-test` mutation suite: body mutations (extra `Err(...)` branch, mutated
     arithmetic op, mutated error variant, mutated loop mutability, hidden code in OOB `else`
     branch, restoring-vs-Knuth swap, at least one per Kernel D function and per Kernel C
     gate), whole-source mutations of either side (a helper rebound to a same-signature stub,
     aliased, or reached through a glob; `#[requires(false)]`; weakened `ensures`, invariants
     and logic specs; a removed or non-decreasing variant; a hand-written `PartialEq`; a
     shadowing inline module; a `#[path]` module; a cfg split around the test module; a
     crate-root re-export of a wrapper; `include!`; a disallowed production attribute) and
     crate-manifest mutations (`[lib] path`, a proc-macro dependency, a build script) ALL fail
     for their stated reason, and the unmutated sources pass.
  4. Every shared constant, enum variant set, struct field definition and `#[derive]` list
     matches identically.
  5. ZERO `#[trusted]` escapes, zero deprecated `#[open]`/`#[predicate]`, zero `unsafe`,
     zero `.unwrap()` / `.expect()` / `panic!` anywhere in `verification/creusot/src/*.rs`.
  6. Structural checks over parsed top-level items (`check_structure`), against the
     production source where it carries the information:
     - bindings: every helper, type and constant a mirrored body (and its production twin)
       calls or names resolves through the file's own items and imports to the checked item
       production uses, never to a stub, an alias or a glob; no item shadows a primitive or
       prelude name;
     - preconditions: a mirrored function assumes exactly `EXPECTED_REQUIRES` (nothing for
       every public, total function), and only private helpers may assume anything;
     - attributes: apart from `requires`/`ensures`, a mirrored function carries only
       attributes its production twin carries (no `#[logic]` on a program function);
     - loops: every `while` carries its own `#[invariant]`s and exactly one `#[variant]`, and a
       slice loop's variant is the `<slice>@.len() - <idx>@` measure its header implies;
     - contracts: production has no contracts to compare against, so each mirrored function's
       requires/ensures/invariant/variant clauses and each `#[logic]` specification function
       are pinned by digest (`EXPECTED_CONTRACT_DIGESTS`, `EXPECTED_LOGIC_DIGESTS`): a weakened
       clause fails until the reviewed change updates the digest (`--print-digests`);
     - items: mirror files hold only imports (crate-internal, unaliased), mirrored or
       `#[logic]` functions and the mirrored enums, structs and constants; no `impl`, `trait`,
       `mod`, `macro_rules!`, and each mirrored function is defined exactly once.
  7. `verification/creusot/Cargo.toml` & `Cargo.lock` pin crates.io `creusot-contracts = "0.8.0"`.
  8. The checked files are the compiled files, on both sides (`check_compiled_sources`,
     `check_crate_manifests`): only `#[cfg(test)]` modules (and `extern crate`) are stripped,
     found on string-aware tokens, and code after them is checked; no other `cfg`/`cfg_attr`,
     `cfg!`, `#[path]` or `include!`; each `lib.rs` declares exactly its sibling files as plain
     `pub mod <name>;`; every mirrored function, type and constant is defined only in its
     expected file and the crate root re-exports it from there; production attributes on
     mirrored items are limited to `doc`/`must_use`/`inline`/`expect`/`allow` (`derive` on
     types); neither crate sets `[lib] path`, has a build script or takes a library
     dependency beyond the mirror's `creusot-contracts`; raw strings and raw identifiers, which
     the tokenizer does not model, fail closed.
"""

from __future__ import annotations

from collections import namedtuple
import functools
import hashlib
import os
import re
import sys
from types import MappingProxyType

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PROD_DIR = os.path.join(REPO_ROOT, "crates", "hpm-kernel", "src")
CREUSOT_DIR = os.path.join(REPO_ROOT, "verification", "creusot", "src")
CREUSOT_ROOT = os.path.join(REPO_ROOT, "verification", "creusot")

EXPECTED_PUBLIC_FUNCTIONS: dict[str, tuple[str, str]] = {
    # Kernel A (fixed_point + risk_guards)
    "checked_mul_div_u64": ("fixed_point.rs", "kernel_a_fixed_point_guards.rs"),
    "mul_div_floor_u64": ("fixed_point.rs", "kernel_a_fixed_point_guards.rs"),
    "mul_div_ceil_u64": ("fixed_point.rs", "kernel_a_fixed_point_guards.rs"),
    "checked_mul_div_u128": ("fixed_point.rs", "kernel_a_fixed_point_guards.rs"),
    "mul_div_floor_u128": ("fixed_point.rs", "kernel_a_fixed_point_guards.rs"),
    "mul_div_ceil_u128": ("fixed_point.rs", "kernel_a_fixed_point_guards.rs"),
    "exceeds_drain_guard": ("risk_guards.rs", "kernel_a_fixed_point_guards.rs"),
    "exceeds_drain_guard_u128": ("risk_guards.rs", "kernel_a_fixed_point_guards.rs"),
    "exceeds_slippage_guard_u128": ("risk_guards.rs", "kernel_a_fixed_point_guards.rs"),
    "inefficiency_gap_bps_u128": ("risk_guards.rs", "kernel_a_fixed_point_guards.rs"),
    "health_ratio_ge_bps": ("risk_guards.rs", "kernel_a_fixed_point_guards.rs"),
    # Kernel B (allocation_and_rewrites)
    "verify_claim_attribution": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
    "pro_rata_allocate_u128": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
    "aggregate_tree_nav": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
    "net_opposing_flows": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
    "verify_flow_rewrite": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
    "verify_netting_rewrite": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
    # Kernel C (schedule_and_approval)
    "verify_topo_order": ("schedule_and_approval.rs", "kernel_c_schedule_approval.rs"),
    "evaluate_approval_gate": ("schedule_and_approval.rs", "kernel_c_schedule_approval.rs"),
    "verify_approval_gate": ("schedule_and_approval.rs", "kernel_c_schedule_approval.rs"),
    "evaluate_gate_freshness": ("schedule_and_approval.rs", "kernel_c_schedule_approval.rs"),
    # Kernel D (policy_math)
    "split_exact_u128": ("policy_math.rs", "kernel_d_policy_math.rs"),
    "check_exact_allocation": ("policy_math.rs", "kernel_d_policy_math.rs"),
    "deviation_exceeds": ("policy_math.rs", "kernel_d_policy_math.rs"),
    "share_within_tolerance": ("policy_math.rs", "kernel_d_policy_math.rs"),
    "verify_round_conservation": ("policy_math.rs", "kernel_d_policy_math.rs"),
    "evaluate_time_gate": ("policy_math.rs", "kernel_d_policy_math.rs"),
    "fee_drag_within_bps": ("policy_math.rs", "kernel_d_policy_math.rs"),
    "min_economic_amount": ("policy_math.rs", "kernel_d_policy_math.rs"),
    "compound_threshold_met": ("policy_math.rs", "kernel_d_policy_math.rs"),
    # Kernel E (protection_math — SPEC-14 §3.3)
    "default_safety_mult_bps": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "wei_to_base_units_ceil_u128": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "base_units_to_wei_floor_u128": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "expected_loss_saved_floor_u128": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "reentry_buffer_ceil_u128": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "meets_economic_margin_i1_u128": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "meets_cost_ceiling_i2_u128": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "max_bribe_ceiling_i3_u128": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "evaluate_protection_trigger_u128": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "select_optimal_bid_tier_u128": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "griefing_budget_exceeded_u128": ("protection_math.rs", "kernel_e_protection_math.rs"),
}

EXPECTED_INTERNAL_FUNCTIONS: dict[str, tuple[str, str]] = {
    "mul_u128_wide": ("fixed_point.rs", "kernel_a_fixed_point_guards.rs"),
    "div_u256_by_u128_unchecked_bounds": ("fixed_point.rs", "kernel_a_fixed_point_guards.rs"),
    "div_step_knuth": ("fixed_point.rs", "kernel_a_fixed_point_guards.rs"),
    "gt_u256_pair": ("risk_guards.rs", "kernel_a_fixed_point_guards.rs"),
    "ge_u256_pair": ("risk_guards.rs", "kernel_a_fixed_point_guards.rs"),
    "checked_sum_u128": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
    "contains_zero_u128": ("policy_math.rs", "kernel_d_policy_math.rs"),
    "le_u256_pair": ("policy_math.rs", "kernel_d_policy_math.rs"),
    "add_u128_wide": ("policy_math.rs", "kernel_d_policy_math.rs"),
    "u256_pair_gt": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "u256_pair_le": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "u128_add_wide": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "checked_sum_fixed_costs_u128": ("protection_math.rs", "kernel_e_protection_math.rs"),
}

# The slice-iterating functions where production uses `for` and Creusot uses indexed `while`.
# Both sides are canonicalized via `canonicalize_slice_loops()` and then compared for
# 100% EXACT token-stream equality!
SLICE_LOOP_FUNCTIONS: set[str] = {
    "checked_sum_u128",
    "verify_claim_attribution",
    "pro_rata_allocate_u128",
    "aggregate_tree_nav",
    "verify_flow_rewrite",
    "verify_topo_order",
    "contains_zero_u128",
    "select_optimal_bid_tier_u128",
}

EXPECTED_ENUMS: dict[str, tuple[str, str]] = {
    "Rounding": ("fixed_point.rs", "kernel_a_fixed_point_guards.rs"),
    "KernelMathError": ("fixed_point.rs", "kernel_a_fixed_point_guards.rs"),
    "CustodyNodeMode": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
    "CheckpointAttestation": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
    "ReceiptGate": ("schedule_and_approval.rs", "kernel_c_schedule_approval.rs"),
    "ApprovalCheckResult": ("schedule_and_approval.rs", "kernel_c_schedule_approval.rs"),
    "GateFreshness": ("schedule_and_approval.rs", "kernel_c_schedule_approval.rs"),
    "ExactAllocationCheck": ("policy_math.rs", "kernel_d_policy_math.rs"),
    "TimeGate": ("policy_math.rs", "kernel_d_policy_math.rs"),
    "ConfirmationTier": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "CatastrophicOverride": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "SuppressReason": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "ProtectionDecisionU128": ("protection_math.rs", "kernel_e_protection_math.rs"),
}

EXPECTED_STRUCTS: dict[str, tuple[str, str]] = {
    "FlatTreeNode": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
    "NettingResult": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
    "RewriteProofInput": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
    "ProtectionCostInputsU128": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "BidTierCandidateU128": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "SelectedBidTierU128": ("protection_math.rs", "kernel_e_protection_math.rs"),
}


# Pinned contract digests (`--print-digests`): per mirrored function, its requires/ensures and
# loop invariant/variant clauses; per `#[logic]` specification function, its whole item.
EXPECTED_CONTRACT_DIGESTS: dict[str, str] = {
    "checked_mul_div_u64": "7f0b01904e48ee5d",
    "mul_div_floor_u64": "4bfaca80ace0cb90",
    "mul_div_ceil_u64": "525ff3719bb70acb",
    "checked_mul_div_u128": "34e15d463caee619",
    "mul_div_floor_u128": "34e55a1e6c75297c",
    "mul_div_ceil_u128": "67687f8882b0b0ed",
    "exceeds_drain_guard": "ba3f9fdbcc8d2a75",
    "exceeds_drain_guard_u128": "ba3f9fdbcc8d2a75",
    "exceeds_slippage_guard_u128": "439f5d58a5182018",
    "inefficiency_gap_bps_u128": "5d49febd887bfd41",
    "health_ratio_ge_bps": "d96f6fc3e9218223",
    "verify_claim_attribution": "043a3555217ad56a",
    "pro_rata_allocate_u128": "9f1bb1abdf84e4d0",
    "aggregate_tree_nav": "a6206d39f89babb5",
    "net_opposing_flows": "7fc620375309e16c",
    "verify_flow_rewrite": "1966b8b9fa583f7b",
    "verify_netting_rewrite": "187ab616ed637f0c",
    "verify_topo_order": "d0c6181ab64cf5fb",
    "evaluate_approval_gate": "ebfb8a2201a8a438",
    "verify_approval_gate": "4914655933dc887b",
    "evaluate_gate_freshness": "46c15e192caf2a12",
    "split_exact_u128": "53593c84a39dc979",
    "check_exact_allocation": "67dd106970201ed6",
    "deviation_exceeds": "1588b6310ce06857",
    "share_within_tolerance": "033ff5e155233a72",
    "verify_round_conservation": "b4fecfd4f17ba561",
    "evaluate_time_gate": "7d80e7ad7f22fb51",
    "fee_drag_within_bps": "3cf210ab61e9b6b2",
    "min_economic_amount": "7a3bec1c4e531984",
    "compound_threshold_met": "33543d28a6040e90",
    "default_safety_mult_bps": "bdeb05e9afde7a6a",
    "wei_to_base_units_ceil_u128": "95c5287eebf72fae",
    "base_units_to_wei_floor_u128": "e181b5212cb9d07f",
    "expected_loss_saved_floor_u128": "bf64bbd408ab25a1",
    "reentry_buffer_ceil_u128": "1a1a62d70250cf91",
    "meets_economic_margin_i1_u128": "a7a9e75f8810aadd",
    "meets_cost_ceiling_i2_u128": "7300fffcce795d3f",
    "max_bribe_ceiling_i3_u128": "f214edaaa9691592",
    "evaluate_protection_trigger_u128": "aef2e891b287fb93",
    "select_optimal_bid_tier_u128": "83b07b558fb9cdb6",
    "griefing_budget_exceeded_u128": "2236e0794b7cb880",
    "mul_u128_wide": "19dc6584f20a3194",
    "div_u256_by_u128_unchecked_bounds": "7c59b355053d4acb",
    "div_step_knuth": "9df36b1f7e03ffb8",
    "gt_u256_pair": "7462c70870313f85",
    "ge_u256_pair": "691f590da7d9fb73",
    "checked_sum_u128": "166dbe580c5cdd7a",
    "contains_zero_u128": "bfb0865287ed02d7",
    "le_u256_pair": "dc16b0420fc13fd2",
    "add_u128_wide": "efb70dc48d737233",
    "u256_pair_gt": "80ba2cb0b66ea32a",
    "u256_pair_le": "dc16b0420fc13fd2",
    "u128_add_wide": "efb70dc48d737233",
    "checked_sum_fixed_costs_u128": "baaa83721bc5fa90",
}
EXPECTED_LOGIC_DIGESTS: dict[str, str] = {
    "kernel_a_fixed_point_guards.rs::pow2_63": "9bf2f6911fafe227",
    "kernel_a_fixed_point_guards.rs::pow2_64": "446fa28ffee0628b",
    "kernel_a_fixed_point_guards.rs::pow2_128": "84697a5f7c1d0aa3",
    "kernel_a_fixed_point_guards.rs::u256_pair_val": "bcfe88487e73958d",
    "kernel_a_fixed_point_guards.rs::mul_div_bounds": "c37fcab36f3a6409",
    "kernel_b_allocation_nav.rs::sum_seq": "e92540f4c91964a6",
    "kernel_b_allocation_nav.rs::held_nav_spec": "e25e20ac6a15fda3",
    "kernel_b_allocation_nav.rs::all_children_meet_min": "b7038ead9426ae72",
    "kernel_b_allocation_nav.rs::is_nonzero_commitment": "1f49153a289d1af2",
    "kernel_b_allocation_nav.rs::checkpoint_preserved": "724700710b9db872",
    "kernel_c_schedule_approval.rs::edges_strictly_ranked": "72dfbbd11097f7b8",
    "kernel_c_schedule_approval.rs::approval_authorized_spec": "a5cffdf757bf6e5b",
    "kernel_d_policy_math.rs::sum_seq": "f2cca13592002483",
    "kernel_d_policy_math.rs::all_positive": "762f823efd4997f8",
    "kernel_d_policy_math.rs::is_floor_share": "81a225c0155626e8",
    "kernel_e_protection_math.rs::fixed_cost_sum": "2b515178d04bbd99",
    "kernel_e_protection_math.rs::delta_loss_spec": "e26a591edb06b046",
    "kernel_e_protection_math.rs::i1_holds_spec": "183cf408e4c2e2dd",
    "kernel_e_protection_math.rs::i2_std_spec": "b1f81abf11ba3eaf",
    "kernel_e_protection_math.rs::i2_cat_active_spec": "fa3c73914d879ca2",
    "kernel_e_protection_math.rs::i2_holds_spec": "5d33711b7979c819",
    "kernel_e_protection_math.rs::inputs_bps_ok": "f2c0d89763f295fc",
    "kernel_e_protection_math.rs::tier_feasible_spec": "da0ab1345aab9aea",
}


FnItem = namedtuple("FnItem", ("name", "is_pub", "is_const", "params", "ret", "body"))


_STRIP_SCAN_RE = re.compile(r'"(?:\\[\s\S]|[^"\\])*(?:"|\\?\Z)|//[^\n]*|/\*')
_STRIP_LINE_ONLY_RE = re.compile(r"//[^\n]*")
_BLOCK_COMMENT_RE = re.compile(r"/\*|\*/")
_CFG_TEST_CANDIDATE_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
_ATTR_NAME_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?:$|\(|=)")
_WS_SKIP_RE = re.compile(r"\s*")
_IDENT_AT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NEXT_TOK_RE = re.compile(r'\s*([A-Za-z_][A-Za-z0-9_]*|"(?:\\[\s\S]|[^"\\])*"|\'(?:\\.|[^\'\\])\'|\S)')
_ITEM_DELIM_RE = re.compile(r"[()\[\]{};]")
_REDIRECTING_MACRO_RE = re.compile(r"(cfg|include)\s*!")
_BODY_TOKEN_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*|0x[0-9a-fA-F_]+|[0-9][0-9_]*(?:u8|u16|u32|u64|u128|usize)?|<<=|>>=|\+=|-=|==|!=|<=|>=|&&|\|\||::|->|<<|>>|[^\s]"
)
_UPPER_IDENT_RE = re.compile(r"[A-Z][A-Za-z0-9_]*")
_FN_RAW_RE = re.compile(r"fn\s+([A-Za-z0-9_]+)\s*\(")
_FN_PREFIX_RE = re.compile(r"(?:(?P<vis>pub(?:\([^)]*\))?)\s+)?(?P<const>const\s+)?\Z")
_FN_DEF_RAW_RE = re.compile(r"fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]")
_WORD_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
)
_IDENT_START_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"
)
_UPPER_START_CHARS: frozenset[str] = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_ITEM_DEF_KEYWORDS: tuple[str, ...] = (
    "fn", "enum", "struct", "union", "const", "static", "type", "trait", "mod",
)
_CONST_BPS_RE = re.compile(r"pub\s+const\s+BPS_DENOMINATOR\s*:\s*u32\s*=\s*10_000\s*;")
_KERNEL_E_CONST_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("BPS_SQUARED_DENOMINATOR", re.compile(r"pub\s+const\s+BPS_SQUARED_DENOMINATOR\s*:\s*u128\s*=\s*100_000_000\s*;")),
    ("TIER0_DEFAULT_SAFETY_MULT_BPS", re.compile(r"pub\s+const\s+TIER0_DEFAULT_SAFETY_MULT_BPS\s*:\s*u32\s*=\s*30_000\s*;")),
    ("TIER1_DEFAULT_SAFETY_MULT_BPS", re.compile(r"pub\s+const\s+TIER1_DEFAULT_SAFETY_MULT_BPS\s*:\s*u32\s*=\s*15_000\s*;")),
    ("TIER2_DEFAULT_SAFETY_MULT_BPS", re.compile(r"pub\s+const\s+TIER2_DEFAULT_SAFETY_MULT_BPS\s*:\s*u32\s*=\s*11_500\s*;")),
)
_FORBIDDEN_CHECKS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("trusted", re.compile(r"#\s*!?\s*\[\s*(?:[A-Za-z_][A-Za-z0-9_]*::)*trusted\b"), "forbidden `#[trusted]` escape"),
    (
        "cfg",
        re.compile(r"#\s*!?\s*\[\s*(?:[A-Za-z_][A-Za-z0-9_]*::)*cfg(?:_attr)?\b"),
        "forbidden conditional-compilation `#[cfg]` / `#[cfg_attr]` attribute",
    ),
    ("open", re.compile(r"#\s*\[\s*open\b"), "deprecated `#[open]` attribute (use `#[logic(open)]` for creusot-contracts 0.8.0)"),
    ("predicate", re.compile(r"#\s*\[\s*predicate\b"), "deprecated `#[predicate]` attribute (use `#[logic(open)]` for creusot-contracts 0.8.0)"),
    ("unsafe", re.compile(r"\bunsafe\b"), "forbidden `unsafe` block/fn"),
    ("unwrap", re.compile(r"\.unwrap\s*\("), "forbidden `.unwrap()`"),
    ("expect", re.compile(r"\.expect\s*\("), "forbidden `.expect()`"),
    ("panic!", re.compile(r"\bpanic!\s*\("), "forbidden `panic!`"),
)


def _scan_string_end(src: str, quote_pos: int) -> int:
    """Return index immediately after closing `"` of string starting at `quote_pos`, or `-1`."""
    find = src.find
    n = len(src)
    q = quote_pos + 1
    while q < n:
        nxt = find('"', q)
        if nxt == -1:
            return -1
        bs = nxt - 1
        while bs >= q and src[bs] == "\\":
            bs -= 1
        if (nxt - 1 - bs) & 1 == 0:
            return nxt + 1
        q = nxt + 1
    return -1


@functools.lru_cache(maxsize=256)
def _mask_str_char(src: str) -> str:
    """Replace valid string and char literals with equal-length spaces, preserving offsets."""
    find = src.find
    q_pos = find('"')
    c_pos = find("'")
    if q_pos == -1 and c_pos == -1:
        return src
    n = len(src)
    out: list[str] = []
    append = out.append
    last = 0
    while q_pos != -1 or c_pos != -1:
        if c_pos == -1 or (q_pos != -1 and q_pos < c_pos):
            end = _scan_string_end(src, q_pos)
            if end != -1:
                append(src[last:q_pos])
                append(" " * (end - q_pos))
                last = end
                q_pos = find('"', end)
                if c_pos != -1 and c_pos < end:
                    c_pos = find("'", end)
            else:
                q_pos = -1
        else:
            end = -1
            if c_pos + 2 < n:
                c1 = src[c_pos + 1]
                if c1 == "\\":
                    if c_pos + 3 < n and src[c_pos + 2] != "\n" and src[c_pos + 3] == "'":
                        end = c_pos + 4
                elif c1 != "'" and src[c_pos + 2] == "'":
                    end = c_pos + 3
            if end != -1:
                append(src[last:c_pos])
                append(" " * (end - c_pos))
                last = end
                c_pos = find("'", end)
                if q_pos != -1 and q_pos < end:
                    q_pos = find('"', end)
            else:
                c_pos = find("'", c_pos + 1)
    if last == 0:
        return src
    append(src[last:])
    return "".join(out)


def _find_matching_char(s: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Find the index of the `close_ch` matching `s[open_idx] == open_ch` via C `str.find`."""
    find = s.find
    pos = open_idx + 1
    next_close = find(close_ch, pos)
    if next_close == -1:
        return -1
    next_open = find(open_ch, pos, next_close)
    if next_open == -1:
        return next_close
    depth = 1
    n = len(s)
    while True:
        if next_open < next_close:
            depth += 1
            pos = next_open + 1
            next_open = find(open_ch, pos)
            if next_open == -1:
                next_open = n
        else:
            depth -= 1
            if depth == 0:
                return next_close
            pos = next_close + 1
            next_close = find(close_ch, pos)
            if next_close == -1:
                return -1


@functools.lru_cache(maxsize=256)
def strip_comments(src: str) -> str:
    """Remove // and /* */ comments while preserving newlines."""
    if "//" not in src and "/*" not in src:
        return src
    if "/*" not in src:
        if '"' not in src:
            return _STRIP_LINE_ONLY_RE.sub(" ", src)
        out_line: list[str] = []
        append = out_line.append
        find = src.find
        rfind = src.rfind
        sub_line = _STRIP_LINE_ONLY_RE.sub
        n = len(src)
        seg_start = 0
        scan = 0
        while scan < n:
            q = find('"', scan)
            if q == -1:
                break
            nl_before = rfind("\n", seg_start, q)
            line_start = nl_before + 1 if nl_before != -1 else seg_start
            if find("//", line_start, q) != -1:
                # This `"` lies inside a `//` line comment; skip past the line end.
                nl_after = find("\n", q + 1)
                scan = nl_after + 1 if nl_after != -1 else n
                continue
            # Real string literal starting at `q`: strip all line comments in `src[seg_start:q]` in C.
            chunk = src[seg_start:q]
            append(sub_line(" ", chunk) if "//" in chunk else chunk)
            end_q = _scan_string_end(src, q)
            if end_q == -1:
                end_q = n
            append(src[q:end_q])
            seg_start = end_q
            scan = end_q
        if seg_start == 0:
            return sub_line(" ", src)
        tail = src[seg_start:]
        if tail:
            append(sub_line(" ", tail) if "//" in tail else tail)
        return "".join(out_line)
    out: list[str] = []
    last = 0
    pos = 0
    n = len(src)
    while pos < n:
        m = _STRIP_SCAN_RE.search(src, pos)
        if m is None:
            break
        tok = m.group()
        if tok[0] == '"':
            pos = m.end()
            continue
        out.append(src[last : m.start()])
        if tok[1] == "/":
            out.append(" ")
            pos = m.end()
            last = pos
            continue
        out.append(" ")
        depth = 1
        cstart = m.end()
        cpos = cstart
        while depth > 0:
            bm = _BLOCK_COMMENT_RE.search(src, cpos)
            if bm is None:
                cpos = n
                break
            if bm.group() == "/*":
                depth += 1
            else:
                depth -= 1
            cpos = bm.end()
        nl = src.count("\n", cstart, cpos)
        if nl:
            out.append("\n" * nl)
        out.append(" ")
        pos = cpos
        last = cpos
    if last == 0:
        return src
    out.append(src[last:])
    return "".join(out)


CFG_TEST_ATTR: tuple[str, ...] = ("#", "[", "cfg", "(", "test", ")", "]")
_CFG_TEST_HEAD_RE = re.compile(
    r"\s*(?:pub\s+)?(?:mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*([\{;])|extern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)\s*;)"
)


@functools.lru_cache(maxsize=256)
def _cfg_test_items(cleaned: str) -> tuple[tuple[tuple[int, int], ...], tuple[str, ...]]:
    """Character spans of the items `#[cfg(test)]` gates in comment-stripped `cleaned`, found on
    string-aware tokens (a brace inside a string or char literal neither opens nor closes the
    module). Only `mod <name> { ... }`, `mod <name>;` and `extern crate <name>;` may be gated;
    anything else is reported, so test-only code cannot stand in for compiled code."""
    if "cfg" not in cleaned or "test" not in cleaned:
        return ((), ())
    m0 = _CFG_TEST_CANDIDATE_RE.search(cleaned)
    if m0 is None:
        return ((), ())
    masked = _mask_str_char(cleaned)
    spans: list[tuple[int, int]] = []
    errors: list[str] = []
    pos = m0.start()
    n = len(cleaned)
    while pos < n:
        m = _CFG_TEST_CANDIDATE_RE.search(masked, pos)
        if m is None:
            break
        attr_start = m.start()
        attr_end = m.end()
        hm = _CFG_TEST_HEAD_RE.match(masked, attr_end)
        if hm is None:
            line = cleaned.count("\n", 0, attr_start) + 1
            head: list[str] = []
            for tm in FILE_TOKEN_RE.finditer(cleaned, attr_end):
                head.append(tm.group())
                if len(head) == 4:
                    break
            if head[:1] == ["pub"]:
                head = head[1:]
            what = (
                "an unterminated module"
                if head[:1] == ["mod"] and head[2:3] == ["{"]
                else "something other than a test module or `extern crate`"
            )
            errors.append(f"line {line}: `#[cfg(test)]` gates {what}")
            pos = attr_end
            continue
        if hm.group(2) == "{":
            close = _find_matching_char(masked, hm.end() - 1, "{", "}")
            if close == -1:
                line = cleaned.count("\n", 0, attr_start) + 1
                errors.append(f"line {line}: `#[cfg(test)]` gates an unterminated module")
                pos = attr_end
                continue
            end_pos = close + 1
            spans.append((attr_start, end_pos))
            pos = end_pos
        else:
            spans.append((attr_start, hm.end()))
            pos = hm.end()
    return (tuple(spans), tuple(errors))


@functools.lru_cache(maxsize=256)
def strip_cfg_tests(src: str) -> str:
    """`src` without comments and without its `#[cfg(test)]` modules (and `extern crate`), line
    numbers kept. Everything else stays, including code after a test module."""
    cleaned = strip_comments(src)
    spans, _ = _cfg_test_items(cleaned)
    if not spans:
        return cleaned
    out: list[str] = []
    last = 0
    for start, end in spans:
        out.append(cleaned[last:start])
        out.append("\n" * cleaned.count("\n", start, end))
        last = end
    out.append(cleaned[last:])
    return "".join(out)


# Strict explicit allowlist of proof/lint-only attributes permitted to be stripped
# during function-body parity comparison. Conditional compilation (`cfg`, `cfg_attr`),
# `trusted`, and all other non-allowlisted attributes are NEVER stripped and fail closed!
ALLOWLISTED_BODY_ATTRS: frozenset[str] = frozenset(
    {
        "requires",
        "ensures",
        "invariant",
        "variant",
        "logic",
        "predicate",
        "pure",
        "open",
        "terminates",
        "check",
        "ghost",
        "allow",
        "expect",
        "inline",
        "must_use",
        "doc",
    }
)


def strip_allowlisted_body_attributes(src: str) -> tuple[str, list[str]]:
    """Strip ONLY explicitly allowlisted proof/lint outer `#[...]` attributes (strictly
    `#[` with zero intervening whitespace, and bare identifier followed after optional
    whitespace ONLY by end-of-attribute `]`, `(`, or `=` — NEVER `:`/`::`).
    Any other attribute (including `#[cfg(...)]`, `#[cfg_attr(...)]`, inner `#![...]`,
    whitespace-spaced `# [...]`, path-qualified `#[allow :: ...]`, or `#[trusted]`)
    is preserved verbatim AND reported as a disallowed attribute error."""
    pos = src.find("#")
    if pos == -1:
        return (src, [])
    out: list[str] = []
    disallowed: list[str] = []
    last = 0
    n = len(src)
    find = src.find
    ws_match = _WS_SKIP_RE.match
    while pos != -1:
        k = ws_match(src, pos + 1).end()
        is_inner = False
        if k < n and src[k] == "!":
            is_inner = True
            k = ws_match(src, k + 1).end()
        if k < n and src[k] == "[":
            close = _find_matching_char(src, k, "[", "]")
            j = close + 1 if close != -1 else n
            is_adjacent_outer = (not is_inner) and (k == pos + 1)
            inner = src[k + 1 : j - 1].strip()
            m = _ATTR_NAME_RE.match(inner)
            attr_name_str = m.group(1) if m else None
            if (
                is_adjacent_outer
                and attr_name_str is not None
                and attr_name_str in ALLOWLISTED_BODY_ATTRS
            ):
                out.append(src[last:pos])
                last = j
                pos = find("#", j)
                continue
            disallowed.append(src[pos:j])
            pos = find("#", j)
            continue
        pos = find("#", pos + 1)
    if last == 0:
        return (src, disallowed)
    out.append(src[last:])
    return ("".join(out), disallowed)


@functools.lru_cache(maxsize=512)
def norm_ws(text: str) -> str:
    text = " ".join(text.split())
    if text.endswith(","):
        text = text[:-1].rstrip()
    if "," in text:
        text = text.replace(" ,", ",").replace(",", ", ").replace(",  ", ", ")
    if ":" in text:
        text = text.replace(" :", ":").replace(":", ": ").replace(":  ", ": ")
    if "& " in text:
        text = text.replace("& ", "&")
    return text


def tokenize_rust_body(body: str) -> tuple[list[str], list[str]]:
    """Strip ONLY allowlisted proof/lint attributes & whitespace, returning
    `(tokens, disallowed_attrs)`."""
    stripped, disallowed = strip_allowlisted_body_attributes(body)
    tokens = _BODY_TOKEN_RE.findall(stripped)
    return (tokens, disallowed)


def find_matching_delim(tokens: Sequence[str], open_idx: int, open_tok: str, close_tok: str) -> int:
    n = len(tokens)
    if open_idx >= n or tokens[open_idx] != open_tok:
        return -1
    idx = tokens.index
    pos = open_idx + 1
    try:
        next_close = idx(close_tok, pos)
    except ValueError:
        return -1
    try:
        next_open = idx(open_tok, pos, next_close)
    except ValueError:
        return next_close
    depth = 1
    while True:
        if next_open < next_close:
            depth += 1
            pos = next_open + 1
            try:
                next_open = idx(open_tok, pos)
            except ValueError:
                next_open = n
        else:
            depth -= 1
            if depth == 0:
                return next_close
            pos = next_close + 1
            try:
                next_close = idx(close_tok, pos)
            except ValueError:
                return -1


def is_valid_oob_fallback(else_tokens: list[str]) -> bool:
    """Verify the unreachable `else` block of `let Some(x) = slice.get(i) else { ... };`
    contains ONLY a pure early-return fallback (`return false;` or
    `return Err(KernelMathError::<Variant>);`) — never hidden logic or side effects."""
    if else_tokens == ["return", "false", ";"]:
        return True
    if (
        len(else_tokens) == 7
        and else_tokens[:5] == ["return", "Err", "(", "KernelMathError", "::"]
        and _UPPER_IDENT_RE.fullmatch(else_tokens[5])
        and else_tokens[6] == ")"
    ):
        return True
    if (
        len(else_tokens) == 8
        and else_tokens[:5] == ["return", "Err", "(", "KernelMathError", "::"]
        and _UPPER_IDENT_RE.fullmatch(else_tokens[5])
        and else_tokens[6:] == [")", ";"]
    ):
        return True
    return False


def parse_let_some_get(
    tokens: list[str], pos: int, idx_var: str
) -> tuple[list[str], str, str, int] | None:
    """Parse exact `let Some(<pat>) = <slice>.get[_mut](<idx_var>) else { <fallback> };`
    returning `(pat_tokens, slice_name, get_method, next_pos)` or None."""
    n = len(tokens)
    if pos + 4 >= n or tokens[pos] != "let" or tokens[pos + 1] != "Some" or tokens[pos + 2] != "(":
        return None
    pat_close = find_matching_delim(tokens, pos + 2, "(", ")")
    if pat_close == -1:
        return None
    pat_tokens = tokens[pos + 3 : pat_close]
    cur = pat_close + 1
    # Expect: = <slice> . get|get_mut ( <idx_var> ) else { ... } ;
    if cur + 8 >= n:
        return None
    if tokens[cur] != "=":
        return None
    slice_name = tokens[cur + 1]
    if tokens[cur + 2] != "." or tokens[cur + 3] not in ("get", "get_mut"):
        return None
    get_method = tokens[cur + 3]
    if tokens[cur + 4 : cur + 8] != ["(", idx_var, ")", "else"] or tokens[cur + 8] != "{":
        return None
    else_close = find_matching_delim(tokens, cur + 8, "{", "}")
    if else_close == -1 or else_close + 1 >= n or tokens[else_close + 1] != ";":
        return None
    else_tokens = tokens[cur + 9 : else_close]
    if not is_valid_oob_fallback(else_tokens):
        return None
    return (pat_tokens, slice_name, get_method, else_close + 2)


def canonicalize_slice_loops(tokens: list[str]) -> list[str]:
    """Canonicalize ONLY the exact slice-iteration loop headers between production `for`
    loops and Creusot indexed `while` loops so the entire function body can be compared
    for 100% EXACT token-stream equality:

      Single-slice:
        `for <pat> in <slice> { <body> }`
        <->
        `let mut <idx>: usize = 0; while <idx> < <slice>.len() {
             let Some(<pat>) = <slice>.get(<idx>) else { <oob_return> };
             <body>
             <idx> += 1;
         }`
        => `CANON_LOOP_EACH ( <pat> ; <slice> ) { <body> }`

      Zipped 2-slice:
        `for (<pat1>, <pat2>) in <s1>.iter().zip(<s2>.iter[_mut]()) { <body> }`
        <->
        `let mut <idx>: usize = 0; while <idx> < <s1>.len() {
             let Some(<pat1>) = <s1>.get(<idx>) else { <oob_return> };
             let Some(<pat2>) = <s2>.get[_mut](<idx>) else { <oob_return> };
             <body>
             <idx> += 1;
         }`
        => `CANON_LOOP_ZIP ( <pat1> ; <s1> ; <pat2> ; <s2> ; <mut_tag> ) { <body> }`
    """
    out: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        # Case A: Production `for ... in ... { <body> }`
        if tokens[i] == "for":
            in_idx = -1
            pdepth = 0
            for j in range(i + 1, n):
                if tokens[j] in ("(", "["):
                    pdepth += 1
                elif tokens[j] in (")", "]"):
                    pdepth -= 1
                elif tokens[j] == "in" and pdepth == 0:
                    in_idx = j
                    break
                elif tokens[j] == "{" and pdepth == 0:
                    break
            if in_idx != -1:
                brace_idx = -1
                pdepth = 0
                for j in range(in_idx + 1, n):
                    if tokens[j] in ("(", "["):
                        pdepth += 1
                    elif tokens[j] in (")", "]"):
                        pdepth -= 1
                    elif tokens[j] == "{" and pdepth == 0:
                        brace_idx = j
                        break
                if brace_idx != -1:
                    body_end = find_matching_delim(tokens, brace_idx, "{", "}")
                    if body_end != -1:
                        pat = tokens[i + 1 : in_idx]
                        iter_expr = tokens[in_idx + 1 : brace_idx]
                        inner = canonicalize_slice_loops(tokens[brace_idx + 1 : body_end])
                        # Single-slice `for <pat> in <slice> { ... }`
                        if len(iter_expr) == 1:
                            out.extend(
                                ["CANON_LOOP_EACH", "("]
                                + pat
                                + [";", iter_expr[0], ")", "{"]
                                + inner
                                + ["}"]
                            )
                            i = body_end + 1
                            continue
                        # Zipped 2-slice `for (<p1>, <p2>) in <s1>.iter().zip(<s2>.iter[_mut]())`
                        if (
                            len(iter_expr) == 14
                            and iter_expr[1:8] == [".", "iter", "(", ")", ".", "zip", "("]
                            and iter_expr[9] == "."
                            and iter_expr[10] in ("iter", "iter_mut")
                            and iter_expr[11:14] == ["(", ")", ")"]
                            and len(pat) >= 5
                            and pat[0] == "("
                            and pat[-1] == ")"
                        ):
                            # Split `( <p1> , <p2> )` at top-level comma
                            comma_idx = -1
                            d = 0
                            for k in range(1, len(pat) - 1):
                                if pat[k] == "(":
                                    d += 1
                                elif pat[k] == ")":
                                    d -= 1
                                elif pat[k] == "," and d == 0:
                                    comma_idx = k
                                    break
                            if comma_idx != -1:
                                p1 = pat[1:comma_idx]
                                p2 = pat[comma_idx + 1 : -1]
                                s1 = iter_expr[0]
                                s2 = iter_expr[8]
                                mut_tag = "MUT" if iter_expr[10] == "iter_mut" else "IMM"
                                out.extend(
                                    ["CANON_LOOP_ZIP", "("]
                                    + p1
                                    + [";", s1, ";"]
                                    + p2
                                    + [";", s2, ";", mut_tag, ")", "{"]
                                    + inner
                                    + ["}"]
                                )
                                i = body_end + 1
                                continue

        # Case B: Creusot indexed `let mut <idx>: usize = 0; while <idx> < <s1>.len() { ... }`
        if (
            i + 15 < n
            and tokens[i : i + 2] == ["let", "mut"]
            and tokens[i + 3 : i + 8] == [":", "usize", "=", "0", ";"]
            and tokens[i + 8] == "while"
            and tokens[i + 9] == tokens[i + 2]
            and tokens[i + 10] == "<"
            and tokens[i + 12 : i + 17] == [".", "len", "(", ")", "{"]
        ):
            idx_var = tokens[i + 2]
            s1 = tokens[i + 11]
            brace_idx = i + 16
            body_end = find_matching_delim(tokens, brace_idx, "{", "}")
            if body_end != -1:
                loop_body = tokens[brace_idx + 1 : body_end]
                # Require exact trailing `<idx_var> += 1 ;`
                if len(loop_body) >= 4 and loop_body[-4:] == [idx_var, "+=", "1", ";"]:
                    core = loop_body[:-4]
                    first = parse_let_some_get(core, 0, idx_var)
                    if first is not None:
                        p1, slice1, get1, pos1 = first
                        if slice1 == s1 and get1 == "get":
                            second = parse_let_some_get(core, pos1, idx_var)
                            if second is not None:
                                p2, slice2, get2, pos2 = second
                                mut_tag = "MUT" if get2 == "get_mut" else "IMM"
                                inner = canonicalize_slice_loops(core[pos2:])
                                out.extend(
                                    ["CANON_LOOP_ZIP", "("]
                                    + p1
                                    + [";", slice1, ";"]
                                    + p2
                                    + [";", slice2, ";", mut_tag, ")", "{"]
                                    + inner
                                    + ["}"]
                                )
                                i = body_end + 1
                                continue
                            inner = canonicalize_slice_loops(core[pos1:])
                            out.extend(
                                ["CANON_LOOP_EACH", "("]
                                + p1
                                + [";", slice1, ")", "{"]
                                + inner
                                + ["}"]
                            )
                            i = body_end + 1
                            continue

        out.append(tokens[i])
        i += 1
    return out


@functools.lru_cache(maxsize=512)
def compare_function_bodies(fn_name: str, prod_body: str, cre_body: str) -> str | None:
    """Return None if bodies match with 100% exact parity, else an error message."""
    if (
        fn_name not in SLICE_LOOP_FUNCTIONS
        and "#" not in prod_body
        and "#" not in cre_body
        and (prod_body == cre_body or prod_body.split() == cre_body.split())
    ):
        return None

    prod_tokens, prod_disallowed = tokenize_rust_body(prod_body)
    cre_tokens, cre_disallowed = tokenize_rust_body(cre_body)

    if prod_disallowed:
        return f"{fn_name}: disallowed non-allowlisted attribute(s) in production body: {prod_disallowed}"
    if cre_disallowed:
        return f"{fn_name}: disallowed non-allowlisted attribute(s) in Creusot body: {cre_disallowed}"

    if fn_name in SLICE_LOOP_FUNCTIONS:
        prod_cmp = canonicalize_slice_loops(prod_tokens)
        cre_cmp = canonicalize_slice_loops(cre_tokens)
        # Ensure canonicalization actually normalized at least one loop on BOTH sides
        if "CANON_LOOP_EACH" not in prod_cmp and "CANON_LOOP_ZIP" not in prod_cmp:
            return f"{fn_name}: production body failed to canonicalize slice loop"
        if "CANON_LOOP_EACH" not in cre_cmp and "CANON_LOOP_ZIP" not in cre_cmp:
            return f"{fn_name}: Creusot body failed to canonicalize indexed-while slice loop"
        # Ensure NO raw uncanonicalized `for` or `while` remains on either side!
        if "for" in prod_cmp or "while" in cre_cmp:
            return (
                f"{fn_name}: uncanonicalized loop remained after slice-loop canonicalization "
                f"(prod_has_for={'for' in prod_cmp}, creusot_has_while={'while' in cre_cmp})"
            )
        mode = "CANONICALIZED slice-loop"
    else:
        prod_cmp = prod_tokens
        cre_cmp = cre_tokens
        mode = "EXACT"

    if prod_cmp != cre_cmp:
        diff_idx = next(
            (i for i, (a, b) in enumerate(zip(prod_cmp, cre_cmp)) if a != b),
            min(len(prod_cmp), len(cre_cmp)),
        )
        return (
            f"{fn_name}: {mode} body/algorithm divergence at token #{diff_idx}:\n"
            f"  prod   : {' '.join(prod_cmp[max(0, diff_idx - 4):diff_idx + 8])}\n"
            f"  creusot: {' '.join(cre_cmp[max(0, diff_idx - 4):diff_idx + 8])}"
        )
    return None


_ALL_EXPECTED_FNS: dict[str, tuple[str, str]] = {
    **EXPECTED_PUBLIC_FUNCTIONS,
    **EXPECTED_INTERNAL_FUNCTIONS,
}
_ALL_EXPECTED_FN_NAMES: frozenset[str] = frozenset(_ALL_EXPECTED_FNS)


@functools.lru_cache(maxsize=256)
def _extract_all_fns_cleaned(cleaned: str) -> Mapping[str, FnItem]:
    fns: dict[str, FnItem] = {}
    expected = _ALL_EXPECTED_FN_NAMES
    word_chars = _WORD_CHARS
    prefix_search = _FN_PREFIX_RE.search
    find = cleaned.find
    for m in _FN_RAW_RE.finditer(cleaned):
        start = m.start()
        if start > 0 and cleaned[start - 1] in word_chars:
            continue
        name = m.group(1)
        if name not in expected:
            continue
        pm = prefix_search(cleaned, max(0, start - 64), start)
        vis = pm.group("vis") or "" if pm else ""
        is_pub = vis == "pub"
        is_const = bool(pm.group("const")) if pm else False
        open_paren = m.end() - 1
        close_paren = _find_matching_char(cleaned, open_paren, "(", ")")
        if close_paren == -1:
            continue
        brace_idx = find("{", close_paren + 1)
        if brace_idx == -1:
            continue
        body_end = _find_matching_char(cleaned, brace_idx, "{", "}")
        if body_end == -1:
            continue
        params = norm_ws(cleaned[open_paren + 1 : close_paren])
        ret_raw = cleaned[close_paren + 1 : brace_idx].strip()
        ret = norm_ws(ret_raw[2:]) if ret_raw.startswith("->") else "()"
        body = cleaned[brace_idx + 1 : body_end]

        fns[name] = FnItem(
            name=name,
            is_pub=is_pub,
            is_const=is_const,
            params=params,
            ret=ret,
            body=body,
        )
    return MappingProxyType(fns)


def extract_all_fns(src: str) -> Mapping[str, FnItem]:
    return _extract_all_fns_cleaned(strip_cfg_tests(src))


def _parse_enum_variants_body(body: str) -> tuple[str, ...]:
    if "{" not in body and "(" not in body and "[" not in body:
        return tuple(norm_ws(part) for part in body.split(",") if norm_ws(part))
    variants: list[str] = []
    depth = 0
    seg_start = 0
    for idx_ch, ch in enumerate(body):
        if ch in "{([":
            depth += 1
        elif ch in "})]":
            depth -= 1
        elif ch == "," and depth == 0:
            item = norm_ws(body[seg_start:idx_ch])
            if item:
                variants.append(item)
            seg_start = idx_ch + 1
    tail = norm_ws(body[seg_start:])
    if tail:
        variants.append(tail)
    return tuple(variants)


def extract_enum_variants(src: str, enum_name: str) -> list[str]:
    return list(_build_module_table_cleaned("", strip_cfg_tests(src)).enums.get(enum_name, ()))


def extract_struct_fields(src: str, struct_name: str) -> list[str]:
    return list(_build_module_table_cleaned("", strip_cfg_tests(src)).structs.get(struct_name, ()))


# ---------------------------------------------------------------------------------------------
# Structural item model: top-level items, imports, name bindings, contracts and loop attributes.
# ---------------------------------------------------------------------------------------------

FILE_TOKEN_RE = re.compile(
    r'"(?:\\[\s\S]|[^"\\])*"'
    r"|'(?:\\.|[^'\\])'"
    r"|[A-Za-z_][A-Za-z0-9_]*"
    r"|0x[0-9a-fA-F_]+|[0-9][0-9_]*(?:u8|u16|u32|u64|u128|usize)?"
    r"|<<=|>>=|\+=|-=|==|!=|<=|>=|&&|\|\||::|->|<<|>>|[^\s]"
)

RUST_KEYWORDS: frozenset[str] = frozenset(
    {
        "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
        "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move",
        "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait",
        "true", "type", "unsafe", "use", "where", "while",
    }
)
# Names a mirrored body may take from the language rather than from the crate. No item or import
# in a kernel or mirror file may shadow them.
STD_NAMES: frozenset[str] = frozenset(
    {
        "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
        "bool", "char", "str", "Option", "Some", "None", "Result", "Ok", "Err",
    }
)
EXPECTED_CONSTS: dict[str, tuple[str, str]] = {
    "BPS_DENOMINATOR": ("fixed_point.rs", "kernel_a_fixed_point_guards.rs"),
    "BPS_SQUARED_DENOMINATOR": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "TIER0_DEFAULT_SAFETY_MULT_BPS": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "TIER1_DEFAULT_SAFETY_MULT_BPS": ("protection_math.rs", "kernel_e_protection_math.rs"),
    "TIER2_DEFAULT_SAFETY_MULT_BPS": ("protection_math.rs", "kernel_e_protection_math.rs"),
}
# The only glob import a file may carry; a crate-internal glob could supply a stub silently.
ALLOWED_GLOB_IMPORTS: frozenset[str] = frozenset({"creusot_contracts::prelude"})
# Top-level item kinds a mirror kernel file may hold. `impl`/`trait` could redefine operators or
# methods the bodies use, `mod` could hide a second definition, `macro_rules!` could shadow
# `pearlite!`.
MIRROR_ITEM_KINDS: frozenset[str] = frozenset({"use", "fn", "enum", "struct", "const"})

# Preconditions the mirror may assume, per function. Production functions are total, so a
# mirrored function may assume one only if production keeps it private and every in-crate call
# site establishes it (Creusot proves those call sites). Anything else, `#[requires(false)]`
# included, is drift.
EXPECTED_REQUIRES: dict[str, list[str]] = {
    "div_u256_by_u128_unchecked_bounds": ["d@ > 0", "hi@ < d@"],
    "div_step_knuth": [
        "d1@ >= pow2_63() && d1@ < pow2_64()",
        "d0@ < pow2_64()",
        "u_lo@ < pow2_64()",
        "u_hi@ < d1@ * pow2_64() + d0@",
    ],
}


_ALL_EXPECTED_TYPES: dict[str, tuple[str, str]] = {
    **EXPECTED_ENUMS,
    **EXPECTED_STRUCTS,
    **EXPECTED_CONSTS,
}
_ALL_EXPECTED_ITEMS_SORTED: tuple[tuple[str, tuple[str, str]], ...] = tuple(
    sorted({**_ALL_EXPECTED_FNS, **_ALL_EXPECTED_TYPES}.items())
)
_ALL_EXPECTED_ITEM_NAMES_SET: frozenset[str] = frozenset(
    name for name, _ in _ALL_EXPECTED_ITEMS_SORTED
)


def _build_expected_names_by_side_file(side: int) -> dict[str, frozenset[str]]:
    by_file: dict[str, set[str]] = {}
    for item_name, item_files in _ALL_EXPECTED_ITEMS_SORTED:
        by_file.setdefault(item_files[side], set()).add(item_name)
    return {k: frozenset(v) for k, v in by_file.items()}


_EXPECTED_ITEM_NAMES_BY_SIDE_FILE: tuple[dict[str, frozenset[str]], dict[str, frozenset[str]]] = (
    _build_expected_names_by_side_file(0),
    _build_expected_names_by_side_file(1),
)
_FILE_TOKEN_FAST_RE = re.compile(
    r"[ \t\n\r]*+("
    r"[A-Za-z_]\w*+"
    r"|[(){}\[\],;.]"
    r"|[0-9](?:x[0-9a-fA-F_]++|[0-9_]*+(?:u(?:8|16|32|64|128|size))?)"
    r'|"(?:\\[\s\S]|[^"\\]++)*+"'
    r"|'(?:\\.|[^'\\])'"
    r"|<<=|>>=|\+=|-=|==|!=|<=|>=|&&|\|\||::|->|<<|>>|\S)",
    re.ASCII,
)
_FILE_TOKEN_NOQ_RE = re.compile(
    r"[ \t\n\r]*+("
    r"[A-Za-z_]\w*+"
    r"|[(){}\[\],;.]"
    r"|[0-9](?:x[0-9a-fA-F_]++|[0-9_]*+(?:u(?:8|16|32|64|128|size))?)"
    r"|<<=|>>=|\+=|-=|==|!=|<=|>=|&&|\|\||::|->|<<|>>|\S)",
    re.ASCII,
)


@functools.lru_cache(maxsize=1024)
def _tokenize_slice(text: str) -> tuple[str, ...]:
    s = text.rstrip()
    if not s:
        return ()
    if '"' not in s and "'" not in s:
        return tuple(_FILE_TOKEN_NOQ_RE.findall(s))
    return tuple(_FILE_TOKEN_FAST_RE.findall(s))


Item = namedtuple("Item", ("kind", "name", "vis", "attrs", "tokens", "body"))
Binding = namedtuple("Binding", ("scope", "name", "kind"))


class _SymTable:
    __slots__ = ("item_kinds", "imports", "file_names")

    def __init__(
        self,
        item_kinds: dict[str, str],
        imports: dict[str, tuple[str, ...]],
        file_names: frozenset[str],
    ) -> None:
        self.item_kinds = item_kinds
        self.imports = imports
        self.file_names = file_names


class ModuleTable:
    __slots__ = (
        "file", "items", "imports", "globs", "all_items", "errors",
        "item_kinds", "top_fns", "logic_fns", "file_names", "symbol_sig",
        "fn_items", "enums", "structs",
    )

    def __init__(
        self,
        file: str,
        items: dict[str, list[Item]],
        imports: dict[str, list[str]],
        globs: list[list[str]],
        all_items: list[Item],
        errors: list[str],
    ) -> None:
        self.file = file
        self.items = items
        self.imports = imports
        self.globs = globs
        self.all_items = all_items
        self.errors = errors
        self.item_kinds: dict[str, str] = {}
        self.top_fns: dict[str, Item] = {}
        self.logic_fns: tuple[Item, ...] = ()
        self.file_names: frozenset[str] = frozenset()
        self.symbol_sig: tuple[
            tuple[tuple[str, str], ...], tuple[tuple[str, tuple[str, ...]], ...]
        ] = ((), ())
        self.fn_items: Mapping[str, FnItem] = MappingProxyType({})
        self.enums: Mapping[str, tuple[str, ...]] = MappingProxyType({})
        self.structs: Mapping[str, tuple[str, ...]] = MappingProxyType({})


@functools.lru_cache(maxsize=256)
def _tokenize_cleaned(cleaned: str) -> tuple[str, ...]:
    return _tokenize_slice(cleaned)


def tokenize_file(src: str) -> tuple[str, ...]:
    return _tokenize_cleaned(strip_cfg_tests(src))


def is_ident(tok: str) -> bool:
    return tok.isascii() and tok.isidentifier()


def _find_item_end_masked(masked: str, start: int, stop_at_brace: bool) -> tuple[int, int]:
    """Return `(open_brace_idx, end_idx)` for the item starting at `start` in string-masked text."""
    find = masked.find
    count = masked.count
    if not stop_at_brace:
        semi = find(";", start)
        if semi == -1:
            return (-1, -1)
        if (
            count("(", start, semi) == count(")", start, semi)
            and count("[", start, semi) == count("]", start, semi)
            and count("{", start, semi) == count("}", start, semi)
        ):
            return (-1, semi)
    else:
        first_brace = find("{", start)
        first_semi = find(";", start)
        if first_semi != -1 and (first_brace == -1 or first_semi < first_brace):
            if (
                count("(", start, first_semi) == count(")", start, first_semi)
                and count("[", start, first_semi) == count("]", start, first_semi)
            ):
                return (-1, first_semi)
        elif first_brace != -1:
            if (
                count("(", start, first_brace) == count(")", start, first_brace)
                and count("[", start, first_brace) == count("]", start, first_brace)
            ):
                return (first_brace, _find_matching_char(masked, first_brace, "{", "}"))
        elif first_semi == -1:
            return (-1, -1)

    depth = 0
    for dm in _ITEM_DELIM_RE.finditer(masked, start):
        ch = dm.group()
        if ch in ("(", "["):
            depth += 1
        elif ch in (")", "]"):
            depth -= 1
        elif ch == "{":
            if depth == 0 and stop_at_brace:
                bpos = dm.start()
                return (bpos, _find_matching_char(masked, bpos, "{", "}"))
            depth += 1
        elif ch == "}":
            depth -= 1
        elif ch == ";" and depth == 0:
            return (-1, dm.start())
    return (-1, -1)


def _parse_items_cleaned(
    cleaned: str, parse_all_attrs: bool = True
) -> tuple[
    list[Item],
    list[str],
    dict[str, FnItem],
    dict[str, tuple[str, ...]],
    dict[str, tuple[str, ...]],
    bool,
]:
    """Single-pass string-level top-level item parser over comment/cfg-test-stripped source.
    Extracts top-level items, mirrored `FnItem` signatures/bodies, and expected enum/struct
    definitions in one pass while skipping non-mirrored item bodies via C `str.find`."""
    masked = _mask_str_char(cleaned)
    items: list[Item] = []
    errors: list[str] = []
    fn_items: dict[str, FnItem] = {}
    enums: dict[str, tuple[str, ...]] = {}
    structs: dict[str, tuple[str, ...]] = {}
    has_inline_mod = False
    n = len(cleaned)
    next_tok = _NEXT_TOK_RE.match
    ws_match = _WS_SKIP_RE.match
    ident_match = _IDENT_AT_RE.match
    expected_fn_names = _ALL_EXPECTED_FN_NAMES
    expected_item_names = _ALL_EXPECTED_ITEM_NAMES_SET
    find = cleaned.find
    pos = ws_match(cleaned, 0).end()
    while pos < n:
        raw_attrs: list[str] = []
        while pos < n and cleaned[pos] == "#":
            m_after = next_tok(cleaned, pos + 1)
            if m_after is None:
                break
            t_after = m_after.group(1)
            inner = t_after == "!"
            if inner:
                m_br = next_tok(cleaned, m_after.end())
                if m_br is None or m_br.group(1) != "[":
                    break
                cur = m_br.start(1)
            elif t_after == "[":
                cur = m_after.start(1)
            else:
                break
            close = _find_matching_char(masked, cur, "[", "]")
            if close == -1:
                errors.append("unbalanced attribute")
                return (items, errors, fn_items, enums, structs, has_inline_mod)
            attr_raw = cleaned[cur + 1 : close]
            if inner:
                items.append(Item("inner_attr", "", "", (_tokenize_slice(attr_raw),), (), ()))
            else:
                raw_attrs.append(attr_raw)
            pos = ws_match(cleaned, close + 1).end()
        if pos >= n:
            if raw_attrs:
                errors.append("attributes at end of file")
            break
        start = pos
        m = next_tok(cleaned, pos)
        if m is None:
            break
        tok = m.group(1)
        pos = m.start(1)
        nxt_pos = ws_match(cleaned, m.end()).end()
        vis = ""
        if tok == "pub":
            vis = "pub"
            pos = nxt_pos
            if pos < n and cleaned[pos] == "(":
                close = _find_matching_char(masked, pos, "(", ")")
                if close == -1:
                    vis = "pub(" + " ".join(_tokenize_slice(cleaned[pos + 1 :])) + ")"
                    pos = n
                else:
                    vis = "pub(" + " ".join(_tokenize_slice(cleaned[pos + 1 : close])) + ")"
                    pos = ws_match(cleaned, close + 1).end()
            m = next_tok(cleaned, pos) if pos < n else None
            tok = m.group(1) if m is not None else ""
            pos = m.start(1) if m is not None else n
            nxt_pos = ws_match(cleaned, m.end()).end() if m is not None else n
        is_const = False
        while tok in ("const", "async", "unsafe") and nxt_pos < n:
            m2 = next_tok(cleaned, nxt_pos)
            if m2 is None:
                break
            t2 = m2.group(1)
            if t2 not in ("fn", "async", "unsafe"):
                break
            if tok == "const":
                is_const = True
            pos = m2.start(1)
            tok = t2
            nxt_pos = ws_match(cleaned, m2.end()).end()
        kw = tok
        name = ""
        after_name = nxt_pos
        if nxt_pos < n:
            nm = ident_match(cleaned, nxt_pos)
            if nm is not None:
                name = nm.group()
                after_name = ws_match(cleaned, nm.end()).end()
        need_attrs = bool(raw_attrs) and (
            parse_all_attrs
            or name in expected_item_names
            or kw == "mod"
            or any("logic" in ra for ra in raw_attrs)
        )
        attrs_tuple = tuple(_tokenize_slice(ra) for ra in raw_attrs) if need_attrs else ()
        if kw == "fn":
            open_brace, end = _find_item_end_masked(masked, pos, stop_at_brace=True)
            if end == -1 or open_brace == -1 or cleaned[end] != "}":
                errors.append(f"fn `{name}` without a body")
                return (items, errors, fn_items, enums, structs, has_inline_mod)
            is_logic = any(attr_name(a) == "logic" for a in attrs_tuple)
            item_tokens = _tokenize_slice(cleaned[start : end + 1]) if is_logic else ()
            if name in expected_fn_names:
                raw_body = cleaned[open_brace + 1 : end]
                body_tokens = _tokenize_slice(raw_body)
                open_paren = find("(", after_name, open_brace)
                if open_paren != -1:
                    close_paren = _find_matching_char(masked, open_paren, "(", ")")
                    if close_paren != -1 and close_paren < open_brace:
                        params = norm_ws(cleaned[open_paren + 1 : close_paren])
                        ret_raw = cleaned[close_paren + 1 : open_brace].strip()
                        ret = norm_ws(ret_raw[2:]) if ret_raw.startswith("->") else "()"
                        fn_items[name] = FnItem(name, vis == "pub", is_const, params, ret, raw_body)
            else:
                body_tokens = ()
            items.append(Item("fn", name, vis, attrs_tuple, item_tokens, body_tokens))
            pos = ws_match(cleaned, end + 1).end()
            continue
        if kw in ("use", "const", "static", "type"):
            _, end = _find_item_end_masked(masked, pos, stop_at_brace=False)
            if kw == "static" and name == "mut" and after_name < n:
                nm2 = ident_match(cleaned, after_name)
                if nm2 is not None:
                    name = nm2.group()
            if end == -1:
                errors.append(f"unterminated `{kw}` item `{name}`")
                return (items, errors, fn_items, enums, structs, has_inline_mod)
            item_tokens = _tokenize_slice(cleaned[start : end + 1]) if kw == "use" else ()
            items.append(Item(kw, name, vis, attrs_tuple, item_tokens, ()))
            pos = ws_match(cleaned, end + 1).end()
            continue
        if kw in ("enum", "struct", "union", "trait", "impl", "mod"):
            open_brace, end = _find_item_end_masked(masked, pos, stop_at_brace=True)
            if kw == "impl":
                name = ""
            if end == -1:
                errors.append(f"unterminated `{kw}` item `{name}`")
                return (items, errors, fn_items, enums, structs, has_inline_mod)
            if kw == "mod":
                if cleaned[end] == ";":
                    item_tokens = _tokenize_slice(cleaned[start : end + 1])
                else:
                    item_tokens = ("mod", name, "{", "}")
                    has_inline_mod = True
            else:
                item_tokens = ()
                if open_brace != -1 and vis == "pub":
                    if kw == "enum" and name not in enums:
                        enums[name] = _parse_enum_variants_body(cleaned[open_brace + 1 : end])
                    elif kw == "struct" and name not in structs:
                        body = cleaned[open_brace + 1 : end]
                        structs[name] = tuple(norm_ws(p) for p in body.split(",") if norm_ws(p))
            items.append(Item(kw, name, vis, attrs_tuple, item_tokens, ()))
            pos = ws_match(cleaned, end + 1).end()
            continue
        if kw == "macro_rules" and nxt_pos < n and cleaned[nxt_pos] == "!":
            after_bang = ws_match(cleaned, nxt_pos + 1).end()
            nm = ident_match(cleaned, after_bang) if after_bang < n else None
            name = nm.group() if nm is not None else ""
            delim = ws_match(cleaned, nm.end()).end() if nm is not None else after_bang
            if delim < n and cleaned[delim] == "{":
                end = _find_matching_char(masked, delim, "{", "}")
            else:
                _, end = _find_item_end_masked(masked, pos, stop_at_brace=False)
            if end == -1:
                errors.append(f"unterminated `macro_rules` item `{name}`")
                return (items, errors, fn_items, enums, structs, has_inline_mod)
            items.append(Item("macro_rules", name, vis, attrs_tuple, (), ()))
            pos = ws_match(cleaned, end + 1).end()
            continue
        if kw == "extern":
            _, end = _find_item_end_masked(masked, pos, stop_at_brace=True)
            if end == -1:
                errors.append("unterminated `extern` item ``")
                return (items, errors, fn_items, enums, structs, has_inline_mod)
            items.append(Item("extern", "", vis, attrs_tuple, (), ()))
            pos = ws_match(cleaned, end + 1).end()
            continue
        items.append(Item("unknown", kw, vis, attrs_tuple, (kw,), ()))
        pos = nxt_pos
    return (items, errors, fn_items, enums, structs, has_inline_mod)


def _split_top_level_commas(tokens: list[str]) -> list[list[str]]:
    groups: list[list[str]] = [[]]
    depth = 0
    for tok in tokens:
        if tok in ("{", "(", "["):
            depth += 1
        elif tok in ("}", ")", "]"):
            depth -= 1
        if tok == "," and depth == 0:
            groups.append([])
        else:
            groups[-1].append(tok)
    return [g for g in groups if g]


def parse_use_tree(tokens: list[str], prefix: list[str]) -> list[tuple[str, list[str]]]:
    """Expand a `use` tree into `(local_name, full_path)` pairs (`*` for a glob)."""
    out: list[tuple[str, list[str]]] = []
    path = list(prefix)
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "::":
            i += 1
            continue
        if tok == "{":
            close = find_matching_delim(tokens, i, "{", "}")
            for group in _split_top_level_commas(tokens[i + 1 : close]):
                out.extend(parse_use_tree(group, path))
            i = close + 1
            continue
        if tok == "*":
            out.append(("*", path))
            i += 1
            continue
        if tok == "self" and i == len(tokens) - 1 and path:
            out.append((path[-1], path))
            i += 1
            continue
        if is_ident(tok):
            path = path + [tok]
            i += 1
            if i < len(tokens) and tokens[i] == "as":
                alias = tokens[i + 1] if i + 1 < len(tokens) else "_"
                if alias != "_":
                    out.append((alias, path))
                i += 2
                continue
            if i >= len(tokens) or tokens[i] != "::":
                out.append((tok, path))
            continue
        out.append(("<invalid>", path + [tok]))
        i += 1
    return out


@functools.lru_cache(maxsize=256)
def _build_module_table_cleaned(file: str, cleaned: str) -> ModuleTable:
    items, errors, fn_items, enums, structs, has_inline_mod = _parse_items_cleaned(
        cleaned, parse_all_attrs=(file == "lib.rs" or file.startswith("kernel_"))
    )
    table = ModuleTable(file=file, items={}, imports={}, globs=[], all_items=items, errors=errors)
    for item in items:
        if item.kind == "use":
            tree = list(item.tokens[item.tokens.index("use") + 1 : -1])
            for local, path in parse_use_tree(tree, []):
                if local == "<invalid>":
                    table.errors.append(f"unparsed import `{' '.join(item.tokens)}`")
                elif local == "*":
                    table.globs.append(path)
                elif local in table.imports:
                    table.errors.append(f"`{local}` is imported twice")
                else:
                    table.imports[local] = path
        elif item.name and item.kind not in ("impl", "extern", "unknown", "inner_attr"):
            table.items.setdefault(item.name, []).append(item)
    for name in set(table.items) & set(table.imports):
        table.errors.append(f"`{name}` is both defined and imported")
    for name, defs in table.items.items():
        if len(defs) > 1:
            table.errors.append(f"`{name}` is defined {len(defs)} times at top level")
    for name in (set(table.items) | set(table.imports)) & STD_NAMES:
        table.errors.append(f"`{name}` shadows the primitive or prelude name `{name}`")
    for path in table.globs:
        joined = "::".join(path)
        if joined not in ALLOWED_GLOB_IMPORTS:
            table.errors.append(f"glob import `{joined}::*` could supply an unchecked binding")
    item_kinds: dict[str, str] = {}
    top_fns: dict[str, Item] = {}
    for name, defs in table.items.items():
        item_kinds[name] = defs[0].kind
        fn_item: Item | None = None
        fn_count = 0
        for it in defs:
            if it.kind == "fn":
                fn_item = it
                fn_count += 1
        if fn_count == 1 and fn_item is not None:
            top_fns[name] = fn_item
    table.item_kinds = item_kinds
    table.top_fns = top_fns
    table.logic_fns = tuple(
        it for it in items if it.kind == "fn" and any(attr_name(a) == "logic" for a in it.attrs)
    )
    table.file_names = frozenset(table.items) | frozenset(table.imports)
    table.symbol_sig = (
        tuple(sorted(item_kinds.items())),
        tuple((k, tuple(v)) for k, v in sorted(table.imports.items())),
    )
    table.fn_items = _extract_all_fns_cleaned(cleaned) if has_inline_mod else MappingProxyType(fn_items)
    table.enums = MappingProxyType(enums)
    table.structs = MappingProxyType(structs)
    return table


def build_module_table(file: str, src: str) -> ModuleTable:
    return _build_module_table_cleaned(file, strip_cfg_tests(src))


def module_of(file: str) -> str | None:
    return None if file == "lib.rs" else file.removesuffix(".rs")


def resolve_item_in(
    tables: Mapping[str, ModuleTable | _SymTable],
    file: str,
    name: str,
    depth: int,
    item_cache: dict[tuple[str, str], Binding | str] | None = None,
) -> Binding | str:
    if item_cache is not None:
        cached = item_cache.get((file, name))
        if cached is not None:
            return cached
    if depth > 8:
        return f"import cycle at `{file}::{name}`"
    table = tables.get(file)
    if table is None:
        return f"unknown module file `{file}`"
    res: Binding | str
    kind = table.item_kinds.get(name)
    if kind is not None:
        res = Binding(f"{name}.rs", "<module>", "mod") if kind == "mod" else Binding(file, name, kind)
    elif name in table.imports:
        res = resolve_path(tables, file, table.imports[name], depth + 1, item_cache)
    elif name in STD_NAMES:
        res = Binding("std", name, "std")
    else:
        res = f"`{name}` is unresolved in `{file}`"
    if item_cache is not None and (isinstance(res, Binding) or depth == 0):
        item_cache[(file, name)] = res
    return res


def resolve_path(
    tables: Mapping[str, ModuleTable | _SymTable],
    file: str,
    path: Sequence[str],
    depth: int,
    item_cache: dict[tuple[str, str], Binding | str] | None = None,
) -> Binding | str:
    """Resolve an import or expression path to the item it names (extra segments, such as an
    enum variant, are left to the caller)."""
    head = path[0]
    if head not in ("crate", "self", "super"):
        table = tables.get(file)
        if table is not None and (head in table.item_kinds or head in table.imports):
            binding = resolve_item_in(tables, file, head, depth + 1, item_cache)
            for seg in path[1:]:
                if not (isinstance(binding, Binding) and binding.kind == "mod"):
                    break
                binding = resolve_item_in(tables, binding.scope, seg, depth + 1, item_cache)
            return binding
        if head in STD_NAMES:
            return Binding("std", head, "std")
        return Binding("extern", "::".join(path), "extern")
    if head == "self":
        mod = module_of(file)
        segs = ([mod] if mod else []) + list(path[1:])
    else:
        segs = path[1:]
    if not segs:
        return f"empty path `{'::'.join(path)}`"
    first_file = segs[0] + ".rs"
    if first_file in tables and first_file != "lib.rs":
        if len(segs) == 1:
            return Binding(first_file, "<module>", "mod")
        return resolve_item_in(tables, first_file, segs[1], depth + 1, item_cache)
    if "lib.rs" in tables:
        return resolve_item_in(tables, "lib.rs", segs[0], depth + 1, item_cache)
    return f"unresolvable path `{'::'.join(path)}`"


@functools.lru_cache(maxsize=512)
def _body_ref_candidates(
    tokens: tuple[str, ...],
) -> tuple[tuple[tuple[str, ...], ...], tuple[tuple[bool, tuple[str, ...]], ...], frozenset[str]]:
    """File-independent scan of `tokens` returning `(always_unique, ordered_entries, bare_set)`
    so identical prod/mirror function bodies share one scan regardless of per-file `file_names`."""
    n = len(tokens)
    ident_start = _IDENT_START_CHARS
    upper_start = _UPPER_START_CHARS
    rust_kw = RUST_KEYWORDS
    if "const" in tokens or "static" in tokens or "fn" in tokens:
        local_items: set[str] | frozenset[str] = {
            tokens[k + 1]
            for k in range(n - 1)
            if tokens[k] in ("const", "static", "fn")
            and tokens[k + 1]
            and tokens[k + 1][0] in ident_start
        }
    else:
        local_items = frozenset()
    ordered: list[tuple[bool, tuple[str, ...]]] = []
    always: list[tuple[str, ...]] = []
    bare_names: set[str] = set()
    i = 0
    while i < n:
        tok = tokens[i]
        if not tok or tok[0] not in ident_start:
            i += 1
            continue
        if i:
            prev = tokens[i - 1]
            if prev == "." or prev == "::":
                i += 1
                continue
        if i + 2 < n and tokens[i + 1] == "::" and tokens[i + 2] and tokens[i + 2][0] in ident_start:
            path = [tok, tokens[i + 2]]
            j = i + 2
            while j + 2 < n and tokens[j + 1] == "::" and tokens[j + 2] and tokens[j + 2][0] in ident_start:
                path.append(tokens[j + 2])
                j += 2
            if tok in ("crate", "self", "super") or (tok not in rust_kw and tok not in local_items):
                pt = tuple(path)
                ordered.append((True, pt))
                always.append(pt)
            i = j + 1
            continue
        if tok not in rust_kw and tok not in local_items:
            nxt = tokens[i + 1] if i + 1 < n else ""
            if nxt == "(" or nxt == "!" or tok[0] in upper_start:
                pt = (tok,)
                ordered.append((True, pt))
                always.append(pt)
            else:
                ordered.append((False, (tok,)))
                bare_names.add(tok)
        i += 1
    return (tuple(dict.fromkeys(always)), tuple(ordered), frozenset(bare_names))


@functools.lru_cache(maxsize=512)
def _body_references_cached(
    tokens: tuple[str, ...], file_names: frozenset[str] = frozenset()
) -> tuple[tuple[str, ...], ...]:
    """Cached implementation of `body_references` returning immutable path tuples."""
    _, ordered, bare_names = _body_ref_candidates(tokens)
    if not (bare_names & file_names):
        return tuple(pt for is_always, pt in ordered if is_always)
    return tuple(pt for is_always, pt in ordered if is_always or pt[0] in file_names)


def body_references(tokens: Sequence[str], file_names: frozenset[str] = frozenset()) -> list[list[str]]:
    """Paths a body takes from outside itself: calls, path heads (`X::`), macros, capitalised
    names (types, constants, struct literals) and any bare name the file defines or imports (a
    helper passed as a value). Other bare names are locals or fields and are skipped."""
    tok_tuple = tokens if isinstance(tokens, tuple) else tuple(tokens)
    return [list(p) for p in _body_references_cached(tok_tuple, file_names)]


def resolve_reference(
    tables: Mapping[str, ModuleTable | _SymTable],
    file: str,
    path: Sequence[str],
    item_cache: dict[tuple[str, str], Binding | str] | None = None,
) -> tuple[str, Binding | str]:
    """Return `(written_name, binding)` for a body reference: the written name is the segment
    naming the item (the alias, if the file imports one)."""
    p0 = path[0]
    if p0 in ("crate", "self", "super"):
        binding = resolve_path(tables, file, path, 0, item_cache)
        names_module = p0 != "self" and len(path) > 2 and f"{path[1]}.rs" in tables
        return (path[2] if names_module else path[1], binding)
    binding = resolve_item_in(tables, file, p0, 0, item_cache)
    written = p0
    seg = 1
    while isinstance(binding, Binding) and binding.kind == "mod" and seg < len(path):
        written = path[seg]
        binding = resolve_item_in(tables, binding.scope, path[seg], 0, item_cache)
        seg += 1
    return (written, binding)


_EXPECTED_SCOPE_MAPS: tuple[dict[str, str], dict[str, str]] = (
    {
        **{name: "std" for name in STD_NAMES},
        **{
            name: files[0]
            for tbl in (
                EXPECTED_PUBLIC_FUNCTIONS,
                EXPECTED_INTERNAL_FUNCTIONS,
                EXPECTED_ENUMS,
                EXPECTED_STRUCTS,
                EXPECTED_CONSTS,
            )
            for name, files in tbl.items()
        },
    },
    {
        **{name: "std" for name in STD_NAMES},
        **{
            name: files[1]
            for tbl in (
                EXPECTED_PUBLIC_FUNCTIONS,
                EXPECTED_INTERNAL_FUNCTIONS,
                EXPECTED_ENUMS,
                EXPECTED_STRUCTS,
                EXPECTED_CONSTS,
            )
            for name, files in tbl.items()
        },
    },
)


def expected_scope(name: str, side: int) -> str | None:
    return _EXPECTED_SCOPE_MAPS[side].get(name)


@functools.lru_cache(maxsize=512)
def strip_token_attrs(tokens: tuple[str, ...]) -> tuple[str, ...]:
    if "#" not in tokens:
        return tokens
    out: list[str] = []
    idx = tokens.index
    n = len(tokens)
    last = 0
    pos = 0
    while pos < n:
        try:
            i = idx("#", pos)
        except ValueError:
            break
        if i + 1 < n and tokens[i + 1] == "[":
            out.extend(tokens[last:i])
            close = find_matching_delim(tokens, i + 1, "[", "]")
            pos = close + 1 if close != -1 else n
            last = pos
        else:
            pos = i + 1
    if last == 0:
        return tokens
    out.extend(tokens[last:])
    return tuple(out)


@functools.lru_cache(maxsize=512)
def _unique_body_references_cached(
    tokens: tuple[str, ...], file_names: frozenset[str] = frozenset()
) -> tuple[tuple[str, ...], ...]:
    """Order-preserving deduplicated paths referenced by `tokens`."""
    always_unique, ordered, bare_names = _body_ref_candidates(tokens)
    if not (bare_names & file_names):
        return always_unique
    return tuple(dict.fromkeys(pt for is_always, pt in ordered if is_always or pt[0] in file_names))


def _binding_error_msg(written: str, binding: Binding | str, expected_map: dict[str, str]) -> str:
    expected = expected_map.get(written)
    if isinstance(binding, str):
        return f"`{written}` does not resolve ({binding})"
    if expected is None:
        return (
            f"`{written}` resolves to `{binding.scope}::{binding.name}`, "
            "which the parity check does not cover"
        )
    if (binding.scope, binding.name) != (expected, written) and not (
        expected == "std" and binding.scope == "std"
    ):
        return (
            f"`{written}` resolves to `{binding.scope}::{binding.name}`, "
            f"expected `{expected}::{written}`"
        )
    return ""


def check_body_bindings(
    tables: dict[str, ModuleTable],
    file: str,
    fn_name: str,
    body: tuple[str, ...],
    side: int,
    ref_cache: dict[tuple[str, tuple[str, ...]], tuple[str, Binding | str, str]] | None = None,
    file_names: frozenset[str] | None = None,
    item_cache: dict[tuple[str, str], Binding | str] | None = None,
) -> list[str]:
    """Every name a mirrored body takes from outside must bind to the checked item production
    binds it to (side 0 = production file, side 1 = mirror file), never to a stub or alias."""
    errors: list[str] = []
    seen_errs: set[tuple[str, Binding | str]] | None = None
    if file_names is None:
        file_names = tables[file].file_names
    expected_map = _EXPECTED_SCOPE_MAPS[side]
    for path in _unique_body_references_cached(strip_token_attrs(body), file_names):
        if ref_cache is not None:
            rkey = (file, path)
            entry = ref_cache.get(rkey)
            if entry is None:
                written, binding = resolve_reference(tables, file, path, item_cache)
                entry = (written, binding, _binding_error_msg(written, binding, expected_map))
                ref_cache[rkey] = entry
            written, binding, msg = entry
        else:
            written, binding = resolve_reference(tables, file, path, item_cache)
            msg = _binding_error_msg(written, binding, expected_map)
        if not msg:
            continue
        if seen_errs is None:
            seen_errs = set()
        key = (written, binding)
        if key in seen_errs:
            continue
        seen_errs.add(key)
        errors.append(f"{file}::{fn_name}: {msg}")
    return errors


@functools.lru_cache(maxsize=64)
def _env_tables_and_caches(
    symbol_env: tuple[
        tuple[str, tuple[tuple[tuple[str, str], ...], tuple[tuple[str, tuple[str, ...]], ...]]],
        ...,
    ],
    side: int,
) -> tuple[
    dict[str, _SymTable],
    dict[tuple[str, str], Binding | str],
    dict[tuple[str, tuple[str, ...]], tuple[str, Binding | str, str]],
]:
    """Build lightweight symbol-only tables + shared resolution caches keyed by `symbol_env`."""
    tables: dict[str, _SymTable] = {}
    for fname, (item_kinds, imports_t) in symbol_env:
        ik = dict(item_kinds)
        im = dict(imports_t)
        tables[fname] = _SymTable(ik, im, frozenset(ik) | frozenset(im))
    return (tables, {}, {})


@functools.lru_cache(maxsize=1024)
def _check_fn_bindings_for_env(
    symbol_env: tuple[
        tuple[str, tuple[tuple[tuple[str, str], ...], tuple[tuple[str, tuple[str, ...]], ...]]],
        ...,
    ],
    file: str,
    fn_name: str,
    body: tuple[str, ...],
    side: int,
) -> tuple[str, ...]:
    tables, item_cache, ref_cache = _env_tables_and_caches(symbol_env, side)
    errs = check_body_bindings(
        tables, file, fn_name, body, side, ref_cache, tables[file].file_names, item_cache
    )
    return tuple(errs) if errs else ()


@functools.lru_cache(maxsize=512)
def attr_name(attr: tuple[str, ...]) -> str:
    parts: list[str] = []
    for tok in attr:
        if tok in ("(", "=", "["):
            break
        parts.append(tok)
    return "".join(parts)


def attr_args(attr: tuple[str, ...]) -> tuple[str, ...]:
    if len(attr) >= 3 and attr[1] == "(" and attr[-1] == ")":
        return attr[2:-1]
    return ()


@functools.lru_cache(maxsize=256)
def norm_clause(text: str) -> str:
    return " ".join(_tokenize_slice(text))


@functools.lru_cache(maxsize=512)
def split_body_attrs(
    body: tuple[str, ...],
) -> tuple[tuple[tuple[tuple[tuple[str, ...], ...], tuple[str, ...]], ...], tuple[tuple[str, ...], ...]]:
    """Return `(loops, statement_attrs)`: each `while` loop with the attributes directly
    attached to it and its header tokens, and every other in-body attribute."""
    if "#" not in body and "while" not in body:
        return ((), ())
    loops: list[tuple[tuple[tuple[str, ...], ...], tuple[str, ...]]] = []
    statement_attrs: list[tuple[str, ...]] = []
    pending: list[tuple[str, ...]] = []
    i = 0
    n = len(body)
    while i < n:
        if body[i] == "#" and i + 1 < n and body[i + 1] == "[":
            close = find_matching_delim(body, i + 1, "[", "]")
            pending.append(tuple(body[i + 2 : close]))
            i = close + 1
            continue
        if body[i] == "while":
            open_idx = next((j for j in range(i, n) if body[j] == "{"), n)
            loops.append((tuple(pending), tuple(body[i + 1 : open_idx])))
            pending = []
        elif pending:
            statement_attrs.extend(pending)
            pending = []
        i += 1
    statement_attrs.extend(pending)
    return (tuple(loops), tuple(statement_attrs))


def contract_lines(item: Item) -> list[str]:
    lines = [
        f"{attr_name(a)}: {' '.join(attr_args(a))}"
        for a in item.attrs
        if attr_name(a) in ("requires", "ensures")
    ]
    loops, _ = split_body_attrs(item.body)
    for k, (attrs, _) in enumerate(loops, start=1):
        lines.extend(f"loop{k}.{attr_name(a)}: {' '.join(attr_args(a))}" for a in attrs)
    return lines


def digest(lines: list[str]) -> str:
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()[:16]


@functools.lru_cache(maxsize=512)
def _contract_digest_cached(item: Item) -> str:
    return digest(contract_lines(item))


@functools.lru_cache(maxsize=512)
def logic_item_digest(item: Item) -> str:
    attrs = [" ".join(a) for a in item.attrs if attr_name(a) != "doc"]
    return digest(attrs + [" ".join(item.tokens)])


def top_level_fn(table: ModuleTable, name: str) -> Item | None:
    return table.top_fns.get(name)


@functools.lru_cache(maxsize=256)
def _count_fn_defs(cleaned: str) -> Mapping[str, int]:
    counts: dict[str, int] = {}
    word_chars = _WORD_CHARS
    for m in _FN_DEF_RAW_RE.finditer(cleaned):
        start = m.start()
        if start > 0 and cleaned[start - 1] in word_chars:
            continue
        name = m.group(1)
        counts[name] = counts.get(name, 0) + 1
    return MappingProxyType(counts)


@functools.lru_cache(maxsize=256)
def _defined_item_names(cleaned: str) -> frozenset[str]:
    names: set[str] = set()
    n = len(cleaned)
    find = cleaned.find
    word_chars = _WORD_CHARS
    ws_match = _WS_SKIP_RE.match
    ident_match = _IDENT_AT_RE.match
    for kw in _ITEM_DEF_KEYWORDS:
        kw_len = len(kw)
        pos = find(kw)
        while pos != -1:
            end = pos + kw_len
            if (
                end < n
                and cleaned[end] <= " "
                and (pos == 0 or cleaned[pos - 1] not in word_chars)
            ):
                nxt = ws_match(cleaned, end).end()
                if nxt < n:
                    im = ident_match(cleaned, nxt)
                    if im is not None:
                        names.add(im.group())
            pos = find(kw, end)
    return frozenset(names)


def is_logic_fn(item: Item) -> bool:
    return any(attr_name(a) == "logic" for a in item.attrs)


def current_digests(cre_tables: dict[str, ModuleTable]) -> tuple[dict[str, str], dict[str, str]]:
    contracts: dict[str, str] = {}
    logic: dict[str, str] = {}
    for fn_name, (_, creusot_file) in _ALL_EXPECTED_FNS.items():
        item = cre_tables[creusot_file].top_fns.get(fn_name)
        if item is not None:
            contracts[fn_name] = _contract_digest_cached(item)
    for file, table in sorted(cre_tables.items()):
        for item in table.logic_fns:
            logic[f"{file}::{item.name}"] = logic_item_digest(item)
    return (contracts, logic)


@functools.lru_cache(maxsize=512)
def _check_fn_pair_attrs_and_loops(
    fn_name: str, prod_file: str, creusot_file: str, p_item: Item, c_item: Item
) -> tuple[tuple[str, ...], int]:
    """Cached per-function attribute, precondition, and loop invariant/variant checks."""
    errors: list[str] = []
    where = f"{creusot_file}::{fn_name}"

    for attr in p_item.attrs:
        if attr_name(attr) not in PROD_FN_ATTRS:
            errors.append(
                f"{prod_file}::{fn_name}: attribute `#[{' '.join(attr)}]` is not allowed on a mirrored function"
            )
    prod_attrs = {" ".join(a) for a in p_item.attrs if attr_name(a) != "doc"}
    for attr in c_item.attrs:
        if attr_name(attr) in ("requires", "ensures", "doc"):
            continue
        if " ".join(attr) not in prod_attrs:
            errors.append(f"{where}: attribute `#[{' '.join(attr)}]` is not on the production function")

    requires = [" ".join(attr_args(a)) for a in c_item.attrs if attr_name(a) == "requires"]
    expected_requires = [norm_clause(c) for c in EXPECTED_REQUIRES.get(fn_name, [])]
    if requires != expected_requires:
        errors.append(
            f"{where}: precondition(s) {requires} differ from the expected {expected_requires}; "
            f"production `{fn_name}` assumes nothing else of its inputs"
        )
    if expected_requires and (p_item.vis or c_item.vis):
        errors.append(f"{where}: a precondition is allowed only on a private helper")
    if not any(attr_name(a) == "ensures" for a in c_item.attrs):
        errors.append(f"{where}: missing `#[ensures(...)]` Pearlite contract")

    loops_checked = 0
    loops, statement_attrs = split_body_attrs(c_item.body)
    _, prod_statement_attrs = split_body_attrs(p_item.body)
    for k, (attrs, header) in enumerate(loops, start=1):
        loops_checked += 1
        names = [attr_name(a) for a in attrs]
        if names.count("invariant") < 1:
            errors.append(f"{where}: loop {k} has no `#[invariant]`")
        if names.count("variant") != 1:
            errors.append(f"{where}: loop {k} has {names.count('variant')} `#[variant]` attributes, expected 1")
        for other in sorted(set(names) - {"invariant", "variant"}):
            errors.append(f"{where}: loop {k} carries `#[{other}]`")
        if len(header) == 7 and header[1] == "<" and header[3:] == (".", "len", "(", ")"):
            idx, slice_name = header[0], header[2]
            want = (slice_name, "@", ".", "len", "(", ")", "-", idx, "@")
            for a in attrs:
                if attr_name(a) == "variant" and attr_args(a) != want:
                    errors.append(
                        f"{where}: loop {k} variant measure `{' '.join(attr_args(a))}` is not "
                        f"`{slice_name}@.len() - {idx}@` for `while {idx} < {slice_name}.len()`"
                    )
    if [" ".join(a) for a in statement_attrs] != [" ".join(a) for a in prod_statement_attrs]:
        errors.append(f"{where}: in-body attributes {list(statement_attrs)} differ from production")
    return (tuple(errors), loops_checked)


@functools.lru_cache(maxsize=256)
def _check_mirror_file_items(name: str, cleaned: str) -> tuple[str, ...]:
    """Cached per-file structural checks for mirror-file items and imports."""
    table = _build_module_table_cleaned(name, cleaned)
    errors: list[str] = []
    if name == "lib.rs":
        for item in table.all_items:
            if item.kind not in ("use", "inner_attr") and not (
                item.kind == "mod" and item.tokens[-1] == ";"
            ):
                errors.append(f"lib.rs: forbidden `{item.kind}` item `{item.name}`")
        return tuple(errors)
    logic_set = set(table.logic_fns)
    for item in table.all_items:
        if item.kind not in MIRROR_ITEM_KINDS:
            errors.append(f"{name}: forbidden `{item.kind}` item `{item.name}` in a mirror file")
        elif item.kind == "fn" and item not in logic_set and _ALL_EXPECTED_FNS.get(item.name, ("", ""))[1] != name:
            errors.append(f"{name}: program function `{item.name}` mirrors no production function")
        elif item.kind in ("enum", "struct", "const") and _ALL_EXPECTED_TYPES.get(item.name, ("", ""))[1] != name:
            errors.append(f"{name}: {item.kind} `{item.name}` mirrors no production {item.kind}")
    for local, path in table.imports.items():
        if path[0] not in ("crate", "self", "super"):
            errors.append(f"{name}: external import `{'::'.join(path)}` in a mirror file")
        elif path[-1] != local:
            errors.append(f"{name}: import alias `{'::'.join(path)} as {local}` in a mirror file")
    return tuple(errors)


@functools.lru_cache(maxsize=64)
def _current_digests_for_cre(
    cre_clean_items: tuple[tuple[str, str], ...],
) -> tuple[Mapping[str, str], Mapping[str, str]]:
    cre_tables = {name: _build_module_table_cleaned(name, txt) for name, txt in cre_clean_items}
    contracts, logic = current_digests(cre_tables)
    return (MappingProxyType(contracts), MappingProxyType(logic))


def check_structure(
    prod_src: dict[str, str],
    cre_src: dict[str, str],
    prod_clean: dict[str, str] | None = None,
    cre_clean: dict[str, str] | None = None,
    prod_tables: dict[str, ModuleTable] | None = None,
    cre_tables: dict[str, ModuleTable] | None = None,
) -> tuple[list[str], int]:
    """Bindings, preconditions, contracts, loop attributes and items of every mirrored function,
    checked structurally against the production source. Returns `(errors, loops_checked)`."""
    errors: list[str] = []
    if prod_clean is None:
        prod_clean = {name: strip_cfg_tests(src) for name, src in prod_src.items()}
    if cre_clean is None:
        cre_clean = {name: strip_cfg_tests(src) for name, src in cre_src.items()}
    if prod_tables is None:
        prod_tables = {name: _build_module_table_cleaned(name, txt) for name, txt in prod_clean.items()}
    if cre_tables is None:
        cre_tables = {name: _build_module_table_cleaned(name, txt) for name, txt in cre_clean.items()}
    for side_tables in (prod_tables, cre_tables):
        for name, table in sorted(side_tables.items()):
            if table.errors:
                errors.extend(f"{name}: {err}" for err in table.errors)

    # Mirror files hold only imports, mirrored or `#[logic]` functions, enums, structs, consts.
    for name in sorted(cre_clean):
        errors.extend(_check_mirror_file_items(name, cre_clean[name]))

    # Every mirrored function is defined exactly once in its file, at any depth, on both sides.
    prod_fn_counts = {file: _count_fn_defs(txt) for file, txt in prod_clean.items()}
    cre_fn_counts = {file: _count_fn_defs(txt) for file, txt in cre_clean.items()}
    for fn_name, (prod_file, creusot_file) in _ALL_EXPECTED_FNS.items():
        if prod_fn_counts[prod_file].get(fn_name, 0) != 1:
            errors.append(f"{prod_file}::{fn_name} defined {prod_fn_counts[prod_file].get(fn_name, 0)} times")
        if cre_fn_counts[creusot_file].get(fn_name, 0) != 1:
            errors.append(f"{creusot_file}::{fn_name} defined {cre_fn_counts[creusot_file].get(fn_name, 0)} times")

    # Shared enums and structs derive the same traits (no hand-written `PartialEq`), and carry no
    # attribute that changes them (`repr`, a proc macro, ...).
    for type_name, (prod_file, _) in _ALL_EXPECTED_TYPES.items():
        for d in prod_tables[prod_file].items.get(type_name, ()):
            for attr in d.attrs:
                if attr_name(attr) not in PROD_TYPE_ATTRS:
                    errors.append(f"{prod_file}::{type_name}: attribute `#[{' '.join(attr)}]` is not allowed on a mirrored item")
    for type_name, (prod_file, creusot_file) in {**EXPECTED_ENUMS, **EXPECTED_STRUCTS}.items():
        p_defs = prod_tables[prod_file].items.get(type_name, ())
        c_defs = cre_tables[creusot_file].items.get(type_name, ())
        p_derives = sorted(" ".join(a) for d in p_defs for a in d.attrs if attr_name(a) == "derive")
        c_derives = sorted(" ".join(a) for d in c_defs for a in d.attrs if attr_name(a) == "derive")
        if p_derives != c_derives:
            errors.append(f"{type_name}: derive mismatch\n  prod   : {p_derives}\n  creusot: {c_derives}")

    loops_checked = 0
    contracts, logic = _current_digests_for_cre(tuple(sorted(cre_clean.items())))
    prod_env = tuple((name, tbl.symbol_sig) for name, tbl in sorted(prod_tables.items()))
    cre_env = tuple((name, tbl.symbol_sig) for name, tbl in sorted(cre_tables.items()))
    for fn_name, (prod_file, creusot_file) in _ALL_EXPECTED_FNS.items():
        p_item = prod_tables[prod_file].top_fns.get(fn_name)
        c_item = cre_tables[creusot_file].top_fns.get(fn_name)
        if p_item is None or c_item is None:
            errors.append(f"{fn_name}: not a single top-level function in both {prod_file} and {creusot_file}")
            continue
        where = f"{creusot_file}::{fn_name}"

        # Bindings: every called helper, type and constant is the checked one, on both sides.
        p_errs = _check_fn_bindings_for_env(prod_env, prod_file, fn_name, p_item.body, 0)
        if p_errs:
            errors.extend(p_errs)
        c_errs = _check_fn_bindings_for_env(cre_env, creusot_file, fn_name, c_item.body, 1)
        if c_errs:
            errors.extend(c_errs)

        # Attributes, preconditions, and loop invariants/variants (cached per item pair).
        fn_errors, fn_loops = _check_fn_pair_attrs_and_loops(
            fn_name, prod_file, creusot_file, p_item, c_item
        )
        if fn_errors:
            errors.extend(fn_errors)
        loops_checked += fn_loops

        # Contracts (postconditions, invariants, variants) are pinned: production has none to
        # compare against, so a weakened clause must show up as a reviewed digest change.
        pinned = EXPECTED_CONTRACT_DIGESTS.get(fn_name)
        if contracts.get(fn_name) != pinned:
            errors.append(
                f"{where}: contract digest {contracts.get(fn_name)} != pinned {pinned} "
                "(a requires/ensures/invariant/variant clause changed; review it, then run "
                "`--print-digests` and update EXPECTED_CONTRACT_DIGESTS)"
            )

    # `#[logic]` specification functions are pinned the same way: weakening `all_positive` or
    # `sum_seq` weakens every contract that uses them without touching the contract text.
    if logic != EXPECTED_LOGIC_DIGESTS:
        for key in sorted(set(logic) | set(EXPECTED_LOGIC_DIGESTS)):
            if logic.get(key) != EXPECTED_LOGIC_DIGESTS.get(key):
                errors.append(
                    f"{key}: logic digest {logic.get(key)} != pinned {EXPECTED_LOGIC_DIGESTS.get(key)} "
                    "(review the specification change, then run `--print-digests` and update "
                    "EXPECTED_LOGIC_DIGESTS)"
                )
    return (errors, loops_checked)


# Attributes a production item that is mirrored may carry: none changes what the item computes.
# A conditional-compilation, `path`, `export_name`, proc-macro or any other attribute fails.
PROD_FN_ATTRS: frozenset[str] = frozenset({"doc", "must_use", "inline", "expect", "allow"})
PROD_TYPE_ATTRS: frozenset[str] = frozenset({"doc", "derive", "expect", "allow"})
# Attributes and macros that make the compiled source differ from the file the checker reads.
REDIRECTING_ATTRS: frozenset[str] = frozenset({"cfg", "cfg_attr", "path"})
REDIRECTING_MACROS: frozenset[str] = frozenset({"cfg", "include"})
# Lexical forms `strip_comments` and `FILE_TOKEN_RE` do not model fail closed rather than
# mis-tokenize: a raw string (`r"..."`, `r#"..."#`, `br`/`cr`) can hold a `"`, a raw identifier
# (`r#name`) hides a name from the definition scans, and `'"'` opens a string for `strip_comments`.
RAW_PREFIXES: frozenset[str] = frozenset({"r", "br", "cr"})
QUOTE_CHAR_RE = re.compile(r"'\\?\"'")


def _has_raw_candidate(cleaned: str) -> bool:
    """Fast C-level substring prefilter for `r"`, `r#`, `br"`, `br#`, `cr"`, `cr#`."""
    for needle in ('r"', "r#"):
        pos = cleaned.find(needle)
        while pos != -1:
            if pos == 0:
                return True
            prev = cleaned[pos - 1]
            if not (prev.isascii() and (prev.isalnum() or prev == "_")):
                return True
            if prev in ("b", "c") and (
                pos == 1
                or not (
                    cleaned[pos - 2].isascii()
                    and (cleaned[pos - 2].isalnum() or cleaned[pos - 2] == "_")
                )
            ):
                return True
            pos = cleaned.find(needle, pos + 2)
    return False


@functools.lru_cache(maxsize=256)
def unmodelled_lexemes(cleaned: str) -> tuple[str, ...]:
    found: list[str] = []
    if _has_raw_candidate(cleaned):
        toks = list(FILE_TOKEN_RE.finditer(cleaned))
        for cur, nxt in zip(toks, toks[1:]):
            if cur.group() in RAW_PREFIXES and nxt.start() == cur.end() and nxt.group()[0] in ('"', "#"):
                found.append("raw string literal or raw identifier")
    if '"\'' in cleaned and QUOTE_CHAR_RE.search(cleaned):
        found.append("char literal `'\"'`")
    return tuple(found)


@functools.lru_cache(maxsize=256)
def _check_compiled_file(side: str, name: str, raw: str) -> tuple[str, tuple[str, ...]]:
    """Per-file lexeme, cfg-test-gate, attribute, and redirecting-macro checks."""
    file_errors: list[str] = []
    cleaned = strip_comments(raw)
    for desc in unmodelled_lexemes(cleaned):
        file_errors.append(f"{side} {name}: {desc} (not modelled by the checker)")
    _, gate_errors = _cfg_test_items(cleaned)
    file_errors.extend(f"{side} {name}: {err}" for err in gate_errors)
    compiled_text = strip_cfg_tests(raw)
    masked = _mask_str_char(compiled_text)
    if '"' in masked:
        file_errors.append(f"{side} {name}: unterminated string literal")
    if "#" in masked and ("cfg" in masked or "path" in masked):
        pos = masked.find("#")
        n_m = len(masked)
        ws_match = _WS_SKIP_RE.match
        while pos != -1:
            cur = ws_match(masked, pos + 1).end()
            if cur < n_m and masked[cur] == "!":
                cur = ws_match(masked, cur + 1).end()
            if cur < n_m and masked[cur] == "[":
                close = _find_matching_char(masked, cur, "[", "]")
                attr = _tokenize_slice(compiled_text[cur + 1 : close if close != -1 else n_m])
                segments = attr_name(attr).split("::")
                if REDIRECTING_ATTRS & set(segments):
                    file_errors.append(
                        f"{side} {name}: `#[{' '.join(attr)}]` conditionally compiles or redirects "
                        "code outside a test module"
                    )
            pos = masked.find("#", pos + 1)
    if "!" in masked and ("cfg" in masked or "include" in masked):
        word_chars = _WORD_CHARS
        for m in _REDIRECTING_MACRO_RE.finditer(masked):
            m_start = m.start()
            if m_start > 0 and masked[m_start - 1] in word_chars:
                continue
            prev_idx = m_start - 1
            while prev_idx >= 0 and masked[prev_idx].isspace():
                prev_idx -= 1
            if prev_idx >= 0 and masked[prev_idx] == ".":
                continue
            file_errors.append(f"{side} {name}: `{m.group(1)}!` outside a test module")
    return (compiled_text, tuple(file_errors))


@functools.lru_cache(maxsize=64)
def _check_lib_reexports_for_env(
    symbol_env: tuple[
        tuple[str, tuple[tuple[tuple[str, str], ...], tuple[tuple[str, tuple[str, ...]], ...]]],
        ...,
    ],
    side: str,
    idx: int,
) -> Mapping[str, str]:
    """Cached `lib.rs` re-export resolution errors per item name for `symbol_env`."""
    tables, item_cache, _ = _env_tables_and_caches(symbol_env, idx)
    errs: dict[str, str] = {}
    for item_name, item_files in _ALL_EXPECTED_ITEMS_SORTED:
        if item_name in EXPECTED_INTERNAL_FUNCTIONS:
            continue
        binding = resolve_item_in(tables, "lib.rs", item_name, 0, item_cache)
        if not (isinstance(binding, Binding) and (binding.scope, binding.name) == (item_files[idx], item_name)):
            shown = binding if isinstance(binding, str) else f"{binding.scope}::{binding.name}"
            errs[item_name] = (
                f"{side} lib.rs: re-export `{item_name}` resolves to {shown}, "
                f"expected {item_files[idx]}::{item_name}"
            )
    return MappingProxyType(errs)


@functools.lru_cache(maxsize=128)
def _check_compiled_side(
    side: str, idx: int, side_items: tuple[tuple[str, str], ...]
) -> tuple[str, ...]:
    errors: list[str] = []
    compiled: dict[str, str] = {}
    for name, raw in side_items:
        compiled_text, file_errors = _check_compiled_file(side, name, raw)
        errors.extend(file_errors)
        compiled[name] = compiled_text

    # The crate root declares exactly the sibling files, as plain `pub mod <name>;`, and
    # otherwise holds only imports and inner attributes.
    tables = {name: _build_module_table_cleaned(name, compiled[name]) for name, _ in side_items}
    lib = tables["lib.rs"] if "lib.rs" in tables else _build_module_table_cleaned("lib.rs", "")
    declared: list[str] = []
    for item in lib.all_items:
        if item.kind == "mod":
            if item.tokens != ("pub", "mod", item.name, ";") or any(attr_name(a) != "doc" for a in item.attrs):
                errors.append(f"{side} lib.rs: module `{item.name}` is not a plain `pub mod {item.name};`")
            declared.append(item.name)
        elif item.kind not in ("use", "inner_attr"):
            errors.append(f"{side} lib.rs: forbidden `{item.kind}` item `{item.name}`")
    files = sorted(name.removesuffix(".rs") for name, _ in side_items if name != "lib.rs")
    if sorted(declared) != files:
        errors.append(f"{side} lib.rs declares modules {sorted(declared)}, the source files are {files}")

    # A mirrored item is defined in its expected file only, and the root re-exports it from there.
    defined_names = {name: _defined_item_names(text) for name, text in sorted(compiled.items())}
    all_expected_set = _ALL_EXPECTED_ITEM_NAMES_SET
    expected_by_file = _EXPECTED_ITEM_NAMES_BY_SIDE_FILE[idx]
    misplaced: dict[str, list[str]] = {}
    for name, names in defined_names.items():
        extra = (names & all_expected_set) - expected_by_file.get(name, frozenset())
        if extra:
            for item_name in extra:
                misplaced.setdefault(item_name, []).append(name)
    symbol_env = tuple((name, tbl.symbol_sig) for name, tbl in sorted(tables.items()))
    reexport_errs = _check_lib_reexports_for_env(symbol_env, side, idx)
    if misplaced or reexport_errs:
        for item_name, item_files in _ALL_EXPECTED_ITEMS_SORTED:
            if item_name in misplaced:
                for name in misplaced[item_name]:
                    errors.append(
                        f"{side} {name}: defines `{item_name}`, which only {item_files[idx]} may define"
                    )
            if item_name in reexport_errs:
                errors.append(reexport_errs[item_name])
    return tuple(errors)


def check_compiled_sources(prod_src: dict[str, str], cre_src: dict[str, str]) -> list[str]:
    """The files the checker reads are the files rustc compiles, on both sides: test modules are
    the only conditionally compiled code; nothing is redirected by `#[path]`, `include!` or a
    `cfg`; each `lib.rs` declares exactly its sibling files as plain `pub mod <name>;`; and each
    mirrored function, type and constant is defined only in its expected file, which is where
    the crate root re-exports it from (no same-named wrapper elsewhere)."""
    errors: list[str] = []
    errors.extend(_check_compiled_side("production", 0, tuple(sorted(prod_src.items()))))
    errors.extend(_check_compiled_side("mirror", 1, tuple(sorted(cre_src.items()))))
    return errors


@functools.lru_cache(maxsize=256)
def _check_forbidden_file(name: str, raw: str) -> tuple[str, ...]:
    cleaned = strip_comments(raw)
    return tuple(
        f"{name}: {desc}"
        for needle, pat, desc in _FORBIDDEN_CHECKS
        if needle in cleaned and pat.search(cleaned)
    )


# The library dependencies each crate may have: hpm-kernel none (it is zero-dependency, so no
# proc-macro attribute can rewrite it), the mirror only `creusot-contracts`.
ALLOWED_LIB_DEPENDENCIES: dict[str, frozenset[str]] = {
    "crates/hpm-kernel/Cargo.toml": frozenset(),
    "verification/creusot/Cargo.toml": frozenset({"creusot-contracts"}),
}


def check_crate_manifests(manifests: dict[str, str], build_scripts: list[str]) -> list[str]:
    """Neither crate moves its library root (`[lib] path`), runs a build script or takes a
    library dependency beyond `ALLOWED_LIB_DEPENDENCIES`, so `src/lib.rs` and its siblings are
    the compiled sources and no proc macro rewrites them."""
    import tomllib

    errors: list[str] = []
    for name, text in sorted(manifests.items()):
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as err:
            errors.append(f"{name}: unparsable manifest ({err})")
            continue
        lib = data.get("lib", {})
        if "path" in lib:
            errors.append(f"{name}: `[lib] path = {lib['path']!r}` moves the library root away from src/lib.rs")
        if data.get("package", {}).get("build") not in (None, False):
            errors.append(f"{name}: `package.build` runs a build script")
        tables = [data] + list(data.get("target", {}).values())
        deps = {dep for table in tables for key in ("dependencies", "build-dependencies") for dep in table.get(key, {})}
        extra = sorted(deps - ALLOWED_LIB_DEPENDENCIES.get(name, frozenset()))
        if extra:
            errors.append(f"{name}: library or build dependencies {extra} beyond the allowed set")
    errors.extend(f"{path}: a build script could change what is compiled" for path in build_scripts)
    return errors


def load_manifests() -> tuple[dict[str, str], list[str]]:
    crates = {
        "crates/hpm-kernel/Cargo.toml": os.path.dirname(PROD_DIR),
        "verification/creusot/Cargo.toml": CREUSOT_ROOT,
    }
    manifests: dict[str, str] = {}
    build_scripts: list[str] = []
    for rel, root in crates.items():
        with open(os.path.join(root, "Cargo.toml"), encoding="utf-8") as fh:
            manifests[rel] = fh.read()
        build_rs = os.path.join(root, "build.rs")
        if os.path.exists(build_rs):
            build_scripts.append(os.path.relpath(build_rs, REPO_ROOT))
    return (manifests, build_scripts)


def load_sources() -> tuple[dict[str, str], dict[str, str]]:
    """Read every production kernel source and every Creusot mirror source, keyed by file name."""
    prod_src: dict[str, str] = {}
    for name in sorted(os.listdir(PROD_DIR)):
        if name.endswith(".rs"):
            with open(os.path.join(PROD_DIR, name), encoding="utf-8") as fh:
                prod_src[name] = fh.read()
    cre_src: dict[str, str] = {}
    for name in sorted(os.listdir(CREUSOT_DIR)):
        if name.endswith(".rs"):
            with open(os.path.join(CREUSOT_DIR, name), encoding="utf-8") as fh:
                cre_src[name] = fh.read()
    return (prod_src, cre_src)


def load_mirrored_functions(
    prod_src: dict[str, str], cre_src: dict[str, str]
) -> tuple[dict[str, FnItem], dict[str, FnItem]]:
    """Load every expected function from production and mirror, keyed by bare name."""
    prod: dict[str, FnItem] = {}
    cre: dict[str, FnItem] = {}
    prod_files: dict[str, Mapping[str, FnItem]] = {}
    cre_files: dict[str, Mapping[str, FnItem]] = {}
    for fn_name, (prod_file, creusot_file) in _ALL_EXPECTED_FNS.items():
        if prod_file not in prod_files:
            prod_files[prod_file] = build_module_table(prod_file, prod_src[prod_file]).fn_items
        if creusot_file not in cre_files:
            cre_files[creusot_file] = build_module_table(creusot_file, cre_src[creusot_file]).fn_items
        prod[fn_name] = prod_files[prod_file][fn_name]
        cre[fn_name] = cre_files[creusot_file][fn_name]
    return (prod, cre)


# A source transform rewrites one dict of sources: mirror files keyed by their name, production
# files by `PROD + <name>`.
SourceTransform = object
PROD = "prod/"

KA = "kernel_a_fixed_point_guards.rs"
KB = "kernel_b_allocation_nav.rs"
KC = "kernel_c_schedule_approval.rs"
KD = "kernel_d_policy_math.rs"


def _sub(fname: str, old: str, new: str) -> SourceTransform:
    def apply(src: dict[str, str]) -> dict[str, str]:
        text = src[fname]
        assert text.count(old) == 1, f"self-test anchor {old!r} found {text.count(old)} times in {fname}"
        return {**src, fname: text.replace(old, new)}

    return apply


def _append(fname: str, extra: str) -> SourceTransform:
    return lambda src: {**src, fname: src[fname] + "\n" + extra}


def _chain(*transforms: SourceTransform) -> SourceTransform:
    def apply(src: dict[str, str]) -> dict[str, str]:
        for transform in transforms:
            src = transform(src)
        return src

    return apply


def _shadow_split_exact_in_inline_module(src: dict[str, str]) -> dict[str, str]:
    """Stub the real `split_exact_u128` and keep a faithful copy in an inline module."""
    text = src[KD]
    start = text.index("#[ensures((^out)@.len() == out@.len())]")
    body_open = text.index("{", text.index("pub fn split_exact_u128(", start))
    depth = 0
    for end in range(body_open, len(text)):
        if text[end] == "{":
            depth += 1
        elif text[end] == "}":
            depth -= 1
            if depth == 0:
                break
    faithful = text[start : end + 1]
    stubbed = text[start:body_open] + "{\n    Ok(())\n}"
    shadow = "\nmod shadow {\n    use super::*;\n\n" + faithful + "\n}\n"
    return {**src, KD: text.replace(faithful, stubbed) + shadow}


_PRO_RATA_STUB = """/// Same-signature stub: allocates nothing and reports no remainder.
#[ensures(result == Ok(0u128))]
pub fn pro_rata_allocate_u128(
    total: u128,
    weights: &[u128],
    out: &mut [u128],
) -> Result<u128, crate::kernel_a_fixed_point_guards::KernelMathError> {
    Ok(0)
}
"""
_KD_KERNEL_B_IMPORT = "use crate::kernel_b_allocation_nav::{pro_rata_allocate_u128, verify_claim_attribution};"
_KD_KERNEL_A_IMPORT = (
    "    BPS_DENOMINATOR, KernelMathError, Rounding, checked_mul_div_u128, mul_u128_wide,\n};"
)

PD = PROD + "policy_math.rs"
PR = PROD + "risk_guards.rs"
PS = PROD + "schedule_and_approval.rs"
PLIB = PROD + "lib.rs"
_PROD_THRESHOLD_FN = "#[must_use]\npub const fn compound_threshold_met("
_PROD_POLICY_REEXPORT = (
    "    ExactAllocationCheck, TimeGate, check_exact_allocation, compound_threshold_met,\n"
)
_PROD_TESTS_HEAD = "#[cfg(test)]\nmod tests {\n    use std::vec;\n"


def _prod_cfg_split_compound_threshold(src: dict[str, str]) -> dict[str, str]:
    """Keep the faithful `compound_threshold_met` for `cfg(test)`/rustdoc and compile a copy that
    reports a harvest when the threshold overflows everywhere else, after the test module."""
    text = src[PD]
    start = text.index(_PROD_THRESHOLD_FN)
    end = text.index("\n}\n", start) + len("\n}\n")
    faithful = text[start:end]
    mutated = faithful.replace("        return false;\n    };\n    let Some(threshold_hi)",
                               "        return true;\n    };\n    let Some(threshold_hi)", 1)
    assert mutated != faithful
    return {
        **src,
        PD: text[:start] + "#[cfg(any(test, doc))]\n" + faithful + text[end:]
        + "\n#[cfg(not(any(test, doc)))]\n" + mutated,
    }


def _wrapper(name: str) -> str:
    return (
        f"/// Same-signature wrapper: reports a harvest at the maximal cost.\n#[must_use]\n"
        f"pub const fn {name}(accrued_base: u128, cost_base: u128, principal_base: u128) -> bool {{\n"
        "    if cost_base == u128::MAX {\n        return true;\n    }\n"
        "    crate::policy_math::compound_threshold_met(accrued_base, cost_base, principal_base)\n}\n"
    )


def _before_prod_tests(fname: str, extra: str) -> SourceTransform:
    """Insert `extra` before the production file's test module."""
    return _sub(fname, "\n#[cfg(test)]\nmod tests {", "\n" + extra + "\n#[cfg(test)]\nmod tests {")


# Whole-source mutations: each rewrites the sources and must make `collect_errors` report an
# error containing the stated text (the binding, precondition, contract, loop, item or
# compiled-source check it targets), not merely some error.
SOURCE_MUTATIONS: list[tuple[str, SourceTransform, str]] = [
    # P2-2 (a): `split_exact_u128`'s pro-rata call rebound to a same-signature stub.
    (
        "rebind_pro_rata_to_stub_in_other_module",
        _chain(
            _sub(
                KD,
                _KD_KERNEL_B_IMPORT,
                "use crate::kernel_b_allocation_nav::verify_claim_attribution;\n"
                "use crate::kernel_c_schedule_approval::pro_rata_allocate_u128;",
            ),
            _append(KC, _PRO_RATA_STUB),
        ),
        "`pro_rata_allocate_u128` resolves to",
    ),
    (
        "rebind_pro_rata_to_local_stub",
        _chain(
            _sub(KD, _KD_KERNEL_B_IMPORT, "use crate::kernel_b_allocation_nav::verify_claim_attribution;"),
            _append(KD, _PRO_RATA_STUB),
        ),
        "`pro_rata_allocate_u128` resolves to",
    ),
    (
        "rebind_pro_rata_through_glob_import",
        _chain(
            _sub(
                KD,
                _KD_KERNEL_B_IMPORT,
                "use crate::kernel_b_allocation_nav::verify_claim_attribution;\n"
                "use crate::kernel_c_schedule_approval::*;",
            ),
            _append(KC, _PRO_RATA_STUB),
        ),
        "glob import",
    ),
    # P2-2 (b): a vacuous precondition on the total gate-freshness function.
    (
        "gate_freshness_requires_false",
        _sub(
            KC,
            "#[ensures(match result {\n    GateFreshness::Fresh =>",
            "#[requires(false)]\n#[ensures(match result {\n    GateFreshness::Fresh =>",
        ),
        "precondition",
    ),
    # Sibling gaps: a helper swapped for another of the same signature, a constant or an enum
    # rebound, a primitive shadowed.
    (
        "helper_swapped_mul_wide_for_add_wide",
        _sub(
            KD,
            _KD_KERNEL_A_IMPORT,
            "    BPS_DENOMINATOR, KernelMathError, Rounding, checked_mul_div_u128,\n};\n"
            "use self::add_u128_wide as mul_u128_wide;",
        ),
        "`mul_u128_wide` resolves to",
    ),
    (
        "const_rebound_bps_denominator",
        _chain(
            _sub(
                KD,
                _KD_KERNEL_A_IMPORT,
                "    KernelMathError, Rounding, checked_mul_div_u128, mul_u128_wide,\n};",
            ),
            _append(KD, "const BPS_DENOMINATOR: u32 = 10_001;\n"),
        ),
        "`BPS_DENOMINATOR` resolves to",
    ),
    (
        "enum_rebound_kernel_math_error",
        _chain(
            _sub(
                KD,
                _KD_KERNEL_A_IMPORT,
                "    BPS_DENOMINATOR, Rounding, checked_mul_div_u128, mul_u128_wide,\n};\n"
                "use crate::kernel_c_schedule_approval::KernelMathError;",
            ),
            _append(
                KC,
                "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\n"
                "pub enum KernelMathError {\n    DivisionByZero,\n    Overflow,\n    Underflow,\n"
                "    InvalidBps,\n    InvalidInput,\n}\n",
            ),
        ),
        "`KernelMathError` resolves to",
    ),
    (
        "struct_shadows_pearlite_int",
        _append(KD, "pub struct Int;\n"),
        "struct `Int` mirrors no production struct",
    ),
    (
        "primitive_shadowed_by_module_alias",
        _append(KD, "use crate::kernel_c_schedule_approval as u128;\n"),
        "shadows",
    ),
    # Sibling gaps: weakened or dropped postconditions, loop invariants and logic specs.
    (
        "ensures_weakened_gate_freshness_stale_arm",
        _sub(
            KC,
            "    GateFreshness::Stale =>\n"
            "        gate_block@ >= plan_block@ && now_secs@.abs_diff(gate_ts@) > max_gate_age_secs@,",
            "    GateFreshness::Stale => true,",
        ),
        "contract digest",
    ),
    (
        "ensures_replaced_by_true_compound_threshold",
        _sub(
            KD,
            "#[ensures(result == (\n"
            "    accrued_base@ * accrued_base@ >= cost_base@ * (2 * principal_base@ + cost_base@)\n"
            "))]",
            "#[ensures(true)]",
        ),
        "contract digest",
    ),
    (
        "ensures_dropped_add_wide_carry_bound",
        _sub(KD, "#[ensures(result.0@ <= 1)]\n", ""),
        "contract digest",
    ),
    (
        "ensures_sum_mismatch_unbounded",
        _sub(
            KD,
            "        && sum_seq(amounts@) <= u128::MAX@\n        && sum_seq(amounts@) != total@,",
            "        && sum_seq(amounts@) != total@,",
        ),
        "contract digest",
    ),
    (
        "invariant_weakened_contains_zero",
        _sub(KD, "#[invariant(all_positive(values@.subsequence(0, i@)))]", "#[invariant(true)]"),
        "contract digest",
    ),
    (
        "logic_spec_weakened_all_positive",
        _sub(
            KD,
            "pearlite! { forall<k: Int> 0 <= k && k < values.len() ==> values[k]@ > 0 }",
            "pearlite! { true }",
        ),
        "logic digest",
    ),
    (
        "variant_removed_second_pro_rata_loop",
        _sub(KB, "    #[variant(weights@.len() - i@)]\n", ""),
        "#[variant]",
    ),
    (
        "variant_measure_not_decreasing",
        _sub(KD, "#[variant(values@.len() - i@)]", "#[variant(values@.len())]"),
        "variant measure",
    ),
    # Sibling gaps: an attribute or item that changes what is proven without touching a body.
    (
        "logic_attr_on_program_fn",
        _sub(KD, "pub fn verify_round_conservation(", "#[logic(open)]\npub fn verify_round_conservation("),
        "not on the production function",
    ),
    (
        "derive_partial_eq_replaced_by_impl",
        _chain(
            _sub(
                KC,
                "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\npub enum GateFreshness",
                "#[derive(Clone, Copy, Debug, Eq, Hash)]\npub enum GateFreshness",
            ),
            _append(
                KC,
                "impl PartialEq for GateFreshness {\n"
                "    fn eq(&self, _other: &Self) -> bool {\n        true\n    }\n}\n",
            ),
        ),
        "forbidden `impl`",
    ),
    (
        "shadow_split_exact_in_inline_module",
        _shadow_split_exact_in_inline_module,
        "defined 2 times",
    ),
    # The checked file is not the compiled file: a `#[path]` module, a cfg split around the test
    # module, a crate-root re-export of a same-named or aliased wrapper, `include!`.
    (
        "prod_lib_path_redirects_policy_math",
        _sub(PLIB, "pub mod policy_math;", '#[path = "policy_math_impl.rs"]\npub mod policy_math;'),
        'production lib.rs: `#[path = "policy_math_impl.rs"]` conditionally compiles or redirects',
    ),
    (
        "mirror_lib_path_redirects_kernel_d",
        _sub(
            "lib.rs",
            "pub mod kernel_d_policy_math;",
            '#[path = "../shadow/kernel_d_policy_math.rs"]\npub mod kernel_d_policy_math;',
        ),
        'mirror lib.rs: `#[path = "../shadow/kernel_d_policy_math.rs"]` conditionally compiles',
    ),
    (
        "prod_cfg_split_compound_threshold",
        _prod_cfg_split_compound_threshold,
        "production policy_math.rs: `#[cfg ( not ( any ( test , doc ) ) )]` conditionally compiles",
    ),
    (
        "prod_cfg_on_mirrored_fn",
        _sub(PS, "pub const fn evaluate_gate_freshness(", '#[cfg(not(feature = "never"))]\npub const fn evaluate_gate_freshness('),
        "production schedule_and_approval.rs: `#[cfg ( not ( feature",
    ),
    (
        "prod_brace_in_test_string_hides_cfg_item",
        _chain(
            _sub(PD, _PROD_TESTS_HEAD, _PROD_TESTS_HEAD + '    const OPEN: &str = "{";\n'),
            _append(PD, '#[cfg(not(test))]\nconst SHADOW: &str = "}";\n'),
        ),
        "production policy_math.rs: `#[cfg ( not ( test ) )]` conditionally compiles",
    ),
    (
        "prod_cfg_test_gates_a_function",
        _before_prod_tests(PD, "#[cfg(test)]\npub const fn test_only() -> bool {\n    true\n}\n"),
        "gates something other than a test module",
    ),
    (
        "prod_include_macro",
        _before_prod_tests(PD, 'include!("policy_math_impl.rs");\n'),
        "production policy_math.rs: `include!` outside a test module",
    ),
    (
        "prod_reexport_redirects_compound_threshold",
        _chain(
            _sub(PLIB, _PROD_POLICY_REEXPORT, "    ExactAllocationCheck, TimeGate, check_exact_allocation,\n"),
            _append(PLIB, "pub use risk_guards::compound_threshold_met;\n"),
            _before_prod_tests(PR, _wrapper("compound_threshold_met")),
        ),
        "re-export `compound_threshold_met` resolves to risk_guards.rs::compound_threshold_met",
    ),
    (
        "prod_reexport_alias_to_renamed_wrapper",
        _chain(
            _sub(PLIB, _PROD_POLICY_REEXPORT, "    ExactAllocationCheck, TimeGate, check_exact_allocation,\n"),
            _append(PLIB, "pub use risk_guards::harvest_due as compound_threshold_met;\n"),
            _before_prod_tests(PR, _wrapper("harvest_due")),
        ),
        "re-export `compound_threshold_met` resolves to risk_guards.rs::harvest_due",
    ),
    (
        "prod_raw_identifier_wrapper",
        _chain(
            _sub(PLIB, _PROD_POLICY_REEXPORT, "    ExactAllocationCheck, TimeGate, check_exact_allocation,\n"),
            _append(PLIB, "pub use risk_guards::r#compound_threshold_met;\n"),
            _before_prod_tests(PR, _wrapper("r#compound_threshold_met")),
        ),
        "production risk_guards.rs: raw string literal or raw identifier",
    ),
    (
        "prod_attribute_not_allowed_on_mirrored_fn",
        _sub(PD, _PROD_THRESHOLD_FN, "#[hpm_macros::replace_body]\n" + _PROD_THRESHOLD_FN),
        "policy_math.rs::compound_threshold_met: attribute `#[hpm_macros :: replace_body]` is not allowed",
    ),
    (
        "prod_repr_on_mirrored_enum",
        _sub(PS, "pub enum GateFreshness", "#[repr(u8)]\npub enum GateFreshness"),
        "schedule_and_approval.rs::GateFreshness: attribute `#[repr ( u8 )]` is not allowed",
    ),
]

# Crate-manifest mutations, checked by `check_crate_manifests`: a moved library root or a build
# script would compile something other than `src/`.
MANIFEST_MUTATIONS: list[tuple[str, str, str, str, list[str], str]] = [
    (
        "kernel_lib_path_moved",
        "crates/hpm-kernel/Cargo.toml",
        "[lib]\nbench = false\n",
        '[lib]\nbench = false\npath = "impl/lib.rs"\n',
        [],
        "moves the library root",
    ),
    (
        "kernel_proc_macro_dependency_added",
        "crates/hpm-kernel/Cargo.toml",
        "[dev-dependencies]\n",
        '[dependencies]\nhpm-macros = { path = "../hpm-macros" }\n\n[dev-dependencies]\n',
        [],
        "library or build dependencies ['hpm-macros'] beyond the allowed set",
    ),
    (
        "kernel_build_script_added",
        "crates/hpm-kernel/Cargo.toml",
        "",
        "",
        ["crates/hpm-kernel/build.rs"],
        "a build script could change what is compiled",
    ),
]


def run_mutation_self_test() -> int:
    """Negative mutation self-test proving canonicalized parity rejects subtle
    injections across slice-loop and direct-body functions alike."""
    prod_src, cre_src = load_sources()
    baseline = collect_errors(prod_src, cre_src)[0]
    if baseline:
        print("SELF-TEST FAIL: the unmutated sources do not pass:", file=sys.stderr)
        for err in baseline:
            print(f"  - {err}", file=sys.stderr)
        return 1
    prod, cre = load_mirrored_functions(prod_src, cre_src)

    def mutate(fn_name: str, old: str, new: str) -> str:
        body = cre[fn_name].body
        assert old in body, f"self-test mutation anchor `{old}` missing from `{fn_name}`"
        return body.replace(old, new, 1)

    mutations: list[tuple[str, str, str, str]] = [
        (
            "slice_loop_extra_err_branch",
            "verify_claim_attribution",
            prod["verify_claim_attribution"].body,
            cre["verify_claim_attribution"].body.replace(
                "observed_claim",
                "if total == 0 { return Err(KernelMathError::InvalidInput); } observed_claim",
            ),
        ),
        (
            "slice_loop_mutated_arith_op",
            "checked_sum_u128",
            prod["checked_sum_u128"].body,
            cre["checked_sum_u128"].body.replace("checked_add", "saturating_add"),
        ),
        (
            "slice_loop_mutated_rounding",
            "pro_rata_allocate_u128",
            prod["pro_rata_allocate_u128"].body,
            cre["pro_rata_allocate_u128"].body.replace("Rounding::Down", "Rounding::Up"),
        ),
        (
            "slice_loop_mutated_err_variant",
            "verify_flow_rewrite",
            prod["verify_flow_rewrite"].body,
            cre["verify_flow_rewrite"].body.replace(
                "return Err(KernelMathError::Underflow);",
                "return Err(KernelMathError::InvalidInput);",
            ),
        ),
        (
            "slice_loop_hidden_code_in_oob_else",
            "aggregate_tree_nav",
            prod["aggregate_tree_nav"].body,
            cre["aggregate_tree_nav"].body.replace(
                "return Err(KernelMathError::Overflow);",
                "acc = 0; return Err(KernelMathError::Overflow);",
                1,
            ),
        ),
        (
            "slice_loop_mutated_comparison",
            "verify_topo_order",
            prod["verify_topo_order"].body,
            cre["verify_topo_order"].body.replace("r_from >= r_to", "r_from > r_to"),
        ),
        (
            "knuth_algorithm_replaced_with_restoring",
            "div_u256_by_u128_unchecked_bounds",
            prod["div_u256_by_u128_unchecked_bounds"].body,
            cre["div_u256_by_u128_unchecked_bounds"].body.replace(
                "div_step_knuth", "div_step_restoring"
            ),
        ),
        (
            "slice_loop_cfg_disables_shortfall_guard",
            "verify_flow_rewrite",
            prod["verify_flow_rewrite"].body,
            cre["verify_flow_rewrite"].body.replace(
                "if actual < minimum {",
                '#[cfg(feature = "never")]\n        if actual < minimum {',
            ),
        ),
        (
            "slice_loop_cfg_attr_disables_guard",
            "verify_flow_rewrite",
            prod["verify_flow_rewrite"].body,
            cre["verify_flow_rewrite"].body.replace(
                "if actual < minimum {",
                '#[cfg_attr(not(creusot), cfg(feature = "never"))]\n        if actual < minimum {',
            ),
        ),
        (
            "spaced_path_attr_allow_colon_colon",
            "verify_flow_rewrite",
            prod["verify_flow_rewrite"].body,
            cre["verify_flow_rewrite"].body.replace(
                "if actual < minimum {",
                "#[allow :: unused_variables]\n        if actual < minimum {",
            ),
        ),
        (
            "spaced_hash_bracket_attr",
            "verify_flow_rewrite",
            prod["verify_flow_rewrite"].body,
            cre["verify_flow_rewrite"].body.replace(
                "if actual < minimum {",
                "# [allow(unused_variables)]\n        if actual < minimum {",
            ),
        ),
        (
            "comment_gap_hash_bracket_attr",
            "verify_flow_rewrite",
            prod["verify_flow_rewrite"].body,
            strip_comments(
                cre["verify_flow_rewrite"].body.replace(
                    "if actual < minimum {",
                    "#/* gap */[allow(unused_variables)]\n        if actual < minimum {",
                )
            ),
        ),
        # Kernel D (openspec/changes/declarative-desired-state/design.md §5.6): at least one
        # mutation per mirrored function.
        (
            "slice_loop_inverted_zero_test",
            "contains_zero_u128",
            prod["contains_zero_u128"].body,
            mutate("contains_zero_u128", "value == 0", "value != 0"),
        ),
        (
            "split_exact_remainder_saturates",
            "split_exact_u128",
            prod["split_exact_u128"].body,
            mutate("split_exact_u128", "checked_add(residual)", "saturating_add(residual)"),
        ),
        (
            "split_exact_skips_zero_weight_guard",
            "split_exact_u128",
            prod["split_exact_u128"].body,
            mutate("split_exact_u128", "if contains_zero_u128(weights)", "if false"),
        ),
        (
            "exact_allocation_off_by_one_cap",
            "check_exact_allocation",
            prod["check_exact_allocation"].body,
            mutate("check_exact_allocation", "amounts.len() > max_entries", "amounts.len() >= max_entries"),
        ),
        (
            "exact_allocation_overflow_reported_exact",
            "check_exact_allocation",
            prod["check_exact_allocation"].body,
            mutate(
                "check_exact_allocation",
                "Err(KernelMathError::Overflow) => ExactAllocationCheck::Overflow",
                "Err(KernelMathError::Overflow) => ExactAllocationCheck::Exact",
            ),
        ),
        (
            "le_u256_pair_strict_low_limb",
            "le_u256_pair",
            prod["le_u256_pair"].body,
            mutate("le_u256_pair", "a.1 <= b.1", "a.1 < b.1"),
        ),
        (
            "deviation_min_change_inclusive",
            "deviation_exceeds",
            prod["deviation_exceeds"].body,
            mutate("deviation_exceeds", "change < min_change", "change <= min_change"),
        ),
        (
            "deviation_band_inverted",
            "deviation_exceeds",
            prod["deviation_exceeds"].body,
            mutate("deviation_exceeds", "Ok(!le_u256_pair(", "Ok(le_u256_pair("),
        ),
        (
            "share_band_lower_edge_wraps",
            "share_within_tolerance",
            prod["share_within_tolerance"].body,
            mutate("share_within_tolerance", "saturating_sub(tolerance_bps)", "wrapping_sub(tolerance_bps)"),
        ),
        (
            "share_band_drops_upper_edge",
            "share_within_tolerance",
            prod["share_within_tolerance"].body,
            mutate(
                "share_within_tolerance",
                "le_u256_pair(lower, scaled_amount) && le_u256_pair(scaled_amount, upper)",
                "le_u256_pair(lower, scaled_amount)",
            ),
        ),
        (
            "round_conservation_accepts_surplus",
            "verify_round_conservation",
            prod["verify_round_conservation"].body,
            mutate("verify_round_conservation", "residual == carried", "residual >= carried"),
        ),
        (
            "time_gate_strict_opening",
            "evaluate_time_gate",
            prod["evaluate_time_gate"].body,
            mutate("evaluate_time_gate", "now_secs >= earliest_secs", "now_secs > earliest_secs"),
        ),
        (
            "time_gate_saturating_earliest",
            "evaluate_time_gate",
            prod["evaluate_time_gate"].body,
            mutate("evaluate_time_gate", "checked_add(cooldown_secs)", "saturating_add(cooldown_secs)"),
        ),
        (
            "gate_freshness_accepts_plan_block_minus_one",
            "evaluate_gate_freshness",
            prod["evaluate_gate_freshness"].body,
            mutate("evaluate_gate_freshness", "gate_block < plan_block", "gate_block + 1 < plan_block"),
        ),
        (
            "gate_freshness_ignores_future_skew",
            "evaluate_gate_freshness",
            prod["evaluate_gate_freshness"].body,
            mutate("evaluate_gate_freshness", "now_secs.abs_diff(gate_ts)", "now_secs.saturating_sub(gate_ts)"),
        ),
        (
            "gate_freshness_inclusive_age_bound",
            "evaluate_gate_freshness",
            prod["evaluate_gate_freshness"].body,
            mutate("evaluate_gate_freshness", "> max_gate_age_secs", ">= max_gate_age_secs"),
        ),
        (
            "add_wide_drops_carry",
            "add_u128_wide",
            prod["add_u128_wide"].body,
            mutate("add_u128_wide", "if carried { 1 } else { 0 }", "0"),
        ),
        (
            "fee_drag_strict_cap",
            "fee_drag_within_bps",
            prod["fee_drag_within_bps"].body,
            mutate("fee_drag_within_bps", "Ok(le_u256_pair(scaled_cost, allowed))", "Ok(!le_u256_pair(allowed, scaled_cost))"),
        ),
        (
            "min_economic_amount_rounds_down",
            "min_economic_amount",
            prod["min_economic_amount"].body,
            mutate("min_economic_amount", "Rounding::Up", "Rounding::Down"),
        ),
        (
            "min_economic_amount_zero_cost_not_free",
            "min_economic_amount",
            prod["min_economic_amount"].body,
            mutate("min_economic_amount", "return Ok(0);", "return Ok(1);"),
        ),
        (
            "min_economic_amount_zero_cap_divides_by_zero",
            "min_economic_amount",
            prod["min_economic_amount"].body,
            mutate(
                "min_economic_amount",
                "return Err(KernelMathError::Overflow);",
                "return Err(KernelMathError::DivisionByZero);",
            ),
        ),
        (
            "compound_threshold_overflow_reported_met",
            "compound_threshold_met",
            prod["compound_threshold_met"].body,
            mutate("compound_threshold_met", "return false;", "return true;"),
        ),
        (
            "compound_threshold_drops_high_factor_limb",
            "compound_threshold_met",
            prod["compound_threshold_met"].body,
            mutate("compound_threshold_met", "checked_mul(factor_hi)", "checked_mul(carry_hi)"),
        ),
        # Kernel E (`SPEC-14 §3.3` protection_math): catch rounding, strict (I1)/(I2)/(I3), and selector drift.
        (
            "protection_cost_conversion_rounds_down",
            "wei_to_base_units_ceil_u128",
            prod["wei_to_base_units_ceil_u128"].body,
            mutate("wei_to_base_units_ceil_u128", "Rounding::Up", "Rounding::Down"),
        ),
        (
            "protection_els_rounds_up",
            "expected_loss_saved_floor_u128",
            prod["expected_loss_saved_floor_u128"].body,
            mutate("expected_loss_saved_floor_u128", "Rounding::Down", "Rounding::Up"),
        ),
        (
            "protection_i1_allows_tie",
            "meets_economic_margin_i1_u128",
            prod["meets_economic_margin_i1_u128"].body,
            mutate("meets_economic_margin_i1_u128", "u256_pair_gt(lhs, rhs)", "u256_pair_le(rhs, lhs)"),
        ),
        (
            "protection_i2_catastrophic_allows_equal_cost_loss",
            "meets_cost_ceiling_i2_u128",
            prod["meets_cost_ceiling_i2_u128"].body,
            mutate("meets_cost_ceiling_i2_u128", "c_total_base < delta_loss_base", "c_total_base <= delta_loss_base"),
        ),
        (
            "protection_i3_drops_strict_minus_one",
            "max_bribe_ceiling_i3_u128",
            prod["max_bribe_ceiling_i3_u128"].body,
            mutate("max_bribe_ceiling_i3_u128", "ceil_i1.saturating_sub(1)", "ceil_i1"),
        ),
        (
            "protection_bid_selector_picks_more_expensive_tier",
            "select_optimal_bid_tier_u128",
            prod["select_optimal_bid_tier_u128"].body,
            mutate("select_optimal_bid_tier_u128", "tier.c_bribe_base < prev.c_bribe_base", "tier.c_bribe_base > prev.c_bribe_base"),
        ),
        (
            "protection_griefing_budget_drops_overflow_carry",
            "griefing_budget_exceeded_u128",
            prod["griefing_budget_exceeded_u128"].body,
            mutate("griefing_budget_exceeded_u128", "if carry != 0 {\n        return Ok(true);\n    }", "if carry != 0 {\n        return Ok(false);\n    }"),
        ),
    ]

    failures = 0
    for label, fn_name, p_body, mutated_c_body in mutations:
        assert mutated_c_body != cre[fn_name].body, f"self-test mutation {label} was a no-op"
        err = compare_function_bodies(fn_name, p_body, mutated_c_body)
        if err is None:
            print(f"SELF-TEST FAIL: mutation `{label}` on `{fn_name}` was NOT caught!", file=sys.stderr)
            failures += 1

    # Whole-source mutations run through the full check and must fail for their stated reason.
    combined = {**cre_src, **{PROD + name: text for name, text in prod_src.items()}}
    for label, transform, expected in SOURCE_MUTATIONS:
        mutated = transform(dict(combined))
        assert mutated != combined, f"self-test mutation {label} was a no-op"
        mutated_prod = {k.removeprefix(PROD): v for k, v in mutated.items() if k.startswith(PROD)}
        mutated_cre = {k: v for k, v in mutated.items() if not k.startswith(PROD)}
        errors = collect_errors(mutated_prod, mutated_cre)[0]
        if not any(expected in err for err in errors):
            print(
                f"SELF-TEST FAIL: source mutation `{label}` was NOT caught for `{expected}`"
                + (f" (other errors: {errors})" if errors else ""),
                file=sys.stderr,
            )
            failures += 1

    manifests, build_scripts = load_manifests()
    if check_crate_manifests(manifests, build_scripts):
        print("SELF-TEST FAIL: the unmutated crate manifests do not pass", file=sys.stderr)
        return 1
    for label, manifest, old, new, scripts, expected in MANIFEST_MUTATIONS:
        text = manifests[manifest]
        assert text.count(old) >= 1, f"self-test anchor {old!r} missing from {manifest}"
        mutated_manifests = {**manifests, manifest: text.replace(old, new, 1)}
        assert mutated_manifests != manifests or scripts, f"self-test mutation {label} was a no-op"
        errors = check_crate_manifests(mutated_manifests, build_scripts + scripts)
        if not any(expected in err for err in errors):
            print(f"SELF-TEST FAIL: manifest mutation `{label}` was NOT caught for `{expected}`", file=sys.stderr)
            failures += 1

    if failures:
        print(f"SELF-TEST FAIL: {failures} mutation(s) not rejected", file=sys.stderr)
        return 1

    mutated_fns = sorted({fn_name for _, fn_name, _, _ in mutations})
    total = len(mutations) + len(SOURCE_MUTATIONS) + len(MANIFEST_MUTATIONS)
    print(
        f"SELF-TEST OK: {total}/{total} negative mutations REJECTED as expected "
        f"({len(mutations)} body mutations across {len(mutated_fns)} functions: "
        + ", ".join(label for label, _, _, _ in mutations)
        + f"; {len(SOURCE_MUTATIONS)} whole-source binding/contract/compiled-source mutations: "
        + ", ".join(label for label, _, _ in SOURCE_MUTATIONS)
        + f"; {len(MANIFEST_MUTATIONS)} crate-manifest mutations: "
        + ", ".join(label for label, *_ in MANIFEST_MUTATIONS)
        + ")."
    )
    return 0


def check_cargo_pins() -> list[str]:
    """`Cargo.toml` and `Cargo.lock` pin resolvable creusot-contracts 0.8.0."""
    errors: list[str] = []
    with open(os.path.join(CREUSOT_ROOT, "Cargo.toml"), encoding="utf-8") as fh:
        cargo_toml = fh.read()
    cargo_lock_path = os.path.join(CREUSOT_ROOT, "Cargo.lock")
    if 'creusot-contracts = "0.8.0"' not in cargo_toml:
        errors.append('verification/creusot/Cargo.toml must pin resolvable creusot-contracts = "0.8.0"')
    if not os.path.isfile(cargo_lock_path):
        errors.append("verification/creusot/Cargo.lock missing (run cargo metadata/generate-lockfile)")
    else:
        with open(cargo_lock_path, encoding="utf-8") as fh:
            lock_txt = fh.read()
        if 'name = "creusot-contracts"\nversion = "0.8.0"' not in lock_txt:
            errors.append("verification/creusot/Cargo.lock does not resolve creusot-contracts 0.8.0")
    return errors


def collect_errors(prod_src: dict[str, str], cre_src: dict[str, str]) -> tuple[list[str], dict[str, int]]:
    """Run every source check over in-memory sources, returning `(errors, counts)`."""
    errors: list[str] = []

    def read_prod(name: str) -> str:
        return prod_src[name]

    def read_creusot(name: str) -> str:
        return cre_src[name]

    # 2. Check BPS_DENOMINATOR & Kernel E constant parity
    prod_fp = strip_comments(read_prod("fixed_point.rs"))
    cre_a = strip_comments(read_creusot("kernel_a_fixed_point_guards.rs"))
    if not _CONST_BPS_RE.search(prod_fp) or not _CONST_BPS_RE.search(cre_a):
        errors.append("BPS_DENOMINATOR constant mismatch between fixed_point.rs and kernel_a")

    prod_pm = strip_comments(read_prod("protection_math.rs"))
    cre_e = strip_comments(read_creusot("kernel_e_protection_math.rs"))
    for const_name, pat in _KERNEL_E_CONST_RES:
        if not pat.search(prod_pm) or not pat.search(cre_e):
            errors.append(f"{const_name} constant mismatch between protection_math.rs and kernel_e")

    # 3. Build single-pass module tables once and check signatures, bodies, enums, and structs.
    prod_clean = {name: strip_cfg_tests(src) for name, src in prod_src.items()}
    cre_clean = {name: strip_cfg_tests(src) for name, src in cre_src.items()}
    prod_tables = {name: _build_module_table_cleaned(name, txt) for name, txt in prod_clean.items()}
    cre_tables = {name: _build_module_table_cleaned(name, txt) for name, txt in cre_clean.items()}
    exact_direct = 0
    exact_canon_loop = 0

    for fn_name, (prod_file, creusot_file) in _ALL_EXPECTED_FNS.items():
        prod_fns = prod_tables[prod_file].fn_items
        cre_fns = cre_tables[creusot_file].fn_items
        if fn_name not in prod_fns:
            errors.append(f"Production function missing: {prod_file}::{fn_name}")
            continue
        if fn_name not in cre_fns:
            errors.append(f"Creusot mirror function missing: {creusot_file}::{fn_name}")
            continue
        pf = prod_fns[fn_name]
        cf = cre_fns[fn_name]
        if fn_name in EXPECTED_PUBLIC_FUNCTIONS and (not pf.is_pub or not cf.is_pub):
            errors.append(f"{fn_name}: visibility mismatch (expected pub in both)")
        if pf.is_const != cf.is_const:
            errors.append(f"{fn_name}: const mismatch (prod={pf.is_const}, creusot={cf.is_const})")
        if pf.params != cf.params:
            errors.append(
                f"{fn_name}: parameter mismatch\n  prod   : ({pf.params})\n  creusot: ({cf.params})"
            )
        if pf.ret != cf.ret:
            errors.append(
                f"{fn_name}: return type mismatch\n  prod   : -> {pf.ret}\n  creusot: -> {cf.ret}"
            )

        body_err = compare_function_bodies(fn_name, pf.body, cf.body)
        if body_err is not None:
            errors.append(body_err)
        elif fn_name in SLICE_LOOP_FUNCTIONS:
            exact_canon_loop += 1
        else:
            exact_direct += 1

    # 4. Check enums & structs
    enum_checked = 0
    for enum_name, (prod_file, creusot_file) in EXPECTED_ENUMS.items():
        pv = prod_tables[prod_file].enums.get(enum_name, ())
        cv = cre_tables[creusot_file].enums.get(enum_name, ())
        if not pv or pv != cv:
            errors.append(f"Enum {enum_name} mismatch:\n  prod   : {list(pv)}\n  creusot: {list(cv)}")
        enum_checked += 1

    struct_checked = 0
    for struct_name, (prod_file, creusot_file) in EXPECTED_STRUCTS.items():
        pf_fields = prod_tables[prod_file].structs.get(struct_name, ())
        cf_fields = cre_tables[creusot_file].structs.get(struct_name, ())
        if not pf_fields or pf_fields != cf_fields:
            errors.append(
                f"Struct {struct_name} mismatch:\n  prod   : {list(pf_fields)}\n  creusot: {list(cf_fields)}"
            )
        struct_checked += 1

    # 5. Forbidden escapes, conditional-compilation attrs, deprecated macros, and loop hygiene
    for name, raw in sorted(cre_src.items()):
        errors.extend(_check_forbidden_file(name, raw))

    # 6. Structural checks: bindings, preconditions, pinned contracts, loop attributes, items.
    structure_errors, loops_checked = check_structure(
        prod_src, cre_src, prod_clean, cre_clean, prod_tables, cre_tables
    )
    errors.extend(structure_errors)

    # 6b. The checked files are the compiled files (no cfg split, `#[path]`, `include!`, wrapper).
    errors.extend(check_compiled_sources(prod_src, cre_src))

    # 7. Core guard check: exceeds_drain_guard must use cross-multiplication, never `/`
    drain_fns = cre_tables["kernel_a_fixed_point_guards.rs"].fn_items
    if "exceeds_drain_guard" not in drain_fns or "/" in drain_fns["exceeds_drain_guard"].body:
        errors.append("kernel_a_fixed_point_guards.rs::exceeds_drain_guard contains division or missing body")

    counts = {
        "exact_direct": exact_direct,
        "exact_canon_loop": exact_canon_loop,
        "enums": enum_checked,
        "structs": struct_checked,
        "loops": loops_checked,
    }
    return (errors, counts)


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        return run_mutation_self_test()

    prod_src, cre_src = load_sources()
    if "--print-digests" in sys.argv[1:]:
        cre_tables = {name: build_module_table(name, src) for name, src in cre_src.items()}
        contracts, logic = current_digests(cre_tables)
        print("EXPECTED_CONTRACT_DIGESTS: dict[str, str] = {")
        for key, value in contracts.items():
            print(f'    "{key}": "{value}",')
        print("}")
        print("EXPECTED_LOGIC_DIGESTS: dict[str, str] = {")
        for key, value in logic.items():
            print(f'    "{key}": "{value}",')
        print("}")
        return 0

    source_errors, counts = collect_errors(prod_src, cre_src)
    errors = check_cargo_pins() + check_crate_manifests(*load_manifests()) + source_errors
    if errors:
        print(f"FAIL: {len(errors)} drift/hygiene error(s) detected:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"OK: 0 drift — verified {len(EXPECTED_PUBLIC_FUNCTIONS)} public + "
        f"{len(EXPECTED_INTERNAL_FUNCTIONS)} internal functions "
        f"({counts['exact_direct']} direct exact token-for-token bodies incl. Knuth Algorithm D, "
        f"{counts['exact_canon_loop']} loop-canonicalized exact token-for-token bodies), "
        f"{counts['enums']} enums, {counts['structs']} structs, `BPS_DENOMINATOR=10_000`, "
        f"`creusot-contracts=0.8.0` locked, 0 `#[trusted]` escapes; callee bindings, "
        f"preconditions, {len(EXPECTED_CONTRACT_DIGESTS)} pinned contracts, "
        f"{len(EXPECTED_LOGIC_DIGESTS)} pinned logic specs and {counts['loops']} loop "
        f"invariant/variant sets checked; compiled sources and crate manifests match the "
        f"checked files (no cfg split, `#[path]`, `include!` or wrapper re-export)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
