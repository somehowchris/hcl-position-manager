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
  3. Built-in `--self-test` mutation suite verifying negative cases (extra `Err(...)`
     branch, mutated arithmetic op, mutated error variant, mutated loop mutability,
     hidden code in OOB `else` branch, restoring-vs-Knuth swap, and at least one mutation per
     Kernel D function and per Kernel C gate) ALL fail parity!
  4. Every shared constant, enum variant set, and struct field definition matches identically.
  5. ZERO `#[trusted]` escapes, zero deprecated `#[open]`/`#[predicate]`, zero `unsafe`,
     zero `.unwrap()` / `.expect()` / `panic!` anywhere in `verification/creusot/src/*.rs`.
  6. Every mirrored function carries at least one `#[ensures(...)]` Pearlite postcondition,
     and every `while` loop carries both `#[invariant(...)]` and `#[variant(...)]`.
  7. `verification/creusot/Cargo.toml` & `Cargo.lock` pin crates.io `creusot-contracts = "0.8.0"`.
"""

from __future__ import annotations

import pathlib
import re
import sys
from dataclasses import dataclass

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PROD_DIR = REPO_ROOT / "crates" / "hpm-kernel" / "src"
CREUSOT_DIR = REPO_ROOT / "verification" / "creusot" / "src"
CREUSOT_ROOT = REPO_ROOT / "verification" / "creusot"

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
}

EXPECTED_STRUCTS: dict[str, tuple[str, str]] = {
    "FlatTreeNode": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
    "NettingResult": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
    "RewriteProofInput": ("allocation_and_rewrites.rs", "kernel_b_allocation_nav.rs"),
}


@dataclass(frozen=True)
class FnItem:
    name: str
    is_pub: bool
    is_const: bool
    params: str
    ret: str
    preceding_attrs: str
    body: str


def strip_comments(src: str) -> str:
    """Remove // and /* */ comments while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(src)
    in_str = False
    while i < n:
        ch = src[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            out.append(" ")
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            out.append(" ")
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_cfg_tests(src: str) -> str:
    idx = src.find("#[cfg(test)]")
    return src[:idx] if idx != -1 else src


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
    out: list[str] = []
    disallowed: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        if src[i] == "#":
            k = i + 1
            while k < n and src[k].isspace():
                k += 1
            is_inner = False
            if k < n and src[k] == "!":
                is_inner = True
                k += 1
                while k < n and src[k].isspace():
                    k += 1
            if k < n and src[k] == "[":
                start = i
                depth = 0
                j = k
                while j < n:
                    if src[j] == "[":
                        depth += 1
                    elif src[j] == "]":
                        depth -= 1
                        if depth == 0:
                            j += 1
                            break
                    j += 1
                attr_text = src[start:j]
                is_adjacent_outer = (not is_inner) and (k == i + 1)
                inner = src[k + 1 : j - 1].strip()
                # Strict bare identifier followed (after optional spaces) ONLY by end, `(` or `=`
                m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?:$|\(|=)", inner)
                attr_name = m.group(1) if m else None
                if is_adjacent_outer and attr_name is not None and attr_name in ALLOWLISTED_BODY_ATTRS:
                    i = j
                    continue
                disallowed.append(attr_text)
                out.append(attr_text)
                i = j
                continue
        out.append(src[i])
        i += 1
    return ("".join(out), disallowed)


def norm_ws(text: str) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(r"\s*,\s*$", "", text)
    text = re.sub(r"\s*,\s*", ", ", text)
    text = re.sub(r"\s*:\s*", ": ", text)
    text = re.sub(r"&\s+", "&", text)
    return text


def tokenize_rust_body(body: str) -> tuple[list[str], list[str]]:
    """Strip ONLY allowlisted proof/lint attributes & whitespace, returning
    `(tokens, disallowed_attrs)`."""
    stripped, disallowed = strip_allowlisted_body_attributes(body)
    tokens = re.findall(
        r"[A-Za-z_][A-Za-z0-9_]*|0x[0-9a-fA-F_]+|[0-9][0-9_]*(?:u8|u16|u32|u64|u128|usize)?|<<=|>>=|\+=|-=|==|!=|<=|>=|&&|\|\||::|->|<<|>>|[^\s]",
        stripped,
    )
    return (tokens, disallowed)


def find_matching_delim(tokens: list[str], open_idx: int, open_tok: str, close_tok: str) -> int:
    depth = 0
    for j in range(open_idx, len(tokens)):
        if tokens[j] == open_tok:
            depth += 1
        elif tokens[j] == close_tok:
            depth -= 1
            if depth == 0:
                return j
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
        and re.fullmatch(r"[A-Z][A-Za-z0-9_]*", else_tokens[5])
        and else_tokens[6] == ")"
    ):
        return True
    if (
        len(else_tokens) == 8
        and else_tokens[:5] == ["return", "Err", "(", "KernelMathError", "::"]
        and re.fullmatch(r"[A-Z][A-Za-z0-9_]*", else_tokens[5])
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


def compare_function_bodies(fn_name: str, prod_body: str, cre_body: str) -> str | None:
    """Return None if bodies match with 100% exact parity, else an error message."""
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


def extract_all_fns(src: str) -> dict[str, FnItem]:
    cleaned = strip_comments(strip_cfg_tests(src))
    fns: dict[str, FnItem] = {}
    head_re = re.compile(
        r"(?:(?P<vis>pub(?:\([^)]*\))?)\s+)?(?P<const>const\s+)?fn\s+(?P<name>[a-zA-Z0-9_]+)\s*\("
    )
    for m in head_re.finditer(cleaned):
        vis = m.group("vis") or ""
        is_pub = vis == "pub"
        is_const = bool(m.group("const"))
        name = m.group("name")
        open_paren = m.end() - 1
        depth = 0
        close_paren = -1
        for i in range(open_paren, len(cleaned)):
            if cleaned[i] == "(":
                depth += 1
            elif cleaned[i] == ")":
                depth -= 1
                if depth == 0:
                    close_paren = i
                    break
        if close_paren == -1:
            continue
        brace_idx = cleaned.find("{", close_paren + 1)
        if brace_idx == -1:
            continue
        bdepth = 0
        body_end = -1
        for i in range(brace_idx, len(cleaned)):
            if cleaned[i] == "{":
                bdepth += 1
            elif cleaned[i] == "}":
                bdepth -= 1
                if bdepth == 0:
                    body_end = i
                    break
        if body_end == -1:
            continue
        params = norm_ws(cleaned[open_paren + 1 : close_paren])
        ret_raw = cleaned[close_paren + 1 : brace_idx].strip()
        ret = norm_ws(ret_raw[2:]) if ret_raw.startswith("->") else "()"
        body = cleaned[brace_idx + 1 : body_end]

        start = m.start()
        prefix = cleaned[max(0, start - 2500) : start]
        lines = prefix.splitlines()
        attr_lines: list[str] = []
        bracket_depth = 0
        for line in reversed(lines):
            stripped = line.strip()
            if not stripped:
                if attr_lines and bracket_depth == 0:
                    break
                continue
            opens = stripped.count("[") + stripped.count("(") + stripped.count("{")
            closes = stripped.count("]") + stripped.count(")") + stripped.count("}")
            bracket_depth += closes - opens
            if stripped.startswith("#[") or bracket_depth > 0:
                attr_lines.append(stripped)
            elif attr_lines and (
                stripped.endswith((",", "&&", "||", "=>", "==>", ")]"))
                or stripped.startswith(
                    ("&&", "||", "Ok(", "Err(", "ApprovalCheckResult::", "Rounding::", "])")
                )
            ):
                attr_lines.append(stripped)
            else:
                break
        attr_block = "\n".join(reversed(attr_lines))
        fns[name] = FnItem(
            name=name,
            is_pub=is_pub,
            is_const=is_const,
            params=params,
            ret=ret,
            preceding_attrs=attr_block,
            body=body,
        )
    return fns


def extract_brace_body(cleaned: str, decl_pattern: str) -> str | None:
    m = re.search(decl_pattern, cleaned)
    if not m:
        return None
    brace_start = cleaned.find("{", m.end() - 1)
    if brace_start == -1:
        return None
    depth = 0
    for i in range(brace_start, len(cleaned)):
        if cleaned[i] == "{":
            depth += 1
        elif cleaned[i] == "}":
            depth -= 1
            if depth == 0:
                return cleaned[brace_start + 1 : i]
    return None


def extract_enum_variants(src: str, enum_name: str) -> list[str]:
    cleaned = strip_comments(strip_cfg_tests(src))
    body = extract_brace_body(cleaned, rf"pub\s+enum\s+{re.escape(enum_name)}\b[^{{]*\{{")
    if body is None:
        return []
    variants: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in body:
        if ch in "{([":
            depth += 1
            buf.append(ch)
        elif ch in "})]":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = norm_ws("".join(buf))
            if item:
                variants.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = norm_ws("".join(buf))
    if tail:
        variants.append(tail)
    return variants


def extract_struct_fields(src: str, struct_name: str) -> list[str]:
    cleaned = strip_comments(strip_cfg_tests(src))
    body = extract_brace_body(
        cleaned, rf"pub\s+struct\s+{re.escape(struct_name)}(?:<[^>]*>)?\s*\{{"
    )
    if body is None:
        return []
    return [norm_ws(part) for part in body.split(",") if norm_ws(part)]


def check_while_loops(src: str, filename: str) -> list[str]:
    errors: list[str] = []
    cleaned = strip_comments(src)
    lines = cleaned.splitlines()
    for idx, line in enumerate(lines):
        if re.match(r"^\s*while\b", line):
            window = "\n".join(lines[max(0, idx - 25) : idx])
            if "#[invariant(" not in window:
                errors.append(f"{filename}:{idx + 1}: `while` loop missing `#[invariant(...)]`")
            if "#[variant(" not in window:
                errors.append(f"{filename}:{idx + 1}: `while` loop missing `#[variant(...)]`")
    return errors


def load_mirrored_functions() -> tuple[dict[str, FnItem], dict[str, FnItem]]:
    """Load every expected function from production and mirror, keyed by bare name."""
    prod: dict[str, FnItem] = {}
    cre: dict[str, FnItem] = {}
    prod_files: dict[str, dict[str, FnItem]] = {}
    cre_files: dict[str, dict[str, FnItem]] = {}
    for fn_name, (prod_file, creusot_file) in {
        **EXPECTED_PUBLIC_FUNCTIONS,
        **EXPECTED_INTERNAL_FUNCTIONS,
    }.items():
        if prod_file not in prod_files:
            prod_files[prod_file] = extract_all_fns((PROD_DIR / prod_file).read_text(encoding="utf-8"))
        if creusot_file not in cre_files:
            cre_files[creusot_file] = extract_all_fns(
                (CREUSOT_DIR / creusot_file).read_text(encoding="utf-8")
            )
        prod[fn_name] = prod_files[prod_file][fn_name]
        cre[fn_name] = cre_files[creusot_file][fn_name]
    return (prod, cre)


def run_mutation_self_test() -> int:
    """Negative mutation self-test proving canonicalized parity rejects subtle
    injections across slice-loop and direct-body functions alike."""
    prod, cre = load_mirrored_functions()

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
    ]

    for label, fn_name, p_body, mutated_c_body in mutations:
        assert mutated_c_body != cre[fn_name].body, f"self-test mutation {label} was a no-op"
        err = compare_function_bodies(fn_name, p_body, mutated_c_body)
        if err is None:
            print(f"SELF-TEST FAIL: mutation `{label}` on `{fn_name}` was NOT caught!", file=sys.stderr)
            return 1

    mutated_fns = sorted({fn_name for _, fn_name, _, _ in mutations})
    print(
        f"SELF-TEST OK: {len(mutations)}/{len(mutations)} negative mutations across "
        f"{len(mutated_fns)} functions REJECTED as expected: "
        + ", ".join(label for label, _, _, _ in mutations)
        + "."
    )
    return 0


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        return run_mutation_self_test()

    errors: list[str] = []
    prod_cache: dict[str, str] = {}
    creusot_cache: dict[str, str] = {}

    def read_prod(name: str) -> str:
        if name not in prod_cache:
            prod_cache[name] = (PROD_DIR / name).read_text(encoding="utf-8")
        return prod_cache[name]

    def read_creusot(name: str) -> str:
        if name not in creusot_cache:
            creusot_cache[name] = (CREUSOT_DIR / name).read_text(encoding="utf-8")
        return creusot_cache[name]

    # 1. Check manifest & lockfile pin resolvable creusot-contracts 0.8.0
    cargo_toml = (CREUSOT_ROOT / "Cargo.toml").read_text(encoding="utf-8")
    cargo_lock_path = CREUSOT_ROOT / "Cargo.lock"
    if 'creusot-contracts = "0.8.0"' not in cargo_toml:
        errors.append('verification/creusot/Cargo.toml must pin resolvable creusot-contracts = "0.8.0"')
    if not cargo_lock_path.is_file():
        errors.append("verification/creusot/Cargo.lock missing (run cargo metadata/generate-lockfile)")
    else:
        lock_txt = cargo_lock_path.read_text(encoding="utf-8")
        if 'name = "creusot-contracts"\nversion = "0.8.0"' not in lock_txt:
            errors.append("verification/creusot/Cargo.lock does not resolve creusot-contracts 0.8.0")

    # 2. Check BPS_DENOMINATOR parity
    prod_fp = strip_comments(read_prod("fixed_point.rs"))
    cre_a = strip_comments(read_creusot("kernel_a_fixed_point_guards.rs"))
    const_re = re.compile(r"pub\s+const\s+BPS_DENOMINATOR\s*:\s*u32\s*=\s*10_000\s*;")
    if not const_re.search(prod_fp) or not const_re.search(cre_a):
        errors.append("BPS_DENOMINATOR constant mismatch between fixed_point.rs and kernel_a")

    # 3. Check every public + internal function for signature, contract, AND exact token body parity
    all_expected = {**EXPECTED_PUBLIC_FUNCTIONS, **EXPECTED_INTERNAL_FUNCTIONS}
    exact_direct = 0
    exact_canon_loop = 0

    for fn_name, (prod_file, creusot_file) in all_expected.items():
        prod_fns = extract_all_fns(read_prod(prod_file))
        cre_fns = extract_all_fns(read_creusot(creusot_file))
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
        if "#[ensures(" not in cf.preceding_attrs:
            errors.append(f"{creusot_file}::{fn_name}: missing `#[ensures(...)]` Pearlite contract")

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
        pv = extract_enum_variants(read_prod(prod_file), enum_name)
        cv = extract_enum_variants(read_creusot(creusot_file), enum_name)
        if not pv or pv != cv:
            errors.append(f"Enum {enum_name} mismatch:\n  prod   : {pv}\n  creusot: {cv}")
        enum_checked += 1

    struct_checked = 0
    for struct_name, (prod_file, creusot_file) in EXPECTED_STRUCTS.items():
        pf_fields = extract_struct_fields(read_prod(prod_file), struct_name)
        cf_fields = extract_struct_fields(read_creusot(creusot_file), struct_name)
        if not pf_fields or pf_fields != cf_fields:
            errors.append(
                f"Struct {struct_name} mismatch:\n  prod   : {pf_fields}\n  creusot: {cf_fields}"
            )
        struct_checked += 1

    # 5. Forbidden escapes, conditional-compilation attrs, deprecated macros, and loop hygiene
    forbidden_patterns = [
        (r"#\s*!?\s*\[\s*(?:[A-Za-z_][A-Za-z0-9_]*::)*trusted\b", "forbidden `#[trusted]` escape"),
        (r"#\s*!?\s*\[\s*(?:[A-Za-z_][A-Za-z0-9_]*::)*cfg(?:_attr)?\b", "forbidden conditional-compilation `#[cfg]` / `#[cfg_attr]` attribute"),
        (r"#\s*\[\s*open\b", "deprecated `#[open]` attribute (use `#[logic(open)]` for creusot-contracts 0.8.0)"),
        (r"#\s*\[\s*predicate\b", "deprecated `#[predicate]` attribute (use `#[logic(open)]` for creusot-contracts 0.8.0)"),
        (r"\bunsafe\b", "forbidden `unsafe` block/fn"),
        (r"\.unwrap\s*\(", "forbidden `.unwrap()`"),
        (r"\.expect\s*\(", "forbidden `.expect()`"),
        (r"\bpanic!\s*\(", "forbidden `panic!`"),
    ]
    for path in sorted(CREUSOT_DIR.glob("*.rs")):
        raw = path.read_text(encoding="utf-8")
        cleaned = strip_comments(raw)
        for pat, desc in forbidden_patterns:
            if re.search(pat, cleaned):
                errors.append(f"{path.name}: {desc}")
        errors.extend(check_while_loops(raw, path.name))

    # 6. Core guard check: exceeds_drain_guard must use cross-multiplication, never `/`
    drain_fns = extract_all_fns(read_creusot("kernel_a_fixed_point_guards.rs"))
    if "exceeds_drain_guard" not in drain_fns or "/" in drain_fns["exceeds_drain_guard"].body:
        errors.append("kernel_a_fixed_point_guards.rs::exceeds_drain_guard contains division or missing body")

    if errors:
        print(f"FAIL: {len(errors)} drift/hygiene error(s) detected:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"OK: 0 drift — verified {len(EXPECTED_PUBLIC_FUNCTIONS)} public + "
        f"{len(EXPECTED_INTERNAL_FUNCTIONS)} internal functions "
        f"({exact_direct} direct exact token-for-token bodies incl. Knuth Algorithm D, "
        f"{exact_canon_loop} loop-canonicalized exact token-for-token bodies), "
        f"{enum_checked} enums, {struct_checked} structs, `BPS_DENOMINATOR=10_000`, "
        f"`creusot-contracts=0.8.0` locked, 0 `#[trusted]` escapes, all loops annotated."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
