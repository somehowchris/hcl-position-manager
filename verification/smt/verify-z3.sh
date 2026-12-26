#!/usr/bin/env bash
# Machine-checked Z3 SMT-LIB2 proof runner for crates/hpm-kernel (SPEC-04 §5 / ACCT-004,
# openspec/changes/declarative-desired-state/design.md §5.6 Kernel D,
# docs/specs/14-reth-exex-live-protection-and-onnx.md §3.3 Kernel E).
#
# Fail-closed verification, in layers that each add to a file's failures (none returns early):
#   1. Structure (before z3): each file opens with its only `set-logic`; it uses only
#      declarations, `assert`, `push`/`pop 1`, `echo`, `check-sat`, `get-value` and
#      `(set-option :produce-models true)` (no `check-sat-assuming`, `reset`, `exit`, `eval`,
#      `simplify`, literal `(assert false)`); every `echo` is one single-line
#      `VC-<id>: <text>` or `NEG-<id>: <text>` label and opens a block with exactly one
#      `check-sat`. In a file with VCs nothing but `set-logic`, `set-option`, `define-fun` and
#      `declare-datatype(s)` sits outside the blocks, every block is
#      `(push 1) ... (check-sat) (pop 1)`, a VC asserts its goal before `check-sat`, and a NEG
#      check prints one `get-value` witness. So no echo can print a verdict, no scope can leak
#      into the next block, and no top-level assertion can reach every VC.
#   2. Pinned content (before z3): `PROOF_DIGESTS` pins a digest of every file's preamble and of
#      every labelled block, over the s-expression tokens with comments dropped. A changed
#      model, specification, constant or bound fails until the reviewed change updates the
#      digest (`--print-digests`), as `EXPECTED_CONTRACT_DIGESTS` does for the Pearlite contracts.
#   3. Non-vacuity (z3): every VC's premises, all its assertions except the final goal, must be
#      `sat`, so no contradiction among them makes the VC hold for no input. (A contradiction
#      inside the goal assertion itself is left to layer 2.)
#   4. Ids and verdicts (z3): `PROOF_IDS` pins the exact proof ids of every `.smt2` file. Each id
#      must be echoed exactly once; a missing, duplicated or unlisted id fails, and the directory
#      must hold exactly the listed files. The totals (`EXPECTED_TOTAL=47` positive,
#      `EXPECTED_NEGATIVE_TOTAL=3` negative) are checked against the manifest. Every verdict is
#      bound to the label echoed before it: a `VC-*` check MUST return `unsat` and a `NEG-*`
#      check MUST return `sat` (zero `unknown`, zero errors, zero unlabelled or unanswered checks).
#      Lint-clean, self-contained pure-QF_BV VC blocks whose goal is `(assert (not (and C1..Ck)))`
#      are discharged in parallel via exact De Morgan equivalence under non-incremental
#      `(set-logic QF_BV)` with `sat.threads=1` (`unsat` iff every conjunct is `unsat`).
#   5. Witnesses: every `NEG-*` check MUST print its witness with `get-value`, and the witness is
#      re-checked in exact integer arithmetic: it binds exactly the expected variables and
#      exhibits the regression (`NEG-MUT-01`: the ACCT-004 truncated-division drain bypass;
#      `NEG-D01`: Kernel D's dropped doubled-principal carry; `NEG-E01`: Kernel E's omitted
#      strict `- 1` on `C_max_I1` admitting a zero-remainder tie violating `(I1)`).
#
# `--self-test` applies mutations to copies of the proof files (a relabelled, duplicated or
# swapped VC, a dropped or non-violating witness, a weakened VC-D03, a forged verdict, a vacuous
# or leaking VC, a changed constant) and requires each to be rejected for its expected reason.
# `--print-digests` prints `PROOF_DIGESTS` for the files as they are, after a reviewed change.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

if [[ -n "${Z3_BIN:-}" ]]; then
    Z3="${Z3_BIN}"
elif command -v z3 >/dev/null 2>&1; then
    Z3="$(command -v z3)"
elif [[ -x /home/linuxbrew/.linuxbrew/bin/z3 ]]; then
    Z3="/home/linuxbrew/.linuxbrew/bin/z3"
else
    echo "ERROR: z3 binary not found in PATH or /home/linuxbrew/.linuxbrew/bin/z3" >&2
    exit 1
fi

# Fail-closed proof manifest: file -> its proof ids, in file order.
PROOF_FILES=(
    "kernel_a_fixed_point_and_guards.smt2"
    "kernel_b_allocation_and_nav.smt2"
    "kernel_c_schedule_and_approval.smt2"
    "kernel_d_policy_math.smt2"
    "kernel_e_protection_math.smt2"
    "negative_mutation_drain_guard.smt2"
)
declare -A PROOF_IDS=(
    [kernel_a_fixed_point_and_guards.smt2]="VC-A01 VC-A02 VC-A03 VC-A04 VC-A05 VC-A06a VC-A06a2 VC-A06b VC-A06c VC-A06d VC-A07 VC-A08 VC-A09 VC-A10 VC-A11"
    [kernel_b_allocation_and_nav.smt2]="VC-B01 VC-B02 VC-B03 VC-B04 VC-B05 VC-B06 VC-B07"
    [kernel_c_schedule_and_approval.smt2]="VC-C01 VC-C02 VC-C03 VC-C04 VC-C05"
    [kernel_d_policy_math.smt2]="VC-D01 VC-D02 VC-D03 VC-D04 VC-D05 VC-D06 VC-D07 VC-D08 VC-D09 VC-D10 VC-D11 NEG-D01"
    [kernel_e_protection_math.smt2]="VC-E01 VC-E02 VC-E03 VC-E04 VC-E05 VC-E06 VC-E07 VC-E08 VC-E09 NEG-E01"
    [negative_mutation_drain_guard.smt2]="NEG-MUT-01"
)
EXPECTED_TOTAL=47
EXPECTED_NEGATIVE_TOTAL=3

# Pinned content digests (`--print-digests`): `<file>:PREAMBLE` (every command before the first
# label) and `<file>:<id>` (a labelled block), sha256 of the s-expressions with comments dropped.
declare -A PROOF_DIGESTS=(
    ["kernel_a_fixed_point_and_guards.smt2:PREAMBLE"]="71b47b8072daf9d5"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A01"]="922bcabc51205b58"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A02"]="5c5e47236d2ace39"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A03"]="8f74cd9e1be9cb69"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A04"]="9083acd2eb40b94e"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A05"]="d71a58a47027c411"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A06a"]="29a22ab1da2b8f48"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A06a2"]="cea79a235627344c"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A06b"]="eabde16952a80d6a"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A06c"]="9bd88af8fb56ca5b"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A06d"]="76dbb59392861f29"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A07"]="df087e276cc32a43"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A08"]="2b1c86a8c922887f"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A09"]="f9677375e86460e0"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A10"]="73d1a91417bf689c"
    ["kernel_a_fixed_point_and_guards.smt2:VC-A11"]="ec976297bf2a5e26"
    ["kernel_b_allocation_and_nav.smt2:PREAMBLE"]="d3f04d60bd27fbf4"
    ["kernel_b_allocation_and_nav.smt2:VC-B01"]="02cc4edf1af78328"
    ["kernel_b_allocation_and_nav.smt2:VC-B02"]="04603b5c9b3ab3ab"
    ["kernel_b_allocation_and_nav.smt2:VC-B03"]="9c5f0a5e4086d4fc"
    ["kernel_b_allocation_and_nav.smt2:VC-B04"]="1697975ae622ff56"
    ["kernel_b_allocation_and_nav.smt2:VC-B05"]="1d2a3f380270b43c"
    ["kernel_b_allocation_and_nav.smt2:VC-B06"]="e7fd1ee88f0a476c"
    ["kernel_b_allocation_and_nav.smt2:VC-B07"]="31f966f2e311d6d9"
    ["kernel_c_schedule_and_approval.smt2:PREAMBLE"]="3a1252fd4a2e6a28"
    ["kernel_c_schedule_and_approval.smt2:VC-C01"]="20ed4eaf1ec2ff69"
    ["kernel_c_schedule_and_approval.smt2:VC-C02"]="d1e6d49f955b4057"
    ["kernel_c_schedule_and_approval.smt2:VC-C03"]="483d4def02a7eed0"
    ["kernel_c_schedule_and_approval.smt2:VC-C04"]="011362d9b130d5df"
    ["kernel_c_schedule_and_approval.smt2:VC-C05"]="91dd4c9c0555415a"
    ["kernel_d_policy_math.smt2:PREAMBLE"]="0b917b162687e3e2"
    ["kernel_d_policy_math.smt2:VC-D01"]="62c20e9d11d28674"
    ["kernel_d_policy_math.smt2:VC-D02"]="9daf3f680c77aa9f"
    ["kernel_d_policy_math.smt2:VC-D03"]="b9db0a1bcea9499c"
    ["kernel_d_policy_math.smt2:VC-D04"]="9327db68ca0b81f1"
    ["kernel_d_policy_math.smt2:VC-D05"]="ae79475e9ee2b95d"
    ["kernel_d_policy_math.smt2:VC-D06"]="dbfbfe2aa3b31d67"
    ["kernel_d_policy_math.smt2:VC-D07"]="b9058d6bae47a509"
    ["kernel_d_policy_math.smt2:VC-D08"]="b65d3e5e48c2075d"
    ["kernel_d_policy_math.smt2:VC-D09"]="2c075ff66d5dcf86"
    ["kernel_d_policy_math.smt2:VC-D10"]="ad5c4eef87e40bdc"
    ["kernel_d_policy_math.smt2:VC-D11"]="f301f163f82e5017"
    ["kernel_d_policy_math.smt2:NEG-D01"]="df780c3212ba070c"
    ["kernel_e_protection_math.smt2:PREAMBLE"]="1d7e598cef0adc7a"
    ["kernel_e_protection_math.smt2:VC-E01"]="b35bb983c3477136"
    ["kernel_e_protection_math.smt2:VC-E02"]="11fbb9d34901da47"
    ["kernel_e_protection_math.smt2:VC-E03"]="c1d48969898f2e19"
    ["kernel_e_protection_math.smt2:VC-E04"]="f29876a799c4ef62"
    ["kernel_e_protection_math.smt2:VC-E05"]="a38b1c56f1b7b43d"
    ["kernel_e_protection_math.smt2:VC-E06"]="42193e2fc1e314ee"
    ["kernel_e_protection_math.smt2:VC-E07"]="e33458bd4772267d"
    ["kernel_e_protection_math.smt2:VC-E08"]="64f33f39d5e63e4e"
    ["kernel_e_protection_math.smt2:VC-E09"]="5a86792e5f510445"
    ["kernel_e_protection_math.smt2:NEG-E01"]="124b714cdb22b851"
    ["negative_mutation_drain_guard.smt2:PREAMBLE"]="f2bff959af3b3db4"
    ["negative_mutation_drain_guard.smt2:NEG-MUT-01"]="512ccc7793f10719"
)

MANIFEST_PAYLOAD=""
for fname in "${PROOF_FILES[@]}"; do
    MANIFEST_PAYLOAD+="F"$'\t'"${fname}"$'\n'
done
for fname in "${!PROOF_IDS[@]}"; do
    MANIFEST_PAYLOAD+="I"$'\t'"${fname}"$'\t'"${PROOF_IDS[${fname}]}"$'\n'
done
for key in "${!PROOF_DIGESTS[@]}"; do
    MANIFEST_PAYLOAD+="D"$'\t'"${key}"$'\t'"${PROOF_DIGESTS[${key}]}"$'\n'
done

HPM_Z3_MANIFEST="${MANIFEST_PAYLOAD}" exec python3 -I -B - \
    "${SCRIPT_DIR}" "${Z3}" "${EXPECTED_TOTAL}" "${EXPECTED_NEGATIVE_TOTAL}" "$0" "$@" <<'PY'
from __future__ import annotations

import concurrent.futures
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field

# One single-line label: an id, then printable ASCII without a quote (no echo prints a verdict).
LABEL = re.compile(r'"(?P<id>(?:VC|NEG)-[A-Za-z0-9-]+): [\x20\x21\x23-\x7e]*"')
COMMANDS = {
    "set-logic", "set-option", "define-fun", "declare-datatype", "declare-datatypes",
    "declare-const", "declare-fun", "assert", "push", "pop", "echo", "check-sat", "get-value",
}
OPTIONS = (["set-option", ":produce-models", "true"],)
# Outside the blocks of a file with VCs: definitions only, never an assertion or a scope.
VC_FILE_PREAMBLE = {"set-logic", "set-option", "define-fun", "declare-datatype", "declare-datatypes"}
# Between a block's `(push 1)` (or label) and its `(check-sat)`.
BLOCK_BODY = {"declare-const", "declare-fun", "define-fun", "assert", "set-option"}

# Pure QF_BV self-containment guardrails for sound De Morgan conjunct splitting.
NON_QFBV_TOKENS = frozenset({
    "Int", "Real", "Array", "String", "RegLan", "FloatingPoint", "RoundingMode",
    "forall", "exists", "match", "par", "select", "store",
    "div", "mod", "abs", "to_real", "to_int", "is_int",
})
SMT_TOKEN_RE = re.compile(
    r'\s+|;[^\n]*|([()])|("(?:""|[^"])*")|(\|[^|]*\|)|([^\s();"|]+)|(["|])'
)

U32_MAX = 2**32 - 1
U64_MAX = 2**64 - 1
U128_MAX = 2**128 - 1
BPS_DENOM = 10_000


class SmtError(Exception):
    pass


def available_cpus() -> int:
    try:
        return max(1, len(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        return max(1, os.cpu_count() or 1)


def load_manifest() -> tuple[list[str], dict[str, str], dict[str, str]]:
    proof_files: list[str] = []
    proof_ids: dict[str, str] = {}
    proof_digests: dict[str, str] = {}
    raw = os.environ.get("HPM_Z3_MANIFEST", "")
    for line in raw.splitlines():
        if not line:
            continue
        parts = line.split("\t")
        kind = parts[0]
        if kind == "F":
            proof_files.append(parts[1])
        elif kind == "I":
            proof_ids[parts[1]] = parts[2] if len(parts) > 2 else ""
        elif kind == "D":
            proof_digests[parts[1]] = parts[2] if len(parts) > 2 else ""
    return proof_files, proof_ids, proof_digests


def tokenize(text: str) -> list[str]:
    toks: list[str] = []
    for m in SMT_TOKEN_RE.finditer(text):
        g1, g2, g3, g4, g5 = m.groups()
        if g1 is not None:
            toks.append(g1)
        elif g2 is not None:
            toks.append(g2)
        elif g3 is not None:
            toks.append(g3)
        elif g4 is not None:
            toks.append(g4)
        elif g5 is not None:
            if g5 == '"':
                raise SmtError("unterminated string literal")
            raise SmtError("unterminated quoted symbol")
    return toks


def show(sx) -> str:
    return "(" + " ".join(show(x) for x in sx) + ")" if isinstance(sx, list) else sx


def parse(text: str) -> list:
    toks = tokenize(text)
    pos = 0
    n = len(toks)

    def read():
        nonlocal pos
        tok = toks[pos]
        pos += 1
        if tok == ")":
            raise SmtError("unbalanced ')'")
        if tok != "(":
            return tok
        out = []
        while True:
            if pos >= n:
                raise SmtError("unbalanced '('")
            if toks[pos] == ")":
                pos += 1
                return out
            out.append(read())

    cmds = []
    while pos < n:
        cmd = read()
        if not (isinstance(cmd, list) and cmd and isinstance(cmd[0], str) and cmd[0] not in "()"):
            raise SmtError(f"top-level form {show(cmd)!r} is not a command")
        cmds.append(cmd)
    return cmds


def label_of(cmd) -> tuple[str, str] | None:
    """(id, printed text) of a well-formed label echo, else None."""
    if len(cmd) == 2 and isinstance(cmd[1], str):
        m = LABEL.fullmatch(cmd[1])
        if m:
            return m.group("id"), cmd[1][1:-1]
    return None


def split_cmds(cmds: list) -> tuple[list, list[list]]:
    """(preamble, blocks): a block runs from its `echo` to the command before the next one."""
    preamble: list = []
    blocks: list[list] = []
    for cmd in cmds:
        if cmd[0] == "echo":
            blocks.append([cmd])
        elif blocks:
            blocks[-1].append(cmd)
        else:
            preamble.append(cmd)
    return preamble, blocks


def block_id(block: list) -> str:
    label = label_of(block[0])
    if label is None:
        raise SmtError(f"echo {show(block[0])[:80]} is not a single-line VC-/NEG- label")
    return label[0]


def lint(cmds: list) -> list[str]:
    errors: list[str] = []
    for cmd in cmds:
        head = cmd[0]
        if head not in COMMANDS:
            errors.append(f"forbidden command {head}")
        elif head == "set-option" and cmd not in OPTIONS:
            errors.append(f"forbidden option {show(cmd)}")
        elif head == "echo" and label_of(cmd) is None:
            errors.append(f"echo {show(cmd)[:80]} is not a single-line VC-/NEG- label")
        elif head in ("push", "pop") and cmd != [head, "1"]:
            errors.append(f"{show(cmd)}: scopes open and close one level at a time")
        elif head == "assert" and cmd[1:] == ["false"]:
            errors.append("literal (assert false)")
    if not cmds or cmds[0] != ["set-logic", cmds[0][-1]] or [c[0] for c in cmds].count("set-logic") != 1:
        errors.append("the file must open with its only (set-logic <logic>)")
    preamble, blocks = split_cmds(cmds)
    if not blocks:
        errors.append("no labelled check")
    ids = [(label_of(b[0]) or ("<invalid>", ""))[0] for b in blocks]
    vc_file = any(i.startswith("VC-") for i in ids)
    for cmd in preamble:
        if vc_file and cmd[0] not in VC_FILE_PREAMBLE:
            errors.append(f"{cmd[0]} outside a labelled push/pop block: {show(cmd)[:80]}")
        elif not vc_file and cmd[0] in ("push", "pop", "check-sat", "get-value"):
            errors.append(f"{cmd[0]} before the first label")
    for name, block in zip(ids, blocks):
        heads = [c[0] for c in block[1:]]
        if heads.count("check-sat") != 1:
            errors.append(f"{name}: {heads.count('check-sat')} (check-sat) commands, expected 1")
            continue
        cs = heads.index("check-sat")
        before, after = heads[:cs], heads[cs + 1 :]
        if vc_file:
            if before[:1] != ["push"] or after[-1:] != ["pop"] or heads.count("push") + heads.count("pop") != 2:
                errors.append(f"{name}: not exactly one (push 1) ... (check-sat) ... (pop 1) block")
            body, tail = before[1:], after[:-1]
        else:
            if "push" in heads or "pop" in heads:
                errors.append(f"{name}: a scope in a file without VCs")
            body, tail = before, after
            if body:
                errors.append(f"{name}: commands between the label and (check-sat) in a file without VCs")
        for head in body:
            if head not in BLOCK_BODY:
                errors.append(f"{name}: {head} before (check-sat)")
        if name.startswith("VC-"):
            if "assert" not in body:
                errors.append(f"{name}: no goal asserted before (check-sat)")
            if tail:
                errors.append(f"{name}: commands after (check-sat)")
        elif tail != ["get-value"]:
            errors.append(f"{name}: a NEG check prints exactly one (get-value ...) witness after (check-sat)")
    return errors


def digest(cmds: list) -> str:
    return hashlib.sha256("\n".join(show(c) for c in cmds).encode("utf-8")).hexdigest()[:16]


def compute_digests(cmds: list) -> list[tuple[str, str]]:
    preamble, blocks = split_cmds(cmds)
    if not blocks:
        raise SmtError("no labelled check")
    return [("PREAMBLE", digest(preamble))] + [(block_id(b), digest(b)) for b in blocks]


def build_nonvacuity_plan(cmds: list) -> tuple[str, list[tuple[str, str]]]:
    """Build the premise-satisfiability script (every VC block with its final goal dropped)."""
    preamble, blocks = split_cmds(cmds)
    script = [show(c) for c in preamble]
    expected: list[tuple[str, str]] = []
    for block in blocks:
        bid = block_id(block)
        if not bid.startswith("VC-"):
            continue
        heads = [c[0] for c in block]
        if heads.count("check-sat") != 1:
            raise SmtError(f"{bid}: no single (check-sat)")
        asserts = [i for i, h in enumerate(heads[: heads.index("check-sat")]) if h == "assert"]
        if not asserts:
            raise SmtError(f"{bid}: no goal asserted")
        script.extend(show(c) for i, c in enumerate(block) if i != asserts[-1] and c[0] != "get-value")
        lbl = label_of(block[0])
        assert lbl is not None
        expected.append((bid, lbl[1]))
    if not expected:
        raise SmtError("no VC to check")
    return "\n".join(script) + "\n", expected


def eval_nonvacuity_result(
    rc: int, stdout: str, stderr: str, expected: list[tuple[str, str]]
) -> tuple[list[str], int]:
    lines = stdout.splitlines()
    errors: list[str] = []
    if rc != 0 or stderr.strip():
        errors.append(f"z3 exited with status {rc}: {stderr.strip()[:200]}")
    for k, (vc, text) in enumerate(expected):
        got = lines[2 * k : 2 * k + 2]
        if got != [text, "sat"]:
            verdict = got[1] if len(got) == 2 and got[0] == text else f"unanswered ({got})"
            errors.append(f"{vc}: premises without the goal are {verdict}, not sat (the VC is vacuous)")
    if len(lines) != 2 * len(expected):
        errors.append(f"unexpected z3 output: {lines[2 * len(expected) :][:3]}")
    return errors, len(expected)


# ----------------------------------------------------------------------------
# Sound De Morgan conjunct decomposition for lint-clean, self-contained QF_BV
# ----------------------------------------------------------------------------

def _collect_datatype_decls(dt_decl, syms: set[str]) -> None:
    if not isinstance(dt_decl, list):
        return
    ctors = dt_decl
    if len(dt_decl) >= 3 and dt_decl[0] == "par" and isinstance(dt_decl[2], list):
        ctors = dt_decl[2]
    for ctor in ctors:
        if isinstance(ctor, list) and ctor and isinstance(ctor[0], str):
            syms.add(ctor[0])
            syms.add(f"is-{ctor[0]}")
            for sel in ctor[1:]:
                if isinstance(sel, list) and sel and isinstance(sel[0], str):
                    syms.add(sel[0])


def _collect_preamble_symbols(preamble: list) -> set[str]:
    syms: set[str] = set()
    for cmd in preamble:
        head = cmd[0]
        if head in ("define-fun", "declare-const", "declare-fun") and len(cmd) >= 2 and isinstance(cmd[1], str):
            syms.add(cmd[1])
        elif head == "declare-datatype" and len(cmd) >= 3:
            if isinstance(cmd[1], str):
                syms.add(cmd[1])
            _collect_datatype_decls(cmd[2], syms)
        elif head == "declare-datatypes" and len(cmd) >= 3:
            if isinstance(cmd[1], list):
                for sort_decl in cmd[1]:
                    if isinstance(sort_decl, list) and sort_decl and isinstance(sort_decl[0], str):
                        syms.add(sort_decl[0])
            if isinstance(cmd[2], list):
                for dt_decl in cmd[2]:
                    _collect_datatype_decls(dt_decl, syms)
    return syms


def _is_qfbv_sort(sort) -> bool:
    if sort == "Bool":
        return True
    return (
        isinstance(sort, list)
        and len(sort) == 3
        and sort[0] == "_"
        and sort[1] == "BitVec"
        and isinstance(sort[2], str)
        and sort[2].isdigit()
        and int(sort[2]) > 0
    )


def _iter_atoms(sx):
    if isinstance(sx, list):
        for item in sx:
            yield from _iter_atoms(item)
    else:
        yield sx


def try_split_qfbv_block(
    file_logic: str, preamble_has_options: bool, preamble_syms: set[str], block: list
) -> tuple[str, list[str]] | None:
    """If `block` is a lint-clean, self-contained pure-QF_BV VC block whose final command before
    `(check-sat)` is `(assert (not (and C1 ... Ck)))` (k >= 2), return `(label_text, scripts)`
    with one non-incremental `(set-logic QF_BV)` script per conjunct by De Morgan's Law:
      exists x. Gamma(x) /\\ ~(C1 /\\ ... /\\ Ck)  <=>  exists_i (exists x. Gamma(x) /\\ ~Ci).
    Otherwise return None."""
    if file_logic not in ("ALL", "QF_BV") or preamble_has_options:
        return None
    lbl = label_of(block[0])
    if lbl is None or not lbl[0].startswith("VC-"):
        return None
    if len(block) < 5 or block[1] != ["push", "1"] or block[-2] != ["check-sat"] or block[-1] != ["pop", "1"]:
        return None
    body_cmds = block[2:-2]
    goal = body_cmds[-1]
    if not (
        isinstance(goal, list)
        and len(goal) == 2
        and goal[0] == "assert"
        and isinstance(goal[1], list)
        and len(goal[1]) == 2
        and goal[1][0] == "not"
        and isinstance(goal[1][1], list)
        and len(goal[1][1]) >= 3
        and goal[1][1][0] == "and"
    ):
        return None

    has_bitvec = False
    for cmd in body_cmds:
        head = cmd[0]
        if head == "set-option":
            return None
        if head == "declare-const":
            if len(cmd) != 3 or not _is_qfbv_sort(cmd[2]):
                return None
        elif head == "declare-fun":
            if len(cmd) != 4 or cmd[2] != [] or not _is_qfbv_sort(cmd[3]):
                return None
        elif head == "define-fun":
            if len(cmd) != 5 or not isinstance(cmd[2], list) or not _is_qfbv_sort(cmd[3]):
                return None
            for param in cmd[2]:
                if not (isinstance(param, list) and len(param) == 2 and _is_qfbv_sort(param[1])):
                    return None
        elif head != "assert":
            return None
        for atom in _iter_atoms(cmd):
            if atom == "BitVec":
                has_bitvec = True
            elif atom in NON_QFBV_TOKENS or atom in preamble_syms:
                return None

    if not has_bitvec:
        return None

    prefix = ["(set-logic QF_BV)"] + [show(c) for c in body_cmds[:-1]]
    conjuncts = goal[1][1][1:]
    scripts = [
        "\n".join(prefix + [f"(assert (not {show(c)}))", "(check-sat)"]) + "\n"
        for c in conjuncts
    ]
    return lbl[1], scripts


def aggregate_split_qfbv(
    label_text: str, sub_results: list[tuple[int, str, str, int]]
) -> tuple[int, list[str]]:
    """Aggregate De Morgan conjunct results fail-closed: `unsat` iff ALL conjuncts return
    exit 0, empty stderr, and exact stdout `unsat`."""
    saw_sat = False
    bad_rc = 0
    unexpected: list[str] = []
    for rc, out, err, _ in sub_results:
        if rc != 0 or err.strip():
            bad_rc = bad_rc or rc or 1
            msg = err.strip() or out.strip() or f"z3 exited with status {rc}"
            unexpected.append(f'(error "QF_BV conjunct solver error: {msg[:200]}")')
            continue
        lines = out.splitlines()
        if lines == ["unsat"]:
            continue
        if lines == ["sat"]:
            saw_sat = True
            continue
        unexpected.extend(lines or [f'(error "empty QF_BV conjunct output")'])
    if bad_rc != 0 or unexpected:
        return (bad_rc or 1), [label_text] + unexpected
    if saw_sat:
        return 0, [label_text, "sat"]
    return 0, [label_text, "unsat"]


def reassemble_layer4_output(
    blocks: list[list],
    split_map: dict[int, tuple[int, list[str]]],
    rem_indices: list[int],
    rem_rc: int,
    rem_stdout: str,
) -> tuple[int, str]:
    """Merge non-split incremental output and De Morgan split block outputs in exact block order."""
    leading: list[str] = []
    chunks: list[list[str]] = []
    for line in rem_stdout.splitlines():
        if line.startswith(("VC-", "NEG-")):
            chunks.append([line])
        elif chunks:
            chunks[-1].append(line)
        else:
            leading.append(line)

    rem_by_idx: dict[int, list[str]] = {}
    for pos, bidx in enumerate(rem_indices):
        if pos < len(chunks):
            rem_by_idx[bidx] = chunks[pos]
    extra_chunks = chunks[len(rem_indices) :]

    merged: list[str] = list(leading)
    final_rc = rem_rc
    for bidx in range(len(blocks)):
        if bidx in split_map:
            src, slines = split_map[bidx]
            if src != 0 and final_rc == 0:
                final_rc = src
            merged.extend(slines)
        elif bidx in rem_by_idx:
            merged.extend(rem_by_idx[bidx])
    for chunk in extra_chunks:
        merged.extend(chunk)
    return final_rc, ("\n".join(merged) + ("\n" if merged else ""))


# ----------------------------------------------------------------------------
# Exact-arithmetic NEG-* witness re-checker (Layer 5)
# ----------------------------------------------------------------------------

def parse_witness(text: str):
    tokens = text.replace("(", " ( ").replace(")", " ) ").split()
    pos = 0

    def read():
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError("unexpected end of witness")
        tok = tokens[pos]
        pos += 1
        if tok == ")":
            raise ValueError("unbalanced ')'")
        if tok != "(":
            return tok
        items = []
        while True:
            if pos >= len(tokens):
                raise ValueError("unbalanced '('")
            if tokens[pos] == ")":
                pos += 1
                return items
            items.append(read())

    tree = read()
    if pos != len(tokens):
        raise ValueError("output after the witness")
    return tree


def witness_value(raw):
    if raw == "true":
        return True
    if raw == "false":
        return False
    if isinstance(raw, str) and raw.isdigit():
        return int(raw)
    if isinstance(raw, list) and len(raw) == 2 and raw[0] == "-" and str(raw[1]).isdigit():
        return -int(raw[1])
    raise ValueError(f"unsupported value {raw!r}")


def is_int(x, lo: int, hi: int) -> bool:
    return type(x) is int and lo <= x <= hi


def neg_d01(w: dict) -> list[tuple[str, bool]]:
    accrued, cost, principal = w["accrued"], w["cost"], w["principal"]
    in_domain = all(is_int(x, 0, U128_MAX) for x in (accrued, cost, principal))
    if not in_domain:
        return [("accrued, cost, principal are u128", False)]
    doubled_lo = (2 * principal) % (U128_MAX + 1)
    mutated_met = accrued * accrued >= cost * (doubled_lo + cost)
    exact_met = accrued * accrued >= cost * (2 * principal + cost)
    return [
        ("principal >= 2^127 (2·principal carries)", principal >= 2**127),
        ("the carry-dropping threshold reports a harvest", mutated_met),
        ("accrued² < cost·(2·principal + cost)", not exact_met),
    ]


def neg_mut01(w: dict) -> list[tuple[str, bool]]:
    pre, post, max_bps = w["pre_base"], w["post_base"], w["max_drain_bps"]
    if not (is_int(pre, 1, U64_MAX) and is_int(post, 0, pre - 1) and is_int(max_bps, 0, BPS_DENOM)):
        return [("0 < pre_base <= u64::MAX, post_base < pre_base, max_drain_bps <= 10_000", False)]
    loss = pre - post
    exact_lhs = loss * BPS_DENOM
    exact_rhs = pre * max_bps
    truncated = exact_lhs // pre
    return [
        ("loss == pre_base - post_base", w["loss"] == loss),
        ("exact_lhs == loss·10_000", w["exact_lhs"] == exact_lhs),
        ("exact_rhs == pre_base·max_drain_bps", w["exact_rhs"] == exact_rhs),
        ("truncated_bps == exact_lhs / pre_base", w["truncated_bps"] == truncated),
        ("exact_breach is true", w["exact_breach"] is True and exact_lhs > exact_rhs),
        ("mutated_breach is false", w["mutated_breach"] is False and not truncated > max_bps),
    ]


def neg_e01(w: dict) -> list[tuple[str, bool]]:
    delta_loss = w["delta_loss"]
    p_mat = w["p_mat"]
    p_incl = w["p_incl"]
    m_tier = w["m_tier"]
    c_max_mutated = w["c_max_mutated"]
    in_domain = (
        is_int(delta_loss, 1, U128_MAX)
        and is_int(p_mat, 1, BPS_DENOM)
        and is_int(p_incl, 1, BPS_DENOM)
        and is_int(m_tier, BPS_DENOM, U32_MAX)
        and is_int(c_max_mutated, 1, U128_MAX)
    )
    if not in_domain:
        return [("delta_loss, p_mat, p_incl, m_tier, c_max_mutated are in valid positive ranges", False)]
    p_val = delta_loss * p_mat * p_incl
    denom = m_tier * BPS_DENOM
    mutated_floor = p_val // denom
    strict_ceiling = (p_val - 1) // denom
    i1_holds = p_val > c_max_mutated * denom
    return [
        ("c_max_mutated == floor(P / D)", c_max_mutated == mutated_floor),
        ("c_max_mutated exceeds strict C_max_I1 = floor((P - 1) / D)", c_max_mutated > strict_ceiling),
        ("c_max_mutated ties LHS == RHS and violates strict (I1)", (not i1_holds) and p_val == c_max_mutated * denom),
    ]


WITNESS_SPECS = {
    "NEG-D01": (("accrued", "cost", "principal"), neg_d01),
    "NEG-E01": (("delta_loss", "p_mat", "p_incl", "m_tier", "c_max_mutated"), neg_e01),
    "NEG-MUT-01": (
        ("pre_base", "post_base", "max_drain_bps", "loss", "exact_lhs", "exact_rhs",
         "truncated_bps", "exact_breach", "mutated_breach"),
        neg_mut01,
    ),
}


def check_witness(neg_id: str, text: str) -> str | None:
    if neg_id not in WITNESS_SPECS:
        return f"witness: no witness specification for {neg_id}"
    names, check = WITNESS_SPECS[neg_id]
    if not text.strip():
        return f"witness: {neg_id} printed no get-value witness"
    try:
        tree = parse_witness(text)
        if not isinstance(tree, list) or not all(isinstance(p, list) and len(p) == 2 for p in tree):
            raise ValueError("not a get-value binding list")
        got = tuple(p[0] for p in tree)
        if got != names:
            raise ValueError(f"binds {list(got)}, expected {list(names)}")
        witness = {name: witness_value(raw) for name, raw in tree}
    except ValueError as err:
        return f"witness: {neg_id}: {err}"
    failed = [claim for claim, holds in check(witness) if not holds]
    if failed:
        return f"witness: {neg_id} does not exhibit the regression: {'; '.join(failed)}"
    return None


# ----------------------------------------------------------------------------
# Leaf-only Z3 execution helpers (submitted only to z3_pool — never nested!)
# ----------------------------------------------------------------------------

def run_z3_stdin(
    z3_bin: str, script: str, extra_args: tuple[str, ...] = (), merge_stderr: bool = False
) -> tuple[int, str, str, int, int]:
    t0 = time.perf_counter_ns()
    try:
        if merge_stderr:
            proc = subprocess.run(
                [z3_bin, *extra_args, "-in"],
                input=script,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=600,
            )
            t1 = time.perf_counter_ns()
            return proc.returncode, proc.stdout, "", t0, t1
        proc = subprocess.run(
            [z3_bin, *extra_args, "-in"],
            input=script,
            capture_output=True,
            text=True,
            timeout=600,
        )
        t1 = time.perf_counter_ns()
        return proc.returncode, proc.stdout, proc.stderr, t0, t1
    except (OSError, subprocess.SubprocessError) as err:
        t1 = time.perf_counter_ns()
        return 1, "", str(err), t0, t1


def run_z3_file(z3_bin: str, fpath: str) -> tuple[int, str, str, int, int]:
    t0 = time.perf_counter_ns()
    try:
        proc = subprocess.run(
            [z3_bin, fpath],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=600,
        )
        t1 = time.perf_counter_ns()
        return proc.returncode, proc.stdout, "", t0, t1
    except (OSError, subprocess.SubprocessError) as err:
        t1 = time.perf_counter_ns()
        return 1, str(err), "", t0, t1


# ----------------------------------------------------------------------------
# File verification pipeline (Layers 1..5)
# ----------------------------------------------------------------------------

@dataclass
class FilePlan:
    fname: str
    fpath: str
    early_error: str | None = None
    bad_count: int = 0
    err_lines: list[str] = field(default_factory=list)
    digest_rows: int = 0
    needs_nonvacuity: bool = False
    nonvacuity_script: str | None = None
    nonvacuity_expected: list[tuple[str, str]] = field(default_factory=list)
    nonvacuity_future: concurrent.futures.Future | None = None
    blocks: list[list] = field(default_factory=list)
    split_specs: dict[int, tuple[str, list[str]]] = field(default_factory=dict)
    split_futures: dict[int, list[concurrent.futures.Future]] = field(default_factory=dict)
    rem_indices: list[int] = field(default_factory=list)
    rem_script: str | None = None
    rem_future: concurrent.futures.Future | None = None
    raw_future: concurrent.futures.Future | None = None


@dataclass
class FileResult:
    ok: bool
    unsat: int
    sat: int
    digests: int
    stdout_lines: list[str]
    stderr_lines: list[str]


def prepare_file(
    dir_path: str, fname: str, proof_ids: dict[str, str], proof_digests: dict[str, str]
) -> FilePlan:
    fpath = os.path.join(dir_path, fname)
    plan = FilePlan(fname=fname, fpath=fpath)
    if fname not in proof_ids:
        plan.early_error = f"FAIL [{fname}]: not in the proof manifest"
        return plan
    if not os.path.isfile(fpath):
        plan.early_error = f"FAIL [{fname}]: missing proof file {fpath}"
        return plan

    ids_str = proof_ids[fname]
    plan.needs_nonvacuity = f" VC-" in f" {ids_str} "

    cmds: list | None = None
    parse_err: str | None = None
    try:
        with open(fpath, encoding="utf-8") as f:
            cmds = parse(f.read())
    except (SmtError, OSError, UnicodeDecodeError) as err:
        parse_err = str(err)

    # Layer 1: structure, before any solver runs.
    lint_errors: list[str]
    if parse_err is not None:
        lint_errors = [parse_err]
    else:
        assert cmds is not None
        lint_errors = lint(cmds)
    if lint_errors:
        for line in lint_errors:
            plan.err_lines.append(f"FAIL [{fname}]: lint: {line}")
        plan.bad_count += 1

    # Layer 2: pinned content digests.
    if parse_err is not None:
        plan.err_lines.append(f"FAIL [{fname}]: content digests: {parse_err}")
        plan.bad_count += 1
    else:
        assert cmds is not None
        try:
            d_rows = compute_digests(cmds)
        except SmtError as err:
            plan.err_lines.append(f"FAIL [{fname}]: content digests: {err}")
            plan.bad_count += 1
        else:
            digest_seen: set[str] = set()
            for key, val in d_rows:
                plan.digest_rows += 1
                if key in digest_seen:
                    plan.err_lines.append(f"FAIL [{fname}]: {key} content appears twice")
                    plan.bad_count += 1
                    continue
                digest_seen.add(key)
                pinned = proof_digests.get(f"{fname}:{key}", "")
                if val != pinned:
                    plan.err_lines.append(
                        f"FAIL [{fname}]: {key} content digest {val} != pinned {pinned or '<none>'} "
                        "(review the proof change, then run `verify-z3.sh --print-digests` and update PROOF_DIGESTS)"
                    )
                    plan.bad_count += 1
            prefix = f"{fname}:"
            for full_key in proof_digests:
                if full_key.startswith(prefix):
                    short_key = full_key[len(prefix) :]
                    if short_key not in digest_seen:
                        plan.err_lines.append(f"FAIL [{fname}]: pinned {short_key} content is missing")
                        plan.bad_count += 1
            if plan.digest_rows == 0:
                plan.err_lines.append(f"FAIL [{fname}]: no content digests")
                plan.bad_count += 1

    # Layer 3 plan: non-vacuity of VC premises.
    if plan.needs_nonvacuity:
        if parse_err is not None:
            plan.err_lines.append(f"FAIL [{fname}]: non-vacuity: {parse_err}")
            plan.bad_count += 1
        else:
            assert cmds is not None
            try:
                plan.nonvacuity_script, plan.nonvacuity_expected = build_nonvacuity_plan(cmds)
            except SmtError as err:
                plan.err_lines.append(f"FAIL [{fname}]: non-vacuity: {err}")
                plan.bad_count += 1

    # Layer 4 plan: if lint-clean and contains self-contained pure-QF_BV conjunctive VC(s),
    # split those blocks via exact De Morgan equivalence; otherwise run raw `z3 <fpath>`.
    if not lint_errors and cmds is not None:
        preamble, blocks = split_cmds(cmds)
        file_logic = cmds[0][1]
        preamble_has_options = any(c[0] == "set-option" for c in preamble)
        preamble_syms = _collect_preamble_symbols(preamble)
        split_specs: dict[int, tuple[str, list[str]]] = {}
        for bidx, block in enumerate(blocks):
            spec = try_split_qfbv_block(file_logic, preamble_has_options, preamble_syms, block)
            if spec is not None:
                split_specs[bidx] = spec
        if split_specs:
            plan.blocks = blocks
            plan.split_specs = split_specs
            plan.rem_indices = [i for i in range(len(blocks)) if i not in split_specs]
            if plan.rem_indices:
                rem_cmds = list(preamble)
                for bidx in plan.rem_indices:
                    rem_cmds.extend(blocks[bidx])
                plan.rem_script = "\n".join(show(c) for c in rem_cmds) + "\n"

    return plan


def submit_split_jobs(plan: FilePlan, z3_bin: str, z3_pool: concurrent.futures.ThreadPoolExecutor) -> None:
    if plan.early_error is not None or not plan.split_specs:
        return
    for bidx, (_, scripts) in plan.split_specs.items():
        plan.split_futures[bidx] = [
            z3_pool.submit(run_z3_stdin, z3_bin, script, ("sat.threads=1",), False)
            for script in scripts
        ]


def submit_main_z3_jobs(plan: FilePlan, z3_bin: str, z3_pool: concurrent.futures.ThreadPoolExecutor) -> None:
    if plan.early_error is not None:
        return
    if plan.split_specs:
        if plan.rem_script is not None:
            plan.rem_future = z3_pool.submit(
                run_z3_stdin, z3_bin, plan.rem_script, ("sat.threads=1",), True
            )
    else:
        plan.raw_future = z3_pool.submit(run_z3_file, z3_bin, plan.fpath)


def submit_nonvacuity_job(plan: FilePlan, z3_bin: str, z3_pool: concurrent.futures.ThreadPoolExecutor) -> None:
    if plan.early_error is not None:
        return
    if plan.nonvacuity_script is not None:
        plan.nonvacuity_future = z3_pool.submit(run_z3_stdin, z3_bin, plan.nonvacuity_script, (), False)


def finish_file(plan: FilePlan, proof_ids: dict[str, str]) -> FileResult:
    if plan.early_error is not None:
        return FileResult(False, 0, 0, 0, [], [plan.early_error])

    fname = plan.fname
    bad_count = plan.bad_count
    err_lines = list(plan.err_lines)
    vc_premises = 0

    # Collect Layer 3 non-vacuity result.
    if plan.nonvacuity_future is not None:
        nv_rc, nv_out, nv_err, _, _ = plan.nonvacuity_future.result()
        nv_errors, nv_count = eval_nonvacuity_result(nv_rc, nv_out, nv_err, plan.nonvacuity_expected)
        if nv_errors:
            for line in nv_errors:
                err_lines.append(f"FAIL [{fname}]: non-vacuity: {line}")
            bad_count += 1
        else:
            vc_premises = nv_count

    # Collect Layer 4 Z3 result(s).
    if plan.split_specs:
        split_map: dict[int, tuple[int, list[str]]] = {}
        t_starts: list[int] = []
        t_ends: list[int] = []
        for bidx, (label_text, _) in plan.split_specs.items():
            sub_res = []
            for fut in plan.split_futures[bidx]:
                rc, out, err, t0, t1 = fut.result()
                t_starts.append(t0)
                t_ends.append(t1)
                sub_res.append((rc, out, err, t1 - t0))
            split_map[bidx] = aggregate_split_qfbv(label_text, sub_res)
        if plan.rem_future is not None:
            rem_rc, rem_out, _, t0, t1 = plan.rem_future.result()
            t_starts.append(t0)
            t_ends.append(t1)
        else:
            rem_rc, rem_out = 0, ""
        z3_status, output = reassemble_layer4_output(
            plan.blocks, split_map, plan.rem_indices, rem_rc, rem_out
        )
        elapsed_ms = (max(t_ends) - min(t_starts)) // 1_000_000 if t_starts else 0
    else:
        assert plan.raw_future is not None
        z3_status, output, _, t0, t1 = plan.raw_future.result()
        elapsed_ms = (t1 - t0) // 1_000_000

    # Parse Layer 4 verdicts and Layer 5 witnesses.
    unsat_count = 0
    sat_count = 0
    label = ""
    witness_id = ""
    witness = ""
    seen_ids: list[str] = []
    witness_pairs: list[tuple[str, str]] = []

    for line in output.splitlines():
        if line.startswith(("VC-", "NEG-")):
            if label:
                err_lines.append(f"FAIL [{fname}]: {label} produced no verdict")
                bad_count += 1
            if witness_id:
                witness_pairs.append((witness_id, witness))
                witness_id = ""
            label = line.split(":", 1)[0]
            seen_ids.append(label)
        elif line == "unsat":
            if label.startswith("VC-"):
                unsat_count += 1
            else:
                err_lines.append(f"FAIL [{fname}]: 'unsat' for '{label or '<unlabelled>'}' (only VC-* may be unsat)")
                bad_count += 1
            label = ""
        elif line == "sat":
            if label.startswith("NEG-"):
                sat_count += 1
                witness_id = label
                witness = ""
            else:
                err_lines.append(f"FAIL [{fname}]: 'sat' counterexample for '{label or '<unlabelled>'}'")
                bad_count += 1
            label = ""
        elif line == "unknown" or "error" in line or "Error" in line:
            err_lines.append(f"FAIL [{fname}]: unexpected Z3 output: {line}")
            bad_count += 1
        else:
            if witness_id:
                witness += line + "\n"

    if label:
        err_lines.append(f"FAIL [{fname}]: {label} produced no verdict")
        bad_count += 1
    if witness_id:
        witness_pairs.append((witness_id, witness))
    if z3_status != 0:
        err_lines.append(f"FAIL [{fname}]: z3 exited with status {z3_status}")
        bad_count += 1

    # Exactly the manifest's ids, each once.
    seen_count: dict[str, int] = {}
    for sid in seen_ids:
        seen_count[sid] = seen_count.get(sid, 0) + 1

    expected_unsat = 0
    expected_sat = 0
    expected_ids = proof_ids[fname].split()
    expected_set = set(expected_ids)
    for eid in expected_ids:
        if eid.startswith("NEG-"):
            expected_sat += 1
        else:
            expected_unsat += 1
        cnt = seen_count.get(eid, 0)
        if cnt == 0:
            err_lines.append(f"FAIL [{fname}]: missing proof id {eid}")
            bad_count += 1
        elif cnt > 1:
            err_lines.append(f"FAIL [{fname}]: duplicate proof id {eid} ({cnt} times)")
            bad_count += 1
    for sid in seen_count:
        if sid not in expected_set:
            err_lines.append(f"FAIL [{fname}]: unlisted proof id {sid}")
            bad_count += 1

    # Every NEG-* witness, re-checked in exact arithmetic.
    for wid, wtext in witness_pairs:
        werr = check_witness(wid, wtext)
        if werr is not None:
            err_lines.append(werr)
            err_lines.append(f"FAIL [{fname}]: {wid} witness rejected")
            bad_count += 1

    if expected_unsat > 0 and vc_premises != expected_unsat:
        err_lines.append(f"FAIL [{fname}]: {vc_premises} VC premise sets checked, expected {expected_unsat}")
        bad_count += 1

    if bad_count != 0 or unsat_count != expected_unsat or sat_count != expected_sat:
        err_lines.append(
            f"FAIL [{fname}]: expected ids [{proof_ids[fname]}] ({expected_unsat} unsat, {expected_sat} sat), "
            f"got unsat={unsat_count}, sat={sat_count}, bad={bad_count}"
        )
        err_lines.append(output.rstrip("\n"))
        return FileResult(False, 0, 0, 0, [], err_lines)

    out_lines: list[str] = []
    if expected_sat == 0:
        out_lines.append(
            f"[PASS] {fname:<40s}  {unsat_count:2d}/{expected_unsat:2d} VCs unsat, premises sat, "
            f"{plan.digest_rows} digests  ({elapsed_ms} ms)"
        )
    elif expected_unsat == 0:
        out_lines.append(
            f"[PASS] {fname:<40s}  {sat_count}/{expected_sat} NEG sat, witness checked, "
            f"{plan.digest_rows} digests  ({elapsed_ms} ms)"
        )
        out_lines.append(f"--- {fname} negative mutation counterexample ---")
        out_lines.extend(_neg_tail_lines(output))
    else:
        out_lines.append(
            f"[PASS] {fname:<40s}  {unsat_count:2d}/{expected_unsat:2d} VCs unsat, premises sat + "
            f"{sat_count}/{expected_sat} NEG sat, witness checked, {plan.digest_rows} digests  ({elapsed_ms} ms)"
        )
        out_lines.append(f"--- {fname} negative mutation counterexample ---")
        out_lines.extend(_neg_tail_lines(output))
    return FileResult(True, unsat_count, sat_count, plan.digest_rows, out_lines, err_lines)


def _neg_tail_lines(output: str) -> list[str]:
    lines = output.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("NEG-"):
            return lines[i:]
    return []


def verify_file(
    dir_path: str,
    fname: str,
    z3_bin: str,
    proof_ids: dict[str, str],
    proof_digests: dict[str, str],
    z3_pool: concurrent.futures.ThreadPoolExecutor,
) -> FileResult:
    plan = prepare_file(dir_path, fname, proof_ids, proof_digests)
    submit_split_jobs(plan, z3_bin, z3_pool)
    submit_main_z3_jobs(plan, z3_bin, z3_pool)
    submit_nonvacuity_job(plan, z3_bin, z3_pool)
    return finish_file(plan, proof_ids)


def check_manifest(
    dir_path: str,
    proof_files: list[str],
    proof_ids: dict[str, str],
    proof_digests: dict[str, str],
    expected_total: int,
    expected_negative_total: int,
) -> tuple[bool, list[str]]:
    errors: list[str] = []
    listed: set[str] = set()
    positive = 0
    negative = 0
    for fname in proof_files:
        listed.add(fname)
        if fname not in proof_ids:
            errors.append(f"FAIL: {fname} has no proof ids in the manifest")
            continue
        for pid in proof_ids[fname].split():
            if pid.startswith("NEG-"):
                negative += 1
            else:
                positive += 1
    for fname in proof_ids:
        if fname not in listed:
            errors.append(f"FAIL: {fname} has proof ids but is not in PROOF_FILES")
    for key in proof_digests:
        fname = key.split(":", 1)[0]
        if fname not in listed:
            errors.append(f"FAIL: pinned digest {key} names no listed proof file")
    for p in sorted(pathlib.Path(dir_path).glob("*.smt2")):
        if p.name not in listed:
            errors.append(f"FAIL: unlisted proof file {p.name} would never run")
    if positive != expected_total or negative != expected_negative_total:
        errors.append(
            f"FAIL: manifest lists {positive} positive and {negative} negative proof ids, "
            f"expected {expected_total} and {expected_negative_total}"
        )
    return (len(errors) == 0), errors


def run_suite(
    script_dir: str,
    z3_bin: str,
    proof_files: list[str],
    proof_ids: dict[str, str],
    proof_digests: dict[str, str],
    expected_total: int,
    expected_negative_total: int,
) -> int:
    ver_proc = subprocess.run([z3_bin, "--version"], capture_output=True, text=True, check=True)
    z3_ver = ver_proc.stdout.strip()
    print("=== HPM Formal Kernel Z3 SMT-LIB2 Verification ===")
    print(f"Solver : {z3_ver} ({z3_bin})")
    print("")

    ok, m_errs = check_manifest(
        script_dir, proof_files, proof_ids, proof_digests, expected_total, expected_negative_total
    )
    if not ok:
        for e in m_errs:
            print(e, file=sys.stderr)
        return 1

    total_start_ns = time.perf_counter_ns()
    z3_workers = min(available_cpus(), 16)
    plans = [prepare_file(script_dir, fname, proof_ids, proof_digests) for fname in proof_files]

    with concurrent.futures.ThreadPoolExecutor(max_workers=z3_workers) as z3_pool:
        # Submit split QF_BV conjuncts first (LPT critical path), then remaining Layer 4, then Layer 3.
        for plan in plans:
            submit_split_jobs(plan, z3_bin, z3_pool)
        for plan in plans:
            submit_main_z3_jobs(plan, z3_bin, z3_pool)
        for plan in plans:
            submit_nonvacuity_job(plan, z3_bin, z3_pool)

        total_vcs = 0
        total_negative = 0
        total_digests = 0
        for plan in plans:
            res = finish_file(plan, proof_ids)
            for e in res.stderr_lines:
                print(e, file=sys.stderr)
            if not res.ok:
                return 1
            for o in res.stdout_lines:
                print(o)
            total_vcs += res.unsat
            total_negative += res.sat
            total_digests += res.digests

    if total_digests != len(proof_digests):
        print(f"FAIL: {total_digests} content digests checked, {len(proof_digests)} pinned", file=sys.stderr)
        return 1
    if total_vcs != expected_total or total_negative != expected_negative_total:
        print(
            f"FAIL: expected {expected_total} positive and {expected_negative_total} negative verdicts, "
            f"got {total_vcs} and {total_negative}",
            file=sys.stderr,
        )
        return 1

    total_ms = (time.perf_counter_ns() - total_start_ns) // 1_000_000
    print("")
    print(
        f"SUMMARY: {total_vcs}/{expected_total} positive VCs proved (unsat, premises sat) + "
        f"{total_negative}/{expected_negative_total} negative mutations refuted (sat, witnesses re-checked); "
        f"structure linted and {total_digests}/{len(proof_digests)} pinned content digests matched; {total_ms} ms."
    )
    return 0


# ----------------------------------------------------------------------------
# Self-test mutation suite
# ----------------------------------------------------------------------------

def _mut_block(text: str, label: str) -> tuple[int, int]:
    start = text.index(f'(echo "{label}:')
    end = text.index("(pop 1)", start) + len("(pop 1)")
    return start, end


def _vc_d11_replaced_by_second_vc_d10(text: str) -> str:
    s10, e10 = _mut_block(text, "VC-D10")
    s11, e11 = _mut_block(text, "VC-D11")
    return text[:s11] + text[s10:e10] + text[e11:]


def _mut_replace(old: str, new: str):
    def apply(text: str) -> str:
        if text.count(old) != 1:
            raise RuntimeError(f"mutation anchor {old!r} found {text.count(old)} times")
        return text.replace(old, new)
    return apply


def _mut_chain(*applies):
    def apply(text: str) -> str:
        for step in applies:
            text = step(text)
        return text
    return apply


def _mut_in_block(label: str, old: str, new: str):
    def apply(text: str) -> str:
        start, end = _mut_block(text, label)
        return text[:start] + _mut_replace(old, new)(text[start:end]) + text[end:]
    return apply


def _mut_body_replaced_by(label: str, donor: str):
    def apply(text: str) -> str:
        ds, de = _mut_block(text, donor)
        donor_body = text[text.index("\n", ds) + 1 : de]
        start, end = _mut_block(text, label)
        return text[: text.index("\n", start) + 1] + donor_body + text[end:]
    return apply


def _mut_pop_removed(label: str):
    def apply(text: str) -> str:
        _, end = _mut_block(text, label)
        return text[: end - len("(pop 1)")] + text[end:]
    return apply


_B = "kernel_b_allocation_and_nav.smt2"
_D = "kernel_d_policy_math.smt2"
_E = "kernel_e_protection_math.smt2"
_N = "negative_mutation_drain_guard.smt2"
_VC_D03_OVERFLOW_REQUIRED = (
    "  (=> (and (> len 0) (<= len max_entries) (not has_zero) (> sum U128_MAX))\n"
    "      (= result AllocOverflow))\n"
)

MUTATIONS = {
    # P2-1: VC-D11 swapped for a second VC-D10, and NEG-D01's witness dropped or weakened.
    "vc_d11_replaced_by_second_vc_d10": (_D, _vc_d11_replaced_by_second_vc_d10, "duplicate proof id VC-D10"),
    "neg_d01_witness_removed": (
        _D, _mut_replace("(get-value (accrued cost principal))\n", ""), "NEG-D01 printed no get-value witness"),
    "neg_d01_witness_drops_principal": (
        _D, _mut_replace("(get-value (accrued cost principal))", "(get-value (accrued cost))"),
        "binds ['accrued', 'cost'], expected ['accrued', 'cost', 'principal']"),
    "neg_d01_witness_not_a_violation": (
        _D, _mut_replace("(assert (not exact_met))", "(assert exact_met)"),
        "NEG-D01 does not exhibit the regression"),
    # P2-3: VC-D03 reporting SumMismatch where Rust returns Overflow.
    "vc_d03_overflow_reported_as_sum_mismatch": (
        _D, _mut_replace("(ite (= attribution AttrOverflow) AllocOverflow SumMismatch)", "SumMismatch"),
        "'sat' counterexample for 'VC-D03'"),
    # Sibling gaps: an id relabelled in another file, an unlisted VC, the ACCT-004 file.
    "vc_c05_relabelled_as_vc_c04": (
        "kernel_c_schedule_and_approval.smt2", _mut_replace('(echo "VC-C05:', '(echo "VC-C04:'),
        "missing proof id VC-C05"),
    "vc_b04_label_dropped": (
        "kernel_b_allocation_and_nav.smt2",
        _mut_replace('(echo "VC-B04: verify_claim_attribution conservation and anti-over-attribution")\n', ""),
        "'unsat' for '<unlabelled>'"),
    "vc_d12_unlisted_vc_appended": (
        _D, lambda text: text + '\n(echo "VC-D12: unlisted")\n(push 1)\n(assert false)\n(check-sat)\n(pop 1)\n',
        "unlisted proof id VC-D12"),
    "neg_mut01_witness_removed": (
        _N, lambda text: text[: text.index("(get-value")], "NEG-MUT-01 printed no get-value witness"),
    "neg_mut01_relabelled": (
        _N, _mut_replace('(echo "NEG-MUT-01:', '(echo "NEG-MUT-02:'), "missing proof id NEG-MUT-01"),
    "neg_mut01_breach_not_missed": (
        _N, _mut_replace("(assert (not mutated_breach))", "(assert mutated_breach)"),
        "NEG-MUT-01 does not exhibit the regression"),
    "unlisted_proof_file": ("<dir>", None, "unlisted proof file kernel_e_unlisted.smt2"),
    # Pinned content: a proof id kept over another proof, P2-3 reverted in the model and the
    # specification together, a constant changed, a comparison flipped in model and spec.
    "vc_d11_body_replaced_by_vc_d10": (_D, _mut_body_replaced_by("VC-D11", "VC-D10"), "VC-D11 content digest"),
    "vc_d03_overflow_reverted_in_model_and_spec": (
        _D,
        _mut_chain(
            _mut_replace("(ite (= attribution AttrOverflow) AllocOverflow SumMismatch)", "SumMismatch"),
            _mut_replace("(not has_zero) (<= sum U128_MAX) (not (= sum total))", "(not has_zero) (not (= sum total))"),
            _mut_replace(_VC_D03_OVERFLOW_REQUIRED, ""),
        ),
        "VC-D03 content digest",
    ),
    "kernel_d_bps_denominator_changed": (
        _D, _mut_replace("(define-fun BPS_DENOM () Int 10000)", "(define-fun BPS_DENOM () Int 1000)"),
        "PREAMBLE content digest"),
    "vc_d11_skew_inclusive_in_model_and_spec": (
        _D,
        _mut_chain(
            _mut_in_block("VC-D11", "(ite (> skew max_age) Stale Fresh)", "(ite (>= skew max_age) Stale Fresh)"),
            _mut_in_block("VC-D11", "(and (<= (- now gate_ts) max_age) (<= (- gate_ts now) max_age))",
                          "(and (< (- now gate_ts) max_age) (< (- gate_ts now) max_age))"),
        ),
        "VC-D11 content digest",
    ),
    # Structure: a verdict printed by an echo, a label that prints a verdict line, a scope that
    # leaks into the next block, a check that assumes false.
    "vc_d07_verdict_forged_by_echo": (
        _D, _mut_in_block("VC-D07", "(check-sat)", '(echo "unsat")'), "is not a single-line VC-/NEG- label"),
    "vc_d07_label_prints_a_verdict_line": (
        _D,
        _mut_chain(
            _mut_replace('(echo "VC-D07: evaluate_time_gate opening iff, deferral time and monotonicity")',
                         '(echo "VC-D07: evaluate_time_gate opening iff, deferral time and monotonicity\nunsat")'),
            _mut_in_block("VC-D07", "(check-sat)\n", ""),
        ),
        "is not a single-line VC-/NEG- label",
    ),
    "vc_b01_pop_removed": (_B, _mut_pop_removed("VC-B01"), "VC-B01: not exactly one (push 1)"),
    "vc_b04_check_sat_assuming_false": (
        _B, _mut_in_block("VC-B04", "(check-sat)", "(check-sat-assuming (false))"),
        "forbidden command check-sat-assuming"),
    "vc_d05_assert_false": (
        _D, _mut_in_block("VC-D05", "(check-sat)", "(assert false)\n(check-sat)"), "literal (assert false)"),
    # Non-vacuity: a contradiction among a VC's premises, or before every VC of a file.
    "vc_d01_contradictory_premise": (
        _D, _mut_in_block("VC-D01", "(assert (and (in_u128 ah)", "(assert (and (< ah 0) (in_u128 ah)"),
        "VC-D01: premises without the goal are unsat"),
    "kernel_b_preamble_contradiction": (
        _B, _mut_replace("(define-fun U128_MAX () Int (- POW2_128 1))\n",
                         "(define-fun U128_MAX () Int (- POW2_128 1))\n(assert (< U128_MAX 0))\n"),
        "VC-B07: premises without the goal are unsat"),
    # Kernel E (protection_math): C_max_I1 minus-one dropped, NEG-E01 non-violating witness, swapped body.
    "vc_e04_drops_strict_minus_one": (
        _E, _mut_in_block("VC-E04", "(define-fun c_max_i1 () Int (sat_sub q_ceil 1))", "(define-fun c_max_i1 () Int q_ceil)"),
        "'sat' counterexample for 'VC-E04'"),
    "neg_e01_witness_not_a_violation": (
        _E, _mut_replace("(assert (not (i1_holds delta_loss c_max_mutated p_prod m_scaled)))",
                         "(assert (i1_holds delta_loss c_max_mutated p_prod m_scaled))"),
        "NEG-E01 does not exhibit the regression"),
    "vc_e05_body_replaced_by_vc_e04": (_E, _mut_body_replaced_by("VC-E05", "VC-E04"), "VC-E05 content digest"),
}


def run_self_test(
    script_dir: str,
    z3_bin: str,
    proof_files: list[str],
    proof_ids: dict[str, str],
    proof_digests: dict[str, str],
    expected_total: int,
    expected_negative_total: int,
) -> int:
    ok, _ = check_manifest(
        script_dir, proof_files, proof_ids, proof_digests, expected_total, expected_negative_total
    )
    if not ok:
        print("SELF-TEST FAIL: the unmutated manifest does not pass", file=sys.stderr)
        return 1

    baseline_files: list[str] = []
    for fname, _, _ in MUTATIONS.values():
        if fname != "<dir>" and fname not in baseline_files:
            baseline_files.append(fname)

    src_dir = pathlib.Path(script_dir)
    source_cache = {fname: (src_dir / fname).read_text(encoding="utf-8") for fname in baseline_files}

    cpus = available_cpus()
    z3_workers = min(cpus, 16)
    outer_workers = min(max(cpus, 4), 16)

    # Deadlock-free dual-pool architecture: outer_pool orchestrates files/mutations and ONLY
    # submits leaf z3 subprocesses to z3_pool (which never waits on any other future).
    with (
        concurrent.futures.ThreadPoolExecutor(max_workers=z3_workers) as z3_pool,
        concurrent.futures.ThreadPoolExecutor(max_workers=outer_workers) as outer_pool,
        tempfile.TemporaryDirectory(prefix="hpm-z3-self-test.") as tmp_root,
    ):
        baseline_futs = [
            (fname, outer_pool.submit(verify_file, script_dir, fname, z3_bin, proof_ids, proof_digests, z3_pool))
            for fname in baseline_files
        ]
        for fname, fut in baseline_futs:
            res = fut.result()
            if not res.ok:
                print(f"SELF-TEST FAIL: the unmutated {fname} does not pass", file=sys.stderr)
                return 1

        def run_one_mutation(label: str, fname: str, apply_fn, expect: str) -> tuple[str, str, str, bool, list[str]]:
            dst = pathlib.Path(tmp_root) / label
            dst.mkdir(parents=True, exist_ok=True)
            if fname == "<dir>":
                for p in src_dir.glob("*.smt2"):
                    shutil.copyfile(p, dst / p.name)
                (dst / "kernel_e_unlisted.smt2").write_text("(check-sat)\n", encoding="utf-8")
                mok, merrs = check_manifest(
                    str(dst), proof_files, proof_ids, proof_digests, expected_total, expected_negative_total
                )
                return label, fname, expect, (not mok), merrs
            text = source_cache[fname]
            mutated = apply_fn(text)
            if mutated == text:
                raise RuntimeError(f"mutation {label} was a no-op")
            (dst / fname).write_text(mutated, encoding="utf-8")
            res = verify_file(str(dst), fname, z3_bin, proof_ids, proof_digests, z3_pool)
            combined = res.stdout_lines + res.stderr_lines
            return label, fname, expect, (not res.ok), combined

        mut_futs = [
            outer_pool.submit(run_one_mutation, label, fname, apply_fn, expect)
            for label, (fname, apply_fn, expect) in MUTATIONS.items()
        ]

        uncaught = 0
        caught: list[str] = []
        total = len(MUTATIONS)
        for fut in mut_futs:
            label, fname, expect, rejected, log_lines = fut.result()
            log_text = "\n".join(log_lines)
            if not rejected:
                print(f"SELF-TEST FAIL: mutation `{label}` on `{fname}` was NOT caught", file=sys.stderr)
                uncaught += 1
            elif expect not in log_text:
                print(
                    f"SELF-TEST FAIL: mutation `{label}` on `{fname}` was rejected without `{expect}`:",
                    file=sys.stderr,
                )
                for ln in log_lines[:20]:
                    print(f"    {ln}", file=sys.stderr)
                uncaught += 1
            else:
                caught.append(label)

    if uncaught != 0:
        print(f"SELF-TEST FAIL: {uncaught}/{total} mutations not rejected for their expected reason", file=sys.stderr)
        return 1
    print(f"SELF-TEST OK: {total}/{total} proof-runner mutations rejected for their expected reason: {', '.join(caught)}.")
    return 0


def print_digests(script_dir: str, proof_files: list[str]) -> int:
    print("declare -A PROOF_DIGESTS=(")
    for fname in proof_files:
        fpath = os.path.join(script_dir, fname)
        try:
            with open(fpath, encoding="utf-8") as f:
                rows = compute_digests(parse(f.read()))
        except (SmtError, OSError, UnicodeDecodeError) as err:
            print(f"ERROR: {fname}: {err}", file=sys.stderr)
            return 1
        for key, value in rows:
            print(f'    ["{fname}:{key}"]="{value}"')
    print(")")
    return 0


def main() -> int:
    script_dir, z3_bin, exp_tot_s, exp_neg_s, prog, *args = sys.argv[1:]
    expected_total = int(exp_tot_s)
    expected_negative_total = int(exp_neg_s)
    proof_files, proof_ids, proof_digests = load_manifest()

    if not args:
        return run_suite(
            script_dir, z3_bin, proof_files, proof_ids, proof_digests, expected_total, expected_negative_total
        )
    if args == ["--self-test"]:
        return run_self_test(
            script_dir, z3_bin, proof_files, proof_ids, proof_digests, expected_total, expected_negative_total
        )
    if args == ["--print-digests"]:
        return print_digests(script_dir, proof_files)
    print(f"usage: {prog} [--self-test | --print-digests]", file=sys.stderr)
    return 2


raise SystemExit(main())
PY
