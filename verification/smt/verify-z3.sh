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

# Structure lint, content digests and premise non-vacuity of one proof file:
# argv = (lint | digests | nonvacuity, file[, z3]). Any parse error fails the mode.
SMT_PY="$(cat <<'PY'
import hashlib
import re
import subprocess
import sys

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


class SmtError(Exception):
    pass


def tokenize(text):
    toks, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
        elif c == ";":
            while i < n and text[i] != "\n":
                i += 1
        elif c in "()":
            toks.append(c)
            i += 1
        elif c == '"':
            j = i + 1
            while True:
                if j >= n:
                    raise SmtError("unterminated string literal")
                if text[j] == '"':
                    if j + 1 < n and text[j + 1] == '"':
                        j += 2
                        continue
                    break
                j += 1
            toks.append(text[i : j + 1])
            i = j + 1
        elif c == "|":
            j = text.find("|", i + 1)
            if j == -1:
                raise SmtError("unterminated quoted symbol")
            toks.append(text[i : j + 1])
            i = j + 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in '();"|':
                j += 1
            toks.append(text[i:j])
            i = j
    return toks


def show(sx):
    return "(" + " ".join(show(x) for x in sx) + ")" if isinstance(sx, list) else sx


def parse(text):
    toks, pos = tokenize(text), 0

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
            if pos >= len(toks):
                raise SmtError("unbalanced '('")
            if toks[pos] == ")":
                pos += 1
                return out
            out.append(read())

    cmds = []
    while pos < len(toks):
        cmd = read()
        if not (isinstance(cmd, list) and cmd and isinstance(cmd[0], str) and cmd[0] not in "()"):
            raise SmtError(f"top-level form {show(cmd)!r} is not a command")
        cmds.append(cmd)
    return cmds


def label_of(cmd):
    """(id, printed text) of a well-formed label echo, else None."""
    if len(cmd) == 2 and isinstance(cmd[1], str):
        m = LABEL.fullmatch(cmd[1])
        if m:
            return m.group("id"), cmd[1][1:-1]
    return None


def split(cmds):
    """(preamble, blocks): a block runs from its `echo` to the command before the next one."""
    preamble, blocks = [], []
    for cmd in cmds:
        if cmd[0] == "echo":
            blocks.append([cmd])
        elif blocks:
            blocks[-1].append(cmd)
        else:
            preamble.append(cmd)
    return preamble, blocks


def block_id(block):
    label = label_of(block[0])
    if label is None:
        raise SmtError(f"echo {show(block[0])[:80]} is not a single-line VC-/NEG- label")
    return label[0]


def lint(cmds):
    errors = []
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
    preamble, blocks = split(cmds)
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


def digest(cmds):
    return hashlib.sha256("\n".join(show(c) for c in cmds).encode("utf-8")).hexdigest()[:16]


def digests(cmds):
    preamble, blocks = split(cmds)
    if not blocks:
        raise SmtError("no labelled check")
    return [("PREAMBLE", digest(preamble))] + [(block_id(b), digest(b)) for b in blocks]


def nonvacuity(cmds, z3):
    """Every VC block with its final assertion (the goal) dropped must be `sat`."""
    preamble, blocks = split(cmds)
    script = [show(c) for c in preamble]
    expected = []
    for block in blocks:
        if not block_id(block).startswith("VC-"):
            continue
        heads = [c[0] for c in block]
        if heads.count("check-sat") != 1:
            raise SmtError(f"{block_id(block)}: no single (check-sat)")
        asserts = [i for i, h in enumerate(heads[: heads.index("check-sat")]) if h == "assert"]
        if not asserts:
            raise SmtError(f"{block_id(block)}: no goal asserted")
        script += [show(c) for i, c in enumerate(block) if i != asserts[-1] and c[0] != "get-value"]
        expected.append((block_id(block), label_of(block[0])[1]))
    if not expected:
        raise SmtError("no VC to check")
    proc = subprocess.run(
        [z3, "-in"], input="\n".join(script) + "\n", capture_output=True, text=True, timeout=600
    )
    lines = proc.stdout.splitlines()
    errors = []
    if proc.returncode != 0 or proc.stderr.strip():
        errors.append(f"z3 exited with status {proc.returncode}: {proc.stderr.strip()[:200]}")
    for k, (vc, text) in enumerate(expected):
        got = lines[2 * k : 2 * k + 2]
        if got != [text, "sat"]:
            verdict = got[1] if len(got) == 2 and got[0] == text else f"unanswered ({got})"
            errors.append(f"{vc}: premises without the goal are {verdict}, not sat (the VC is vacuous)")
    if len(lines) != 2 * len(expected):
        errors.append(f"unexpected z3 output: {lines[2 * len(expected) :][:3]}")
    return errors, len(expected)


def main():
    mode, path = sys.argv[1], sys.argv[2]
    try:
        with open(path, encoding="utf-8") as f:
            cmds = parse(f.read())
        if mode == "lint":
            errors = lint(cmds)
        elif mode == "digests":
            for key, value in digests(cmds):
                print(f"{key}\t{value}")
            return 0
        elif mode == "nonvacuity":
            errors, count = nonvacuity(cmds, sys.argv[3])
            if not errors:
                print(count)
        else:
            raise SmtError(f"unknown mode {mode}")
    except (SmtError, OSError, UnicodeDecodeError, subprocess.SubprocessError) as err:
        errors = [str(err)]
    for err in errors:
        print(err)
    return 1 if errors else 0


sys.exit(main())
PY
)"

# Re-checks one `get-value` witness of a `NEG-*` check: argv = (id, witness text).
WITNESS_PY="$(cat <<'PY'
import sys

U32_MAX = 2**32 - 1
U64_MAX = 2**64 - 1
U128_MAX = 2**128 - 1
BPS_DENOM = 10_000


def parse(text):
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


def value(raw):
    if raw == "true":
        return True
    if raw == "false":
        return False
    if isinstance(raw, str) and raw.isdigit():
        return int(raw)
    if isinstance(raw, list) and len(raw) == 2 and raw[0] == "-" and str(raw[1]).isdigit():
        return -int(raw[1])
    raise ValueError(f"unsupported value {raw!r}")


def is_int(x, lo, hi):
    return type(x) is int and lo <= x <= hi


def neg_d01(w):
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


def neg_mut01(w):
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


def neg_e01(w):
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


SPECS = {
    "NEG-D01": (("accrued", "cost", "principal"), neg_d01),
    "NEG-E01": (("delta_loss", "p_mat", "p_incl", "m_tier", "c_max_mutated"), neg_e01),
    "NEG-MUT-01": (
        ("pre_base", "post_base", "max_drain_bps", "loss", "exact_lhs", "exact_rhs",
         "truncated_bps", "exact_breach", "mutated_breach"),
        neg_mut01,
    ),
}

neg_id, text = sys.argv[1], sys.argv[2]
if neg_id not in SPECS:
    sys.exit(f"witness: no witness specification for {neg_id}")
names, check = SPECS[neg_id]
if not text.strip():
    sys.exit(f"witness: {neg_id} printed no get-value witness")
try:
    tree = parse(text)
    if not isinstance(tree, list) or not all(isinstance(p, list) and len(p) == 2 for p in tree):
        raise ValueError("not a get-value binding list")
    got = tuple(p[0] for p in tree)
    if got != names:
        raise ValueError(f"binds {list(got)}, expected {list(names)}")
    witness = {name: value(raw) for name, raw in tree}
except ValueError as err:
    sys.exit(f"witness: {neg_id}: {err}")
failed = [claim for claim, holds in check(witness) if not holds]
if failed:
    sys.exit(f"witness: {neg_id} does not exhibit the regression: {'; '.join(failed)}")
PY
)"

FILE_UNSAT=0
FILE_SAT=0
FILE_DIGESTS=0

# Runs one proof file and checks its ids, verdicts and witnesses. Returns non-zero on failure.
verify_file() {
    local dir="$1" fname="$2"
    local fpath="${dir}/${fname}"
    FILE_UNSAT=0
    FILE_SAT=0
    FILE_DIGESTS=0
    if [[ -z "${PROOF_IDS[${fname}]+set}" ]]; then
        echo "FAIL [${fname}]: not in the proof manifest" >&2
        return 1
    fi
    if [[ ! -f "${fpath}" ]]; then
        echo "FAIL [${fname}]: missing proof file ${fpath}" >&2
        return 1
    fi

    local bad_count=0 line key value pinned vc_premises=0
    # Layer 1: structure, before any solver runs.
    local lint_out
    if ! lint_out="$(python3 -I -B -c "${SMT_PY}" lint "${fpath}" 2>&1)"; then
        while IFS= read -r line; do
            echo "FAIL [${fname}]: lint: ${line}" >&2
        done <<< "${lint_out:-lint exited without a report}"
        bad_count=$((bad_count + 1))
    fi

    # Layer 2: the preamble and every labelled block carry their pinned content digest.
    local digest_out digest_rows=0
    local -A digest_seen=()
    if ! digest_out="$(python3 -I -B -c "${SMT_PY}" digests "${fpath}" 2>&1)"; then
        echo "FAIL [${fname}]: content digests: ${digest_out:-no report}" >&2
        bad_count=$((bad_count + 1))
    else
        while IFS=$'\t' read -r key value; do
            [[ -n "${key}" ]] || continue
            digest_rows=$((digest_rows + 1))
            if [[ -n "${digest_seen[${key}]+set}" ]]; then
                echo "FAIL [${fname}]: ${key} content appears twice" >&2
                bad_count=$((bad_count + 1))
                continue
            fi
            digest_seen[${key}]=1
            pinned="${PROOF_DIGESTS["${fname}:${key}"]:-}"
            if [[ "${value}" != "${pinned}" ]]; then
                echo "FAIL [${fname}]: ${key} content digest ${value} != pinned ${pinned:-<none>} (review the proof change, then run \`verify-z3.sh --print-digests\` and update PROOF_DIGESTS)" >&2
                bad_count=$((bad_count + 1))
            fi
        done <<< "${digest_out}"
        for key in "${!PROOF_DIGESTS[@]}"; do
            if [[ "${key}" == "${fname}:"* && -z "${digest_seen[${key#"${fname}:"}]+set}" ]]; then
                echo "FAIL [${fname}]: pinned ${key#"${fname}:"} content is missing" >&2
                bad_count=$((bad_count + 1))
            fi
        done
        if [[ "${digest_rows}" -eq 0 ]]; then
            echo "FAIL [${fname}]: no content digests" >&2
            bad_count=$((bad_count + 1))
        fi
    fi

    # Layer 3: every VC's premises (its assertions without the final goal) are satisfiable.
    if [[ " ${PROOF_IDS[${fname}]} " == *" VC-"* ]]; then
        local vac_out
        if vac_out="$(python3 -I -B -c "${SMT_PY}" nonvacuity "${fpath}" "${Z3}" 2>&1)"; then
            vc_premises="${vac_out}"
        else
            while IFS= read -r line; do
                echo "FAIL [${fname}]: non-vacuity: ${line}" >&2
            done <<< "${vac_out:-non-vacuity check exited without a report}"
            bad_count=$((bad_count + 1))
        fi
    fi

    # Layers 4 and 5: ids, verdicts and witnesses.
    local file_start_ns file_end_ns elapsed_ms output z3_status=0
    file_start_ns="$(date +%s%N)"
    output="$("${Z3}" "${fpath}" 2>&1)" || z3_status=$?
    file_end_ns="$(date +%s%N)"
    elapsed_ms="$(( (file_end_ns - file_start_ns) / 1000000 ))"

    local unsat_count=0 sat_count=0 label="" witness_id="" witness=""
    local -a seen_ids=() witness_ids=() witness_texts=()
    while IFS= read -r line; do
        case "${line}" in
            VC-*|NEG-*)
                if [[ -n "${label}" ]]; then
                    echo "FAIL [${fname}]: ${label} produced no verdict" >&2
                    bad_count=$((bad_count + 1))
                fi
                if [[ -n "${witness_id}" ]]; then
                    witness_ids+=("${witness_id}")
                    witness_texts+=("${witness}")
                    witness_id=""
                fi
                label="${line%%:*}"
                seen_ids+=("${label}")
                ;;
            unsat)
                if [[ "${label}" == VC-* ]]; then
                    unsat_count=$((unsat_count + 1))
                else
                    echo "FAIL [${fname}]: 'unsat' for '${label:-<unlabelled>}' (only VC-* may be unsat)" >&2
                    bad_count=$((bad_count + 1))
                fi
                label=""
                ;;
            sat)
                if [[ "${label}" == NEG-* ]]; then
                    sat_count=$((sat_count + 1))
                    witness_id="${label}"
                    witness=""
                else
                    echo "FAIL [${fname}]: 'sat' counterexample for '${label:-<unlabelled>}'" >&2
                    bad_count=$((bad_count + 1))
                fi
                label=""
                ;;
            unknown|*error*|*Error*)
                echo "FAIL [${fname}]: unexpected Z3 output: ${line}" >&2
                bad_count=$((bad_count + 1))
                ;;
            *)
                if [[ -n "${witness_id}" ]]; then
                    witness+="${line}"$'\n'
                fi
                ;;
        esac
    done <<< "${output}"
    if [[ -n "${label}" ]]; then
        echo "FAIL [${fname}]: ${label} produced no verdict" >&2
        bad_count=$((bad_count + 1))
    fi
    if [[ -n "${witness_id}" ]]; then
        witness_ids+=("${witness_id}")
        witness_texts+=("${witness}")
    fi
    if [[ "${z3_status}" -ne 0 ]]; then
        echo "FAIL [${fname}]: z3 exited with status ${z3_status}" >&2
        bad_count=$((bad_count + 1))
    fi

    # Exactly the manifest's ids, each once.
    local id expected_unsat=0 expected_sat=0
    local -A seen_count=() expected_set=()
    for id in "${seen_ids[@]}"; do
        seen_count[${id}]=$(( ${seen_count[${id}]:-0} + 1 ))
    done
    for id in ${PROOF_IDS[${fname}]}; do
        expected_set[${id}]=1
        if [[ "${id}" == NEG-* ]]; then
            expected_sat=$((expected_sat + 1))
        else
            expected_unsat=$((expected_unsat + 1))
        fi
        case "${seen_count[${id}]:-0}" in
            1) ;;
            0)
                echo "FAIL [${fname}]: missing proof id ${id}" >&2
                bad_count=$((bad_count + 1))
                ;;
            *)
                echo "FAIL [${fname}]: duplicate proof id ${id} (${seen_count[${id}]} times)" >&2
                bad_count=$((bad_count + 1))
                ;;
        esac
    done
    for id in "${!seen_count[@]}"; do
        if [[ -z "${expected_set[${id}]+set}" ]]; then
            echo "FAIL [${fname}]: unlisted proof id ${id}" >&2
            bad_count=$((bad_count + 1))
        fi
    done

    # Every NEG-* witness, re-checked in exact arithmetic.
    local i
    for i in "${!witness_ids[@]}"; do
        if ! python3 -I -B -c "${WITNESS_PY}" "${witness_ids[i]}" "${witness_texts[i]}"; then
            echo "FAIL [${fname}]: ${witness_ids[i]} witness rejected" >&2
            bad_count=$((bad_count + 1))
        fi
    done

    if [[ "${expected_unsat}" -gt 0 && "${vc_premises}" != "${expected_unsat}" ]]; then
        echo "FAIL [${fname}]: ${vc_premises} VC premise sets checked, expected ${expected_unsat}" >&2
        bad_count=$((bad_count + 1))
    fi
    if [[ "${bad_count}" -ne 0 || "${unsat_count}" -ne "${expected_unsat}" || "${sat_count}" -ne "${expected_sat}" ]]; then
        echo "FAIL [${fname}]: expected ids [${PROOF_IDS[${fname}]}] (${expected_unsat} unsat, ${expected_sat} sat), got unsat=${unsat_count}, sat=${sat_count}, bad=${bad_count}" >&2
        echo "${output}" >&2
        return 1
    fi

    FILE_UNSAT="${unsat_count}"
    FILE_SAT="${sat_count}"
    FILE_DIGESTS="${digest_rows}"
    if [[ "${expected_sat}" -eq 0 ]]; then
        printf "[PASS] %-40s  %2d/%2d VCs unsat, premises sat, %d digests  (%d ms)\n" \
            "${fname}" "${unsat_count}" "${expected_unsat}" "${digest_rows}" "${elapsed_ms}"
    elif [[ "${expected_unsat}" -eq 0 ]]; then
        printf "[PASS] %-40s  %d/%d NEG sat, witness checked, %d digests  (%d ms)\n" \
            "${fname}" "${sat_count}" "${expected_sat}" "${digest_rows}" "${elapsed_ms}"
        echo "--- ${fname} negative mutation counterexample ---"
        sed -n '/^NEG-/,$p' <<< "${output}"
    else
        printf "[PASS] %-40s  %2d/%2d VCs unsat, premises sat + %d/%d NEG sat, witness checked, %d digests  (%d ms)\n" \
            "${fname}" "${unsat_count}" "${expected_unsat}" "${sat_count}" "${expected_sat}" "${digest_rows}" "${elapsed_ms}"
        echo "--- ${fname} negative mutation counterexample ---"
        sed -n '/^NEG-/,$p' <<< "${output}"
    fi
}

# The directory holds exactly the manifest's files, and the manifest matches the totals.
check_manifest() {
    local dir="$1" fname id positive=0 negative=0 bad=0
    local -A listed=()
    for fname in "${PROOF_FILES[@]}"; do
        listed[${fname}]=1
        if [[ -z "${PROOF_IDS[${fname}]+set}" ]]; then
            echo "FAIL: ${fname} has no proof ids in the manifest" >&2
            bad=1
            continue
        fi
        for id in ${PROOF_IDS[${fname}]}; do
            if [[ "${id}" == NEG-* ]]; then
                negative=$((negative + 1))
            else
                positive=$((positive + 1))
            fi
        done
    done
    for fname in "${!PROOF_IDS[@]}"; do
        if [[ -z "${listed[${fname}]+set}" ]]; then
            echo "FAIL: ${fname} has proof ids but is not in PROOF_FILES" >&2
            bad=1
        fi
    done
    local key
    for key in "${!PROOF_DIGESTS[@]}"; do
        if [[ -z "${listed[${key%%:*}]+set}" ]]; then
            echo "FAIL: pinned digest ${key} names no listed proof file" >&2
            bad=1
        fi
    done
    local path
    for path in "${dir}"/*.smt2; do
        [[ -e "${path}" ]] || continue
        fname="$(basename -- "${path}")"
        if [[ -z "${listed[${fname}]+set}" ]]; then
            echo "FAIL: unlisted proof file ${fname} would never run" >&2
            bad=1
        fi
    done
    if [[ "${positive}" -ne "${EXPECTED_TOTAL}" || "${negative}" -ne "${EXPECTED_NEGATIVE_TOTAL}" ]]; then
        echo "FAIL: manifest lists ${positive} positive and ${negative} negative proof ids, expected ${EXPECTED_TOTAL} and ${EXPECTED_NEGATIVE_TOTAL}" >&2
        bad=1
    fi
    return "${bad}"
}

run_suite() {
    local total_start_ns total_end_ns total_ms fname total_vcs=0 total_negative=0 total_digests=0
    echo "=== HPM Formal Kernel Z3 SMT-LIB2 Verification ==="
    echo "Solver : $("${Z3}" --version) (${Z3})"
    echo ""
    check_manifest "${SCRIPT_DIR}" || exit 1
    total_start_ns="$(date +%s%N)"
    for fname in "${PROOF_FILES[@]}"; do
        verify_file "${SCRIPT_DIR}" "${fname}" || exit 1
        total_vcs=$((total_vcs + FILE_UNSAT))
        total_negative=$((total_negative + FILE_SAT))
        total_digests=$((total_digests + FILE_DIGESTS))
    done
    if [[ "${total_digests}" -ne "${#PROOF_DIGESTS[@]}" ]]; then
        echo "FAIL: ${total_digests} content digests checked, ${#PROOF_DIGESTS[@]} pinned" >&2
        exit 1
    fi
    if [[ "${total_vcs}" -ne "${EXPECTED_TOTAL}" || "${total_negative}" -ne "${EXPECTED_NEGATIVE_TOTAL}" ]]; then
        echo "FAIL: expected ${EXPECTED_TOTAL} positive and ${EXPECTED_NEGATIVE_TOTAL} negative verdicts, got ${total_vcs} and ${total_negative}" >&2
        exit 1
    fi
    total_end_ns="$(date +%s%N)"
    total_ms="$(( (total_end_ns - total_start_ns) / 1000000 ))"
    echo ""
    echo "SUMMARY: ${total_vcs}/${EXPECTED_TOTAL} positive VCs proved (unsat, premises sat) + ${total_negative}/${EXPECTED_NEGATIVE_TOTAL} negative mutations refuted (sat, witnesses re-checked); structure linted and ${total_digests}/${#PROOF_DIGESTS[@]} pinned content digests matched; ${total_ms} ms."
}

# Self-test mutations: label -> (file, mutation, substring the rejection must contain). A file
# mutation is verified with `verify_file`; the `<dir>` mutation adds a file next to the proofs
# and is verified with `check_manifest`.
MUTATE_PY="$(cat <<'PY'
import pathlib
import shutil
import sys


def block(text, label):
    start = text.index(f'(echo "{label}:')
    end = text.index("(pop 1)", start) + len("(pop 1)")
    return start, end


def vc_d11_replaced_by_second_vc_d10(text):
    s10, e10 = block(text, "VC-D10")
    s11, e11 = block(text, "VC-D11")
    return text[:s11] + text[s10:e10] + text[e11:]


def replace(old, new):
    def apply(text):
        if text.count(old) != 1:
            raise SystemExit(f"mutation anchor {old!r} found {text.count(old)} times")
        return text.replace(old, new)

    return apply


def chain(*applies):
    def apply(text):
        for step in applies:
            text = step(text)
        return text

    return apply


def in_block(label, old, new):
    """Replace `old`, which occurs exactly once in the labelled block, by `new`."""

    def apply(text):
        start, end = block(text, label)
        return text[:start] + replace(old, new)(text[start:end]) + text[end:]

    return apply


def body_replaced_by(label, donor):
    """Keep `label`'s echo and put the donor block's body (push to pop) under it."""

    def apply(text):
        ds, de = block(text, donor)
        donor_body = text[text.index("\n", ds) + 1 : de]
        start, end = block(text, label)
        return text[: text.index("\n", start) + 1] + donor_body + text[end:]

    return apply


def pop_removed(label):
    def apply(text):
        _, end = block(text, label)
        return text[: end - len("(pop 1)")] + text[end:]

    return apply


A = "kernel_a_fixed_point_and_guards.smt2"
B = "kernel_b_allocation_and_nav.smt2"
D = "kernel_d_policy_math.smt2"
E = "kernel_e_protection_math.smt2"
N = "negative_mutation_drain_guard.smt2"
VC_D03_OVERFLOW_REQUIRED = (
    "  (=> (and (> len 0) (<= len max_entries) (not has_zero) (> sum U128_MAX))\n"
    "      (= result AllocOverflow))\n"
)
MUTATIONS = {
    # P2-1: VC-D11 swapped for a second VC-D10, and NEG-D01's witness dropped or weakened.
    "vc_d11_replaced_by_second_vc_d10": (D, vc_d11_replaced_by_second_vc_d10, "duplicate proof id VC-D10"),
    "neg_d01_witness_removed": (
        D, replace("(get-value (accrued cost principal))\n", ""), "NEG-D01 printed no get-value witness"),
    "neg_d01_witness_drops_principal": (
        D, replace("(get-value (accrued cost principal))", "(get-value (accrued cost))"),
        "binds ['accrued', 'cost'], expected ['accrued', 'cost', 'principal']"),
    "neg_d01_witness_not_a_violation": (
        D, replace("(assert (not exact_met))", "(assert exact_met)"),
        "NEG-D01 does not exhibit the regression"),
    # P2-3: VC-D03 reporting SumMismatch where Rust returns Overflow.
    "vc_d03_overflow_reported_as_sum_mismatch": (
        D, replace("(ite (= attribution AttrOverflow) AllocOverflow SumMismatch)", "SumMismatch"),
        "'sat' counterexample for 'VC-D03'"),
    # Sibling gaps: an id relabelled in another file, an unlisted VC, the ACCT-004 file.
    "vc_c05_relabelled_as_vc_c04": (
        "kernel_c_schedule_and_approval.smt2", replace('(echo "VC-C05:', '(echo "VC-C04:'),
        "missing proof id VC-C05"),
    "vc_b04_label_dropped": (
        "kernel_b_allocation_and_nav.smt2",
        replace('(echo "VC-B04: verify_claim_attribution conservation and anti-over-attribution")\n', ""),
        "'unsat' for '<unlabelled>'"),
    "vc_d12_unlisted_vc_appended": (
        D, lambda text: text + '\n(echo "VC-D12: unlisted")\n(push 1)\n(assert false)\n(check-sat)\n(pop 1)\n',
        "unlisted proof id VC-D12"),
    "neg_mut01_witness_removed": (
        N, lambda text: text[: text.index("(get-value")], "NEG-MUT-01 printed no get-value witness"),
    "neg_mut01_relabelled": (
        N, replace('(echo "NEG-MUT-01:', '(echo "NEG-MUT-02:'), "missing proof id NEG-MUT-01"),
    "neg_mut01_breach_not_missed": (
        N, replace("(assert (not mutated_breach))", "(assert mutated_breach)"),
        "NEG-MUT-01 does not exhibit the regression"),
    "unlisted_proof_file": ("<dir>", None, "unlisted proof file kernel_e_unlisted.smt2"),
    # Pinned content: a proof id kept over another proof, P2-3 reverted in the model and the
    # specification together, a constant changed, a comparison flipped in model and spec.
    "vc_d11_body_replaced_by_vc_d10": (D, body_replaced_by("VC-D11", "VC-D10"), "VC-D11 content digest"),
    "vc_d03_overflow_reverted_in_model_and_spec": (
        D,
        chain(
            replace("(ite (= attribution AttrOverflow) AllocOverflow SumMismatch)", "SumMismatch"),
            replace("(not has_zero) (<= sum U128_MAX) (not (= sum total))", "(not has_zero) (not (= sum total))"),
            replace(VC_D03_OVERFLOW_REQUIRED, ""),
        ),
        "VC-D03 content digest",
    ),
    "kernel_d_bps_denominator_changed": (
        D, replace("(define-fun BPS_DENOM () Int 10000)", "(define-fun BPS_DENOM () Int 1000)"),
        "PREAMBLE content digest"),
    "vc_d11_skew_inclusive_in_model_and_spec": (
        D,
        chain(
            in_block("VC-D11", "(ite (> skew max_age) Stale Fresh)", "(ite (>= skew max_age) Stale Fresh)"),
            in_block("VC-D11", "(and (<= (- now gate_ts) max_age) (<= (- gate_ts now) max_age))",
                     "(and (< (- now gate_ts) max_age) (< (- gate_ts now) max_age))"),
        ),
        "VC-D11 content digest",
    ),
    # Structure: a verdict printed by an echo, a label that prints a verdict line, a scope that
    # leaks into the next block, a check that assumes false.
    "vc_d07_verdict_forged_by_echo": (
        D, in_block("VC-D07", "(check-sat)", '(echo "unsat")'), "is not a single-line VC-/NEG- label"),
    "vc_d07_label_prints_a_verdict_line": (
        D,
        chain(
            replace('(echo "VC-D07: evaluate_time_gate opening iff, deferral time and monotonicity")',
                    '(echo "VC-D07: evaluate_time_gate opening iff, deferral time and monotonicity\nunsat")'),
            in_block("VC-D07", "(check-sat)\n", ""),
        ),
        "is not a single-line VC-/NEG- label",
    ),
    "vc_b01_pop_removed": (B, pop_removed("VC-B01"), "VC-B01: not exactly one (push 1)"),
    "vc_b04_check_sat_assuming_false": (
        B, in_block("VC-B04", "(check-sat)", "(check-sat-assuming (false))"),
        "forbidden command check-sat-assuming"),
    "vc_d05_assert_false": (
        D, in_block("VC-D05", "(check-sat)", "(assert false)\n(check-sat)"), "literal (assert false)"),
    # Non-vacuity: a contradiction among a VC's premises, or before every VC of a file.
    "vc_d01_contradictory_premise": (
        D, in_block("VC-D01", "(assert (and (in_u128 ah)", "(assert (and (< ah 0) (in_u128 ah)"),
        "VC-D01: premises without the goal are unsat"),
    "kernel_b_preamble_contradiction": (
        B, replace("(define-fun U128_MAX () Int (- POW2_128 1))\n",
                   "(define-fun U128_MAX () Int (- POW2_128 1))\n(assert (< U128_MAX 0))\n"),
        "VC-B07: premises without the goal are unsat"),
    # Kernel E (protection_math): C_max_I1 minus-one dropped, NEG-E01 non-violating witness, swapped body.
    "vc_e04_drops_strict_minus_one": (
        E, in_block("VC-E04", "(define-fun c_max_i1 () Int (sat_sub q_ceil 1))", "(define-fun c_max_i1 () Int q_ceil)"),
        "'sat' counterexample for 'VC-E04'"),
    "neg_e01_witness_not_a_violation": (
        E, replace("(assert (not (i1_holds delta_loss c_max_mutated p_prod m_scaled)))",
                   "(assert (i1_holds delta_loss c_max_mutated p_prod m_scaled))"),
        "NEG-E01 does not exhibit the regression"),
    "vc_e05_body_replaced_by_vc_e04": (E, body_replaced_by("VC-E05", "VC-E04"), "VC-E05 content digest"),
}

if sys.argv[1] == "list":
    for label, (fname, _, expect) in MUTATIONS.items():
        print(f"{label}\t{fname}\t{expect}")
    sys.exit(0)

_, label, src_dir, dst_dir = sys.argv[1:]
src, dst = pathlib.Path(src_dir), pathlib.Path(dst_dir)
fname, apply, _ = MUTATIONS[label]
if fname == "<dir>":
    for path in src.glob("*.smt2"):
        shutil.copyfile(path, dst / path.name)
    (dst / "kernel_e_unlisted.smt2").write_text("(check-sat)\n", encoding="utf-8")
    sys.exit(0)
text = (src / fname).read_text(encoding="utf-8")
mutated = apply(text)
if mutated == text:
    sys.exit(f"mutation {label} was a no-op")
(dst / fname).write_text(mutated, encoding="utf-8")
PY
)"

SELF_TEST_TMP=""

run_self_test() {
    local label fname expect log uncaught=0 total=0
    local -a caught=() baseline=()
    SELF_TEST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/hpm-z3-self-test.XXXXXX")"
    trap 'rm -rf -- "${SELF_TEST_TMP}"' EXIT

    # The unmutated files pass in the harness, so a rejection below is the mutation's doing.
    if ! check_manifest "${SCRIPT_DIR}" >/dev/null; then
        echo "SELF-TEST FAIL: the unmutated manifest does not pass" >&2
        return 1
    fi
    while IFS=$'\t' read -r label fname expect; do
        if [[ "${fname}" != "<dir>" && ! " ${baseline[*]} " =~ \ ${fname}\  ]]; then
            if ! (verify_file "${SCRIPT_DIR}" "${fname}") >/dev/null 2>&1; then
                echo "SELF-TEST FAIL: the unmutated ${fname} does not pass" >&2
                return 1
            fi
            baseline+=("${fname}")
        fi
    done < <(python3 -I -B -c "${MUTATE_PY}" list)

    while IFS=$'\t' read -r label fname expect; do
        total=$((total + 1))
        mkdir -p "${SELF_TEST_TMP}/${label}"
        python3 -I -B -c "${MUTATE_PY}" apply "${label}" "${SCRIPT_DIR}" "${SELF_TEST_TMP}/${label}"
        log="${SELF_TEST_TMP}/${label}.log"
        local status=0
        if [[ "${fname}" == "<dir>" ]]; then
            (check_manifest "${SELF_TEST_TMP}/${label}") >"${log}" 2>&1 || status=$?
        else
            (verify_file "${SELF_TEST_TMP}/${label}" "${fname}") >"${log}" 2>&1 || status=$?
        fi
        if [[ "${status}" -eq 0 ]]; then
            echo "SELF-TEST FAIL: mutation \`${label}\` on \`${fname}\` was NOT caught" >&2
            uncaught=$((uncaught + 1))
        elif ! grep -qF -- "${expect}" "${log}"; then
            echo "SELF-TEST FAIL: mutation \`${label}\` on \`${fname}\` was rejected without \`${expect}\`:" >&2
            head -n 20 "${log}" | sed 's/^/    /' >&2
            uncaught=$((uncaught + 1))
        else
            caught+=("${label}")
        fi
    done < <(python3 -I -B -c "${MUTATE_PY}" list)

    if [[ "${uncaught}" -ne 0 ]]; then
        echo "SELF-TEST FAIL: ${uncaught}/${total} mutations not rejected for their expected reason" >&2
        return 1
    fi
    local joined
    printf -v joined '%s, ' "${caught[@]}"
    echo "SELF-TEST OK: ${total}/${total} proof-runner mutations rejected for their expected reason: ${joined%, }."
}

# Prints `PROOF_DIGESTS` for the proof files as they are, to paste after a reviewed change.
print_digests() {
    local fname rows key value
    echo "declare -A PROOF_DIGESTS=("
    for fname in "${PROOF_FILES[@]}"; do
        rows="$(python3 -I -B -c "${SMT_PY}" digests "${SCRIPT_DIR}/${fname}")" || {
            echo "ERROR: ${fname}: ${rows}" >&2
            return 1
        }
        while IFS=$'\t' read -r key value; do
            printf '    ["%s:%s"]="%s"\n' "${fname}" "${key}" "${value}"
        done <<< "${rows}"
    done
    echo ")"
}

case "${1:-}" in
    "") run_suite ;;
    --self-test) run_self_test ;;
    --print-digests) print_digests ;;
    *)
        echo "usage: $0 [--self-test | --print-digests]" >&2
        exit 2
        ;;
esac
