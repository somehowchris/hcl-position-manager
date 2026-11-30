#!/usr/bin/env bash
# Machine-checked Z3 SMT-LIB2 proof runner for crates/hpm-kernel (SPEC-04 §5 / ACCT-004,
# openspec/changes/declarative-desired-state/design.md §5.6 Kernel D).
#
# Fail-closed verification:
#   1. `PROOF_IDS` pins the exact proof ids of every `.smt2` file. Each id must be echoed
#      exactly once; a missing, duplicated or unlisted id fails, and the directory must hold
#      exactly the listed files. The totals (`EXPECTED_TOTAL=38` positive,
#      `EXPECTED_NEGATIVE_TOTAL=2` negative) are checked against the manifest.
#   2. Every verdict is bound to the label echoed before it: a `VC-*` check MUST return `unsat`
#      and a `NEG-*` check MUST return `sat` (zero `unknown`, zero errors, zero unlabelled or
#      unanswered checks).
#   3. Every `NEG-*` check MUST print its witness with `get-value`, and the witness is
#      re-checked in exact integer arithmetic: it binds exactly the expected variables and
#      exhibits the regression (`NEG-MUT-01`: the ACCT-004 truncated-division drain bypass;
#      `NEG-D01`: Kernel D's dropped doubled-principal carry).
#
# `--self-test` applies mutations to copies of the proof files (a relabelled or duplicated VC,
# a dropped or non-violating witness, a weakened VC-D03) and requires each to be rejected for
# its expected reason.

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
    "negative_mutation_drain_guard.smt2"
)
declare -A PROOF_IDS=(
    [kernel_a_fixed_point_and_guards.smt2]="VC-A01 VC-A02 VC-A03 VC-A04 VC-A05 VC-A06a VC-A06a2 VC-A06b VC-A06c VC-A06d VC-A07 VC-A08 VC-A09 VC-A10 VC-A11"
    [kernel_b_allocation_and_nav.smt2]="VC-B01 VC-B02 VC-B03 VC-B04 VC-B05 VC-B06 VC-B07"
    [kernel_c_schedule_and_approval.smt2]="VC-C01 VC-C02 VC-C03 VC-C04 VC-C05"
    [kernel_d_policy_math.smt2]="VC-D01 VC-D02 VC-D03 VC-D04 VC-D05 VC-D06 VC-D07 VC-D08 VC-D09 VC-D10 VC-D11 NEG-D01"
    [negative_mutation_drain_guard.smt2]="NEG-MUT-01"
)
EXPECTED_TOTAL=38
EXPECTED_NEGATIVE_TOTAL=2

# Re-checks one `get-value` witness of a `NEG-*` check: argv = (id, witness text).
WITNESS_PY="$(cat <<'PY'
import sys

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


SPECS = {
    "NEG-D01": (("accrued", "cost", "principal"), neg_d01),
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

# Runs one proof file and checks its ids, verdicts and witnesses. Returns non-zero on failure.
verify_file() {
    local dir="$1" fname="$2"
    local fpath="${dir}/${fname}"
    FILE_UNSAT=0
    FILE_SAT=0
    if [[ -z "${PROOF_IDS[${fname}]+set}" ]]; then
        echo "FAIL [${fname}]: not in the proof manifest" >&2
        return 1
    fi
    if [[ ! -f "${fpath}" ]]; then
        echo "FAIL [${fname}]: missing proof file ${fpath}" >&2
        return 1
    fi

    local file_start_ns file_end_ns elapsed_ms output z3_status=0
    file_start_ns="$(date +%s%N)"
    output="$("${Z3}" "${fpath}" 2>&1)" || z3_status=$?
    file_end_ns="$(date +%s%N)"
    elapsed_ms="$(( (file_end_ns - file_start_ns) / 1000000 ))"

    local unsat_count=0 sat_count=0 bad_count=0 label="" witness_id="" witness="" line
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

    if [[ "${bad_count}" -ne 0 || "${unsat_count}" -ne "${expected_unsat}" || "${sat_count}" -ne "${expected_sat}" ]]; then
        echo "FAIL [${fname}]: expected ids [${PROOF_IDS[${fname}]}] (${expected_unsat} unsat, ${expected_sat} sat), got unsat=${unsat_count}, sat=${sat_count}, bad=${bad_count}" >&2
        echo "${output}" >&2
        return 1
    fi

    FILE_UNSAT="${unsat_count}"
    FILE_SAT="${sat_count}"
    if [[ "${expected_sat}" -eq 0 ]]; then
        printf "[PASS] %-40s  %2d/%2d VCs unsat  (%d ms)\n" "${fname}" "${unsat_count}" "${expected_unsat}" "${elapsed_ms}"
    elif [[ "${expected_unsat}" -eq 0 ]]; then
        printf "[PASS] %-40s  %d/%d NEG sat, witness checked  (%d ms)\n" \
            "${fname}" "${sat_count}" "${expected_sat}" "${elapsed_ms}"
        echo "--- ${fname} negative mutation counterexample ---"
        sed -n '/^NEG-/,$p' <<< "${output}"
    else
        printf "[PASS] %-40s  %2d/%2d VCs unsat + %d/%d NEG sat, witness checked  (%d ms)\n" \
            "${fname}" "${unsat_count}" "${expected_unsat}" "${sat_count}" "${expected_sat}" "${elapsed_ms}"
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
    local total_start_ns total_end_ns total_ms fname total_vcs=0 total_negative=0
    echo "=== HPM Formal Kernel Z3 SMT-LIB2 Verification ==="
    echo "Solver : $("${Z3}" --version) (${Z3})"
    echo ""
    check_manifest "${SCRIPT_DIR}" || exit 1
    total_start_ns="$(date +%s%N)"
    for fname in "${PROOF_FILES[@]}"; do
        verify_file "${SCRIPT_DIR}" "${fname}" || exit 1
        total_vcs=$((total_vcs + FILE_UNSAT))
        total_negative=$((total_negative + FILE_SAT))
    done
    if [[ "${total_vcs}" -ne "${EXPECTED_TOTAL}" || "${total_negative}" -ne "${EXPECTED_NEGATIVE_TOTAL}" ]]; then
        echo "FAIL: expected ${EXPECTED_TOTAL} positive and ${EXPECTED_NEGATIVE_TOTAL} negative verdicts, got ${total_vcs} and ${total_negative}" >&2
        exit 1
    fi
    total_end_ns="$(date +%s%N)"
    total_ms="$(( (total_end_ns - total_start_ns) / 1000000 ))"
    echo ""
    echo "SUMMARY: ${total_vcs}/${EXPECTED_TOTAL} positive VCs proved (unsat) + ${total_negative}/${EXPECTED_NEGATIVE_TOTAL} negative mutations refuted (sat, witnesses re-checked) in ${total_ms} ms."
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


A = "kernel_a_fixed_point_and_guards.smt2"
D = "kernel_d_policy_math.smt2"
N = "negative_mutation_drain_guard.smt2"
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

case "${1:-}" in
    "") run_suite ;;
    --self-test) run_self_test ;;
    *)
        echo "usage: $0 [--self-test]" >&2
        exit 2
        ;;
esac
