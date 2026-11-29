#!/usr/bin/env bash
# Machine-checked Z3 SMT-LIB2 proof runner for crates/hpm-kernel (SPEC-04 §5 / ACCT-004).
#
# Fail-closed verification:
#   1. Hardcodes exact expected VC counts per `.smt2` file AND total expected VCs
#      (`EXPECTED_TOTAL=27`) so dropping or skipping ANY VC fails immediately.
#   2. Asserts EVERY positive VC returns `unsat` (zero `sat`, zero `unknown`, zero errors).
#   3. Asserts the `ACCT-004` negative mutation regression (`negative_mutation_drain_guard.smt2`)
#      returns `sat` and emits a concrete truncated-division bypass counterexample.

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

Z3_VERSION="$("${Z3}" --version)"
echo "=== HPM Formal Kernel Z3 SMT-LIB2 Verification ==="
echo "Solver : ${Z3_VERSION} (${Z3})"
echo ""

# Fail-closed expected VC manifest (file:expected_unsat_count)
POSITIVE_SPECS=(
    "kernel_a_fixed_point_and_guards.smt2:15"
    "kernel_b_allocation_and_nav.smt2:7"
    "kernel_c_schedule_and_approval.smt2:5"
)
EXPECTED_TOTAL=27

total_vcs=0
total_start_ns="$(date +%s%N)"

for spec in "${POSITIVE_SPECS[@]}"; do
    fname="${spec%%:*}"
    expected_count="${spec##*:}"
    fpath="${SCRIPT_DIR}/${fname}"
    if [[ ! -f "${fpath}" ]]; then
        echo "ERROR: missing proof file ${fpath}" >&2
        exit 1
    fi

    file_start_ns="$(date +%s%N)"
    output="$("${Z3}" "${fpath}" 2>&1)"
    file_end_ns="$(date +%s%N)"
    elapsed_ms="$(( (file_end_ns - file_start_ns) / 1000000 ))"

    unsat_count=0
    bad_count=0
    while IFS= read -r line; do
        case "${line}" in
            unsat)
                unsat_count=$((unsat_count + 1))
                ;;
            sat|unknown|*error*|*Error*)
                echo "FAIL [${fname}]: unexpected Z3 output: ${line}" >&2
                bad_count=$((bad_count + 1))
                ;;
            *)
                ;;
        esac
    done <<< "${output}"

    if [[ "${bad_count}" -ne 0 || "${unsat_count}" -ne "${expected_count}" ]]; then
        echo "FAIL [${fname}]: expected exactly ${expected_count} unsat VCs, got unsat=${unsat_count}, bad=${bad_count}" >&2
        echo "${output}" >&2
        exit 1
    fi

    total_vcs=$((total_vcs + unsat_count))
    printf "[PASS] %-40s  %2d/%2d VCs unsat  (%d ms)\n" "${fname}" "${unsat_count}" "${expected_count}" "${elapsed_ms}"
done

if [[ "${total_vcs}" -ne "${EXPECTED_TOTAL}" ]]; then
    echo "FAIL: expected total ${EXPECTED_TOTAL} positive VCs, got ${total_vcs}" >&2
    exit 1
fi

echo ""
NEG_FILE="negative_mutation_drain_guard.smt2"
NEG_PATH="${SCRIPT_DIR}/${NEG_FILE}"
neg_start_ns="$(date +%s%N)"
neg_output="$("${Z3}" "${NEG_PATH}" 2>&1)"
neg_end_ns="$(date +%s%N)"
neg_ms="$(( (neg_end_ns - neg_start_ns) / 1000000 ))"

sat_count="$(grep -cx "sat" <<< "${neg_output}" || true)"
if [[ "${sat_count}" -ne 1 ]]; then
    echo "FAIL [${NEG_FILE}]: expected exactly 1 'sat' counterexample verdict, got ${sat_count}:" >&2
    echo "${neg_output}" >&2
    exit 1
fi
if grep -qiE "error|unknown" <<< "${neg_output}"; then
    echo "FAIL [${NEG_FILE}]: solver error/unknown in output:" >&2
    echo "${neg_output}" >&2
    exit 1
fi

printf "[PASS] %-40s  sat counterexample emitted (%d ms)\n" "${NEG_FILE}" "${neg_ms}"
echo "--- ACCT-004 Negative Mutation Counterexample ---"
echo "${neg_output}"

total_end_ns="$(date +%s%N)"
total_ms="$(( (total_end_ns - total_start_ns) / 1000000 ))"
echo ""
echo "SUMMARY: ${total_vcs}/${EXPECTED_TOTAL} positive VCs proved (unsat) + 1/1 negative mutation refuted (sat) in ${total_ms} ms."
