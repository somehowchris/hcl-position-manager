#!/usr/bin/env bash
# Deterministic Exact-U256 Router vs. Single-Venue vs. Local Mock-Router REVM 42 Verification Extractor.
#
# Runs `crates/hpm-routing/benches/router_vs_1inch.rs` against the deterministic synthetic
# 10,000-pool multi-protocol benchmark corpus in release mode under 2-vCPU pinning (when `taskset`
# is present) and writes deterministic JSON and Markdown tables to `bench/results/`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUTPUT_DIR="${HPM_BENCH_OUTPUT_DIR:-${REPO_ROOT}/bench/results}"
CPUSET="${HPM_BENCH_CPUSET:-0,1}"

mkdir -p "${OUTPUT_DIR}"
cd "${REPO_ROOT}"

export RAYON_NUM_THREADS=2
export TOKIO_WORKER_THREADS=2

PIN_CMD=()
if command -v taskset >/dev/null 2>&1; then
  PIN_CMD=(taskset -c "${CPUSET}")
fi

CARGO_LOCKED=()
if [[ -f Cargo.lock ]]; then
  CARGO_LOCKED=(--locked)
fi

echo "==> Building release router_vs_1inch comparison harness..." >&2
cargo test --release --bench router_vs_1inch -p hpm-routing "${CARGO_LOCKED[@]}" --no-run

JSON_OUT="${OUTPUT_DIR}/router-comparison-latest.json"
MD_OUT="${OUTPUT_DIR}/router-comparison-latest.md"

echo "==> Extracting exact U256 & local REVM 42 parity comparison (JSON + Markdown)..." >&2
if [[ "${#PIN_CMD[@]}" -gt 0 ]]; then
  HPM_ROUTER_REPORT=json "${PIN_CMD[@]}" cargo test -q --release --bench router_vs_1inch -p hpm-routing "${CARGO_LOCKED[@]}" -- --nocapture > "${JSON_OUT}"
  HPM_ROUTER_REPORT=md "${PIN_CMD[@]}" cargo test -q --release --bench router_vs_1inch -p hpm-routing "${CARGO_LOCKED[@]}" -- --nocapture > "${MD_OUT}"
else
  HPM_ROUTER_REPORT=json cargo test -q --release --bench router_vs_1inch -p hpm-routing "${CARGO_LOCKED[@]}" -- --nocapture > "${JSON_OUT}"
  HPM_ROUTER_REPORT=md cargo test -q --release --bench router_vs_1inch -p hpm-routing "${CARGO_LOCKED[@]}" -- --nocapture > "${MD_OUT}"
fi

cat "${MD_OUT}"
echo "Wrote JSON:     ${JSON_OUT}" >&2
echo "Wrote Markdown: ${MD_OUT}" >&2
