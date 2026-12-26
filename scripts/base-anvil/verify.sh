#!/usr/bin/env bash
# Checks that the pinned base-anvil build behaves like Base mainnet for B20 tokens.
#
#   1. conformance  Base's own base-std suite, run against the real precompiles (in-process)
#   2. read parity  a forked node versus the live chain at the same block
#   3. end to end   a local dev key buys a stock token, moves it and deposits into a Makina vault
#   4. replay       real mainnet transactions re-executed locally; status and gasUsed must match
#
# Read-only towards mainnet. Uses no impersonation and no balance cheats.
#
# usage: verify.sh [conformance|reads|e2e|replay ...]     (no argument runs the first three, and replay
#        too when BASE_LOGS_RPC_URL is set)
# env:   BASE_ANVIL_BIN_DIR  directory with the pinned anvil/cast/forge (default: install.sh target)
#        BASE_RPC_URL        Base RPC serving state for recent blocks (default https://mainnet.base.org)
#        BASE_LOGS_RPC_URL   log-capable archive Base RPC for replay's 1,500-block eth_getLogs scan; no
#                            default (mainnet.base.org refuses the scan), so replay refuses to run without it
#        REPLAY_SAMPLE       how many router-style transactions to replay (default 40)
#        READ_WORKERS        concurrent cast-call workers per endpoint in reads (default 8)
#        REPLAY_WORKERS      concurrent cast-run workers forwarded to replay_diff.py (default 2)
# Public endpoints rate-limit and differ in what they serve. Point both at your own RPC if you can.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BASE_ANVIL_BIN_DIR:-${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/v1.5.1}
RPC=${BASE_RPC_URL:-https://mainnet.base.org}
LOGS_RPC=${BASE_LOGS_RPC_URL:-}
SAMPLE=${REPLAY_SAMPLE:-40}
REPLAY_WORKERS=${REPLAY_WORKERS:-2}
BASE_STD_TAG=v2.0.0-Denim
BASE_STD_COMMIT=a2954a8d576fd1ccfc8dceed8801c555280662f8
[ -x "$BIN/anvil" ] || { echo "no pinned build in $BIN; run install.sh first" >&2; exit 1; }
WORK=$(mktemp -d); NODE_PID=""
cleanup() { [ -n "$NODE_PID" ] && kill "$NODE_PID" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT
STEPS=("$@")
if [ ${#STEPS[@]} -eq 0 ]; then
  STEPS=(conformance reads e2e)
  if [ -n "$LOGS_RPC" ]; then STEPS+=(replay); else echo "replay not run: BASE_LOGS_RPC_URL is unset (it needs a log-capable archive RPC)"; echo; fi
fi
FAILED=0

conformance() {
  echo "== 1. conformance: base-std $BASE_STD_TAG against the real precompiles"
  git clone --quiet --depth 1 --branch "$BASE_STD_TAG" --recurse-submodules --shallow-submodules \
    https://github.com/base/base-std.git "$WORK/base-std" 2>/dev/null
  [ "$(git -C "$WORK/base-std" rev-parse HEAD)" = "$BASE_STD_COMMIT" ] || { echo "   base-std tag moved; refusing to run" >&2; return 1; }
  # A run against the Solidity mocks would prove nothing, so confirm LIVE PRECOMPILE mode from the
  # single full `-vv` run (which includes test/unit/B20/erc20/* without running forge test twice).
  # (Output goes to a file first: `grep -q` on a pipe would kill forge early and trip pipefail.)
  (cd "$WORK/base-std" && FOUNDRY_BASE=true "$BIN/forge" test -vv >"$WORK/suite.log" 2>&1) || true
  grep -q "LIVE PRECOMPILE mode" "$WORK/suite.log" || { echo "   suite did not run against the real precompiles" >&2; return 1; }
  local line
  line=$(grep -E "^Ran [0-9]+ test suites" "$WORK/suite.log" | tail -1)
  echo "   $line"
  echo "$line" | grep -q " 0 failed" || return 1
}

reads() {
  echo "== 2. read parity: forked node versus the chain at the same block"
  local port=18760 l head fb bad=0
  # This function runs inside `if "$s"`, where Bash suspends errexit, so every call's status is checked by hand.
  head=$("$BIN/cast" block-number --rpc-url "$RPC") || { echo "   could not read the chain head" >&2; return 1; }
  fb=$((head - 5)); l=http://127.0.0.1:$port
  "$BIN/anvil" --base --fork-url "$RPC" --fork-block-number "$fb" --port $port --silent & NODE_PID=$!
  for _ in $(seq 1 400); do "$BIN/cast" block-number --rpc-url "$l" >/dev/null 2>&1 && break; sleep 0.05; done
  # A read counts only when both calls succeed: two identical errors are not parity.
  python3 -I - "$BIN/cast" "$l" "$RPC" "$fb" <<'PY' || bad=1
import concurrent.futures as cf
import os
import subprocess
import sys

cast_bin, fork_url, chain_url, fork_block = sys.argv[1:5]
workers = max(1, int(os.environ.get("READ_WORKERS", "8")))
timeout_raw = float(os.environ.get("READ_TIMEOUT", "60"))
timeout_s = timeout_raw if timeout_raw > 0 else None

pool = "0xF668e21993f0ACd7ab00BB1cFbAeD0df28A3C8EC"
holder = "0x2ad7de46614FefEE6702b626dACa480538132510"
tokens = [
    "0xb200000000000000000000C2e324d24d7eEcd1fb",
    "0xb200000000000000000000d9192b6B456483C2E8",
    "0xb2000000000000000000002D0BA3164cc74f58B7",
    "0xb2000000000000000000008bC8786B856E61707C",
    "0xB200000000000000000000Ab99cFa739E253872B",
    "0xb20000000000000000000078ee7ce2fE4908108C",
    "0xb2000000000000000000001e800a7f5189430cD0",
]

queries = []
for tok in tokens:
    queries.extend([
        (tok, "symbol()(string)"),
        (tok, "name()(string)"),
        (tok, "decimals()(uint8)"),
        (tok, "totalSupply()(uint256)"),
        (tok, "balanceOf(address)(uint256)", pool),
        (tok, "balanceOf(address)(uint256)", holder),
        (tok, "allowance(address,address)(uint256)", holder, pool),
    ])
# Makina vault pricing reads its B20 balance
queries.append(("0x2ad7de46614FefEE6702b626dACa480538132510", "convertToShares(uint256)(uint256)", "100000000"))

def first_line(text):
    text = text.rstrip("\n")
    nl = text.find("\n")
    return text if nl == -1 else text[:nl]

def run_cast(cmd):
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout_s,
        )
        return proc.returncode, first_line(proc.stdout)
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except OSError as exc:
        return 127, first_line(str(exc))

with cf.ThreadPoolExecutor(max_workers=workers) as fork_pool, cf.ThreadPoolExecutor(max_workers=workers) as chain_pool:
    fork_futs = [
        fork_pool.submit(run_cast, [cast_bin, "call", *q, "--rpc-url", fork_url])
        for q in queries
    ]
    chain_futs = [
        chain_pool.submit(run_cast, [cast_bin, "call", *q, "--block", fork_block, "--rpc-url", chain_url])
        for q in queries
    ]
    bad = 0
    for q, lf, rf in zip(queries, fork_futs, chain_futs):
        ra, a = lf.result()
        rb, b = rf.result()
        if ra != 0 or rb != 0:
            print(f"   FAIL {q[1]} {q[0]}: fork rc={ra} ({a}) chain rc={rb} ({b})")
            bad = 1
        elif a == b:
            print(f"   ok   {q[1]} {q[0]}")
        else:
            print(f"   DIFF {q[1]} {q[0]}: fork={a} chain={b}")
            bad = 1

sys.exit(bad)
PY
  kill "$NODE_PID" 2>/dev/null || true; NODE_PID=""
  return $bad
}

e2e() {
  echo "== 3. end to end on the fork"
  bash "$HERE/e2e_fork.sh" "$BIN" "$RPC" 18761 | sed 's/^/   /'
}

replay() {
  echo "== 4. replay of real mainnet transactions"
  [ -n "$LOGS_RPC" ] || { echo "   BASE_LOGS_RPC_URL is unset: replay needs a log-capable archive RPC for its 1,500-block eth_getLogs scan; refusing to run" >&2; return 1; }
  python3 -I "$HERE/collect_b20_txs.py" --rpc "$LOGS_RPC,$RPC" --out "$WORK/txs.json" --blocks 1500 | sed 's/^/   /'
  [ -s "$WORK/txs.json" ] || { echo "   could not list transactions (endpoint limits?)" >&2; return 1; }
  python3 -I "$HERE/replay_diff.py" --cast "$BIN/cast" --rpc "$RPC" --meta-rpc "$LOGS_RPC,$RPC" --txs "$WORK/txs.json" \
    --out "$WORK/replay.json" --sample "$SAMPLE" --workers "$REPLAY_WORKERS" --full-on-mismatch 2>"$WORK/replay.err" | sed 's/^/   /'
  [ -s "$WORK/replay.json" ] || { tail -2 "$WORK/replay.err" | sed 's/^/   /' >&2; return 1; }
  # A replay that could not run (endpoint error, missing metadata, empty sample) is not a pass:
  # require at least one match and zero mismatches, errors and unresolved transactions.
  python3 -I -c "import json,sys; r=json.load(open('$WORK/replay.json'))['totals']; sys.exit(1 if not r.get('match') or r.get('mismatch') or r.get('error') or r.get('no-receipt') or r.get('no-metadata') else 0)"
}

for s in "${STEPS[@]}"; do
  if "$s"; then echo "   PASS"; else echo "   FAIL"; FAILED=1; fi
  echo
done
[ $FAILED -eq 0 ] && echo "ALL CHECKS PASSED" || { echo "SOME CHECKS FAILED"; exit 1; }
