#!/usr/bin/env bash
# Real-Data Fork & Live Reth Mempool Performance Benchmark Runner (ADR-001 / ADR-003 / ADR-010).
#
# Usage:
#   ./bench/run-real-fork-bench.sh [options]
#
# Options:
#   --reth-url <url>               Live Reth JSON-RPC endpoint (default: auto-probe http://127.0.0.1:18545)
#   --erpc-url <url>               Local eRPC base URL (default: auto-probe http://127.0.0.1:14000)
#   --eth-fork-url <url>           Optional Ethereum Mainnet fork RPC URL
#   --base-fork-url <url>          Optional Base Mainnet fork RPC URL
#   --op-url <url>                 Optional Optimism Mainnet RPC URL
#   --arb-url <url>                Optional Arbitrum One RPC URL
#   --iterations <N>               Iterations for fast RPC/routing/sim/HCL/ONNX loops (default: 25)
#   --hydration-iterations <N>     Iterations for live Multicall3 hydration sweeps (default: 3)
#   --fork-cache-dir <dir>         Directory for bound Foundry RPC cache (default: /vol/md1/hpm/fork-cache)
#   --pinned-fork-cache-bench      Run pinned ForkSource::Remote 3,000 CU/s cold vs warm cache bench
#   --cpuset <cpus>                Optional Linux taskset CPU list (default: 0,1)
#   --skip-onnx                    Skip spawning and benchmarking hpm-onnx-sidecar
#   --compare <baseline.json>      Emit a Before vs After Markdown comparison table
#   --label <name>                 Optional artifact suffix (e.g. baseline, optimized)
#   --output-dir <dir>             Directory for JSON & Markdown reports (default: bench/results)
#   --help                         Show this help text
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

RETH_URL="${HPM_RETH_RPC_URL:-http://127.0.0.1:18545}"
ERPC_URL="${HPM_ERPC_URL:-http://127.0.0.1:14000}"
ETH_FORK_URL="${HPM_ETH_FORK_URL:-http://127.0.0.1:18547}"
BASE_FORK_URL="${HPM_BASE_FORK_URL:-http://127.0.0.1:18548}"
OP_URL="${HPM_OP_RPC_URL:-}"
ARB_URL="${HPM_ARB_RPC_URL:-}"
ITERATIONS="${HPM_BENCH_ITERATIONS:-25}"
HYDRATION_ITERATIONS="${HPM_BENCH_HYDRATION_ITERATIONS:-3}"
FORK_CACHE_DIR="${HPM_FORK_CACHE_DIR:-/vol/md1/hpm/fork-cache}"
PINNED_FORK_CACHE_BENCH=0
CPUSET="${HPM_BENCH_CPUSET:-0,1}"
OUTPUT_DIR="${HPM_BENCH_OUTPUT_DIR:-${REPO_ROOT}/bench/results}"
COMPARE_FILE=""
LABEL=""
SKIP_ONNX=0

usage() {
  sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --reth-url) RETH_URL="$2"; shift 2 ;;
    --erpc-url) ERPC_URL="$2"; shift 2 ;;
    --eth-fork-url) ETH_FORK_URL="$2"; shift 2 ;;
    --base-fork-url) BASE_FORK_URL="$2"; shift 2 ;;
    --op-url) OP_URL="$2"; shift 2 ;;
    --arb-url) ARB_URL="$2"; shift 2 ;;
    --iterations) ITERATIONS="$2"; shift 2 ;;
    --hydration-iterations) HYDRATION_ITERATIONS="$2"; shift 2 ;;
    --fork-cache-dir) FORK_CACHE_DIR="$2"; shift 2 ;;
    --pinned-fork-cache-bench) PINNED_FORK_CACHE_BENCH=1; shift ;;
    --cpuset) CPUSET="$2"; shift 2 ;;
    --skip-onnx) SKIP_ONNX=1; shift ;;
    --compare) COMPARE_FILE="$2"; shift 2 ;;
    --label) LABEL="$2"; shift 2 ;;
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "ERROR: Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ -n "${COMPARE_FILE}" && ! -f "${COMPARE_FILE}" ]]; then
  echo "ERROR: Baseline comparison JSON not found: ${COMPARE_FILE}" >&2
  exit 2
fi

cd "${REPO_ROOT}"
mkdir -p "${OUTPUT_DIR}"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/hpm-target-fork-bench}"
export RAYON_NUM_THREADS=2
export TOKIO_WORKER_THREADS=2

probe_block_number() {
  local endpoint="$1"
  curl -fsS --max-time 3 -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' \
    "${endpoint}" >/dev/null 2>&1
}

probe_client_version() {
  local endpoint="$1"
  curl -fsS --max-time 3 -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion","params":[]}' \
    "${endpoint}" 2>/dev/null || true
}

ONNX_PID=""
BENCH_BUILD_PID=""
ONNX_BUILD_PID=""
PROBE_PIDS=()
CLEANUP_DONE=0
TMP_RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hpm-real-fork-bench.XXXXXX")"
chmod 700 "${TMP_RUN_DIR}"

collect_descendant_pids() {
  local roots=("$@")
  [[ "${#roots[@]}" -gt 0 ]] || return 0

  # Fast path 1 (Linux with CONFIG_PROC_CHILDREN): pure-Bash BFS over /proc/<pid>/task/*/children
  # with zero subprocess forks.
  if [[ -r "/proc/$$/task/$$/children" ]]; then
    local -A seen=()
    local queue=()
    local r cur child_file line c
    for r in "${roots[@]}"; do
      if [[ -n "${r}" && -z "${seen[${r}]+x}" ]]; then
        seen["${r}"]=1
        queue+=("${r}")
      fi
    done
    local qhead=0
    while (( qhead < ${#queue[@]} )); do
      cur="${queue[qhead]}"
      qhead=$((qhead + 1))
      for child_file in "/proc/${cur}/task/"*/children; do
        [[ -r "${child_file}" ]] || continue
        line=""
        IFS= read -r line 2>/dev/null < "${child_file}" || [[ -n "${line}" ]] || continue
        for c in ${line}; do
          if [[ -n "${c}" && -z "${seen[${c}]+x}" ]]; then
            seen["${c}"]=1
            printf '%s\n' "${c}"
            queue+=("${c}")
          fi
        done
      done
    done
    return 0
  fi

  local root_csv
  root_csv="$(IFS=,; echo "${roots[*]}")"

  # Fast path 2 (Linux procfs without CONFIG_PROC_CHILDREN): single awk process reading
  # /proc/[0-9]*/stat directly, avoiding ps + pipe overhead and immune to vanishing PIDs.
  if [[ -r /proc/self/stat ]]; then
    awk -v roots="${root_csv}" '
      BEGIN {
        n = split(roots, r, ",")
        for (i = 1; i <= n; i++) {
          if (r[i] != "") seen[r[i] + 0] = 1
        }
        for (f = 1; f < ARGC; f++) {
          path = ARGV[f]
          if ((getline l < path) > 0) {
            close(path)
            pid = l + 0
            if (sub(/^.*\) /, "", l) == 1) {
              split(l, fields, " ")
              ppid = fields[2] + 0
              children[ppid] = children[ppid] " " pid
            }
          } else {
            close(path)
          }
        }
        qhead = 1
        qtail = 0
        for (i = 1; i <= n; i++) {
          if (r[i] != "") {
            qtail++
            q[qtail] = r[i] + 0
          }
        }
        while (qhead <= qtail) {
          cur = q[qhead++]
          m = split(children[cur], ch, " ")
          for (j = 1; j <= m; j++) {
            if (ch[j] != "") {
              c = ch[j] + 0
              if (!(c in seen)) {
                seen[c] = 1
                print c
                qtail++
                q[qtail] = c
              }
            }
          }
        }
        exit 0
      }
    ' /proc/[0-9]*/stat 2>/dev/null || true
    return 0
  fi

  # Portable POSIX fallback (macOS / BSD without /proc).
  ps -eo pid=,ppid= 2>/dev/null | awk -v roots="${root_csv}" '
    BEGIN {
      n = split(roots, r, ",")
      for (i = 1; i <= n; i++) {
        if (r[i] != "") seen[r[i] + 0] = 1
      }
    }
    {
      pid = $1 + 0
      ppid = $2 + 0
      children[ppid] = children[ppid] " " pid
    }
    END {
      qhead = 1
      qtail = 0
      for (i = 1; i <= n; i++) {
        if (r[i] != "") {
          qtail++
          q[qtail] = r[i] + 0
        }
      }
      while (qhead <= qtail) {
        cur = q[qhead++]
        m = split(children[cur], ch, " ")
        for (j = 1; j <= m; j++) {
          if (ch[j] != "") {
            c = ch[j] + 0
            if (!(c in seen)) {
              seen[c] = 1
              print c
              qtail++
              q[qtail] = c
            }
          }
        }
      }
    }
  ' 2>/dev/null || true
}

is_pid_running() {
  local pid="$1"
  kill -0 "${pid}" >/dev/null 2>&1 || return 1
  if [[ -r "/proc/${pid}/stat" ]]; then
    local stat_line="" rest
    IFS= read -r stat_line 2>/dev/null < "/proc/${pid}/stat" || [[ -n "${stat_line}" ]] || return 1
    rest="${stat_line##*) }"
    [[ -n "${rest}" && "${rest:0:1}" != "Z" && "${rest:0:1}" != "X" ]]
    return $?
  fi
  local state
  state="$(ps -o stat= -p "${pid}" 2>/dev/null | tr -d '[:space:]')" || return 1
  [[ -n "${state}" && "${state:0:1}" != "Z" ]]
}

any_pid_running() {
  local pid
  for pid in "$@"; do
    if is_pid_running "${pid}"; then
      return 0
    fi
  done
  return 1
}

terminate_tracked_jobs() {
  local tracked=()
  local pid
  if [[ -n "${BENCH_BUILD_PID}" ]]; then
    tracked+=("${BENCH_BUILD_PID}")
  fi
  if [[ -n "${ONNX_BUILD_PID}" ]]; then
    tracked+=("${ONNX_BUILD_PID}")
  fi
  if [[ -n "${ONNX_PID}" ]]; then
    tracked+=("${ONNX_PID}")
  fi
  if [[ "${#PROBE_PIDS[@]}" -gt 0 ]]; then
    for pid in "${PROBE_PIDS[@]}"; do
      if [[ -n "${pid}" ]]; then
        tracked+=("${pid}")
      fi
    done
  fi

  if [[ "${#tracked[@]}" -eq 0 ]]; then
    return 0
  fi

  local live_tracked=()
  for pid in "${tracked[@]}"; do
    if is_pid_running "${pid}"; then
      live_tracked+=("${pid}")
    fi
  done

  if [[ "${#live_tracked[@]}" -gt 0 ]]; then
    local desc=()
    local desc_raw dpid
    desc_raw="$(collect_descendant_pids "${live_tracked[@]}")"
    if [[ -n "${desc_raw}" ]]; then
      while IFS= read -r dpid; do
        if [[ -n "${dpid}" ]]; then
          desc+=("${dpid}")
        fi
      done <<< "${desc_raw}"
    fi

    # Terminate tracked jobs and their descendants (e.g. rustc under cargo, curl under probe
    # subshells) because asynchronous Bash jobs inherit SIGINT as ignored.
    for pid in "${live_tracked[@]}"; do
      kill -TERM "${pid}" >/dev/null 2>&1 || true
    done
    if [[ "${#desc[@]}" -gt 0 ]]; then
      for pid in "${desc[@]}"; do
        kill -TERM "${pid}" >/dev/null 2>&1 || true
      done
    fi

    # Adaptive backoff preserving the exact 2.00s SIGTERM grace budget:
    # 0.001+0.002+0.005+0.01+0.012+0.02 = 0.05s, then 39 * 0.05s = 1.95s.
    local watch_pids=("${live_tracked[@]}")
    if [[ "${#desc[@]}" -gt 0 ]]; then
      watch_pids+=("${desc[@]}")
    fi
    local alive=0
    local step _i
    for step in 0.001 0.002 0.005 0.01 0.012 0.02; do
      if ! any_pid_running "${watch_pids[@]}"; then
        alive=0
        break
      fi
      alive=1
      sleep "${step}"
    done
    if [[ "${alive}" -ne 0 ]]; then
      for (( _i = 0; _i < 39; _i++ )); do
        if ! any_pid_running "${watch_pids[@]}"; then
          alive=0
          break
        fi
        sleep 0.05
      done
    fi

    # Only scan for late-spawned descendants and issue SIGKILL if any process survived the
    # SIGTERM grace window (exited/zombie roots have already reparented children in kernel exit).
    if [[ "${alive}" -ne 0 ]]; then
      local more_desc=()
      local more_desc_raw
      more_desc_raw="$(collect_descendant_pids "${live_tracked[@]}")"
      if [[ -n "${more_desc_raw}" ]]; then
        while IFS= read -r dpid; do
          if [[ -n "${dpid}" ]]; then
            more_desc+=("${dpid}")
          fi
        done <<< "${more_desc_raw}"
      fi

      for pid in "${live_tracked[@]}"; do
        if is_pid_running "${pid}"; then
          kill -KILL "${pid}" >/dev/null 2>&1 || true
        fi
      done
      if [[ "${#desc[@]}" -gt 0 ]]; then
        for pid in "${desc[@]}"; do
          if is_pid_running "${pid}"; then
            kill -KILL "${pid}" >/dev/null 2>&1 || true
          fi
        done
      fi
      if [[ "${#more_desc[@]}" -gt 0 ]]; then
        for pid in "${more_desc[@]}"; do
          if is_pid_running "${pid}"; then
            kill -KILL "${pid}" >/dev/null 2>&1 || true
          fi
        done
      fi
    fi
  fi

  for pid in "${tracked[@]}"; do
    wait "${pid}" >/dev/null 2>&1 || true
  done

  BENCH_BUILD_PID=""
  ONNX_BUILD_PID=""
  ONNX_PID=""
  PROBE_PIDS=()
}

wait_for_onnx_socket() {
  local sock="$1"
  local pid="$2"
  # Adaptive backoff preserving the exact 6.00s deadline (0.02s + 8*0.01s + 295*0.02s = 6.00s)
  # while breaking immediately once the socket binds or the sidecar exits early.
  local step _i
  for step in 0.001 0.002 0.003 0.004 0.01 0.01 0.01 0.01 0.01 0.01 0.01 0.01 0.01; do
    if [[ -S "${sock}" ]]; then
      return 0
    fi
    if [[ -n "${pid}" ]] && ! is_pid_running "${pid}"; then
      [[ -S "${sock}" ]] && return 0
      return 1
    fi
    sleep "${step}"
  done
  for (( _i = 0; _i < 295; _i++ )); do
    if [[ -S "${sock}" ]]; then
      return 0
    fi
    if [[ -n "${pid}" ]] && ! is_pid_running "${pid}"; then
      [[ -S "${sock}" ]] && return 0
      return 1
    fi
    sleep 0.02
  done
  [[ -S "${sock}" ]]
}

cleanup() {
  if [[ "${CLEANUP_DONE}" -eq 1 ]]; then
    return 0
  fi
  CLEANUP_DONE=1
  set +e
  terminate_tracked_jobs
  if [[ -n "${TMP_RUN_DIR:-}" && -d "${TMP_RUN_DIR}" ]]; then
    rm -rf "${TMP_RUN_DIR}"
  fi
}

on_interrupt() {
  trap '' INT TERM
  cleanup
  exit 130
}

on_terminate() {
  trap '' INT TERM
  cleanup
  exit 143
}

trap cleanup EXIT
trap on_interrupt INT
trap on_terminate TERM

# 1. Pre-compile real_fork_bench and (optionally) isolated hpm-onnx-sidecar outside the timed
#    envelope. Overlap the two builds whenever they target disjoint CARGO_TARGET_DIRs (separate
#    workspaces and lockfiles) while preserving clean log output and strict exit-code propagation.
BUILD_ONNX=0
ONNX_TARGET_DIR=""
if [[ "${SKIP_ONNX}" -eq 0 && -f "${REPO_ROOT}/integrations/hpm-onnx-sidecar/Cargo.toml" ]]; then
  BUILD_ONNX=1
  ONNX_TARGET_DIR="${HPM_ONNX_TARGET_DIR:-${CARGO_TARGET_DIR}-onnx}"
fi

if [[ "${BUILD_ONNX}" -eq 1 && "${ONNX_TARGET_DIR}" != "${CARGO_TARGET_DIR}" ]]; then
  BENCH_BUILD_LOG="${TMP_RUN_DIR}/bench-build.log"
  ONNX_BUILD_LOG="${TMP_RUN_DIR}/onnx-build.log"
  echo "==> Compiling real_fork_bench and hpm-onnx-sidecar concurrently (--release --locked)..." >&2
  cargo build --release --locked -p hpm-fork-proofs --example real_fork_bench \
    >"${BENCH_BUILD_LOG}" 2>&1 &
  BENCH_BUILD_PID="$!"
  CARGO_TARGET_DIR="${ONNX_TARGET_DIR}" cargo build --release --locked \
    --manifest-path "${REPO_ROOT}/integrations/hpm-onnx-sidecar/Cargo.toml" \
    >"${ONNX_BUILD_LOG}" 2>&1 &
  ONNX_BUILD_PID="$!"

  BENCH_BUILD_RC=0
  wait "${BENCH_BUILD_PID}" || BENCH_BUILD_RC=$?
  BENCH_BUILD_PID=""
  cat "${BENCH_BUILD_LOG}" >&2

  ONNX_BUILD_RC=0
  wait "${ONNX_BUILD_PID}" || ONNX_BUILD_RC=$?
  ONNX_BUILD_PID=""
  cat "${ONNX_BUILD_LOG}" >&2

  if [[ "${BENCH_BUILD_RC}" -ne 0 ]]; then
    exit "${BENCH_BUILD_RC}"
  fi
  if [[ "${ONNX_BUILD_RC}" -ne 0 ]]; then
    exit "${ONNX_BUILD_RC}"
  fi
else
  echo "==> Compiling real_fork_bench (--release --locked)..." >&2
  cargo build --release --locked -p hpm-fork-proofs --example real_fork_bench
  if [[ "${BUILD_ONNX}" -eq 1 ]]; then
    echo "==> Compiling hpm-onnx-sidecar (--release --locked)..." >&2
    CARGO_TARGET_DIR="${ONNX_TARGET_DIR}" cargo build --release --locked \
      --manifest-path "${REPO_ROOT}/integrations/hpm-onnx-sidecar/Cargo.toml"
  fi
fi

# 2. Optionally launch isolated hpm-onnx-sidecar on a private 0600 UDS socket.
ONNX_SOCKET=""
if [[ "${BUILD_ONNX}" -eq 1 ]]; then
  ONNX_BIN="${ONNX_TARGET_DIR}/release/hpm-onnx-sidecar"
  ONNX_SOCKET="${TMP_RUN_DIR}/onnx-sidecar.sock"
  "${ONNX_BIN}" \
    --manifest "${REPO_ROOT}/models/manifest.toml" \
    --base-dir "${REPO_ROOT}" \
    --socket "${ONNX_SOCKET}" \
    >"${TMP_RUN_DIR}/onnx-sidecar.log" 2>&1 &
  ONNX_PID="$!"
  if ! wait_for_onnx_socket "${ONNX_SOCKET}" "${ONNX_PID}"; then
    echo "WARN: hpm-onnx-sidecar socket did not appear; continuing without ONNX UDS bench" >&2
    ONNX_SOCKET=""
  fi
fi

# 3. Probe reachable live endpoints concurrently (strictly RPC-only, zero third-party indexers),
#    then assemble BENCH_ARGS in exact deterministic precedence order.
BENCH_ARGS=(
  --iterations "${ITERATIONS}"
  --hydration-iterations "${HYDRATION_ITERATIONS}"
  --fork-cache-dir "${FORK_CACHE_DIR}"
)
if [[ "${PINNED_FORK_CACHE_BENCH}" -eq 1 ]]; then
  BENCH_ARGS+=(--pinned-fork-cache-bench)
fi

PROBE_DIR="$(mktemp -d "${TMP_RUN_DIR}/probes.XXXXXX")"
PROBE_PIDS=()

launch_block_probe() {
  local name="$1"
  local endpoint="$2"
  (
    if probe_block_number "${endpoint}"; then
      : >"${PROBE_DIR}/${name}.ok"
    fi
  ) &
  PROBE_PIDS+=("$!")
}

if [[ -n "${RETH_URL}" ]]; then
  launch_block_probe "reth" "${RETH_URL}"
  (
    probe_client_version "${RETH_URL}" >"${PROBE_DIR}/reth.version"
  ) &
  PROBE_PIDS+=("$!")
fi
if [[ -n "${ERPC_URL}" ]]; then
  launch_block_probe "erpc_sim_1" "${ERPC_URL}/sim/evm/1"
  launch_block_probe "erpc_main_1" "${ERPC_URL}/main/evm/1"
  if [[ -z "${OP_URL}" ]]; then
    launch_block_probe "erpc_sim_10" "${ERPC_URL}/sim/evm/10"
  fi
  if [[ -z "${ARB_URL}" ]]; then
    launch_block_probe "erpc_sim_42161" "${ERPC_URL}/sim/evm/42161"
  fi
fi
if [[ -n "${ETH_FORK_URL}" ]]; then
  launch_block_probe "eth_fork" "${ETH_FORK_URL}"
fi
if [[ -n "${BASE_FORK_URL}" ]]; then
  launch_block_probe "base_fork" "${BASE_FORK_URL}"
fi
if [[ -n "${OP_URL}" ]]; then
  launch_block_probe "op" "${OP_URL}"
fi
if [[ -n "${ARB_URL}" ]]; then
  launch_block_probe "arb" "${ARB_URL}"
fi

if [[ "${#PROBE_PIDS[@]}" -gt 0 ]]; then
  for i in "${!PROBE_PIDS[@]}"; do
    wait "${PROBE_PIDS[i]}" || true
    unset 'PROBE_PIDS[i]'
  done
  PROBE_PIDS=()
fi

RETH_VERSION=""
if [[ -f "${PROBE_DIR}/reth.ok" ]]; then
  if [[ -f "${PROBE_DIR}/reth.version" ]]; then
    RETH_VERSION="$(cat "${PROBE_DIR}/reth.version")"
  fi
  echo "==> Live Reth endpoint detected: ${RETH_URL}" >&2
  BENCH_ARGS+=(--reth-url "${RETH_URL}")
else
  echo "INFO: Reth endpoint ${RETH_URL} not reachable; skipping live Reth workload." >&2
fi

OP_OK=0
ARB_OK=0
if [[ -f "${PROBE_DIR}/op.ok" ]]; then
  OP_OK=1
fi
if [[ -f "${PROBE_DIR}/arb.ok" ]]; then
  ARB_OK=1
fi

if [[ -f "${PROBE_DIR}/erpc_sim_1.ok" ]]; then
  echo "==> Live local eRPC gateway detected: ${ERPC_URL}" >&2
  BENCH_ARGS+=(--erpc-url "${ERPC_URL}")
  if [[ -z "${OP_URL}" && -f "${PROBE_DIR}/erpc_sim_10.ok" ]]; then
    OP_URL="${ERPC_URL}/sim/evm/10"
    OP_OK=1
  fi
  if [[ -z "${ARB_URL}" && -f "${PROBE_DIR}/erpc_sim_42161.ok" ]]; then
    ARB_URL="${ERPC_URL}/sim/evm/42161"
    ARB_OK=1
  fi
elif [[ -f "${PROBE_DIR}/erpc_main_1.ok" ]]; then
  echo "==> Live local eRPC gateway detected (/main): ${ERPC_URL}" >&2
  BENCH_ARGS+=(--erpc-url "${ERPC_URL}")
else
  echo "INFO: eRPC endpoint ${ERPC_URL} not reachable; checking explicit per-chain URLs." >&2
fi

if [[ -f "${PROBE_DIR}/eth_fork.ok" ]]; then
  echo "==> Live Ethereum Mainnet fork detected: ${ETH_FORK_URL}" >&2
  BENCH_ARGS+=(--eth-fork-url "${ETH_FORK_URL}")
fi
if [[ -f "${PROBE_DIR}/base_fork.ok" ]]; then
  echo "==> Live Base Mainnet fork detected: ${BASE_FORK_URL}" >&2
  BENCH_ARGS+=(--base-fork-url "${BASE_FORK_URL}")
fi
if [[ "${OP_OK}" -eq 1 ]]; then
  echo "==> Live Optimism RPC detected: ${OP_URL}" >&2
  BENCH_ARGS+=(--op-url "${OP_URL}")
fi
if [[ "${ARB_OK}" -eq 1 ]]; then
  echo "==> Live Arbitrum One RPC detected: ${ARB_URL}" >&2
  BENCH_ARGS+=(--arb-url "${ARB_URL}")
fi
if [[ -n "${ONNX_SOCKET}" ]]; then
  BENCH_ARGS+=(--onnx-socket "${ONNX_SOCKET}" --onnx-manifest "${REPO_ROOT}/models/manifest.toml")
fi

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
SUFFIX="${TIMESTAMP}"
if [[ -n "${LABEL}" ]]; then
  SUFFIX="${LABEL}-${TIMESTAMP}"
fi
RAW_JSON="${TMP_RUN_DIR}/raw-report.json"
JSON_OUT="${OUTPUT_DIR}/real-fork-${SUFFIX}.json"
MD_OUT="${OUTPUT_DIR}/real-fork-${SUFFIX}.md"
BENCH_ARGS+=(--output "${RAW_JSON}")

BIN_PATH="${CARGO_TARGET_DIR}/release/examples/real_fork_bench"
PIN_CMD=()
ENVELOPE_MODE="host-unpinned"
if [[ -n "${CPUSET}" ]] && command -v taskset >/dev/null 2>&1; then
  PIN_CMD=(taskset -c "${CPUSET}")
  ENVELOPE_MODE="host-taskset-2vcpu"
fi

echo "==> Running real_fork_bench (${ENVELOPE_MODE}, cpuset=${CPUSET})..." >&2
if [[ "${#PIN_CMD[@]}" -gt 0 ]]; then
  "${PIN_CMD[@]}" "${BIN_PATH}" "${BENCH_ARGS[@]}"
else
  "${BIN_PATH}" "${BENCH_ARGS[@]}"
fi

# 4. Enrich JSON metadata and generate clean Markdown (plus Before vs After table if --compare set).
python3 - "${RAW_JSON}" "${JSON_OUT}" "${MD_OUT}" "${TIMESTAMP}" "${ENVELOPE_MODE}" "${CPUSET}" "${COMPARE_FILE}" "${RETH_VERSION}" <<'PY'
import json
import platform
import subprocess
import sys
from pathlib import Path

raw_path = Path(sys.argv[1])
json_out = Path(sys.argv[2])
md_out = Path(sys.argv[3])
timestamp = sys.argv[4]
envelope = sys.argv[5]
cpuset = sys.argv[6]
compare_path = sys.argv[7].strip()
reth_version_raw = sys.argv[8].strip()

def run_cmd(cmd: list[str], default: str = "unknown") -> str:
    try:
        return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return default

def cpu_model() -> str:
    out = run_cmd(["lscpu"], "")
    for line in out.splitlines():
        if line.strip().startswith("Model name:"):
            return line.split(":", 1)[1].strip()
    return "unknown"

def fmt_ns(ns: int | float | None) -> str:
    if ns is None:
        return "—"
    v = float(ns)
    if v >= 1_000_000_000:
        return f"{v / 1_000_000_000:.3f} s"
    if v >= 1_000_000:
        return f"{v / 1_000_000:.3f} ms"
    if v >= 1_000:
        return f"{v / 1_000:.3f} µs"
    return f"{v:.0f} ns"

raw = json.loads(raw_path.read_text())
reth_client = None
if reth_version_raw:
    try:
        reth_client = json.loads(reth_version_raw).get("result")
    except Exception:
        reth_client = reth_version_raw

payload = {
    "schema_version": raw.get("schema_version", "1.0.0"),
    "recorded_at": timestamp,
    "environment": {
        "envelope_mode": envelope,
        "cpuset": cpuset,
        "host_arch": platform.machine(),
        "cpu_model": cpu_model(),
        "rustc_version": run_cmd(["rustc", "--version"]),
        "git_commit": raw.get("git_commit", "unknown"),
        "reth_client_version": reth_client,
    },
    "iterations": raw.get("iterations"),
    "hydration_iterations": raw.get("hydration_iterations"),
    "process_telemetry": raw.get("process_telemetry"),
    "benchmarks": raw.get("benchmarks", []),
}
json_out.write_text(json.dumps(payload, indent=2) + "\n")

proc = payload.get("process_telemetry") or {}
rss_mib = f"{proc['rss_kib'] / 1024:.1f} MiB" if proc.get("rss_kib") is not None else "unknown"
hwm_mib = f"{proc['hwm_kib'] / 1024:.1f} MiB" if proc.get("hwm_kib") is not None else "unknown"
disk_kb = f"{proc['disk_write_bytes'] / 1024:.1f} KiB" if proc.get("disk_write_bytes") is not None else "unknown"

lines = [
    "### Real-Data Fork & Live Reth Benchmark Report",
    "",
    f"- **Recorded At:** `{timestamp}`",
    f"- **Envelope:** `{envelope}` (`cpuset={cpuset}`)",
    f"- **Hardware / Toolchain:** `{payload['environment']['cpu_model']}` (`{payload['environment']['host_arch']}`) · `{payload['environment']['rustc_version']}`",
    f"- **Commit:** `{payload['environment']['git_commit']}`",
    f"- **Process Telemetry:** `RSS={rss_mib}`, `Peak HWM={hwm_mib}`, `Disk Writes={disk_kb}`",
]
if reth_client:
    lines.append(f"- **Live Reth Node:** `{reth_client}`")
lines.append("")

benches = payload["benchmarks"]
if compare_path:
    baseline = json.loads(Path(compare_path).read_text())
    base_map = {b["id"]: b for b in baseline.get("benchmarks", [])}
    lines.extend([
        "| Workload | Before p50 | After p50 | Delta | Speedup | After p95 | After p99 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for b in benches:
        st = b.get("stats")
        if not st:
            lines.append(f"| `{b['id']}` | — | _{b.get('status')}_ | — | — | — | — |")
            continue
        prev = base_map.get(b["id"], {}).get("stats")
        cur_p50 = st["p50_ns"]
        if prev and prev.get("p50_ns"):
            prev_p50 = prev["p50_ns"]
            pct = ((cur_p50 - prev_p50) / prev_p50) * 100.0
            sign = "+" if pct >= 0 else ""
            delta = f"{sign}{pct:.2f}%"
            speedup = f"{prev_p50 / cur_p50:.2f}x" if cur_p50 > 0 else "—"
            prev_s = fmt_ns(prev_p50)
        else:
            prev_s = "new"
            delta = "—"
            speedup = "—"
        lines.append(
            f"| `{b['id']}` | {prev_s} | {fmt_ns(cur_p50)} | {delta} | {speedup} | {fmt_ns(st['p95_ns'])} | {fmt_ns(st['p99_ns'])} |"
        )
else:
    lines.extend([
        "| Workload | p50 | p95 | p99 | Mean | Samples | Notes |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | :--- |",
    ])
    for b in benches:
        st = b.get("stats")
        meta = b.get("metadata") or {}
        notes = []
        for k in ("block_number", "hydrated_pools", "pools_discovered", "first_trade_legs", "exit_gap_bps", "bytes"):
            if k in meta and meta[k] is not None:
                notes.append(f"{k}={meta[k]}")
        note_s = ", ".join(notes) if notes else "—"
        if not st:
            lines.append(f"| `{b['id']}` | _{b.get('status')}_ | — | — | — | 0 | {note_s} |")
        else:
            lines.append(
                f"| `{b['id']}` | {fmt_ns(st['p50_ns'])} | {fmt_ns(st['p95_ns'])} | {fmt_ns(st['p99_ns'])} | {fmt_ns(st['mean_ns'])} | {st['samples']} | {note_s} |"
            )

md_text = "\n".join(lines) + "\n"
md_out.write_text(md_text)
print(md_text)
print(f"Wrote JSON:     {json_out}")
print(f"Wrote Markdown: {md_out}")
PY

cp "${JSON_OUT}" "${OUTPUT_DIR}/real-fork-latest.json"
cp "${MD_OUT}" "${OUTPUT_DIR}/real-fork-latest.md"
