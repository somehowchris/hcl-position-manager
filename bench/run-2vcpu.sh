#!/usr/bin/env bash
# Reproducible 2-vCPU Criterion Benchmark Runner for HCL Position Manager (ADR-021).
#
# Usage:
#   ./bench/run-2vcpu.sh [options] [-- <extra cargo bench args>]
#
# Options:
#   --mode auto|docker|host   Execution envelope (default: auto).
#                             - docker: runs inside `hpm-bench-2vcpu:local` with
#                               `--cpus=2 --cpuset-cpus=0,1 --memory=4g --network=none`.
#                             - host:   runs directly on Linux pinned with `taskset -c 0,1`.
#                             - auto:   uses docker if image exists, else falls back to host taskset.
#   --build                   Build `bench/Dockerfile` before running in docker mode.
#   --inside                  Internal flag used as the container entrypoint.
#   -p, --package <crate>     Restrict to specific workspace crate(s) (repeatable).
#   --compare <baseline.json> Emit a before/after PR comparison Markdown table.
#   --output-dir <dir>        Directory for JSON & Markdown output (default: bench/results).
#   --help                    Show this help text.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

IMAGE="${HPM_BENCH_IMAGE:-hpm-bench-2vcpu:local}"
MEMORY="${HPM_BENCH_MEMORY:-4g}"
CPUSET="${HPM_BENCH_CPUSET:-0,1}"
OUTPUT_DIR="${HPM_BENCH_OUTPUT_DIR:-${REPO_ROOT}/bench/results}"

MODE="auto"
BUILD_IMAGE=0
INSIDE=0
COMPARE_FILE=""
PACKAGES=()
EXTRA_ARGS=()

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      [[ $# -ge 2 ]] || { echo "ERROR: --mode requires a value" >&2; exit 2; }
      MODE="$2"
      shift 2
      ;;
    --mode=*)
      MODE="${1#--mode=}"
      shift
      ;;
    --build)
      BUILD_IMAGE=1
      MODE="docker"
      shift
      ;;
    --inside)
      INSIDE=1
      shift
      ;;
    -p|--package)
      [[ $# -ge 2 ]] || { echo "ERROR: $1 requires a crate name" >&2; exit 2; }
      PACKAGES+=("$2")
      shift 2
      ;;
    --compare)
      [[ $# -ge 2 ]] || { echo "ERROR: --compare requires a baseline JSON path" >&2; exit 2; }
      COMPARE_FILE="$2"
      shift 2
      ;;
    --output-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --output-dir requires a directory" >&2; exit 2; }
      OUTPUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    --)
      shift
      EXTRA_ARGS=("$@")
      break
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

case "${MODE}" in
  auto|docker|host) ;;
  *) echo "ERROR: Invalid --mode '${MODE}' (expected auto|docker|host)" >&2; exit 2 ;;
esac

if [[ -n "${COMPARE_FILE}" && ! -f "${COMPARE_FILE}" ]]; then
  echo "ERROR: Baseline file not found: ${COMPARE_FILE}" >&2
  exit 2
fi

cd "${REPO_ROOT}"

# ---- Docker dispatch (host side) ----
if [[ "${INSIDE}" -eq 0 && "${MODE}" != "host" ]]; then
  DOCKER_BIN=""
  for candidate in docker podman; do
    if command -v "${candidate}" >/dev/null 2>&1; then
      DOCKER_BIN="${candidate}"
      break
    fi
  done

  USE_DOCKER=0
  if [[ -n "${DOCKER_BIN}" ]]; then
    if [[ "${BUILD_IMAGE}" -eq 1 ]]; then
      echo "==> Building 2-vCPU benchmark image ${IMAGE}..." >&2
      "${DOCKER_BIN}" build -f bench/Dockerfile -t "${IMAGE}" .
      USE_DOCKER=1
    elif "${DOCKER_BIN}" image inspect "${IMAGE}" >/dev/null 2>&1; then
      USE_DOCKER=1
    elif [[ "${MODE}" == "docker" ]]; then
      echo "ERROR: Image '${IMAGE}' not found. Re-run with --build or --mode host." >&2
      exit 1
    fi
  elif [[ "${MODE}" == "docker" ]]; then
    echo "ERROR: docker/podman not found for --mode docker." >&2
    exit 1
  fi

  if [[ "${USE_DOCKER}" -eq 1 ]]; then
    mkdir -p "${OUTPUT_DIR}"
    OUT_ABS="$(cd "${OUTPUT_DIR}" && pwd)"
    GIT_SHA="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
    IMAGE_DIGEST="$("${DOCKER_BIN}" image inspect "${IMAGE}" --format '{{.Id}}' 2>/dev/null || echo unknown)"

    DOCKER_ARGS=(
      run --rm
      --cpus=2
      --memory="${MEMORY}"
      --network=none
      -e "HPM_SOURCE_COMMIT=${GIT_SHA}"
      -e "HPM_BENCH_IMAGE_DIGEST=${IMAGE_DIGEST}"
      -v "${OUT_ABS}:/work/bench/results"
    )
    if [[ -n "${CPUSET}" ]]; then
      DOCKER_ARGS+=(--cpuset-cpus="${CPUSET}")
    fi

    INNER_ARGS=(bash bench/run-2vcpu.sh --inside --output-dir /work/bench/results)
    for pkg in "${PACKAGES[@]}"; do
      INNER_ARGS+=(-p "${pkg}")
    done
    if [[ -n "${COMPARE_FILE}" ]]; then
      CMP_ABS="$(cd "$(dirname "${COMPARE_FILE}")" && pwd)/$(basename "${COMPARE_FILE}")"
      DOCKER_ARGS+=(-v "${CMP_ABS}:/tmp/baseline.json:ro")
      INNER_ARGS+=(--compare /tmp/baseline.json)
    fi
    if [[ "${#EXTRA_ARGS[@]}" -gt 0 ]]; then
      INNER_ARGS+=(-- "${EXTRA_ARGS[@]}")
    fi

    echo "==> Executing 2-vCPU benchmark inside container (${IMAGE}, cpus=2, cpuset=${CPUSET}, mem=${MEMORY})..." >&2
    exec "${DOCKER_BIN}" "${DOCKER_ARGS[@]}" "${IMAGE}" "${INNER_ARGS[@]}"
  fi
fi

# ---- Direct execution (inside 2-vCPU container OR host Linux taskset fallback) ----
mkdir -p "${OUTPUT_DIR}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"

ENVELOPE_MODE="host-taskset-2vcpu"
PIN_CMD=()
if [[ "${INSIDE}" -eq 1 ]]; then
  ENVELOPE_MODE="docker-2vcpu"
else
  if command -v taskset >/dev/null 2>&1; then
    PIN_CMD=(taskset -c "${CPUSET}")
    echo "==> Docker image '${IMAGE}' not built; using Linux host 2-vCPU pinning (taskset -c ${CPUSET})." >&2
  else
    ENVELOPE_MODE="host-unpinned"
    echo "WARNING: Neither docker image nor taskset available; running with RAYON/TOKIO=2 threads." >&2
  fi
fi

export RAYON_NUM_THREADS=2
export TOKIO_WORKER_THREADS=2

read_cpu_stat() {
  if [[ -r /sys/fs/cgroup/cpu.stat ]]; then
    awk '$1=="nr_periods"{p=$2} $1=="nr_throttled"{t=$2} $1=="throttled_usec"{u=$2} END{if(p!=""&&t!=""&&u!="") print p,t,u}' /sys/fs/cgroup/cpu.stat
  fi
}

PREBUILT_MANIFEST="${HPM_PREBUILT_BENCH_MANIFEST:-/opt/hpm-benches/manifest.json}"
PREBUILT_RUSTC_VERSION=""
USE_PREBUILT=0
PREBUILT_ROWS=()

if [[ "${INSIDE}" -eq 1 && -f "${PREBUILT_MANIFEST}" ]]; then
  USE_PREBUILT=1
  PREBUILT_OUT="$(python3 - "${PREBUILT_MANIFEST}" ${PACKAGES[@]+"${PACKAGES[@]}"} <<'PY'
import json, sys
manifest_path = sys.argv[1]
filter_pkgs = set(sys.argv[2:])
with open(manifest_path, encoding="utf-8") as fh:
    data = json.load(fh)
targets = data.get("targets", [])
if not targets:
    sys.stderr.write(f"ERROR: Prebuilt benchmark manifest {manifest_path} contains zero targets.\n")
    sys.exit(1)

available_pkgs = {t["package"] for t in targets}
if filter_pkgs:
    missing = sorted(filter_pkgs - available_pkgs)
    if missing:
        sys.stderr.write(
            f"ERROR: No prebuilt [[bench]] target found for package(s): {', '.join(missing)}\n"
        )
        sys.exit(2)

selected = [t for t in targets if not filter_pkgs or t["package"] in filter_pkgs]
print(data.get("rustc_version", ""))
for t in selected:
    print(f"{t['package']}\t{t['target']}\t{t['manifest_rel_dir']}\t{t['executable']}")
PY
  )"
  mapfile -t PREBUILT_LINES <<< "${PREBUILT_OUT}"
  PREBUILT_RUSTC_VERSION="${PREBUILT_LINES[0]:-}"
  PREBUILT_ROWS=("${PREBUILT_LINES[@]:1}")
  if [[ "${#PREBUILT_ROWS[@]}" -eq 0 ]]; then
    echo "ERROR: Prebuilt benchmark manifest selected zero targets." >&2
    exit 1
  fi
else
  if [[ ! -f Cargo.toml ]]; then
    echo "ERROR: No root Cargo.toml found in ${REPO_ROOT}; Rust workspace must exist before running benchmarks." >&2
    exit 1
  fi

  # `[profile.bench]` inherits `[profile.release]` (`lto = "thin"`, `strip = "symbols"`), so
  # default `debug = true` generates DWARF across ThinLTO only to strip it at link time.
  # Callers wanting unstripped profiling symbols can explicitly set
  # `CARGO_PROFILE_BENCH_DEBUG=true CARGO_PROFILE_BENCH_STRIP=none`.
  export CARGO_PROFILE_BENCH_DEBUG="${CARGO_PROFILE_BENCH_DEBUG:-false}"

  # Discover explicit Criterion `[[bench]]` packages and targets in one `cargo metadata` pass
  # so non-benchmark crates without `[lib] bench = false` neither compile nor trigger workspace
  # feature unification or libtest harnesses that reject `--noplot`.
  META_OUT="$(python3 - ${PACKAGES[@]+"${PACKAGES[@]}"} <<'PY'
import json, subprocess, sys
filter_pkgs = set(sys.argv[1:])
meta = json.loads(
    subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        text=True,
    )
)
matched_pkgs = set()
bench_names = set()
for pkg in meta.get("packages", []):
    pkg_name = pkg.get("name")
    if filter_pkgs and pkg_name not in filter_pkgs:
        continue
    pkg_benches = [tgt["name"] for tgt in pkg.get("targets", []) if "bench" in tgt.get("kind", [])]
    if pkg_benches:
        matched_pkgs.add(pkg_name)
        bench_names.update(pkg_benches)

if filter_pkgs:
    missing = sorted(filter_pkgs - matched_pkgs)
    if missing:
        sys.stderr.write(
            f"ERROR: No explicit [[bench]] target found for package(s): {', '.join(missing)}\n"
        )
        sys.exit(2)
if not bench_names:
    sys.stderr.write("ERROR: No explicit [[bench]] targets discovered in workspace.\n")
    sys.exit(1)

for pkg_name in sorted(matched_pkgs):
    print(f"PKG\t{pkg_name}")
for bt in sorted(bench_names):
    print(f"BENCH\t{bt}")
PY
  )"
  mapfile -t META_LINES <<< "${META_OUT}"

  CARGO_ARGS=(bench)
  for line in "${META_LINES[@]}"; do
    case "${line}" in
      PKG$'\t'*)
        CARGO_ARGS+=(-p "${line#PKG$'\t'}")
        ;;
      BENCH$'\t'*)
        CARGO_ARGS+=(--bench "${line#BENCH$'\t'}")
        ;;
    esac
  done
  if [[ -f Cargo.lock ]]; then
    CARGO_ARGS+=(--locked)
  fi

  # Pre-build outside the timed envelope so compilation never contaminates benchmark numbers.
  echo "==> Compiling benchmark targets..." >&2
  cargo "${CARGO_ARGS[@]}" --no-run
fi

THROTTLE_BEFORE="$(read_cpu_stat || true)"
LOG_FILE="${OUTPUT_DIR}/bench-${TIMESTAMP}.log"

# Isolate Criterion output per invocation via an absolute CRITERION_HOME so filtered runs
# (`-p` or `-- <filter>`) NEVER sweep stale `estimates.json` files and `cargo bench` (which runs
# each benchmark binary with CWD set to its crate root) always writes to the exact directory the
# report collector reads and the EXIT trap removes.
if [[ "${USE_PREBUILT}" -eq 1 ]]; then
  CRITERION_BASE="${TMPDIR:-/tmp}"
else
  CRITERION_BASE="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
fi
mkdir -p -- "${CRITERION_BASE}"
CRITERION_BASE="$(cd -- "${CRITERION_BASE}" && pwd -P)"
CRITERION_RUN_DIR="$(mktemp -d "${CRITERION_BASE%/}/criterion-run-${TIMESTAMP}.XXXXXX")"
CRITERION_RUN_DIR="$(cd -- "${CRITERION_RUN_DIR}" && pwd -P)"
trap 'rm -rf -- "${CRITERION_RUN_DIR}"' EXIT
export CRITERION_HOME="${CRITERION_RUN_DIR}"

echo "==> Running 2-vCPU Criterion benchmarks (${ENVELOPE_MODE})..." >&2
if [[ "${USE_PREBUILT}" -eq 1 ]]; then
  run_prebuilt_benches() {
    local row pkg target rel_dir bin_path
    for row in "${PREBUILT_ROWS[@]}"; do
      IFS=$'\t' read -r pkg target rel_dir bin_path <<< "${row}"
      if [[ ! -x "${bin_path}" ]]; then
        echo "ERROR: Prebuilt benchmark binary missing or not executable: ${bin_path}" >&2
        return 1
      fi
      local cmd=(
        env
        "CARGO_MANIFEST_DIR=${REPO_ROOT}/${rel_dir}"
        "CARGO_PKG_NAME=${pkg}"
        "${bin_path}" --bench --noplot
      )
      if [[ "${#EXTRA_ARGS[@]}" -gt 0 ]]; then
        cmd+=("${EXTRA_ARGS[@]}")
      fi
      if [[ "${#PIN_CMD[@]}" -gt 0 ]]; then
        "${PIN_CMD[@]}" "${cmd[@]}"
      else
        "${cmd[@]}"
      fi
    done
  }
  run_prebuilt_benches 2>&1 | tee "${LOG_FILE}"
else
  BENCH_CMD=(cargo "${CARGO_ARGS[@]}" -- --noplot)
  if [[ "${#EXTRA_ARGS[@]}" -gt 0 ]]; then
    BENCH_CMD+=("${EXTRA_ARGS[@]}")
  fi

  if [[ "${#PIN_CMD[@]}" -gt 0 ]]; then
    "${PIN_CMD[@]}" "${BENCH_CMD[@]}" 2>&1 | tee "${LOG_FILE}"
  else
    "${BENCH_CMD[@]}" 2>&1 | tee "${LOG_FILE}"
  fi
fi

THROTTLE_AFTER="$(read_cpu_stat || true)"

JSON_OUT="${OUTPUT_DIR}/bench-${TIMESTAMP}.json"
MD_OUT="${OUTPUT_DIR}/bench-${TIMESTAMP}.md"

# Collect environment metadata & parse Criterion estimates strictly from this run's CRITERION_HOME.
HPM_PREBUILT_RUSTC_VERSION="${PREBUILT_RUSTC_VERSION}" \
python3 - "${REPO_ROOT}" "${CRITERION_RUN_DIR}" "${JSON_OUT}" "${MD_OUT}" "${TIMESTAMP}" "${ENVELOPE_MODE}" "${CPUSET}" "${THROTTLE_BEFORE}" "${THROTTLE_AFTER}" "${COMPARE_FILE}" <<'PY'
import hashlib
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

repo_root = Path(sys.argv[1])
criterion_root = Path(sys.argv[2])
json_out = Path(sys.argv[3])
md_out = Path(sys.argv[4])
timestamp = sys.argv[5]
envelope_mode = sys.argv[6]
cpuset_req = sys.argv[7]
throttle_before = sys.argv[8].strip()
throttle_after = sys.argv[9].strip()
compare_path = sys.argv[10].strip()

def read_text_or(path: str, default: str = "unknown") -> str:
    p = Path(path)
    return " ".join(p.read_text().split()) if p.is_file() else default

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
    p = Path("/proc/cpuinfo")
    if p.is_file():
        for line in p.read_text().splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    return "unknown"

throttling = None
if throttle_before and throttle_after:
    b = [int(x) for x in throttle_before.split()]
    a = [int(x) for x in throttle_after.split()]
    if len(b) == 3 and len(a) == 3:
        throttling = {
            "nr_periods": a[0] - b[0],
            "nr_throttled": a[1] - b[1],
            "throttled_usec": a[2] - b[2],
        }

lockfile = repo_root / "Cargo.lock"
lock_sha = hashlib.sha256(lockfile.read_bytes()).hexdigest() if lockfile.is_file() else None
git_commit = os.environ.get("HPM_SOURCE_COMMIT") or run_cmd(["git", "rev-parse", "HEAD"], "unknown")

prebuilt_rustc = os.environ.get("HPM_PREBUILT_RUSTC_VERSION", "").strip()
rustc_ver = (
    prebuilt_rustc
    if prebuilt_rustc and prebuilt_rustc != "unknown"
    else run_cmd(["rustc", "--version"])
)

env_info = {
    "envelope_mode": envelope_mode,
    "vcpu_limit": 2,
    "cpuset_requested": cpuset_req,
    "cpuset_effective": read_text_or("/sys/fs/cgroup/cpuset.cpus.effective"),
    "cpu_quota": read_text_or("/sys/fs/cgroup/cpu.max"),
    "memory_limit": read_text_or("/sys/fs/cgroup/memory.max"),
    "cpu_throttling": throttling,
    "host_arch": platform.machine(),
    "cpu_model": cpu_model(),
    "rustc_version": rustc_ver,
    "git_commit": git_commit,
    "image_digest": os.environ.get("HPM_BENCH_IMAGE_DIGEST"),
    "lockfile_sha256": lock_sha,
}

# Walk per-run CRITERION_HOME/**/new/estimates.json (strictly fresh from this invocation)
benchmarks = []
if criterion_root.is_dir():
    for est_path in sorted(criterion_root.rglob("new/estimates.json")):
        bench_meta_path = est_path.parent / "benchmark.json"
        est = json.loads(est_path.read_text())
        if bench_meta_path.is_file():
            meta = json.loads(bench_meta_path.read_text())
            full_id = meta.get("full_id") or str(est_path.parent.parent.relative_to(criterion_root))
            throughput = meta.get("throughput")
        else:
            full_id = str(est_path.parent.parent.relative_to(criterion_root))
            throughput = None

        mean = est.get("mean", {})
        median = est.get("median", {})
        std_dev = est.get("std_dev", {})
        mean_ci = mean.get("confidence_interval", {})

        benchmarks.append({
            "id": full_id,
            "median_ns": median.get("point_estimate"),
            "mean_ns": mean.get("point_estimate"),
            "mean_ci_low_ns": mean_ci.get("lower_bound"),
            "mean_ci_high_ns": mean_ci.get("upper_bound"),
            "std_dev_ns": std_dev.get("point_estimate"),
            "throughput": throughput,
        })

benchmarks.sort(key=lambda b: b["id"])

payload = {
    "schema_version": "1.0.0",
    "recorded_at": timestamp,
    "environment": env_info,
    "benchmarks": benchmarks,
}

json_out.write_text(json.dumps(payload, indent=2) + "\n")

def fmt_ns(ns: float | None) -> str:
    if ns is None:
        return "—"
    if ns >= 1_000_000_000:
        return f"{ns / 1_000_000_000:.3f} s"
    if ns >= 1_000_000:
        return f"{ns / 1_000_000:.3f} ms"
    if ns >= 1_000:
        return f"{ns / 1_000:.3f} µs"
    return f"{ns:.2f} ns"

lines = [
    "### 2-vCPU Reproducible Benchmark Report",
    "",
    f"- **Recorded At:** `{timestamp}`",
    f"- **Envelope:** `{envelope_mode}` (`vcpu_limit=2`, `cpuset={cpuset_req}`, `cpu_quota={env_info['cpu_quota']}`)",
    f"- **Hardware / Toolchain:** `{env_info['cpu_model']}` (`{env_info['host_arch']}`) · `{env_info['rustc_version']}`",
    f"- **Commit:** `{git_commit}`",
    "",
]

if not benchmarks:
    lines.append("_No Criterion benchmark targets executed in this run._")
elif compare_path:
    baseline = json.loads(Path(compare_path).read_text())
    base_map = {b["id"]: b for b in baseline.get("benchmarks", [])}
    lines.extend([
        "| Benchmark | Before (Median) | After (Median) | Delta | Mean (After) |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ])
    for b in benchmarks:
        prev = base_map.get(b["id"])
        cur_med = b["median_ns"]
        if prev and prev.get("median_ns") and cur_med is not None:
            prev_med = prev["median_ns"]
            pct = ((cur_med - prev_med) / prev_med) * 100.0
            sign = "+" if pct >= 0 else ""
            delta = f"{sign}{pct:.2f}%"
            prev_s = fmt_ns(prev_med)
        else:
            prev_s = "new"
            delta = "—"
        lines.append(
            f"| `{b['id']}` | {prev_s} | {fmt_ns(cur_med)} | {delta} | {fmt_ns(b['mean_ns'])} |"
        )
else:
    lines.extend([
        "| Benchmark | Median | Mean | 95% CI | Std Dev |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ])
    for b in benchmarks:
        ci = f"[{fmt_ns(b['mean_ci_low_ns'])}, {fmt_ns(b['mean_ci_high_ns'])}]"
        lines.append(
            f"| `{b['id']}` | {fmt_ns(b['median_ns'])} | {fmt_ns(b['mean_ns'])} | {ci} | {fmt_ns(b['std_dev_ns'])} |"
        )

md_text = "\n".join(lines) + "\n"
md_out.write_text(md_text)
print(md_text)
print(f"Wrote JSON:     {json_out}")
print(f"Wrote Markdown: {md_out}")
PY

cp "${JSON_OUT}" "${OUTPUT_DIR}/latest.json"
cp "${MD_OUT}" "${OUTPUT_DIR}/latest.md"
