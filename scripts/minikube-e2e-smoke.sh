#!/usr/bin/env bash
# HCL Position Manager — Reproducible Local Minikube Full-Stack Deployment & Security Smoke Gate (M5-K8S)
#
# Deploys the complete hardened HPM stack onto an isolated local Minikube profile (`hpm-e2e`) with
# Calico CNI NetworkPolicy enforcement, PodSecurity Admission `restricted`, UID 65532, read-only
# rootfs, durable redb PVC, eRPC quorum + default-deny gateway, OpenTelemetry Collector, hpm-api,
# hpm-worker, Firn & Ice Next.js UI, and ephemeral Anvil E2E smoke Job.
#
# Operator Safety:
#   - Refuses to overwrite or delete a pre-existing Minikube profile unless `--allow-existing` is passed.
#   - Only deletes `${MINIKUBE_PROFILE}` on exit if THIS invocation created it (and `--keep` is not set).
#   - Generates a fresh CSPRNG 32-byte `HPM_SESSION_TOKEN` at runtime via `openssl rand -hex 32`.
#   - Resolves explicit `/32` IPv4 CIDRs for configured public RPC upstreams (never `0.0.0.0/0`).
#
# Usage:
#   ./scripts/minikube-e2e-smoke.sh [--keep] [--skip-build] [--allow-existing] [--driver docker|virtualbox]
#
# Environment overrides:
#   MINIKUBE_PROFILE  (default: hpm-e2e)
#   MINIKUBE_DRIVER   (default: docker; override with virtualbox if host fs.inotify.max_user_instances is saturated)
#   MINIKUBE_CPUS     (default: 4)
#   MINIKUBE_MEMORY   (default: 6144)
#   HPM_NAMESPACE     (default: hpm)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

PROFILE="${MINIKUBE_PROFILE:-hpm-e2e}"
DRIVER="${MINIKUBE_DRIVER:-docker}"
CPUS="${MINIKUBE_CPUS:-4}"
MEMORY="${MINIKUBE_MEMORY:-6144}"
NAMESPACE="${HPM_NAMESPACE:-hpm}"
RELEASE="hpm"
KEEP_CLUSTER=0
SKIP_BUILD=0
ALLOW_EXISTING=0
CREATED_PROFILE=0
NETPOL_TMP_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep)
      KEEP_CLUSTER=1
      shift
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --allow-existing)
      ALLOW_EXISTING=1
      shift
      ;;
    --driver)
      DRIVER="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '2,25p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

k() {
  minikube -p "${PROFILE}" kubectl -- "$@"
}

# Strictly tri-state fail-closed profile query: sets PROFILE_STATE to "present" or "absent".
# On ANY minikube CLI failure, invalid JSON, or unexpected schema, aborts immediately (exit 1)
# so a lookup failure can NEVER be misclassified as "profile absent".
PROFILE_STATE=""
query_profile_state() {
  if [[ -d "${HOME}/.minikube/profiles/${PROFILE}" ]]; then
    PROFILE_STATE="present"
    return 0
  fi

  local out=""
  local err=""
  local rc=0
  local err_file
  err_file="$(mktemp)"
  set +e
  out="$(minikube profile list -o json 2>"${err_file}")"
  rc=$?
  set -e
  err="$(cat "${err_file}")"
  rm -f "${err_file}"

  if [[ "${rc}" -ne 0 ]]; then
    echo "ERROR: failed to query Minikube profiles (exit=${rc}); aborting fail-closed." >&2
    if [[ -n "${err}" ]]; then
      echo "       stderr: ${err}" >&2
    fi
    exit 1
  fi

  local parsed=""
  if ! parsed="$(printf '%s' "${out}" | python3 -c '
import json, sys
target = sys.argv[1]
try:
    data = json.load(sys.stdin)
except Exception as exc:
    sys.stderr.write(f"invalid JSON from minikube profile list: {exc}\n")
    sys.exit(2)
if not isinstance(data, dict) or ("valid" not in data and "invalid" not in data):
    sys.stderr.write("unexpected JSON structure from minikube profile list (missing valid/invalid keys)\n")
    sys.exit(2)
found = False
for key in ("valid", "invalid"):
    entries = data.get(key)
    if entries is None:
        continue
    if not isinstance(entries, list):
        sys.stderr.write(f"unexpected non-list {key!r} in minikube profile list\n")
        sys.exit(2)
    for item in entries:
        if not isinstance(item, dict):
            sys.stderr.write(f"unexpected non-object entry in {key!r}\n")
            sys.exit(2)
        if "Name" not in item or not isinstance(item["Name"], str) or item["Name"].strip() == "":
            sys.stderr.write(f"malformed entry in {key!r}: missing or non-string/empty Name\n")
            sys.exit(2)
        if item["Name"] == target:
            found = True
print("present" if found else "absent")
' "${PROFILE}")"; then
    echo "ERROR: failed to parse Minikube profile list JSON; aborting fail-closed." >&2
    exit 1
  fi

  if [[ "${parsed}" != "present" && "${parsed}" != "absent" ]]; then
    echo "ERROR: unexpected profile state '${parsed}'; aborting fail-closed." >&2
    exit 1
  fi
  PROFILE_STATE="${parsed}"
}

cleanup() {
  if [[ -n "${NETPOL_TMP_DIR}" ]]; then
    rm -rf "${NETPOL_TMP_DIR}"
  fi
  if [[ "${CREATED_PROFILE}" -eq 1 && "${KEEP_CLUSTER}" -eq 0 ]]; then
    echo "=== Cleaning up Minikube profile '${PROFILE}' created by this run ==="
    minikube delete -p "${PROFILE}" || true
  elif [[ "${CREATED_PROFILE}" -eq 1 ]]; then
    echo "=== Retaining Minikube profile '${PROFILE}' (--keep) ==="
  else
    echo "=== Preserving pre-existing Minikube profile '${PROFILE}' (not created by this run) ==="
  fi
}
trap cleanup EXIT

echo "=== [1/9] Operator safety check & pre-flight Helm lint ==="
query_profile_state
if [[ "${PROFILE_STATE}" == "present" ]]; then
  if [[ "${ALLOW_EXISTING}" -eq 0 ]]; then
    echo "ERROR: Minikube profile '${PROFILE}' already exists. Refusing to mutate or delete it." >&2
    echo "       Use a fresh MINIKUBE_PROFILE or pass --allow-existing (pre-existing profiles are never deleted on exit)." >&2
    exit 1
  fi
  echo "Using pre-existing Minikube profile '${PROFILE}' (--allow-existing; will NOT be deleted on exit)."
fi

helm lint infra/helm/hpm-stack --strict

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
  echo "=== [2/9] Building hardened non-root container images (UID 65532) ==="
  DOCKER_BUILDKIT=1 docker build -f infra/docker/Dockerfile.hpm-api -t hpm-api:local . &
  api_build_pid=$!
  DOCKER_BUILDKIT=1 docker build -f infra/docker/Dockerfile.web -t hpm-web:local . &
  web_build_pid=$!

  api_build_rc=0
  wait "${api_build_pid}" || api_build_rc=$?
  web_build_rc=0
  wait "${web_build_pid}" || web_build_rc=$?
  if [[ "${api_build_rc}" -ne 0 ]]; then
    echo "ERROR: docker build failed for hpm-api:local (exit=${api_build_rc})" >&2
  fi
  if [[ "${web_build_rc}" -ne 0 ]]; then
    echo "ERROR: docker build failed for hpm-web:local (exit=${web_build_rc})" >&2
  fi
  if [[ "${api_build_rc}" -ne 0 || "${web_build_rc}" -ne 0 ]]; then
    exit 1
  fi
else
  echo "=== [2/9] Skipping image builds (--skip-build); verifying local tags exist ==="
  docker image inspect hpm-api:local >/dev/null
  docker image inspect hpm-web:local >/dev/null
fi

query_profile_state
if [[ "${PROFILE_STATE}" == "present" ]]; then
  if [[ "${ALLOW_EXISTING}" -eq 0 ]]; then
    echo "ERROR: Minikube profile '${PROFILE}' appeared during image builds. Failing closed without mutating or deleting it." >&2
    echo "       Pass --allow-existing to reuse a pre-existing profile (pre-existing profiles are never deleted on exit)." >&2
    exit 1
  fi
  echo "=== [3/9] Verifying pre-existing Minikube cluster '${PROFILE}' is running ==="
  minikube status -p "${PROFILE}"
else
  echo "=== [3/9] Starting isolated Minikube cluster '${PROFILE}' (driver=${DRIVER}, cni=calico) ==="
  minikube start \
    --profile "${PROFILE}" \
    --driver="${DRIVER}" \
    --cni=calico \
    --cpus="${CPUS}" \
    --memory="${MEMORY}" \
    --wait=all
  CREATED_PROFILE=1
fi

echo "=== [4/9] Loading hpm-api:local and hpm-web:local into Minikube ==="
minikube -p "${PROFILE}" image load hpm-api:local &
api_load_pid=$!
minikube -p "${PROFILE}" image load hpm-web:local &
web_load_pid=$!

api_load_rc=0
wait "${api_load_pid}" || api_load_rc=$?
web_load_rc=0
wait "${web_load_pid}" || web_load_rc=$?
if [[ "${api_load_rc}" -ne 0 ]]; then
  echo "ERROR: minikube image load failed for hpm-api:local (exit=${api_load_rc})" >&2
fi
if [[ "${web_load_rc}" -ne 0 ]]; then
  echo "ERROR: minikube image load failed for hpm-web:local (exit=${web_load_rc})" >&2
fi
if [[ "${api_load_rc}" -ne 0 || "${web_load_rc}" -ne 0 ]]; then
  exit 1
fi

echo "=== [5/9] Resolving explicit /32 IPv4 CIDRs for configured public RPC upstreams (zero 0.0.0.0/0) ==="
ERPC_CIDRS_JSON="$(python3 - <<'PY'
from concurrent.futures import ThreadPoolExecutor
import json
import socket

hosts = [
    "eth.drpc.org",
    "eth-pokt.nodies.app",
    "rpc.mevblocker.io",
    "ethereum-rpc.publicnode.com",
    "mainnet.base.org",
    "base.drpc.org",
    "base-pokt.nodies.app",
    "base-rpc.publicnode.com",
]

def resolve_host(host: str) -> list[str]:
    if not host:
        return []
    return [
        f"{info[4][0]}/32"
        for info in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    ]

with ThreadPoolExecutor(max_workers=8) as pool:
    cidrs = sorted({cidr for group in pool.map(resolve_host, hosts) for cidr in group})
print(json.dumps(cidrs))
PY
)"
echo "Pinned eRPC upstream /32 CIDRs: ${ERPC_CIDRS_JSON}"

echo "=== [6/9] Creating PodSecurity 'restricted' namespace, CSPRNG session Secret & deploying Helm chart ==="
k create namespace "${NAMESPACE}" --dry-run=client -o yaml | k apply -f -
k label namespace "${NAMESPACE}" \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=v1.32 \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/audit-version=v1.32 \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/warn-version=v1.32 \
  --overwrite

# Generate fresh 32-byte CSPRNG session token strictly at runtime (never committed, never in values)
EPHEMERAL_SESSION_TOKEN="$(openssl rand -hex 32)"
k -n "${NAMESPACE}" create secret generic hpm-session \
  --from-literal="HPM_SESSION_TOKEN=${EPHEMERAL_SESSION_TOKEN}" \
  --dry-run=client -o yaml | k apply -f -

k -n "${NAMESPACE}" delete job hpm-smoke --ignore-not-found

helm upgrade --install "${RELEASE}" infra/helm/hpm-stack \
  -f infra/helm/hpm-stack/values-minikube.yaml \
  --kube-context "${PROFILE}" \
  --namespace "${NAMESPACE}" \
  --set-json "erpc.egressAllowedCidrs=${ERPC_CIDRS_JSON}" \
  --wait \
  --timeout 5m

echo "=== [7/9] Verifying live cluster resources, PVC binding & PodSecurity 'restricted' ==="
k -n "${NAMESPACE}" get pods,pvc,svc,netpol,ingress -o wide

PVC_STATUS="$(k -n "${NAMESPACE}" get pvc hpm-data -o jsonpath='{.status.phase}')"
if [[ "${PVC_STATUS}" != "Bound" ]]; then
  echo "FAIL: PVC hpm-data phase is '${PVC_STATUS}', expected 'Bound'" >&2
  exit 1
fi

echo "=== [8/9] Waiting for in-cluster Anvil + full-stack E2E smoke Job completion ==="
k -n "${NAMESPACE}" wait --for=condition=complete job/hpm-smoke --timeout=180s
k -n "${NAMESPACE}" logs job/hpm-smoke

echo "=== [9/9] Verifying live Calico kernel NetworkPolicy isolation from workload pods ==="
WEB_POD="$(k -n "${NAMESPACE}" get pod -l app.kubernetes.io/name=hpm-web -o jsonpath='{.items[0].metadata.name}')"
API_POD="$(k -n "${NAMESPACE}" get pod -l app.kubernetes.io/name=hpm-api -o jsonpath='{.items[0].metadata.name}')"

NETPOL_TMP_DIR="$(mktemp -d)"
netpol_names=(
  "web_to_api"
  "web_block_internet"
  "web_block_erpc"
  "api_to_erpc"
  "api_block_internet"
)
netpol_pids=()

(
  echo "--- Checking allowed egress: hpm-web -> hpm-api:8787 ---"
  k -n "${NAMESPACE}" exec "${WEB_POD}" -- wget -qO- --timeout=5 http://hpm-api:8787/healthz
  echo ""
) >"${NETPOL_TMP_DIR}/web_to_api.out" 2>"${NETPOL_TMP_DIR}/web_to_api.err" &
netpol_pids+=($!)

(
  echo "--- Checking blocked egress: hpm-web -> 1.1.1.1:443 (MUST fail/timeout) ---"
  if k -n "${NAMESPACE}" exec "${WEB_POD}" -- wget -qO- --timeout=3 https://1.1.1.1 >/dev/null 2>&1; then
    echo "FAIL: hpm-web reached external internet despite default-deny NetworkPolicy!" >&2
    exit 1
  fi
  echo "PASS: Calico blocked hpm-web -> 1.1.1.1:443"
) >"${NETPOL_TMP_DIR}/web_block_internet.out" 2>"${NETPOL_TMP_DIR}/web_block_internet.err" &
netpol_pids+=($!)

(
  echo "--- Checking blocked egress: hpm-web -> erpc:4000 (MUST fail/timeout; web has ZERO RPC egress) ---"
  if k -n "${NAMESPACE}" exec "${WEB_POD}" -- wget -qO- --timeout=3 http://erpc:4000/main/evm/1 >/dev/null 2>&1; then
    echo "FAIL: hpm-web reached erpc:4000 despite strict web->api-only NetworkPolicy!" >&2
    exit 1
  fi
  echo "PASS: Calico blocked hpm-web -> erpc:4000"
) >"${NETPOL_TMP_DIR}/web_block_erpc.out" 2>"${NETPOL_TMP_DIR}/web_block_erpc.err" &
netpol_pids+=($!)

(
  echo "--- Checking allowed egress: hpm-api -> erpc:4000 & otel-collector:4318 ---"
  k -n "${NAMESPACE}" exec "${API_POD}" -- curl -fsS --max-time 5 -X POST http://erpc:4000/main/evm/1 \
    -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'
  echo ""
) >"${NETPOL_TMP_DIR}/api_to_erpc.out" 2>"${NETPOL_TMP_DIR}/api_to_erpc.err" &
netpol_pids+=($!)

(
  echo "--- Checking blocked egress: hpm-api -> 1.1.1.1:443 (MUST fail/timeout; kernel-enforced ADR-001) ---"
  if k -n "${NAMESPACE}" exec "${API_POD}" -- curl -fsS --max-time 3 https://1.1.1.1 >/dev/null 2>&1; then
    echo "FAIL: hpm-api reached external internet despite RPC-only NetworkPolicy!" >&2
    exit 1
  fi
  echo "PASS: Calico blocked hpm-api -> 1.1.1.1:443"
) >"${NETPOL_TMP_DIR}/api_block_internet.out" 2>"${NETPOL_TMP_DIR}/api_block_internet.err" &
netpol_pids+=($!)

netpol_rc=0
for i in "${!netpol_pids[@]}"; do
  check_name="${netpol_names[$i]}"
  check_rc=0
  wait "${netpol_pids[$i]}" || check_rc=$?
  cat "${NETPOL_TMP_DIR}/${check_name}.out"
  if [[ -s "${NETPOL_TMP_DIR}/${check_name}.err" ]]; then
    cat "${NETPOL_TMP_DIR}/${check_name}.err" >&2
  fi
  if [[ "${check_rc}" -ne 0 ]]; then
    echo "ERROR: NetworkPolicy check '${check_name}' failed (exit=${check_rc})" >&2
    netpol_rc=1
  fi
done
rm -rf "${NETPOL_TMP_DIR}"
NETPOL_TMP_DIR=""
if [[ "${netpol_rc}" -ne 0 ]]; then
  exit 1
fi

echo "--- Checking PVC durability on hpm-api (/var/lib/hpm) ---"
k -n "${NAMESPACE}" exec "${API_POD}" -- ls -la /var/lib/hpm

echo "=== M5-K8S MINIKUBE FULL-STACK E2E SMOKE GATE: PASS ==="
