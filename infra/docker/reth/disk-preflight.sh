#!/usr/bin/env bash
# Disk capacity preflight and storage reporter for HPM Reth Compose stack.
#
# Enforces host safety invariants:
#   - Refuses to store persistent chain data under /var/lib/docker.
#   - Warns when free space drops below WARN_GIB (default 80 GiB).
#   - Fails preflight when free space is below STOP_GIB (default 50 GiB).
#   - For minimal-l1 initial bootstrap on an empty datadir, requires at least
#     INIT_MIN_GIB (default 300 GiB; 600 GiB planning allowance recommended)
#     unless RETH_SKIP_INITIAL_DISK_GATE=true.
#
# Usage:
#   ./infra/docker/reth/disk-preflight.sh [--profile fork-lab|minimal-l1] [--data-dir PATH]
set -euo pipefail

PROFILE="fork-lab"
DATA_DIR="${RETH_DATA_DIR:-${HPM_RETH_DATA_DIR:-/vol/md1/hpm/reth-data}}"
WARN_GIB="${RETH_DISK_WARN_GIB:-80}"
STOP_GIB="${RETH_DISK_STOP_GIB:-50}"
INIT_MIN_GIB="${RETH_MAINNET_INIT_MIN_GIB:-300}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      PROFILE="$2"
      shift 2
      ;;
    --data-dir)
      DATA_DIR="$2"
      shift 2
      ;;
    *)
      echo "Usage: $0 [--profile fork-lab|minimal-l1] [--data-dir PATH]" >&2
      exit 2
      ;;
  esac
done

case "${DATA_DIR}" in
  /var/lib/docker|/var/lib/docker/*)
    echo "ERROR: RETH_DATA_DIR (${DATA_DIR}) must never point under /var/lib/docker" >&2
    exit 1
    ;;
esac

PROBE_DIR="${DATA_DIR}"
while [[ ! -d "${PROBE_DIR}" && "${PROBE_DIR}" != "/" ]]; do
  PROBE_DIR="$(dirname "${PROBE_DIR}")"
done

AVAIL_KIB="$(df -Pk "${PROBE_DIR}" | awk 'NR==2 {print $4}')"
TOTAL_KIB="$(df -Pk "${PROBE_DIR}" | awk 'NR==2 {print $2}')"
MOUNT_PT="$(df -Pk "${PROBE_DIR}" | awk 'NR==2 {print $6}')"
AVAIL_GIB="$((AVAIL_KIB / 1048576))"
TOTAL_GIB="$((TOTAL_KIB / 1048576))"

echo "=== HPM Reth Disk Preflight (profile=${PROFILE}) ==="
echo "Data dir : ${DATA_DIR}"
echo "Mount    : ${MOUNT_PT} (${AVAIL_GIB} GiB free / ${TOTAL_GIB} GiB total)"

if [[ -d "${DATA_DIR}" ]]; then
  for sub in fork-lab/reth/db fork-lab/anvil-mainnet-cache fork-lab/anvil-base-cache minimal-l1/reth/db minimal-l1/reth/static_files minimal-l1/lighthouse; do
    if [[ -e "${DATA_DIR}/${sub}" ]]; then
      printf "  %-36s %s\n" "${sub}" "$(du -sh "${DATA_DIR}/${sub}" 2>/dev/null | awk '{print $1}')"
    fi
  done
fi

if [[ "${PROFILE}" == "fork-lab" ]]; then
  if [[ "${AVAIL_GIB}" -lt 2 ]]; then
    echo "ERROR: need at least 2 GiB free on ${MOUNT_PT} for fork-lab (found ${AVAIL_GIB} GiB)" >&2
    exit 1
  fi
  echo "OK: fork-lab disk preflight passed (${AVAIL_GIB} GiB available; target footprint <500 MiB)."
  exit 0
fi

# minimal-l1 / mainnet-minimal guardrails
if [[ -f "${DATA_DIR}/minimal-l1/reth/.disk-guard-tripped" ]]; then
  echo "ERROR: disk guard previously tripped (${DATA_DIR}/minimal-l1/reth/.disk-guard-tripped)." >&2
  echo "Free disk space on ${MOUNT_PT} and remove the sentinel file before restarting." >&2
  exit 1
fi

if [[ "${AVAIL_GIB}" -lt "${STOP_GIB}" ]]; then
  echo "ERROR: ${MOUNT_PT} has ${AVAIL_GIB} GiB free (< ${STOP_GIB} GiB hard stop threshold)." >&2
  exit 1
fi

if [[ "${AVAIL_GIB}" -lt "${WARN_GIB}" ]]; then
  echo "WARNING: ${MOUNT_PT} has ${AVAIL_GIB} GiB free (< ${WARN_GIB} GiB warning threshold)." >&2
fi

if [[ ! -f "${DATA_DIR}/minimal-l1/reth/db/mdbx.dat" && "${RETH_SKIP_INITIAL_DISK_GATE:-false}" != "true" ]]; then
  if [[ "${AVAIL_GIB}" -lt "${INIT_MIN_GIB}" ]]; then
    echo "ERROR: fresh minimal-l1 mainnet sync requires >= ${INIT_MIN_GIB} GiB free (600 GiB planning allowance recommended); ${MOUNT_PT} has ${AVAIL_GIB} GiB." >&2
    echo "Set RETH_SKIP_INITIAL_DISK_GATE=true only after verifying snapshot + extraction + 80 GiB reserve." >&2
    exit 1
  fi
  if [[ "${AVAIL_GIB}" -lt 600 ]]; then
    echo "WARNING: ${AVAIL_GIB} GiB free on ${MOUNT_PT} (< 600 GiB recommended planning allowance for mainnet snapshot + extraction + 80 GiB reserve)." >&2
  fi
fi

echo "OK: minimal-l1 disk preflight passed (${AVAIL_GIB} GiB available on ${MOUNT_PT})."
