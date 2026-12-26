#!/usr/bin/env bash
# Reth 2.12.1 production minimal-footprint Ethereum Mainnet entrypoint.
#
# Key properties:
#   - Disk preflight gate + live disk watchdog (warns <80 GiB, graceful SIGTERM
#     <50 GiB + sentinel file so Compose `restart: on-failure` does not loop).
#   - --full + 256-block ExEx/mempool replay pruning window across
#     sender-recovery, transaction-lookup, receipts, account-history, and
#     storage-history, plus 10,064-block body history expiry and 10k static segments.
#   - Storage V2 hot/cold layout, durable MDBX, bounded RPC/txpool caches,
#     --http.disable-compression, --log.file.max-files 0.
set -euo pipefail

if [[ ! -s /data/jwt/jwt.hex ]]; then
  echo "ERROR: /data/jwt/jwt.hex missing or empty; run reth-init first" >&2
  exit 1
fi

mkdir -p /data/reth /data/ipc /data/logs
rm -f /data/ipc/reth.ipc

SENTINEL="/data/reth/.disk-guard-tripped"
WARN_GIB="${RETH_DISK_WARN_GIB:-80}"
STOP_GIB="${RETH_DISK_STOP_GIB:-50}"
INIT_MIN_GIB="${RETH_MAINNET_INIT_MIN_GIB:-300}"
CHECK_SECS="${RETH_DISK_CHECK_INTERVAL_SECS:-60}"

avail_gib() {
  df -Pk /data/reth | awk 'NR==2 {printf "%d", $4 / 1048576}'
}

if [[ -f "${SENTINEL}" ]]; then
  echo "DISK GUARD ACTIVE: ${SENTINEL} exists; refusing to restart-loop. Free disk space and remove ${SENTINEL} to resume." >&2
  exit 0
fi

AVAIL="$(avail_gib)"
if [[ "${AVAIL}" -lt "${STOP_GIB}" ]]; then
  echo "DISK GUARD TRIPPED ON STARTUP: /data/reth has ${AVAIL} GiB free (< ${STOP_GIB} GiB)." >&2
  printf 'tripped_at=%s avail_gib=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${AVAIL}" > "${SENTINEL}"
  exit 0
fi
if [[ "${AVAIL}" -lt "${WARN_GIB}" ]]; then
  echo "WARNING: /data/reth has ${AVAIL} GiB free (< ${WARN_GIB} GiB warning threshold)." >&2
fi
if [[ ! -f /data/reth/db/mdbx.dat && "${RETH_SKIP_INITIAL_DISK_GATE:-false}" != "true" && "${AVAIL}" -lt "${INIT_MIN_GIB}" ]]; then
  echo "ERROR: fresh minimal-l1 bootstrap requires >= ${INIT_MIN_GIB} GiB free (found ${AVAIL} GiB); set RETH_SKIP_INITIAL_DISK_GATE=true to override." >&2
  exit 0
fi

PRUNE_DIST="${RETH_PRUNE_DISTANCE:-256}"
BODIES_DIST="${RETH_BODIES_DISTANCE:-10064}"
STATIC_SEG="${RETH_STATIC_BLOCKS_PER_FILE:-10000}"

ARGS=(
  node
  --chain mainnet
  --full
  --prune.block-interval "${RETH_PRUNE_BLOCK_INTERVAL:-64}"
  --prune.minimum-distance "${PRUNE_DIST}"
  --prune.sender-recovery.distance "${PRUNE_DIST}"
  --prune.transaction-lookup.distance "${PRUNE_DIST}"
  --prune.receipts.distance "${PRUNE_DIST}"
  --prune.account-history.distance "${PRUNE_DIST}"
  --prune.storage-history.distance "${PRUNE_DIST}"
  --prune.bodies.distance "${BODIES_DIST}"
  --static-files.blocks-per-file.headers "${STATIC_SEG}"
  --static-files.blocks-per-file.transactions "${STATIC_SEG}"
  --static-files.blocks-per-file.receipts "${STATIC_SEG}"
  --static-files.blocks-per-file.transaction-senders "${STATIC_SEG}"
  --static-files.blocks-per-file.account-change-sets "${STATIC_SEG}"
  --static-files.blocks-per-file.storage-change-sets "${STATIC_SEG}"
  --storage.v2 true
  --datadir /data/reth
  --log.file.directory /data/logs
  --log.file.max-files 0
  --db.growth-step "${RETH_DB_GROWTH_STEP:-1GB}"
  --db.read-transaction-timeout 60
  --db.max-readers 512
  --db.sync-mode durable
  --http
  --http.addr 0.0.0.0
  --http.port 8545
  --http.disable-compression
  --http.api "${RETH_HTTP_API:-eth,net,web3,txpool,reth,rpc}"
  --ws
  --ws.addr 0.0.0.0
  --ws.port 8546
  --ws.api "${RETH_WS_API:-eth,net,web3,txpool,reth,rpc}"
  --ipcpath /data/ipc/reth.ipc
  --ipc.permissions 0660
  --authrpc.addr 0.0.0.0
  --authrpc.port 8551
  --authrpc.jwtsecret /data/jwt/jwt.hex
  --metrics 0.0.0.0:9001
  --port 30303
  --discovery.port 30303
  --discovery.v5.port 9200
  --max-outbound-peers "${RETH_MAX_OUTBOUND_PEERS:-60}"
  --max-inbound-peers "${RETH_MAX_INBOUND_PEERS:-20}"
  --enforce-enr-fork-id
  --engine.cross-block-cache-size "${RETH_CROSS_BLOCK_CACHE_MB:-2048}"
  --rpc.max-connections "${RETH_RPC_MAX_CONNECTIONS:-256}"
  --rpc.max-blocking-io-requests "${RETH_RPC_MAX_BLOCKING_IO:-16}"
  --rpc.max-request-size 2
  --rpc.max-response-size 32
  --rpc.evm-memory-limit 67108864
  --rpc.gascap 50000000
  --rpc.max-blocks-per-filter 1024
  --rpc.max-logs-per-response 20000
  --rpc-cache.max-blocks 128
  --rpc-cache.max-blocks-bytes 256MB
  --rpc-cache.max-receipts 128
  --rpc-cache.max-receipts-bytes 256MB
  --rpc-cache.max-bals 128
  --rpc-cache.max-bals-bytes 128MB
  --rpc-cache.max-concurrent-db-requests 16
  --txpool.pending-max-count "${RETH_TXPOOL_PENDING_COUNT:-20000}"
  --txpool.pending-max-size "${RETH_TXPOOL_PENDING_MB:-64}"
  --txpool.basefee-max-count 5000
  --txpool.basefee-max-size 16
  --txpool.queued-max-count 5000
  --txpool.queued-max-size 16
  --txpool.blobpool-max-count 1024
  --txpool.blobpool-max-size 32
  --txpool.blob-cache-size 16
  --txpool.max-new-txns 4096
  --txpool.additional-validation-tasks "${RETH_TXPOOL_VALIDATION_TASKS:-2}"
)

if [[ "${RETH_TXPOOL_PREWARMING:-false}" == "true" ]]; then
  ARGS+=(--engine.txpool-prewarming)
fi

reth "${ARGS[@]}" &
RETH_PID=$!

forward_signal() {
  kill -TERM "${RETH_PID}" 2>/dev/null || true
}
trap forward_signal TERM INT

(
  while kill -0 "${RETH_PID}" 2>/dev/null; do
    sleep "${CHECK_SECS}"
    if ! kill -0 "${RETH_PID}" 2>/dev/null; then
      break
    fi
    cur_avail="$(avail_gib)"
    if [[ "${cur_avail}" -lt "${STOP_GIB}" ]]; then
      echo "DISK GUARD TRIPPED: /data/reth has ${cur_avail} GiB free (< ${STOP_GIB} GiB). Sending SIGTERM to Reth (${RETH_PID})." >&2
      printf 'tripped_at=%s avail_gib=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${cur_avail}" > "${SENTINEL}"
      kill -TERM "${RETH_PID}" 2>/dev/null || true
      break
    elif [[ "${cur_avail}" -lt "${WARN_GIB}" ]]; then
      echo "DISK GUARD WARNING: /data/reth has ${cur_avail} GiB free (< ${WARN_GIB} GiB)." >&2
    fi
  done
) &
WATCHDOG_PID=$!

wait "${RETH_PID}"
RC=$?
kill "${WATCHDOG_PID}" 2>/dev/null || true
wait "${WATCHDOG_PID}" 2>/dev/null || true

if [[ -f "${SENTINEL}" ]]; then
  # Exit cleanly so `restart: on-failure` does not re-launch into a full disk.
  exit 0
fi
exit "${RC}"
