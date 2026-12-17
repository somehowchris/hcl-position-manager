#!/usr/bin/env bash
# Reth 2.12.1 fork-lab entrypoint (--dev mode with real MDBX, TxPool, HTTP/WS/IPC, Prometheus).
# Zero data written outside /data (bind-mounted under RETH_DATA_DIR).
set -euo pipefail

mkdir -p /data/db /data/ipc /data/logs
rm -f /data/ipc/reth.ipc

ARGS=(
  node
  --dev
  --datadir /data/db
  --log.file.directory /data/logs
  --log.file.max-files 0
  --db.max-size "${RETH_DEV_DB_MAX_SIZE:-1GB}"
  --db.growth-step "${RETH_DEV_DB_GROWTH_STEP:-4MB}"
  --db.read-transaction-timeout 60
  --db.max-readers 256
  --db.sync-mode durable
  --storage.v2 true
  --no-persist-peers
  --disable-auth-server
  --http
  --http.addr 0.0.0.0
  --http.port 8545
  --http.disable-compression
  --http.api "${RETH_DEV_HTTP_API:-eth,net,web3,txpool,reth,rpc,debug,trace}"
  --ws
  --ws.addr 0.0.0.0
  --ws.port 8546
  --ws.api "${RETH_DEV_WS_API:-eth,net,web3,txpool,reth,rpc}"
  --ipcpath /data/ipc/reth.ipc
  --ipc.permissions 0660
  --metrics 0.0.0.0:9001
  --engine.cross-block-cache-size "${RETH_DEV_CROSS_BLOCK_CACHE_MB:-128}"
  --rpc.max-connections "${RETH_DEV_RPC_MAX_CONNECTIONS:-256}"
  --rpc.max-blocking-io-requests "${RETH_DEV_RPC_MAX_BLOCKING_IO:-32}"
  --rpc.max-request-size 4
  --rpc.max-response-size 32
  --rpc.evm-memory-limit 67108864
  --rpc.gascap 50000000
  --rpc-cache.max-blocks 128
  --rpc-cache.max-blocks-bytes 64MB
  --rpc-cache.max-receipts 128
  --rpc-cache.max-receipts-bytes 32MB
  --rpc-cache.max-bals 128
  --rpc-cache.max-bals-bytes 32MB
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
  --txpool.additional-validation-tasks 2
  --txpool.max-pending-txns 4096
  --txpool.max-new-pending-txs-notifications 512
)

BLOCK_TIME="${RETH_DEV_BLOCK_TIME:-2s}"
if [[ -n "${BLOCK_TIME}" && "${BLOCK_TIME}" != "instant" ]]; then
  ARGS+=(--dev.block-time "${BLOCK_TIME}")
fi

if [[ "${RETH_TXPOOL_PREWARMING:-false}" == "true" ]]; then
  ARGS+=(--engine.txpool-prewarming)
fi

exec reth "${ARGS[@]}"
