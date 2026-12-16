#!/bin/sh
# Clean real-data Anvil fork entrypoint for HPM fork-lab.
# Strictly enforces ADR-001 (RPC-only) and ADR-003 (zero account impersonation,
# zero state-cheat startup flags).
set -eu

FORK_NAME="${FORK_NAME:-mainnet}"
FORK_CHAIN_ID="${FORK_CHAIN_ID:-1}"
FORK_NETWORK="${FORK_NETWORK:-ethereum}"
FORK_URL="${FORK_URL:?FORK_URL must be set}"
FORK_FALLBACK_URL="${FORK_FALLBACK_URL:-}"
FORK_BLOCK_SOURCE_URL="${FORK_BLOCK_SOURCE_URL:-${FORK_URL}}"
FORK_BLOCK_LAG="${FORK_BLOCK_LAG:-3}"
ANVIL_PORT="${ANVIL_PORT:-8545}"
ANVIL_ACCOUNTS="${ANVIL_ACCOUNTS:-3}"
PIN_BLOCK="${FORK_BLOCK_NUMBER:-}"

mkdir -p /cache/states /cache/.foundry

if [ -z "${PIN_BLOCK}" ]; then
  attempt=0
  HEAD=""
  while [ "${attempt}" -lt 20 ]; do
    attempt=$((attempt + 1))
    if HEAD="$(cast block-number --rpc-url "${FORK_BLOCK_SOURCE_URL}" 2>/dev/null)" && [ -n "${HEAD}" ]; then
      case "${HEAD}" in
        *[!0-9]*) HEAD="" ;;
        *) break ;;
      esac
    fi
    sleep 1
  done

  if [ -z "${HEAD}" ]; then
    echo "ERROR: failed to resolve live block number from ${FORK_BLOCK_SOURCE_URL} after ${attempt} attempts" >&2
    exit 1
  fi

  if [ "${HEAD}" -gt "${FORK_BLOCK_LAG}" ]; then
    PIN_BLOCK=$((HEAD - FORK_BLOCK_LAG))
  else
    PIN_BLOCK="${HEAD}"
  fi
fi

# Wait for upstream quorum / state endpoint readiness at PIN_BLOCK before exec'ing
# anvil so cold compose startup succeeds on the first attempt without restart churn.
ready_attempt=0
while [ "${ready_attempt}" -lt 20 ]; do
  ready_attempt=$((ready_attempt + 1))
  if cast nonce 0x0000000000000000000000000000000000000000 --block "${PIN_BLOCK}" --rpc-url "${FORK_URL}" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo "Starting clean ${FORK_NAME} fork (chainId=${FORK_CHAIN_ID}, network=${FORK_NETWORK}, accounts=${ANVIL_ACCOUNTS}) pinned at block ${PIN_BLOCK} via ${FORK_URL}"

set -- \
  --host 0.0.0.0 \
  --port "${ANVIL_PORT}" \
  --chain-id "${FORK_CHAIN_ID}" \
  --network "${FORK_NETWORK}" \
  --accounts "${ANVIL_ACCOUNTS}" \
  --fork-url "${FORK_URL}"

if [ -n "${FORK_FALLBACK_URL}" ]; then
  set -- "$@" --fork-url "${FORK_FALLBACK_URL}"
fi

set -- "$@" \
  --fork-block-number "${PIN_BLOCK}" \
  --no-fork-node-info \
  --no-bal \
  --cache-path /cache/states \
  --prune-history "${ANVIL_PRUNE_HISTORY:-64}" \
  --retries "${ANVIL_FORK_RETRIES:-10}" \
  --fork-retry-backoff "${ANVIL_FORK_RETRY_BACKOFF_MS:-1000}" \
  --compute-units-per-second "${ANVIL_CUPS:-25}"

if [ "${ANVIL_FORK_STATE_BY_NUMBER:-true}" = "true" ]; then
  set -- "$@" --fork-state-by-number
fi

exec anvil "$@"
