#!/usr/bin/env bash
# Clean real-data Anvil fork entrypoint for HPM fork-lab.
# Strictly enforces ADR-001 (RPC-only) and ADR-003 (zero account impersonation,
# zero state-cheat startup flags).
set -euo pipefail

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

RPC_HEX_RESULT=""

# Zero-fork pure-bash /dev/tcp JSON-RPC POST for plain http:// URLs.
# Returns:
#   0 -> HTTP 200 with valid hex JSON-RPC "result" stored in RPC_HEX_RESULT
#   1 -> transient network/HTTP/JSON-RPC/timeout error (retryable)
#   2 -> URL scheme/syntax requires cast fallback (https://, IPv6, userinfo)
rpc_post_hex_result() {
  local url=$1 body=$2
  RPC_HEX_RESULT=""

  [[ "${url}" == http://* ]] || return 2
  local rest="${url#http://}"
  local authority path host port

  if [[ "${rest}" == */* ]]; then
    authority="${rest%%/*}"
    path="/${rest#*/}"
  else
    authority="${rest}"
    path="/"
  fi

  # Defer userinfo, bracketed/raw IPv6, empty authority, or whitespace URLs to cast.
  if [[ -z "${authority}" || "${authority}" == *@* || "${authority}" == *[* || "${authority}" == *]* || "${authority}" =~ [[:space:]] || "${path}" =~ [[:space:]] ]]; then
    return 2
  fi

  if [[ "${authority}" == *:* ]]; then
    host="${authority%%:*}"
    port="${authority#*:}"
    # Multiple colons (unbracketed IPv6) or non-numeric/out-of-range port -> fallback.
    if [[ -z "${host}" || "${port}" == *:* || ! "${port}" =~ ^[0-9]+$ ]]; then
      return 2
    fi
    if (( 10#${port} < 1 || 10#${port} > 65535 )); then
      return 2
    fi
  else
    host="${authority}"
    port="80"
  fi

  local status_line="" line="" resp="" rc=0
  local status_re='^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$)'
  local result_re='"result"[[:space:]]*:[[:space:]]*"(0x[0-9a-fA-F]+)"'

  { exec 3<>"/dev/tcp/${host}/${port}"; } 2>/dev/null || return 1
  if ! printf 'POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
    "${path}" "${authority}" "${#body}" "${body}" >&3 2>/dev/null; then
    { exec 3<&- 3>&-; } 2>/dev/null || true
    return 1
  fi
  if ! IFS= read -r -t 3 status_line <&3 2>/dev/null; then
    { exec 3<&- 3>&-; } 2>/dev/null || true
    return 1
  fi
  status_line=${status_line%$'\r'}
  while :; do
    line=""
    if IFS= read -r -t 3 line <&3 2>/dev/null; then
      resp+="${line}"
    else
      rc=$?
      if (( rc > 128 )); then
        { exec 3<&- 3>&-; } 2>/dev/null || true
        return 1
      fi
      resp+="${line}"
      break
    fi
  done
  { exec 3<&- 3>&-; } 2>/dev/null || true

  [[ "${status_line}" =~ ${status_re} ]] || return 1
  [[ "${resp}" =~ ${result_re} ]] || return 1
  RPC_HEX_RESULT="${BASH_REMATCH[1]}"
  return 0
}

backoff_sleep() {
  case "$1" in
    1) sleep 0.05 ;;
    2) sleep 0.10 ;;
    3) sleep 0.15 ;;
    4) sleep 0.20 ;;
    *) sleep 0.25 ;;
  esac
}

HEAD=""
fetch_block_number() {
  local url=$1 rc=0
  HEAD=""
  if rpc_post_hex_result "${url}" '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'; then
    HEAD=$(( 16#${RPC_HEX_RESULT#0x} ))
    return 0
  else
    rc=$?
  fi
  if (( rc == 2 )); then
    if HEAD="$(cast block-number --rpc-url "${url}" 2>/dev/null)" && [[ -n "${HEAD}" && "${HEAD}" =~ ^[0-9]+$ ]]; then
      return 0
    fi
    HEAD=""
  fi
  return 1
}

probe_nonce_at_block() {
  local url=$1 pin_block=$2 block_hex="" rc=0
  printf -v block_hex '0x%x' "${pin_block}"
  if rpc_post_hex_result "${url}" "{\"jsonrpc\":\"2.0\",\"method\":\"eth_getTransactionCount\",\"params\":[\"0x0000000000000000000000000000000000000000\",\"${block_hex}\"],\"id\":1}"; then
    return 0
  else
    rc=$?
  fi
  if (( rc == 2 )); then
    cast nonce 0x0000000000000000000000000000000000000000 --block "${pin_block}" --rpc-url "${url}" >/dev/null 2>&1
    return $?
  fi
  return 1
}

if [[ -z "${PIN_BLOCK}" ]]; then
  attempt=0
  while (( attempt < 80 )); do
    attempt=$((attempt + 1))
    if fetch_block_number "${FORK_BLOCK_SOURCE_URL}" && [[ -n "${HEAD}" ]]; then
      break
    fi
    backoff_sleep "${attempt}"
  done

  if [[ -z "${HEAD}" ]]; then
    echo "ERROR: failed to resolve live block number from ${FORK_BLOCK_SOURCE_URL} after ${attempt} attempts" >&2
    exit 1
  fi

  if (( HEAD > FORK_BLOCK_LAG )); then
    PIN_BLOCK=$((HEAD - FORK_BLOCK_LAG))
  else
    PIN_BLOCK="${HEAD}"
  fi
fi

# Wait for upstream quorum / state endpoint readiness at PIN_BLOCK before exec'ing
# anvil so cold compose startup succeeds on the first attempt without restart churn.
ready_attempt=0
while (( ready_attempt < 80 )); do
  ready_attempt=$((ready_attempt + 1))
  if probe_nonce_at_block "${FORK_URL}" "${PIN_BLOCK}"; then
    break
  fi
  backoff_sleep "${ready_attempt}"
done

echo "Starting clean ${FORK_NAME} fork (chainId=${FORK_CHAIN_ID}, network=${FORK_NETWORK}, accounts=${ANVIL_ACCOUNTS}) pinned at block ${PIN_BLOCK} via ${FORK_URL}"

set -- \
  --host 0.0.0.0 \
  --port "${ANVIL_PORT}" \
  --chain-id "${FORK_CHAIN_ID}" \
  --network "${FORK_NETWORK}" \
  --accounts "${ANVIL_ACCOUNTS}" \
  --fork-url "${FORK_URL}"

if [[ -n "${FORK_FALLBACK_URL}" ]]; then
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

if [[ "${ANVIL_FORK_STATE_BY_NUMBER:-true}" == "true" ]]; then
  set -- "$@" --fork-state-by-number
fi

exec anvil "$@"
