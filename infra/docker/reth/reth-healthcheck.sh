#!/usr/bin/env bash
# Pure-bash JSON-RPC liveness probe for Reth containers (no curl/wget required).
set -euo pipefail

PORT="${1:-8545}"
BODY='{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}'

exec 3<>"/dev/tcp/127.0.0.1/${PORT}"
printf 'POST / HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
  "${PORT}" "${#BODY}" "${BODY}" >&3
RESP="$(cat <&3)"
exec 3<&- 3>&-

grep -q '"result":"0x' <<<"${RESP}"
