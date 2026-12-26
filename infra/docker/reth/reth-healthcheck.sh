#!/usr/bin/env bash
# Zero-fork pure-bash JSON-RPC liveness probe for Reth containers (no curl/wget/cat/grep required).
set -euo pipefail

PORT="${1:-8545}"
BODY='{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}'
STATUS_LINE=""
LINE=""
RESP=""
RC=0
STATUS_RE='^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$)'
RESULT_RE='"result"[[:space:]]*:[[:space:]]*"0x[0-9a-fA-F]+"'

{ exec 3<>"/dev/tcp/127.0.0.1/${PORT}"; } 2>/dev/null
printf 'POST / HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
  "${PORT}" "${#BODY}" "${BODY}" >&3
if ! IFS= read -r -t 2 STATUS_LINE <&3 2>/dev/null; then
  { exec 3<&- 3>&-; } 2>/dev/null || true
  exit 1
fi
STATUS_LINE=${STATUS_LINE%$'\r'}

while :; do
  LINE=""
  if IFS= read -r -t 2 LINE <&3 2>/dev/null; then
    RESP+="${LINE}"
  else
    RC=$?
    if (( RC > 128 )); then
      { exec 3<&- 3>&-; } 2>/dev/null || true
      exit 1
    fi
    RESP+="${LINE}"
    break
  fi
done
{ exec 3<&- 3>&-; } 2>/dev/null || true

[[ "${STATUS_LINE}" =~ ${STATUS_RE} ]] && [[ "${RESP}" =~ ${RESULT_RE} ]]
