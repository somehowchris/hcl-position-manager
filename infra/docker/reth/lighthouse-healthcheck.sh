#!/usr/bin/env bash
# Pure-bash Beacon API health probe for Lighthouse (200 = synced, 206 = syncing).
set -euo pipefail

PORT="${1:-5052}"

exec 3<>"/dev/tcp/127.0.0.1/${PORT}"
printf 'GET /eth/v1/node/health HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nConnection: close\r\n\r\n' "${PORT}" >&3
STATUS_LINE="$(head -n 1 <&3 || true)"
exec 3<&- 3>&-

grep -qE '^HTTP/1\.[01] (200|206)\b' <<<"${STATUS_LINE}"
