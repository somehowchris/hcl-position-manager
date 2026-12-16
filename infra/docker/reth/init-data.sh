#!/bin/sh
# Idempotent data-directory initializer for HPM Reth + Fork-Lab Compose stack.
# Ensures bind-mounted host paths under RETH_DATA_DIR (outside the git tree and
# never under /var/lib/docker) exist, are owned by the non-root operator UID:GID,
# and hold a CSPRNG 32-byte Engine API JWT secret for minimal-l1.
set -eu

UID_NUM="${HOST_UID:-1000}"
GID_NUM="${HOST_GID:-1000}"
DATA_ROOT="/data"

DIRS="
${DATA_ROOT}/fork-lab/reth/db
${DATA_ROOT}/fork-lab/reth/ipc
${DATA_ROOT}/fork-lab/reth/logs
${DATA_ROOT}/fork-lab/anvil-mainnet-cache/states
${DATA_ROOT}/fork-lab/anvil-mainnet-cache/.foundry
${DATA_ROOT}/fork-lab/anvil-base-cache/states
${DATA_ROOT}/fork-lab/anvil-base-cache/.foundry
${DATA_ROOT}/minimal-l1/reth/db
${DATA_ROOT}/minimal-l1/reth/ipc
${DATA_ROOT}/minimal-l1/reth/logs
${DATA_ROOT}/minimal-l1/lighthouse
${DATA_ROOT}/minimal-l1/jwt
"

for d in ${DIRS}; do
  mkdir -p "${d}"
done

JWT_FILE="${DATA_ROOT}/minimal-l1/jwt/jwt.hex"
if [ ! -s "${JWT_FILE}" ]; then
  od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "${JWT_FILE}"
  printf '\n' >> "${JWT_FILE}"
  chmod 0600 "${JWT_FILE}"
fi

# Ensure top-level mount and profile directories are owned by operator UID:GID
# without recursively traversing a synced multi-hundred-GB minimal-l1 database.
root_owner="$(stat -c '%u:%g' "${DATA_ROOT}" 2>/dev/null || echo '')"
if [ "${root_owner}" != "${UID_NUM}:${GID_NUM}" ]; then
  chown "${UID_NUM}:${GID_NUM}" "${DATA_ROOT}"
fi

for top in "${DATA_ROOT}/fork-lab" "${DATA_ROOT}/minimal-l1"; do
  owner="$(stat -c '%u:%g' "${top}" 2>/dev/null || echo '')"
  if [ "${owner}" != "${UID_NUM}:${GID_NUM}" ]; then
    chown -R "${UID_NUM}:${GID_NUM}" "${top}"
  fi
done

for d in ${DIRS}; do
  owner="$(stat -c '%u:%g' "${d}" 2>/dev/null || echo '')"
  if [ "${owner}" != "${UID_NUM}:${GID_NUM}" ]; then
    chown "${UID_NUM}:${GID_NUM}" "${d}"
  fi
done

jwt_owner="$(stat -c '%u:%g' "${JWT_FILE}" 2>/dev/null || echo '')"
if [ "${jwt_owner}" != "${UID_NUM}:${GID_NUM}" ]; then
  chown "${UID_NUM}:${GID_NUM}" "${JWT_FILE}"
fi
chmod 0600 "${JWT_FILE}"
