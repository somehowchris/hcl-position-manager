# Reth Node + Fork-Lab Docker Compose Stack (`infra/docker/reth/`)

Minimal-footprint, non-root, digest-pinned Docker Compose stack for running a real **Reth 2.12.1** node, **eRPC** proxy, and clean **ADR-003-compliant** real-data forks for the HCL Position Manager (`hpm`).

- **Compose file:** [`infra/docker/docker-compose.reth.yml`](../docker-compose.reth.yml)
- **Environment template:** [`infra/docker/reth/.env.example`](./.env.example)
- **Disk capacity preflight:** [`infra/docker/reth/disk-preflight.sh`](./disk-preflight.sh)

---

## 1. Host Safety & Architecture Invariants

1. **Zero `/var/lib/docker` chain storage:** Zero anonymous Docker volumes are declared. Every persistent directory (Reth MDBX/static files/IPC/logs, Lighthouse beacon DB, Engine API JWT secret, Anvil fork caches) bind-mounts under `${RETH_DATA_DIR:-/vol/md1/hpm/reth-data}` (outside the git tree and off the host rootfs). Reth background file logging is disabled (`--log.file.max-files 0`) and container stdout logs rotate (`20m x 3`).
2. **Non-root, read-only containers:** `reth-dev`, `reth-mainnet`, `lighthouse`, `anvil-mainnet`, and `anvil-base` run as `${HOST_UID:-1000}:${HOST_GID:-1000}` with `read_only: true`, `init: true`, bounded `tmpfs` `/tmp`, `cap_drop: ["ALL"]`, and `no-new-privileges:true`. `erpc` runs as upstream UID `65532` with `read_only: true`.
3. **Loopback-only RPC & metrics:** All JSON-RPC, WebSocket, and Prometheus ports bind strictly to `127.0.0.1` on non-colliding high ports (`14000–19002`). In `minimal-l1`, Engine API (`8551`) stays internal-only on the private `hpm-reth-net` bridge between `reth-mainnet` and `lighthouse`.
4. **ADR-001 & ADR-003 compliance:** Strictly RPC-only data plane via eRPC (zero third-party indexers or external simulation APIs). Clean fork services pass zero account-impersonation or state-cheat flags, and eRPC's `main` project preserves the full TM-15 method allowlist and TM-20 2-of-3 fail-closed consensus quorum from [`infra/erpc/erpc.yaml`](../../erpc/erpc.yaml).

---

## 2. Profiles & Endpoints

### Profile A: `fork-lab` (Instant-Ready Live Lab, `<500 MiB` Disk)

Runs four healthy services + one-shot `reth-init`:

| Service | Container | Endpoint(s) | Purpose |
|---|---|---|---|
| `reth-dev` | `hpm-reth-dev` | HTTP `http://127.0.0.1:18545`<br>WS `ws://127.0.0.1:18546`<br>IPC `${RETH_DATA_DIR}/fork-lab/reth/ipc/reth.ipc`<br>Metrics `http://127.0.0.1:19001` | Real Reth `2.12.1` (`--dev`, chainId `1337`, 2s blocks) with real MDBX, Storage V2, TxPool/mempool, HTTP/WS/IPC, and Prometheus |
| `erpc-fork-lab` | `hpm-erpc-fork-lab` | Quorum: `http://127.0.0.1:14000/main/evm/{1,8453,10,42161}`<br>Sim: `http://127.0.0.1:14000/sim/evm/{1,8453,10,42161,1337}`<br>Metrics: `http://127.0.0.1:14001/metrics` | Self-hosted eRPC proxy with unchanged `main` 2-of-3 quorum (`250 req/s`), dedicated `sim` local/fork project (`2,000 req/s`), and `50,000`-item finality cache |
| `anvil-mainnet` | `hpm-anvil-mainnet` | `http://127.0.0.1:18547` | Clean Ethereum Mainnet fork (`chainId=1`) auto-pinned to live `latest - 3` via `erpc /sim/evm/1` (zero state-cheat flags) |
| `anvil-base` | `hpm-anvil-base` | `http://127.0.0.1:18548` | Clean Base Mainnet fork (`chainId=8453`, `--network base`) auto-pinned to live `latest - 10` via `erpc /sim/evm/8453` (zero state-cheat flags) |

> Override `ERPC_FORK_LAB_CONFIG=../erpc/erpc.yaml` to mount the canonical repo `infra/erpc/erpc.yaml` directly without the `sim` project.
>
> Most Ethereum quorum reads (`eth_call`, `eth_getLogs` and others) and most Base and Optimism log reads fail in that mode, also at the tip. `erpc.yaml` keeps some upstreams out of some votes with their own `allowMethods`, which the eRPC build pinned in `Dockerfile.erpc` does not take into account when it picks voters.

### Profile B: `minimal-l1` (Alias: `mainnet-minimal`, Opt-In Production L1)

| Service | Container | Ports | Configuration Highlights |
|---|---|---|---|
| `reth-mainnet` | `hpm-reth-mainnet` | RPC `127.0.0.1:18545`, WS `127.0.0.1:18546`, Metrics `127.0.0.1:19001`, P2P `30313/tcp+udp`, Discv5 `19200/udp` (`8551` internal-only) | Reth `2.12.1` `--full` with 256-block ExEx/mempool replay pruning (`sender-recovery`, `transaction-lookup`, `receipts`, `account-history`, `storage-history`), `10,064`-block body retention (EIP-4444), `10,000`-block static segments, Storage V2, durable MDBX, disk guard (`warn <80 GiB`, clean `SIGTERM` + no-restart sentinel `<50 GiB`), `64 GiB` / `12 CPU` cap |
| `lighthouse` | `hpm-lighthouse-mainnet` | Beacon API `127.0.0.1:15052`, Metrics `127.0.0.1:15054`, P2P `19000/tcp+udp`, QUIC `19002/udp` | Lighthouse `v8.3.3` checkpoint sync (`mainnet.checkpoint.sigp.io`), `--prune-blobs true`, `--prune-payloads true`, `8 GiB` / `2 CPU` cap |
| `erpc-minimal-l1` | `hpm-erpc-minimal-l1` | RPC `127.0.0.1:14000`, Metrics `127.0.0.1:14001` | `main` 2-of-3 quorum + `sim` (`2,000 req/s`) routing recent 256-block reads to `http://reth-mainnet:8545` and historical archive reads to Tier-A public archives (`50,000`-entry memory cache) |

**Disk sizing for `minimal-l1`:** Reth minimal Mainnet snapshots are ~200 GiB compressed / 224+ GiB extracted; plan for **>= 600 GiB free** on `RETH_DATA_DIR` before enabling initial sync (hard preflight minimum defaults to `300 GiB` with an `80 GiB` warning and `50 GiB` graceful-stop guard). Never auto-download snapshots onto a volume that fails `disk-preflight.sh`.

**ExEx host note:** Stock `ghcr.io/paradigmxyz/reth` does not include HPM's two Execution Extensions. To run the ExEx host built from `integrations/hpm-reth-mainnet` (pinned to Reth `v2.8.1`, `--profile maxperf`), override `RETH_IMAGE` with your built image and add `--hpm.data-dir /data/hpm`.

---

## 3. Startup, Verification & Teardown Commands

```bash
# 1. Check host disk capacity before starting
./infra/docker/reth/disk-preflight.sh --profile fork-lab

# 2. Launch fork-lab and wait until every container reports healthy (~10s cold)
docker compose -f infra/docker/docker-compose.reth.yml --profile fork-lab up -d --wait
docker compose -f infra/docker/docker-compose.reth.yml --profile fork-lab ps

# 3. Smoke-check live Reth, eRPC, and clean forks
cast rpc --rpc-url http://127.0.0.1:18545 web3_clientVersion
cast chain-id --rpc-url http://127.0.0.1:18545
cast rpc --rpc-url http://127.0.0.1:18545 txpool_status
cast block-number --rpc-url http://127.0.0.1:14000/main/evm/1
cast block-number --rpc-url http://127.0.0.1:14000/main/evm/8453
cast block-number --rpc-url http://127.0.0.1:18547
cast block-number --rpc-url http://127.0.0.1:18548

# 4. Validate minimal-l1 configuration (do not start without >=300-600 GiB free)
./infra/docker/reth/disk-preflight.sh --profile minimal-l1
docker compose -f infra/docker/docker-compose.reth.yml --profile minimal-l1 config --quiet

# 5. Teardown (preserves bind-mounted data under RETH_DATA_DIR)
docker compose -f infra/docker/docker-compose.reth.yml --profile fork-lab down
```

For completely ephemeral dev runs in RAM tmpfs:

```bash
RETH_DATA_DIR=/tmp/hpm-reth-dev docker compose -f infra/docker/docker-compose.reth.yml --profile fork-lab up -d --wait
```

---

## 4. Measured Live `fork-lab` Footprint & Latency

Verified live on Linux x86_64 (32 CPUs, 187 GiB RAM, Docker Compose v5.6.0, cold boot to 4/4 `healthy` in **9.7 s** with **0 restarts**, **0 anonymous volumes**, **0 root-owned data files**):

### Container RAM & Disk Usage

| Container | Measured RAM | Limit | CPU (idle) | Disk under `/vol/md1/hpm/reth-data` |
|---|---:|---:|---:|---:|
| `hpm-reth-dev` (`reth v2.12.1`) | `224.4 MiB` | `4 GiB` | `1.78%` | `~860 KiB` (MDBX + RocksDB + static files + IPC) |
| `hpm-erpc-fork-lab` (`erpc`) | `52.4 MiB` | `2 GiB` | `5.11%` | `0 B` (read-only rootfs, in-memory 50k cache) |
| `hpm-anvil-mainnet` (`anvil v1.10.1`, chain `1`) | `8.4 MiB` | `4 GiB` | `0.01%` | `<16 KiB` (grows lazily on fork cache flush) |
| `hpm-anvil-base` (`anvil v1.10.1`, chain `8453`) | `8.2 MiB` | `4 GiB` | `0.01%` | `<16 KiB` (grows lazily on fork cache flush) |
| **Total `fork-lab`** | **`293.3 MiB`** | `14 GiB` | — | **`864 KiB`** (`<0.2%` of 500 MiB budget) |

### Measured RPC Latencies (100 Sequential Calls Each)

| Target & Method | p50 | p95 | p99 | Verified Output |
|---|---:|---:|---:|---|
| `reth-dev` IPC `eth_blockNumber` | `0.06 ms` | `0.44 ms` | `0.65 ms` | `reth/v2.12.1-749867f`, chain `1337` |
| `reth-dev` HTTP `eth_blockNumber` | `0.76 ms` | `2.32 ms` | `3.11 ms` | Block advancing every `2s` |
| `reth-dev` HTTP `txpool_status` | `0.63 ms` | `2.78 ms` | `3.75 ms` | Verified `pending: 0x1` on live signed tx -> mined `status: true` |
| `erpc` `/sim/evm/1337` `eth_blockNumber` | `1.36 ms` | `4.61 ms` | `7.28 ms` | Local Reth routed through eRPC |
| `erpc` `/sim/evm/1` `eth_blockNumber` (cached) | `1.91 ms` | `5.52 ms` | `7.18 ms` | Live Mainnet, Base, OP, Arbitrum tips verified |
| `anvil-mainnet` warm `eth_call` (`WETH.totalSupply`) | `1.27 ms` | `3.97 ms` | `5.16 ms` | `2,178,380.49 WETH` @ live pinned block `26,641,808` |
| `anvil-base` warm `eth_call` (`WETH.totalSupply`) | `0.99 ms` | `4.20 ms` | `5.78 ms` | `292,781.80 WETH` @ live pinned block `71,103,927` |
