# SPEC-08: eRPC Architecture, RPC-Only Data Layer, Historical Reconstruction & Minikube Topology

**Status:** Draft (Phase 1 — Architecture & Formal Specifications)  
**Schema Version:** `1.0.0`  
**Amended:** 2026-11-30 by [ADR-028](../adr/028-declarative-desired-state-model.md) and [ADR-029](../adr/029-accounts-enforcement-approval-and-state.md) (§3.2, desired-state reads: verified block context, lagged observation tip, canonical receipts, no Safe Transaction Service, no clock or cheat RPCs)\
**Owned Crate:** `crates/hpm-rpc` (plus storage/sync contract with `crates/hpm-indexer`)  
**Owned Infrastructure:** [`infra/erpc/erpc.yaml`](../../infra/erpc/erpc.yaml), [`infra/erpc/docker-compose.erpc.yml`](../../infra/erpc/docker-compose.erpc.yml), [`infra/erpc/README.md`](../../infra/erpc/README.md)  
**Upstream Dependencies:** `crates/hpm-domain`  
**Cross-Spec Interfaces:** `03-revm-and-fork-verification.md`, `04-position-accounting.md`, `05-protocols-and-contracts.md`, `06-convex-routing-and-indexing.md`, `07-cross-chain-bridging.md`, `09-cli-and-api.md`, `13-desired-state-engine.md`

---

## 1. The Non-Negotiable RPC-Only Data Guard

Every byte of runtime blockchain state in the HCL Position Manager — account balances, ERC-20/4626/721 positions, AMM pool reserves, CLMM tick bitmaps, contract bytecode verification (`eth_getCode`), storage slots (`eth_getStorageAt`), historical block headers, event logs (`eth_getLogs`), transaction receipts, and local REVM fork database reads — **MUST travel exclusively through standard EVM JSON-RPC routed via our local `erpc` proxy**.

- **Hard-Banned Runtime Dependencies**: DefiLlama APIs, The Graph / Goldsky Subgraphs, Dune, Alchemy proprietary NFT/Token/Asset APIs, Etherscan/Basescan REST APIs, Tenderly simulation APIs, CoinGecko price APIs.
- **Sole Permitted External Runtime HTTP APIs (Explicit Opt-In Only)**:
  1. Optional CLI swap-quote candidate provider (`1inch v6 Classic Swap`, gated by `--allow-external-quote 1inch`, always locally simulated in REVM against the pinned block) — schema-1.x plans only; schema-2.0.0 `hpm plan` and `hpm apply` call no external quote or simulation API, and the comparison flags leave the CLI in DS-3 (design DD-15).
  2. Optional CCTP v2 self-relay attestation fetch (`--enable-cctp-self-relay`, always locally simulated in REVM before broadcast; default CCTP mode is 100% RPC-only observation per `SPEC-07`).
- **Not permitted, including for Safes:** the Safe Transaction Service. Safe owners, threshold, modules, guard and nonce are read from the chain, and Safe signatures come from owners' keystores, `approveHash` receipts or files the user supplies (`ADR-001`, `ADR-029`).
- **Defense-in-Depth Enforcement**:
  1. **Code / CI Layer**: `hpm-rpc` wraps `alloy-rpc-client 2.5.0` pointing ONLY at configured `ERPC_BASE_URL` (default `http://127.0.0.1:4000/main/evm/{chain_id}`); `cargo-deny` + OpenGrep ban unauthorized HTTP clients inside core crates.
  2. **Infrastructure / Minikube Layer**: Kubernetes `NetworkPolicy` restricts egress from `hpm-api`, `hpm-indexer`, and `hpm-runtime` pods strictly to internal cluster services (`erpc:4000`, `hpm-postgres:5432`, `erpc-redis:6379`, `otel-collector:4317`). ONLY the `erpc` pod is allowed external HTTPS egress to configured RPC upstreams!

---

## 2. eRPC Proxy Architecture & Empirically Verified Free Public RPC Pool

[`infra/erpc/erpc.yaml`](../../infra/erpc/erpc.yaml) configures `erpc` (`ghcr.io/erpc/erpc`) as a fault-tolerant, reorg-aware, finality-caching EVM proxy serving four canonical networks:

| Network | Chain ID | Local Endpoint | Block Time | Failsafe Timeout / Retry / Hedge |
|---|---:|---|---|---|
| **Ethereum Mainnet** | `1` | `http://127.0.0.1:4000/main/evm/1` | `12 s` | `25 s` timeout, `4` retries (`250ms` exp backoff), `700 ms` hedge (`maxCount: 1`) |
| **Base Mainnet** | `8453` | `http://127.0.0.1:4000/main/evm/8453` | `2 s` | `20 s` timeout, `4` retries (`200ms` exp backoff), `500 ms` hedge (`maxCount: 1`) |
| **Optimism Mainnet** | `10` | `http://127.0.0.1:4000/main/evm/10` | `2 s` | `20 s` timeout, `3` retries (`200ms` exp backoff), `550 ms` hedge (`maxCount: 1`) |
| **Arbitrum One** | `42161` | `http://127.0.0.1:4000/main/evm/42161` | `~0.25 s` | `20 s` timeout, `3` retries (`200ms` exp backoff), `550 ms` hedge (`maxCount: 1`) |

### 2.1 Two-Tier Free Public Upstream Routing (Empirically Verified Live)
Live probing against both tip `eth_call` (`WETH.symbol()`) and deep historical `eth_call` (ETH block `21,000,000`, Base block `25,000,000`, OP block `120,000,000`) revealed that public nodes split sharply into **archive-capable** vs **recent-128-block** tiers (while broken public URLs like `llamarpc.com` [TLS error], `1rpc.io` [HTTP 410 discontinued], `meowrpc.com` [rejects `eth_call`], and `eth.merkle.io` [Cloudflare 1015] were explicitly eliminated!):

- **Tier A — Verified Archive-Capable Free Public Upstreams** (no `maxAvailableRecentBlocks` cap -> eRPC automatically routes historical analytics `eth_call` & deep `eth_getStorageAt` queries here!):
  - **Ethereum (`1`)**: `https://eth.drpc.org`, `https://eth-pokt.nodies.app`, `https://rpc.mevblocker.io`
  - **Base (`8453`)**: `https://mainnet.base.org`, `https://base.drpc.org`, `https://base-pokt.nodies.app`
  - **Optimism (`10`)**: `https://mainnet.optimism.io`, `https://optimism.drpc.org`
- **Tier B — Verified Fast Recent-State Free Public Upstreams** (`maxAvailableRecentBlocks: 128` -> eRPC routes live tip traffic here while **never** sending deep archive requests that would trigger HTTP `403`!):
  - **Ethereum (`1`)**: `https://ethereum-rpc.publicnode.com`, `https://eth.rpc.blxrbdn.com`
  - **Base (`8453`)**: `https://base-rpc.publicnode.com`
  - **Optimism (`10`)**: `https://optimism-rpc.publicnode.com`
  - **Arbitrum (`42161`)**: `https://arb1.arbitrum.io/rpc`, `https://arbitrum-one-rpc.publicnode.com`, `https://arbitrum.drpc.org`
- **Log reads: Tier A alone votes on `eth_getLogs`.** Every Tier B upstream on Ethereum, Base and Optimism carries its own `allowMethods`: the default list without `eth_getLogs`. eRPC does not skip a Tier B upstream when it picks consensus voters for an old range; it rejects it locally and cancels the archive requests in flight, so the read fails. CI enforces the rule for the Compose, Kubernetes and Helm configs. The fork-lab and minimal-l1 configs in `infra/docker/reth/` do not use it: the older eRPC build they pin still picks an upstream that does not allow the method.
  - Cost: a log read needs two healthy archives, also at the tip. Optimism has exactly two, so its log reads fail while either one is down or rate-limiting. A read that ends above a lagging archive's head can fail until that archive catches up (always on eRPC 0.5.0, which Kubernetes pins; rarely on Ethereum and Base with 0.7.0, which Compose pins).
  - Arbitrum has no Tier A upstream and is exempt: `eth_getLogs` older than 128 blocks fails there.
- **Every other quorum method: at most one Tier B upstream per chain votes.** This covers `eth_call`, `eth_getCode`, `eth_getStorageAt`, `eth_getTransactionCount`, `eth_getTransactionReceipt` and `eth_getBlockByHash`. Two Tier B upstreams can both answer "missing trie node" for an old block, or `null` for an old receipt. With `agreementThreshold: 2` they then agree and outvote the one archive picked with them. CI enforces the rule for the same three configs; Arbitrum is exempt. In Compose, `eth.rpc.blxrbdn.com` therefore serves no quorum method, which leaves these reads four voters on Ethereum.

### 2.2 Finality-Aware Multi-Tier Caching, 2-of-3 Quorum Consensus & Rate-Limit Protection
- **Finality Cache Policies (Zero Stale Unpinned Bytecode)**:
  - `finality: finalized` -> **`ttl: 0` (cached permanently!)**: Historical `eth_call`, finalized blocks, receipts, and finalized `eth_getLogs` chunks are served from cache forever after a single upstream fetch — critical for sub-second repeat historical analytics queries!
  - `finality: unfinalized` -> `ttl: 6s`, `empty: ignore` (reorg-safe short window).
  - `finality: realtime` -> `ttl: 1s`, `empty: ignore` (tip polling coalescing).
  - **`eth_getCode` Anti-Stale Hardening**: Because EIP-7702 delegations and CREATE2/EIP-6780 deployments can alter bytecode at unfinalized blocks (see [`OFFCHAIN_EVM_DEVSECOPS.md`](../research/evm-devsecops/OFFCHAIN_EVM_DEVSECOPS.md)), `erpc.yaml` NEVER caches `eth_getCode` under `finality: unknown` for 300s (`realtime` and `unfinalized` `eth_getCode` cap at `ttl: 1s`), and Stage 2 pre-approval bytecode checks MUST pass an explicit EIP-1898 `blockHash` with `Cache-Control: no-cache`!
- **Network-Scope 2-of-3 Fail-Closed Consensus Quorum**:
  - Every network in `infra/erpc/erpc.yaml` configures a two-rule `failsafe` array:
    1. **Security-Critical Quorum Rule** (`matchMethod: "eth_getCode|eth_getStorageAt|eth_getBlockByHash|eth_getTransactionReceipt|eth_getTransactionCount|eth_getLogs|eth_call"`): fans out to `maxParticipants: 3` independent upstreams requiring `agreementThreshold: 2`, with `disputeBehavior: "returnError"` and `lowParticipantsBehavior: "returnError"` (fail-closed — never silently pick a winner on codehash/receipt/proxy-slot conflict!), plus automatic misbehavior cordoning (`disputeThreshold: 5` in `10m` -> `30m` sit-out).
    2. **Default Rule** (`matchMethod: "*"`): retry + hedged failover for everything else, such as `eth_getBalance` and `eth_getBlockByNumber`.
- **Method Allowlist / Signing Ban at Proxy Layer**: `upstreamDefaults.ignoreMethods` blocks `eth_sendTransaction`, `eth_sign*`, and `personal_*` at the proxy itself — eRPC NEVER holds keys and only forwards read methods + signed `eth_sendRawTransaction` from isolated `hpm-exec`.
- **Per-Upstream Rate-Limit Budgets**: Conservative per-second caps (`publicnode-budget: 35 req/s, 8 getLogs/s`; `drpc/pokt: 25 req/s, 6 getLogs/s`) plus `getLogsMaxAllowedRange: 1000` prevent IP throttling or Cloudflare blocks across public endpoints.

---

## 3. Rust Client Layer (`crates/hpm-rpc`) & Hostile-RPC Defense

`crates/hpm-rpc` exposes `ErpcClient` built on the ADR-0001 qualified stack (`alloy-rpc-client 2.5.0`, `alloy-transport-http 2.5.0` with `rustls`, `alloy-rpc-types-eth 2.5.0`, `alloy-primitives 1.7.3` — zero `dyn`, zero `ethers`, zero panics):

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotHeader {
    pub chain_id: ChainId,
    pub block_number: u64,
    pub block_hash: B256,
    pub parent_hash: B256,
    pub state_root: B256,
    pub timestamp: u64,
    pub base_fee_per_gas: u128,
    pub excess_blob_gas: Option<u64>,
}

pub struct ErpcClient {
    endpoints: SmallVec<[(ChainId, Url); 4]>,
    http: alloy_rpc_client::RpcClient,
    /// Async-safe in-flight request coalescer (`scc::HashMap`, never `dashmap`).
    coalescer: scc::HashMap<ReadKey, Arc<tokio::sync::OnceCell<Bytes>>>,
    code_cache: scc::HashMap<(ChainId, B256), Bytes>,
}
```

### 3.1 EIP-1898 Block-Hash Pinning & REVM Database Backing
- **Zero Torn Reads**: Every planning, indexing, and REVM simulation pass starts by fetching `SnapshotHeader` (`eth_getBlockByNumber("latest", false)` or explicit block) and pins EVERY subsequent `eth_call`, `eth_getBalance`, `eth_getStorageAt`, and `eth_getCode` to **`BlockId::Hash(Eip1898 { block_hash, require_canonical: true })`** (falling back cleanly to explicit `BlockNumber` only on upstreams lacking EIP-1898 hash support, while asserting block header stability).
- **REVM `DatabaseRef` Implementation**: `ErpcRevmDb` caches accounts and storage slots strictly keyed by `(snapshot_block_hash, address, slot)` and contract bytecode globally by `codehash`, coalescing concurrent misses via `scc::HashMap`, batching known protocol storage slots ahead of execution, and halting immediately (`E7002` `MissingWitness` / `E6002` eRPC timeout) if any state read fails (NEVER fabricating zeros on empty return data).
- **`Multicall3` Batching (`0xcA11bde05977b3631167028862bE2a173976CA11`)**: Automatically packs up to `250` read calls (or `<= 128 KiB` calldata) per `aggregate3` RPC call at the pinned `block_hash`, dividing automatically on gas-limit reverts so one reverting view call never fails the batch.
- **Quorum Defense for Critical Reads**: Before signing any transaction, `hpm-registry` verifies target contract `codehash` and proxy implementation slots across `>= 2` independent upstream headers (via eRPC `consensus` / dual-upstream verification mode when enabled), rejecting divergent or stale nodes!

### 3.2 Desired-State Reads (schema 2.0.0)

The desired-state engine observes every resource of a plan at one pinned block per chain ([SPEC-02](./02-flow-graph-and-execution.md) §1.3, `INV-DS-03`) and gates every executable at a later block ([SPEC-13](./13-desired-state-engine.md) §3). It relies on these `hpm-rpc` behaviours:

1. **Verified block context.** Every pinned `Multicall3` batch also returns the block number, timestamp and last block hash from inside the call, and fails with `E6100` unless they equal the pinned header's number, timestamp and parent hash. Native balances are read in the same batch.
2. **Splitting and retries.** A pinned batch is split only when the upstream rejects its payload size; a reorg, block-not-found or non-canonical error returns at once. Hash-pinned reads retry at most three times, with a 250 ms × attempt backoff, on an unknown-block or header-not-found answer.
3. **Lagged observation tip.** Observation pins `latest − 2` on Base and `latest − 1` on Ethereum by default (`ObservationTip::LaggedBy`), because eRPC's 2-of-3 consensus rejects hash-pinned reads while an upstream lags the head. Only the explicit local-fork mode (`[runtime] mode = "local-fork"`, accepted for a loopback anvil node with the expected chain id) pins `latest`; a loopback URL alone never changes the tip, because the production gateway is loopback too.
4. **Range-checked log reads.** Operator scans, outflow-cap windows and the recovery of exported Safe transactions page `eth_getLogs` in windows of at most 10 000 blocks up to the pinned header, and fail unless that header is still canonical afterwards.
5. **Canonical receipts.** Receipts are fetched through the shared client together with the header of the receipt's block, which is checked as canonical before the receipt is used; the broadcaster and the bridge verifier use the same path.
6. **Unavailable is never zero.** An RPC failure maps to an unavailable value with a reason (`E6001`); no caller substitutes zero, an empty account or empty code.
7. **Reference prices** come from TWAP reads that provider venues declare, executed through eRPC at the pinned block; spot prices are never used.
8. **No clock or cheat RPCs.** Production code never issues `evm_*` or `anvil_*` methods, and `infra/erpc/erpc.yaml` keeps ignoring them; fork proofs send clock RPCs only to their own loopback node (`ADR-003` Amendment 1).

#### Requirement: `RPC-001` Pinned Desired-State Reads Verify Their Block (`INV-DS-03`)
Every pinned batch of a desired-state observation SHALL verify its block context from inside the call and fail with `E6100` on a mismatch; receipts SHALL be used only after their block is checked as canonical.

##### Scenario: Upstream answers from another block
- **GIVEN** an upstream that answers a hash-pinned multicall from a different block
- **WHEN** the observation executor checks the returned block number, timestamp and parent hash
- **THEN** the batch fails with `E6100` and none of its results are used.

##### Scenario: Production gateway on localhost
- **GIVEN** `hpm plan` against the default `http://127.0.0.1:4000` gateway without a local-fork configuration
- **WHEN** observation pins its block on Base while the head is block N
- **THEN** it pins block N − 2, and settlement waits for the production depths.

---

## 4. RPC-Only Historical State & Log Reconstruction (Held-Out Analytics Engine)

To power the **Historical Analytics Dashboard** (`hpm analyze --address <addr> --from <ts/block> --to <ts/block>`) with **100% general logic for ANY EVM address** (strictly enforcing zero hardcoding or pre-baked answers for the 3 held-out user validation addresses designated in `#14`), `hpm-rpc` + `hpm-indexer` provide four deterministic RPC-only building blocks:

### 4.1 Block-by-Timestamp Index (`ts_to_block`)
- Given a user time range `[from_ts, to_ts]` and sampling cadence (`hourly`, `daily`, `weekly`, or `every_tx`), resolve exact block numbers via monotonic binary search over `eth_getBlockByNumber(mid, false)` (`<= 25` RPC calls per boundary cold).
- Persist every resolved `(chain_id, block_number) <-> timestamp` mapping into `redb` (`ts_to_block` table, plus finalized permanent cache in `erpc`). Subsequent queries within cached ranges require **zero RPC calls**!

### 4.2 Adaptive Chunked Event Log Scanner (`eth_getLogs`)
- Reconstructs any arbitrary wallet's complete interaction footprint and cash-flow lot ledger across `[from_block, to_block]` by scanning:
  - ERC-20 & ERC-721 `Transfer` logs (`topic1 == owner` OR `topic2 == owner`).
  - Core protocol lifecycle events (`Aave Supply/Withdraw/Borrow/Repay`, `AaveV4`, `Moonwell Mint/Redeem/Borrow`, `Morpho Blue`, `Aerodrome/Velodrome Gauge Deposit/Withdraw/ClaimRewards`, `Pendle/Spectra Mint/Burn/Swap`, `Across/CCTP/Stargate/CCIP` bridge events).
- **Adaptive Chunking**: Starts at `1,000` blocks/chunk on public RPCs (`10,000` on local Reth). On upstream `-32005` / `Log response size exceeded` errors, halves chunk size deterministically down to `1` block without dropping a single log, persisting chunk completion watermarks `(chain_id, address, topic_set_hash, last_finalized_block)` in `redb` so scans are resumable and incremental!

### 4.3 Historical Archive Checkpoint Reconstruction
- For each checkpoint block $B_k \in \{B_0, \dots, B_N\}$:
  1. `hpm-protocols` emits a batched `Multicall3.aggregate3` read plan covering all protocol positions active at or before $B_k$ (balances, NFT `positions(tokenId)`, vault `convertToAssets` / `getPricePerFullShare`, lending collateral & debt indices, accrued unclaimed incentives, and spot pool states for base-currency Dual Valuation!).
  2. `hpm-rpc` dispatches the batch to `erpc` at `BlockId::Number(B_k)` — `erpc` automatically routes historical blocks ($B_k < \text{head} - 128$) exclusively to **Tier A archive upstreams** (`drpc`, `pokt/nodies`, `mevblocker`, `mainnet.base.org`) and caches the finalized response permanently (`ttl: 0`).
  3. Writes immutable checkpoint records into `redb` (`historical_checkpoints(chain_id, owner, block_num) -> rkyv-encoded PositionCheckpoint`) so re-opening the Historical Analytics Dashboard or exporting CSV/JSON reconciliations is instantaneous (`< 5 ms` from disk!).

---

## 5. Swapping to Self-Hosted Reth / Base-Reth & Reth `v2.9+` Isolation

1. **2-Line eRPC Swap-In**: Start a self-hosted Reth Mainnet node (`:8545`) and/or Base-Reth node (`:9545`) and uncomment `local-reth-mainnet` / `local-reth-base` in `infra/erpc/erpc.yaml`. eRPC's rolling latency & error scorer (`scoreMetricsWindowSize: 10s`) immediately promotes local nodes to #1 while transparently failing over to public nodes during node upgrades or restarts!
2. **Reth `v2.9.0` / `v2.11.0` `evm2` Isolation (GPT-6.2 Advisory)**:
   - Core workspace crates (`hpm-sim`, `hpm-rpc`, `hpm-runtime`) remain pinned to the qualified `revm =43.0.3` / `alloy-evm =0.39.0` / `base-common-evm` at `base/base` `990694f` family (decision D4; the `revm =42.0.1` / `alloy-evm =0.38.0` / `5034ef80` family before) and communicate with Reth strictly over JSON-RPC / IPC via `erpc`.
   - Future direct-state Reth Execution Extensions live strictly inside isolated workspaces `integrations/hpm-reth-mainnet` and `integrations/hpm-reth-base` (separate `Cargo.lock` files avoiding `reth-mdbx-sys` link collisions and insulating core simulation crates from Reth's upstream `evm2` migration).

---

## 6. Dual Deployment Topology: Local Docker Dev & Local Minikube Full-Stack Tests

### 6.1 Local Developer Mode (`infra/erpc/docker-compose.erpc.yml`)
- Default: Single `erpc` container (`127.0.0.1:4000` RPC, `127.0.0.1:4001/metrics`) with in-memory `500,000`-item finality cache + local host `redb`/`rkyv` files in `./data/`.
- Optional shared cache: `docker compose -f infra/erpc/docker-compose.erpc.yml --profile cache up -d` enables `erpc-redis` (`redis:7-alpine`, 1 GiB LRU).

### 6.2 Local Minikube Kubernetes Full-Stack Deployment Topology (`#15`)
All final end-to-end deployment tests run locally on **Minikube** (`minikube v1.37.0` + `helm v3.19.4`, validated by `kubeconform` + `trivy config` per `DEVSECOPS_AND_TOOLING.md`):

```mermaid
flowchart TB
    subgraph Minikube["Minikube Cluster (namespace: hpm)"]
        UI["Next.js Web UI (Deployment :3000)"] --> API["hpm-api Axum/Utoipa (Deployment :8787)"]
        API --> IDX["hpm-indexer + hpm-routing (StatefulSet + PVC /data/redb+rkyv)"]
        API --> PG["PostgreSQL (StatefulSet + PVC: eRPC finalized cache & API state)"]
        API --> OTEL["OTel Collector + Prometheus (:4317 / :9090)"]
        IDX --> ERPC["eRPC Proxy (Deployment :4000 / :4001 + ConfigMap erpc.yaml)"]
        API --> ERPC
        ERPC --> REDIS["Redis (Deployment :6379 — unfinalized/hot cache)"]
        ERPC --> PG
        ANVIL["Ephemeral Anvil Fork Job (Signed Mainnet/Base E2E Smoke)"] -.->|"fork via"| ERPC
    end
    ERPC ==>|"ONLY Pod Allowed External HTTPS Egress (NetworkPolicy)"| PUB["Free Public RPCs (PublicNode / dRPC / Base / Nodies) or Self-Hosted Reth"]
```

**Mandatory Kubernetes Contract for `erpc` & Data Services**:
- **`ConfigMap` Mounting**: `infra/erpc/erpc.yaml` is mounted read-only at `/root/erpc.yaml` with environment substitution (`ERPC_LOG_LEVEL`, `ERPC_REDIS_ADDR`, `ERPC_POSTGRES_URI`) enabling the shared Redis (hot/unfinalized) + PostgreSQL (permanent finalized historical archive cache) connectors automatically in Minikube!
- **Probes & Observability**:
  - `erpc` readiness & liveness probe: `httpGet /metrics` on port `4001` (initialDelay `5s`, period `10s`) plus startup JSON-RPC `eth_chainId` check on `/main/evm/1` and `/main/evm/8453`.
  - Prometheus scrapes `erpc:4001/metrics` (`erpc_network_request_received_total`, `erpc_cache_get_hit_total`, `erpc_upstream_request_duration_seconds`, `erpc_upstream_error_total`) alongside `hpm-api:8787/metrics` (`http://hpm-api.hpm.svc.cluster.local:8787/metrics`).
- **Persistent Storage (`StatefulSet` + `PVC`)**:
  - `hpm-indexer`: `5 GiB` `ReadWriteOnce` PVC mounted at `/var/lib/hpm` storing `index.redb`, `sagas.redb`, `historical_checkpoints.redb`, and zero-copy `rkyv` pool snapshots (surviving pod restarts without re-hydrating public RPCs!).
  - `hpm-postgres`: `10 GiB` PVC backing eRPC's permanent finalized JSON-RPC cache and API metadata.
- **Hardened `NetworkPolicy` (Infrastructure-Enforced RPC-Only Guard via `--cni=calico`)**:
  - Minikube MUST launch with `minikube start --cni=calico` (the default bridge CNI ignores Kubernetes `NetworkPolicy` objects; full manifest & PodSecurity profile specified in [`OFFCHAIN_EVM_DEVSECOPS.md`](../research/evm-devsecops/OFFCHAIN_EVM_DEVSECOPS.md)).
  - Default-deny egress in namespace `hpm`.
  - `hpm-api` / `hpm-indexer` / `hpm-web`: egress allowed ONLY to DNS (`kube-dns:53`), `erpc:4000`, `hpm-postgres:5432`, `otel-collector:4317` (no direct internet egress — making unauthorized DefiLlama/Subgraph/Etherscan/Tenderly calls physically impossible at the Linux kernel/CNI layer!).
  - `erpc`: egress allowed to `erpc-redis:6379`, `hpm-postgres:5432`, DNS, and external HTTPS (`443`) RPC upstreams.
- **Pod Security**: PodSecurity `restricted` (`runAsNonRoot: true`, `runAsUser: 65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities: { drop: ["ALL"] }`), with isolated signing (`hpm-exec`) separated into dedicated namespace `hpm-signer`.

---

## 7. Acceptance & Verification Matrix

| Gate ID | Requirement / Failure Case | Verification Method |
|---|---|---|
| `E08-01` | Valid `infra/erpc/erpc.yaml` & `docker-compose.erpc.yml` | YAML parse + `erpc` container startup smoke test serving live `cast block-number` on `/main/evm/1` and `/main/evm/8453`. |
| `E08-02` | Two-Tier Tip vs Archive Routing | Query `WETH.totalSupply()` at latest block AND at block `21,000,000` (ETH) / `25,000,000` (Base) through `erpc` -> verify zero 403 leak to client and cache hit (`erpc_cache_get_hit_total` increments) on second identical call! |
| `E08-03` | RPC-Only Guard & Minikube `NetworkPolicy` | In Minikube, exec into `hpm-api` pod and verify outbound curl to external non-RPC domain is blocked by CNI `NetworkPolicy` while `http://erpc:4000/main/evm/8453` succeeds. |
| `E08-04` | EIP-1898 Torn-Read Prevention | Fault-injection mock returning mismatched `blockHash` -> `hpm-rpc` MUST abort snapshot hydration cleanly (zero silent zero-fill). |
| `E08-05` | Held-Out Historical Analytics Reconstruction (#14) | Run generalized `hpm analyze --address <addr>` across past checkpoints over `erpc` -> verify block-by-timestamp index, adaptive chunked `eth_getLogs`, archive `Multicall3` checkpoints in `redb`, and 0 hardcoded benchmark addresses in source. |
| `E08-06` | Minikube Full-Stack Deployment Smoke (#15) | Validate Helm/K8s manifests with `kubeconform` + `trivy config`; deploy full stack to local Minikube (`erpc` + Postgres + Redis + OTel + `hpm-api` + `hpm-indexer` + Next.js UI) and pass live health + read + simulation smoke tests. |
| `E08-07` | Desired-state block context (`RPC-001`) | Fault-injection mock answering a pinned batch from another block -> `E6100`; a hash-pinned read that first answers "header not found" succeeds on retry without splitting the batch. |
