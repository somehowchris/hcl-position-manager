# Phase 5 Local Minikube Full-Stack Deployment & Security Gate Report (`M5-K8S`)

> **Date:** `2026-11-29` | **Branch:** `feat/phase5-creusot-minikube-release` | **Owner:** `@k8s-minikube-ops`
> **Cluster:** Minikube `v1.37.0` (Kubernetes `v1.34.0`, Calico CNI, PodSecurity Admission `restricted`, Helm `v3.19.4`, Docker `29.8.2`)
> **Verdict:** **PASS (`M5-K8S` Achieved — 0 CRITICAL/HIGH Trivy findings, 0 Kubeconform errors, 7/7 live in-cluster E2E smoke checks + kernel Calico NetworkPolicy isolation verified)**

---

## 1. Delivered Infrastructure Artifacts

| Component | Path | Purpose & Hardening Highlights |
| :--- | :--- | :--- |
| Rust API & Worker Image | [Dockerfile.hpm-api](../../infra/docker/Dockerfile.hpm-api) | Multi-stage `rust:1.100.0-slim-bookworm@sha256:bb875b0f...` → `debian:bookworm-slim@sha256:e67eeead...`, stripped release binary `/app/hpm`, bundles `contracts/`, `protocols/`, `examples/`, non-root `USER 65532:65532`, `HEALTHCHECK`, read-only rootfs ready |
| Next.js Firn & Ice UI Image | [Dockerfile.web](../../infra/docker/Dockerfile.web) | Multi-stage `node:22.15.0-alpine@sha256:ad1aedbc...`, prod-only deps + `typescript` for zero-network `next.config.ts` boot, non-root `USER 65532:65532`, `HEALTHCHECK`, runtime `HPM_API_INTERNAL_URL`/`HPM_API_BASE_URL` + Secret `HPM_SESSION_TOKEN` (never baked) |
| Helm Chart | [infra/helm/hpm-stack/](../../infra/helm/hpm-stack/Chart.yaml) | `Chart.yaml` (`version: 1.0.0`, `appVersion: "1.0.0"`), `values.yaml`, `values-minikube.yaml`, 11 templates; fail-closed `auth.createSecret: false` (`required` token when enabled), strict default-deny `erpc.egressAllowedCidrs: []` (zero `0.0.0.0/0`), eRPC `ignoreMethods: ["*", ...]` + `unknown`-finality quorum |
| Static K8s Base Manifests | [infra/k8s/base/](../../infra/k8s/base/00-namespace.yaml) | 9 hardened Kubernetes baseline manifests (`00-namespace.yaml` through `08-ingress.yaml`), 22 resources, zero committed secrets, zero `0.0.0.0/0` egress |
| Terraform / OpenTofu Module | [infra/terraform/](../../infra/terraform/main.tf) | `versions.tf`, `variables.tf`, `main.tf`, `outputs.tf`, `README.md` with **required** `kube_context`, `random_password` CSPRNG session Secret, `erpc_egress_allowed_cidrs = []`, PodSecurity `restricted` `hpm` + `hpm-signer` namespaces, atomic `helm_release`, and saved `-out=tfplan` workflow |
| Reproducible E2E Smoke Script | [minikube-e2e-smoke.sh](../../scripts/minikube-e2e-smoke.sh) | Pre-existing profile safety guard (`--allow-existing`, `CREATED_PROFILE`-scoped teardown), `openssl rand -hex 32` Secret creation, dynamically resolved `/32` RPC egress CIDRs (zero `0.0.0.0/0`), Calico + PodSecurity `restricted` + Anvil smoke verification |

---

## 2. CI-Parity Static Validation (`helm lint`, `kubeconform v0.8.0`, `trivy v0.76.2`, `.gitleaks.toml`)

All scanners were downloaded with exact SHA-256 verification matching [evm-security.yml](../../.github/workflows/evm-security.yml).

### 2.1 Helm Lint & Kubeconform (`v0.8.0`, Kubernetes `1.32.0`, `-strict`)

```text
$ helm lint infra/helm/hpm-stack --strict
==> Linting infra/helm/hpm-stack
[INFO] Chart.yaml: icon is recommended
1 chart(s) linted, 0 chart(s) failed

$ helm template hpm infra/helm/hpm-stack -f infra/helm/hpm-stack/values-minikube.yaml \
    | kubeconform -strict -summary -kubernetes-version 1.32.0 -ignore-missing-schemas
Summary: 27 resources found parsing stdin - Valid: 27, Invalid: 0, Errors: 0, Skipped: 0

$ helm template hpm infra/helm/hpm-stack --set namespace.create=true --set namespace.createSignerNamespace=true \
    | kubeconform -strict -summary -kubernetes-version 1.32.0 -ignore-missing-schemas
Summary: 22 resources found parsing stdin - Valid: 22, Invalid: 0, Errors: 0, Skipped: 0

$ find infra/k8s -type f \( -name '*.yaml' -o -name '*.yml' \) -print0 \
    | xargs -0 kubeconform -strict -summary -kubernetes-version 1.32.0 -ignore-missing-schemas
Summary: 22 resources found in 9 files - Valid: 22, Invalid: 0, Errors: 0, Skipped: 0
```

### 2.2 Trivy (`v0.76.2`) IaC, Vulnerability & Secret Scan (`CRITICAL,HIGH`)

```text
$ trivy config --severity CRITICAL,HIGH --exit-code 1 infra/
Detected config files num=20 (0 Secrets rendered by default — fail-closed `auth.createSecret: false`)
- docker/Dockerfile.hpm-api                   dockerfile  0
- docker/Dockerfile.web                       dockerfile  0
- helm/hpm-stack/templates/erpc.yaml          helm        0
- helm/hpm-stack/templates/hpm-api.yaml       helm        0
- helm/hpm-stack/templates/hpm-web.yaml       helm        0
- helm/hpm-stack/templates/hpm-worker.yaml    helm        0
- helm/hpm-stack/templates/ingress.yaml       helm        0
- helm/hpm-stack/templates/networkpolicy.yaml helm        0
- helm/hpm-stack/templates/otel-collector.yaml helm       0
- helm/hpm-stack/templates/pvc.yaml           helm        0
- k8s/base/00-namespace.yaml .. 08-ingress.yaml kubernetes 0 (all 9 files)
- terraform                                   terraform   0

$ trivy config --helm-values infra/helm/hpm-stack/values-minikube.yaml --severity CRITICAL,HIGH --exit-code 1 infra/helm/hpm-stack
Detected config files num=9 -> 0 CRITICAL, 0 HIGH (including templates/anvil-smoke.yaml)

$ trivy fs --scanners vuln,misconfig,secret --severity CRITICAL,HIGH --exit-code 1 \
    --skip-dirs target,node_modules,contracts/out,contracts/cache,contracts/lib .
Exit code: 0 (0 Vulnerabilities, 0 Misconfigurations, 0 Secrets across all tracked files)
```

### 2.3 Policy Secret & Palette Hygiene Check

- `.gitleaks.toml` custom Web3/RPC/Infra regex rules across all 37 files under `infra/` and `scripts/minikube-e2e-smoke.sh`: **0 hits**.
- Banned near-black hex literal check across `infra/` and `scripts/minikube-e2e-smoke.sh`: **0 matches**.

---

## 3. Live Local Minikube Full-Stack Deployment Verification

### 3.1 Host Environment Note (Minikube Driver Isolation)

On this host, 35+ pre-existing root Docker containers (including a 7-node `k3d-sks-lab` cluster) saturated the Linux default `fs.inotify.max_user_instances = 128` for UID `0`, causing Docker-driver `kubelet`/`cAdvisor` to fail with `inotify_init: too many open files`. Without modifying host kernel `sysctl` parameters, Minikube booted cleanly with `--driver=virtualbox --cni=calico --cpus=4 --memory=6144 --wait=all` (isolated VM kernel `6.6.95`, `fs.inotify.max_user_instances = 8192`, `docker://28.4.0`, Calico CNI active). Both `docker` and `virtualbox` drivers are supported directly via [minikube-e2e-smoke.sh](../../scripts/minikube-e2e-smoke.sh) (`--driver`).

### 3.2 Namespace PodSecurity `restricted` Enforcement

```text
$ minikube -p hpm-e2e kubectl -- get namespace hpm --show-labels
NAME   STATUS   AGE   LABELS
hpm    Active   1s    kubernetes.io/metadata.name=hpm,pod-security.kubernetes.io/audit-version=v1.32,pod-security.kubernetes.io/audit=restricted,pod-security.kubernetes.io/enforce-version=v1.32,pod-security.kubernetes.io/enforce=restricted,pod-security.kubernetes.io/warn-version=v1.32,pod-security.kubernetes.io/warn=restricted
```

Zero PodSecurity Admission warnings or rejections across all 7 workloads (`erpc`, `otel-collector`, `hpm-api`, `hpm-worker`, `hpm-web`, `anvil`, `hpm-smoke`).

### 3.3 Initial Live Minikube Cluster Snapshot (Pre-Dual-Anvil Upgrade)

> **Evidence Provenance Note:** The verbatim cluster snapshot in §3.3–3.7 below was captured on the initial live VirtualBox Minikube cluster run (`minikube v1.37.0`, K8s `v1.34.0`, Calico CNI) prior to upgrading the Helm chart from a single `anvil` pod to dual independent Anvil backends (`anvil-smoke-a` / `anvil-smoke-b`). Live 2-of-2 quorum agreement, live backend-dispute (`ErrConsensusDispute`), and live single-backend-outage (`ErrConsensusLowParticipants`) verification of the upgraded dual-Anvil Helm `erpc.yaml` ConfigMap is documented separately in **§3.8** below.

```text
NAME                                  READY   STATUS      RESTARTS   AGE     IP              NODE      NOMINATED NODE   READINESS GATES
pod/anvil-bc997cc4f-c2jwh             1/1     Running     0          4m14s   10.244.113.12   hpm-e2e   <none>           <none>
pod/erpc-79ff478465-fbhdj             1/1     Running     0          20s     10.244.113.20   hpm-e2e   <none>           <none>
pod/hpm-api-55ffb755f4-wbspj          1/1     Running     0          4m13s   10.244.113.13   hpm-e2e   <none>           <none>
pod/hpm-smoke-jz9xf                   0/1     Completed   0          7s      10.244.113.21   hpm-e2e   <none>           <none>
pod/hpm-web-67dc868d54-5rkkh          1/1     Running     0          4m14s   10.244.113.10   hpm-e2e   <none>           <none>
pod/hpm-worker-6867569fd7-nr2q9       1/1     Running     0          4m14s   10.244.113.15   hpm-e2e   <none>           <none>
pod/otel-collector-8675ccff74-sh6m6   1/1     Running     0          4m14s   10.244.113.16   hpm-e2e   <none>           <none>

NAME                             STATUS   VOLUME                                     CAPACITY   ACCESS MODES   STORAGECLASS   AGE
persistentvolumeclaim/hpm-data   Bound    pvc-023743e9-b14b-4fdd-a764-34097d7d5ec8   1Gi        RWO            standard       4m14s

NAME                     TYPE        CLUSTER-IP      EXTERNAL-IP   PORT(S)                       AGE
service/anvil            ClusterIP   10.96.115.181   <none>        8545/TCP                      4m14s
service/erpc             ClusterIP   10.111.70.70    <none>        4000/TCP,4001/TCP             4m14s
service/hpm-api          ClusterIP   10.99.48.212    <none>        8787/TCP                      4m14s
service/hpm-web          ClusterIP   10.106.150.13   <none>        3000/TCP                      4m14s
service/otel-collector   ClusterIP   10.105.45.101   <none>        4317/TCP,4318/TCP,13133/TCP   4m14s

NAME                                                      POD-SELECTOR                                                           AGE
networkpolicy.networking.k8s.io/allow-dns                 <none>                                                                 4m14s
networkpolicy.networking.k8s.io/anvil-isolated            app.kubernetes.io/instance=hpm,app.kubernetes.io/name=anvil            4m14s
networkpolicy.networking.k8s.io/default-deny-all          <none>                                                                 4m14s
networkpolicy.networking.k8s.io/erpc-rpc-only             app.kubernetes.io/instance=hpm,app.kubernetes.io/name=erpc             4m14s
networkpolicy.networking.k8s.io/hpm-api-isolated          app.kubernetes.io/instance=hpm,app.kubernetes.io/name=hpm-api          4m14s
networkpolicy.networking.k8s.io/hpm-smoke-isolated        app.kubernetes.io/instance=hpm,app.kubernetes.io/name=hpm-smoke        4m14s
networkpolicy.networking.k8s.io/hpm-web-isolated          app.kubernetes.io/instance=hpm,app.kubernetes.io/name=hpm-web          4m14s
networkpolicy.networking.k8s.io/hpm-worker-isolated       app.kubernetes.io/instance=hpm,app.kubernetes.io/name=hpm-worker       4m14s
networkpolicy.networking.k8s.io/otel-collector-isolated   app.kubernetes.io/instance=hpm,app.kubernetes.io/name=otel-collector   4m14s

NAME                                CLASS   HOSTS       ADDRESS   PORTS   AGE
ingress.networking.k8s.io/hpm-web   nginx   hpm.local             80      4m14s

NAME                  STATUS     COMPLETIONS   DURATION   AGE   CONTAINERS   IMAGES
job.batch/hpm-smoke   Complete   1/1           6s         7s    smoke        hpm-api:local
```

### 3.4 Verbatim In-Cluster E2E Smoke Job Output (`job/hpm-smoke` — `1/1 Complete` in `6s`)

```text
=== [1/7] Waiting for core services ===
=== [2/7] hpm-api /healthz, /readyz, /metrics, /v1/protocols ===
PASS: hpm-api health/ready/metrics/protocols (35 modules)
=== [3/7] hpm-api POST /v1/compile & POST /v1/plan ===
PASS: hpm-api POST /v1/compile and POST /v1/plan
=== [4/7] hpm-web SSR + runtime-config + live proxy /api/hpm/v1/protocols ===
PASS: hpm-web SSR + X-Hpm-Source: live proxy (35 modules)
=== [5/7] eRPC JSON-RPC routing + TM-15 blocked eth_sendTransaction ===
PASS: eRPC mainnet eth_chainId=0x1 + eth_sendTransaction locally blocked by eRPC
=== [6/7] Ephemeral Anvil JSON-RPC (direct + via eRPC + TM-15 block on unlocked Anvil) ===
PASS: Anvil chainId 0x7a69 verified direct & via eRPC + TM-15 eth_sendTransaction blocked on unlocked Anvil
=== [7/7] OpenTelemetry Collector health & Calico negative egress check ===
PASS: Calico default-deny NetworkPolicy blocked unauthorized egress to 1.1.1.1:443
ALL IN-CLUSTER E2E SMOKE CHECKS PASSED!
```

### 3.5 Live HTTP, RPC, Durability, UID 65532, Read-Only RootFS & OTEL Proofs

**Non-Root UID `65532`, Read-Only RootFS & Writable `redb` PVC (`/var/lib/hpm`):**
```text
hpm-api id: uid=65532(hpm) gid=65532(hpm) groups=65532(hpm)
hpm-web id: uid=65532(hpm) gid=65532(hpm) groups=65532(hpm),65532(hpm)
hpm-api RO rootfs test: touch: cannot touch '/app/ro-probe': Read-only file system
hpm-web RO rootfs test: touch: /app/ro-probe: Read-only file system

/var/lib/hpm:
drwxr-xr-x 3 hpm  hpm   4096 Nov 29 19:04 indexer
-rw-r--r-- 1 hpm  hpm  73728 Nov 29 19:04 sagas.redb
/var/lib/hpm/indexer:
-rw-r--r-- 1 hpm  hpm  73728 Nov 29 19:04 history_cache.redb
-rw-r--r-- 1 hpm  hpm  73728 Nov 29 19:04 index.redb
drwxr-xr-x 2 hpm  hpm   4096 Nov 29 19:04 snapshots
```

**Live `hpm-api` Responses (`/healthz`, `/readyz`, `/v1/protocols`, `POST /v1/compile`, `POST /v1/plan`):**
```json
// GET /healthz (200)
{"status":"alive","service":"hpm-api","schema_version":"1.0.0","uptime_secs":74}

// GET /readyz (200 — all 5 subsystems ready, live Mainnet head block via eRPC)
{"schema_version":"1.0.0","status":"ready","components":[{"component":"contract_registry","status":"ready","detail":"118 verified contracts loaded"},{"component":"protocol_modules","status":"ready","detail":"35 SHA-256 verified .hcl modules loaded"},{"component":"erpc","status":"ready","detail":"reachable on mainnet (head block #26522894)"},{"component":"indexer_store","status":"ready","detail":"redb indexer store attached"},{"component":"saga_store","status":"ready","detail":"redb CrossChainSagaStore invariants verified"}],"verified_contracts":118,"protocol_modules":35,"checked_at_unix_secs":1795979134}

// POST /v1/compile (200)
{"schema_version":"1.0.0","success":true,"program_id":"0xc7a8de9e40f9ed1f4027f103561f50d2e6ff1a7c41191ef92b59224b2211a839","diagnostics":{"schema_version":"1.0.0","diagnostics":[],"error_count":0,"warning_count":0},"workspace":{"name":"example_01_aave_v3_lending",...}}

// POST /v1/plan (200)
{"schema_version":"1.0.0","plan_id":"0xd4f983d92d37d43fddb7506606fb8f6cfbaca5d8b4c3a0d54d67702698aab51a","program_id":"0xc7a8de9e40f9ed1f4027f103561f50d2e6ff1a7c41191ef92b59224b2211a839","async_strategy":"parallel_pre_async","wave_count":1,...}
```

**Live `hpm-web` Next.js Proxy (`GET /api/hpm/v1/protocols`):**
```text
HTTP/1.1 200 OK
content-type: application/json
x-hpm-source: live
{"schema_version":"1.0.0","module_count":35,"archetype_count":13,"protocol_module_count":21,"catalog_module_count":1,"protocol_count":58,"verified_contract_bindings_count":130,"manifest_contracts_count":118,...}
```

**Live `hpm-worker` RPC-Only Base Mainnet Pool Hydration via `erpc:4000`:**
```json
{
  "schema_version": "1.0.0",
  "mode": "hydrate",
  "chain": "base",
  "endpoint": "http://erpc:4000/<redacted>",
  "block_number": 63943678,
  "block_hash": "0x8347464f032fb15715deff2850d38d6caa0ed9f3cdf805945b80098b08fc5fc4",
  "hydrated_pools": 1,
  "rejected_pools": 0,
  "tokens_indexed": 2,
  "elapsed_ms": 187,
  "data_dir": "/var/lib/hpm-worker/indexer"
}
```

**Live OpenTelemetry Collector Span Ingestion (`hpm-api -> otel-collector:4318`):**
```text
2026-11-29T19:06:15.259Z info Traces {"otelcol.component.id": "debug", "otelcol.component.kind": "Exporter", "otelcol.signal": "traces", "resource spans": 11, "spans": 11}
2026-11-29T19:06:45.263Z info Traces {"otelcol.component.id": "debug", "otelcol.component.kind": "Exporter", "otelcol.signal": "traces", "resource spans": 4, "spans": 4}
```

### 3.6 Live Calico `NetworkPolicy` Kernel Enforcement Proof (`ADR-001`)

| Source Pod | Target | Policy Expectation | Verbatim Live Result |
| :--- | :--- | :--- | :--- |
| `hpm-web` | `http://hpm-api:8787/healthz` | **ALLOW** | `{"status":"alive","service":"hpm-api","schema_version":"1.0.0","uptime_secs":143}` |
| `hpm-web` | `https://1.1.1.1` | **KERNEL DROP** | `wget: download timed out` (`BLOCKED_BY_CALICO exit=1`) |
| `hpm-web` | `http://erpc:4000/main/evm/1` | **KERNEL DROP** | `wget: download timed out` (`BLOCKED_BY_CALICO exit=1`) |
| `hpm-api` | `http://erpc:4000/main/evm/1` | **ALLOW** | `{"jsonrpc":"2.0","id":1,"result":"0x1"}` |
| `hpm-api` | `http://otel-collector:4318/v1/traces` | **ALLOW** | Spans confirmed ingested in `otel-collector` logs |
| `hpm-api` | `https://1.1.1.1` | **KERNEL DROP** | `curl: (28) Connection timed out after 3001 milliseconds` (`BLOCKED_BY_CALICO`) |
| `hpm-api` | `https://api.llama.fi/protocols` | **KERNEL DROP** | `curl: (28) Connection timed out after 3000 milliseconds` (`BLOCKED_BY_CALICO`) |

### 3.7 Live `TM-15` Local eRPC Signer Method Rejection Proof (Mainnet & Unlocked Anvil)

```json
// POST http://erpc:4000/main/evm/1 {"method":"eth_sendTransaction","params":[{}]}
{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"method ignored by upstream: method ignored by upstream configuration","data":{"code":"ErrUpstreamsExhausted","message":"all upstream attempts failed (4 upstream method ignored)","details":{"upstreams":4,"durationMs":0,"projectId":"main","networkId":"evm:1","method":"eth_sendTransaction","attempts":0,"retries":0,"hedges":0},...}}}

// POST http://erpc:4000/main/evm/31337 {"method":"eth_sendTransaction","params":[{}]} (unlocked Anvil!)
{"jsonrpc":"2.0","id":5,"error":{"code":-32601,"message":"method ignored by upstream: method ignored by upstream configuration","data":{"code":"ErrUpstreamsExhausted","message":"all upstream attempts failed (1 upstream method ignored)","details":{"networkId":"evm:31337","method":"eth_sendTransaction","attempts":0,"retries":0,"hedges":0,"upstreams":1,"durationMs":0,"projectId":"main"},...}}}
```

### 3.8 Post-Hardening Live Dual-Anvil 2-of-2 Quorum, Dispute & Outage Proof

Following the dual-Anvil Helm chart upgrade (`anvil-smoke-a` + `anvil-smoke-b` independent single-replica Deployments & Services, wired to `http://anvil-smoke-a:8545` and `http://anvil-smoke-b:8545`), the exact rendered `helm template hpm infra/helm/hpm-stack -f infra/helm/hpm-stack/values-minikube.yaml` `erpc.yaml` ConfigMap was executed live on `ghcr.io/erpc/erpc:latest` against two independent local Foundry `anvil` backends (`--chain-id 31337 --timestamp 1735689600`), verifying 2-of-2 agreement on quorum-covered methods, `TM-15` default-deny, fail-closed `ErrConsensusDispute`, and fail-closed `ErrConsensusLowParticipants`:

```text
--- [A] 2-of-2 Quorum Agreement (eth_getCode, eth_getTransactionCount, eth_call) ---
eth_getCode (2-of-2): {"jsonrpc":"2.0","id":1,"result":"0x"}
eth_getTransactionCount (2-of-2): {"jsonrpc":"2.0","id":2,"result":"0x0"}
eth_call (2-of-2): {"jsonrpc":"2.0","id":3,"result":"0x"}

--- [B] TM-15 Default-Deny on Unlocked Dual Anvil ---
eth_sendTransaction: BLOCKED (ErrUpstreamMethodIgnored, attempts=0)
net_listening (unlisted): BLOCKED (ErrUpstreamMethodIgnored, attempts=0)

--- [C] Fail-Closed on Backend State Dispute (anvil_setNonce 0x7 on anvil-smoke-b ONLY) ---
eth_getTransactionCount (dispute): {"jsonrpc":"2.0","id":6,"error":{"code":-32603,"message":"not enough agreement among responses","data":{"code":"ErrConsensusDispute","message":"not enough agreement among responses","details":{"participants":[{"upstream":"local-anvil-smoke-a","resultHash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"upstream":"local-anvil-smoke-b",...}]}}}}

--- [D] Fail-Closed on Single Backend Outage (anvil-smoke-b stopped) ---
eth_getCode (1-of-2 outage): {"jsonrpc":"2.0","id":7,"error":{"code":-32603,"message":"ErrConsensusLowParticipants: not enough participants: [local-anvil-smoke-a = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855, local-anvil-smoke-b = ErrUpstreamRequest/ErrEndpointTransportFailure]","data":{"code":"ErrConsensusLowParticipants","message":"not enough participants",...}}}
```

All temporary local `anvil` processes and the ephemeral `erpc` container were terminated and removed immediately after capture (`0` leftover processes/containers).

---

## 4. Real Defects Caught & Remediated (Live Deployment + GPT-6.2-sol Audit Hardening)

1. **eRPC `0.5.0` True Default-Deny (`ignoreMethods: ["*", ...]`) & `unknown`-Finality Quorum (`TM-15` / `TM-20`):**
   - *Discovery:* Live testing against unlocked Anvil (`31337`) caught that `allowMethods: ["eth_*"]` bypassed `ignoreMethods: ["eth_sendTransaction"]`, and GPT-6.2-sol's audit of eRPC's source proved unlisted methods remain allowed unless `"*"` is present in `ignoreMethods`, while cold receipt/log/call queries require `"unknown"` in `matchFinality`.
   - *Fix Applied:* Hardened all 3 eRPC configs ([infra/erpc/erpc.yaml](../../infra/erpc/erpc.yaml), [erpc.yaml](../../infra/helm/hpm-stack/templates/erpc.yaml), and [03-erpc.yaml](../../infra/k8s/base/03-erpc.yaml)) with `ignoreMethods: ["*", "eth_sendTransaction", "eth_sign*", "personal_*", "debug_*", "admin_*", "anvil_*", "hardhat_*"]`, explicit 21-method wildcard-free `allowMethods`, and `>= 2` fail-closed consensus covering `["realtime", "unfinalized", "finalized", "unknown"]` across `eth_getCode|eth_getStorageAt|eth_getBlockByHash|eth_getTransactionReceipt|eth_getTransactionCount|eth_getLogs|eth_call`. When `smoke.anvil.enabled` is true, the Helm chart now deploys two completely independent single-replica Anvil Deployments + Services (`anvil-smoke-a` and `anvil-smoke-b`) wired to `http://anvil-smoke-a:8545` and `http://anvil-smoke-b:8545` for genuine 2-of-2 quorum without Service aliasing.
   - *Live Container Verification (`ghcr.io/erpc/erpc:latest`):* `eth_chainId` -> `0x1` (PASS), `eth_getCode` (WETH9) -> 2-of-3 quorum bytecode returned (PASS), `eth_sendTransaction` -> `ErrUpstreamMethodIgnored` (`attempts: 0`), unlisted `net_listening` -> `ErrUpstreamMethodIgnored` (`attempts: 0`), unlisted `eth_mining` -> `ErrUpstreamMethodIgnored` (`attempts: 0`).
2. **Fail-Closed Root Session Secret & Default-Deny eRPC Egress (Zero Predictable Token, Zero `0.0.0.0/0`):**
   - Set `auth.createSecret: false` + `auth.existingSecret: "hpm-session"` by default in [values.yaml](../../infra/helm/hpm-stack/values.yaml) and [values-minikube.yaml](../../infra/helm/hpm-stack/values-minikube.yaml); `templates/secret.yaml` enforces `required "auth.sessionToken must be set when auth.createSecret=true"` with zero fallback literal.
   - Replaced `0.0.0.0/0` default eRPC egress with `erpc.egressAllowedCidrs: []` (strict default-deny in Helm and [01-networkpolicy.yaml](../../infra/k8s/base/01-networkpolicy.yaml)); [minikube-e2e-smoke.sh](../../scripts/minikube-e2e-smoke.sh) resolves explicit `/32` IPv4 upstream CIDRs at runtime.
3. **Operator Safety & Immutable Supply-Chain Pinning:**
   - Guarded [minikube-e2e-smoke.sh](../../scripts/minikube-e2e-smoke.sh) against clobbering/deleting pre-existing profiles (`--allow-existing`, `CREATED_PROFILE=1` cleanup guard, CSPRNG `openssl rand -hex 32`).
   - Made `kube_context` a required validated variable in [variables.tf](../../infra/terraform/variables.tf) / [versions.tf](../../infra/terraform/versions.tf), upgraded ephemeral token generation to `random_password` (64 chars), and updated [infra/terraform/README.md](../../infra/terraform/README.md) to use `-out=tfplan` + `apply tfplan`.
   - Pinned every `FROM` base image in [Dockerfile.hpm-api](../../infra/docker/Dockerfile.hpm-api) and [Dockerfile.web](../../infra/docker/Dockerfile.web) by exact immutable `@sha256:` digest and bumped `Chart.yaml` `appVersion` to `"1.0.0"`.
4. **Next.js 15.5 `next.config.ts` Read-Only RootFS Offline Boot & eRPC `CMD`-Only Entrypoint:**
   - Copied `node_modules/typescript` from `builder` into `runtime` in [Dockerfile.web](../../infra/docker/Dockerfile.web) (`Ready in 870ms` under `--network none --read-only --user 65532:65532`) and set explicit `command: ["/erpc-server"]` on `erpc` Deployments.

---

## 5. Clean Teardown Verification

- Executed `minikube delete -p hpm-e2e` — cluster VM and kubeconfig context removed (`minikube profile list` reports zero profiles).
- Removed temporary `/tmp/kubeconform` and `/tmp/trivy` binaries.
- Zero leftover containers or background processes remain running.
