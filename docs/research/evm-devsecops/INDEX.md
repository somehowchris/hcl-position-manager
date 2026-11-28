# Solidity & EVM DevSecOps Security Research — Executive Index

> **Owner:** `@evm-devsecops`  
> **Repository:** `/vol/md1/hcl-position-manager`  
> **Research Date:** `2026-11-28`  
> **Scope Split:** General repo tooling (`Brewfile`, `mise.toml`, `flake.nix`, baseline pre-commit & Codecov) is owned by `@skills-researcher` in [DEVSECOPS_AND_TOOLING.md](../skills-and-prior-art/DEVSECOPS_AND_TOOLING.md). This directory delivers deep, specialized **Solidity & EVM security engineering across both on-chain and off-chain surfaces**, anchoring every control to HPM's non-negotiable architectural invariants (`ADR-001`–`ADR-016`), [`contracts/manifest.toml`](../../../contracts/manifest.toml), [`infra/erpc/erpc.yaml`](../../../infra/erpc/erpc.yaml), and [GPT-6.2-sol Technical Advisory](../../reviews/gpt62-technical-advisory.md).

---

## 1. Deliverables Directory

| Document | Scope & Highlights |
| :--- | :--- |
| **[ONCHAIN_SOL_EVM_SECURITY.md](./ONCHAIN_SOL_EVM_SECURITY.md)** | Verified Nov 2026 Solidity SAST evaluation (**Slither `0.11.6`**, **Opengrep `v2.1.0`** + Trail of Bits / Decurity + custom Weiroll/Makina/ERC-4626/Multicall3 rules, **Solhint `6.2.x`**, **Wake**, and **empirical retirement of Cyfrin Aderyn**); PR vs Nightly vs Release verification matrix (**Foundry `1.10.0`**, **Medusa**, **Echidna `2.4.0`**, **Halmos**, **HEVM `0.55+`**, **Kontrol**, open-source GPL-3.0 **Certora Prover**); deep protocol threat model (Enso Weiroll, live `Caliber.json` Makina Merkle/governance, all 6+ proxy upgrade patterns + CREATE2 + EIP-7702, ERC-4626/FoT/rebasing/reentrancy/Permit2/Multicall3, MEV/Base L2/bridges); stateless `HpmPostConditionGuard.sol`, Safe `ExecutionFromModuleFailure`, and RPC-only watchtower strictly improving upon `.reference/curve-watcher`. |
| **[OFFCHAIN_EVM_DEVSECOPS.md](./OFFCHAIN_EVM_DEVSECOPS.md)** | Isolated `hpm-exec` key-custody architecture (reconciling `deny.toml` bans with out-of-process HSM/KMS/HW-wallet/MPC & Safe export, `zeroize::ZeroizeOnDrop` `SensitiveValue`, `ExecutionId` byte-identity gate, durable `redb` nonce-lease locking, EIP-712 clear signing, tracing redaction referencing `@legacy-auditor`'s redacted leaks); hostile/stale/divergent RPC defense via network-scope `erpc` **2-of-3 quorum `consensus`**, EIP-1898 block-hash pinning, reorg ring-buffer, and fail-closed Sourcify/codehash lockfile; Web3 Opengrep + Gitleaks + `cargo-vet` + Trivy + OSV/Sonatype + Oxlint + verified downloads + SLSA Level 3 / Cosign; **hardened Minikube/Kubernetes security posture** (Calico/Cilium `NetworkPolicy` making RPC-only egress kernel-enforced, PodSecurity `restricted`, non-root UID 65532 `readOnlyRootFilesystem`, least-privilege RBAC, separate signer namespace). |
| **[THREAT_MODEL_AND_CI_GATES.md](./THREAT_MODEL_AND_CI_GATES.md)** | 23-row STRIDE + DeFi kill-chain threat table (`TM-01`–`TM-23`) mapping every threat to (a) Prevention Control, (b) Exact CI/CD Gate & Command, (c) Runtime/REVM/On-Chain Assertion, and (d) Acceptance Test Case; 1:1 cross-link to all 10 GPT-6.2-sol failure cases (`FC-01`–`FC-10`); drop-in `.github/workflows/evm-security.yml`. |

---

## 2. High-Signal Research Findings & Cross-Spec Action Items

Our verification against live upstream releases and repo files surfaced **five immediate high-impact findings**:

1. **Cyfrin Aderyn Retired & Archived (November 2026):** `Cyfrin/aderyn` and `Cyfrin/aderyn-ci` were archived read-only with CLI binaries, Homebrew taps, npm packages, and VS Code extensions withdrawn. **Decision: REJECT Aderyn**; adopt **Slither `0.11.6` + Opengrep `v2.1.0` + Solhint `6.2.x` + Foundry `1.10.0`**.
2. **Certora Prover Open-Sourced (`GPL-3.0`):** `Certora/CertoraProver` (CVL + Gambit mutation testing) is open-source under GPL-3.0. HPM **adapts** it strictly as an external CI release-gate CLI on MIT-licensed custom Solidity adapters (never vendored/linked into the Rust workspace).
3. **Proxy Verification Gap Reconciled (`contracts/manifest.toml` $\leftrightarrow$ `SPEC-01`/`SPEC-03`):** [`contracts/manifest.toml`](../../../contracts/manifest.toml) pins **6 proxy kinds** across 38 proxied contracts (of 118 live-verified contracts) — `Eip1967` (22), `Eip1967Beacon` (7 — Makina), `Eip1167Clone` (4 — Aerodrome), **`Eip2535Diamond`** (2 — `PendleRouterV4`), **`CompoundUnitroller`** (1 — Moonwell), and **`CompoundMTokenDelegator`** (2 — Moonwell). Our audit flagged that `SPEC-01` originally modeled only 3 kinds; [`SPEC-01 §3.4`](../../specs/01-hcl-language.md#L215-L249) and [`SPEC-03`](../../specs/03-revm-and-fork-verification.md) now cover all 6 plus CREATE2 metamorphic (`E3033`) and EIP-7702 (`E3034`) guards (aligned with [SPEC-05](../../specs/05-protocols-and-contracts.md)).
4. **Quorum Consensus & `eth_getCode` Cache Hardening Reconciled (`infra/erpc/erpc.yaml` $\leftrightarrow$ `SPEC-08`):** Our audit identified that initial [`infra/erpc/erpc.yaml`](../../../infra/erpc/erpc.yaml) lacked a network-scope `consensus` failsafe policy (`agreementThreshold: 2`, `disputeBehavior: "returnError"`, `lowParticipantsBehavior: "returnError"`) on `eth_getCode`/`eth_getStorageAt`/`eth_getBlockByHash`/`eth_getTransactionReceipt`/`eth_getTransactionCount` and cached unpinned `eth_getCode` for `300s`; both controls are now enforced in `infra/erpc/erpc.yaml`, [SPEC-08](../../specs/08-erpc-and-data-layer.md), and [OFFCHAIN_EVM_DEVSECOPS.md §2.1](./OFFCHAIN_EVM_DEVSECOPS.md#21-hardening-current-erpc-config-with-network-scope-quorum).
5. **Reconciling `deny.toml` with Enterprise HSM/KMS/HW-Wallet/MPC Custody:** Keeping `secp256k1`, `yubihsm`, and `alloy-signer-{ledger,trezor,aws,gcp}` banned in workspace `deny.toml` while supporting production HSM/KMS/hardware wallets/MPC via **out-of-process mTLS/Unix-socket signer adapters** (Web3Signer, Clef, KMS sidecar, Safe EIP-712 export) isolates key material in a separate OS boundary without C-crypto or vendor SDK sprawl.

---

## 3. Six-Layer Defense-in-Depth Architecture

```mermaid
flowchart TB
    subgraph L1["Layer 1: Author, Compile & Supply-Chain Gate (Const — Zero Network)"]
        direction LR
        HCL["hpm-hcl Pure Typed Evaluator<br/>(Quantity&lt;AssetId&gt;, Receipt Standard,<br/>Zero Rhai, Zero dyn/panic)"]
        SAST["Static & Formal Gates<br/>Slither 0.11.6 · Opengrep v2.1 · Solhint 6.2<br/>Creusot (3 kernels) · Kani · TLA+/TLC<br/>cargo-deny/audit/vet · Gitleaks · Trivy"]
    end

    subgraph L2["Layer 2: Lower-Before-Sim & Local REVM Verification (Snapshot — RPC-Only)"]
        direction LR
        ERPC_Q["eRPC Quorum Gateway<br/>(2-of-3 consensus on code/storage/receipts,<br/>EIP-1898 block-hash pin, 64-blk reorg ring)"]
        LOW["hpm-lowering<br/>(Weiroll raw-data banned · Makina slot-index<br/>MSB bitmap + double-hash · Exact ExecutionId)"]
        REVM["hpm-sim (100% Local REVM 42.0.1 + Base 1.4.2)<br/>7 AnomalyGuards · Dual Valuation · FoT Balance Check<br/>Safe ExecutionFromModuleFailure · SimulationCertificate"]
        ERPC_Q --> LOW --> REVM
    end

    subgraph L3["Layer 3: Approval & Isolated Key Custody (crates/hpm-exec ONLY)"]
        direction LR
        CLEAR["EIP-712 Clear Signing Preview<br/>(In/Out Deltas, Dual Valuation, Alerts,<br/>Exact ExecutionId Digest)"]
        EXEC["hpm-exec Isolated Boundary<br/>Creusot verify_approval_gate · redb NonceLease<br/>Journal-Before-Broadcast · ZeroizeOnDrop<br/>Out-of-Process HSM / KMS / HW Wallet / Safe"]
        CLEAR --> EXEC
    end

    subgraph L4["Layer 4: Inclusion-Time On-Chain Guard & Signed Fork Proofs"]
        direction LR
        GUARD["HpmPostConditionGuard.sol (Stateless/Immutable)<br/>Asserts Deadline · extcodehash(impl)<br/>Min Balance Floor · Health Floor · Zero Residual Allowance"]
        FORK["Ephemeral Anvil Mainnet & Base Proofs<br/>Real Signed EOA Txs ONLY (Zero vm.prank!)<br/>Bit-for-Bit REVM Parity + FC-10 Drift Revert"]
        GUARD --- FORK
    end

    subgraph L5["Layer 5: RPC-Only Runtime Watchtower & Durable Bridge Saga"]
        direction LR
        WATCH["Read-Only Watchtower (Zero Signing Keys)<br/>redb Priority Queue · Makina/Proxy/Diamond Events<br/>Base Sequencer Uptime · Dual-Valuation Depeg Monitor<br/>Circuit-Breaker Halt Flag (No Auto-Sign)"]
        SAGA["hpm-bridge Durable Saga<br/>At-Most-Once Credit Reservation<br/>Finality Check + Fresh Re-Sim at AsyncBoundary"]
    end

    subgraph L6["Layer 6: Hardened Minikube / Kubernetes Cluster Posture"]
        direction LR
        K8S["PodSecurity: restricted · UID 65532 · RO RootFS · Drop ALL Caps<br/>Calico/Cilium Default-Deny NetworkPolicy:<br/>ONLY erpc pod reaches HTTPS:443 (No RFC1918/IMDS);<br/>hpm-api/indexer talk ONLY to erpc + local DB + OTEL<br/>SLSA Level 3 + Cosign Verified Digests"]
    end

    L1 --> L2 --> L3 --> L4 --> L5
    L6 -.->|"Enforces Network, Process & Provenance Isolation Across"| L2
    L6 -.->|"Enforces Network, Process & Provenance Isolation Across"| L3
    L6 -.->|"Enforces Network, Process & Provenance Isolation Across"| L5
```

---

## 4. Prioritized DevSecOps Control Matrix (`P0` / `P1` / `P2`)

| Priority | Control Area | Concrete Implementation | Primary Owner / Phase | Verification Gate |
| :---: | :--- | :--- | :--- | :--- |
| **`P0`** | **Lower-Before-REVM-Before-Approval (`ExecutionId`)** | `hpm-lowering` emits final bytes + `ExecutionId` before `hpm-sim`; `hpm-exec` runs Creusot `verify_approval_gate` before signing | `hpm-lowering`, `hpm-sim`, `hpm-exec` (Phase 2) | `GPT FC-01` + `cargo creusot` |
| **`P0`** | **Custody Isolation, Secret Hygiene & Zero-`vm.prank`** | Signers isolated to `hpm-exec`; `ZeroizeOnDrop` `SensitiveValue`; custom `.gitleaks.toml`; Opengrep banning `--private-key` & `vm.prank` across `crates/hpm-fork-proofs/**` | `hpm-exec`, `xtask` (Phase 2 Day 1) | `gitleaks` + `xtask check-signer-isolation` + `opengrep` |
| **`P0`** | **Fail-Closed Contract Registry & Full 6-Proxy Verification** | SHA-256 ABI integrity + eRPC quorum `codehash` / `impl_codehash` / Diamond `facet_codehash` / Compound / EIP-7702 detection (`E3031`/`E3032`) | `hpm-registry`, `hpm-rpc` (Phase 2) | `GPT FC-02` + `xtask verify-contracts-manifest` |
| **`P0`** | **Weiroll Raw-Data Ban & Makina Slot-Index Bitmap** | Forbid Enso raw-data flag; pin selectors/recipients/spenders; Kani-verified 32-byte Weiroll packing & Makina double-hash Caliber leaf | `hpm-lowering` (Phase 2–3) | `GPT FC-03` + `cargo kani` + golden vectors |
| **`P0`** | **REVM Scam/Drain, Safe Module Failure & Signed Fork Parity** | Local `revm 42.0.1` + `base-common-evm 1.4.2`, 7 `AnomalyKind` guards, Safe `ExecutionFromModuleFailure` log check, real signed-EOA Mainnet & Base Anvil proofs | `hpm-sim`, `hpm-fork-proofs` (Phase 2–3) | `GPT FC-08`, `FC-09`, `FC-10` |
| **`P0`** | **Rust/Solidity/IaC Baseline CI Gates** | Clippy lint constitution, `xtask no-dyn`, `cargo-deny`, `cargo-audit`, `slither 0.11.6`, `solhint 6.2.5`, `opengrep v2.1.0` (SHA-256 verified), `trivy`, `kubeconform` | Repo CI (Phase 2 Day 1) | `.github/workflows/{ci,security,evm-security}.yml` |
| **`P1`** | **Atomic On-Chain Post-Condition Guard (`HpmPostConditionGuard`)** | Stateless immutable Solidity guard asserting `deadline`, `extcodehash`, `minPostBal`, `healthFactor`, and `zeroAllowance`; verified with Foundry + Halmos + Medusa | `contracts/src/` (Phase 3) | `GPT FC-02`, `FC-10` + `halmos` + `medusa` |
| **`P1`** | **eRPC 2-of-3 Quorum Consensus & EIP-1898 Pinning** | Network-scope `consensus` (`disputeBehavior: returnError`, `lowParticipantsBehavior: returnError`) on `eth_getCode`/`eth_getStorageAt`/`eth_getBlockByHash`/`eth_getTransactionReceipt` + 64-block reorg ring | `infra/erpc/erpc.yaml`, `hpm-rpc` (Phase 2–3) | `erpc validate` + Byzantine mock RPC tests |
| **`P1`** | **Durable Nonce-Lease & TLA+-Verified Cross-Chain Saga** | `redb` journal-before-broadcast nonce lease + at-most-once bridge credit reservation + Base L2 sequencer uptime check | `hpm-exec`, `hpm-bridge` (Phase 3–4) | `GPT FC-07` + TLC `CrossChainSaga.tla` |
| **`P1`** | **Hardened Minikube Calico `NetworkPolicy` & PodSecurity `restricted`** | Default-deny egress proving `hpm-api` cannot bypass `erpc`; non-root UID `65532`, RO rootfs, drop `ALL` caps, `automountServiceAccountToken: false` | `infra/helm/hpm-stack/` (Phase 4–5) | Minikube `--cni=calico` `helm test` + `trivy config` |
| **`P1`** | **Mozilla `cargo-vet` & OSV/Sonatype CycloneDX SBOM** | Shared crate audits (`mozilla`, `google`, `bytecode-alliance`) enforcing `safe-to-deploy` on financial/custody crates + continuous CycloneDX SBOM scanning | Repo CI (Phase 2–3) | `cargo vet --locked` + `osv-scanner` |
| **`P2`** | **Out-of-Process HSM/KMS/HW-Wallet/MPC & Safe Export** | mTLS/Unix-socket remote signer (`Web3Signer`/`Clef`/KMS sidecar) + EIP-712 clear-signing hardware bridge + separate `hpm-signer` K8s namespace | `hpm-exec`, `infra/` (Phase 4–5) | Integration tests + isolated signer RBAC audit |
| **`P2`** | **RPC-Only Runtime Anomaly Watchtower** | Zero-key read-only daemon monitoring Makina root/authority events, proxy/Diamond upgrades, lending health, Base sequencer, and Dual-Valuation depegs with circuit-breaker halt flag | `hpm-runtime` / `hpm-api` (Phase 5) | Replay tests over historical upgrade/depeg fixtures |
| **`P2`** | **Full Formal Release Gates (`Certora`/`Kontrol` + SLSA L3 / Cosign)** | Open-source GPL-3.0 Certora CVL + Gambit mutation tests on stateful Solidity wrappers; SLSA Level 3 OIDC provenance + keyless Cosign signing on releases | Release pipeline (Phase 5) | `certoraRun` + `cosign verify-blob` + Rekor log |
