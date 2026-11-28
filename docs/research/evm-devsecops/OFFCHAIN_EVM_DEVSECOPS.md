# Off-Chain Rust, Signer, RPC, Supply-Chain & Minikube DevSecOps Blueprint

> **Owner:** `@evm-devsecops`  
> **Scope:** Deep off-chain security engineering across the signer/custody boundary (`hpm-exec`), hostile/stale/divergent RPC defense (`erpc` quorum & provenance), Web3-specialized SAST/supply-chain/SLSA gates, and hardened Minikube/Kubernetes enforcement.  
> **Scope Split with `@skills-researcher`:** General host tool inventory (`Brewfile`, `mise.toml`, `flake.nix`, baseline `.pre-commit-config.yaml`, `codecov.yml`, and base workflow layout) lives in [DEVSECOPS_AND_TOOLING.md](../skills-and-prior-art/DEVSECOPS_AND_TOOLING.md) and is **not duplicated here**. This document goes deep on **EVM/Web3 security architecture, cryptographic custody boundaries, adversarial RPC defense, supply-chain attestation, and kernel-level Minikube NetworkPolicy/PodSecurity enforcement**.  
> **Companion Docs:** [INDEX.md](./INDEX.md) · [ONCHAIN_SOL_EVM_SECURITY.md](./ONCHAIN_SOL_EVM_SECURITY.md) · [THREAT_MODEL_AND_CI_GATES.md](./THREAT_MODEL_AND_CI_GATES.md)  
> **Research Verification Date:** `2026-11-28`

---

## 1. Signer & Key-Custody Isolation Architecture (`crates/hpm-exec`)

Every legacy repository audited by `@legacy-auditor` violated custody isolation: `hcl-parser-inline-2025-03` accepted `--private-key` on CLI `argv` (exposing raw hex keys in `ps aux` and shell history), `curve-watcher` embedded live `Signer` instances directly inside strategy loops alongside `panic = 'abort'`, and both `curve-watcher` and `scripts-registry` leaked live credentials into git history (`t.yaml` GitHub PAT, `zerox_v2.rs` 0x key, `coingecko/mod.rs` key, `config_*.toml` explorer keys, Tenderly gateway URL tokens — all redacted in [legacy-audit/INDEX.md](../legacy-audit/INDEX.md)).

### 1.1 Architectural Custody Boundary & `deny.toml` Reconciliation

```mermaid
flowchart LR
    subgraph UntrustedOrPassive["Zero-Custody Crates (ZERO signing deps — enforced by cargo-deny + xtask)"]
        HCL["hpm-hcl / hpm-flow / hpm-routing"]
        LOW["hpm-lowering<br/>(emits concrete bytes + ExecutionId)"]
        SIM["hpm-sim<br/>(local REVM + SimulationCertificate)"]
        API["hpm-api / bins/hpm-cli<br/>(renders EIP-712 / Safety Preview)"]
        HCL --> LOW --> SIM --> API
    end

    subgraph CustodyBoundary["Isolated Custody Boundary (crates/hpm-exec ONLY)"]
        GATE["ExecutionId Byte-Identity Gate<br/>(Creusot verify_approval_gate)"]
        NONCE["Durable redb Nonce-Lease Manager<br/>(Journal-Before-Broadcast)"]
        BACKEND["Closed Enum SignerBackend<br/>(Zero dyn, ZeroizeOnDrop)"]
        GATE --> NONCE --> BACKEND
    end

    subgraph ExternalCustody["Production Custody Backends (Out-of-Process Isolation)"]
        HW["Hardware Wallet / Clef<br/>(Ledger / Trezor via EIP-1193 / IPC)"]
        KMS["Remote HSM / KMS / MPC Sidecar<br/>(AWS KMS / GCP KMS / Fireblocks / Web3Signer<br/>over mTLS or Unix Socket)"]
        SAFE["Safe / Makina Proposal Export<br/>(Offline EIP-712 JSON — Zero Hot Key)"]
    end

    API -->|"Signed ApprovalToken<br/>+ Concrete Envelope"| GATE
    BACKEND -->|"Dev / Ephemeral Fork Only:<br/>Encrypted Keystore (k256)"| ERPC["eRPC Broadcast Endpoint<br/>(MEV-Protected / Private RPC)"]
    BACKEND -.->|"Production mTLS / UDS IPC"| HW
    BACKEND -.->|"Production mTLS / UDS IPC"| KMS
    BACKEND -.->|"Cold Governance Mode"| SAFE
```

**Reconciling `deny.toml` with Enterprise HSM/KMS/Hardware-Wallet/MPC Support:**
- Per [`RUST_STANDARDS.md §4.1`](../skills-and-prior-art/RUST_STANDARDS.md) and [`DEVSECOPS_AND_TOOLING.md §3.1`](../skills-and-prior-art/DEVSECOPS_AND_TOOLING.md), `secp256k1`, `coins-bip32`, `coins-bip39`, `yubihsm`, and `alloy-signer-{ledger,trezor,aws,gcp}` stay **permanently banned** in the core Rust workspace `deny.toml` (preventing C `libsecp256k1` and bloated cloud/PKCS#11 SDKs from ever entering `Cargo.lock` or passive crates).
- Only `alloy-signer-local` and `eth-keystore` (pure-Rust `k256`!) are permitted — strictly wrapped inside `crates/hpm-exec` (and `crates/hpm-fork-proofs` dev-only for ephemeral Anvil accounts), verified in CI by `cargo xtask check-signer-isolation`.
- **Production HSM / KMS / Hardware Wallet / MPC Custody** is implemented cleanly **out-of-process** via a narrow typed IPC protocol (Unix Domain Socket `0600` or mTLS JSON-RPC to **Web3Signer / Geth Clef / HashiCorp Vault Transit / AWS KMS / GCP KMS / Fireblocks MPC / Ledger Bridge**) OR offline **Safe Transaction Service / EIP-712 proposal export**. That keeps raw key material in a separate OS process/hardware enclave with **zero** C-crypto or vendor SDK contamination in the Rust workspace!

### 1.2 Mandatory `hpm-exec` Security Invariants

1. **Pre-Broadcast `ExecutionId` Byte-Identity Gate (`GPT-6.2-sol FC-01`, `ADR-016`):**
   - `hpm-exec` NEVER accepts raw IR or unlowered plans. It accepts `(LoweredTxEnvelope, SimulationCertificate, ApprovalToken)`.
   - Before touching any key or IPC signer, `hpm-exec` recomputes the canonical BLAKE3 `ExecutionId` (`context = "hpm.dev/v1/execution-artifact"`) directly from the **actual bytes about to be RLP-encoded and signed** (`chain_id`, `sender`, `to`, `value`, `data`, `nonce`, `max_fee_per_gas`, `max_priority_fee_per_gas`, `gas_limit`, `access_list`, pinned `block_ref`, pinned proxy implementation codehashes, Makina proof hash, and `expires_at_secs`).
   - Calls Creusot-verified `hpm_kernel::schedule_and_approval::verify_approval_gate(candidate_exec_id, approved_exec_id, now_secs, expires_at_secs, receipt_gate)`. Any single-bit mutation (spender, recipient, value, calldata, gas cap, or expired quote) halts broadcast deterministically (`E7003` / `E8010`).

2. **Durable Nonce-Lease Locking & Journal-Before-Broadcast (`SPEC-02 §4.3`):**
   - Concurrent bundles or crash-restarts on the same `(chain_id, sender)` cause nonce collisions or unintended double-execution.
   - `hpm-exec` acquires an exclusive **`NonceLease`** inside ACID `redb` (`NONCE_LEASES` table keyed by `(ChainId, Address)`) reconciled against quorum `eth_getTransactionCount(sender, "pending")` and `latest`.
   - **Journal-Before-Broadcast Rule:** Write `(ExecutionId, tx_hash, nonce, raw_signed_tx_digest, state = Dispatched)` to `redb` with `fsync` **BEFORE** invoking `eth_sendRawTransaction`. On network timeout or crash recovery, `hpm-exec` reconciles strictly by `(sender, nonce)` and canonical receipt lookup — never allocating a fresh nonce for an uncertain broadcast!
   - **Stuck-Tx Replacement:** Speed-up / cancel transactions reuse the exact leased `nonce` with $\ge 12.5\%$ fee bump and require explicit operator confirmation (or pre-authorized `CancelToSelfZeroValue` policy).

3. **Memory Scrubbing (`zeroize`) & Zero Secret Leakage (Hardening Legacy `SensitiveValue<T>`):**
   - Inspired by `.reference/curve-watcher/bin/thestral/src/config/sensitive.rs` but strictly hardened per [`curve-watcher-audit.md`](../legacy-audit/curve-watcher-audit.md):
     - **NO `Clone`**, **NO `Copy`**, **NO `Default`**, **NO `Serialize`** on key/password wrappers!
     - Wrap inner buffers with `zeroize::Zeroize` + `zeroize::ZeroizeOnDrop` (e.g., `SecretBytes(Zeroizing<Vec<u8>>)`).
     - `Debug` and `Display` always emit `"<REDACTED>"` (never partial prefixes or lengths that leak entropy).
     - **Forbidden Key Inputs:** Private keys/passphrases MUST NEVER be passed via CLI flags (`--private-key` banned at `clap` schema level and Opengrep gate!), URL query strings, or unencrypted config files. Keystore passphrases are read strictly via TTY (`rpassword`), Unix socket, or mounted Kubernetes tmpfs secret file (`0400`) and zeroized immediately after decryption.
     - **Structured Tracing Redaction Layer:** A custom `tracing_subscriber::Layer` scrubs hex strings matching 64-hex-char private-key patterns (`0x[0-9a-fA-F]{64}` inside `authorization`/`secret`/`key` fields), Bearer tokens, and RPC API keys before emitting logs or OpenTelemetry spans.

4. **EIP-712 Clear Signing & Human-Readable Verification:**
   - Every Permit2 (`PermitSingle` / `PermitBatch` / `PermitTransferFrom`), EIP-2612 permit, Safe `SafeTx`, and HPM `ApprovalToken` renders its full **EIP-712 domain separator** (`name`, `version`, `chainId`, `verifyingContract`) and typed fields (exact EIP-55 spender/recipient, human-scaled + raw `U256` amount, UTC deadline, `ExecutionId` short fingerprint) in both CLI and Next.js confirmation screens **AND** passes structured EIP-712 JSON directly to hardware wallets (Ledger Clear Signing / EIP-712) so the physical device screen displays what the user approved — never blind `eth_sign` (`eth_sign` is blocked in `erpc.yaml` `ignoreMethods`!).

---

## 2. Hostile, Stale & Divergent RPC Defense via `erpc`

Starting on free public RPC nodes (and later swapping to self-hosted Reth) exposes HPM to **malicious, lagging, reorged, or state-inconsistent RPC providers**. Even a single compromised public node returning a spoofed `eth_getCode`, stale `eth_call` reserve, or forged `eth_getTransactionReceipt` could trick off-chain planning or arrival verification!

### 2.1 Hardening Current eRPC Config With Network-Scope Quorum

Inspection of the initial [`infra/erpc/erpc.yaml`](../../../infra/erpc/erpc.yaml) showed strong two-tier archive routing, finality-aware caching, and method filtering (`ignoreMethods: ["eth_sendTransaction", "eth_sign*", "personal_*"]`), while lacking a `consensus` failsafe policy for security-critical reads and caching unpinned `eth_getCode` (`finality: unknown`) for `300s`. Following this audit, both hardenings were reconciled into [`infra/erpc/erpc.yaml`](../../../infra/erpc/erpc.yaml) and [`SPEC-08`](../../specs/08-erpc-and-data-layer.md).

Per eRPC's strict YAML schema (`KnownFields: true`, verified `2026-11-28`), `consensus` is **strictly network-scoped** (`projects[].networks[].failsafe[]` — placing it under `upstreams[]` fails `erpc validate`!). HPM enforces **2-of-3 quorum consensus** (`disputeBehavior: "returnError"`, `lowParticipantsBehavior: "returnError"` — strictly **fail-closed**!) on security-critical identity, storage, block-header, and receipt methods:

```yaml
# Hardened Network-Scope Failsafe Policy for infra/erpc/erpc.yaml
# (Applied under projects[].networks[] for chains 1, 8453, 10, 42161)
failsafe:
  # Tier 1 — Security-Critical Identity, Proxy Slots, Finality & Receipt Quorum (FAIL-CLOSED)
  - matchMethod: "eth_getCode|eth_getStorageAt|eth_getBlockByHash|eth_getTransactionReceipt|eth_getTransactionCount"
    matchFinality: ["realtime", "unfinalized", "finalized"]
    timeout:
      duration: 20s
    consensus:
      maxParticipants: 3
      agreementThreshold: 2
      disputeBehavior: "returnError"           # Never silently pick a winner on codehash/receipt conflict!
      lowParticipantsBehavior: "returnError"   # Fail closed if <2 independent providers respond
      punishMisbehavior:
        disputeThreshold: 5
        disputeWindow: "10m"
        sitOutPenalty: "30m"

  # Tier 2 — Standard High-Throughput Pool Indexing & View Reads (Retry + Hedge)
  - matchMethod: "eth_call|eth_getLogs|eth_blockNumber|eth_getBlockByNumber"
    timeout:
      duration: 25s
    retry:
      maxAttempts: 4
      delay: 250ms
      backoffMaxDelay: 4s
      backoffFactor: 1.5
      jitter: 150ms
    hedge:
      delay: 700ms
      maxCount: 1
```

> **Note on `eth_getCode` Cache TTL:** Because EIP-7702 delegations and CREATE2/EIP-6780 deployments can mutate `eth_getCode` at unfinalized blocks, unpinned `finality: unknown` 300s caching for `eth_getCode` is prohibited (`realtime`/`unfinalized` capped at `ttl: 1s`), and **Stage 2 pre-approval verification MUST send `eth_getCode` pinned to an explicit block hash (EIP-1898)** with `Cache-Control: no-cache`.

### 2.2 Client-Side RPC Integrity Controls inside `crates/hpm-rpc` & `crates/hpm-registry`

1. **Mandatory EIP-1898 Block-Hash Pinning (Zero Torn Reads):**
   - Stage 2 starts by fetching the canonical anchor header via `eth_getBlockByNumber("latest", false)` (or `"safe"`/`"finalized"` for bridge arrival) and extracting `BlockRef { chain_id, number, hash, parent_hash, state_root, timestamp }`.
   - Every subsequent `eth_call`, `eth_getCode`, `eth_getStorageAt`, and `eth_getBalance` in `ErpcForkDb` passes `{ "blockHash": "0x...", "requireCanonical": true }` (EIP-1898). If an upstream node does not support EIP-1898 or reorgs the block, the call fails explicitly with `SimError::ReorgDetected` instead of silently mixing slots from block $N$ and block $N+1$ (eliminating legacy `EthersDB::new(provider, None)` torn-state bugs).
   - **Self-Consistency Receipt Verification:** For bridge arrival (`ArrivalVerifier`), verify `receipt.blockHash == header.hash`, `header.number == receipt.blockNumber`, AND cross-check the expected destination `balanceOf(owner)` delta at that exact block hash.

2. **Reorg & Fork-Choice Detection (`hpm-indexer` + `hpm-runtime`):**
   - `hpm-indexer` maintains a rolling ring buffer of the last 64 canonical `(block_number, block_hash, parent_hash)` links in `redb`.
   - On every new block $N+1$, assert `header[N+1].parent_hash == stored_hash[N]`. On mismatch, walk backwards to the common ancestor, revert journaled pool deltas cleanly, invalidate all pending `SimulationCertificate`s (`ReorgInvalidated` in `SPEC-02 §4.4`), and halt any Wave 1 bridge release until finalized depth is restored.

3. **Sourcify & Bytecode Provenance Pinning (Offline Qualification vs Runtime Fail-Closed Lockfile):**
   - **Strict RPC-Only Runtime Rule (`ADR-001`):** At runtime, HPM **NEVER** queries Sourcify, Etherscan, or Blockscout HTTP APIs.
   - **Qualification Time (`cargo xtask qualify-contract` — Offline/CI Only):** Fetches verified ABI + metadata from **Sourcify API v2** (`exact_match` preferred; `match` audited), verifies `keccak256(onchain_runtime_bytecode)` via quorum `erpc` (`cast codehash`), resolves all proxy slots (`Eip1967`, `Eip1967Beacon`, `Eip1167Clone`, `Eip2535Diamond`, `CompoundUnitroller`, `CompoundMTokenDelegator`), computes `sha256(abi_file)`, and writes an immutable entry to `contracts/manifest.toml` + `contracts/manifest.json`.
   - **Runtime Fail-Closed Lockfile Verification (`hpm-registry`):**
     1. At startup/compile: recomputes `sha256` of every ABI JSON on disk and rejects any mismatch vs `contracts/manifest.toml` (`E3001`).
     2. At Stage 2 (before lowering/REVM): fetches live `eth_getCode` + proxy implementation/facet slots via `erpc` quorum and fails closed (`E3031`/`E3032`) on **any** divergence from `codehash` / `implementation_codehash` / `facet_codehashes`.
     3. Optional `eth_getProof` (EIP-1186 Merkle-Patricia state proofs) verification against `header.stateRoot` for critical Makina `allowedInstrRoot` and proxy implementation slots when running on untrusted public RPCs!

---

## 3. Supply-Chain, SAST, Secret Scanning & IaC Security Gates

This section extends [DEVSECOPS_AND_TOOLING.md](../skills-and-prior-art/DEVSECOPS_AND_TOOLING.md) with **Web3/EVM-specific rule blueprints, `cargo-vet`, verified binary downloads (closing `DEF-SR-03`), custom Gitleaks Web3 rules, and SLSA Level 3 + Cosign provenance**.

### 3.1 Custom Opengrep Security Rules — Rust & TypeScript/Next.js (`.opengrep/hpm-offchain-security.yaml`)

*(Note: includes `crates/hpm-fork-proofs/**` in the anti-impersonation rule, directly closing the gap flagged in `phase1-verification.md` `DEF-SR-02`!)*

```yaml
rules:
  - id: hpm-rust-no-vm-prank-or-impersonate
    languages: [rust, solidity]
    severity: ERROR
    message: "ADR-003 violation: production fork proofs MUST NOT impersonate accounts; sign real EOA transactions."
    pattern-regex: '(vm\.prank|vm\.startPrank|anvil_impersonateAccount|hardhat_impersonateAccount|--auto-impersonate)'
    paths:
      include: ["crates/hpm-fork-proofs/**", "tests/e2e/**", "contracts/test/e2e/**"]

  - id: hpm-rust-no-private-key-cli-flag
    languages: [rust]
    severity: ERROR
    message: "Custody violation: never accept raw private keys or mnemonics via CLI argv (exposed in ps/history)."
    pattern-regex: '(#\[arg\(.*(private_key|mnemonic|seed_phrase).*\]|long\s*=\s*"(private-key|mnemonic)")'
    paths:
      include: ["bins/**", "crates/**"]

  - id: hpm-rust-no-global-revm-check-disabling
    languages: [rust]
    severity: ERROR
    message: "Simulation integrity violation: disabling EIP-3607/basefee/balance/gas-limit checks invalidates REVM fidelity."
    pattern-regex: '(disable_eip3607|disable_base_fee|disable_balance_check|disable_block_gas_limit)\s*=\s*true'
    paths:
      include: ["crates/hpm-sim/**", "crates/hpm-runtime/**"]

  - id: hpm-rust-no-broadcast-channel-for-execution
    languages: [rust]
    severity: ERROR
    message: "Legacy curve-watcher defect: tokio::sync::broadcast silently drops lagged events; use bounded mpsc or redb outbox."
    pattern-regex: 'tokio::sync::broadcast::channel'
    paths:
      include: ["crates/hpm-exec/**", "crates/hpm-bridge/**", "crates/hpm-runtime/**"]

  - id: hpm-rust-no-float-in-calldata-or-accounting
    languages: [rust]
    severity: ERROR
    message: "Financial precision violation: floating-point types forbidden in accounting, lowering, and execution crates."
    pattern-regex: '\b(f32|f64)\b'
    paths:
      include: ["crates/hpm-kernel/**", "crates/hpm-domain/**", "crates/hpm-accounting/**", "crates/hpm-lowering/**", "crates/hpm-exec/**"]
      exclude: ["**/tests/**", "**/benches/**"]

  - id: hpm-rust-no-held-out-address-hardcoding
    languages: [rust, typescript, tsx]
    severity: ERROR
    message: "ADR-010 anti-overfitting guard: held-out benchmark addresses MUST NOT appear in production code."
    pattern-regex: '(?i)(28e05904f9508eada06207dab8841420e6aa6e45|a7c03283e48e1bcd70f7c648ea8781fe0f343ae4|583fd6d3006cb29031b728c7737eefd7d1cde2e9)'
    paths:
      include: ["crates/**", "bins/**", "apps/web/src/**"]
      exclude: ["crates/hpm-fork-proofs/benches/**"]

  - id: hpm-ts-no-unsafe-dom-or-direct-rpc-bypass
    languages: [typescript, tsx]
    severity: ERROR
    message: "Web UI security guard: avoid dangerouslySetInnerHTML/eval and route all chain reads via hpm-api (never direct third-party indexers)."
    pattern-regex: '(dangerouslySetInnerHTML|eval\(|new Function\(|api\.llama\.fi|api\.thegraph\.com|api\.etherscan\.io|api\.tenderly\.co)'
    paths:
      include: ["apps/web/src/**"]
```

### 3.2 Web3-Hardened Gitleaks Configuration (`.gitleaks.toml`)

Directly motivated by the leaked GitHub PAT (`t.yaml`), 0x/CoinGecko/Etherscan keys, and Tenderly gateway tokens discovered in `.reference/curve-watcher` and `.reference/scripts-registry`:

```toml
title = "HCL Position Manager — Web3 & Infrastructure Secret Policy"

[extend]
useDefault = true

[[rules]]
id = "evm-raw-private-key-assignment"
description = "Raw 32-byte Ethereum private key assigned to key/signer variable"
regex = '''(?i)(private[_-]?key|signer[_-]?key|wallet[_-]?key|eth[_-]?key|deployer[_-]?key)\s*[:=]\s*["']?(0x)?[0-9a-fA-F]{64}["']?'''
tags = ["secret", "evm", "critical"]

[[rules]]
id = "bip39-mnemonic-assignment"
description = "BIP-39 12/24-word mnemonic phrase in source or config"
regex = '''(?i)(mnemonic|seed[_-]?phrase)\s*[:=]\s*["'][a-z]+(\s+[a-z]+){11,23}["']'''
tags = ["secret", "evm", "critical"]

[[rules]]
id = "rpc-provider-api-key-url"
description = "Authenticated Alchemy/Infura/QuickNode/Tenderly/Helius RPC URL with embedded secret token"
regex = '''https?://[a-z0-9.-]*(alchemy\.com/v2|infura\.io/v3|quiknode\.pro|gateway\.tenderly\.co|drpc\.org/ogrpc\?dkey=)/[A-Za-z0-9_-]{16,}'''
tags = ["secret", "rpc", "high"]

[[rules]]
id = "defi-aggregator-api-key"
description = "Hardcoded 0x / 1inch / CoinGecko / Etherscan API key"
regex = '''(?i)(0x-api-key|x-cg-(pro|demo)-api-key|explorer_api_key|one_inch_api_key)\s*[:=]\s*["'][A-Za-z0-9_-]{16,}["']'''
tags = ["secret", "api", "high"]

[allowlist]
description = "Allow deterministic Anvil genesis test mnemonic ONLY inside explicit local fork-proof harness docs/fixtures"
paths = [
  '''^contracts/manifest\.(toml|json)$''',
  '''^docs/research/legacy-audit/.*\.md$''',
]
```

### 3.3 Rust & Polyglot Supply-Chain Stack (`cargo-deny` + `cargo-audit` + `cargo-vet` + OSV/Sonatype + Trivy + Oxlint + IaC)

| Gate | Tool | Exact Purpose Beyond Baseline | Blocking Policy |
| :--- | :--- | :--- | :--- |
| **CVE & Yank Check** | `cargo-audit` (`0.23.0`) + `cargo-deny` (`0.22.2`) | RustSec CVEs, yanked crates (catches `yoke-derive 0.8.3` yank!), license firewall (`BUSL-1.1`, `GPL-3.0`, `AGPL-3.0`, `Fynd-1.0` rejected), permanent crate bans (`ethers`, `op-revm`, `rhai`, `secp256k1`, `alloy` meta-crate) | **PR Blocking** |
| **Human-Audited Code Review (Zero-Day / Malicious Crate Defense)** | **`cargo-vet`** (Mozilla) | `cargo-audit` only catches *known* CVEs; `cargo-vet` prevents compromised/typosquatted crates (especially `build.rs` / proc-macros capable of exfiltrating keys or poisoning `hpm-exec`!). Imports trusted audit feeds (`mozilla`, `google`, `bytecode-alliance`, `embark-studios`) with delta-only audits on version bumps; enforces strict `safe-to-deploy` on `hpm-exec`, `hpm-kernel`, `hpm-lowering`, `hpm-sim` and `safe-to-run` on all build-scripts/proc-macros | **PR Blocking (Phase 2+)** |
| **Polyglot Lockfile & SBOM SCA** | **`osv-scanner`** (`2.7.1`) + **`cargo-cyclonedx`** / **`syft`** + **Sonatype OSS Index** | Scans `Cargo.lock`, `apps/web/package-lock.json`, container layers, and generates CycloneDX 1.5 SBOMs for continuous CVE monitoring via OSV + Sonatype OSS Index | **PR Blocking on HIGH/CRITICAL** |
| **FS, Container & IaC Misconfig** | **`trivy`** (`0.76.2`) | 1. `trivy fs --scanners vuln,misconfig,secret --severity HIGH,CRITICAL --exit-code 1 .`<br>2. `trivy image --ignore-unfixed --severity HIGH,CRITICAL --exit-code 1 hpm-api:local`<br>3. `trivy config --severity HIGH,CRITICAL --exit-code 1 <rendered-helm> infra/terraform infra/k8s` | **PR Blocking** |
| **Frontend Security Linting** | **`oxlint`** (`1.95.0`) | Runs with `-D correctness -D suspicious --security-plugin` (`oxlint --deny-warnings`) plus `npm audit --audit-level=high` and TypeScript `strict: true` | **PR Blocking** |
| **IaC & K8s Schema Validation** | **OpenTofu/Terraform** (`1.13.10`) + **`kubeconform`** (`0.8.0`) + **`helm lint --strict`** | Strict schema validation against target K8s `1.32.0` + rendered Helm chart audit before Minikube deploy | **PR Blocking** |
| **Verified Tool Downloads & SLSA Level 3 + Cosign Provenance** | **Cosign** (`sigstore/cosign-installer@v3`) + **SLSA Generic Generator** (`slsa-framework/slsa-github-generator@v2.0.0`) | 1. **Never `curl \| sh` or unverified `curl` binaries:** Every CI binary download (including `opengrep v2.1.0`) MUST verify its pinned SHA-256 digest OR `cosign verify-blob` signature before `chmod +x`!<br>2. **Release Provenance:** Every release binary (`hpm-cli`, `hpm-api`) and container image emits SLSA Level 3 provenance via GitHub OIDC (`id-token: write`) and keyless Cosign signatures recorded in Rekor transparency log, plus signed CycloneDX SBOM attestation (`cosign attest --type cyclonedx`). | **Release Blocking (and Verified Download Blocking on Every PR)** |

#### Verified Opengrep Download Snippet (Zero Unverified `curl` Execution)
```bash
# Always verify cryptographic digest AND Cosign bundle before executing downloaded SAST binaries
VERSION="v2.1.0"
ASSET="opengrep_linux_x86"
EXPECTED_SHA256="d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974"
curl -fsSLO "https://github.com/opengrep/opengrep/releases/download/${VERSION}/${ASSET}"
echo "${EXPECTED_SHA256}  ${ASSET}" | sha256sum --check --strict
# Optional additional Sigstore verification when release publishes .sig/.pem bundle:
# cosign verify-blob --certificate "${ASSET}.pem" --signature "${ASSET}.sig" \
#   --certificate-identity-regexp '^https://github\.com/opengrep/opengrep/' \
#   --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' "${ASSET}"
install -m 0755 "${ASSET}" /usr/local/bin/opengrep
```

---

## 4. Minikube & Kubernetes Hardened Security Posture

In HPM, the **RPC-only architectural guard (`ADR-001`)** is not merely a code convention or an Opengrep regex — **Kubernetes `NetworkPolicy` enforces it at the Linux kernel packet-filter layer!**

### 4.1 Zero-Trust Pod Topology & Kernel-Enforced RPC-Only Egress

```mermaid
flowchart TB
    subgraph K8sNS["Namespace: hpm (PodSecurity: restricted | Default-Deny ALL Ingress & Egress)"]
        WEB["hpm-web (Next.js)<br/>Non-root 65532 · RO RootFS"]
        API["hpm-api + hpm-indexer + hpm-routing<br/>Non-root 65532 · RO RootFS · Zero Signing Keys"]
        ERPC["erpc Gateway (distroless)<br/>ONLY pod allowed HTTPS:443 egress to RPCs!"]
        DB["hpm-storage (redb PVC + Redis/Postgres)"]
        OTEL["otel-collector (4317/4318)"]
        EXEC["hpm-exec-signer (Optional Isolated Deployment)<br/>Separate SA + NetworkPolicy · Zero External Ingress"]

        WEB -->|"TCP 8787 ONLY"| API
        API -->|"TCP 4000 ONLY (RPC)"| ERPC
        API -->|"TCP 5432/6379 ONLY"| DB
        API -->|"TCP 4317 ONLY"| OTEL
        ERPC -->|"TCP 5432/6379 (cache)"| DB
        EXEC -->|"TCP 4000 ONLY (broadcast)"| ERPC
    end

    INTERNET_RPC["Allowlisted Public RPCs / Self-Hosted Reth<br/>(TCP 443 / 8545)"]
    BLOCKED["DefiLlama / Subgraph / Dune / Tenderly / Arbitrary Internet"]

    ERPC -->|"ALLOWED Egress"| INTERNET_RPC
    API -.->|"KERNEL DROP (Calico/Cilium)"| BLOCKED
    WEB -.->|"KERNEL DROP (Calico/Cilium)"| BLOCKED
    EXEC -.->|"KERNEL DROP (Calico/Cilium)"| BLOCKED
```

> **Minikube CNI Prerequisite (`minikube v1.37.0`):** Minikube's default `bridge` CNI does **NOT** enforce `NetworkPolicy` objects! Our local Minikube security gate MUST boot with Calico or Cilium:
> ```bash
> minikube start -p hpm-e2e --driver=docker --cni=calico --cpus=4 --memory=8192 --addons=metrics-server
> ```
> And run a **negative egress smoke test** inside the `helm test` Job confirming `curl -sS --max-time 3 https://api.llama.fi` from `hpm-api` **times out / fails** while `http://erpc:4000/main/evm/1` **succeeds**!

### 4.2 Drop-In Hardened Kubernetes Manifests (`infra/helm/hpm-stack/templates/`)

#### A. Namespace with Pod Security Admission `restricted`
```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: hpm
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.32
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
```

#### B. Default-Deny + Strict RPC-Only `NetworkPolicy` Suite (`networkpolicy-rpc-only.yaml`)
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: hpm
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: hpm-api-rpc-only-egress
  namespace: hpm
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: hpm-api
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: hpm-web
      ports:
        - protocol: TCP
          port: 8787
  egress:
    # 1. Cluster DNS only (kube-system CoreDNS)
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
    # 2. Local eRPC gateway ONLY (NO direct external internet egress!)
    - to:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: erpc
      ports:
        - protocol: TCP
          port: 4000
    # 3. Local storage (Redis/Postgres) & OpenTelemetry collector ONLY
    - to:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: hpm-storage
      ports:
        - protocol: TCP
          port: 5432
        - protocol: TCP
          port: 6379
    - to:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: otel-collector
      ports:
        - protocol: TCP
          port: 4317
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: erpc-controlled-upstream-egress
  namespace: hpm
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: erpc
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - from:
        - podSelector:
            matchExpressions:
              - key: app.kubernetes.io/name
                operator: In
                values: ["hpm-api", "hpm-exec-signer", "anvil-e2e"]
      ports:
        - protocol: TCP
          port: 4000
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
    # Allow ONLY HTTPS:443 to external RPCs (blocking RFC1918 / cloud IMDS 169.254.169.254!)
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 10.0.0.0/8
              - 172.16.0.0/12
              - 192.168.0.0/16
              - 169.254.0.0/16
      ports:
        - protocol: TCP
          port: 443
    # Optional local cache backend
    - to:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: hpm-storage
      ports:
        - protocol: TCP
          port: 5432
        - protocol: TCP
          port: 6379
```

*(Production upgrade note: Under Cilium CNI, add a `CiliumNetworkPolicy` with L7 `toFQDNs` restricting `erpc` egress to the exact hostnames configured in `infra/erpc/erpc.yaml`: `eth.drpc.org`, `base.drpc.org`, `ethereum-rpc.publicnode.com`, `base-rpc.publicnode.com`, `mainnet.base.org`, `eth-pokt.nodies.app`, `base-pokt.nodies.app`, `rpc.mevblocker.io`, `eth.rpc.blxrbdn.com`.)*

#### C. Hardened Container `securityContext`, Least-Privilege RBAC & Isolated Signer Policy

Every workload container (`hpm-api`, `hpm-web`, `erpc`, `otel-collector`, and optional `hpm-exec-signer`) MUST pass `trivy config --severity HIGH,CRITICAL` and enforce:

```yaml
spec:
  automountServiceAccountToken: false   # No K8s API token mounted into DeFi runtime pods!
  serviceAccountName: hpm-api-sa        # Dedicated zero-permission SA per component (never default!)
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532                    # Distroless nonroot UID
    runAsGroup: 65532
    fsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: hpm-api
      image: hpm-api@sha256:<DIGEST>    # Digest-pinned in prod; :local + imagePullPolicy: Never in Minikube
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        requests: { cpu: "250m", memory: "512Mi" }
        limits:   { cpu: "2000m", memory: "2Gi" }
      volumeMounts:
        - name: redb-data
          mountPath: /var/lib/hpm
        - name: tmp
          mountPath: /tmp               # EmptyDir with sizeLimit: 128Mi (memory-backed if needed)
```

**Isolated Signer Deployment Policy (`hpm-exec-signer`):**
1. **Default Disabled in Cluster:** In read/plan/simulate deployments (and default Minikube UI deployments), **no signing keys exist anywhere in the cluster** — signing happens locally on the operator's workstation / hardware wallet via `hpm-cli` or Safe proposal export.
2. **When Optional Automated/Custodial Signer Runs in Cluster:**
   - Deployed in a **separate Kubernetes namespace** (`hpm-signer`) with its own `ServiceAccount`, zero shared PVCs, zero shell binaries (`gcr.io/distroless/static-debian12:nonroot`), `readOnlyRootFilesystem: true`, `tmpfs` (`medium: Memory`) secret mount (`0400`), and mTLS client-certificate authentication.
   - `NetworkPolicy` allows ingress **only** from `hpm-api` on the internal signing RPC port and egress **only** to `erpc` (private MEV-protected broadcast) + HSM/KMS endpoint — **never** internet-routable and never reachable from `hpm-web`.
   - Zero `ClusterRole` / `ClusterRoleBinding` (explicitly avoiding legacy `.reference/curve-watcher/sry.yaml` over-privileged RBAC anti-patterns!).
