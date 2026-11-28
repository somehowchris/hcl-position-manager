# HCL Position Manager — Architecture Overview

> **Master Plan:** [PLAN.md](../PLAN.md) | **Docs Index:** [docs/INDEX.md](../docs/INDEX.md) | **OpenSpec Constitution:** [openspec/project.md](../openspec/project.md)
> *Note: This overview summarizes the unified system architecture. Authoritative low-level types, schemas, and invariants live in `docs/specs/01`–`11` once finalized in Phase 1.*

---

## 1. End-to-End System Topology

> **Mandatory Execution Contract Invariant (`ADR-016`, GPT-6.2-sol Review):** Concrete backend lowering (`hpm-lowering` -> Weiroll / Makina / Multicall3 / RawCalldata + policy proofs) MUST execute **BEFORE** local REVM simulation and **BEFORE** user approval. The exact calls, native value, sender, backend payload, and policy proof simulated by REVM MUST be byte-identical to what the user approves (`ExecutionId`) and what `hpm-exec` broadcasts!

```mermaid
flowchart TD
    User["User / Fleet Operator"] --> CLI["Interactive CLI (bins/hpm-cli: clap + miette)"]
    User --> WebUI["Next.js UI (apps/web: Pastel + Neon Light Blue)"]
    WebUI --> API["Axum + utoipa OpenAPI 3.1 API (hpm-api: SSE/WS)"]

    CLI --> Runtime["Orchestration Runtime (hpm-runtime)"]
    API --> Runtime

    Runtime --> Compiler["Stage 1: HCL Compiler & Static Typechecker (hpm-hcl)"]
    Reg["Verified Contract Registry (hpm-registry + contracts/manifest.toml)"] --> Compiler

    Compiler --> DAG["Multi-Position Flow DAG & Optimizer (hpm-flow)"]
    eRPC["eRPC Gateway (hpm-rpc -> RPC-Only: PublicNode / Archive / Reth)"] --> Indexer["Pool & Historical Indexer (hpm-indexer -> hpm-pool-state)"]
    Indexer --> PoolState["Immutable Pool Snapshot (hpm-pool-state: CSR/SoA/rkyv/redb)"]
    PoolState --> Router["Pure Convex Candidate Router (hpm-routing: Zero RPC Dep)"]
    ExtQuote["Optional CLI External Quote (1inch)"] -.->|"Candidate only"| Router
    Router --> DAG

    DAG --> Lowering["Concrete Backend Lowering (hpm-lowering -> Weiroll/Makina/Multicall3/Calldata + Policy Proofs)"]
    Lowering -->|"Concrete Bytes + ExecutionId"| REVM["Local REVM Simulator & Scam/Drain Guard (hpm-sim)"]
    eRPC --> REVM
    REVM --> Accounting["Claim-Graph Nested Dual-Valuation & Historical Engine (hpm-accounting)"]
    Creusot["Creusot Verification Workspace (verification/ -> hpm-kernel)"] -.->|"Formally Verifies"| Accounting
    Creusot -.->|"Formally Verifies"| DAG

    Accounting --> Preview["Pre-Execution Safety Visualization (Bound to Exact ExecutionId)"]
    Preview -->|"Explicit User Approval (ExecutionId Digest)"| Exec["Isolated Signer & Broadcaster (hpm-exec: Byte-Identical Check)"]

    Exec -->|"Signed EOA Tx via eRPC"| Chains["Ethereum Mainnet | Base | L2s (Durable Bridge Saga: hpm-bridge)"]
    Exec -->|"Ephemeral Real-EOA Fork Proof (Zero vm.prank)"| Forks["Foundry Anvil Mainnet & Base Forks (hpm-fork-proofs)"]
```

---

## 2. Three-Stage Execution & Availability Model

1. **Stage 1 — Compile / Transpile Time (`Const` — Pure, Deterministic, Zero Network):**
   - Parse human-readable HCL position files (`hcl-edit`), preserving raw numeric lexemes & byte spans for recovery diagnostics (`miette`). Executable plans MUST use our pure typed HCL evaluator (NEVER `rhai`, whose `Dynamic` uses `Box<Box<dyn Variant>>` internally; any optional tooling Rhai is strictly isolated off-path and re-validated by the typed compiler).
   - Resolve contract definitions from content-addressed lock/manifest (`contracts/manifest.toml`), tracking ABI digest, runtime bytecode hash, and effective implementation identity (proxy/beacon) separately.
   - Perform static ABI, `Quantity<AssetId>` economic-unit, and closed-availability checking (`Const`, `Snapshot(SnapshotId)`, `InTx(BatchId)`, `AfterReceipt(BoundaryId)`) before any RPC call occurs.
2. **Stage 2 — Offchain Planning, Concrete Lowering & Local Verification (`Snapshot(SnapshotId)` — RPC-Only via `erpc`):**
   - Pin snapshot block hash, parent hash, and state root via `erpc` (`hpm-rpc`); refresh `hpm-pool-state` via `hpm-indexer`.
   - Optimize multi-position Flow DAG (`hpm-flow`): pool redundant calls, net economically equivalent flows within custody domains with rewrite witnesses, generate swap candidates via `hpm-routing` (pure over `hpm-pool-state`, zero RPC dependency) + exact `U256`/`I256` protocol replay (zero `f64` in calldata), and split cross-chain async legs.
   - **Lower BEFORE Simulating (`hpm-lowering`):** Compile the execution IR into exact concrete backend payloads (**Weiroll** with raw-data selector pinning, **Makina Caliber** with MSB-first bitmap & double-hashed leaf, **Multicall3**, or raw calldata), producing a canonical `ExecutionId` distinct from `ProgramId`.
   - Simulate the **exact lowered payload** 100% locally in `revm` (`hpm-sim`), compute claim-graph deduplicated dual valuation (`hpm-accounting`: onchain mark vs realizable unwind + explicit `Locked`/`Unpriced`/`NoExecutableRoute` outcomes), enforce scam/drain and `ExecutionFromModuleFailure` checks, and render the pre-execution safety preview bound to `ExecutionId`.
3. **Stage 3 — Approval-Bound Broadcast & Durable Cross-Chain Saga (`InTx(BatchId)` / `AfterReceipt(BoundaryId)`):**
   - `hpm-exec` verifies byte-identity against the user-approved `ExecutionId` (payload, sender, chain, nonce, limits, policy, expiration) and aborts on any mismatch before signing and broadcasting via `erpc`.
   - Cross-chain settlement runs as a **durable saga** (`hpm-bridge`, verified via TLA+/TLC): source submission intent is journaled before broadcast; destination fill/refund evidence is tracked independently via RPC; settled proceeds are reserved at most once; supports both **`parallel_pre_async` (Default)** and **`sequential_source_first`**, requiring fresh destination state, concrete lowering, local REVM simulation, and explicit user approval after every `AfterReceipt(BoundaryId)` boundary.

---

## 3. Canonical Rust Workspace DAG (`hpm-*`, Edition 2024, Resolver 3)

> Adopted from `#13`, `#14`, `#16`, Rust/EVM stack qualification (`ADR-013`), and GPT-6.2-sol technical advisory (`#18`): stable `rustc 1.98.1`/`1.100.0`, pinned `revm =42.0.1`, `revm-inspectors 0.42.2`, `alloy-evm =0.38.0`, `alloy 1.7.3`/`2.5.0`, `alloy-trie 0.9.8`, `alloy-rlp 0.3.16`, `base-common-{evm,chains} 1.4.2` (Git SHA `5034ef8...`), `yoke-derive 0.8.4`, zero `secp256k1`, `op-revm` rejected. First-party zero-`dyn` enforced across all `hpm-*` crates and public interfaces.

```text
hpm-kernel        -> (empty)
hpm-domain        -> hpm-kernel
hpm-registry      -> hpm-domain
hpm-execution-ir  -> hpm-domain
hpm-pool-state    -> hpm-domain
hpm-rpc           -> hpm-domain

hpm-hcl           -> hpm-registry, hpm-execution-ir, hpm-domain
hpm-flow          -> hpm-execution-ir, hpm-kernel, hpm-domain
hpm-protocols     -> hpm-registry, hpm-pool-state, hpm-kernel, hpm-domain
hpm-indexer       -> hpm-pool-state, hpm-protocols, hpm-rpc, hpm-domain
hpm-routing       -> hpm-pool-state, hpm-protocols, hpm-kernel, hpm-domain   (ZERO RPC dep!)
hpm-lowering      -> hpm-execution-ir, hpm-registry, hpm-domain
hpm-sim           -> hpm-execution-ir, hpm-rpc, hpm-domain
hpm-accounting    -> hpm-execution-ir, hpm-protocols, hpm-kernel, hpm-domain
hpm-bridge        -> hpm-execution-ir, hpm-protocols, hpm-rpc, hpm-domain
hpm-exec          -> hpm-execution-ir, hpm-rpc, hpm-domain                   (ONLY signing crate!)

hpm-runtime       -> hpm-hcl, hpm-flow, hpm-indexer, hpm-routing, hpm-lowering, hpm-sim,
                     hpm-accounting, hpm-bridge, hpm-exec, hpm-registry, hpm-rpc, hpm-execution-ir
bins/hpm-cli, crates/hpm-api -> hpm-runtime, hpm-domain
crates/hpm-fork-proofs       -> hpm-runtime, hpm-domain
```

| Crate / Workspace | Responsibility | Key Guards |
| :--- | :--- | :--- |
| `crates/hpm-kernel` | Pure checked `mul_div`/slippage bounds, allocation & flow rewrite validation, schedule & approval validators | **Creusot-verified** via excluded `verification/`, zero panics |
| `crates/hpm-domain` | Closed enums (`Chain`, `AssetId`, `ProtocolId`, `Quantity<AssetId>`, closed availability `Const`/`Snapshot`/`InTx`/`AfterReceipt`), `DiagCode` (`E0xxx..E8xxx`), `RiskMandate`, shared JSON DTOs (`schema_version: "1.0.0"`) | First-party zero `dyn`, minimal `Box`/clones |
| `crates/hpm-registry` | Content-addressed `ContractRegistry` resolving `ContractRef { Id, AbiJson, BytecodeHash }` -> `VerifiedContract` (`contracts/manifest.toml`) separating ABI digest, runtime codehash, and proxy implementation identity | Fail-closed codehash & proxy identity check |
| `crates/hpm-execution-ir` | Typed SSA IR, `ProgramId` vs `ExecutionId`, action graph with custody/entitlement/resource effects, canonical lowered payload envelopes | Immutable, deterministic BLAKE3 hashing |
| `crates/hpm-pool-state` | Dense `TokenId`/`PoolId`, CSR token incidence, protocol-partitioned SoA pool arrays, sparse initialized-tick pages, `rkyv`/`redb` immutable snapshots & append journal | Zero RPC dependency; zero-copy reload |
| `crates/hpm-rpc` | Strictly RPC-only Alloy provider (`ErpcClient`) targeting local `erpc`, EIP-1898 block-hash pinning, Multicall3 batching, chunked `eth_getLogs` + archive tier | Zero non-RPC data APIs |
| `crates/hpm-hcl` | `hcl-edit` parser with diagnostic recovery, pure typed HCL evaluator (no Rhai in executable plans), 3-stage static typechecker -> `hpm-execution-ir` | `miette` span diagnostics, zero panics |
| `crates/hpm-flow` | Terraform-style multi-position DAG planner, rewrite-witness netting, swap consolidation, cross-chain async splitter (`parallel_pre_async` default & `sequential_source_first`) | Static index arenas / CSR graphs |
| `crates/hpm-protocols` | Top-50 `ProtocolAdapter` closed enum (Tier-1 11 mandatory + archetypes, explicit ERC-721 wrapper adapters e.g. Slipstream CL -> fungible wrapper before Pendle SY) | Static enum dispatch (zero `dyn`) |
| `crates/hpm-indexer` | RPC-only pool & historical checkpoint indexer hydrating `hpm-pool-state` via `hpm-rpc`, factory bootstrap, reorg-safe parent links, arbitrary-wallet discovery | Strict RPC-only, anti-overfitting general |
| `crates/hpm-routing` | Pure convex candidate optimizer (dual decomposition / bracketed marginal equalization / active-set fixed gas) + exact `U256`/`I256` protocol replay + opt-in CLI `ExternalOneInchV6` | Zero RPC dep, zero `f64` in calldata, `<50–200ms` warm SLO |
| `crates/hpm-lowering` | Concrete backend emitter: Enso Weiroll (raw-data selector-pinned), Makina Caliber (MSB-first bitmap + double-hashed leaf), Multicall3, RawCalldata | Executes **BEFORE** REVM simulation & approval |
| `crates/hpm-sim` | 100% local `revm =42.0.1` + `alloy-evm =0.38.0` + `base-common-evm 1.4.2` (explicit Base rules/fees), state/balance/event/revert diffing, Safe `ExecutionFromModuleFailure` & drain guards | Block-hash pinned; 100% local simulation |
| `crates/hpm-accounting` | Claim-graph deduplicated nested position accounting, cash-flow/lot ledger cost basis, historical TWR/MWR attribution, Dual Valuation (`Locked`/`Unpriced`/`NoExecutableRoute` outcomes) | Zero double-counting across nested branches |
| `crates/hpm-bridge` | `BridgeProtocol` closed enum (`AcrossV3`, `CctpV2` attestation-honest, `StargateV2`, `ChainlinkCcip`, `Everclear`, `Relay`, `Hyperlane`, `SuperchainErc20`, `NativeOpStack`), durable saga + TLA+/TLC invariants | At-most-once settlement reservation |
| `crates/hpm-exec` | Isolated signer/broadcaster + nonce leases + `ExecutionId` byte-identity gate (**only** crate permitted signing deps) | Enforced by `xtask check-signer-isolation` |
| `crates/hpm-runtime` | Top-level pipeline coordinator gluing compile -> index -> route -> lower -> simulate -> approve -> execute & historical analysis | Single boundary for CLI, API & fork proofs |
| `crates/hpm-fork-proofs` | Ephemeral Foundry Anvil Mainnet & Base real-EOA signed settlement test harness (signed transfers/wraps/swaps/Lido stake -> `eth_sendRawTransaction`) | **Zero `vm.prank`**, real signed settlement |
| `crates/hpm-api` | `axum` + `utoipa` OpenAPI 3.1 + SSE/WS live streaming + RFC 9457 `ProblemDetails` + `/healthz`, `/readyz`, `/metrics` + OpenTelemetry | Typed OpenAPI -> TS codegen; Minikube-ready |
| `bins/hpm-cli` | Interactive `clap` + `miette` CLI (`init`, `check`, `index`, `plan`, `simulate`, `diff`, `execute`, `status`, `analyze`) | Pre-execution safety screen & async prompts |
| `integrations/hpm-reth-{mainnet,base}` | Isolated Reth ExEx workspaces (separate lockfiles; Reth `v2.9.0`/`v2.11.0` uses `evm2` — kept behind `erpc` in main app; still CI-unverified) | Separate Cargo workspaces |
| `verification/` | Excluded Creusot verification workspace (own lockfile, dated nightly, Why3/SMT config) targeting actual `crates/hpm-kernel` sources | Proves 3 core financial kernels |
| `xtask` | Workspace guard automation: `no-dyn`, `check-signer-isolation`, `hash-fixtures`, `verify-contracts`, `creusot-check` | CI-enforced |
| `apps/web` | Next.js Swiss-abstract pastel + neon-light-blue UI workspace | `lintapple`, WCAG 2.2 AA/AAA, CVD, ICU i18n |

---

## 4. Non-Negotiable Architectural Invariants

1. **Zero `dyn`, Minimal `Box`/Clones, Zero Panics:** Static enum dispatch and explicit `Result` error propagation everywhere.
2. **RPC-Only Truth:** All onchain reads flow exclusively through `erpc`; optional external swap quote APIs (1inch) are untrusted hints always verified inside local `revm`.
3. **Real-World Fork Fidelity:** Ephemeral Mainnet and Base proofs never impersonate accounts (`vm.prank` / `anvil_impersonateAccount` forbidden for execution proofs).
4. **Dual-Price Safety Transparency:** Users always see both onchain accounting worth and realizable swap worth, exposing hidden exit friction or malicious drain vectors before signing.
5. **Measurable Visual & Accessibility Craft:** Every UI view passes automated contrast (APCA/WCAG 2.2), CVD simulation, i18n, layout stability (`CLS=0`), and Playwright/Chrome DevTools MCP visual verification.
