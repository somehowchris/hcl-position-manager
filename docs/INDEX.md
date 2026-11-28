# Documentation & Knowledge Index

> **Control Plane:** [PLAN.md](../PLAN.md) | **Live State:** [STATE.md](../STATE.md) | **Last Updated:** `2026-11-28 18:45 UTC`

This index catalogs every architectural, research, planning, specification, verification, contract, and infrastructure document in the HCL Position Manager repository.

> **Link Verification Rule:** Every clickable link below resolves to a verified file on disk (393/393 repo links & 0 unindexed non-ABI files verified by `@spec-verifier`, `#43`).

---

## 1. Root Control Plane & Repo Hygiene
- [PLAN.md](../PLAN.md) — Master indexed work plan, phase status, blockers, TODOs, backlog summary, non-negotiable quality gates, and PR standards.
- [STATE.md](../STATE.md) — Live multi-agent ownership matrix, mid-flight resumption checkpoints, ADRs (`ADR-001`–`ADR-021`), and handoff queue.
- [.gitignore](../.gitignore) — Version-control exclusions (`.reference/`, Rust/Node/Foundry `contracts/{out,cache,broadcast}/` build artifacts, secrets, logs).
- [.github/PULL_REQUEST_TEMPLATE.md](../.github/PULL_REQUEST_TEMPLATE.md) — Mandatory PR body template (real visual before/after screenshots, Mermaid flow/state diagrams, pros/cons & radical simplification, 2-vCPU pinned `criterion` benchmarks, quality gates).

---

## 2. Planning Suite (`plan/`)
- [plan/ROADMAP.md](../plan/ROADMAP.md) — Phase 0–5 technical roadmap, dependency DAG, and parallel workstreams.
- [plan/MILESTONES.md](../plan/MILESTONES.md) — Concrete `M0`–`M6` milestones, exit gates, and benchmark targets.
- [plan/ARCHITECTURE_OVERVIEW.md](../plan/ARCHITECTURE_OVERVIEW.md) — End-to-end architecture diagram, Rust workspace crate topology, and core invariants.
- [plan/BACKLOG.md](../plan/BACKLOG.md) — Prioritized `P0`–`P3` backlog items (`BL-001`+) with acceptance criteria.
- [plan/OPEN_QUESTIONS.md](../plan/OPEN_QUESTIONS.md) — Tracked open design and protocol decisions (`OQ-001`–`OQ-009`; `OQ-001`–`OQ-008` resolved).

---

## 3. OpenSpec Governance (`openspec/`)
- [openspec/config.yaml](../openspec/config.yaml) — OpenSpec v2 project context, schema configuration, and artifact enforcement rules.
- [openspec/project.md](../openspec/project.md) — Human-readable project constitution aligned with `config.yaml`.
- [openspec/specs/INDEX.md](../openspec/specs/INDEX.md) — Capability domain registry mapping system capabilities to formal specs.
- [openspec/changes/README.md](../openspec/changes/README.md) — Delta-driven change proposal workflow guide.

---

## 4. Research & Audits (`docs/research/`)

### 4.1 Legacy Codebase Audit (`docs/research/legacy-audit/`) — Owner: `@legacy-auditor` (**PASS — `#43`**)
| Canonical Path | Scope | Status |
| :--- | :--- | :---: |
| [docs/research/legacy-audit/INDEX.md](research/legacy-audit/INDEX.md) | Executive summary + quantitative telemetry scorecard + adopt/adapt/reject matrix across all 5 archives | **PASS (`#43`)** |
| [docs/research/legacy-audit/hcl-parser-audit.md](research/legacy-audit/hcl-parser-audit.md) | Comparison of `hcl-parser-inline` (2026-09-30) vs `hcl-parser-inline-2025-03`, exact stack pins (`revm =42.0.1`, `base-common-evm 1.4.2`, `yoke-derive 0.8.4`), 3 newly found `crates/domain` bugs & benchmarks | **PASS (`#43`)** |
| [docs/research/legacy-audit/scripts-registry-audit.md](research/legacy-audit/scripts-registry-audit.md) | Pre-Makina Merkle guard spec, 7 critical implementation bugs, 44-protocol domain catalog & leaked-key findings | **PASS (`#43`)** |
| [docs/research/legacy-audit/curve-watcher-audit.md](research/legacy-audit/curve-watcher-audit.md) | Thestral audit (lossy broadcast, `panic='abort'`, `f64` math, leaked PAT) & 5 salvageable patterns (`MODULE_FAILURE_SIG`, `AccessListInspector`, `SensitiveValue`, etc.) | **PASS (`#43`)** |
| [docs/research/legacy-audit/convex-opt-audit.md](research/legacy-audit/convex-opt-audit.md) | Full autopsy rejecting all legacy Python/Rust LP/QP code & specifying Angeris-et-al. CFMM conic model on `clarabel` | **PASS (`#43`)** |

### 4.2 Skills, Rust Standards, Prior Art & DevSecOps (`docs/research/skills-and-prior-art/`) — Owner: `@skills-researcher` (**PASS — `#43`**)
| Canonical Path | Scope | Status |
| :--- | :--- | :---: |
| [docs/research/skills-and-prior-art/INDEX.md](research/skills-and-prior-art/INDEX.md) | Executive synthesis, cross-team actionable rules matrix, license firewall & EVM stack truth | **PASS (`#43`)** |
| [docs/research/skills-and-prior-art/SKILLS_SYNTHESIS.md](research/skills-and-prior-art/SKILLS_SYNTHESIS.md) | Primary-source synthesis of all 11 skills/methodologies (Beautiful Rust, OpenSpec, Creusot 7-layer pyramid, Council, Matt Pocock, Science, Glean, CUA/cua-driver, Chrome DevTools MCP 47 tools, Impeccable, AI Design Skills) | **PASS (`#43`)** |
| [docs/research/skills-and-prior-art/RUST_STANDARDS.md](research/skills-and-prior-art/RUST_STANDARDS.md) | Binding Rust constitution: first-party zero `dyn`, minimal `Box`/clones, zero panics/unwraps, drop-in `[workspace.lints]` + `clippy.toml`, `hpm-*` DAG, crate matrix (`scc`, `petgraph::Csr`, `redb`/`rkyv`/`roaring`) & zero-shim SemVer | **PASS (`#43`)** |
| [docs/research/skills-and-prior-art/PRIOR_ART_REVIEW.md](research/skills-and-prior-art/PRIOR_ART_REVIEW.md) | Transparent Adopt/Adapt/Reject review (Weiroll, Enso, Makina BUSL/GPL firewall, Foundry/Alloy/REVM/Reth/`base`, Safe/Multicall3, Tycho/Fynd License 1.0 firewall, CoW, Angeris CFMM, Odos/1inch, `hcl-edit`, Terraform DAG) | **PASS (`#43`)** |
| [docs/research/skills-and-prior-art/DEVSECOPS_AND_TOOLING.md](research/skills-and-prior-art/DEVSECOPS_AND_TOOLING.md) | Host audit (`brew 7.0.15`, `minikube v1.37.0`, `helm v3.19.4`), `Brewfile`/`mise.toml`/`flake.nix`/Docker installs, `deny.toml`, `.opengrep/hcl-pm-rules.yaml` (incl. held-out ban & cosign verify), Local Minikube Deployment Blueprint (`:8787`) & 3-workflow GitHub Actions CI | **PASS (`#43`)** |

### 4.3 Solidity & EVM DevSecOps Security (`docs/research/evm-devsecops/`) — Owner: `@evm-devsecops` (**PASS — `#43`**)
| Canonical Path | Scope | Status |
| :--- | :--- | :---: |
| [docs/research/evm-devsecops/INDEX.md](research/evm-devsecops/INDEX.md) | Executive summary, 6-layer Defense-in-Depth diagram, 5 empirical cross-spec findings & prioritized `P0`/`P1`/`P2` DevSecOps control matrix | **PASS (`#43`)** |
| [docs/research/evm-devsecops/ONCHAIN_SOL_EVM_SECURITY.md](research/evm-devsecops/ONCHAIN_SOL_EVM_SECURITY.md) | Verified Nov 2026 Solidity SAST/fuzz/formal matrix (Slither `0.11.6`, Opengrep `v2.1.0`, Solhint `6.2.5`, Wake, Foundry/Medusa/Echidna/Halmos/HEVM/Kontrol/Certora; rejects retired Cyfrin Aderyn), 6 deployed proxy kinds, Weiroll/Makina/ERC-4626/MEV countermeasures & compiled `HpmPostConditionGuard.sol` | **PASS (`#43`)** |
| [docs/research/evm-devsecops/OFFCHAIN_EVM_DEVSECOPS.md](research/evm-devsecops/OFFCHAIN_EVM_DEVSECOPS.md) | `hpm-exec` HSM/KMS/HW-wallet/`ZeroizeOnDrop`/`NonceLease`/EIP-712, 2-of-3 `erpc` `consensus` quorum & `eth_getCode` hardening, `.gitleaks.toml`/`cargo-vet`/SLSA L3, pinned Opengrep SHA-256 & hardened Minikube `--cni=calico` default-deny `NetworkPolicy` (`:8787`) | **PASS (`#43`)** |
| [docs/research/evm-devsecops/THREAT_MODEL_AND_CI_GATES.md](research/evm-devsecops/THREAT_MODEL_AND_CI_GATES.md) | 23-threat STRIDE + DeFi kill-chain matrix (`TM-01`–`TM-23`) mapped 1:1 to `FC-01`–`FC-10` + drop-in `.github/workflows/evm-security.yml` | **PASS (`#43`)** |

---

## 5. Formal Architecture Specifications (`docs/specs/`)

| Spec # | Canonical Path | Domain | Owner | Status |
| :---: | :--- | :--- | :--- | :---: |
| `01` | [docs/specs/01-hcl-language.md](specs/01-hcl-language.md) | HCL templating language, closed availability (`Const`/`Snapshot`/`InTx`/`AfterReceipt`), contract defs (ABI/bytes/hash + all 6 live proxy kinds + `E3033`/`E3034`), nested positions w/ verified CLM wrapper, `miette` compiler | `@lang-sim-architect` | **PASS (`#43`)** |
| `02` | [docs/specs/02-flow-graph-and-execution.md](specs/02-flow-graph-and-execution.md) | Terraform-style multi-position DAG, 5 optimization passes (netting w/ Creusot witness), Lower-Before-REVM invariant, Weiroll/Makina/Multicall3/calldata backends, durable cross-chain saga (`parallel_pre_async` / `sequential_source_first`) | `@lang-sim-architect` | **PASS (`#43`)** |
| `03` | [docs/specs/03-revm-and-fork-verification.md](specs/03-revm-and-fork-verification.md) | 100% local `revm =42.0.1` + `base-common-evm 1.4.2`, EIP-1898 `ErpcForkDb`, Safe `MODULE_FAILURE_SIG`, 7 scam/drain guards + `E3033`/`E3034`, Foundry real-EOA Mainnet & Base fork proofs (zero `vm.prank`) | `@lang-sim-architect` | **PASS (`#43`)** |
| `04` | [docs/specs/04-position-accounting.md](specs/04-position-accounting.md) | Claim-graph nested position tree, base currency denominator, yield/incentive split, Dual Valuation (`Locked`/`Unpriced`/`NoExecutableRoute`), Historical TWR/MWR/lots & held-out reconciliation export, 3 Creusot proof kernels | `@lang-sim-architect` | **PASS (`#43`)** |
| `05` | [docs/specs/05-protocols-and-contracts.md](specs/05-protocols-and-contracts.md) | Top-50 DeFi protocol catalog, 11 mandatory Tier-1 deep integrations (incl. live Aave v4 & Makina `MediciV1`/`MakinaCoreV2`), 118 live `cast codehash` contracts, 80 ABIs, `E3023`/`E3020` & proxy drift guards, generalized RPC wallet discovery | `@defi-routing-lead` | **PASS (`#43`)** |
| `06` | [docs/specs/06-convex-routing-and-indexing.md](specs/06-convex-routing-and-indexing.md) | RPC-only pool indexer (CSR/SoA/`rkyv`/`redb`/Roaring), pure RPC-free 5-stage Angeris CFMM + `clarabel` + discrete active-set + `U256`/REVM router & 1inch CLI comparison (`--allow-external-quote 1inch`) | `@defi-routing-lead` | **PASS (`#43`)** |
| `07` | [docs/specs/07-cross-chain-bridging.md](specs/07-cross-chain-bridging.md) | 9 production bridges (Across v3, CCTP v2 honest transport, Stargate v2, CCIP, Everclear, Relay, Hyperlane, SuperchainERC20, NativeOpStack), RPC-only `ArrivalVerifier`, durable `redb` Settlement Saga (`hpm status --resume`) + TLA+/TLC invariants | `@defi-routing-lead` | **PASS (`#43`)** |
| `08` | [docs/specs/08-erpc-and-data-layer.md](specs/08-erpc-and-data-layer.md) | 15-RPC `erpc` Tier A archive + Tier B recent failover/hedging, 2-of-3 fail-closed `consensus` quorum & `eth_getCode` 1s TTL hardening, Reth swap-in, historical archive reconstruction & Minikube (`hpm-api:8787`, `--cni=calico` `NetworkPolicy`) | `@defi-routing-lead` | **PASS (`#43`)** |
| `09` | [docs/specs/09-cli-and-api.md](specs/09-cli-and-api.md) | Interactive `clap` CLI (`init`..`analyze` + historical `--address/--from/--to/--reconcile-export`), 6-zone pre-execution safety screen (**Glacier Ledger** glyph grammar), Axum + `utoipa` OpenAPI 3.1 SSE/WS backend (`:8787`), Minikube `/healthz`/`/readyz`/`/metrics` | `@ui-ux-architect` | **PASS (`#43`)** |
| `10` | [docs/specs/10-ui-ux-design-system.md](specs/10-ui-ux-design-system.md) | Empirical PaneloUI/SBB/Carbon/SakaniUI synthesis + Opus 5.5 **Glacier Ledger** (*Cherenkov Protocol* neon light blue `<=1.5%`/`<=2.5%`, Mount `16=10+6`, 6 Machado-2009 pastel families, `CVD+`, 5 named blueprints + Historical Analytics Dashboard), ICU i18n, WCAG 2.2 AA/AAA | `@ui-ux-architect` | **PASS (`#43`)** |
| `11` | [docs/specs/11-ux-validation-framework.md](specs/11-ux-validation-framework.md) | 5-stage executable UX gate pipeline (`tsc`, `oxlint --deny-warnings`, `lintapple`, `impeccable`, `palette-validator.py`, `axe-core`, APCA/CVD, `chrome-devtools-mcp` 47 tools, MIT `cua-driver`, `CLS=0`), 9-category 100-pt rubric (`>=92/100`) & 10-pt Opus 5.5 checklist | `@ui-ux-architect` | **PASS (`#43`)** |

---

## 6. Verification & External Reviews (`docs/reviews/`)
| Canonical Path | Scope | Owner | Status |
| :--- | :--- | :--- | :---: |
| [docs/reviews/phase1-verification.md](reviews/phase1-verification.md) | Full requirement traceability matrix, cross-spec consistency audit, link/ABI/hash/YAML verification, 10 GPT-6.2 failure cases & Opus 5.5 defect tracking | `@spec-verifier` | **PASS (`#43` — APPROVED)** |
| [docs/reviews/phase2-verification.md](reviews/phase2-verification.md) | Phase 2 independent Rust, Solidity, TLA+, DevSecOps, UI palette & 24-benchmark 2-vCPU Criterion verification report (**0 blockers/majors/minors**) | `@rust-verifier` | **FULL PASS (`#96`)** |
| [docs/reviews/gpt62-technical-advisory.md](reviews/gpt62-technical-advisory.md) | Independent third-party technical architecture review by GPT-6.2-sol (`xhigh`): execution contract invariant, crate DAG, routing/saga/REVM/Creusot review & 10 mandatory failure cases | `@coordinator` (GPT-6.2-sol xhigh) | **Integrated & PASS (`#43`)** |
| [docs/reviews/opus55-ux-personality-brief.md](reviews/opus55-ux-personality-brief.md) | Independent third-party visual personality & empirical Playwright/Chromium PaneloUI/SBB/Bencho/AffectUI design brief by Claude Opus 5.5 (`xhigh`): Mount geometry, Live-Wire neon blue, Ghost & Solid, Strata & CVD tokens | `@coordinator` (Claude Opus 5.5 xhigh) | **Integrated & PASS (`#43`)** |
| [docs/reviews/opus55-ui-review-and-uisdk.md](reviews/opus55-ui-review-and-uisdk.md) | Second-pass Claude Opus 5.5 (`xhigh`) audit of UI specs `09`–`11` + `palette-validator.py` & live `ui-sdk.dev` Adopt/Adapt/Reject integration review | `@coordinator` (Claude Opus 5.5 xhigh) | **Reconciled & PASS (`#96`)** |
| [docs/reviews/palette-validator.py](reviews/palette-validator.py) | Automated numerical sRGB/Display-P3 + WCAG 2 + APCA Lc + Machado 2009 palette validator (`--from-spec` / `tokens.css`, 60/60 in-gamut, 0 allow-lists) | `@ui-spec-reconciler` (`#82`) | **PASS (`#96`)** |

---

## 7. Smart Contract Registry & Infrastructure (`contracts/` & `infra/`) — Owner: `@defi-routing-lead` (**PASS — `#43`**)
| Canonical Path | Scope | Owner | Status |
| :--- | :--- | :--- | :---: |
| [contracts/README.md](../contracts/README.md) | Registry usage, verification workflow, and ABI provenance documentation | `@defi-routing-lead` | **PASS (`#43`)** |
| [contracts/manifest.toml](../contracts/manifest.toml) | Content-addressed 118-contract manifest across ETH/Base/OP/Arb (chainId, address, ABI sha256, live `cast codehash` + proxy impl resolution) | `@defi-routing-lead` | **PASS (`#43`)** |
| [contracts/manifest.json](../contracts/manifest.json) | Synchronized machine-readable JSON mirror (`schema_version = "1.0.0"`) | `@defi-routing-lead` | **PASS (`#43`)** |
| [contracts/interfaces/IHpmCoreInterfaces.sol](../contracts/interfaces/IHpmCoreInterfaces.sol) | Core Solidity interface declarations for compiler/fork verification | `@defi-routing-lead` | **PASS (`#43`)** |
| `contracts/abis/` | **80 verified ABI JSON files** (79 Sourcify v2 verified + clean-room interfaces, 100% SHA-256 verified) across `aave/`, `aerodrome/`, `beefy/`, `bridges/`, `makina/`, `moonwell/`, `pendle/`, `spectra/`, `standards/`, `tier2/`, `uniswap/`, `velodrome/`, `weth/` | `@defi-routing-lead` | **PASS (`#43`)** |
| [infra/erpc/erpc.yaml](../infra/erpc/erpc.yaml) | Validated RPC-only `erpc` configuration for ETH (`1`), Base (`8453`), OP (`10`), Arb (`42161`) with 15 live-verified free public RPCs (Tier A archive + Tier B recent + 2-of-3 quorum) | `@defi-routing-lead` | **PASS (`#43`)** |
| [infra/erpc/docker-compose.erpc.yml](../infra/erpc/docker-compose.erpc.yml) | Local Docker Compose deployment for `erpc` | `@defi-routing-lead` | **PASS (`#43`)** |
| [infra/erpc/README.md](../infra/erpc/README.md) | `erpc` operations, local boot, Minikube notes, and 2-line self-hosted Reth swap-in guide | `@defi-routing-lead` | **PASS (`#43`)** |

---

## 8. Phase 2 Codebase, Solidity Guards, Formal Models, DevSecOps CI & Benchmarks (**FULL PASS `#96`**)

| Canonical Path | Scope | Owner | Status |
| :--- | :--- | :--- | :---: |
| [Cargo.toml](../Cargo.toml), [clippy.toml](../clippy.toml), [rustfmt.toml](../rustfmt.toml), [deny.toml](../deny.toml), [.cargo/config.toml](../.cargo/config.toml) | Rust Edition 2024 / Resolver 3 workspace config, zero-`dyn`/zero-panic lints & license/custody firewall | `@rust-foundation` | **PASS (`#72`)** |
| [xtask/Cargo.toml](../xtask/Cargo.toml) | Workspace guard CLI (`no-dyn`, `check-signer-isolation`, `verify-contracts`) | `@rust-foundation` | **PASS (`#72`)** |
| [crates/hpm-kernel/Cargo.toml](../crates/hpm-kernel/Cargo.toml) | Pure `#![no_std]` Creusot-ready checked math, drain guard, flow-rewrite & schedule validators + Criterion bench (16 tests) | `@rust-foundation` | **PASS (`#72`)** |
| [crates/hpm-domain/Cargo.toml](../crates/hpm-domain/Cargo.toml) | Closed enums (`Chain`, `AssetId`, `ProtocolId`, `Availability`), fixed `Known<T>`, UTF-8 safe `SourceSpan`, `DiagCode`, `RiskMandate`, JSON DTOs (7 tests) | `@rust-foundation` | **PASS (`#72`)** |
| [crates/hpm-registry/Cargo.toml](../crates/hpm-registry/Cargo.toml) | Content-addressed `ContractRegistry` verifying 118 manifest contracts, 80 ABI SHA-256s & all 6 live proxy kinds + `E3033`/`E3034` (6 tests) | `@rust-foundation` | **PASS (`#72`)** |
| [crates/hpm-execution-ir/Cargo.toml](../crates/hpm-execution-ir/Cargo.toml) | Typed SSA IR, deterministic `ActionGraph`, `BackendCapFlags`, `ProgramId` vs `ExecutionId` BLAKE3 canonicalization (4 tests) | `@rust-foundation` | **PASS (`#72`)** |
| [crates/hpm-pool-state/Cargo.toml](../crates/hpm-pool-state/Cargo.toml) | RPC-free CSR hypergraph, SoA pool buffers, sparse tick pages, Roaring bitmaps, `rkyv` snapshots & crash-atomic `redb` journal + Criterion bench (2 tests) | `@rust-foundation` | **PASS (`#72`)** |
| [crates/hpm-rpc/Cargo.toml](../crates/hpm-rpc/Cargo.toml) | Strict RPC-only `ErpcClient` (cluster/loopback allowlist + banned API host guard), EIP-1898 pinning, Multicall3 & AIMD `eth_getLogs` (4 tests) | `@rust-foundation` | **PASS (`#72`)** |
| [crates/hpm-hcl/Cargo.toml](../crates/hpm-hcl/Cargo.toml) | `hcl-edit` CST parser w/ multi-block recovery, pure typed Stage-0 evaluator (zero Rhai), `FC-04` (`E3020`/`E3023`), SSA lowering & 100-pos Criterion bench (28 tests) | `@rust-hcl-compiler` | **PASS (`#96`)** |
| [crates/hpm-flow/Cargo.toml](../crates/hpm-flow/Cargo.toml) | 250+ pos Terraform-style DAG, 5 optimization passes (`FC-06` witness netting, swap merge, dual async modes) & Criterion bench (21 tests) | `@rust-flow-lowering` | **PASS (`#96`)** |
| [crates/hpm-lowering/Cargo.toml](../crates/hpm-lowering/Cargo.toml) | Pre-REVM concrete emitters (Weiroll `FC-03`, Makina `MediciV1`/`MakinaCoreV2`, Multicall3, RawCalldata), `ExecutionId` sealing (`FC-01`) & Criterion bench (15 tests) | `@rust-flow-lowering` | **PASS (`#96`)** |
| [crates/hpm-sim/Cargo.toml](../crates/hpm-sim/Cargo.toml) | 100% local `revm =42.0.1` + `base-common-evm 1.4.2` Mainnet+Base (`FC-08`), `OfflineWitnessDb`/`ErpcForkDb`, Safe `MODULE_FAILURE_SIG`, 7 guards (`FC-02`/`FC-10`) & bench (12 tests) | `@rust-sim-accounting` | **PASS (`#96`)** |
| [crates/hpm-accounting/Cargo.toml](../crates/hpm-accounting/Cargo.toml) | Unique custody-root Claim Graph (`FC-09`), recursive `PortfolioSnapshot`, Dual Valuation, general historical TWR/MWR/lots/CSV (0 held-out addresses) & 500-pos/365d bench (10 tests) | `@rust-sim-accounting` | **PASS (`#96`)** |
| [contracts/foundry.toml](../contracts/foundry.toml), [HpmPostConditionGuard.sol](../contracts/src/HpmPostConditionGuard.sol), [HpmPostConditionGuard.t.sol](../contracts/test/HpmPostConditionGuard.t.sol) | Stateless on-chain post-condition guard (`6,030 B`) + 23 Foundry unit/fuzz tests (0 `vm.prank`, `FC-02`/`FC-10`/`TM-15`) | `@sol-devsecops-builder` | **PASS (`#72`)** |
| [verification/tla/CrossChainSaga.tla](../verification/tla/CrossChainSaga.tla), [CrossChainSaga.cfg](../verification/tla/CrossChainSaga.cfg), [README.md](../verification/tla/README.md) | Formal TLA+ durable cross-chain settlement saga (`FC-07`, TLC `v1.7.4`: 726,388 distinct states, 0 errors across 8 safety invariants) | `@sol-devsecops-builder` | **PASS (`#72`)** |
| [.github/workflows/ci.yml](../.github/workflows/ci.yml), [evm-security.yml](../.github/workflows/evm-security.yml), [.gitleaks.toml](../.gitleaks.toml) | Production CI (6 jobs) & EVM DevSecOps security pipeline (7 jobs: Gitleaks, SHA-256/Cosign Opengrep `v2.1.0`, Slither, audit/deny, Trivy, kubeconform, TLC) | `@sol-devsecops-builder` | **PASS (`#72`)** |
| [hpm-rust-security.yaml](../.opengrep/rules/hpm-rust-security.yaml), [hpm-solidity-security.yaml](../.opengrep/rules/hpm-solidity-security.yaml), [hpm-web-guards.yaml](../.opengrep/rules/hpm-web-guards.yaml) | 23 validated Opengrep SAST rules (0 findings across 114 repo files; bans `vm.prank` in fork proofs, Weiroll raw-data, hardcoded held-out addresses, etc.) | `@sol-devsecops-builder` | **PASS (`#96`)** |
| [scripts/verify-palette.sh](../scripts/verify-palette.sh) | Executable fail-closed **Glacier Ledger** WCAG/APCA/Machado-2009 palette verification script (60/60 sRGB in-gamut, 0 violations) | `@ui-spec-reconciler` | **PASS (`#96`)** |
| [bench/Dockerfile](../bench/Dockerfile), [bench/run-2vcpu.sh](../bench/run-2vcpu.sh) | Reproducible 2-vCPU pinned Criterion benchmark harness (`docker --cpus=2` / `taskset -c 0,1`) — 24/24 Phase 2 benchmarks verified | `@sol-devsecops-builder` | **PASS (`#96`)** |
