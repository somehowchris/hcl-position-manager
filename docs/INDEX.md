# Documentation & Knowledge Index

> **Control Plane:** [PLAN.md](../PLAN.md) | **Live State:** [STATE.md](../STATE.md) | **Last Updated:** `2026-11-29 11:04 UTC`

This index catalogs every architectural, research, planning, specification, verification, contract, and infrastructure document in the HCL Position Manager repository.

> **Link Verification Rule:** Every clickable link below resolves to a verified file on disk (100% of tracked repo links & 0 unindexed non-ABI files verified).

---

## 1. Root Control Plane & Repo Hygiene
- [PLAN.md](../PLAN.md) — Master indexed work plan, phase status, blockers, TODOs, backlog summary, non-negotiable quality gates, and PR standards.
- [STATE.md](../STATE.md) — Live multi-agent ownership matrix, mid-flight resumption checkpoints, ADRs (`ADR-001`–`ADR-025`), and handoff queue.
- [.gitignore](../.gitignore) — Version-control exclusions (Rust/Node/Foundry `contracts/{out,cache,broadcast}/` build artifacts, secrets, logs).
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

### 4.1 Skills, Rust Standards, Prior Art & DevSecOps (`docs/research/skills-and-prior-art/`) — Owner: `@skills-researcher` (**PASS — `#43`**)
| Canonical Path | Scope | Status |
| :--- | :--- | :---: |
| [docs/research/skills-and-prior-art/INDEX.md](research/skills-and-prior-art/INDEX.md) | Executive synthesis, cross-team actionable rules matrix, license firewall & EVM stack truth | **PASS (`#43`)** |
| [docs/research/skills-and-prior-art/SKILLS_SYNTHESIS.md](research/skills-and-prior-art/SKILLS_SYNTHESIS.md) | Primary-source synthesis of all 11 skills/methodologies (Beautiful Rust, OpenSpec, Creusot 7-layer pyramid, Council, Matt Pocock, Science, Glean, CUA/cua-driver, Chrome DevTools MCP 47 tools, Impeccable, AI Design Skills) | **PASS (`#43`)** |
| [docs/research/skills-and-prior-art/RUST_STANDARDS.md](research/skills-and-prior-art/RUST_STANDARDS.md) | Binding Rust constitution: first-party zero `dyn`, minimal `Box`/clones, zero panics/unwraps, drop-in `[workspace.lints]` + `clippy.toml`, `hpm-*` DAG, crate matrix (`scc`, `petgraph::Csr`, `redb`/`rkyv`/`roaring`) & zero-shim SemVer | **PASS (`#43`)** |
| [docs/research/skills-and-prior-art/PRIOR_ART_REVIEW.md](research/skills-and-prior-art/PRIOR_ART_REVIEW.md) | Transparent Adopt/Adapt/Reject review (Weiroll, Enso, Makina BUSL/GPL firewall, Foundry/Alloy/REVM/Reth/`base`, Safe/Multicall3, Tycho/Fynd License 1.0 firewall, CoW, Angeris CFMM, Odos/1inch, `hcl-edit`, Terraform DAG) | **PASS (`#43`)** |
| [docs/research/skills-and-prior-art/DEVSECOPS_AND_TOOLING.md](research/skills-and-prior-art/DEVSECOPS_AND_TOOLING.md) | Host audit (`brew 7.0.15`, `minikube v1.37.0`, `helm v3.19.4`), `Brewfile`/`mise.toml`/`flake.nix`/Docker installs, `deny.toml`, `.opengrep/hcl-pm-rules.yaml` (incl. held-out ban & cosign verify), Local Minikube Deployment Blueprint (`:8787`) & 3-workflow GitHub Actions CI | **PASS (`#43`)** |

### 4.2 Solidity & EVM DevSecOps Security (`docs/research/evm-devsecops/`) — Owner: `@evm-devsecops` (**PASS — `#43`**)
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
| `05` | [docs/specs/05-protocols-and-contracts.md](specs/05-protocols-and-contracts.md) | Top-50 DeFi protocol catalog, `ADR-025` Terraform-style `.hcl` protocol modules (`protocols/`: 35 SHA-256 modules / 58 protocols / 130 verified bindings), 11 mandatory Tier-1 deep integrations (incl. live Aave v4 & Makina Caliber), 118 live `cast codehash` contracts, 80 ABIs, `E3023`/`E3020` & proxy drift guards, generalized RPC wallet discovery | `@defi-routing-lead` / `@rust-protocols` | **PASS (`#43`, `#276` `ADR-025`)** |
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
| [docs/reviews/phase2-verification.md](reviews/phase2-verification.md) | Phase 2 + PR #3 verification report (`234/234` nextest, `30/30` Forge, Slither/Opengrep 0, Palette `60/60`, TLC `26.8M`+`3.36M`, 24/24 benches, GPT-6.2-sol LGTM, **0 blockers / 0 majors / 0 minors**) | `@rust-verifier` | **MERGED (`v0.2.0-core`)** |
| [docs/reviews/phase3-verification.md](reviews/phase3-verification.md) | Phase 3 final + `ADR-025` independent 20-crate verification report (`413/413` nextest + `2/2` live public Mainnet & Base RPC fork proofs = `415/415`, `35/35` `.hcl` modules, `16/16` CI green, `git diff --check main` `0`, `30/30` Forge, Opengrep `0`, Palette `60/60`, `alloc-budget` `303`/`891`, **0 blockers / 0 majors / 0 minors**) | `@rust-verifier` | **MERGED (`v0.3.0-defi`)** |
| [docs/reviews/gpt62-technical-advisory.md](reviews/gpt62-technical-advisory.md) | Independent third-party technical architecture review by GPT-6.2-sol (`xhigh`): execution contract invariant, crate DAG, routing/saga/REVM/Creusot review & 10 mandatory failure cases | `@coordinator` (GPT-6.2-sol xhigh) | **Integrated & PASS (`#43`)** |
| [docs/reviews/gpt62-phase2-redteam.md](reviews/gpt62-phase2-redteam.md) | Adversarial GPT-6.2-sol (`xhigh`) Phase 2 code red-team on PR #2 (`77e4471`): 227,694-case `mul_div` differential pass + 4 Blockers / 16 Majors / 6 Minors (26/26 closed & verified `#126`) | `@coordinator` (GPT-6.2-sol xhigh) | **26/26 Remediated (`#126`)** |
| [docs/reviews/gpt62-phase2-reverify.md](reviews/gpt62-phase2-reverify.md) | GPT-6.2-sol (`xhigh`) re-verification audit on PR #3 (`c4bc28b`, `16/16` CI PASS): 3/3 Blockers, 14/14 Majors (+ 2 Codex P2s), 3/3 Minors — 100% closed & verified `#161` | `@coordinator` (GPT-6.2-sol xhigh) | **100% Remediated (`#161`)** |
| [docs/reviews/gpt62-phase3-redteam.md](reviews/gpt62-phase3-redteam.md) | Adversarial GPT-6.2-sol (`xhigh`) Phase 3 code red-team on PR #4 (`352fee6`): 2 Blockers (`B1`–`B2`), 19 Majors (`M1`–`M19`), 3 Minors (`m1`–`m3`) — Round-1 applied (`d103a36`), residual items closed in Round-2 (`#297`) | `@coordinator` (GPT-6.2-sol xhigh) | **Closed (`#297`)** |
| [docs/reviews/gpt62-phase3-round2.md](reviews/gpt62-phase3-round2.md) | GPT-6.2-sol (`xhigh`) Phase 3 Round-2 confirmation & `ADR-025` audit on PR #4 (`d103a36`): 3 Blockers, 10 Majors, 2 Minors — Linux CI Base Foundry `1.10.0`, `R2-M3`, `R2-M4`, `R2-m1`, `R2-m2` PASS; residual API-sealing items tracked in Round-3 | `@coordinator` (GPT-6.2-sol xhigh) | **Round-2 Applied (`4d18abd`)** |
| [docs/reviews/gpt62-phase3-round3.md](reviews/gpt62-phase3-round3.md) | GPT-6.2-sol (`xhigh`) Phase 3 Round-3 confirmation audit on PR #4 (`4d18abd`): `R3-B1`, `R3-M5`, `R3-M9`, `R3-CI` (`16/16` CI green) PASS; 8 final micro-fixes tracked in Round-4 | `@coordinator` (GPT-6.2-sol xhigh) | **Round-3 Applied (`fb7f43a`)** |
| [docs/reviews/gpt62-phase3-round4.md](reviews/gpt62-phase3-round4.md) | GPT-6.2-sol (`xhigh`) Phase 3 Round-4 final confirmation audit on PR #4 (`fb7f43a`): `R4-B2` & `R4-M5` PASS; 7 final micro-items tracked in Round-5 | `@coordinator` (GPT-6.2-sol xhigh) | **Round-4 Applied (`62a90b1`)** |
| [docs/reviews/gpt62-phase3-round5.md](reviews/gpt62-phase3-round5.md) | GPT-6.2-sol (`xhigh`) Phase 3 Round-5 audit on PR #4 (`62a90b1`): 1 Blocker (`R5-B1`), 5 Majors (`R5-M1`–`R5-M5`), 1 Minor (`R5-m1`) — 7/7 micro-items closed & verified (`#356`) | `@coordinator` (GPT-6.2-sol xhigh) | **7/7 Remediated (`#356`)** |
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

## 8. Phase 2 Codebase, Solidity Guards, Formal Models, DevSecOps CI & Benchmarks (**MERGED `v0.2.0-core` @ `62c8b7d`**)

| Canonical Path | Scope | Owner | Status |
| :--- | :--- | :--- | :---: |
| [Cargo.toml](../Cargo.toml), [clippy.toml](../clippy.toml), [rustfmt.toml](../rustfmt.toml), [deny.toml](../deny.toml), [.cargo/config.toml](../.cargo/config.toml), [.cargo/audit.toml](../.cargo/audit.toml) | Rust Edition 2024 / Resolver 3 workspace config, zero-`dyn`/zero-panic lints, RustSec audit policy & license/custody firewall | `@rust-foundation` / `@ci-fixer` | **PASS (`#202`)** |
| [xtask/Cargo.toml](../xtask/Cargo.toml) | Workspace guard CLI (`no-dyn` 109 files, `check-signer-isolation` 428 pkgs, `verify-contracts` 118/80) | `@rust-foundation` | **PASS (`#202`)** |
| [crates/hpm-kernel/Cargo.toml](../crates/hpm-kernel/Cargo.toml) | Pure `#![no_std]` Creusot-ready checked math, drain guard, `FC-06` `verify_netting_rewrite` & schedule validators + Criterion bench (17 tests) | `@rust-foundation` / `@foundation-fixer` | **PASS (`#202`)** |
| [crates/hpm-domain/Cargo.toml](../crates/hpm-domain/Cargo.toml) | Closed enums (`Chain`, `AssetId`, `ProtocolId`, `Availability`, `AvailabilityProvenance`), `SimulationCertificate::new_authenticated`, `Option` historical endpoints, `Known<T>`, UTF-8 safe `SourceSpan`, `DiagCode`, `RiskMandate` (9 tests) | `@rust-foundation` / `@foundation-fixer` | **PASS (`#202`)** |
| [crates/hpm-registry/Cargo.toml](../crates/hpm-registry/Cargo.toml) | Content-addressed `ContractRegistry` (`Arc<JsonAbi>` shared cache) verifying 118 manifest contracts, 80 ABI SHA-256s, all 6 live proxy kinds (incl. 23B EIP-7702 + Beacon runtime bytecode) & `E3033`/`E3034` (10 tests) | `@rust-foundation` / `@foundation-fixer` | **PASS (`#202`)** |
| [crates/hpm-execution-ir/Cargo.toml](../crates/hpm-execution-ir/Cargo.toml) | Typed SSA IR (`produced_boundary`, `abi_type`), zero-alloc `ActionGraph::resolve_output_alias`, `SealedTxEnvelope`, `SealedCodePin`, `PostConditionCommitment::compute_checks_digest`, zero-clone `ExecutionId` sealing (10 tests) | `@rust-foundation` / `@foundation-fixer` | **PASS (`#202`)** |
| [crates/hpm-pool-state/Cargo.toml](../crates/hpm-pool-state/Cargo.toml) | RPC-free CSR hypergraph, SoA pool buffers, sparse tick pages, Roaring bitmaps, invariant-validated `rkyv` snapshots (`sync_all`) & staged atomic `redb` rollback journal + bench (5 tests) | `@rust-foundation` / `@foundation-fixer` | **PASS (`#202`)** |
| [crates/hpm-rpc/Cargo.toml](../crates/hpm-rpc/Cargo.toml) | Strict RPC-only `ErpcClient` (no-redirect, `.no_proxy()`, canonicality revalidation), EIP-1898 pinning (`prevrandao`, `get_transaction_count_pinned`, `fetch_block_by_hash`), Multicall3 & AIMD `eth_getLogs` (6 tests) | `@rust-foundation` / `@foundation-fixer` | **PASS (`#202`)** |
| [crates/hpm-hcl/Cargo.toml](../crates/hpm-hcl/Cargo.toml) | `hcl-edit` CST parser w/ full-body error retention, pure typed Stage-0 evaluator (zero Rhai), `EvalEnv` pub fields + `Arc<JsonAbi>`/`abi_ref()`, Mode A/C proxy pins, `DynSolType` widths, `produced_boundary` + `abi_type` (46 tests) | `@rust-hcl-compiler` | **PASS (`#202`)** |
| [crates/hpm-flow/Cargo.toml](../crates/hpm-flow/Cargo.toml) | 250+ pos Terraform-style DAG, 5 fail-closed passes (`ProgramId` + real Multicall3 REVM 42 E2E, `pub(crate)` unbypassable guard enforcement, `PinnedVaultRate`, `FC-06`, `M12` Wave-0 gas, dual async modes) & bench (44 tests) | `@rust-flow-lowering` | **PASS (`#202`)** |
| [crates/hpm-lowering/Cargo.toml](../crates/hpm-lowering/Cargo.toml) | Pre-REVM concrete emitters (Weiroll `FC-03`, exact Makina `Caliber.sol` parity, Multicall3, RawCalldata), 8-entrypoint `HpmPostConditionGuard` `checks_digest` + `effective_caller == target_address` (`tx.to`) `MutableSlotGuardBinding` (`FC-10`) (28 tests) | `@rust-flow-lowering` | **PASS (`#211`)** |
| [crates/hpm-sim/Cargo.toml](../crates/hpm-sim/Cargo.toml) | 100% local `revm =42.0.1` + `base-common-evm 1.4.2` Mainnet+Base (`FC-08`: `base_fee`/`excess_blob_gas`), committed internal ETH transfer guard trigger (`B3`), request beacon pin, fail-closed `balanceOf`, `CallFrame.committed` rollback, 7 guards (38 tests) | `@rust-sim-accounting` | **PASS (`#202`)** |
| [crates/hpm-accounting/Cargo.toml](../crates/hpm-accounting/Cargo.toml) | Unique custody-root Claim Graph (`FC-09`), explicit portfolio joint unwind, atomic `LotLedger`, 27-digit `SignedU256` MWR + tangent-root detection, `Option` endpoints, general historical TWR/MWR/CSV (0 held-out addresses) + bench (20 tests) | `@rust-sim-accounting` | **PASS (`#202`)** |
| [contracts/foundry.toml](../contracts/foundry.toml), [HpmPostConditionGuard.sol](../contracts/src/HpmPostConditionGuard.sol), [HpmPostConditionGuard.t.sol](../contracts/test/HpmPostConditionGuard.t.sol) | Stateless on-chain post-condition guard (`7,252 B`, empty-runtime & Beacon binding checks) + 30 Foundry unit/fuzz tests (0 `vm.prank`, Slither `0.11.6 --fail-medium` exit 0) | `@sol-devsecops-builder` / `@sol-tla-remediate` | **PASS (`#118`, `#126`)** |
| [verification/tla/CrossChainSaga.tla](../verification/tla/CrossChainSaga.tla), [CrossChainSaga.cfg](../verification/tla/CrossChainSaga.cfg), [CrossChainSagaLiveness.cfg](../verification/tla/CrossChainSagaLiveness.cfg), [README.md](../verification/tla/README.md) | Formal TLA+ cross-saga durable settlement model (`FC-01`+`FC-07`, TLC `v1.7.4`: Safety **2,878,081** distinct states depth 33, Liveness **507,887** distinct states depth 30 — 0 errors) | `@sol-devsecops-builder` / `@sol-tla-remediate` | **PASS (`#118`, `#126`)** |
| [.github/workflows/ci.yml](../.github/workflows/ci.yml), [evm-security.yml](../.github/workflows/evm-security.yml), [.gitleaks.toml](../.gitleaks.toml) | Production CI (Node 24 actions) & EVM DevSecOps security pipeline (Gitleaks, SHA-256 Opengrep `v2.1.0`, Slither `0.11.6`, `cargo-audit`/`cargo-deny`, SHA-256 Trivy `v0.76.2`, SHA-256 Kubeconform `v0.8.0`, TLC safety+liveness) | `@sol-devsecops-builder` / `@ci-fixer` | **PASS (`#110`, `#126`)** |
| [hpm-rust-security.yaml](../.opengrep/rules/hpm-rust-security.yaml), [hpm-solidity-security.yaml](../.opengrep/rules/hpm-solidity-security.yaml), [hpm-web-guards.yaml](../.opengrep/rules/hpm-web-guards.yaml) | Validated Opengrep SAST rules (18 active rules across 114 repo files -> **0 findings**; bans `vm.prank` in fork proofs, Weiroll raw-data, hardcoded held-out addresses, etc.) | `@sol-devsecops-builder` | **PASS (`#126`)** |
| [scripts/verify-palette.sh](../scripts/verify-palette.sh) | Executable fail-closed **Glacier Ledger** WCAG/APCA/Machado-2009 palette verification script (60/60 sRGB in-gamut, 0 violations) | `@ui-spec-reconciler` | **PASS (`#126`)** |
| [bench/Dockerfile](../bench/Dockerfile), [bench/run-2vcpu.sh](../bench/run-2vcpu.sh) | Hardened non-root (`USER ubuntu`, Trivy exit 0) 2-vCPU pinned Criterion benchmark harness (`docker --cpus=2` / `taskset -c 0,1`) — 24/24 Phase 2 benchmarks verified | `@sol-devsecops-builder` / `@ci-fixer` | **PASS (`#110`, `#126`)** |

---

## 9. Phase 3 Declarative `.hcl` Protocols, Convex Router, Indexing, Execution, Bridges & Live Fork Proofs (**MERGED `v0.3.0-defi` @ `d45be02`**)

| Canonical Path | Scope | Owner | Status |
| :--- | :--- | :--- | :---: |
| [protocols/manifest.toml](../protocols/manifest.toml), [protocols/catalog.hcl](../protocols/catalog.hcl), `protocols/archetypes/*.hcl`, `protocols/<slug>/protocol.hcl` | `ADR-025` Terraform-style, content-addressed, dependency-based `.hcl` protocol library (`35` SHA-256-pinned `.hcl` modules: `13` archetypes + `21` concrete protocol modules + `catalog.hcl`, covering `58` protocols & `130` verified contract bindings, dogfooding pure typed `hpm-hcl` with zero `rhai`) | `@rust-protocols` | **PASS (`#282`)** |
| [xtask/src/verify_protocols.rs](../xtask/src/verify_protocols.rs), [xtask/src/alloc_budget.rs](../xtask/src/alloc_budget.rs), [xtask/src/main.rs](../xtask/src/main.rs) | `xtask verify-protocols` (`ADR-025`: `35/35` `.hcl` modules, `58` protocols, `130` verified bindings, acyclic DAG, `0` SHA-256 drift) & `xtask alloc-budget` (`BL-112`, `ADR-024`, incl. fully qualified `Foo::clone` counting: `144` prod files, `clones=300`, `total=891`; `6/6` xtask nextest) | `@rust-protocols` | **PASS (`#282`)** |
| [crates/hpm-protocols/Cargo.toml](../crates/hpm-protocols/Cargo.toml) | `ADR-025` `ProtocolModuleRegistry` dogfooding `hpm-hcl` (zero-Rust custom protocols) + pure-Rust zero-alloc exact `U256` swap math (`PoolOverlay`, Pendle treasury fee, Aerodrome net reserves, CLMM word-boundary rounding), lending/Makina math, ABI selectors & RPC-only discovery (`40` tests, **`0` clones / `0` total** across 21 files) | `@rust-protocols` | **PASS (`#282`)** |
| [crates/hpm-routing/Cargo.toml](../crates/hpm-routing/Cargo.toml) | Pure RPC-free 5-stage Angeris CFMM convex optimizer (`clarabel 0.11.1`, `bumpalo`, CoW netting, discontinuous fixed-gas pruning, bound Stage-5 REVM verification, leg floor >= position minimum, exact `U256` sequential replay & 10k-pool Criterion benches — `19` tests, `16.117 ms` 2-vCPU e2e) | `@rust-routing` | **PASS (`#282`)** |
| [crates/hpm-exec/Cargo.toml](../crates/hpm-exec/Cargo.toml) | Strictly isolated `ExecutionSigner` (`alloy-signer-local` wrapper, `ZeroizeOnDrop`), per-tx live-clock `FC-01` expiry gate, `redb` `NonceLease` & crash-resumable `raw_eip2718` `ExecutionJournal`, `BoundaryReservationProof` verification (`15` tests) | `@rust-exec-bridge` | **PASS (`#282`)** |
| [crates/hpm-bridge/Cargo.toml](../crates/hpm-bridge/Cargo.toml) | 9 production bridge adapters (incl. raw-nonce CCTP v2, canonical `L2ToL2CrossDomainMessenger` Superchain, CCIP v1.5+ retries, canonical Native OP Stack reservation key), RPC-only `ArrivalVerifier` w/ 1:1 source-bridge binding & `ConfirmedDestExecutionProof` (`FC-07`, `21` tests) | `@rust-exec-bridge` | **PASS (`#282`)** |
| [crates/hpm-indexer/Cargo.toml](../crates/hpm-indexer/Cargo.toml) | 100% RPC-only `Multicall3` pool hydration (Balancer Vault `getPoolTokens`, vault-wide ERC-4626 redeem capacity, Pendle `[PT, SY]`), atomic journal/snapshot `DeltaSyncer` w/ reorg header check & dynamic CLMM tick init, canonical wallet history (`23` tests, `0` hardcoded addresses) | `@rust-indexer` | **PASS (`#282`)** |
| [crates/hpm-runtime/Cargo.toml](../crates/hpm-runtime/Cargo.toml) | Top-level pipeline coordinator gluing compile -> index -> route -> lower -> simulate -> approve -> execute, live `CrossChainSagaStore` boundary proof & `ConfirmedDestExecutionProof` settlement (`6` tests, **`0` clones / `0` total**) | `@rust-runtime-proofs` | **PASS (`#282`)** |
| [crates/hpm-fork-proofs/Cargo.toml](../crates/hpm-fork-proofs/Cargo.toml) | Real-EOA signed ephemeral Anvil (`7/7` incl. live-Anvil `ADR-025` HCL `weth.wrap_mainnet` dogfooding proof) + live public Mainnet & Base RPC (`2/2`, `BaseL1FeeConfig::LoadFromPredeploy`) fork proof harness (`0-wei` ETH/WETH & `0-gas` REVM 42 parity, `0` `vm.prank`, **`0` clones / `0` total**) | `@rust-runtime-proofs` | **PASS (`#282`)** |
