# HCL Position Manager — Master Plan & Indexed Control Plane

> **Version:** `0.2.0-phase2-rc` | **Active Phase:** Phase 2 QA PASS — Pending PR #2 GPT-6.2-sol Red-Team & Merge (`feat/phase2-rust-core-engine`) | **Last Updated:** `2026-11-28 18:47 UTC`
> **Live Operational State & Resumption Ledger:** [STATE.md](STATE.md) | **Documentation Directory:** [docs/INDEX.md](docs/INDEX.md) | **Merged Baseline:** PR #1 (`073bdda`, `v0.1.0-specs`)

HCL Position Manager is a declarative, formally grounded DeFi portfolio and position management engine written in strict, panic-free, first-party zero-`dyn` Rust. Users declare composable nested positions (e.g. `WETH -> wstETH -> Aerodrome LP (fungible v2 LP or verified wrapper over Slipstream CL NFT) -> Pendle PT/YT/SY`) in human-readable HCL with 3-stage execution & closed-availability guarantees (`Const`, `Snapshot`, `InTx`, `AfterReceipt`; compile-time ABI/type checks via `miette`, offchain RPC/convex-routing + concrete lowering BEFORE local REVM simulation and byte-identical `ExecutionId` approval), verified locally with REVM and real-EOA signed ephemeral Foundry forks, routed via a local convex multi-hop optimizer over RPC-only `erpc` data, and operated via an interactive CLI and Next.js Swiss-abstract pastel + neon-light-blue workspace.

---

## 1. Master Navigation Index

> **Link Policy:** Every clickable Markdown link below resolves to a verified file on disk. In-progress Wave 1 artifacts appear in inline code (`path`) with their live status until created, at which point `@plan-governor` promotes them to verified links.

### Control Plane & Planning
| Document | Purpose | Status |
| :--- | :--- | :--- |
| [PLAN.md](PLAN.md) | Master indexed control plane, phases, work states, blockers, TODOs, quality gates | Active (Live) |
| [STATE.md](STATE.md) | Live agent ownership, mid-flight execution checkpoints, ADRs, handoff queue | Active (Live) |
| [plan/ROADMAP.md](plan/ROADMAP.md) | End-to-end Phase 0–5 delivery plan, dependency DAG, parallel lanes | Live |
| [plan/MILESTONES.md](plan/MILESTONES.md) | Quantifiable M0–M6 exit gates, benchmark targets, verification proofs | Live |
| [plan/ARCHITECTURE_OVERVIEW.md](plan/ARCHITECTURE_OVERVIEW.md) | System architecture diagram, Rust crate topology, cross-cutting contracts | Live |
| [plan/BACKLOG.md](plan/BACKLOG.md) | Prioritized P0–P3 engineering backlog with IDs and acceptance criteria | Live |
| [plan/OPEN_QUESTIONS.md](plan/OPEN_QUESTIONS.md) | Architectural and protocol decision register (`OQ-001`..`OQ-009`; `OQ-001`..`OQ-008` resolved) | Live |
| [.gitignore](.gitignore) | Repo hygiene guard (strictly excludes `.reference/`, build outputs, `contracts/{out,cache,broadcast}/`, secrets) | Live |
| [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md) | Mandatory PR template enforcing screenshots, Mermaid diagrams, pros/cons simplification, and 2-vCPU benchmarks (`#60`) | Live |

### OpenSpec Governance
| Document | Purpose | Status |
| :--- | :--- | :--- |
| [openspec/config.yaml](openspec/config.yaml) | Modern OpenSpec v2 schema, project context, and artifact rules | Live |
| [openspec/project.md](openspec/project.md) | Human-readable project constitution and engineering constraints | Live |
| [openspec/specs/INDEX.md](openspec/specs/INDEX.md) | Capability domain catalog mapping OpenSpec domains to `docs/specs/*` | Live |
| [openspec/changes/README.md](openspec/changes/README.md) | Delta-driven change proposal lifecycle (`proposal` / `design` / `tasks` / `specs`) | Live |

### Knowledge Base, Specs, Contracts & Infra (`docs/` + `contracts/` + `infra/`)
See full file-by-file inventory in [docs/INDEX.md](docs/INDEX.md).

| Area | Owner | Expected Artifacts | Current Status |
| :--- | :--- | :--- | :--- |
| Legacy Audit | `@legacy-auditor` | [INDEX.md](docs/research/legacy-audit/INDEX.md), [hcl-parser-audit.md](docs/research/legacy-audit/hcl-parser-audit.md), [scripts-registry-audit.md](docs/research/legacy-audit/scripts-registry-audit.md), [curve-watcher-audit.md](docs/research/legacy-audit/curve-watcher-audit.md), [convex-opt-audit.md](docs/research/legacy-audit/convex-opt-audit.md) | **PASS (`#43`)** |
| Skills, Rust & DevSecOps | `@skills-researcher` | [INDEX.md](docs/research/skills-and-prior-art/INDEX.md), [SKILLS_SYNTHESIS.md](docs/research/skills-and-prior-art/SKILLS_SYNTHESIS.md), [RUST_STANDARDS.md](docs/research/skills-and-prior-art/RUST_STANDARDS.md), [PRIOR_ART_REVIEW.md](docs/research/skills-and-prior-art/PRIOR_ART_REVIEW.md), [DEVSECOPS_AND_TOOLING.md](docs/research/skills-and-prior-art/DEVSECOPS_AND_TOOLING.md) | **PASS (`#43`)** |
| Solidity & EVM DevSecOps | `@evm-devsecops` | [INDEX.md](docs/research/evm-devsecops/INDEX.md), [ONCHAIN_SOL_EVM_SECURITY.md](docs/research/evm-devsecops/ONCHAIN_SOL_EVM_SECURITY.md), [OFFCHAIN_EVM_DEVSECOPS.md](docs/research/evm-devsecops/OFFCHAIN_EVM_DEVSECOPS.md), [THREAT_MODEL_AND_CI_GATES.md](docs/research/evm-devsecops/THREAT_MODEL_AND_CI_GATES.md) | **PASS (`#43`)** |
| Core Language, DAG, REVM & Accounting | `@lang-sim-architect` | [01-hcl-language.md](docs/specs/01-hcl-language.md), [02-flow-graph-and-execution.md](docs/specs/02-flow-graph-and-execution.md), [03-revm-and-fork-verification.md](docs/specs/03-revm-and-fork-verification.md), [04-position-accounting.md](docs/specs/04-position-accounting.md) | **PASS (`#43`)** |
| Protocols, Router, Bridging & eRPC | `@defi-routing-lead` | [05-protocols-and-contracts.md](docs/specs/05-protocols-and-contracts.md), [06-convex-routing-and-indexing.md](docs/specs/06-convex-routing-and-indexing.md), [07-cross-chain-bridging.md](docs/specs/07-cross-chain-bridging.md), [08-erpc-and-data-layer.md](docs/specs/08-erpc-and-data-layer.md), [contracts/README.md](contracts/README.md), [manifest.toml](contracts/manifest.toml), [manifest.json](contracts/manifest.json), [IHpmCoreInterfaces.sol](contracts/interfaces/IHpmCoreInterfaces.sol), [erpc.yaml](infra/erpc/erpc.yaml), [docker-compose.erpc.yml](infra/erpc/docker-compose.erpc.yml), [README.md](infra/erpc/README.md) | **PASS (`#43`)** |
| CLI, API, UI/UX & Validation | `@ui-ux-architect` | [09-cli-and-api.md](docs/specs/09-cli-and-api.md), [10-ui-ux-design-system.md](docs/specs/10-ui-ux-design-system.md), [11-ux-validation-framework.md](docs/specs/11-ux-validation-framework.md) | **PASS (`#43`)** |
| Independent QA & External Reviews | `@spec-verifier` / `@rust-verifier` / `@coordinator` | [phase1-verification.md](docs/reviews/phase1-verification.md), [phase2-verification.md](docs/reviews/phase2-verification.md), [gpt62-technical-advisory.md](docs/reviews/gpt62-technical-advisory.md), [opus55-ux-personality-brief.md](docs/reviews/opus55-ux-personality-brief.md), [opus55-ui-review-and-uisdk.md](docs/reviews/opus55-ui-review-and-uisdk.md), [palette-validator.py](docs/reviews/palette-validator.py) | Phase 1 **PASS**; Phase 2 **FULL PASS (`#96`, 0 Blockers/Majors/Minors)** |

---

## 2. Phase-by-Phase Execution Plan

Full detail in [plan/ROADMAP.md](plan/ROADMAP.md) and exit criteria in [plan/MILESTONES.md](plan/MILESTONES.md).

| Phase | Name | Core Deliverables | Status |
| :--- | :--- | :--- | :--- |
| **Phase 0** | Legacy Audit & Standards Research | Unpack 5 archives into gitignored `.reference/`; ruthless adopt/adapt/reject audits; Beautiful Rust, OpenSpec, Creusot, Prior Art, Solidity/EVM DevSecOps & tooling blueprints | **PASS (`M0` Achieved)** |
| **Phase 1** | Formal Specs, Registry, eRPC & Verification | 11 OpenSpec-grade technical specs (`01`–`11`), 118 live-verified contracts + 80 ABIs in `contracts/`, validated `infra/erpc/erpc.yaml` (2-of-3 quorum), GPT-6.2-sol + Opus 5.5 external reviews, `@spec-verifier` zero-defect sign-off | **PASS (`M1` Achieved)** |
| **Phase 2** | Rust Core Workspace, HCL Compiler, Flow DAG & REVM Simulator | Cargo workspace (`hpm-*`, ed. 2024), `xtask`, 11 core crates (`hpm-{kernel,domain,registry,execution-ir,pool-state,rpc,hcl,flow,lowering,sim,accounting}`), `HpmPostConditionGuard.sol`, TLA+ saga, DevSecOps CI, Opus 5.5/`ui-sdk.dev` UI reconciliation & 24 2-vCPU Criterion benchmarks | **QA PASS (Pending PR #2 GPT-6.2-sol Review & Merge)** |
| **Phase 3** | eRPC Runtime, Pool Indexer, Convex Router, Top-50 Adapters & Fork Proofs | `erpc` local deployment; CSR/SoA/`rkyv`/`redb` RPC-only pool indexer; Angeris CFMM gas-aware convex multi-hop router; Tier-1 mandatory + Top-50 protocol adapters; cross-chain bridges; Foundry Mainnet & Base real-EOA fork proofs (zero `vm.prank`) | **Next (After PR #2 Merge)** |
| **Phase 4** | Interactive CLI, Axum/Utoipa API & Next.js UI | Interactive `clap` CLI with pre-execution safety screen & ASCII DAG; Axum + `utoipa` OpenAPI 3.1 SSE/WS backend; Next.js Swiss-abstract pastel + neon-light-blue UI (flow DAG, Sankey dual-valuation, nested tree, 100s-position fleet view, i18n, WCAG 2.2 AA/AAA, CVD themes) | Queued |
| **Phase 5** | Creusot Proofs, DevSecOps Hardening, Benchmarks & Release | Creusot formal proofs on pure math/accounting/DAG kernels; full DevSecOps scanner CI (`opengrep`, `gitleaks`, `semgrep`, `trivy`, `oxlint`, `cargo-deny`, `cargo-audit`, `terraform`, `kubeconform`); router benchmarks vs 1inch; UX validation framework pass (`lintapple`, axe-core, Chrome DevTools MCP/CUA); release candidate | Queued |

---

## 3. Current Work States

Live agent checkpoints and resumption instructions are tracked in [STATE.md](STATE.md).

| ID | Work Item | Phase | Owner | Status | Artifact / Reference | Verification Gate |
| :--- | :--- | :---: | :--- | :---: | :--- | :--- |
| `W1-01` | Repo hygiene & `.gitignore` (`.reference/` excluded) | P0 | `@plan-governor` | **PASS** | [.gitignore](.gitignore) | `git status` clean of `.reference/` (`#43`) |
| `W1-02` | Master control plane (`PLAN.md`, `STATE.md`, `plan/*`, `docs/INDEX.md`, `openspec/*`) | P0–P1 | `@plan-governor` | **PASS** | [PLAN.md](PLAN.md), [STATE.md](STATE.md), [docs/INDEX.md](docs/INDEX.md) | 393/393 repo links & 0 unindexed files verified (`#43`) |
| `W1-03` | Unpack 5 legacy archives into `.reference/` & write 5 audit reports | P0 | `@legacy-auditor` | **PASS** | [docs/research/legacy-audit/INDEX.md](docs/research/legacy-audit/INDEX.md) | Adopt/adapt/reject matrix + stack compat + 3 domain bugs flagged (`#17`, `#43`) |
| `W1-04` | Research skills, Beautiful Rust, OpenSpec, Creusot, Prior Art & DevSecOps | P0 | `@skills-researcher` | **PASS** | [docs/research/skills-and-prior-art/INDEX.md](docs/research/skills-and-prior-art/INDEX.md) | `DEF-SR-01..04` + `:8787` port sync verified (`#26`, `#40`, `#43`) |
| `W1-05` | Formalize HCL Language, Flow DAG, REVM/Forks & Nested Accounting specs | P1 | `@lang-sim-architect` | **PASS** | [01](docs/specs/01-hcl-language.md), [02](docs/specs/02-flow-graph-and-execution.md), [03](docs/specs/03-revm-and-fork-verification.md), [04](docs/specs/04-position-accounting.md) | `DEF-LS-01..06` + 6 live proxy kinds + `E3033`/`E3034` verified (`#30`, `#36`, `#43`) |
| `W1-06` | Formalize Top-50 Protocols, Convex Router, Bridging, eRPC + `contracts/` & `infra/erpc/` | P1 | `@defi-routing-lead` | **PASS** | [05](docs/specs/05-protocols-and-contracts.md), [06](docs/specs/06-convex-routing-and-indexing.md), [07](docs/specs/07-cross-chain-bridging.md), [08](docs/specs/08-erpc-and-data-layer.md), [manifest.toml](contracts/manifest.toml), [erpc.yaml](infra/erpc/erpc.yaml) | 80/80 ABIs, 118/118 TOML==JSON & SHA-256, `DEF-DR-01..03`, 2-of-3 quorum & Calico verified (`#37`, `#43`) |
| `W1-07` | Reverse-engineer PaneloUI & formalize CLI/API, UI Design System & UX Validation | P1 | `@ui-ux-architect` | **PASS** | [09](docs/specs/09-cli-and-api.md), [10](docs/specs/10-ui-ux-design-system.md), [11](docs/specs/11-ux-validation-framework.md) | **Glacier Ledger** Opus 5.5 fused + `DEF-UX-01..03` + `>=92/100` rubric verified (`#33`, `#43`) |
| `W1-08` | Independent verification matrix, cross-spec QA & artifact checks | P1 | `@spec-verifier` | **PASS** | [docs/reviews/phase1-verification.md](docs/reviews/phase1-verification.md) | 0 blockers, 0 majors, 0 rework across all 11 specs, 3 research suites, registry, infra & 393 links (`#43`) |
| `W1-09` | Third-party external reviews (GPT-6.2-sol xhigh technical + Opus 5.5 xhigh UX/UI) | P1 | `@coordinator` | **PASS** | [gpt62-technical-advisory.md](docs/reviews/gpt62-technical-advisory.md), [opus55-ux-personality-brief.md](docs/reviews/opus55-ux-personality-brief.md), [palette-validator.py](docs/reviews/palette-validator.py) | All findings integrated & verified (`#18`, `#27`, `#33`, `#43`) |
| `W1-10` | Deep Solidity & EVM DevSecOps (on-chain SAST/fuzz/formal + off-chain signer/RPC/Minikube STRIDE) | P0–P1 | `@evm-devsecops` | **PASS** | [docs/research/evm-devsecops/INDEX.md](docs/research/evm-devsecops/INDEX.md) | `TM-01`–`TM-23` -> `FC-01`–`FC-10`, compiled `HpmPostConditionGuard.sol`, `DEF-ED-01..02` verified (`#32`, `#41`, `#43`) |
| `W2A-01` | Rust Workspace + `xtask` + `hpm-{kernel,domain,registry,execution-ir,pool-state,rpc}` + member stubs + `criterion` benches | P2 | `@rust-foundation` | **PASS (`#72`)** | [Cargo.toml](Cargo.toml), [xtask/Cargo.toml](xtask/Cargo.toml), `crates/hpm-*` | 40/40 nextest, 0 clippy/doc warnings, 3/3 xtask guards, 0 EVM dups, 11/11 benches |
| `W2A-02` | `HpmPostConditionGuard.sol` + fuzz tests, CI workflows, `.gitleaks.toml`, `.opengrep/rules/`, TLA+ `CrossChainSaga.tla`, `verify-palette.sh`, `bench/run-2vcpu.sh` + `bench/Dockerfile` | P2 | `@sol-devsecops-builder` | **PASS (`#72`)** | [HpmPostConditionGuard.sol](contracts/src/HpmPostConditionGuard.sol), [CrossChainSaga.tla](verification/tla/CrossChainSaga.tla), [ci.yml](.github/workflows/ci.yml), [run-2vcpu.sh](bench/run-2vcpu.sh) | 23/23 Forge tests (0 `vm.prank`), TLC 726,388 states 0 errors, Opengrep 0 findings, palette PASS |
| `W2A-03` | Independent Phase 2 Rust, Solidity, TLA+, simplification, 2-vCPU benchmark & DevSecOps verification gate | P2 | `@rust-verifier` | **FULL PASS (`#96`)** | [docs/reviews/phase2-verification.md](docs/reviews/phase2-verification.md) | 0 blockers/majors/minors; 126/126 nextest, 23/23 Forge, 726k TLC states, 0 Opengrep, 24/24 2-vCPU benches |
| `W2B-01` | `crates/hpm-hcl/` — CST parser w/ multi-block recovery, pure typed Stage-0 evaluator (zero Rhai), `FC-04` (`E3020`/`E3023`), SSA IR & 100-pos Criterion bench | P2 | `@rust-hcl-compiler` | **PASS (`#93`, `#96`)** | [crates/hpm-hcl/Cargo.toml](crates/hpm-hcl/Cargo.toml) | 28/28 nextest, 0 warnings, 100-pos compile+SSA `2.465 ms` (2-vCPU) |
| `W2B-02` | `crates/hpm-flow/` & `crates/hpm-lowering/` — 250+ pos DAG (5 passes, `FC-06`, dual async modes), Weiroll (`FC-03`), Makina (`MediciV1`/`MakinaCoreV2`), Multicall3, RawCalldata & `ExecutionId` (`FC-01`) | P2 | `@rust-flow-lowering` | **PASS (`#87`, `#96`)** | [crates/hpm-flow/Cargo.toml](crates/hpm-flow/Cargo.toml), [crates/hpm-lowering/Cargo.toml](crates/hpm-lowering/Cargo.toml) | 36/36 nextest (21+15), 250-pos 5-pass `1.489 ms`, `ExecutionId` `961.76 ns`, Weiroll `2.323 µs` |
| `W2B-03` | `crates/hpm-sim/` & `crates/hpm-accounting/` — Local REVM 42 Mainnet+Base (`FC-08`), 7 guards (`E5010`/`FC-02`/`FC-10`), Claim Graph (`FC-09`), Dual Valuation & general historical TWR/MWR/lots/CSV | P2 | `@rust-sim-accounting` | **PASS (`#95`, `#96`)** | [crates/hpm-sim/Cargo.toml](crates/hpm-sim/Cargo.toml), [crates/hpm-accounting/Cargo.toml](crates/hpm-accounting/Cargo.toml) | 22/22 nextest (12+10), Mainnet `7.741 µs` / Base `11.306 µs`, 500-pos `2.672 ms`, 0 held-out addresses |
| `W2B-04` | UI Spec Reconciliation & `ui-sdk.dev` Integration (`09`–`11`, `palette-validator.py`, `verify-palette.sh` per Opus 5.5 `#81`) | P2 | `@ui-spec-reconciler` | **PASS (`#82`, `#96`)** | [opus55-ui-review-and-uisdk.md](docs/reviews/opus55-ui-review-and-uisdk.md), [10](docs/specs/10-ui-ux-design-system.md), [11](docs/specs/11-ux-validation-framework.md) | `./scripts/verify-palette.sh` 60/60 sRGB in-gamut, 0 violations, `A..J=100` |
| `W3-01` | Phase 3: eRPC Runtime, Pool Indexer (`hpm-indexer`), Convex Router (`hpm-routing`), Top-50 Adapters (`hpm-protocols`), Bridges (`hpm-bridge`), Signer (`hpm-exec`), Runtime (`hpm-runtime`) & Real-EOA Fork Proofs (`hpm-fork-proofs`) | P3 | *TBD (Phase 3)* | **Next (After PR #2)** | [plan/ROADMAP.md](plan/ROADMAP.md) | Full `M3` exit gates, `<200ms` convex router, Mainnet & Base signed fork proofs (zero `vm.prank`) |

---

## 4. Active Blockers & Risks Register

| ID | Severity | Blocker / Risk | Impact | Owner | Mitigation / Unblock Action | Status |
| :--- | :---: | :--- | :--- | :--- | :--- | :---: |
| `BLK-01` | Medium | Security, linting & verification binaries not yet in local `PATH` (`opengrep`, `gitleaks`, `semgrep`, `trivy`, `oxlint`, `terraform`, `kubeconform`, `creusot`, `erpc`) | Blocks local DevSecOps pre-commit, eRPC runtime, and Creusot execution in Phases 2–5 | `@skills-researcher` / Phase 2 | Reproducible `Brewfile` (`brew 7.0.15` bottled formulas) + `mise.toml` + `flake.nix` + Docker Compose delivered in [DEVSECOPS_AND_TOOLING.md](docs/research/skills-and-prior-art/DEVSECOPS_AND_TOOLING.md) | Mitigated |
| `BLK-02` | Medium | `integrations/hpm-reth-{mainnet,base}` ExEx workspaces are CI-UNVERIFIED & Reth `v2.9.0`/`v2.11.0` switched to `evm2` (while main stack `revm =42.0.1` + `alloy-evm =0.38.0` + `base-common-evm 1.4.2` + `yoke-derive 0.8.4` is qualified per `#17`/`#18`) | Main app unaffected (uses eRPC), but optional Reth ExEx builds require dedicated lockfile/CI validation | `@lang-sim-architect` / Phase 2 | Keep Reth behind `erpc` in main app; isolate `integrations/hpm-reth-*` with separate lockfiles & dedicated CI smoke test | Mitigated |
| `BLK-03` | Medium | Aave v4 mainnet/Base deployment maturity & Makina live contract verification | Tier-1 `contracts/` manifest requires verified ABIs & live RPC codehashes | `@defi-routing-lead` | 118 contracts (incl. live Aave v4 Liquidity Hubs/Spokes & Makina Machine/Caliber/SecurityModule) + 80 ABIs verified via live `cast codehash` on PublicNode RPC in [contracts/manifest.toml](contracts/manifest.toml) (`#31`) | **Resolved** |
| `BLK-04` | Medium | Cross-spec interface drift across 3 parallel spec architects (`01–04`, `05–08`, `09–11`) | Incompatible Rust types, DAG/accounting JSON schemas, or router/bridge traits | `@lang-sim-architect`, `@defi-routing-lead`, `@ui-ux-architect`, `@spec-verifier` | All cross-spec DTOs, `DiagCode`s, crate DAG, CLI flags & `:8787` ports verified consistent with 0 defects (`#43`) | **Resolved** |
| `BLK-05` | Medium | External review gates (GPT-6.2-sol xhigh technical validation & Claude Opus 5.5 xhigh UX/UI review) | Phase 1 cannot close until external critiques are received and remediated | `@coordinator` / `@spec-verifier` | Both GPT-6.2-sol (`#18`) and Claude Opus 5.5 (`#27`) reviews delivered, integrated (`#30`, `#33`, `#36`, `#37`), and verified with 0 blockers/0 majors (`#43`) | **Resolved** |
| `BLK-06` | Low | `paneloui.com` potential anti-bot/rendering constraints during reverse-engineering | Could limit raw DOM extraction for UI design research | `@ui-ux-architect` | Direct HTTP 200 empirical reverse-engineering succeeded cleanly in [10-ui-ux-design-system.md](docs/specs/10-ui-ux-design-system.md) (`#25`) | **Resolved** |

---

## 5. Immediate TODOs (Ordered & Verifiable)

1. **[x]** Create [.gitignore](.gitignore) excluding `.reference/`, `target/`, `node_modules/`, `.next/`, secrets, logs, coverage, and temp directories. (`@plan-governor`)
2. **[x]** Publish initial indexed control plane (`PLAN.md`, `STATE.md`, `docs/INDEX.md`, `plan/*`, `openspec/*`) with zero broken links. (`@plan-governor`)
3. **[x]** Unpack all 5 legacy archives into `.reference/` and notify `@lang-sim-architect` and `@defi-routing-lead`. (`@legacy-auditor` — `#9`)
4. **[x]** Complete legacy audit reports ([docs/research/legacy-audit/INDEX.md](docs/research/legacy-audit/INDEX.md) — `#17`) and skills/standards/DevSecOps research ([docs/research/skills-and-prior-art/INDEX.md](docs/research/skills-and-prior-art/INDEX.md) — `#21`). (`@legacy-auditor`, `@skills-researcher`)
5. **[x]** Lock shared cross-spec contracts: `hpm-*` crates, HCL IR <-> Flow DAG <-> Pool Index/Convex Router <-> Cross-Chain Bridge <-> Dual Valuation JSON Schema. (`@lang-sim-architect`, `@defi-routing-lead`, `@ui-ux-architect` — `#10`, `#11`, `#13`, `#14`, `#16`)
6. **[x]** Complete all 11 formal specs (`docs/specs/01`–`11`), Tier-1 verified ABIs + 118-contract manifest ([contracts/manifest.toml](contracts/manifest.toml)), and RPC-only [infra/erpc/erpc.yaml](infra/erpc/erpc.yaml) (`#23`, `#25`, `#30`, `#31`, `#33`, `#36`, `#37`). (`@lang-sim-architect`, `@defi-routing-lead`, `@ui-ux-architect`)
7. **[x]** Update `PLAN.md`, `STATE.md`, `docs/INDEX.md`, `plan/*`, and `openspec/*` with verified relative links to every landed file (393/393 repo links & 0 unindexed files verified; `M0`/`M1` sealed — `#43`). (`@plan-governor`)
8. **[x]** Run GPT-6.2-sol (xhigh) technical validation (`#18`) & Claude Opus 5.5 (xhigh) UX/UI review (`#27`), resolve every critical defect, and obtain `@spec-verifier` zero-defect **`APPROVED`** sign-off (`#43`, `#46`) in [docs/reviews/phase1-verification.md](docs/reviews/phase1-verification.md). (`@coordinator`, `@spec-verifier`, spec owners)
9. **[x]** Open, review (unanimous swarm LGTM), and merge cohesive PR #1 (`https://github.com/somehowchris/hcl-position-manager/pull/1`, `073bdda`, tagged `v0.1.0-specs`) into `main`, and cut Phase 2 branch `feat/phase2-rust-core-engine`. (`@coordinator` — `#59`)
10. **[x]** Complete Phase 2 Wave 2A Rust foundation ([Cargo.toml](Cargo.toml), `xtask`, `hpm-{kernel,domain,registry,execution-ir,pool-state,rpc}`, stubs, 11 Criterion benches) passing `clippy`, `nextest` (40/40), `xtask` guards & `cargo tree -d`. (`@rust-foundation` — `#71`, `#72`)
11. **[x]** Complete Phase 2 Wave 2A Solidity guard ([HpmPostConditionGuard.sol](contracts/src/HpmPostConditionGuard.sol), 23/23 Forge fuzz tests zero `vm.prank`), DevSecOps CI/rules (Opengrep 0 findings), TLA+ [CrossChainSaga.tla](verification/tla/CrossChainSaga.tla) (TLC 726,388 distinct states, 0 errors), [verify-palette.sh](scripts/verify-palette.sh), and [bench/run-2vcpu.sh](bench/run-2vcpu.sh). (`@sol-devsecops-builder` — `#70`, `#72`)
12. **[x]** Obtain `@rust-verifier` Wave 2A sign-off (`[wave2a-pass]` in [docs/reviews/phase2-verification.md](docs/reviews/phase2-verification.md) — `#72`), index Wave 2A artifacts, and cut clean Wave 2A Conventional Commits on `feat/phase2-rust-core-engine`. (`@rust-verifier`, `@plan-governor`)
13. **[x]** Complete & verify Phase 2 Wave 2B (`hpm-hcl`, `hpm-flow`/`hpm-lowering`, `hpm-sim`/`hpm-accounting`, Opus 5.5/`ui-sdk.dev` UI spec reconciliation — **126/126 nextest**, **24/24 2-vCPU benches**, **0 Opengrep findings**, **0 blockers/majors/minors** `#96`), commit & push `feat/phase2-rust-core-engine` to `origin`. (`@rust-hcl-compiler`, `@rust-flow-lowering`, `@rust-sim-accounting`, `@ui-spec-reconciler`, `@rust-verifier`, `@plan-governor`)
14. **[ ]** Complete **GPT-6.2-sol (`xhigh`)** Phase 2 code red-team (`#97`), patch any Blocker/Major findings, open/swarm-review (unanimous LGTM w/ Mermaid diagrams, pros/cons & 2-vCPU benchmark table per `#60`), merge cohesive **PR #2** (`feat/phase2-rust-core-engine` -> `main`), seal `M2` Achieved, and kick off **Phase 3 (`M3`)**. (`@coordinator`, Phase 2 team, `@rust-verifier`, `@plan-governor`)

---

## 6. Prioritized Backlog Summary

Full item specifications, target crates, and acceptance criteria live in [plan/BACKLOG.md](plan/BACKLOG.md).

- **P0 — Foundation & Safety Kernel (Phases 0–2):** Legacy audit & crate version qualification; strict Rust workspace + Clippy lint constitution; HCL parser, contract registry loader (ABI/bytes/codehash), static typechecker with `miette` diagnostics; Terraform-like Flow DAG planner (pooling, netting, race elimination); local REVM simulation engine; recursive nested position dual-valuation accounting engine; scam/drain invariant guardrails.
- **P1 — DeFi Execution, Routing & Real-Fork Proofs (Phase 3):** RPC-only `erpc` cluster (`erpc.yaml` + Docker Compose); CSR/SoA/`rkyv`/`redb` onchain pool indexer; Angeris CFMM gas-aware convex multi-hop swap router; Weiroll, Makina merkle-guarded, Multicall3 & raw calldata emitters; 11 Tier-1 mandatory protocols (WETH, Aerodrome, Velodrome, Aave v2/v3/v4, Moonwell, Beefy, Pendle, Spectra, Makina, Uniswap v2/v3/v4) + Top-50 protocol catalog; cross-chain bridging (Across v3, CCTP v2, Stargate v2, CCIP, Relay, SuperchainERC20) with `parallel_pre_async` (default) & `sequential_source_first` modes; Foundry ephemeral Mainnet & Base real-EOA fork proofs (zero `vm.prank`).
- **P2 — Interfaces, Design System & Visual QA (Phase 4):** Interactive `clap` CLI (`init`/`check`/`index`/`plan`/`simulate`/`diff`/`execute`/`status`/`analyze`) with pre-execution safety screen & ASCII DAG; Axum + `utoipa` OpenAPI 3.1 SSE/WS server; Next.js workspace (Swisscom/Anthropic/Apple/PaneloUI/Shadcn/DaisyUI/SBB Lyne/Carbon/Bencho/Geist/AffectUI synthesis — pastel + neon light blue core); interactive Flow DAG, Sankey dual-valuation comparator, nested position tree, 100s-position virtualized fleet view, HCL editor with inline `miette` diagnostics; full i18n (ICU/RTL) & WCAG 2.2 AA/AAA + CVD color-blind themes.
- **P3 — Formal Verification, DevSecOps & Benchmarks (Phase 5):** Creusot Pearlite/Why3 proofs for fixed-point conservation, nested accounting aggregation, DAG acyclicity/netting soundness, slippage guard bounds; full DevSecOps CI (`opengrep`, `gitleaks`, `semgrep`, `trivy`, `oxlint`, `cargo-deny`, `cargo-audit`, `terraform`, `kubeconform`, `codecov`); convex router benchmark suite vs 1inch; automated UX validation pipeline (`lintapple`, axe-core, APCA/CVD, Chrome DevTools MCP + Playwright/CUA, CLS=0).

---

## 7. Non-Negotiable Quality Gates & Engineering Guards

Every phase exit and pull request MUST satisfy all applicable guards below:

### Rust Systems Engineering Guards
- [ ] **First-Party Zero `dyn`:** No `dyn Trait` object dispatch in any first-party `hpm-*` crate or public interface (enforced via Clippy + `xtask no-dyn`; internal `dyn` in selected third-party deps like `miette::Report` explicitly bounded and never leaked across our interfaces).
- [ ] **Pure Typed HCL Evaluator (No Rhai in Executable Plans):** Executable plans MUST compile via our pure typed HCL evaluator (Rhai's `Dynamic` uses `Box<Box<dyn Variant>>`; any optional tooling Rhai is strictly isolated off-path and re-validated by the typed compiler).
- [ ] **Minimal `Box` & Allocations:** No unnecessary heap boxing; use arenas, small `Copy` IDs, slices, CSR/SoA buffers, and `Cow`.
- [ ] **Minimal `clone` / `Copy` / `to_owned`:** Borrow via lifetimes/slices by default; justify any explicit clone in hot paths.
- [ ] **Zero Panics / Unwraps / Expects:** Workspace Clippy denies `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `indexing_slicing`, `unreachable` in library and binary targets. Never copy the 3 legacy `hcl-parser-inline/crates/domain` bugs flagged in `#17`.
- [ ] **No Backwards-Compatibility Shims:** Clean semver evolution; refactor directly rather than accumulating legacy wrappers.

### Onchain Data, Simulation & Fork Proof Guards
- [ ] **Lower-Before-REVM-Before-Approval Execution Invariant (`ADR-016`):** Concrete backend lowering (`hpm-lowering`) MUST occur before REVM simulation and user approval; `hpm-exec` MUST verify byte-identity against the approved `ExecutionId` before signing.
- [ ] **Strict RPC-Only Runtime Data:** All onchain state (reserves, ticks, balances, storage, logs, bytecode hashes) comes exclusively via `erpc` (initial free public RPCs like PublicNode, swappable for self-hosted nodes). Zero DefiLlama/Subgraph/Dune/Etherscan runtime dependencies.
- [ ] **Local REVM Simulation Only:** Every execution plan — including optional CLI external swap API quotes (e.g. 1inch) — is simulated 100% locally in `revm` (never Tenderly or external sim APIs), including Safe `ExecutionFromModuleFailure` log verification.
- [ ] **No `vm.prank` / Impersonation on Fork Proofs:** Foundry ephemeral Ethereum Mainnet & Base end-to-end proofs fund a real local EOA account via signed transfers/wraps/swaps/Lido stake and broadcast real signed transactions (`eth_sendRawTransaction`) through `hpm-exec` — zero `vm.prank` and zero storage-slot cheating on production proofs.
- [ ] **Explicit Async Boundary Approval & Durable Bridge Saga:** Every cross-chain post-async leg re-simulates fresh state in REVM, lowers fresh concrete bytes, and requires explicit user confirmation before broadcast; settlement proceeds are reserved at most once (TLA+/TLC verified).

### Verification, Security & UX Guards
- [ ] **Formal Verification:** Critical pure-Rust math, accounting, netting, and guard invariants verified in **Creusot** (`creusot.rs`).
- [ ] **Independent External Reviews:** Technical architecture validated by **GPT-6.2-sol (xhigh)**; UX/UI personality and visual design reviewed by **Claude Opus 5.5 (xhigh)**.
- [ ] **DevSecOps Scanner Suite:** `opengrep`, `gitleaks`, `semgrep`, `trivy`, `oxlint`, `cargo-deny`, `cargo-audit`, `terraform`, `kubeconform`, `codecov`, `cargo-nextest`, `clippy` pedantic/restriction green.
- [ ] **Local Minikube Full-Stack Deployment Gate:** Full stack (`erpc`, DBs/PVCs, OTEL, `hpm-api`, background indexer/router, Next.js UI, ephemeral Anvil smoke job) validated via `kubeconform` + `trivy config` and passing end-to-end on local Minikube.
- [ ] **Measurable UX Validation Framework:** `lintapple`, `oxlint`, `docs/reviews/palette-validator.py` (sRGB/Display-P3 + WCAG 2.2 AA/AAA + APCA + Machado 2009 protanopia/deuteranopia/tritanopia), ICU i18n, Chrome DevTools MCP + Playwright/CUA multi-viewport verification (`CLS=0`, zero console errors).
- [ ] **Repository & Index Hygiene:** `.reference/` gitignored and untracked; 100% of links in [PLAN.md](PLAN.md), [STATE.md](STATE.md), and [docs/INDEX.md](docs/INDEX.md) verified against disk.

---

## 8. Held-Out Historical Analytics Validation Gate (Strict Anti-Overfitting)

The following three real onchain EVM addresses are designated as **held-out end-to-end validation & benchmark references** for the **Historical Analytics Dashboard** (`hpm analyze --address <addr> --from <ts/block> --to <ts/block>` and Web UI) to enable direct comparison against external analytics tooling:

1. `0x28e05904f9508eada06207dab8841420e6aa6e45`
2. `0xa7c03283e48e1bcd70f7c648ea8781fe0f343ae4`
3. `0x583fd6d3006cb29031b728c7737eefd7d1cde2e9`

### Non-Negotiable Anti-Overfitting / Zero-Hardcoding Rules
- [ ] **Zero Hardcoding / Zero Special-Casing:** NEVER hardcode, special-case, branch on, or pre-bake static answers, protocol lists, or cached fixtures for these three addresses in any crate, query, adapter, or UI code.
- [ ] **100% General Discovery & Accounting:** Every position discovery, historical block/checkpoint reconstruction, cashflow-adjusted PnL (TWR/MWR/cost-basis), per-layer yield/incentive/fee attribution, and historical Dual Valuation (onchain mark vs realizable swap unwind) path MUST operate identically for *any* arbitrary EVM address.
- [ ] **Strict RPC-Only Historical Reconstruction:** All historical `eth_call` (archive tier) and chunked `eth_getLogs` reads MUST flow strictly through `erpc` (with immutable checkpoint persistence in `redb`/`rkyv`).
- [ ] **External Reconciliation Export:** CLI and UI MUST export reproducible CSV/JSON historical attribution series for side-by-side accuracy and latency comparison against external analytics tools (tracked under `M4` / `M5` in [plan/MILESTONES.md](plan/MILESTONES.md)).

---

## 9. Local Minikube Full-Stack Deployment Test Gate

Final end-to-end deployment tests MUST run locally on **Minikube** (`minikube v1.37.0` + `helm v3.19.4` + `docker 29.8.2` pre-installed on host) hosting the complete production topology:

- **`erpc` Gateway:** RPC-only routing over free public RPCs (PublicNode etc.) with ConfigMap-driven swap-in for private/self-hosted Reth nodes + optional shared cache backend.
- **Databases & Persistent Storage:** StatefulSet/PVCs for immutable `redb`/`rkyv` snapshots & historical checkpoints (plus PostgreSQL/Timescale or Redis shared cache where specified).
- **Observability Stack:** OpenTelemetry collector (`tracing` + `otel`) scraping `/metrics` and traces.
- **Rust Backend Services:** `hpm-api` (Axum + `utoipa`, `/healthz`, `/readyz`, `/metrics`) and background pool indexer / convex router workers.
- **Next.js Web UI:** Runtime-configurable API base URL supporting Minikube Ingress and `port-forward`.
- **Ephemeral Anvil Fork Sidecar / Smoke Job:** Automated real-EOA integration smoke verification (zero `vm.prank`).

### Mandatory Minikube Gate Checks
- [ ] All Kubernetes/Helm/Terraform manifests (`infra/k8s/`, `infra/helm/`, `infra/terraform/`) pass `kubeconform` schema validation and `trivy config` security checks with zero high/critical findings.
- [ ] Local Minikube boots with `--cni=calico` enforcing default-deny `NetworkPolicy` (RPC-only egress kernel-enforced so only `erpc` reaches upstream RPCs), PodSecurity `restricted`, UID `65532`, read-only rootfs, and isolated `hpm-signer` namespace (per [OFFCHAIN_EVM_DEVSECOPS.md](docs/research/evm-devsecops/OFFCHAIN_EVM_DEVSECOPS.md)).
- [ ] Full Helm chart deploys cleanly to local Minikube with all pods reaching `Ready` via `/healthz` & `/readyz` probes (`hpm-api:8787`).
- [ ] End-to-end smoke suite executes against the Minikube-hosted stack (eRPC -> Indexer/Router -> `hpm-api` -> Next.js UI + OTEL trace capture) and passes cleanly (tracked under `M5-K8S` in [plan/MILESTONES.md](plan/MILESTONES.md)).

---

## 10. Ten Mandatory Acceptance Failure Cases (GPT-6.2-sol Advisory)

Adopted verbatim from Section 6 of [docs/reviews/gpt62-technical-advisory.md](docs/reviews/gpt62-technical-advisory.md) (`#18`) and required in the automated acceptance suite across Phases 2–5 (tracked in [plan/MILESTONES.md](plan/MILESTONES.md) and [docs/reviews/phase1-verification.md](docs/reviews/phase1-verification.md)):

| Case ID | Failure Scenario | Mandatory System Behavior |
| :---: | :--- | :--- |
| **`FC-01`** | **Different bytes after approval** | A late backend rewrite alters spender, native value, or recipient -> `ExecutionId` mismatch MUST abort submission in `hpm-exec`. |
| **`FC-02`** | **Proxy upgrade between quote and inclusion** | Unchanged proxy address with mutated implementation slot -> MUST enforce deployment-identity policy or fail closed. |
| **`FC-03`** | **Permissive raw calldata** | Backend fed an approved call shape whose effective calldata (e.g., Enso Weiroll raw-data mode) falls outside policy -> MUST reject before signing. |
| **`FC-04`** | **Valid ABI value with wrong economic unit** | Base WETH, wrapped shares, or Slipstream CL NFT liquidity amount passed into Mainnet WETH or fungible-share slot -> MUST emit static type or adapter error. |
| **`FC-05`** | **Split route quotes its own liquidity twice** | Two paths share a pool with tick crossing and integer remainder -> MUST assert exact aggregate spend and delivered output (never double-quote initial reserves). |
| **`FC-06`** | **Balanced net flow changes user claims** | Two positions have opposing flows with distinct share minima or reward checkpoint -> MUST require separate execution or a verified rewrite witness preserving both. |
| **`FC-07`** | **Bridge event observed twice or disappears in reorg** | Crash after broadcast + out-of-order replay -> MUST prove destination credit is reserved at most once (durable saga / TLA+ safety). |
| **`FC-08`** | **Base simulation executes wrong rules** | Signed Base fork receipt vs local REVM on chain-specific fee or precompile -> MUST match Base rules or fail with explicit unsupported-fork error. |
| **`FC-09`** | **Nested claim counted twice** | One pledged receipt appears in two valuation branches with exit capacity smaller than displayed position -> MUST deduplicate via claim graph and bound realizable unwind. |
| **`FC-10`** | **Simulator succeeds while transaction fails policy onchain** | Pool/lending state shifts between approval and inclusion -> MUST enforce meaningful onchain min-output / max-input / deadline / debt / health guard with expected revert gas cost. |

---

## 11. Continuous Git Versioning & Cohesive GitHub PR Standard

Authorized on `origin` (`https://github.com/somehowchris/hcl-position-manager.git`) per `#44`, `#45`, and `#60` (enforced by [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md)):

### Git & Merge Discipline
- **Sole Main-Workspace Commit Steward:** `@plan-governor` owns commits on the main workspace to eliminate `.git/index.lock` races, cutting commits strictly after independent verifier wave sign-off. Future parallel coding workers in `workspace:"share"` commit cleanly on feature branches and merge into `main`.
- **Pre-Commit Hygiene Gate:** Before EVERY commit, verify `git status --ignored=matching` shows `.reference/` strictly ignored, zero `.env`/keys/secrets staged, and 0 broken links across control-plane docs.
- **Logical Conventional Commits:** Commit cohesive milestone slices (`chore(repo):`, `docs(research):`, `feat(contracts,infra):`, `docs(specs,reviews):`, `docs(plan):`, `feat(<crate>):`, etc.) and tag milestone seals (`v0.1.0-specs`, etc.).
- **Cohesive Milestone PRs (No Micro-PR Sprawl):** Bundle work into one cohesive PR per major milestone or vertical subsystem (PR #1 `073bdda` merged; PR #2 on `feat/phase2-rust-core-engine` active).
- **Swarm Review & Unanimous-LGTM Merge:** `@coordinator` creates, links, and merges PRs. Every PR receives swarm peer review (and CI checks); merge to `main` proceeds once there are zero unresolved comments/blockers and unanimous **LGTM** from all participating reviewers.

### Five Permanent Engineering & PR Body Standards (Mandatory from PR #2 Onward — `#60`)
1. **Real Before & After Pictures for Visual Changes:** Present real rendered before/after screenshots directly in the PR body captured via Playwright / Chrome DevTools MCP against the live UI — NEVER pasted code, NEVER faked, NEVER polluting production source code.
2. **Flow Diagrams & State Machine Presentations for Methodological Changes:** Include clear Mermaid flowcharts (`flowchart`) and state machines (`stateDiagram-v2`) documenting control flow, data flow, and edge/error transitions directly in the PR body.
3. **Transparent Pros & Cons + Radical Simplification:** Explicitly reason pros & cons for architectural/methodological choices, and aggressively simplify everything that can be simplified (cut gratuitous indirection, traits, allocations, and ceremony).
4. **Maximum Performance:** Engineer hot paths for peak throughput & minimal latency/allocations (static enum dispatch, SoA/CSR/arena layouts, stack buffers, borrowed slices, zero unnecessary clones/locks).
5. **Comparable 2 vCPU Spec Benchmarks for Critical Business Logic Changes:** Run reproducible **2 vCPU-pinned** (`./bench/run-2vcpu.sh` via `docker --cpus=2` / `taskset -c 0,1`) `criterion` benchmarks for all critical business logic (kernel math/rewrites, HCL compile, DAG optimization, lowering, pool state/indexing, convex routing, REVM simulation, accounting) and include comparable before/after Markdown tables in the PR body.
