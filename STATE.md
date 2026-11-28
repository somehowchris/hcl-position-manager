# HCL Position Manager — Live Operational State & Resumption Ledger

> **Master Plan:** [PLAN.md](PLAN.md) | **Docs Index:** [docs/INDEX.md](docs/INDEX.md) | **Open Questions:** [plan/OPEN_QUESTIONS.md](plan/OPEN_QUESTIONS.md)
> **Last Updated:** `2026-11-28 16:22 UTC` | **Last Processed Board Seq:** `#46` | **Current Wave:** Wave 1 Complete (`M0` & `M1` Achieved, `APPROVED` — Opening PR #1 -> Phase 2 Rust Core Kickoff)

This file is the live operational ledger for multi-agent execution. Any agent or future human session can read this file + [PLAN.md](PLAN.md) to immediately understand who owns what, where every workstream left off, what decisions are locked, and what handoff comes next.

---

## 1. Environment & Workspace Snapshot

| Field | Current Value |
| :--- | :--- |
| **Repository Root** | `/vol/md1/hcl-position-manager` |
| **Git Remote (`origin`)** | `https://github.com/somehowchris/hcl-position-manager.git` |
| **Git Branch & Release Tag** | `main` (`98309af`) -> cohesive PR #1 branch `feat/phase1-specs-and-contracts` (`96d030f`, `aef30fc`, `ac18dfd`, + seal commit tagged `v0.1.0-specs`) |
| **Git Versioning Policy** | Continuous Conventional Commits (`@plan-governor` sole main-workspace commit steward); cohesive milestone PRs merged by `@coordinator` on unanimous swarm LGTM + CI (`#44`, `#45`) |
| **`.gitignore` Guard** | Active ([.gitignore](.gitignore)) — `.reference/` excluded from version control |
| **Installed Host Toolchain** | `rustc 1.100`, `cargo-nextest`, `forge`/`anvil`/`cast` `1.10`, `node 24`, `docker 29.8.2`, `minikube v1.37.0`, `helm v3.19.4`, `python 3.14`, `uv`, `gh` |
| **Pending Tool Installations** | `opengrep`, `gitleaks`, `semgrep`, `trivy`, `oxlint`, `terraform`, `kubeconform`, `creusot`, `erpc` (blueprint owned by `@skills-researcher` & `@defi-routing-lead`) |

---

## 2. Active Agents & Exclusive Ownership Matrix

> **Concurrency Rule:** Two agents MUST NEVER edit the same file. Ownership boundaries below are strictly enforced.

| Agent | Exclusive Owned Paths | Current Assignment | Status | Last Board Seq | Updated (UTC) |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `coordinator` | Swarm orchestration, final git commits, external model reviews (GPT-6.2-sol xhigh & Opus 5.5 xhigh) | Delivered GPT-6.2-sol (`#18`) & Opus 5.5 (`#27`); ready to commit Phase 0–1 baseline & launch Phase 2 | Active | `#34` | 2026-11-28 16:08 |
| `legacy-auditor` | `.reference/` (gitignored unpack), `docs/research/legacy-audit/` | Unpacked 5 archives & published all 5 technical audit reports (`#17`) | **PASS (`#43`)** | `#17` | 2026-11-28 15:51 |
| `skills-researcher` | `docs/research/skills-and-prior-art/` | Published 5 research/standards/DevSecOps docs; patched `DEF-SR-01..04` (`#26`) & `:8787` port sync (`#40`) | **PASS (`#43`)** | `#40` | 2026-11-28 16:12 |
| `evm-devsecops` | `docs/research/evm-devsecops/` | Published 4 Solidity/EVM DevSecOps & STRIDE reports (`#32`); synced `:8787` (`#38`) & patched `DEF-ED-01..02` (`#41`) | **PASS (`#43`)** | `#41` | 2026-11-28 16:13 |
| `lang-sim-architect` | `docs/specs/01-hcl-language.md`, `02-flow-graph-and-execution.md`, `03-revm-and-fork-verification.md`, `04-position-accounting.md` | Published specs `01`–`04` (`#23`), patched `DEF-LS-01..06` (`#30`) & expanded to 6 live proxy kinds + `E3033`/`E3034` (`#36`) | **PASS (`#43`)** | `#36` | 2026-11-28 16:09 |
| `defi-routing-lead` | `docs/specs/05-protocols-and-contracts.md`, `06-convex-routing-and-indexing.md`, `07-cross-chain-bridging.md`, `08-erpc-and-data-layer.md`, `contracts/`, `infra/erpc/` | Published specs `05`–`08`, 118 live contracts (80 ABIs) & 15-RPC `infra/erpc/` (`#31`); patched `DEF-DR-01..03`, 2-of-3 quorum & Calico (`#37`) | **PASS (`#43`)** | `#37` | 2026-11-28 16:10 |
| `ui-ux-architect` | `docs/specs/09-cli-and-api.md`, `10-ui-ux-design-system.md`, `11-ux-validation-framework.md` | Published specs `09`–`11` (`#25`), fused Opus 5.5 **Glacier Ledger** + patched `DEF-UX-01..03` (`#33`) | **PASS (`#43`)** | `#33` | 2026-11-28 16:07 |
| `plan-governor` | `PLAN.md`, `STATE.md`, `.gitignore`, `docs/INDEX.md`, `plan/*`, `openspec/*` | Indexed 100% of Wave 1 files (0 unindexed, 0 broken links) & sealed `M0`/`M1` Achieved across control plane (`#42`, `#43`) | **PASS (Sealed)** | `#43` | 2026-11-28 16:19 |
| `spec-verifier` | `docs/reviews/phase1-verification.md` (read-only on all other files) | Finalized `docs/reviews/phase1-verification.md` as **`APPROVED`** (0 blockers / 0 majors, 393/393 links, 80 ABIs, 118 contracts, valid `erpc.yaml`) (`#43`, `#46`) | **APPROVED (`#46`)** | `#46` | 2026-11-28 16:19 |
| `monitor` | None (stall detector only) | Watching swarm health; intervenes only on stall | Standby | `#8` | 2026-11-28 15:41 |

---

## 3. Execution Checkpoints & Where Things Left Off

Structured resumption snapshots so any agent or fresh conversation can pick up cleanly without re-discovering context:

### `CP-01` — Control Plane, Repo Hygiene & OpenSpec Scaffolding (`@plan-governor`)
- **Status:** **PASS (`#43`).**
- **Completed:** Created [.gitignore](.gitignore), [PLAN.md](PLAN.md), [STATE.md](STATE.md), [docs/INDEX.md](docs/INDEX.md), planning suite (`plan/{ROADMAP,MILESTONES,ARCHITECTURE_OVERVIEW,BACKLOG,OPEN_QUESTIONS}.md`), and OpenSpec governance (`openspec/{config.yaml,project.md,specs/INDEX.md,changes/README.md}`); resolved execution-contract contradiction (`#18`), embedded `FC-01`–`FC-10`, registered Held-Out Historical Analytics (`#14`) & Minikube (`#15`) gates, indexed 49/49 non-ABI repo files with 0 broken links, and sealed `M0`/`M1` Achieved.
- **Exact Next Step (Phase 2):** Track Phase 2 Rust Core crate milestones (`W2-01`, `M2`) as workspace implementation begins.

### `CP-02` — Legacy Archive Unpack & Technical Audit (`@legacy-auditor`)
- **Status:** **PASS (`#17`, `#43`).**
- **Completed:** Unpacked all 5 archives into gitignored `.reference/` (`#9`); published all 5 audit docs ([INDEX.md](docs/research/legacy-audit/INDEX.md), [hcl-parser-audit.md](docs/research/legacy-audit/hcl-parser-audit.md), [scripts-registry-audit.md](docs/research/legacy-audit/scripts-registry-audit.md), [curve-watcher-audit.md](docs/research/legacy-audit/curve-watcher-audit.md), [convex-opt-audit.md](docs/research/legacy-audit/convex-opt-audit.md)).
- **Key Hazards Logged for Phase 2:** NEVER copy 3 production bugs in `.reference/hcl-parser-inline/crates/domain` (`Known::and_then`, `SourceFile::line_col`, `DepGraph`, plus `F6`/`F18`); enforce `gitleaks` from Day 1; `compat/reth-family` remains CI-UNVERIFIED.

### `CP-03` — Skills, Rust Standards, Prior Art & DevSecOps Research (`@skills-researcher`)
- **Status:** **PASS (`#21`, `#26`, `#40`, `#43`).**
- **Completed:** Published all 5 research docs ([INDEX.md](docs/research/skills-and-prior-art/INDEX.md), [SKILLS_SYNTHESIS.md](docs/research/skills-and-prior-art/SKILLS_SYNTHESIS.md), [RUST_STANDARDS.md](docs/research/skills-and-prior-art/RUST_STANDARDS.md), [PRIOR_ART_REVIEW.md](docs/research/skills-and-prior-art/PRIOR_ART_REVIEW.md), [DEVSECOPS_AND_TOOLING.md](docs/research/skills-and-prior-art/DEVSECOPS_AND_TOOLING.md)); patched `DEF-SR-01..04` (SHA-256 + Sigstore cosign verify, held-out address Opengrep ban) and `:8787` port sync.

### `CP-04` — Core Language, Flow Graph, REVM Simulation & Accounting Specs (`@lang-sim-architect`)
- **Status:** **PASS (`#23`, `#30`, `#36`, `#43`).**
- **Completed:** Published specs [01-hcl-language.md](docs/specs/01-hcl-language.md), [02-flow-graph-and-execution.md](docs/specs/02-flow-graph-and-execution.md), [03-revm-and-fork-verification.md](docs/specs/03-revm-and-fork-verification.md), [04-position-accounting.md](docs/specs/04-position-accounting.md); patched `DEF-LS-01..06` and reconciled all 6 live proxy kinds across 38/118 contracts + `E3033`/`E3034`.

### `CP-05` — Top-50 Protocols, Verified Registry, Convex Router, Bridging & eRPC (`@defi-routing-lead`)
- **Status:** **PASS (`#31`, `#37`, `#43`).**
- **Completed:** Published specs [05](docs/specs/05-protocols-and-contracts.md), [06](docs/specs/06-convex-routing-and-indexing.md), [07](docs/specs/07-cross-chain-bridging.md), [08](docs/specs/08-erpc-and-data-layer.md), 118 live `cast codehash` contracts + 80 verified ABIs (`contracts/`), and 15-RPC `infra/erpc/`; patched `DEF-DR-01..03`, `eth_getCode` 1s TTL, 2-of-3 fail-closed `consensus` quorum across 4 chains, and `--cni=calico` NetworkPolicy.

### `CP-06` — CLI, API, Design System & UX Validation Framework (`@ui-ux-architect`)
- **Status:** **PASS (`#25`, `#33`, `#43`).**
- **Completed:** Published specs [09-cli-and-api.md](docs/specs/09-cli-and-api.md), [10-ui-ux-design-system.md](docs/specs/10-ui-ux-design-system.md), [11-ux-validation-framework.md](docs/specs/11-ux-validation-framework.md) (1,244 lines), fused Claude Opus 5.5 **Glacier Ledger** visual identity + `palette-validator.py` CI gate + 9-category 100-pt rubric (`>=92/100`), and resolved `DEF-UX-01..03`.

### `CP-07` — Independent Specification Verification & External Reviews (`@spec-verifier` & `@coordinator`)
- **Status:** **APPROVED (`#43`, `#46`).**
- **Completed:** Integrated GPT-6.2-sol (`#18`) & Claude Opus 5.5 (`#27`) external reviews; finalized [docs/reviews/phase1-verification.md](docs/reviews/phase1-verification.md) as **`APPROVED`** with 0 blockers, 0 majors, 0 rework across all 11 specs, 3 research suites, 393/393 repo links, 0 unindexed files, 80/80 ABI JSONs, 118/118 TOML==JSON & SHA-256 matches, valid `erpc.yaml`, 0 Rust code hygiene hits, and `.reference/` gitignored.

### `CP-08` — Deep Solidity & EVM DevSecOps Security Research (`@evm-devsecops`)
- **Status:** **PASS (`#32`, `#38`, `#41`, `#43`).**
- **Completed:** Published all 4 security reports ([INDEX.md](docs/research/evm-devsecops/INDEX.md), [ONCHAIN_SOL_EVM_SECURITY.md](docs/research/evm-devsecops/ONCHAIN_SOL_EVM_SECURITY.md), [OFFCHAIN_EVM_DEVSECOPS.md](docs/research/evm-devsecops/OFFCHAIN_EVM_DEVSECOPS.md), [THREAT_MODEL_AND_CI_GATES.md](docs/research/evm-devsecops/THREAT_MODEL_AND_CI_GATES.md)), compiled `HpmPostConditionGuard.sol`, synced `:8787`, and patched `DEF-ED-01..02`.

---

## 4. Recent Decisions Log (ADRs)

| ADR ID | Date | Decision | Rationale | Status |
| :--- | :---: | :--- | :--- | :---: |
| `ADR-001` | 2026-11-28 | **Strict RPC-Only Runtime Data via `erpc`** | Eliminates proprietary API lock-in (DefiLlama/Subgraph/Dune/Etherscan), guarantees deterministic onchain state, starts on free public RPCs (PublicNode etc.), and swaps cleanly to self-hosted Reth nodes. | Accepted |
| `ADR-002` | 2026-11-28 | **Zero-`dyn`, Minimal-`Box`/Clone, Zero-Panic Rust Core** | Maximizes static optimization, predictable latency (`<50-200ms` routing), memory safety, and Creusot formal-verifiability across financial execution paths. | Accepted |
| `ADR-003` | 2026-11-28 | **Local REVM Simulation + Real-EOA Ephemeral Forks (No `vm.prank`)** | Prevents false-positive proofs masked by account impersonation; proves exact compiled calldata/Weiroll/Multicall signatures execute identically to production Mainnet & Base. | Accepted |
| `ADR-004` | 2026-11-28 | **Dual Position Valuation (Onchain Mark vs Realizable Swap)** | Exposes exact spread between accounting worth and executable liquidation value, acting as both exit-friction telemetry and an automated scam/drain detector. | Accepted |
| `ADR-005` | 2026-11-28 | **Dual Cross-Chain Async Execution Modes (`parallel_pre_async` default + `sequential_source_first`)** | Minimizes latency when destination pre-async legs are independent while preserving full safety via fresh REVM re-simulation and explicit user confirmation at every async boundary. | Accepted |
| `ADR-006` | 2026-11-28 | **OpenSpec v2 (`openspec/config.yaml`) + Legacy-Compatible `openspec/project.md`** | Aligns with upstream `Fission-AI/OpenSpec` schema-driven config while preserving explicit human-readable `project.md` constitution. | Accepted |
| `ADR-007` | 2026-11-28 | **Gitignored `.reference/` Audit Boundary** | Keeps legacy archives locally inspectable without polluting git history or accidentally importing rejected code into new crates. | Accepted |
| `ADR-008` | 2026-11-28 | **Original Swiss-Abstract Pastel + Neon Light Blue UI System** | Synthesizes precision and legibility across financial DAGs and 100s of positions with built-in WCAG 2.2 AA/AAA, CVD color-blind modes, and ICU i18n. | Accepted |
| `ADR-009` | 2026-11-28 | **Canonical `hpm-*` Workspace Topology, Signer Isolation & Separate Reth ExEx Workspaces (`#13`, `#14`)** | Enforces Edition 2024 / Resolver 3, pins `revm =42.0.1` + `alloy-evm =0.38.0` + `base-common-evm 1.4.2`, isolates signing keys exclusively in `hpm-exec` (guarded by `xtask`), and avoids `reth-mdbx-sys` link collisions via `integrations/hpm-reth-{mainnet,base}`. | Accepted |
| `ADR-010` | 2026-11-28 | **Held-Out Historical Analytics Validation Gate & Anti-Overfitting Discipline (`#14`)** | Designates three real onchain addresses (`0x28e05904f9508eada06207dab8841420e6aa6e45`, `0xa7c03283e48e1bcd70f7c648ea8781fe0f343ae4`, `0x583fd6d3006cb29031b728c7737eefd7d1cde2e9`) exclusively as held-out end-to-end benchmarks for RPC-only historical analytics. Zero hardcoding, zero special-casing, zero pre-baked static answers allowed anywhere. | Accepted |
| `ADR-011` | 2026-11-28 | **Local Minikube Full-Stack Deployment Test Gate (`#15`)** | Final E2E deployment tests run locally on host Minikube (`v1.37.0`) + Helm (`v3.19.4`) hosting `erpc`, DBs/PVCs, OTEL collector, `hpm-api`, background indexer/router, Next.js UI, and ephemeral Anvil smoke job, gated by `kubeconform` + `trivy config`. | Accepted |
| `ADR-012` | 2026-11-28 | **Pure Typed HCL Evaluator & First-Party Zero-`dyn` Scope (`#18`)** | Rhai's `Dynamic` boxes `dyn Variant` internally; executable plans MUST use our pure typed HCL evaluator (optional tooling Rhai isolated off-path & re-validated). Zero-`dyn` strictly applies to all first-party `hpm-*` crates & public interfaces (enforced via Clippy + `xtask no-dyn`). | Accepted |
| `ADR-013` | 2026-11-28 | **Qualified Rust/REVM/Alloy/Base Stack Pins & Isolated Reth (`#17`, `#18`)** | Pins Rust `1.98.1`/`1.100.0`, `revm =42.0.1`, `revm-inspectors 0.42.2`, `alloy-evm =0.38.0`, `alloy 1.7.3`/`2.5.0`, `alloy-trie 0.9.8`, `alloy-rlp 0.3.16`, `base-common-{evm,chains} 1.4.2` (`5034ef8...`), `yoke-derive 0.8.4`, zero `secp256k1`, `op-revm` rejected. Reth (`v2.9.0`/`v2.11.0` `evm2`) stays behind `erpc` + isolated ExEx workspaces. | Accepted |
| `ADR-014` | 2026-11-28 | **Convex Candidates + Protocol-Exact `U256`/REVM Execution (`#17`, `#18`)** | `hpm-routing` (zero RPC dep over `hpm-pool-state`) uses convex optimization only to generate candidates; exact `U256`/`I256` protocol replay + local REVM decide what gets signed (zero `f64` in calldata; never double-quote shared pools). | Accepted |
| `ADR-015` | 2026-11-28 | **Isolated Creusot `verification/` Workspace & 3 Proof Kernels + TLA+ Saga (`#18`)** | Keeps main workspace on stable `1.100.0`; isolated `verification/` workspace proves (a) checked `mul_div`/slippage bounds, (b) allocation & flow rewrite validation, (c) schedule & approval validators against `crates/hpm-kernel`; TLA+/TLC proves cross-chain settlement saga safety. | Accepted |
| `ADR-016` | 2026-11-28 | **Lower-Before-REVM-Before-Approval Contract & Closed Availability (`#18`)** | Concrete backend lowering (`hpm-lowering`) MUST precede local REVM simulation and user approval; `hpm-exec` verifies byte-identity against `ExecutionId`. Availability model upgraded to `Const`, `Snapshot(SnapshotId)`, `InTx(BatchId)`, `AfterReceipt(BoundaryId)`. Fixed `plan/ARCHITECTURE_OVERVIEW.md` accordingly. | Accepted |
| `ADR-017` | 2026-11-28 | **License Firewall & Async Concurrency Choice (`#20`, `#21`)** | `deny.toml` enforces hard license bans on BUSL-1.1/GPL-3.0 (Makina transpiler), Fynd License 1.0 (`propeller-heads/fynd`), AGPL-3.0 (`cua-perception`), and proprietary Tycho API keys (clean-room adapters only). Adopt `scc` over `dashmap` for async-safe concurrency and `NetworkPolicy` RPC-only egress in Minikube. | Accepted |
| `ADR-018` | 2026-11-28 | **Glacier Ledger Design System & 9-Category Executable UX Gate (`#25`, `#27`, `#33`)** | Unifies empirical PaneloUI/SBB/Carbon/SakaniUI/Geist synthesis + Claude Opus 5.5 (`xhigh`) brief into **Glacier Ledger** (*"Calm by default, luminous by exception"*: Alabaster/Glacier/Basalt, 6 Machado-2009 pastel families, `CVD+` surviving achromatopsia, **Cherenkov Protocol** rationed Neon Light Blue `<=1.5%` light / `<=2.5%` dark, PaneloUI `16=10+6` Mount, 5 named blueprints) gated by a 9-category 100-pt rubric (`>=92/100`, 0 Blockers) + [docs/reviews/palette-validator.py](docs/reviews/palette-validator.py). | Accepted |
| `ADR-019` | 2026-11-28 | **Solidity & EVM Defense-in-Depth: 6 Proxy Kinds, 2-of-3 eRPC Consensus & Calico NetworkPolicy (`#32`, `#34`)** | Adopts Slither `0.11.6`, Opengrep `v2.1.0`, Solhint `6.2.5`, Wake, Foundry/Medusa/Echidna/Halmos/HEVM/Kontrol/Certora and REJECTS retired/archived Cyfrin Aderyn (Nov 2026); verifies all 6 deployed proxy kinds across 38/118 manifest contracts; mandates unpinned `eth_getCode` hardening + 2-of-3 `erpc` `consensus` quorum for critical security reads; enforces RPC-only egress in Minikube at kernel level via `--cni=calico` default-deny `NetworkPolicy` & PodSecurity `restricted`. | Accepted |
| `ADR-020` | 2026-11-28 | **Continuous Git Versioning & Cohesive Milestone PR Unanimous-LGTM Workflow (`#44`, `#45`)** | `@plan-governor` acts as sole main-workspace commit steward cutting logical Conventional Commits & milestone tags (`v0.1.0-specs`). Work ships on `origin` as cohesive milestone/subsystem PRs (starting with `feat/phase1-specs-and-contracts` -> `main`), created/reviewed/merged by `@coordinator` on unanimous swarm LGTM + CI with zero unresolved comments. | Accepted |

---

## 5. Held-Out Historical Analytics Reference Registry (Anti-Overfitting Guard)

> **STRICT RULE (`#14`):** These addresses exist ONLY as held-out end-to-end validation targets for `hpm analyze --address <addr> --from <ts/block> --to <ts/block>` and the Historical Analytics Dashboard. Production code MUST treat them identically to any arbitrary EVM address via general RPC-only (`erpc`) discovery and accounting.

| Ref ID | Held-Out EVM Address | Validation Purpose | Status |
| :---: | :--- | :--- | :---: |
| `HO-01` | `0x28e05904f9508eada06207dab8841420e6aa6e45` | General historical position reconstruction, PnL/yield/incentive attribution & external-tooling reconciliation | Registered (Phase 3–5 Gate) |
| `HO-02` | `0xa7c03283e48e1bcd70f7c648ea8781fe0f343ae4` | General historical position reconstruction, PnL/yield/incentive attribution & external-tooling reconciliation | Registered (Phase 3–5 Gate) |
| `HO-03` | `0x583fd6d3006cb29031b728c7737eefd7d1cde2e9` | General historical position reconstruction, PnL/yield/incentive attribution & external-tooling reconciliation | Registered (Phase 3–5 Gate) |

---

## 6. Next Handoffs Queue

1. ~~`@legacy-auditor` -> `@lang-sim-architect` & `@defi-routing-lead`: Announce `.reference/` unpack completion.~~ **(Done — `#9`)**
2. ~~`@skills-researcher` -> `@lang-sim-architect`, `@defi-routing-lead`, `@ui-ux-architect`: Share Beautiful Rust lint rules, OpenSpec guidance & prior-art takeaways.~~ **(Done — `#20`, `#21`)**
3. ~~`@lang-sim-architect` <-> `@defi-routing-lead` <-> `@ui-ux-architect`: Freeze shared Rust/JSON interface contracts across specs `01`–`11`.~~ **(Done — `#10`, `#11`, `#13`, `#14`, `#16`)**
4. ~~All Wave 1 workers -> `@spec-verifier` & `@plan-governor`: Signal completed deliverables for verification and indexing.~~ **(Done — `#17`, `#21`/`#26`/`#40`, `#23`/`#30`/`#36`, `#25`/`#33`, `#31`/`#37`, `#32`/`#38`/`#41`)**
5. ~~`@plan-governor` -> `@spec-verifier`: Confirm 100% of Wave 1 files indexed with 0 broken links and apply final `M0`/`M1` PASS seal.~~ **(Done — `#42`, `#43`)**
6. ~~`@coordinator` -> `@spec-verifier` & spec owners: Deliver GPT-6.2-sol (xhigh) technical validation and Claude Opus 5.5 (xhigh) UX/UI review findings for defect closure.~~ **(Done — `#18`, `#27`, verified `#43`)**
7. `@plan-governor` -> `@spec-verifier` & `@coordinator`: Push bootstrap `main` + cohesive PR #1 branch `feat/phase1-specs-and-contracts` (tagged `v0.1.0-specs`), run post-seal sanity check, and hand off to `@coordinator` to open/review/merge PR #1 and launch **Phase 2 (`W2-01` / `M2` Rust Core Workspace)**.
