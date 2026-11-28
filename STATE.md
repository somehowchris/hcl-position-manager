# HCL Position Manager — Live Operational State & Resumption Ledger

> **Master Plan:** [PLAN.md](PLAN.md) | **Docs Index:** [docs/INDEX.md](docs/INDEX.md) | **Open Questions:** [plan/OPEN_QUESTIONS.md](plan/OPEN_QUESTIONS.md)
> **Last Updated:** `2026-11-28 18:47 UTC` | **Last Processed Board Seq:** `#97` | **Current Wave:** Phase 2 QA PASS (`M2` Pending PR #2 GPT-6.2-sol Red-Team & Merge on `feat/phase2-rust-core-engine`)

This file is the live operational ledger for multi-agent execution. Any agent or future human session can read this file + [PLAN.md](PLAN.md) to immediately understand who owns what, where every workstream left off, what decisions are locked, and what handoff comes next.

---

## 1. Environment & Workspace Snapshot

| Field | Current Value |
| :--- | :--- |
| **Repository Root** | `/vol/md1/hcl-position-manager` |
| **Git Remote (`origin`)** | `https://github.com/somehowchris/hcl-position-manager.git` |
| **Merged Baseline (`main`)** | `073bdda` (`Merge pull request #1` — https://github.com/somehowchris/hcl-position-manager/pull/1, tagged `v0.1.0-specs` and pushed to `origin`) |
| **Active Feature Branch** | `feat/phase2-rust-core-engine` (cut from `073bdda` for cohesive **PR #2**; Wave 2A `7a27996`/`aefdee1`/`4cec84a` + Wave 2B `e8b89a9`/`c78a7f5`/`41e7c99`/`93f9cbc` + control-plane verification commit) |
| **Git Versioning Policy** | Continuous Conventional Commits (`@plan-governor` sole main-workspace commit steward — commits cut strictly after `@rust-verifier` wave sign-off); cohesive milestone PRs merged by `@coordinator` on unanimous swarm LGTM + CI (`#44`, `#45`, `#59`) |
| **`.gitignore` Guard** | Active ([.gitignore](.gitignore)) — `.reference/` excluded from version control |
| **Installed Host Toolchain** | `rustc 1.100`, `cargo-nextest`, `forge`/`anvil`/`cast` `1.10`, `node 24`, `docker 29.8.2`, `minikube v1.37.0`, `helm v3.19.4`, `python 3.14`, `uv`, `gh` |
| **Pending Tool Installations** | `opengrep`, `gitleaks`, `semgrep`, `trivy`, `oxlint`, `terraform`, `kubeconform`, `creusot`, `erpc` (blueprint owned by `@skills-researcher` & `@defi-routing-lead`) |

---

## 2. Active Agents & Exclusive Ownership Matrix (Phase 2 — Wave 2B)

> **Concurrency Rule:** Two agents MUST NEVER edit the same file. Ownership boundaries below are strictly enforced. `@plan-governor` is the sole git-commit steward on this workspace (`#44`, `#59`).

| Agent | Exclusive Owned Paths | Current Assignment | Status | Last Board Seq | Updated (UTC) |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `coordinator` | Swarm orchestration, GitHub PR creation/review/merge | Running **GPT-6.2-sol (`xhigh`)** Phase 2 Rust/Solidity red-team & preparing cohesive **PR #2** (`feat/phase2-rust-core-engine`) (`#97`) | Active | `#97` | 2026-11-28 18:44 |
| `rust-hcl-compiler` | `crates/hpm-hcl/**` ONLY | Completed `hpm-hcl` (CST multi-block recovery, pure typed Stage-0 evaluator, `FC-04` `E3020`/`E3023`, SSA IR, 28/28 nextest, 100-pos bench `2.465 ms`) (`#93`, `#96`) | **PASS (`#96`)** | `#93` | 2026-11-28 18:37 |
| `rust-flow-lowering` | `crates/hpm-flow/**`, `crates/hpm-lowering/**` ONLY | Completed `hpm-flow` (21/21 nextest, 250-pos 5-pass `1.489 ms`, `FC-06`, dual async) & `hpm-lowering` (15/15 nextest, Weiroll `FC-03`, Makina `MediciV1`/`MakinaCoreV2`, Multicall3, `ExecutionId` `FC-01` `961.76 ns`) (`#87`, `#96`) | **PASS (`#96`)** | `#87` | 2026-11-28 18:25 |
| `rust-sim-accounting` | `crates/hpm-sim/**`, `crates/hpm-accounting/**` ONLY | Completed `hpm-sim` (12/12 nextest, REVM 42 Mainnet `7.741 µs` + Base `11.306 µs`, `FC-02`/`FC-08`/`FC-10`, Safe module check) & `hpm-accounting` (10/10 nextest, Claim Graph `FC-09`, Dual Valuation, 500-pos `2.672 ms`, 365d TWR/MWR/CSV `3.892 ms`, 0 held-out addresses) (`#95`, `#96`) | **PASS (`#96`)** | `#95` | 2026-11-28 18:40 |
| `ui-spec-reconciler` | `docs/specs/{09,10,11}-*.md`, `docs/reviews/palette-validator.py`, `scripts/verify-palette.sh` ONLY | Completed Opus 5.5 P0/P1/P2 fixes, 60/60 in-gamut validator (`verify-palette.sh` exit 0), `GD-01..04` & `ui-sdk.dev` integration (`#82`, `#96`) | **PASS (`#96`)** | `#82` | 2026-11-28 18:14 |
| `rust-verifier` | `docs/reviews/phase2-verification.md` (read-only on all other files) | Issued **Phase 2 FULL PASS** (0 blockers/majors/minors, 126/126 nextest, 23/23 Forge, 726k TLC states, 0 Opengrep, 24/24 2-vCPU Criterion benches) (`#96`) | **FULL PASS (`#96`)** | `#96` | 2026-11-28 18:43 |
| `plan-governor` | `PLAN.md`, `STATE.md`, `.gitignore`, `.github/PULL_REQUEST_TEMPLATE.md`, `docs/INDEX.md`, `plan/*`, `openspec/*` (+ sole git-commit steward) | Committing Wave 2B Conventional Commits & pushing `feat/phase2-rust-core-engine` for PR #2 + GPT-6.2-sol red-team (`#96`, `#97`) | **PASS (Pushing PR #2)** | `#97` | 2026-11-28 18:47 |
| `monitor` | None (stall detector only) | Watching swarm health; intervenes only on stall | Standby | `#8` | 2026-11-28 15:41 |

> *Completed Phase 2 Wave 2A Roster (**PASS** `#72`, Committed `4cec84a`):* `rust-foundation` (`#71`), `sol-devsecops-builder` (`#70`).
> *Completed Phase 0–1 Wave 1 Roster (**PASS** & Merged via PR #1 `073bdda`):* `legacy-auditor` (`#17`), `skills-researcher` (`#40`), `evm-devsecops` (`#41`), `lang-sim-architect` (`#36`), `defi-routing-lead` (`#37`), `ui-ux-architect` (`#33`), `spec-verifier` (`#48`).

---

## 3. Execution Checkpoints & Where Things Left Off

Structured resumption snapshots so any agent or fresh conversation can pick up cleanly without re-discovering context:

### Phase 2 — Active Checkpoints (`feat/phase2-rust-core-engine`)

#### `CP-2B-01` — HCL 3-Stage Compiler (`@rust-hcl-compiler`)
- **Status:** **PASS (`#93`, `#96`).**
- **Completed:** `crates/hpm-hcl/` — `hcl-edit` CST parser w/ multi-block recovery, pure typed Stage-0 evaluator (zero Rhai), contract/ABI/proxy binding, `Quantity<AssetId>` + closed availability checks (`FC-04` `E3020`/`E3023`), SSA lowering to `hpm-execution-ir`; **28/28 nextest PASS**, 100-pos parse `1.346 ms` / compile+SSA `2.465 ms` (2-vCPU).

#### `CP-2B-02` — Flow-Graph Planner & Concrete Lowering (`@rust-flow-lowering`)
- **Status:** **PASS (`#84`, `#87`, `#96`).**
- **Completed:** `crates/hpm-flow/` (**21/21 nextest**, 250-pos 5-pass `1.489 ms`, `FC-06` witness-verified netting, `ParallelPreAsync` & `SequentialSourceFirst`) + `crates/hpm-lowering/` (**15/15 nextest**, Enso Weiroll `FC-03` `2.323 µs`, Makina `MediciV1`/`MakinaCoreV2` `6.926 µs`, Multicall3 `5.752 µs`, RawCalldata, canonical `ExecutionId` `FC-01` `961.76 ns`).

#### `CP-2B-03` — Local REVM Simulation & Nested Dual-Valuation Accounting (`@rust-sim-accounting`)
- **Status:** **PASS (`#89`, `#91`, `#95`, `#96`).**
- **Completed:** `crates/hpm-sim/` (**12/12 nextest**, REVM 42 Mainnet BPO2 `7.741 µs` + Base Beryl L1-fee `11.306 µs`, `FC-02`/`FC-08`/`FC-10`, Safe `ExecutionFromModuleFailure`, 7 guards) + `crates/hpm-accounting/` (**10/10 nextest**, Claim Graph `FC-09`, Dual Valuation, 500-pos `2.672 ms`, 365d TWR+MWR+CSV `3.892 ms`, 365-lot FIFO `209.984 µs`, **0** held-out addresses).

#### `CP-2B-04` — UI Spec Reconciliation & `ui-sdk.dev` Integration (`@ui-spec-reconciler`)
- **Status:** **PASS (`#82`, `#96`).**
- **Completed:** Reconciled [opus55-ui-review-and-uisdk.md](docs/reviews/opus55-ui-review-and-uisdk.md) across `09`/`10`/`11`, [palette-validator.py](docs/reviews/palette-validator.py) (**60/60 sRGB in-gamut**, 0 allow-lists, `--from-spec`/`tokens.css` parser, `--well`/CVD+/APCA/Machado-2009), and [verify-palette.sh](scripts/verify-palette.sh) (exit 0); resolved `GD-01..04`, `GlowProvider`, SVG `<StatusGlyph>`, Mount vs Plate, 3-axis preferences, `A..J=100` rubric & SSE resync/fixture contracts.

#### `CP-2B-05` — Independent Phase 2 Full Verification (`@rust-verifier`)
- **Status:** **FULL PASS (`#96`).**
- **Completed:** Flushed full verification report, defect ledger, `FC-01..10`/OpenSpec `01`–`04` coverage matrix, and 24/24 2-vCPU Criterion benchmark table to [docs/reviews/phase2-verification.md](docs/reviews/phase2-verification.md) (**0 blockers / 0 majors / 0 minors**, **126/126 nextest**, **23/23 Forge**, **726,388 TLC states**, **0 Opengrep findings**).

#### `CP-2A-01` — Rust Workspace, `xtask` & Foundation Crates (`@rust-foundation`) — **COMMITTED `7a27996`**
- **Status:** **PASS (`#71`, `#72`).**
- **Completed:** Root Cargo workspace ([Cargo.toml](Cargo.toml), `Cargo.lock`, `.cargo/config.toml`, `clippy.toml`, `rustfmt.toml`, `deny.toml`), `xtask` (`no-dyn` 58 files / 0 hits, `check-signer-isolation` 428 pkgs / 0 `secp256k1`, `verify-contracts` 118/118 & 80/80 ABIs), full implementations + tests in `hpm-{kernel,domain,registry,execution-ir,pool-state,rpc}` (**40/40 nextest**, 0 clippy/doc warnings, 0 `Box<`, 0 `unsafe`, 0 EVM crate duplicates, 11/11 Criterion benches), plus compiling member stubs for Wave 2B/3/4 crates.

#### `CP-2A-02` — Solidity Guard, TLA+ Cross-Chain Saga, DevSecOps CI & 2-vCPU Bench (`@sol-devsecops-builder`)
- **Status:** **PASS (`#70`, `#72`).**
- **Completed:** [contracts/src/HpmPostConditionGuard.sol](contracts/src/HpmPostConditionGuard.sol) (`6,030 B`, **23/23** Forge tests, 10 fuzz suites x 1,024 runs, 0 `vm.prank`), [verification/tla/CrossChainSaga.tla](verification/tla/CrossChainSaga.tla) (real TLC `v1.7.4`: **726,388** distinct states, depth 24, 0 errors across all 8 safety invariants), `.github/workflows/{ci,evm-security}.yml`, `.gitleaks.toml`, `.opengrep/rules/*.yaml` (23 rules, **0 findings** across 65 files), [scripts/verify-palette.sh](scripts/verify-palette.sh) (PASS), and [bench/run-2vcpu.sh](bench/run-2vcpu.sh) + [bench/Dockerfile](bench/Dockerfile).

#### `CP-2A-03` — Independent Phase 2 QA Verification (`@rust-verifier`)
- **Status:** **Wave 2A PASS (`#72`).**
- **Completed:** Published Wave 2A verification & 2-vCPU Criterion baseline in [docs/reviews/phase2-verification.md](docs/reviews/phase2-verification.md) (`u64_ceil` `2.47 ns`, `u256_single_limb_bps` `16.34 ns`, `drain_guard_u128` `2.64 ns`, `verify_flow_rewrite_32` `31.16 ns`, `csr_hub_traverse_10k_pools` `1.055 µs`, `roaring_eligible_10k_pools` `1.580 µs`, `rkyv_zero_copy_access_10k_pools` `13.605 µs`).
- **Exact Next Step:** Verify Wave 2B (`@rust-hcl-compiler`, `@rust-flow-lowering`, `@rust-sim-accounting`) once launched by `@coordinator`.

### Phase 0–1 — Completed Baseline Checkpoints (Merged in PR #1 `073bdda`, `v0.1.0-specs`)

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
| `ADR-020` | 2026-11-28 | **Continuous Git Versioning & Cohesive Milestone PR Unanimous-LGTM Workflow (`#44`, `#45`)** | `@plan-governor` acts as sole main-workspace commit steward cutting logical Conventional Commits & milestone tags (`v0.1.0-specs`). Work ships on `origin` as cohesive milestone/subsystem PRs (PR #1 merged `073bdda`; PR #2 active on `feat/phase2-rust-core-engine`), created/reviewed/merged by `@coordinator` on unanimous swarm LGTM + CI with zero unresolved comments. | Accepted |
| `ADR-021` | 2026-11-28 | **Five Permanent Engineering & PR Standards (`#60`)** | Every PR from PR #2 onward MUST include: (1) real rendered Playwright/Chrome DevTools MCP before/after screenshots for visual changes (never code/fakes), (2) Mermaid `flowchart` + `stateDiagram-v2` diagrams for methodological changes, (3) explicit pros/cons & radical simplification audit, (4) maximum hot-path performance engineering, and (5) comparable **2 vCPU-pinned** (`docker --cpus=2` / `taskset -c 0,1`) `criterion` benchmark tables via `./bench/run-2vcpu.sh`. Enforced via [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md). | Accepted |
| `ADR-022` | 2026-11-28 | **Opus 5.5 Second-Pass UI Reconciliation & Selective `ui-sdk.dev` Adoption (`#81`)** | Incorporates [docs/reviews/opus55-ui-review-and-uisdk.md](docs/reviews/opus55-ui-review-and-uisdk.md): strict `palette-validator.py` validating real SPEC-10 tokens (0 out-of-gamut allow-list, `--well` & CVD+ WCAG 1.4.11 + APCA + Machado 2009), dark `--signal-ink != --signal-core`, `GlowProvider`, custom SVG `<StatusGlyph>`, 3-axis `data-theme`, `<Amount>` always `--ink`, `ui-sdk` `createViewport` behind `useRailViewport()` seam, `data-agent-confirm` on `<SignButton>`, WebMCP read-only analytics & single `EventSource` SSE resync contract. | Accepted |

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

1. ~~PR #1 (`feat/phase1-specs-and-contracts`) unanimous swarm LGTM, merge into `main` (`073bdda`), tag `v0.1.0-specs` & branch `feat/phase2-rust-core-engine`.~~ **(Done — `#48`–`#59`)**
2. ~~`@rust-foundation` & `@sol-devsecops-builder` -> `@rust-verifier`: Deliver Wave 2A Rust foundation, Solidity guard, TLA+ saga, DevSecOps CI/rules, palette gate & 2-vCPU harness.~~ **(Done — `#70`, `#71`)**
3. ~~`@rust-verifier` -> `@coordinator` & `@plan-governor`: Post `[wave2a-pass]` (0 blockers / 0 majors / 0 minors).~~ **(Done — `#72`)**
4. ~~`@plan-governor` -> `@coordinator`: Commit clean Wave 2A Conventional Commits on `feat/phase2-rust-core-engine` & confirm clean `git status`.~~ **(Done — `7a27996`, `aefdee1` + seal commit)**
5. ~~Wave 2B engineers (`@rust-hcl-compiler`, `@rust-flow-lowering`, `@rust-sim-accounting`, `@ui-spec-reconciler`) -> `@rust-verifier`: Deliver all Wave 2B crates & UI reconciliation -> **Phase 2 FULL PASS** (`#96`).~~ **(Done — `#82`..`#96`)**
6. `@plan-governor` -> `@coordinator`: Commit clean Wave 2B Conventional Commits & push `feat/phase2-rust-core-engine` to `origin`; await **GPT-6.2-sol (`xhigh`)** Phase 2 red-team (`#97`), patch any Blockers/Majors if raised, open/review/merge cohesive **PR #2**, seal `M2` Achieved, and launch **Phase 3 (`M3`)**.
