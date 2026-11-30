# HCL Position Manager — Multi-Phase Engineering Roadmap

> **Master Plan:** [PLAN.md](../PLAN.md) | **Milestones:** [MILESTONES.md](MILESTONES.md) | **Backlog:** [BACKLOG.md](BACKLOG.md) | **Live State:** [STATE.md](../STATE.md)

---

## Dependency Flow

```mermaid
flowchart LR
    P0["Phase 0: Standards & Security Constitution"] --> P1["Phase 1: Formal Specs, Contracts & eRPC"]
    P1 --> G1["Gate M1: Spec Verifier + GPT-6.2-sol + Opus 5.5"]
    G1 --> P2["Phase 2: Rust Core, HCL Compiler, Flow DAG & REVM"]
    P2 --> P3["Phase 3: eRPC Runtime, Pool Indexer, Convex Router & Fork Proofs"]
    P2 --> P4A["Phase 4A: Interactive CLI & Axum/Utoipa API"]
    P3 --> P4B["Phase 4B: Next.js UI & Fleet Visuals"]
    P4A --> P4B
    P3 --> P5["Phase 5: Creusot Proofs, DevSecOps, Benchmarks & Release"]
    P4B --> P5
    P5 --> P6["Phase 6: Declarative Desired-State Engine (DS-0 to DS-6)"]
```

---

## Phase 0 — Engineering Standards, Stack Qualification & Security Constitution (`M0`)
**Goal:** Qualify the exact Rust/Alloy/REVM/Base dependency family and codify our Rust, OpenSpec, Creusot, Prior Art, and DevSecOps engineering constitution.
- Establish strict repository hygiene (`.gitignore`) and indexed control-plane governance.
- Document exact `rustc 1.100` / Alloy / REVM / Base / Reth stack compatibility findings (`ADR-013`).
- Synthesize referenced skills (`beautifulrust.dev`, `OpenSpec`, `creusot.rs`, `council`, `science-skills`, `mattpocock/skills`, `glean`, `cua.ai`, `chrome-devtools-mcp`, `impeccable`, `ai-design-skills`) and DeFi/HCL prior art (`docs/research/skills-and-prior-art/`).
- Produce exact workspace Clippy lint constitution and DevSecOps scanner installation/CI guide.

## Phase 1 — Formal Specifications, Verified Registry & eRPC Foundation (`M1`)
**Goal:** Lock unambiguous OpenSpec-grade technical specifications across every subsystem before writing production Rust or TypeScript code.
- **Core Engine Specs (`01`–`04`):** HCL templating & 3-stage compiler, Terraform-style Flow DAG & cross-chain async orchestration, local REVM simulation + real-EOA ephemeral fork verification, nested position dual-valuation accounting + Creusot proof targets.
- **DeFi & Data Layer Specs (`05`–`08`):** Top-50 protocol catalog + 11 mandatory Tier-1 deep specs, RPC-only CSR/SoA/`rkyv`/`redb` pool indexer + Angeris CFMM gas-aware convex router, cross-chain bridge routing & destination RPC confirmation, `erpc` cluster architecture.
- **Interfaces & Visual QA Specs (`09`–`11`):** Interactive `clap` CLI & Axum/`utoipa` OpenAPI 3.1 backend, PaneloUI-informed Swiss-abstract pastel + neon-light-blue design system (WCAG 2.2 AA/AAA, CVD, i18n), automated UX validation framework (`lintapple`, axe-core, Chrome DevTools MCP/CUA).
- **Concrete Phase 1 Artifacts:** Verified Tier-1 ABIs + RPC-codehash manifest in `contracts/`, valid RPC-only `infra/erpc/erpc.yaml` (+ Docker Compose).
- **External & Independent Gates:** GPT-6.2-sol (xhigh) technical review + Claude Opus 5.5 (xhigh) UX/UI review + `@spec-verifier` zero-defect sign-off.

## Phase 2 — Rust Core Workspace, HCL Compiler, Flow DAG & REVM Engine (`M2`)
**Goal:** Stand up the panic-free, zero-`dyn` Rust workspace (`hpm-*`, Edition 2024, Resolver 3) and prove compile -> plan -> local REVM simulate -> dual-valuation accounting end-to-end on fixture state.
- **Workspace & Lints:** Cargo workspace with strict `#![deny(...)]` / `[workspace.lints.clippy]` rules (`unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, etc.), `xtask` (`no-dyn`, `check-signer-isolation`, `hash-fixtures`, `verify-contracts`, `creusot-check`), and `cargo-nextest`.
- **HCL Compiler (`hpm-hcl`, `hpm-domain`):** `hcl-edit` parser/AST, templating & pure typed expression evaluation, contract definition loader (ABI/bytes/codehash), static ABI/type checker with rich `miette` source-span diagnostics, `deposit`/`update`/`withdraw`/`swap`/`claim`/`borrow`/`repay`/`bridge` SSA IR.
- **Flow Graph & Planner (`hpm-flow`):** Multi-position dependency DAG across 100s of positions, action pooling, opposing-flow netting, multi-position swap consolidation, race-condition elimination, cross-chain async boundary splitting (`parallel_pre_async` default & `sequential_source_first`).
- **Simulation & Accounting (`hpm-sim`, `hpm-accounting`):** Local `revm =42.0.1` + `alloy-evm =0.38.0` + `base-common-evm 1.4.2` simulation backend with balance/storage/event/revert diffing, scam/drain guard assertions, recursive nested position tree (principal / yield / incentives / fees in base currency), dual valuation (onchain mark vs realizable swap spread), and historical time-series TWR/MWR/cost-basis accounting.

## Phase 3 — eRPC Runtime, Pool Indexer, Convex Router, Protocol Adapters & Fork Proofs (`M3`)
**Goal:** Connect the core engine to live Mainnet and Base RPCs exclusively via `erpc` (including archive tier for arbitrary-address historical reconstruction), achieve fast convex multi-hop routing, emit production calldata, and prove real execution on ephemeral forks without `vm.prank`.
- **eRPC & Pool/Historical Indexer (`hpm-rpc`, `hpm-routing`):** Local `erpc` deployment over PublicNode & free archive-capable fallbacks; Multicall3 batched snapshot + chunked `eth_getLogs` delta sync into CSR hypergraph + SoA pool state + `rkyv`/`redb` immutable historical checkpoints + block-by-timestamp index + Roaring filters.
- **Convex Multi-Hop Router (`hpm-routing`):** Angeris et al. CFMM solver over piecewise concave AMM/CLMM/Curve/Balancer/Pendle/ERC-4626 curves with fixed per-hop gas cardinality pruning, exact integer-math polish, REVM verification, and optional locally-simulated `ExternalOneInchV6` quote comparison.
- **Protocol Adapters & Execution Emitters (`hpm-protocols`, `hpm-bridge`, `hpm-exec`):** Tier-1 mandatory adapters (WETH, Aerodrome v2/CL, Velodrome v2/CL, Aave v2/v3/v4, Moonwell, Beefy, Pendle, Spectra, Makina, Uniswap v2/v3/v4) + Top-50 adapter archetype library; Weiroll, Makina merkle-guarded, Multicall3, raw calldata & cross-chain bridge emitters; strictly isolated signer in `hpm-exec`.
- **Ephemeral Real-EOA Fork Proof Harness (`hpm-sim`):** Automated Foundry `anvil` forks of Ethereum Mainnet and Base funding a real local EOA (zero `vm.prank`/`anvil_impersonateAccount`) and broadcasting signed transactions for full nested position lifecycles (`deposit`, `update`, `withdraw`, `swap`).

## Phase 4 — Interactive CLI, Axum/Utoipa API & Next.js Visual Workspace (`M4` & `M4-HO`)
**Goal:** Deliver effortless, safety-first human interfaces for single operations, 100s-position fleets, and RPC-only historical portfolio analytics validated against held-out real addresses.
- **Interactive CLI (`bins/hpm-cli`):** Guided `clap` workflows (`init`, `check`, `index`, `plan`, `simulate`, `diff`, `execute`, `status`, `analyze --address <addr> --from <ts/block> --to <ts/block>`), `miette` diagnostics, ASCII/Unicode DAG, pre-execution safety screen, async boundary prompts, and CSV/JSON historical reconciliation export.
- **Backend API (`hpm-api`):** Axum + `utoipa` OpenAPI 3.1 spec generation, SSE/WebSocket live simulation/execution streaming, RFC 9457 `ProblemDetails`, OpenTelemetry tracing, generated TypeScript client.
- **Next.js Frontend (`apps/web`):** Original Swiss-abstract pastel + neon-light-blue OKLCH token system, Geist Sans/Mono tabular numerals, interactive Flow DAG visualizer, In/Out Sankey & Dual-Valuation Comparator, expandable Nested Position Tree, virtualized 100s-position fleet analytics table, Historical Analytics Dashboard (equity curve, dual-valuation spread timeline, stacked yield/incentive/fee attribution, nested timeline drilldown), HCL editor with live `miette` inline diagnostics, ICU i18n, WCAG 2.2 AA/AAA + Deuteranopia/Protanopia/Tritanopia modes.
- **Held-Out Historical Analytics Gate (`M4-HO`):** Validate 100% general RPC-only reconstruction & reconciliation exports on the 3 held-out benchmark addresses with zero hardcoding/special-casing.

## Phase 5 — Creusot Formal Proofs, DevSecOps Hardening, Benchmarks & Release (`M5`–`M6`)
**Goal:** Formally verify critical financial invariants, enforce every security/UX gate in CI, benchmark router competitiveness vs 1inch, and cut a production-grade release.
- **Creusot Verification (`hpm-kernel`):** Pearlite pre/post-conditions proven via Why3/SMT for fixed-point conservation laws, nested accounting aggregation, DAG acyclicity/netting soundness, and slippage/drain bounds.
- **DevSecOps & CI Hardening:** Full green pipeline across `opengrep`, `gitleaks`, `semgrep`, `trivy`, `oxlint`, `cargo-deny`, `cargo-audit`, `terraform`, `kubeconform`, `codecov`, `cargo-nextest`, and `clippy`.
- **Local Minikube Full-Stack Deployment Test (`M5-K8S`):** Deploy the complete production stack (`erpc`, DBs/PVCs, OTEL collector, `hpm-api`, background indexer/router, Next.js UI, ephemeral Anvil smoke job) locally on Minikube via Helm manifests validated by `kubeconform` + `trivy config`, and pass full end-to-end smoke verification.
- **Benchmarks & Visual QA:** Criterion router benchmark report vs 1inch (`<50-200ms` solve target, net-of-gas optimality); full automated UX validation pass (`lintapple`, axe-core, APCA/CVD, Chrome DevTools MCP + Playwright/CUA across viewports, `CLS=0`, zero console errors) + Opus 5.5 visual review sign-off.

## Phase 6 — Declarative Desired-State Engine (`M7`, `ADR-028`, `ADR-029`)
**Goal:** a strategy states only what should exist; `hpm plan` observes the chain, diffs it against the file and proposes concrete, simulated transactions; `hpm apply` executes them; a second `hpm plan` reports no changes. Change [`declarative-desired-state`](../openspec/changes/declarative-desired-state/proposal.md), delivered as 57 stacked PRs in seven waves ([tasks.md](../openspec/changes/declarative-desired-state/tasks.md)).
- **DS-0 — Specify and de-risk:** specification and ADRs, guards (`check-heldout`, cheat and clock scanners, `protocols pin`, per-crate allocation budget), revm 43 with Base Denim, base-anvil fork-proof harness with `ChainClock`, reproducible guard with predicted CREATE2 address, aero.xyz and Safe pins, Kernel D policy math, and the aero fact proofs.
- **DS-1 — Walking skeleton:** model types, HCL grammar v2 and providers, sans-IO sessions, observation, state store, typed diff, intents, EOA lowering, gated execution, plan and apply, CLI `plan`/`apply`/`import`/`state`; exit: Aave v3 USDC supply on a fresh EOA (example 01 rewritten).
- **DS-2a — Safe:** Safe accounts, lowering with the guard's balance snapshot, signatures and leases, Safe-batch simulation; exit: the DS-1 scenario under a 2-of-3 Safe. **DS-2b** (Makina Caliber holder) is gated by its spike and outside this change.
- **DS-3 — Composition and concentrated liquidity:** routing core, fail-closed hydration, receipt rules and venues, the aero provider; exit: an Aero CL position from USDC alone, import, replace, crash recovery.
- **DS-4 — Threshold compounding:** compound policy grammar, recipients and outflow caps, distribution legs, earmarks, harvest rounds; exit: example 02 under an EOA and a Safe (north star).
- **DS-4b — Staked AERO and Makina vaults:** weights, term and drift, `for_each`, deferred settle, the `aero.stake` and `makina` providers, by-origin distribution; exit: example 04 read-only on the real account and executed on fresh keys (second north star).
- **DS-5 / DS-6 (later changes):** debt and nesting; cut-over to schema `2.0.0` only, remaining providers by archetype, API v2, web review desk.
