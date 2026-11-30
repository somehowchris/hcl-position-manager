# HCL Position Manager — Prioritized Engineering Backlog

> **Master Plan:** [PLAN.md](../PLAN.md) | **Roadmap:** [ROADMAP.md](ROADMAP.md) | **Milestones:** [MILESTONES.md](MILESTONES.md) | **Live State:** [STATE.md](../STATE.md)

Priority legend: **P0** (Critical foundation / blocker for all downstream work), **P1** (Core DeFi routing, protocol execution & real-fork proof), **P2** (Interactive CLI, API & Next.js visual workspace), **P3** (Formal proofs, DevSecOps hardening, benchmarks & expansion).

---

## P0 — Critical Foundation (Phases 0–2)

| ID | Title | Phase | Target Area | Status | Acceptance Criteria |
| :--- | :--- | :---: | :--- | :---: | :--- |
| `BL-001` | Repo hygiene & `.gitignore` | P0 | Root | **PASS (`#43`)** | Build artifacts, Foundry outputs, logs & secrets ignored; `git status` clean |
| `BL-002` | Indexed Control Plane (`PLAN.md`, `STATE.md`, `docs/INDEX.md`, `plan/*`, `openspec/*`) | P0–P1 | Governance | **PASS (`#43`)** | 100% tracked repo links & 0 unindexed files verified with live owner/status |
| `BL-003` | Rust / Alloy / REVM / Base stack qualification & dependency lock policy | P0 | `docs/specs/03-revm-and-fork-verification.md` | **PASS (`#43`)** | Pinned single-family EVM crate matrix verified on `rustc 1.100` with zero `secp256k1` & isolated Reth |
| `BL-004` | Engineering constitution (Beautiful Rust, OpenSpec, Creusot, Prior Art, DevSecOps & Minikube) | P0 | `docs/research/skills-and-prior-art/` | **PASS (`#43`)** | Exact Cargo Clippy lint table, license firewall + reproducible tool/Minikube CI |
| `BL-004b` | Deep Solidity & EVM DevSecOps (on-chain SAST/fuzz/formal + off-chain signer/RPC/Minikube STRIDE) | P0–P1 | `docs/research/evm-devsecops/` | **PASS (`#43`)** | 23-threat STRIDE & DeFi kill-chain (`TM-01`–`TM-23`) + CI gates mapped to `FC-01`..`FC-10` |
| `BL-005` | Formal OpenSpec architecture specs (`01`–`11`) + external reviews + `@spec-verifier` sign-off | P1 | `docs/specs/`, `docs/reviews/` | **PASS (`#43`)** | All 11 specs cross-consistent; GPT-6.2-sol & Opus 5.5 criticals resolved (`0` blockers/`0` majors) |
| `BL-006` | Strict Rust workspace scaffold (`hpm-*`, edition 2024, resolver 3) + Clippy zero-`dyn`/zero-panic lints + `xtask` + 6 foundation crates + Solidity guard/TLA+ (safety+liveness)/DevSecOps CI + 2-vCPU bench harness | P2 | Workspace root, `xtask`, `hpm-{kernel,domain,registry,execution-ir,pool-state,rpc}`, `contracts/src/`, `verification/tla/`, `.github/`, `bench/` | **PASS (`#161`)** | 57/57 foundation nextest (`+1` xtask), 3/3 xtask, 30/30 Forge (0 `vm.prank`), Slither/Trivy/Opengrep 0, TLC 26.8M+3.36M |
| `BL-007` | HCL parser (`hcl-edit`), pure typed Stage-0 evaluator (zero Rhai), contract registry loader (ABI/bytes/codehash + Mode A/C proxy pins) & static `miette` typechecker | P2 | `hpm-hcl`, `hpm-registry`, `hpm-domain` | **PASS (`#178`)** | 46/46 nextest, `EvalEnv` pub fields + `Arc<JsonAbi>`, `produced_boundary` + `abi_type` wiring |
| `BL-008` | Multi-position Terraform-style Flow DAG (5 fail-closed passes, `FC-06` witness netting, dual async modes) & pre-REVM concrete lowering (`Weiroll`/`Makina Caliber`/`Multicall3`/`RawCalldata`, `SealedTxEnvelope`, `FC-01`/`FC-03`/`FC-10`) | P2 | `hpm-flow`, `hpm-lowering` | **PASS (`#211`)** | 72/72 nextest (44+28), `ProgramId` + real Multicall3 REVM 42 E2E, `effective_caller == target_address` (`tx.to`), `pub(crate)` unbypassable guard enforcement |
| `BL-009` | Local REVM simulation engine (`revm =42.0.1` + `base-common-evm 1.4.2`) with Mainnet+Base rules (`FC-08`), `CallFrame.committed` rollback, Safe `MODULE_FAILURE_SIG` & 7 scam/drain guards (`FC-02`/`FC-10`) | P2 | `hpm-sim` | **PASS (`#192`)** | 38/38 nextest, committed internal ETH transfer guard trigger (`B3`), request beacon pin, `base_fee`/`excess_blob_gas` parity, fail-closed `balanceOf` |
| `BL-010` | Claim-graph nested position dual-valuation accounting (`FC-09` capacity-bounded) & general historical TWR/MWR/lots/CSV engine | P2 | `hpm-accounting` | **PASS (`#178`)** | 20/20 nextest, 27-digit `SignedU256` MWR + tangent roots, `Option` endpoints, 0 held-out addresses |

---

## P1 — DeFi Protocols, Indexing, Convex Routing & Ephemeral Fork Proofs (Phases 1 & 3)

| ID | Title | Phase | Target Area | Status | Acceptance Criteria |
| :--- | :--- | :---: | :--- | :---: | :--- |
| `BL-101` | Tier-1 verified ABIs & RPC-verified `cast codehash` contract manifest | P1 | `contracts/` | **PASS (`#43`)** | 118 live codehashes + 80 verified ABIs across ETH/Base/OP/Arb in `contracts/manifest.{toml,json}` |
| `BL-102` | RPC-only `erpc` config (`erpc.yaml` + Docker Compose) for ETH/Base/OP/Arb | P1 | `infra/erpc/` | **PASS (`#43`)** | Valid YAML, 15 live-verified free RPCs (Tier A archive + Tier B recent + 2-of-3 quorum), finalized caching, 2-line Reth swap |
| `BL-103` | High-perf RPC-only Pool Indexer (CSR hypergraph, SoA buffers, `rkyv`, `redb`, Roaring bitmaps) | P3 | `hpm-indexer`, `hpm-pool-state`, `hpm-rpc` | **PASS (`#251`, `#256`)** | 16/16 nextest; batched `Multicall3` + `eth_getLogs` delta sync & reorg rollback strictly via `erpc` |
| `BL-104` | Angeris CFMM gas-aware convex multi-hop swap optimizer + integer polish + REVM verification | P3 | `hpm-routing` | **PASS (`#244`, `#259`)** | 18/18 nextest + 5/5 2-vCPU 10k-pool benches (`e2e_warm_solve` **`16.243 ms`**, Clarabel **`2.301 ms`**) |
| `BL-105` | Optional CLI external swap quote adapter (`ExternalOneInchV6`) with mandatory local REVM verification | P3 | `hpm-routing`, `hpm-sim` | **PASS (`#244`, `#256`)** | Pure `ExternalQuoteComparison` w/ mandatory `revm_verified` gate; never executes unsimulated calldata |
| `BL-106` | Tier-1 mandatory protocol adapters (WETH, Aerodrome v2/CL, Velodrome v2/CL, Aave v2/v3/v4, Moonwell, Beefy, Pendle, Spectra, Makina, Uniswap v2/v3/v4) | P3 | `hpm-protocols` | **Reopened 2026-11-30: recipes missing** (was PASS `#242`, `#256`) | 28/28 nextest, **`0` clones / `0` total**; enum-dispatched exact `U256` math, ABI calldata & `PoolOverlay`. *Reopened:* the adapters decompose and discover positions, but 31 of 34 protocol modules carry no `call` recipe and verbs never lower to bytes, so no shipped example executes. Closed by Phase 6: provider resources with typed transitions (`ADR-028`), example 01 executed on a Base fork in DS-1, the remaining providers ported by archetype in DS-6 (`BL-601`..`BL-608`). |
| `BL-107` | Tier-2/Tier-3 Top-50 DeFi protocol adapter archetypes (ERC-4626, Morpho, Curve, Balancer, Lido, Spark, Compound v3, Fluid, Euler v2, Sky, Ethena, etc.) | P3 | `hpm-protocols` | **PASS (`#242`, `#256`)** | All Top-50 protocols cataloged & supported via reusable archetype adapters + discovery descriptors |
| `BL-108` | Multi-backend execution emitters (Weiroll, Makina merkle-guarded, Multicall3, raw calldata) & isolated signer | P3 | `hpm-lowering`, `hpm-exec` | **PASS (`#246`, `#256`)** | 12/12 `hpm-exec` nextest; `alloy-signer-local -> hpm-exec` only (`437` pkgs), `ZeroizeOnDrop`, `redb` `NonceLease` |
| `BL-109` | Cross-chain bridge routing & RPC-only destination arrival verification (Across v3, CCTP v2, Stargate v2, CCIP, Relay, SuperchainERC20) | P3 | `hpm-bridge`, `hpm-runtime` | **PASS (`#246`, `#255`, `#256`)** | 14/14 `hpm-bridge` + 5/5 `hpm-runtime` nextest; 9 bridges, RPC-only `ArrivalVerifier`, atomic `redb` CAS & fresh REVM re-sim |
| `BL-110` | Foundry ephemeral Mainnet & Base real-EOA fork proof harness (**zero `vm.prank`**) | P3 | `hpm-fork-proofs`, `hpm-sim` | **PASS (`#254`, `#256`)** | 5/5 local Anvil + 2/2 live public Mainnet/Base RPC proofs PASS (`0-wei`/`0-gas` REVM 42 parity, `0` impersonation or state cheats, **`0` clones**; from Phase 6 the clock may advance only under `ADR-003` Amendment 1) |
| `BL-111` | RPC-only historical archive state & log reconstruction (archive upstream tier in `erpc`, block-by-timestamp index, arbitrary-wallet discovery, immutable `redb`/`rkyv` checkpoints) | P3 | `hpm-indexer`, `hpm-runtime`, `hpm-accounting` | **PASS (`#251`, `#256`)** | Reconstructs arbitrary EVM address history strictly via `erpc` (`0` hardcoded addresses; live Anvil proof verified) |
| `BL-112` | Phase 3A Allocation & Clone-Budget Sweep (`Cow<'static, str>` / `&'static str` error & DTO statics, `Arc<str>`/`SmolStr` repeated IDs, `Arc<JsonAbi>` sharing, borrowed scope layers & `xtask alloc-budget` telemetry check) | P3 | `xtask`, `hpm-domain`, `hpm-registry`, `crates/hpm-*` | **PASS (`xtask` + Phase 3 `#256`; Phase 2 DTO sweep queued)** | `xtask alloc-budget --fail-on-regression` PASS (`143` prod files, `0/0` in `hpm-protocols`/`hpm-runtime`/`hpm-fork-proofs`/`hpm-kernel`) |

---

## P2 — Interactive CLI, Backend API & Next.js Visual Workspace (Phase 4)

| ID | Title | Phase | Target Area | Status | Acceptance Criteria |
| :--- | :--- | :---: | :--- | :---: | :--- |
| `BL-201` | Interactive `clap` CLI (`init`, `check`, `index`, `plan`, `simulate`, `diff`, `execute`, `status`, `analyze`) | P4 | `bins/hpm-cli` | Queued | Guided mini-interactions, `miette` diagnostics, ASCII DAG, pre-execution safety screen |
| `BL-202` | Axum + `utoipa` OpenAPI 3.1 server with SSE/WebSocket live streaming & OpenTelemetry tracing | P4 | `hpm-api` | Queued | OpenAPI 3.1 schema generates strict TS types; live sim/execution telemetry streams cleanly |
| `BL-203` | Next.js Design System (OKLCH pastel + neon-light-blue core, Geist Sans/Mono tabular numerals, Swiss 4/8px grid) | P4 | `apps/web` | Queued | Light, dark, high-contrast, Deuteranopia, Protanopia, Tritanopia themes; `prefers-reduced-motion` |
| `BL-204` | Interactive Flow Graph / Execution DAG visualizer (merged flows, atomic bundles, async bridge gates, gas/slippage) | P4 | `apps/web` | Queued | Keyboard-accessible, screen-reader semantics, scales cleanly to 100s of nodes |
| `BL-205` | In/Out Asset Sankey & Dual-Valuation Comparator (Onchain Worth vs Realizable Swap Worth + inefficiency meter) | P4 | `apps/web` | Queued | Clear anomaly/drain highlighting & exact base-currency reconciliation |
| `BL-206` | Expandable Nested Position Tree & Virtualized 100s-Position Fleet Analytics Table | P4 | `apps/web` | Queued | Smooth 60fps virtualization, sparklines, risk radar, per-layer principal/yield/incentive split |
| `BL-207` | In-browser HCL Editor & Plan Inspector with live `miette`-mapped inline diagnostics | P4 | `apps/web` | Queued | Real-time compile feedback mapped to exact file/line/column spans |
| `BL-208` | Full ICU i18n (locale numbers/dates/currencies, RTL readiness) & WCAG 2.2 AA/AAA compliance | P4 | `apps/web` | Queued | Zero axe-core violations; APCA contrast passes across all 6 visual modes |
| `BL-209` | Historical Analytics Dashboard & `hpm analyze --address <addr> --from <ts/block> --to <ts/block>` CSV/JSON reconciliation export | P4 | `bins/hpm-cli`, `hpm-api`, `apps/web` | Queued | Equity curve, historical dual-valuation spread, stacked yield/incentive/fee attribution & nested drilldown validated on 3 held-out addresses (zero hardcoding) |

---

## P3 — Formal Verification, DevSecOps Hardening, Benchmarks & Release (Phase 5)

| ID | Title | Phase | Target Area | Status | Acceptance Criteria |
| :--- | :--- | :---: | :--- | :---: | :--- |
| `BL-301` | Creusot (`creusot.rs`) formal proof suite for `hpm-kernel` | P5 | `hpm-kernel` | Queued | Pearlite pre/post-conditions proven via Why3/SMT for math conservation, tree sums, DAG acyclicity & slippage bounds |
| `BL-301b` | **TLAPS (`tlapm`)** unbounded inductive-proof upgrade directly over `verification/tla/CrossChainSaga.tla` (`#228`) | P5 | `verification/tla/` | Queued | Proven via TLAPS (Zenon/SMT/Isabelle backends) directly over `CrossChainSaga.tla`, extending bounded TLC Safety/Liveness checks (`Sagas={s1,s2}, Workers={w1,w2}, MaxSrcReorgs=1, MaxDstReorgs=1, MaxCrashes=1`) to arbitrary sagas/workers/reorgs/crashes without rewriting in Coq/Rocq |
| `BL-302` | Full DevSecOps scanner CI & pre-commit gate (`opengrep`, `gitleaks`, `semgrep`, `trivy`, `oxlint`, `cargo-deny`, `cargo-audit`, `terraform`, `kubeconform`, `codecov`) | P5 | `.github/`, `infra/` | Queued | Reproducible local install + all CI security/lint gates passing with zero high/critical findings |
| `BL-303` | Criterion benchmark suite comparing local Convex Router vs 1inch quotes across Mainnet & Base pairs | P5 | `benches/` | Queued | Published latency (`<50-200ms`), gas, and net-output comparison report |
| `BL-304` | Automated UX Validation Framework execution (`lintapple`, axe-core, CVD checks, Chrome DevTools MCP + Playwright/CUA, CLS=0) | P5 | `apps/web`, `tests/ux/` | Queued | Full scorecard pass across desktop/tablet/mobile & all themes + Opus 5.5 visual review sign-off |
| `BL-305` | Release packaging (`v0.1.0`), operational runbooks & self-hosted Reth node swap-in guide | P5 | Root, `docs/` | Queued | Clean build from fresh clone; complete runbook verified |
| `BL-306` | Local Minikube full-stack deployment manifests (`infra/k8s/`, `infra/helm/`, `infra/terraform/`) & E2E deployment test suite | P5 | `infra/`, `hpm-api`, `apps/web` | Queued | `kubeconform` + `trivy config` green; full stack (`erpc`, DBs/PVCs, OTEL, `hpm-api`, indexer/router, Next.js UI, Anvil smoke job) passes E2E on local Minikube |

---

## P4 — Phase 6 Declarative Desired-State Engine (`ADR-028`, `ADR-029`)

Change [`declarative-desired-state`](../openspec/changes/declarative-desired-state/proposal.md); per-task owned files, tests and verification commands live in its [tasks.md](../openspec/changes/declarative-desired-state/tasks.md).

| ID | Title | Phase | Target Area | Status | Acceptance Criteria |
| :--- | :--- | :---: | :--- | :---: | :--- |
| `BL-601` | DS-0 specification, ADRs and ledger (PR-01) | P6 | `openspec/changes/`, `docs/adr/`, `docs/specs/`, ledger | **In review** | `openspec validate declarative-desired-state --strict` with no warnings; `xtask docs check`; owner action O1 confirmed (2026-11-30) |
| `BL-602` | DS-0 guards, tooling and evidence: `xtask check-heldout`, docs hygiene digests, cheat and clock scanners, `protocols pin`, per-crate allocation budget (PR-02) | P6 | `xtask/`, `.opengrep/`, CI | Queued | Each guard fails on a planted violation; green on `main` the day it lands |
| `BL-603` | DS-0 revm 43 + Base Denim + in-process B20 (PR-03, PR-04) | P6 | `hpm-sim`, root `Cargo.toml` | Queued | Denim block certifies; unscheduled upgrade fails closed (`E7103`); `b20_read_parity` fork proof |
| `BL-604` | DS-0 fork-proof harness on base-anvil, pins, `ChainClock`, fork CI; reproducible guard with predicted CREATE2 address; external pins (PR-05 to PR-07, PR-11) | P6 | `hpm-fork-proofs`, `contracts/` | Queued | `harness_node` smoke; offline `ensure_guard`; `manifest_live_pins` |
| `BL-605` | DS-0 Kernel D policy math, archetype week math, accounting fixes (PR-08, PR-09) and aero fact proofs (PR-10, DS-0 exit) | P6 | `hpm-kernel`, `verification/`, `hpm-accounting`, `hpm-fork-proofs` | Queued | Z3 VCs and Creusot parity; `ds4b_aero_stake_facts` and `ds3_aero_cl_facts` pass twice in a row |
| `BL-606` | DS-1 walking skeleton: Aave v3 USDC supply on a fresh EOA, example 01 rewritten (PR-12 to PR-31) | P6 | all core crates, `bins/hpm-cli` | Queued | `fork_ds1_aave_supply`: create, increase, out-of-band repair, import-required error, crash-converge, destroy; re-plan empty |
| `BL-607` | DS-2a Safe holder (PR-32 to PR-34) | P6 | `hpm-lowering`, `hpm-exec`, `hpm-sim`, `hpm-runtime` | Queued | `fork_ds2a_safe_supply`: guard closes every batch, inclusion-time failure, expired deadline, nonce-burn rejection |
| `BL-608` | DS-3 Aero CL + routing, DS-4 threshold compounding (example 02), DS-4b staked AERO + Makina vaults (example 04) (PR-35 to PR-57) | P6 | all core crates, `protocols/**/provider.hcl` | Queued | `fork_ds3_aero_cl`, `fork_ds4_compound`, `fork_ds4b_example04_*` pass; final re-plans empty |
| `BL-609` | DS-2b Makina Caliber holder, DS-5 debt and nesting, DS-6 cut-over (schema `1.x` removed, remaining providers, API v2, web review desk) | P6 | workspace | Deferred (outside the change) | Separate OpenSpec changes |
