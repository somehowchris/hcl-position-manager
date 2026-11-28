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
| `BL-007` | HCL parser (`hcl-edit`), pure typed Stage-0 evaluator (zero Rhai), contract registry loader (ABI/bytes/codehash + Mode A/C proxy pins) & static `miette` typechecker | P2 | `hpm-hcl`, `hpm-registry`, `hpm-domain` | **PASS (`#161`)** | 45/45 nextest, `produced_boundary` + `abi_type` wiring, borrowed scope layers, 100-pos compile `2.452 ms` (`-7.3%`) |
| `BL-008` | Multi-position Terraform-style Flow DAG (5 fail-closed passes, `FC-06` witness netting, dual async modes) & pre-REVM concrete lowering (`Weiroll`/`Makina Caliber`/`Multicall3`/`RawCalldata`, `SealedTxEnvelope`, `FC-01`/`FC-03`/`FC-10`) | P2 | `hpm-flow`, `hpm-lowering` | **PASS (`#161`)** | 61/61 nextest (38+23), 8-entrypoint `HpmPostConditionGuard` `checks_digest`, compiled `hpm-hcl` boundary e2e, exact `Caliber.sol` parity |
| `BL-009` | Local REVM simulation engine (`revm =42.0.1` + `base-common-evm 1.4.2`) with Mainnet+Base rules (`FC-08`), `CallFrame.committed` rollback, Safe `MODULE_FAILURE_SIG` & 7 scam/drain guards (`FC-02`/`FC-10`) | P2 | `hpm-sim` | **PASS (`#161`)** | 33/33 nextest, authenticated `SimulationCertificate`, 8-selector guard verify, auto-discovered ERC-20 custody balances, live canonicality revalidation |
| `BL-010` | Claim-graph nested position dual-valuation accounting (`FC-09` capacity-bounded) & general historical TWR/MWR/lots/CSV engine | P2 | `hpm-accounting` | **PASS (`#161`)** | 19/19 nextest, Descartes/derivative MWR, `Option` endpoints, 365d TWR+MWR+CSV `368.105 µs` (`10.57x` faster), 0 held-out addresses |

---

## P1 — DeFi Protocols, Indexing, Convex Routing & Ephemeral Fork Proofs (Phases 1 & 3)

| ID | Title | Phase | Target Area | Status | Acceptance Criteria |
| :--- | :--- | :---: | :--- | :---: | :--- |
| `BL-101` | Tier-1 verified ABIs & RPC-verified `cast codehash` contract manifest | P1 | `contracts/` | **PASS (`#43`)** | 118 live codehashes + 80 verified ABIs across ETH/Base/OP/Arb in `contracts/manifest.{toml,json}` |
| `BL-102` | RPC-only `erpc` config (`erpc.yaml` + Docker Compose) for ETH/Base/OP/Arb | P1 | `infra/erpc/` | **PASS (`#43`)** | Valid YAML, 15 live-verified free RPCs (Tier A archive + Tier B recent + 2-of-3 quorum), finalized caching, 2-line Reth swap |
| `BL-103` | High-perf RPC-only Pool Indexer (CSR hypergraph, SoA buffers, `rkyv`, `redb`, Roaring bitmaps) | P3 | `hpm-routing`, `hpm-rpc` | Queued | Batched Multicall3 + `eth_getLogs` sync strictly via `erpc`; zero-copy mmap reload |
| `BL-104` | Angeris CFMM gas-aware convex multi-hop swap optimizer + integer polish + REVM verification | P3 | `hpm-routing` | Queued | `<50-200ms` solve latency; fixed per-hop gas pruning; competitive vs 1inch net-of-gas |
| `BL-105` | Optional CLI external swap quote adapter (`ExternalOneInchV6`) with mandatory local REVM verification | P3 | `hpm-routing`, `hpm-sim` | Queued | Never executes unsimulated external calldata; displays router vs 1inch comparison |
| `BL-106` | Tier-1 mandatory protocol adapters (WETH, Aerodrome v2/CL, Velodrome v2/CL, Aave v2/v3/v4, Moonwell, Beefy, Pendle, Spectra, Makina, Uniswap v2/v3/v4) | P3 | `hpm-protocols` | Queued | Enum-dispatched `deposit`/`update`/`withdraw`/`swap`/`claim`/`borrow`/`repay` support |
| `BL-107` | Tier-2/Tier-3 Top-50 DeFi protocol adapter archetypes (ERC-4626, Morpho, Curve, Balancer, Lido, Spark, Compound v3, Fluid, Euler v2, Sky, Ethena, etc.) | P3 | `hpm-protocols` | Queued | >=50 protocols indexed in catalog & supported via reusable archetype adapters |
| `BL-108` | Multi-backend execution emitters (Weiroll, Makina merkle-guarded, Multicall3, raw calldata) & isolated signer | P3 | `hpm-flow`, `hpm-exec` | Queued | Exact calldata compilation & merkle policy proof generation verified in REVM; signer isolated |
| `BL-109` | Cross-chain bridge routing & RPC-only destination arrival verification (Across v3, CCTP v2, Stargate v2, CCIP, Relay, SuperchainERC20) | P3 | `hpm-bridge`, `hpm-flow` | Queued | Minimum-movement cross-chain optimization; fresh REVM re-sim + user confirmation post-arrival |
| `BL-110` | Foundry ephemeral Mainnet & Base real-EOA fork proof harness (**zero `vm.prank`**) | P3 | `hpm-sim` | Queued | Funded local EOA broadcasts signed txs proving full lifecycle on fresh Mainnet & Base forks |
| `BL-111` | RPC-only historical archive state & log reconstruction (archive upstream tier in `erpc`, block-by-timestamp index, arbitrary-wallet discovery, immutable `redb`/`rkyv` checkpoints) | P3 | `hpm-rpc`, `hpm-accounting` | Queued | Reconstructs arbitrary EVM address history strictly via `erpc` with zero hardcoded addresses |
| `BL-112` | Phase 3A Allocation & Clone-Budget Sweep (`Cow<'static, str>` / `&'static str` error & DTO statics, `Arc<str>`/`SmolStr` repeated IDs, `Arc<JsonAbi>` sharing, borrowed scope layers & `xtask alloc-budget` telemetry check) | P3 | `xtask`, `hpm-domain`, `hpm-registry`, `crates/hpm-*` | Queued | Zero static-literal `.to_owned()`/`.to_string()` on DTO/error paths, zero clone-to-validate/lookup patterns, `xtask alloc-budget` CI telemetry gate green |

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
| `BL-302` | Full DevSecOps scanner CI & pre-commit gate (`opengrep`, `gitleaks`, `semgrep`, `trivy`, `oxlint`, `cargo-deny`, `cargo-audit`, `terraform`, `kubeconform`, `codecov`) | P5 | `.github/`, `infra/` | Queued | Reproducible local install + all CI security/lint gates passing with zero high/critical findings |
| `BL-303` | Criterion benchmark suite comparing local Convex Router vs 1inch quotes across Mainnet & Base pairs | P5 | `benches/` | Queued | Published latency (`<50-200ms`), gas, and net-output comparison report |
| `BL-304` | Automated UX Validation Framework execution (`lintapple`, axe-core, CVD checks, Chrome DevTools MCP + Playwright/CUA, CLS=0) | P5 | `apps/web`, `tests/ux/` | Queued | Full scorecard pass across desktop/tablet/mobile & all themes + Opus 5.5 visual review sign-off |
| `BL-305` | Release packaging (`v0.1.0`), operational runbooks & self-hosted Reth node swap-in guide | P5 | Root, `docs/` | Queued | Clean build from fresh clone; complete runbook verified |
| `BL-306` | Local Minikube full-stack deployment manifests (`infra/k8s/`, `infra/helm/`, `infra/terraform/`) & E2E deployment test suite | P5 | `infra/`, `hpm-api`, `apps/web` | Queued | `kubeconform` + `trivy config` green; full stack (`erpc`, DBs/PVCs, OTEL, `hpm-api`, indexer/router, Next.js UI, Anvil smoke job) passes E2E on local Minikube |
