# HCL Position Manager (`hpm`) — Glacier Ledger

**Plan · Rehearse · Account.**

- **Documentation & Interactive API:** [somehowchris.github.io/hcl-position-manager](https://somehowchris.github.io/hcl-position-manager/) · **Rustdoc:** [/rustdoc/](https://somehowchris.github.io/hcl-position-manager/rustdoc/index.html) · **Agents:** [`/llms.txt`](https://somehowchris.github.io/hcl-position-manager/llms.txt) · [`AGENTS.md`](AGENTS.md)

HCL Position Manager (`hpm`) is a local-first, zero-custody DeFi position management, routing, and pre-execution safety engine built in strict, panic-free, first-party zero-`dyn` Rust (Edition 2024) paired with a Next.js 15 **Glacier Ledger ("Firn & Ice")** workbench.

Operators author composable, deeply nested multi-chain DeFi strategies (for example `WETH → wstETH → Aerodrome Slipstream CL → Pendle PT/YT/SY`) in declarative HCL2 pinned to SHA-256 protocol modules (`ADR-025`). Every strategy passes through a deterministic, fail-closed pipeline—**Compile → Flow DAG → Convex Route → Lower Concrete Calldata → Local REVM 42 Fork Rehearsal → Explicit `ExecutionId` Approval**—before exporting strictly unsigned EIP-1559 payloads or handing off to an isolated signer boundary.

---

## Core Architecture

- **Pure Typed HCL2 Compiler (`crates/hpm-hcl`)**: Lossless `hcl-edit` CST parser with multi-block recovery, `miette` source-span diagnostics, static economic-unit typing (`Quantity<AssetId>`), zero floating-point arithmetic, pure `U256` Stage-0 auto-compounding/sweep builtins (`ADR-027`), and TOCTOU-free content-addressed `.hcl` protocol module composition (`ADR-025`, zero `rhai`).
- **Terraform-Style Flow DAG & Multi-Backend Lowering (`crates/hpm-flow`, `crates/hpm-lowering`)**: Five-pass optimizer (read/approval pooling, witness-verified CoW netting `FC-06`, exact `U256` swap merging, resource serialization, and dual-mode cross-chain boundaries `parallel_pre_async` / `sequential_source_first`) lowering into **Enso Weiroll** (raw-data mode banned), **Makina Caliber v2**, **Multicall3**, or **RawCalldata**, sealed into a canonical `ExecutionId` *before* simulation (`ADR-016`).
- **Gas-Aware Convex Multi-Hop Router (`crates/hpm-routing`, `crates/hpm-pool-state`)**: Pure RPC-free 5-stage solver over CSR/SoA/`rkyv`/Roaring snapshots using pure-Rust `clarabel` (rotated SOCP, PowerCone, and concave hypograph cuts) + Frank-Wolfe + Dual Decomposition + discontinuous fixed-gas active-set pruning + Stage-4 exact `U256` sequential replay. In the **synthetic 10,000-pool in-memory CSR micro-benchmark** (`16.12 ms` baseline / `16.72 ms` in [`bench/results/latest.md`](bench/results/latest.md) on 2 vCPUs, zero network I/O), the benchmark measures in-memory CSR/bitmap lookup and 5-stage convex splitting latency on a fixed 10,000-pool synthetic graph; live on-chain pool discovery and hydration run separately through `hpm index` (`crates/hpm-indexer`) over JSON-RPC/eRPC, where wall-clock time scales with upstream RPC latency, factory count, and active CLMM tick-window depth.
- **Local REVM 42 Simulation & On-Chain Post-Condition Guard (`crates/hpm-sim`, `crates/hpm-fork-proofs`, `contracts/`)**: Executes exact Mainnet (`Osaka`/`BPO2`) and Base (`Fjord`/`Beryl` via `base-common-evm`) rules locally with seven pre-execution guards and the stateless, immutable [`HpmPostConditionGuard.sol`](contracts/src/HpmPostConditionGuard.sol) (6 proxy kinds including EIP-1967 Beacon & EIP-2535 Diamond, balance floors, zero residual allowance, Aave health factor, Compound/Moonwell shortfall). Real-EOA signed ephemeral Foundry forks prove **0-wei / 0-gas** REVM parity with **zero `vm.prank`**.
- **RPC-Only Pool Indexing, Dual Valuation & Claim-Graph Accounting (`crates/hpm-indexer`, `crates/hpm-accounting`)**: Discovers pools strictly from pinned factory contracts via JSON-RPC/eRPC across Base, Ethereum Mainnet, Optimism, and Arbitrum (zero third-party indexers), hydrates all 9 pool families fail-closed (`UniV2`, `AeroV2`, `UniV3`, `AeroCl`, `UniV4`, `CurveNg`, `Balancer`, `Pendle`, `Erc4626`) with active CLMM tick-window probing (`HydrateActiveWindow`), persists resumable `redb` watermarks, and advances incrementally via `DeltaSyncEngine` with L1/L2 reorg rollback. Deduplicates nested pledged receipts (`FC-09`), surfaces both accounting mark and realizable unwind proceeds in the user's base currency, and reconstructs arbitrary-wallet historical TWR/MWR/tax-lot ledgers strictly from archive JSON-RPC state via [`infra/erpc/`](infra/erpc/erpc.yaml).
- **Formally Model-Checked Cross-Chain Settlement (`crates/hpm-bridge`, `verification/tla/`)**: Durable `redb` saga with write-ahead nonce leasing and cross-saga atomic receipt reservation (`FC-07`), exhaustively verified in TLA+ / TLC across **26.8M** safety states and **3.36M** liveness states with **0 errors**.
- **Passive Zero-Custody CLI, OpenAPI 3.1 Backend & Glacier Ledger UI (`bins/hpm-cli`, `crates/hpm-api`, `apps/web/`)**: Interactive 11-subcommand `hpm` CLI, Axum 0.8 + `utoipa 5` SSE/WebSocket API with per-caller `X-HPM-Session` isolation, and a 6-route Next.js 15 / React 19 workbench (`66/66` OKLCH tokens, WCAG 2.2 AA/AAA + `CVD+`, `en-US`/`de-CH`, `CLS = 0.000000`, **Opus 5.5 95/100 LGTM**). Private-key crates are permanently banned from the web/API layer and isolated strictly to `crates/hpm-exec` (enforced by `deny.toml` and `xtask check-signer-isolation`).

---

## Repository Map

| Path | Contents |
| :--- | :--- |
| [`crates/`](crates/) | 19 Rust workspace library crates (`hpm-kernel`, `hpm-domain`, `hpm-registry`, `hpm-execution-ir`, `hpm-pool-state`, `hpm-rpc`, `hpm-hcl`, `hpm-flow`, `hpm-protocols`, `hpm-indexer`, `hpm-routing`, `hpm-lowering`, `hpm-sim`, `hpm-accounting`, `hpm-bridge`, `hpm-exec`, `hpm-runtime`, `hpm-api`, `hpm-fork-proofs`) |
| [`bins/hpm-cli/`](bins/hpm-cli/) | Interactive `hpm` binary (`init`, `check`, `protocols`, `index`, `plan`, `simulate`, `diff`, `execute`, `status`, `serve`, `analyze`) |
| [`apps/web/`](apps/web/) | Next.js 15.5 + React 19 + Tailwind v4 **Glacier Ledger ("Firn & Ice")** 6-route workbench (`/`, `/rails`, `/positions`, `/fleet`, `/analytics/history`, `/score`) + Playwright/axe-core E2E suite |
| [`contracts/`](contracts/) | Stateless [`HpmPostConditionGuard.sol`](contracts/src/HpmPostConditionGuard.sol), Foundry fuzz tests (`contracts/test/`), 118 RPC-verified contracts ([`manifest.toml`](contracts/manifest.toml)), and 80 SHA-256-pinned ABIs (`contracts/abis/`) |
| [`protocols/`](protocols/) | 35 content-addressed `.hcl` protocol modules (`13` archetypes, `21` concrete protocols, `catalog.hcl`) covering 58 protocols & 130 verified contract bindings ([`manifest.toml`](protocols/manifest.toml)) |
| [`verification/tla/`](verification/tla/) | Formal TLA+ specification ([`CrossChainSaga.tla`](verification/tla/CrossChainSaga.tla)) and exhaustive TLC safety & liveness configs |
| [`infra/erpc/`](infra/erpc/) | Strictly RPC-only [`erpc.yaml`](infra/erpc/erpc.yaml) (2-of-3 fail-closed quorum across Mainnet, Base, Optimism, Arbitrum) and [`docker-compose.erpc.yml`](infra/erpc/docker-compose.erpc.yml) |
| [`examples/`](examples/) | Three SHA-256-pinned Base HCL strategies (`01-aave-v3-lending`, `02-aerodrome-cl-autocompound`, `03-base-stablecoin-portfolio`), **plan-only today** (they compile and plan; their verbs do not lower to executable bytes yet), plus schema `2.0.0` desired-state targets under `examples/desired-state/` — see [`examples/README.md`](examples/README.md) |
| [`xtask/`](xtask/) | Workspace governance & invariant runners (`no-dyn`, `check-signer-isolation`, `verify-contracts`, `verify-protocols`, `alloc-budget`, `check-heldout`, `protocols pin`, `emit-ui-fixtures`) |
| [`docs/`](docs/) | OpenSpec technical specs (`01`–`13`), ADRs, DevSecOps research, independent verification reports, and external audit logs — indexed in [`docs/INDEX.md`](docs/INDEX.md), [`PLAN.md`](PLAN.md), [`STATE.md`](STATE.md), [`PRODUCT.md`](PRODUCT.md), and [`DESIGN.md`](DESIGN.md) |
| [`bench/`](bench/) | Reproducible 2-vCPU-pinned Criterion benchmark harness ([`run-2vcpu.sh`](bench/run-2vcpu.sh)) and committed baselines ([`latest.md`](bench/results/latest.md)) |

---

## Setup & Verification Guide

### Prerequisites

| Tool | Required Version / Purpose |
| :--- | :--- |
| **Rust Toolchain** | `rustc 1.100+` (Edition 2024, `rustfmt`, `clippy`) + [`cargo-nextest`](https://nexte.st/) |
| **Foundry** | `forge` / `anvil` / `cast` `1.10.0+` (Solidity guard fuzz tests & ephemeral fork proofs) |
| **Node.js** | `Node 22+` (or `24`) + `npm` (Next.js 15.5 Glacier Ledger UI, `oxlint`, Playwright E2E) |
| **Java (Optional — TLA+)** | OpenJDK `21+` + SHA-256-verified `tla2tools.jar v1.7.4` (TLC exhaustive model checking) |
| **Python 3 (Optional — Palette)** | `python3` (`3.12+`) for [`scripts/verify-palette.sh`](scripts/verify-palette.sh) OKLCH/WCAG/CVD math checks |
| **Docker (Optional — eRPC / Bench)** | Docker Compose for local [`infra/erpc/`](infra/erpc/) proxy and 2-vCPU benchmarks |

### 1. Build & Verify the Rust Workspace

```bash
# Format, strict zero-warning Clippy, and Rustdoc checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# Build Solidity test fixtures used by REVM/fork integration tests, then run all 496 Rust tests
(cd contracts && forge build)
cargo nextest run --workspace --locked

# Optional: run the 2 live public-RPC Mainnet & Base real-EOA fork proofs (requires internet RPC access)
cargo nextest run -p hpm-fork-proofs --run-ignored ignored-only --locked
```

### 2. Run Workspace Invariant & Security Gates (`xtask`, Foundry, Palette)

```bash
# First-party zero-dyn AST scan, signer custody isolation, registries, allocation budget & UI fixtures
cargo run --locked -p xtask -- no-dyn
cargo run --locked -p xtask -- check-signer-isolation
cargo run --locked -p xtask -- verify-contracts
cargo run --locked -p xtask -- verify-protocols
cargo run --locked -p xtask -- alloc-budget --fail-on-regression
cargo run --locked -p xtask -- emit-ui-fixtures

# Solidity HpmPostConditionGuard build + 30 unit & fuzz tests (zero vm.prank)
(cd contracts && forge build --sizes && FOUNDRY_PROFILE=ci forge test -vvv)

# OKLCH 66/66 sRGB gamut, WCAG 2.2 AA/AAA, APCA & Machado-2009 CVD+ verification
./scripts/verify-palette.sh
```

### 3. Run the Interactive CLI (`hpm`) & Base HCL Examples

A release build takes longer to compile than a debug build, but `check` and `serve` compile requests run several times faster.

```bash
# Build the CLI binary
cargo build --release -p hpm-cli --bin hpm

# Strictly validate and plan the SHA-256-pinned Base HCL strategies
target/release/hpm check --strict examples/01-aave-v3-lending.hcl
target/release/hpm check --strict examples/02-aerodrome-cl-autocompound.hcl --var gas_cost_usdc=0.45 --var swap_fee_bps=25
target/release/hpm plan examples/03-base-stablecoin-portfolio.hcl --var total_capital_usdc=100000

# Inspect the 35-module / 58-protocol declarative HCL catalog
target/release/hpm protocols list
```

### 4. Start the Local eRPC Gateway, Rust API & Glacier Ledger Web UI

```bash
# (Optional) Launch the local RPC-only eRPC proxy on 127.0.0.1:4000
docker compose -f infra/erpc/docker-compose.erpc.yml up -d

# Generate a fresh ephemeral session token in-memory (never commit or hardcode secrets)
export HPM_SESSION_TOKEN="$(openssl rand -hex 32)"

# Terminal 1: Start the Axum/utoipa OpenAPI 3.1 backend (127.0.0.1:8787)
target/release/hpm serve \
  --bind 127.0.0.1:8787 \
  --rpc-mainnet http://127.0.0.1:4000/main/evm/1 \
  --rpc-base http://127.0.0.1:4000/main/evm/8453

# Terminal 2: Install, typecheck, lint, build, and start the Glacier Ledger UI (127.0.0.1:3000)
cd apps/web
npm ci
npm run typecheck
npm run lint
npm run build
HPM_SESSION_TOKEN="${HPM_SESSION_TOKEN}" HPM_API_INTERNAL_URL="http://127.0.0.1:8787" npm run start
```

> **Note on Custody:** Both `hpm serve` and `apps/web` enforce strict zero-custody operation. Private keys, mnemonics, and keystore passphrases are rejected fail-closed (`400 HPM-CUSTODY-REJECTED`); the workbench stops at certificate-bound unsigned EIP-1559 payloads.

### 5. Run TLA+ / TLC Formal Verification

```bash
TLA_JAR="/tmp/tla2tools.jar"
curl -fsSL "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar" -o "${TLA_JAR}"
echo "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88  ${TLA_JAR}" | sha256sum --check --strict

# Safety (8 invariants — 26,839,159 generated / 2,878,081 distinct states, depth 33)
java -XX:+UseParallelGC -cp "${TLA_JAR}" tlc2.TLC -workers auto -deadlock \
  -config verification/tla/CrossChainSaga.cfg verification/tla/CrossChainSaga.tla

# Liveness + action safety (3 temporal properties — 3,360,323 generated / 507,887 distinct states)
java -XX:+UseParallelGC -cp "${TLA_JAR}" tlc2.TLC -workers auto -deadlock \
  -config verification/tla/CrossChainSagaLiveness.cfg verification/tla/CrossChainSaga.tla
```

---

## Verification Snapshot (`v0.4.0-ui`)

| Gate | Scope | Verified Result |
| :--- | :--- | :--- |
| **Rust Unit, Integration & Live Forks** | 21 workspace members (`crates/*`, `bins/hpm-cli`, `xtask`) | **496/496** active `cargo-nextest` + **2/2** live Mainnet/Base real-EOA RPC forks (**498/498** PASS) |
| **Rust Safety & Hygiene** | `clippy -D warnings`, `xtask no-dyn`, `xtask check-signer-isolation`, `xtask alloc-budget` | **0** `dyn` (213 files), **0** `unsafe`, **0** prod `unwrap`/`expect`/`panic!`, **0** `vm.prank`, `alloy-signer-local` isolated to `hpm-exec` (490 pkgs) |
| **Solidity Guard & Fuzzing** | [`HpmPostConditionGuard.sol`](contracts/src/HpmPostConditionGuard.sol) + Slither + Forge | **30/30** tests (`10` fuzz suites × `1,024` = `10,240` runs), **0** `vm.prank`, Slither exit `0` |
| **Formal Verification (TLA+ / TLC)** | [`CrossChainSaga.tla`](verification/tla/CrossChainSaga.tla) (`FC-01`, `FC-07`) | **26,839,159** safety states + **3,360,323** liveness states, **0** errors |
| **2-vCPU Micro-Benchmarks** | Criterion suites over in-memory fixtures ([`bench/results/latest.md`](bench/results/latest.md)) | **Synthetic** 10,000-pool in-memory CSR routing e2e **`16.12 ms`** baseline / **`16.717 ms`** latest (Clarabel `2.298 ms`, zero RPC I/O); 100-pos HCL compile `2.642 ms`; 250-pos 5-pass DAG `2.241 ms` (live `hpm index` RPC discovery/hydration wall-clock time scales separately with upstream RPC latency, factory count, and CLMM tick-window depth) |
| **Glacier Ledger UI & A11y QA** | `oxlint`, `tsc`, `next build`, Playwright + `axe-core`, Palette math | **52/52** Playwright PASS, **38** WCAG 2.2 `axe-core` runs (**0** violations), **`CLS = 0.000000`**, **66/66** OKLCH tokens, **Opus 5.5 95/100 LGTM** |
| **Held-Out Live Analytics (`M4-HO`)** | 3 real on-chain wallets × Mainnet & Base archive RPCs ([report](docs/reviews/heldout-analytics-validation.md)) | **6/6** PASS, `21` active positions blindly discovered, `18/18` SHA-256 CSV/JSON exports, **0** hardcoded addresses (`ADR-010`) |
| **DevSecOps & Supply Chain** | `.github/workflows/{ci,evm-security}.yml` | `opengrep v2.1.0` (**0** findings), `gitleaks`, `trivy v0.76.2`, `cargo-deny`, `cargo-audit` |

> **Roadmap Note:** Milestones `M0`–`M4` and `M4-HO` are delivered on `main` (`v0.4.0-ui`). Phase 5 (`M5` / `M5-K8S`: isolated Creusot formal proofs, TLAPS unbounded inductive proofs, Kubernetes/Helm/Minikube full-stack deployment manifests, and comparative router benchmarks vs. 1inch) is tracked in [`plan/MILESTONES.md`](plan/MILESTONES.md).

---

## Companion Academic & Empirical Reporting

This repository was developed as part of the FHNW study module *KI-gestütztes Programmieren (KIP)*. The companion **Exposé**, **Final Development Report**, visual audit artifacts, and reproducible **NLP / Marimo analysis** of the human–AI multi-agent development traces are published at:

- **Reporting Repository:** [https://github.com/somehowchris/kip-reporting](https://github.com/somehowchris/kip-reporting)

---

## License

Dual-licensed under **MIT OR Apache-2.0** (see [`Cargo.toml`](Cargo.toml)).
