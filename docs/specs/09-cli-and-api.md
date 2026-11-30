# 09 — Interactive CLI & Backend API Specification

- **Spec ID**: `SPEC-09`
- **Status**: `DRAFT-READY` (Wave 1 OpenSpec Deliverable)
- **Owner**: `@ui-ux-architect`
- **Aligned With**: `01-hcl-language.md`, `02-flow-graph-and-execution.md`, `03-revm-and-fork-verification.md`, `04-position-accounting.md`, `05-protocols-and-contracts.md`, `06-convex-routing-and-indexing.md`, `07-cross-chain-bridging.md`, `08-erpc-and-data-layer.md`, `10-ui-ux-design-system.md`, `11-ux-validation-framework.md`
- **Canonical Crates & Packages**: `crates/hpm-domain`, `crates/hpm-api`, `bins/hpm-cli`, `packages/api-client`
- **Schema Version**: `1.0.0` for API DTOs and schema-1.x plans; schema-2.0.0 strategies are planned and applied by the CLI (`hpm.plan/2` artefacts); API v2 DTOs follow in DS-6.
- **Amended**: 2026-11-30 by decision D2 and [ADR-029](../adr/029-accounts-enforcement-approval-and-state.md) (commands `plan`, `apply`, `import`, `state`; `diff` removed; approval digest and per-signature gate), design DD-15 (external quote flags removed in DS-3) and D6 (`INV-CLI-08` exception)

---

## 1. Architectural Mandate & Non-Negotiable Guards

This specification defines the operator and programmatic control planes of the **HCL Position Manager (`hpm`)**:

1. **Interactive CLI (`bins/hpm-cli` -> binary `hpm`)**: A fast, guided Rust terminal workstation built on `clap` v4, `miette` v7 rich source-span diagnostics, and interactive terminal micro-interactions for authoring, checking, indexing, planning, applying, importing, inspecting state, monitoring, and historically analyzing hundreds of nested multi-chain DeFi positions.
2. **Backend API (`crates/hpm-api`)**: A typed `axum` + `utoipa` (OpenAPI 3.1) HTTP/SSE/WebSocket server powering the Next.js Web UI (`10-ui-ux-design-system.md`) with zero-drift OpenAPI -> TypeScript codegen, OpenTelemetry distributed tracing, and full Kubernetes/Minikube deployment readiness (`/healthz`, `/readyz`, `/metrics`).

### 1.1 Hard System Invariants

| Invariant ID | Rule | Enforcement Mechanism |
|---|---|---|
| `INV-CLI-01` | **Zero `dyn` in First-Party Code & Public Interfaces** | All first-party `crates/hpm-*` and `bins/hpm-*` handlers, formatters, event stream encoders, Axum application state services, and dispatch boundaries use concrete generics or closed `enum` dispatch (`SwapRouter`, `BridgeAdapter`, `ProtocolAdapter`). Enforced by workspace lints + `cargo xtask no-dyn`. *(Transitive ecosystem internals such as `miette::Report` / `tokio` stay strictly at outer edge boundaries; optional Rhai tooling is strictly off-path and never runs in executable plan compilation.)* |
| `INV-CLI-02` | **Zero Panics / Unwraps / Expects** | Production code in `crates/hpm-domain`, `crates/hpm-api`, and `bins/hpm-cli` MUST NEVER call `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or unchecked indexing. All errors propagate via `thiserror` and `DiagnosticEnvelope`. |
| `INV-CLI-03` | **Minimal `Box` and Zero Unnecessary Clones** | Prefer borrowed slices (`&str`, `&[u8]`), `Cow<'_, str>`, dense index handles (`GraphIdx`, `u32` bundle/boundary IDs), and `Arc` strictly for shared immutable Axum state or read-only snapshots. |
| `INV-CLI-04` | **Strict RPC-Only Runtime Data** | Neither `hpm` nor `hpm-api` may query DefiLlama, Subgraphs, Dune, Etherscan, or proprietary Alchemy/Moralis APIs at runtime. All live AND historical chain reads, pool refreshes, event logs, and bridge arrival proofs route exclusively through local `erpc` (`08-erpc-and-data-layer.md`). |
| `INV-CLI-05` | **No External Quote or Simulation APIs in Plan or Apply** | `hpm plan` and `hpm apply` SHALL NOT call any external swap-quote or simulation API. `--compare-1inch`, `--one-inch-url` and `--one-inch-api-key-file` are removed with the `--swap-*` flags in DS-3 (design DD-15, *owner-confirmed 2026-11-30*); `benches/router_vs_1inch.rs` and `hpm-sim`'s offline external-quote verifier remain as tooling. The expected output of a swap is the simulated output of its exact bytes at the pinned block (`hpm-sim`); no protocol quoter is called (design §5.5, §9.3). Until DS-3, schema-1.x `--compare-1inch` quotes keep passing 100% local `revm` simulation and the scam/drain checks; external simulation APIs (e.g. Tenderly) stay strictly forbidden. |
| `INV-CLI-06` | **Signer Isolation & Zero Secrets Over HTTP/Telemetry** | Only `crates/hpm-exec` (and test-only `crates/hpm-fork-proofs`) may hold signer dependencies (`xtask check-signer-isolation`). `crates/hpm-api` NEVER accepts, stores, logs, or emits private keys, mnemonics, or raw secrets. The API returns verified unsigned EIP-1559 payloads + `ExecutionId`/`approval_digest`; signing happens client-side (browser/hardware wallet) or via isolated CLI `hpm-exec`. Safe owner signatures are produced by `hpm-exec` from keystores (`--sign-safe-as`) or imported (`--safe-signatures`); `approveHash` is an EOA executable. The Safe Transaction Service is not used (`ADR-001`). Fork-proof keys come from `hpm_exec::write_encrypted_keystore`; no command takes a private-key flag. |
| `INV-CLI-07` | **Sealed Executables, Approval Digest & Per-Signature Gate (`ADR-029` §6)** | For schema 2.0.0, `hpm plan` lowers every executable to exact bytes before simulation and prints the plan approval digest over the intent id, executable ids in order, fee, cancel-fee and gas ceilings and expiry. `hpm apply <FILE>` requires the strategy file, refuses an artefact whose desired or provider digest differs from the file's, recomputes the intent id from the artefact's intent set and every executable id and the digest itself (`E8100`), gates with the file's mandate, and before each signature pins a fresh gate block, re-observes, re-simulates the exact bytes (`E8102`), then simulates the signed envelope from the real submitter (`E8104` on fee or gas above the ceilings). Interactively the user types the first 6 hex characters of the digest `apply` computed; non-interactive `apply` requires `--plan` and `--approve 0x<64 hex>` (the full digest), plus `--accept-irreversible` and `--accept-recipient` where they apply. A stuck transaction may be re-priced within the ceilings with the same bytes, and is cancelled at expiry. Schema 1.x keeps `--approve-digest` on `hpm execute` (byte-identical `ExecutionId`/`approval_digest`, lowered before simulation) until DS-6. No blind `--yes`. |
| `INV-CLI-08` | **Held-Out Historical Analytics Discipline** | Historical analytics CLI and API endpoints MUST be 100% general for any arbitrary EVM address via RPC-only (`erpc`). Zero hardcoded, cached, or special-cased results are permitted for held-out benchmark addresses. Sole exception (owner decision D6): the desired-state example 04 names held-out account `HO-02` as its holder; fork proofs read it from that file's `# hpm:import` markers at run time, CI masks it, and no crate, binary, fixture or public doc names it (`xtask check-heldout`). |

---

## 2. Canonical Workspace Wiring & Shared DTO Alignment

All CLI JSON output (`--format json`) and `hpm-api` responses serialize the canonical types defined in `crates/hpm-domain` (`schema_version: "1.0.0"`), matching `01-hcl-language.md` through `08-erpc-and-data-layer.md` and `10-ui-ux-design-system.md` 1:1 (incorporating the GPT-6.2-sol crate DAG):

```text
workspace/
├── crates/
│   ├── hpm-kernel/        # Creusot-verified pure math, conservation, DAG & slippage invariants (-> ∅)
│   ├── hpm-domain/        # Closed enums, DiagCode E0xxx..E8xxx, canonical JSON DTOs (schema 1.0.0)
│   ├── hpm-registry/      # ContractRef / VerifiedContract / contracts/manifest.toml loader
│   ├── hpm-execution-ir/  # Typed ExecutionIr, ProgramId, ExecutionId, availability epochs
│   ├── hpm-pool-state/    # Pure pool snapshot buffers (CSR + SoA + rkyv/redb; zero RPC dep)
│   ├── hpm-rpc/           # ErpcClient (http://127.0.0.1:4000/main/evm/{chain_id}), Multicall3, archive
│   ├── hpm-hcl/           # Stage 1 HCL parser, template expander, ABI/bytecode/codehash verifier
│   ├── hpm-flow/          # Terraform DAG planner, pooling/netting/swap-merge/min-bridge passes
│   ├── hpm-protocols/     # Top-50 ProtocolAdapter closed enum
│   ├── hpm-indexer/       # RPC-only pool & historical checkpoint indexer (populates hpm-pool-state)
│   ├── hpm-routing/       # Pure Angeris CFMM convex multi-hop router (consumes hpm-pool-state; ZERO RPC)
│   ├── hpm-lowering/      # Lowers ExecutionIr -> concrete Weiroll/Makina/Multicall3/Raw bytes BEFORE sim
│   ├── hpm-sim/           # 100% local REVM + alloy-evm + base-common-evm simulator (ADR-013 pins, D4)
│   ├── hpm-accounting/    # Nested claim-deduplicated position tree, DualValuation, TWR/MWR history
│   ├── hpm-bridge/        # BridgeProtocol closed enum + RPC-only ArrivalVerifier + durable saga
│   ├── hpm-exec/          # Isolated signer/broadcaster + nonce leases (ONLY prod signer crate)
│   ├── hpm-runtime/       # Orchestrates hcl -> flow -> indexer/routing -> lowering -> sim -> exec
│   └── hpm-api/           # axum 0.8 + utoipa OpenAPI 3.1 + SSE/WS + /healthz /readyz /metrics
├── bins/
│   └── hpm-cli/           # clap v4 + miette v7 interactive CLI binary (`hpm`)
├── crates/hpm-fork-proofs/ # Ephemeral Mainnet/Base signed-EOA Foundry fork proofs (zero vm.prank)
├── integrations/          # Isolated Reth ExEx workspaces (hpm-reth-mainnet, hpm-reth-base)
└── packages/
    └── api-client/        # OpenAPI -> TypeScript codegen + typed fetch/SSE hooks for Next.js
```

> **Numeric Precision Invariant**: Every raw onchain amount (`U256`/`I256`) serializes as a base-10 string (`DecimalIntString`), every base-currency valuation serializes as a fixed-scale decimal string (`FixedDecimalString`), and every rate/spread serializes as signed integer basis points (`i32`). IEEE-754 floats (`f64`) are forbidden in accounting totals, token deltas, and signing digests.

---

## 3. Interactive CLI Specification (`hpm`)

### 3.1 Command Tree, Global Flags & Exit Codes

```text
hpm [GLOBAL_FLAGS] <COMMAND> [COMMAND_FLAGS]
```

| Global Flag | Env Var | Default | Purpose |
|---|---|---|---|
| `-c, --config <PATH>` | `HPM_CONFIG` | `./hpm.toml` | Project manifest (chains, base currency, policy caps; `[runtime] mode = "production" \| "local-fork"`, §3.2 NDJSON events and config) |
| `--erpc-url <URL>` | `HPM_ERPC_URL` | `http://127.0.0.1:4000` | Local `erpc` gateway (strict RPC-only) |
| `--base-currency <SYM\|ADDR>` | `HPM_BASE_CURRENCY` | From `hpm.toml` | Accounting denominator override (`USDC`, `ETH`, `cbBTC`, or ERC-20 address) |
| `--format <FMT>` | `HPM_FORMAT` | `human` (TTY) / `json` (pipe) | `human`, `json`, `ndjson`, `compact` |
| `--non-interactive` | `HPM_NON_INTERACTIVE` | `false` | Disables TTY prompts; fails closed if explicit confirmation/input missing |
| `--color <WHEN>` | `NO_COLOR` | `auto` | `auto`, `always`, `never` (honors `NO_COLOR`; glyphs always carry every state) |
| `--theme <THEME>` | `HPM_CLI_THEME` | `glacier-dark` | `glacier-dark` (Basalt), `glacier-light` (Alabaster), `high-contrast`, `cvd-plus` |
| `--locale <BCP47>` | `HPM_LOCALE` | `en-US` | Locale-aware number/date formatting (`en-US`, `de-CH`, `fr-CH`, etc.) |
| `-v, --verbose` | `RUST_LOG` | `info` | Structured tracing to `stderr` (`stdout` stays clean for JSON/piping) |

| Exit Code | Symbol | Meaning |
|---:|---|---|
| `0` | `EXIT_OK` | Command succeeded cleanly |
| `1` | `EXIT_COMPILE_ERROR` | Stage 1 HCL parse, schema, ABI, type, effect, or codehash error (`E0xxx`–`E4xxx`) |
| `2` | `EXIT_POLICY_OR_RISK_BLOCK` | Risk/policy gate blocked execution (`E5xxx`: drain cap, codehash drift, unlimited approval) |
| `3` | `EXIT_SIMULATION_REVERT` | Local REVM simulation reverted or post-condition assertion failed |
| `4` | `EXIT_USER_ABORTED` | Operator declined confirmation at Pre-Execution Safety Screen or async boundary |
| `5` | `EXIT_RPC_OR_INDEX_ERROR` | `erpc` unreachable, archive block unavailable, or pool index stale beyond max drift |
| `6` | `EXIT_EXECUTION_PARTIAL` | Run paused: cross-chain run at `AsyncBoundary` (schema 1.x, resumable via `hpm status --resume <run_id>`) or `hpm apply` paused (schema 2.0.0; resume with `hpm apply`) |
| `7` | `EXIT_USAGE_ERROR` | Invalid CLI flags, missing config, or invalid `approval_digest` |
| `8` | `EXIT_PLAN_HAS_CHANGES` | Only with `hpm plan --detailed-exitcode`: the plan contains changes |

### 3.2 Core Commands & Interactive Micro-Interactions

Commands: `init`, `check`, `index`, `plan`, `apply`, `import`, `state`, `status`, `simulate` and `execute` (schema 1.x only, until DS-6), `analyze`, plus `protocols` and `serve` (unchanged). `hpm diff` is removed in DS-1 (decision D2); its role is the diff step of `hpm plan`.

#### 1. `hpm init [DIR]` — Guided Project Wizard
Interactive step-by-step setup (with flags for non-interactive CI scaffolding):
1. **Chains & eRPC Probe**: Multi-select chains (`Ethereum Mainnet [1]`, `Base [8453]`, L2s) with live `erpc` latency & head block check.
2. **Base Currency**: Select default denominator (`USDC`, `ETH`, `cbBTC`, or custom address verified via `erpc` `symbol()`/`decimals()`).
3. **Account**: holder kind (`eoa` or `safe`, with its submitter account) and address; no execution backend is chosen (schema 2.0.0). *(The schema-1.x wizard still offers `weiroll`, `makina`, `multicall3` or `raw_calldata` until the templates move in DS-6.)*
4. **Cross-Chain Async Strategy**: Choose default `parallel_pre_async` (execute Chain A + independent Chain B atomics immediately; pause bridge-dependent steps until destination arrival) or `sequential_source_first` (execute Chain A + bridge first; execute all Chain B atomics after settlement).
5. **Risk & Scam-Drain Mandate**: Configure `max_slippage_bps` (default `50`), `inefficiency_warn_bps` (default `100`), `max_net_loss_block_bps` (default `250`), and `require_verified_codehash = true`.
- **Outputs**: Emits `hpm.toml`, `positions/main.hcl` (example nested `WETH -> wstETH -> Aerodrome v2 LP (or Beefy ERC-4626 wrapper vault over Aerodrome Slipstream) -> Pendle PT/YT/SY` template), and `contracts.lock.toml`.

#### 2. `hpm check [PATH...]` — Stage 1 Static Verification & `miette` Diagnostics
- Runs compile/transpile-time verification (`hpm-hcl`): syntax, template expansion, contract JSON ABI / raw bytecode / verified contract-hash checks (`contracts/manifest.toml` + optional `--verify-codehash` via `erpc`), ABI selector/type checks, 3-stage effect boundaries, and policy validation.
- Renders canonical `DiagnosticEnvelope` (`E0xxx..E8xxx`) via `miette::GraphicalReportHandler` with source spans, secondary labels, `Candidates`/`Expected` evidence, and interactive quick-fix picker:
  `Found 2 machine-applicable fixes (W3014 checksum, E1105 call syntax). [y] Apply all / [r] Review diff / [n] Skip`
- Flags: `--strict`, `--fix`, `--watch` (`<50ms` incremental feedback loop).

#### 3. `hpm index [sync|status|prune]` — RPC-Only Pool & Historical Checkpoint Indexer
- Refreshes the local CSR+SoA pool graph (`redb` + `rkyv` zero-copy mmap snapshots) strictly through `erpc` (`Multicall3` batched reads + `eth_getLogs` delta sync).
- Flags: `sync [--chains 1,8453] [--protocols aerodrome,uniswap_v4,pendle] [--full]`, `status`, `prune`.
- Displays live per-chain/protocol progress lanes, indexed pool counts, snapshot age, and eRPC p50/p95 latency without flickering.

#### 4. `hpm plan [PATH]` — Terraform-Style Multi-Position Flow DAG Compiler
- **Schema 2.0.0:** `hpm plan <FILE> [--rpc-url URL] [--out PLAN.json] [--json] [--detailed-exitcode] [--validity SECS] [--max-fee-gwei N] [--events PATH|-]`. Observes at one pinned block per chain (`latest − 2` on Base, `latest − 1` on Ethereum; `latest` only in local-fork mode), diffs, evaluates policies, routes residual deficits, simulates every step and writes the `hpm.plan/2` artefact with `--out`. Row markers: `+` create, `~` update, `-` destroy, `-/+` replace, `=` unchanged, `defer` (earliest time), `blocked` (code and reason), `next` (next round), `refused` (`E7100`/`E7103`), `state` (state-only change). Each step shows its enforcement modes, gas, reversibility labels ("irreversible until <date>", "permanent", "exit is queued (<n> days)"), full recipient addresses and unfed destinations. Removed for schema 2.0.0: `--var`, `--backend`, `--async-mode` and `--guard-address` (the v2 path reads the guard from its CREATE2 manifest entry); `--swap-in`, `--swap-out`, `--swap-amount`, `--compare-1inch`, `--one-inch-url` and `--one-inch-api-key-file` leave in DS-3 (design DD-15). Schema-1.x files keep today's flags (`hpm plan --help`) until DS-6.
- **Schema 1.x:**
- Flags (as `hpm plan --help` lists them for schema 1.x): `--var KEY=VALUE` (repeatable), `--backend weiroll|makina|multicall3|raw_calldata`, `--async-mode parallel_pre_async|sequential_source_first`, `--json`, and the opt-in local comparison `--compare-1inch` with `--one-inch-url`, `--one-inch-api-key-file`, `--swap-in`, `--swap-out`, `--swap-amount`, `--rpc-url` and `--guard-address` (the local convex router is the default; the 1inch flags leave in DS-3, design DD-15). There is no `--var-file`, `--target` or `--out` on the schema-1.x path.
- Executes Stage 1 compile + Stage 2 offchain reads + local convex multi-hop gas-aware routing (`hpm-routing`) + DAG optimization passes (`hpm-flow`: pooling redundant actions, netting opposing flows, merging multi-position swaps, race elimination, minimum-movement bridging).
- Displays Optimization Telemetry Summary + ASCII/Unicode `FlowGraph` + interactive bundle inspector (`↑/↓` navigate nodes, `Enter` view ABI arguments & pool splits, `s` chain directly into `hpm simulate`).

#### 5. `hpm simulate <PLAN_ID|PATH>` — 100% Local REVM Simulation & Fork Proof
- **Schema 1.x only.** Every schema-2.0.0 plan step carries its own simulation; `hpm simulate` on a 2.0.0 file is a usage error pointing to `hpm plan`.
- Flags: `--block <NUM|latest>`, `--trace`, `--fork-verify` (runs Foundry ephemeral Mainnet/Base fork verification using a real derived local EOA with real signed transactions — **strictly NO `vm.prank` / `anvil_impersonateAccount`**, per `03-revm-and-fork-verification.md`).
- Runs `hpm-sim` (the qualified `revm` / `alloy-evm` / `base-common-evm` stack of `ADR-013` as amended by D4, [SPEC-03](./03-revm-and-fork-verification.md) §5.1, over `erpc`) and `hpm-accounting` Dual Valuation (`onchain_mark` vs `realizable_unwind`).
- Outputs complete `SimulationReport` and deterministic `certificate.approval_digest`.

#### 6. `hpm apply <FILE>` — Gated Execution of an Approved Desired-State Plan
- **Synopsis:** `hpm apply <FILE> [--plan PLAN.json] [--approve 0x<64-hex>] [--accept-irreversible] [--accept-recipient ADDR]... [--keystore PATH --passphrase-file PATH] [--unsigned-out PATH] [--submit-signed PATH] [--safe-signatures PATH] [--sign-safe-as PATH]... [--reject-safe-nonce N] [--no-wait] [--rpc-url URL] [--json] [--events PATH|-]`.
- Schema 2.0.0 only; a schema-1.x file is a usage error pointing to `hpm execute`. `apply` always takes the strategy `FILE` and refuses an artefact whose desired or provider digest differs from the file's (`E8100`); the gates use the file's mandate.
- Without `--plan` it plans, prints the plan and asks for the first 6 hex characters of the approval digest it computed itself. Non-interactively it requires `--plan` and `--approve` with the full `0x`-prefixed 32-byte digest; a run with an irreversible effect also needs `--accept-irreversible` (`E8109`), and a first transfer to a recipient `--accept-recipient <ADDR>` (`E8108`).
- Executes one gated executable at a time ([SPEC-13](./13-desired-state-engine.md) §3): fresh gate block, re-observation, re-simulation of the exact bytes, signing in `hpm-exec`, simulation of the signed envelope from the real submitter, durable pending record, then broadcast. A failed gate aborts the run and the user re-plans; `apply` never re-plans.
- With an active run in `state.redb`, `hpm apply` resumes it after recovery. `--unsigned-out` records the step as `Exported` and exports only the next envelope with its gate certificate (later bytes depend on receipts); `--submit-signed` submits the returned signed bytes after simulating them. Safe signatures come from `--sign-safe-as` keystores or `--safe-signatures` files; `--reject-safe-nonce` burns an outstanding Safe nonce. `--no-wait` returns after broadcast. Keystores only (`INV-CLI-06`).

#### 7. `hpm execute <PLAN_ID|PATH>` — Guided Multi-Chain Execution & Async Orchestrator
- **Schema 1.x only until DS-6.** A schema-2.0.0 file is a usage error pointing to `hpm apply`; `execute` is removed with the schema-1.x path in DS-6 (decision D2, design DD-34).
- Flags: `--signer walletconnect|eip1193|eip712-qr|keystore` (hardware wallets such as Ledger/Trezor connect strictly via WalletConnect, EIP-1193 browser bridge, or EIP-712 QR clear signing — zero `alloy-signer-ledger` / `alloy-signer-trezor` Rust SDK crates are permitted in the workspace `deny.toml`!), `--async-mode parallel_pre_async|sequential_source_first`, `--approve-digest <BLAKE3>`, `--max-block-drift <N>` (default `2`), `--dry-run`.
- Mandatory step-by-step lifecycle:
  1. Fresh local REVM simulation at current pinned head blocks.
  2. Mandatory **Pre-Execution Safety Screen** (Section 3.3).
  3. Explicit operator confirmation (tiered by risk/value).
  4. Broadcast Phase A bundles eligible prior to the first `AsyncBoundary` (under `parallel_pre_async`: Chain A atomics + independent Chain B atomics; under `sequential_source_first`: Chain A atomics + bridge only).
  5. Persist durable checkpoint journal in `redb` (`run_id`, tx hashes, nonces, bridge intent IDs).
  6. Poll destination chain via `erpc` (`BridgeArrivalCheck`: receipt logs + destination balance proof).
  7. **Async Boundary Re-Simulation Gate**: Upon arrival, refresh destination pool state via `erpc`, run a fresh local REVM simulation on post-async bundles, display a **new Pre-Execution Safety Screen** showing any market drift since Phase A, and require explicit operator re-approval before Phase B broadcast.

#### 8. `hpm import <FILE> <ADDRESS> [<ID>] [--discover]` — Bind an Existing Resource
- Observes the resource at a pinned block with the given id, evaluates the provider's `owned` and `refuse` rules and the NFT custody check (an approved address or operator is `E6113`), and writes a managed binding to `state.redb`. `ADDRESS` is a resource address such as `position.mag7["nvda"]` (quoted by the shell).
- `--discover` only lists candidates from wallet discovery (with the pinned gauge-membership check for staked NFTs); it binds nothing.

#### 9. `hpm state list | show <ADDRESS> | pending | earmarks | runs | forget <ADDRESS>` — Inspect Desired-State Records
- Reads `state.redb` (bindings, pending records, earmarks, apply runs). `forget` stops managing a resource and never sends a transaction.

#### 10. `hpm status [RUN_ID]` — Live Checkpoint & Async Recovery Monitor
- `hpm status` (execution journal and sagas) stays separate from `hpm state` (bindings, pending, earmarks, runs).
- Flags: `--resume <RUN_ID>` (resumes a paused `AsyncBoundary` cleanly after terminal/network interruption), `--watch`, `--history`, `--cancel <RUN_ID>`.
- Displays every `AtomicBundle` and `AsyncBoundary` lifecycle state, tx hashes, confirmed blocks, actual vs estimated gas, and bridge ETA.

#### 11. `hpm analyze [PATH]` — Fleet & Historical Analytics Engine (100s of Positions)
Supports BOTH **current fleet inspection** across hundreds of nested positions AND **Historical Time-Series Analytics** for any arbitrary EVM address (100% RPC-only via `erpc`):
- **Flags**:
  - `--address <EVM_ADDRESS>` (analyze ANY EVM address directly via RPC-only discovery & archive reconstruction — zero hardcoded address logic!)
  - `--from <ISO8601|UNIX_TS|BLOCK>` and `--to <ISO8601|UNIX_TS|BLOCK>` (historical analysis window)
  - `--interval <1h|6h|1d|1w|blocks:N>` (checkpoint cadence; default adaptive `1d`)
  - `--chains <1,8453,...>` (chains to reconstruct via `erpc`)
  - `--base-currency <SYM|ADDR>` (accounting denominator, e.g. `USDC`, `ETH`, `cbBTC`)
  - `--group-by chain|protocol|archetype|risk`, `--sort value|apr|spread_bps|pnl|health`, `--filter <EXPR>`
  - `--tree <POSITION_ID>` (recursive nested layer drilldown: `WETH -> wstETH -> Aerodrome -> Pendle`)
  - `--reconcile-export <PATH.csv|PATH.json>` (deterministic reconciliation export for side-by-side comparison against external analytics tooling)
- **Interactive Terminal Features**:
  - Fleet KPI bar + Dual Valuation summary (`Onchain Mark NAV` vs `Realizable Unwind NAV` + Fleet Exit Friction bps).
  - Separated layer totals: `Principal`, `NativeYield`, `SwapFees`, `IncentiveEmissions`, `FeesPaid`, `RealizedPnl`, `UnrealizedPnl`, plus TWR / MWR / Max Drawdown when `--from`/`--to` is supplied.
  - Virtualized scrollable table (scales smoothly to 500+ positions) with Unicode sparklines (`▁▂▃▄▅▆▇█`), anomaly badges, ASCII equity-curve & spread chart, and `Enter` drilldown into nested trees.
- **Held-Out Benchmark Validation Discipline**: Three user-designated real onchain addresses (`0x28e05904f9508eada06207dab8841420e6aa6e45`, `0xa7c03283e48e1bcd70f7c648ea8781fe0f343ae4`, `0x583fd6d3006cb29031b728c7737eefd7d1cde2e9`) serve strictly as **held-out end-to-end validation references** run through the exact general `hpm analyze --address <addr> --from ... --to ... --reconcile-export ...` command path. Zero address-specific branches, static fixtures, or overrides may ever exist in production crates.

#### NDJSON events and runtime mode (schema 2.0.0)
- `--events PATH|-` on `plan` and `apply` writes newline-delimited JSON events with stable names: `plan.observed`, `plan.written`, `apply.run_started`, `apply.gate_passed`, `apply.signed`, `apply.exported`, `apply.broadcast`, `apply.included`, `apply.awaiting_depth`, `apply.settled`, `apply.verified`, `apply.cancelled`, `apply.paused`, `apply.aborted`, `apply.run_finished`. Each carries `run_id`, `intent_id`, `step`, `executable_id` and, where relevant, `tx_hash` and `block` (for `apply.awaiting_depth`, the block it waits for). Fork proofs rely on these names.
- The `--config` key `[runtime] mode = "production" | "local-fork"` (default `production`) selects the observation tip, settlement depths and clock source. `local-fork` is accepted only when every RPC URL is loopback, `web3_clientVersion` starts with `anvil/` and the chain id matches; it is never inferred from a URL ([ADR-003](../adr/003-real-eoa-ephemeral-fork-proofs.md) C6).

---

### 3.3 Pre-Execution Safety Screen & CLI/TUI Visual Parity (Mandatory Gate)

Every value-moving execution MUST render this exact 6-section layout matching the **Glacier Ledger** visual grammar ([10-ui-ux-design-system.md](10-ui-ux-design-system.md)):
- **Schema 2.0.0 header and sections:** the header names the **Account** (`EOA` or `Safe 2-of-3`) instead of the backend, and shows "Async Mode" only for schema 1.x. Section 4 shows envelopes (`EOA tx k/n`, `Safe batch`) with the enforcement mode of every bound and reversibility labels; section 5 shows the approval digest over the intent id, executables, ceilings and expiry. The example below is a schema-1.x plan.
- **Shared Glyph Grammar (CLI/TUI Terminal Equivalents of Web SVG `<StatusGlyph>`)**: `●` succeeded/sealed, `○` not started, `◌` queued, `◉` live, `⏸` awaiting approval, `◐` incomplete/unpriced, `⊘` skipped, `▲` caution, `■` reverted/failed, `⬣` hazard glyph / critical anomaly (`DO NOT SIGN`), `◆`/`◇` cross-chain bridge checkpoints, `⟦ ⟧` atomic bundle lock-brackets, `┊` ordering-only edge, `═` atomic boundary rails. *(On the web, `10-ui-ux-design-system.md` §4.2 renders custom inline SVG `<StatusGlyph>` icons rather than Unicode pictographs; these Unicode glyphs are strictly for the CLI/TUI.)*
- **Terminal Color Parity**: 24-bit Truecolor maps directly to Basalt Dark OKLCH tokens; **16-color ANSI** maps `signal -> bright cyan (96)`, **`gain -> default foreground (uncolored; glyph + '+' carries polarity, avoiding 16-color cyan/bright-cyan collision with signal)`**, `loss -> yellow`, `critical -> reverse-video bold red + ⬣ + "DO NOT SIGN"`. Under `NO_COLOR=1`, glyphs and box-drawing rails carry 100% of state without color. Adaptive column layouts support both `80`-col and `120`-col terminals.
- **Strict Denomination & Minus Parity**: Every base-currency figure explicitly states the active `base_currency` (e.g., `USDC` — NEVER mixed `$` symbols alongside `USDC`) and uses explicit `+` or true Unicode minus `−` (`U+2212`).

```text
╭─ HPM PRE-EXECUTION SAFETY GATE ─────────────────────────────────────────── [SIMULATED: LOCAL REVM] ─╮
│ Plan: pln_9f3a...c81e  │ Backend: Weiroll + Makina Policy  │ Async Mode: parallel_pre_async (DEFAULT)│
│ Pins: Mainnet #21,402,881 · Base #24,891,104               │ Base Currency: USDC (6 dec)             │
├─ 1. NET ASSET FLOWS (IN / OUT) ─────────────────────────────────────────────────────────────────────┤
│ DIR        CHAIN     ASSET         FORMATTED (RAW)             ONCHAIN MARK         REALIZABLE UNWIND│
│ [−] OUT    Mainnet   WETH          −12.500000 WETH             −42,660.56 USDC      −42,660.56 USDC  │
│ [+] IN     Base      PT-wstETH     +11.428100 PT-aBasWstETH    +42,589.12 USDC      +42,418.40 USDC  │
│ [+] IN     Base      AERO (inc)    +148.200000 AERO            +214.89 USDC         +212.10 USDC     │
├─ 2. DUAL VALUATION & EXECUTION FRICTION (BASE: USDC) ───────────────────────────────────────────────┤
│ Onchain Accounting Mark Delta    :  +143.45 USDC  (+33.6 bps vs input)                              │
│ Realizable Swap Unwind Delta     :  −30.06 USDC   (−7.0 bps net after exit slippage & gas)          │
│ ▸ Market Inefficiency / Spread   :  173.51 USDC   (40.7 bps)  [████████░░░░░░░░]  NORMAL (< 100 bps)│
│ ▸ Gas Cost (L1 + Base L2)        :  4.82 USDC     (184,220 gas @ 12.4 gwei + 0.008 gwei)            │
│ ▸ Bridge Fee (Across v3)         :  6.40 USDC     (est. arrival: 18s p50 / 65s p95)                 │
│ ▸ DAG Optimization Savings       :  +41.20 USDC   (3 swaps merged; 18,400.00 USDC netted at 0 bps)  │
├─ 3. SCAM / DRAIN & INVARIANT GUARD ─────────────────────────────────────────────────────────────────┤
│ [✓ PASS] Contract Codehash Integrity : 7/7 targets match contracts/manifest.toml onchain codehashes │
│ [✓ PASS] Drain Protection Guard      : Worst-case loss 7.0 bps <= policy cap 250.0 bps              │
│ [✓ PASS] ERC-20 Approval Hygiene     : Exact-amount approvals only (0 unlimited approvals)          │
│ [✓ PASS] Simulation Purity           : 100% local REVM via erpc (0 external sim APIs)               │
│ [! WARN] Slippage Watch (Bundle B3)  : Pendle PT pool depth implies 31.2 bps exit friction          │
├─ 4. EXECUTION FLOW GRAPH (ATOMIC BUNDLES & ASYNC BOUNDARIES) ───────────────────────────────────────┤
│  PHASE A (EXECUTE NOW — PARALLEL PRE-ASYNC)                                                         │
│  ┌─[B1: Mainnet · Weiroll · Atomic]─────────────────┐   ┌─[B2: Base · Multicall3 · Independent]───┐ │
│  │ wrap WETH ─▶ swap(convex: 2 legs) ─▶             │   │ claim AERO incentives (pos_044..051)    │ │
│  │ AcrossV3.depositV3 (12.5 WETH ─▶ Base)           │   │ (0 bridge deps — executes in parallel)  │ │
│  └────────────────────────┬─────────────────────────┘   └─────────────────────────────────────────┘ │
│                           ▼                                                                         │
│  ═══════════ ASYNC BRIDGE BOUNDARY [AB-1]: Across v3 Mainnet -> Base (Est. 18s–65s) ═════════════   │
│  [PAUSE: RPC arrival check -> fresh pool sync -> local REVM re-sim -> explicit user re-approval]    │
│                           ▼                                                                         │
│  PHASE B (POST-ARRIVAL — REQUIRES FRESH RE-SIMULATION)                                              │
│  ┌─[B3: Base · Weiroll + Makina Guard · Atomic]───────────────────────────────────────────────────┐ │
│  │ mint wstETH ─▶ Aerodrome v2 LP / Beefy ERC-4626 wrapper ─▶ Pendle Router v4 mint PT/SY (pos12) │ │
│  └────────────────────────────────────────────────────────────────────────────────────────────────┘ │
├─ 5. EXPLICIT CONFIRMATION GATE ─────────────────────────────────────────────────────────────────────┤
│ ExecutionId / Approval Digest (Phase A): 0x7c4e91a0d2f8...39b4f2  (lowered bytes == simulated bytes)│
│ Action: Type `39b4f2` to sign & broadcast Phase A [B1, B2], `i` inspect calldata, `q` abort:        │
╰─────────────────────────────────────────────────────────────────────────────────────────────────────╯
```

#### Tiered Confirmation Protocol
1. **Clean Pass (0 warnings, value `< high_value_threshold`)**: Single explicit `[y/N]` confirm (default `N`).
2. **Any `WARN` Alert OR High-Value Plan (`>= high_value_threshold`)**: Operator MUST type the last 6 hex characters of `certificate.approval_digest` (schema 1.x; prevents accidental double-Enter muscle memory). For schema 2.0.0 every `hpm apply` run asks for the **first** 6 hex characters of the plan approval digest that `apply` computed itself (`ADR-029` §6); non-interactive runs pass the full digest.
3. **Any `BLOCKED` Alert** (scam/drain loss cap breached, codehash drift, unexpected unlimited approval, REVM revert): Confirmation is **disabled** and command exits with code `2` or `3`.
4. **Async Boundary Re-Approval**: Phase B NEVER auto-executes after bridge arrival; it always re-simulates locally in REVM and renders a fresh Safety Screen displaying any price/gas drift before prompting for a new 6-char digest confirmation.

### 3.4 `miette` Diagnostics Renderer (Zero `dyn`, Zero Panics)

Instead of manually implementing trait-object adapters, `bins/hpm-cli` uses `#[derive(miette::Diagnostic, thiserror::Error)]` over concrete owned structures mapped cleanly from `hpm_domain::DiagnosticEnvelope`:

```rust
use miette::{Diagnostic, LabeledSpan, NamedSource, Severity};
use thiserror::Error;

/// Concrete CLI diagnostic wrapper rendered by `miette::GraphicalReportHandler`.
/// Zero manual `dyn` trait objects, zero panics, zero unwraps.
#[derive(Debug, Error, Diagnostic)]
#[error("{message}")]
pub struct CliDiagnosticReport {
    pub message: String,
    #[diagnostic(code)]
    pub code: String,
    #[diagnostic(severity)]
    pub severity: Severity,
    #[diagnostic(help)]
    pub help: Option<String>,
    #[source_code]
    pub src: NamedSource<String>,
    #[label(collection)]
    pub labels: Vec<LabeledSpan>,
}
```

---

## 4. Backend API Specification (`crates/hpm-api`)

### 4.1 Server Architecture, Security & Minikube Deployment Readiness

- **Bind & Security**: Defaults to `127.0.0.1:8787` for local dev and `0.0.0.0:8787` inside Kubernetes/Minikube pods (enforced behind ClusterIP/Ingress + `X-HPM-Session` bearer token for mutating endpoints + strict CORS allowlist).
- **Zero-Key Custody**: `hpm-api` NEVER receives, holds, or logs private keys or mnemonics. Signing flow from Next.js UI:
  1. `POST /api/v1/executions/{run_id}/steps/{step_id}/prepare-tx` returns canonical EIP-1559 unsigned transaction fields + `approval_digest`.
  2. Client wallet (EIP-1193 / Hardware Wallet / Safe / WalletConnect) signs the exact digest.
  3. `POST /api/v1/executions/{run_id}/steps/{step_id}/submit-signed` accepts `{ "signed_raw_tx": "0x..." }` or `{ "tx_hash": "0x..." }`, verifies the decoded calldata hash matches `approval_digest`, broadcasts via `erpc` (if raw signed tx), and records the receipt.
- **Concrete Generic Axum State (Zero `dyn`)**:

```rust
use std::sync::Arc;
use tokio::sync::broadcast;

/// Statically typed Axum application state — zero `dyn` trait objects, zero panics.
#[derive(Debug)]
pub struct ApiState<E, R, S> {
    pub engine: Arc<E>,
    pub rpc: Arc<R>,
    pub store: Arc<S>,
    pub events: broadcast::Sender<StreamEventEnvelope>,
}

impl<E, R, S> Clone for ApiState<E, R, S> {
    fn clone(&self) -> Self {
        Self {
            engine: Arc::clone(&self.engine),
            rpc: Arc::clone(&self.rpc),
            store: Arc::clone(&self.store),
            events: self.events.clone(),
        }
    }
}
```

#### Kubernetes & Local Minikube Deployment Contract
To support local Minikube full-stack end-to-end deployment tests (`erpc` + persistent DB/volumes + OTel Collector + `hpm-api` + Next.js Web UI + ephemeral Anvil fork sidecar):

| Probe / Endpoint | Purpose | Response & K8s Behavior |
|---|---|---|
| `GET /healthz` | Kubernetes `livenessProbe` | Returns `200 OK` (`{"status":"alive","uptime_sec":...}`) purely from process health — NEVER fans out to `erpc` so transient public RPC lag cannot trigger pod crash loops. |
| `GET /readyz` | Kubernetes `readinessProbe` | Verifies (1) local `erpc` reachable (`eth_chainId`), (2) `redb`/`rkyv` PVC volume mounted & readable, (3) Postgres/Timescale or snapshot store reachable when configured, (4) contract manifest loaded. Returns `200 OK` or `503 Service Unavailable` with per-dependency component status. |
| `GET /metrics` | Prometheus / OTel scrape | Exposes Prometheus text metrics (`hpm_*`) for the Minikube observability stack. |

#### Next.js Runtime API Configuration (Minikube Ingress & Port-Forward Safe)
Next.js MUST NOT rely solely on build-time `NEXT_PUBLIC_API_URL` baking (which breaks between local dev, `kubectl port-forward`, and Minikube Ingress):
- **Server-Side (SSR & Route Handlers)**: Reads runtime env `HPM_API_INTERNAL_URL` (e.g. `http://hpm-api.hpm.svc.cluster.local:8787` inside Minikube; `http://127.0.0.1:8787` locally).
- **Client-Side (Browser REST, SSE, WebSocket)**: Uses a Next.js Route Handler proxy (`/api/hpm/[...path]`) by default OR fetches runtime config from `GET /api/runtime-config` (`{ apiBaseUrl, sseUrl, wsUrl, clusterMode }`) injected from Kubernetes ConfigMap/Env at container startup. This eliminates cross-origin issues across `minikube tunnel`, Ingress hostnames, and `kubectl port-forward`.

### 4.2 RFC 9457 Error Envelope (`ProblemDetails`)

All 4xx/5xx responses return `application/problem+json` mapped deterministically from `thiserror` and `DiagCode` (`E0xxx..E8xxx`):

```json
{
  "schema_version": "1.0.0",
  "type": "https://hpm.local/problems/E5010",
  "title": "Scam/Drain Loss Guard Triggered",
  "status": 422,
  "detail": "Simulated realizable unwind spread of 312.4 bps exceeds policy cap of 250.0 bps.",
  "instance": "/api/v1/plans/pln_9f3a8c81e/simulate",
  "code": "E5010",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "diagnostics": []
}
```

### 4.3 Complete REST & OpenAPI 3.1 Endpoint Matrix

Every handler is annotated with `#[utoipa::path(...)]` under `#[derive(utoipa::OpenApi)]`.

> **Desired-state amendments (D2, ADR-028).** The diff endpoint is removed: the implemented route is `POST /v1/diff` (`crates/hpm-api/src/lib.rs`), deleted in DS-1 with its DTOs, OpenAPI entries and `protected_paths` entry. `POST /v1/compile`, `POST /v1/plan` and `POST /v1/simulate` return `422` with problem type `schema_v2_unsupported` for schema-2.0.0 sources until DS-6. The `/api/v1/...` paths of this matrix differ from the implemented `/v1/...` routes and are reconciled in DS-6.

| Method | Path | Summary | Response Schema |
|---|---|---|---|
| `GET` | `/healthz` | Process liveness probe (K8s/Minikube) | `LivenessResponse` |
| `GET` | `/readyz` | Deep readiness probe (`erpc`, volumes, DB, manifest) | `ReadinessResponse` |
| `GET` | `/metrics` | Prometheus instrumentation metrics | `text/plain; version=0.0.4` |
| `GET` | `/api/v1/openapi.json` | Machine-generated OpenAPI 3.1.0 spec | OpenAPI 3.1 JSON |
| `POST` | `/api/v1/hcl/check` | Stage 1 compile/ABI/type/codehash check | `DiagnosticEnvelope` |
| `POST` | `/api/v1/hcl/format` | Canonical HCL formatter | `HclFormatResponse` |
| `POST` | `/api/v1/hcl/quickfix` | Apply machine-applicable `Remediation` `TextEdit`s | `HclSourceResponse` |
| `GET` | `/api/v1/contracts` | Verified contracts (`contracts/manifest.toml` + codehashes) | `ContractListResponse` |
| `GET` | `/api/v1/indexer/status` | Pool index health, block heights, eRPC latency | `IndexerStatusResponse` |
| `POST` | `/api/v1/indexer/refresh` | Trigger batched RPC-only pool refresh via `erpc` | `IndexerRefreshResponse` |
| `POST` | `/api/v1/plans` | Compile, optimize, lower concrete bytes & assemble `PlanResponse` | `PlanResponse` |
| `GET` | `/api/v1/plans/{plan_id}` | Fetch immutable content-addressed `PlanResponse` (`dag: ExecutionDag`) | `PlanResponse` |
| `POST` | `/api/v1/plans/{plan_id}/simulate` | 100% local REVM simulation of lowered bytes + `DualValuation` + `risk_alerts` | `SimulationReport` |
| `GET` | `/api/v1/simulations/{sim_id}` | Retrieve cached `SimulationReport` & `certificate` | `SimulationReport` |
| `POST` | `/api/v1/executions` | Start durable cross-chain saga run from simulated `plan_id` + `approval_digest` | `ExecutionRunState` |
| `GET` | `/api/v1/executions` | List active and historical execution runs | `ExecutionListResponse` |
| `GET` | `/api/v1/executions/{run_id}` | Per-bundle tx status & durable `AsyncBoundary` saga state | `ExecutionRunState` |
| `POST` | `/api/v1/executions/{run_id}/steps/{step_id}/prepare-tx` | Assemble unsigned EIP-1559 tx verified byte-for-byte against `ExecutionId` / `approval_digest` | `UnsignedTxPayload` |
| `POST` | `/api/v1/executions/{run_id}/steps/{step_id}/submit-signed` | Verify calldata & recipient/value/nonce match `ExecutionId` & broadcast/track signed tx | `BundleExecutionReceipt` |
| `POST` | `/api/v1/executions/{run_id}/boundaries/{boundary_id}/resimulate` | Post-bridge fresh pool sync + re-lower + local REVM re-sim | `BoundaryResimResponse` |
| `POST` | `/api/v1/executions/{run_id}/boundaries/{boundary_id}/approve` | Record explicit user approval of fresh post-async `approval_digest` | `ExecutionRunState` |
| `POST` | `/api/v1/executions/{run_id}/cancel` | Abort remaining unbroadcasted steps cleanly | `ExecutionRunState` |
| `GET` | `/api/v1/portfolio/snapshot` | Current fleet snapshot across 100s of nested positions | `PortfolioSnapshot` |
| `GET` | `/api/v1/portfolio/positions/{position_id}/tree` | Recursive `PositionNode` tree (`is_look_through_only` anti-double-count) | `PositionNode` |
| `GET` | `/api/v1/portfolio/analytics` | Fleet risk radar, yield/incentive split, inefficiency leaders | `FleetAnalytics` |
| `POST` | `/api/v1/portfolio/valuations/compare` | On-demand `DualValuation` comparator (`onchain_mark_base` vs `swap_realizable_base`) | `DualValuationCompareResponse` |
| `GET` | `/api/v1/portfolio/history` | **Historical time-series** for ANY EVM address (RPC-only via `erpc`) | `HistoricalAnalyticsExport` |
| `GET` | `/api/v1/portfolio/history/attribution` | Stacked historical `YieldComponentKind` attribution + TWR/MWR/cost-basis | `HistoricalAttributionResponse` |
| `GET` | `/api/v1/portfolio/history/reconcile-export` | Deterministic RFC 4180 CSV or JSON (`HistoricalAnalyticsExport`) for external comparison | `text/csv` or `HistoricalAnalyticsExport` |

### 4.4 Canonical Shared DTO Contracts (`crates/hpm-domain`, `schema_version = "1.0.0"`)

> Schema-2.0.0 DTOs (`PlanArtifact`, `IntentView`, `StepSimulation`) are defined in `hpm-execution-ir::model` and exposed by the API in DS-6.

All `utoipa::ToSchema` types in `crates/hpm-api` re-export or mirror the exact field names of `02-flow-graph-and-execution.md`, `03-revm-and-fork-verification.md`, and `04-position-accounting.md` so there is **zero schema divergence** (`XSPEC-02`):

```rust
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MakinaDialect {
    MediciV1,
    MakinaCoreV2,
    MakinaX,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionTarget {
    Weiroll,
    Makina { dialect: MakinaDialect },
    Multicall3,
    RawCalldata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AsyncExecutionStrategy {
    /// DEFAULT: Execute Chain A atomics + independent Chain B atomics immediately;
    /// pause bridge-dependent steps for RPC arrival proof, fresh lowering + local REVM re-sim & user approval.
    ParallelPreAsync,
    /// ALTERNATIVE: Execute Chain A atomics + bridge first; execute all Chain B atomics
    /// after bridge settlement, fresh lowering + local REVM re-sim & user approval.
    SequentialSourceFirst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ValuationOutcome {
    /// Both value and executable exit path are established at the pinned BlockRef.
    Valued,
    /// Asset is subject to a lockup, unstaking queue, or pre-maturity redemption restriction.
    Locked,
    /// Missing or stale oracle/mark price for one or more underlying assets (never zero).
    Unpriced,
    /// No legal executable unwind route exists (e.g., paused contract, zero liquidity, REVM revert).
    NoExecutableRoute,
    /// Partial valuation: some leaf claims succeeded while others are Locked/Unpriced/NoExecutableRoute.
    Incomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum InefficiencyStatus {
    Nominal,
    ElevatedFriction,
    HighIlliquidity,
    CriticalAnomalyOrTrap,
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SignedBaseAmountDto {
    pub denom: String,
    /// Signed exact smallest base-unit integer string (zero floats).
    /// Canonical input for Web UI formatting via `Intl.NumberFormat` v3 string input (`SPEC-10` §4.3).
    pub raw_signed: String,
    /// Preformatted display string reserved strictly for CLI output and CSV/JSON exports
    /// (Web UI formats client/SSR from `raw_signed` + cookie locale to prevent hydration mismatch).
    pub display: String,
}

/// Canonical DualValuation aligned 1:1 with SPEC-03 and SPEC-04.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DualValuation {
    pub base_currency: String,
    /// Explicit typed outcome for mark-to-model valuation (`Valued` | `Unpriced` | `Incomplete`).
    pub mark_outcome: ValuationOutcome,
    /// Explicit typed outcome for realizable exit (`Valued` | `Locked` | `NoExecutableRoute` | `Incomplete`).
    pub unwind_outcome: ValuationOutcome,
    /// Mark-to-model / onchain accounting worth (exact smallest base unit decimal string, or null if Unpriced).
    pub onchain_mark_base: Option<String>,
    /// Realizable REVM-simulated full unwind worth net of slippage, exit fees & gas (null if Locked/NoExecutableRoute).
    pub swap_realizable_base: Option<String>,
    /// Joint portfolio unwind share (captures shared liquidity depth & intra-portfolio netting).
    pub joint_realizable_base: Option<String>,
    /// `onchain_mark_base - swap_realizable_base` (signed decimal string).
    pub inefficiency_gap_base: Option<String>,
    /// Conservative ceil-rounded spread in basis points.
    pub inefficiency_gap_bps: Option<u32>,
    /// Explicit decomposition of the spread (slippage + exit fees + gas + depeg/unexplained).
    pub friction_breakdown: FrictionBreakdown,
    pub status: InefficiencyStatus,
    pub completeness: ValuationCompleteness,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum YieldComponentKind {
    Principal,
    NativeYield,
    SwapFees,
    IncentiveEmissions,
    BorrowInterestPaid,
    ProtocolFeesPaid,
    GasFeesPaid,
    PriceMoveAndIl,
}

/// Canonical recursive PositionNode aligned 1:1 with SPEC-04 (`PortfolioSnapshot`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PositionNode {
    pub position_id: String,
    pub label: String,
    pub chain: String,
    pub protocol: String,
    pub layer_depth: u8,
    pub layer_kind: String,
    /// True for look-through inner decomposition layers (NEVER double-counted in parent/portfolio NAV).
    pub is_look_through_only: bool,
    pub receipt_asset: String,
    pub receipt_quantity_raw: String,
    pub base_currency: String,
    pub principal_base: SignedBaseAmountDto,
    pub accrued_yield_base: SignedBaseAmountDto,
    pub incentives_base: SignedBaseAmountDto,
    pub fees_base: SignedBaseAmountDto,
    pub realized_pnl_base: SignedBaseAmountDto,
    pub unrealized_pnl_base: SignedBaseAmountDto,
    pub yield_breakdown: Vec<YieldBreakdownItem>,
    pub dual_valuation: DualValuation,
    pub health_factor_bps: Option<u32>,
    pub risk_flags: Vec<String>,
    /// Nested inner or wrapper positions; collapsed UI parents MUST retain child risk_flags & debt.
    pub children: Vec<PositionNode>,
}
```

#### Exact Cross-Spec Top-Level Envelope Parity (`SPEC-02`, `SPEC-03`, `SPEC-04`)
- **`PlanResponse` (`SPEC-02`)**: `schema_version`, `plan_id`, `async_strategy`, `base_currency`, `dag: ExecutionDag` (`nodes: Vec<FlowNode>`, `edges: Vec<FlowEdge>`, `atomic_bundles: Vec<AtomicBundle>` with `target: ExecutionTarget`, `calldata_hash`, `approval_digest`, `async_boundaries: Vec<AsyncBoundary>` with `from_wave`, `to_wave`, `requires_fresh_resimulation`, `requires_explicit_approval`, `status`), `optimization_summary: OptimizationSummary`, `simulations`, `diagnostics: DiagnosticEnvelope`, `can_approve: bool`.
- **`SimulationReport` (`SPEC-03`)**: `schema_version`, `plan_id`, `bundle_id`, `block_ref`, `success: bool`, `revert_reason: Option<DecodedRevert>`, `token_deltas`, `approval_deltas`, `dual_valuation: DualValuation`, `gas_breakdown: GasBreakdown` (incl. Base `l1_data_fee_wei` & `operator_fee_wei`), `decoded_events`, `state_diff_summary`, `risk_alerts: Vec<AnomalyAlert>` (`alert_id`, `severity: AlertSeverity`, `kind: AnomalyKind`, `summary`, `blocks_approval: bool`), `approval_digest`, `certificate: Option<SimulationCertificate>`.
- **`PortfolioSnapshot` & `HistoricalAnalyticsExport` (`SPEC-04`)**: `PortfolioSnapshot` (`owner`, `base_currency`, `block_refs`, `total_dual_valuation`, `total_{principal,accrued_yield,incentives,fees,realized_pnl,unrealized_pnl}_base`, `positions: Vec<PositionNode>`, `completeness`) and `HistoricalAnalyticsExport` (`address`, `base_currency`, `cost_basis_method`, `from_unix_secs`, `to_unix_secs`, `summary`, `series: Vec<HistoricalCheckpointRow>`) plus identical RFC 4180 CSV column order (`timestamp_utc,chain_id,block_number,block_hash,position_id,protocol,layer_depth,base_currency,onchain_mark_base,swap_realizable_base,spread_bps,external_cashflow_base,principal_base,native_yield_base,swap_fees_base,incentives_base,protocol_fees_base,gas_fees_base,realized_pnl_base,unrealized_pnl_base,twr_bps,mwr_bps,completeness`).
- **Durable Cross-Chain Saga Lifecycle (`ExecutionRunState`)**: Persisted in `redb` prior to every broadcast with explicit states: `JournaledBeforeBroadcast` -> `SourceSubmitted` -> `SourceFinalized` -> `DestinationFillOrRefundObserved` -> `ProceedsReserved` -> `BoundaryResimulated` -> `BoundaryApproved` -> `DestSubmitted` -> `Settled | Refunded | ReorgInvalidated | ReplanRequired | Aborted` (enforcing at-most-once reservation of settled proceeds across crashes/reorgs).

### 4.5 Real-Time Streaming (SSE Primary + WebSocket Editor Channel)

1. **SSE (`GET /api/v1/events/stream`)**:
   - **Wire & Proxy Contract**: Emits monotonic numeric `id:` sequence numbers for resumable `Last-Event-ID` reconnects, query-scoped (`?run_id=...&plan_id=...&address=...`), backed by a bounded `1024`-event ring buffer (`stream.resync_required` emitted on lag). Both `hpm-api` and Next.js proxy `/api/hpm/[...path]` MUST disable response buffering (`Cache-Control: no-cache`, `X-Accel-Buffering: no`) and emit `15s` `heartbeat` frames.
   - **Web UI Store Contract (`apps/web/src/live/sse-store.ts`)**: Single shared `EventSource` per browser tab; incoming frames are merged per topic with `requestAnimationFrame` coalescing and exposed via fine-grained `useSyncExternalStore` selectors (preventing whole-tree React re-renders). Receipt of `stream.resync_required` invalidates the affected TanStack Query cache keys cleanly.
   - **Typed Events**: `indexer.progress`, `history.backfill_progress` (`address`, `completed_checkpoints`, `total_checkpoints`, `current_block`, `eta_sec` — drives the determinate Fraction Progress Header and progressive curve rendering on `/analytics/history`), `simulation.progress`, `simulation.completed`, `execution.bundle_status`, `bridge.arrival_poll`, `boundary.resim_ready`, `portfolio.updated`, `heartbeat` (15s).
   - **Historical Checkpoint Pin Contract**: `GET /api/v1/portfolio/snapshot?at_timestamp=<unix_secs>` resolves a pinned historical timestamp into per-chain `{chain_id -> {block_number, block_hash}}` `block_refs` so the `/analytics/history` Strata drilldown loads an exact multi-chain snapshot only on explicit Pin (never on hover).
2. **WebSocket (`GET /api/v1/ws`)**:
   - Dedicated low-latency HCL Editor live check (`<30ms` Stage 1 `DiagnosticEnvelope` updates), quick-fix preview, and ABI signature hover. Capped at `1 MiB` frame size + per-connection rate limiter.

### 4.6 Zero-Drift OpenAPI -> TypeScript Codegen & Golden UI Fixture Pipeline

```text
crates/hpm-domain + crates/hpm-api (#[derive(ToSchema)] & #[utoipa::path])
  │ cargo run --locked -p hpm-api --bin export-openapi > packages/api-client/openapi.json
  ▼
packages/api-client/openapi.json (committed; CI diffs against freshly exported spec)
  │ pnpm --filter @hpm/api-client exec openapi-typescript openapi.json -o src/schema.d.ts
  ▼
packages/api-client/src/schema.d.ts + openapi-fetch + TanStack Query v5 hooks
  ▼
apps/web (Next.js App Router — zero hand-written DTOs, zero `any`, zero drift)
```

#### 4.6.1 Deterministic UI Fixture Catalog (`cargo xtask emit-ui-fixtures`)

To prove 1:1 Rust -> Web DTO parity and eliminate test scaffolding from `apps/web/src/`, `cargo xtask emit-ui-fixtures` executes real Rust serialization paths (`hpm-domain`, `hpm-flow`, `hpm-sim`, `hpm-accounting`) to emit deterministic golden JSON files into `apps/web/tests/fixtures/*.json`, validated against `packages/api-client/openapi.json` and served at the network layer (`page.route('/api/hpm/**')` / MSW) in Playwright `ux:render`, `ux:visual`, and `ux:evidence`:

| Fixture File | Domain Scenario Covered |
|---|---|
| `plan-clean.json` & `plan-cautions.json` | Tier 1 clean Ready-to-Sign (`armed-sign` glow + Seal) vs. Tier 2 warning/high-value (6-char digest suffix) |
| `plan-critical-unlimited-approval.json` | `blocks_approval: true` unlimited ERC-20 approval -> page-level Garnet Hazard Slab |
| `plan-critical-unexpected-outflow.json` | `blocks_approval: true` unexpected recipient outflow -> page-level Garnet Hazard Slab |
| `plan-expired-certificate.json` | Expired `SimulationCertificate` -> Sign disabled, `Re-simulate` primary |
| `plan-incomplete-exits.json` | `ValuationOutcome::{Unpriced, Locked, NoExecutableRoute}` -> `—` + `unpriced` / `"exit unavailable"`, `≥` totals |
| `plan-async-parallel.json` & `plan-async-sequential.json` | Cross-chain `ParallelPreAsync` (default) vs `SequentialSourceFirst` with `AsyncBoundary` checkpoints |
| `strata-4layer-lookthrough.json` | 4-layer nested `WETH -> wstETH -> Aerodrome/Beefy -> Pendle` with `is_look_through_only = true` anti-double-count proof |
| `dag-10.json`, `dag-50.json`, `dag-200.json` | Rail Map layout stability, crossings regression, and zoom-tier legibility benchmarks |
| `portfolio-1000-fleet.json` | Virtualized 1,000-position Ledger Wall (`INP < 200ms`, `p95 < 16.7ms`) |
| `history-90d-multichain.json` | 90-day multi-chain history with deposits/withdrawals (Net Contributions), `Unpriced` gaps (no interpolation), Exit Gap strip, and Reconciliation CSV/JSON parity |

### 4.7 OpenTelemetry Distributed Tracing & Metrics

- Stack: `tracing` + `tracing-subscriber` + `tracing-opentelemetry` + `opentelemetry-otlp` (configured via `OTEL_EXPORTER_OTLP_ENDPOINT` pointing at the Minikube OTel Collector service, graceful no-op locally if unset).
- W3C `traceparent` propagated end-to-end: Browser/Next.js -> `hpm-api` -> `hpm-hcl`/`hpm-routing`/`hpm-sim`/`hpm-accounting` -> `hpm-rpc` -> local `erpc`.
- Custom `tracing` redaction visitor strips any 64-hex-char secret/key patterns and `Authorization` / `X-HPM-Session` headers prior to span export.
- Core Prometheus metrics exposed at `/metrics`: `hpm_hcl_check_duration_seconds`, `hpm_convex_solve_duration_seconds`, `hpm_revm_sim_duration_seconds`, `hpm_history_backfill_duration_seconds`, `hpm_erpc_requests_total`, `hpm_inefficiency_spread_bps`, `hpm_risk_guard_blocks_total`.
