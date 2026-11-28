# Legacy Codebase Audit — Executive Index

**Audit Date:** 2026-11-28  
**Auditor:** `legacy-auditor`  
**Scope:** Full technical, architectural, mathematical, and security audit of all 5 prior archives unpacked into `.reference/` (gitignored; never committed).

## 1. Audited Archives & Quantitative Health Scorecard

| Archive | Unpacked Path (`.reference/`) | Snapshot / Era | Primary Stack | Non-Test Rust LOC (`.rs` files) | `.unwrap()` | `.expect()` | `panic!` | `dyn` | `.clone()` | `Box<` | `ethers::` | Build Status | Overall Verdict |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| **1. `hcl-parser-inline`** | `.reference/hcl-parser-inline/` | 2026-09-30 (G0 baseline) | Rust 1.98.1 (ed. 2024), Alloy 1.7.3/2.5.0, REVM 42.0.1, `base-common-evm` 1.4.2 | 11,621 (29 files, excl. `experiments/`) | 14 prod* / 174 test | 9 (smoke test) | 0 prod / 4 test | 0 prod** | 3 prod / 10 test | 1 (`compat/reth`) | 0 | Clean (`--locked`, 144 tests; 2 compat smoke tests) | **ADOPT FOUNDATION / ADAPT & FIX BUGS** |
| **2. `hcl-parser-inline-2025-03`** | `.reference/hcl-parser-inline-2025-03/` | 2025-03-14..20 (flight prototype) | `ethers` 2.0.14, `hcl-rs` 0.18.4, `rhai` 1.21.0 | 1,404 (3 files) | 1 | 0 | 0 | 12 | 42 | 12 | 8 | **FAILS** (`E0308` at `src/main.rs:304`) | **REJECT CODE; KEEP VOCAB + REGRESSION CORPUS** |
| **3. `scripts-registry`** | `.reference/scripts-registry/` | 2025-05 (pre-Makina Medici v3) | `ethers` 2.0.14, `revm` 19.6.0, `weiroll-rs`, `warp`/`rweb`, `sea-orm` | 37,067 (218 files) | 629 | 249 | 74 | 148 | 203 | 33 | 417 | Legacy (Rust 1.79 era; hardcoded secrets) | **REJECT CODE; EXTRACT DOMAIN CATALOG & MERKLE SPEC** |
| **4. `curve-watcher`** | `.reference/curve-watcher/` | 2025-03 (Thestral bot) | `ethers` 2.0.14, `revm` 19.6.0, `ethers-flashbots`, `async-trait` | 31,304 (118 files, excl. `lib/`) | 156 | 200 | 11 | 19 | 212 | 20 | 4,601 | Legacy (`panic='abort'` + `.unwrap()`; leaked GitHub PAT) | **REJECT CODE; ADAPT 5 DOMAIN PATTERNS** |
| **5. `convex-opt-rust-cow`** | `.reference/convex-opt-rust-cow/` | 2025-05 (R&D scratchpad) | Python `cvxpy` + `CLARABEL`/`SCS`, `pyrevm`, Rust `clarabel` 0.9 | 148 (1 file) + 10 `.py` files | 1 | 1 | 0 | 0 | 0 | 0 | 0 | **FAILS** (invalid Clarabel 0.9 API in `src/main.rs`) | **REJECT ALL CODE & MATH; KEEP CLARABEL CRATE IDEA** |

\* In `hcl-parser-inline`, the 14 non-`#[cfg(test)]`-split `.unwrap()` hits are all inside `xtask/src/workspace_policy.rs` (a test-only module) and `crates/domain/tests/risk_mandate.rs` (integration tests). Production library code in `crates/domain/src/*` has **0 `.unwrap()`**, **0 `.expect()`**, **0 `panic!`**, and **0 `dyn`**, though our audit did uncover 3 subtle production defects (`Known::and_then` staleness bug, `SourceFile::line_col` UTF-8 slice panic risk, and `DepGraph` `assert!`/indexing panics).  
\*\* In `hcl-parser-inline`, all `dyn` string occurrences are inside `xtask/src/{no_dyn,lexer,workspace_policy}.rs` scanning rules and unit tests; `cargo xtask no-dyn` reports **0 hits** across all 25 workspace source files.

---

## 2. Detailed Audit Reports

| Report | Coverage |
|---|---|
| [hcl-parser-audit.md](./hcl-parser-audit.md) | Side-by-side audit of `hcl-parser-inline` (2026-09-30) and `hcl-parser-inline-2025-03`; exact Rust/Alloy/REVM/Reth/Base stack qualification pins; `crates/domain` code audit (including 3 newly discovered production bugs); `bench/` and `xtask/` evaluation; all 26 prototype defects. |
| [scripts-registry-audit.md](./scripts-registry-audit.md) | Pre-Makina Merkle-tree guard formula & 7 critical implementation bugs (including decimal-into-hex Weiroll command corruption & value-matched bitmap flaw); 44-protocol wrapper catalog; `dyn Any`/`Box<dyn>` anti-patterns; copy-pasted REVM simulator; swap API hacks; hardcoded live API keys. |
| [curve-watcher-audit.md](./curve-watcher-audit.md) | Thestral `Collector -> EventHandler -> Executor` pipeline; `broadcast::channel(512)` lossiness; `panic = 'abort'` + `.unwrap()` crash vectors; inline signing & `f64` monetary math; Chainlink oracle bugs in `PricingLib.sol`; leaked GitHub PAT in `t.yaml`; 5 salvageable domain patterns (Safe `MODULE_FAILURE_SIG`, ephemeral REVM adapters, EIP-2930 access lists, `SensitiveValue`, keyed rate limits). |
| [convex-opt-audit.md](./convex-opt-audit.md) | Full mathematical & code autopsy of all 10 Python scripts and `src/main.rs`; proof of the 1:1 token-unit conservation bug ("infinite money printer"); non-convex bilinear `DCPError`; missing aggregation constraints; smooth-gas fallacy; broken `pyrevm` slot hashing & invalid Clarabel 0.9 Rust code; exact CFMM conic formulation to build instead. |

---

## 3. Master Adopt / Adapt / Reject Matrix

### ADOPT (Carry Forward Directly as Standards / Blueprints)

| Item | Source | Why It Meets Our Bar |
|---|---|---|
| **Qualified Ethereum/Base Rust Stack Pins** | `hcl-parser-inline/compat/stack-qualification/REPORT.md`, `ADR 0001` | Proven duplicate-free single family: Rust 1.98.1 (ed. 2024, resolver 3), `revm =42.0.1`, `revm-inspectors 0.42.2`, `alloy-evm =0.38.0`, `alloy-{primitives,json-abi,dyn-abi,sol-types} 1.7.3`, `alloy 2.5.0`, `alloy-trie 0.9.8`, `alloy-rlp 0.3.16`, `base-common-{evm,chains} 1.4.2` (`5034ef8...`), zero `secp256k1`, verified Mainnet BPO2 + Base Beryl smoke tests. |
| **Staged IR & Explicit `Stage`/`EffectSet` Model** | `hcl-parser-inline/crates/domain/src/{stage,effect,ir}.rs`, `ADR 0003` | `Const<T>`, `Snapshot<T>`, `Transaction<T>` (structurally value-less `PhantomData` + `RuntimeBinding`), bitset `EffectSet` with no file/shell/network variants, arena-indexed IR with deterministic interner. |
| **Exact Checked Monetary Primitives** | `hcl-parser-inline/crates/domain/src/amount.rs` | Zero floats, zero operator overloading, asset-tagged `Quantity`/`Shares`/`Debt`/`BaseValue`, 512-bit `mul_div_u256` with mandatory `Rounding::{Down, Up}`, cross-multiplied `Ratio::cmp_bps`. |
| **Strict Policy & Risk Mandate Serialization** | `hcl-parser-inline/crates/domain/src/policy.rs`, `ids.rs` | `#[serde(deny_unknown_fields)]` wire structs (including unit-variant wrapper `BorrowAuthorityWire::Forbidden {}`), duplicate-rejecting set/map deserializers, mandatory EIP-55 checksummed `<chain_id>:<address>` `AssetId`, BLAKE3 domain-separated `CanonicalWriter` independent of declaration/insertion order. |
| **Static `no-dyn` Lexer Gate & Determinism Lints** | `hcl-parser-inline/xtask/src/{no_dyn,lexer}.rs`, `clippy.toml` | Token-level Rust lexer banning `dyn`, `downcast`, `as_any`, `std::any::Any`, `#[path]`, `include!`, pre-2021 editions; `clippy.toml` bans `HashMap`/`HashSet`/`Any`. |
| **Key Custody Boundary & Licence Policy** | `hcl-parser-inline/deny.toml`, `docs/licences.md`, `ADR 0002` | Hard `cargo-deny` bans on `ethers`, `rhai`, `secp256k1`, `alloy` meta-crate, `BUSL-1.1`, key-custody crates; clean-room Makina interop without vendoring BUSL-1.1 transpiler code. |
| **1-vCPU Reproducible Benchmark Envelope** | `hcl-parser-inline/bench/{Dockerfile,run.sh,result-schema.json}` | Prebuilt `--network=none --cpus=1 --cpuset-cpus=0 --memory=2g` container recording cgroup v2 `cpu.max` + `cpu.stat` throttling, Criterion + counting allocator + Gungraun/callgrind, `bench = false` enforcement on libs/bins. |
| **Four-Graph Accounting & Simulation Identity** | `hcl-parser-inline/docs/architecture.md`, `ADR 0005`, `ADR 0006` | Separate Intent / Execution / Ownership / Evidence graphs; Oracle NAV vs Executable NAV; block-hash-pinned simulation certificates; no impersonation/prank in approval paths. |

### ADAPT (Keep Concept / Domain Data, Rewrite Implementation Cleanly)

| Item | Source | Required Modifications |
|---|---|---|
| **`hcl-parser-inline` `crates/domain` (3 bugs + 3 deferred)** | `hcl-parser-inline/crates/domain/src/{stage,evidence,graph,amount,policy}.rs` | **Fix:** (1) `Known::and_then` must preserve `Stale` metadata instead of silently promoting to `Known`; (2) `SourceFile::line_col` must clamp/round to UTF-8 char boundaries; (3) `DepGraph` must return `Result` instead of `assert!`/indexing panics and avoid `.clone()` in `block_dependents`; (4) fix `Ratio` `Eq`/`Hash` vs `Ord` contract (`F18`); (5) validate `den != 0` & deny unknown fields on `Health`/`Ratio` serde (`F6`); (6) expand `Chain`/`Protocol` enums for Top-50 protocol & multi-chain scope. |
| **Safe `ExecutionFromModuleFailure` Detection** | `curve-watcher/crates/strategies/*/src/strategy.rs` | Adopt log-level detection of `ExecutionFromModuleFailure` (`MODULE_FAILURE_SIG`) in our REVM post-execution verifier so silent internal Safe module reverts never pass as `Success`. |
| **Pre-Makina / Makina Weiroll Merkle Guard Formula** | `scripts-registry/registry-merkletree/src/lib.rs` | Extract exact leaf/bitmap specification for golden compatibility testing with deployed verifiers; rewrite cleanly from scratch (index-based bitmap, hex-encoded slot patching, strict `U256` parser, MakinaCore vs MakinaX adapter separation). |
| **44-Protocol Real-World DeFi Action Catalog** | `scripts-registry/registry-merkletree/descriptions/` & `migrations/positions/` | Use as domain reference for real protocol call sequences (flashloan loops, Pendle PT/LP, Aerodrome/Velodrome CL, Morpho/MetaMorpho, Aave v3, Euler v2, Curve/Convex, Silo, Fraxlend) and the `UnsignedMath` runtime-arithmetic helper pattern; re-verify all ABIs/addresses onchain. |
| **Ephemeral In-REVM Read Adapters & Access-List Inspector** | `curve-watcher/crates/strategies/{amm,lending}-watcher/contracts/` & `thestral.rs` | Keep `revm_inspectors::access_list::AccessListInspector` (updated to `0.42.2`) for gas-accurate EIP-2930 generation; prefer direct Alloy/REVM typed calls over deploying ephemeral Solidity adapters, and when batching view helpers, never deploy from `Address::ZERO` with disabled EVM checks. |
| **`SensitiveValue<T>` Secret Wrapper & Alert Rate-Limiting** | `curve-watcher/bin/thestral/src/config/sensitive.rs`, `lending-watcher` | Add `ZeroizeOnDrop`, remove `Clone`/`Default` derives on secrets, keep `Debug`/`Display`/`Serialize` redaction; adapt `governor` keyed rate-limiting / hysteresis for signal deduplication. |
| **Clarabel Conic Solver for Multi-Hop Routing** | `convex-opt-rust-cow/Cargo.toml` | Keep `clarabel` (pure Rust, MIT/Apache-2.0) as the conic solver candidate, but build a mathematically sound Angeris-et-al. CFMM conic formulation (native token units, separate `Δ`/`Λ` per pool, aggregate user flows, discrete fixed-gas hop selection) + mandatory full-precision `U256` REVM verification. |

### REJECT (Explicitly Banned / Must Never Enter New Repo)

| Category | Source | Reason for Hard Rejection |
|---|---|---|
| **`ethers-rs` 2.0.14 & `revm` 19.6.0 (`EthersDB`, `SpecId::LATEST`)** | `hcl-parser-inline-2025-03`, `scripts-registry`, `curve-watcher` | Deprecated library, broken/obsolete EVM spec (pre-Prague/Osaka/BPO2, no Base L1/operator fee vaults), pulls `secp256k1` and key-custody crates. |
| **`op-revm` (crates.io) for Base** | `hcl-parser-inline/ADR 0001` | Incompatible with `revm 42` (requires `revm ^38`), 1.1 GiB monorepo, models OP Stack rather than Base's own Azul/Beryl/Cobalt upgrades. |
| **HCL-to-Rhai / `hcl-rs` / `Debug`-string parsing** | `hcl-parser-inline-2025-03` | Does not compile (`E0308`), drops spans, freezes runtime outputs into literals, fabricates dry-run balances, turns RPC errors into `0`, truncates `uint256` via `u64`, accepts `--private-key` on argv. |
| **`Box<dyn ...>` + `dyn Any` + `#[async_trait]` + `WrapperSelector` Cloning** | `scripts-registry`, `curve-watcher` | Violates our zero-`dyn` / minimal-`Box` / minimal-clone Rust standard; `scripts-registry` instantiates and SQLite-queries all 44 wrappers per request and clones into `Box<dyn Trait>`. |
| **`tokio::sync::broadcast` as Event/Action Bus** | `curve-watcher/crates/thestral-core/src/engine.rs` | Silently drops/overwrites lagged events and actions; zero durability, zero priority lanes, zero backpressure. |
| **`panic = 'abort'` + `.unwrap()`/`.expect()` on Network/User/RPC Paths** | `curve-watcher`, `scripts-registry` | 785 `.unwrap()` and 449 `.expect()` calls across the two repos; a single Slack timeout or malformed HTTP body crashes the process. |
| **Synchronous REVM (`EthersDB::block_on`) Inside Async Tokio Tasks** | `curve-watcher`, `scripts-registry` | Blocks async reactor threads; risks worker starvation and nested-runtime panics. |
| **Inline Signers Inside Strategies & Global EVM Check Disabling** | `curve-watcher`, `scripts-registry` | Violates execution/custody separation; disabling EIP-3607/basefee/balance/gas-limit invalidates simulation fidelity. |
| **Floating-Point (`f64`) Monetary Math & Unchecked `PricingLib.sol` Oracles** | `curve-watcher`, `scripts-registry`, `convex-opt-rust-cow` | Precision loss, `(slippage * 100.0) as u64` underflow panic, negative Chainlink price cast to `uint256`, no staleness check, spot-balance LP manipulation risk. |
| **All `convex-opt-rust-cow` LP/QP Formulations & Code** | `convex-opt-rust-cow/*` | 1:1 token-unit conservation bug creates infinite money; non-convex bilinear `DCPError`; missing aggregate flow constraints; double-counted slippage; zero-intercept smooth gas; invalid Clarabel 0.9 Rust API; broken `pyrevm` slot hashing. |
| **Committed Live Secrets, Binary DBs, & Stray K8s Files** | `curve-watcher` (`t.yaml`, `sry.yaml`, `temp.json`, `mempool_collector.rs`), `scripts-registry` (`zerox_v2.rs`, `coingecko`, `config_*.toml`, `values.yaml`, `registry.db`, `.bin/`) | Severe security and supply-chain violations (live GitHub PAT, 0x/CoinGecko/Etherscan/Tenderly keys). Enforces why `gitleaks` + pre-commit secret scanning + strict `.gitignore` are mandatory from Day 1. |

---

## 4. Actionable Handoff Notes for Swarm Peers

- **`@lang-sim-architect`**: Start directly from `hcl-parser-inline`'s qualified stack pins (`revm =42.0.1`, `alloy-evm =0.38.0`, `alloy 1.7.3`/`2.5.0`, `base-common-evm 1.4.2` at `5034ef8`, `yoke-derive 0.8.4`), `crates/domain` patterns (fixing the 3 newly found bugs in `Known::and_then`, `SourceFile::line_col`, and `DepGraph`, plus deferred `F6`/`F18`), and `bench/` + `xtask/no_dyn`. Do **not** assume `crates/{language,engine,interfaces,testkit}` exist—they are 1-line stubs. Include `ExecutionFromModuleFailure` log verification from `curve-watcher` and ensure `Foundry` / local REVM runs without `vm.prank` or globally disabled checks. Note that `compat/reth-family` has **never been run in CI yet** (`UNVERIFIED`).
- **`@defi-routing-lead`**: Treat `scripts-registry`'s 44 wrappers and `descriptions/` solely as a **domain reference** for protocol call graphs (especially flashloan loops, Pendle PT/LP, Aerodrome/Velodrome CL, Morpho, Aave v3, Euler v2) and Merkle leaf layout—never copy its Rust code, hardcoded slot indices, or swap calldata zero-padding hacks. For convex routing, reject every mathematical formulation in `convex-opt-rust-cow` and use `clarabel` with an exact Angeris-et-al. native-unit CFMM conic model + discrete fixed-gas hop selection + exact `U256` REVM verification.
- **`@plan-governor` & `@spec-verifier`**: Record the exact `hcl-parser-inline` stack qualification matrix, open `reth-family` verification item, `yoke-derive` 0.8.4 pin, and mandatory `gitleaks` secret-hygiene gate (motivated directly by the live GitHub PAT and API keys found in `curve-watcher` and `scripts-registry`).
