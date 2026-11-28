# GitHub Prior Art & Transparent Architectural Critique

> **Owner:** `@skills-researcher`  
> **Companion Docs:** [INDEX.md](./INDEX.md) · [SKILLS_SYNTHESIS.md](./SKILLS_SYNTHESIS.md) · [RUST_STANDARDS.md](./RUST_STANDARDS.md) · [DEVSECOPS_AND_TOOLING.md](./DEVSECOPS_AND_TOOLING.md)  
> **Inspection Date:** 2026-11-28 (verified directly against live GitHub repositories via `gh api` + `.reference/` archives)

This review ruthlessly evaluates production DeFi execution engines, indexers, convex routers, and declarative DAG planners. For every project we separate **genuine architectural brilliance (ADOPT / ADAPT)** from **bad taste, license traps, or sovereignty violations (REJECT)**.

---

## Executive Adopt / Adapt / Reject Matrix

| Project / Repo | License (Verified) | Verdict | Key Brilliance to Adopt | Bad Taste / Trap to Reject |
| :--- | :--- | :--- | :--- | :--- |
| **`weiroll/weiroll`** | MIT | **ADOPT (spec/VM)** | 32-byte compact command word; dynamic state-register return piping (`state[slot]`) | Raw `delegatecall` without allowlist guards; silent 127-slot ceiling without compiler diagnostics |
| **`EnsoBuild/enso-weiroll` & `shortcuts`** | GPL-3.0 | **ADAPT pattern / REJECT code** | Composable bundle UX; `EnsoBuild/temper` block-pinned local EVM simulation schema | GPL-3.0 code; centralized `/shortcuts/route` API dependency (violates RPC-only local sovereignty) |
| **`MakinaHQ/*` (`makina-core`, `transpiler`, `weiroll-rs`, `position-ids`)** | **BUSL-1.1** (`core`/`transpiler`), **GPL-3.0** (`integrations`) | **CLEAN-ROOM INTEROP ONLY** | Hub Machine / Hub+Spoke Caliber split; Merkle-root instruction allowlist; deterministic `position-ids` `keccak256` standard | **NEVER vendor/copy BUSL-1.1 or GPL-3.0 code**; YAML DSL lacks HCL types/expressions; `transpiler` `alloy full` + `tokio full` + mixed `eyre`/`miette` bloat |
| **Foundry / Alloy / REVM / Reth / `base/base`** | MIT / Apache-2.0 | **ADOPT (pinned family)** | `alloy-primitives` zero-cost types; unified `alloy-evm` `EvmFactory` for Mainnet + `base-common-evm`; `anvil` ephemeral fork proofs | `op-revm` (wrong Base forks, old revm); `alloy` meta-crate; `ethers`; `vm.prank` faking in E2E proofs; pulling `reth` into core workspace |
| **Safe / Zodiac / Multicall3** | LGPL-3.0 (Safe/Zodiac), MIT (Multicall3) | **ADOPT Multicall3 / ADAPT Zodiac pattern** | Zodiac Avatar / Module / Modifier / Guard separation (Roles Modifier); `Multicall3` `aggregate3` for batched RPC reads & independent writes | LGPL-3.0 code vendoring; abusing Multicall3 when dynamic sequential return chaining is needed |
| **PropellerHeads Tycho & Fynd** | **Fynd License 1.0** (Fynd), Source-Available + CLA (Tycho), MIT (`tycho-simulation`) | **ADAPT architecture / REJECT code & API** | 3-pillar Indexer/Sim/Exec split; hybrid native-Rust + REVM sim; Fynd's **Path Frank-Wolfe** + dedicated OS threadpool + `sim_guard`/`sim_meter` gas-net ranking + `jemalloc` | **Fynd License 1.0 restricts settlement/output use!** Proprietary `TYCHO_API_KEY` / Substreams SaaS violates our RPC-only eRPC mandate; `actix-web` mismatch |
| **CoW Protocol (`cowprotocol/services`)** | Apache-2.0 | **ADAPT architecture** | Batch netting / Coincidence-of-Wants (CoW) before hitting AMMs; Orderbook/Autopilot/Driver/Solver decoupling; OpenAPI-first design | PostgreSQL relational state for local CLI/indexer; batch-auction delay model for single-user atomic plans |
| **Angeris et al. (`cfmm-routing-code`) + Rust Solvers** | Unlicensed research code; Solvers Apache-2.0/MIT | **ADOPT math + pure-Rust solvers** | Exact CFMM convex trading-set duality & conservation matrix $A\Delta$; pure-Rust `clarabel` + `faer` | Python/CVXPY runtime; zero-gas continuous relaxation that over-splits into unprofitable dust hops without cardinality/gas pruning |
| **Odos / 1inch / ParaSwap** | Proprietary / mixed | **ADAPT routing insights** | Odos multi-input/multi-output DAG routing (directly fits portfolio rebalancing!); 1inch gas-normalized split comparison | Black-box routing as primary truth; executing unsimulated external calldata without local REVM & drain guards |
| **HashiCorp HCL / `hcl-rs` (`hcl-edit`)** | Apache-2.0 / MIT | **ADOPT `hcl-edit`** | Lossless CST preserving byte spans, comments, whitespace for `miette` diagnostics & quick-fixes | Lossy `hcl-rs` serde deserialization (drops spans); unquoted `U256` literals (`hcl-edit` caps ints at `u64`) |
| **Terraform / OpenTofu DAG (`internal/dag`)** | MPL-2.0 / BUSL-1.1 | **ADAPT DAG semantics** | 2-phase `plan -> apply`, transitive reduction, parallel topological waves, explicit pre-apply diff preview | Untyped dynamic `cty` coercion; implicit unpinned refresh mutations; Go `interface{}` boxed vertices |
| **`petgraph` / Arenas (`slotmap`, `bumpalo`)** | MIT / Apache-2.0 | **ADOPT arenas + `petgraph::Csr`** | Flat `Vec` typed-index arenas (`NodeId(u32)`) for zero-`Box` DAGs; `petgraph::csr::Csr` for read-hot routing hypergraphs | `Rc<RefCell<Node>>` pointer graphs; `petgraph::Graph` index invalidation hazards during mutation passes |

---

## 1. Execution & Scripting Engines

### 1.1 Weiroll (`weiroll/weiroll`, `EnsoBuild/enso-weiroll`, `MakinaHQ/weiroll-rs`)
- **What Is Brilliant (ADOPT):**
  - **Tiny Onchain Register VM:** Commands are packed into a single `bytes32` word (`[4B selector][1B flags][6x 1B input-slot indices][1B output-slot index][20B target address]`) paired with `bytes[] state` (up to 127 working slots).
  - **Dynamic Data-Flow Piping:** Solves Multicall3's fundamental flaw: when Step 1 swaps ETH -> wstETH with variable output, Weiroll captures the exact runtime return value into `state[k]` and splices it into Step 2's Aerodrome LP deposit calldata atomically onchain — eliminating dust leftovers and failed hardcoded amounts.
  - **Planner Pattern (`MakinaHQ/weiroll-rs`):** Uses `slotmap` for planner node lifetimes and `bitflags` for command flag encoding (staticcall / call / delegatecall / call-with-value / extended command / tuple return).
- **What We Explicitly Reject (BAD TASTE / TRAPS):**
  - **License Trap:** `EnsoBuild/enso-weiroll` is **GPL-3.0**. Do not vendor or translate line-for-line; implement clean-room against the public MIT `weiroll/weiroll` VM specification.
  - **Dependency Bloat in `MakinaHQ/weiroll-rs`:** Its `Cargo.toml` pulls `alloy = { version = "2.2.0", features = ["full", "eip712"] }` — dragging in signers, providers, and unused crates. Our clean-room Weiroll encoder inside `crates/hpm-lowering` depends ONLY on `alloy-primitives` + `alloy-dyn-abi` + `bitflags` + `bytes`!
  - **Unchecked `delegatecall` & Enso Raw-Data Mode Trap (CRITICAL — GPT-6.2-sol Catch):** Vanilla Weiroll executes library commands via `delegatecall` directly in caller storage context. Even worse, in Enso Weiroll's **raw-data mode**, calldata comes directly from a state slot — meaning the 4-byte selector in the `bytes32` command word provides **zero constraint on the effective selector actually called**! We MUST **forbid unchecked raw-data mode**, default to `CALL`/`STATICCALL`, pin recipients/spenders/effective selectors in the actual data path, and restrict `DELEGATECALL` strictly to cryptographically verified codehash-pinned pure libraries.
  - **Silent 127-Slot Overflow & Liveness Waste:** Naive compilers allocate a fresh slot per intermediate value and fail cryptically past 127 slots. Our compiler runs **live-range register reuse** (with Creusot-verified slot-bound soundness) and emits a rich `miette` compile error if live values exceed VM capacity.

### 1.2 Enso Shortcuts & Temper (`EnsoBuild/shortcuts-client-contracts`, `EnsoBuild/temper`)
- **What Is Brilliant (ADOPT / ADAPT):**
  - **Composable Action Abstraction:** Treating `deposit`, `withdraw`, `swap`, `borrow`, `repay`, `claim` as uniform graph nodes that lower into atomic Weiroll-style bundles.
  - **`EnsoBuild/temper` (371★, Rust):** Clean HTTP local-EVM simulation schema (`chainId`, `from`, `to`, `data`, `gasLimit`, `value`, `blockNumber` -> `gasUsed`, `success`, `trace`, `logs`, `exitReason`) emphasizing explicit `blockNumber` pinning for reproducibility.
- **What We Explicitly Reject:**
  - **Centralized SaaS Routing Dependency:** Enso's `/shortcuts/route` is an opaque offchain API. Our HCL Position Manager MUST compute routes locally via RPC-only pool indexing (`eRPC`) + local convex optimization (with external 1inch API strictly opt-in CLI-only and ALWAYS locally REVM-simulated).
  - **GPL-3.0 Contracts:** `EnsoBuild/enso-wallet-contracts` is GPL-3.0; do not copy.

### 1.3 Makina Finance (`MakinaHQ/makina-core`, `transpiler`, `makina-integrations`, `position-ids`)
- **What Is Brilliant (CLEAN-ROOM ARCHITECTURAL INSPIRATION):**
  - **Hub Machine / Hub+Spoke Caliber Separation (`makina-core`):** Cleanly separates trust-critical accounting/share-pricing (Hub Machine) from chain-local execution engines (Hub Caliber + Spoke Calibers via cross-chain Mailbox). Directly validates our multi-chain execution DAG model.
  - **Merkle-Root Instruction Allowlist Guards:** Pre-compiling permitted `(target, selector, masked state, position & token metadata, instruction type)` call descriptors into a Merkle tree root enforced onchain before Weiroll execution — prevents a compromised operator/bot from calling arbitrary contracts or draining to attacker addresses. **Exact Wire Verification Rule (GPT-6.2-sol + `@legacy-auditor`):** Pin golden vectors against the deployed Makina Caliber flavor including **MSB-first `uint128` bitmap** and **double-hashed Merkle leaf** (rejecting legacy `scripts-registry`'s value-matched bitmap bug!).
  - **Three-Layer DSL Decomposition (`transpiler`):** Separating **Position Files** (accounting & managed state), **Blueprint Files** (reusable templates), and **Instruction Files** (protocol call primitives) scales cleanly to 50+ protocols.
  - **Deterministic Position IDs (`MakinaHQ/position-ids`):** Canonical `keccak256(lowercase("<chain_id>.<protocol_id>.<position_type>.<identifier>[.<extra>...]"))` — **HIGHLY RECOMMENDED** for adoption in `04-position-accounting.md` and `05-protocols-and-contracts.md` so every nested position layer has a globally reproducible cryptographic ID!
- **What We Explicitly Reject (LICENSE & TASTE AUDIT):**
  - **CRITICAL LICENSE WALL:** Direct inspection confirmed BOTH `MakinaHQ/makina-core` AND `MakinaHQ/transpiler` are licensed under **Business Source License 1.1 (BUSL-1.1)** (change date 2030-09-01 -> GPLv2+), and `MakinaHQ/makina-integrations` is **GPL-3.0**. Per ADR 0002, we NEVER vendor, copy, or link Makina Rust/Solidity code; interoperability with deployed Makina Calibers/rootfiles is implemented **clean-room** from public ABI/wire specs and verified against onchain golden fixtures.
  - **YAML DSL Fragility:** `MakinaHQ/transpiler` parses YAML via `saphyr` with ad-hoc `${token_list.<chain>.*}` string interpolation — fragile whitespace, weak static typing, no native expression AST, no `for`/block composition. Our HCL (`hcl-edit`) compiler with 3-stage static typing is a generational leap forward.
  - **Rust Engineering Smells in `MakinaHQ/transpiler/Cargo.toml`:** Uses `alloy = { features = ["full", "eip712"] }`, `tokio = { features = ["full"] }`, and mixes FOUR error crates simultaneously (`thiserror`, `miette`, `eyre`, `color-eyre`) plus `regex` and `dotenv`. We reject this dependency sprawl completely.

### 1.4 Foundry, Alloy, REVM, Reth & `base/base`
- **What Is Brilliant (ADOPT):**
  - **`alloy-primitives` + `alloy-evm` + `revm` + `base-common-evm`:** Shared zero-cost `Address`/`B256`/`U256` types; `EthEvmFactory` and `BaseEvmFactory` both implement `alloy_evm::EvmFactory`, giving us identical local simulation ergonomics for Ethereum Mainnet (Osaka/BPO2) and Base (Azul/Beryl/Cobalt L1-data + operator fees).
  - **Foundry (`anvil`, `forge`, `cast`):** Best-in-class ephemeral fork harness for live Mainnet/Base state verification and `cast codehash` contract verification.
- **What We Explicitly Reject:**
  - **`vm.prank` / `anvil_impersonateAccount` in E2E Proofs:** Impersonation bypasses signature validation, nonce checks, real gas funding, Permit2/EIP-712 signatures, and ERC-4337/EOA boundary conditions — producing false confidence. Our E2E fork proofs MUST derive a real local EOA private key, fund it legitimately on the ephemeral Anvil fork, sign real EIP-1559 transactions, and broadcast the exact compiled calldata!
  - **`op-revm` for Base:** Stale `revm ^38` dependency, 1.1 GiB monorepo, and does not track Base's own hardfork schedule (Azul/Beryl/Cobalt).
  - **`alloy` Meta-Crate & `reth` in Core Workspace:** Pulls unnecessary signer/node/MDBX dependencies and breaks link isolation between Mainnet and Base Reth.

### 1.5 Safe, Zodiac & Multicall3
- **What Is Brilliant (ADOPT / ADAPT):**
  - **Zodiac Composable Security Architecture (`Avatar / Module / Modifier / Guard`):** Specifically the **Roles Modifier** (parameter-scoped calldata allowlists) and **Transaction Guard** (`checkTransaction` / `checkAfterExecution` pre/post-invariant checks). Maps directly to our REVM pre/post-execution safety assertions and institutional custody execution targets.
  - **`Multicall3` (`mds1/multicall3`, MIT, deployed identically at `0xcA11bde05977b3631167028862be2a173976CA11` across Mainnet & Base):** Indispensable for batched RPC reads (`aggregate3` with `allowFailure = true`) through `eRPC` and simple independent write batches.
- **What We Explicitly Reject:**
  - Vendoring LGPL-3.0 Safe/Zodiac contracts (interoperate via ABI only).
  - Using Multicall3 as a general-purpose DeFi script runner: it cannot pipe dynamic return values between dependent steps and changes `msg.sender` to the Multicall3 contract (breaking token approvals & vault share recipients!).

---

## 2. DeFi Indexing & Routing Engines

### 2.1 PropellerHeads Tycho & Fynd (`propeller-heads/tycho`, `tycho-simulation`, `tycho-execution`, `fynd`)
- **What Is Brilliant (ARCHITECTURAL BENCHMARK TO ADAPT CLEAN-ROOM):**
  - **Clean 3-Pillar Separation:** Indexer (block-level normalized state deltas) -> Simulation (offchain pricing) -> Execution (minimal audited router + calldata encoder).
  - **Hybrid Native-Rust + REVM Simulation (`tycho-simulation`):** Fast native Rust AMM math (`UniV2`, `UniV3`, `Curve`, `Balancer`) on the inner optimization loop (nanoseconds per evaluation) paired with **REVM VM fallback** for exotic/hooked contracts (`UniV4` hooks, custom vaults) and final verification. This exact two-tier pattern is how we beat 50–200ms solve budgets while maintaining 100% EVM fidelity!
  - **Fynd Routing Engine Patterns (`propeller-heads/fynd`):** Direct code-tree inspection revealed production-proven Rust router primitives:
    1. **`path_frank_wolfe.rs`:** Path-based **Frank-Wolfe** convex optimization for continuous multi-path split allocation across candidate routes discovered by `bellman_ford.rs` / `most_liquid.rs`!
    2. **Gas-Aware Net-Output Ranking (`sim_guard.rs` / `sim_meter.rs`):** Ranks candidate routes strictly by *output net of gas cost in base currency*, not raw output.
    3. **Async I/O vs CPU Threadpool Isolation:** Runs CPU-bound route optimization on dedicated OS threads decoupled from the async RPC/HTTP runtime so solvers never stall network I/O.
    4. **`jemalloc` Global Allocator (`tikv-jemallocator`):** Returns freed solver scratchpad pages back to the OS instead of glibc's per-thread arena RSS bloat under concurrent solves.
    5. **Multi-Algorithm Race:** Runs complementary solver strategies (e.g., fast single-hop/2-hop greedy + Path Frank-Wolfe + conic Clarabel) in parallel within a tight wall-clock deadline and picks the highest REVM-verified net output.
- **What We Explicitly Reject (HARD LICENSE & SOVEREIGNTY FIREWALL):**
  - **CRITICAL LICENSE BAN:** `propeller-heads/fynd` is governed by **Fynd License 1.0** (Copyright 2026 PropellerHeads AG), which explicitly restricts *Fynd Output* (routes, quotes, calldata) and *Settlement*! `propeller-heads/tycho` is source-available (`NOASSERTION`, CLA). **NEVER depend on, fork, or copy code from `fynd` or `tycho`.**
  - **Centralized API / Substreams Dependency:** Tycho relies on a hosted `TYCHO_API_KEY` and StreamingFast Substreams. That directly violates our **RPC-Only via eRPC** guard. Our indexer ingests pool state exclusively via batched `Multicall3` `eth_call` + `eth_getLogs` delta sync over `eRPC`.
  - **`actix-web` Runtime Split:** Fynd pulls `actix-web` alongside Tokio; we standardize strictly on `axum`.

### 2.2 CoW Protocol (`cowprotocol/services`)
- **What Is Brilliant (ADAPT):**
  - **Coincidence-of-Wants (CoW) / Multi-Position Flow Netting:** Before routing swaps to external AMMs, net opposing token flows internally across all positions in a batch! When an HCL plan withdraws `USDC` from Position A and deposits `USDC` into Position B (or swaps `WETH -> USDC` in one branch while another swaps `USDC -> WETH`), internal netting saves 100% of AMM fees, slippage, and gas.
  - **Clean Component Contracts (`Orderbook / Autopilot / Driver / Solver`):** Decoupling demand collection, auction/instance construction, solver execution, and onchain settlement makes solver algorithms trivially benchmarkable and swappable.
  - **OpenAPI-First HTTP Specs:** Machine-checked API contracts matching our `axum + utoipa` design.
- **What We Explicitly Reject:**
  - **PostgreSQL Persistence Overhead:** CoW uses PostgreSQL for multi-user orderbooks; our local CLI/engine needs zero external DB servers (`redb` + `rkyv` embedded snapshots start in milliseconds).
  - **Asynchronous Batch-Auction Settlement Latency:** CoW's multi-second solver competition delay does not apply to a user executing an immediate atomic Weiroll/Multicall3 plan.

### 2.3 Angeris et al. CFMM Convex Routing (`angeris/cfmm-routing-code`) & Rust Solvers
- **What Is Brilliant (ADOPT MATHEMATICAL CORE):**
  - **Universal CFMM Convex Formulation:** Every constant-function AMM (UniV2, UniV3 piecewise-concave tick range, Balancer weighted, Curve StableSwap-NG, Pendle logit AMM, ERC-4626 linear edge) has a convex trading set $\mathcal{T}_i$ (or tight piecewise-concave inner approximation). Maximizing portfolio utility $U(\Psi)$ subject to flow conservation $\Psi = \sum_i A_i (\Lambda_i - \Delta_i)$ and $(\Delta_i, \Lambda_i) \in \mathcal{T}_i$ yields a global optimum with dual prices = exact marginal exchange rates!
  - **Pure-Rust Solver Stack:**
    - **`clarabel 0.11.1` + `faer 0.24.4`:** 100% pure Rust interior-point conic solver (LP/QP/SOCP/ExpCone) + SIMD linear algebra — solves medium CFMM conic programs in <10ms with zero C/C++ build dependencies.
    - **Path Frank-Wolfe (Inspired by Angeris Dual Decomposition & Fynd):** Evaluates exact discrete/piecewise pool curves (including exact UniV3/AeroCL tick crossings and Curve Newton iterations) via fast native-Rust marginal-price oracles — often faster and tighter than conic approximations for non-smooth CLMMs!
    - **`highs 2.4.0` (via `good_lp`) / `osqp 1.0.1`:** Optional active-set MILP / warm-started QP backend when exact discrete hop-selection integer variables are needed.
- **What We Explicitly Reject:**
  - **Python / CVXPY in Production:** `angeris/cfmm-routing-code` is a great academic reference in Python/CVXPY, completely unusable for <50ms Rust execution.
  - **Naive Zero-Gas Continuous Relaxation (Classic DeFi Router Bug!):** Pure convex relaxation treats gas as zero, producing optimal continuous splits like "send 0.3% through Pool 9, 0.7% through Pool 12" — where fixed per-hop EVM execution gas (~80k–160k gas per swap leg) destroys more value than the marginal price improvement! **Mandatory Fix:** Every convex solve MUST include **fixed per-hop gas cost modeling** via: (a) candidate-pool pre-pruning (`max_splits <= 4`, `max_hops <= 4`), (b) iterative reweighted $\ell_1$ sparsity or active-set branch-and-bound / MILP over top-K candidate pools, (c) discrete `U256` integer rounding polish (exact conservation of input amount), and (d) final **local REVM gas + output verification**!

### 2.4 Odos, 1inch Pathfinder & ParaSwap Patterns
- **What Is Brilliant (ADAPT):**
  - **Odos Multi-Input / Multi-Output Combinatorial DAG Routing:** Instead of solving `N` separate single-pair swaps when rebalancing a portfolio of 10 positions (which can cross-trade against each other on the same pool!), solve **all portfolio token deficits and surpluses jointly in ONE multi-commodity flow problem**!
  - **1inch Pathfinder Gas-Normalized Split Evaluation & Benchmarking:** Useful both as a conceptual benchmark (gas cost denominated directly in output token units) and as an **optional CLI-only external quote oracle** (`--compare-1inch` / `--allow-external-quote`) to prove our local convex router rivals or beats 1inch net of gas.
- **What We Explicitly Reject:**
  - **Blind Trust in External Aggregator Calldata:** External quote APIs can suffer stale state, hidden positive-slippage skimming, malicious approval targets, or sandwichable wide min-out bounds. Every optional external quote MUST pass full local REVM simulation, exact token-delta extraction, and our base-currency scam-drain guard before a user ever sees an approval prompt.

---

## 3. Declarative HCL & DAG Planners

### 3.1 HashiCorp HCL & `martinohmann/hcl-rs` (`hcl-edit` vs `hcl-rs`)
- **What Is Brilliant (ADOPT `hcl-edit`):**
  - `hcl-edit` (`0.10.0`, Apache-2.0/MIT) parses HCL into a **lossless Concrete Syntax Tree (CST)** preserving exact byte spans (`Span`), comments, and whitespace — enabling pinpoint `miette` underlined source diagnostics AND mechanical AST-preserving formatting/quick-fixes (`hcl-pm fmt`).
  - `hcl-primitives` shares canonical HCL lexical primitives cleanly.
- **What We Explicitly Reject:**
  - **`hcl-rs` Serde-Only Frontend:** `hcl-rs` (`0.20.0`) erases source spans during `serde::Deserialize`, destroying compiler error quality ("invalid type at line 0" instead of pointing to exact HCL expression spans). Use `hcl-edit` for parsing + custom typed AST lowering.
  - **Silent `u64` Integer Overflow:** Per `.reference/hcl-parser-inline` ADR 0001, `hcl-edit`'s numeric grammar caps integer literals at `u64`. Reject silent float coercion (`f64` loses precision above $2^{53}$ — catastrophic for 18-decimal wei amounts!). Require explicit typed quantity literals or quoted decimal/wei strings (`"1.5 ETH"`, `"1000000000000000000"`).

### 3.2 Terraform / OpenTofu DAG Graph Planner (`internal/dag`)
- **What Is Brilliant (ADAPT):**
  - **Strict `plan -> inspect -> apply` Separation:** Computing a deterministic, immutable, content-hashed execution plan (`PlanId = blake3(...)`) with a human-readable diff BEFORE touching any wallet or RPC broadcast.
  - **Transitive Reduction & Parallel Topological Waves:** Pruning redundant dependency edges keeps visual DAGs legible even at 100s of positions and exposes maximum safe parallelism (e.g., executing Chain A atomics and independent Chain B atomics concurrently under our default `parallel_pre_async` strategy).
  - **Explicit Dependency Inference + `depends_on`:** Deriving DAG edges automatically from staged IR variable/token references rather than forcing users to wire edges manually.
- **What We Explicitly Reject:**
  - **Untyped Dynamic `cty` Coercion:** Terraform silently coerces numbers/strings/bools at apply time; we enforce strict compile-time Solidity ABI + token-decimal type checking at Stage 0.
  - **Implicit Unpinned State Refresh Mutations:** Never silently mutate remote state during `plan`; pin all offchain reads to an explicit `(chain_id, block_number, block_hash)` snapshot.
  - **Boxed `interface{}` Graph Vertices:** Terraform's Go DAG stores untyped `dag.Vertex` (`any`); our Rust DAG uses strongly typed enum nodes stored in contiguous arenas.

### 3.3 `petgraph` & Fixed-Index Arenas (`slotmap`, `bumpalo`)
- **What Is Brilliant (ADOPT):**
  - **Contiguous Typed-Index Arenas (`Vec<T>` + `NodeId(u32)`):** Zero `Box`, zero `Rc<RefCell<_>>`, 4-byte handles, contiguous L1/L2 cache traversal, trivial serialization to UI JSON, and compatible with Creusot formal proofs over slice indices.
  - **`petgraph::csr::Csr` (Compressed Sparse Row):** Optimal read-only adjacency layout for the multi-thousand-pool liquidity hypergraph during convex routing and Bellman-Ford/Yen K-shortest-path candidate generation.
  - **`slotmap::SlotMap`:** Generational arena indices for mutable planning phases where nodes are merged/pooled/deleted during optimization passes (eliminates stale-index bugs!).
- **What We Explicitly Reject:**
  - **`petgraph::Graph` Mid-Pass Node Deletion:** `Graph::remove_node` swaps the last node into the removed slot, **silently invalidating stored `NodeIndex` handles**! Use `slotmap` (or immutable pass-to-pass arena compaction) for DAG rewrite passes, and `petgraph::csr::Csr` for frozen routing graphs.
  - **Pointer-Chasing Graph Structs (`Rc<RefCell<Node>>` / `Arc<Mutex<Node>>`):** Memory leaks via reference cycles, runtime borrow panics, poor cache locality, and impossible to verify statically.
