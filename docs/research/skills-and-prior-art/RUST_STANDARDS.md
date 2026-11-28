# Rust Engineering Constitution & Verified Library Stack Guide

> **Owner:** `@skills-researcher`  
> **Binding Scope:** Every Rust crate in `/vol/md1/hcl-position-manager` (`crates/*`, `bins/*`, `xtask`, `integrations/*`)  
> **Companion Docs:** [INDEX.md](./INDEX.md) · [SKILLS_SYNTHESIS.md](./SKILLS_SYNTHESIS.md) · [PRIOR_ART_REVIEW.md](./PRIOR_ART_REVIEW.md) · [DEVSECOPS_AND_TOOLING.md](./DEVSECOPS_AND_TOOLING.md)  
> **Toolchain Target:** Stable Rust **`1.100.0`** (Edition `2024`, Cargo `resolver = "3"`) · Creusot isolated on pinned nightly (`nightly-2026-10-26`)

This document is the **non-negotiable Rust engineering constitution** for the HCL Position Manager. Every specification (`01`–`11`) and every Phase 2–5 implementation PR MUST conform to these laws.

---

## 1. The Four Iron Laws of Our Rust Codebase

### Law 1: ZERO First-Party `dyn` Trait Objects
- **Rule:** Dynamic dispatch (`&dyn Trait`, `Box<dyn Trait>`, `Arc<dyn Trait>`, `dyn Error`, `dyn Future`, `Box<dyn Any>`) is **FORBIDDEN** in all **first-party `hpm-*` crates and public interfaces**.
- **Scope Honesty (GPT-6.2-sol Advisory Alignment):** A transitive ban across third-party crates would conflict with selected ecosystem internals (e.g., `miette::Report` wraps `dyn miette::Diagnostic` internally, and optional isolated `rhai` uses `Box<Box<dyn Variant>>` inside `Dynamic`). Therefore, Zero-`dyn` is enforced strictly across **100% of first-party `hpm-*` source code and public API boundaries**; any foreign trait method requiring `dyn` (such as `miette::Diagnostic::source`) is contained inside a single thin presentation bridge (`crates/hpm-api` / `bins/hpm-cli`) and NEVER leaks into `hpm-kernel`, `hpm-domain`, `hpm-hcl`, `hpm-flow`, `hpm-routing`, `hpm-lowering`, `hpm-sim`, `hpm-accounting`, or `hpm-exec`.
- **Why:** Dynamic dispatch obscures control flow, defeats monomorphization/inlining on hot routing and REVM paths, blocks exhaustive pattern matching across protocol/bridge/execution variants, complicates Creusot formal verification, and forces heap boxing.
- **Idiomatic Replacements:**
  1. **Closed Enum Dispatch (Default for Domain Polymorphism):**
     - `ProtocolAdapter` (`Weth`, `AerodromeV2`, `AerodromeSlipstream`, `AaveV3`, `AaveV4`, `PendleV4`, `UniswapV4`, ...)
     - `ExecutionTarget` (`Weiroll`, `MakinaMerkle`, `Multicall3`, `RawCalldata`)
     - `BridgeProtocol` (`AcrossV3`, `CctpV2`, `StargateV2`, `ChainlinkCcip`, ...)
     - `PoolCurve` (`UniV2`, `UniV3Clmm`, `UniV4Hook`, `CurveStableNg`, `CurveCrypto`, `BalancerWeighted`, `PendleLogit`, `Erc4626`)
     - `DiagnosticError` / `DomainError` (concrete `thiserror` enums — NEVER `Box<dyn std::error::Error>` or `anyhow::Error` in libraries).
  2. **Static Generics (Default for Infrastructure Injection):**
     - `Simulator<DB: revm::DatabaseRef>` (monomorphized over `ErpcCachedDb` in production and `InMemoryForkDb` in unit tests).
     - `Transport<T: RpcBackend>` (static generics, zero vtables).
- **Machine Enforcement:** Custom **Opengrep rule** (`hcl-pm-no-dyn-trait-objects`) + `cargo xtask no-dyn` AST check (parsed with `syn`, zero false negatives on trait-object types!) fails CI on any `dyn` outside the explicitly allowlisted presentation bridge.

### Law 2: Minimal `Box` — Arena & Contiguous Memory First
- **Rule:** Avoid `Box<T>` unless strictly justified by stack-frame size mitigation (`clippy::large_enum_variant` where a rare cold error variant exceeds 128 bytes). **NEVER** use `Box<T>` for recursive AST/IR/DAG/Position trees or per-node heap allocations.
- **Idiomatic Replacements:**
  - **Flat Typed-Index Arenas (`Vec<Node>` + `NodeId(u32)`):** All HCL ASTs, staged IR nodes (`ValueId(u32)`), Terraform-style DAG vertices (`StepId(u32)`), and nested position trees (`PositionNodeId(u32)`) live in contiguous `Vec<T>` buffers indexed by `#[repr(transparent)]` `u32` newtypes. Cache-friendly, zero pointer-chasing, zero cyclic-reference leaks, trivially serializable, and Creusot-friendly.
  - **Scratchpad Bump Arenas (`bumpalo`):** Per-solve temporary allocations inside the convex router live in a reusable bump arena reset (`arena.reset()`) between solves — zero `malloc`/`free` churn on the hot path.
  - **Inline Small Vectors (`smallvec::SmallVec<[T; N]>` / `arrayvec::ArrayVec`):** Fixed upper-bound items (token swap legs <=8, Weiroll command args <=6, EVM call outputs <=4) live inline on the stack.

### Law 3: Minimal `.clone()`, `Copy`, and `.to_owned()`
- **Rule:** Treat every `.clone()` and `.to_owned()` as a smell requiring justification; restrict `#[derive(Copy)]` strictly to tiny POD values (<= 16–32 bytes: `u32`/`u64` IDs, `Address` [20B], `B256` [32B], `ChainId`, `Bps`, `BlockNumber`, `Selector` [4B]). Never derive `Copy` on large structs (`U256` is 32B and `Copy` upstream in `alloy-primitives`, so pass `&U256` in large aggregate structs or keep structs compact).
- **Zero-Allocation Habits Enforced in Review & Clippy:**
  1. **Borrow-First APIs:** Take `&str`, `&[T]`, `Option<&T>`, `Cow<'a, str>` for read paths.
  2. **String Interning:** Identifiers, protocol names, token symbols, and HCL variable names are interned once into a `StringInterner` and passed around as `SymbolId(u32)` (`4 bytes`, `Copy`, O(1) equality).
  3. **Zero-Copy Moving:** Move out of `&mut self` with `std::mem::take`, `std::mem::replace`, or `Option::take` instead of cloning.
  4. **Explicit Cheap Ref-Counted Clones Only:** Immutable shared blobs use `bytes::Bytes` or `Arc<str>` / `Arc<[T]>` (never `Arc<String>` or `Arc<Vec<T>>` — enforced by `clippy::rc_buffer`), and MUST be cloned via `Arc::clone(&x)` (enforced by `clippy::clone_on_ref_ptr`).
  5. **Clippy Enforcement:** `redundant_clone = "deny"`, `cloned_instead_of_copied = "deny"`, `inefficient_to_string = "deny"`, `implicit_clone = "deny"`, `unnecessary_to_owned = "deny"`.

### Law 4: ZERO Panics, Unwraps, Expects, or Unchecked Indexing in Production
- **Rule:** Production binaries and libraries MUST be **panic-free by construction**. A malformed HCL file, corrupted RPC response, zero-liquidity pool, or adversarial smart contract MUST produce a typed `Result<_, DomainError>` with a `miette` span/remediation — NEVER crash the process.
- **Concrete Bans:**
  - `unwrap()` -> **DENIED** (`unwrap_used = "deny"`).
  - `expect()` -> **DENIED** (`expect_used = "deny"`).
  - `panic!()`, `todo!()`, `unimplemented!()`, `unreachable!()` -> **DENIED**.
  - `slice[i]` / `vec[i]` -> **DENIED** (`indexing_slicing = "deny"`); always use `.get(i).ok_or(...)?` or slice pattern matching, or provably safe iterators.
  - Lossy `as` casts (`x as u64`) -> **DENIED** (`as_conversions = "deny"`, `cast_possible_truncation = "deny"`, `cast_sign_loss = "deny"`); use `TryFrom` / `u64::try_from(x)?` or `ruint` checked conversions.
  - Unchecked financial arithmetic (`+`, `-`, `*`, `/`, `%` on monetary balances/prices/fees) -> **FORBIDDEN** in domain/accounting/routing crates (`arithmetic_side_effects = "deny"` on financial crates); use `checked_add`, `checked_sub`, `checked_mul`, `checked_div`, and verified `mul_div_u256`.
  - `unsafe` -> **FORBIDDEN** (`unsafe_code = "forbid"` at workspace level).
- **Test Exception:** Only `#[cfg(test)]` unit tests and integration tests may use `unwrap`/`expect` via `clippy.toml` (`allow-unwrap-in-tests = true`, `allow-expect-in-tests = true`), and even there `assert_eq!` / `Result<(), Box<...>>` test functions are preferred.

---

## 2. Type-Driven Design, Canonical Crate DAG & Beautiful Rust Discipline

Synthesized from `beautifulrust.dev`, `.reference/hcl-parser-inline` ADRs (`0003-staged-ir.md`), and the GPT-6.2-sol (`xhigh`) review (`docs/reviews/gpt62-technical-advisory.md`):

### Canonical First-Party Crate DAG (`hpm-*`)
Strict acyclic dependency boundaries keep `hpm-routing` completely RPC-free, `hpm-kernel` zero-dependency for Creusot verification, and `hpm-exec` uniquely isolated for signing:
```text
hpm-kernel       -> (none — zero deps; Creusot-verified via excluded verification/ workspace)
hpm-domain       -> hpm-kernel
hpm-registry     -> hpm-domain
hpm-execution-ir -> hpm-domain
hpm-pool-state   -> hpm-domain
hpm-rpc          -> hpm-domain

hpm-hcl          -> hpm-registry, hpm-execution-ir, hpm-domain
hpm-flow         -> hpm-execution-ir, hpm-kernel, hpm-domain
hpm-protocols    -> hpm-registry, hpm-pool-state, hpm-kernel, hpm-domain
hpm-indexer      -> hpm-pool-state, hpm-protocols, hpm-rpc, hpm-domain
hpm-routing      -> hpm-pool-state, hpm-protocols, hpm-kernel, hpm-domain  (ZERO RPC dep!)
hpm-lowering     -> hpm-execution-ir, hpm-registry, hpm-domain
hpm-sim          -> hpm-execution-ir, hpm-rpc, hpm-domain
hpm-accounting   -> hpm-execution-ir, hpm-protocols, hpm-kernel, hpm-domain
hpm-bridge       -> hpm-execution-ir, hpm-protocols, hpm-rpc, hpm-domain
hpm-exec         -> hpm-execution-ir, hpm-rpc, hpm-domain                 (ONLY signing crate!)

hpm-runtime           -> orchestration across hpm-hcl..hpm-exec
hpm-api, bins/hpm-cli -> hpm-runtime, hpm-domain
crates/hpm-fork-proofs -> hpm-runtime, hpm-domain
integrations/hpm-reth-{mainnet,base} -> isolated workspaces (separate Cargo.lock)
verification/         -> excluded Creusot workspace pointing at crates/hpm-kernel source files
```

### Core Type-Safety Rules
1. **No Implicit Zero Fallbacks (and Fix Legacy `Known::and_then` Bug!):** Observations use an explicit state enum `Known<T> { Known(T), Stale { value: T, observed_at: UnixMs }, Unknown, Unsupported, Unavailable }` that implements **neither `Default` nor `unwrap_or_zero()`**. Note from `@legacy-auditor` (#17): `.reference/hcl-parser-inline/crates/domain/src/stage.rs:276` had a bug where `Known::and_then` silently promoted `Stale` to `Known` — NEVER copy that; preserve staleness monotonically across combinators!
2. **Closed Availability Model in the Type System (GPT-6.2-sol + ADR 0003):**
   - `Const<T>(T)` — compile-time constant.
   - `Snapshot<T> { value: T, snapshot_id: SnapshotId, block: BlockRef, observed_at: UnixMs }` — offchain read pinned to a specific `(chain_id, block_hash)`.
   - `InTx<T> { batch_id: BatchId, binding: RuntimeBinding, _marker: PhantomData<T> }` — onchain atomic return value with **NO value field**, making it impossible to feed an unexecuted return value into static arithmetic.
   - `AfterReceipt<T> { boundary_id: BoundaryId, evidence: ReceiptBinding, _marker: PhantomData<T> }` — value available ONLY after receipt/log/bridge arrival proof across an async boundary (EVM logs have no in-tx read interface!).
3. **Typed Economic Units (`Quantity<AssetId>`):** Distinguish native ETH, WETH, ERC-4626 shares, Slipstream ERC-721 NFT IDs, CLMM ticks, and debt units in the type system even when the ABI wire type is `uint256`.
4. **Zero `bool` Parameters:** Enforced via `max-fn-params-bools = 0` in `clippy.toml`. Every binary option is an explicit two-variant enum (`SlippageMode`, `AsyncStrategy`, `ValuationBasis`, `BroadcastPolicy`).
5. **Canonical Content Hashing (`ProgramId` vs `ExecutionId`):** Hash IR/plan/execution artifacts using `blake3::Hasher::new_derive_key("hpm/...")` (or `keccak256` for EVM/Makina onchain compatibility) over canonical parameters — preserving semantic operation order while ignoring arena indices, HashMap iteration order, or source whitespace/spans. Lowering to concrete executable bytes MUST happen BEFORE REVM simulation and user approval so the simulated bytes, approved `ExecutionId`, and broadcast calldata are byte-identical!
6. **Private by Default + Sealed Traits:** Fields stay private behind validated constructors. Public cross-crate enums carry `#[non_exhaustive]` unless representing a closed domain ontology. Internal extension traits use the sealed-trait pattern.

---

## 3. Workspace Lint Constitution (`Cargo.toml` & `clippy.toml`)

Drop these exact tables into the root `Cargo.toml` and `clippy.toml` at Phase 2 Day 1. Every workspace member crate MUST include `[lints] workspace = true`.

### Root `Cargo.toml` (`[workspace.lints]`)

```toml
[workspace.lints.rust]
unsafe_code = "forbid"
missing_debug_implementations = "warn"
missing_docs = "warn"
unreachable_pub = "warn"
rust_2018_idioms = { level = "warn", priority = -1 }
trivial_casts = "deny"
trivial_numeric_casts = "deny"
unused_must_use = "deny"
unused_qualifications = "warn"
elided_lifetimes_in_paths = "warn"

[workspace.lints.clippy]
# Groups at priority -1 so explicit overrides below take precedence
all = { level = "deny", priority = -1 }
pedantic = { level = "warn", priority = -1 }
nursery = { level = "warn", priority = -1 }

# === ZERO PANICS / ZERO UNWRAPS / ZERO UNCHECKED INDEXING ===
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
panic_in_result_fn = "deny"
unwrap_in_result = "deny"
indexing_slicing = "deny"
unreachable = "deny"
unimplemented = "deny"
todo = "deny"
exit = "deny"
missing_assert_message = "warn"

# === NUMERIC SAFETY & CAST DISCIPLINE ===
as_conversions = "deny"
cast_possible_truncation = "deny"
cast_possible_wrap = "deny"
cast_precision_loss = "warn"
cast_sign_loss = "deny"
cast_lossless = "deny"
float_cmp = "deny"
lossy_float_literal = "deny"
# Enable `arithmetic_side_effects = "deny"` per-crate in `crates/hpm-kernel`,
# `crates/hpm-domain`, `crates/hpm-accounting`, and `crates/hpm-routing`!

# === ALLOCATION, CLONE & OWNERSHIP DISCIPLINE ===
clone_on_ref_ptr = "deny"
redundant_clone = "deny"
implicit_clone = "deny"
cloned_instead_of_copied = "deny"
unnecessary_to_owned = "deny"
inefficient_to_string = "deny"
rc_buffer = "deny"
rc_mutex = "deny"
large_enum_variant = "warn"
large_futures = "warn"
large_stack_arrays = "warn"

# === SUPPRESSION & HYGIENE DISCIPLINE (Rust 1.81+) ===
allow_attributes = "deny"
allow_attributes_without_reason = "deny"
disallowed_types = "deny"
disallowed_methods = "deny"
disallowed_macros = "deny"
dbg_macro = "deny"
print_stdout = "deny"          # Override with #[expect] ONLY in CLI presentation layer
print_stderr = "deny"          # Override with #[expect] ONLY in CLI presentation layer
wildcard_imports = "deny"
string_add = "warn"
string_add_assign = "warn"

# === API QUALITY & CORRECTNESS ===
fn_params_excessive_bools = "deny"
struct_excessive_bools = "deny"
exhaustive_enums = "warn"
missing_errors_doc = "warn"
missing_panics_doc = "warn"
future_not_send = "warn"
await_holding_lock = "deny"
await_holding_refcell_ref = "deny"
mutex_atomic = "warn"

# === SELECTIVE PEDANTIC/NURSERY ALLOWS (LOW-SIGNAL NOISE) ===
module_name_repetitions = "allow"
must_use_candidate = "allow"
significant_drop_tightening = "allow"
```

### Root `clippy.toml`

```toml
# Zero bool parameters in functions — use explicit two-variant enums!
max-fn-params-bools = 0
max-struct-bools = 2

# Allow unwrap/expect/print ONLY inside #[test] functions
allow-unwrap-in-tests = true
allow-expect-in-tests = true
allow-print-in-tests = true
allow-indexing-slicing-in-tests = false  # Keep safe indexing even in tests

# Cognitive & size guardrails
cognitive-complexity-threshold = 25
too-many-arguments-threshold = 7
enum-variant-size-threshold = 128

# Disallowed types — enforce zero-std-HashMap nondeterminism in canonical code,
# ban DashMap in async crates, ban raw dynamic error boxes
disallowed-types = [
  { path = "std::sync::Mutex", reason = "Use parking_lot::Mutex or lock-free scc; never risk poison panics" },
  { path = "std::sync::RwLock", reason = "Use parking_lot::RwLock or scc; never risk poison panics" },
  { path = "anyhow::Error", reason = "Use concrete typed thiserror enums; anyhow hides failure contracts" },
]

disallowed-methods = [
  { path = "std::env::set_var", reason = "Unsound in multi-threaded Rust 2024 processes" },
  { path = "std::env::remove_var", reason = "Unsound in multi-threaded Rust 2024 processes" },
]
```

> **CI Command:** Never put `#![deny(warnings)]` in source files. Enforce strictly in CI with:
> `cargo clippy --workspace --all-targets --all-features -- -D warnings`

---

## 4. Crate Compatibility & Library Stack Guide

### 4.1 EVM, REVM, Alloy & Reth Family Alignment (CRITICAL)

**Rule of One Family:** Never pick EVM crates piecemeal as "latest". All crates sharing `alloy-primitives`, `ruint`, `revm`, and `alloy-evm` MUST be qualified together in a standalone `compat/stack-qualification/` workspace with zero duplicate versions (verified via `cargo tree -d -e normal`) and zero `secp256k1` in the compiled graph.

We document **BOTH** the **Qualified Proven Baseline** (from `.reference/hcl-parser-inline/compat/stack-qualification/REPORT.md`, tested 2026-09-30) AND the **Live Upstream Family** (inspected directly from `paradigmxyz/reth`, `base/base`, `alloy-rs/evm`, and `crates.io` on 2026-11-28):

| Crate | Qualified Proven Baseline (Sep 2026) | Upstream Candidate (Nov 2026) | Required Features & Constraints |
| :--- | :--- | :--- | :--- |
| **`revm`** | `=42.0.1` | `=43.0.3` | `default-features = false`, `features = ["std", "c-kzg", "blst", "portable", "memory_limit"]`. Drops default `secp256k1` & `tracer`. Use `tx_gas_used()` (revm 42+ EIP-8037). Pass explicit `BlobParams::bpo2()` per block timestamp (revm has no BPO `SpecId`). |
| **`revm-inspectors`** | `0.42.2` | `0.44.3` | `default-features = false, features = ["std"]`. State-diff & call-trace extraction. |
| **`alloy-evm`** | `=0.38.0` | `=0.39.0` | `default-features = false, features = ["std"]`. Unified `EvmFactory` / `Evm` traits shared across Mainnet & Base. |
| **`base-common-evm` & `base-common-chains`** | git `https://github.com/base/base` rev `5034ef80bc90261ff6c4841fdf4baed34283abad` (`1.4.2`) | `base/base` HEAD (now aligned on `revm 43.0.3` + `alloy-evm 0.39.0`) | `default-features = false` (no features — defaults enable `secp256k1`!). Implements Base Azul/Beryl/Cobalt forks, L1 data fee (Fjord), and Jovian operator fee. **`op-revm` is PERMANENTLY REJECTED** (lags on revm 38, wrong Base fork semantics, 1.1 GiB monorepo). |
| **`alloy-primitives` / `alloy-json-abi` / `alloy-dyn-abi`** | `1.7.3` | `1.7.3` (note `reth`/`base` currently use `1.6.1`, SemVer compatible with `1.7.3`) | `default-features = false, features = ["std", "serde"]` (no `rand`). Runtime ABI decoding via `alloy-dyn-abi` (`DynSolType`/`DynSolValue` are plain zero-`dyn` enums!); `alloy-sol-types` in `dev-dependencies` for static `sol!` test harnesses. |
| **`alloy-consensus`, `alloy-eips`, `alloy-rpc-client`, `alloy-transport-http`, `alloy-rpc-types-eth`, `alloy-json-rpc`** | `2.5.0` | `2.6.1` | Individual crates ONLY. **BAN the `alloy` meta-crate and `ethers` permanently.** Disable `alloy-transport-http` defaults (`reqwest-default-tls`, `traceparent`) and configure `reqwest` with explicit `rustls` TLS. |
| **`alloy-rlp` / `alloy-trie` / `alloy-hardforks`** | `0.3.16` / `0.9.8` / `0.4.9` | `0.3.16` / `0.9.9` / `0.4.9` | `default-features = false, features = ["std"]`. |
| **`reth` (Optional ExEx / Primitives)** | `paradigmxyz/reth` `v2.5.2` + `base/reth` `base-v2.5.2.6` | `paradigmxyz/reth` `v2.11.0` (`rust-version = "1.100"`) — **NOTE: Reth `v2.9.0` -> `v2.11.0` switched from REVM to `evm2` (`evm2::block`)!** | **NEVER pull `reth` into root workspace `crates/`.** Because Reth `v2.9.0+` migrated away from `revm` to `evm2` AND `reth-mdbx-sys` lacks a `links` key (colliding if Mainnet + Base Reth share one Cargo build), keep Reth strictly behind `eRPC` for the core app and isolate optional ExEx nodes in separate `integrations/hpm-reth-{mainnet,base}` workspaces with independent lockfiles. |

**Decision for Phase 2 Day 1:** Start immediately on the **Qualified Proven Baseline (`revm =42.0.1` / `alloy-evm =0.38.0` / `base-common-evm 1.4.2` at git rev `5034ef80bc90261ff6c4841fdf4baed34283abad`)** — independently confirmed valid by GPT-6.2-sol against `base/base` `v1.4.2`! Any future upgrade to `revm 43.0.3` / `alloy-evm 0.39.0` / newer `base/base` SHA MUST pass atomic re-qualification inside `compat/stack-qualification/` first (checking `cargo tree -d` and inverse trees for `alloy-primitives`, `ruint`, `revm*`, `alloy-evm`, and zero `secp256k1`). Never mix families.

**Key Custody & Signer Isolation Boundary (ADR 0001/0002):**
- `secp256k1`, `coins-bip32`, `coins-bip39`, `yubihsm`, `alloy-signer-{ledger,trezor,aws,gcp}` -> **PERMANENTLY BANNED** in `deny.toml` (pure-Rust `k256` suffices for signature verification/precompiles).
- `alloy-signer-local` & `eth-keystore` -> allowed **ONLY** inside the dedicated isolated **`crates/hpm-exec`** crate (and `dev-dependencies` for ephemeral Foundry fork proofs), verified by `cargo xtask check-signer-isolation`. Compiler, planner, router, simulator, and read-only CLI/UI crates can NEVER touch private keys.

### 4.2 Full Workspace Stack Matrix (Verified Nov 2026 Versions)

| Domain | Selected Crate(s) | Latest Version (2026-11) | Best-Practice Usage & Caveats |
| :--- | :--- | :--- | :--- |
| **HCL Parsing** | **`hcl-edit`** (`hcl-primitives`) | `0.10.0` (qualified `0.9.7`) | **Adopt `hcl-edit`**, NOT `hcl-rs` (`0.20.0`), for the compiler frontend: preserves byte spans, comments, and formatting for `miette` diagnostics & quick-fix edits. Remember grammar limits: `::` for namespaced calls; integers cap at `u64` (require quoted decimal/hex strings for `U256`). |
| **Diagnostics & Errors** | **`thiserror`** + **`miette`** | `2.0.21` / `7.6.0` | Domain crates emit span-rich structured `Diagnostic` structs + `thiserror` concrete enums (zero `miette` dep in core!). `crates/hpm-api` / `bins/hpm-cli` render `miette` (`features = ["fancy"]`) with source snippets, labels, and remediation hints. |
| **Templating vs `rhai`** | **Pure Typed Stage-0 HCL Evaluator** *(mandatory for executable plans)*; **`rhai`** *(banned in core; optional out-of-band tooling only)* | `rhai 1.27.0` | **Transparent Critique of `rhai` (Verified via `rhai/src/types/dynamic.rs` & GPT-6.2-sol):** `rhai::Dynamic` uses boxed type-erased values including **`Box<Box<dyn Variant>>`** for custom types. Operation/nesting budgets bound CPU/RAM, but CANNOT turn erased dynamic values into statically checked `Quantity<AssetId>` amounts or Creusot proofs! `.reference/hcl-parser-inline` ADR 0001/0002 explicitly banned `rhai` in core crates. **Binding Rule:** Executable plans MUST evaluate through our pure statically typed HCL evaluator (`hpm-hcl`). If `rhai` is ever exposed for off-path templating/scaffolding tooling, run it in an isolated optional process/binary with hard input/operation/nesting/output budgets, passing immutable DTOs only, and feed its emitted HCL back through the full typed `hpm-hcl` compiler! |
| **CLI** | **`clap`** (`derive`) | `4.6.10` | Subcommands (`init`, `check`, `index`, `plan`, `simulate`, `diff`, `execute`, `status`, `analyze`), shell completions, structured `--format json|human`, explicit confirmation prompts. |
| **HTTP / OpenAPI API** | **`axum`** + **`utoipa`** + **`utoipa-axum`** + **`utoipa-scalar`** | `0.8.9` / `6.0.0` / `0.3.0` / `0.4.0` | Single-source-of-truth OpenAPI 3.1 spec emitted directly from Rust DTOs -> auto-generates TypeScript client types for Next.js (`openapi-typescript`). SSE streaming for live REVM simulation & async cross-chain execution telemetry. Avoid `actix-web` (keep Tokio + Tower ecosystem unified). |
| **Observability** | **`tracing`** + **`tracing-subscriber`** + **`opentelemetry`** + **`tracing-opentelemetry`** | `0.1.44` / `0.3.23` / `0.33.1` / `0.34.0` | Structured spans on every RPC batch, router solve, REVM call, and async bridge poll. Zero `println!`/`eprintln!` in library crates. Custom `Debug` impls redact RPC keys/secrets. |
| **Storage (Non-RDBMS)** | **`redb`** + **`rkyv`** | `5.0.0` / `0.8.18` | `redb`: pure-Rust ACID embedded B-tree KV (zero C/LMDB build headaches, MVCC readers) for persistent pool index, ABI cache, and execution ledger. `rkyv`: zero-copy mmap snapshots of pool state buffers; ALWAYS use safe validated `rkyv::access::<ArchivedT, rancor::Error>` (works cleanly under `unsafe_code = "forbid"`!). |
| **High-Perf Indexing & Graphs** | **`roaring`** + **`petgraph`** (`Csr`) + **`slotmap`** | `0.12.0` / `0.8.3` / `1.0.7` | `roaring`: compressed bitmaps for token/protocol/pool eligibility filtering (nanosecond set intersections). `petgraph::csr::Csr`: cache-line-packed immutable Compressed Sparse Row hypergraph for the swap router. Fixed-index `Vec` arenas or `slotmap` for mutable DAG/Weiroll planning passes (avoids `petgraph::Graph` index invalidation on removal). |
| **Concurrency** | **`scc`** *(preferred)* vs **`dashmap`** | `3.9.3` / `6.2.1` | **Prefer `scc::HashMap` / `scc::HashIndex` over `dashmap`:** `scc` provides lock-free reads (`HashIndex`) and async-safe bucket access without holding synchronous shard `RwLock` guards across `.await` points (a classic deadlock footgun in `dashmap`!). Also use a dedicated OS threadpool (`rayon` / `std::thread`) for CPU-bound convex solves so Tokio I/O workers never starve (pattern verified from `propeller-heads/fynd`). |
| **Convex Optimization & Linear Algebra** | **`clarabel`** + **`faer`** + **`highs`** (via `good_lp`) / **`osqp`** | `0.11.1` / `0.24.4` / `2.4.0` (`1.15.3`) / `1.0.1` | `clarabel` + `faer`: 100% pure Rust (zero C/Fortran toolchain issues!), interior-point SOCP/QP/LP conic solver + SIMD linear algebra for Angeris CFMM routing & Path Frank-Wolfe subproblems. `highs` (C++ FFI, optional feature) for exact active-set MILP when discrete per-hop gas pruning beats iterative reweighted L1 heuristics. |
| **Testing & Benchmarks** | **`cargo-nextest`** + **`proptest`** + **`criterion`** + **`gungraun`** | `0.9.152` / `1.12.0` / `0.8.2` / `0.20.1` | `cargo-nextest` for isolated per-test processes (fast parallel runs, JUnit XML). `proptest` for invariant fuzzing. `criterion` for wall-clock p50/p99 latency benchmarks (<50–200ms router SLA). `gungraun` (successor to `iai-callgrind`, verified in `.reference/hcl-parser-inline`) for deterministic Valgrind instruction-count CI regressions! |
| **Coverage & Formal Verification** | **`cargo-llvm-cov`** + **Codecov** + **Creusot** + **Kani** | `0.9.2` / `nightly-2026-10-26` / `0.68.0` | `cargo llvm-cov nextest --lcov` uploaded to Codecov. Creusot runs exclusively on `crates/hpm-kernel` via the excluded `verification/` workspace. Kani checks bounded bit-packing and Merkle loops. |

---

## 5. Versioning, Refactoring & Zero-Shim Simplification Policy

1. **Strict SemVer (`MAJOR.MINOR.PATCH`):**
   - Pre-`1.0.0` (`0.x.y`): Minor bumps (`0.2.0 -> 0.3.0`) may break internal/external interfaces freely as the architecture hardens; patch bumps (`0.2.1`) are strictly bug fixes.
   - Post-`1.0.0`: Breaking changes increment `MAJOR` cleanly.
   - Wire/persistence schemas (HCL lockfile, `PlanResponse` JSON, `redb` table schema, `contracts/manifest.toml`) carry an explicit integer `schema_version = 1` field.
2. **NO Backwards-Compatibility Shims (Zero Dead Weight):**
   - When a type, HCL block syntax, RPC schema, or API DTO is improved or renamed, **update ALL callers and tests in the same atomic PR and delete the old path immediately**.
   - **Explicitly FORBIDDEN:** `#[deprecated]` tombstones kept "just in case", `legacy_*` fallback branches, dual-format parsers reading both old and new field aliases (`#[serde(alias = "...")]`), commented-out code, or re-export shims keeping deleted module paths alive.
   - **Why:** Compatibility shims multiply state-space complexity, weaken Creusot/Kani proof surfaces, create silent security bypass paths (attackers targeting legacy parsers), and bloat agent context windows.
   - **Verification:** Run Glean/SCIP or `cargo clippy` dead-code checks (`dead_code = "deny"`, `unreachable_pub = "warn"`) so zero unused symbols survive refactoring.
