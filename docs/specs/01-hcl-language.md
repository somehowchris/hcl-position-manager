# Specification 01: HCL Templating Language & Staged Compiler

- **Spec ID**: `SPEC-01`
- **Status**: `DRAFT (Phase 1 — OpenSpec Normative Contract)`
- **Owner**: `@lang-sim-architect`
- **Primary Crate(s)**: `crates/hpm-hcl`, `crates/hpm-execution-ir`, `crates/hpm-domain`, `crates/hpm-registry`, `crates/hpm-kernel`
- **Canonical Workspace Crate DAG (GPT-6.2-sol Aligned)**:
  - Foundation: `hpm-kernel -> ∅`, `hpm-domain -> hpm-kernel`, `hpm-registry -> hpm-domain`, `hpm-execution-ir -> hpm-domain`, `hpm-pool-state -> hpm-domain`, `hpm-rpc -> hpm-domain`
  - Core Engines: `hpm-hcl -> {registry, execution-ir, domain}`, `hpm-flow -> {execution-ir, kernel, domain}`, `hpm-protocols -> {registry, pool-state, kernel, domain}`, `hpm-indexer -> {pool-state, protocols, rpc, domain}`, `hpm-routing -> {pool-state, protocols, kernel, domain}` (**zero RPC dependency**), `hpm-lowering -> {execution-ir, registry, domain}`, `hpm-sim -> {execution-ir, rpc, domain}`, `hpm-accounting -> {execution-ir, protocols, kernel, domain}`, `hpm-bridge -> {execution-ir, protocols, rpc, domain}`, `hpm-exec -> {execution-ir, rpc, domain}`
  - Orchestration & Edge: `hpm-runtime -> {hcl, flow, indexer, routing, lowering, sim, accounting, bridge, exec, registry, rpc, execution-ir}`, `hpm-cli / hpm-api / hpm-fork-proofs -> {runtime, domain}`
- **Related Specifications**:
  - [02-flow-graph-and-execution.md](./02-flow-graph-and-execution.md) (DAG compilation, optimization, multi-backend lowering)
  - [03-revm-and-fork-verification.md](./03-revm-and-fork-verification.md) (Local REVM simulation & fork proofs)
  - [04-position-accounting.md](./04-position-accounting.md) (Nested position tree, dual pricing & Creusot kernel)
  - [05-protocols-and-contracts.md](./05-protocols-and-contracts.md) (Verified ABI & contract registry manifest)
  - [08-erpc-and-data-layer.md](./08-erpc-and-data-layer.md) (RPC-only runtime data policy via eRPC)
  - [09-cli-and-api.md](./09-cli-and-api.md) (`miette` CLI & OpenAPI diagnostic schemas)

---

## 1. Purpose, Scope & Architectural Principles

The HCL Position Manager (HPM) language provides a **human-readable, declarative, statically checked, three-stage HCL2 dialect** for authoring, composing, simulating, and managing complex DeFi positions — from single-asset vault deposits to deeply nested multi-protocol, cross-chain strategies (`WETH -> wstETH -> Aerodrome Slipstream LP (via verified fungible wrapper) -> Pendle SY/PT/YT/LP`).

### 1.1 Lessons Learned from Legacy Prototypes

Audit of `.reference/hcl-parser-inline-2025-03` and `.reference/hcl-parser-inline` (2026-09-30 `deref` workspace) establishes strict non-regression rules:

| Legacy Anti-Pattern (2025-03 Prototype) | Failure Mode | Mandatory Spec Rule |
|---|---|---|
| Parsing `hcl-rs` AST via `format!("{:?}", ident)` string slicing (`eth_script.rs:249-259`) | Fragile, drops source spans, silently ignores syntax mismatches | Use span-preserving `hcl-edit` CST/AST with exact byte ranges mapped to `miette::SourceSpan` |
| `rhai::Dynamic` runtime evaluation (`eth_script.rs:68, 519`) | Type erasure (`dyn`-like), `i64`/`f64` overflow/precision loss on `uint256`, runtime-only errors | Replace with a **typed pure expression subset** compiled directly to typed SSA IR (Section 4) |
| Silent `u64` truncation of `uint256` inputs (`eth_script.rs:360-370`) | Silent financial corruption for amounts $> 2^{64}-1$ wei | Parse all integer amounts via checked `U256`/`I256`; reject unquoted literals exceeding `u64` with `E0102` and require quoted decimal/hex or unit helpers |
| Missing `input` or failed RPC defaulting to `0` (`eth_script.rs:357, 743`) | Fabricates economic facts; causes catastrophic swaps/transfers to `address(0)` | Unbound inputs lower to `ConstValue::Param` holes (`W2005`/`E2006`); observations use `Known<T>` with NO `Default` and NO `unwrap_or(0)` |
| String `call = "morpho.deposit"` silently dropped (`deposit_script.hcl:48`) | Zero actions executed while exiting status `0` | Emit `E1104` with machine-applicable `miette` fix-it remediation |
| Private key passed to parser CLI & direct broadcast (`eth_script.rs:35, 630`) | Violates key-custody isolation | `hpm-hcl`, `hpm-domain`, `hpm-flow`, and `hpm-sim` MUST NEVER depend on signer crates (`cargo-deny` + `xtask check-signer-isolation`) |

### 1.2 Non-Negotiable Rust Compiler Engineering Rules (`REQ-B06`)

All first-party code inside `crates/hpm-*` and `bins/hpm-*` MUST obey:

1. **ZERO `dyn` in First-Party Code & Public Interfaces**: No `dyn Trait`, `Box<dyn ...>`, `&dyn ...`, `std::any::Any`, downcasting, or boxed trait-object futures in any first-party crate or public API. Every AST node, IR operation, constant value, contract source, action primitive, and diagnostic code is a **closed concrete `enum`**. Enforced by `cargo xtask no-dyn` (token-level Rust lexer + AST check) and Clippy `disallowed_types`. *(Ecosystem boundary transparency: transitive dependencies such as `miette::Report`, `std::io::Error`, and `tokio` internals use type erasure internally; these are strictly contained at edge boundaries and never leak into first-party domain/IR types.)*
2. **Minimal `Box` and Heap Churn**: AST expressions and IR nodes live in **flat typed arenas** (`Vec<ExprNode>`, `Vec<IrNode>`) indexed by compact `Copy` `u32` handles (`ExprId(u32)`, `NodeId(u32)`, `ValueId(u32)`, `TypeId(u32)`, `Sym(u32)`). Strings are interned into a **single contiguous byte buffer** (`StringPool { buf: String, spans: Vec<(u32, u32)> }`) rather than double-allocating `Vec<String>` + `BTreeMap<String, Sym>`.
3. **Minimal `clone`, `Copy`, `to_owned`**: Parser and semantic checker borrow `&'src str` slices directly from the loaded source buffer (`Cow<'src, str>` only where string escape sequences require unescaping). Only compact `Copy` handles (`u32`, `Bps`, `AssetId`, `Stage`, `EffectSet`) are copied by value.
4. **ZERO Panics, Unwraps, Expects, or Direct Indexing**: Workspace `[workspace.lints.clippy]` denies `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `unreachable`, and `indexing_slicing`. Every arena lookup uses `.get(...)`, every integer conversion uses `try_from`, every source-span `line_col` calculation rounds/clamps strictly to UTF-8 character boundaries (fixing the `.reference/hcl-parser-inline` `evidence.rs:344` panic defect), `Ratio` enforces normalized `Eq`/`Hash` parity with `Ord` and rejects `den == 0` on deserialization, and every arithmetic operation uses checked `hpm-kernel` routines returning `Result<T, MathError>`.
5. **Execution Contract Invariant (Lowering Before Simulation & Approval)**: `hpm-lowering` MUST lower `ExecutionIr` to exact concrete executable bytes **BEFORE** local REVM simulation (`hpm-sim`) and user approval. The exact calls, native value, sender, executor, backend, limits, policy, expiration, and Makina proof simulated by REVM MUST be byte-identical to the `ExecutionId` approved by the user and broadcast by `hpm-exec`. `ProgramId` (canonical compiled HCL/IR digest) and `ExecutionId` (concrete lowered executable payload + context digest) are strictly distinct types.

---

## 2. Language Grammar & Top-Level Structure (`REQ-B01`)

HPM files use the `.hcl` extension (UTF-8, validated at load time; invalid UTF-8 emits `E8003`) and conform to the HCL2 syntactic structure parsed by `hcl-edit` (`0.9.x`).

### 2.1 Formal Grammar (EBNF over HCL2 Blocks)

```ebnf
Document       ::= { TopLevelBlock } ;

TopLevelBlock  ::= WorkspaceBlock
                 | ModuleBlock
                 | InputBlock
                 | LocalsBlock
                 | AssetBlock
                 | ContractBlock
                 | MandateBlock
                 | ReadBlock
                 | PositionBlock
                 | ActionBlock
                 | TemplateBlock
                 | OutputBlock ;

WorkspaceBlock ::= "workspace" StringLit "{" WorkspaceBody "}" ;
ModuleBlock    ::= "module" StringLit "{" "source" "=" StringLit
                   "version" "=" StringLit "sha256" "=" StringLit
                   { Ident "=" Expr } "}" ;
InputBlock     ::= "input" StringLit "{" "type" "=" TypeExpr
                   [ "default" "=" Expr ] [ "description" "=" StringLit ] "}" ;
LocalsBlock    ::= "locals" "{" { Ident "=" Expr } "}" ;
AssetBlock     ::= "asset" StringLit "{" "chain" "=" ChainLit
                   ( "native" "=" "true" | "address" "=" AddressLit )
                   "decimals" "=" IntLit [ "symbol" "=" StringLit ] "}" ;
ContractBlock  ::= "contract" StringLit "{" ContractBody "}" ;
MandateBlock   ::= "risk_mandate" StringLit "{" MandateBody "}" ;
ReadBlock      ::= "read" StringLit "{" ReadBody "}" ;
PositionBlock  ::= "position" StringLit "{" PositionBody "}" ;
ActionBlock    ::= ActionKind StringLit "{" ActionBody "}" ;
TemplateBlock  ::= "template" StringLit "{" TemplateBody "}" ;
OutputBlock    ::= "output" StringLit "{" "value" "=" Expr [ "base_currency" "=" Expr ] "}" ;

ActionKind     ::= "deposit" | "update" | "withdraw"
                 | "swap" | "claim" | "borrow" | "repay" | "bridge" | "call" ;

(* Namespaced contract calls use `::` per hcl-edit grammar *)
CallExpr       ::= Ident "::" Ident "(" [ ArgList ] ")"
                 | BuiltinName "(" [ ArgList ] ")" ;

(* Integer literals > u64::MAX MUST be quoted decimals, hex, or unit() calls *)
AmountExpr     ::= "units" "(" StringLit "," AssetRef ")"
                 | "raw" "(" StringLit "," AssetRef ")"
                 | "bps" "(" IntLit ")" ;
```

> **Grammar Constraint Note (`hcl-edit`)**: Because HCL2 parses unquoted numeric literals via `serde_json::Number` / `i64`/`u64`/`f64`, any integer literal exceeding `u64::MAX` (`18_446_744_073_709_551_615`) or containing decimals in a monetary context MUST fail parsing with `E0102` / `E0103` and instruct the author to use exact decimal strings via `units("1.5", asset.weth_mainnet)` or `raw("1500000000000000000", asset.weth_mainnet)`. Floating-point literals are **forbidden** in monetary expressions (`E0104`).

### 2.2 Requirements & Scenarios — Syntax, Modules & Parameterization

#### Requirement: `HCL-001` Span-Preserving Parse & Multi-Diagnostic Recovery
The compiler SHALL parse HCL2 files with `hcl-edit` (augmented with a block-level error-recovery pass over top-level block boundaries so a syntax error inside one block never aborts parsing of sibling blocks), preserving raw numeric lexemes and exact `(FileId, byte_start, byte_end)` UTF-8-safe byte spans for every block, attribute, expression, and label, and SHALL accumulate diagnostics across independent blocks (verified by a dedicated parser-recovery qualification test suite).

##### Scenario: Invalid attribute alongside valid blocks
- **GIVEN** an HCL file containing a valid `asset "usdc"` block, a `contract "vault"` block with an unknown attribute `abi_url = "..."`, and a `deposit "d1"` block with an unquoted 256-bit integer `1000000000000000000000`
- **WHEN** `hpm check strategy.hcl` runs
- **THEN** compilation exits with code `1`
- **AND** both `E1002` (unknown attribute on `contract "vault"`) and `E0102` (integer exceeds `u64` on `deposit "d1"`) are reported with exact line/column spans and fix-it suggestions in canonical sort order `(file, start, end, code)`.

#### Requirement: `HCL-002` Content-Addressed Module & Template Expansion
The compiler SHALL support parameterized reusable `template` blocks and external `module` imports pinned by semantic `version` and `sha256` content digest, with bounded expansion depth (`MAX_TEMPLATE_DEPTH = 16`) and bounded total expanded nodes (`MAX_EXPANDED_NODES = 65_536`).

##### Scenario: Pinned module hash mismatch
- **GIVEN** a `module "aero_cl_lp"` block specifying `sha256 = "0xaaaa..."` while the file on disk hashes to `"0xbbbb..."`
- **WHEN** `hpm check` resolves modules
- **THEN** the compiler emits `E2011` (`TemplateHashMismatch`) citing expected vs. actual SHA-256 and refuses to expand the module.

##### Scenario: Cyclic or runaway template recursion
- **GIVEN** `template "a"` instantiating `template "b"` which instantiates `template "a"`
- **WHEN** `hpm check` runs template resolution
- **THEN** the compiler detects the cycle deterministically and emits `E2003` (`DependencyCycle`) with the minimal cycle path, without stack overflow or panic.

---

## 3. Contract Definitions: JSON ABI, Bytecode/Bytes & Verified Hash (`REQ-B02`)

Every onchain contract referenced by a `read` or action block MUST be declared via a `contract "<name>"` block specifying its `chain`, `address` (strict EIP-55 checksummed hex, or bound parameter), and **exactly one** of three mutually exclusive interface/verification modes (declaring zero or multiple conflicting modes emits `E1003`/`E1004`).

### 3.1 Mode A — JSON ABI (`abi_json` / `abi_file`)

Used when the author provides an inline JSON ABI or a pinned ABI file under `contracts/abis/` (see `SPEC-05`).

```hcl
contract "usdc_mainnet" {
  chain        = "mainnet"
  address      = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
  abi_file     = "contracts/abis/standards/ERC20.json"
  abi_sha256   = "0xfe2b039dbbc74093efa0b46b7d1d9826e4db2ba0a3c9f1645b63db218ae16d4a"
  codehash     = "0x..." # optional at compile time; mandatory for Authorised execution
  proxy_mode   = "eip1967" # verifies implementation codehash when proxy_mode != "none"
}
```

### 3.2 Mode B — Raw Bytecode / Raw Bytes (`bytecode` / `raw_interface`)

Used for custom/minimal contracts, deterministic `CREATE2` helpers, or low-level raw calldata interactions where a full JSON ABI file is absent or exact runtime bytecode identity is being pinned directly.

```hcl
contract "custom_helper" {
  chain            = "base"
  address          = "0x1111111111111111111111111111111111111111"
  runtime_bytecode = "0x6080604052..." # exact deployed bytecode (or runtime_bytecode_file)
  signatures = [
    "sweep(address token, address to, uint256 minOut) returns (uint256)",
  ]
}
```

- When `runtime_bytecode` is supplied, the compiler computes `expected_codehash = keccak256(runtime_bytecode)` at Stage 1 (`Const`) and verifies `eth_getCode(address)` at Stage 2 (`Snapshot`) matches byte-for-byte (`E3031` on mismatch).
- If `signatures` are omitted and only `allow_raw_calldata = true` is set, calls MUST use `call` with explicit `data = bytes(...)`; this requires `RiskMandate.allow_raw_calldata == true` (`E5005` otherwise).

### 3.3 Mode C — Verified Contract Hash (`verified_hash`)

Used for ergonomic, zero-boilerplate contract declarations resolved on-demand from the local content-addressed registry (`contracts/manifest.toml`) and cryptographically verified against the chain via eRPC (`eth_getCode` + `keccak256`).

```hcl
contract "aerodrome_slipstream_router" {
  chain         = "base"
  address       = "0xBE6D8f0d05cC4be24d5167a3eF062215bE6D18a5"
  verified_hash = "keccak256:0x8ca2876cc2c509da1648ef2ad21a8849c261cf7316b675119b98ba298c8657e7"
  registry_ref  = "aerodrome_cl_swap_router_base" # resolves verified ABI from contracts/manifest.toml
}
```

### 3.4 Cryptographic Verification & Proxy Integrity Rules

```rust
/// Closed enum for contract interface & verification source (static enum dispatch, zero trait objects).
/// Lowers directly to `hpm_registry::ContractRef` and resolves to `hpm_registry::VerifiedContract`
/// (`chain_id`, `address`, `abi_sha256`, `codehash`, `implementation_codehash`, `archetype: ProtocolArchetype`).
/// Note: ABI digest, runtime bytecode hash, and effective proxy implementation identity are tracked as
/// separate fields — codehashes alone never determine ABI semantics.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ContractSource {
    /// Pinned JSON ABI file or inline ABI JSON with SHA-256 content integrity (`ContractRef::AbiJson`).
    JsonAbi {
        abi_sha256: alloy_primitives::B256,
        expected_codehash: Option<alloy_primitives::B256>,
        proxy_mode: ProxyVerificationMode,
    },
    /// Raw runtime bytecode (or explicit Solidity signature set) pinned directly (`ContractRef::BytecodeHash`).
    RawBytecode {
        bytecode_keccak256: alloy_primitives::B256,
        allow_raw_calldata: bool,
    },
    /// On-demand resolution from `contracts/manifest.toml` (`ContractRef::Id`) + RPC `eth_getCode` hash check.
    VerifiedHash {
        contract_id: hpm_domain::Sym,
        expected_codehash: alloy_primitives::B256,
        proxy_mode: ProxyVerificationMode,
    },
}

/// Closed enum covering ALL 6 live proxy kinds across `contracts/manifest.toml` (38/118 contracts)
/// plus non-proxy (`None`) and EIP-7702 delegated EOA verification (zero trait objects, zero panics).
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(tag = "proxy_kind", rename_all = "snake_case")]
pub enum ProxyVerificationMode {
    /// Non-proxy contract (80/118 in manifest): hash `eth_getCode(address)` directly.
    None,
    /// EIP-1967 implementation slot `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc` (22/118).
    Eip1967 { expected_impl_codehash: alloy_primitives::B256 },
    /// EIP-1967 beacon slot `0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50` -> `implementation()` (7/118).
    Eip1967Beacon { expected_impl_codehash: alloy_primitives::B256 },
    /// EIP-1167 minimal clone proxy: parse 20-byte clone target and verify target codehash (4/118).
    Eip1167Clone { expected_impl_codehash: alloy_primitives::B256 },
    /// EIP-2535 Diamond (2/118, e.g., Pendle Router v4): `diamondCut()` mutates facets without changing
    /// proxy `codehash`, so every invoked 4-byte selector MUST resolve via `facetAddress(bytes4)` to its
    /// pinned `(facet_address, expected_facet_codehash)` pair.
    Eip2535Diamond {
        selector_facets: Vec<DiamondFacetPin>,
    },
    /// Compound/Moonwell `MErc20Delegator` (`implementation()` + storage slot cross-check; 2/118).
    CompoundMTokenDelegator { expected_impl_codehash: alloy_primitives::B256 },
    /// Compound/Moonwell `Unitroller` (`comptrollerImplementation()` + slot `2` cross-check; 1/118).
    CompoundUnitroller { expected_impl_codehash: alloy_primitives::B256 },
    /// Explicitly declared EIP-7702 delegated EOA (`0xef0100 || 20-byte delegate`) with pinned delegate codehash.
    Eip7702DelegatedEoa { expected_delegate_codehash: alloy_primitives::B256 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct DiamondFacetPin {
    pub selector: [u8; 4],
    pub expected_facet_address: alloy_primitives::Address,
    pub expected_facet_codehash: alloy_primitives::B256,
}
```

#### Additional Bytecode Drift Guards (CREATE2 Metamorphic & EIP-7702)
- **CREATE2 Metamorphic Risk (`E3033`)**: Mode-B `RawBytecode` and newly registered contracts are statically disassembled to detect `SELFDESTRUCT` (`0xFF`) or metamorphic redeployment patterns; contracts containing `SELFDESTRUCT` are rejected fail-closed unless explicitly waived in `RiskMandate`.
- **EIP-7702 Delegated EOA Drift (`E3034`)**: On Pectra/Osaka (Mainnet) and Azul+ (Base), Stage 2 resolution checks `eth_getCode(addr)` on all contract targets, senders, and token recipients for the 23-byte `0xef0100 || <20-byte-delegate>` prefix. Unexpected EIP-7702 delegation on an EOA fails closed with `E3034` (and triggers `AnomalyKind::UntrustedCodeExecution` in `SPEC-03`) unless explicitly declared via `ProxyVerificationMode::Eip7702DelegatedEoa` with a pinned delegate codehash.

#### Requirement: `HCL-003` RPC-Only On-Demand Contract & 6-Kind Proxy Verification
Contract codehash, all 6 live proxy-implementation resolution kinds (`Eip1967`, `Eip1967Beacon`, `Eip1167Clone`, `Eip2535Diamond`, `CompoundMTokenDelegator`, `CompoundUnitroller`), CREATE2 metamorphic checks, and EIP-7702 delegation detection SHALL execute **exclusively via eRPC** (`eth_getCode`, `eth_getStorageAt`, and pinned `eth_call` at the pinned `BlockRef` — never stale unpinned `latest` cache hits, per `SPEC-08`). The compiler and runtime SHALL NEVER query Etherscan, Blockscout, or Sourcify HTTP APIs at runtime.

##### Scenario: Proxy or Diamond facet silently upgraded onchain
- **GIVEN** a `contract "pendle_router_v4"` with `proxy_kind = "eip2535_diamond"` pinning `selector 0x... -> (facet_A, codehash_A)` OR a `contract "moonwell_comptroller"` with `proxy_kind = "compound_unitroller"` pinning `expected_impl_codehash = 0x6454...`
- **WHEN** Stage 2 offchain resolution resolves `facetAddress(selector)` or `comptrollerImplementation()` via eRPC at the pinned `BlockRef` and observes a different implementation/facet codehash
- **THEN** resolution fails immediately with `E3032` (`ProxyImplementationCodehashMismatch`)
- **AND** all downstream actions depending on that contract transition to `NodeState::Blocked` before simulation or execution.

---

## 4. Templating, Parameterization & Expression Engine Tradeoff (`REQ-B01`)

### 4.1 Transparent Evaluation: `rhai` vs. Typed Pure Expression Subset

| Evaluation Criterion | Option A: Typed Pure Expression Subset over `hcl-edit` (SELECTED) | Option B: Embedded `rhai` Engine (REJECTED) | Option C: Hybrid HCL + Sandboxed `rhai` (REJECTED) |
|---|---|---|---|
| **Numeric Safety (256-bit DeFi)** | Native `U256` / `I256` / `Bps` / `Ratio` via `hpm-kernel` checked math with mandatory rounding mode | `rhai` native `INT` is `i64` (overflows at `9.22 ETH` in wei!) and `FLOAT` is IEEE-754 `f64` | Still leaks `i64`/`f64` into user macro scripts |
| **Static Type & Unit Checking** | Full static checking of `Quantity<Asset>` vs `Shares<Vault>` vs `Debt<Asset>` vs Solidity ABI types at Stage 1 | Dynamically typed (`rhai::Dynamic`); type mismatches explode only at runtime | Split type systems; inconsistent semantics |
| **3-Stage Phase Separation** | Compiler proves `Const < Snapshot < Transaction` lattice statically before RPC calls | Impossible to distinguish `Snapshot` vs `Transaction` statically inside opaque `rhai` AST | Macro stage leaks into runtime expressions |
| **Diagnostics (`miette`)** | Exact source byte spans in `.hcl` files + multi-label expected/actual spans + fix-its | `rhai::EvalAltResult` loses HCL file byte offsets; runtime stack traces instead of static spans | Dual diagnostic formats |
| **Zero-`dyn`, Minimal Alloc, Zero-Panic** | 100% concrete enums + arena indices; zero `dyn`; zero `Dynamic` boxing; `cargo-deny` clean | `rhai::Dynamic` relies on `Box<dyn Any>`-style type erasure & heavy heap cloning | Violates workspace `no-dyn` constitution |
| **Formal Verification (Creusot)** | Pure expression math directly calls Creusot-verified `hpm-kernel` kernels | Unverifiable dynamic interpreter | Unverifiable |
| **Termination & Determinism** | Strictly total: bounded `for` comprehensions (`<= 4,096` items), no recursion, deterministic canonical hash | Turing-complete; requires fuel limits and can still diverge or behave non-deterministically | Non-trivial determinism guarantees |
| **Expressiveness for Complex DeFi** | Covers 100% of DeFi position parameterization: `locals`, `for` comprehensions, ternary `cond ? a : b`, typed builtins (`mul_div_down`, `mul_div_up`, `apply_bps`, `min`, `max`, `tick_to_price`, `units`, `raw`), parameterized `template` & `module` blocks | General-purpose imperative scripting (unneeded in declarative position specs; external Python/Rust generators can emit `.hcl` or `.tfvars.json` if arbitrary optimization scripts are desired) | Over-engineered complexity |

**Decision**: **Adopt Option A (Typed Pure Expression Subset)** for all executable plans. `rhai`'s `Dynamic` uses `Box<Box<dyn Variant>>` internally and cannot provide static 256-bit unit safety or formal proofs; `rhai` is permanently banned from all core/runtime crates in root `deny.toml` (consistent with `.reference/hcl-parser-inline` ADR 0001/0002). If users ever wish to run optional Rhai helper scripts for off-path scaffolding, such tooling MUST run strictly as a separate bounded external process receiving immutable DTOs, and its emitted `.hcl`/JSON output MUST pass through the normal typed `hpm-hcl` compiler before planning.

### 4.2 Supported Pure Expression Forms

1. **Literals**: `bool`, UTF-8 `string`, `u64`-bounded integer, `address` (EIP-55 validated), `bytes` / `bytesN` (`0x...`), typed unit constructors `units("10.5", asset.weth)`, `raw("...", asset.weth)`, `bps(50)`.
2. **Checked Arithmetic Builtins** (no silent overflow, no implicit rounding, no floats):
   - `add(a, b)`, `sub(a, b)` (same `AssetId` / `TypeTag` required; `E3020` on asset mismatch)
   - `mul_div_down(a, num, den)`, `mul_div_up(a, num, den)` (512-bit exact intermediate via `hpm-kernel`)
   - `apply_bps_down(amount, bps)`, `apply_bps_up(amount, bps)`
   - `min(a, b)`, `max(a, b)`
3. **Pure Structural Forms**:
   - Deterministic `cond ? then_expr : else_expr` (both branches MUST unify in `TypeId` and `AssetRef`; stage is `join(cond, then, else)`)
   - Bounded collection comprehension `[for item in list : expr if pred]` (compile-time bounded length $\le 4096$, `E2013` on bound exceeded)
   - Explicit member projections: `position.<id>.receipt`, `action.<id>.outputs.<name>`, `read.<id>.value`, `local.<name>`, `input.<name>`.

---

## 5. Unified 3-Stage Execution Model & Phase Separation (`REQ-B03`)

One `.hcl` specification seamlessly expresses all three execution stages in a single readable document while the compiler enforces an airtight mathematical barrier between them.

```mermaid
flowchart LR
  S1["Stage 1: Const (Compile/Transpile)<br/>hcl-edit AST -> Type/ABI/Stage/Effect Check<br/>miette spans (100% offline capable)"]
  S2["Stage 2: Snapshot (Offchain Runtime)<br/>Pinned BlockRef via eRPC -> RPC Reads,<br/>Pool Refresh, Convex Router, Optional 1inch CLI<br/>Produces Known&lt;T&gt; + Provenance"]
  S3["Stage 3: Transaction (Onchain Execution)<br/>Symbolic Transaction&lt;T&gt; RuntimeBindings<br/>Lowered to Weiroll / Makina / Multicall3 / Raw<br/>100% Local REVM Sim -> Authorized Signer"]

  S1 -->|"Typed SSA IR + PlanId<br/>(Zero errors required)"| S2
  S2 -->|"Resolved Plan + Evidence<br/>(No Unknown/Unavailable)"| S3
```

### 5.1 Formal Stage Lattice, Closed Availability Model & Effect System

Every IR node $n$ carries a `(TypeId, Stage, Availability, EffectSet)` quadruple:

- **Stage Lattice**: $\text{Const} \sqsubset \text{Snapshot} \sqsubset \text{Transaction}$, with join $s_1 \sqcup s_2 = \max(s_1, s_2)$.
- **Closed Availability Model (GPT-6.2-sol Aligned)**: Because stage alone does not track *which* snapshot, atomic batch, or post-receipt barrier produced a value, every value carries an explicit `Availability`:
  - `Availability::Const` — known statically at compile time.
  - `Availability::Snapshot(SnapshotId)` — observed offchain at a specific pinned `BlockRef` snapshot.
  - `Availability::InTx(BatchId)` — direct EVM return data (`CallOutput`) produced inside atomic batch `BatchId`; consumable **only** within the same `BatchId` on a backend supporting runtime wiring (Weiroll / Makina) — NEVER across distinct transactions!
  - `Availability::AfterReceipt(BoundaryId)` — value observable **only after** a transaction or bridge settles onchain, specifically:
    * **Event logs (`EventArg`)**: EVM smart contracts have NO in-transaction log-read opcode, so event-extracted outputs are **strictly** `AfterReceipt(BoundaryId)`, NEVER `InTx(BatchId)`!
    * **Observed balance deltas (`BalanceDelta`)**: require explicit before/after balance reads (`Snapshot(pre)` vs `Snapshot(post)` or explicit in-tx `balanceOf` before/after calls + checked subtraction helper).
    * **Cross-chain bridge deliveries**: actual delivered destination amount is strictly `AfterReceipt(AsyncBoundaryId)` backed by RPC-verified destination receipt evidence (`SPEC-07`).
- **Effect Bitset (`EffectSet(u8)`)**:
  - `Pure` (bit 0) — compile-time or deterministic pure math
  - `ChainRead` (bit 1) — eRPC view call / storage read at pinned `BlockRef`
  - `PoolIndexRefresh` (bit 2) — eRPC batched pool state sync for `hpm-routing`
  - `ConvexRouteSolve` (bit 3) — local convex multi-hop swap optimization (`hpm-routing`)
  - `ExternalQuote` (bit 4) — optional CLI external swap API (e.g. `1inch` v6), **strictly gated by `--allow-external-quote` + mandatory local REVM sim**
  - `BridgeQuote` (bit 5) — bridge fee/route quote (`hpm-bridge`)
  - `OnchainWrite` (bit 6) — state-mutating EVM call
  - `Assert` (bit 7) — pre/post invariant check

> **Security Invariant**: There is NO `FileWrite`, `ShellExec`, or `ArbitraryHttp` effect variant in `EffectSet`. Scripts are structurally incapable of performing arbitrary host I/O or acquiring signing keys.

### 5.2 Phase Separation Rules (Enforced Statically at Stage 1)

| Rule ID | Expression / Dependency | Compile-Time Rule | Diagnostic Code |
|---|---|---|---|
| `PHASE-01` | `input` without `default` and without CLI binding | Warning `W2005` on `hpm check`; Error `E2006` on `hpm plan` | `W2005` / `E2006` |
| `PHASE-02` | `read` block invoking a non-`view`/`pure` ABI function | Forbidden in `read` (`OnchainWrite` not allowed) | `E3006` |
| `PHASE-03` | `read` / `quote` / `convex_route` argument has `Stage::Transaction` | Offchain stage CANNOT consume onchain return values | `E4003` |
| `PHASE-04` | Pure host `CheckedMath` on `Stage::Transaction` operand | Forbidden unless backend supports onchain math helper or atomic VM arithmetic | `E4002` |
| `PHASE-05` | Action consumes `Transaction<T>` across calls | Valid ONLY if lowered into an atomic backend supporting `RuntimeBinding` (Weiroll/Makina) OR separated by an explicit Receipt/Replan Barrier | `E4005` |
| `PHASE-06` | `Stage::Snapshot` value used without freshness check | Every `Snapshot<T>` is wrapped in `Known<T>`; `Stale` requires explicit `max_staleness_blocks`; `Unknown`/`Unavailable` blocks plan approval | `E6001` |
| `PHASE-07` | External swap API quote (`provider = "1inch"`) | Allowed ONLY in offchain Stage 2 with explicit opt-in flag; calldata MUST be lowered as an opaque action verified by full local REVM simulation (`SPEC-03`) | `E4021` (if flag absent) |

#### Requirement: `HCL-004` Transaction-Stage & Receipt-Gated Values Remain Structurally Symbolic
`Transaction<T>` SHALL hold only a `RuntimeBinding` (`InTxCallOutput { batch, node, output }` | `AfterReceiptEventArg { boundary, node, event_sig, arg }` | `AfterReceiptBridgeDelivery { boundary, asset }`) and `PhantomData<fn() -> T>`. It SHALL NOT store a `T` value field, ensuring simulated outputs are recorded purely as simulation evidence and can NEVER be silently substituted as hardcoded calldata literals. Consuming an `InTx(BatchA)` value inside a different `BatchB` or consuming an `AfterReceipt` event log inside the same atomic batch MUST fail Stage 1 checking with `E4005` / `E4007`.

##### Scenario: Attempting offchain RPC read using an onchain swap return
- **GIVEN** an HCL file where `swap "s1"` produces `Transaction<Quantity<wstETH>>` and `read "r1"` calls `wsteth::balanceOf(swap.s1.outputs.amount_out)`
- **WHEN** `hpm check` runs Stage 1 type & stage checking
- **THEN** the compiler rejects the file immediately with `E4003` (`ReadArgTransaction`), highlighting both the `read` argument span and the `swap.s1` producer span via `miette`, without issuing any RPC request.

### 5.3 Semantic Type System (Preventing `uint256` Confusion)

Solidity ABI types (`uint256`, `int24`, `address`, `bytes`) are **necessary but insufficient** for DeFi safety. HPM refines every Solidity type with a semantic `TypeTag`:

- `Quantity { asset: AssetRef }` — smallest-unit balance of a specific `(Chain, Native | Token(Address))`. Native ETH and WETH are **distinct assets**; adding `Quantity<WETH>` and `Quantity<wstETH>` fails at Stage 1 with `E3020`.
- `Shares { vault: AssetRef }` — ERC-4626, AMM LP, Pendle LP/SY/PT/YT, or gauge receipt shares.
- `Debt { asset: AssetRef }` — protocol liability balance.
- `Bps` — basis points (`u32`, `10_000 = 100%`).
- `Price { base: AssetRef, quote: AssetRef, quote_scale: u8 }` — scaled fixed-point price.
- `BaseValue { denom: AssetRef }` — value denominated in the position/portfolio base currency.
- `Tick` (`int24`), `SqrtPriceX96` (`uint160`), `GasUnits` (`u64`), `Deadline` (`uint64`), `Plain`.

---

## 6. First-Class DeFi Action Primitives (`REQ-B04`)

Every action primitive compiles to typed high-level IR operations (`ActionOp`) before lowering to protocol adapter calls (`SPEC-05`) and execution backends (`SPEC-02`).

| Action Block | Semantic Purpose | Required Attributes | Key Optional Attributes | Produces (`Stage::Transaction`) |
|---|---|---|---|---|
| `deposit "<id>"` | Create a new position or increase an existing position | `position` (or `protocol` + `market`), `assets` (`map<asset, amount>`) | `mode = "create" \| "increase" \| "auto"`, `min_shares`, `slippage_bps`, `deadline_secs`, `backend` | `receipt_shares: Shares<V>`, `position_token_id: Option<Uint256>` |
| `update "<id>"` | Modify parameters of an active position in place (e.g., CLMM tick range, collateral eMode, health band) | `position`, `params` (typed protocol-specific block, e.g., `tick_lower`, `tick_upper`, `rebalance_mode`) | `max_slippage_bps`, `collect_fees = true`, `compound = false` | `updated_liquidity: Uint128`, `collected_fees: map<Asset, Quantity>`, `new_token_id: Option<Uint256>` |
| `withdraw "<id>"` | Partial or full exit from a position (or nested subtree) | `position`, `mode = "partial" \| "full"` | `amount` / `shares` / `percent_bps`, `min_amounts_out`, `unwind_to_base = false`, `claim_rewards = true` | `received_assets: map<Asset, Quantity>`, `remaining_shares: Shares<V>` |
| `swap "<id>"` | Exchange `asset_in` for `asset_out` | `chain`, `asset_in`, `asset_out`, `amount_in` (or `amount_out` exact-out) | `router = "convex" \| "one_inch_v6"`, `max_slippage_bps`, `max_hops = 4`, `gas_aware = true`, `recipient` | `amount_out: Quantity<asset_out>`, `effective_price: Price` |
| `claim "<id>"` | Harvest accrued yield or protocol incentive emissions (e.g., AERO, WELL, PENDLE) | `position` (or `protocol` + `gauge`) | `reward_assets`, `recipient`, `auto_swap_to_base = false` | `claimed_rewards: map<Asset, Quantity>` (tagged `YieldComponent::IncentiveEmissions`) |
| `borrow "<id>"` | Draw debt against protocol-account collateral | `protocol`, `market`, `asset`, `amount`, `account_scope` | `interest_rate_mode = "variable"`, `target_health_band` | `borrowed: Quantity<asset>`, `debt_delta: Debt<asset>` (requires `RiskMandate.health.borrow == Permitted`) |
| `repay "<id>"` | Repay debt liability (partial or full closure) | `protocol`, `market`, `asset`, `amount` (or `full = true`), `account_scope` | `use_collateral = false` | `repaid: Quantity<asset>`, `remaining_debt: Debt<asset>` |
| `bridge "<id>"` | Cross-chain asset transfer + optional message | `source_chain`, `dest_chain`, `asset_in`, `asset_out`, `amount` | `bridge_policy = "cheapest" \| "fastest" \| "min_risk" \| <adapter>`, `async_strategy = "parallel_pre_async" \| "sequential_source_first"`, `max_fee_bps`, `timeout_secs` | `bridge_tx_id: Bytes32`, `expected_dest_amount: Quantity<asset_out>` (emits `AsyncBoundary`) |
| `call "<id>"` | Low-level typed ABI call or policy-gated raw calldata | `contract`, `call = contract::method(...)` (or `raw_data`) | `value = units(...)`, `call_type = "call" \| "delegatecall" \| "staticcall"` | Typed ABI return tuple `outputs.<i \| name>` |

#### Requirement: `HCL-005` Borrow Authority Gate at Compile & Plan Time
Any `borrow` action MUST reference a `risk_mandate` whose `health.borrow` is explicitly `permitted` with optional `cap` denominated in an allowed asset.

##### Scenario: `borrow` declared under a `forbidden` mandate
- **GIVEN** an HCL document with `risk_mandate "conservative" { borrow = "forbidden" ... }` and a `borrow "draw_usdc"` action referencing `"conservative"`
- **WHEN** `hpm check` runs
- **THEN** compilation fails with `E5002` (`PolicyBorrowForbidden`) pointing to both the `borrow` block and the `risk_mandate` line.

---

## 7. Composable Nested Positions ("Positions Within Positions") (`REQ-B05`)

HPM models deeply nested DeFi positions as an **explicit recursive composition tree**, eliminating double counting while preserving full layer-by-layer provenance, yield separation, and unwind paths (formalized in `SPEC-04`).

### 7.1 Complete End-to-End Example: `WETH -> wstETH -> Aerodrome Slipstream CL (ERC-721) -> Beefy CLM Fungible Wrapper -> Pendle SY/PT/YT`

> **Protocol Interface Safety Note**: Aerodrome Slipstream concentrated-liquidity positions are **ERC-721 NFTs** (`NonfungiblePositionManager`), NOT fungible ERC-20 tokens. Pendle Standardized Yield (`SY`) vaults accept fungible ERC-20 LP/vault shares (such as Aerodrome v2 volatile/stable LP or a verified **Beefy CLM / Cowcentrated ERC-20 vault wrapper** over Slipstream CL), NEVER a raw Slipstream ERC-721 NFT directly! The compiler enforces this standard boundary statically (`E3023` `IncompatibleReceiptStandard`).

```hcl
workspace "eth_yield_stack_base" {
  schema_version   = "1.0.0"
  default_backend  = "weiroll"
  async_strategy   = "parallel_pre_async" # default; alt: "sequential_source_first"
  base_currency    = asset.weth_base
}

# --- Assets (chain + EIP-55 address; never ambiguous symbols) ---
asset "eth_mainnet"        { chain = "mainnet" native = true decimals = 18 }
asset "weth_mainnet"       { chain = "mainnet" address = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2" decimals = 18 }
asset "wsteth_mainnet"     { chain = "mainnet" address = "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0" decimals = 18 }
asset "weth_base"          { chain = "base"    address = "0x4200000000000000000000000000000000000006" decimals = 18 }
asset "wsteth_base"        { chain = "base"    address = "0xc1CBa3fCea344f92D9239c08C0568f6F2F0ee452" decimals = 18 }
asset "aero_base"          { chain = "base"    address = "0x940181a94A35A4569E4529A3CDfB74e38FD98631" decimals = 18 }
asset "beefy_clm_share"    { chain = "base"    address = "0x2222222222222222222222222222222222222222" decimals = 18 } # verified ERC-20 CLM vault over Aero Slipstream
asset "pendle_lp_base"     { chain = "base"    address = "0x1111111111111111111111111111111111111111" decimals = 18 } # verified Pendle SY/LP market over fungible LP/vault share

# --- Verified Contracts (resolved via contracts/manifest.toml + eRPC codehash check) ---
contract "weth9_mainnet" {
  chain         = "mainnet"
  address       = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  verified_hash = "keccak256:0xd0a06b12ac47863b5c7be4185c2deaad1c61557033f56c7d4ea74429cbb25e23"
  registry_ref  = "weth_eth"
}

contract "lido_wsteth_mainnet" {
  chain         = "mainnet"
  address       = "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0"
  abi_file      = "contracts/abis/tier2/WstETH.json"
  abi_sha256    = "0x6576841f065b0a1cc766c484f73913b7534414f96fd77f5c25a807023ed84591"
  codehash      = "0x630181884786c962140041cffa3acffbf39d8c93bde1a62b7b55046e57400557"
}

# --- Risk Mandate ---
risk_mandate "eth_treasury" {
  chains           = ["mainnet", "base"]
  protocols        = ["weth", "lido_wsteth", "aerodrome_slipstream", "beefy_clm", "pendle_v2", "across_v3"]
  max_slippage_bps = bps(30)
  max_drain_bps    = bps(75) # triggers Scam/Drain anomaly guard in REVM sim (SPEC-03)
  health {
    target_bps             = 15000
    tolerance_bps          = 1000
    intermediate_floor_bps = 12500
    borrow                 = "forbidden"
  }
  mode = "passive" # upgraded to "authorised" only by hpm-exec after human approval
}

# --- Inputs & Stage-2 Offchain Reads ---
input "owner_eoa" {
  type = "address"
}

input "deploy_weth_amount" {
  type    = "quantity<asset.weth_mainnet>"
  default = units("10.0", asset.weth_mainnet)
}

read "owner_weth_balance" {
  chain                = "mainnet"
  call                 = weth9_mainnet::balanceOf(input.owner_eoa)
  max_staleness_blocks = 2
}

locals {
  half_weth = mul_div_down(input.deploy_weth_amount, 1, 2)
}

# --- Nested Position Tree (Explicit Layers with Verified ERC-20 Adapter Boundary) ---

# Layer 0: Base WETH funding root (Mainnet -> Base)
position "layer0_weth" {
  chain         = "mainnet"
  owner         = input.owner_eoa
  base_currency = asset.weth_mainnet
  layer_kind    = "base_asset"
  receipt_asset = asset.weth_mainnet
}

# Layer 1: Mainnet WETH -> wstETH (Lido LST yield layer)
position "layer1_wsteth" {
  parent        = position.layer0_weth
  chain         = "mainnet"
  owner         = input.owner_eoa
  protocol      = "lido_wsteth"
  base_currency = asset.weth_mainnet
  layer_kind    = "lst_lrt"
  receipt_asset = asset.wsteth_mainnet
  yield_sources = ["staking_exchange_rate"]
}

# Layer 2: Base Aerodrome Slipstream Concentrated LP managed via Beefy CLM (ERC-20 fungible wrapper)
# (Direct self-custodied Slipstream ERC-721 positions use `protocol = "aerodrome_slipstream"` with
#  `receipt_standard = "erc721"` and support in-place `update { tick_lower, tick_upper }`!)
position "layer2_aero_clm" {
  parent           = position.layer1_wsteth
  chain            = "base"
  owner            = input.owner_eoa
  protocol         = "beefy_clm"
  underlying_proto = "aerodrome_slipstream"
  base_currency    = asset.weth_base
  layer_kind       = "clmm_vault_wrapper"
  receipt_standard = "erc20"
  receipt_asset    = asset.beefy_clm_share
  pool_address     = "0x..." # verified Base Slipstream wstETH/WETH pool
  yield_sources    = ["swap_fees", "incentive_emissions"]
  incentives       = [asset.aero_base]
}

# Layer 3: Base Pendle SY -> LP/PT/YT over verified fungible Layer 2 ERC-20 share
position "layer3_pendle_lp" {
  parent           = position.layer2_aero_clm
  chain            = "base"
  owner            = input.owner_eoa
  protocol         = "pendle_v2"
  base_currency    = asset.weth_base
  layer_kind       = "yield_tokenization"
  receipt_standard = "erc20"
  receipt_asset    = asset.pendle_lp_base
  yield_sources    = ["pt_fixed_yield", "yt_variable_yield", "swap_fees", "incentive_emissions"]
}

# --- Actions Driving the Nested Pipeline ---
swap "acquire_wsteth" {
  chain            = "mainnet"
  asset_in         = asset.weth_mainnet
  asset_out        = asset.wsteth_mainnet
  amount_in        = local.half_weth
  router           = "convex"
  max_slippage_bps = bps(15)
}

bridge "bridge_wsteth_to_base" {
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.wsteth_mainnet
  asset_out      = asset.wsteth_base
  amount         = swap.acquire_wsteth.outputs.amount_out
  bridge_policy  = "cheapest"
  async_strategy = "parallel_pre_async"
}

bridge "bridge_weth_to_base" {
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.weth_mainnet
  asset_out      = asset.weth_base
  amount         = local.half_weth
  bridge_policy  = "cheapest"
  async_strategy = "parallel_pre_async"
}

deposit "mint_aero_clm" {
  position = position.layer2_aero_clm
  mode     = "create"
  assets = {
    (asset.wsteth_base) = bridge.bridge_wsteth_to_base.outputs.dest_amount
    (asset.weth_base)   = bridge.bridge_weth_to_base.outputs.dest_amount
  }
  slippage_bps = bps(25)
}

deposit "enter_pendle_market" {
  position     = position.layer3_pendle_lp
  mode         = "create"
  assets       = { (position.layer2_aero_clm.receipt) = deposit.mint_aero_clm.outputs.receipt_shares }
  slippage_bps = bps(30)
}
```

#### Requirement: `HCL-006` Explicit Nested Position Composition & Receipt-Standard Validation
The compiler SHALL verify that `position.parent` forms a **strict forest** (no cycles, `E2003`), that every child position's funding asset matches either its parent's `receipt_asset` (or cross-chain bridged counterpart via an explicit `bridge` action) or a declared wallet residual (`E3022`), that receipt standards match protocol adapter input requirements (rejecting raw ERC-721 CLMM NFTs passed directly to fungible-only ERC-20 Pendle SY wrappers with `E3023`, GPT-6.2-sol Failure Case #4), and that every layer records an explicit `base_currency`.

##### Scenario: Passing a raw Aerodrome Slipstream ERC-721 NFT or wrong-chain asset directly to Pendle SY
- **GIVEN** `position "aero_nft"` with `receipt_standard = "erc721"` (Aerodrome Slipstream NFT) wired directly as the `assets` input of `deposit "enter_pendle"` (which requires `receipt_standard = "erc20"` / verified Pendle SY asset), OR Mainnet WETH passed into a Base pool slot
- **WHEN** `hpm check` runs Stage 1 type & adapter checking
- **THEN** compilation fails immediately with `E3023` (`IncompatibleReceiptStandard`) or `E3020` (`AssetMismatch`) citing both spans and recommending an explicit verified wrapper (e.g., `beefy_clm` or Aerodrome v2 fungible LP) or `bridge`.

---

## 8. Rust Compiler Architecture & Zero-Panic Data Model (`REQ-B06`)

### 8.1 Compilation Pipeline Inside `crates/hpm-hcl`

```text
SourceFile (&str, FileId)
  │
  ▼ [Pass 1: Lex & Parse via hcl-edit]
CstDocument (span-preserving)
  │
  ▼ [Pass 2: Lower to Arena AST (zero String cloning where unescaped)]
AstArena<'src> { blocks, exprs, strings: StringPool }
  │
  ▼ [Pass 3: Name Resolution, Module SHA-256 Pinning & Bounded Template Expansion]
ResolvedAst { symbols, position_forest, template_instances }
  │
  ▼ [Pass 4: Contract & ABI Resolution (JSON ABI / Bytecode / Verified Hash Manifest)]
AbiTable (alloy-json-abi + alloy-dyn-abi concrete enums)
  │
  ▼ [Pass 5: Semantic Type, Asset-Unit, Stage-Lattice & Effect Checking]
TypedSsaIr (Program { nodes: Vec<IrNode>, types: TypeTable, ... })
  │
  ▼ [Pass 6: Canonical BLAKE3 Content Hashing (Domain-Separated)]
CompiledProgram { plan_id: PlanId, ir: Program, diagnostics: DiagnosticSet }
```

### 8.2 Arena-Backed, Zero-`dyn`, Zero-Panic Core Types

```rust
use alloy_primitives::{Address, B256, U256};

/// Compact handle into `StringPool` — Copy, 4 bytes, zero heap indirection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sym(pub u32);

/// Single-buffer string interner avoiding duplicate `String` allocations.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StringPool {
    buf: String,
    /// `(byte_start, byte_len)` slices into `buf`.
    spans: Vec<(u32, u32)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InternError {
    CapacityExceeded,
}

impl StringPool {
    pub fn intern(&mut self, s: &str) -> Result<Sym, InternError> {
        for (idx, &(start, len)) in self.spans.iter().enumerate() {
            let start_us = usize::try_from(start).map_err(|_| InternError::CapacityExceeded)?;
            let len_us = usize::try_from(len).map_err(|_| InternError::CapacityExceeded)?;
            let end_us = start_us.saturating_add(len_us);
            if self.buf.get(start_us..end_us) == Some(s) {
                return u32::try_from(idx)
                    .map(Sym)
                    .map_err(|_| InternError::CapacityExceeded);
            }
        }
        let start = u32::try_from(self.buf.len()).map_err(|_| InternError::CapacityExceeded)?;
        let len = u32::try_from(s.len()).map_err(|_| InternError::CapacityExceeded)?;
        let idx = u32::try_from(self.spans.len()).map_err(|_| InternError::CapacityExceeded)?;
        self.buf.push_str(s);
        self.spans.push((start, len));
        Ok(Sym(idx))
    }

    #[must_use]
    pub fn resolve(&self, sym: Sym) -> Option<&str> {
        let sym_idx = usize::try_from(sym.0).ok()?;
        let &(start, len) = self.spans.get(sym_idx)?;
        let start_us = usize::try_from(start).ok()?;
        let len_us = usize::try_from(len).ok()?;
        let end_us = start_us.checked_add(len_us)?;
        self.buf.get(start_us..end_us)
    }
}

/// Stage lattice: Const < Snapshot < Transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    Const,
    Snapshot,
    Transaction,
}

impl Stage {
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Transaction, _) | (_, Self::Transaction) => Self::Transaction,
            (Self::Snapshot, _) | (_, Self::Snapshot) => Self::Snapshot,
            (Self::Const, Self::Const) => Self::Const,
        }
    }
}

/// Checked IR node lookup with zero panics, zero direct indexing, and zero `as` casts.
pub fn get_node(nodes: &[IrNode], id: NodeId) -> Option<&IrNode> {
    let idx = usize::try_from(id.0).ok()?;
    nodes.get(idx)
}
```

*(Note: `StringPool` may pair a deterministic `BTreeMap` or open-addressed `u32` hash table over FNV/BLAKE3 hashes storing only `Sym` indices—zero extra `String` allocations—for $O(1)$ interning on 10,000+ symbol portfolios.)*

### 8.3 Diagnostic Code Taxonomy & `miette` Rendering (`XSPEC-03`)

Diagnostics are pure concrete structs in `hpm-domain` (no `miette` dependency in `hpm-domain` or `hpm-hcl`); `bins/hpm-cli` converts `DiagnosticEnvelope` to `miette::Report` at the terminal edge, and `crates/hpm-api` maps the exact same `DiagnosticEnvelope` into RFC 9457 `ProblemDetails` JSON (`SPEC-09`).

| Code Range | Phase | Examples |
|---|---|---|
| `E0001`–`E0999` | Parse & Lex | `E0001` syntax error, `E0102` literal exceeds `u64`, `E0103` non-integer amount, `E0104` forbidden float in monetary expression |
| `E1001`–`E1999` | Schema | `E1001` unknown block, `E1002` unknown attribute, `E1003` missing attribute, `E1004` conflicting contract mode, `E1104` string `call` attribute |
| `E2001`–`E2999` | Resolution & Templates | `E2001` duplicate decl, `E2002` unresolved name, `E2003` dependency/position cycle, `W2005`/`E2006` unbound input, `E2011` module SHA-256 mismatch, `E2012` expansion limit |
| `E3001`–`E3999` | Types, ABI & Contracts | `E3001` invalid ABI JSON, `E3002` unknown function, `E3004` ABI type mismatch, `E3006` non-view in `read`, `E3013` EIP-55 checksum mismatch, `E3020` asset mismatch, `E3023` incompatible receipt standard (ERC-721 vs ERC-20), `E3031` runtime bytecode mismatch, `E3032` proxy/Diamond/Unitroller impl codehash mismatch, `E3033` CREATE2 metamorphic/SELFDESTRUCT bytecode rejected, `E3034` unexpected EIP-7702 delegated EOA |
| `E4001`–`E4999` | Stage & Effects | `E4002` host math on `Transaction` value, `E4003` `Snapshot` read depends on `Transaction`, `E4005` `Transaction` binding unsupported by backend, `E4020` forbidden effect, `E4021` external quote requires explicit CLI opt-in |
| `E5001`–`E5999` | Risk Mandate & Policy | `E5001` invalid health band, `E5002` borrow forbidden, `E5005` raw calldata disallowed by mandate, `E5010` scam/drain bps breach |
| `E6001`–`E6999` | Offchain Runtime & Routing | `E6001` observation unavailable/stale, `E6002` eRPC timeout, `E6010` convex router infeasible, `E6020` bridge route unavailable |
| `E7001`–`E7999` | Simulation & Fork Proofs | `E7001` REVM revert, `E7002` `MissingWitness`, `E7003` simulation certificate expired/invalidated, `E7004` base-value drain anomaly |
| `E8001`–`E8999` | I/O, CLI & Execution | `E8001` file not found, `E8003` invalid UTF-8, `E8010` async boundary approval rejected/expired, `E8020` nonce lease conflict |

### 8.4 Canonical Content Hashing (`ProgramId` vs. `ExecutionId`)

HPM enforces a strict separation between compile-time program identity and execution-time approval identity:

- **`ProgramId`** (`BLAKE3` keyed digest, `context = "hpm.dev/v1/compiled-program"`): covers `schema_version`, `language_version`, canonicalized IR node Merkle hashes (preserving semantic operation ordering on writes/side effects while excluding cosmetic whitespace, comments, and `SourceSpan`), pinned `TemplateRef` SHA-256 digests, `ContractSource` ABI/codehash digests, and `RiskMandate` canonical hash.
- **`ExecutionId`** (`BLAKE3` keyed digest, `context = "hpm.dev/v1/execution-artifact"`): produced by `hpm-lowering` **BEFORE** REVM simulation and user approval; binds `ProgramId`, exact lowered calldata bytes, target address, native `value`, `sender`, `executor`, `chain_id`, `nonce`, gas/fee limits, `BlockRef`, verified proxy implementation codehashes, policy proof (Makina Merkle proof), and expiration timestamp. Any post-approval mutation invalidates `ExecutionId` and blocks `hpm-exec` broadcast (GPT-6.2-sol Failure Case #1).

---

## 9. Formal Verification Boundary & Failure Modes

| Component in `SPEC-01` | Verification Strategy | Invariant Verified |
|---|---|---|
| `hpm-kernel::math` (`mul_div`, `apply_bps`, `checked_add`/`sub`) | **Creusot (`creusot.rs`)** deductive proof (`SPEC-04 §5`) | Zero overflow/underflow/div-by-zero; exact rounding inequalities |
| `hpm-kernel::stage` (stage lattice join & phase barrier) | **Creusot** + property tests (`proptest`) | Monotonicity, commutativity, associativity; no `Transaction -> Snapshot/Const` downgrade |
| `hpm-hcl` parser & diagnostic recovery | Golden corpus + `proptest` fuzzing (`cargo-fuzz`) | Total parsing (zero panics on arbitrary bytes), canonical diagnostic ordering |
| Contract verification (`JsonAbi` / `RawBytecode` / `VerifiedHash`) | Integration tests against pinned Anvil fork (`SPEC-03`) | Proxy implementation slot tampering always triggers `E3032` |

### Failure Modes & Deterministic Exit Codes (Aligned with `SPEC-09 §3.1`)

- Exit `0` (`EXIT_OK`): Zero `Severity::Error` diagnostics (`hpm check` succeeded; warnings permitted unless `--strict`).
- Exit `1` (`EXIT_COMPILE_ERROR`): Stage 1 HCL parse, schema, ABI, type, stage/effect, or codehash error (`E0xxx`–`E4xxx`); structured `DiagnosticEnvelope` written to `stdout`, human/`miette` summary to `stderr`.
- Exit `2`–`6` (used by `plan`/`simulate`/`execute` per `SPEC-09 §3.1`): `2` (`EXIT_POLICY_OR_RISK_BLOCK`, `E5xxx`), `3` (`EXIT_SIMULATION_REVERT`, `E7xxx`), `4` (`EXIT_USER_ABORTED`), `5` (`EXIT_RPC_OR_INDEX_ERROR`, `E6xxx`), `6` (`EXIT_EXECUTION_PARTIAL` paused at `AsyncBoundary`).
- Exit `7` (`EXIT_USAGE_ERROR`): Invalid CLI flags, missing/unreadable input file, invalid UTF-8 (`E8003`), or usage error (`E8xxx`).
