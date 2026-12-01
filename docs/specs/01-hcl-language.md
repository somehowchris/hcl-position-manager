# Specification 01: HCL Templating Language & Staged Compiler

- **Spec ID**: `SPEC-01`
- **Status**: `DRAFT (Phase 1 — OpenSpec Normative Contract)`
- **Schema**: `2.0.0` desired-state strategies and provider modules ([ADR-028](../adr/028-declarative-desired-state-model.md)); the `1.x` grammar in §2.1, §6 and §7 stays valid for schema-`1.x` files until DS-6.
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
  - [12-versioned-policy-and-autocompounding.md](./12-versioned-policy-and-autocompounding.md) (compound policy and `distribute` legs)
  - [13-desired-state-engine.md](./13-desired-state-engine.md) (enforcement table, approval protocol and state lifecycle of the schema-2.0.0 engine)

---

## 1. Purpose, Scope & Architectural Principles

The HCL Position Manager (HPM) language provides a **human-readable, declarative, statically checked, three-stage HCL2 dialect** for authoring, composing, simulating, and managing complex DeFi positions — from single-asset vault deposits to deeply nested multi-protocol, cross-chain strategies (`WETH -> wstETH -> Aerodrome Slipstream LP (via verified fungible wrapper) -> Pendle SY/PT/YT/LP`).

From schema `2.0.0` ([ADR-028](../adr/028-declarative-desired-state-model.md)) a strategy declares end state only: which resources should exist, their target attributes, which policy owns which attribute and which account holds them. A position names the compound policy that handles its proceeds in a nested `compound` block, by reference to a shared `policy` or inline (§2.1a). Transitions are derived by the engine from provider resources. `workspace.schema_version` selects the compiler (`compile_any`); mixing constructs of both schemas is `E1203`.

### 1.1 Anti-Patterns Explicitly Prohibited by Design

HPM's compiler architecture enforces strict first-principles non-regression rules against common HCL/DeFi scripting pitfalls:

| Prohibited Anti-Pattern | Failure Mode | Mandatory Spec Rule |
|---|---|---|
| Parsing lossy `hcl-rs` AST via `format!("{:?}", ident)` string slicing | Fragile, drops source spans, silently ignores syntax mismatches | Use span-preserving `hcl-edit` CST/AST with exact byte ranges mapped to `miette::SourceSpan` |
| `rhai::Dynamic` runtime evaluation | Type erasure (`dyn`-like), `i64`/`f64` overflow/precision loss on `uint256`, runtime-only errors | Replace with a **typed pure expression subset** compiled directly to typed SSA IR (Section 4) |
| Silent `u64` truncation of `uint256` inputs | Silent financial corruption for amounts $> 2^{64}-1$ wei | Parse all integer amounts via checked `U256`/`I256`; reject unquoted literals exceeding `u64` with `E0102` and require quoted decimal/hex or unit helpers |
| Missing `input` or failed RPC defaulting to `0` | Fabricates economic facts; causes catastrophic swaps/transfers to `address(0)` | Unbound inputs lower to `ConstValue::Param` holes (`W2005`/`E2006`); observations use `Known<T>` with NO `Default` and NO `unwrap_or(0)` |
| String `call = "morpho.deposit"` silently dropped | Zero actions executed while exiting status `0` | Emit `E1104` with machine-applicable `miette` fix-it remediation |
| Private key passed to parser CLI & direct broadcast | Violates key-custody isolation | `hpm-hcl`, `hpm-domain`, `hpm-flow`, and `hpm-sim` MUST NEVER depend on signer crates (`cargo-deny` + `xtask check-signer-isolation`) |
| Action verbs, raw calls or live-state inputs in a strategy (schema 2.0.0) | Imperative scripts, invented diff targets, values that drift from the chain | `E1200` (verbs, `call`, `use`, `template`), `E1201` (`input`, `var`, `read`, `contract`, `discovery`, `portfolio`, `protocol`, `output`), `E1202` (`owner`, `default_backend`, `async_strategy`, `allow_raw_calldata`); `INV-DS-01` |

### 1.2 Non-Negotiable Rust Compiler Engineering Rules (`REQ-B06`)

All first-party code inside `crates/hpm-*` and `bins/hpm-*` MUST obey:

1. **ZERO `dyn` in First-Party Code & Public Interfaces**: No `dyn Trait`, `Box<dyn ...>`, `&dyn ...`, `std::any::Any`, downcasting, or boxed trait-object futures in any first-party crate or public API. Every AST node, IR operation, constant value, contract source, action primitive, and diagnostic code is a **closed concrete `enum`**. Enforced by `cargo xtask no-dyn` (token-level Rust lexer + AST check) and Clippy `disallowed_types`. *(Ecosystem boundary transparency: transitive dependencies such as `miette::Report`, `std::io::Error`, and `tokio` internals use type erasure internally; these are strictly contained at edge boundaries and never leak into first-party domain/IR types.)*
2. **Minimal `Box` and Heap Churn**: AST expressions and IR nodes live in **flat typed arenas** (`Vec<ExprNode>`, `Vec<IrNode>`) indexed by compact `Copy` `u32` handles (`ExprId(u32)`, `NodeId(u32)`, `ValueId(u32)`, `TypeId(u32)`, `Sym(u32)`). Strings are interned into a **single contiguous byte buffer** (`StringPool { buf: String, spans: Vec<(u32, u32)> }`) rather than double-allocating `Vec<String>` + `BTreeMap<String, Sym>`.
3. **Minimal `clone`, `Copy`, `to_owned`**: Parser and semantic checker borrow `&'src str` slices directly from the loaded source buffer (`Cow<'src, str>` only where string escape sequences require unescaping). Only compact `Copy` handles (`u32`, `Bps`, `AssetId`, `Stage`, `EffectSet`) are copied by value.
4. **ZERO Panics, Unwraps, Expects, or Direct Indexing**: Workspace `[workspace.lints.clippy]` denies `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `unreachable`, and `indexing_slicing`. Every arena lookup uses `.get(...)`, every integer conversion uses `try_from`, every source-span `line_col` calculation rounds/clamps strictly to UTF-8 character boundaries (preventing mid-codepoint slicing panics), `Ratio` enforces normalized `Eq`/`Hash` parity with `Ord` and rejects `den == 0` on deserialization, and every arithmetic operation uses checked `hpm-kernel` routines returning `Result<T, MathError>`.
5. **Execution Contract Invariant (Lowering Before Simulation & Approval)**: `hpm-lowering` MUST lower `ExecutionIr` to exact concrete executable bytes **BEFORE** local REVM simulation (`hpm-sim`) and user approval. The exact calls, native value, sender, executor, backend, limits, policy, expiration, and Makina proof simulated by REVM MUST be byte-identical to the `ExecutionId` approved by the user and broadcast by `hpm-exec`. `ProgramId` (canonical compiled HCL/IR digest) and `ExecutionId` (concrete lowered executable payload + context digest) are strictly distinct types.

---

## 2. Language Grammar & Top-Level Structure (`REQ-B01`)

HPM files use the `.hcl` extension (UTF-8, validated at load time; invalid UTF-8 emits `E8003`) and conform to the HCL2 syntactic structure parsed by `hcl-edit` (`0.9.x`).

### 2.1 Formal Grammar, Schema 1.x (EBNF over HCL2 Blocks)

In schema `2.0.0`, `InputBlock`, `ContractBlock`, `ReadBlock`, `ActionBlock`, `TemplateBlock` and `OutputBlock` are rejected (§2.1a, `E1200`/`E1201`).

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

### 2.1a Strategy Grammar v2 (schema 2.0.0)

> Section numbers (`§`) and decision ids (`DD-nn`) in this subsection refer to the change design [`openspec/changes/declarative-desired-state/design.md`](../../openspec/changes/declarative-desired-state/design.md), from which the text is taken verbatim.

```ebnf
StrategyV2   ::= { Workspace | Account | Module | Asset | RiskMandate | Recipient | Locals | Position | Policy }

Workspace    ::= "workspace" Label "{"
                   "schema_version" "=" "\"2.0.0\""
                   "base_currency"  "=" AssetRef
                   "account"        "=" AccountRef
                 "}"

Account      ::= "account" Label "{"
                   "kind"    "=" ( "\"eoa\"" | "\"safe\"" )
                   "address" "=" AddressLit
                   [ "submitter"   "=" AccountRef ]          (* required iff kind = "safe"; must name a kind = "eoa" account *)
                   [ "chains"      "=" "[" ChainSlug { "," ChainSlug } "]" ]
                   [ "gas_reserve" "=" DecimalString ]       (* native units, e.g. "0.005"; default per chain, §5.3.3 *)
                   [ "reserves"    "=" "[" ReserveObj { "," ReserveObj } "]" ]
                 "}"
ReserveObj   ::= "{" "asset" "=" AssetRef "," "amount" "=" DecimalString "}"

Recipient    ::= "recipient" Label "{" "chain" "=" ChainSlug  "address" "=" AddressLit "}"

Module       ::= (* unchanged: source, version, sha256; version is now compared with the manifest, E2106 *)
Asset        ::= (* unchanged *)
Locals       ::= (* unchanged; constants, for-comprehensions, module object references *)

RiskMandate  ::= "risk_mandate" Label "{"
                   (* unchanged attributes: chains, protocols, max_slippage_bps, max_drain_bps, mode, borrow,
                      allow_metamorphic, health { … } *)
                   [ "recipients"              "=" "[" [ RecipientRef { "," RecipientRef } ] "]" ]   (* default [] *)
                   [ "max_price_deviation_bps" "=" BpsExpr ]       (* default = max_slippage_bps *)
                   [ "twap_window_secs"        "=" Int ]           (* default 1800 *)
                   { OutflowCap }
                 "}"                                                (* allow_raw_calldata is E1202 in v2; exactly one per strategy, E5050 *)
OutflowCap   ::= "outflow_cap" "{" "recipient" "=" RecipientRef  "asset" "=" AssetRef
                                   "amount" "=" QuantityExpr  "period_secs" "=" Int "}"
                                                                    (* an ERC-20 asset (native: E1212); one per (recipient, asset),
                                                                       E2001; period_secs >= 1, E5049 *)

Position     ::= "position" Label "{"
                   "type"  "=" ResourceTypeRef                     (* <module alias>.<resource> *)
                   "chain" "=" ChainSlug
                   [ "account"  "=" AccountRef ]                    (* default: workspace.account *)
                   [ "for_each" "=" Expr ]                          (* object (map) or list of strings *)
                   [ "initial"  "=" "{" "asset" "=" AssetRef "," "amount" "=" DecimalString "}" ]
                   { AttrName "=" Expr }                            (* attributes of the resource schema *)
                   [ Compound ]                                     (* how the position's proceeds are handled; at most one, E5038 *)
                 "}"
Compound     ::= "compound" "{"
                   ( "policy" "=" PolicyRef                         (* reference form: a policy shared by any number of positions *)
                   | [ "version" "=" SemVerString ] PolicyBody )    (* inline form: this block's own policy; version default "1.0.0" *)
                 "}"                                                (* reference form iff "policy" is set; both or neither is E5038 *)

Policy       ::= "policy" "\"compound\"" Label "{"                 (* Label is an identifier, [A-Za-z_][A-Za-z0-9_]*, E2002; unique across policy kinds, E2001 *)
                   "version" "=" SemVerString
                   PolicyBody                                       (* lists no sources: positions attach it *)
                 "}"
PolicyBody   ::= "risk_mandate" "=" MandateRef  Trigger  { Distribute }
Trigger      ::= "trigger" "{" "mode" "=" "\"threshold_optimal\""
                               [ "max_fee_drag_bps"  "=" BpsExpr ]     (* default bps(500) *)
                               [ "min_interval_secs" "=" Int ]         (* default 0 *)
                             "}"
Distribute   ::= "distribute" "{"
                   "share" "=" BpsExpr
                   "to"    "=" ( "\"source\"" | "\"hold\"" | PositionRef | PositionSetRef | RecipientRef )
                   [ "as"        "=" AssetRef ]
                   [ "weights"   "=" ( "\"equal\"" | "\"by_origin\"" | "{" { "(" PositionRef ")" "=" BpsExpr } "}" ) ]   (* keys in parentheses *)
                   [ "unmatched" "=" ( "\"pro_rata\"" | "\"source\"" | "\"hold\"" ) ]   (* only with by_origin; default pro_rata *)
                   [ "basis"     "=" "\"realised\"" ]                                  (* "accrued" is E1212 *)
                   [ "min"       "=" QuantityExpr ]
                 "}"

ResourceTypeRef ::= Ident "." Ident                       (* aero.stake *)
ObjectRef       ::= Ident "." Ident "." Ident             (* makina.machine.ynvdac, aero.pool.usdc_nvdac *)
PositionRef     ::= "position" "." Ident [ "[" StringLit "]" ]
PositionSetRef  ::= "position" "." Ident                  (* a position with for_each, as a value *)
PolicyRef       ::= "policy" "." Ident                    (* policy.revenue *)
WeightsLit      ::= "[" WeightEntry { "," WeightEntry } "]"
WeightEntry     ::= "{" Ident "=" ( ObjectRef | AddressLit ) "," "share" "=" BpsExpr "}"
                                                          (* the key field is the schema's key; ObjectRef only if the schema
                                                             declares object_kind (DD-04, DD-49). WeightsLit is the shape of the
                                                             evaluated value: a local, each.value or for expression that
                                                             evaluates to it is accepted, object references included *)
```

**Semantics.**

- `workspace.account` is the default holder of every position. `owner`, `default_backend` and `async_strategy` are `E1202`.
- `account`: `kind = "eoa"` is a holder that is also operator and submitter. `kind = "safe"` is a Safe holder whose owners operate it and whose transactions `submitter` sends; owners, threshold, guard, modules, singleton and nonce are observed at the pinned block and committed in the approval, never declared. `chains` restricts the account (default: every chain a position names). `reserves` and `gas_reserve` feed the inventory (§5.3.3). `address` is accepted lowercase (new in schema 2.0.0; schema 1.x rejects it) or EIP-55; a wrong mixed-case checksum is `E3013` with the existing machine-applicable fix-it. An account whose observed code is an EIP-7702 delegation to an unpinned delegate is refused at plan time (`E7107`, DD-37).
- **One holder per strategy** (DD-41): every position resolves to the same account (`E1208` otherwise); a Safe holder's positions all sit on one chain (`E2109`). A Safe's `submitter` account holds no position.
- **One risk mandate per strategy** (DD-50): a strategy declares exactly one `risk_mandate` block (`E5050` for none or a second, with a related span at each block), the *plan mandate*. Every policy, named or inline, names it (any other label is `E2002`), and routing, lowering, simulation, recipient admission, the outflow-cap check and every gate take it.
- `recipient` names an external address. It is only usable as a `distribute` destination, only if listed in the policy's mandate `recipients` (`E5031`), and only through a leg whose `as` asset the mandate caps for it (`E5035`, below). Its `address` must be EIP-55 checksummed; a lowercase or wrong-case address is `E3013` (DD-44).
- `outflow_cap` (DD-27, as `MandateV2::new` checks it): at most one cap per recipient and asset, whatever the period (`E2001`); `period_secs` at least 1 (`E5049`); the asset on the recipient's chain (`E3020`); two recipient names for one (chain, address) in a mandate are `E2001`, because outflows are counted per address. A cap on a native asset is `E1212`: no ERC-20 `Transfer` log records a native payment, and no pinned native-transfer history is specified, so native payouts are reserved.
- `position`:
  - `type` resolves through the module alias map to a provider `resource` (`E2100`). `chain` must be in the resource's `chains` (`E2107`) and in the account's `chains` (`E2109`).
  - The allowed attributes are exactly the resource schema's (`E1205` unknown, `E1206` missing required). Each value is type-checked against its `AttrSpec` and stored as an `AttrValue`.
  - `initial` funds creation only; it is accepted only if the resource's schema declares `initial` (`E1207`). Its asset must be on the position's chain.
  - `for_each` expands the block into instances `position.<name>["<key>"]`. A map's keys are the instance keys and its values are `each.value`; a list of strings gives `each.key = each.value = <string>`. Keys must be unique, 1 to 64 characters of `[A-Za-z0-9_-]` (an empty key names nothing), and at most 256 instances (`E2103`). `position.<name>` without an index is a set reference, usable in `distribute.to`. `each` is in scope in every attribute except inside `compound`.
  - A `weights` value is a list of `{ <key> = …, share = bps(n) }` objects whose key field the schema names (DD-04). If the schema declares `object_kind`, a key may be an object of that kind exported by the resource's own module (`aero.pool.usdc_nvdac`; `E2101` if there is none, whose message names the published pool of the reversed pair if there is one; `E3107` for an object of another kind or module, as for an `object` attribute given one), which stands for the object's `address` (DD-49); any key may be an address literal instead (lowercase or EIP-55; a wrong mixed-case checksum is `E3013`). Keys compare as addresses, so a named pool and the same pool by address are one key (`E5042`).
  - `compound` (DD-48) attaches a compound policy to the position, which becomes a **source** of that policy: a position whose proceeds the policy handles. A block is in the reference form exactly when it sets `policy`, and in the inline form otherwise. The reference form `compound { policy = policy.<label> }` names a `policy` block (`E2002` if none; `E5038` if it names a policy of another kind); any number of positions and `for_each` instances may reference one policy. The inline form holds the policy body itself (`risk_mandate` and `trigger`, `E1003` if either is missing; `distribute`; and `version`, default `"1.0.0"`) and compiles to a policy named `position.<name>.compound` (the block's address without an instance key) whose sources are this block's positions; policy labels are identifiers (`E2002`), so an inline name never collides with a label. A block that sets `policy` and any of `version`, `risk_mandate`, `trigger` or `distribute` (both forms), a block that sets none of them (neither), a `policy` value that is not a `policy.<label>` reference, and a second `compound` block in one position are `E5038`. Scope resolution runs first: `each` inside a `compound` block is `E2002` (not in scope there, because one block gives one policy for all instances), checked before the form. On a `for_each` block, `compound` attaches every instance, and the inline form gives one policy for all of them. Moving a source between the inline and the reference form changes its policy's name, so its earmarks still unspent at that plan are released to free inventory (`W6114`, §5.4.2).
- `policy "compound"`:
  - It lists no sources (its legs may still name positions as destinations). Its sources are the positions whose `compound` block references it, instances expanded; a policy that no position references compiles with the warning `W5048` and does nothing (its leftover earmarks are released, §5.4.2). Policy labels are unique across policy kinds (`E2001`), so `policy.<label>` names one policy of any kind.
  - Checked per source, at that source's `compound` block, for both forms: the resource declares a `harvest` action (`E5032`); the position's chain and its module's protocol lie inside the policy mandate's chains and protocols (`E5023`, with a related span at the policy's `risk_mandate`); the `"source"` capabilities below (`E5033`); every destination other than `"source"` lies on the source's chain (`E5033`); and `as` is an asset on the source's chain (`E5036`). A policy with a leg to a position, a set, a recipient or with `as` can therefore be shared only by sources on one chain.
  - No `distribute` block means one leg `{ share = bps(10000), to = "source" }`.
  - Leg shares are `> 0` and sum to exactly `10000` (`E5030`). Destinations are distinct across legs (`E5037`).
  - `to = "source"`, or `unmatched = "source"` on a by-origin leg: each proceed goes back to the source that earned it; every source must declare `increase` and `absorbs` (`E5033`). Unmatched revenue returned this way forms a per-source bucket even when no leg is `"source"` (§5.4.2).
  - `to = position.x` or a set: each destination must declare `increase` and `absorbs` and lie on every source's chain (`E5033`). For a set, `weights` defaults to `"equal"`. `"by_origin"` requires a set whose members each absorb one asset (`E5034`): a member whose resource absorbs a pair (`funding = clmm_pair`, such as `aero.cl_position`) is refused, because by-origin matching compares one absorbed asset with an origin's tokens (revision 5.1). Explicit weights must name members of the set (`E5044`) and sum to `10000` (`E5040`).
  - `to = recipient.r`: an exact transfer of the leg's bucket after converting it to `as`; the recipient's `chain` must be every source's chain (`E5033`). The leg must declare `as` (`E5036`), an ERC-20 asset for which the plan mandate has an `outflow_cap` of that recipient (`E5035`; a native `as` is `E1212`, as a native cap, DD-27). Every recipient bucket is therefore one capped asset, and a proceed in another asset, the native one included (WETH fees arrive as ETH, §9.4), is wrapped and converted before it is paid (design revision 5.1 review).
  - `to = "hold"`: requires `as` (`E5036`); the bucket is converted to `as` and released from the earmark into free inventory.
  - `as` must be on the chain of every source (`E5036`).
  - `min` is the minimum bucket value (in its asset or in base currency if a `units()` of the base currency) below which the bucket carries over; default is the economic minimum from the fee-drag rule (§5.6).
  - `version` is a SemVer string (`E5038`); a `policy` block without `version`, `risk_mandate` or `trigger` is `E1003`.
  - A destination may also be a source, of this policy or another: `E5037` compares destinations as written, so `"source"` and `position.stake_nvda` are distinct even when `stake_nvda` is a source; increases of one resource in one round add up into `coupled_increase`; and proceeds a destination's own action pays out (the emissions a staked `cl_position` increase withdraws, §6.2) become earmarks of the policy that destination attaches, with it as their source, or free inventory if it attaches none.
  - Sharing a policy shares its legs, mandate and trigger. The harvest decision, the last-harvest time and the `"source"` buckets are per source (§5.4.2); the other leg buckets (position, set, recipient, `hold`) and the by-origin `pro_rata` weights pool the earmarks of every source in the opened round, so a source whose revenue matches no set member is spread by the other sources' matched value, where an inline copy of the same body would carry it (`W6111`). The due harvests of every source of every policy on one chain are planned in the same rounds.

**Example 01, rewritten (DS-1 target).**

```hcl
workspace "aave_usdc_supply" {
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}

account "holder" {
  kind    = "eoa"
  address = "0x1111111111111111111111111111111111111111"
}

module "aave_v3" {
  source  = "protocols/aave_v3/provider.hcl"
  version = "2.0.0"
  sha256  = "sha256:…"
}

asset "usdc" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

risk_mandate "guard" {
  chains           = ["base"]
  protocols        = ["aave_v3"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
}

position "usdc_supply" {
  type   = aave_v3.supply
  chain  = "base"
  asset  = asset.usdc
  amount = units("25000", asset.usdc)
}
```

Example 01 attaches no policy: an Aave supply has no `harvest`, so a `compound` block on it would be `E5032`.

**Example 02, rewritten (DS-4 target): the inline form.** A one-off position carries its own policy.

```hcl
position "usdc_usdt_cl" {
  type  = aero.cl_position
  chain = "base"
  # pool, range, staked and initial as in IMPLEMENTATION_PLAN §3.1

  compound {                             # inline: compiles to the policy "position.usdc_usdt_cl.compound"
    risk_mandate = risk_mandate.guard
    trigger { mode = "threshold_optimal" }
  }                                      # no distribute block: every proceed compounds into this position
}
```

Moving this body into a named `policy` later changes the policy's name, so the earmarks still unspent at that plan are released to free inventory (`W6114`); compounding resumes from the next harvest.

**Example 04 (DS-4b target): the reference form and named pools.** Three stakes share one policy; each is a source of it.

```hcl
policy "compound" "revenue" {
  version      = "1.0.0"
  risk_mandate = risk_mandate.guard
  trigger { mode = "threshold_optimal" }

  distribute {
    share = bps(8000)
    to    = "source"                     # the stake that earned the proceed
  }
  distribute {
    share     = bps(2000)
    to        = position.mag7
    weights   = "by_origin"
    unmatched = "pro_rata"
  }
}

position "stake_stocks" {
  type  = aero.stake
  chain = "base"
  term  = "max"

  allocation = [
    { pool = aero.pool.usdc_spcxc, share = bps(2084) },
    # … four more named pools, as in example 04
  ]

  compound { policy = policy.revenue }   # stake_nvda and stake_majors reference it too
}
```

### 2.1b Provider Module Grammar

> Section numbers (`§`) and decision ids (`DD-nn`) in this subsection refer to the change design [`openspec/changes/declarative-desired-state/design.md`](../../openspec/changes/declarative-desired-state/design.md), from which the text is taken verbatim.

Provider blocks in a strategy file are `E1211`. `self.vault::fn()` is not supported (DD-02); a call with more than one namespace segment is `E1210`.

A provider module is a `protocols/**/provider.hcl` file (DD-33), next to the v1 `protocol.hcl` it leaves untouched. It contains `protocol` and `contract` blocks (the same manifest pins as the v1 module) and the new blocks below; it imports no other module. Strategy files containing any of these new blocks get `E1211`.

```ebnf
ProviderItem ::= Interface | Deployment | Object | Resource | Venue

Interface    ::= "interface" Label "{" "abi" "=" AbiPath [ "abi_sha256" "=" HexString ] "}"
                 (* AbiPath is relative to contracts/abis without ".json", e.g. "standards/ERC20";
                    it must be an ABI file listed in contracts/manifest.toml (E3106) *)
Deployment   ::= "deployment" Label "{" { ChainSlug "=" "contract" "." Ident } "}"
Object       ::= "object" Label(kind) Label(name) "{" { Ident "=" Expr } "}"
                 (* exported as <module alias>.<kind>.<name>; values are constants or contract refs; an object a
                    weights key may name (object_kind) has an "address" field that is a contract ref (DD-49) *)

Resource     ::= "resource" Label "{"
                   "identity" "=" ( "\"derived\"" | "\"bound\"" )
                   [ "id_type" "=" "\"uint256\"" ]                       (* required iff bound *)
                   "chains"   "=" "[" ChainSlug { "," ChainSlug } "]"
                   [ "fungible" "=" Bool ]                               (* default false; true => whole-balance rules *)
                   [ "absorbs"  "=" Expr ]                               (* asset, or list of two assets with funding = clmm_pair, a distribute leg converts into;
                                                                            evaluated per instance in the observe session (ResourceObservation.absorbs) *)
                   [ "destroy"  "=" ( "\"action\"" | "\"unmanage\"" ) ] (* default "action" if an action "destroy" exists *)
                   [ "unmanage_ends_at" "=" Expr ]                       (* end timestamp shown when the block is removed; 0 = none *)
                   [ "funding" "=" FundingSplit ]                        (* how `initial` is split; default single *)
                   Schema  Observe  [ Import ]  { Action }  [ Valuation ]
                 "}"
FundingSplit ::= "\"single\"" | "{" "kind" "=" "\"clmm_pair\"" "," "sqrt_price" "=" Expr ","
                                    "tick_lower" "=" Expr "," "tick_upper" "=" Expr "}"

Schema       ::= "schema" "{" { AttrName "=" AttrSpecObj } "}"
AttrSpecObj  ::= "{" "type" "=" AttrType "," "role" "=" ( "\"identity\"" | "\"target\"" | "\"policy\"" )
                     [ "," "required" "=" Bool ]          (* default true *)
                     [ "," "of" "=" "\"" AttrName "\"" ]  (* quantity: the asset attribute it is denominated in *)
                     [ "," "unit" "=" ( "\"asset\"" | "\"shares\"" | "\"liquidity\"" ) ]
                     [ "," "accrual" "=" ( "\"up\"" | "\"none\"" ) ]      (* quantity; default none *)
                     [ "," "tolerance_bps" "=" Int ]      (* quantity and weights *)
                     [ "," "min_change" "=" DecimalString ]
                     [ "," "key" "=" "\"" Ident "\"" "," "key_type" "=" "\"address\"" ]   (* weights *)
                     [ "," "max_items" "=" Int ]          (* weights *)
                     [ "," "values" "=" "[" StringLit { "," StringLit } "]" ]   (* enum and term *)
                     [ "," "object_kind" "=" "\"" Ident "\"" ]                  (* object; weights: keys may name such objects *)
                 "}"
AttrType     ::= "\"asset\"" | "\"address\"" | "\"quantity\"" | "\"weights\"" | "\"flag\""
               | "\"enum\"" | "\"term\"" | "\"object\"" | "\"tick_range\"" | "\"pool_key\"" | "\"initial\""

Observe      ::= "observe" "{" { Read | Vars } [ Discover ] "present" "=" Expr  State  { Drift } "}"
                 (* observe-level vars may use reads and earlier vars only; actions see them as vars.<name> *)
Discover     ::= "discover" "{" "ids" "=" Expr "}"
                 (* list<uint>: ids the holder owns or has staked that match this resource's identity attributes;
                    must not use self.id; required iff identity = "bound" and an action "create" exists (E2111, DD-40) *)
Read         ::= "read" Label "{"
                   ( "call" "=" NsCall | "owned_ids" "=" ContractRef )
                   (* owned_ids: engine ERC-721 read: a Transfer(*, self.account, id) log scan of the collection from its manifest
                      first_block, then ownerOf(id) == self.account per id; the value is list<uint>; used by `discover` *)
                   [ "target"   "=" Expr ]          (* required iff the namespace is an interface *)
                   [ "pin"      "=" PinExpr ]       (* required iff target is given (E3102) *)
                   [ "for_each" "=" Expr ]          (* map or list; result is a map keyed like the input *)
                   [ "optional" "=" Bool ]          (* a revert gives Unavailable instead of failing the resource *)
                   [ "static"   "=" Bool ]          (* allow a non-view function as eth_call (E3104) *)
                 "}"
State        ::= "state" "{" { AttrName "=" Expr } "}"        (* observed value of every target attribute *)
Drift        ::= "drift" Label(attr) "{" "due" "=" Expr [ "blocked" "=" Expr "reason" "=" Expr ] "}"
                 (* required for attributes of type term; optional override for enum *)

Import       ::= "import" "{" "owned" "=" Expr { Refuse } "}"
Refuse       ::= "refuse" Label "{" "when" "=" Expr "reason" "=" Expr "}"

Action       ::= "action" Label(kind) [ Label(attr) ] "{"
                   [ "consumes" "=" "[" FlowObj { "," FlowObj } "]" ]
                   [ "yields"   "=" "[" YieldObj { "," YieldObj } "]" ]
                   [ "approve"  "=" "[" ApproveObj { "," ApproveObj } "]" ]
                   [ "followed_by"   "=" "[" StringLit { "," StringLit } "]" ]   (* attr names of update actions *)
                   [ "completion"    "=" ( "\"immediate\"" | "\"deferred\"" ) ]
                   "reversibility" "=" ReversibilityExpr                    (* mandatory on every action; committed in the intent id (DD-46) *)
                   [ "gas_hint" "=" Int ]
                   { Vars | Quote | Call | Precondition | Gate | YieldsDiscovered | Binds | Verify | Settle | Estimate }
                 "}"
ActionKind   ::= "create" | "increase" | "decrease" | "update" | "harvest" | "destroy"
ReversibilityExpr ::= "reversible()" | "permanent()" | "locked_until(" Expr ")" | "queued_exit(" Expr ")"
                 (* Expr: a unix timestamp for locked_until, seconds for queued_exit; may branch with cond ? a : b *)
FlowObj      ::= "{" "asset" "=" Expr "," "amount" "=" Expr "}"
YieldObj     ::= "{" "asset" "=" Expr "," "amount" "=" Expr "," "class" "=" ( "\"market\"" | "\"protocol_rate\"" )
                     "," "enforced" "=" ( "\"min_out\"" | "\"exact_out\"" | "\"none\"" )
                     [ "," "rate" "=" ( "\"fixed\"" | "\"variable\"" ) ] "}"   (* default variable; fixed only for a code-fixed conversion such as aToken 1:1 (DD-42) *)
ApproveObj   ::= "{" "asset" "=" Expr "," "spender" "=" Expr "," "amount" "=" Expr
                     [ "," "standard" "=" ( "\"erc20\"" | "\"erc721\"" ) ] "}"     (* erc721: amount is the token id *)

Vars         ::= "vars"  "{" { Ident "=" Expr } "}"
Quote        ::= "quote" Label "{" "call" "=" NsCall [ "target" "=" Expr "pin" "=" PinExpr ] [ "static" "=" Bool ] "}"
Call         ::= "call" Label "{" "call" "=" NsCall [ "target" "=" Expr "pin" "=" PinExpr ] [ "value" "=" Expr ] { Bound } "}"
Bound        ::= "bound" BoundKind "{" BoundFields "by" "=" BoundBy "}"
BoundKind    ::= "\"max_spent\"" | "\"min_received\"" | "\"deadline\"" | "\"recipient\""
BoundFields  ::= "asset" "=" Expr "amount" "=" Expr       (* max_spent, min_received *)
               | "at" "=" Expr                             (* deadline *)
               | "address" "=" Expr                        (* recipient *)
BoundBy      ::= "arg(\"" ArgPath "\")" | "tx_value()" | "allowance()"
                 (* ArgPath: param name, or tuple path "params[0].recipient"; allowance(): max_spent capped by this action's exact approval *)
Precondition ::= "precondition" Label "{" [ "for_each" "=" Expr ] "holds" "=" Expr "reason" "=" Expr "}"
Gate         ::= "gate" Label "{" "not_before" "=" Expr "reason" "=" Expr "}"
YieldsDiscovered ::= "yields_discovered" Label "{"
                   "event" "=" NsEvent                          (* ns::EventName from the namespace's ABI *)
                   "emitters" "=" Expr                          (* map: emitter address -> origin key *)
                   "filter"   "=" "{" { EventField "=" Expr } "}"
                   "asset"    "=" Expr  "amount" "=" Expr       (* over log.<field>, log.emitter, log.origin *)
                   [ "origin_assets" "=" Expr ]                 (* map: origin -> list of assets; the by_origin match set; uses reads only,
                                                                   evaluated in the observe session (ResourceObservation.origin_assets) *)
                 "}"
Binds        ::= "binds" "{" "id" "=" ReceiptExpr "}"           (* ReceiptExpr: erc721_minted(<contract or deployment>) *)
Verify       ::= "verify" Label "{" [ "for_each" "=" Expr ] "call" "=" NsCall [ "target" "=" Expr "pin" "=" PinExpr ]
                                    [ "field" "=" StringLit ] ( "equals" | "at_least" ) "=" Expr "reason" "=" Expr "}"
                 (* read back after apply at a block at or after the receipt; mismatch is E7104 *)
Settle       ::= "settle" Label "{" Gate Call "}"               (* second step of a deferred action *)
Estimate     ::= "estimate" "{" "yields" "=" "[" FlowObj { "," FlowObj } "]" "}"   (* harvest only *)
Valuation    ::= "valuation" "{" "holdings" "=" "[" FlowObj { "," FlowObj } "]" "}" (* mark value inputs *)

Venue        ::= "venue" Label "{"
                   "chains"     "=" "[" ChainSlug { "," ChainSlug } "]"
                   "pool_kinds" "=" "[" PoolKindLit { "," PoolKindLit } "]"   (* PoolKindTag slugs of hpm-pool-state, e.g. "aero_cl";
                                                                                 checked by the runtime, opaque to new Rust code *)
                   "eligibility" "{" "pool_registered" "=" NsCallTemplate "}"   (* bool view over pool.<addr> *)
                   [ "twap" "{" "call" "=" NsCallTemplate "pin" "=" PinExpr "}" ]  (* tick-cumulative read over pool.address and window
                                                                                  (e.g. cl_pool::observe([window, 0])); a revert is Unavailable *)
                   [ "fee_cap_ppm" "=" NsCallTemplate ]                       (* uint over pool.address: the highest fee the pool can charge *)
                   ( BatchVenue | PerLegVenue )
                 "}"
BatchVenue   ::= "batch" "{" "target" "=" ContractOrDeploymentRef
                             "selector" "=" "\"" FnSignature "\""            (* "execute(bytes,bytes[],uint256)" *)
                             "forbidden_flags" "=" Int                       (* command byte mask, 0x80 for allow-revert *)
                             "payer" "=" "\"user\""                          (* user pays by transferFrom: exact approvals *)
                             { Command }
                           "}"
Command      ::= "command" Label "{" "id" "=" Int  "role" "=" CommandRole  [ "pool_kind" "=" PoolKindLit ]
                                     "input" "=" "\"" AbiTupleType "\"" "fields" "=" "[" FieldLit { "," FieldLit } "]" "}"
CommandRole  ::= "\"exact_in\"" | "\"balance_check\"" | "\"wrap_native\""
PerLegVenue  ::= "per_leg" "{" "target" "=" ContractOrDeploymentRef  "call" "=" NsCallTemplate
                               "bound" "min_received" "{" "by" "=" BoundBy "}"  "bound" "deadline" "{" "by" "=" BoundBy "}" "}"

NsCall       ::= Ident "::" Ident "(" [ Expr { "," Expr } ] ")"
PinExpr      ::= "clone_of(" ContractRef ")" | "attested_by(" ReadRef ")" | "precompile(\"b20\")"
               | "manifest(" ContractRef ")" | "observed()"
```

**Namespaces.** A module's `contract`, `deployment` and `interface` labels share one namespace (`E2105` on a clash). `contract::fn()` calls the pinned contract (its chain must equal the position's chain, `E2108`). `deployment::fn()` selects the contract for `self.chain` (`E2108` if missing). `interface::fn()` requires `target` and `pin` (`E3102`). Static contracts are pinned by the manifest (`manifest()` is implied). Overload resolution and the view check reuse `resolve_abi_call` (`E3006` / `E3104`).

**Pins** (checked at the pinned block by the observation executor and again in simulation):

| Pin | Rule |
|---|---|
| `manifest(c)` | address and codehash equal the manifest entry, including proxy rules (`verify_live_contract`). |
| `clone_of(c)` | the target's code is the 45-byte EIP-1167 clone of `c`'s address, and `c` passes its manifest pin; both codes are read at the same pinned block (§5.1 step 3). |
| `attested_by(read.x[k])` | the target equals the address returned by that read of a manifest-pinned contract at the same block, has non-empty code, no EIP-7702 delegation and no metamorphic pattern (E3033/E3034 scanners). Used for per-gauge reward managers, whose codehashes differ per instance. |
| `precompile("b20")` | code is exactly `0xef` and the address has the B20 prefix (`0xb2…`); the approval commits the Base upgrade active at the block. |
| `observed()` | the codehash observed at the pinned block is recorded and committed in the executable; on a Safe it becomes a guard `CodehashCheck`. Used for strategy-declared tokens. |

**Action kinds and plan variables.** Actions are a closed set. The engine supplies `plan.*` variables; using one an action kind does not get is `E4101`.

| Action | When generated | `plan.*` available |
|---|---|---|
| `create` | lifecycle Create | `amount` (from `initial`, or the target quantity), `amount0`/`amount1` (with `funding = clmm_pair`), `deadline` |
| `increase` | quantity drift up, or a policy leg into this resource | `amount` (the drift delta, or the bucket amount for a policy leg), `amount0`/`amount1` (with `funding = clmm_pair`), `deadline` |
| `decrease` | quantity drift down | `amount` (the drift delta), `deadline` |
| `update "<attr>"` | attribute drift, or `followed_by` | `coupled_increase` (sum of same-round `increase` amounts on this resource), `deadline` |
| `harvest` | compound policy due | `deadline` |
| `destroy` | block removed, provider has `destroy` | `observed` (whole balance), `deadline` |

`plan.deadline` is the plan block timestamp plus the approval validity (§7.2). `followed_by` names `update` actions the engine always appends after this action in the same round; duplicates for one resource merge into one, and a time gate on any member defers the whole group. The appended update is a dependency of the action (revision 5.1): when the update is blocked by its own inputs, an attribute it names observed `Unavailable` (a named pool's failed pin, `E6101`; else `E6001`) or one of its preconditions failing (`E6103`, such as a gauge that is not live, named pool or raw), the action itself is blocked with that code (§5.4.3), so a stake is never increased or extended while the allocation that would re-apply it cannot be written. The dependency runs one way: a blocked action does not block the update.

### 2.1c Recipe Expression Language

> Section numbers (`§`) and decision ids (`DD-nn`) in this subsection refer to the change design [`openspec/changes/declarative-desired-state/design.md`](../../openspec/changes/declarative-desired-state/design.md), from which the text is taken verbatim.

Roots (`E2110` for an unknown root or field):

| Root | Meaning | Available in |
|---|---|---|
| `self.<attr>` | desired attribute values; plus `self.account` (holder address), `self.chain`, `self.id` (bound id), `self.initial` | everywhere |
| `read.<name>` | decoded output of an observe read; tuples by component name or index, maps by `[key]` | observe (after its read), actions |
| `snapshot.timestamp`, `snapshot.number` | the pinned block | everywhere |
| `contract.<c>`, `deployment.<d>` | address of a pinned contract | everywhere |
| `each.key`, `each.value` | current element of a `for_each` | inside that block |
| `quote.<name>`, `plan.<v>` | plan-stage values | actions only (`E4100` in observe) |
| `vars.<name>` | observe-level vars (reads only) and action-level vars (may use `quote`, `plan`) | where declared; action vars are evaluated in declaration order and may use earlier vars |
| `pending.id`, `pending.included_at` | the bound id and block timestamp of the first step of a deferred action | `settle` only |
| `log.<field>`, `log.emitter`, `log.origin` | the matched event | `yields_discovered` only (`E4102`) |
| `pool.address`, `pool.family` | the candidate pool | venue `eligibility` only |

**Venue command fields** (`fields` lists them in tuple order; the lowering encoder fills them, §5.8 "Swap batches"): `pools` (`address[]` of one forward path), `token_in`, `amount_spend` (tuple `(uint8 mode, uint256 value)` with mode 0 = exact amount), `payer_is_user` (always `true`), `min_out`, `recipient` (always the holder), `asset`, `owner` (always the holder), `min_balance`, `amount`.

**Types:** `bool`, `uint` (U256), `int` (I256), `address`, `bytes`, `bytes32`, `string`, `asset`, `quantity`, `bps`, `list<T>`, `map<K,T>`, `tuple{…}` (named fields). Integers are U256 with checked arithmetic (`+ - * /`, `/` floors); a negative intermediate is a typed error, never a wrap. No floats anywhere (`E0104`).

**Coercions** (the only implicit ones): an `asset` where an `address` is expected gives its token address (a native asset is `E3101`); an `address` where an `asset` is expected means the ERC-20 at that address on `self.chain`; a `contract` or `deployment` reference gives its address on `self.chain`; a decimal string gives a `uint`; an `address` used as a map key is its checksummed text.

**Yield asset forms.** `yields_discovered.asset` must be one of four forms, which the compiler turns into receipt-rule data (anything else is `E3107`): `log.<field>`; `log.emitter` (the emitting token contract is the asset, for ERC-20 `Transfer`-based yields); `native_if(log.<field> == <map read>[log.origin], log.<field>)` (wrapped-native token booked as the native asset); `<map read>[join_key(log.origin, log.<field>)].<field>` (a token looked up from an observed table, e.g. incentive programs).

**Yields that depend on bind-stage values.** A `yields` amount that uses `quote` or `vars` is unknown before binding; it is known after binding and cannot be consumed in the same round.

**Operators:** `+ - * /`, comparisons, `&&`, `||`, `!`, `cond ? a : b`, list and map `for` comprehensions (at most 256 elements, `E2112`), index, projection.

**Builtins** (recipe; the stage-0 strategy builtins are unchanged except the three compound builtins deleted in DS-4):

| Builtin | Signature | Notes |
|---|---|---|
| `min`, `max` | `(uint, uint) -> uint` | |
| `mul_div`, `mul_div_up` | `(uint, uint, uint) -> uint` | kernel `checked_mul_div_u256` |
| `apply_bps` | `(uint, bps) -> uint` | floor |
| `sum`, `len` | `(list<uint>) -> uint`, `(list or map) -> uint` | |
| `keys`, `values`, `contains` | maps and lists | deterministic order: ascending key |
| `range` | `(uint) -> list<uint>` | at most 256 |
| `zero_address`, `bytes32_zero`, `max_uint256` | `() -> …` | |
| `bytes` | `(string hex) -> bytes` | `bytes("")` is empty |
| `merge`, `flatten`, `concat` | `(list<map>) -> map`, `(list<list>) -> list`, `(list, list) -> list` | `merge` rejects duplicate keys |
| `get` | `(map, key, default) -> value` | the default when the key is absent |
| `join_key` | `(any, any) -> string` | canonical text of both parts joined by `/` (address checksummed, uint decimal); builds fan-out keys |
| `term_weeks` | `(term, uint max_weeks) -> uint` | `max` → `max_weeks`; a number of weeks → `min(n, max_weeks)`; `permanent` → 0 |
| `sort_by` | `(list<tuple>, string field) -> list` | ascending by the field (address or uint); stable |
| `same_set` | `(list<address>, list<address>) -> bool` | equal as sets |
| `uint` | `(string) -> uint` | parses the canonical decimal text of a `for_each` key; anything else is a typed error |
| `weights_to_amounts` | `(uint total, list<tuple{key, share}>, uint max_items) -> map<address, uint>` | `split_exact_u128` + `check_exact_allocation`; a share that floors to zero is an error (`E5047`) |
| `weights_observed` | `(map<address,uint> entries, uint total, uint unassigned, map<address,uint> foreign) -> weights_state` | constructor for a `weights` attribute's observed value |
| `week_floor` | `(uint t) -> uint` | `hpm_kernel::archetype::week_floor`, week = 604800 |
| `ve_extension_weeks` | `(uint now, uint deadline, uint max_term_secs) -> uint` | largest week count valid for every inclusion time in `[now, deadline]` (DD-29) |
| `ve_end_for_weeks` | `(uint t, uint weeks) -> uint` | `week_floor(t + weeks·604800)` |
| `min_out` | `(uint) -> uint` | floor of `x·(10000 − max_slippage_bps)/10000` with the plan mandate (DD-50) |
| `max_in` | `(uint) -> uint` | ceiling of `x·(10000 + max_slippage_bps)/10000` with the plan mandate (allowance caps, DD-42) |
| `native_if` | `(bool, address) -> asset` | the chain's native asset when true, else the ERC-20 |
| `erc721_minted` | `(contract or deployment) -> uint` | `binds` only: the id of `Transfer(0, self.account, id)` from that emitter; exactly one such log or the receipt is rejected |

#### Stages and Static Checking

- The recipe IR is typed at compile time against the ABIs (`AbiShape` keeps component names; §5.1 "ABI shapes"). Unknown projection `E3100`, argument mismatch `E3101`, unknown event or field `E3103`, unknown `arg()` path `E3105`, generic type error `E3107`.
- Stage order inside a resource: observe reads form a DAG (`E4103` on a cycle); `present`, `state`, `drift`, `import` and `valuation` see only reads. `pin` and `target` of a read see only earlier reads. Actions see reads, then `quote`s (executed at the same pinned block after the diff), then `vars`, then calls.
- Every `for_each` over a schema attribute is bounded by its `max_items`; over a read result it is bounded at 256 at run time (`E2112`).
- **Address provenance** (DD-44): the type checker tags every `address` value with where it came from: `self.account`, a `contract`/`deployment` reference, a read of a pinned contract (including an `attested_by` target), `zero_address()`, or a literal. Every address-typed argument of a `call` must be the holder, a pinned contract, a pinned read, `zero_address()`, or the `address` of a `bound "recipient"` on that call; anything else, including a literal, is `E3108`.
- `for_each` keys are strings: a map keeps its keys; a list of scalars is keyed by each element's canonical text (checksummed address, decimal uint); a `weights` attribute is keyed by its schema `key` field; a list of other values is `E2103`. Duplicate keys are `E2103`. The result of a `for_each` read is a map with the same keys.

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

#### Requirement: `HCL-007` Desired-State Strategies Declare No Transitions (`INV-DS-01`)
A schema-2.0.0 strategy SHALL contain no action verb, `call`, `use` or `template`; the compiler SHALL reject each with `E1200` and continue collecting diagnostics.

##### Scenario: Swap verb in a desired-state strategy
- **GIVEN** a file with `workspace { schema_version = "2.0.0" }` and a `swap "s"` block
- **WHEN** `hpm check` runs
- **THEN** compilation exits with code `1` and reports `E1200` on the span of the `swap "s"` block
- **AND** diagnostics for other blocks in the same file are still reported.

#### Requirement: `HCL-008` Single Attribute Ownership
An attribute whose resource schema role is `policy` SHALL NOT be written in the strategy (`E1204`); an attribute whose role is `target` SHALL be owned by its literal, and no policy SHALL write it.

##### Scenario: Literal on a policy-owned attribute
- **GIVEN** a schema-2.0.0 `position` whose resource schema declares an attribute with `role = "policy"`, and the strategy assigns that attribute a literal
- **WHEN** `hpm check` runs
- **THEN** compilation fails with `E1204` on the attribute's span.

#### Requirement: `HCL-009` Pinned Dynamic Call Targets
A provider `read`, `quote`, `call` or `verify` whose namespace is an `interface` SHALL declare `target` and `pin` (`E3102`); the pin SHALL be checked at the pinned block by observation and again in simulation (`E6101`). A `clone_of(c)` pin SHALL read the target's and `c`'s code at the same pinned block, and SHALL fail when `c` fails its own manifest pin.

##### Scenario: Interface call without a pin
- **GIVEN** a provider read `erc4626::totalAssets()` whose namespace is an `interface`, with `target = read.vault` and no `pin`
- **WHEN** `hpm check` compiles the provider module
- **THEN** compilation fails with `E3102` on the read's span.

##### Scenario: Gauge code differs at the pinned block
- **GIVEN** a read whose target is pinned with `clone_of(contract.gauge_impl)` and the observed target is not an EIP-1167 clone of that implementation at the pinned block
- **WHEN** `hpm plan` observes the resource
- **THEN** the resource is blocked with `E6101` and no executable touches it.

##### Scenario: Clone of an implementation that fails its pin
- **GIVEN** a read pinned with `clone_of(contract.cl_pool_impl)` whose target is exactly the EIP-1167 clone of that implementation, while the code at `cl_pool_impl` differs from its manifest pin at the pinned block
- **WHEN** `hpm plan` observes the resource
- **THEN** the pin fails and the values that depend on the read are unavailable with `E6101`.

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

**Decision**: **Adopt Option A (Typed Pure Expression Subset)** for all executable plans. `rhai`'s `Dynamic` uses `Box<Box<dyn Variant>>` internally and cannot provide static 256-bit unit safety or formal proofs; `rhai` is permanently banned from all core/runtime crates in root `deny.toml` (consistent with `ADR-012`). If users ever wish to run optional Rhai helper scripts for off-path scaffolding, such tooling MUST run strictly as a separate bounded external process receiving immutable DTOs, and its emitted `.hcl`/JSON output MUST pass through the normal typed `hpm-hcl` compiler before planning.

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

> **Schema 2.0.0:** provider recipes run in three sans-IO sessions (observe, resolve, bind) at one pinned block per chain. Values from receipts (`binds`, `yields_discovered`) are `AfterReceipt`; an intent that needs one is placed in the next round and is not approved in this plan (design DD-07).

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

> **Schema 1.x only.** In schema `2.0.0` action names are provider-only and form a closed set: `create`, `increase`, `decrease`, `update "<attr>"`, `harvest`, `destroy`, plus swaps through provider `venue`s (§2.1b). Strategies cannot name them (`E1200`). `HCL-005` (borrow authority) carries over when DS-5 adds debt to the provider grammar.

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

> **Schema 1.x example.** Parent and child positions in schema `2.0.0` arrive with DS-5 (build parent first, unwind child first); until then a v2 strategy composes independent resources funded from inventory.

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

**Schema dispatch (ADR-028).** After passes 1 and 2, `compile_any` reads `workspace.schema_version` and branches: any `1.x` gives `CompiledFile::V1(CompiledProgram)` through passes 3 to 6 above, unchanged; `"2.0.0"` gives `CompiledFile::V2(CompiledStrategy { desired: DesiredState, providers: ProviderLibrary, program_digest })` through the v2 pass list in `crates/hpm-hcl/src/v2/mod.rs`, with provider bodies compiled to the typed recipe IR in `crates/hpm-hcl/src/recipe/`. The CLI and API dispatch on `CompiledFile`.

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
| `E1001`–`E1999` | Schema | `E1001` unknown block, `E1002` unknown attribute, `E1003` missing attribute, `E1004` conflicting contract mode, `E1104` string `call` attribute; schema 2.0.0: `E1200`–`E1213` (removed constructs, schema mismatch, attribute ownership, resource attributes, account kinds, label counts, namespaces, reserved features, missing `reversibility`) |
| `E2001`–`E2999` | Resolution & Templates | `E2001` duplicate decl, `E2002` unresolved name, `E2003` dependency/position cycle, `W2005`/`E2006` unbound input, `E2011` module SHA-256 mismatch, `E2012` expansion limit; schema 2.0.0: `E2100`–`E2112` (resource types, module exports, account and recipient refs, `for_each`, namespaces, module version vs manifest, chain availability, recipe roots, bound resource without `discover`, recipe collection bound) |
| `E3001`–`E3999` | Types, ABI & Contracts | `E3001` invalid ABI JSON, `E3002` unknown function, `E3004` ABI type mismatch, `E3006` non-view in `read`, `E3013` EIP-55 checksum mismatch, `E3020` asset mismatch, `E3023` incompatible receipt standard (ERC-721 vs ERC-20), `E3031` runtime bytecode mismatch, `E3032` proxy/Diamond/Unitroller impl codehash mismatch, `E3033` CREATE2 metamorphic/SELFDESTRUCT bytecode rejected, `E3034` unexpected EIP-7702 delegated EOA; schema 2.0.0: `E3100`–`E3108` (projections, recipe argument and type errors, unpinned dynamic target, events, non-view reads, bound argument paths, ABI not in the manifest, address argument of unproven provenance) |
| `E4001`–`E4999` | Stage & Effects | `E4002` host math on `Transaction` value, `E4003` `Snapshot` read depends on `Transaction`, `E4005` `Transaction` binding unsupported by backend, `E4020` forbidden effect, `E4021` external quote requires explicit CLI opt-in; schema 2.0.0: `E4100`–`E4103` (recipe stage violations, read cycles) |
| `E5001`–`E5999` | Risk Mandate & Policy | `E5001` invalid health band, `E5002` borrow forbidden, `E5005` raw calldata disallowed by mandate, `E5010` scam/drain bps breach; schema 2.0.0: `E5030`–`E5050` (distribution legs, recipients, outflow caps, weights, zero-amount shares, a policy no position attaches, zero-length cap periods, one risk mandate per strategy); `E5020`–`W5027` are reserved by SPEC-12 and only `E5023` is implemented |
| `E6001`–`E6999` | Offchain Runtime & Routing | `E6001` observation unavailable/stale, `E6002` eRPC timeout, `E6010` convex router infeasible, `E6020` bridge route unavailable; schema 2.0.0: `E6100`–`E6108`, `W6109`–`W6111`, `E6112`, `E6113`, `W6114` (observation consistency, code pins, bound resources, preconditions, import, inventory, outstanding transactions, prices, deferrals, unfed destinations, dust, 128-bit range, NFT operators, released earmarks) |
| `E7001`–`E7999` | Simulation & Fork Proofs | `E7001` REVM revert, `E7002` `MissingWitness`, `E7003` simulation certificate expired/invalidated, `E7004` base-value drain anomaly; schema 2.0.0: `E7100`–`E7107` (unenforceable bound, unenforced credit, prefix mandate, chain rules or upgrade window, read-back, proceeds, Safe configuration, EIP-7702 delegation) |
| `E8001`–`E8999` | I/O, CLI & Execution | `E8001` file not found, `E8003` invalid UTF-8, `E8010` async boundary approval rejected/expired, `E8020` nonce lease conflict; schema 2.0.0: `E8100`–`E8109` (approval mismatch, expiry, gate failure, order, fee and gas ceilings, store version, Safe signatures, outstanding Safe nonce, new recipient not accepted, irreversible effect not accepted) |

#### 8.3.1 Schema 2.0.0 Codes (append-only)

The codes below are added append-only to `crates/hpm-domain/src/diag.rs`; no existing code is renumbered. Section numbers (`§`) and decision ids (`DD-nn`) in this subsection refer to the change design [`openspec/changes/declarative-desired-state/design.md`](../../openspec/changes/declarative-desired-state/design.md), from which the text is taken verbatim.

| Code | Summary |
|---|---|
| `E1200` | Action verb, `call`, `use` or `template` in a desired-state strategy. |
| `E1201` | Block not allowed in a desired-state strategy. |
| `E1202` | Attribute removed in schema 2.0.0. |
| `E1203` | Schema version does not match the constructs used. |
| `E1204` | Attribute is owned by both a literal and a policy. |
| `E1205` | Unknown attribute for this resource type. |
| `E1206` | Missing required resource attribute. |
| `E1207` | `initial` is not accepted by this resource or is invalid. |
| `E1208` | Unsupported account kind or invalid account layering. |
| `E1209` | Wrong number of block labels. |
| `E1210` | Call with more than one namespace segment. |
| `E1211` | Provider block outside a protocol module. |
| `E1212` | Reserved feature not supported in this release. |
| `E1213` | Provider action does not declare `reversibility`. |
| `E2100` | Unknown resource type. |
| `E2101` | Unknown module export. |
| `E2102` | Unresolved account or recipient reference. |
| `E2103` | Invalid `for_each`. |
| `E2104` | Unknown instance key. |
| `E2105` | Duplicate namespace in a module. |
| `E2106` | Module version differs from the manifest. |
| `E2107` | Resource type not available on this chain. |
| `E2108` | No pinned contract for this chain. |
| `E2109` | Account does not operate on this chain. |
| `E2110` | Unknown recipe root or field. |
| `E2111` | Bound resource can be created but declares no `discover` expression. |
| `E2112` | Recipe collection exceeds 256 elements (comprehension, or `for_each` over a read result). |
| `E3100` | Unknown projection field. |
| `E3101` | Recipe call argument type mismatch. |
| `E3102` | Dynamic call target without a pin. |
| `E3103` | Unknown event or event field. |
| `E3104` | Non-view function used as a read without `static = true`. |
| `E3105` | Bound refers to an unknown argument. |
| `E3106` | Interface ABI not listed in the contracts manifest. |
| `E3107` | Type error in a recipe expression or attribute value. |
| `E3108` | Address argument whose origin is not the holder, a pinned contract, a pinned read or a declared recipient. |
| `E4100` | Observe expression uses a plan-stage value. |
| `E4101` | Plan variable not available for this action kind. |
| `E4102` | `log` or receipt expression outside its block. |
| `E4103` | Read dependency cycle. |
| `E5023` | Policy source's chain or protocol is outside the policy mandate's chains or protocols (SPEC-12's reserved meaning). |
| `E5030` | Distribute shares must be positive and sum to 10000. |
| `E5031` | Recipient is not listed in the risk mandate. |
| `E5032` | Policy source cannot be harvested. |
| `E5033` | Destination cannot absorb proceeds. |
| `E5034` | `by_origin` needs a position set whose resources each absorb one asset. |
| `E5035` | Recipient has no outflow cap. |
| `E5036` | Invalid `as` asset, or a `hold` or recipient leg without `as`. |
| `E5037` | Duplicate distribute destination. |
| `E5038` | Invalid policy version or compound attachment. |
| `E5040` | Weights must sum to 10000. |
| `E5041` | Too many weight entries. |
| `E5042` | Duplicate weight key. |
| `E5043` | Zero share in weights. |
| `E5044` | Explicit weight names a position outside the set. |
| `E5047` | A share rounds to a zero amount. |
| `W5048` | Compound policy has no sources; it harvests nothing. |
| `E5049` | An outflow cap's period must be at least one second. |
| `E5050` | A desired-state strategy must declare exactly one risk mandate. |
| `E6100` | Observation is not consistent with the pinned block (INV-DS-03). |
| `E6101` | Code pin failed for a dynamic target. |
| `E6102` | Bound resource is absent or no longer owned. |
| `E6103` | Precondition failed (reason given). |
| `E6104` | Pre-existing position must be imported first. |
| `E6105` | Inventory is overcommitted. |
| `E6106` | Outstanding transaction blocks planning. |
| `E6107` | Reference price unavailable. |
| `E6108` | Import refused (reason given). |
| `W6109` | Step deferred by a time gate (earliest time given). |
| `W6110` | Destination receives no revenue this round. |
| `W6111` | Bucket below its economic minimum carries over. |
| `E6112` | Amount exceeds the 128-bit planning range. |
| `E6113` | An approved address or operator can move or claim this NFT. |
| `W6114` | Earmarks released to free inventory (policy removed, or a source removed or detached). |
| `E7100` | Mandatory bound has no inclusion-time enforcement; step refused. |
| `E7101` | Unenforced credit spent in the same round. |
| `E7102` | Mandate broken at a prefix of a non-atomic sequence. |
| `E7103` | Chain rules unsupported or approval window crosses a scheduled upgrade. |
| `E7104` | Read-back after apply does not match the intent. |
| `E7105` | Proceeds do not reconcile or pay someone other than the holder. |
| `E7106` | Safe configuration changed since the plan. |
| `E7107` | Account is EIP-7702-delegated to a delegate that is not pinned. |
| `E8100` | Approval does not match the plan. |
| `E8101` | Approval expired. |
| `E8102` | Gate failed for an executable. |
| `E8103` | Executable out of order or predecessor not confirmed. |
| `E8104` | Fee or gas above the approved ceiling. |
| `E8105` | State store version mismatch. |
| `E8106` | Safe signatures insufficient or invalid. |
| `E8107` | Outstanding Safe transaction at this nonce. |
| `E8108` | Transfer to a recipient never paid before was not accepted. |
| `E8109` | Irreversible effect was not accepted. |

SPEC-12's reserved `E5020` to `E5026` and `W5027` keep their meaning; only `E5023` is implemented in this change. Revision 5 changed the summaries of `E3107`, `E5023`, `E5032`, `E5038` and `W6114` and added the warning `W5048` (§1.5): a policy *source* is a position whose `compound` block attaches the policy, `E5038`'s "position in two policies" became "a second `compound` block in one position", `E3107` also covers an attribute value such as a weights key that names an object of another kind, and `W6114` also covers a detached source; no code was removed or renumbered. Revision 5.1 registers PR-12's `E5049` (a zero-length cap period, as built), adds `E5050` (one risk mandate per strategy, DD-50), widens `E5034`'s summary to pair targets and `E5036`'s to a recipient leg without `as`; again no code was removed or renumbered.

**Compile-time checks of schema 2.0.0** (each runs in `hpm check` without I/O):

| Check | Code |
|---|---|
| Action verb, `call`, `use` or `template` in a schema-2.0.0 strategy (INV-DS-01) | `E1200` |
| Block not allowed in a schema-2.0.0 strategy (DD-22) | `E1201` |
| Removed attribute (`owner`, `default_backend`, `async_strategy`, `allow_raw_calldata`) | `E1202` |
| Schema version and constructs disagree | `E1203` |
| Attribute owned by a literal and a policy (a `role = "policy"` attribute written in the file) | `E1204` |
| Unknown or missing resource attribute; bad `initial` | `E1205`, `E1206`, `E1207` |
| Unsupported account kind, Safe without an EOA submitter, positions on more than one holder (DD-41) | `E1208` |
| A Safe holder's positions on more than one chain | `E2109` |
| Recipient address not EIP-55 checksummed | `E3013` (existing code) |
| Bound resource with a `create` action and no `observe.discover` | `E2111` |
| Call argument address of unproven provenance | `E3108` |
| Provider action without `reversibility` | `E1213` |
| Distribute shares do not sum to 10000, or a zero share | `E5030` |
| Recipient not listed in the mandate | `E5031` |
| Recipient leg without `as`; `hold` without `as`; `as` not on a source's chain | `E5036` |
| Recipient leg whose `as` asset has no `outflow_cap` of that recipient in the plan mandate | `E5035` |
| No `risk_mandate` block, or more than one, in a strategy (DD-50) | `E5050` |
| Two outflow caps for one recipient and asset; two recipient names for one (chain, address) in a mandate (DD-27) | `E2001` (existing code) |
| Outflow cap with a zero period | `E5049` |
| Outflow cap asset off the recipient's chain | `E3020` (existing code) |
| Outflow cap on a native asset; a recipient leg whose `as` is native (DD-27) | `E1212` (existing code) |
| `by_origin` on a single position, or over a set with a member that absorbs no asset or a pair (`funding = clmm_pair`) | `E5034` |
| Weights do not sum to 10000 | `E5040` |
| More weight entries than the schema's `max_items` (20 for `aero.stake`) | `E5041` |
| Duplicate weight key (the same pool twice) | `E5042` |
| Zero share in a weight map | `E5043` |
| Resource not available on the position's chain (an `aero.stake` outside Base) | `E2107` |
| Policy source outside the policy mandate's chains or protocols, at the source's `compound` block (related span: the policy's `risk_mandate`) | `E5023` |
| Policy source whose resource has no `harvest` action | `E5032` |
| Policy destination other than `"source"` (position, set member, recipient) not on a source's chain; a source without `increase` or `absorbs` under a `"source"` leg or `unmatched = "source"`; each at the source's `compound` block | `E5033` |
| Second `compound` block in a position; a `compound` block with neither or both forms (`policy` beside any of `version`, `risk_mandate`, `trigger`, `distribute`); a `policy` value that is not a `policy.<label>` reference or names a policy of another kind; a policy `version` that is not SemVer | `E5038` |
| Policy block without `version`, `risk_mandate` or `trigger`; inline `compound` body without `risk_mandate` or `trigger` | `E1003` (existing code) |
| Unknown `policy.<label>`; a policy label that is not an identifier; `each` inside a `compound` block | `E2002` (existing code) |
| Two policies with one label, of any kinds | `E2001` (existing code) |
| Weights key, or `object` attribute, naming an object of another kind or module | `E3107` |
| Policy that no position attaches | `W5048` (warning) |
| Module version differs from the manifest | `E2106` |

**Messages** (revision 5). `E5038` names its case: `policy = "revenue"` gets a machine-applicable fix-it to `policy.revenue`; both forms: "a `compound` block takes `policy = policy.<label>` or a policy body, not both"; neither: "a `compound` block needs `policy = policy.<label>` or a policy body"; a second block: a related span at the first; a bad version: "`version` must be SemVer". A policy label that is not an identifier: "policy label must match `[A-Za-z_][A-Za-z0-9_]*` so `policy.<label>` can name it". `each` inside `compound`: "`each` is not in scope inside `compound`: one block gives one policy for all instances". A revision-4 `scope` block (`E1001`) has the help "a policy lists no sources; add `compound { policy = policy.<label> }` to each position". A wrong-kind key (`E3107`) names the expected kind: "`allocation` key must be an `aero.pool` object or an address; `makina.machine.ynvdac` is a `machine`". *(Revision 5.1.)* `E5050` says "a strategy declares exactly one `risk_mandate`; every policy names it", with a related span at every block it found, or "no `risk_mandate` declared"; `E1212` on a cap or `as` says "native payouts are reserved: no pinned native-transfer history"; `E5034` on a pair member names it: "`by_origin` member `position.lp` absorbs a pair; by-origin matching needs one asset per member".

**Not compile-time:** "the pool has no gauge" needs a pinned read (`targetToGauge(pool) == 0`), so it is a plan-time precondition failure (`E6103`, reason names the pool) that blocks that position's allocation and every action whose `followed_by` would re-apply it (§3.3); `hpm check` does no I/O. A share that rounds to zero amount is also plan-time (`E5047`).

### 8.4 Canonical Content Hashing (`ProgramId` vs. `ExecutionId`)

HPM enforces a strict separation between compile-time program identity and execution-time approval identity:

- **`ProgramId`** (`BLAKE3` keyed digest, `context = "hpm.dev/v1/compiled-program"`): covers `schema_version`, `language_version`, canonicalized IR node Merkle hashes (preserving semantic operation ordering on writes/side effects while excluding cosmetic whitespace, comments, and `SourceSpan`), pinned `TemplateRef` SHA-256 digests, `ContractSource` ABI/codehash digests, and `RiskMandate` canonical hash.
- **`ExecutionId`** (`BLAKE3` keyed digest, `context = "hpm.dev/v1/execution-artifact"`): produced by `hpm-lowering` **BEFORE** REVM simulation and user approval; binds `ProgramId`, exact lowered calldata bytes, target address, native `value`, `sender`, `executor`, `chain_id`, `nonce`, gas/fee limits, `BlockRef`, verified proxy implementation codehashes, policy proof (Makina Merkle proof), and expiration timestamp. Any post-approval mutation invalidates `ExecutionId` and blocks `hpm-exec` broadcast (GPT-6.2-sol Failure Case #1).
- **Schema 2.0.0 identities ([ADR-029](../adr/029-accounts-enforcement-approval-and-state.md) §6):** `program_digest = H("hpm.dev/v2/program", desired digest, provider digest)`; `IntentId` commits what the plan does and excludes blocks, gas, fees and calldata; `ExecutableId` commits exact bytes, nonce, plan block, bounds with their enforcement modes and code pins, and excludes fees and gas limit (*owner-confirmed 2026-11-30*, design DD-05); the plan approval digest commits the intent id, the executable ids in order, fee and gas ceilings and expiry. `ExecutionId` remains the identity of schema-1.x bundles until DS-6.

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
- Exit `2`–`6` (used by `plan`/`simulate`/`execute` per `SPEC-09 §3.1`): `2` (`EXIT_POLICY_OR_RISK_BLOCK`, `E5xxx`), `3` (`EXIT_SIMULATION_REVERT`, `E7xxx`), `4` (`EXIT_USER_ABORTED`), `5` (`EXIT_RPC_OR_INDEX_ERROR`, `E6xxx`), `6` (`EXIT_EXECUTION_PARTIAL` paused at `AsyncBoundary` (schema 1.x), or `hpm apply` paused; resume with `hpm apply`).
- Exit `7` (`EXIT_USAGE_ERROR`): Invalid CLI flags, missing/unreadable input file, invalid UTF-8 (`E8003`), or usage error (`E8xxx`).
- Exit `8` (`EXIT_PLAN_HAS_CHANGES`): only with `hpm plan --detailed-exitcode`, when the plan contains changes.
