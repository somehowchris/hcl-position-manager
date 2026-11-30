# SPEC-05: DeFi Protocols, Adapter Archetypes & Content-Addressed Contract Registry

- **Status:** Implemented & Verified (`ADR-025` Declarative `.hcl` Protocol Modules); **amended 2026-11-30 by [ADR-028](../adr/028-declarative-desired-state-model.md)** (provider resources, §3.4 and §3.5; aero.xyz, §4.2a) and [ADR-029](../adr/029-accounts-enforcement-approval-and-state.md) (Safe and guard pins)
- **Schema Version:** `1.0.0`
- **Owned Crates:** `crates/hpm-registry`, `crates/hpm-protocols`
- **Owned Artifacts:** [`contracts/manifest.toml`](../../contracts/manifest.toml), [`contracts/manifest.json`](../../contracts/manifest.json), [`contracts/abis/`](../../contracts/abis/), [`contracts/interfaces/IHpmCoreInterfaces.sol`](../../contracts/interfaces/IHpmCoreInterfaces.sol), [`protocols/manifest.toml`](../../protocols/manifest.toml), [`protocols/catalog.hcl`](../../protocols/catalog.hcl), [`protocols/`](../../protocols/)
- **Upstream Dependencies:** `crates/hpm-domain`, `crates/hpm-kernel`, `crates/hpm-pool-state`, `crates/hpm-hcl` (with `crates/hpm-protocols` depending on `hpm-hcl`, `hpm-registry`, `hpm-pool-state`, `hpm-kernel`, `hpm-domain` per canonical cycle-free crate DAG — zero dependency on `hpm-execution-ir` or `hpm-rpc`)
- **Cross-Spec Interfaces:** `01-hcl-language.md`, `02-flow-graph-and-execution.md`, `03-revm-and-fork-verification.md`, `04-position-accounting.md`, `06-convex-routing-and-indexing.md`, `07-cross-chain-bridging.md`, `08-erpc-and-data-layer.md`

---

## 1. Architectural Guarantees & Design Invariants

1. **Strictly RPC-Only Runtime Verification**: At runtime, `hpm-registry` and `hpm-protocols` NEVER call Etherscan, DefiLlama, Subgraph, Dune, CoinGecko, or proprietary vendor APIs. Contract code hashes, proxy implementation slots, token metadata, vault share rates, and protocol positions are verified exclusively via `hpm-rpc` routed through local `erpc`.
2. **Separated Identity Fields (Zero Conflation)**: Every registered contract distinguishes four orthogonal identity commitments:
   - `abi_sha256`: SHA-256 digest of the canonical JSON ABI artifact in `contracts/abis/`.
   - `codehash`: `keccak256` of live onchain runtime bytecode at `address` (`eth_getCode`).
   - `proxy_kind` & `implementation`: Resolved delegation target (`None`, `Eip1967`, `Eip1967Beacon`, `Eip1167Clone`, `Eip2535Diamond`, `CompoundUnitroller`, `CompoundMTokenDelegator`).
   - `implementation_codehash`: `keccak256` of runtime bytecode at `implementation` (or facet map for EIP-2535 diamonds).
   - **Fail-Closed Rule**: A raw bytecode hash pins deployment identity, NEVER ABI semantics; an ABI JSON pins wire signatures, NEVER live bytecode safety. All four fields are verified together before a contract may participate in lowering or execution.
3. **Zero `dyn`, Zero Panics, Clean-Room Licensing**:
   - First-party adapter dispatch uses a closed Rust `ProtocolAdapter` enum (zero `Box<dyn Trait>`, zero `Any`, avoiding dynamic-dispatch adapter tables and N+1 SQLite query anti-patterns). **Frozen by ADR-028:** no new variants; the schema-2.0.0 path derives transitions from provider recipes, never from Rust adapters; protocol-named variants are removed in DS-6.
   - Every numeric conversion uses checked `U256`/`I256` and `hpm-kernel` verified `mul_div`.
   - Makina interoperability follows `ADR-017`: zero BUSL-1.1 source code is vendored; only verified onchain ABIs, public selector/leaf specifications, and clean-room Rust encoders validated against live deployed contracts are used.
4. **Economic Unit Type Safety (Failure Case #4)**: Every adapter binds `Quantity<AssetId>` semantics — never untyped `uint256`. Native ETH (`AssetId::Native`), Mainnet WETH, Base WETH, ERC-4626 vault shares, ERC-721 concentrated-liquidity NFTs (UniV3/Aerodrome Slipstream/Velodrome Slipstream), Pendle PT/YT/SY, and debt tokens are distinct types that cannot silently substitute across chains or standards.
5. **Declarative Terraform-Style `.hcl` Protocol Modules & Rust Primitive Boundary (`ADR-025`)**: Protocols MUST NOT require hardcoded per-protocol Rust action-builder boilerplate. Protocol metadata, contract bindings, discovery declarations, and reusable action templates live as content-addressed, loosely-coupled, dependency-based `.hcl` modules in [`protocols/`](../../protocols/) (`35` SHA-256-pinned `.hcl` modules covering `58` protocols & `130` verified contract bindings, gated by `cargo run --locked -p xtask -- verify-protocols`), dogfooding our pure typed `hpm-hcl` compiler (zero `rhai` in core) so ANY protocol or user strategy can depend on and `use` other protocol modules — and arbitrary custom protocols require zero Rust code. Rust inside `crates/hpm-protocols` is reserved strictly for genuinely Rust-dependent primitives: exact `U256` curve math kernels (`src/math/*`), Aave/Compound exact integer health-factor formulas, Makina MSB/Merkle preimage math, compiled ABI selectors for RPC decoding (`src/abi.rs`), generalized RPC discovery probes (`src/discovery.rs`), REVM simulation, and cryptography. *Amended by ADR-028:* modules additionally declare executable `resource` types in new `provider.hcl` files (§3.4); action templates and `use` serve schema-1.x strategies only.

---

## 2. Content-Addressed Contract Registry (`crates/hpm-registry`)

### 2.1 Core Types & Resolution Contract

```rust
/// HCL contract reference variants (matching SPEC-01).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractRef {
    /// Named entry in `contracts/manifest.toml`, e.g. `aerodrome_cl_nfpm_base`.
    Id(ContractId),
    /// Inline ABI JSON bytes + explicit (chain_id, address) — requires live codehash pinning.
    AbiJson { chain_id: ChainId, address: Address, abi_json: Bytes },
    /// Raw runtime bytecode hash commitment paired with an explicit verified ABI ref.
    BytecodeHash { chain_id: ChainId, address: Address, codehash: B256, abi_id: AbiId },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyKind {
    None,
    Eip1967,
    Eip1967Beacon,
    Eip1167Clone,
    Eip2535Diamond,
    CompoundUnitroller,
    CompoundMTokenDelegator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutableProxyPolicy {
    /// Default for automated & institutional execution: halt if impl codehash changed
    /// between manifest pin, quote snapshot, or pre-broadcast check (`E3032` / `E3031`).
    PinImplementationStrict,
    /// Explicit user opt-in per contract: allow upgrades if proxy address matches and
    /// new implementation ABI selectors match required call set, with mandatory fresh REVM
    /// simulation and re-approval of the new ExecutionId.
    AllowUpgradedWithReapproval,
}

#[derive(Debug, Clone)]
pub struct VerifiedContract {
    pub id: ContractId,
    pub protocol: ProtocolId,
    pub version: SmallStr,
    pub tier: u8,
    pub archetype: ProtocolArchetype,
    pub chain_id: ChainId,
    pub address: Address,
    pub abi_sha256: B256,
    pub codehash: B256,
    pub proxy_kind: ProxyKind,
    pub implementation: Option<Address>,
    pub implementation_codehash: Option<B256>,
    pub verified_at_block: u64,
    pub abi: alloy_json_abi::JsonAbi,
}
```

### 2.2 Registry Verification Lifecycle

1. **Development-Time Population (`contracts/`)**:
   - Compiler-verified ABIs are acquired from Sourcify v2 (`exact_match` / `match` / assembled EIP-2535 facets) or canonical EIP standards (`ERC20`, `ERC4626`, `ERC721`, `Multicall3`, `WETH9`).
   - Every deployment address is checksummed (EIP-55) and verified live via `cast codehash` over PublicNode RPCs, with proxy storage slots (`0x360894a1...`, `0xa3f0ad74...`, EIP-1167 bytecode extraction, `comptrollerImplementation()`, `implementation()`) resolved onchain.
   - `contracts/manifest.toml` and `contracts/manifest.json` store identical entries (`schema_version = "1.0.0"`, `118` live-verified contracts across Chains `1`, `8453`, `10`, `42161` and `80` verified ABI JSON files with 100% SHA-256 parity).
2. **Compile-Time Materialization (`hpm check`)**:
   - Pure compiler loads ONLY local materialized `contracts/manifest.toml` + `contracts/abis/*` (zero network calls during pure compilation).
   - Verifies SHA-256 of every referenced ABI file on disk before resolving function overloads, canonical signatures, tuple shapes, and return types.
3. **Snapshot-Pinned Runtime Verification (`hpm plan` / `hpm simulate` / `hpm execute`)**:
   - Against the pinned `SnapshotId` block hash (EIP-1898), `hpm-rpc` batches `eth_getCode` and proxy slot reads (`eth_getStorageAt` / `Multicall3`) for every target contract in the execution plan.
   - Computes `keccak256(code)` and compares against `manifest.codehash` and `manifest.implementation_codehash`.
   - **Proxy Upgrade Drift Guard (Failure Case #2)**: If an immutable proxy address silently changes its implementation slot between manifest lock, quote snapshot, and pre-submission verification, `hpm-registry` emits diagnostic `E3032` (proxy implementation codehash mismatch; `E3031` for direct runtime bytecode mismatch) and aborts signing unless explicitly re-verified and re-approved under `MutableProxyPolicy::AllowUpgradedWithReapproval`.

---

## 3. Protocol Archetypes, Provider Resources & Static Enum Dispatch (`crates/hpm-protocols`)

### 3.1 Adapter Archetype Taxonomy

> **Location and additions (ADR-028, ADR-029).** The enum lives in `crates/hpm-domain/src/ids.rs`. DS-0 adds `PostConditionGuard`, `DeterministicDeployer`, `VoteEscrowStake`, `CommandRouter`, `SmartAccount`, `SmartAccountFactory`, `MultiSendCallOnly`, `Eip7702Delegate` (no entry in this change) and `BasePredeploy`; `ProxyKind` gains `SafeProxy` (singleton at slot 0) and `NativePrecompile` (code `0xef`). Contract entries gain an optional `first_block` (start of the ERC-721 operator scan), an optional CREATE2 `deployment` record and `status = "deployed" | "predicted"` (a predicted entry fails closed until verified live).

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolArchetype {
    WrappedNative,          // WETH9 wrap/unwrap
    Erc4626Vault,           // MetaMorpho, sUSDS, sUSDe, Yearn v3, Fluid fTokens, Spark sDAI
    AutoCompounderVault,    // Beefy VaultV7 (getPricePerFullShare share accounting)
    CowcentratedClmVault,   // BeefyCLM (dual-asset deposit -> fungible shares wrapping CLMM)
    ConstantProductAmm,     // Uniswap v2, SushiSwap v2, PancakeSwap v2
    SolidlyAmm,             // Aerodrome v2, Velodrome v2 (volatile xy=k + stable xy(x^2+y^2))
    ClmmV3,                 // Uniswap v3, PancakeSwap v3, SushiSwap v3 (ERC-721 NFT positions)
    ClmmSolidly,            // Aerodrome Slipstream, Velodrome Slipstream (NFT + Gauge staking)
    SingletonHookAmm,       // Uniswap v4 (PoolManager flash-accounting + Hook policy)
    StableSwapNg,           // Curve StableSwap-NG, Curve v1/v2 pools
    CryptoSwapAmm,          // Curve TwoCrypto/TriCrypto-NG
    WeightedVaultAmm,       // Balancer v2/v3 Vault (weighted, stable, gyro E-CLP)
    LendingPool,            // Aave v2, Aave v3, SparkLend, Seamless (aToken + variableDebt)
    LendingLiquidityHub,    // Aave v4 Liquidity Hub + Spoke + PositionManager
    CompoundV2Lending,      // Moonwell Base (Comptroller + mTokens + MultiRewardDistributor)
    CompoundV3Comet,        // Compound v3 Comet (single borrowable base + multi-collateral)
    SingletonLending,       // Morpho Blue (isolated MarketParams + id)
    VaultLending,           // Euler v2 (EVK ERC-4626 vaults + EVC batch controller), Silo, Fraxlend
    YieldTokenization,      // Pendle v3/v4 (SY/PT/YT/Market logit AMM), Spectra v2 (IBT/PT/YT + Curve)
    LiquidStakingRestaking, // Lido wstETH, RocketPool rETH, Coinbase cbETH, Ether.fi weETH, Renzo ezETH
    MakinaVaultMachine,     // Makina Machine + Caliber (MakinaVM) + SecurityModule + Periphery
    DexAggregator,          // 1inch v6 Classic Swap (optional CLI-only, always REVM-simulated)
    CrossChainBridge,       // Across v3, CCTP v2, Stargate v2, CCIP, Everclear, Relay, Superchain
    Ve33GaugeVoter,         // Aerodrome/Velodrome Voter, Gauges, Convex, Aura, Curve Gauges
}
```

### 3.2 Closed Static `ProtocolAdapter` Enum (Zero `dyn`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolAdapter {
    // Tier 1 Mandatory Protocols
    Weth,
    AerodromeV2,
    AerodromeSlipstream,
    VelodromeV2,
    VelodromeSlipstream,
    AaveV2,
    AaveV3,
    AaveV4,
    MoonwellCore,
    MoonwellMetaMorpho,
    BeefyV7,
    BeefyClm,
    PendleV4,
    SpectraV2,
    MakinaMachine,
    UniswapV2,
    UniswapV3,
    UniswapV4,
    // Tier 2 & 3 Archetype-Shared Production Adapters
    GenericErc4626(ProtocolId),
    MorphoBlue,
    CurveStableSwapNg,
    CurveCryptoSwap,
    BalancerV2,
    BalancerV3,
    LidoStaking,
    CompoundV3Comet,
    FluidVault,
    EulerV2Evk,
    ConvexStaking,
    AuraStaking,
    SiloIsolated,
    GearboxCreditAccount,
    MaverickV2,
}
```

Every `ProtocolAdapter` variant implements deterministic, zero-allocation methods returning `Result<_, ProtocolError>` (never panicking):
- `build_action(&self, req: &ActionRequest, ctx: &AdapterContext) -> Result<ActionExpansion, ProtocolError>` — emits typed domain `ActionExpansion` templates (abstract call steps, allowance requirements, recipient pins, and slippage/deadline bounds) lowered into `hpm-execution-ir` / executable bytes by `hpm-flow` and `hpm-lowering`.
- `decompose_position(&self, pos: &RawPositionState, snap: &SnapshotHeader) -> Result<PositionDecomposition, ProtocolError>` — decomposes onchain balances/NFTs/shares into `YieldComponentKind` buckets (`Principal`, `NativeYield`, `SwapFees`, `IncentiveEmissions`, `BorrowInterestPaid`, `ProtocolFeesPaid`, `GasFeesPaid`, `PriceMoveAndIl` — aligned 1:1 with `SPEC-04 §2.2`) and unique custody-root claims for `hpm-accounting` (preventing double-counting per Failure Case #9).
- `discover_positions(&self, owner: Address, rpc: &BatchReadPlan) -> Result<DiscoveryProbeSpec, ProtocolError>` — emits batched `Multicall3` probes and bounded log topic filters to discover ANY arbitrary address's current or historical positions via eRPC (zero hardcoding!).

**Status (ADR-028):** frozen. `build_action` is not used by schema-2.0.0 plans. `decompose_position` and `discover_positions` remain for analytics and for `hpm import --discover` candidate listing until DS-6 ports them; discovery only lists candidates, and observation of a managed resource is the provider's `observe` block.

### 3.3 Declarative Terraform-Style `.hcl` Protocol Modules & `ProtocolModuleRegistry` (`ADR-025`)

All protocol definitions and reusable action templates live as first-class, content-addressed `.hcl` modules under [`protocols/`](../../protocols/), dogfooding `hpm-hcl` directly (zero `rhai`, zero dynamic dispatch):

- **Content-Addressed Manifest ([`protocols/manifest.toml`](../../protocols/manifest.toml))**: Pins every `.hcl` file (`35` modules total: `13` reusable archetype modules in `protocols/archetypes/*.hcl`, `21` concrete protocol modules in `protocols/<slug>/protocol.hcl`, and [`protocols/catalog.hcl`](../../protocols/catalog.hcl) covering the full `58`-protocol catalog with `130` verified contract bindings referencing [`contracts/manifest.toml`](../../contracts/manifest.toml)) by `sha256` digest and explicit `depends_on` edges. *Amended by ADR-028:* `aero` (aero.xyz, decision D5) is added; schema-2.0.0 providers are new `protocols/<p>/provider.hcl` files (and `protocols/archetypes/erc4626/provider.hcl`) with `kind = "provider"` entries, and the v1 `protocol.hcl` modules stay byte-identical until DS-6, so no v1 pin changes; `MIN_PROTOCOL_MODULES` stays 21 and counts v1 modules; a module's `version` must equal its manifest entry (`E2106`); `xtask protocols pin [--check]` re-hashes importers in topological order.
- **Transitive Dependency Composition (`hpm-hcl`)**: Any `.hcl` protocol module or user strategy declares `module "<alias>" { source = "protocols/<slug>/protocol.hcl" sha256 = "sha256:..." }` and invokes exported templates via `use "<inst>" { template = "<alias>.<tpl>" params = { ... } }` (schema 1.x only; `use` of templates is `E1200` in a schema-2.0.0 strategy). Multi-layer dependency chains (e.g. `strategy.hcl -> pendle_v4 -> beefy_clm -> aerodrome_cl -> weth`) support deterministic diamond-dependency deduplication, cycle detection (`E2003`), SHA-256 content-pin verification (`E2011`), and `MAX_TEMPLATE_DEPTH = 16` (`E2012`), plus declarative `protocol "<slug>" { ... }` metadata blocks surfaced in `CompiledProgram::protocols`.
- **Zero-Rust Custom Protocols (`ProtocolModuleRegistry` in `crates/hpm-protocols/src/hcl_modules.rs`)**: Loads and SHA-256-verifies workspace modules plus arbitrary user-authored `.hcl` protocol modules without adding any Rust enum variant or hardcoded action builder. Static receipt-standard checks (`E3023` rejecting raw ERC-721 NFTs in fungible slots, `E3020` asset-unit checks) apply uniformly to built-in and custom `.hcl` protocols.
- **Strict Pure-Rust Primitive Boundary**: Rust code inside `crates/hpm-protocols` stays strictly limited to zero-alloc pure-Rust computational primitives (`src/math/*` exact `U256` swap/CLMM/Solidly/Pendle/Balancer/Curve/ERC-4626 kernels & `PoolOverlay`, lending integer health-factor math, Makina MSB-bitmap/Merkle leaf math, `src/abi.rs` compiled ABI selectors, `src/discovery.rs` RPC probe specs, and `src/hcl_modules.rs`).
- **Automated CI Gate (`xtask verify-protocols`)**: `cargo run --locked -p xtask -- verify-protocols` verifies 100% disk/manifest `.hcl` parity (zero unpinned files, zero symlinks), SHA-256 integrity, acyclic module DAG, contract binding parity against `contracts/manifest.toml`, and zero-error `hpm-hcl` compilation across all `35` modules. *Amended by ADR-028:* it also type-checks every provider recipe against its ABIs and reports resource counts and an `executable` column.

### 3.4 Provider Resource Contract (schema 2.0.0, `ADR-028`)

A **provider** is a `protocols/**/provider.hcl` file (or a local provider module) next to the protocol's schema-1.x `protocol.hcl`, which it leaves untouched. It holds the same `protocol` and `contract` pins plus `interface`, `deployment`, `object`, `resource` and `venue` blocks, and imports no other module. The grammar is [SPEC-01](./01-hcl-language.md) §2.1b and the recipe language §2.1c; this section states the contract a provider makes with the engine.

- **Resource attributes.** `identity` (`derived`: keyed by account and contract; `bound`: an on-chain id kept in state), `id_type`, `chains`, `fungible`, `absorbs` (the asset a distribution leg converts into), `destroy` (`action` or `unmanage`, with `unmanage_ends_at` for a resource that cannot be exited early) and `funding`.
- **`schema`.** Typed attributes, each with a role: `identity` (any difference is a replace), `target` (drift outside tolerance and minimum change gives `increase`, `decrease` or `update "<attr>"`) or `policy` (owned by a `policy` block); kinds include quantities in native units with `accrual`, weight maps keyed by a schema field with `max_items`, exact values and terms.
- **`observe`.** Reads executed together at one pinned block per chain, the `present` test, the observed `state` of every target attribute and custom `drift` rules. A bound resource that can be created also declares `discover`: the ids the holder already owns that match its identity (`E2111` if missing), so a lost state store can never lead to a second create.
- **`import`.** `owned` and `refuse` rules evaluated at the pinned block (for example a stake held by a relay is refused).
- **Actions.** A closed set: `create`, `increase`, `decrease`, `update "<attr>"`, `harvest`, `destroy`. Each declares what it consumes and yields; each yield's class (`market`, `protocol_rate` with `rate = "fixed"` for a code-fixed conversion, or discovered through `yields_discovered`) and its on-chain enforcement (`min_out`, `exact_out`, `none`); `approve` entries (ERC-20 amount or ERC-721 id); `bound` blocks naming the argument that enforces them (`by = arg(…)` or `tx_value()`); preconditions and time gates with a plain-sentence reason; completion (`immediate` or `deferred` with a `settle` block); a mandatory `reversibility` expression (`reversible()`, `locked_until(t)`, `permanent()`, `queued_exit(secs)`) that the intent id commits; receipt rules (`binds`, `yields_discovered`); and `verify` read-backs after apply.
- **`estimate` and `valuation`.** Accrued rewards and principal holdings read at the pinned block, the inputs of the threshold policy.
- **Venues.** `venue` blocks declare swaps: the router call as a command batch or one call per leg, the pool kinds (as slugs) each command serves, TWAP reads for reference prices and fee caps. The allow-revert flag is unrepresentable, and the recipient and owner of every command are always the holder.
- **Pins.** Every dynamic call target declares `target` and `pin` (`E3102`), checked at the pinned block and again in simulation (`E6101`):

| Pin | Meaning |
|---|---|
| `manifest(<id>)` | the address and codehash of a `contracts/manifest.toml` entry |
| `clone_of(<impl>)` | the target is an EIP-1167 clone of a pinned implementation (CL pools and gauges); the clone's and the implementation's code are read at the same pinned block, and the implementation must pass its own manifest pin |
| `attested_by(<read>)` | the target equals the value a pinned contract returns for it (a gauge's rewards manager from the factory registry) |
| `precompile("b20")` | Base's B20 precompile class (code `0xef`), with the upgrade-window rule |
| `observed()` | a token address observed at the pinned block (balances only, never a call target that moves value) |

- **ABIs.** Interfaces only for ABIs listed in `contracts/manifest.toml` (`E3106`); ABI files only, never vendored source (`ADR-017`). Every protocol-fact constant in a provider carries a comment naming the fact and its source.

#### Requirement: `PROV-001` Closed Transition Set
A provider SHALL declare only `create`, `increase`, `decrease`, `update "<attr>"`, `harvest`, `destroy` and venue swaps.

##### Scenario: Action outside the closed set
- **GIVEN** a provider resource with `action "rebalance"`
- **WHEN** `hpm check` compiles the provider
- **THEN** compilation fails naming the closed set of action names.

#### Requirement: `PROV-002` Declared Enforcement
Every yield SHALL declare its class and enforcement; every value recipient SHALL be bound by `bound "recipient"`; the engine SHALL refuse a step whose mandatory bound has no enforcement point (`E7100`).

##### Scenario: Claim recipient not bound
- **GIVEN** a `harvest` action whose claim call takes a recipient argument and declares no `bound "recipient"`
- **WHEN** `hpm plan` assigns enforcement modes to the claim
- **THEN** the step is refused with `E7100`, because the recipient of value has no enforcement point.

#### Requirement: `PROV-003` Pinned Dynamic Targets
Every dynamic call target SHALL be pinned and checked at the pinned block and in simulation (`E6101`). A `clone_of` pin SHALL read the implementation's code at the same block as the clone's.

##### Scenario: Gauge is not a clone of the pinned implementation
- **GIVEN** a CL gauge read pinned with `clone_of(contract.cl_gauge_impl)` and an observed gauge whose code is not that clone
- **WHEN** `hpm plan` observes the position
- **THEN** the position is blocked with `E6101` and no executable touches the gauge.

##### Scenario: Matching clone of a drifted implementation
- **GIVEN** a CL pool whose code is exactly the EIP-1167 clone of `cl_pool_impl`, while the code at `cl_pool_impl` differs from its manifest pin
- **WHEN** `hpm plan` observes a stake that allocates to the pool by name
- **THEN** the pin fails with `E6101`, and the stake's allocation, increase, term extension and harvest are blocked together.

#### Requirement: `PROV-004` Blocking Reasons
Every precondition and time gate SHALL carry a plain-sentence reason shown in the plan.

##### Scenario: Vault share cap full
- **GIVEN** a Makina vault whose share cap is reached at the pinned block
- **WHEN** `hpm plan` evaluates a deposit leg into it
- **THEN** that leg is `blocked E6103` with the provider's reason, and the other legs proceed.

### 3.5 Per-Action Enforcement Table

On an EOA each call is its own executable; on a Safe all calls of the round form one batch closed by the guard ([ADR-029](../adr/029-accounts-enforcement-approval-and-state.md) §3). The mandatory-bound matrix behind this table is [SPEC-02](./02-flow-graph-and-execution.md) §3.4. References (§, `DD-nn`) point to the change [design](../../openspec/changes/declarative-desired-state/design.md), from which the table is taken verbatim.

Calls are listed in execution order; on an EOA each call is its own executable, on a Safe all calls of the round form one batch opened by `guard.snapshotBalances` and closed by the guard. "Arg" means `NativeArg`. "EOA sim-gate" means `SimulationGateOnly`: in the Deadline column with reason `NoDeadlineArg` (cancel at expiry), in the Min received column only for a `rate = "fixed"` yield (`ProtocolRateOnEoa`) or a non-token receipt (`NonTokenReceipt` plus `verify`). Every row's harvest and value-moving actions on a bound resource are additionally blocked while an approved address or operator exists (`E6113`, DD-45).

| Provider · action | Calls | Max spent | Min received (class) | Deadline | Recipient | Notes |
|---|---|---|---|---|---|---|
| `aave_v3.supply` · create / increase | `asset.approve(pool, d)`; `pool.supply(asset, d, holder, 0)` | Arg `amount` + exact approval | aToken `d − 2` (protocol_rate, `rate = "fixed"`): EOA sim-gate; Safe guard delta | EOA sim-gate; Safe guard | Arg `onBehalfOf` | `d` = delta or create amount; `reversible()` |
| `aave_v3.supply` · decrease | `pool.withdraw(asset, d, holder)` | aToken `d + 2` (protocol_rate, fixed): EOA sim-gate; Safe guard max-spend | asset `d` (exact by code, fixed): EOA sim-gate; Safe guard delta | as above | Arg `to` | precondition: holder has no debt |
| `aave_v3.supply` · destroy | `pool.withdraw(asset, 2²⁵⁶−1, holder)` | whole aToken balance | asset ≥ observed balance (protocol_rate) | as above | Arg `to` | binding forgotten at settlement |
| `erc4626.vault_position` · increase | `asset.approve(vault, max_in(previewMint(s)))`; `vault.mint(s, holder)` with `s = previewDeposit(d)` | `Allowance` (the exact approval caps what `mint` can pull) | shares `s` exact: Arg `shares` on both holders (+ Safe guard delta) | as above | Arg `receiver` | DD-42; a donation that raises the share price beyond `max_in` makes `mint` revert; residual allowance revoked (EOA next plan, Safe in batch); used by the offline proofs (fixture vault with `mint`, task 6.5) |
| `erc4626.vault_position` · decrease / destroy | `vault.withdraw(d, holder, holder)` / `vault.redeem(all, holder, holder)` | shares (protocol_rate, variable): **EOA refused (`E7100`)**; Safe guard max-spend | assets: Safe guard delta | Safe guard | Arg `receiver` | ERC-4626 offers no native share cap on exit; use a Safe |
| `aero.cl_position` · create | `t0.approve(nfpm, a0)`; `t1.approve(nfpm, a1)`; `nfpm.mint({…, a0, a1, min0, min1, holder, deadline, 0})` | Arg `amount0Desired`/`amount1Desired` + exact approvals | liquidity (market): Arg `amount0Min`/`amount1Min` | Arg `deadline` | Arg `recipient` | id from `Transfer(0, holder, id)`; residual allowance: EOA revoked next plan, Safe `approve(·,0)` + guard zero-allowance; stake is the next round |
| `aero.cl_position` · update `staked` | `nfpm.approve(gauge, id)` (ERC-721); `gauge.deposit(id)` | — | — | EOA sim-gate; Safe guard | — | verify `gauge.stakedContains(holder, id)` |
| `aero.cl_position` · increase (staked) | `gauge.withdraw(id)`; approvals; `nfpm.increaseLiquidity({id, a0, a1, min0, min1, deadline})`; `nfpm.approve(gauge, id)`; `gauge.deposit(id)` | Arg desired + exact approvals | Arg mins (market); emissions paid by `gauge.withdraw` (discovered, same rule as harvest) | Arg `deadline` | — | DD-26; mandate checked after each EOA step; the emissions become the policy's earmarks when the position attaches a compound policy, else free inventory (PR-10 confirms the payout) |
| `aero.cl_position` · decrease (staked) | `gauge.withdraw(id)`; `nfpm.decreaseLiquidity({id, L, min0, min1, deadline})`; `nfpm.collect({id, holder, max, max})`; `nfpm.approve(gauge, id)`; `gauge.deposit(id)` | liquidity `L` (Arg) | Arg mins (market); emissions from `gauge.withdraw` (discovered) | Arg `deadline` | Arg `collect.recipient` | |
| `aero.cl_position` · harvest | `gauge.claimEmissions(holder, holder)` | — | AERO (discovered) | EOA sim-gate; Safe guard | Arg `recipient` | origin = the gauge's pool |
| `aero.cl_position` · destroy | `gauge.withdraw(id)`; `decreaseLiquidity(all)`; `collect`; `nfpm.burn(id)` | as decrease | as decrease | Arg | Arg | |
| `aero.stake` · create | `aero.approve(escrow, v)`; `escrow.createStake(v, w, permanent)` | Arg `value` + exact approval | stake amount `v` (protocol_rate, non-token): sim-gate + verify `staked(id).amount == v` | EOA sim-gate; Safe guard | — | id from `Transfer(0, holder, id)`; allocation is the next round; `permanent()` or `locked_until(ve_end_for_weeks(t, w))` |
| `aero.stake` · increase | `aero.approve(escrow, v)`; `escrow.increaseStakeAmount(id, v)` | Arg `value` + exact approval | stake amount (non-token): sim-gate + verify | as above | — | always `followed_by` allocation; deferred with it, and blocked with it when the allocation update is blocked (a named pool's failed pin, `E6101`, or a failed gauge check, `E6103`; its bucket carries) |
| `aero.stake` · update `term` | `escrow.increaseStakingPeriod(id, w)` | — | — | as above | — | precondition: not permanent; `locked_until(ve_end_for_weeks(t, w))`; verify `staked(id).end == ve_end_for_weeks(t, w)` at the receipt block's timestamp; `followed_by` allocation, so blocked with it when the allocation update is blocked (`E6101`, `E6103`) |
| `aero.stake` · update `allocation` | `voter.allocate(id, chainDispatches, gaugeDispatches, holder)` | — (value 0) | — | as above | Arg `refundRecipient` | gate: cooldown; preconditions: chain active, gauges exist, activated, non-zero emission cap, ≤ `maxGauges`, no allocation on other chains; verify every `allocations(id, gauge)` exactly (E7104) |
| `aero.stake` · harvest | `voter.claimRewards(id, [{8453, 0, 0, holder, fees, incentives}], holder)` | — | each pool's tokens (discovered) | as above | Arg `params[0].recipient` | sim blocks a non-holder recipient (E7105); engine custody check: no approved address and no approved operator (`E6113`, DD-45), because `VotingEscrow.isAuthorized` accepts both |
| `aero.metarouter` · swap round | `t.approve(metarouter, Σ in_t)` per input token; `metarouter.execute(commands, inputs, deadline)` | Arg `AmountSpend` + exact approval; native `TxValue` for `wrap_native` | Arg `minAmountOut` per command (market) **and** `NativeCheck` balance check per output asset | Arg `deadline` | Arg `recipient` = holder (encoder enforced) | allow-revert flag unrepresentable; one family per path |
| `uniswap_v3.swap_router02` · swap leg | `t.approve(router, in)`; `router.multicall(deadline, [exactInput({path, holder, in, minOut})])` | Arg + exact approval | Arg `amountOutMinimum` (market) | Arg `deadline` (multicall) | Arg `recipient` | DS-3 venue; not batchable with aero |
| `makina.machine_position` · increase | `token.approve(depositor, a)`; `depositor.deposit(a, holder, minShares, 0)` | Arg `assets` + exact approval | shares (protocol_rate): Arg `minShares` on both holders (+ Safe guard delta) | EOA sim-gate; Safe guard | Arg `receiver` | preconditions: whitelist, sanctions, recovery mode, share cap; B20 token: native-precompile pin; `queued_exit(read.finalization)` |
| `makina.machine_position` · decrease (deferred) | `redeemer.requestRedeem(shares, holder, minAssets)`; settle: `redeemer.claimAssets(requestId)` after `finalizationDelay` | Arg `shares` | Arg `minAssets` | EOA sim-gate; Safe guard | Arg `receiver` | request id from the receipt; declared and unit-tested, not part of any exit proof |
| distribute · transfer to recipient | `token.transfer(recipient, a)` (ERC-20 only, in the leg's `as`; native payouts are `E1212`, DD-27) | Arg `amount` | — | EOA sim-gate; Safe guard | Arg `to` (mandate-listed, full address in the plan) | outflow cap checked when the payout is admitted after routing, at its exact amount, and again at the gate against the logs of the cap's window (§5.3.1, §5.4.5, §7.3 step 4); it bounds `hpm`'s own payouts against the history observed at the gate (revision 5.2) |
| Safe · batch start | `guard.snapshotBalances(safe, tokens)` (first inner call) | — | — | — | — | transient storage only; makes the batch's balance bounds exact (DD-19) |
| Safe · approveHash | owner EOA `safe.approveHash(h)` | — | — | — | — | its receipt is required before the Safe step |
| Safe · reject (nonce burn) | SafeTx `{to: safe, data: 0x, CALL, nonce}` | — | — | guard not needed | — | burns an outstanding nonce |

---

## 4. Deep Tier-1 Protocol Integration Specifications (All 11 Mandatory Protocols)

All contract addresses below are **live-verified via `cast codehash`** in [`contracts/manifest.toml`](../../contracts/manifest.toml) (Ethereum block `26514793`, Base block `63456538`, Optimism block `160141453`, Arbitrum block `528320845`).

### 4.1 WETH (Wrapped Ether — Mainnet & Base)
- **Deployments**: Mainnet `0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2` (`abis/weth/WETH9.json`, 16 entries); Base `0x4200000000000000000000000000000000000006` (OP Stack predeploy).
- **Actions**: `deposit()` payable (ETH -> WETH 1:1, exact zero slippage); `withdraw(uint256 wad)` (WETH -> ETH, requires recipient capable of receiving native ETH via `receive()`).
- **Invariants**: `AssetId::Native(chain)` and `AssetId::Erc20(chain, WETH)` are strictly distinct types. Auto-wrapping occurs ONLY via an explicit flow-graph edge emitted by `hpm-flow` and charged gas (`~45k` gas). Native ETH gas reserve is ring-fenced before any `deposit()` amount is sized.

### 4.2 Aerodrome (Base: v2 Volatile/Stable + Slipstream CL + Gauges/Voter)

> **Pre-merger contracts (decision D5, ADR-028).** Aerodrome merged into aero.xyz on 2026-10-21, and the pre-merger gauges below no longer pay. The `aerodrome_*` and `velodrome_*` v1 modules declare no resources, so they are never schema-2.0.0 position targets; their pools stay swap venues for the schema-1.x path until DS-6 removes the files. The post-merger system is §4.2a.

- **Deployments (Base `8453`)**:
  - `FactoryRegistry`: `0x5C3F18F06CC09CA1910767A34a20F771039E37C0` (enumerates active v2 + Slipstream factories via `poolFactories()`).
  - v2 `PoolFactory`: `0x420DD381b31aEf6683db6B902084cB0FFECe40Da` (pool impl `0xA4e46b4f...`); v2 `Router`: `0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43`; `Voter`: `0x16613524e02ad97eDfeF371bC883F2F5d6C480A5`.
  - Slipstream `CLFactory` v1: `0x5e7BB104d84c7CB9B682AaC2F3d509f5F406809A` (pool impl `0xeC8E5342...`) & v2: `0xf8f2eB4940CFE7d13603DDDD87f123820Fc061Ef`; `CLNonfungiblePositionManager`: `0x827922686190790b37229fd06084350E74485b72`; `CLSwapRouter`: `0xBE6D8f0d05cC4be24d5167a3eF062215bE6D18a5`.
- **v2 AMM Actions & Math**:
  - Volatile pools satisfy $x \cdot y \ge k$; Stable pools satisfy $x^3 y + y^3 x \ge k$ in 18-decimal normalized units (using pool `decimals0`, `decimals1`).
  - `deposit`: `approve` token0/token1 -> `Router.addLiquidity(tokenA, tokenB, stable, amountADesired, amountBDesired, amountAMin, amountBMin, to, deadline)` -> optional `Gauge.deposit(lpAmount)` (returns fungible ERC-20 LP token or staked gauge balance).
  - `claim`: `Gauge.getReward(account)` -> yields `AERO` incentive emission (strictly tagged `YieldComponentKind::IncentiveEmissions`, never mixed with LP swap fees!).
- **Slipstream CL Actions & Strict NFT Composability Guard**:
  - `deposit`: `CLNonfungiblePositionManager.mint(MintParams { token0, token1, tickSpacing, tickLower, tickUpper, amount0Desired, amount1Desired, amount0Min, amount1Min, recipient, deadline, sqrtPriceX96 })` -> returns `tokenId: uint256` (ERC-721 NFT) -> optional `CLGauge.deposit(tokenId)`.
  - `update` (tick range rebalance): `CLGauge.withdraw(tokenId)` (if staked) -> `decreaseLiquidity(liquidity)` -> `collect(MAX, MAX)` -> `burn(tokenId)` -> convex swap excess token0/token1 -> `mint(newTickLower, newTickUpper, ...)` -> `CLGauge.deposit(newTokenId)`.
  - `withdraw`: `CLGauge.withdraw(tokenId)` -> `decreaseLiquidity` -> `collect`. Note: when staked in an Aerodrome CL Gauge, **100% of swap fees go to veAERO voters** and LPs receive **AERO emissions only**; when unstaked, LPs earn swap fees (`tokensOwed0/1`) and zero AERO. `decompose_position` models this toggle explicitly!
  - **CRITICAL COMPOSABILITY RULE (GPT-6.2 Failure Case #4)**: An Aerodrome Slipstream CL position is a **non-fungible ERC-721 NFT (`PositionKind::ConcentratedNft`)** — it CANNOT be passed directly into a fungible ERC-20 wrapper or Pendle SY! Nested `WETH -> wstETH -> Aerodrome -> Pendle` flows MUST either (a) use an **Aerodrome v2 fungible LP token** (with a verified Pendle SY supporting that v2 LP), OR (b) wrap the Slipstream position through a verified **fungible ERC-20 vault wrapper** (e.g. **Beefy CLM `BeefyVaultConcLiq`**) whose share token is accepted by the target SY. Attempting to pass a raw `ConcentratedNft` into an `Erc20Fungible` slot fails statically at `hpm check` with `E3023` (`IncompatibleReceiptStandard`, alongside `E3020` `AssetMismatch` for cross-chain/wrong-asset substitutions per `SPEC-01`).

### 4.2a aero.xyz (Base, post-merger; decision D5)

The supported Aero system for schema 2.0.0. One `aero` provider (`protocols/aero/provider.hcl`) declares the `cl_position` and `stake` resources and the `metarouter` venue, and publishes the pools a stake may allocate to as named objects `aero.pool.<name>`, each pinned as a clone of the CL pool implementation, or of the implementation the Appendix A.7 fallback names for its row, and re-read at the plan and at the gate of every executable that creates a stake or writes or re-applies its allocation (design revision 5, DD-49, §9.3 and Appendix A.7; revision 5.2); a pool it does not publish is given by raw address and accepted only on the registry's gauge reads. Aero's sources are partly GPL-3 and the Metarouter is under a restricted-use licence, so only interface ABIs and the router's command ids are used (`ADR-017`). Pins below were read at Base block 64 184 800 (verbatim from the change [design](../../openspec/changes/declarative-desired-state/design.md) Appendix A).

Sources: `dromos-labs/metadex-public@2ce1816b20948c26a2eec52419c9eccac3857136` (`deployment-addresses/{root,leaf,metarouter,pools}-base.json`) and `dromos-labs/metadex-slipstream-public@f99f2095918cab69eafeffa2c3d0a8762de737b7` (`cl-base.json`). The Metarouter's libraries run by DELEGATECALL and are part of a swap round's code identity.

| Manifest role | Address | Runtime codehash | Proxy kind |
|---|---|---|---|
| AERO token | `0x3f5bF3EdAc59d650D8fDf9657a71F2f904A3a4Ee` | `0x4a7a844a493b672816a8adadf8500083dd100dd25976803f3964c079a819d0b9` | None |
| sAERO escrow (`escrow`) | `0xBF7977E1521e9a3032bf7243Ee4712f311f13915` | `0x1474067e90b379bf030a4b67292648a6873bb2c5ce0ae1eb64b4e3b21b5be87e` | None |
| root Voter (`voter`) | `0x49d7d4f17Ec56Ef8fA04E464AF5D1A4942CC31e6` | `0x8a5513b4047058fcc5d8b6ae28f46a1ba03d95e31855ab202fa5e4a9f2e01b1b` | None |
| LeafVoter (`leaf_voter`) | `0x382409fad8503FbCdbB27A4211551fa03e884078` | `0x363145d181429cc6f7b7c55a7b332fedb5a06b44da5371acee8a94d34d140f35` | None |
| FactoryRegistry (`factory_registry`) | `0x7b2A2c12dC5Ea2a31455952a05031C3E4BB28F3E` | `0xcd0b88f96b36edf4d58c6b41119653e25d12bf52d1ea1cd7f636eab29cdb0bd1` | None |
| Metarouter (`metarouter`) | `0x0fEf9e88A7b76BCDBF451780C6774FE32965Ee98` | `0x73b6a400a151c2609fdfdb73dc282e8273c84943feb37662176e2b7ade2a70d9` | None |
| Metarouter library clPositionLib | `0x96FA373A6D7930D67AccF441529CCF3477405493` | `0xe2c604acd05ebcced323f47325f6dacdd35b27613bf49f70c98ed89e72fe34a5` | None |
| Metarouter library claimsLib | `0x8EdA4655Fd8E6bB3afF3D3f36610B1efeC24aa22` | `0xb118d0762776884b5511f6a1aac1876702bc19f2ff4bc707944fb274cf66369d` | None |
| Metarouter library crosschainLib | `0x47A3b182d028d503a6e6CD2BD1b4c11960D12113` | `0xb7bf13b3509612e23e859a0eca68cad31a269c3f7d8e9c9cdc2110ea7927f679` | None |
| Metarouter library liquidityLib | `0x0028A78d20d2D5D230cc4B2A23b90793a95CB691` | `0x90b0ac5fb7f8319be2a2c22fd68ce76a763f55d50b0afccedbd655c15079d641` | None |
| Metarouter library paymentsLib | `0xa37042E33c31E41b74Bf18F0c1B27000f10e9e13` | `0x23e0d44098d912335e4f4d2c2c257cd9133f0b544e5ce2e0023461bb18b1f046` | None |
| Metarouter library stakeRelayLib | `0xFF89B14b2f26F2afB27FA65c9Ff97F6CBBeDdA6E` | `0x09eff8e6a6d904f1ea49c69611a55db9fd48294a45ae7b7b115228566d1086c4` | None |
| Metarouter library stakingLib | `0xe463e88DF582C0B7a6d530f85C2c6954Fb4F3C00` | `0xc36865cf57ece1586edeeff2d36982fe9ed2a913effc7665369def1bf52ccd8e` | None |
| Metaquoter (`metaquoter`) | `0x1dDfeC5058180C207F55BB77D95AcDd0d8227868` | `0x8f9a9051a4509af163d400db3221d612d37656bb07753d71dfe78bf2016259b0` | None |
| CL factory (`cl_factory`) | `0x9CB220581b91b0C83223012FE69688b92aD07a76` | `0x6c09090837ace0aefe6bfa24a3bc772d13a9775b7e3109c9fece534a0ce053a6` | None |
| CL position manager (`nfpm`) | `0x4857DB576eE0e45F10525eC59527BfD10beeC60b` | `0xb2d0d8278354542651e2db288b71292635d9fd7bd28784f736373da801974599` | None |
| CL pool implementation (`cl_pool_impl`) | `0x1642634C8CB1C9f1B84c9a1a08534F8c3F4E89f8` | `0x041172c7cbffc45627f9dd52727a0124cd6eeb2b5830ab392df54f71a6948693` | None |
| CL gauge factory | `0xf437f62053ACB121665b8fDBfeA8F214FB8E589d` | `0x321cba18f09e874bd9558a2d7fccf8ae041bdb48dd152f200abe0e71a781fe07` | None |
| CL gauge implementation (`cl_gauge_impl`) | `0x89E91A960154b1ed6c093039a8F0725ab67D14E0` | `0xfdb516e0cf5b1c3f42789c4d7607a16e16b0ae5e73894e21e52a29c93b1ecee3` | None |
| CL dynamic swap fee hook | `0xC0ed888AfE87ed1AcF01D9f19bB850159e3ce434` | `0x198b45ce022f423a9852526890d236531333e97861078501357e1c72f0eeecbd` | None |
| V2 volatile pool factory | `0x8E6a9FCd1d638CC760Ffba397605Fe3355dE76D2` | `0x975417bdbc8e5df051479a271f5a03582df5f09f179771c68e2708dddeb56ef0` | None |
| V2 stable pool factory | `0x78589E876edcEbdce72ee3436ab3c9AD3a7cEF2D` | `0x3b34cd7ed303be01986b097c49f1a29d211783ef63f5e920db0ffb9291396cc2` | None |
| V2 volatile pool implementation | `0x0526cF035C1156b5C598b0d3c2445e38af2e8bDE` | `0x15269fbb3aca4305485be2669a8394ec6a14c75181e1eb4c2d46c5b1ee2a7782` | None |
| V2 stable pool implementation | `0xf525988f88B7D8b64631D86070FEC5BFDc50C174` | `0x9d1476a920eac769acf23251d79fd656f5566538080c06fc05573e5946b64a91` | None |

- Every CL pool is an EIP-1167 clone of the CL pool implementation; clone runtime codehash `0x55e3735acd886d76160bfd959db31dd476e73e46e8a0d70ac36e4c53ef5a2a45` (45 bytes). Every CL gauge is a clone of the CL gauge implementation; clone runtime codehash `0xb03fb822ffeb7154c5d94f0206d76b417f4f97b2b0a744e07e289cfb5fd0c639`. Pin with `clone_of(…)`.
- Voting-rewards managers (one per gauge) are full contracts with per-instance immutables, so their codehashes differ; pin with `attested_by(factory_registry.gaugeToRewards(gauge))`, which equals `gauge.votingRewardsManager()` for all 11 gauges sampled.
- Every B20 token's code is the single byte `0xef` (codehash `0x309b8896ee4c1ff7ec1966155373dee42663b6b40c3fedc70ba501684848d2a3`); pin with `precompile("b20")`.
- Live parameters at the pin block: `allocationCooldown() = 169200` (47 h), `maxGauges() = 20`, `chainStatus() = 1` (Active), sAERO `VERSION() = 3.0.0`, Voter `CHAIN0() = 0`.

### 4.3 Velodrome (Optimism / Superchain: v2 + Slipstream CL)
- **Deployments (Optimism `10`)**: v2 `PoolFactory` `0xF1046053aa5682b4F9a81b5481394DA16BE5FF5a`, v2 `Router` `0xa062aE8A9c5e11aaA026fc2670B0D65cCc8B2858`, `Voter` `0x41C914ee0c7E1A5edCD0295623e6dC557B5aBf3C`, Slipstream `CLFactory` `0xCc0bDDB707055e04e497aB22a59c2aF4391cd12F`, `CLNonfungiblePositionManager` `0x416b433906b1B72FA758e166e239c43d68dC6F29`, `UniversalRouter` `0x01D40099fCD87C018969B0e8D4aB1633Fb34763C`.
- **Implementation**: Shares the exact `SolidlyAmm` and `ClmmSolidly` mathematical & action-lowering kernels with Aerodrome, parameterized strictly by `(chain_id = 10, manifest_ids, reward_token = VELO)`. Applies the identical ERC-721 Slipstream NFT composability guard.

### 4.4 Aave v2, Aave v3, and Aave v4 (Ethereum Mainnet & Base)
- **Aave v2 (Mainnet `1` — Legacy Exit/Maintenance)**:
  - `LendingPool`: `0x7d2768dE32b0b80b7a3454c06BdAc94A69DDc7A9` (EIP-1967 impl `0x02D84abD...`).
  - Actions: `deposit(asset, amount, onBehalfOf, 0)`, `withdraw(asset, amount, to)`, `borrow(asset, amount, interestRateMode=2, 0, onBehalfOf)`, `repay(asset, amount, rateMode=2, onBehalfOf)`. Supports legacy migration out of v2 into v3/v4.
- **Aave v3 (Mainnet `1` & Base `8453`)**:
  - Mainnet: `Pool` `0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2` (impl `0x4295Fe69...`), `PoolAddressesProvider` `0x2f39d218133AFaB8F2B819B1066c7E434Ad94E9e`, `PoolDataProvider` `0x0a16f2FCC0D44FaE41cc54e079281D84A363bECD`, `AaveOracle` `0x54586bE62E3c3580375aE3723C145253060Ca0C2`.
  - Base: `Pool` `0xA238Dd80C259a72e81d7e4664a9801593F98d1c5` (impl `0xf248Dd0A...`), `PoolAddressesProvider` `0xe20fCBdBfFC4Dd138cE8b2E6FBb6CB49777ad64D`, `PoolDataProvider` `0x0F43731EB8d45A581f4a36DD74F5f358bc90C73A`, `AaveOracle` `0x2Cc0Fc26eD4563A5ce5e8bdcfe1A2878676Ae156`.
  - Actions: `supply`, `withdraw`, `borrow` (variable rate mode `2`), `repay`, `setUserUseReserveAsCollateral`, `setUserEMode(categoryId)`, `flashLoanSimple`.
  - Risk & Accounting: Tracks scaled aToken balance (`scaledBalance * liquidityIndex / 1e27`) as `Principal + NativeYield`, variable debt (`scaledDebt * variableBorrowIndex / 1e27`) as negative liability, and enforces `post_tx_health_factor >= mandate.min_health_factor` both pre-trade (REVM) and via onchain guard where supported.
- **Aave v4 (Ethereum Mainnet `1` — Hub & Spoke Architecture)**:
  - **Live Verified Deployments**:
    - Liquidity Hubs: `Core Hub` `0xCca852Bc40e560adC3b1Cc58CA5b55638ce826c9` (impl `0xfE89fd96...`, 118 ABI entries), `Plus Hub` `0x06002e9c4412CB7814a791eA3666D905871E536A` (impl `0x7914A247...`), `Prime Hub` `0x943827DCA022D0F354a8a8c332dA1e5Eb9f9F931` (impl `0xe1e61cC3...`).
    - Spokes: `Bluechip Spoke` `0x973a023A77420ba610f06b3858aD991Df6d85A08` (impl `0x7a603B73...`, 123 ABI entries), `Ethena Correlated Spoke` `0x58131E79531caB1d52301228d1f7b842F26B9649` (impl `0x0dA22813...`).
  - **Architecture Semantics**:
    - Assets reside in unified **Liquidity Hubs** (`IHub`), which manage global `addedShares`, `drawnShares`, `drawnIndex`, `premiumShares`, and spoke credit lines (`SpokeData.drawCap`, `addCap`).
    - Users interact ONLY through specialized **Spokes** (`ISpoke`) — or authorized **Position Managers** (`setUserPositionManager`) — via `supply(reserveId, amount, onBehalfOf)`, `withdraw(reserveId, amount, onBehalfOf)`, `borrow(reserveId, amount, onBehalfOf)`, `repay(reserveId, amount, onBehalfOf)`, `setUsingAsCollateral(reserveId, usingAsCollateral, onBehalfOf)`, and `updateUserDynamicConfig(onBehalfOf)`.
    - **Dynamic Risk Premiums & Health Factor**: Aave v4 computes per-user collateral-weighted **risk premiums** (`userRiskPremium`) applied on top of Hub base borrow rate, and exposes `getUserAccountData(user)` directly on each `Spoke`. `hpm-protocols` models each `(hub, spoke, reserve_id)` triple distinctly and enforces `healthFactor >= min_hf` and `spoke_draw_cap` headroom before lowering!

### 4.5 Moonwell (Base: Core Comptroller/mTokens + MultiRewardDistributor + MetaMorpho Vaults)
- **Deployments (Base `8453`)**:
  - `Comptroller` (Unitroller): `0xfBb21d0380beE3312B33c4353c8936a0F13EF26C` (impl `0x73D8A3bF...`, 76 ABI entries).
  - Core mTokens (`MErc20Delegator`): `mWETH` `0x628ff693426583D9a7FB391E54366292F509D457` (impl `0x2dc66C40...`), `mUSDC` `0xEdc817A28E8B93B03976FBd4a3dDBc9f7D176c22`.
  - `MultiRewardDistributor`: `0xe9005b078701e2A0948D2EaC43010D35870Ad9d2` (impl `0xdC649f4f...`, 50 ABI entries).
  - Curated MetaMorpho ERC-4626 Vaults: `Flagship ETH (mwETH)` `0xa0E430870c4604CcfC7B38Ca7845B1FF653D0ff1` (159 ABI entries), `Flagship USDC (mwUSDC)` `0xc1256Ae5FF1cf2719D4937adb3bbCCab2E00A2Ca`.
- **Actions**:
  - Core markets: `approve` -> `mToken.mint(mintAmount)` (+ `Comptroller.enterMarkets([mToken])` if collateral), `mToken.borrow(borrowAmount)`, `mToken.repayBorrow(repayAmount)`, `mToken.redeem(redeemTokens)` / `redeemUnderlying(redeemAmount)`, `Comptroller.claimReward(holder)`. Note Compound v2 integer error codes (`uint256` return `0 == NO_ERROR` — adapter MUST check return code `== 0`, NEVER ignore non-reverting non-zero error codes!).
  - MetaMorpho vaults: Standard ERC-4626 `deposit`/`withdraw`/`redeem` with `maxWithdraw`/`maxRedeem` liquidity cap checks (which reflect available unborrowed Morpho Blue market liquidity).

### 4.6 Beefy (VaultV7 Auto-Compounders + BeefyCLM Cowcentrated Vaults)
- **Deployments (Base `8453` reference instances)**:
  - `BeefyVaultV7`: EIP-1167 clones of `0x9818dF1Bdce8D0E79B982e2C3a93ac821b3c17e0` (36 ABI entries; sample `0x0B0793fB...`).
  - `BeefyVaultConcLiq` (CLM): EIP-1167 clones of `0x6F9989a4D84edb5068bD37Ee8c55C6E97d00c723` (42 ABI entries; sample `0x1C787705...`); `BeefyCLMStrategy` Beacon impl `0x0974AB97...` (113 ABI entries).
- **Actions & Valuation**:
  - **VaultV7**: `deposit(uint256 _amount)` / `depositAll()`, `withdraw(uint256 _shares)` / `withdrawAll()`. Underlying claim = `shares * getPricePerFullShare() / 1e18` (checked `mul_div`). Optional withdrawal fee read from `strategy().withdrawalFee()` (`MAX = 10_000`) is deducted in realizable unwind valuation!
  - **BeefyCLM (Cowcentrated)**: Dual-asset deposit via `previewDeposit(amount0, amount1)` -> `deposit(amount0, amount1, minShares)` returning **fungible ERC-20 `mooCow` shares**; `withdraw(shares, minAmount0, minAmount1)` returning `(amount0, amount1)`. Crucially, BeefyCLM converts non-fungible Aerodrome/Uniswap CL positions into fungible ERC-20 shares (`PositionKind::VaultShare`), enabling safe downstream composition (e.g., Beefy VaultV7 reward pool staking or ERC-4626 wrappers).

### 4.7 Pendle (Router v4 Diamond, Market v3/v6, SY, PT, YT, Oracle)
- **Deployments (Mainnet `1` & Base `8453`)**:
  - `PendleRouterV4` (EIP-2535 Diamond Proxy): `0x888888888889758F76e7103c6CbF23ABbF58F946` (same canonical address on Mainnet & Base; 86 combined ABI entries verified across 5 live facets: `ActionAddRemoveLiqV3`, `ActionSwapPTV3`, `ActionSwapYTV3`, `ActionMiscV3`, `ActionSimple`).
  - `MarketFactory`: Mainnet v3 `0x1A6fCc85557BC4fB7B534ed835a03EF056552D52`, v6 `0x6d247b1c044fA1E22e6B04fA9F71Baf99EB29A9f`; Base v6 `0x81E80A50E56d10C501fF17B5Fe2F662bd9EA4590`.
  - `PendlePYLpOracle`: `0x5542be50420E88dd7D5B4a3D488FA6ED82F6DAc2` (Mainnet & Base, impl `0x93e832Ee...`).
  - Verified live instance ABIs: `PendleMarketV3.json` (53 entries), `PendleStandardizedYield.json` (63 entries), `PendlePrincipalToken.json` (23 entries), `PendleYieldToken.json` (50 entries).
- **Actions & Maturity State Machine**:
  - **Pre-Maturity (`block.timestamp < market.expiry()`)**:
    - `swapExactTokenForPt` / `swapExactPtForToken` (using offchain-solved `ApproxParams` bracket bounds computed in `hpm-protocols` via logit AMM inversion — NEVER hardcoding unbounded `ApproxParams(0, MAX)` that wastes gas or reverts!).
    - `addLiquidityDualSyAndPt` / `addLiquiditySingleToken` (with `LimitOrderData` empty unless explicit signed order provided), `removeLiquiditySingleToken` / `removeLiquidityDualSyAndPt`.
    - `mintPyFromToken` / `redeemPyToToken` (1 SY <-> `pyIndex` PT + `pyIndex` YT).
    - `claim`: `redeemDueInterestAndRewards(user, sys[], yts[], markets[])` — cleanly separates YT accrued interest (`NativeYield`) from PENDLE/protocol rewards (`IncentiveEmissions`).
  - **Post-Maturity (`block.timestamp >= market.expiry()`)**:
    - Market swaps halt (logit AMM frozen at expiry); adapter automatically switches `withdraw` on PT positions to `redeemPyToToken` (PT-only redemption at `1 PT -> 1/pyIndexStored SY -> underlying`) and LP positions to `removeLiquiditySingleToken` / `removeLiquidityDualSyAndPt` + PT redemption.

### 4.8 Spectra (PrincipalToken, YieldToken, Curve Pool, Router, Registry)
- **Deployments**:
  - Mainnet `1`: `SpectraRouter` `0xC03309DE321A4D3df734F5609B80cC731ae28e6D` (11 entries), `SpectraRegistry` `0x4973b53b300d64ab72147EFF8C9d962f6b1dA02e` (impl `0x0B26d048...`, 53 entries).
  - Base `8453`: `SpectraRouter` `0xC03309DE321A4D3df734F5609B80cC731ae28e6D`, `SpectraRegistry` `0x786Da12e9836a9ff9b7d92e8bac1C849e2ACe378`, `PrincipalToken` Beacon impl `0xcBE00E807E49df75aA4d4557eBA083a34cC149DE` (125 ABI entries).
- **Architecture & Actions**:
  - Spectra wraps any ERC-4626 interest-bearing token (`IBT`) into `PT` + `YT` via `PrincipalToken.depositIBT(ibts, ptReceiver, ytReceiver)` (or directly from underlying asset via `deposit(assets, ...)`), and trades `IBT <-> PT` inside dedicated **Curve CryptoSwap/NG pools** (`exchange(0, 1, dx, min_dy, use_eth, receiver)`).
  - `SpectraRouter.execute(bytes commands, bytes[] inputs, uint256 deadline)` batches multi-step wrapping, Curve pool swapping, LP additions, and maturity redemptions atomically.
  - Adapter enforces explicit pre- vs post-maturity transitions (`pt.maturity()`), accounts for Spectra's `getIBTRate()` yield index updates (`updateYield()`), and separates YT claimable yield (`claimYield`) from Curve LP fees.

### 4.9 Makina (Machine, Caliber / MakinaVM, Depositor, Redeemer, SecurityModule & Pre-Makina Medici Interop)
- **Deployments (Ethereum Mainnet `1` — Live Dialectic ETH Machine Reference + Global Registry)**:
  - `HubPeripheryRegistry`: `0xc0109106a2E119087a5739c9532ec7e1B039EE05`.
  - `Machine` (DETH): `0x0447D0aD7FD6a3409B48Ecbb9DDB075C1e11D735` (Beacon impl `0x6A759cae...`, 165 ABI entries).
  - `Caliber` (MakinaVM Hub Engine): `0xD1A2d9DF5db842DA2Ee81075Fa441602B2352915` (Beacon impl `0xe5504cf0...`, 122 ABI entries).
  - `Depositor`: `0x9662d85fdBc68F2218974aabdcdE5e61B59132B0` (impl `0xf3448437...`, 27 entries); `Redeemer`: `0xE44b62dD3F6379D6d14c38081fe1499D1a56250F` (impl `0x18A68A9E...`, 73 entries); `SecurityModule`: `0x3147675eF8cCA992184CaF2D6c6ecFBd81c39347` (impl `0x539FABBB...`, 69 entries).
- **Dual Role in HCL Position Manager**:
  1. **As a Target DeFi Protocol (Vault / Staking Position)**: Users deposit accounting assets (`WETH`/`WBTC`/`USDC`) via `Depositor` -> `Machine` shares, redeem via `Redeemer` (respecting epoch/async redemption queues), and optionally stake Machine shares into `SecurityModule` (explicitly modeling cooldown NFT `SMCooldownReceipt` lockups as `ValuationOutcome::Locked` during cooldown and slashing risk metadata!).
  2. **As a Permissioned Execution Backend (`ExecutionTarget::Makina` / Legacy `Medici`)** — on the schema-2.0.0 path this becomes **Makina as holder** ([ADR-029](../adr/029-accounts-enforcement-approval-and-state.md) §1, DS-2b: a Caliber variant of `AccountStack`, leaves verified against the active root):
     - **Clean-Room Specification (`ADR-017`)**: Zero BUSL-1.1 code is copied from `MakinaHQ`. `hpm-lowering` emits Weiroll command words + state arrays + Merkle proofs verified against the exact deployed `Caliber` / `Executor` bytecode:
       - **`MediciV1` Leaf Commitment** (aligned verbatim with `SPEC-02 §3.3`):
         - `commands_hash = keccak256(abi.encodePacked(commands))`
         - `state_hash = (bitmap == 0) ? B256::ZERO : keccak256(concat(state[i] for i where bitmap & (1u128 << (127 - i)) != 0))` (MSB-first `uint128` bitmap; explicit bounds check `state.len() <= 128` preventing shift underflow)
         - `leaf = keccak256(commands_hash || state_hash || abi.encode(uint128(bitmap)))` (note: onchain `Executor.sol` hashes this preimage once more on OpenZeppelin `MerkleProof.verify` lookup, matching the tree builder's leaf-hashing stage).
       - **`MakinaCoreV2` (`Caliber.sol`) / `MakinaX` Instruction Hashing**: Hashes commands, masked state, position & token metadata, and instruction type using the exact **double-hashed Merkle leaf** + MSB-first bitmap verified against deployed golden vectors (`E5015` if leaf proof does not match active onchain root fetched via eRPC).
       - **Mandatory Encoding Invariants**: (i) NEVER match checked bits by byte-value equality — track bitmask strictly by SSA state-slot index; (ii) NEVER splice base-10 slot indices into hex strings; (iii) NEVER allow Enso Weiroll unchecked raw-data mode where command selector fails to constrain effective calldata selector (GPT-6.2 Failure Case #3!); (iv) NEVER hardcode positional state indices without verifying the bitmap slot is explicitly declared mutable and bounds-checked.

#### Makina vaults as a provider (`makina.machine_position`, DS-4b)

Separate from Makina as a holder, the `makina` provider (`protocols/makina/provider.hcl`) lets an account deposit into seven Base Machines, one per tokenized stock, each taking its B20 stock token through a Depositor with a `minShares` bound. The depositor whitelist, the sanctions check (`isSanctioned(address)` on the pinned oracle), recovery mode and the share cap are preconditions read at every plan; redemption is a deferred transition (`requestRedeem`, then `claimAssets` after `finalizationDelay`), labelled `queued_exit`. Pins (machine, depositor, redeemer and share-token proxies by codehash with their beacons; B20 accounting tokens by `precompile("b20")`) are listed in the change design's Appendix A.5 and land in `contracts/manifest.toml` in DS-0. Legal eligibility is not checked by `hpm`; the plan prints the provider's note.

### 4.10 Uniswap v2, v3, and v4 (Mainnet & Base)
- **Uniswap v2**: Mainnet `Factory` `0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f`, `Router02` `0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D`; Base `Factory` `0x8909Dc15e40173Ff4699343b6eB8132c65e18eC6`, `Router02` `0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24`. Standard `x * y = k` (`0.30%` fee, exact integer `getAmountOut` rounding down).
- **Uniswap v3**: Mainnet `Factory` `0x1F98431c8aD98523631AE4a59f267346ea31F984`, `SwapRouter02` `0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45`, `NFPM` `0xC36442b4a4522E871399CD717aBDD847Ab11FE88`, `QuoterV2` `0x61fFE014bA17989E743c5F6cB21bF9697530B21e`; Base `Factory` `0x33128a8fC17869897dcE68Ed026d694621f6FDfD`, `SwapRouter02` `0x2626664c2603336E57B271c5C0b26F421741e481`, `NFPM` `0x03a520b32C04BF3bEEf7BEb72E919cf822Ed34f1`, `QuoterV2` `0x3d4e44Eb1374240CE5F1B871ab261CD16335B76a`. Supports `deposit` (`mint` / `increaseLiquidity`), `update` (range rebalance), `withdraw` (`decreaseLiquidity` + `collect`), `claim` (`collect` fees only).
- **Uniswap v4 (Singleton + Hooks + Flash Accounting)**:
  - Mainnet `1`: `PoolManager` `0x000000000004444c5dc75cB358380D2e3dE08A90` (59 entries), `PositionManager` `0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e` (74 entries), `StateView` `0x7fFE42C4a5DEeA5b0feC41C94C136Cf115597227` (13 entries), `Quoter` `0x52F0E24D1c21C8A0cB1e5a5dD6198556BD9E1203` (17 entries), `UniversalRouter` `0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af` (45 entries), `Permit2` `0x000000000022D473030F116dDEE9F6B43aC78BA3`.
  - Base `8453`: `PoolManager` `0x498581fF718922c3f8e6A244956aF099B2652b2b`, `PositionManager` `0x7C5f5A4bBd8fD63184577525326123B519429bDc`, `StateView` `0xA3c0c9b65baD0b08107Aa264b0f3dB444b867A71`, `Quoter` `0x0d5e0F971ED27FBfF6c2837bf31316121532048D`, `UniversalRouter` `0x6fF5693b99212Da76ad316178A184AB56D299b43`.
  - **Keying & State Hydration**: Pools are keyed by full `PoolKey { currency0, currency1, fee, tickSpacing, hooks }` -> `PoolId = keccak256(abi.encode(PoolKey))`. State is hydrated via `StateView.getSlot0(poolId)`, `getLiquidity(poolId)`, `getTickBitmap(poolId, wordPos)`, and `getTickInfo(poolId, tick)` (reading `PoolManager` via `extsload` in batched `Multicall3` calls). Native ETH is represented natively as `Currency(address(0))`!
  - **Hook Safety Policy (Mandatory per GPT-6.2 Advisory)**:
    - Hook permissions are encoded in the lowest 14 bits of the `hooks` address (`BEFORE_SWAP_RETURNS_DELTA_FLAG`, `AFTER_SWAP_RETURNS_DELTA_FLAG`, etc.).
    - Every v4 pool is classified into a closed `HookPolicy` enum:
      1. `Hookless` (`hooks == address(0)` and `fee & DYNAMIC_FEE_FLAG == 0`): Fully modeled analytically by exact CLMM tick walk.
      2. `AllowlistedDeterministicHook(HookId)`: Verified codehash + known mathematical fee/curve model (e.g., audited dynamic-fee oracle hook).
      3. `SimulationBoundedHook`: Non-return-delta or bounded-delta hook; NEVER trusted from reserve math alone — candidate must pass local REVM simulation measuring exact recipient deltas and gas.
      4. `DeniedHook`: Unverified bytecode or arbitrary `beforeSwapReturnDelta`/`afterSwapReturnDelta` hook not on allowlist -> excluded from convex router (`RoaringBitmap` hook-safe filter) unless explicitly pinned by user HCL with strict postcondition limits.

---

## 5. Comprehensive Top-50 DeFi Protocol Catalog

| # | Protocol | Tier | Primary Chains | Archetype | Position Unit | Supported Verbs | Yield / Accounting Separation |
|---:|---|---:|---|---|---|---|---|
| 1 | **WETH9** | 1 | ETH, Base, OP, Arb | `WrappedNative` | ERC-20 | `deposit`, `withdraw` | 1:1 native ETH parity |
| 2 | **Aerodrome v2** | 1 | Base | `SolidlyAmm` + `Ve33GaugeVoter` | ERC-20 LP / Gauge | `deposit`, `withdraw`, `swap`, `claim` | LP fees (unstaked) vs AERO emissions (staked) |
| 3 | **Aerodrome Slipstream** | 1 | Base | `ClmmSolidly` | ERC-721 NFT | `deposit`, `update`, `withdraw`, `swap`, `claim` | Swap fees (unstaked) vs AERO (staked); wrapper req. for SY |
| 4 | **Velodrome v2** | 1 | OP, Superchain | `SolidlyAmm` + `Ve33GaugeVoter` | ERC-20 LP / Gauge | `deposit`, `withdraw`, `swap`, `claim` | LP fees vs VELO emissions |
| 5 | **Velodrome Slipstream** | 1 | OP, Superchain | `ClmmSolidly` | ERC-721 NFT | `deposit`, `update`, `withdraw`, `swap`, `claim` | Swap fees vs VELO emissions |
| 6 | **Aave v2** | 1 | ETH | `LendingPool` | Rebasing aToken + Debt | `deposit`, `withdraw`, `borrow`, `repay` | Scaled index yield vs borrow cost |
| 7 | **Aave v3** | 1 | ETH, Base, OP, Arb | `LendingPool` | Rebasing aToken + Debt | `deposit`, `withdraw`, `borrow`, `repay`, `claim` | Supply index, eMode, RewardsController |
| 8 | **Aave v4** | 1 | ETH | `LendingLiquidityHub` | Hub/Spoke Shares + Debt | `deposit`, `withdraw`, `borrow`, `repay`, `update` | Drawn shares, dynamic risk premium, spoke caps |
| 9 | **Moonwell Core** | 1 | Base, OP | `CompoundV2Lending` | cToken/mToken + Debt | `deposit`, `withdraw`, `borrow`, `repay`, `claim` | Exchange-rate accrual + WELL/OP distributor |
| 10 | **Moonwell MetaMorpho** | 1 | Base | `Erc4626Vault` | ERC-4626 Shares | `deposit`, `withdraw`, `claim` | Vault PPS + Merkl/Morpho incentives |
| 11 | **Beefy Vault v7** | 1 | Base, ETH, OP, Arb | `AutoCompounderVault` | ERC-20 `moo` Shares | `deposit`, `withdraw` | Auto-compounded PPS minus withdrawal fee |
| 12 | **Beefy CLM** | 1 | Base, OP, Arb | `CowcentratedClmVault` | ERC-20 `mooCow` Shares | `deposit`, `withdraw`, `claim` | Fungible CLMM wrapper + reward pool |
| 13 | **Pendle v3/v4** | 1 | ETH, Base, Arb | `YieldTokenization` | SY / PT / YT / LP | `deposit`, `withdraw`, `swap`, `claim` | Implied fixed yield, YT accrued interest, PENDLE |
| 14 | **Spectra v2** | 1 | ETH, Base, Arb | `YieldTokenization` | IBT / PT / YT / Curve LP | `deposit`, `withdraw`, `swap`, `claim` | IBT rate accrual, YT claimable yield, Curve fees |
| 15 | **Makina Finance** | 1 | ETH (Hub), Base/L2 (Spokes) | `MakinaVaultMachine` | Machine Shares / SM Stake | `deposit`, `withdraw`, `update` | Share price oracle + SM staking fee share / cooldown |
| 16 | **Uniswap v2** | 1 | ETH, Base, OP, Arb | `ConstantProductAmm` | ERC-20 LP | `deposit`, `withdraw`, `swap` | 0.30% LP fee accrued in k |
| 17 | **Uniswap v3** | 1 | ETH, Base, OP, Arb | `ClmmV3` | ERC-721 NFT | `deposit`, `update`, `withdraw`, `swap`, `claim` | Uncollected `tokensOwed0/1` swap fees |
| 18 | **Uniswap v4** | 1 | ETH, Base, OP, Arb | `SingletonHookAmm` | ERC-721 NFT / ERC-6909 | `deposit`, `update`, `withdraw`, `swap`, `claim` | Hook-classified fees + PoolManager singleton |
| 19 | **Morpho Blue** | 2 | ETH, Base | `SingletonLending` | Market Shares (Supply/Borrow) | `deposit`, `withdraw`, `borrow`, `repay` | Isolated LLTV markets, IRM rate, zero cross-collateral |
| 20 | **MetaMorpho (Steakhouse/Gauntlet)** | 2 | ETH, Base | `Erc4626Vault` | ERC-4626 Shares | `deposit`, `withdraw`, `claim` | Multi-market allocated yield + MORPHO rewards |
| 21 | **Curve StableSwap-NG** | 2 | ETH, Base, OP, Arb | `StableSwapNg` | ERC-20 LP / Gauge | `deposit`, `withdraw`, `swap`, `claim` | Virtual price appreciation + CRV gauge emissions |
| 22 | **Curve CryptoSwap (Two/TriCrypto-NG)** | 2 | ETH, Base, Arb | `CryptoSwapAmm` | ERC-20 LP / Gauge | `deposit`, `withdraw`, `swap`, `claim` | Dynamic fee rebalance profit + CRV |
| 23 | **Balancer v2** | 2 | ETH, Base, OP, Arb | `WeightedVaultAmm` | BPT ERC-20 | `deposit`, `withdraw`, `swap` | Swap fees + boosted rate providers |
| 24 | **Balancer v3** | 2 | ETH, Base | `WeightedVaultAmm` | BPT ERC-20 (Transient Vault) | `deposit`, `withdraw`, `swap` | Singleton vault + ERC-4626 buffered pools + hooks |
| 25 | **Lido (stETH / wstETH)** | 2 | ETH, Base, OP, Arb | `LiquidStakingRestaking` | Rebasing stETH / Non-rebasing wstETH | `deposit`, `withdraw`, `swap` | Beacon staking yield via `stEthPerToken()` |
| 26 | **Spark (SparkLend & sUSDS/sDAI)** | 2 | ETH, Base | `LendingPool` + `Erc4626Vault` | spToken / ERC-4626 | `deposit`, `withdraw`, `borrow`, `repay` | SSR/DSR continuous accrual |
| 27 | **Compound v3 (Comet)** | 2 | ETH, Base, OP, Arb | `CompoundV3Comet` | Principal Balance + Collateral | `deposit`, `withdraw`, `borrow`, `repay`, `claim` | Base rate index + COMP rewards |
| 28 | **Fluid (Instadapp Lending & DEX)** | 2 | ETH, Base, Arb | `Erc4626Vault` + `LendingPool` | fToken / Vault NFT | `deposit`, `withdraw`, `borrow`, `repay`, `swap` | Smart collateral/debt trading fee offset |
| 29 | **Euler v2 (EVK + EVC)** | 2 | ETH, Base | `VaultLending` | ERC-4626 eVault + Debt | `deposit`, `withdraw`, `borrow`, `repay` | EVC batch-deferred health checks |
| 30 | **Sky / Maker (USDS / sUSDS)** | 2 | ETH, Base | `Erc4626Vault` | ERC-4626 sUSDS | `deposit`, `withdraw` | Sky Savings Rate (`chi` accumulator) |
| 31 | **Ethena (USDe / sUSDe)** | 2 | ETH, Base (bridged) | `Erc4626Vault` | ERC-4626 sUSDe + Cooldown | `deposit`, `withdraw` | Staking yield; cooldown -> `ValuationOutcome::Locked` |
| 32 | **Ether.fi (eETH / weETH)** | 2 | ETH, Base, Arb | `LiquidStakingRestaking` | Non-rebasing weETH | `deposit`, `withdraw`, `swap` | ETH staking + EigenLayer restaking yield |
| 33 | **Rocket Pool (rETH)** | 2 | ETH, Base, OP, Arb | `LiquidStakingRestaking` | Non-rebasing rETH | `deposit`, `withdraw`, `swap` | `getExchangeRate()` staking appreciation |
| 34 | **Coinbase Wrapped (cbETH / cbBTC)** | 2 | ETH, Base | `LiquidStakingRestaking` | ERC-20 | `swap` (cbETH rate oracle) | cbETH `exchangeRate()` vs spot swap spread |
| 35 | **Usual (USD0 / USD0++)** | 2 | ETH | `Erc4626Vault` | Bond Token USD0++ | `deposit`, `withdraw`, `claim` | T-Bill yield + USUAL emissions; floor vs exit price |
| 36 | **Lombard (LBTC)** | 2 | ETH, Base | `LiquidStakingRestaking` | ERC-20 LBTC | `deposit`, `swap` | Babylon BTC staking yield |
| 37 | **Convex Finance** | 2 | ETH, Arb | `Ve33GaugeVoter` | Staked Curve LP | `deposit`, `withdraw`, `claim` | Boosted CRV + CVX + extra reward tokens |
| 38 | **Aura Finance** | 2 | ETH, Base, OP, Arb | `Ve33GaugeVoter` | Staked BPT | `deposit`, `withdraw`, `claim` | Boosted BAL + AURA emissions |
| 39 | **Yearn v3** | 2 | ETH, Base, Arb | `Erc4626Vault` | ERC-4626 yVault | `deposit`, `withdraw` | Multi-strategy allocator PPS |
| 40 | **Frax (sfrxETH / Fraxlend / sFRAX)** | 2 | ETH, Arb | `Erc4626Vault` + `VaultLending` | ERC-4626 / Pair Shares | `deposit`, `withdraw`, `borrow`, `repay` | Isolated lending pairs + staking vaults |
| 41 | **Silo Finance (v1/v2)** | 3 | ETH, Arb | `VaultLending` | Isolated Silo Shares | `deposit`, `withdraw`, `borrow`, `repay` | Isolated bridge-asset risk silos |
| 42 | **Gearbox v3** | 3 | ETH, Arb | `VaultLending` | Diesel ERC-4626 + Credit Account | `deposit`, `withdraw`, `borrow`, `repay` | Passive pool yield + leveraged Credit Accounts |
| 43 | **Maverick v2** | 3 | ETH, Base | `ClmmV3` | Bin Liquidity / Boosted Pos | `deposit`, `update`, `withdraw`, `swap` | Directional moving-bin liquidity |
| 44 | **PancakeSwap v3** | 3 | ETH, Base, Arb | `ClmmV3` | ERC-721 NFT | `deposit`, `update`, `withdraw`, `swap`, `claim` | V3-compatible ticks + MasterChef v3 CAKE |
| 45 | **SushiSwap (v2 / v3 / RouteProcessor)** | 3 | ETH, Base, OP, Arb | `ConstantProductAmm` + `ClmmV3` | LP / NFT | `deposit`, `withdraw`, `swap` | Swap fees |
| 46 | **Seamless Protocol** | 3 | Base | `LendingPool` + `Erc4626Vault` | aToken / ILM Vault | `deposit`, `withdraw`, `borrow`, `repay`, `claim` | Aave v3 fork on Base + SEAM emissions + ILM |
| 47 | **Extra Finance** | 3 | Base, OP | `VaultLending` | Lending Reserve + Lev Farm | `deposit`, `withdraw`, `claim` | Aerodrome/Velodrome leveraged yield lending |
| 48 | **Curve LlamaLend (crvUSD)** | 3 | ETH, Arb | `VaultLending` | LLAMMA Collateral / Vault | `deposit`, `withdraw`, `borrow`, `repay` | Soft-liquidation band conversion accounting |
| 49 | **Gyroscope (E-CLP on Balancer)** | 3 | ETH, Base, OP, Arb | `WeightedVaultAmm` | BPT ERC-20 | `deposit`, `withdraw`, `swap` | Asymmetric elliptic concentrated stable curve |
| 50 | **Across v3 / CCTP v2 / Stargate v2 / CCIP** | 1 | ETH, Base, OP, Arb | `CrossChainBridge` | In-Flight Bridge Intent | `bridge` | Source lock/burn -> dest settlement saga (SPEC-07) |

---

## 6. Generalized RPC-Only Position Discovery (Supporting Arbitrary Wallets & Held-Out Analytics)

To support both live portfolio snapshots (`hpm status`) and historical time-series analytics (`hpm analyze --address <addr> --from <ts> --to <ts>`) for **any arbitrary EVM address** — including the held-out benchmark addresses without any address-specific logic — `hpm-protocols` implements a 100% general, deterministic discovery pipeline over `erpc`:

1. **Bounded Event Footprint Scan (`eth_getLogs` via `hpm-rpc`)**:
   - Scans `Transfer(address indexed from, address indexed to, uint256 value/tokenId)` logs where `topic1 == owner || topic2 == owner` across chunked block ranges (`<= 1,000` blocks per public RPC chunk, permanently cached once finalized in `erpc` + `redb`), PLUS protocol-specific deposit/borrow/mint topics (`Aave Supply/Borrow`, `AaveV4 Supply/Borrow`, `Morpho Supply/Borrow`, `Moonwell Mint/Borrow`, `Aerodrome/Velodrome Gauge Deposit`, `Pendle/Spectra Mint/Swap`).
   - Yields the complete set of touched `(chain_id, contract_address, token_id_or_market_id)` candidate positions for `owner` at any historical or latest block!
2. **Contract Classification (`eth_getCode` + `Multicall3` Probing)**:
   - Matches discovered contract addresses against `contracts/manifest.toml` first (exact O(1) lookup).
   - For factory-deployed child contracts (UniV2/Aero pools, ERC-4626 vaults, Pendle markets/PT/YT, Spectra PTs, Beefy clones, Moonwell mTokens), verifies factory provenance via onchain view calls (`factory()`, `comptroller()`, `readTokens()`, `asset()`, `vault()`, `eip1167` clone impl hash) cached permanently by `(chain_id, address)`.
3. **Historical Block State Reconstruction (`Multicall3` at Block `B`)**:
   - Given checkpoint blocks `{B_0, B_1, ..., B_k}`, batches `balanceOf`, `positions(tokenId)`, `getUserAccountData`, `convertToAssets`, `getPricePerFullShare`, `exchangeRateStored`, `earned`, and `readState` calls via `Multicall3.aggregate3` at each historical block `B_i` routed automatically by `erpc` to verified archive upstreams.
   - Emits normalized `PositionNode` snapshots and cash-flow lot events directly to `hpm-accounting` (`04-position-accounting.md`).

---

## 7. Acceptance & Security Verification Matrix

| Gate ID | Failure Case / Invariant | Verification Method |
|---|---|---|
| `P05-01` | Manifest Integrity (`contracts/manifest.toml` & `.json`) | CI script (`cargo xtask verify-contracts`) verifies every ABI file parses as valid `alloy_json_abi::JsonAbi` and matches exact `abi_sha256`. |
| `P05-02` | Live Onchain Bytecode & Proxy Pinning (GPT-6.2 #2) | Integration test mutates proxy impl slot in local Anvil fork -> `hpm-registry` MUST abort with `E3032` (`E3031` on direct runtime bytecode drift) before signing. |
| `P05-03` | Economic Unit / Asset Kind Safety (GPT-6.2 #4) | Compile-time test passing Base WETH to Mainnet WETH slot (`E3020` `AssetMismatch`), or Aerodrome Slipstream ERC-721 NFT directly into Pendle SY (`E3023` `IncompatibleReceiptStandard`) -> MUST fail `hpm check`. |
| `P05-04` | UniV4 Hook Safety Filtering | Test with unverified `BEFORE_SWAP_RETURNS_DELTA` hook -> MUST be classified `DeniedHook` and excluded from convex routing. |
| `P05-05` | Clean-Room Makina / Medici Interop (`ADR-017`) | `cargo deny check` confirms zero BUSL-1.1 crates; golden vector tests verify MSB-first `uint128` bitmap + double-hashed leaf against live deployed `Executor`/`Caliber` bytecode in REVM. |
| `P05-06` | Generalized Arbitrary-Address Discovery | Run discovery on fresh EOA fork + held-out benchmark addresses with static AST check confirming zero hardcoded target addresses in `crates/`. |
| `P05-07` | Declarative `.hcl` Protocol Modules & Zero-Rust Custom Protocols (`ADR-025`) | CI runs `cargo run --locked -p xtask -- verify-protocols` verifying `35/35` `.hcl` modules (`58` protocols, `130` verified bindings), acyclic DAG, SHA-256 pin integrity (`E2011`), cycle rejection (`E2003`), diamond deduplication, custom zero-Rust `.hcl` protocol compilation (`E3023` enforcement), and real-EOA live-Anvil HCL module dogfooding parity. |
