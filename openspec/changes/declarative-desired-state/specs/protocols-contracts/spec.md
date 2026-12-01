## Purpose

Defines what a protocol provider must declare so the engine can observe and change its positions without protocol code in the core, how contracts and code are pinned, and the providers this change ships: Aave v3 supply, ERC-4626 vaults, aero.xyz concentrated liquidity and staked AERO, and Makina vaults.

## ADDED Requirements

### Requirement: Merkl target matching preserves exact action and layer

Merkl discovery SHALL distinguish public listing, wallet eligibility, reported accrual, and verified entitlement. Matching SHALL use the exact chain, action, and typed market or vault key. Opportunity and campaign aliases SHALL preserve their original identities and join to on-chain IDs only with verified mapping evidence. Forwarded rewards SHALL follow complete, unambiguous source-to-destination paths.

#### Scenario: Several pools share a manager with a suffixed listing
- **WHEN** opportunities share a manager address and only one matching listing identifies the held pool and action
- **THEN** discovery attaches the listing to that pool and does not infer an allocation to any other pool or NFT

### Requirement: Merkl attribution reconciles each reward without minting spendable credit

Unmatched rewards SHALL remain unassigned if attribution cannot be uniquely verified or fails integer reconciliation against both earned and claimed totals. A Merkl claim SHALL require the canonical receipt and matched actual delivery before its proceeds are available for allocation.

#### Scenario: A forwarded subcampaign uses a decimal alias
- **WHEN** a forwarded row has a decimal alias and unresolved beneficiary-level attribution
- **THEN** it can describe a public forwarding edge with separate evidence, while the aggregate verified reward remains unassigned for that position


### Requirement: Transitions declare flows, yields and their enforcement
Every provider action SHALL declare the assets it consumes and yields, each yield's class (`market` or `protocol_rate`, or discovered from the receipt), whether a protocol rate is fixed by code, how it is enforced on-chain (`min_out`, `exact_out` or `none`), its approvals, its completion (`immediate` or `deferred`), its reversibility as an expression committed in the intent id, and a gas hint. The engine SHALL derive custody, approvals and enforcement from these declarations.

#### Scenario: Aave supply declares its receipt
- **WHEN** the `aave_v3.supply` provider is compiled
- **THEN** its `create` consumes the supplied asset, approves the pool for the exact amount, and yields the aToken as a protocol-rate yield enforced by `min_out`

### Requirement: Bounds name the argument that enforces them
A call's bounds (`max_spent`, `min_received`, `deadline`, `recipient`) SHALL name the argument path or the transaction value that enforces them on-chain, so that lowering can assign a native enforcement mode; a path that does not exist in the call's ABI MUST fail with `E3105`.

#### Scenario: Recipient bound on a nested tuple field
- **WHEN** the stake claim declares `bound "recipient" { address = self.account, by = arg("params[0].recipient") }`
- **THEN** lowering checks that the encoded claim pays the holder

### Requirement: Preconditions and time gates carry reasons
Providers SHALL express protocol rules that can block a step as preconditions evaluated at the pinned block, each with a plain-sentence reason, and cooldowns as time gates with an earliest allowed time. The engine SHALL show the reason or time and MUST NOT emit a step that the rule would revert.

#### Scenario: Share cap full
- **WHEN** a vault's `maxMint` is below the minimum shares a deposit would mint
- **THEN** the deposit is blocked with the provider's reason that the share cap has no room

### Requirement: Discovered yields come from receipt events
A harvest whose proceeds are known only from the receipt SHALL declare receipt rules: the event, an emitter allowlist mapped to each emitter's origin, field filters, and the asset and amount forms. The receipt, not the pre-claim estimate, SHALL be authoritative; a matching log whose filter fields name another token id or a recipient other than the holder MUST be rejected with `E7105`.

#### Scenario: Claim events become proceeds
- **WHEN** a stake claim emits one `ClaimFees` event per token from three reward managers
- **THEN** each event becomes a proceed with its token, exact amount and the manager's pool as origin

### Requirement: Import decides ownership from pinned reads
A provider's `import` block SHALL decide whether the holder owns the observed resource from reads at the pinned block and MAY refuse with a named reason (`E6108`). Import SHALL write a managed binding only when ownership holds and no refusal applies.

#### Scenario: Import refused
- **WHEN** `hpm import` targets a stake whose amount is zero
- **THEN** it refuses with `E6108` and the provider's reason, and writes no binding

### Requirement: Dynamic call targets are code-pinned
Every call target that is not a static manifest contract SHALL carry one pin, checked at the pinned block during observation and again in simulation: `manifest(c)` (address and codehash match the manifest), `clone_of(c)` (the 45-byte EIP-1167 clone of a manifest-pinned implementation, whose code SHALL be read at the same pinned block as the clone's), `attested_by(read)`, `precompile("b20")` or `observed()`. A failed pin MUST make its dependent values unavailable (`E6101`).

#### Scenario: Gauge is not a clone of the pinned implementation
- **WHEN** a CL gauge address returned by the factory registry has code other than the EIP-1167 clone of the pinned gauge implementation
- **THEN** every read through that gauge is unavailable and the position is blocked with `E6101`

#### Scenario: Clone of an implementation that fails its pin
- **WHEN** a pool's code is exactly the EIP-1167 clone of `cl_pool_impl`, but the code at `cl_pool_impl` differs from its manifest pin at the plan block
- **THEN** the pin fails and every value that depends on the pool is unavailable with `E6101`

### Requirement: Attested and precompile pins
`attested_by(read)` SHALL require that the target equals the address a manifest-pinned contract returned at the same block, has code, carries no EIP-7702 delegation and no metamorphic pattern. `precompile("b20")` SHALL require code exactly `0xef` at an address with the B20 prefix, and the approval SHALL commit the active Base upgrade. `observed()` SHALL record the codehash; on a Safe it becomes a guard codehash check.

#### Scenario: Reward manager attested by the registry
- **WHEN** a stake's reward manager is read through `attested_by(factory_registry.gaugeToRewards(gauge))`
- **THEN** reads succeed only if the manager is the registry's answer at the pinned block and has plain contract code

#### Scenario: B20 token code changes
- **WHEN** a B20 token address no longer holds the single byte `0xef`
- **THEN** the pin fails and steps touching that token are blocked

### Requirement: Core code carries no protocol names
Protocol facts SHALL live only in provider modules, the contracts manifest and ABIs. New core Rust code MUST NOT branch on protocol names or protocol-specific selectors, and existing protocol-named code MUST NOT be extended; math that recipe builtins need SHALL live in the kernel as archetype math. Price sources (TWAP reads), fee caps and pool kinds SHALL be declared by provider venues and handled by core code as data.

#### Scenario: Adding a new vault protocol
- **WHEN** a user writes a local provider module for an ERC-4626 vault that `hpm` does not ship
- **THEN** it plans and applies with no Rust change

### Requirement: Standards are not protocols
Chain-wide standards (ERC-20, ERC-721, ERC-4626, EIP-1167, EIP-1967, EIP-7702, Multicall3, Safe v1.4.1 and Base's B20 precompile class) SHALL count as standards, not protocols, and MAY be named and encoded in core code, because each has many implementers.

#### Scenario: Safe lowering in core
- **WHEN** `hpm-lowering` encodes a Safe `execTransaction` and an ERC-721 `approve`
- **THEN** the protocol-name check accepts it, and it would reject a reference to a specific DEX or lending protocol

### Requirement: Interface ABIs only
Provider interfaces SHALL reference ABI files listed in `contracts/manifest.toml`, stored as canonical JSON with a recomputed `abi_sha256`. No GPL-3, LGPL-3.0, BUSL-1.1 or restricted-use source SHALL be vendored; for aero.xyz's router only its ABI and command ids SHALL be used.

#### Scenario: Interface not in the manifest
- **WHEN** a module declares `interface "x" { abi = "aero/IUnknown" }` and that ABI is not listed in the manifest
- **THEN** compiling the module fails with `E3106`

### Requirement: aero.xyz replaces the pre-merger Aerodrome
The `aero` module SHALL pin the post-merger aero.xyz contracts on Base (AERO, the sAERO escrow, Voter, LeafVoter, FactoryRegistry, Metarouter, Metaquoter, the CL factory and position manager, and the CL pool and gauge implementations) with codehashes read at Base block 64,184,800 from Aero's published address files. Pre-merger `aerodrome_*` and `velodrome_*` modules MUST NOT be desired-state targets.

#### Scenario: Strategy targets a pre-merger module
- **WHEN** a schema 2.0.0 position declares `type = aerodrome_cl.position`
- **THEN** compilation fails with `E2100`, because the pre-merger module declares no resource

### Requirement: Named Aero pools
The `aero` provider SHALL publish the pools a strategy may allocate to by name as `object "pool"` blocks, exported as `aero.pool.<name>`, whose `address` is a `contract` pinned in the contracts manifest as an EIP-1167 clone of the pool implementation it was deployed from. At every plan the observation SHALL check each named pool used as a weights key against its pin (`E6101` blocks that stake's allocation); the pinned address is the pool's identity.

#### Scenario: Named pool with unexpected code
- **WHEN** the code at a named pool's address differs from its manifest pin at the plan block
- **THEN** the stake's allocation update is blocked with `E6101`

### Requirement: A named pool's pin gates every allocation request
A named pool's pin SHALL include the implementation it clones, read at the same block. A failed pin SHALL block every request that writes the stake's allocation: the allocation update, and the increase and term extension whose follow-up would re-apply it, and a create of the stake; the policy bucket that would fund the increase SHALL carry, and the stake's harvest SHALL be blocked too, as for every blocked entry of a source other than `E6103`.

#### Scenario: Pin fails while a compounding increase is due
- **WHEN** a stake's policy bucket would increase it and one of its named pools fails its pin at the plan block
- **THEN** the allocation update, the increase and the term extension are blocked with `E6101`, the bucket carries, and the stake's harvest is blocked with `E6101`, so its revenue stays unclaimed until the pin matches again

### Requirement: Pool names follow their tokens
A pool name SHALL be the lowercased `symbol()` of the pool's two tokens, in either order, joined by `_`. When the provider publishes more than one pool of a pair, every pool of that pair SHALL carry the suffix `_<tickSpacing()>`, introduced in a major provider version so an old bare name fails with `E2101`. The pin task SHALL check every name against those reads at the pin block.

#### Scenario: Second pool of a pair
- **WHEN** the provider publishes a second USDC / USDT pool next to `aero.pool.usdc_usdt`
- **THEN** both are published as `aero.pool.usdc_usdt_<tick spacing>` in a new major provider version, and a strategy that still names `aero.pool.usdc_usdt` fails with `E2101`

### Requirement: Unlisted pools by address
A pool the `aero` provider does not publish MAY be given by address; `hpm check` SHALL check only the address literal. It has no code pin and SHALL be accepted only when pinned registry reads at the plan block show a gauge for it that is activated with a non-zero emission cap, the same gauge checks every named pool passes too.

#### Scenario: Unlisted pool without a gauge
- **WHEN** an allocation gives a raw pool address for which the factory registry returns no gauge
- **THEN** the stake's allocation update is blocked with `E6103` and the reason names the pool

### Requirement: Safe contracts are pinned
The contracts manifest SHALL pin Safe v1.4.1 on Base (the SafeL2 singleton, SafeProxyFactory, MultiSendCallOnly, CompatibilityFallbackHandler and SimulateTxAccessor) with their canonical codehashes, and Safe plans SHALL use only these.

#### Scenario: Safe on another singleton
- **WHEN** an observed Safe proxy points at a singleton that is not the pinned SafeL2
- **THEN** the plan refuses the account and names the unexpected singleton

### Requirement: Deterministic guard deployment
`HpmPostConditionGuard` SHALL be compiled reproducibly (solc 0.8.39, no CBOR metadata) and deployed by CREATE2 through the deterministic deployment proxy with salt `keccak256("hpm.HpmPostConditionGuard.v1")`, so its address is the same on every chain. The workspace SHALL hold exactly one copy of its bytecode. The manifest SHALL pin that address and codehash for Base and Ethereum. `hpm` MUST NOT hold a deploy key; anyone may deploy it.

#### Scenario: Offline manifest check
- **WHEN** `cargo run --locked -p xtask -- verify-contracts` runs without network access
- **THEN** it verifies that the fixture runtime codehash equals the canonical constant and the manifest entry, and that the CREATE2 address computed from the factory, salt and init code equals the manifest address

### Requirement: Guard balance snapshot
The guard SHALL offer a balance snapshot in transient storage keyed by caller, account and token, and max-spend and balance-delta checks measured from it, and SHALL keep no persistent storage, constructor or immutables. A check without a snapshot MUST revert.

#### Scenario: Snapshot overwrite attempt
- **WHEN** a contract called inside a Safe batch calls the guard's snapshot function for the Safe's tokens
- **THEN** the Safe's own snapshot is unchanged, because snapshots are keyed by caller

### Requirement: Predicted manifest entries fail closed
A manifest entry MAY carry `status = "predicted"` with its deployment recipe. A predicted entry SHALL be verified live before use; without code at the address it MUST fail closed, and with code it MUST match the pinned codehash.

#### Scenario: Guard deployed by the owner
- **WHEN** the owner sends the CREATE2 payload on Base and the guard's code appears at the predicted address with the pinned codehash
- **THEN** Safe plans on Base proceed, while Safe plans on Ethereum still fail closed until it is deployed there

### Requirement: Aave v3 supply resource
`aave_v3.supply` SHALL be a derived, fungible resource per holder, chain and asset on Base and Ethereum, with an `amount` target that accrues upwards (tolerance 10 bps). Create and increase approve and supply the exact delta on behalf of the holder; decrease withdraws to the holder; destroy withdraws the whole balance. Withdrawals MUST be blocked while the holder has debt.

#### Scenario: Withdrawal with debt
- **WHEN** a lowered target would withdraw while the holder's Aave account reports debt
- **THEN** the decrease is blocked with the reason that withdrawing collateral with debt is not supported yet

### Requirement: ERC-4626 vault resource
`erc4626.vault_position` SHALL be a derived, fungible resource per holder and vault, with the vault pinned by observed codehash and an `amount` target in assets that accrues upwards. Increase SHALL `mint` the shares `previewDeposit` gives, under an exact approval capped at the slippage-adjusted `previewMint`, so both bounds are enforced on any holder.

#### Scenario: Donation before a mint on an EOA
- **WHEN** a donation raises the vault's share price beyond the slippage cap between the gate and inclusion of an EOA `mint`
- **THEN** the `mint` reverts because the allowance cannot cover it, and the holder keeps its assets

#### Scenario: Offline proof target
- **WHEN** the offline proofs run against the embedded fixture vault on local anvil
- **THEN** plan, apply, import and state work end to end through this resource

### Requirement: ERC-4626 exits need an atomic holder
Decrease withdraws assets and destroy redeems all shares; neither has a native cap on the shares spent, so both MUST be refused on an EOA (`E7100`) and SHALL be guard-checked on a Safe.

#### Scenario: Withdraw on an EOA
- **WHEN** an EOA strategy lowers an ERC-4626 position's target
- **THEN** the decrease is refused with `E7100` and the plan says it needs a Safe

### Requirement: Aero concentrated-liquidity resource
`aero.cl_position` SHALL be a bound resource whose identity is its pool key and tick range, with a `staked` flag target and pair funding from `initial`. Create mints and binds the token id from the receipt, after discovery finds no unbound matching NFT; staking is `update "staked"` in a later round; changing liquidity while staked SHALL unstake, modify and restake; harvest claims emissions to the holder; import SHALL accept an NFT the holder owns or has staked in the pool's gauge.

#### Scenario: Staked NFT imported
- **WHEN** `hpm import` targets a CL position NFT that the holder staked in its gauge outside `hpm`
- **THEN** the gauge-membership read proves ownership and the binding is written

#### Scenario: Increase while staked
- **WHEN** a staked CL position's liquidity must increase
- **THEN** the steps are withdraw from the gauge, increase liquidity with minimums, approve the gauge for the token id, and deposit it again

### Requirement: Unstaking pays emissions that are recorded
The staked increase, decrease and destroy transitions SHALL declare the emissions that unstaking pays as discovered proceeds, booked like a harvest's.

#### Scenario: Emissions paid by an unstake
- **WHEN** a staked position is unstaked to increase its liquidity and the gauge pays 2 AERO of accrued emissions
- **THEN** the 2 AERO are recorded from the receipt as proceeds of that position

### Requirement: Staked AERO resource
`aero.stake` SHALL be a bound resource (the sAERO ERC-721) on Base only, absorbing AERO, with a `term` target (`"max"`, `"permanent"` or a number of weeks), an `allocation` weight map over pools (at most 20 entries, tolerance 1 bp) and an optional `initial`. It SHALL have no amount target: a stake is managed as it stands and grows through the policy.

#### Scenario: Stake on another chain
- **WHEN** a strategy declares an `aero.stake` on a chain other than Base
- **THEN** compilation fails with `E2107`, because gauges elsewhere are reached by paid, expiring messages

### Requirement: Stakes cannot be exited before they end
`aero.stake` SHALL declare no `decrease` or `destroy` transition. Removing its block SHALL stop managing it without a transaction and the plan SHALL state its end date, or that it is permanent. Every create and increase SHALL be labelled irreversible until the end date.

#### Scenario: Stake block removed
- **WHEN** a managed stake's position block is removed
- **THEN** the plan shows a state-only change that stops managing it and prints the date the stake ends

#### Scenario: Increase is labelled
- **WHEN** a plan increases a stake
- **THEN** the step is labelled irreversible until the stake's end date

#### Scenario: Term extension is labelled
- **WHEN** a plan extends a fixed stake's term
- **THEN** the step is labelled irreversible until the new end date and needs explicit acceptance in a non-interactive run

### Requirement: Stake term extension
With `term = "max"`, an `update "term"` SHALL be due only when the end reachable with the largest week count valid for every inclusion time up to the deadline is at least one week later than the current end. A declared permanent term on a fixed stake, or the reverse, MUST block with a reason; the engine MUST NOT switch a stake's mode.

#### Scenario: Extension inside the same week
- **WHEN** the reachable end is less than one week past the stake's current end
- **THEN** no term update is proposed

#### Scenario: Mode mismatch
- **WHEN** a strategy declares `term = "permanent"` for a stake observed as fixed
- **THEN** the stake is blocked with the reason that `hpm` never switches between a fixed and a permanent stake

### Requirement: Allocation is one exact overwrite
An `update "allocation"` SHALL be one `allocate` call that books the idle stake plus the same round's increase on Base and replaces the gauge list with absolute amounts summing exactly to the chain amount, in ascending gauge-address order, with at most the voter's `maxGauges` entries; a share that rounds to zero MUST fail with `E5047`. Formal targets: Kernel D `split_exact_u128`, `check_exact_allocation`.

#### Scenario: Compounded stake re-allocated
- **WHEN** a stake booked at 9,000 AERO with 1,000 AERO idle is allocated 50 / 50 across two pools
- **THEN** one `allocate` call books 1,000 AERO on Base and sets 5,000 AERO on each gauge, listed by ascending gauge address

### Requirement: Allocation gates and preconditions
`update "allocation"` SHALL be gated by `lastAllocated + allocationCooldown`. Its preconditions SHALL require an active Base leaf voter, a gauge for every pool, every gauge activated with a non-zero emission cap, at most `maxGauges` pools, and no allocation on another chain. A stake increase and a term extension SHALL be followed by an allocation in the same round and defer with it.

#### Scenario: Gauge with a zero emission cap
- **WHEN** one declared pool's gauge has an emission cap of zero
- **THEN** the allocation is blocked with the reason that the voter would park the allocation idle

### Requirement: Allocation is read back exactly
After an allocation settles, every gauge's allocated amount SHALL be read back at or after the receipt block and MUST equal the intended amount exactly; a difference MUST be reported as `E7104`, because the voter parks allocations it cannot route without reverting.

#### Scenario: Exact read-back
- **WHEN** an allocation of 5,000 AERO to each of two gauges settles
- **THEN** both read-backs return exactly 5,000 AERO and the next plan shows the allocation unchanged

### Requirement: Stake revenue is claimed to the holder
A stake harvest SHALL be one `claimRewards` call per stake on Base covering every reward manager and every incentive program with earnings, with the recipient pinned to the holder as a native argument and checked in simulation, and SHALL be blocked (`E6113`) while the stake has an approved address or the holder has an approved operator on the escrow, because the escrow's authorisation accepts both. Wrapped-native fees SHALL be booked as native ETH; native ETH SHALL be wrapped before routing.

#### Scenario: Approved claimer exists
- **WHEN** the stake has an approved address, or the holder has approved an operator for all its stakes
- **THEN** the harvest is blocked with `E6113` and the reason that another address could claim the revenue first

### Requirement: Stake import refusals
Importing a stake SHALL refuse a stake whose amount is zero, a stake with allocation on another chain, and a stake the holder does not own, including one deposited in a relay that compounds it; each refusal SHALL name its reason.

#### Scenario: Stake held by a relay
- **WHEN** `hpm import` targets a stake owned by a relay contract
- **THEN** the import is refused because the holder does not own it

### Requirement: Makina vault resource
`makina.machine_position` SHALL be a derived, fungible resource per holder and Machine over the seven Base tokenized-stock Machines, absorbing the Machine's accounting token. Increase SHALL deposit through the Depositor with `minShares` as a native bound and be labelled as a queued exit; decrease SHALL be a deferred redemption; removing the block SHALL stop managing it. Legal eligibility is not checked; the plan SHALL print the provider's note.

#### Scenario: Deposit with a minimum-shares bound
- **WHEN** a vault bucket of 0.6 USDC-worth of NVDAc is deposited
- **THEN** the deposit encodes a `minShares` derived from `convertToShares` at the pinned block less the mandate's slippage, and the holder is the receiver

### Requirement: Makina deposit gates
A Makina deposit SHALL be preceded by preconditions read at every plan: the depositor whitelist, the sanctions check, recovery mode and the share cap, each with its reason, because the vault's risk manager can change them at any time.

#### Scenario: Recovery mode
- **WHEN** a Machine reports recovery mode at the pinned block
- **THEN** only that vault's deposit is blocked, with the reason that the vault is in recovery mode

### Requirement: Swap venues
A provider `venue` SHALL declare its chains, the pool kinds it serves, a pool-eligibility read, optionally a TWAP read and a fee-cap read per pool, and either a command batch (target, selector, a forbidden-flag mask, user-paid inputs and command layouts per pool kind) or per-leg calls. On a command-batch venue, all swaps of one round SHALL lower to one call that ends in balance checks, with recipient and owner always the holder; the allow-revert flag MUST be unrepresentable.

#### Scenario: Round of swaps on aero.xyz
- **WHEN** a round needs USDC to AERO and USDC to NVDAc
- **THEN** both legs lower to one Metarouter `execute` call with a minimum output per command and one balance check per output asset, preceded by exact approvals to the router
