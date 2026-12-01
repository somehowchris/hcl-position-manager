## Purpose

Defines how `hpm` turns a declared end state into executable rounds: pinned observation, inventory, a typed diff, policy evaluation and revenue distribution, intent generation and netting, account-aware lowering with on-chain enforcement, approval, execution one receipt at a time, and the durable records that make re-planning converge.

## ADDED Requirements

### Requirement: Strategy allocation compares funded alternatives after costs

The policy SHALL evaluate waiting alongside eligible allocations using a common reporting denomination, time horizon, and observation set. It SHALL deduct route costs, market impact, gas and downside costs, and compare marginal leverage against the comparable collateral-only allocation. It SHALL admit only an admissible alternative that clears the configured post-cost threshold.

#### Scenario: Collateral is the best use of the proceeds
- **WHEN** posting more collateral clears the policy threshold but adding debt for a carry strategy fails it after funding costs
- **THEN** the selected candidate posts only collateral and its lowering contains no borrow

#### Scenario: Routes cost more than their expected gain
- **WHEN** no executable alternative clears the threshold after final costs and downside
- **THEN** the round waits and releases its tentative reservations

### Requirement: Allocation reserves shared account capacity

Admission SHALL reserve shared account capacity and inventory across competing strategies and recheck caps after repricing. Batching SHALL preserve priorities and integer use of settled proceeds. Projected funding SHALL satisfy the existing per-leg inclusion coverage contract or wait for receipt-backed credit.

#### Scenario: Two strategies compete for one borrowing cap
- **WHEN** simultaneous eligible proposals exceed the same account's remaining risk and inventory capacity
- **THEN** the admitted reservations in aggregate remain within both caps and the other proposal is deferred or resized and evaluated again


### Requirement: Plans carry exact simulated bytes
For a schema 2.0.0 strategy, `hpm plan` SHALL produce a plan artefact whose executables are lowered to exact bytes before they are simulated and before approval is requested, and SHALL attach each step's simulation outcome, gas and enforcement modes. A step whose simulation fails MUST NOT be offered for approval.

#### Scenario: Aave supply plan
- **WHEN** `hpm plan` runs on the rewritten example 01 for a fresh EOA holding enough USDC
- **THEN** the artefact lists an exact `approve` and a `supply` executable, each with its simulated outcome, gas and enforcement modes, and an approval digest over both

### Requirement: INV-DS-02 Amounts derive from declarations and pinned reads
Every amount in a plan SHALL derive from a declared attribute or `initial`, from a read at the plan's pinned block (directly or through simulation at that block), or from a settled receipt record whose tokens are present in the observed balance. No schema 2.0.0 plan SHALL use user-supplied live values or assumed balances.

#### Scenario: Funding shortfall
- **WHEN** a position's create needs 25,000 USDC and the holder's spendable USDC at the pinned block is 10,000
- **THEN** the create is blocked with `E6105` instead of being planned against an assumed balance

### Requirement: INV-DS-03 One pinned block per chain
All observations and the router's pool snapshot for one chain SHALL come from one block identified by its hash, and the approval SHALL commit to that block through the executable ids. A read whose block context differs, a snapshot with a different hash, or a header no longer canonical at the end of observation SHALL trigger one re-pin; a second failure MUST be `E6100`.

#### Scenario: Header reorged during observation
- **WHEN** the pinned Base header is no longer canonical when observation finishes
- **THEN** the runtime re-pins and observes once more, and if that also fails the plan stops with `E6100`

#### Scenario: Snapshot from another block
- **WHEN** the pool snapshot's block hash differs from the observation block hash
- **THEN** planning fails with `E6100` before any route is used

### Requirement: Observation fails closed
Observation SHALL use only view reads (or reads a provider marks `static`) at the pinned block and MUST NOT send state-changing probes. A failed or reverted read SHALL be recorded as unavailable, never as zero; an intent that depends on an unavailable value MUST be blocked with `E6001` while independent resources continue.

#### Scenario: One resource's read is unavailable
- **WHEN** one vault position's share read fails at the pinned block and two other resources observe normally
- **THEN** only that vault's intents are blocked with `E6001` and the plan still covers the other two

### Requirement: Spendable inventory
Spendable inventory SHALL be keyed by chain, account and asset and computed as the observed balance minus declared reserves (gas and account reserves), minus holds for in-flight transactions, active runs and outstanding Safe transactions, minus earmarked proceeds. A shortfall MUST block only the intents that need that key (`E6105`). Default gas reserves SHALL be 0.002 ETH on Base and 0.02 ETH on Ethereum.

#### Scenario: Active run holds part of a balance
- **WHEN** the holder has 1,000 USDC, an active run holds 400 USDC and a new create needs 700 USDC
- **THEN** the create is blocked with `E6105` and every other intent is planned normally

### Requirement: Lifecycle classification
The diff SHALL classify every resource from its desired declaration, its binding, its observed presence, the instances discovery finds for a bound resource, and any non-terminal pending record or active run: create, per-attribute diff, import required (`E6104`), bound resource absent (`E6102`), destroy or unmanage, forget, blocked by an outstanding transaction (`E6106`), or blocked by an observation that is not known (`E6001`).

#### Scenario: Pre-existing balance without a binding
- **WHEN** a desired `aave_v3.supply` position has no binding and the holder already holds the aToken
- **THEN** the position is blocked with `E6104` until `hpm import` binds it

#### Scenario: Managed resource removed and gone
- **WHEN** a position block is removed and its managed resource is no longer present on-chain
- **THEN** the plan records a state-only forget and sends no transaction

#### Scenario: Pending record touches the resource
- **WHEN** a resource has a pending record that is not settled
- **THEN** the resource is blocked with `E6106`

### Requirement: Bound resources are discovered before they are created
A desired bound resource without a binding SHALL be created only when its provider's discovery finds no instance the holder owns that matches its identity and that no binding in the store claims; otherwise it MUST be blocked with `E6104`, naming the ids to import. Bindings SHALL be keyed by chain, holder and resource address, so renaming the workspace keeps them.

#### Scenario: State store lost after a mint
- **WHEN** a CL position was minted and staked by `hpm`, `state.redb` is deleted, and `hpm plan` runs again
- **THEN** the position is blocked with `E6104` naming the token id, and no second position is minted

#### Scenario: Stakes held before the first plan
- **WHEN** example 04's holder owns its three stakes and no binding exists
- **THEN** each stake is shown as `blocked E6104` (import required) until `hpm import` binds it

### Requirement: NFT custody is checked by the engine
For every bound resource the plan SHALL observe the NFT's approved address and the holder's approved operators on its collection (found by an incremental `ApprovalForAll` log scan and re-checked with `isApprovedForAll`). While any of them is set, the resource's harvest and value-moving transitions MUST be blocked with `E6113`, and `hpm import` MUST refuse the resource.

#### Scenario: Operator approved for all stakes
- **WHEN** the holder has approved an operator for all its stakes on the escrow
- **THEN** every stake harvest is blocked with `E6113`, because the operator could claim the revenue to any recipient

### Requirement: Quantity drift respects tolerance and minimum change
For a quantity target with `accrual = "none"`, the diff SHALL propose an increase or decrease only when `|observed − target| · 10⁴ > target · tolerance_bps` and `|observed − target| ≥ min_change`. Yield, price movement and rounding dust MUST NOT trigger a trade. Formal target: Kernel D `deviation_exceeds` (Creusot mirror, Z3 condition, parity check).

#### Scenario: Deviation inside the tolerance
- **WHEN** a target of 25,000 USDC with a 10 bps tolerance is observed at 24,990 USDC
- **THEN** the position is unchanged

### Requirement: Accruing quantities keep a principal basis
For a quantity with `accrual = "up"`, the binding SHALL keep a principal basis, lowered to `min(basis, observed)` at every plan. The diff SHALL increase iff `observed + tol < target` (delta `target − observed`) and decrease iff `target + tol < basis` (delta `basis − target`). Accrued interest above the target MUST NOT trigger a withdrawal.

#### Scenario: Interest above the target
- **WHEN** an aToken balance grows from 25,000 to 25,400 USDC through interest with an unchanged target of 25,000
- **THEN** the plan reports no changes for the position

#### Scenario: Out-of-band withdrawal is repaired
- **WHEN** the holder withdraws 10,000 USDC outside `hpm` and the observed balance falls to 15,000 against a target of 25,000
- **THEN** the basis is lowered to 15,000 and the plan proposes an increase of 10,000

### Requirement: Weight drift
A `weights` attribute SHALL drift, producing `update "<attr>"`, when a declared key's amount is outside its share of the total by more than the tolerance and differs from its exact split amount, a declared key is missing, the unassigned amount is non-zero, or any amount sits on an undeclared key. Formal target: Kernel D `share_within_tolerance`.

#### Scenario: Imported allocation within one basis point
- **WHEN** an imported stake's per-gauge amounts are each within 1 bp of the declared shares, nothing is unassigned and no undeclared gauge holds stake
- **THEN** the allocation is unchanged

#### Scenario: New stake lands unassigned
- **WHEN** a stake's idle amount is non-zero
- **THEN** the allocation drifts and an `update "allocation"` is proposed

### Requirement: An exact split never drifts
A declared key whose amount equals the engine's exact split of the total (Kernel D `split_exact_u128` over the shares in ascending key order) MUST NOT drift, so the plan after a successful allocation is empty even when the tolerance is narrower than the split's rounding.

#### Scenario: Exact split at zero tolerance
- **WHEN** an allocation with `tolerance_bps = 0` over five gauges was written from the exact split of 100 units, so the last gauge holds the rounding remainder
- **THEN** the next plan reports the allocation unchanged

### Requirement: Identity change replaces
A differing identity attribute SHALL produce a replace: destroy, then create. Both SHALL be in one round when the destroy's yields are enforced credits on the holder, otherwise the create follows in a later round, and funds that cannot be used rest in inventory for the next plan.

#### Scenario: Tick range changed
- **WHEN** the declared tick range of an `aero.cl_position` differs from the observed one
- **THEN** the plan shows a replace (`-/+`) for the position

### Requirement: INV-DS-08 Destroy touches only managed resources
Removing a position block SHALL destroy, or stop managing, only a resource that state records as managed. A fungible resource SHALL be managed and destroyed as its whole balance. Holdings without a managed binding MUST NOT be touched.

#### Scenario: Supply block removed
- **WHEN** the managed `aave_v3.supply` position is removed from the strategy
- **THEN** the plan withdraws the whole balance and the binding is forgotten at settlement

#### Scenario: Unmanaged holding of the same asset
- **WHEN** the holder holds aTokens that were never imported and no position declares them
- **THEN** the plan proposes nothing for them

### Requirement: Rounds and next-round intents
A plan SHALL contain one round of executables. An intent whose inputs depend on a receipt of this plan, such as a bound id created in this plan, an unenforced yield on a sequential holder, or earmarks not yet settled, MUST be shown as next round and MUST NOT be approved in this plan.

#### Scenario: Concentrated-liquidity create
- **WHEN** a staked `aero.cl_position` is created
- **THEN** this plan mints the position and shows the stake as next round, because the token id comes from the mint receipt

#### Scenario: EOA compounding
- **WHEN** a harvest is due on an EOA holder
- **THEN** this plan contains only the claim, and the swap and add-liquidity steps appear as next round

### Requirement: INV-DS-05 Spend only reserved inventory and enforced credits
A step SHALL spend only inventory reserved at the pinned block and credits enforced on-chain, either by an earlier step's own bound or by the guard at the end of an atomic batch. Spending an unenforced credit in the same round MUST be refused with `E7101`. Fee-on-transfer and rebasing assets MUST NOT be chained.

#### Scenario: Claim output on an EOA
- **WHEN** a lowered EOA round contains a swap that spends the output of a reward claim earlier in the same round
- **THEN** lowering refuses the swap with `E7101`

#### Scenario: Claim output on a Safe
- **WHEN** a harvest is due on a Safe holder
- **THEN** when the claim has enforceable projected credits, the claim, swap and add-liquidity calls form one batch that spends up to those credits and ends with the guard

### Requirement: Time gates defer steps
A transition whose time gate is closed at the pinned block SHALL be shown as deferred with its earliest time (`W6109`) and MUST NOT produce an executable. All members of its `followed_by` group, and the bucket that feeds a deferred increase, SHALL defer with it.

#### Scenario: Allocation inside the cooldown
- **WHEN** a stake's last allocation was 10 hours before the pinned block and the cooldown is 47 hours
- **THEN** the allocation, its coupled stake increase and the swaps for its bucket are deferred until `lastAllocated + cooldown`, and the plan contains no executable that would revert

### Requirement: Preconditions block with reasons
A failed provider precondition SHALL block only its own intent with `E6103` and the provider's reason, including the `for_each` key when there is one. A precondition that cannot be evaluated SHALL block with `E6001`.

#### Scenario: Closed vault gate
- **WHEN** one Makina vault's depositor whitelist is on and the holder is not listed
- **THEN** only that vault's deposit is blocked with `E6103` and the whitelist reason, its bucket carries over, and the other vaults' deposits are planned

### Requirement: Approvals derived from observed allowances
Per round and (token, spender), the plan SHALL set the allowance to exactly the sum its consumers need, or the cap a provider declares, whenever the observed allowance differs from it, lower or higher, before the first consumer; tokens flagged as zero-reset are reset to zero first. An allowance with no consumer, or a residue after the round, SHALL be revoked (by the next plan on an EOA, in the batch on a Safe). ERC-721 approvals SHALL be per token id. Unlimited approvals MUST NOT be emitted.

#### Scenario: Prior unlimited approval
- **WHEN** the holder had approved the Aave pool for an unlimited amount before the plan
- **THEN** the round first sets the allowance to the exact supply amount, so no unlimited allowance is live during the supply

#### Scenario: Leftover allowance after a crash
- **WHEN** an earlier run confirmed `approve(pool, 25,000 USDC)` and the supply never happened
- **THEN** the next plan either uses the allowance for the supply or, if nothing consumes it, revokes it

### Requirement: INV-DS-10 The intent id is a pure function of the plan's meaning
The intent id SHALL be a pure function of the plan inputs: the desired-state, provider and mandate digests, the observed state, the pool snapshot, the records, the cost model, the projected proceeds of an atomic preview, and `now`, which is the pinned block's timestamp and the plan's only clock. Equal inputs SHALL give an equal intent id.

#### Scenario: Map order does not matter
- **WHEN** the same strategy and chain state are planned twice with resources and observations inserted in different orders
- **THEN** both plans have the same intent id

### Requirement: What the intent id commits
The intent id SHALL commit the schema, the desired-state digest, provider hashes, the account stack with every account's code, the chains, every intent with its amounts, status, bounds, enforcement modes, reversibility, full recipient address and bucket inputs, every state-only operation, and per-asset spend ceilings. It MUST exclude block hashes, gas, fees, display labels and calldata.

#### Scenario: Recipient address changes the id
- **WHEN** only a recipient's address changes between two plans
- **THEN** the intent ids differ

#### Scenario: Block hash alone does not change the id
- **WHEN** two plans see identical state at two different block hashes
- **THEN** their intent ids are equal and their executable ids differ

### Requirement: Netting happens once, per holder
Opposing flows SHALL be netted once, in the flow passes, and only between flows of the same chain and holder. Unenforced credits MUST NOT be netted. Guard-batch credits SHALL net only on an atomic holder and only within one batch. Uncovered demands SHALL become route queries for the router.

#### Scenario: Unenforced reward on an EOA
- **WHEN** an EOA round has a reward claim and a deposit of the same token
- **THEN** the deposit is not netted against the claim and does not spend its output in this round

### Requirement: Account layers drive execution
The schema 2.0.0 path SHALL dispatch on the account stack, not on `ExecutionTarget`: an EOA is holder, operator and submitter; a Safe is the holder, its owners operate it and a declared EOA submits. Standalone Weiroll and Multicall3 MUST NOT be execution targets on this path; Multicall3 remains for batched reads. A holder, submitter or Safe owner whose code is an EIP-7702 delegation to a delegate the manifest does not pin MUST be refused with `E7107`, at plan time and again at every gate.

#### Scenario: Delegated holder
- **WHEN** the holder EOA carries an EIP-7702 delegation to an unpinned contract
- **THEN** planning refuses with `E7107`, because the delegate code could move funds outside the approval

#### Scenario: EOA plan
- **WHEN** a strategy's account is an EOA
- **THEN** each call is its own transaction sent by the holder

#### Scenario: Safe plan
- **WHEN** a strategy's account is a Safe with an EOA submitter
- **THEN** the round's calls become one Safe transaction that the submitter sends after the owners sign

### Requirement: Safe configuration is pinned
For a Safe holder, the plan SHALL observe and commit the singleton (the manifest's Safe v1.4.1), the proxy and singleton codehashes, owners, threshold, transaction guard, modules, fallback handler and nonce at the pinned block. A Safe with enabled modules or a transaction guard, or whose configuration changed since the plan, MUST be refused with `E7106`.

#### Scenario: Safe with an enabled module
- **WHEN** the observed Safe has one enabled module
- **THEN** planning refuses it with `E7106`, because a module could move funds outside the approval

### Requirement: INV-DS-06 Every mandatory bound has an enforcement mode
Every mandatory bound of a step (max spent, min received, deadline, recipient, code identity, allowance residue) SHALL be assigned exactly one inclusion-time mode from the holder's matrix: a guard check in an atomic batch, a native argument, a native check, an allowance cap set by the step's own exact approval (max spent), or simulation-gate-only where the matrix allows it. The plan SHALL record the mode. A step without a permitted mode MUST be refused with `E7100`.

#### Scenario: Market swap without a minimum on an EOA
- **WHEN** an EOA swap leg's call has no minimum-output argument and its venue offers no balance check
- **THEN** the step is refused with `E7100` and is not offered for approval

### Requirement: Simulation-only enforcement on an EOA is narrow
On an EOA, simulation-gate-only enforcement SHALL be allowed for a protocol-rate yield only when the provider declares a fixed rate on a manifest-pinned target, and for a deadline only on a non-market step without a deadline argument, which is cancelled at expiry. Code identity and non-token receipts keep their simulation-only modes.

#### Scenario: Protocol-rate receipt on an EOA
- **WHEN** an EOA supplies to Aave and receives aTokens, which the provider declares fixed-rate
- **THEN** the aToken minimum is recorded as simulation-gate-only, while the amount and recipient are native arguments

#### Scenario: Variable-rate vault deposit on an EOA
- **WHEN** an EOA strategy would `deposit` into an ERC-4626 vault whose share price a donation can move
- **THEN** the step is refused with `E7100`, and the shipped ERC-4626 provider instead uses `mint` with an exact allowance cap, which is enforced natively

### Requirement: Expired EOA transactions are cancelled
When the chain passes an approval's expiry while one of its EOA transactions is still pending, `apply` SHALL send a 0-value transfer from the holder to itself at the same nonce, within the approval's cancel fee ceiling, and record the step as dropped for expiry if the cancel lands, or included if the original lands first.

#### Scenario: Stuck supply after expiry
- **WHEN** an approved supply is still unconfirmed when the approval expires
- **THEN** `apply` replaces it with a 0-value self-transfer at the same nonce and the run ends without the supply

### Requirement: Native arguments must be meaningful
A native-argument enforcement SHALL count only when the argument is pinned in the encoded calldata and is not vacuous. A minimum of zero, a deadline of 2²⁵⁶ − 1, and a recipient other than the holder or a mandate-listed recipient are vacuous.

#### Scenario: Zero minimum output
- **WHEN** a swap call encodes `minAmountOut = 0`
- **THEN** the bound has no native enforcement and, on an EOA without another mode, the step is refused with `E7100`

### Requirement: The guard closes every atomic batch
Every Safe batch with state changes SHALL end with one call to the pinned `HpmPostConditionGuard` carrying every batch-guard check of its steps (deadline, codehashes, beacon codehashes, balance floors, max spends, balance deltas, zero allowances); nothing state-changing may follow it. A batch with no non-deadline check MUST be refused. On a chain where the guard is not deployed, Safe plans MUST fail closed with `E6101`.

#### Scenario: Post-condition fails at inclusion
- **WHEN** a trader donates assets to an ERC-4626 vault between the gate and inclusion so that the Safe's deposit mints fewer shares than the guard's balance-delta check requires
- **THEN** the whole `execTransaction` reverts and the Safe nonce is unchanged

#### Scenario: Guard not deployed
- **WHEN** the manifest's guard entry for the chain is predicted and no code exists at its address
- **THEN** a Safe plan fails with `E6101` stating that the guard is not deployed

### Requirement: Batch balance bounds are measured from a snapshot
Every Safe batch SHALL open with the guard's balance snapshot (transient storage, keyed by the Safe), and its max-spend and balance-delta checks SHALL be measured from that snapshot, so inflows between plan and inclusion can neither loosen nor tighten them.

#### Scenario: Inflow during the signing window
- **WHEN** 15 USDC of interest accrues to the Safe between the plan and inclusion while a swap in the batch returns 15 USDC less than its bound
- **THEN** the snapshot-relative balance-delta check still reverts the batch

### Requirement: INV-DS-07 Sequential holders advance one receipt at a time
On a sequential holder, each executable SHALL be one transaction, signed and broadcast only after the previous one's canonical receipt, a re-observation and a fresh simulation. The mandate MUST hold at every prefix of `hpm`'s own steps, against the history observed at each gate; a sequence that breaks it at any prefix MUST be refused with `E7102`.

#### Scenario: Approve then supply
- **WHEN** an EOA run contains `approve` then `supply`
- **THEN** the supply is gated, signed and sent only after the approve receipt is canonical with the proceed depth

#### Scenario: Unsafe prefix
- **WHEN** a sequence would exceed the mandate's drain limit after its second step
- **THEN** the plan refuses it with `E7102` and names the prefix

### Requirement: Safe transaction shape
A Safe executable SHALL be one `execTransaction` that delegate-calls the pinned `MultiSendCallOnly` with CALL-only inner calls and `safeTxGas`, `baseGas` and `gasPrice` of zero with no gas token or refund receiver; the only other shape SHALL be a nonce-burning rejection (an empty CALL from the Safe to itself). Success SHALL be checked at Safe level and on the post-state.

#### Scenario: Inner call fails
- **WHEN** one inner call of a signed Safe batch reverts at inclusion
- **THEN** the whole transaction reverts and the Safe nonce is not consumed

#### Scenario: Delegate call requested
- **WHEN** a bound call would require an inner DELEGATECALL
- **THEN** Safe lowering refuses it

### Requirement: Outstanding Safe transactions
`hpm` SHALL track every signed, unexecuted Safe transaction as a lease until it executes, is rejected or passes its guard deadline on chain time, MUST refuse to plan over a live lease (`E8107`), and SHALL offer a nonce-burning rejection. A signed Safe transaction SHALL expire on-chain through the guard's deadline. A complete signature set handed out of `hpm` SHALL be recorded as exported first and recovered from the Safe's execution logs for its transaction hash.

#### Scenario: Rejecting an outstanding transaction
- **WHEN** the user runs `hpm apply --reject-safe-nonce 7` while nonce 7 holds a signed, unexecuted batch
- **THEN** the owners sign and the submitter sends the rejection, the nonce is consumed and the lease becomes rejected

### Requirement: Plan approval binds intent and executables
A plan approval SHALL commit the intent id, every executable id in order, per-chain fee and cancel-fee ceilings, per-executable gas ceilings and an expiry, and the artefact SHALL carry the canonical intent set. A non-interactive approval MUST carry the full 32-byte digest; an interactive one types the first six hex characters of the digest `apply` computed.

#### Scenario: Approval covers every executable
- **WHEN** a plan has an approve and a supply executable
- **THEN** the approval digest changes if either executable id, any ceiling or the expiry changes

### Requirement: Apply recomputes the approval
`apply` MUST require the strategy file, refuse an artefact whose desired-state or provider digest differs from the file's, recompute the intent id from the intent set and every executable id and the digest from the artefact, refuse any mismatch with `E8100`, and gate with the file's mandate.

#### Scenario: Edited artefact
- **WHEN** a plan artefact's calldata is edited after approval
- **THEN** `apply` refuses it with `E8100`

### Requirement: Executable ids exclude fees and gas
An executable id SHALL commit the exact bytes, the sender or Safe pin, the nonce, the plan block number and hash, the deadline, step bounds with their modes and sealed code pins, and MUST exclude fees and the gas limit. A stuck transaction MAY be re-priced with the same bytes and nonce within the approved fee and gas ceilings without a fresh approval.

#### Scenario: Re-pricing a stuck transaction
- **WHEN** a broadcast transaction is not included and the user raises its fee within the approved ceiling
- **THEN** the replacement keeps the bytes and nonce and needs no new approval

#### Scenario: Fee above the ceiling
- **WHEN** the replacement fee would exceed the approved ceiling
- **THEN** signing is refused with `E8104`

### Requirement: INV-DS-11 Changed bytes or intent need a fresh approval
Any change to an approved executable's bytes or to the plan's intent SHALL require a fresh plan and approval. `apply` MUST NOT re-plan: it executes the approved artefact or aborts.

#### Scenario: Market moved before signing
- **WHEN** the gate simulation of an approved swap fails its minimum output at the gate block
- **THEN** the run aborts with `E8102` and the user re-plans and approves the new plan

### Requirement: Gate before every signature
Before signing executable k, `apply` SHALL confirm that executables before k are canonical at the proceed depth (`E8103`), pin a gate block at or after the plan block whose timestamp is within 120 s of the current time on either side (an old gate block and one from the future both fail closed), re-observe what k touches, re-check its preconditions and gate (`E8102`), simulate the exact bytes from k, and simulate the signed bytes from the real submitter within the fee and gas ceilings (`E8104`).

#### Scenario: Balance spent elsewhere
- **WHEN** the holder's USDC was moved out between the plan and the gate of the supply step
- **THEN** the gate fails with `E8102` and nothing is signed

#### Scenario: Previous step not yet deep enough
- **WHEN** the approve receipt has one confirmation and the proceed depth is two
- **THEN** the supply waits, and signing it early is refused with `E8103`

### Requirement: Approval validity window
Every deadline argument and the guard deadline SHALL equal the approval expiry: the plan block timestamp plus the validity, by default 1,800 s for an EOA holder and 86,400 s for a Safe. Once the gate block timestamp or the local clock passes the expiry, `apply` MUST refuse with `E8101`.

#### Scenario: Expired approval
- **WHEN** `hpm apply` runs 40 minutes after an EOA plan approved with the default validity
- **THEN** it refuses with `E8101` and asks for a new plan

### Requirement: Durable state store
`hpm-runtime` SHALL keep resource state in `state.redb` with five tables: `meta`, `bindings`, `pending`, `earmarks` and `runs`. Runs, earmark reservations and active-run holds SHALL be keyed by the approval digest, so two plans of the same intent never share a run. Records SHALL carry a schema version; a store version mismatch MUST fail with `E8105`, and a second process opening the store MUST get a lock error. The chain SHALL remain the source of truth.

#### Scenario: Re-plan after an aborted run
- **WHEN** a run aborts and the user plans and approves the same intent again
- **THEN** the new run has its own key, and releasing the old run's reservations leaves the new run's untouched

#### Scenario: Two processes
- **WHEN** a second `hpm apply` starts while one holds the store
- **THEN** the second exits with a lock error and changes nothing

### Requirement: INV-DS-09 Pending record before broadcast
No create, and no other executable, SHALL be broadcast before its pending record is durable. The order SHALL be gate, sign, signed-bytes simulation, pending record, journal row with the raw signed bytes, send, receipt and settle, each durable before the next, so that recovery is idempotent. An envelope or signed Safe transaction exported for external signing or submission SHALL be recorded as exported before it leaves `hpm`.

#### Scenario: Wallet broadcasts an exported envelope itself
- **WHEN** an exported envelope is signed and broadcast by a hardware wallet and `hpm` is never given the bytes
- **THEN** recovery finds the transaction by the holder's nonce, compares its calldata with the executable and settles it

#### Scenario: Crash after the pending write
- **WHEN** the process dies after writing a pending record and before reserving the journal row
- **THEN** recovery marks the record abandoned and the run resumes that step with a fresh gate

### Requirement: Settlement after the finality depth
A receipt SHALL let the next executable proceed after `proceed_confirmations` (default 2) and SHALL be recorded, creating bindings, making earmarks spendable and updating the basis, in one state transaction only after `settle_confirmations` (Base 10, Ethereum 3, explicit local-fork mode 1 and 1). Records younger than the chain's `safe` head SHALL be re-verified by block hash at every plan.

#### Scenario: Mint receipt settles
- **WHEN** a CL mint receipt reaches 10 confirmations on Base
- **THEN** the binding with the minted token id is written in the same transaction that marks the pending record settled

### Requirement: Crash recovery converges
After a crash at any point between approval and settlement, `hpm apply` SHALL recover from the durable records and converge without spending twice, leaving an allowance behind or orphaning a resource: abandoned steps resume with a fresh gate, journaled signed bytes are re-sent or their nonce resolves, and included receipts settle idempotently.

#### Scenario: Killed after the approve receipt
- **WHEN** the process is killed after the approve receipt and before the supply
- **THEN** a restarted `hpm apply` gates and sends the supply, or a fresh plan uses the allowance, and no allowance is left at the end

#### Scenario: Killed between mint and binding
- **WHEN** the process is killed after the mint receipt and before settlement
- **THEN** the restart decodes the token id from the receipt, writes the binding, and the next plan stakes the position

#### Scenario: Killed between EOA compounding rounds
- **WHEN** the process is killed after a harvest settled and before the swap-and-add round
- **THEN** the earmarked proceeds survive and the next plan builds the buckets from them

### Requirement: Reorgs and reverts
A reorg that removes an included transaction SHALL return its pending record to broadcast. A reorg of a settled record's block before the `safe` head SHALL remove the bindings and unspent earmarks it created. A reverted transaction SHALL abort the run, and the next plan SHALL re-derive everything from chain state.

#### Scenario: Harvest receipt reorged out
- **WHEN** the block holding a settled harvest receipt is reorged out before the `safe` head
- **THEN** its unspent earmarks are removed and its pending record returns to broadcast

### Requirement: Read-back after apply
After settlement, every `verify` read-back of the applied transitions SHALL be evaluated at a block at or after the last receipt. A mismatch MUST be reported as `E7104` and as drift in the next plan.

#### Scenario: Allocation parked by the voter
- **WHEN** the voter books an allocation for a gauge as idle instead of routing it
- **THEN** the read-back reports `E7104` for that gauge

### Requirement: INV-DS-04 Plan after apply is empty
After successful apply and settlement with unchanged desired and observed state, the next plan SHALL contain no executable or blocked intent for the converged changes. A due harvest or a remaining Spendable harvest share MAY open a policy round. Time-gated intents, residual earmarks and dust MAY carry.

#### Scenario: Re-plan after a supply
- **WHEN** example 01 is applied on a fork and `hpm plan` runs again
- **THEN** the plan reports no changes

### Requirement: Policies are evaluated on observed state
A compound policy SHALL be evaluated at the pinned block from observed values only: accrued value from the provider's harvest estimates, principal from its valuation holdings, both priced at reference prices in the base currency, and cost from the gas price, gas hints or simulated gas, and the L1 fee, counting both rounds on a sequential holder. No rate or other live input SHALL come from the user. Each source of a policy SHALL be decided on its own.

#### Scenario: Below the threshold
- **WHEN** the observed rewards of a policy's source are worth less than the threshold for its principal and cost
- **THEN** the plan reports no changes for the policy

#### Scenario: Shared policy decides per source
- **WHEN** three stakes share one compound policy and two of them are above their thresholds
- **THEN** the plan harvests exactly those two, in the same round, and the third waits

### Requirement: Due sources share the swap batch
The swap batch's gas SHALL be charged as `⌈swap_batch_gas / n_due⌉` to each due source on its chain. The due set SHALL be the largest set of candidates (sources of every policy on that chain with something accrued and the minimum interval passed) in which every member passes its own threshold at that share, found by dropping failing candidates until none fails.

#### Scenario: Batch share after a candidate drops out
- **WHEN** three stakes are candidates, one fails its threshold even with a third of the swap batch's gas, and the other two pass with half of it
- **THEN** those two are due, each charged half of the batch, and the plan is the same whatever order the stakes are listed in

### Requirement: Only harvests that can run share the batch
A source's harvest SHALL run only when the diff has no blocked entry for that source other than `E6103`, and only such a source SHALL be a candidate for the swap-batch share; the plan SHALL pass the blocked sources, with their codes, to the policy step. A due harvest that an atomic holder's preview, resolution, binding or simulation removes SHALL be added to them, and the decision SHALL re-run without it; each decision SHALL spend a projected proceed only for a source due in it.

#### Scenario: Blocked harvest is not a candidate
- **WHEN** two stakes each have a principal of 0, rewards worth 40 and a harvest cost of 1, the swap batch costs 2, the fee-drag limit is 5 %, and one stake's harvest is blocked because an operator is approved on it (`E6113`)
- **THEN** the other stake is tested alone, at a cost of 3, and is not due, because 3 exceeds 5 % of 40; had the blocked stake been counted, the cost would have been 2, exactly 5 %, and the harvest would have been due

#### Scenario: Safe preview blocks a due harvest
- **WHEN** two stakes on a Safe each have a principal of 0, rewards worth 40 and a harvest cost of 1, the swap batch costs 2, the fee-drag limit is 5 %, both are due at a cost of 2, and the preview cannot simulate one stake's claim
- **THEN** that harvest is blocked with the preview's code and its projected proceeds are discarded, the other stake is re-tested alone at a cost of 3 and is not due, the plan holds no harvest, and no bucket spends either stake's projected proceeds

### Requirement: Policy rounds open only on harvests
A policy round SHALL be opened per policy and chain, only by a due harvest of a source on that chain or by Spendable harvest earmarks of the policy on that chain; residual earmarks (swap surplus, the excess over projected proceeds) and dust SHALL be spent only in an opened round and otherwise carry without an executable.

#### Scenario: Only swap surplus is left
- **WHEN** the last compounding round left 3 AERO of swap surplus and no harvest is due
- **THEN** the plan lists the carried surplus and contains no executable

#### Scenario: Harvest on another chain
- **WHEN** a policy whose only leg is `"source"` has a stake on Base with a due harvest and a position on Ethereum with residual earmarks
- **THEN** the plan opens a round on Base only, and the Ethereum residuals carry without an executable

#### Scenario: Harvest earmarks not yet settled
- **WHEN** no harvest is due and a policy's only harvest earmarks are still unsettled, because their receipt is not yet at the settlement depth
- **THEN** the plan opens no round for the policy and contains no executable for it, and the first plan after the earmarks become Spendable opens the round

### Requirement: Follow-up updates are dependencies
When the update an action's `followed_by` appends is blocked by its own inputs, an attribute it names observed unavailable or one of its preconditions failing, the action MUST be blocked with the same code, and a policy bucket that would fund a blocked increase SHALL carry with that code. A blocked action SHALL NOT block an update of the attribute itself.

#### Scenario: Named pool fails its pin before a compounding increase
- **WHEN** a stake's policy bucket would increase it and one of its named pools no longer matches its code pin at the plan block
- **THEN** the increase, the allocation and any term extension of that stake are blocked with `E6101`, the bucket carries with `E6101`, and the stake's harvest is blocked too, so its revenue stays unclaimed until the pin matches again

#### Scenario: Gauge stops being live
- **WHEN** a stake's policy bucket would increase it and the gauge of one of its pools, given by address, is no longer activated
- **THEN** the allocation update fails its precondition with `E6103`, the increase and any term extension are blocked with `E6103`, the bucket carries with `E6103`, and the stake's harvest still runs

### Requirement: No create while a code pin fails
A create MUST be blocked while a desired attribute fails its code pin, with the pin's code.

#### Scenario: Create while a named pool fails its pin
- **WHEN** a stake that does not exist yet declares `initial` and an allocation to a named pool whose code no longer matches its pin
- **THEN** the create is blocked with `E6101` and no AERO is locked

### Requirement: Follow-up groups are re-checked at the gate
Apply SHALL re-check the attributes and the preconditions of a `followed_by` group at the gate of every executable of the group, before it is signed.

#### Scenario: Gauge dies between plan and gate
- **WHEN** an EOA plan increases a stake and re-allocates it, and before the increase's gate the gauge of one of its pools stops being live
- **THEN** the increase's gate fails with `E8102` and the increase is never signed

### Requirement: Code pins are re-checked at the gate of a create and an update
Apply SHALL re-read, at the gate block of an executable that creates a resource or writes an attribute, the code pins of the attributes it creates or writes, a named pool's and its implementation's included, and SHALL refuse to sign it when one fails (`E8102`), as it does for a `followed_by` group.

#### Scenario: Pool pin fails before a stake is created
- **WHEN** an EOA plan creates a stake allocated to a named pool, and the pool's code stops matching its pin between the plan and the create's gate
- **THEN** the create's gate fails with `E8102`, nothing is signed and no AERO is locked

#### Scenario: Pool pin fails before a re-weight
- **WHEN** a plan re-allocates a stake with no increase or term extension, and one of its named pools stops matching its pin between the plan and the allocation's gate
- **THEN** the allocation's gate fails with `E8102` and the allocation is never signed

### Requirement: Threshold harvest rule
A harvest SHALL be due iff `accrued > 0`, `accrued² ≥ cost · (2 · principal + cost)`, `cost · 10⁴ ≤ accrued · max_fee_drag_bps`, and at least `min_interval_secs` have passed since the source's newest harvest earmark, of any policy. Unpriced estimate tokens SHALL count as zero value. Formal targets: Kernel D `compound_threshold_met` and `fee_drag_within_bps`, which are the exact inequalities and therefore hold at zero cost with nothing accrued; the `accrued > 0` clause keeps such a plan empty.

#### Scenario: Threshold boundary
- **WHEN** a position has a principal of 100,000 USDC, a harvest cost of 2 USDC and the default fee-drag limit, so that `cost · (2 · principal + cost) = 400,004`
- **THEN** no harvest is due at 632 USDC accrued (632² = 399,424) and a harvest is due at 633 USDC (633² = 400,689)

#### Scenario: Unpriced reward token
- **WHEN** a position's only accrued reward is a token with no reference price
- **THEN** its accrued value counts as zero and no harvest is due

#### Scenario: Nothing accrued at zero cost
- **WHEN** a local node charges no gas and a policy's source has accrued nothing
- **THEN** no harvest is due and the plan contains no executable

### Requirement: Earmarks follow policy edits
Earmarks SHALL belong to a policy by name and record the policy version that split them. When a policy's legs change, its unspent earmarks SHALL be re-split by the new legs; when the policy or the earmark's source position is removed, or the source no longer attaches the policy, they SHALL be released to free inventory with `W6114`. Each change SHALL be a state-only operation committed in the intent id and recorded as a spend, so conservation holds.

#### Scenario: Leg shares edited
- **WHEN** a policy's legs change from 80/20 to 70/30 while 10 AERO of its earmarks are unspent
- **THEN** the next plan re-splits those earmarks 7/3 as a state-only change and builds buckets from the new split

#### Scenario: Source attaches another policy
- **WHEN** a stake that referenced `policy.revenue` now references `policy.other` while 4 AERO of its `revenue` earmarks are unspent
- **THEN** the next plan releases those 4 AERO to free inventory with `W6114` as a state-only change

### Requirement: Releases name their source
A release SHALL be one operation per removed policy, and one per (policy, source) that names the source when a source is removed or detached, so a detached source releases only its own earmarks. A release SHALL take precedence over a re-split of the same earmark.

#### Scenario: One source leaves a shared policy
- **WHEN** three stakes share `policy.revenue`, each with unspent earmarks, and one of them drops its `compound` line
- **THEN** the next plan releases only that stake's earmarks, naming the stake in the operation, and the other two stakes' earmarks stay spendable

### Requirement: Receipt proceeds split across legs
Each proceed (source, origin, asset, amount) SHALL be split at settlement across the policy's legs in declaration order by integer floor shares, with the remainder to the last leg, giving one earmark per leg. The split SHALL need no price. Formal target: Kernel D `split_exact_u128`.

#### Scenario: 80 / 20 split of seven units
- **WHEN** a claim yields 7 base units of a token under legs of 8000 and 2000 bps
- **THEN** the first leg's earmark receives 5 units and the second 2 units

#### Scenario: Origin is kept
- **WHEN** a stake claim pays fees from three pools
- **THEN** every earmark records the pool it came from

### Requirement: Buckets per destination
Per leg, spendable earmarks SHALL form buckets: one per earning position for `source` (target: its `absorbs`), one for a position (its `absorbs`), one per member of a set (equal or explicit weights, members in ascending resource-address order), one per asset or one converted to `as` for a recipient, and one converted to `as` for `hold`. A position bucket SHALL become an increase of that position.

#### Scenario: Source leg on a stake
- **WHEN** the 80 % leg holds USDC, WETH and AERO earmarks from one stake
- **THEN** one bucket targets AERO for that stake, the AERO is used as is, the other tokens are swapped to AERO, and the stake is increased by the result

### Requirement: By-origin weights
With `weights = "by_origin"`, an earmark whose origin pool's tokens include a member's `absorbs` asset SHALL be split equally over the matching members in ascending order. Revenue from pools with no matching member SHALL follow `unmatched`: `pro_rata` spreads it over fed members by the base-currency value of their matched revenue at the pinned block; `source` moves it to a bucket of the source that earned it; `hold` releases it.

#### Scenario: Revenue from a matching pool
- **WHEN** 3 of 8 USDC of a stake's revenue come from the USDC / NVDAc pool and the 20 % leg goes by origin to `position.mag7`
- **THEN** 0.6 USDC of it is bucketed for `position.mag7["nvda"]`

#### Scenario: Revenue from a pool with no matching vault
- **WHEN** revenue arrives from a cbBTC / USDC pool, which matches no vault, and the NVDAc, GOOGLc and METAc vaults received matched revenue worth 6, 3 and 1 USDC
- **THEN** that unmatched revenue is split 60 / 30 / 10 across those three vaults

### Requirement: Shared policies pool their legs
In a policy with several sources, the earmarks of every source in the round SHALL form the leg buckets together, and the by-origin `pro_rata` weights SHALL count the matched revenue of every source; only the `source` buckets SHALL be per source.

#### Scenario: Unmatched revenue of one source in a shared policy
- **WHEN** a stake whose pools match no vault shares a by-origin policy with stakes whose revenue matched the NVDAc and GOOGLc vaults in the round
- **THEN** its unmatched revenue is spread over those two vaults by the other stakes' matched value; the same stake with an inline copy of the policy would carry it (`W6111`)

### Requirement: Pro-rata spread needs prices
If any price needed for the pro-rata weights is unavailable, or every weight is zero, the unmatched revenue of that round SHALL carry over (`E6107` or `W6111`) instead of being spread. Set members that receive nothing in a round SHALL be listed as unfed (`W6110`).

#### Scenario: Missing price
- **WHEN** no reference price is available for one fed vault's matched revenue token
- **THEN** the unmatched revenue carries over to a later round with `E6107`, and matched revenue still moves

### Requirement: Dust carries over
A bucket worth less than its leg's `min`, or less than the economic minimum `⌈cost · 10⁴ / max_fee_drag_bps⌉` of its destination actions, SHALL carry over with its earmarks still spendable (`W6111`). Formal target: Kernel D `min_economic_amount`.

#### Scenario: Small vault bucket
- **WHEN** a vault bucket is worth 0.30 USDC and the deposit costs 0.05 USDC at a 500 bps fee-drag limit
- **THEN** the bucket carries over, because the economic minimum is 1 USDC

### Requirement: Distribution conserves every unit
Every bucket round SHALL satisfy `received = Σ moved + carried` in integer units, and every earmark write SHALL satisfy `received = remaining + reserved + Σ spent` with `remaining ≥ 0`; a violation MUST abort the write. Formal target: Kernel D `verify_round_conservation`.

#### Scenario: Attempted over-spend of an earmark
- **WHEN** a settlement would record spends that exceed an earmark's received amount
- **THEN** the state write fails and nothing is recorded

### Requirement: Recipient legs move only earmarked proceeds
A recipient leg SHALL move only earmarked proceeds, never principal, as an exact transfer to the mandate-listed address within the outflow cap over the rolling period (per recipient and asset, in native units, counted from on-chain transfer logs, not local records). A leg over its cap MUST carry with a reason, and the gate SHALL check the cap again, against the logs at its own block, before each transfer is signed. The plan SHALL print the recipient address in full.

#### Scenario: 10 % recipient leg
- **WHEN** a policy has a third leg `{ share = bps(1000), to = recipient.savings, as = asset.usdc }` and 50 USDC of proceeds settle
- **THEN** on an EOA holder the next plan converts that leg's bucket to USDC and transfers exactly its amount to the listed address

#### Scenario: Cap reached
- **WHEN** the transfers to a recipient in the current period already equal its cap
- **THEN** the leg's bucket carries with a reason naming the cap

#### Scenario: New data directory
- **WHEN** the user plans from a fresh `--data-dir` after a cap was used up from another one
- **THEN** the cap still counts the earlier transfers, because they are read from chain logs

### Requirement: The cap bounds hpm's own payouts
The outflow cap SHALL bound `hpm`’s own payouts against transfers observed up to the gate block. The sealed ERC-20 transfer calldata SHALL specify the exact amount for either holder. A Safe’s `SnapshotMaxSpend` check SHALL bound the batch’s net decrease per asset. An inflow within the batch can offset an outflow in that check. The next plan SHALL count transfers another process makes after the gate block.

#### Scenario: Transfer by another process after the gate
- **WHEN** a plan transfers 600 USDC under a 1,000 USDC cap whose window holds 300 USDC at the gate block, and another process sends the recipient 200 USDC after the gate block and before the transfer is included
- **THEN** the transfer is included as approved, the window then holds 1,100 USDC, and the next plan counts all of it and admits no payout to that recipient while the window holds more than 1,000 USDC

### Requirement: Recipient buckets are in one capped asset
Every recipient bucket SHALL have the leg's `as` as its target, an ERC-20 asset the plan mandate caps for that recipient, so proceeds in any other asset, native ones included, SHALL be converted before they are paid. A recipient bucket whose observed total could not be read, or whose recipient and asset a hand-built mandate does not cap, MUST carry (`E6001`).

#### Scenario: Native fees on a recipient leg
- **WHEN** a recipient leg with `as = asset.usdc` receives WETH fees that arrive as native ETH
- **THEN** the ETH is wrapped and swapped to USDC with the rest of the leg's bucket, and the transfer is checked against the USDC cap

#### Scenario: Log read fails
- **WHEN** the window's `Transfer` logs for a capped recipient cannot be read at the pinned block
- **THEN** the recipient bucket carries with `E6001` and nothing is transferred

### Requirement: Outflow caps count the whole plan
The outflow-cap check SHALL test, against the plan mandate's one cap for the recipient's address and the bucket's ERC-20 asset, the sum of that token's `Transfer` logs from the holder to that address in the cap's window `(t − period_secs, t]` up to the pinned block, plus every payout to the same address and asset on that chain that the plan already admitted, from any policy, in canonical order (policy name, leg, bucket id), plus this payout.

#### Scenario: Two policies paying one recipient
- **WHEN** two inline policies each have a 300 USDC bucket for `recipient.savings`, whose cap is 1,000 USDC per period and whose logs already show 600 USDC
- **THEN** the first bucket in canonical order is transferred and the second carries with a reason naming the cap

#### Scenario: Transfer just outside the window
- **WHEN** a recipient's cap is 1,000 USDC per 86,400 s and the holder sent it 900 USDC in a block 86,401 s before the pinned block
- **THEN** that transfer is not counted and a 600 USDC bucket is transferred

#### Scenario: Transfer lands between plan and gate
- **WHEN** a plan admits a 600 USDC transfer under a 1,000 USDC cap whose window held 300 USDC, and another process sends the recipient 200 USDC before the transfer's gate
- **THEN** the gate reads 500 USDC in the window, refuses the transfer with `E8102`, and the run stops before signing it

### Requirement: Payouts are admitted after routing
A payout SHALL be admitted against its cap after routing, at its exact amount: the bucket's inputs already in the leg's `as` plus the enforced minimums of its conversion swaps. A rejected payout SHALL carry its whole bucket, and the plan SHALL contain none of its conversion swaps, so its inputs stay spendable earmarks; no payout SHALL be split.

#### Scenario: Converted payout over its cap
- **WHEN** a recipient leg's bucket holds 30 USDC and AERO that routing converts to USDC with an enforced minimum of 80 USDC, the cap is 100 USDC per period, and the window holds nothing
- **THEN** the exact payout is 110 USDC, over the cap, so the transfer is blocked with `E6103`, the plan holds no swap of that AERO, and the bucket's USDC and AERO earmarks stay spendable

### Requirement: Admission finalizes payout intents before binding
The planner SHALL route payout candidates even when they hold zero units of the target asset. Admission SHALL emit the final typed intent set and execution order. Binding and identity calculation SHALL use those outputs.

#### Scenario: Payout funded entirely by conversion
- **WHEN** a recipient bucket holds only AERO and routing converts it to USDC with an enforced minimum of 80 USDC under an unused cap of 100 USDC
- **THEN** the final intent set includes one executable transfer of 80 USDC, ordered after its approval and swap, and the approved calldata and identities use that final transfer

### Requirement: Swap surplus stays with its destination
Swap output above the enforced minimum SHALL be earmarked from the receipt as a residual earmark locked to the destination of the bucket that paid for the swap, and spent with that destination's next opened policy round.

#### Scenario: Swap returns more than the minimum
- **WHEN** a bucket's swap to AERO returns 3 AERO more than its enforced minimum
- **THEN** the 3 AERO become a residual earmark locked to the same stake, and the next plan has no executable for it until the stake's next harvest round

### Requirement: Swap surplus is measured per receipt and token
Swap surplus SHALL be measured per receipt and output token, from the token's transfers to the holder whose sender is a swap's venue or one of its pools and that no harvest rule books, less the enforced minimums of every bucket that swapped into that token. When a step of the same executable that is neither a bucket's swap nor a harvest yields the output token, no surplus of that token SHALL be booked (requirement "Surplus is booked only from attributed swaps").

#### Scenario: Two buckets share one output token
- **WHEN** a Safe batch claims 5 AERO from a reward manager and swaps two stakes' buckets, with enforced minimums of 60 and 40 AERO, in one router call that delivers 110 AERO
- **THEN** the claim's 5 AERO is not counted, the 10 AERO of surplus is split 6 and 4, and each part is a residual earmark of its stake with its own key

### Requirement: Surplus is booked only from attributed swaps
Surplus of a token SHALL be booked from a receipt only when every step of its executable that can deliver that token to the holder is a bucket's swap or a harvest. When a funding swap, or any other step that is neither a bucket's swap nor a harvest, delivers it, no surplus of that token SHALL be booked from that receipt.

#### Scenario: Funding swap beside a bucket swap
- **WHEN** one router call swaps a bucket into AERO with an enforced minimum of 100 AERO and, for a stake the plan creates, swaps USDC into 50 AERO outside any bucket, and the call delivers 150 AERO
- **THEN** no AERO surplus is booked from that receipt, so none of the funding swap's 50 AERO is earmarked

### Requirement: Pooled swap surplus is split by input
The surplus of an output token SHALL be split over the buckets that swapped into it by their enforced minimums, then inside each bucket over its input assets by the swaps' enforced minimums (a native input counting as the wrapped token it is wrapped into), then over sources by input amount, each step with the remainder to the last entry in ascending order. Each part SHALL be a residual earmark of its own source, locked to its bucket's destination, under a key no other part of the receipt shares.

#### Scenario: Three sources over two input assets
- **WHEN** one bucket swaps two assets into AERO with enforced minimums of 70 and 30, the first asset's inputs being 3 units from the first source and 5 from the second, the second asset's 1 unit from the second source and 2 from the third, and 17 AERO of surplus settles
- **THEN** the assets get 11 and 6, and the sources get 4 and 7 of the first part and 2 and 4 of the second, four residual earmarks

#### Scenario: A source leaves after a pooled swap
- **WHEN** two stakes share a policy, one position-leg bucket swaps 6 USDC of the first stake's earmarks and 4 USDC of the second's, the swap settles 10 units of surplus, and then the second stake drops its `compound` line
- **THEN** settlement records residual earmarks of 6 and 4 units for the two stakes, both locked to the destination, and the next plan releases exactly the second stake's 4 units with `W6114`

### Requirement: Atomic holders spend simulated proceeds in the same batch
On an atomic holder, a due harvest SHALL be simulated first as a preview at the pinned block (at most once per plan), and its proceeds, less a haircut equal to the mandate’s slippage limit, MAY be spent in that batch up to an inclusion-enforced lower bound per source, origin, asset and leg. Uncovered proceeds SHALL be available to consume through receipt-backed earmarks. A shortfall found by the gate simulation SHALL abort the run before broadcast.

#### Scenario: Safe compounding batch
- **WHEN** a harvest is due on a Safe and the producer enforces the projected input shares at inclusion
- **THEN** one batch claims, swaps, increases and allocates, opened by the snapshot and closed by the guard

### Requirement: Safe policy passes use frozen preview eligibility
Each Safe policy pass after preview SHALL filter candidate sources to the successful preview set before computing their swap-batch share. An empty preview set SHALL keep the due set empty for that plan.

#### Scenario: Repricing would add an unpreviewed harvest
- **WHEN** two Safe sources have zero principal, rewards worth 100 and 40, harvest costs of 2 each and a fee-drag limit of 10%, the swap batch estimate of 6 makes only the first source due, and simulation reprices the swap batch to 2
- **THEN** the first source is tested with the full batch cost of 2 and remains due. The second source stays unclaimed and contributes no projected bucket inputs

### Requirement: Projected proceeds settle into earmarks
Settlement SHALL split each actual receipt proceed across the declared legs before applying executed projected debits. Debits SHALL match shares by source, origin, asset and leg in receipt log order. A share on a leg without a matching executed debit SHALL remain `Harvest`. A leg with executed projected debits SHALL record its own spent amount and retain each positive remainder as `Residual`.

#### Scenario: Claim larger than projected
- **WHEN** a Safe batch spent 99.5 AERO of projected emissions across all legs and their actual shares cover those debits out of the receipt’s 100.2 AERO
- **THEN** spends sum to 99.5 AERO and the legs’ residuals sum to 0.7 AERO

#### Scenario: One Safe payout is capped
- **WHEN** a Safe harvest returns 100 units for an equal source and recipient split, the source spends its projected 50 units, and the recipient fails its payout cap
- **THEN** settlement records 50 spent by the source and 50 unspent `Harvest` for the recipient

### Requirement: Projected debits require per-leg coverage
The plan SHALL spend projected credits only under enforced per-leg bounds. The gate SHALL refuse a batch whose simulated shares fall below its debits. If an included receipt still fails coverage, settlement SHALL atomically pause the run with the canonical receipt and its holds preserved.

#### Scenario: Multiple planned debits share a packed router call
- **WHEN** separate swaps spend projected inputs through commands in the same router call
- **THEN** each debit has its own final intent, inner call and command reference, with each enforcing check before the packed call and the summed debits within each leg’s bound

#### Scenario: A batch uses an attributed prefix check
- **WHEN** a pinned producer’s attributed delivery is covered by an assertion against the opening snapshot
- **THEN** the assertion executes after that producer and before every dependent debit, the snapshot remains available, and the final guard closes the batch

#### Scenario: An artefact changes coverage without changing calldata
- **WHEN** an approved Safe batch’s coverage evidence refers to a different command or producer, or omits a projected debit, with its transaction bytes unchanged
- **THEN** apply rejects the altered coverage with `E8100` before signing

#### Scenario: The producer can change the log partition
- **WHEN** a producer guarantees two units in total but may emit two one-unit proceeds logs for an equal split
- **THEN** the first leg has no enforceable one-unit credit. It waits for receipt-backed input, even if simulation produced one two-unit log

#### Scenario: Canonical reconciliation remains unresolved
- **WHEN** an included receipt fails per-leg reconciliation
- **THEN** the durable reconciliation-required state retains its canonical receipt and reservations. Automatic recovery pauses with no rebroadcast, further writes on that holder and chain, or fabricated earmarks

#### Scenario: A receipt has sufficient total proceeds but a leg falls short
- **WHEN** a policy splits each of two one-unit receipt logs equally with remainder to the last leg, and the first leg has an executed projected debit of one unit
- **THEN** settlement refuses the debit with `E7105` and leaves the records untouched
