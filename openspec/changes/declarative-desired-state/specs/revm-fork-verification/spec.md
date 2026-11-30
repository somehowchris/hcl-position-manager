## Purpose

Defines how `hpm` proves its plans before and after signing: in-process simulation of the exact lowered bytes under the chain's current rules, and fork proofs that execute real signed transactions from fresh keys without impersonation or state cheats.

## ADDED Requirements

### Requirement: Simulation follows Base's current rules
`hpm-sim` SHALL run revm `43.0.3` with `base-common-evm` and `base-common-chains` at Base commit `990694f`, the commit `base-anvil` v1.5.1 is built from, and SHALL resolve Base upgrades up to and including Denim (activated at timestamp 1,793,901,600). An xtask check MUST fail when that commit differs from `BASE_NODE_COMMIT` in `scripts/base-anvil/install.sh`.

#### Scenario: Post-Denim block
- **WHEN** a Base block after the Denim timestamp is simulated
- **THEN** the simulator applies Denim rules and certifies the step

#### Scenario: Pins drift apart
- **WHEN** the Base commit in the workspace manifest differs from `BASE_NODE_COMMIT` in the install script
- **THEN** the xtask check fails

### Requirement: B20 steps are certified in-process
Steps that touch Base B20 precompile tokens SHALL be simulated and certified in-process; no RPC-side or vendor simulation SHALL certify any step. A step MUST be refused with `E7103` when its block's Base upgrade is above the supported ceiling or when the window from the plan block to the approval expiry crosses a scheduled upgrade.

#### Scenario: Vault deposit of a tokenized stock
- **WHEN** a plan deposits NVDAc, a B20 token, into a Makina depositor
- **THEN** `hpm-sim` executes the transfer and deposit in-process and the step carries a certificate

#### Scenario: Approval window crosses an upgrade
- **WHEN** a Safe plan's 24-hour approval window crosses a scheduled Base upgrade
- **THEN** the affected steps are refused with `E7103`

#### Scenario: Unknown upgrade
- **WHEN** a block reports a Base upgrade beyond Denim
- **THEN** simulation fails closed with `E7103`

### Requirement: Upgrades the pinned commit does not schedule are detected
Every Base observation and gate SHALL check the pinned Base predeploys' codehashes against the manifest and compare one version-sensitive B20 read executed by `eth_call` and by `hpm-sim` at the same block; any difference MUST fail with `E7103`. A scheduled CI job SHALL compare the pinned upgrade schedule with the latest upstream release. The RPC result SHALL only detect divergence, never certify a step.

#### Scenario: Node and simulator disagree
- **WHEN** the canary read returns different bytes from the node and from `hpm-sim` at the gate block
- **THEN** the gate fails with `E7103` and nothing is signed

### Requirement: Sequence simulation checks measured deltas
Simulating a round SHALL execute its executables in order on one state, check every step bound against the measured balance and allowance deltas of that step (never against caller-supplied outputs), check the mandate after each step, stop at the first blocking prefix (`E7102`), and issue one certificate per executable plus a digest over the sequence.

#### Scenario: Second step breaks a bound
- **WHEN** the second of three EOA steps receives less than its declared minimum in simulation
- **THEN** the sequence stops at step two, step three is not simulated, and the plan shows the step as blocked

### Requirement: Signed bytes are simulated before broadcast
Before broadcast, `hpm-sim` SHALL decode the signed EIP-2718 transaction, accept only type 2 without an authorization list and with an access list that is empty or equal to the derived one, recover its signer, require that it equals the approved submitter and that the decoded call equals the approved executable, execute it with its own nonce, gas and fees, and compute the Base L1 fee from the exact bytes. The result SHALL be the executable's gate certificate.

#### Scenario: Externally signed transaction with an authorization list
- **WHEN** an exported envelope comes back as a type-4 transaction carrying an EIP-7702 authorization
- **THEN** signed-bytes simulation refuses it and nothing is broadcast

#### Scenario: Externally signed transaction with other calldata
- **WHEN** an exported envelope comes back signed but with different calldata
- **THEN** signed-bytes simulation refuses it and nothing is broadcast

### Requirement: Safe batches are simulated as executed
Safe simulation SHALL check that the `execTransaction` calldata equals the built one, that the last inner call is a CALL to the guard with nothing state-changing after it, that the Safe gas fields are zero, which of `ExecutionSuccess` and `ExecutionFailure` was emitted, and each inner ERC-20 call's boolean return. Submitter gas MUST NOT count as holder drain. A `simulateAndRevert` preview MUST NOT certify.

#### Scenario: Preview before signatures
- **WHEN** a Safe batch is previewed through `SimulateTxAccessor` before owners sign
- **THEN** the preview is shown but the executable is certified only by simulating the signed `execTransaction` from the submitter

#### Scenario: Inner token transfer returns false
- **WHEN** an inner ERC-20 call in a Safe batch returns `false` without reverting
- **THEN** the simulation blocks the batch

### Requirement: Gas limits come from simulation
An executable's gas limit SHALL be the smallest non-failing limit found by simulation, multiplied by 1.2, rounded up and capped at the block gas limit. Node gas estimates MUST NOT set a gas limit.

#### Scenario: Router swap
- **WHEN** a Metarouter swap round is simulated
- **THEN** its gas limit is derived from the simulated minimum non-failing limit, not from `eth_estimateGas`

### Requirement: Proceeds are projected from simulated logs
Simulation SHALL apply the step's receipt rules to the simulated logs, with the same pure decoder that settlement uses, add native value the holder receives from rule emitters, and reconcile the total per asset with the holder's measured balance change. A mismatch, or a proceed paid to anyone other than the holder, MUST block the step with `E7105`.

#### Scenario: Claim paid to another address
- **WHEN** a stake claim's simulated events pay a recipient other than the holder
- **THEN** the step is blocked with `E7105`

### Requirement: Value leaves the holder only to declared parties
From each simulated step's trace, every ERC-20 transfer or approval, ERC-721 transfer or approval, and native value leaving the holder SHALL go to that step's pinned call target or approved spender, or to a mandate-listed recipient; anything else MUST block the step with `E7105`, whatever the provider declared.

#### Scenario: Local provider pays a third party
- **WHEN** a local provider's call makes the holder transfer tokens to an address that is neither the call target, an approved spender nor a mandate recipient
- **THEN** the step is blocked with `E7105`

### Requirement: Base fork proofs run on the pinned base-anvil
Desired-state fork proofs on Base SHALL run `base-anvil` v1.5.1 as `anvil --base denim --optimism`, after checking its reported version, build commit and SHA-256 against the install script's pins, and MUST verify that the fork's head hash equals the pinned block. Ethereum forks, offline proofs and the legacy schema 1.x live proofs SHALL use stock anvil. The harness SHALL stop nodes with SIGTERM so that the RPC cache is written.

#### Scenario: Wrong node binary
- **WHEN** the resolved `anvil` reports a different build commit than the pinned one
- **THEN** the harness refuses to start the proof

### Requirement: Parity is checked by re-execution
After a transaction is mined on a fork, `hpm-sim` SHALL re-execute its signed bytes on the parent state with the mined block's header environment and MUST match its status, `gasUsed` and token deltas exactly; the pre-signing prediction SHALL be checked against its step bounds only. `hpm-sim`'s L1 fee SHALL equal `GasPriceOracle.getL1Fee` of the unsigned transaction at the same block.

#### Scenario: Parity on a Base fork
- **WHEN** a signed supply is mined on a Base fork
- **THEN** re-executing its signed bytes in `hpm-sim` with the mined header gives exactly its status, `gasUsed` and token deltas, and `hpm-sim`'s L1 fee equals `GasPriceOracle.getL1Fee` at that block

### Requirement: Fork-proof clock control
A fork proof MAY advance the local clock, forward only, with `evm_increaseTime` followed by `evm_mine`, issued only by the fork-proof clock module over the loopback node. Each advance SHALL cross a named gate and show it from both sides, and the proof SHALL log the seconds advanced and the blocks before and after.

#### Scenario: Allocation cooldown
- **WHEN** a proof has just allocated a stake and the cooldown is 169,200 s
- **THEN** a second allocation fails with the cooldown error, the clock advances by the cooldown, and the planned allocation then executes

#### Scenario: Clock RPC outside the clock module
- **WHEN** any file under `crates/` or `bins/` other than the fork-proof clock module contains `evm_increaseTime`, `evm_mine`, `evm_setNextBlockTimestamp`, `evm_setTime` or `anvil_mine`
- **THEN** the static analysis gate fails

### Requirement: Gate kinds for a clock advance
A clock advance SHALL cross one of three gate kinds: a protocol time gate (the step fails before and succeeds after), an approval deadline (the step is valid before and reverts after), or a policy threshold for rewards that accrue per second (the plan shows no harvest due before and a due harvest after).

#### Scenario: Emissions cross the compounding threshold
- **WHEN** the DS-4 proof's staked CL position has accrued emissions below the threshold
- **THEN** the plan shows no changes, the clock advances by the duration PR-10 measured, and the next plan proposes the harvest

### Requirement: Production runs never use a warped clock
In the explicit local-fork mode (`[runtime] mode = "local-fork"`, accepted only for a loopback anvil node with the expected chain id) the runtime SHALL read time from the chain head, so approval expiry, gate freshness and leases follow chain time after an advance. Production SHALL use the local wall clock together with the gate block timestamp; a loopback URL alone MUST NOT select chain-head time. `evm_setNextBlockTimestamp`, `evm_setTime` and timestamped `anvil_mine` MUST NOT be used.

#### Scenario: Deadline after a clock advance
- **WHEN** a fork proof advances the clock past a signed Safe batch's deadline
- **THEN** `hpm apply` refuses the approval as expired by chain time (`E8101`), and the same signed `execTransaction`, if submitted anyway, reverts with the guard's deadline error

### Requirement: No impersonation or state cheats
Fork proofs and scripts MUST NOT impersonate accounts or rewrite state: `vm.prank`, `vm.startPrank`, `anvil_impersonateAccount`, `anvil_autoImpersonateAccount`, `hardhat_impersonateAccount`, `--auto-impersonate`, `anvil_setBalance`, `anvil_setStorageAt`, `anvil_setCode`, `anvil_setNonce`, `anvil_dealERC20`, `anvil_setERC20Allowance`, `vm.deal`, `vm.store` and `vm.etch` are forbidden, and static analysis SHALL scan `crates/`, `bins/` and `scripts/` for them.

#### Scenario: Balance cheat in a script
- **WHEN** a shell script under `scripts/` calls `anvil_setBalance`
- **THEN** the static analysis gate fails

### Requirement: Node methods are a closed allowlist
In fork-proof code and `scripts/**/*.sh` and `scripts/**/*.py`, every `anvil_*`, `hardhat_*`, `tenderly_*` and `evm_*` method and every `vm.*` cheatcode MUST be forbidden except `evm_increaseTime` and `evm_mine` under the clock rules (ADR-003 C8). Static analysis SHALL match by method prefix, because the pinned base-anvil also accepts `hardhat_*` and `tenderly_*` aliases of the state cheats and methods that rewind the clock.

#### Scenario: Unlisted alias in a fork proof
- **WHEN** a fork-proof file sends `hardhat_setBalance`, `tenderly_setBalance` or `evm_revert`
- **THEN** the static analysis gate fails, because the list is closed by prefix

### Requirement: Unsigned sends are forbidden everywhere
`eth_sendUnsignedTransaction`, which sends a transaction from any account without a signature, MUST be forbidden in every crate, binary, test and script (ADR-003 C8).

#### Scenario: Unsigned send outside fork-proof code
- **WHEN** a production crate sends `eth_sendUnsignedTransaction`
- **THEN** the static analysis gate fails, because an unsigned send from any account is impersonation

### Requirement: Fresh keys funded by signed transactions
Every holder, owner, submitter, trader and recipient in a desired-state fork proof SHALL be a fresh key from an encrypted keystore, funded only by signed transfers and swaps whose received amount is at least the leg's minimum output. Anvil's genesis account #0 SHALL be the only funding source and MUST be refused in every other role; the other default accounts, which carry EIP-7702 delegations on Base and include base-anvil's activation admin, MUST NOT be used.

#### Scenario: Default account as holder
- **WHEN** a proof configures anvil account #0 as a Safe owner
- **THEN** the harness refuses to run the proof

### Requirement: Rewards accrue through real activity
A proof that needs trading-fee rewards above a policy threshold SHALL make them accrue through real swaps signed by a second fresh key and through mined blocks. Rewards that accrue per second (gauge emissions) MAY cross a threshold by one clock advance under the policy-threshold gate. No other clock advance SHALL serve accrual.

#### Scenario: Staked AERO fee revenue
- **WHEN** the DS-4b proof needs stake revenue above the compounding threshold
- **THEN** a trader key swaps through the allocated pools until the observed fees cross it, with no clock advance

### Requirement: Held-out account read at run time
The example 04 read-only proof SHALL read the HO-02 holder address and stake ids from the strict `# hpm:import` marker lines of `examples/desired-state/04-saero-revenue-split.hcl` at run time, and CI SHALL mask them before any test runs. No held-out address or stake id SHALL appear as a literal under `crates/` or `bins/`, and the executed proofs SHALL use fresh keys with stakes of the same shape.

#### Scenario: Literal address in a proof
- **WHEN** a test under `crates/hpm-fork-proofs` contains the HO-02 address as a literal
- **THEN** the held-out address gate fails

### Requirement: The read-only proof asserts independently computed rows
The example 04 read-only proof SHALL compute each stake's expected plan rows (allocation and term status with earliest times, and whether a claim is due) from independent reads at the pinned block and assert the plan's rows by position name, so that a wrong plan fails the proof.

#### Scenario: Claim decision checked
- **WHEN** the independent reads put a stake's fees below its threshold
- **THEN** the proof fails if the plan contains a claim for that stake

### Requirement: Offline proofs run on every pull request
Without RPC access, proofs on stock local anvil with embedded fixtures SHALL cover plan, apply, import and state through an ERC-4626 fixture vault, every crash point of the apply loop, leftover-allowance revocation, the CREATE2 guard deployment with its snapshot, the multicall block-context check, the clock module's gate evidence, and the node argument and pin checks.

#### Scenario: Pull request from a fork without secrets
- **WHEN** CI runs on a pull request that has no fork RPC secret
- **THEN** the offline proofs run and pass, and the live fork proofs are skipped with a notice

### Requirement: Crash proofs are deterministic
Crash points SHALL be reached through named failpoints compiled only into test builds, or by killing a process that is blocked waiting for a confirmation; a proof MUST NOT race a kill against a running process. Release builds SHALL contain no failpoint.

#### Scenario: Crash between pending write and journal
- **WHEN** the failpoint after the pending write fires in an offline proof
- **THEN** the process stops at exactly that point, and a restarted `hpm apply` abandons the record and resumes the step with a fresh gate

### Requirement: Closed vault gates are proven without impersonation
Because closing a vault's deposit gate on a fork needs the vault operator's key, the rule that a closed gate blocks only that vault with its reason SHALL be proven by a runtime integration test on the full plan pipeline with canned reads for each gate: whitelist, sanctions, share cap and recovery mode. The fork proof SHALL cover the open-gate path.

#### Scenario: Sanctions gate closed
- **WHEN** the canned reads report the holder as sanctioned by one vault's oracle
- **THEN** the plan blocks only that vault's deposit with the sanctions reason and its bucket carries

### Requirement: Phase-exit fork proofs
Each phase SHALL exit on its live Base fork proofs, run with real signed transactions from fresh keys at a pinned block, and each proof's final re-plan MUST be empty except for gated or below-threshold items.

#### Scenario: DS-1, Aave supply on an EOA
- **WHEN** `ds1_aave_supply` runs
- **THEN** create leaves the aToken balance at the target, a raised target yields an increase, an out-of-band withdrawal is repaired, a pre-existing supply needs import, killing the process after the approve and after the withdraw converges with no leftover allowance, and removing the block withdraws the whole balance

#### Scenario: DS-2a, the same supply under a Safe
- **WHEN** `ds2a_safe_supply` runs with a fresh 2-of-3 Safe
- **THEN** the guard closes every batch, an inclusion-time post-condition failure reverts without consuming the nonce, an expired batch reverts on its deadline, and an outstanding batch is rejected by nonce burn

#### Scenario: DS-3, concentrated liquidity from USDC alone
- **WHEN** `ds3_aero_cl` runs
- **THEN** a CL position is minted from USDC alone and staked in the next plan, a position staked out of band is imported with its gauge-membership check, a range change replaces it, a crash between mint and binding recovers, and the unstake-modify-restake path works

#### Scenario: DS-4, example 02 compounding
- **WHEN** `ds4_compound` runs under an EOA and a Safe
- **THEN** rewards below the threshold give no changes; after one gate-evidenced clock advance the emissions cross it, the Safe compounds in one guarded batch and the EOA in two rounds, a crash between the rounds loses nothing, the final re-plan is empty, and a 10 % recipient leg sends exactly its share

#### Scenario: DS-4b, example 04 staked AERO
- **WHEN** `ds4b_example04` runs
- **THEN** read-only, the three stakes import and the first plan holds only due actions; executed on a fresh key and a Safe, revenue is claimed and split 80 / 20 from receipts, stakes grow with exact allocation read-backs, the NVDAc, GOOGLc and METAc vaults are fed by origin, a plan inside the cooldown defers with no reverting step, and after the cooldown the allocation executes

#### Scenario: DS-4b, staked-AERO facts and B20 parity
- **WHEN** `ds4b_aero_stake_facts` and `b20_sim_parity` run
- **THEN** the spike's checks (27 since the term-gate check was added) pass on fresh keys, the Metarouter V2 command, WETH fees paid as native ETH, the maximum term, TWAP availability on every example-04 pool and Makina deposits after a clock advance are settled, and B20 transfers, a Metarouter swap and a Makina deposit match between `hpm-sim` and `base-anvil` by re-execution in status, `gasUsed`, token deltas and projected proceeds

## MODIFIED Requirements

### Requirement: `SIM-002` Mainnet & Base End-to-End Fork Proof Suite
The verification suite SHALL maintain reproducible ephemeral fork proofs covering both Ethereum Mainnet (`chain_id = 1`) and Base (`chain_id = 8453`), executing exclusively real signed transactions from funded ephemeral keys. Schema 1.x proofs SHALL cover the four execution backends (`RawCalldata`, `Multicall3`, `Weiroll`, `Makina` golden verifier) until the DS-6 cut-over. Schema 2.0.0 proofs SHALL cover EOA and Safe holders, run Base forks on the pinned `base-anvil`, and MAY advance the clock only under the fork-proof clock rule.

#### Scenario: Base nested WETH -> wstETH -> Aerodrome Slipstream LP fork proof
- **GIVEN** an ephemeral Base fork pinned via eRPC at block `B`, with ephemeral EOA funded with `10 ETH` at genesis
- **WHEN** the harness wraps ETH to WETH via a real signed tx, compiles the HCL strategy (`swap` WETH->wstETH via local convex router + `deposit` Aerodrome Slipstream LP via Weiroll), simulates in `hpm-sim`, and broadcasts the real signed Weiroll tx to Anvil
- **THEN** the transaction mines with `status = 1`, the EOA holds a real Aerodrome Slipstream LP NFT with exact predicted liquidity & tick range, and post-tx balances match `hpm-sim`'s predicted `SimulationReport` to the exact wei.

#### Scenario: Schema 2.0.0 supply under an EOA and a Safe
- **GIVEN** a Base fork on the pinned `base-anvil` at the pinned block, a fresh EOA and a fresh 2-of-3 Safe funded by signed transactions
- **WHEN** the rewritten example 01 is planned and applied for each holder
- **THEN** each receipt matches `hpm-sim`'s re-execution of its signed bytes in status, `gasUsed` and token deltas, and each re-plan is empty
