## Purpose

Defines the operator surfaces of the desired-state engine: the `hpm plan`, `hpm apply`, `hpm import` and `hpm state` commands, how plans are shown, approved, signed and resumed, the events and exit codes scripts rely on, and how the HTTP API treats desired-state sources until its own cut-over.

## ADDED Requirements

### Requirement: Plan renders every intent
`hpm plan <FILE>` SHALL dispatch on the file's schema. For schema 2.0.0 it SHALL show every intent with a marker (`+` create, `~` update, `-` destroy, `-/+` replace, `=` unchanged, `defer` with its earliest time, `blocked` with code and reason, `next` for next round, `refused`, `state` for state-only changes), its enforcement modes and gas, and SHALL write the artefact with `--out`. Schema 1.x output SHALL be unchanged.

#### Scenario: Example 04 read-only plan
- **WHEN** `hpm plan` runs on example 04 after the three stakes are imported
- **THEN** each stake shows its term and allocation as `=`, `~` or `defer`, each due claim appears, and the unfed vaults are listed

#### Scenario: Artefact written
- **WHEN** `hpm plan strategy.hcl --out plan.json` runs
- **THEN** `plan.json` holds the plan artefact with schema `hpm.plan/2`, the intent id, the executables and the approval digest

### Requirement: Plan labels irreversible and external effects
The rendered plan SHALL label a stake create or increase "irreversible until <date>" or "permanent", a vault deposit "exit is queued (<n> days)", SHALL print every recipient address in full, and SHALL list destinations that receive nothing this round.

#### Scenario: Recipient leg shown in full
- **WHEN** a plan contains a transfer to a mandate-listed recipient
- **THEN** the rendered plan shows the full 20-byte address, not an abbreviation

### Requirement: Detailed exit code for plans
With `--detailed-exitcode`, `hpm plan` SHALL exit `8` when the plan proposes any executable or state-only change and `0` when it proposes none. Without the flag, exit codes SHALL keep their current meaning.

#### Scenario: Empty re-plan in a script
- **WHEN** a fork proof runs `hpm plan --detailed-exitcode` after a successful apply
- **THEN** the command exits `0`

### Requirement: Apply executes an approved plan
`hpm apply <FILE>` SHALL execute a plan artefact once approved. Interactively, without `--plan`, it SHALL plan, show the plan and ask the user to type the first six hex characters of the digest it computed; non-interactively it MUST require `--plan` and `--approve` with the full `0x`-prefixed 32-byte digest. With an active run in the state store it SHALL resume that run. `apply` SHALL accept schema 2.0.0 files only and refuse a schema 1.x file with a usage error pointing to `hpm execute`.

#### Scenario: Non-interactive apply without approval
- **WHEN** `hpm apply --non-interactive strategy.hcl --plan plan.json` runs without `--approve`
- **THEN** it exits `7` and nothing is signed

#### Scenario: Six hex characters in a script
- **WHEN** `hpm apply --non-interactive strategy.hcl --plan plan.json --approve 9f8e7d` runs
- **THEN** it exits `7` because a non-interactive approval must carry the full digest, and nothing is signed

#### Scenario: Resume after a crash
- **WHEN** `hpm apply` starts while the state store holds an active run
- **THEN** it recovers pending records and resumes the run at its next step with a fresh gate

### Requirement: Apply checks the artefact against the strategy
`hpm apply` MUST compile `FILE`, refuse with `E8100` an artefact whose desired-state or provider digest differs from the file's, recompute the intent id from the artefact's canonical intent set and every executable id and the approval digest itself, and gate every step with the file's mandate.

#### Scenario: Artefact from another strategy
- **WHEN** `plan.json` was produced from a different strategy file than the one passed to `apply`
- **THEN** `apply` refuses with `E8100` and signs nothing

### Requirement: Apply waits for settlement
`hpm apply` SHALL return after the last receipt settles and every read-back has run. With `--no-wait` it SHALL stop after the last broadcast and exit `6`, which SHALL read "apply paused; resume with `hpm apply`".

#### Scenario: No wait
- **WHEN** `hpm apply --no-wait` broadcasts its last executable
- **THEN** it exits `6` and a later `hpm apply` settles the receipts and runs the read-backs

### Requirement: Signing inputs keep keys in hpm-exec
`hpm apply` SHALL sign only with an encrypted keystore (`--keystore` with `--passphrase-file`) or by external signing: `--unsigned-out` records the step as exported in the state store and then exports only the next envelope with its gate certificate, and `--submit-signed` submits a signed envelope after simulating its exact bytes. The CLI MUST NOT accept a private key in a flag, a variable or a file other than an encrypted keystore.

#### Scenario: External signer
- **WHEN** the user exports the next envelope with `--unsigned-out`, signs it on a hardware wallet and passes it back with `--submit-signed`
- **THEN** `hpm` simulates the signed bytes from the submitter, checks them against the approved executable, and only then broadcasts

#### Scenario: Wallet broadcasts the envelope itself
- **WHEN** the hardware wallet broadcasts the exported transaction and `hpm` never receives the signed bytes
- **THEN** the next `hpm apply` finds the transaction by the holder's nonce and settles it

### Requirement: Safe signature collection
For a Safe holder, `hpm apply` SHALL export a signing request (EIP-712 data, Safe transaction hash, owners, threshold, nonce), collect owner signatures from `--sign-safe-as <keystore>` (repeatable), from `--safe-signatures <file>` lines of `owner:0x…<signature>`, or from `approveHash` receipts, and submit through the submitter once the threshold is met. `--reject-safe-nonce <N>` SHALL run a nonce-burning rejection.

#### Scenario: Two of three owners sign
- **WHEN** a 2-of-3 Safe's batch receives one signature from `--sign-safe-as` and one from a signatures file
- **THEN** the signatures are sorted by owner, checked against the threshold and the batch is gated and submitted by the submitter

#### Scenario: Not enough signatures
- **WHEN** only one valid owner signature is supplied for a 2-of-3 Safe
- **THEN** `apply` stops with `E8106` and the run waits for signatures

### Requirement: Signed Safe transactions are not bearer instruments where avoidable
When the submitter is an owner, its signature SHALL be the submitter-is-owner form, so a complete set is valid only in a transaction that owner sends. When a gate aborts a batch that already holds a full signature set, `apply` SHALL print the `--reject-safe-nonce` command for that nonce.

#### Scenario: Gate fails after signing
- **WHEN** the gate of a fully signed batch fails because the market moved
- **THEN** the run aborts with `E8102` and `apply` prints the rejection command for the batch's nonce

### Requirement: Import binds an existing position
`hpm import <FILE> <ADDRESS> [<ID>]` SHALL parse a resource address such as `position.mag7["nvda"]`, observe that resource at a pinned block, apply the provider's ownership and refusal rules, and write a managed binding; a bound resource MUST be given an id. `--discover` SHALL list candidates and bind nothing.

#### Scenario: Importing a stake
- **WHEN** `hpm import strategy.hcl position.stake_nvda <id>` runs for a stake the holder owns
- **THEN** a managed binding with that id is written and the next plan diffs the stake instead of blocking it

#### Scenario: Bound resource without an id
- **WHEN** `hpm import strategy.hcl position.stake_nvda` runs without an id
- **THEN** it exits with a usage error

### Requirement: State inspection and forgetting
`hpm state` SHALL provide `list`, `show <ADDRESS>`, `pending`, `earmarks`, `runs` and `forget <ADDRESS>`, each with `--json`. `forget` SHALL stop managing a resource and MUST NOT send a transaction.

#### Scenario: Forget a resource
- **WHEN** `hpm state forget position.usdc_supply` runs
- **THEN** the binding is no longer managed, no transaction is sent, and the next plan treats the balance as unmanaged

### Requirement: Status, simulate and execute keep their roles
`hpm status` SHALL keep reporting the execution journal and sagas, separate from `hpm state`. `hpm simulate` SHALL accept schema 1.x files only and MUST refuse a schema 2.0.0 file with a usage error pointing to `hpm plan`, whose steps already carry their simulations. `hpm execute` keeps serving schema 1.x files until DS-6 (see the MODIFIED requirement below).

#### Scenario: Simulate on a desired-state file
- **WHEN** `hpm simulate` is given a schema 2.0.0 file
- **THEN** it exits `7` with a message pointing to `hpm plan`

### Requirement: Stable NDJSON events
With `--events <PATH|->`, `plan` and `apply` SHALL write NDJSON events named `plan.observed`, `plan.written`, `apply.run_started`, `apply.gate_passed`, `apply.signed`, `apply.exported`, `apply.broadcast`, `apply.included`, `apply.awaiting_depth`, `apply.settled`, `apply.verified`, `apply.cancelled`, `apply.paused`, `apply.aborted` and `apply.run_finished`, each with `run_id`, `intent_id`, `step` and `executable_id`, plus `tx_hash` and `block` where relevant.

#### Scenario: Fork proof kills while apply waits
- **WHEN** a fork proof in local-fork mode reads `--events -` and kills the process on `apply.awaiting_depth` for step 0
- **THEN** the process was blocked waiting for one more block, and the event carried the run id, intent id, step, executable id, transaction hash and block it needs to assert recovery

### Requirement: Irreversible effects and new recipients need explicit acceptance
A run that contains an executable whose reversibility is not `reversible` SHALL need interactive confirmation or `--accept-irreversible` (`E8109` otherwise). A transfer to a recipient address that this holder has never paid SHALL need interactive confirmation or `--accept-recipient <ADDR>` (`E8108` otherwise).

#### Scenario: Stake increase in a script
- **WHEN** `hpm apply --non-interactive` runs an approved plan that increases a fixed-term stake, without `--accept-irreversible`
- **THEN** it refuses with `E8109` and signs nothing

### Requirement: Local-fork mode is explicit
The runtime mode SHALL be `production` unless `--config` sets `[runtime] mode = "local-fork"`. Local-fork mode SHALL be accepted only when every RPC URL is loopback, the node reports a `web3_clientVersion` starting with `anvil/` and the chain id matches; it then pins the latest block, settles after one confirmation and reads time from the chain head. The mode MUST NOT be inferred from a URL.

#### Scenario: Local-fork mode against a remote node
- **WHEN** a configuration sets `mode = "local-fork"` and an RPC URL that is not loopback
- **THEN** `hpm` exits with a configuration error before observing anything

### Requirement: Engine-derived swaps only
From DS-3, `hpm plan` SHALL NOT accept `--swap-in`, `--swap-out`, `--swap-amount`, `--compare-1inch`, `--one-inch-url` or `--one-inch-api-key-file`; each MUST fail as an unknown flag with exit `7`. Swaps SHALL be derived by the engine from the plan's needs.

#### Scenario: Old swap flag
- **WHEN** `hpm plan strategy.hcl --swap-in usdc` runs after DS-3
- **THEN** it exits `7` reporting an unknown flag

### Requirement: New errors map to documented exit codes
Every new runtime and diagnostic error SHALL map to a documented exit code, and no error SHALL fall through to a catch-all usage code. The exit-code table SHALL be generated into the CLI reference.

#### Scenario: Enforcement refusal
- **WHEN** a plan contains only steps refused with `E7100`
- **THEN** `hpm plan` exits with the documented code for policy and risk blocks

### Requirement: API refuses desired-state sources
Until DS-6, `POST /v1/compile`, `POST /v1/plan` and `POST /v1/simulate` SHALL answer `422` with problem type `schema_v2_unsupported` for a schema 2.0.0 source and MUST NOT fabricate balances for it. The API SHALL NOT expose a diff endpoint, and the OpenAPI document and UI fixtures SHALL not list one.

#### Scenario: Desired-state plan request
- **WHEN** a client posts example 01 (rewritten) to `/v1/plan`
- **THEN** the API answers `422` with problem type `schema_v2_unsupported`

#### Scenario: Diff endpoint gone
- **WHEN** a client posts to `/v1/diff`
- **THEN** the API answers that the route does not exist, and the generated OpenAPI document has no diff path

### Requirement: Generated docs follow the command tree
The CLI reference SHALL be regenerated from the command tree: pages of removed commands SHALL be deleted, nested `state` subcommands SHALL be documented, the `execute` page SHALL say it serves schema 1.x files only, and `cargo run --locked -p xtask -- docs check` SHALL fail on a reference page for a command that no longer exists.

#### Scenario: Stale diff page
- **WHEN** `apps/docs/docs/pages/reference/cli/diff.mdx` still exists after `hpm diff` is removed
- **THEN** `xtask docs check` fails

## MODIFIED Requirements

### Requirement: `INV-CLI-07` Lowered-Before-Simulation `ExecutionId` & No Blind `--yes`
`hpm-lowering` lowers to exact concrete executable bytes BEFORE local REVM simulation and user approval. The exact calls, native value, sender, holder, limits, policy and expiration simulated by REVM MUST be byte-identical to the approved executable and to what `hpm-exec` broadcasts. For schema 2.0.0 the approval digest commits the intent id, every executable id, fee, cancel-fee and gas ceilings and the expiry; `hpm apply` recomputes all of them from the artefact and the strategy file. Non-interactive `hpm apply` MUST pass `--plan` and `--approve <0x + 64 hex>` equal to the recomputed digest; interactively the user types the first six hex characters of the digest `apply` computed itself. Every executable passes a fresh gate simulation of the same bytes before it is signed. Schema 1.x keeps `--approve-digest <hex>` matching the fresh `SimulationReport.approval_digest` on `hpm execute` until DS-6.

#### Scenario: Approval digest does not match
- **WHEN** `hpm apply --non-interactive strategy.hcl --plan plan.json --approve 0x0a1b…` runs and the digest recomputed from the artefact is `0x9f8e…`
- **THEN** `apply` refuses with `E8100` and signs nothing

#### Scenario: Bytes changed after approval
- **WHEN** the calldata of an approved executable differs from the bytes about to be signed
- **THEN** `hpm-exec` refuses to sign, because the executable id no longer matches the approval

### Requirement: `INV-CLI-05` Optional External Swap Quotes Always Locally Simulated
`hpm plan` and `hpm apply` MUST NOT call any external swap-quote or simulation API for a schema 2.0.0 file. The expected output of a swap SHALL be the simulated output of its exact bytes at the pinned block (`hpm-sim`); no protocol quoter is called. `--compare-1inch`, `--one-inch-url` and `--one-inch-api-key-file` are removed with the `--swap-*` flags in DS-3. Until then a schema 1.x `--compare-1inch` quote is an offchain input only, and its calldata MUST pass 100% local `revm` simulation and the scam and drain checks. External simulation APIs (e.g. Tenderly) are forbidden.

#### Scenario: Swap leg in a desired-state plan
- **WHEN** `hpm plan` routes a residual deficit of a schema 2.0.0 strategy through a swap venue
- **THEN** the expected output it shows is the simulated output of the exact swap bytes at the pinned block, and no quoter or external API is called

### Requirement: `INV-CLI-06` Signer Isolation & Zero Secrets Over HTTP/Telemetry
Only `crates/hpm-exec` (and test-only `crates/hpm-fork-proofs`) MAY hold signer dependencies (`xtask check-signer-isolation`). `crates/hpm-api` MUST NEVER accept, store, log or emit private keys, mnemonics or raw secrets. Safe owner signatures SHALL be produced by `hpm-exec` from keystores (`--sign-safe-as`) or imported (`--safe-signatures`); `approveHash` is an EOA executable. The Safe Transaction Service is not used. Fork-proof keys come from `hpm_exec::write_encrypted_keystore`; no command takes a private-key flag.

#### Scenario: Mnemonic flag on apply
- **WHEN** `hpm apply` is given `--mnemonic`
- **THEN** it fails as an unknown flag and signs nothing; only keystores (`--keystore`, `--sign-safe-as`) and imported signatures can sign

### Requirement: `INV-CLI-08` Held-Out Historical Analytics Discipline
Historical analytics CLI and API endpoints MUST be general for any EVM address through RPC only (`erpc`), with zero hardcoded, cached or special-cased results for held-out benchmark addresses. Sole exception (owner decision D6): the desired-state example 04 names held-out account HO-02 as its holder; fork proofs SHALL read it from that file's `# hpm:import` markers at run time, CI masks it, and no crate, binary, fixture or public doc names it (`xtask check-heldout`).

#### Scenario: Held-out address in a crate
- **WHEN** a file under `crates/` contains HO-02's address
- **THEN** `xtask check-heldout` fails

### Requirement: `hpm execute <PLAN_ID|PATH>` — Guided Multi-Chain Execution & Async Orchestrator
`hpm execute` SHALL keep its schema 1.x behaviour, flags and approval rule (`--approve-digest`, `--backend`, `--guard-address`) until the DS-6 cut-over removes it with the schema 1.x path. It MUST refuse a schema 2.0.0 file with a usage error pointing to `hpm apply`, which executes desired-state plans one gated executable at a time.

#### Scenario: Schema 1.x execution unchanged
- **WHEN** `hpm execute` runs a schema 1.x plan with a matching `--approve-digest`
- **THEN** it behaves as before this change

#### Scenario: Desired-state file
- **WHEN** `hpm execute` is given a schema 2.0.0 file
- **THEN** it exits `7` pointing to `hpm apply`

## REMOVED Requirements

### Requirement: `hpm diff [PATH]` — Structural & Financial Position State Diff
**Reason**: The diff is now a step of `hpm plan`, computed from pinned observations against the declared end state; the separate command invented its targets and could not propose transactions (decision D2).
**Migration**: Run `hpm plan <FILE>`; its `+`, `~`, `-`, `-/+` and `=` rows are the diff. `--detailed-exitcode` gives scripts a changes / no-changes answer.
