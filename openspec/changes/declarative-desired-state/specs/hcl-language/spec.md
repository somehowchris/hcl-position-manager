## Purpose

Defines the HCL dialect `hpm` compiles: schema 2.0.0 strategies that declare only the end state of positions, provider modules whose resources carry the recipes to observe and change them, and the compile-time diagnostics both produce.

## ADDED Requirements

### Requirement: Strategy return policies have typed funding and triggers

The compiler SHALL resolve stable strategy and leg identities and type-check the policy's earning sources, funding, destinations, financing limits and versioned Boolean trigger. It SHALL reject incompatible units and predicates requiring I/O or transactions. A satisfied trigger SHALL authorize evaluation against fresh observations. Funding and approval SHALL use existing account enforcement rules.

#### Scenario: A threshold is used with the wrong asset
- **WHEN** a reward threshold uses USDC units for a native reward amount with no explicit valuation step
- **THEN** compilation fails with a typed diagnostic before any observations or actions

#### Scenario: A trigger becomes due during a stale observation
- **WHEN** the trigger is due but a required risk or price observation is stale
- **THEN** the policy defers allocation and keeps the settled lots available for a future round


### Requirement: Schema version selects the compiler
`hpm-hcl` SHALL read `workspace.schema_version` before anything else. `"2.0.0"` MUST select the desired-state compiler and any `1.x` MUST select the schema 1.x compiler unchanged. A desired-state construct (`account`, `recipient`, `policy`, or a `position` with `type`) in a 1.x file, or a 1.x-only construct in a 2.0.0 file, MUST fail with `E1203`.

#### Scenario: Desired-state file selects the v2 compiler
- **WHEN** `hpm check` reads a file whose workspace declares `schema_version = "2.0.0"` and an `account` block
- **THEN** the file is compiled by the desired-state compiler and produces a desired state and a provider library

#### Scenario: Desired-state block in a 1.x file
- **WHEN** a file declaring `schema_version = "1.4.0"` contains an `account "holder"` block
- **THEN** compilation fails with `E1203` pointing at the `account` block

### Requirement: INV-DS-01 Strategies declare end state only
A schema 2.0.0 strategy MUST NOT contain an action verb block (`deposit`, `update`, `withdraw`, `swap`, `claim`, `borrow`, `repay`, `bridge`), a `call` block, a `use` block or a `template` block. Each occurrence MUST fail compilation with `E1200` naming the block, and diagnostics for independent blocks SHALL still be collected.

#### Scenario: Strategy contains a swap verb
- **WHEN** a schema 2.0.0 strategy contains `swap "rebalance" { … }`
- **THEN** compilation fails with `E1200` at the `swap` block and no plan can be produced from the file

#### Scenario: Strategy instantiates a provider template
- **WHEN** a schema 2.0.0 strategy contains `use "lp" { template = "aero.add_liquidity" }`
- **THEN** compilation fails with `E1200` at the `use` block

### Requirement: Closed set of strategy blocks
A schema 2.0.0 strategy SHALL accept only the top-level blocks `workspace`, `account`, `module`, `asset`, `risk_mandate`, `recipient`, `locals`, `position` and `policy`. Any other top-level block, including `input`, `var`, `output`, `contract`, `read`, `discovery`, `portfolio` and `protocol`, MUST fail with `E1201`. An unknown nested block MUST fail with `E1001` at every nesting level.

#### Scenario: Live value passed as an input
- **WHEN** a schema 2.0.0 strategy declares `input "gas_price_gwei" { … }`
- **THEN** compilation fails with `E1201`, because live state is observed and never declared

#### Scenario: Unknown nested block inside a position
- **WHEN** a `position` block contains a nested `rewards { … }` block that its resource does not define
- **THEN** compilation fails with `E1001` instead of ignoring the block

### Requirement: Removed workspace and mandate attributes
In a schema 2.0.0 file, `workspace.owner`, `workspace.default_backend`, `async_strategy` and `risk_mandate.allow_raw_calldata` MUST fail with `E1202`, naming the attribute.

#### Scenario: Default backend declared
- **WHEN** a schema 2.0.0 workspace sets `default_backend = "weiroll"`
- **THEN** compilation fails with `E1202` on that attribute

### Requirement: Account blocks
An `account` block SHALL declare `kind` and `address`. `kind = "eoa"` SHALL be a holder that is also operator and submitter. `kind = "safe"` SHALL name a `submitter` account of kind `"eoa"`. Any other kind, including `"makina"`, and a Safe without an EOA submitter MUST fail with `E1208`. `workspace.account` SHALL be the default holder of every position.

#### Scenario: Safe without a submitter
- **WHEN** an account declares `kind = "safe"` and no `submitter`
- **THEN** compilation fails with `E1208`

#### Scenario: Makina Caliber as holder is not supported yet
- **WHEN** an account declares `kind = "makina"`
- **THEN** compilation fails with `E1208`

#### Scenario: Safe configuration is observed, not declared
- **WHEN** an account of kind `"safe"` sets `threshold = 2`
- **THEN** compilation fails with an unknown-attribute diagnostic, because owners, threshold, guard, modules and nonce are read from the chain at the pinned block

### Requirement: One holder per strategy
Every position of a schema 2.0.0 strategy SHALL resolve to the same holder account; positions on a second holder MUST fail with `E1208`. A Safe holder's positions MUST all sit on one chain (`E2109`). A Safe's `submitter` account SHALL hold no position.

#### Scenario: Two holders
- **WHEN** one position uses `account.alice` and another `account.bob`, both of kind `"eoa"`
- **THEN** compilation fails with `E1208`

#### Scenario: Safe on two chains
- **WHEN** a Safe holder has one position on Base and one on Ethereum
- **THEN** compilation fails with `E2109`

### Requirement: Account chains and reserves
An `account` MAY declare `chains`, `reserves` (asset and decimal amount) and `gas_reserve` (native units). `chains` SHALL restrict the chains the account operates on; every position using the account MUST be on one of them (`E2109`). Reserves SHALL be excluded from spendable inventory.

#### Scenario: Position on a chain the account does not operate on
- **WHEN** an account declares `chains = ["base"]` and a position using it declares `chain = "mainnet"`
- **THEN** compilation fails with `E2109`

### Requirement: Positions resolve to provider resources
A `position` SHALL declare `type = <module alias>.<resource>` and `chain`. The type MUST resolve to a provider `resource` (`E2100`), the chain MUST be one of the resource's chains (`E2107`), and the remaining attributes MUST be exactly the resource schema's (`E1205` for an unknown attribute, `E1206` for a missing required one), each type-checked against its specification.

#### Scenario: Staked AERO outside Base
- **WHEN** a position declares `type = aero.stake` and `chain = "optimism"`
- **THEN** compilation fails with `E2107`, because the resource is available on Base only

#### Scenario: Unknown resource attribute
- **WHEN** an `aave_v3.supply` position sets `leverage = 2`
- **THEN** compilation fails with `E1205`

### Requirement: Initial funding is accepted only where declared
`initial = { asset, amount }` SHALL be accepted only when the resource schema declares an `initial` attribute (`E1207` otherwise), and its asset MUST be on the position's chain. It SHALL fund the `create` transition only and MUST NOT act as a target afterwards.

#### Scenario: Initial on a resource that does not accept it
- **WHEN** an `aave_v3.supply` position declares `initial = { asset = asset.usdc, amount = "1000" }`
- **THEN** compilation fails with `E1207`, because the resource's amount target funds its creation

### Requirement: One owner per attribute
Every position attribute SHALL have exactly one owner: a literal in the strategy or a policy. Writing an attribute whose schema role is `policy` in the strategy MUST fail with `E1204`.

#### Scenario: Literal on a policy-owned attribute
- **WHEN** a strategy writes a value for an attribute that its resource schema declares with `role = "policy"`
- **THEN** compilation fails with `E1204`

### Requirement: Position sets with for_each
`for_each` on a `position` SHALL expand it into instances addressed `position.<name>["<key>"]`. A map SHALL give its keys and `each.value`; a list of strings SHALL give `each.key = each.value`. Keys MUST be unique, at most 64 characters of `[A-Za-z0-9_-]`, and at most 256 instances (`E2103`). `position.<name>` without an index SHALL be a set reference usable in `distribute.to`.

#### Scenario: Seven vault positions from one block
- **WHEN** example 04 declares `position "mag7" { for_each = local.mag7 … }` over a map of seven `makina.machine.*` objects
- **THEN** the desired state holds seven instances, `position.mag7["aapl"]` to `position.mag7["tsla"]`, each with `machine = each.value`

#### Scenario: Duplicate key in a list
- **WHEN** `for_each = ["nvda", "nvda"]`
- **THEN** compilation fails with `E2103`

### Requirement: Weight-map attributes
A `weights` attribute SHALL be written as a list of objects `{ <key> = …, share = bps(n) }` whose key field the resource schema names. Shares MUST sum to exactly 10000 (`E5040`), the entry count MUST NOT exceed the schema's `max_items` (`E5041`), keys MUST be unique (`E5042`) and no share may be zero (`E5043`).

#### Scenario: Example 04 allocations
- **WHEN** example 04 declares one stake at `bps(10000)`, one at 2084 + 2084 + 2084 + 2083 + 1665 and one at five times 2000
- **THEN** all three allocations type-check as weights

#### Scenario: Twenty-one pools on one stake
- **WHEN** an `aero.stake` allocation lists 21 pools
- **THEN** compilation fails with `E5041`, because the schema allows at most 20

#### Scenario: The same pool twice
- **WHEN** an allocation lists one pool address in two entries
- **THEN** compilation fails with `E5042`

### Requirement: Weight keys name objects or addresses
When a `weights` schema declares `object_kind`, a key MAY name an object of that kind exported by the resource's module and SHALL stand for the object's `address` (`E2101` for a missing object, `E3107` for an object of another kind or module). Any key MAY be an address literal, lowercase or EIP-55 (`E3013` for a wrong checksum). Keys SHALL compare as addresses, so naming one pool both ways MUST fail with `E5042`.

#### Scenario: Named pool keys
- **WHEN** an `aero.stake` allocation lists `{ pool = aero.pool.usdc_nvdac, share = bps(10000) }`
- **THEN** the key compiles to the address that the `aero` provider's `usdc_nvdac` pool object pins

#### Scenario: Unlisted pool by address
- **WHEN** an allocation lists a pool the provider does not publish as `{ pool = "0x…", share = bps(5000) }`
- **THEN** it compiles, and the plan accepts the pool only if the protocol registry's pinned reads show a live gauge for it

#### Scenario: A named pool and its address
- **WHEN** an allocation lists `aero.pool.usdc_nvdac` and, in another entry, the same pool's address
- **THEN** compilation fails with `E5042`

### Requirement: Recipients
A `recipient` block SHALL name one external address on one chain and SHALL be usable only as a `distribute` destination. Its address MUST be EIP-55 checksummed (`E3013` for a lowercase or wrong-case address). A policy that sends to a recipient MUST list it in its mandate's `recipients` (`E5031`), and every leg to it MUST declare `as` (`E5036`), an ERC-20 asset for which the mandate declares an `outflow_cap` of that recipient (`E5035`), so no recipient bucket is uncapped.

#### Scenario: Lowercase recipient address
- **WHEN** a recipient declares its address in lowercase hex
- **THEN** compilation fails with `E3013` and a fix-it showing the checksummed form

#### Scenario: Recipient missing from the mandate
- **WHEN** a policy has a leg `to = recipient.savings` and its mandate declares `recipients = []`
- **THEN** compilation fails with `E5031`

#### Scenario: Recipient without an outflow cap
- **WHEN** a leg declares `to = recipient.savings, as = asset.usdc` and the mandate lists `recipient.savings` but declares no USDC `outflow_cap` for it
- **THEN** compilation fails with `E5035`

#### Scenario: Recipient leg without a target asset
- **WHEN** a leg declares `to = recipient.savings` without `as`
- **THEN** compilation fails with `E5036`, because proceeds in uncapped assets could never be paid

### Requirement: Mandate additions
`risk_mandate` SHALL accept `recipients` (default empty), `max_price_deviation_bps` (default equal to `max_slippage_bps`), `twap_window_secs` (default 1800) and `outflow_cap` blocks with `recipient`, `asset`, `amount` and `period_secs`. The mandate's canonical hash SHALL include every protocol slug in full.

#### Scenario: Mandate defaults
- **WHEN** a mandate sets only `chains`, `protocols`, `max_slippage_bps = bps(50)` and `max_drain_bps = bps(50)`
- **THEN** it compiles with no recipients, a price-deviation limit of 50 bps and a TWAP window of 1800 seconds

### Requirement: One risk mandate per strategy
A schema 2.0.0 strategy MUST declare exactly one `risk_mandate` block (`E5050` for none or a second, with a related span at each block). Every policy, named or inline, SHALL name it, and the plan SHALL use it for routing, lowering, simulation, recipient admission, outflow caps and every gate.

#### Scenario: Two mandates
- **WHEN** a strategy declares `risk_mandate "guard"` and `risk_mandate "strict"`, and each of two policies names one of them
- **THEN** compilation fails with `E5050`, with a related span at each mandate

### Requirement: Outflow caps
A mandate SHALL cap a recipient at most once per asset, whatever the period (`E2001`), over a `period_secs` of at least one second (`E5049`), in an asset on the recipient's chain (`E3020`), and SHALL list one chain and address under at most one recipient name (`E2001`). An outflow cap on a native asset, and a recipient leg whose `as` is native, MUST fail with `E1212`: native payouts are reserved until a pinned native-transfer history is specified.

#### Scenario: Two caps for one recipient and asset
- **WHEN** a mandate caps `recipient.savings` at 1,000 USDC per day and again at 5,000 USDC per week
- **THEN** compilation fails with `E2001` at the second cap

#### Scenario: Zero-length period
- **WHEN** an outflow cap declares `period_secs = 0`
- **THEN** compilation fails with `E5049`

#### Scenario: Native payout
- **WHEN** a mandate caps `recipient.savings` in the chain's native asset, or a recipient leg declares a native `as`
- **THEN** compilation fails with `E1212`, because native payouts are reserved

### Requirement: Compound policy grammar
`policy "compound" "<name>"` SHALL require `version`, `risk_mandate` and one `trigger` block (`E1003` if one is missing) with `mode = "threshold_optimal"`, optional `max_fee_drag_bps` (default `bps(500)`) and `min_interval_secs` (default 0), and SHALL accept zero or more `distribute` blocks. Other policy kinds, other trigger modes and `basis = "accrued"` MUST fail with `E1212`.

#### Scenario: Example 04 policy
- **WHEN** example 04's `policy "compound" "revenue"` is compiled
- **THEN** it yields one policy whose sources are the three stakes, with a `threshold_optimal` trigger and two legs: 8000 bps to `"source"` and 2000 bps to `position.mag7` by origin with unmatched revenue spread pro rata

#### Scenario: Reserved trigger mode
- **WHEN** a compound policy declares `trigger { mode = "hybrid" }`
- **THEN** compilation fails with `E1212`

#### Scenario: Reserved policy kind
- **WHEN** a strategy declares `policy "rebalance" "weights" { … }`
- **THEN** compilation fails with `E1212`

### Requirement: Policies list no sources
A policy SHALL NOT list its sources: a `scope` block MUST fail with `E1001`, and its help text SHALL point to `compound { policy = policy.<label> }` on each position. A policy label MUST be an identifier (`E2002`) and unique across policy kinds (`E2001`).

#### Scenario: Policy that lists its sources
- **WHEN** a compound policy declares `scope { positions = [position.stake_nvda] }`
- **THEN** compilation fails with `E1001`, because positions attach policies, not the reverse, and the help names the `compound` block

#### Scenario: One label for two policies
- **WHEN** a strategy declares `policy "compound" "revenue"` twice
- **THEN** compilation fails with `E2001`

### Requirement: Positions attach compound policies
A `position` MAY declare one nested `compound` block, which SHALL make the position a source of a compound policy, in one of two forms: the reference form `compound { policy = policy.<label> }` names a `policy "compound"` block (`E2002` if none); the inline form holds the policy body (`risk_mandate` and `trigger`, `E1003` if either is missing; `distribute`; optional `version`, default `"1.0.0"`).

#### Scenario: One policy shared by three stakes
- **WHEN** `stake_nvda`, `stake_stocks` and `stake_majors` each declare `compound { policy = policy.revenue }`
- **THEN** the compiled policy `revenue` has exactly these three positions as sources

#### Scenario: Inline body without a trigger
- **WHEN** a `compound` block sets only `risk_mandate = risk_mandate.guard`
- **THEN** compilation fails with `E1003`, because the inline form needs a `trigger` block

#### Scenario: Unknown policy reference
- **WHEN** a position declares `compound { policy = policy.revenu }` and no such policy exists
- **THEN** compilation fails with `E2002`

### Requirement: One form per compound block
A `compound` block SHALL be in the reference form exactly when it sets `policy`. A block that sets `policy` beside any of `version`, `risk_mandate`, `trigger` or `distribute`, a block that sets none of them, a `policy` value that is not a `policy.<label>` reference, and a second `compound` block in one position MUST fail with `E5038`, each with its own message.

#### Scenario: Both forms in one block
- **WHEN** a `compound` block sets `policy = policy.revenue` and also declares a `trigger` block
- **THEN** compilation fails with `E5038`

#### Scenario: Version beside a reference
- **WHEN** a `compound` block sets `policy = policy.revenue` and `version = "2.0.0"`
- **THEN** compilation fails with `E5038`, because `version` belongs to the policy body

#### Scenario: Two compound blocks on one position
- **WHEN** a position declares two `compound` blocks
- **THEN** compilation fails with `E5038`, with a related span at the first block

### Requirement: Compound blocks in schema 1.x files
In a schema 1.x file a `compound` block inside a `position`, at any depth, MUST fail with `E1203`; the schema 1.x compiler SHALL NOT ignore it.

#### Scenario: Compound block in a schema 1.x file
- **WHEN** a schema 1.x strategy adds a `compound` block to one of its positions
- **THEN** compilation fails with `E1203` instead of ignoring the block

### Requirement: Shared and inline policies
Any number of positions and `for_each` instances MAY reference one policy. An inline `compound` block SHALL compile to a policy named `position.<name>.compound` whose sources are that block's positions. A `compound` block on a `for_each` block SHALL attach every instance, and `each` MUST NOT be used inside it (`E2002`, not in scope). A policy that no position references SHALL compile with the warning `W5048` and SHALL harvest nothing.

#### Scenario: Inline policy on a one-off position
- **WHEN** a position `usdc_usdt_cl` declares an inline `compound` block with `risk_mandate = risk_mandate.guard`, `trigger { mode = "threshold_optimal" }` and no `distribute` block
- **THEN** it compiles to a policy named `position.usdc_usdt_cl.compound` with that position as its only source and one leg of 10000 bps to `"source"`

#### Scenario: Shared policy on a position set
- **WHEN** a position `stakes` with `for_each` over three `aero.stake` allocations declares `compound { policy = policy.revenue }`
- **THEN** each of the three instances is a source of `revenue`

#### Scenario: Instance value inside a compound block
- **WHEN** a `for_each` position's inline `compound` block declares a leg `to = each.value`
- **THEN** compilation fails with `E2002`, because `each` is not in scope there: one block gives one policy for all of its instances

#### Scenario: Policy no position attaches
- **WHEN** a strategy declares `policy "compound" "revenue"` and no position references it
- **THEN** it compiles with the warning `W5048`, and no plan harvests for it

### Requirement: Per-source policy checks
For each source of a policy, in either form, the source's resource MUST declare a `harvest` action (`E5032`) and the source MUST lie inside the policy mandate's chains and protocols (`E5023`, with a related span at the policy's `risk_mandate`); each diagnostic SHALL point at that source's `compound` block.

#### Scenario: Source cannot be harvested
- **WHEN** an `aave_v3.supply` position, whose resource declares no `harvest`, declares `compound { policy = policy.revenue }`
- **THEN** compilation fails with `E5032` at that position's `compound` block

#### Scenario: Source outside the mandate
- **WHEN** a policy's mandate lists `protocols = ["makina"]` and an `aero.stake` position references the policy
- **THEN** compilation fails with `E5023` at the stake's `compound` block, with a related span at the mandate

### Requirement: Destinations on each source's chain
Every destination other than `"source"` (the position, each set member, a recipient's `chain`) MUST lie on each source's chain (`E5033`), and `as` MUST be an asset on it (`E5036`). Under a `"source"` leg or `unmatched = "source"` every source MUST declare `increase` and `absorbs` (`E5033`). Each diagnostic SHALL point at that source's `compound` block.

#### Scenario: Destination on another chain
- **WHEN** an EOA's Base stake and its Ethereum position both reference a policy whose mandate lists both chains and whose leg goes `to = position.vault_base`, a Base position
- **THEN** compilation fails with `E5033` at the Ethereum position's `compound` block, because its proceeds cannot reach a Base destination

### Requirement: Distribute leg shares and destinations
Leg shares MUST be positive and sum to exactly 10000 (`E5030`), and leg destinations MUST be distinct (`E5037`). A policy without `distribute` blocks SHALL have one leg `{ share = bps(10000), to = "source" }`. A destination SHALL be `"source"`, `"hold"`, a position, a position set or a recipient.

#### Scenario: Shares do not sum to 100 %
- **WHEN** a policy declares legs of 8000 and 1500 bps
- **THEN** compilation fails with `E5030`

#### Scenario: Implicit single leg
- **WHEN** a compound policy declares no `distribute` block
- **THEN** all proceeds compound back into the position that earned them

### Requirement: Distribute destination capabilities
Every source (for `"source"` or `unmatched = "source"`), the position, or every member of the set MUST declare `increase` and `absorbs` (`E5033`). `weights = "by_origin"` MUST target a set whose members declare `absorbs` (`E5034`), and `unmatched` SHALL be accepted only with it, defaulting to `"pro_rata"`. Explicit weights MUST name set members (`E5044`) and sum to 10000 (`E5040`). `"hold"` MUST name `as`, an asset on every source's chain (`E5036`).

#### Scenario: By origin on a single position
- **WHEN** a leg declares `to = position.stake_nvda` and `weights = "by_origin"`
- **THEN** compilation fails with `E5034`

#### Scenario: Hold without a target asset
- **WHEN** a leg declares `to = "hold"` without `as`
- **THEN** compilation fails with `E5036`

### Requirement: By origin needs single-asset members
Every member of a `by_origin` set MUST absorb one asset: a member whose resource absorbs a pair (`funding = clmm_pair`) MUST fail with `E5034`, because by-origin matching compares one absorbed asset with an origin pool's tokens.

#### Scenario: By origin over pair-absorbing members
- **WHEN** a leg declares `to = position.lps` with `weights = "by_origin"` and the set's members are `aero.cl_position`s, which absorb a token pair
- **THEN** compilation fails with `E5034` naming the member

### Requirement: Provider blocks live only in provider files
`interface`, `deployment`, `object`, `resource` and `venue` blocks SHALL be accepted only in provider files (`protocols/**/provider.hcl`, registered with `kind = "provider"`, or a local provider module); in a strategy each MUST fail with `E1211`. A provider file SHALL NOT contain `template`, `use` or `module` (`E1211`). Schema 1.x `protocol.hcl` modules SHALL stay byte-identical, so no schema 1.x pin changes.

#### Scenario: v1 pins untouched
- **WHEN** the `aave_v3` provider is added as `protocols/aave_v3/provider.hcl`
- **THEN** `protocols/aave_v3/protocol.hcl` and every schema 1.x file that pins its hash are unchanged and still compile

#### Scenario: Resource declared in a strategy
- **WHEN** a strategy file declares `resource "my_vault" { … }`
- **THEN** compilation fails with `E1211`; the user writes a local provider module instead

### Requirement: Provider resource declarations
A provider `resource` SHALL declare `identity` (`"derived"` or `"bound"`, the latter with `id_type`), `chains`, a `schema` and an `observe` block, and MAY declare `fungible`, `absorbs`, `destroy`, `unmanage_ends_at`, `funding`, `import`, actions and `valuation`. Action names MUST come from the closed set `create`, `increase`, `decrease`, `update "<attr>"`, `harvest` and `destroy`.

#### Scenario: Action outside the closed set
- **WHEN** a provider declares `action "rebalance" { … }`
- **THEN** compiling the module fails with a schema diagnostic naming the label

#### Scenario: Update without an attribute label
- **WHEN** a provider declares `action "update" { … }` with one label
- **THEN** compiling the module fails with `E1209`

### Requirement: Provider actions declare reversibility
Every provider action MUST declare `reversibility` as one of `reversible()`, `locked_until(<unix>)`, `permanent()` or `queued_exit(<secs>)`, which may be a conditional expression; a missing declaration MUST fail with `E1213`.

#### Scenario: Term extension declares its lock
- **WHEN** the `aero.stake` provider's `update "term"` declares `reversibility = locked_until(ve_end_for_weeks(snapshot.timestamp, vars.weeks))`
- **THEN** the compiled transition carries a lock until that end, and the plan labels the step "irreversible until <date>"

### Requirement: Bound resources declare discovery
A bound resource with a `create` action MUST declare `observe.discover`, the ids the holder already owns or has staked that match its identity, without using `self.id` (`E2111`).

#### Scenario: Bound resource without discovery
- **WHEN** a provider declares a bound resource with `action "create"` and no `discover`
- **THEN** compiling the module fails with `E2111`

### Requirement: Namespaced calls in providers
Provider calls SHALL take the form `ns::fn(args)`, where `ns` is a `contract`, `deployment` or `interface` label of the module; the three share one namespace (`E2105` on a clash). An `interface` call MUST give `target` and `pin` (`E3102`). A call with more than one namespace segment MUST fail with `E1210`. A `contract` or `deployment` call MUST resolve on the position's chain (`E2108`).

#### Scenario: Interface call without a pin
- **WHEN** a read declares `call = erc20::balanceOf(self.account)` with `target = read.reserve.aTokenAddress` and no `pin`
- **THEN** compiling the module fails with `E3102`

#### Scenario: Multi-segment namespace
- **WHEN** a provider calls `aero::voter::allocate(…)`
- **THEN** compiling the module fails with `E1210` instead of truncating the call

### Requirement: Recipes are typed against ABIs
Provider recipes SHALL be type-checked at compile time against the referenced ABIs: all outputs decode with component names, and projections must exist (`E3100`); arguments must match parameters (`E3101`); events and their fields must exist (`E3103`); a non-view read needs `static = true` (`E3104`); a bound's `arg()` path must exist (`E3105`); an interface ABI must be listed in the contracts manifest (`E3106`).

#### Scenario: Unknown output field
- **WHEN** a read projects `read.staked.amountLocked` and the ABI output tuple has fields `amount`, `end` and `isPermanent`
- **THEN** compiling the module fails with `E3100`

#### Scenario: Bound on a missing argument
- **WHEN** a call declares `bound "recipient" { … by = arg("params[0].to") }` and the parameter tuple has no `to` field
- **THEN** compiling the module fails with `E3105`

### Requirement: Address arguments have a proven origin
Every address-typed argument of a provider `call` SHALL be the holder (`self.account`), a pinned `contract` or `deployment`, a value read from a pinned contract, `zero_address()`, or the address of a `bound "recipient"` on that call. Any other address, including a literal, MUST fail with `E3108`.

#### Scenario: Literal recipient in a provider
- **WHEN** a local provider's claim call passes a hard-coded address as the reward recipient
- **THEN** compiling the module fails with `E3108`

### Requirement: Recipe stages
Observe reads SHALL form an acyclic graph (`E4103`). `present`, `state`, `drift`, `import` and `valuation` SHALL see only reads. Plan-stage values (`quote`, `plan`) in observe MUST fail with `E4100`; a `plan.*` variable an action kind does not receive MUST fail with `E4101`; a `log` expression outside `yields_discovered` MUST fail with `E4102`.

#### Scenario: Observation uses a plan value
- **WHEN** a `state` expression references `plan.amount`
- **THEN** compiling the module fails with `E4100`

#### Scenario: Harvest uses an amount variable
- **WHEN** a `harvest` action references `plan.amount`
- **THEN** compiling the module fails with `E4101`, because a harvest receives only `plan.deadline`

### Requirement: Recipe arithmetic is exact
Recipe expressions SHALL use unsigned and signed 256-bit integers with checked arithmetic; division floors; a negative or overflowing intermediate MUST be a typed error, never a wrap. Floating-point literals MUST fail with `E0104`. Comprehensions and `for_each` over observed results SHALL be capped at 256 elements (`E2112`).

#### Scenario: Subtraction below zero
- **WHEN** a recipe evaluates `plan.amount - 2` with `plan.amount = 1`
- **THEN** evaluation returns a typed error and the step is blocked, instead of wrapping to a large number

### Requirement: Compile checks need no I/O
`hpm check` SHALL perform no network I/O on a schema 2.0.0 file. Conditions that need a pinned read, such as a pool without a gauge or a share that rounds to a zero amount, MUST be reported at plan time (`E6103`, `E5047`), not at compile time.

#### Scenario: Pool without a gauge
- **WHEN** a stake's allocation names a pool that has no gauge on Base
- **THEN** `hpm check` succeeds, and `hpm plan` blocks that stake's allocation with `E6103` and a reason naming the pool

### Requirement: Compound builtins are deleted
From DS-4, `compound_apy_bps`, `optimal_compound_cadence` and `plan_compound_sweep` SHALL NOT exist as builtins in any schema. A call to one MUST fail with `E2002` as an unknown function; `isqrt` SHALL remain.

#### Scenario: Schema 1.x file calls a deleted builtin
- **WHEN** a schema 1.x file calls `optimal_compound_cadence(…)` after DS-4
- **THEN** compilation fails with `E2002` naming the unknown builtin

### Requirement: New diagnostics are registered append-only
The diagnostic codes this change introduces (`E1200`–`E1212`, `E2100`–`E2111`, `E3100`–`E3108`, `E4100`–`E4103`, `E5030`–`E5050`, `E6100`–`W6114`, `E7100`–`E7107`, `E8100`–`E8109`) SHALL be appended to the diagnostic registry without renumbering existing codes, and SHALL appear in the generated diagnostics schema.

#### Scenario: Generated diagnostics schema
- **WHEN** `cargo run --locked -p xtask -- docs check` runs after the codes land
- **THEN** it reports zero drift between the registry and `apps/docs/docs/public/schemas/diagnostics.json`

## MODIFIED Requirements

### Requirement: `HCL-002` Content-Addressed Module & Template Expansion
The compiler SHALL support external `module` imports pinned by semantic `version` and `sha256` content digest, with bounded expansion depth (`MAX_TEMPLATE_DEPTH = 16`) and bounded total expanded nodes (`MAX_EXPANDED_NODES = 65_536`). In schema 1.x files the compiler SHALL also support parameterized reusable `template` blocks. In schema 2.0.0 files a strategy imports provider files (`provider.hcl`), each module's `version` MUST equal its `protocols/manifest.toml` entry (`E2106`), providers contribute resources and venues, and `template` and `use` in a strategy MUST fail with `E1200`. Schema 1.x modules and the pins that name them are unchanged by this change.

#### Scenario: Pinned module hash mismatch
- **GIVEN** a `module "aero_cl_lp"` block specifying `sha256 = "0xaaaa..."` while the file on disk hashes to `"0xbbbb..."`
- **WHEN** `hpm check` resolves modules
- **THEN** the compiler emits `E2011` (`TemplateHashMismatch`) citing expected vs. actual SHA-256 and refuses to expand the module.

#### Scenario: Cyclic or runaway template recursion
- **GIVEN** `template "a"` instantiating `template "b"` which instantiates `template "a"`
- **WHEN** `hpm check` runs template resolution
- **THEN** the compiler detects the cycle deterministically and emits `E2003` (`DependencyCycle`) with the minimal cycle path, without stack overflow or panic.

#### Scenario: Module version differs from the manifest
- **GIVEN** a schema 2.0.0 strategy importing `module "aero" { version = "0.9.0" … }` while `protocols/manifest.toml` pins `aero` at `1.0.0`
- **WHEN** `hpm check` resolves modules
- **THEN** compilation fails with `E2106` citing both versions
