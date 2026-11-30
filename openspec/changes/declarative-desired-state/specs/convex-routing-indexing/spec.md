## Purpose

Defines how `hpm` turns the swap needs of a desired-state plan into routed, bounded swap legs on a pool snapshot taken at the observation block, and how the indexer supplies pools and import candidates without fallbacks that could misprice a route.

## ADDED Requirements

### Requirement: Desired-state routing uses flow-only netting
For desired-state requests the router SHALL skip its own opposite-pair netting, because netting happens once in the flow passes, and SHALL keep residual aggregation and the allocation of proceeds to demands. Schema 1.x requests SHALL keep today's behaviour until DS-6.

#### Scenario: Opposing buckets in one round
- **WHEN** one bucket swaps USDC to NVDAc for a vault while another swaps NVDAc to AERO for a stake in the same round
- **THEN** the router routes both legs as given and does not net them against each other

### Requirement: Deterministic solve budget
Desired-state routing SHALL bound the solver by iteration counts, not wall-clock time, so that equal inputs give equal routes; wall-clock time SHALL appear only in telemetry.

#### Scenario: Same request on two machines
- **WHEN** the same route request is solved on a fast and a slow machine
- **THEN** both return identical legs, amounts and minimums

### Requirement: Routes are solved at the observation block
The router SHALL solve desired-state requests on a pool snapshot whose block hash equals the observation block of that chain, and its result SHALL carry that hash (INV-DS-03). The runtime's snapshot step SHALL advance a stored snapshot to the observation block and MUST fail with `E6100` if the hashes still differ; a request that reaches the router with a pin other than its snapshot's MUST be refused as an invalid request (`E3020`).

#### Scenario: Stored snapshot is older
- **WHEN** the stored pool snapshot is 30 blocks behind the observation block
- **THEN** the runtime advances it to the observation block before routing, and planning fails with `E6100` if the hashes still differ

#### Scenario: Request pinned to another block
- **WHEN** a routing request names a block hash that differs from its snapshot's
- **THEN** the router refuses it as an invalid request (`E3020`) and routes nothing

### Requirement: Only eligible venue pools are used
The router SHALL consider only pools that every applicable venue's eligibility read accepts at the pinned block, such as pools registered with the aero.xyz factory registry for the Metarouter.

#### Scenario: Unregistered pool
- **WHEN** the snapshot contains a deep pool whose factory is not registered with the venue
- **THEN** no leg is routed through it

### Requirement: Single-pool-kind paths on command-batch venues
For a command-batch venue, a routed path MUST NOT mix pool kinds (for aero.xyz, concentrated and V2 pools), because mixed chaining is unproven on that venue. Pool kinds SHALL be handled as opaque slugs that the venue's provider names; new routing and lowering code MUST NOT match on a specific pool kind.

#### Scenario: Cheaper mixed path
- **WHEN** the cheapest path from USDC to AERO would hop from a CL pool into a V2 pool
- **THEN** the router returns the best path that stays within one family

### Requirement: Exact-output deficits
A deficit SHALL search exact-input replay for the least gross cover of each candidate shape, within 128 steps after the first probe. If the candidate misses the scaled reference floor, the router SHALL search larger inputs within a separate probe budget. The router SHALL also search budgeted allocations across pool-disjoint paths when proportional splits miss a cover. If any split or floor search remains incomplete and no admissible route survives, the router SHALL report incomplete search.

#### Scenario: Funding the second token of a CL position
- **WHEN** a create from USDC alone needs exactly 120,000 USDT
- **THEN** the router finds an exact-input USDC amount whose replayed output covers 120,000 USDT with at most 12 USDT surplus

#### Scenario: A share price plateau
- **WHEN** a vault issues one share for any deposit from 200 to 399 units and a deficit of one share has a 399-unit ceiling
- **THEN** the router spends 200 units, the least input that covers the share

#### Scenario: Capped venues behind a covering pool
- **WHEN** a pool covers a deficit of 100 tokens alone for about 200 but misses the reference floor, and two vaults capped at 60 tokens each issue one share per token
- **THEN** the router fills the deficit through the two vaults for 100 tokens, which clears the floor

#### Scenario: A rounded floor needs the next output step
- **WHEN** the least gross cover falls short of the scaled floor and the next output step passes both bounds
- **THEN** the route uses the first admissible input found within the probe budget

#### Scenario: Two capped paths both have unused capacity
- **WHEN** a small integer search finds a covering split under the spend ceiling that leaves two paths below their respective caps
- **THEN** the router replays and considers that split

### Requirement: Unroutable trades carry over
A trade with no eligible path, or whose floor fails the price-deviation check, SHALL return as unroutable with its reason, and its bucket SHALL carry over to a later plan instead of failing the whole request.

#### Scenario: No liquidity for one token
- **WHEN** one bucket holds a token with no eligible pool to the target asset
- **THEN** that bucket carries with the reason and the other buckets in the round are routed

### Requirement: Swap floors
Each leg's minimum output SHALL be `floor(replayed output at the fee cap · (10000 − max_slippage_bps) / 10000)` and MUST be at least the reference value less `max_price_deviation_bps`; otherwise the trade is unroutable for price deviation. The reference value SHALL come from a TWAP read the venue's provider declares. The expected output shown to the user SHALL be the simulated output of the exact swap bytes at the pinned block; no protocol quoter is called.

#### Scenario: Pool far from its TWAP
- **WHEN** a stock token's pool trades 3 % below its 30-minute TWAP and the mandate allows 50 bps of price deviation
- **THEN** the leg is unroutable for price deviation and its bucket waits

### Requirement: Legs return as swap intents
Each routed leg SHALL return as a swap intent with exact-sum approvals to the venue's spender. All swaps of one venue in one round SHALL form one group with a balance-check floor per output asset, equal to the holder's observed balance minus earlier spends in the round plus the leg minimums.

#### Scenario: Two legs into AERO
- **WHEN** two stakes' buckets both swap into AERO through the Metarouter
- **THEN** one group carries both legs and one AERO balance check whose floor includes both minimums

### Requirement: Hydration fails closed
Desired-state pool hydration SHALL use no seed fallbacks for fee, curve kind or tick spacing; a pool whose parameters cannot be read MUST be left out. Every pool SHALL carry a fee cap stored in the pool archive; the cap SHALL be read through the `fee_cap_ppm` template of the provider venue that names the pool's kind and passed to hydration as data, and a pool without a known cap MUST be left out.

#### Scenario: Fee read fails
- **WHEN** a pool's fee cannot be read at the pinned block
- **THEN** the pool is excluded from the snapshot instead of being given a default fee

### Requirement: Venue seeds come from providers
The pools that seed a desired-state snapshot SHALL come from the provider library's venues and the pools a strategy names; `hpm index` MUST NOT seed the single pre-merger pool it seeds today.

#### Scenario: Index for example 04
- **WHEN** `hpm index` prepares pools for example 04
- **THEN** it seeds the aero.xyz pools the providers name, including each stock token's USDC pool

### Requirement: Import discovery lists candidates only
`hpm import --discover` SHALL list candidate positions found by wallet discovery without binding any of them. A staked NFT SHALL be offered only with the pinned gauge-membership check, because discovery treats an NFT transferred to a gauge as closed; empty stakes SHALL be skipped.

#### Scenario: Discovery on a holder with an emptied stake
- **WHEN** discovery runs for a holder that owns four stake NFTs, one of them emptied by a merge
- **THEN** three candidates are listed, none is bound, and the empty stake is skipped
