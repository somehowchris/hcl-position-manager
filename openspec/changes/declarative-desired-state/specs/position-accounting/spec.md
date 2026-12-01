## Purpose

Defines how `hpm` accounts for positions and the money that moves between them: claimed income in profit and loss, distributions to external recipients, transfers between managed positions, and the cost basis carried into reinvested positions.

## ADDED Requirements

### Requirement: Returns retain their economic source

Strategy accounting SHALL distinguish the reporting denomination, earning leg, earning asset, and allocation destination. Each settled return SHALL have one receipt-backed source and an action-specific classification. Earnings, financing principal, financing interest, external flows, and investment costs SHALL remain distinguishable when flows merge.

#### Scenario: Debt funds a carry investment
- **WHEN** a strategy borrows to fund a new earning position
- **THEN** the funding increases assets and debt principal without immediate income, and the downstream yield and debt interest accrue to their respective legs

### Requirement: Return credits survive retry and track canonicality

The ledger SHALL consume each settled lot at most once across batches. Retry SHALL reuse the canonical credit identity. A reorg SHALL invalidate affected credits and dependent reservations before a new round can spend them.

#### Scenario: Attribution arrives after an aggregate reward
- **WHEN** an aggregate Merkl claim settles and an independently matched source breakdown is later reconciled
- **THEN** attribution refines the same credit, preserves its consumed-proceeds checkpoint, and leaves aggregate income and spendable inventory unchanged

#### Scenario: A settled return disappears in a reorg
- **WHEN** recovery observes that a receipt supporting a reserved return credit is no longer canonical
- **THEN** it invalidates the credit and reservation before planning against fresh receipts

### Requirement: Claimed income is part of profit and loss conservation
The lot ledger SHALL accumulate the base-currency value of every reward or incentive claim as ordinary income, and the profit and loss conservation check SHALL include it: `NAV_end − NAV_start − external flows = ordinary income claimed + realised capital PnL + unrealised capital PnL`.

#### Scenario: Claim between two valuations
- **WHEN** a position claims 50 USDC of fees between two valuations with no other flow
- **THEN** the conservation check passes with 50 USDC of ordinary income and no capital PnL from the claim

### Requirement: Classification comes from state records
Ledger inflows backed by an earmark SHALL be recorded as claims with lot id `<tx hash>:<log index>`, idempotently, and outflows SHALL be classified from state records rather than parsed from memo text.

#### Scenario: The same receipt is processed twice
- **WHEN** recovery settles a harvest receipt that was already recorded
- **THEN** the ledger holds one claim lot per proceed, not two

### Requirement: Distributions are not losses
A transfer from earmarked proceeds to a mandate-listed recipient SHALL be recorded as a distribution with its counterparty address. A distribution MUST NOT record the distributed value as a loss: the payout SHALL be an external outflow at its value and SHALL leave total PnL unchanged. The price change of the relieved lots since they were acquired SHALL be realised capital PnL, which is zero for proceeds held in the base currency.

#### Scenario: Recipient leg
- **WHEN** a 10 % leg transfers 5 USDC of proceeds to a listed recipient
- **THEN** the ledger records a 5 USDC distribution to that address and the position's PnL is unchanged by it

#### Scenario: Distributed token fell in price after the claim
- **WHEN** 10 AERO claimed at 1.00 USDC each are distributed when AERO trades at 0.90 USDC
- **THEN** the ledger records a 9 USDC external outflow, realises −1 USDC of capital PnL for the price move since the claim, and total PnL is unchanged by the payout

### Requirement: Transfers between managed positions move basis
Moving proceeds from one managed position into another, such as compounding into a stake or a vault deposit funded by an earmark, SHALL be recorded as an internal transfer that moves cost basis without realising PnL.

#### Scenario: Vault deposit from a stake's revenue
- **WHEN** 0.6 USDC of a stake's earmarked revenue is swapped to NVDAc and deposited into the NVDAc vault
- **THEN** the vault's share lot receives that earmark's basis and no PnL is realised by the move

#### Scenario: Stake increase from its own revenue
- **WHEN** a stake is increased with AERO bought from its earmarked proceeds
- **THEN** the reward basis moves into the stake position

### Requirement: Transfers keep lot lineage
Every acquisition SHALL get a sequence number, and every lot and every slice a transfer moves SHALL keep its acquisition's sequence, time and original quantity. A position SHALL hold one lot per acquisition: a slice SHALL rejoin the destination's open lot of its acquisition if there is one, and SHALL otherwise open a lot named `<transfer_id>/<source lot id>`, also when it returns to a position its lot left entirely.

#### Scenario: Partial transfer opens a derived lot
- **WHEN** transfer `t1` moves 2 of the 5 units of lot `x` from position `a` to position `b`, which holds nothing of that acquisition
- **THEN** `b` holds a lot `t1/x` of 2 units with `x`'s acquisition time and sequence, `a` keeps `x` with 3 units, and the destination lot is found by its acquisition sequence

### Requirement: Lots queue by acquisition under every method
A position SHALL queue its lots by acquisition time, then sequence, under every cost-basis method, and every method SHALL keep each lot's acquisition metadata. FIFO and weighted average SHALL take units from the front of that queue; specific identification SHALL relieve the lot it names, wherever it sits.

#### Scenario: Specific identification names a later lot
- **WHEN** a position holds lot `x`, acquired first, and lot `y`, acquired later, and a specific-identification relief names `y`
- **THEN** `y` is relieved, and `x` keeps its acquisition time, its sequence and its place at the front of the queue

### Requirement: Round trips keep later relief
Under FIFO and specific identification, a round trip of transfers that brings back every slice it moved SHALL leave every later relief unchanged when the positions it passes through held no other slice of the acquisitions it moves.

#### Scenario: Round trip under FIFO
- **WHEN** half of a lot moves from one managed position to another that holds nothing of that acquisition, and back
- **THEN** the half rejoins its lot, which keeps its acquisition time and place in the relief order, and no later relief changes

### Requirement: An asset-changing transfer opens an acquisition
A transfer that changes the asset SHALL open a new acquisition of the destination asset, carrying the relieved basis, and SHALL realise no PnL.

#### Scenario: Vault deposit changes the asset
- **WHEN** earmarked revenue with 10 USDC of basis is deposited for 9.5 vault shares
- **THEN** the vault position gets one new share lot of 9.5 shares with 10 USDC of basis, acquired at the deposit, and no PnL is realised

### Requirement: Price movement is never earnings
Distribution legs SHALL act on realised proceeds measured from receipts. Price movement of a held position MUST NOT be treated as revenue, and yield that accrues inside a position SHALL NOT be distributed in this change (`basis = "accrued"` is reserved).

#### Scenario: Stake value rises with the AERO price
- **WHEN** the AERO price rises and no claim settles
- **THEN** no earmark is created and no distribution is planned

### Requirement: Mark value inputs come from providers
A position's mark value SHALL be computed from the holdings its provider's `valuation` block declares at the pinned block, priced at reference prices in the base currency; a missing price SHALL leave the value unavailable rather than zero.

#### Scenario: Vault position valuation
- **WHEN** a Makina vault position is observed
- **THEN** its mark value is its share balance converted to the accounting token at the pinned block and priced in the base currency
