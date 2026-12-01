## Purpose

Defines the RPC behaviour the desired-state engine relies on: reads pinned to one block whose context is verified, observation that tolerates eRPC's consensus lag, receipts proven canonical, and a data plane that stays on chain reads only.

## ADDED Requirements

### Requirement: Merkl entitlement uses a pinned Distributor and imported proof

The RPC verifier SHALL verify the imported wallet/token/cumulative-amount leaf against the effective root of the registry-pinned Distributor proxy and implementation at one canonical block. It SHALL deduct the cumulative claimed counter at that same block and reject an invalid proof, noncanonical read, or counter greater than the proven amount. Entitlement SHALL remain separate from campaign attribution, pending estimates, delivery asset, and spendable credit.

#### Scenario: The effective root changes or enters dispute
- **WHEN** a proof matches a published root but fails to match the canonical Distributor's effective root at the selected block
- **THEN** entitlement verification fails and the planner does not admit the reward as funding

### Requirement: Merkl lookup preserves the RPC default and beneficiary scope

Any future ADR-001 exception SHALL keep catalogue and wallet lookup separately disabled by default. Catalogue lookup SHALL send only public targets, and wallet lookup SHALL require explicit distribution-chain and beneficiary scope. API data SHALL remain untrusted and API-derived proofs SHALL pass the same RPC verification as imports. An unavailable or incomplete lookup SHALL report unknown coverage.

#### Scenario: A lookup is unavailable
- **WHEN** catalogue evidence is partial or no wallet lookup is authorized
- **THEN** the result preserves unknown catalogue or wallet coverage and retains any independently verified aggregate entitlement


### Requirement: Pinned batches verify their block context
Every pinned multicall batch SHALL also return the block number, timestamp and last block hash from inside the call, and MUST fail with `E6100` unless they equal the pinned header's number, timestamp and parent hash. Native balances SHALL be read in the same batch.

#### Scenario: Upstream answers from another block
- **WHEN** an upstream answers a hash-pinned multicall from a different block
- **THEN** the batch fails with `E6100` and none of its results are used

### Requirement: Batch splitting and retries
A pinned batch SHALL be split only when the upstream rejects its payload size. A reorg, block-not-found or non-canonical error MUST return at once. Hash-pinned reads SHALL retry at most three times, with a 250 ms times attempt backoff, on an unknown-block or header-not-found answer.

#### Scenario: Consensus lag at the head
- **WHEN** the first attempt of a hash-pinned read returns "header not found" and the second succeeds
- **THEN** the read succeeds without splitting the batch

### Requirement: Observation pins a lagged tip
Observation SHALL pin `latest − 2` on Base and `latest − 1` on Ethereum by default, because eRPC's 2-of-3 consensus rejects hash-pinned reads while an upstream lags the head. Only an explicit local-fork mode (`[runtime] mode = "local-fork"`, accepted for a loopback anvil node with the expected chain id) SHALL pin `latest`; a loopback URL alone MUST NOT change the tip, because the production eRPC gateway is loopback too.

#### Scenario: Production gateway on localhost
- **WHEN** `hpm plan` runs against the default `http://127.0.0.1:4000` gateway without a local-fork configuration
- **THEN** observation pins `latest − 2` on Base and settlement waits for the production depths

#### Scenario: Plan on Base
- **WHEN** `hpm plan` runs against Base while the head is block N
- **THEN** observation pins block N − 2

### Requirement: Log reads are range-checked
Log reads (operator scans, outflow-cap windows, recovery of exported Safe transactions) SHALL page `eth_getLogs` in windows of at most 10,000 blocks up to the pinned header and MUST fail unless that header is still canonical afterwards.

#### Scenario: Reorg during a log scan
- **WHEN** the pinned header is reorged out while an operator scan pages through history
- **THEN** the scan fails and observation re-pins instead of using a partial result

### Requirement: Outflow-cap windows start by timestamp
An outflow-cap window `(t − period_secs, t]`, with `t` the pinned block's timestamp, SHALL start at the first block whose timestamp is after `t − period_secs` and SHALL end at the pinned block; `t − period_secs` SHALL saturate at 0, and a window that reaches back before the chain's first block SHALL start at block 0. A failed window read SHALL leave the total unknown, never zero.

#### Scenario: Outflow window start
- **WHEN** a cap's period is 86,400 s and the pinned block's timestamp is `t`
- **THEN** the log read starts at the first block whose timestamp is after `t − 86,400` and ends at the pinned block

#### Scenario: Period longer than the chain
- **WHEN** a cap's period is longer than the time since the chain's first block
- **THEN** the log read starts at block 0 instead of failing the search

### Requirement: The window search assumes no block rate
The window's first block SHALL be found without assuming one block per second or distinct timestamps: a low bound below the pinned block SHALL widen towards block 0 until its timestamp is at or before `t − period_secs`, and a binary search SHALL then find the first block strictly after it.

#### Scenario: More than one block per second
- **WHEN** a chain produces four blocks per second and a cap's period is 3,600 s, so block `n − 3,600` is still after `t − 3,600`
- **THEN** the low bound widens until it is at or before `t − 3,600`, and the log read starts at the first block after `t − 3,600`

#### Scenario: Blocks share a timestamp
- **WHEN** three consecutive blocks have the timestamp `t − period_secs`, as Arbitrum blocks can
- **THEN** the log read starts at the block after the last of the three, so none of them is counted

### Requirement: Canonical receipts
Receipts SHALL be fetched through the shared RPC client together with the header of the receipt's block, which MUST be checked as canonical before the receipt is used. The broadcaster and the bridge verifier SHALL use the same path.

#### Scenario: Receipt from a reorged block
- **WHEN** a receipt's block hash is no longer canonical
- **THEN** the receipt is treated as not included and its pending record stays broadcast

### Requirement: Unavailable data is never zero
An RPC failure SHALL map to an unavailable value with a reason; callers MUST NOT substitute zero, an empty account or empty code for an unavailable read.

#### Scenario: Archive state missing
- **WHEN** an upstream cannot serve state at the pinned block
- **THEN** the dependent observation is unavailable and the resource is blocked with `E6001`

### Requirement: The data plane stays on chain reads
Safe owners, threshold, modules, guard and nonce SHALL be read from the chain, and Safe signatures SHALL come from owners' keystores, `approveHash` receipts or files the user supplies; the Safe Transaction Service MUST NOT be used. Reference prices SHALL come from TWAP reads that provider venues declare, executed through eRPC at the pinned block.

#### Scenario: Collecting Safe signatures
- **WHEN** a Safe batch needs two owner signatures
- **THEN** `hpm` exports a signing request and imports signatures from the user's files or keystores, and makes no request to any Safe service

### Requirement: Clock and cheat RPCs never reach eRPC
Production code SHALL never issue `evm_*` or `anvil_*` methods, and the eRPC configuration SHALL keep ignoring them. Fork proofs SHALL send clock RPCs only to their loopback node.

#### Scenario: Clock RPC through the gateway
- **WHEN** an `evm_increaseTime` request is sent to the eRPC gateway
- **THEN** the gateway does not forward it to any upstream
