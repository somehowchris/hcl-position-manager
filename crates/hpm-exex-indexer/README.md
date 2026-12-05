# `hpm-exex-indexer`

Reth `ExEx` #2 universal direct + deep-call on-chain state discovery, codehash-pinned hybrid state materialization, reversible `redb` undo WAL, and dual-lane `HPMX` snapshot publisher (`SPEC-15`, `ADR-030`).

## Architecture Overview

- **3-Channel Direct + Deep-Call Extraction (`extract`):** Combines Channel 1 (committed receipt logs across arbitrary call depth), Channel 2 (`BundleDiffView` account, storage, and bytecode diffs with zero re-execution, including `DELEGATECALL`-proof silent proxy mutations), and bounded Channel 3 selective `evm2` `HpmInspector` replay (`MAX_CH3_TXS_PER_BLOCK = 32`, priority-ordered shedding emitting `W9251`).
- **Universal Discovery & Anti-Honeypot Quarantine (`discovery`):** Covers all 29 HPM AMM wire ABIs (`14` `PoolKindTag` partitions), dynamic child-factory expansion, unknown `CREATE`/`CREATE2` static selector fingerprinting, `E3033` `SELFDESTRUCT` and `E3034` EIP-7702 rejection, `HOOK_SAFE` gating, and strict `UnverifiedHeuristic` quarantine (never admitted to `PoolBitmaps::active_pools`).
- **Codehash-Pinned Hybrid Materialization (`materialize`):** Tier-A direct storage-slot decoding (`UniV2`, `SolidlyV2`, `UniV3`, `Slipstream`, `UniV4`, `LiquidityBook`, `BalancerV3`, `MorphoBlue`, `CctpV2`) keyed strictly by `(address, verified_impl_codehash)` with periodic Tier-B local `Evm2ReplaySession::static_view_call` cross-verification (`E9201` permanent failover on drift) and `PoolSnapshot::validate_invariants()` (`E9205`) pre-publication gating.
- **Bridges & Extended Protocols (`bridges`, `protocols`):** Tracks canonical rollup and liquidity/messaging bridges (`BridgeStateSnapshot`, preserving `SPEC-07` `ConfirmationPolicy` and TLA+ `receipt_res` CAS monotonicity) alongside lending markets, ERC-4626/Convex/Makina vaults, staking/gauges, oracles, and governance/timelock/proxy-upgrade detectors emitting `ProtocolRiskSignal` on high-priority `lane_id = 0`.
- **Reorg-Proof ACID WAL & Safe `HPMX` IPC (`wal`, `publisher`, `engine`):** Single-transaction `redb` (`Durability::Immediate`, `256`-block rolling undo window) committed strictly before returning `FinishedHeight`, crash-atomic `.rkyv` publication (zero `unsafe` `mmap`), lock-free `tokio::sync::watch` + `scc::HashMap` in-process sharing, and `0600` + `SO_PEERCRED` dual-lane `HPMX` UDS server (`/run/hpm/exex-indexer.sock`).

## Core Invariants

- Zero first-party `dyn`, zero `Any`, zero `unsafe`, zero floating-point types, and zero key-custody (`hpm-exec` / `alloy-signer-local`) reachability (`INV-CLI-06`).
- Strictly self-hosted local data plane (`ADR-001`) and zero hardcoded held-out benchmark addresses (`ADR-010`).
