# `hpm-indexer`

Strictly RPC-only EVM pool state hydration, incremental reorg-safe delta sync, and generalized arbitrary-wallet historical reconstruction engine.

## Core Invariants
- 100% RPC-only via `hpm-rpc::ErpcClient` pinned to canonical EIP-1898 `block_hash`.
- A published or recoverable snapshot never carries pinned (non-log) state older than its own block (`M10`). `NonLogRefreshMode` chooses how often that state is read between two such snapshots: at every block (`EveryBlock`, the default) or only at the blocks that become durable (`PublishedBlockOnly`, used by `hpm index`). `TouchedByLogsOnly` trades the rule away for pools that change without a log.
- Zero hardcoded wallet addresses (`ADR-010`) and lock-free `scc::HashMap` publication.
