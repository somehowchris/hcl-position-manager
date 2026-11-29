# `hpm-indexer`

Strictly RPC-only EVM pool state hydration, incremental reorg-safe delta sync, and generalized arbitrary-wallet historical reconstruction engine.

## Core Invariants
- 100% RPC-only via `hpm-rpc::ErpcClient` pinned to canonical EIP-1898 `block_hash`.
- Zero hardcoded wallet addresses (`ADR-010`) and lock-free `scc::HashMap` publication.
