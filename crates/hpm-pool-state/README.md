# `hpm-pool-state`

Zero-RPC pool state snapshots: dense `TokenId`/`PoolId` interning, Compressed Sparse Row (`CSR`) token-pool incidence hypergraph, Structure-of-Arrays (`SoA`) buffers for 9 `DeFi` pool families, Roaring bitmaps, `rkyv` zero-copy persistence, and `redb` reorg-reversible journals.

## Core Invariants
- Strictly RPC-free and async-free (`hpm-pool-state -> hpm-domain`).
- Deterministic forward and reverse block-delta replay for safe chain-reorg unwinding.
