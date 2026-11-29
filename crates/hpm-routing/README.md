# `hpm-routing`

Pure deterministic RPC-free convex CFMM multi-hop gas-aware swap optimizer combining Stage-0 `CoW` netting, Roaring+CSR subgraph pruning, `clarabel` conic relaxation, fixed-gas active-set pruning, and exact `U256` sequential replay.

## Core Invariants
- Zero network or `hpm-rpc` dependencies (enforced by `xtask check-signer-isolation`).
- Zero floating-point numbers in emitted route allocations and quote outputs.

## Quick Example

```rust
use hpm_pool_state::PoolGraphCsr;
use hpm_routing::ConvexRouter;

let router = ConvexRouter::new();
let csr = PoolGraphCsr::build(0, &[], Vec::new()).unwrap();
assert_eq!(csr.num_pools, 0);
let _ = router;
```
