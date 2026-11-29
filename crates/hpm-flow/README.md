# `hpm-flow`

Terraform-style multi-position Flow DAG planner and 5-pass optimizer scaling across hundreds of concurrent `DeFi` positions.

## Core Invariants
- 5 deterministic passes: pooling (dedup reads/approvals/claims), intra-portfolio netting (`hpm-kernel` witness), swap consolidation, wallet-reservation & lending-health serialization, and cross-chain wave partitioning (`ParallelPreAsync` vs `SequentialSourceFirst`).
- Zero `dyn`, zero floats, flat contiguous arena storage.

## Quick Example

```rust
use hpm_domain::{AssetId, Chain};
use hpm_flow::{FlowDagArena, FlowPlanner, FlowPlannerConfig};

let arena = FlowDagArena::default();
let planner = FlowPlanner::new(FlowPlannerConfig::new(AssetId::native(Chain::Base)));
let plan = planner.plan(arena, Vec::new()).unwrap();
assert_eq!(plan.topo_order.len(), 0);
```
