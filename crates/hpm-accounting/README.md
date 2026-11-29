# `hpm-accounting`

Unique custody-root claim-graph nested position accounting, dual valuation (Accounting NAV vs. Realizable Net-of-Friction Exit), FIFO/LIFO/WAC tax-lot ledger, and generalized historical time-series (`TWR`/`MWR`/`PnL`).

## Core Invariants
- `#![deny(clippy::arithmetic_side_effects)]` and zero floating-point monetary arithmetic.
- Prevents double-counting across arbitrarily nested wrappers (e.g., Beefy CLM -> Pendle SY/PT -> Morpho collateral) via `hpm-kernel` custody-root attribution.

## Quick Example

```rust
use hpm_accounting::AccountingError;
use hpm_kernel::{CustodyNodeMode, FlatTreeNode, aggregate_tree_nav};

let nodes = [
    FlatTreeNode {
        nav_base: 42_804_010_000,
        custody_mode: CustodyNodeMode::Held,
    },
    FlatTreeNode {
        nav_base: 42_589_120_000,
        custody_mode: CustodyNodeMode::LookThroughOnly,
    },
];
assert_eq!(aggregate_tree_nav(&nodes).unwrap(), 42_804_010_000);
let _ = core::any::type_name::<AccountingError>();
```
