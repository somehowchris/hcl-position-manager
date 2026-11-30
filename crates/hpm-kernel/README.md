# `hpm-kernel`

Pure, `#![no_std]`, zero-dependency financial verification kernels forming the formally verified root of the HCL Position Manager (`hpm`) crate dependency DAG.

## Core Invariants
- Zero dependencies (`hpm-kernel -> ∅`), `#![no_std]`, zero floats, zero `unsafe`, zero panics.
- Exact 256-bit / 128-bit integer arithmetic (Knuth Algorithm D division, cross-multiplied drain & slippage guards, pro-rata allocation, and flow-rewrite witnesses).
- Mirrored 1:1 in `verification/creusot/` and machine-checked in Z3 (`verification/smt/verify-z3.sh`).
- The exception is `archetype`, the week-aligned vote-escrow term math: it is proptested, not mirrored in Creusot or proven in Z3.

## Kernels

| Kernel | Module | Scope |
| :--- | :--- | :--- |
| A | `fixed_point`, `risk_guards` | Checked `mul_div`, basis points, drain, slippage and health guards |
| B | `allocation_and_rewrites` | Claim attribution, pro-rata allocation, tree NAV, netting and rewrite witnesses |
| C | `schedule_and_approval` | DAG order certificates, approval gating and gate-block freshness |
| D | `policy_math` | Desired-state policy math: exact splits, allocation checks, tolerance bands, round conservation, cooldown gates and harvest economics |

## Quick Example

```rust
use hpm_kernel::{
    Rounding, apply_bps_u128, checked_mul_div_u128, exceeds_drain_guard_u128,
    inefficiency_gap_bps_u128,
};

let quoted = checked_mul_div_u128(100_000, 9_950, 10_000, Rounding::Down).unwrap();
assert_eq!(quoted, 99_500);

let fee = apply_bps_u128(quoted, 30, Rounding::Up).unwrap();
assert_eq!(fee, 299);

assert!(!exceeds_drain_guard_u128(100_000, 99_500, 100).unwrap());
assert_eq!(inefficiency_gap_bps_u128(100_000, 99_500).unwrap(), 50);
```

## Kernel D Example

Shares become exact amounts (floors, remainder to the last entry), which are validated before they are bound; tolerance bands compare exact cross products:

```rust
use hpm_kernel::{
    ExactAllocationCheck, TimeGate, check_exact_allocation, compound_threshold_met,
    deviation_exceeds, evaluate_time_gate, fee_drag_within_bps, min_economic_amount,
    share_within_tolerance, split_exact_u128, verify_round_conservation,
};

let mut amounts = [0u128; 3];
split_exact_u128(1_000, &[1, 1, 1], &mut amounts).unwrap();
assert_eq!(amounts, [333, 333, 334]);
assert_eq!(check_exact_allocation(1_000, &amounts, 20), ExactAllocationCheck::Exact);
assert_eq!(check_exact_allocation(1_000, &[999], 20), ExactAllocationCheck::SumMismatch);

// 334 of 1_000 is 3_340 bps: within 1 bp of 3_339 bps, outside 0 bp.
assert!(share_within_tolerance(334, 1_000, 3_339, 1).unwrap());
assert!(!share_within_tolerance(334, 1_000, 3_339, 0).unwrap());

// 1_011 against a target of 1_000 with a 1 % band and a minimum change of 5.
assert!(deviation_exceeds(1_011, 1_000, 100, 5).unwrap());
assert!(!deviation_exceeds(1_010, 1_000, 100, 5).unwrap());

// A round that received 1_000 moved 600 + 300 and carried 100.
assert!(verify_round_conservation(1_000, &[600, 300], 100).is_ok());

// A 47 h cooldown after `last` opens exactly at `last + 169_200`.
let last = 1_700_000_000;
assert_eq!(
    evaluate_time_gate(last + 169_199, last, 169_200).unwrap(),
    TimeGate::Deferred { earliest_secs: last + 169_200 }
);
assert_eq!(evaluate_time_gate(last + 169_200, last, 169_200).unwrap(), TimeGate::Open);

// Harvest economics: a cost of 15 at a 3 % fee-drag cap needs a value of at least 500, and a
// reward of 9 is worth compounding at cost 3 into a principal of 12 (9² = 3 · (2 · 12 + 3)).
assert_eq!(min_economic_amount(15, 300).unwrap(), 500);
assert!(fee_drag_within_bps(500, 15, 300).unwrap());
assert!(!fee_drag_within_bps(499, 15, 300).unwrap());
assert!(compound_threshold_met(9, 3, 12));
assert!(!compound_threshold_met(8, 3, 12));
```
