# `hpm-kernel`

Pure, `#![no_std]`, zero-dependency financial verification kernels forming the formally verified root of the HCL Position Manager (`hpm`) crate dependency DAG.

## Core Invariants
- Zero dependencies (`hpm-kernel -> ∅`), `#![no_std]`, zero floats, zero `unsafe`, zero panics.
- Exact 256-bit / 128-bit integer arithmetic (Knuth Algorithm D division, cross-multiplied drain & slippage guards, pro-rata allocation, and flow-rewrite witnesses).
- Mirrored 1:1 in `verification/creusot/` and machine-checked in Z3 (`verification/smt/verify-z3.sh`).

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
