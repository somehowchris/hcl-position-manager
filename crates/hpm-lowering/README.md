# `hpm-lowering`

Closed-enum transaction lowering engine compiling planned execution bundles to `Weiroll`, `Makina` (`MakinaCoreV2`, `MediciV1`, `MakinaX`), `Multicall3`, and policy-gated `RawCalldata`, with automatic onchain `HpmPostConditionGuard` sealing.

## Core Invariants
- Closed-enum dispatch over `ExecutionTarget` (zero `dyn`).
- Deterministic BLAKE3 `ExecutionId` sealing binding target addresses, calldata, runtime codehashes, and post-condition guard checks.

## Quick Example

```rust
use hpm_domain::ExecutionTarget;
use hpm_execution_ir::{BackendCapFlags, backend_capabilities};
use hpm_lowering::LOWERING_SCHEMA_VERSION;

assert_eq!(LOWERING_SCHEMA_VERSION, "1.0.0");
let caps = backend_capabilities(ExecutionTarget::Multicall3);
assert!(caps.flags.contains(BackendCapFlags::ATOMIC_MULTI_CALL));
```
