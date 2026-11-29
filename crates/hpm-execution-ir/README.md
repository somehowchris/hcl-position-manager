# `hpm-execution-ir`

Typed SSA Execution IR, arena-backed `ActionGraph` with custody/entitlement/resource effects, `BackendCapFlags`, `LoweredBundle` envelopes, and strictly separated `ProgramId` vs. `ExecutionId` BLAKE3 commitments.

## Core Invariants
- Flat arena storage with zero `Box` per node, zero `dyn`, and zero panics.
- Deterministic canonical hashing separates structural strategy identity (`ProgramId`) from sealed transaction execution identity (`ExecutionId`).
