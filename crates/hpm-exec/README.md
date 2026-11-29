# `hpm-exec`

Isolated transaction signer, pre-broadcast `ExecutionId` + store-backed `BoundarySubmissionClaim` gate, durable ACID `redb` Journal-Before-Broadcast & `NonceLease` manager, and RPC-only `Broadcaster`.

## Core Invariants
- Sole production crate permitted to depend on `alloy-signer-local` (enforced by `cargo deny` and `xtask check-signer-isolation`).
- Supports zero-custody external HSM/MPC/hardware-wallet signing via `build_unsigned_eip1559_envelope`, `assemble_externally_signed_eip1559_tx`, and `verify_signed_tx_matches_sealed`.
