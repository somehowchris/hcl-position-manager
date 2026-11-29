# `hpm-runtime`

Top-level zero-`dyn` orchestration runtime coordinating `compile -> plan & route -> lower & simulate -> approve -> execute -> cross-chain saga -> historical wallet analytics`.

## Core Invariants
- Zero `alloy-signer-local` imports (delegates signing exclusively to `hpm-exec`).
- Zero hardcoded wallet addresses (`ADR-010`) and fail-closed risk-mandate enforcement.
