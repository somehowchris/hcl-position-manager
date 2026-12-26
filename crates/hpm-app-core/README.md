# hpm-app-core

Shared sans-IO native application core with view-model slices, fail-closed signing gate, HCL intel, and durable intent journal.

## Architecture

`hpm-app-core` implements the single authoritative client state machine for all seven native Glacier Ledger targets (`macOS`, `iOS`, `iPadOS`, `watchOS`, `Linux`, `Windows`, and `Android`) per `ADR-031` and `SPEC-17`:

- **Strict Safety & Security Invariants:** `#![forbid(unsafe_code)]`, zero `dyn` / `Any` / downcasts, zero non-test `unwrap` / `expect` / `panic!` / `as` casts / unchecked indexing, zero floating-point arithmetic, zero key custody (`INV-CLI-06`), strictly RPC-only data-plane effects (`ADR-001`), and zero hardcoded held-out benchmark addresses (`ADR-010`).
- **Coarse 10-Slice State (`model`, `engine`):** Pure deterministic `AppCore::dispatch` reducer with monotonic per-slice `SliceRevisions` dirty counters so `120 Hz` shells re-render strictly affected slices.
- **Single Fail-Closed Signing Gate (`model::evaluate_sign_gate`):** 6-state `SignGateState` (`Ready`, `BlockedByHazard`, `Expired`, `StaleBlockPin`, `MissingCertificate`, `SimulationPending`) enforcing Garnet `HazardSlab` (`blocks_approval == true`), Saffron TTL warning strictly at `<= 20 s`, and Garnet expiry at `0 s` (`"Expired — Do not sign"`).
- **Offline HCL Intelligence (`intel`):** Direct `< 5 ms` wrapper over `hpm-hcl` with diagnostics, symbol outline, completions, hover metadata, and flow summary.
- **Zero-Float Monetary Formatting (`format`):** Integer/decimal formatting with explicit `+` / Unicode minus `−` (`U+2212`), `en-US` (`,`) and `de-CH` (`U+2019`) grouping, basis points, tabular alignment, `••••` privacy redaction, and 6-hex `approval_digest` anti-phishing tails.
- **Zero Double-Broadcast Journal (`signing_journal`, `NAT-004`):** Durable `redb` (`Durability::Immediate`) unsigned `SigningIntentJournal` with deterministic `reconcile_nonce_observation`.
- **Cross-Chain Bridge Saga (`saga`, `NAT-006`):** `Wave0Pending -> SourceConfirmed -> DestObservedUnfinalized -> SettledReserved -> Wave1ResimRequired -> Wave1Approved -> Completed` with destination reorg rollback and mandatory fresh Wave-1 re-simulation guard.
- **Watch Companion Sync (`watch`, `NAT-007`):** Bounded `<= 16,384`-byte `WatchSnapshotV1`, strictly zero-custody `WatchActionIntent`, and revocable disarm-only `PolicyPauseCapability`.
- **Zero-PII Push & Rate Limiter (`notify`, `NAT-008`, `NAT-010`):** Cleartext address/amount rejection and non-bothering 5-tier notification rate limiting (`<= 2` Tier-2 pushes/hour, `90 s` correlation coalescing, Quiet Hours, opt-in Tier-4 `Critical-Shield`).
- **Cross-Ecosystem Continuity (`link`, `NAT-009`):** `HPM-LINK/1` pairing state machine, deterministic 6-char BLAKE3 visual SAS, authenticated envelope encryption/MAC verification (`E8100` fail-closed on tamper), and independent `approval_digest` verification.
- **Deterministic Test Hooks (`test_hooks`):** Unified `TestHarnessConfig` reading all 9 canonical `HPM_TEST_*` environment variables.
