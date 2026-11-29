# GPT-6.2-sol (`xhigh`) Phase 3 Round-5 Audit (`62a90b1`)

- **Audited Range:** `fb7f43a..62a90b1` at HEAD `62a90b1351cdd2a7017096d6b2b55da048283f04`
- **Reviewer:** `codex` / `gpt-6.2-sol` (`reasoningEffort: "xhigh"`)
- **Timestamp:** `2026-11-29T10:01:13Z`
- **Verdict:** `CHANGES REQUESTED` (**1 Blocker · 5 Majors · 1 Minor** — `R4-B2` & `R4-M5` PASS)

---

## Remaining Findings (7 Micro-Items)

1. **R5-B1 (`R4-B1` — Blocker):** Simulation can omit a distinct saga recipient from `tracked_balances` / `token_deltas`; `certify_wave_spend_for_recipient` (`crates/hpm-sim/src/pipeline.rs:693, 895, 3153`) treated missing delta as `0` and minted an attestation from sender/executor debit alone. **Fix:** Require explicit REVM-observed `(custody_account, target_asset)` entry in `report.token_deltas` (fail closed if unobserved) + regression test.
2. **R5-M1 (`R4-M1` — Major):** Restart after `reserve_bundle_nonces_and_journal_txs` commit and before `bind_submission_claim_envelopes` leaves pending rows that `resume_pending_broadcast` refuses to send while `acquire_submission_claim` rejects reacquisition (`crates/hpm-exec/src/broadcaster.rs:403`, `crates/hpm-bridge/src/saga.rs:1908`, `exec_integration.rs:3061`). **Fix:** Add `bind_persisted_claim_envelopes_for_recovery` (authenticated against persisted `sealed_bundle_digest` + EIP-2718 + ECDSA recovery) wired into `resume_pending_broadcast` + true restart test dropping the in-memory claim handle.
3. **R5-M2 (`R4-M1`/`R4-M6` — Major):** Migrating an `fb7f43a` saga to v3 leaves old hash-only `SubmissionClaimRecord` hashes accepted by settlement without envelope authentication (`crates/hpm-bridge/src/saga.rs:1139, 3407, 3422`). **Fix:** Add `#[serde(default)] envelopes_authenticated: bool` on `SubmissionClaimRecord`, fail closed on settlement unless `true`, and add `reauthenticate_legacy_claim_envelopes` + regression test.
4. **R5-M3 (`R4-M2` — Major):** Relay refund with `intent_id: None` can return `Refunded` on a matching transfer without any solver event or block parity check (`crates/hpm-bridge/src/verifier.rs:899, 928`). **Fix:** Require mandatory non-zero `request_id` + `(tx_hash, block_hash, block_number)` solver-window parity on Relay refunds + regression test.
5. **R5-M4 (`R4-M3` — Major):** Curve `TokenExchange` emits only `buyer` (not separate `_receiver`), so inferring wallet/router counterparties can suppress unrelated transfers when swap output went to a third party (`crates/hpm-indexer/src/discovery.rs:2381`, `history.rs:1184`). **Fix:** Require direct `buyer == owner` AND `from == pool_emitter` (`in_cp_alt = None`) + `to == pool_emitter` (`out_cp_alt = None`) on Curve swap corroboration + third-party-receiver regression test.
6. **R5-M5 (`R4-M6` — Major):** Concurrent `mark_replaced` can mutate a legacy broadcast row between initial read (`journal.rs:923`) and write txn (`journal.rs:932`) after claim bind commits (`journal.rs:631`, `saga.rs:2119`). **Fix:** Open `redb` exclusive `begin_write()` transaction FIRST in `backfill_legacy_broadcast_metadata`, validate row inside that exclusive write txn, bind claims, write upgraded row, and commit + regression test.
7. **R5-m1 (`R4-M4` — Minor):** Fake-guard test sets guard index `1` on a 1-call bundle, exiting at sealed-invariant check (`external_quote.rs:274`) before reaching REVM / `verify_single_quote_call_frames` (`external_quote.rs:635`, `revm_simulation.rs:5104`). **Fix:** Use a valid 2-call `Multicall3` bundle executing both calls in REVM and assert the exact frame-verification error from `verify_single_quote_call_frames`.
