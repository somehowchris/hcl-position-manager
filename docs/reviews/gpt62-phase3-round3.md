# GPT-6.2-sol (`xhigh`) Phase 3 Round-3 Confirmation Audit (`4d18abd`)

- **Audited Range:** `d103a36..4d18abd` at HEAD `4d18abd5f5b0014b9cf4306250d7aba224930c5e`
- **Reviewer:** `codex` / `gpt-6.2-sol` (`reasoningEffort: "xhigh"`)
- **Timestamp:** `2026-11-29T02:57:00Z`
- **Verdict:** `CHANGES REQUESTED` (**3 Blockers · 8 Majors + CI fixture build**)

---

## Summary Table (`4d18abd`)

| Finding | Result | Evidence at `4d18abd` |
|---|---|---|
| R2-B1 · Recovery authorization | **FAIL** | Recovery checks both persisted deadlines & live claims twice, but public journal insertion (`journal.rs:376, 986`) lets callers supply deadlines, wave, and claim references. |
| R2-B2 · FC-07 submission claims | **FAIL** | Runtime authenticates report deltas, but public claim acquisition (`saga.rs:516, 1831`) accepts caller-supplied debit & outcome digest, and public release (`saga.rs:1956, 2641`) can remove a claim another submission is using. |
| R2-B3 · Source correlation & Across native | **FAIL** | Canonical receipt & native WETH checks present, but source verification accepts caller-selected emitter (`verifier.rs:1948, 2024, 2105`) without binding persisted recipient, and store accepts publicly constructible `VerifiedArrival` (`verifier.rs:477`, `saga.rs:1332, 3241`). |
| R2-M1 · Multi-envelope settlement | **FAIL** | Broadcaster checks all journal rows (`broadcaster.rs:511`), but public store method (`saga.rs:2081, 2090, 3091`) takes envelope count, hashes, and senders from caller. |
| R2-M2 · Relay fulfillment | **FAIL** | Strict decoding binds calldata tuple to `request_id`, but ERC-20 credit can still come from any matching transfer in the tx (`abi.rs:1501`, `verifier.rs:1391, 1392, 1410`); two same-amount requests can reuse one transfer; V2 router emits on low-level success even if ERC-20 returns `false`. |
| R2-M3 · Atomic auxiliary journal | **PASS** | Primary & auxiliary deltas commit together; per-chain lock; rollback & replay require auxiliary rows. |
| R2-M4 · CLMM coverage & tick lifecycle | **PASS** | Snapshot v2 persists word coverage & gross liquidity; wide-window insertion, full-burn removal, and reorg reinsertion passed in CI. |
| R2-M5 · Pinned pool reads & fees | **FAIL** | Balancer V3, ERC-4626, and Pendle asset-unit treasury split PASS; Balancer V2 retains decimal/prior-rate fallback & `1.0` numeric-scale inference (`hydration.rs:1680`, `delta_sync.rs:1292-1293`). |
| R2-M6 · History retry & cashflows | **FAIL** | Branch retry restarts full reconstruction, but ERC-4626 underlying legs omit token (`discovery.rs:314, 1682`), WETH matches zero-address transfers without wrap/unwrap event (`history.rs:1107`), and any opposite-direction transfers to same counterparty count as swap (`history.rs:1172`). |
| R2-M7 · External quote receipts | **FAIL** | Runtime limits execution to one call & checks frames, but public routing constructor (`types.rs:552, 583, 837`) accepts caller-supplied report & attribution inputs without requiring sealed REVM evidence. |
| R2-M8 · HCL confinement & identity | **FAIL** | Registry-only, manifest edges, cached depth, resolved cycles, and diamond assertions PASS; filesystem imports still key identity on raw source spelling (`template.rs:493`) and read by path after metadata checks (`template.rs:1254`, `hcl_modules.rs:530`). |
| R2-M9 · Declarative policy & WETH IR | **FAIL** | Payable call IR & live WETH proof work, but an explicit action `protocol` can override the position's protocol for policy checks while keeping the position's target (`compiler.rs:737, 2598`). |
| R2-M10 · Durable upgrade | **FAIL** | Legacy rows deserialize & pending backfill verifies gate/bytes, but saga migration (`saga.rs:1078, 1083`) can rewrite current v2 rows, and journal backfill (`journal.rs:759, 806`) excludes already-broadcast/confirmed legacy envelopes needed for settlement. |
| R2-m1 · Base fee parity | **PASS** | Empty-code storage loading loopback regression + signed-tx `FastLZ` parity + honest local verification report PASS. |
| R2-m2 · Whitespace | **PASS** | `git diff --check main` and `d103a36..4d18abd` exit `0` with zero output. |
| Linux CI · Base proof & nextest | **PASS** Base · **FAIL** job | Base passed on Foundry `1.10.0`; `runtime_lifecycle.rs:320` failed on missing `MockERC20.json` (build Solidity fixtures in `ci.yml:47` + portable fallback). |

---

## Remaining Action Items

1. **R3-B1 (`R2-B1`):** Seal `ExecutionJournal` reservation behind gated broadcaster / crate-private sealed `AuthorizedReservationTicket` supplying metadata directly from gated `(bundle, cert, claims)`.
2. **R3-B2 (`R2-B2`):** Mint sealed `CertifiedWaveSpendAttestation` inside `hpm-sim` (binding verified REVM report + debits + outcome digest); require it in `CrossChainSagaStore::acquire_submission_claim`; serialize/own `release_submission_claim` so no parallel retry can release another submission's active claim.
3. **R3-B3 (`R2-B3`):** Persist `expected_src_emitter` & `expected_recipient` on `BridgeSagaRecord`; make `ArrivalVerifier::verify_source_tx_confirmation` load persisted intent from `CrossChainSagaStore` (no caller-selected emitter or saga struct); seal `VerifiedArrival` private fields + `pub(crate)` constructor minted solely by destination RPC `ArrivalVerifier`, required by `record_dest_fill_observed` & `finalize_and_reserve_credit`.
4. **R3-M1 (`R2-M1`):** Bind complete destination envelope set `(total_bundle_txs, expected_tx_hashes, expected_sender)` directly onto the active `submission_claims` record / sealed journal-backed proof so `CrossChainSagaStore::verify_and_commit_post_async_settled` NEVER accepts caller-supplied envelope count, hashes, or senders.
5. **R3-M2 (`R2-M2`):** Attribute each Relay ERC-20 `Transfer` strictly to its own `SolverCallExecuted` call (adjacent log window not crossing another call) and consume each transfer log index once (catching same-amount reuse and ERC-20 `false` return without transfer).
6. **R3-M5 (`R2-M5`):** Require successful pinned `getScalingFactors` on Balancer V2 hydration AND refresh (fail closed / evict — zero decimal-only fallback or `1.0` scale inference).
7. **R3-M6 (`R2-M6`):** Resolve ERC-4626 `asset()` token address on-chain (zero wildcard `token: None`); match WETH wraps/unwraps strictly to decoded `Deposit`/`Withdrawal` events; match swaps strictly to decoded DEX `Swap` events.
8. **R3-M7 (`R2-M7`):** Seal `VerifiedExternalQuoteReceipt` inside `hpm-sim` (removing forgeable public constructor from `hpm-routing`), minted ONLY by single-tx REVM execution (`hpm_sim::simulate_verified_external_quote`) binding verified `CallFrame`, `execution_id`, `snapshot`, and `SimulationReport`/`SimulationCertificate`, consumed by `hpm_sim::compare_local_vs_external_quote`.
9. **R3-M8 (`R2-M8`):** Normalize/reject non-canonical path spellings before module cache & digest lookup; use TOCTOU-free `openat` + `O_NOFOLLOW` directory-relative opens (`rustix::fs::openat` — 100% safe Rust, zero `unsafe`) for module & ABI reads.
10. **R3-M9 (`R2-M9`):** Reject explicit `protocol` on an action (`deposit`/`update`/`withdraw`/`claim`) that conflicts with the referenced position's protocol BEFORE mandate checks or target lowering.
11. **R3-M10 (`R2-M10`):** Guard `reverify_legacy_saga_from_source` strictly to `schema_version < 2` preserving already-pinned non-zero identity fields; add verified metadata backfill for broadcast/confirmed legacy journal entries so they can settle without rebroadcast.
12. **R3-CI:** Add `forge build` step in `.github/workflows/ci.yml:47` `rust-nextest` job AND add portable embedded bytecode fallback in `crates/hpm-runtime/tests/runtime_lifecycle.rs:299-331`, then update `docs/reviews/phase3-verification.md` with the passing Linux CI run.
