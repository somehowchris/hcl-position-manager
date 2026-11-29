# GPT-6.2-sol (`xhigh`) Phase 3 Round-4 Final Confirmation Audit (`fb7f43a`)

- **Audited Range:** `4d18abd..fb7f43a` at HEAD `fb7f43a6f36e0af20a97230d3db1ec48e2ff1d4a`
- **Reviewer:** `codex` / `gpt-6.2-sol` (`reasoningEffort: "xhigh"`)
- **Timestamp:** `2026-11-29T03:59:03Z`
- **Verdict:** `CHANGES REQUESTED` (**2 Blockers · 6 Majors · 0 Minors** — `R3-B1`, `R3-M5`, `R3-M9`, `R3-CI` PASS)

---

## Summary Table (`fb7f43a`)

| Item | Result | Evidence |
|---|---|---|
| R3-B1 | **PASS** | Private reservation request derives all auth metadata from sealed ticket; recovery rechecks both deadlines & live claims (`journal.rs:328, 397`, `broadcaster.rs:448`). |
| R3-B2 | **FAIL** | Attestation sealing, exclusive ownership & post-expiry protection present, but claim acquisition leaves attested custody recipient unbound (`pipeline.rs:476, 604, 620`, `saga.rs:1891, 3028, 3151`). |
| R3-B3 | **FAIL** | New sagas persist nonzero source emitter, source verification loads store row & sealed arrival gates reservation, but CCIP source confirmation drops `message.receiver` (`abi.rs:460, 495, 1753`, `verifier.rs:2225, 2518`). |
| R3-M1 | **FAIL** | Settlement loads full hash set from store, but public bind API accepts hashes without proving sealed-bundle membership, and binds before journaling tx #0 (`saga.rs:1947, 1954, 2223, 2238`, `broadcaster.rs:392, 576`). |
| R3-M2 | **FAIL** | V2/V3 enforce exclusive index windows, but transfer & solver logs join on `tx_hash` without verifying `block_hash` parity (`verifier.rs:795, 1478, 1493, 2292, 2300`). |
| R3-M5 | **PASS** | Balancer V2 hydration & refresh both fail closed on `getScalingFactors`, including `1.0` scale pools (`hydration.rs:532, 1668`, `delta_sync.rs:1278`). |
| R3-M6 | **FAIL** | ERC-4626 `asset()` & WETH decoded events PASS, but UniV3/DEX swap evidence omits concrete token identities & recipient, enabling unrelated same-amount pair suppression (`discovery.rs:369, 2057`, `history.rs:1184`). |
| R3-M7 | **FAIL** | `hpm-sim` owns sealed receipt & signer isolation passed, but public API accepts arbitrary caller `guard_address` exemption (`external_quote.rs:49, 69, 404, 628`). |
| R3-M8 | **FAIL** | Canonical validation & Unix safe `openat`+`fstat` PASS, but `#[cfg(not(unix))]` retains check-then-open reads (`template.rs:1351, 1371`, `hcl_modules.rs:568, 593`). |
| R3-M9 | **PASS** | All four actions reject explicit position protocol/chain conflicts with `E3004` before mandate & lowering (`compiler.rs:735, 861`). |
| R3-M10 | **FAIL** | Pre-v2 journal settles without rebroadcast, but `4d18abd` v2 saga rows lack migration path for `expected_src_emitter`, and journal backfill binds claims before checking target row schema/state/identity (`saga.rs:619, 703, 1094`, `verifier.rs:2125`, `journal.rs:928`). |
| R3-CI | **PASS** | `forge build` precedes nextest, both runtime fixtures have embedded fallbacks, `16/16` CI passed on `b05b3ed`, and `fb7f43a` records the passing run cleanly. |

---

## Final 8 Micro-Fixes Required

1. **R4-B1 (`R3-B2`):** Commit mandatory non-zero `attested_custody_account: Address` on `CertifiedWaveSpendAttestation` (remove recipient-less `certify_wave_spend`) and enforce `attestation.attested_custody_account() == saga.recipient` in `CrossChainSagaStore::acquire_submission_claim`.
2. **R4-B2 (`R3-B3`):** Decode `message.receiver` in both CCIP v1.5 and v1.6+ source event decoders, enforce `decoded_receiver == saga.recipient`, and populate `verified_recipient` strictly from decoded receiver bytes (audit all 9 bridges).
3. **R4-M1 (`R3-M1`):** Authenticate bound tx hashes against `&LoweredBundle` (`canonical_sealed_bundle_digest() == claim.sealed_bundle_digest()`) + decoded/ECDSA-recovered signed EIP-1559 wire envelopes matching `bundle.transactions[i]`; journal ALL `0..N` signed envelopes atomically BEFORE binding the claim & sending tx #0 (and bind on recovery if crashed before bind).
4. **R4-M2 (`R3-M2`):** Require `transfer_log.block_hash == Some(solver_block_hash)` and `transfer_log.block_number == Some(solver_block_number)` on Relay transfer window matching.
5. **R4-M3 (`R3-M6`):** Resolve concrete `(token_in, token_out)` via pinned `Multicall3` (plus `recipient`) on EVERY decoded DEX `Swap` evidence (zero wildcard token matching) so unrelated same-amount pairs in batched txs are never suppressed.
6. **R4-M4 (`R3-M7`):** Remove caller-supplied `guard_address` exemption from `SimulateVerifiedExternalQuoteRequest` / `external_quote.rs` (zero unattributed side calls allowed in sealed external quote simulation).
7. **R4-M5 (`R3-M8`):** Eliminate `#[cfg(not(unix))]` check-then-open filesystem reads by failing closed on `#[cfg(not(unix))]` for raw filesystem module/manifest/ABI reads (keeping Unix `rustix::fs::openat` + `O_NOFOLLOW` + `fstat` and cross-platform in-memory registry).
8. **R4-M6 (`R3-M10`):** Bump `CURRENT_SAGA_SCHEMA_VERSION = 3` so baseline `4d18abd` v2 rows (with zero `expected_src_emitter`) migrate cleanly to v3 while preserving already-pinned fields and rejecting v3 overwrite; in `ExecutionJournal::backfill_legacy_broadcast_metadata`, validate target journal row schema, state, and identity BEFORE binding claims in `CrossChainSagaStore`.
