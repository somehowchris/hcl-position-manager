# GPT-6.2-sol (`xhigh`) Phase 3 Round-2 Confirmation & ADR-025 Audit (`d103a36`)

- **Audited Range:** `352fee6..d103a36` at HEAD `d103a362d3fff1a7a87e45ae753dbebe290cbccd`
- **Reviewer:** `codex` / `gpt-6.2-sol` (`reasoningEffort: "xhigh"`)
- **Timestamp:** `2026-11-29T02:02:01Z`
- **Verdict:** `CHANGES REQUESTED` (**3 Blockers · 10 Majors · 2 Minors**)

---

## Summary

PR #4 at `d103a362d3fff1a7a87e45ae753dbebe290cbccd` still has gaps in broadcast authorization, bridge credit attribution, and destination settlement. **Base CI also failed at this exact commit.** Anvil's post-execution ETH balance was **7,175,038,400,000 wei lower** than REVM's prediction. Nextest stopped with 248 tests unrun. (`crates/hpm-fork-proofs/tests/fork_proofs.rs:871`)

---

## Round 1, Codex P1s, and CI

| Check | Result | Evidence at `d103a36` |
|---|---|---|
| B1 · Live reservation and actual spend | **FAIL** | Runtime reads live store and both 13-field BLAKE3 encodings agree, but public broadcaster still accepts caller-constructed proofs, runtime trusts unverified report deltas, and store check happens before async submission (`crates/hpm-runtime/src/runtime.rs:1081`, `crates/hpm-bridge/src/saga.rs:1589`, `crates/hpm-bridge/src/saga.rs:288`, `crates/hpm-exec/src/gate.rs:110`, `crates/hpm-exec/src/gate.rs:138`). |
| B2 · Source ID, destination asset, and emitter | **FAIL** | Destination checks compare all three fields, but source confirmation copies a supplied ID without checking the recorded source transaction. Across also skips the output-token check for native assets (`crates/hpm-bridge/src/saga.rs:897`, `crates/hpm-bridge/src/saga.rs:2009`, `crates/hpm-bridge/src/verifier.rs:853`). |
| M1 · Live expiry before each send | **FAIL** | Normal sends use wall clock and both deadlines; recovery uses a caller-supplied deadline (`crates/hpm-exec/src/broadcaster.rs:182`, `crates/hpm-exec/src/broadcaster.rs:567`, `crates/hpm-exec/src/broadcaster.rs:375`). |
| M2 · Canonical destination settlement | **FAIL** | Runtime verifies one caller-selected journal row. Store accepts a publicly constructible proof without a journal or RPC lookup (`crates/hpm-runtime/src/runtime.rs:1423`, `crates/hpm-bridge/src/saga.rs:390`, `crates/hpm-bridge/src/saga.rs:1696`). |
| M3 · Signed-byte persistence and recovery | **FAIL** | Exact bytes persist and recovery regression passed, but recovery send lacks durable approval deadlines and live saga validation (`crates/hpm-exec/src/broadcaster.rs:553`, `crates/hpm-exec/src/broadcaster.rs:449`, `crates/hpm-exec/tests/exec_integration.rs:1359`). |
| M4 · Native OP Stack key | **PASS** | Nonzero message hash is mandatory and drives reservation key (`crates/hpm-bridge/src/verifier.rs:1425`, `:1469`). |
| M5 · CCTP v2 raw nonce | **PASS** | `usedNonces` receives raw nonce; reservation key separately includes source domain (`crates/hpm-bridge/src/verifier.rs:1625`, `:141`). |
| M6 · Superchain relay event | **PASS** | Four-topic ABI and source, nonce, and message hash checks present (`crates/hpm-bridge/src/abi.rs:367`, `crates/hpm-bridge/src/verifier.rs:1383`). |
| M7 · CCIP ABIs and retry precedence | **PASS** | Both ABI layouts queried; success takes precedence over failure across window (`crates/hpm-bridge/src/verifier.rs:1094`, `:1040`, `tests/bridge_integration.rs:2544`). |
| M8 · Crash-safe journal ordering | **FAIL** | Open and retry recover sequential interruptions, but a concurrent retry can delete an auxiliary row between its write and primary commit; replay accepts a missing row (`crates/hpm-indexer/src/delta_sync.rs:564`, `crates/hpm-indexer/src/store.rs:1139`, `:1193`). |
| M9 · Header-first canonical pinning | **PASS** | Headers fetched before logs; canonicality and log hashes verified (`crates/hpm-indexer/src/delta_sync.rs:284`, `:333`, `tests/indexer_integration.rs:5003`). |
| M10 · Pinned non-log pool refresh | **FAIL** | All four families use pinned Multicall3, but failed subcalls can publish stale Balancer rates and optimistic ERC-4626 liquidity under the new pin (`crates/hpm-indexer/src/delta_sync.rs:868`, `:1246`, `crates/hpm-indexer/src/hydration.rs:1075`). |
| M11 · Reversible CLMM ticks and hydration | **FAIL** | Hydration evicts failed reads and insertion is sorted/reversible, but delta sync infers coverage from sparse ticks and a one-word heuristic, and burns do not track `liquidity_gross` / tick clearing (`crates/hpm-indexer/src/hydration.rs:543`, `crates/hpm-indexer/src/delta_sync.rs:2048`, `:2231`). |
| M12 · Canonical history caches | **FAIL** | Cache hits checked, but a reorg during checkpoint processing can pair a replacement header with old footprint and cash flows (`crates/hpm-indexer/src/history.rs:485`, `:904`, `:920`). |
| M13 · Internal-leg cash flows | **FAIL** | ERC-4626 lifecycle events are neutral and in shares, but transaction-wide filtering still suppresses genuine external transfers (`crates/hpm-indexer/src/discovery.rs:1361`, `crates/hpm-indexer/src/history.rs:821`, `:1032`). |
| M14 · Pendle direction, treasury, and implied rate | **FAIL** | `[PT, SY]` ordering and post-trade reserve inputs present, but routing discards returned reserve fee, hardcodes 80%, and applies treasury cut after SY conversion (`crates/hpm-indexer/src/hydration.rs:1384`, `crates/hpm-protocols/src/math/mod.rs:631`, `crates/hpm-protocols/src/math/pendle.rs:368`). |
| M15 · Aerodrome PoolFees | **PASS** | Both curves remove floored fees from input reserves (`crates/hpm-protocols/src/math/solidly.rs:201`, `:269`, `tests/amm_math_and_props.rs:1304`). |
| M16 · Balancer Vault interfaces and WAD scaling | **FAIL** | V2/V3 use Vault interfaces and V3 WAD scaling when rate call succeeds; failure substitutes decimal-only or prior scaling for a rate-bearing pool (`crates/hpm-indexer/src/hydration.rs:1574`, `:1645`). |
| M17 · ERC-4626 redeem capacity | **FAIL** | Zero-address probe removed, but failed or malformed `balanceOf(vault)` falls back to `totalAssets` (`crates/hpm-indexer/src/hydration.rs:936`, `:1069`). |
| M18 · REVM-bound external quote | **FAIL** | Comparator accepts public receipt fields and any nonzero outcome digest. Runtime finds quoted call in trace but ranks using entire caller-supplied bundle output delta (`crates/hpm-routing/src/types.rs:482`, `crates/hpm-routing/src/ranking.rs:120`, `crates/hpm-runtime/src/runtime.rs:973`). |
| M19 · Enforceable post-slippage floors | **PASS** | Terminal leg floors feed allocation check (`crates/hpm-routing/src/replay.rs:140`, `src/cow.rs:490`, `tests/routing_tests.rs:1364`). |
| m1 · Public fork fee configuration & parity | **PASS** | Public-fork uses `LoadFromPredeploy` and asserts exact ETH, WETH, gas parity (`crates/hpm-fork-proofs/src/harness.rs:1009`, `tests/fork_proofs.rs:2176`). |
| m2 · Qualified clone accounting | **PASS** | Qualified calls count in AST & macro paths (`xtask/src/alloc_budget.rs:184`, `:257`, `:525`). |
| m3 · Empty bitmap word rounding | **PASS** | Exact-input replay steps across empty bitmap words in both directions (`crates/hpm-protocols/src/math/clmm.rs:521`, `tests/amm_math_and_props.rs:1569`). |
| Codex P1 #1 · Interrupted sync retry | **PASS** | Sequential retry reconciles ahead-of-snapshot journal progress (`crates/hpm-indexer/src/delta_sync.rs:180`, `src/store.rs:1265`). |
| Codex P1 #2 · Newly initialized CLMM ticks | **FAIL** | Insertion path still skips valid boundaries in wider hydrated windows (`crates/hpm-indexer/src/hydration.rs:1798`, `crates/hpm-indexer/src/delta_sync.rs:2113`). |
| Codex P1 #3 · Relay source intent | **FAIL** | Arbitrary 32-byte match in router data or untyped indexed topic can satisfy `request_id`; credited payment only needs to share tx (`crates/hpm-bridge/src/abi.rs:1289`, `crates/hpm-bridge/src/verifier.rs:1234`). |
| Linux CI · Base parity | **FAIL** | Foundry 1.10.0 job failed at exact ETH assertion despite `LoadFromPredeploy` (`crates/hpm-fork-proofs/tests/fork_proofs.rs:871`). |

---

## ADR-025 Protocol Modules

| Check | Result | Evidence at `d103a36` |
|---|---|---|
| Transitive `module` and `use` | **PASS** | Imports recurse before template export; nested `use` recurses in defining arena (`crates/hpm-hcl/src/template.rs:455`, `:717`). |
| Diamond deduplication and module identity | **FAIL** | Cache ignores import bindings and records digests by unqualified alias; regression compares counts without targets/arguments/program IDs (`crates/hpm-hcl/src/template.rs:392`, `:445`, `crates/hpm-protocols/tests/hcl_dogfooding.rs:729`). |
| SHA-256 and E2011 | **PASS** | Fresh and cached imports compare exact pin; checked-in files match manifest (`crates/hpm-hcl/src/template.rs:394`, `crates/hpm-protocols/src/hcl_modules.rs:201`). |
| E2003 and E2012 | **FAIL** | Cache hits skip transitive depth validation, and template cycle detection keys on name string instead of resolved template identity (`crates/hpm-hcl/src/template.rs:388`, `:655`, `:823`). |
| `protocol` blocks and declarative FC-04 | **FAIL** | Descriptors compile and enforce E3023 on parent edges, but deposit lowering uses built-in enum and can default custom position to WETH (`crates/hpm-hcl/src/compiler.rs:647`, `:1594`, `:2372`). |
| Seven `EvalEnv` fields and zero `rhai` | **PASS** | All seven fields remain public; zero `rhai` in Cargo.toml/Cargo.lock (`crates/hpm-hcl/src/eval.rs:376`). |
| Traversal and symlink rejection | **FAIL** | Both loaders accept paths through symlinked parent directories; registry-backed compilation can fall back to unregistered files (`crates/hpm-protocols/src/hcl_modules.rs:194`, `crates/hpm-hcl/src/template.rs:536`, `:1050`). |
| Manifest, archetypes, concrete modules, catalog, `xtask` | **PASS** | All 35 disk files match manifest & acyclic graph; zero unpinned `.hcl` files under `protocols/`; CI invokes `verify-protocols` (`protocols/manifest.toml:4`, `xtask/src/verify_protocols.rs:31`, `.github/workflows/ci.yml:69`). |
| Rust-builder removal, behavior parity, alloc budget | **FAIL** | Builders removed and `0/0` alloc budget, but WETH module emits selector without payable amount (`crates/hpm-protocols/src/actions.rs:95`, `protocols/weth/protocol.hcl:53`). |
| Live Anvil HCL dogfooding | **FAIL** | Signed EOA funding and exact ETH/WETH/gas assertions present, but test hand-builds target, payable value, transfer, and guard in Rust after extracting selector (`crates/hpm-fork-proofs/tests/fork_proofs.rs:1829`, `:1947`, `:2139`). |

---

## Blockers (3)

1. **R2-B1 — Recovery can send after approval expiry or custody hold:** Recovery API uses a caller-provided deadline and skips live saga authorization (`crates/hpm-exec/src/broadcaster.rs:375`, `:449`). Persist both authenticated deadlines with reservation and require the same live saga authorization on recovery as on normal sends.
2. **R2-B2 — FC-07 remains bypassable at the send boundary:** Public gate accepts a self-computed digest; runtime checks copied certificate fields without authenticating token deltas; intrinsic fallback recognizes only direct token selectors; hold can land between store read and async send (`crates/hpm-exec/src/gate.rs:349`, `:679`, `crates/hpm-runtime/src/runtime.rs:1144`). Require a store-backed submission claim, bind debit evidence to certified outcome, and serialize claim with approval invalidation.
3. **R2-B3 — Source correlation ID is still an assertion at entry point:** Store adopts caller-supplied ID without proving it came from the saga's recorded source transaction; Across skips native output-token check (`crates/hpm-bridge/src/saga.rs:628`, `:944`, `:1196`, `crates/hpm-bridge/src/verifier.rs:853`). Derive from canonical source receipt or intent commitment bound to source execution, and validate denomination and emitter against that same bridge message.

## Majors (10)

1. **R2-M1 — One successful receipt can settle a partially executed destination bundle:** Runtime checks one `tx_index` and takes spend from caller; store accepts publicly constructible proof (`crates/hpm-runtime/src/runtime.rs:1423`, `crates/hpm-bridge/src/saga.rs:1713`). Require canonical, successful receipts for all required envelopes (or single atomic envelope) and route store mutation through journal-backed verifier.
2. **R2-M2 — Relay still associates evidence at transaction granularity:** Matcher accepts bytes from any position in V2 calldata or any indexed field of an unknown event (`crates/hpm-bridge/src/abi.rs:1296`, `crates/hpm-bridge/src/verifier.rs:1249`). Decode documented intent field and bind credited recipient, asset, and amount to that specific fulfillment.
3. **R2-M3 — Concurrent sync can lose committed rollback data:** Second sync can truncate first sync's auxiliary row while primary commit is pending; replay accepts missing row (`crates/hpm-indexer/src/delta_sync.rs:570`, `crates/hpm-indexer/src/store.rs:1139`, `:1193`). Use one transaction for both deltas or serialize reconciliation and commits per chain; require an auxiliary row for every block written in new format.
4. **R2-M4 — CLMM replay lacks authoritative bitmap coverage and initialization state:** Hydration supports wider windows than delta heuristic; burns update only `liquidity_net` so cleared ticks remain swap steps (`crates/hpm-indexer/src/hydration.rs:1798`, `crates/hpm-indexer/src/delta_sync.rs:2048`, `:2211`). Persist verified word bounds and gross liquidity or bitmap state; journal both insertion and removal.
5. **R2-M5 — Pinned pool reads can still yield incorrect quotes:** Require live Balancer V3 rates for rate-bearing rows; treat unavailable ERC-4626 vault balance as zero usable liquidity or invalidate row; carry Pendle's pinned `reserveFeePercent` into replay and apply treasury split in asset units before SY conversion (`crates/hpm-indexer/src/delta_sync.rs:1246`, `crates/hpm-indexer/src/hydration.rs:1075`, `crates/hpm-indexer/src/abi_ext.rs:212`, `crates/hpm-protocols/src/math/pendle.rs:368`).
6. **R2-M6 — Wallet history can mix branches and suppress real contributions:** On post-scan reorg, restart schedule, footprint, and checkpoint calculation together; match specific protocol legs by `(token, counterparty, amount)` instead of transaction-wide suppression (`crates/hpm-indexer/src/history.rs:909`, `:1032`).
7. **R2-M7 — Stage 5 can rank output unrelated to quoted swap:** Make ranking entry point consume evidence from trusted simulation path; simulate a single verified quote transaction or attribute input debit and output credit strictly to exact call, sender, recipient, and snapshot (`crates/hpm-routing/src/types.rs:511`, `crates/hpm-runtime/src/runtime.rs:973`).
8. **R2-M8 — HCL import confinement and identity remain incomplete:** Resolve regular files beneath a fixed root without following symlinks in any component; disable filesystem fallback for registry-backed compilation and check actual import edges against manifest; reject conflicting bindings on deduplicated imports, commit digests by scoped identity, and enforce depth/cycle limits against resolved identities (`crates/hpm-hcl/src/template.rs:392`, `:1028`, `crates/hpm-protocols/src/hcl_modules.rs:509`).
9. **R2-M9 — Declarative protocol policy and executed WETH bundle diverge from HCL:** Carry resolved descriptor through action checks and preserve payable values and recipient arguments through IR and lowering; make fork proof broadcast the bundle produced from that IR (`crates/hpm-hcl/src/compiler.rs:2372`, `:3655`, `protocols/weth/protocol.hcl:53`, `crates/hpm-fork-proofs/tests/fork_proofs.rs:1947`).
10. **R2-M10 — Upgrade can strand existing durable state:** Add versioned migration/re-verification for legacy saga rows (never bricking table scans) and an authorized digest-checked backfill path for older pending journal entries with empty `raw_eip2718` (`crates/hpm-bridge/src/saga.rs:522`, `:1611`, `crates/hpm-exec/src/journal.rs:156`, `:863`).

## Minors (2)

1. **R2-m1 — Base exact parity and verification report disagree:** Align pinned Foundry and REVM fork rules, fee inputs, and transaction bytes (note placeholder-signed envelope in `crates/hpm-sim/src/pipeline.rs:3014`) before asserting exact parity; update `docs/reviews/phase3-verification.md:83` once pinned CI passes.
2. **R2-m2 — `git diff --check` flags three added Markdown lines:** Fix trailing whitespace / line breaks starting at `docs/specs/05-protocols-and-contracts.md:3`.
