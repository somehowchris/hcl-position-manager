# `hpm-app-ffi` — Isolated UniFFI 0.31 Native Bridge (`ADR-031`)

Thin, zero-business-logic **Mozilla UniFFI 0.31.2** (proc-macro-only, `u64` opaque object handles) bridge crate wrapping [`crates/hpm-app-core`](../../crates/hpm-app-core) for Apple (`apps/apple/`, Swift 6) and Android (`apps/android/`, Kotlin / Jetpack Compose).

> Excluded from the root Cargo workspace (`exclude = ["integrations/*"]`) with its own `Cargo.lock` so `UniFFI` `extern "C"` macro expansions and foreign callback trait objects never enter root `crates/`.

## Security & Architecture Invariants

- **Zero business logic:** Every state transition, fail-closed `SignGateState` check, offline `< 5 ms` HCL analysis, durable `redb` (`Durability::Immediate`) `SigningIntentJournal` double-broadcast guard, bounded `WatchSnapshotV1` (`<= 16,384` B) projection, zero-PII push validator, and `HPM-LINK/1` Encrypt-then-MAC (`E8100`) verification delegates directly to `crates/hpm-app-core`.
- **Zero first-party `unsafe`:** `unsafe_code = "deny"` in `Cargo.toml` (only UniFFI's own `#[allow(unsafe_code)]` macro expansions emit `extern "C"` shims).
- **Zero poisoned mutexes:** All interior mutable state uses `parking_lot::Mutex` (`std::sync::{Mutex, RwLock}` denied via `clippy.toml`). All locks are released **before** invoking `RevisionListener::on_revision` so re-entrant `snapshot_json()` / `slice_json()` reads never deadlock.
- **Zero signer custody (`INV-CLI-06`):** Zero reachability to `hpm-exec`, `alloy-signer-*`, `eth-keystore`, `secp256k1`, or any `PERMANENTLY_BANNED` crate (`cargo tree --all-features --target all -e all --locked`).
- **Zero watchOS Rust slice (`ADR-031`):** `apps/apple/Watch/` consumes bounded `WatchSnapshotV1` (`<= 16,384` B) over `WatchConnectivity` / App Group with zero Rust linkage.

## Directory Layout

| Path | Purpose |
| :--- | :--- |
| `Cargo.toml`, `Cargo.lock`, `clippy.toml` | Standalone excluded `[workspace]` manifest (`default = ["bindgen-cli"]`; mobile builds use `--lib --no-default-features`). |
| `uniffi.toml` | Swift (`module_name = "HpmAppFfi"`, `ffi_module_name = "hpm_app_ffiFFI"`) & Kotlin (`package_name = "dev.hpm.glacier.ffi"`) generator config. |
| `src/lib.rs`, `src/{core_handle,journal_handle,helpers,types,error}.rs` | Proc-macro UniFFI exports (`HpmCoreHandle`, `HpmJournalHandle`, `RevisionListener`, `FfiDispatchResult`, `FfiRevisionEvent`, `FfiReconciliationResult`, `HpmFfiError`, and top-level helpers). |
| `src/bin/uniffi_bindgen.rs` | Bundled `uniffi-bindgen` binary (zero external install required). |
| `generated/swift/` | Generated `HpmAppFfi.swift`, `hpm_app_ffiFFI.h`, and `hpm_app_ffiFFI.modulemap`. |
| `generated/kotlin/` | Generated `dev/hpm/glacier/ffi/hpm_app_ffi.kt`. |
| `scripts/build-apple-xcframework.sh` | Reproducible macOS universal + iOS arm64 + iOS Simulator `HpmAppFfi.xcframework` script (supports `--dry-run`). |
| `scripts/build-android-aar.sh` | Reproducible `cargo-ndk` (`arm64-v8a`, `x86_64`) `hpm-app-ffi.aar` + `jniLibs` script (supports `--dry-run`). |
| `tests/ffi_roundtrip.rs` | Round-trip integration tests covering dispatch, re-entrant subscriptions, HCL intel, `WatchSnapshotV1 <= 16 KiB` + `WatchSnapshotTooLarge`, `redb` crash recovery & `DoubleBroadcastBlocked`, `HPM-LINK/1` 1-byte tamper `E8100`, and zero-PII push rejection. |

## Exported Surface Summary

### Objects & Callback Interface

- **`HpmCoreHandle`**
  - Constructors: `new_from_env()`, `new_fixture_demo(config_json)` (`""`, `"{}"`, partial overlay, or full `TestHarnessConfig` JSON)
  - Methods: `dispatch_json(command_json) -> FfiDispatchResult`, `current_revision() -> u64`, `snapshot_json()`, `snapshot_if_changed_json(since_revision) -> Option<String>`, `slice_revisions_json()`, `slice_json(slice_name)`, `sign_gate_json()`, `analyze_hcl_json(source)`, `export_watch_snapshot_v1() -> Vec<u8>`, `subscribe_revisions(listener) -> u64`, `unsubscribe_revisions(subscription_id) -> bool`
  - Canonical `slice_name` values: `review`, `rail_map`, `strata`, `fleet`, `history`, `score`, `sentinel`, `saga`, `signing_handoff`, `shell`
  - After dispatching a Fleet pin or History selection, a client may add `"selection_v1":{"fleet_pin":"<id>"}` or `"selection_v1":"history_point"` to its previous ten counters in `dirty_slices_if_changed_json`. On a matching one-step poll, Rust returns `revision`, `slice_revs` and a `selection_v1` object with `position_id` and `pinned`, or `selected_point_index`. Reuse rows or points only for the exact dispatched command and matching counters. Older libraries ignore the hint and return complete `slices`. Fetch a full snapshot on ambiguity.
- **`HpmJournalHandle`** (Swift note: `HpmJournalHandle.\`open\`(path:)` escapes the `open` keyword; prefer top-level `journalOpen(path:)`)
  - Constructor: `open(path)`
  - Methods: `record_prepared_json(record_json)`, `record_handoff(intent_id, now_unix_ms)`, `record_wallet_rejected(intent_id, now_unix_ms, reason)`, `begin_reconciliation(intent_id, now_unix_ms)`, `reconcile_nonce_observation_json(intent_id, observation_json) -> FfiReconciliationResult`, `mark_expired(intent_id, now_unix_ms, reason)`, `assert_safe_to_retry(intent_id)`, `get_intent_json(intent_id)`, `list_pending_intents_json()`, `list_all_intents_json()`
- **`RevisionListener`** callback interface: `on_revision(event: FfiRevisionEvent)`

### Top-Level Helpers

- `ffi_abi_version() -> String`
- `watch_snapshot_max_bytes() -> u32` (`16_384`)
- `journal_open(path: String) -> HpmJournalHandle`
- `analyze_hcl_standalone_json(source: String) -> String`
- `encode_watch_snapshot_v1_strict(snapshot_json: String) -> Vec<u8>`
- `verify_hpm_link_envelope(shared_key, envelope_bytes, expected_digest_hex) -> String`
- `verify_hpm_link_envelope_with_aad(shared_key, envelope_bytes, expected_aad, expected_digest_hex) -> String`
- `seal_hpm_link_envelope(shared_key, nonce, seq, aad, payload_json) -> Vec<u8>`
- `derive_hpm_link_sas(initiator_pk, responder_pk, sas_salt) -> String`
- `validate_zero_pii_push_json(payload_json: String) -> String`
- `log_exit_gap_position_bps(gap_bps: u32) -> u16`
- `classify_saga_horizon_json(started_at_unix_ms: u64, now_unix_ms: u64, remaining_eta_secs: u64) -> String`
- `evaluate_pipeline_heartbeat_json(last_heartbeat_unix_ms: u64, now_unix_ms: u64, prior_warned_stage_json: Option<String>) -> String`
- `overnight_summary_json(events_json: String, generated_at_unix_ms: u64) -> String`

### Typed Error Enum (`HpmFfiError` in Swift / `HpmFfiException` in Kotlin)

Variants: `InvalidConfig`, `InvalidCommand`, `UnknownSlice`, `Serialization`, `WatchSnapshotTooLarge`, `WatchError` (Kotlin: `WatchException`), `DoubleBroadcastBlocked`, `JournalNotFound`, `JournalDuplicateIntent`, `JournalInvalidTransition`, `JournalInvalidRecord`, `JournalStorage`, `E8100`, `E8101`, `ZeroPiiViolation`, `InvalidArgument`. Free-text diagnostic fields use `detail: String` (never `message: String`) to avoid colliding with Kotlin `kotlin.Exception.message`.

## Commands

```bash
# Format, strict clippy (default + mobile --no-default-features), and round-trip tests
cargo fmt --manifest-path integrations/hpm-app-ffi/Cargo.toml --check
cargo clippy --manifest-path integrations/hpm-app-ffi/Cargo.toml --all-targets --locked -- -D warnings
cargo clippy --manifest-path integrations/hpm-app-ffi/Cargo.toml --no-default-features --lib --locked -- -D warnings
cargo test --manifest-path integrations/hpm-app-ffi/Cargo.toml --locked

# Regenerate Swift & Kotlin UniFFI bindings (auto-discovers uniffi.toml)
(
  cd integrations/hpm-app-ffi
  cargo build --locked
  cargo run --locked --bin uniffi-bindgen -- generate --library target/debug/libhpm_app_ffi.so --language swift --out-dir generated/swift
  cargo run --locked --bin uniffi-bindgen -- generate --library target/debug/libhpm_app_ffi.so --language kotlin --out-dir generated/kotlin
)

# Verify packaging scripts (dry-run works on any host)
bash -n integrations/hpm-app-ffi/scripts/build-apple-xcframework.sh
bash -n integrations/hpm-app-ffi/scripts/build-android-aar.sh
integrations/hpm-app-ffi/scripts/build-apple-xcframework.sh --dry-run
integrations/hpm-app-ffi/scripts/build-android-aar.sh --dry-run

# Verify INV-CLI-06 zero-custody & banned-crate isolation
cargo tree --manifest-path integrations/hpm-app-ffi/Cargo.toml \
  --all-features --target all -e all --locked --prefix none --format '{p}' \
  | awk '{print $1}' | sort -u \
  | grep -E '^(hpm-exec|alloy-signer-local|alloy-signer|eth-keystore|secp256k1|alloy-signer-ledger|alloy-signer-trezor|alloy-signer-aws|alloy-signer-gcp|coins-bip32|coins-bip39|yubihsm|ethers|op-revm|rhai|alloy)$' \
  && exit 1 || echo "OK: zero custody/banned crates"
```
