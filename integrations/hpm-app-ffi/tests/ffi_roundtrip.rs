//! Round-trip integration tests for the `hpm-app-ffi` `UniFFI` bridge (`ADR-031`).
//!
//! Covers:
//! - `HpmCoreHandle` construction (`new_from_env`, `new_fixture_demo` full/partial/invalid)
//! - `dispatch_json`, monotonic `revision`, `dirty_slices_json`, `effects_json`, `snapshot_json`,
//!   `snapshot_if_changed_json`, all 10 `slice_json` slices, `sign_gate_json`, `InvalidCommand`,
//!   and `UnknownSlice`
//! - `subscribe_revisions` / `unsubscribe_revisions` with re-entrant `snapshot_json()` (no deadlock)
//! - Offline HCL intelligence via `analyze_hcl_json` & `analyze_hcl_standalone_json`
//! - `WatchSnapshotV1` `<= 16,384` byte cap + `WatchSnapshotTooLarge` rejection
//! - Durable `redb` `HpmJournalHandle` / `journal_open` `NAT-004` crash recovery & double-broadcast
//!   guard (EOA + Safe)
//! - `HPM-LINK/1` seal, verify (full digest & 6-hex tail), SAS derivation, and 1-byte tamper
//!   `E8100` fail-closed checks
//! - Zero-PII push notification validation (`NAT-008`)

use std::sync::Arc;

use hpm_app_core::{
    AccountNonceObservation, CvdMode, ExternalSignerTransport, NonceObservation, NotificationTier,
    ObservedOnChainTx, PushTopicKind, SafeExecutionLog, SigningHandoffPayload, SigningIntentRecord,
    SigningIntentStatus, TestHarnessConfig, ThemeMode, WATCH_SNAPSHOT_MAX_BYTES, WalletFeedback,
    WatchAlertSummary, WatchSnapshotV1, ZeroPiiPushEnvelope,
};
use hpm_app_ffi::{
    FfiRevisionEvent, HpmCoreHandle, HpmFfiError, HpmJournalHandle, RevisionListener,
    analyze_hcl_standalone_json, classify_saga_horizon_json, derive_hpm_link_sas,
    encode_watch_snapshot_v1_strict, evaluate_pipeline_heartbeat_json, ffi_abi_version,
    format_monetary_amount_json, journal_open, log_exit_gap_position_bps, overnight_summary_json,
    seal_hpm_link_envelope, validate_evm_address, validate_zero_pii_push_json,
    verify_hpm_link_envelope, verify_hpm_link_envelope_with_aad, watch_snapshot_max_bytes,
};
use parking_lot::Mutex;
use serde_json::Value;

const SYNTHETIC_HOLDER: &str = "0x1111111111111111111111111111111111111111";
const SYNTHETIC_SUBMITTER: &str = "0x2222222222222222222222222222222222222222";
const SYNTHETIC_CALLDATA_HASH: &str =
    "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SYNTHETIC_APPROVAL_DIGEST: &str =
    "0x0123456789abcdef0123456789abcdef0123456789abcdef012345678939b4f2";
const SYNTHETIC_DIGEST_TAIL: &str = "39b4f2";
const SYNTHETIC_TX_HASH: &str =
    "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct ReentrantListener {
    handle: Arc<HpmCoreHandle>,
    events: Arc<Mutex<Vec<(FfiRevisionEvent, usize)>>>,
}

impl RevisionListener for ReentrantListener {
    fn on_revision(&self, event: FfiRevisionEvent) {
        // Must NOT deadlock: `HpmCoreHandle::dispatch_json` releases all mutexes before notify.
        let snap_len = self
            .handle
            .snapshot_json()
            .expect("re-entrant snapshot_json must succeed")
            .len();
        self.events.lock().push((event, snap_len));
    }
}

fn sample_intent(intent_id: &str, nonce: u64, safe_tx_hash: Option<&str>) -> SigningIntentRecord {
    SigningIntentRecord {
        intent_id: String::from(intent_id),
        run_id: String::from("run-001"),
        execution_id: String::from("0xexec001"),
        approval_digest: String::from(SYNTHETIC_APPROVAL_DIGEST),
        approval_digest_short: String::from(SYNTHETIC_DIGEST_TAIL),
        chain_id: 8453,
        holder: String::from(SYNTHETIC_HOLDER),
        submitter: String::from(SYNTHETIC_SUBMITTER),
        nonce,
        safe_tx_hash: safe_tx_hash.map(String::from),
        expected_calldata_keccak: String::from(SYNTHETIC_CALLDATA_HASH),
        max_fee_ceiling_wei: String::from("5000000000000000"),
        gas_ceiling: 350_000,
        transport: ExternalSignerTransport::WalletConnectV2,
        wallet_name: String::from("Safe Mobile"),
        exported_at_block: 24_000_000,
        created_at_unix_ms: 1_795_876_200_000,
        updated_at_unix_ms: 1_795_876_200_000,
        expires_at_unix_ms: 1_795_876_500_000,
        status: SigningIntentStatus::Prepared,
        observed_tx_hash: None,
        last_note: None,
    }
}

#[test]
fn metadata_helpers_match_core_constants() {
    assert_eq!(ffi_abi_version(), "0.1.0");
    assert_eq!(
        usize::try_from(watch_snapshot_max_bytes()).expect("u32 fits usize"),
        WATCH_SNAPSHOT_MAX_BYTES
    );
}

#[test]
fn core_handle_constructors_and_invalid_config_fail_closed() {
    let env_handle = HpmCoreHandle::new_from_env().expect("new_from_env succeeds");
    assert!(env_handle.snapshot_json().expect("snapshot json").len() > 20);

    let empty_demo = HpmCoreHandle::new_fixture_demo(String::new()).expect("empty demo");
    let brace_demo = HpmCoreHandle::new_fixture_demo(String::from("{}")).expect("brace demo");
    assert_eq!(empty_demo.current_revision(), brace_demo.current_revision());

    let overlay_demo =
        HpmCoreHandle::new_fixture_demo(String::from(r#"{"theme":"dark","cvd":"plus"}"#))
            .expect("partial overlay demo");
    let shell_val: Value = serde_json::from_str(
        &overlay_demo
            .slice_json(String::from("shell"))
            .expect("shell"),
    )
    .expect("valid shell JSON");
    assert_eq!(shell_val.get("theme").and_then(Value::as_str), Some("dark"));
    assert_eq!(shell_val.get("cvd").and_then(Value::as_str), Some("plus"));

    let mut full_cfg = TestHarnessConfig::fixture_default();
    full_cfg.theme = Some(ThemeMode::Dark);
    full_cfg.cvd = Some(CvdMode::Plus);
    let full_json = serde_json::to_string(&full_cfg).expect("serialize full cfg");
    let full_demo = HpmCoreHandle::new_fixture_demo(full_json).expect("full cfg demo");
    assert!(
        full_demo
            .sign_gate_json()
            .expect("sign_gate")
            .contains("state")
    );

    let bad_cfg = HpmCoreHandle::new_fixture_demo(String::from(r#"{"unknown_flag":true}"#));
    assert!(matches!(bad_cfg, Err(HpmFfiError::InvalidConfig { .. })));

    let malformed = HpmCoreHandle::new_fixture_demo(String::from("{not-json"));
    assert!(matches!(malformed, Err(HpmFfiError::InvalidConfig { .. })));
}

#[test]
fn core_dispatch_slices_sign_gate_and_reentrant_subscription() {
    let handle = HpmCoreHandle::new_fixture_demo(String::from("{}")).expect("fixture demo");
    let initial_rev = handle.current_revision();

    // `snapshot_if_changed_json` returns None when caller is already at current revision.
    assert!(
        handle
            .snapshot_if_changed_json(initial_rev)
            .expect("poll")
            .is_none()
    );

    // Subscribe a re-entrant listener that pulls `snapshot_json()` inside `on_revision`.
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let sub_id = handle.subscribe_revisions(Box::new(ReentrantListener {
        handle: Arc::clone(&handle),
        events: Arc::clone(&recorded),
    }));

    let nav_res = handle
        .dispatch_json(String::from(r#"{"cmd":"navigate","route":"score"}"#))
        .expect("navigate to score");
    assert!(nav_res.revision > initial_rev);
    assert!(nav_res.dirty_slices_json.contains("shell"));
    assert_ne!(nav_res.dirty_mask, 0);
    let effects: Value = serde_json::from_str(&nav_res.effects_json).expect("effects array");
    assert!(effects.is_array());

    // Pull-by-revision now returns `Some`.
    let changed = handle
        .snapshot_if_changed_json(initial_rev)
        .expect("poll after dispatch");
    assert!(changed.is_some());

    // Listener fired once and performed a re-entrant read cleanly.
    {
        let events = recorded.lock();
        assert_eq!(events.len(), 1);
        let first = events.first().expect("one event");
        assert_eq!(first.0.revision, nav_res.revision);
        assert!(first.1 > 100);
    }

    // Unsubscribe and confirm no further notifications arrive.
    assert!(handle.unsubscribe_revisions(sub_id));
    assert!(!handle.unsubscribe_revisions(sub_id));

    let hazard_res = handle
        .dispatch_json(String::from(
            r#"{"cmd":"load_demo_scenario","scenario":"garnet_hazard"}"#,
        ))
        .expect("load garnet_hazard");
    assert!(hazard_res.revision > nav_res.revision);
    assert_eq!(recorded.lock().len(), 1);

    let gate: Value =
        serde_json::from_str(&handle.sign_gate_json().expect("sign gate")).expect("gate json");
    assert_eq!(
        gate.get("state").and_then(Value::as_str),
        Some("blocked_by_hazard")
    );

    // All 10 canonical slices return valid JSON objects.
    let canonical_slices = [
        "review",
        "rail_map",
        "strata",
        "fleet",
        "history",
        "score",
        "sentinel",
        "saga",
        "signing_handoff",
        "shell",
    ];
    for name in canonical_slices {
        let json = handle
            .slice_json(String::from(name))
            .expect("canonical slice succeeds");
        let parsed: Value = serde_json::from_str(&json).expect("valid slice JSON");
        assert!(parsed.is_object(), "slice `{name}` must be JSON object");
    }

    // Slice revisions JSON parses as object.
    let slice_revs: Value =
        serde_json::from_str(&handle.slice_revisions_json().expect("slice_revs"))
            .expect("slice_revs json");
    assert!(slice_revs.is_object());

    // Unknown slice & invalid command fail closed with typed errors.
    let bad_slice = handle.slice_json(String::from("nonexistent"));
    assert!(matches!(bad_slice, Err(HpmFfiError::UnknownSlice { .. })));

    let bad_cmd = handle.dispatch_json(String::from(r#"{"cmd":"does_not_exist"}"#));
    assert!(matches!(bad_cmd, Err(HpmFfiError::InvalidCommand { .. })));
}

#[test]
fn offline_hcl_intel_round_trip() {
    let handle = HpmCoreHandle::new_fixture_demo(String::from("{}")).expect("fixture demo");
    let sample_hcl = r#"
strategy "glacier_rebalance" {
  base_currency = "USDC"
}
"#;
    let analysis_json = handle
        .analyze_hcl_json(String::from(sample_hcl))
        .expect("analyze_hcl_json");
    let analysis: Value = serde_json::from_str(&analysis_json).expect("valid analysis json");
    assert!(analysis.is_object());

    let broken_json = analyze_hcl_standalone_json(String::from("strategy \"unterminated {"))
        .expect("standalone intel returns diagnostics instead of erroring");
    let broken: Value = serde_json::from_str(&broken_json).expect("valid broken analysis json");
    let diags = broken
        .get("diagnostics")
        .and_then(Value::as_array)
        .expect("diagnostics array present");
    assert!(
        !diags.is_empty(),
        "malformed HCL must produce at least one diagnostic"
    );
}

#[test]
fn watch_snapshot_v1_enforces_16kib_cap() {
    let handle = HpmCoreHandle::new_fixture_demo(String::from("{}")).expect("fixture demo");
    let bytes = handle
        .export_watch_snapshot_v1()
        .expect("export_watch_snapshot_v1");
    assert!(bytes.len() > 2, "WatchSnapshotV1 bytes must be non-empty");
    assert!(
        bytes.len() <= WATCH_SNAPSHOT_MAX_BYTES,
        "exported WatchSnapshotV1 ({} B) exceeded 16,384 B cap",
        bytes.len()
    );

    let decoded: WatchSnapshotV1 =
        serde_json::from_slice(&bytes).expect("WatchSnapshotV1 valid JSON");
    assert_eq!(decoded.schema_version, 1);

    // Strictly reject an oversized WatchSnapshotV1 payload (> 16,384 bytes).
    let mut oversized = decoded;
    oversized.sentinel_summary = "x".repeat(20_000);
    oversized.active_alerts.push(WatchAlertSummary {
        event_id: String::from("evt-huge"),
        chain_label: String::from("Base"),
        trigger_kind: "y".repeat(4_000),
        severity: 3,
        avoided_loss_bps: Some(500),
        acknowledged: false,
    });
    let oversized_json = serde_json::to_string(&oversized).expect("serialize oversized");
    let err = encode_watch_snapshot_v1_strict(oversized_json)
        .expect_err("oversized WatchSnapshotV1 must fail closed");
    assert!(
        matches!(
            err,
            HpmFfiError::WatchSnapshotTooLarge {
                actual_bytes,
                max_bytes: 16_384,
            } if actual_bytes > 16_384
        ),
        "expected WatchSnapshotTooLarge (> 16,384 B), got {err:?}"
    );
}

fn seed_rejected_reconciling_intent(db_path: &str) {
    let journal = journal_open(String::from(db_path)).expect("journal_open");
    let rec1 = sample_intent("intent-1", 42, None);
    let saved_json = journal
        .record_prepared_json(serde_json::to_string(&rec1).expect("encode rec1"))
        .expect("record_prepared_json");
    assert!(saved_json.contains("\"prepared\""));

    let dup_nonce = sample_intent("intent-1-retry", 42, None);
    let dup_err = journal
        .record_prepared_json(serde_json::to_string(&dup_nonce).expect("encode dup"))
        .expect_err("same nonce must fail closed with DoubleBroadcastBlocked");
    assert!(matches!(
        dup_err,
        HpmFfiError::DoubleBroadcastBlocked { ref intent_id, .. } if intent_id == "intent-1"
    ));

    let handed = journal
        .record_handoff(String::from("intent-1"), 1_795_876_210_000)
        .expect("record_handoff");
    assert!(handed.contains("handed_off_to_external_wallet"));

    // Even after explicit wallet rejection, retry stays blocked until on-chain nonce check!
    let rejected = journal
        .record_wallet_rejected(
            String::from("intent-1"),
            1_795_876_220_000,
            String::from("WC 4001 User rejected"),
        )
        .expect("record_wallet_rejected");
    assert!(rejected.contains("wallet_rejected"));

    assert!(matches!(
        journal.assert_safe_to_retry(String::from("intent-1")),
        Err(HpmFfiError::DoubleBroadcastBlocked { .. })
    ));

    let _reconciling = journal
        .begin_reconciliation(String::from("intent-1"), 1_795_876_230_000)
        .expect("begin_reconciliation");
}

#[test]
fn signing_intent_journal_double_broadcast_guard_and_crash_recovery() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("intents.redb");
    let db_path_str = db_path.to_str().expect("utf8 path").to_owned();

    // 1. Seed prepared -> handed off -> wallet rejected -> reconciling, then drop journal handle.
    seed_rejected_reconciling_intent(&db_path_str);

    // 2. Reopen journal from disk (simulating iOS Jetsam / Android process death).
    let journal = HpmJournalHandle::open(db_path_str).expect("reopen journal");
    let pending: Vec<SigningIntentRecord> = serde_json::from_str(
        &journal
            .list_pending_intents_json()
            .expect("list_pending_intents_json"),
    )
    .expect("parse pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending.first().expect("one pending").status,
        SigningIntentStatus::ReconcilingOnChain
    );

    // 3. Reconcile EOA nonce unused with wallet rejection -> SafeToRetry.
    let safe_obs = NonceObservation {
        now_unix_ms: 1_795_876_240_000,
        account: AccountNonceObservation::Eoa {
            pending_nonce: 42,
            tx_at_leased_nonce: None,
        },
        wallet_feedback: WalletFeedback::Rejected {
            code: 4001,
            reason: String::from("User rejected"),
        },
    };
    let recon = journal
        .reconcile_nonce_observation_json(
            String::from("intent-1"),
            serde_json::to_string(&safe_obs).expect("encode obs"),
        )
        .expect("reconcile_nonce_observation_json");
    assert!(recon.allows_retry);
    assert!(recon.outcome_json.contains("safe_to_retry"));
    journal
        .assert_safe_to_retry(String::from("intent-1"))
        .expect("retry permitted after verified unused nonce");

    // 4. Retry on nonce #42 now permitted; attaching existing broadcast blocks future retries.
    let rec2 = sample_intent("intent-2", 42, None);
    let _saved2 = journal
        .record_prepared_json(serde_json::to_string(&rec2).expect("encode rec2"))
        .expect("retry intent-2 allowed");
    let _handed2 = journal
        .record_handoff(String::from("intent-2"), 1_795_876_250_000)
        .expect("handoff intent-2");

    let mined_obs = NonceObservation {
        now_unix_ms: 1_795_876_260_000,
        account: AccountNonceObservation::Eoa {
            pending_nonce: 43,
            tx_at_leased_nonce: Some(ObservedOnChainTx {
                tx_hash: String::from(SYNTHETIC_TX_HASH),
                calldata_keccak: String::from(SYNTHETIC_CALLDATA_HASH),
            }),
        },
        wallet_feedback: WalletFeedback::None,
    };
    let recon2 = journal
        .reconcile_nonce_observation_json(
            String::from("intent-2"),
            serde_json::to_string(&mined_obs).expect("encode mined obs"),
        )
        .expect("reconcile mined");
    assert!(!recon2.allows_retry);
    assert!(recon2.record_json.contains("broadcast_confirmed"));
    assert!(matches!(
        journal.assert_safe_to_retry(String::from("intent-2")),
        Err(HpmFfiError::DoubleBroadcastBlocked { .. })
    ));
    assert!(matches!(
        journal.mark_expired(
            String::from("intent-2"),
            1_795_876_900_000,
            String::from("late")
        ),
        Err(HpmFfiError::JournalInvalidTransition { .. })
    ));

    let all: Vec<SigningIntentRecord> = serde_json::from_str(
        &journal
            .list_all_intents_json()
            .expect("list_all_intents_json"),
    )
    .expect("parse all intents");
    assert_eq!(all.len(), 2);
}

#[test]
fn signing_intent_journal_safe_unverified_blocks_retry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("safe-intents.redb");
    let journal = journal_open(db_path.to_str().expect("utf8 path").to_owned()).expect("open");

    let safe_rec = sample_intent(
        "intent-safe-1",
        7,
        Some("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
    );
    let _ = journal
        .record_prepared_json(serde_json::to_string(&safe_rec).expect("encode safe_rec"))
        .expect("record safe intent");
    let safe_unverified = NonceObservation {
        now_unix_ms: 1_795_876_270_000,
        account: AccountNonceObservation::Safe {
            safe_nonce: 7,
            execution_log: SafeExecutionLog::Unverified,
        },
        wallet_feedback: WalletFeedback::Abandoned,
    };
    let recon_safe = journal
        .reconcile_nonce_observation_json(
            String::from("intent-safe-1"),
            serde_json::to_string(&safe_unverified).expect("encode safe obs"),
        )
        .expect("reconcile safe unverified");
    assert!(!recon_safe.allows_retry);
    assert!(matches!(
        journal.assert_safe_to_retry(String::from("intent-safe-1")),
        Err(HpmFfiError::DoubleBroadcastBlocked { .. })
    ));
    assert!(
        journal
            .get_intent_json(String::from("intent-safe-1"))
            .expect("get_intent_json")
            .is_some()
    );
    let all: Vec<SigningIntentRecord> = serde_json::from_str(
        &journal
            .list_all_intents_json()
            .expect("list_all_intents_json"),
    )
    .expect("parse all intents");
    assert_eq!(all.len(), 1);
}

#[test]
fn hpm_link_envelope_round_trip_and_tamper_fails_closed_e8100() {
    let key = vec![0x42_u8; 32];
    let nonce = vec![0x19_u8; 24];
    let payload = SigningHandoffPayload {
        execution_id: String::from("0xexec-link-1"),
        approval_digest: String::from(SYNTHETIC_APPROVAL_DIGEST),
        chain_id: 8453,
        nonce: 9,
        unsigned_payload_json: String::from(r#"{"chainId":8453,"nonce":9,"value":"0x0"}"#),
        expires_at_unix_ms: 1_795_876_500_000,
        sender_device_id: String::from("workstation-linux-01"),
    };
    let payload_json = serde_json::to_string(&payload).expect("encode payload");

    // SAS derivation is deterministic 6-char lowercase hex.
    let sas_a = derive_hpm_link_sas(vec![0x01; 32], vec![0x02; 32], vec![0x03; 16]).expect("sas");
    let sas_b = derive_hpm_link_sas(vec![0x01; 32], vec![0x02; 32], vec![0x03; 16]).expect("sas");
    assert_eq!(sas_a.len(), 6);
    assert_eq!(sas_a, sas_b);
    assert!(matches!(
        derive_hpm_link_sas(vec![0x01; 16], vec![0x02; 32], vec![0x03; 16]),
        Err(HpmFfiError::InvalidArgument { .. })
    ));

    // Empty-AAD round-trip via 3-arg `verify_hpm_link_envelope` (full digest + 6-hex tail).
    let envelope = seal_hpm_link_envelope(
        key.clone(),
        nonce.clone(),
        1,
        Vec::new(),
        payload_json.clone(),
    )
    .expect("seal envelope");
    let verified_full = verify_hpm_link_envelope(
        key.clone(),
        envelope.clone(),
        String::from(SYNTHETIC_APPROVAL_DIGEST),
    )
    .expect("verify full digest");
    assert!(verified_full.contains("0xexec-link-1"));

    let verified_tail = verify_hpm_link_envelope(
        key.clone(),
        envelope.clone(),
        String::from(SYNTHETIC_DIGEST_TAIL),
    )
    .expect("verify 6-hex tail");
    assert!(verified_tail.contains("workstation-linux-01"));

    // Any 1-byte tamper in header, nonce, ciphertext, or trailing MAC tag fails closed with E8100!
    let last_idx = envelope.len().saturating_sub(1);
    let mid_idx = envelope.len() / 2;
    for idx in [0_usize, 12, mid_idx, last_idx] {
        let mut tampered = envelope.clone();
        let byte = tampered.get_mut(idx).expect("tamper index in bounds");
        *byte ^= 0x01;
        let err = verify_hpm_link_envelope(
            key.clone(),
            tampered,
            String::from(SYNTHETIC_APPROVAL_DIGEST),
        )
        .expect_err("1-byte tamper MUST fail closed with E8100");
        assert_eq!(err.code(), "E8100");
        assert!(matches!(
            err,
            HpmFfiError::E8100 { ref code, ref detail } if code == "E8100" && !detail.is_empty()
        ));
    }

    // Digest mismatch & wrong key length fail closed with E8100.
    let mismatch = verify_hpm_link_envelope(key.clone(), envelope.clone(), String::from("deadbe"))
        .expect_err("wrong digest must fail with E8100");
    assert!(matches!(mismatch, HpmFfiError::E8100 { .. }));

    let short_key = verify_hpm_link_envelope(
        vec![0x42; 16],
        envelope,
        String::from(SYNTHETIC_APPROVAL_DIGEST),
    )
    .expect_err("wrong key length must fail with E8100");
    assert!(matches!(short_key, HpmFfiError::E8100 { .. }));

    // AAD-bound envelope rejects mismatched AAD with E8100.
    let aad = b"session-42".to_vec();
    let aad_env = seal_hpm_link_envelope(key.clone(), nonce, 2, aad.clone(), payload_json)
        .expect("seal with aad");
    assert!(
        verify_hpm_link_envelope_with_aad(
            key.clone(),
            aad_env.clone(),
            aad,
            String::from(SYNTHETIC_DIGEST_TAIL),
        )
        .is_ok()
    );
    let bad_aad = verify_hpm_link_envelope_with_aad(
        key,
        aad_env,
        b"session-99".to_vec(),
        String::from(SYNTHETIC_DIGEST_TAIL),
    )
    .expect_err("wrong aad must fail closed with E8100");
    assert!(matches!(bad_aad, HpmFfiError::E8100 { .. }));
}

#[test]
fn zero_pii_push_validation_rejects_cleartext_addresses_and_amounts() {
    let clean = ZeroPiiPushEnvelope {
        notification_id: String::from("notif-001"),
        topic_kind: PushTopicKind::Saga,
        tier: NotificationTier::Active,
        collapse_id: String::from("saga-wave1-ready"),
        ciphertext_b64: String::from("AQIDBAUGBwg="),
        title_generic: Some(String::from("Action ready for review")),
    };
    let clean_json = serde_json::to_string(&clean).expect("encode clean push");
    let validated = validate_zero_pii_push_json(clean_json).expect("clean push accepted");
    assert!(validated.contains("notif-001"));

    let leaky_addr = serde_json::json!({
        "notification_id": "notif-002",
        "topic_kind": "sentinel",
        "tier": "time_sensitive",
        "collapse_id": "alert-1",
        "ciphertext_b64": "AQIDBA==",
        "title_generic": format!("Alert for {SYNTHETIC_HOLDER}")
    })
    .to_string();
    assert!(matches!(
        validate_zero_pii_push_json(leaky_addr),
        Err(HpmFfiError::ZeroPiiViolation { .. })
    ));

    let leaky_amount = serde_json::json!({
        "notification_id": "notif-003",
        "topic_kind": "saga",
        "tier": "active",
        "collapse_id": "alert-2",
        "ciphertext_b64": "AQIDBA==",
        "title_generic": "Transfer $12,500.00 settled"
    })
    .to_string();
    assert!(matches!(
        validate_zero_pii_push_json(leaky_amount),
        Err(HpmFfiError::ZeroPiiViolation { .. })
    ));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "round-trips all 4 Fable 5.2 FFI helpers plus SetOnboardingStage and in-transit slice fields"
)]
fn fable52_ffi_helpers_and_onboarding_round_trip() {
    // 1. Shared integer logarithmic Exit-Gap Ruler landmarks.
    assert_eq!(log_exit_gap_position_bps(1), 0);
    assert_eq!(log_exit_gap_position_bps(10), 2_500);
    assert_eq!(log_exit_gap_position_bps(100), 5_000);
    assert_eq!(log_exit_gap_position_bps(1_000), 7_500);
    assert_eq!(log_exit_gap_position_bps(10_000), 10_000);

    // 2. Long-horizon > 8h Live Activity parking (`27_000 s` = `7h30m`).
    let t0: u64 = 1_795_876_200_000;
    let active: Value = serde_json::from_str(
        &classify_saga_horizon_json(t0, t0 + 60_000, 900).expect("active horizon"),
    )
    .expect("json");
    assert_eq!(
        active.get("horizon").and_then(Value::as_str),
        Some("active_island")
    );

    let parked: Value =
        serde_json::from_str(&classify_saga_horizon_json(t0, t0, 28_800).expect("park horizon"))
            .expect("json");
    assert_eq!(
        parked.get("horizon").and_then(Value::as_str),
        Some("park_before_cutoff")
    );
    assert_eq!(
        parked.get("park_at_unix_ms").and_then(Value::as_u64),
        Some(t0 + 27_000_000)
    );

    let multiday: Value =
        serde_json::from_str(&classify_saga_horizon_json(t0, t0, 604_800).expect("7d horizon"))
            .expect("json");
    assert_eq!(
        multiday.get("horizon").and_then(Value::as_str),
        Some("multi_day_widget")
    );

    // 3. Alert-pipeline heartbeat (`600 s` once, `86_400 s` once more).
    let hb_ok: Value = serde_json::from_str(
        &evaluate_pipeline_heartbeat_json(t0, t0 + 599_000, None).expect("hb ok"),
    )
    .expect("json");
    assert_eq!(hb_ok.get("status").and_then(Value::as_str), Some("healthy"));

    let hb_10m: Value = serde_json::from_str(
        &evaluate_pipeline_heartbeat_json(t0, t0 + 600_000, None).expect("hb 10m"),
    )
    .expect("json");
    assert_eq!(
        hb_10m.get("status").and_then(Value::as_str),
        Some("emit_alert")
    );
    assert_eq!(
        hb_10m.get("label").and_then(Value::as_str),
        Some("Not being watched")
    );

    let hb_repeat: Value = serde_json::from_str(
        &evaluate_pipeline_heartbeat_json(
            t0,
            t0 + 1_200_000,
            Some(String::from("\"ten_minutes\"")),
        )
        .expect("hb already warned"),
    )
    .expect("json");
    assert_eq!(
        hb_repeat.get("status").and_then(Value::as_str),
        Some("silent_unwatched")
    );

    let hb_bad = evaluate_pipeline_heartbeat_json(t0, t0 + 1_000, Some(String::from("bad")));
    assert!(matches!(hb_bad, Err(HpmFfiError::Serialization { .. })));

    // 4. Overnight morning summary batching.
    let events_json = serde_json::json!([
        {
            "event_id": "ov_1",
            "policy_id": "base_clmm_shield",
            "chain_label": "Base",
            "summary": "Auto-protected collateral",
            "handled_at_unix_ms": t0 + 1_000
        },
        {
            "event_id": "ov_2",
            "policy_id": "op_stable_compound",
            "chain_label": "Optimism",
            "summary": "Compounded yield",
            "handled_at_unix_ms": t0 + 2_000
        }
    ])
    .to_string();
    let summary: Value = serde_json::from_str(
        &overnight_summary_json(events_json, t0 + 3_600_000).expect("summary"),
    )
    .expect("json");
    assert_eq!(summary.get("event_count").and_then(Value::as_u64), Some(2));
    assert_eq!(
        summary.get("headline").and_then(Value::as_str),
        Some("Overnight: 2 events, all handled.")
    );

    // 5. OnboardingStage fail-closed DemoLocked guard + Live transition & in-transit USDC fields.
    let handle = HpmCoreHandle::new_fixture_demo(String::from("{}")).expect("demo");
    let _ = handle
        .dispatch_json(String::from(
            r#"{"cmd":"set_onboarding_stage","stage":"paired_ready"}"#,
        ))
        .expect("set_onboarding_stage on demo");
    let shell: Value =
        serde_json::from_str(&handle.slice_json(String::from("shell")).expect("shell"))
            .expect("json");
    assert_eq!(
        shell.get("onboarding_stage").and_then(Value::as_str),
        Some("demo_portfolio"),
        "PairedReady MUST NOT bypass DemoLocked provenance"
    );
    let live_handle = HpmCoreHandle::new_from_env().expect("env");
    let _ = live_handle
        .dispatch_json(String::from(
            r#"{"cmd":"connect_live_backend","api_base_url":"http://127.0.0.1:8080"}"#,
        ))
        .expect("connect_live_backend");
    let live_shell: Value = serde_json::from_str(
        &live_handle
            .slice_json(String::from("shell"))
            .expect("shell"),
    )
    .expect("json");
    assert_eq!(
        live_shell.get("onboarding_stage").and_then(Value::as_str),
        Some("paired_ready")
    );
    let fleet: Value =
        serde_json::from_str(&handle.slice_json(String::from("fleet")).expect("fleet"))
            .expect("json");
    assert_eq!(
        fleet.get("in_transit_usdc_display").and_then(Value::as_str),
        Some("49,972.00 USDC")
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies Stage A live constructor, export authorization, pause verifier, multisig journal, monetary formatter, address validation, and all 14 cross-platform JSON commands"
)]
fn stage_a_ffi_live_provenance_formatter_journal_and_command_parity() {
    // 1. Live handle constructor rejects empty URL and starts in OperatingMode::Live with no fixtures.
    assert!(matches!(
        HpmCoreHandle::new_live(String::new(), String::from("   ")),
        Err(HpmFfiError::InvalidConfig { .. })
    ));
    let live = HpmCoreHandle::new_live(String::new(), String::from("http://127.0.0.1:8080"))
        .expect("new_live");
    let live_shell: Value =
        serde_json::from_str(&live.slice_json(String::from("shell")).expect("shell"))
            .expect("json");
    assert_eq!(
        live_shell.get("operating_mode").and_then(Value::as_str),
        Some("live")
    );
    assert_eq!(
        live_shell.get("api_base_url").and_then(Value::as_str),
        Some("http://127.0.0.1:8080")
    );

    // ExportAuthorization starts fail-closed on both Live (no cert yet) and DemoLocked!
    let live_auth: Value =
        serde_json::from_str(&live.export_authorization_json().expect("export_auth"))
            .expect("json");
    assert_eq!(
        live_auth.get("can_launch_wallet").and_then(Value::as_bool),
        Some(false)
    );
    let demo = HpmCoreHandle::new_fixture_demo(String::from("{}")).expect("demo");
    let demo_auth: Value =
        serde_json::from_str(&demo.export_authorization_json().expect("demo export_auth"))
            .expect("json");
    assert_eq!(
        demo_auth.get("can_launch_wallet").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        demo_auth
            .get("can_export_unsigned_json")
            .and_then(Value::as_bool),
        Some(false)
    );

    // 2. Pause verifier key rejects non-32-byte keys and accepts 32-byte keys.
    assert!(matches!(
        live.configure_pause_verifier_key(vec![0x11; 16]),
        Err(HpmFfiError::InvalidArgument { .. })
    ));
    live.configure_pause_verifier_key(vec![0x22; 32])
        .expect("32-byte pause key accepted");

    // 3. EVM address validation helper (`ADR-010`).
    assert!(validate_evm_address(String::from(SYNTHETIC_HOLDER)));
    assert!(!validate_evm_address(String::from("0x1234")));
    assert!(!validate_evm_address(String::from(
        "0xzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
    )));

    // 4. Shared zero-float monetary formatter (`P1-09` 6-dec USDC, 18-dec ETH, 8-dec cbBTC, de-CH, redacted).
    let usdc_val: Value = serde_json::from_str(
        &format_monetary_amount_json(
            String::from("428910400000"),
            6,
            2,
            String::from("USDC"),
            String::from("\"en-US\""),
            String::from("\"standard\""),
            String::from("\"visible\""),
        )
        .expect("format USDC"),
    )
    .expect("json");
    assert_eq!(
        usdc_val.get("display").and_then(Value::as_str),
        Some("428,910.40 USDC")
    );

    let neg_ch_eth: Value = serde_json::from_str(
        &format_monetary_amount_json(
            String::from("-12500000000000000000"),
            18,
            4,
            String::from("ETH"),
            String::from("\"de-CH\""),
            String::from("\"explicit_plus\""),
            String::from("\"visible\""),
        )
        .expect("format ETH"),
    )
    .expect("json");
    assert_eq!(
        neg_ch_eth.get("display").and_then(Value::as_str),
        Some("\u{2212}12.5000 ETH")
    );

    let cbbtc_redacted: Value = serde_json::from_str(
        &format_monetary_amount_json(
            String::from("100000000"),
            8,
            6,
            String::from("cbBTC"),
            String::from("\"en-US\""),
            String::from("\"standard\""),
            String::from("\"redacted\""),
        )
        .expect("format cbBTC redacted"),
    )
    .expect("json");
    assert_eq!(
        cbbtc_redacted.get("display").and_then(Value::as_str),
        Some("\u{2022}\u{2022}\u{2022}\u{2022} cbBTC")
    );

    // 5. Journal multi-sig progress FFI round-trip (`P1-07`).
    let dir = tempfile::tempdir().expect("tempdir");
    let journal = journal_open(
        dir.path()
            .join("msig-ffi.redb")
            .to_str()
            .expect("utf8")
            .to_owned(),
    )
    .expect("open journal");
    let safe_rec = sample_intent(
        "msig-ffi-1",
        55,
        Some("0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"),
    );
    let _ = journal
        .record_prepared_json(serde_json::to_string(&safe_rec).expect("encode"))
        .expect("prepared");
    let prog_json = journal
        .record_multisig_progress(
            String::from("msig-ffi-1"),
            1,
            2,
            1_795_962_600_000,
            1_795_876_210_000,
        )
        .expect("record_multisig_progress");
    assert!(prog_json.contains("collecting_signatures"));

    // 6. All 14 previously-missing Android commands + `offline_503` wire alias parse & execute cleanly!
    let parity_commands = [
        r#"{"cmd":"set_connectivity","connectivity":"offline_503","degraded_reason":"probe"}"#,
        r#"{"cmd":"set_connectivity","connectivity":"online","degraded_reason":null}"#,
        r#"{"cmd":"set_watch_only_address","address":"0x1111111111111111111111111111111111111111"}"#,
        r#"{"cmd":"refresh_snapshot"}"#,
        r#"{"cmd":"update_digest_input","input":"bc8299"}"#,
        r#"{"cmd":"toggle_fleet_pin","position_id":"pos_base_aero_usdc"}"#,
        r#"{"cmd":"select_history_point","index":0}"#,
        r#"{"cmd":"focus_score_line","line":3}"#,
        r#"{"cmd":"toggle_wake_on_handled_guardian"}"#,
        r#"{"cmd":"simulate_heartbeat_silence","elapsed_secs":600}"#,
        r#"{"cmd":"advance_saga_demo","saga_id":"saga_9f3a8c"}"#,
        r#"{"cmd":"resimulate_saga_wave1","saga_id":"saga_9f3a8c"}"#,
        r#"{"cmd":"transition_op_stack_phase","saga_id":"saga_9f3a8c","next_phase":"initiate","tx_hash":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        r#"{"cmd":"record_multisig_progress","intent_id":"missing_id","signed_count":1,"threshold":2,"shelf_life_unix_ms":1795962600000}"#,
        r#"{"cmd":"replace_at_same_nonce","intent_id":"missing_id","reason":"speed up"}"#,
        r#"{"cmd":"register_hpm_link_peer","qr_json":"{\"proto\":\"hpm-link/1\",\"session_id\":\"s1\",\"device_id\":\"d1\",\"device_label\":\"Desk\",\"ephemeral_pk_hex\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"sas_salt_hex\":\"22222222222222222222222222222222\",\"lan_mdns_service\":\"_hpm-link._tcp.local\",\"expires_at_unix_ms\":1895876200000}","responder_device_id":"phone-1","responder_label":"Pixel","responder_platform":"android","responder_pk_hex":"3333333333333333333333333333333333333333333333333333333333333333"}"#,
    ];
    for cmd_json in parity_commands {
        let res = demo.dispatch_json(String::from(cmd_json));
        assert!(
            res.is_ok(),
            "command `{cmd_json}` must parse cleanly: {res:?}"
        );
        if let Ok(dispatch_res) = res {
            let _: Value =
                serde_json::from_str(&dispatch_res.effects_json).expect("effects json array");
        }
    }
}

fn build_hydrate_live_snapshot_json(row_count: usize) -> String {
    let chains = ["base", "ethereum", "optimism", "arbitrum"];
    let mut rows = Vec::with_capacity(row_count);
    for i in 0..row_count {
        let chain = chains.get(i % chains.len()).copied().expect("chain slug");
        let mark = 10_000_000_000_i64 + i64::try_from(i).expect("idx") * 123_456;
        let real = mark - 41_000_000;
        let delta = if i % 2 == 0 {
            142_100_000_i64
        } else {
            -85_300_000_i64
        };
        rows.push(serde_json::json!({
            "id": format!("pos_{chain}_aero_{i:05}"),
            "label": format!("Aerodrome CLM Pool #{i:05}"),
            "protocol": "Aerodrome",
            "chain": chain,
            "firn_mark_raw": mark,
            "ice_realizable_raw": real,
            "delta_24h_raw": delta,
            "exit_gap_bps": 41,
            "health_factor_bps": if i % 3 == 0 { Some(21_400_u32) } else { None },
            "needs_attention": i % 20 == 0,
            "attention_reason": if i % 20 == 0 { Some("Elevated exit friction") } else { None },
            "tone": if i % 20 == 0 { "saffron" } else { "lagoon" }
        }));
    }
    serde_json::json!({
        "cmd": "hydrate_live_snapshot",
        "server_now_unix_ms": 1_795_876_200_000_u64,
        "chain_id": 8453,
        "chain_label": "Base",
        "block_number": 54_218_400,
        "block_hash": "0x8f4c0000000000000000000000000000000000000000000000000000000057e3",
        "fleet_rows": rows,
        "sagas": []
    })
    .to_string()
}

#[test]
fn dispatch_json_hydrate_live_snapshot_succeeds_for_1_and_5000_rows_and_wide_strings() {
    // 1. Single row via dispatch_json (previously failed with "i128 is not supported")
    let live_one = HpmCoreHandle::new_live(String::new(), String::from("http://127.0.0.1:8787"))
        .expect("new_live");
    let res_one = live_one
        .dispatch_json(build_hydrate_live_snapshot_json(1))
        .expect("dispatch_json(HydrateLiveSnapshot) with 1 row must succeed");
    assert!(res_one.dirty_slices_json.contains("fleet"));
    let fleet_one: Value =
        serde_json::from_str(&live_one.slice_json(String::from("fleet")).expect("fleet"))
            .expect("valid fleet json");
    assert_eq!(
        fleet_one.get("total_count").and_then(Value::as_u64),
        Some(1)
    );

    // 2. String-encoded >64-bit i128 and negative i128 values also parse cleanly
    let wide_json = serde_json::json!({
        "cmd": "hydrate_live_snapshot",
        "server_now_unix_ms": 1_795_876_201_000_u64,
        "chain_id": 1,
        "chain_label": "Ethereum",
        "block_number": 21_402_881,
        "block_hash": "0x6f7a000000000000000000000000000000000000000000000000000000004b5c",
        "fleet_rows": [{
            "id": "pos_eth_wide",
            "label": "Wide 128-bit Vault",
            "protocol": "Aave v3",
            "chain": "ethereum",
            "firn_mark_raw": "123456789012345678901234",
            "ice_realizable_raw": "123456789012345678900000",
            "delta_24h_raw": "-99999999999999999999",
            "exit_gap_bps": 1,
            "health_factor_bps": null,
            "needs_attention": false,
            "attention_reason": null,
            "tone": "lagoon"
        }],
        "sagas": []
    })
    .to_string();
    live_one
        .dispatch_json(wide_json)
        .expect("string-encoded 128-bit i128 must succeed");

    // 3. 5,000 rows via dispatch_json + incremental dirty-slice sync verification
    let live_5k = HpmCoreHandle::new_live(String::new(), String::from("http://127.0.0.1:8787"))
        .expect("new_live 5k");
    let hydrate_res = live_5k
        .dispatch_json(build_hydrate_live_snapshot_json(5_000))
        .expect("dispatch_json(HydrateLiveSnapshot) with 5,000 rows must succeed");
    assert!(hydrate_res.dirty_slices_json.contains("fleet"));

    let full_snap = live_5k.snapshot_json().expect("full snapshot");
    assert!(
        full_snap.len() > 2_000_000,
        "5,000-row full snapshot should exceed 2 MiB (got {} B)",
        full_snap.len()
    );
}

#[test]
fn dirty_slices_incremental_sync_and_reset_recovery_on_5000_rows() {
    let live_5k = HpmCoreHandle::new_live(String::new(), String::from("http://127.0.0.1:8787"))
        .expect("new_live 5k");
    let _ = live_5k
        .dispatch_json(build_hydrate_live_snapshot_json(5_000))
        .expect("hydrate 5,000 rows");

    // 1 Hz Tick marks ONLY `shell` dirty: dirty_slices_payload_json omits the 5,000-row fleet!
    let prev_rev = live_5k.current_revision();
    let prev_slice_revs = live_5k.slice_revisions_json().expect("slice_revs");
    let tick_res = live_5k
        .dispatch_json(String::from(
            r#"{"cmd":"tick","now_unix_ms":1795876201000}"#,
        ))
        .expect("tick on 5,000-row live handle");
    assert_eq!(tick_res.dirty_slices_json, r#"["shell"]"#);

    let delta_json = live_5k
        .dirty_slices_payload_json(tick_res.dirty_mask)
        .expect("dirty_slices_payload_json");
    assert!(
        delta_json.len() < 4_096,
        "incremental shell-only tick delta must stay < 4 KiB (got {} B)",
        delta_json.len()
    );
    let delta: Value = serde_json::from_str(&delta_json).expect("valid delta json");
    assert_eq!(
        delta.get("revision").and_then(Value::as_u64),
        Some(tick_res.revision)
    );
    let slices_obj = delta
        .get("slices")
        .and_then(Value::as_object)
        .expect("slices object");
    assert!(slices_obj.contains_key("shell"));
    assert!(
        !slices_obj.contains_key("fleet"),
        "unchanged 5,000-row fleet MUST NOT be serialized on shell-only Tick"
    );

    // 5. dirty_slices_if_changed_json returns None when caught up, shell-only when behind, and
    //    all 10 slices on revision regression / reset recovery!
    assert!(
        live_5k
            .dirty_slices_if_changed_json(
                tick_res.revision,
                live_5k.slice_revisions_json().expect("curr revs"),
            )
            .expect("caught up poll")
            .is_none()
    );

    let pulled = live_5k
        .dirty_slices_if_changed_json(prev_rev, prev_slice_revs)
        .expect("poll since prev_rev")
        .expect("must return Some delta");
    assert!(pulled.len() < 4_096);
    let pulled_val: Value = serde_json::from_str(&pulled).expect("valid pulled delta");
    let pulled_slices = pulled_val
        .get("slices")
        .and_then(Value::as_object)
        .expect("slices object");
    assert_eq!(pulled_slices.len(), 1);
    assert!(pulled_slices.contains_key("shell"));

    // Simulate client holding a higher revision (reset recovery -> returns all 10 slices).
    let reset_recovery = live_5k
        .dirty_slices_if_changed_json(tick_res.revision + 99, String::from("{}"))
        .expect("reset recovery")
        .expect("must return full 10-slice payload on revision regression");
    let reset_val: Value = serde_json::from_str(&reset_recovery).expect("valid reset payload");
    assert_eq!(
        reset_val
            .get("slices")
            .and_then(Value::as_object)
            .map(serde_json::Map::len),
        Some(10),
        "revision regression must return all 10 slices cleanly"
    );

    // Malformed since_slice_revs_json fails closed with InvalidArgument.
    let bad_revs = live_5k.dirty_slices_if_changed_json(0, String::from("{not-valid"));
    assert!(matches!(bad_revs, Err(HpmFfiError::InvalidArgument { .. })));

    // Offline / stale backend resilience: DisconnectBackend locks signing fail-closed.
    let disc = live_5k
        .dispatch_json(String::from(
            r#"{"cmd":"disconnect_backend","reason":"dropped connection"}"#,
        ))
        .expect("disconnect_backend");
    assert!(disc.dirty_slices_json.contains("shell"));
    let auth: Value = serde_json::from_str(
        &live_5k
            .export_authorization_json()
            .expect("export_auth offline"),
    )
    .expect("json");
    assert_eq!(
        auth.get("can_launch_wallet").and_then(Value::as_bool),
        Some(false)
    );
}

struct IncrementalObserverListener {
    handle: Arc<HpmCoreHandle>,
    deltas: Arc<Mutex<Vec<(u64, usize, bool)>>>,
}

impl RevisionListener for IncrementalObserverListener {
    fn on_revision(&self, event: FfiRevisionEvent) {
        let delta_json = self
            .handle
            .dirty_slices_payload_json(event.dirty_mask)
            .expect("re-entrant dirty_slices_payload_json must succeed");
        let parsed: Value = serde_json::from_str(&delta_json).expect("valid delta json");
        let has_fleet = parsed
            .get("slices")
            .and_then(Value::as_object)
            .is_some_and(|s| s.contains_key("fleet"));
        self.deltas
            .lock()
            .push((event.revision, delta_json.len(), has_fleet));
    }
}

#[test]
fn synchronous_revision_observer_pulls_incremental_delta_without_fleet_on_5000_rows() {
    let live_5k = HpmCoreHandle::new_live(String::new(), String::from("http://127.0.0.1:8787"))
        .expect("new_live 5k");
    let _ = live_5k
        .dispatch_json(build_hydrate_live_snapshot_json(5_000))
        .expect("hydrate 5,000 rows");

    let recorded = Arc::new(Mutex::new(Vec::new()));
    let sub_id = live_5k.subscribe_revisions(Box::new(IncrementalObserverListener {
        handle: Arc::clone(&live_5k),
        deltas: Arc::clone(&recorded),
    }));

    let tick = live_5k
        .dispatch_json(String::from(
            r#"{"cmd":"tick","now_unix_ms":1795876201000}"#,
        ))
        .expect("tick on 5,000-row live handle");
    assert_eq!(tick.dirty_slices_json, r#"["shell"]"#);

    {
        let deltas = recorded.lock();
        assert_eq!(deltas.len(), 1);
        let &(rev, byte_len, has_fleet) = deltas.first().expect("one observer delta");
        assert_eq!(rev, tick.revision);
        assert!(
            byte_len < 4_096,
            "observer incremental delta must stay < 4 KiB (got {byte_len} B)"
        );
        assert!(
            !has_fleet,
            "observer delta must not serialize 5,000-row fleet"
        );
    }

    assert!(live_5k.unsubscribe_revisions(sub_id));
}

const fn exhaustive_ffi_app_command_tag(cmd: &hpm_app_core::AppCommand) -> &'static str {
    use hpm_app_core::AppCommand;
    match cmd {
        AppCommand::Navigate { .. } => "Navigate",
        AppCommand::SetTheme { .. } => "SetTheme",
        AppCommand::SetCvd { .. } => "SetCvd",
        AppCommand::SetContrast { .. } => "SetContrast",
        AppCommand::SetDynamicType { .. } => "SetDynamicType",
        AppCommand::SetLocale { .. } => "SetLocale",
        AppCommand::SetPrivacyMode { .. } => "SetPrivacyMode",
        AppCommand::TogglePrivacyMode => "TogglePrivacyMode",
        AppCommand::SetBaseCurrency { .. } => "SetBaseCurrency",
        AppCommand::SetCommandPalette { .. } => "SetCommandPalette",
        AppCommand::UpdateCommandPaletteQuery { .. } => "UpdateCommandPaletteQuery",
        AppCommand::SetInspector { .. } => "SetInspector",
        AppCommand::LoadDemoScenario { .. } => "LoadDemoScenario",
        AppCommand::ClearStatusBanner => "ClearStatusBanner",
        AppCommand::SetOnboardingStage { .. } => "SetOnboardingStage",
        AppCommand::ConnectLiveBackend { .. } => "ConnectLiveBackend",
        AppCommand::DisconnectBackend { .. } => "DisconnectBackend",
        AppCommand::EnterDemoMode => "EnterDemoMode",
        AppCommand::ExitDemoMode => "ExitDemoMode",
        AppCommand::HydrateLiveSnapshot(..) => "HydrateLiveSnapshot",
        AppCommand::SetWatchOnlyAddress { .. } => "SetWatchOnlyAddress",
        AppCommand::RefreshSnapshot => "RefreshSnapshot",
        AppCommand::Tick { .. } => "Tick",
        AppCommand::SyncClock { .. } => "SyncClock",
        AppCommand::SetConnectivity { .. } => "SetConnectivity",
        AppCommand::BlockHeadObserved { .. } => "BlockHeadObserved",
        AppCommand::SseStreamResyncRequired { .. } => "SseStreamResyncRequired",
        AppCommand::SelectRailNode { .. } => "SelectRailNode",
        AppCommand::ToggleStrataNode { .. } => "ToggleStrataNode",
        AppCommand::SelectStrataNode { .. } => "SelectStrataNode",
        AppCommand::UpdateFleetFilter { .. } => "UpdateFleetFilter",
        AppCommand::ToggleFleetPin { .. } => "ToggleFleetPin",
        AppCommand::QueryHistoryAddress { .. } => "QueryHistoryAddress",
        AppCommand::SelectHistoryPoint { .. } => "SelectHistoryPoint",
        AppCommand::HistoryQueryCompleted(..) => "HistoryQueryCompleted",
        AppCommand::HistoryQueryFailed { .. } => "HistoryQueryFailed",
        AppCommand::EditHclBuffer { .. } => "EditHclBuffer",
        AppCommand::MoveHclCursor { .. } => "MoveHclCursor",
        AppCommand::FocusScoreLine { .. } => "FocusScoreLine",
        AppCommand::UpdateDigestInput { .. } => "UpdateDigestInput",
        AppCommand::RequestSimulation => "RequestSimulation",
        AppCommand::SimulationCompleted(..) => "SimulationCompleted",
        AppCommand::SimulationFailed { .. } => "SimulationFailed",
        AppCommand::SetSigningSheetVisibility { .. } => "SetSigningSheetVisibility",
        AppCommand::SelectSignerTransport { .. } => "SelectSignerTransport",
        AppCommand::InitiateSigningHandoff(..) => "InitiateSigningHandoff",
        AppCommand::SigningIntentPersisted { .. } => "SigningIntentPersisted",
        AppCommand::SigningIntentPersistFailed { .. } => "SigningIntentPersistFailed",
        AppCommand::WalletLaunchFailed { .. } => "WalletLaunchFailed",
        AppCommand::RestorePendingIntents { .. } => "RestorePendingIntents",
        AppCommand::RequestSigningReconciliation { .. } => "RequestSigningReconciliation",
        AppCommand::RecordMultisigProgress(..) => "RecordMultisigProgress",
        AppCommand::ReplaceAtSameNonce { .. } => "ReplaceAtSameNonce",
        AppCommand::SigningHandoffReturned { .. } => "SigningHandoffReturned",
        AppCommand::SigningHandoffRejected { .. } => "SigningHandoffRejected",
        AppCommand::ReconcileSigningIntent { .. } => "ReconcileSigningIntent",
        AppCommand::CancelSigningHandoff { .. } => "CancelSigningHandoff",
        AppCommand::TrackBridgeSaga(..) => "TrackBridgeSaga",
        AppCommand::SagaConfirmSource { .. } => "SagaConfirmSource",
        AppCommand::SagaObserveDestUnfinalized { .. } => "SagaObserveDestUnfinalized",
        AppCommand::SagaRollbackDestReorg { .. } => "SagaRollbackDestReorg",
        AppCommand::SagaSettleReserved { .. } => "SagaSettleReserved",
        AppCommand::SagaRecordWave1Resim { .. } => "SagaRecordWave1Resim",
        AppCommand::SagaApproveWave1 { .. } => "SagaApproveWave1",
        AppCommand::SagaComplete { .. } => "SagaComplete",
        AppCommand::ResimulateSagaWave1 { .. } => "ResimulateSagaWave1",
        AppCommand::PrepareSagaWave1Review { .. } => "PrepareSagaWave1Review",
        AppCommand::TransitionOpStackPhase { .. } => "TransitionOpStackPhase",
        AppCommand::AdvanceSagaDemo { .. } => "AdvanceSagaDemo",
        AppCommand::SelectSaga { .. } => "SelectSaga",
        AppCommand::PrepareSentinelExit { .. } => "PrepareSentinelExit",
        AppCommand::AcknowledgeSentinelAlert { .. } => "AcknowledgeSentinelAlert",
        AppCommand::ResolveSentinelAlert { .. } => "ResolveSentinelAlert",
        AppCommand::SilenceSentinelAlert { .. } => "SilenceSentinelAlert",
        AppCommand::PauseAutomationPolicy { .. } => "PauseAutomationPolicy",
        AppCommand::PolicyPauseConfirmed { .. } => "PolicyPauseConfirmed",
        AppCommand::PolicyPauseFailed { .. } => "PolicyPauseFailed",
        AppCommand::RecordHeartbeat { .. } => "RecordHeartbeat",
        AppCommand::ToggleWakeOnHandledGuardian => "ToggleWakeOnHandledGuardian",
        AppCommand::SimulateHeartbeatSilence { .. } => "SimulateHeartbeatSilence",
        AppCommand::DispatchWatchAction(..) => "DispatchWatchAction",
        AppCommand::StartLinkPairing(..) => "StartLinkPairing",
        AppCommand::RegisterHpmLinkPeer(..) => "RegisterHpmLinkPeer",
        AppCommand::AcceptLinkPeerHandshake(..) => "AcceptLinkPeerHandshake",
        AppCommand::ConfirmLinkSas { .. } => "ConfirmLinkSas",
        AppCommand::RevokeLinkSession => "RevokeLinkSession",
    }
}

fn merge_ffi_delta_into_snapshot_value(cached: &mut Value, delta_json: &str) {
    let delta: Value = serde_json::from_str(delta_json).expect("valid delta json");
    let cached_obj = cached.as_object_mut().expect("cached snapshot object");
    cached_obj.insert(
        String::from("revision"),
        delta.get("revision").expect("revision").clone(),
    );
    cached_obj.insert(
        String::from("slice_revs"),
        delta.get("slice_revs").expect("slice_revs").clone(),
    );
    if let Some(slices) = delta.get("slices").and_then(Value::as_object) {
        for (slice_name, slice_val) in slices {
            cached_obj.insert(slice_name.clone(), slice_val.clone());
        }
    }
}

#[expect(
    clippy::panic,
    reason = "integration test helper asserting FFI dispatch and dirty-slice parity"
)]
fn dispatch_ffi_and_assert_dirty_slice_parity(
    handle: &HpmCoreHandle,
    cached_by_mask: &mut Value,
    cached_by_pull: &mut Value,
    covered: &mut std::collections::BTreeSet<&'static str>,
    cmd: &hpm_app_core::AppCommand,
) -> Value {
    let tag = exhaustive_ffi_app_command_tag(cmd);
    covered.insert(tag);
    let prev_rev = handle.current_revision();
    let prev_slice_revs = handle.slice_revisions_json().expect("prev slice_revs");

    let cmd_json = serde_json::to_string(cmd).expect("serialize AppCommand");
    let res = handle
        .dispatch_json(cmd_json)
        .unwrap_or_else(|e| panic!("{tag}: dispatch_json failed: {e:?}"));

    if res.dirty_mask != 0 {
        let mask_delta = handle
            .dirty_slices_payload_json(res.dirty_mask)
            .expect("dirty_slices_payload_json");
        merge_ffi_delta_into_snapshot_value(cached_by_mask, &mask_delta);
    }
    if let Some(pull_delta) = handle
        .dirty_slices_if_changed_json(prev_rev, prev_slice_revs)
        .expect("dirty_slices_if_changed_json")
    {
        merge_ffi_delta_into_snapshot_value(cached_by_pull, &pull_delta);
    }

    let cold_json = handle.snapshot_json().expect("cold snapshot_json");
    let cold_val: Value = serde_json::from_str(&cold_json).expect("parse cold snapshot");
    assert_eq!(
        cached_by_mask, &cold_val,
        "{tag}: FFI dirty_slices_payload_json merge diverged from cold snapshot_json"
    );
    assert_eq!(
        cached_by_pull, &cold_val,
        "{tag}: FFI dirty_slices_if_changed_json merge diverged from cold snapshot_json"
    );

    serde_json::from_str(&res.effects_json).expect("effects json")
}

#[test]
fn live_fleet_deltas_keep_mask_and_revision_consumers_in_sync() {
    use hpm_app_core::{
        AppCommand, AppCore, BridgeSagaState, FleetSortBy, LiveSnapshotPayload, Locale,
    };

    let handle = HpmCoreHandle::new_live(String::new(), String::from("http://127.0.0.1"))
        .expect("live handle");
    let mut by_mask: Value =
        serde_json::from_str(&handle.snapshot_json().expect("boot")).expect("initial snapshot");
    let mut by_revision = by_mask.clone();
    let mut covered = std::collections::BTreeSet::new();
    let mut dispatch = |cmd: AppCommand| {
        let rev = |snapshot: &Value| {
            snapshot
                .pointer("/slice_revs/fleet_rev")
                .and_then(Value::as_u64)
                .expect("fleet revision")
        };
        let prev = rev(&by_revision);
        let _ = dispatch_ffi_and_assert_dirty_slice_parity(
            &handle,
            &mut by_mask,
            &mut by_revision,
            &mut covered,
            &cmd,
        );
        rev(&by_revision) != prev
    };
    let mut payload: LiveSnapshotPayload =
        serde_json::from_str(&build_hydrate_live_snapshot_json(5)).expect("live snapshot");
    let hydrate = |p: &LiveSnapshotPayload| AppCommand::HydrateLiveSnapshot(Box::new(p.clone()));
    assert!(dispatch(hydrate(&payload)));
    payload.block_number += 1;
    assert!(!dispatch(hydrate(&payload)));
    assert!(dispatch(AppCommand::UpdateFleetFilter {
        search_query: String::from("  aERO  "),
        chain_filter: Some(String::from("base")),
        sort_by: FleetSortBy::LabelAsc,
    }));
    assert!(dispatch(hydrate(&payload)));
    assert!(!dispatch(hydrate(&payload)));

    // Only the hidden view changes. Clearing the filter must restore the replacement.
    payload.fleet_rows.get_mut(1).expect("hidden").label = String::from("Updated vault");
    assert!(dispatch(hydrate(&payload)));
    assert!(!dispatch(hydrate(&payload)));
    assert!(dispatch(AppCommand::UpdateFleetFilter {
        search_query: String::new(),
        chain_filter: None,
        sort_by: FleetSortBy::RealizableDesc,
    }));
    assert!(
        handle
            .slice_json(String::from("fleet"))
            .expect("unfiltered fleet")
            .contains("Updated vault")
    );
    assert!(dispatch(hydrate(&payload)));
    assert!(dispatch(AppCommand::SetLocale {
        locale: Locale::DeCh
    }));
    payload
        .fleet_rows
        .last_mut()
        .expect("visible")
        .ice_realizable_raw = 0;
    assert!(dispatch(hydrate(&payload)));
    assert!(!dispatch(hydrate(&payload)));

    payload.sagas = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default())
        .snapshot()
        .saga
        .sagas
        .clone();
    assert!(dispatch(hydrate(&payload)));
    assert!(!dispatch(hydrate(&payload)));
    assert!(dispatch(AppCommand::TogglePrivacyMode));
    payload.sagas.first_mut().expect("transit").state = BridgeSagaState::SettledReserved;
    assert!(!dispatch(hydrate(&payload)));
    assert!(dispatch(AppCommand::TogglePrivacyMode));
    assert!(!dispatch(hydrate(&payload)));
    assert_eq!(
        by_revision.pointer("/fleet/awaiting_wave1_usdc_display"),
        by_revision.pointer("/saga/awaiting_wave1_usdc_display")
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies all 86 AppCommand variants through UniFFI dirty_slices_payload_json and dirty_slices_if_changed_json against cold snapshot_json"
)]
fn exhaustive_all_app_commands_ffi_dirty_slices_match_cold_snapshot() {
    use hpm_app_core::{
        AppCommand, BaseCurrency, BridgeSagaRecord, BridgeSagaState, ConnectivityState,
        ContrastMode, DemoScenario, DynamicTypeSize, FleetSortBy, HistoryPointInput,
        HistoryQueryResultPayload, InitiateHandoffParams, LinkPeerHandshakeParams,
        LiveFleetRowInput, LiveSnapshotPayload, Locale, MultisigProgressParams, OnboardingStage,
        OpStackWithdrawalPhase, PairingStartParams, PanelVisibility, PrivacyMode,
        RegisterLinkPeerParams, Route, SimulationCertificateMeta, SimulationResultPayload,
        StatusTone, WatchActionIntent, Wave1ResimReceipt,
    };

    let handle = HpmCoreHandle::new_fixture_demo(String::from("{}")).expect("fixture demo");
    let initial_val: Value =
        serde_json::from_str(&handle.snapshot_json().expect("initial snapshot"))
            .expect("parse initial snapshot");
    let mut cached_by_mask = initial_val.clone();
    let mut cached_by_pull = initial_val;
    let mut covered = std::collections::BTreeSet::new();
    let mut now = cached_by_mask
        .pointer("/shell/now_unix_ms")
        .and_then(Value::as_u64)
        .unwrap_or(1_795_876_200_000);

    let first_rail_id = cached_by_mask
        .pointer("/rail_map/nodes/0/id")
        .and_then(Value::as_str)
        .unwrap_or("node_1")
        .to_owned();
    let first_strata_id = cached_by_mask
        .pointer("/strata/nodes/0/id")
        .and_then(Value::as_str)
        .unwrap_or("strata_1")
        .to_owned();
    let first_fleet_id = cached_by_mask
        .pointer("/fleet/rows/0/id")
        .and_then(Value::as_str)
        .unwrap_or("pos_1")
        .to_owned();
    let first_alert_id = cached_by_mask
        .pointer("/sentinel/alerts/0/event_id")
        .and_then(Value::as_str)
        .unwrap_or("sent_base_001")
        .to_owned();
    let second_alert_id = cached_by_mask
        .pointer("/sentinel/alerts/1/event_id")
        .and_then(Value::as_str)
        .unwrap_or("sent_op_002")
        .to_owned();
    let first_policy_id = cached_by_mask
        .pointer("/sentinel/policies/0/policy_id")
        .and_then(Value::as_str)
        .unwrap_or("base_clmm_shield")
        .to_owned();
    let first_policy_pos = cached_by_mask
        .pointer("/sentinel/policies/0/position_id")
        .and_then(Value::as_str)
        .map(String::from);
    let first_demo_saga_id = cached_by_mask
        .pointer("/saga/sagas/0/saga_id")
        .and_then(Value::as_str)
        .unwrap_or("saga_9f3a8c")
        .to_owned();

    let batch_1 = [
        AppCommand::Navigate {
            route: Route::Score,
        },
        AppCommand::SetTheme {
            theme: ThemeMode::Dark,
        },
        AppCommand::SetCvd {
            cvd: CvdMode::Plus,
        },
        AppCommand::SetContrast {
            contrast: ContrastMode::More,
        },
        AppCommand::SetDynamicType {
            dynamic_type: DynamicTypeSize::Ax1,
        },
        AppCommand::SetLocale {
            locale: Locale::DeCh,
        },
        AppCommand::SetPrivacyMode {
            privacy: PrivacyMode::Redacted,
        },
        AppCommand::TogglePrivacyMode,
        AppCommand::SetBaseCurrency {
            base_currency: BaseCurrency::Eth,
        },
        AppCommand::SetCommandPalette {
            visibility: PanelVisibility::Open,
        },
        AppCommand::UpdateCommandPaletteQuery {
            query: String::from("base"),
        },
        AppCommand::SetInspector {
            visibility: PanelVisibility::Open,
        },
        AppCommand::LoadDemoScenario {
            scenario: DemoScenario::SaffronTtlWarning,
        },
        AppCommand::SetOnboardingStage {
            stage: OnboardingStage::PairedReady,
        },
        AppCommand::ClearStatusBanner,
        AppCommand::SelectRailNode {
            node_id: Some(first_rail_id),
        },
        AppCommand::ToggleStrataNode {
            node_id: first_strata_id.clone(),
        },
        AppCommand::SelectStrataNode {
            node_id: Some(first_strata_id),
        },
        AppCommand::UpdateFleetFilter {
            search_query: String::from("usdc"),
            chain_filter: Some(String::from("base")),
            sort_by: FleetSortBy::ExitGapDesc,
        },
        AppCommand::ToggleFleetPin {
            position_id: first_fleet_id,
        },
        AppCommand::EditHclBuffer {
            buffer: String::from("strategy \"audit\" {\n  base_currency = \"USDC\"\n}\n"),
            cursor_utf16: 8,
        },
        AppCommand::MoveHclCursor { cursor_utf16: 16 },
        AppCommand::FocusScoreLine { line: 2 },
        AppCommand::UpdateDigestInput {
            input: String::from("39b4f2"),
        },
        AppCommand::AdvanceSagaDemo {
            saga_id: first_demo_saga_id,
        },
        AppCommand::RecordHeartbeat {
            observed_at_unix_ms: now.saturating_sub(1_000),
        },
        AppCommand::SimulateHeartbeatSilence { elapsed_secs: 5 },
        AppCommand::ToggleWakeOnHandledGuardian,
        AppCommand::AcknowledgeSentinelAlert {
            event_id: first_alert_id.clone(),
        },
        AppCommand::SilenceSentinelAlert {
            event_id: second_alert_id,
            duration_secs: 600,
        },
        AppCommand::PauseAutomationPolicy {
            policy_id: first_policy_id.clone(),
            position_id: first_policy_pos.clone(),
            pause_ttl_secs: 900,
        },
        AppCommand::PolicyPauseConfirmed {
            policy_id: first_policy_id.clone(),
            position_id: first_policy_pos.clone(),
            paused_until_unix_ms: now.saturating_add(900_000),
        },
        AppCommand::PolicyPauseFailed {
            policy_id: first_policy_id,
            position_id: first_policy_pos,
            reason: String::from("timeout"),
        },
        AppCommand::DispatchWatchAction(Box::new(WatchActionIntent::HandoffToCompanion {
            activity_type: String::from("com.hpm.sentinel.triage"),
            entity_id: first_alert_id.clone(),
        })),
        AppCommand::PrepareSentinelExit {
            event_id: first_alert_id.clone(),
        },
        AppCommand::ResolveSentinelAlert {
            event_id: first_alert_id,
            resolution_tx_hash: Some(String::from(SYNTHETIC_TX_HASH)),
            note: String::from("Resolved"),
        },
        AppCommand::ExitDemoMode,
        AppCommand::EnterDemoMode,
        AppCommand::ConnectLiveBackend {
            api_base_url: String::from("http://127.0.0.1:8787"),
        },
        AppCommand::SetOnboardingStage {
            stage: OnboardingStage::WatchOnlyAddress,
        },
        AppCommand::SetWatchOnlyAddress {
            address: String::from(SYNTHETIC_HOLDER),
        },
        AppCommand::ConnectLiveBackend {
            api_base_url: String::from("http://127.0.0.1:8787"),
        },
    ];
    for cmd in &batch_1 {
        let _ = dispatch_ffi_and_assert_dirty_slice_parity(
            &handle,
            &mut cached_by_mask,
            &mut cached_by_pull,
            &mut covered,
            cmd,
        );
    }

    now = now.saturating_add(2_000);
    let make_saga = |id: &str, op_phase: Option<OpStackWithdrawalPhase>, ts: u64| BridgeSagaRecord {
        saga_id: String::from(id),
        saga_id_short: String::from("s01"),
        bridge_protocol: String::from("Across v3"),
        src_chain_id: 1,
        src_chain_label: String::from("ETH"),
        dst_chain_id: 8453,
        dst_chain_label: String::from("Base"),
        asset_symbol: String::from("USDC"),
        asset_decimals: 6,
        expected_amount_raw: 50_000_000_000,
        actual_delivered_amount_raw: None,
        state: BridgeSagaState::Wave0Pending,
        src_tx_hash: String::from(SYNTHETIC_TX_HASH),
        src_confirmed_block: None,
        dst_block_number: None,
        dst_block_hash: None,
        current_confirmations: 0,
        target_confirmations: 6,
        reorg_rollback_count: 0,
        wave1_resim: None,
        wave1_approved_digest: None,
        wave1_tx_hash: None,
        eta_p50_secs: 30,
        eta_p95_secs: 45,
        started_at_unix_ms: ts,
        updated_at_unix_ms: ts,
        status_note: String::from("pending"),
        op_stack_phase: op_phase,
        op_stack_proven_at_unix_ms: None,
        op_stack_initiate_tx_hash: None,
        op_stack_prove_tx_hash: None,
        op_stack_finalize_tx_hash: None,
    };

    let batch_2 = [
        AppCommand::HydrateLiveSnapshot(Box::new(LiveSnapshotPayload {
            server_now_unix_ms: now,
            chain_id: 8453,
            chain_label: String::from("Base"),
            block_number: 54_218_401,
            block_hash: String::from(SYNTHETIC_CALLDATA_HASH),
            fleet_rows: vec![LiveFleetRowInput {
                id: String::from("pos_ffi_1"),
                label: String::from("Base Vault"),
                protocol: String::from("Aerodrome"),
                chain: String::from("base"),
                firn_mark_raw: 10_000_000_000,
                ice_realizable_raw: 9_950_000_000,
                delta_24h_raw: 10_000_000,
                exit_gap_bps: 50,
                health_factor_bps: Some(22_000),
                needs_attention: false,
                attention_reason: None,
                tone: StatusTone::Lagoon,
            }],
            sagas: vec![make_saga("saga_ffi_base", None, now)],
        })),
        AppCommand::Tick {
            now_unix_ms: now.saturating_add(1_000),
        },
        AppCommand::SyncClock {
            server_now_unix_ms: now.saturating_add(2_000),
            monotonic_elapsed_ms: 4_000,
        },
        AppCommand::BlockHeadObserved {
            chain_id: 8453,
            block_number: 54_218_405,
            block_hash: String::from(SYNTHETIC_CALLDATA_HASH),
            observed_at_unix_ms: now.saturating_add(2_000),
            lag_ms: 250,
        },
        AppCommand::DisconnectBackend {
            reason: String::from("dropped"),
        },
        AppCommand::SseStreamResyncRequired {
            reason: String::from("gap"),
        },
        AppCommand::SetConnectivity {
            connectivity: ConnectivityState::Online,
        },
    ];
    for cmd in &batch_2 {
        let _ = dispatch_ffi_and_assert_dirty_slice_parity(
            &handle,
            &mut cached_by_mask,
            &mut cached_by_pull,
            &mut covered,
            cmd,
        );
    }
    now = now.saturating_add(2_000);

    // History completed + point select + failed.
    let h1_eff = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::QueryHistoryAddress {
            address: String::from(SYNTHETIC_HOLDER),
            window_days: 30,
        },
    );
    let h1_seq = h1_eff
        .as_array()
        .and_then(|arr| arr.iter().find_map(|v| v.get("request_seq")?.as_u64()))
        .expect("history req seq");
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::HistoryQueryCompleted(Box::new(HistoryQueryResultPayload {
            request_seq: h1_seq,
            address: String::from(SYNTHETIC_HOLDER),
            window_days: 30,
            twr_bps: 250,
            mwr_bps: 240,
            snapshot_pin_label: String::from("base#54218405"),
            points: vec![HistoryPointInput {
                timestamp_unix_ms: now.saturating_sub(86_400_000),
                date_label: String::from("2026-12-27"),
                mark_raw: Some(10_000_000_000),
                realizable_raw: Some(9_950_000_000),
                exit_gap_bps: Some(50),
            }],
        })),
    );
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::SelectHistoryPoint { index: Some(0) },
    );
    let h2_eff = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::QueryHistoryAddress {
            address: String::from(SYNTHETIC_HOLDER),
            window_days: 90,
        },
    );
    let h2_seq = h2_eff
        .as_array()
        .and_then(|arr| arr.iter().find_map(|v| v.get("request_seq")?.as_u64()))
        .expect("history req seq 2");
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::HistoryQueryFailed {
            request_seq: h2_seq,
            detail: String::from("rpc timeout"),
        },
    );

    // Simulation failed + completed + RefreshSnapshot + ready for signing handoff.
    let s1_eff = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::RequestSimulation,
    );
    let s1_seq = s1_eff
        .as_array()
        .and_then(|arr| arr.iter().find_map(|v| v.get("request_seq")?.as_u64()))
        .expect("sim seq 1");
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::SimulationFailed {
            request_seq: s1_seq,
            detail: String::from("revert"),
        },
    );
    let cert_for = |ts: u64| SimulationCertificateMeta {
        execution_id: String::from(hpm_app_core::fixtures::DEMO_CLEAN_EXECUTION_ID),
        approval_digest: String::from(hpm_app_core::fixtures::DEMO_CLEAN_APPROVAL_DIGEST),
        expires_at_unix_ms: ts.saturating_add(120_000),
        chain_id: 8453,
        block_number: 54_218_405,
        block_hash: String::from(hpm_app_core::fixtures::DEMO_BASE_BLOCK_HASH),
        block_observed_at_unix_ms: ts.saturating_sub(1_000),
        guard_verified: true,
        source_blake3_hex: None,
        unsigned_execution: Some(hpm_app_core::fixtures::demo_unsigned_execution()),
    };
    let s2_eff = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::RequestSimulation,
    );
    let s2_seq = s2_eff
        .as_array()
        .and_then(|arr| arr.iter().find_map(|v| v.get("request_seq")?.as_u64()))
        .expect("sim seq 2");
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::SimulationCompleted(Box::new(SimulationResultPayload {
            request_seq: s2_seq,
            certificate: Some(cert_for(now)),
            guard_checks: Vec::new(),
            hazards: Vec::new(),
            firn_mark_raw: 10_000_000_000,
            ice_realizable_raw: 9_950_000_000,
            joint_realizable_raw: None,
            gap_bps: 50,
            gas_cost_raw: 10_000_000,
            protocol_exit_fees_raw: 20_000_000,
            slippage_raw: 20_000_000,
            unexplained_leak_raw: 0,
        })),
    );
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::RefreshSnapshot,
    );
    let s3_eff = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::RequestSimulation,
    );
    let s3_seq = s3_eff
        .as_array()
        .and_then(|arr| arr.iter().find_map(|v| v.get("request_seq")?.as_u64()))
        .expect("sim seq 3");
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::SimulationCompleted(Box::new(SimulationResultPayload {
            request_seq: s3_seq,
            certificate: Some(cert_for(now)),
            guard_checks: Vec::new(),
            hazards: Vec::new(),
            firn_mark_raw: 10_000_000_000,
            ice_realizable_raw: 9_950_000_000,
            joint_realizable_raw: None,
            gap_bps: 50,
            gas_cost_raw: 10_000_000,
            protocol_exit_fees_raw: 20_000_000,
            slippage_raw: 20_000_000,
            unexplained_leak_raw: 0,
        })),
    );

    // Signing handoff lifecycle.
    let handoff_cmd = || {
        AppCommand::InitiateSigningHandoff(Box::new(InitiateHandoffParams {
            transport: ExternalSignerTransport::PasskeySafeCosigner,
            wallet_name: String::from("Safe Mobile"),
            nonce: 42,
            safe_tx_hash: Some(String::from(hpm_app_core::fixtures::DEMO_SAFE_TX_HASH)),
            expected_calldata_keccak: String::from(
                "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            ),
            max_fee_ceiling_wei: String::from("2000000000000000"),
            gas_ceiling: 350_000,
        }))
    };
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::SetSigningSheetVisibility {
            visibility: PanelVisibility::Open,
        },
    );
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::SelectSignerTransport {
            transport: ExternalSignerTransport::PasskeySafeCosigner,
        },
    );
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &handoff_cmd(),
    );
    let fail_id = cached_by_mask
        .pointer("/signing_handoff/active_intent/intent_id")
        .and_then(Value::as_str)
        .expect("intent id 1")
        .to_owned();
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::SigningIntentPersistFailed {
            intent_id: fail_id,
            detail: String::from("disk error"),
        },
    );
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &handoff_cmd(),
    );
    let active_id = cached_by_mask
        .pointer("/signing_handoff/active_intent/intent_id")
        .and_then(Value::as_str)
        .expect("intent id 2")
        .to_owned();
    let active_nonce = cached_by_mask
        .pointer("/signing_handoff/active_intent/nonce")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let signing_cmds = [
        AppCommand::SigningIntentPersisted {
            intent_id: active_id.clone(),
        },
        AppCommand::RecordMultisigProgress(Box::new(MultisigProgressParams {
            intent_id: active_id.clone(),
            signed_count: 1,
            threshold: 2,
            shelf_life_unix_ms: now.saturating_add(600_000),
            signer_chips: Vec::new(),
            co_signer_brief: None,
        })),
        AppCommand::ReplaceAtSameNonce {
            intent_id: active_id.clone(),
            reason: String::from("bump"),
        },
        AppCommand::WalletLaunchFailed {
            intent_id: active_id.clone(),
            reason: String::from("missing"),
        },
        AppCommand::SigningHandoffReturned {
            intent_id: active_id.clone(),
            reported_tx_hash: None,
        },
        AppCommand::SigningHandoffRejected {
            intent_id: active_id.clone(),
            code: 4001,
            reason: String::from("rejected"),
        },
        AppCommand::RequestSigningReconciliation {
            intent_id: active_id.clone(),
        },
        AppCommand::ReconcileSigningIntent {
            intent_id: active_id.clone(),
            observation: Box::new(NonceObservation {
                now_unix_ms: now.saturating_add(1_000),
                account: AccountNonceObservation::Eoa {
                    pending_nonce: active_nonce,
                    tx_at_leased_nonce: None,
                },
                wallet_feedback: WalletFeedback::Rejected {
                    code: 4001,
                    reason: String::from("rejected"),
                },
            }),
        },
        AppCommand::CancelSigningHandoff {
            intent_id: active_id,
        },
        AppCommand::RestorePendingIntents {
            intents: vec![sample_intent("ffi-rec-1", 80, None)],
        },
        AppCommand::RestorePendingIntents {
            intents: Vec::new(),
        },
    ];
    for cmd in &signing_cmds {
        let _ = dispatch_ffi_and_assert_dirty_slice_parity(
            &handle,
            &mut cached_by_mask,
            &mut cached_by_pull,
            &mut covered,
            cmd,
        );
    }

    // Bridge Saga + OP Stack lifecycle.
    let saga_id = String::from("saga_ffi_02");
    let op_id = String::from("saga_ffi_op");
    let saga_cmds = [
        AppCommand::TrackBridgeSaga(Box::new(make_saga(&saga_id, None, now))),
        AppCommand::TrackBridgeSaga(Box::new(make_saga(
            &op_id,
            Some(OpStackWithdrawalPhase::Initiate),
            now,
        ))),
        AppCommand::SelectSaga {
            saga_id: Some(saga_id.clone()),
        },
        AppCommand::SagaConfirmSource {
            saga_id: saga_id.clone(),
            src_confirmed_block: 21_402_890,
        },
        AppCommand::SagaObserveDestUnfinalized {
            saga_id: saga_id.clone(),
            dst_block_number: 54_218_410,
            dst_block_hash: String::from(SYNTHETIC_CALLDATA_HASH),
            actual_delivered_amount_raw: 49_950_000_000,
            confirmations: 2,
        },
        AppCommand::SagaRollbackDestReorg {
            saga_id: saga_id.clone(),
            reason: String::from("reorg"),
        },
        AppCommand::SagaObserveDestUnfinalized {
            saga_id: saga_id.clone(),
            dst_block_number: 54_218_412,
            dst_block_hash: String::from(SYNTHETIC_CALLDATA_HASH),
            actual_delivered_amount_raw: 49_950_000_000,
            confirmations: 6,
        },
        AppCommand::SagaSettleReserved {
            saga_id: saga_id.clone(),
            dst_block_hash: String::from(SYNTHETIC_CALLDATA_HASH),
            actual_delivered_amount_raw: 49_950_000_000,
            confirmations: 6,
        },
        AppCommand::ResimulateSagaWave1 {
            saga_id: saga_id.clone(),
        },
        AppCommand::SagaRecordWave1Resim {
            saga_id: saga_id.clone(),
            receipt: Box::new(Wave1ResimReceipt {
                dst_block_number: 54_218_415,
                dst_block_hash: String::from(SYNTHETIC_CALLDATA_HASH),
                simulated_input_amount_raw: 49_950_000_000,
                execution_id: String::from("0xexec001"),
                approval_digest: String::from(SYNTHETIC_APPROVAL_DIGEST),
                market_drift_bps: -2,
                expires_at_unix_ms: now.saturating_add(120_000),
            }),
        },
        AppCommand::PrepareSagaWave1Review {
            saga_id: saga_id.clone(),
        },
        AppCommand::SagaApproveWave1 {
            saga_id: saga_id.clone(),
            approval_digest: String::from(SYNTHETIC_APPROVAL_DIGEST),
        },
        AppCommand::SagaComplete {
            saga_id,
            wave1_tx_hash: String::from(SYNTHETIC_TX_HASH),
        },
        AppCommand::TransitionOpStackPhase {
            saga_id: op_id,
            next_phase: OpStackWithdrawalPhase::Initiate,
            tx_hash: Some(String::from(SYNTHETIC_TX_HASH)),
            evidence_block: Some(54_218_420),
        },
    ];
    for cmd in &saga_cmds {
        let _ = dispatch_ffi_and_assert_dirty_slice_parity(
            &handle,
            &mut cached_by_mask,
            &mut cached_by_pull,
            &mut covered,
            cmd,
        );
    }

    // HPM-LINK/1 pairing continuity lifecycle.
    let link_eff = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::StartLinkPairing(Box::new(PairingStartParams {
            session_id: String::from("link_ffi_01"),
            local_device_id: String::from("desk-ffi"),
            local_label: String::from("Workstation"),
            local_platform: String::from("linux"),
            initiator_pk: [0x11; 32],
            sas_salt: [0x22; 16],
            self_hosted_relay_url: None,
            now_unix_ms: now,
            ttl_ms: 600_000,
        })),
    );
    let qr_obj = link_eff
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|v| v.get("effect").and_then(Value::as_str) == Some("display_link_pairing_qr"))
        })
        .expect("display_link_pairing_qr effect");
    // Strip the serde tag field `effect` so the JSON parses as PairingQrPayload.
    let mut qr_map = qr_obj.as_object().expect("qr object").clone();
    qr_map.remove("effect");
    let qr_json = Value::Object(qr_map).to_string();

    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::AcceptLinkPeerHandshake(Box::new(LinkPeerHandshakeParams {
            peer_device_id: String::from("phone-ffi"),
            peer_label: String::from("Pixel"),
            peer_platform: String::from("android"),
            responder_pk: [0x33; 32],
        })),
    );
    let sas_code = cached_by_mask
        .pointer("/signing_handoff/link_session/sas_code")
        .and_then(Value::as_str)
        .expect("sas_code")
        .to_owned();
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::ConfirmLinkSas { sas_code },
    );
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::RegisterHpmLinkPeer(Box::new(RegisterLinkPeerParams {
            qr_json,
            responder_device_id: String::from("phone-ffi-2"),
            responder_label: String::from("iPhone"),
            responder_platform: String::from("ios"),
            responder_pk_hex: String::from(
                "4444444444444444444444444444444444444444444444444444444444444444",
            ),
        })),
    );
    let _ = dispatch_ffi_and_assert_dirty_slice_parity(
        &handle,
        &mut cached_by_mask,
        &mut cached_by_pull,
        &mut covered,
        &AppCommand::RevokeLinkSession,
    );

    assert_eq!(
        covered.len(),
        86,
        "every single one of the 86 AppCommand variants must be verified through FFI (got {})",
        covered.len()
    );
}

#[test]
fn fleet_filter_polls_only_reuse_the_previous_unchanged_partition() {
    let handle = HpmCoreHandle::new_live(String::new(), String::from("http://127.0.0.1"))
        .expect("live handle");
    handle
        .dispatch_json(build_hydrate_live_snapshot_json(128))
        .expect("hydrate");
    let mut first = None;
    for (query, chain, compact) in [
        ("a", None, true),
        ("aero", None, true),
        ("aero", Some("base"), false),
        ("aero", Some("BASE"), true),
        ("aero", Some("optimism"), false),
        ("no rows", None, false),
        ("", None, false),
    ] {
        let prev = handle.current_revision();
        let revs = handle.slice_revisions_json().expect("revisions");
        let mut cursor: Value = serde_json::from_str(&revs).expect("cursor");
        cursor["fleet_filter_v1"] = Value::Bool(true);
        first.get_or_insert_with(|| (prev, cursor.to_string()));
        let cmd = serde_json::json!({
            "cmd": "update_fleet_filter",
            "search_query": query,
            "chain_filter": chain,
            "sort_by": "realizable_desc",
        });
        let out = handle.dispatch_json(cmd.to_string()).expect("filter");
        let full = handle
            .dirty_slices_payload_json(out.dirty_mask)
            .expect("full");
        let poll = |since, revs| {
            handle
                .dirty_slices_if_changed_json(since, revs)
                .expect("poll")
                .expect("updated")
        };
        assert_eq!(poll(prev, revs), full);
        let delta = poll(prev, cursor.to_string());
        if compact {
            let parsed: Value = serde_json::from_str(&delta).expect("filter update");
            assert_eq!(parsed["revision"], out.revision);
            assert_eq!(
                parsed["fleet_filter_v1"],
                serde_json::json!({
                    "search_query":query, "chain_filter":chain,
                })
            );
            assert!(parsed.get("slices").is_none());
        } else {
            assert_eq!(delta, full);
        }
        let (since, old) = first.as_ref().expect("first cursor");
        if *since != prev {
            assert_eq!(poll(*since, old.clone()), full);
        }
    }
}

#[test]
fn fleet_hydration_polls_require_a_matching_input_and_uniform_displays() -> Result<(), String> {
    let handle = HpmCoreHandle::new_live(String::new(), String::from("http://127.0.0.1"))
        .map_err(|err| err.to_string())?;
    let parse = |text: &str| serde_json::from_str::<Value>(text).map_err(|err| err.to_string());
    let mut command = parse(&build_hydrate_live_snapshot_json(80))?;
    for (index, row) in command
        .get_mut("fleet_rows")
        .and_then(Value::as_array_mut)
        .ok_or("rows")?
        .iter_mut()
        .enumerate()
    {
        *row.get_mut("id").ok_or("id")? = Value::String(format!("position-{index:03}"));
        for name in ["firn_mark_raw", "ice_realizable_raw", "delta_24h_raw"] {
            *row.get_mut(name).ok_or(name)? = Value::from(0);
        }
    }
    let mut original = None;
    for change in ["initial", "health", "reordered", "priced"] {
        let prev = handle.current_revision();
        let revs = handle
            .slice_revisions_json()
            .map_err(|err| err.to_string())?;
        let mut cursor = parse(&revs)?;
        cursor
            .as_object_mut()
            .ok_or("cursor")?
            .insert(String::from("fleet_source_v1"), Value::Bool(true));
        let (first_rev, first_cursor) = original.get_or_insert_with(|| (prev, cursor.to_string()));
        match change {
            "health" => {
                *command
                    .pointer_mut("/fleet_rows/1/health_factor_bps")
                    .ok_or("health")? = Value::from(12_345);
                *command
                    .pointer_mut("/fleet_rows/3/health_factor_bps")
                    .ok_or("health")? = Value::Null;
            }
            "reordered" => {
                *command.pointer_mut("/fleet_rows/2/id").ok_or("id")? =
                    Value::String(String::from("z"));
            }
            "priced" => {
                *command.pointer_mut("/fleet_rows/2/id").ok_or("id")? =
                    Value::String(String::from("position-002"));
                *command
                    .pointer_mut("/fleet_rows/4/delta_24h_raw")
                    .ok_or("delta")? = Value::from(-12_000_000);
            }
            _ => {}
        }
        let out = handle
            .dispatch_json(command.to_string())
            .map_err(|err| err.to_string())?;
        let poll = |since, cursor| {
            handle
                .dirty_slices_if_changed_json(since, cursor)
                .map_err(|err| err.to_string())?
                .ok_or_else(|| String::from("missing update"))
        };
        let raw = poll(prev, cursor.to_string())?;
        let full = handle
            .dirty_slices_payload_json(out.dirty_mask)
            .map_err(|err| err.to_string())?;
        if poll(prev, revs)? != full
            || (*first_rev != prev && poll(*first_rev, first_cursor.clone())? != full)
        {
            return Err(format!(
                "{change}: full and stale polls must return canonical data"
            ));
        }
        if matches!(change, "initial" | "health") {
            let compact = parse(&raw)?;
            let canonical = parse(&full)?;
            let fleet = compact.pointer("/slices/fleet").ok_or("fleet")?;
            if fleet.get("fleet_source_v1") != Some(&Value::from(80))
                || fleet.get("rows").is_some()
                || compact.pointer("/slices/fleet/ice_realizable")
                    != canonical.pointer("/slices/fleet/rows/0/ice_realizable")
                || canonical.pointer("/slices/fleet/rows/1/health_factor_bps")
                    != command.pointer("/fleet_rows/1/health_factor_bps")
                || compact.pointer("/slices/review") != canonical.pointer("/slices/review")
                || compact.pointer("/slices/shell") != canonical.pointer("/slices/shell")
            {
                return Err(format!("{change}: wrong source projection"));
            }
        } else if raw != full {
            return Err(format!("{change}: expected canonical payload"));
        }
    }
    Ok(())
}
