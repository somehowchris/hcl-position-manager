//! Comprehensive integration test suite for `hpm-app-core` (`ADR-031`, `SPEC-17` `NAT-001`..`NAT-010`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::Instant;

use hpm_app_core::fixtures::{
    DEMO_BASE_BLOCK_HASH, DEMO_CLEAN_APPROVAL_DIGEST, DEMO_CLEAN_EXECUTION_ID, DEMO_CLEAN_PLAN_ID,
    DEMO_HOLDER_ADDRESS, DEMO_SAFE_TX_HASH, DEMO_SUBMITTER_ADDRESS, SAMPLE_HCL_STRATEGY,
    demo_unsigned_execution,
};
use hpm_app_core::{
    ALL_TEST_ENV_VARS, AccountNonceObservation, AmountFormatSpec, AppCommand, AppCore, AppEffect,
    BridgeSagaRecord, BridgeSagaState, CORRELATION_COALESCE_WINDOW_MS, CapabilityOperation,
    ConnectivityState, ContrastMode, CriticalShieldOptIn, CvdMode, DE_CH_GROUP_SEP,
    DEFAULT_FROZEN_CLOCK_MS, DemoScenario, DirtySlices, DynamicTypeSize, EXPIRED_SIGN_LABEL,
    ExternalSignerTransport, FleetSortBy, FocusPolicy, HazardItem, HclDiagSeverity,
    HistoryPointInput, HistoryQueryResultPayload, InitiateHandoffParams, JournalError, LinkError,
    LinkPeerHandshakeParams, LinkSharedKey, LiveFleetRowInput, LiveSnapshotPayload, Locale,
    MAX_GATE_PIN_AGE_SECS, MotionMode, NonceObservation, NotificationCandidate,
    NotificationDecision, NotificationRateLimiter, NotificationTier, NotifyError,
    ObservedOnChainTx, OperatingMode, PairingSession, PairingSessionState, PairingStartParams,
    PanelVisibility, PauseCapabilityKey, PauseCapabilityScope, PolicyPauseCapability,
    PolicyPauseVerifier, PrivacyMode, PushTopicKind, QuietHoursState, REDACTED_MASK,
    ROLLING_HOUR_MS, ReconciliationOutcome, Route, SafeExecutionLog, SagaError, SentinelSeverity,
    SignDisplay, SignGateInput, SignGateState, SigningHandoffPayload, SigningIntentJournal,
    SigningIntentRecord, SigningIntentStatus, SimulationCertificateMeta, SimulationResultPayload,
    SimulationStatus, StatusTone, TestHarnessConfig, ThemeMode, TimeSensitiveBreakFocus,
    TruncateMode, TtlBand, UNICODE_MINUS, VerdictKind, WATCH_SNAPSHOT_MAX_BYTES, WalletFeedback,
    WatchActionIntent, WatchAlertSummary, WatchError, WatchSnapshotV1, Wave1Approval,
    Wave1ResimReceipt, ZeroPiiPushEnvelope, abbreviate_hex_id, align_tabular_right,
    analyze_hcl_offline, block_keyword_completions, build_a11y_id, contains_currency_amount,
    contains_evm_address, derive_visual_sas, evaluate_sign_gate, format_amount_i128, format_bps,
    format_grouped_u128, format_health_factor_bps, format_ttl_clock, is_valid_a11y_id,
    open_envelope, parse_unit_interval_to_bps, seal_envelope, short_approval_digest_tail,
    validate_zero_pii_envelope, validate_zero_pii_json, verify_envelope_and_digest,
};
use hpm_domain::DiagCode;

fn sample_cert(now_ms: u64, ttl_ms: u64, pin_age_ms: u64) -> SimulationCertificateMeta {
    SimulationCertificateMeta {
        execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
        approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
        expires_at_unix_ms: now_ms.saturating_add(ttl_ms),
        chain_id: 8453,
        block_number: 54_218_400,
        block_hash: String::from(DEMO_BASE_BLOCK_HASH),
        block_observed_at_unix_ms: now_ms.saturating_sub(pin_age_ms),
        guard_verified: true,
        source_blake3_hex: None,
        unsigned_execution: Some(demo_unsigned_execution()),
    }
}

fn sample_intent(intent_id: &str, nonce: u64, now_ms: u64) -> SigningIntentRecord {
    SigningIntentRecord {
        intent_id: String::from(intent_id),
        run_id: String::from("0x60c9c623bacaa55c6a5e0056cdeddfbd423462f1cdd800d70ab83616d374f09e"),
        execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
        approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
        approval_digest_short: String::from("bc8299"),
        chain_id: 8453,
        holder: String::from(DEMO_HOLDER_ADDRESS),
        submitter: String::from(DEMO_SUBMITTER_ADDRESS),
        nonce,
        safe_tx_hash: None,
        expected_calldata_keccak: String::from(
            "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        ),
        max_fee_ceiling_wei: String::from("2000000000000000"),
        gas_ceiling: 350_000,
        transport: ExternalSignerTransport::WalletConnectV2,
        wallet_name: String::from("Rabby"),
        exported_at_block: 54_218_400,
        created_at_unix_ms: now_ms,
        updated_at_unix_ms: now_ms,
        expires_at_unix_ms: now_ms.saturating_add(120_000),
        status: SigningIntentStatus::Prepared,
        observed_tx_hash: None,
        last_note: None,
    }
}

fn fresh_saga(now_ms: u64) -> BridgeSagaRecord {
    BridgeSagaRecord {
        saga_id: String::from("saga_test_01"),
        saga_id_short: String::from("test01"),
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
        src_tx_hash: String::from(
            "0x1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
        ),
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
        started_at_unix_ms: now_ms,
        updated_at_unix_ms: now_ms,
        status_note: String::from("Wave 0 submitted on Ethereum."),
        op_stack_phase: None,
        op_stack_proven_at_unix_ms: None,
        op_stack_initiate_tx_hash: None,
        op_stack_prove_tx_hash: None,
        op_stack_finalize_tx_hash: None,
    }
}

// ============================================================================
// 1. Exact 6-State Fail-Closed SignGateState & Saffron/Garnet Boundaries
// ============================================================================

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive 6-state SignGateState and TTL boundary matrix"
)]
fn sign_gate_covers_all_six_states_and_exact_ttl_boundaries() {
    let now = DEFAULT_FROZEN_CLOCK_MS;

    // Ready — Nominal strictly above 20s (`20_001 ms` -> 21s ceil, Nominal).
    let cert_nominal = sample_cert(now, 20_001, 4_000);
    let gate_nom = evaluate_sign_gate(&SignGateInput {
        now_unix_ms: now,
        operating_mode: OperatingMode::Live,
        connectivity: ConnectivityState::Online,
        simulation_status: SimulationStatus::Certified,
        certificate: Some(&cert_nominal),
        hazards: &[],
        max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
        current_source_blake3_hex: None,
    });
    assert!(gate_nom.is_ready(), "20.001s remaining should be Ready");
    assert_eq!(gate_nom.ttl_band(), Some(TtlBand::Nominal));
    assert_eq!(gate_nom.tone(), StatusTone::Lagoon);

    // Ready — Saffron Caution strictly at `<= 20s` (`20_000 ms` and `1 ms`).
    for rem_ms in [20_000u64, 18_000, 1_000, 1] {
        let cert_caution = sample_cert(now, rem_ms, 4_000);
        let gate_c = evaluate_sign_gate(&SignGateInput {
            now_unix_ms: now,
            operating_mode: OperatingMode::Live,
            connectivity: ConnectivityState::Online,
            simulation_status: SimulationStatus::Certified,
            certificate: Some(&cert_caution),
            hazards: &[],
            max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
            current_source_blake3_hex: None,
        });
        assert!(gate_c.is_ready(), "rem_ms={rem_ms} should still be Ready");
        assert_eq!(
            gate_c.ttl_band(),
            Some(TtlBand::Caution),
            "rem_ms={rem_ms} must enter Saffron Caution band"
        );
        assert_eq!(gate_c.tone(), StatusTone::Saffron);
    }

    // Expired — Garnet strictly at `0s` with mandated copy `"Expired — Do not sign"`.
    let cert_exp = sample_cert(now, 0, 4_000);
    let gate_exp = evaluate_sign_gate(&SignGateInput {
        now_unix_ms: now,
        operating_mode: OperatingMode::Live,
        connectivity: ConnectivityState::Online,
        simulation_status: SimulationStatus::Certified,
        certificate: Some(&cert_exp),
        hazards: &[],
        max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
        current_source_blake3_hex: None,
    });
    assert!(!gate_exp.is_ready());
    assert_eq!(gate_exp.tone(), StatusTone::Garnet);
    assert_eq!(gate_exp.primary_label(), EXPIRED_SIGN_LABEL);
    assert!(matches!(
        gate_exp,
        SignGateState::Expired { ref label, .. } if label == "Expired \u{2014} Do not sign"
    ));

    // StaleBlockPin — pin age 121s > 120s.
    let cert_stale = sample_cert(now, 60_000, 121_000);
    let gate_stale = evaluate_sign_gate(&SignGateInput {
        now_unix_ms: now,
        operating_mode: OperatingMode::Live,
        connectivity: ConnectivityState::Online,
        simulation_status: SimulationStatus::Certified,
        certificate: Some(&cert_stale),
        hazards: &[],
        max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
        current_source_blake3_hex: None,
    });
    assert!(matches!(
        gate_stale,
        SignGateState::StaleBlockPin {
            pin_age_secs: 121,
            max_age_secs: 120,
            ..
        }
    ));

    // Offline503 also locks fail-closed to StaleBlockPin with explicit recovery hint.
    let gate_offline = evaluate_sign_gate(&SignGateInput {
        now_unix_ms: now,
        operating_mode: OperatingMode::Live,
        connectivity: ConnectivityState::Offline503,
        simulation_status: SimulationStatus::Certified,
        certificate: Some(&cert_nominal),
        hazards: &[],
        max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
        current_source_blake3_hex: None,
    });
    assert!(!gate_offline.is_ready());
    assert!(
        gate_offline
            .recovery_hint()
            .is_some_and(|h| h.contains("Backend offline")),
        "offline hint should mention backend offline"
    );

    // MissingCertificate.
    let gate_missing = evaluate_sign_gate(&SignGateInput {
        now_unix_ms: now,
        operating_mode: OperatingMode::Live,
        connectivity: ConnectivityState::Online,
        simulation_status: SimulationStatus::Idle,
        certificate: None,
        hazards: &[],
        max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
        current_source_blake3_hex: None,
    });
    assert!(matches!(
        gate_missing,
        SignGateState::MissingCertificate { .. }
    ));

    // SimulationPending.
    let gate_pending = evaluate_sign_gate(&SignGateInput {
        now_unix_ms: now,
        operating_mode: OperatingMode::Live,
        connectivity: ConnectivityState::Online,
        simulation_status: SimulationStatus::Pending,
        certificate: Some(&cert_nominal),
        hazards: &[],
        max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
        current_source_blake3_hex: None,
    });
    assert!(matches!(
        gate_pending,
        SignGateState::SimulationPending { .. }
    ));

    // BlockedByHazard dominates even a fresh Ready certificate and Pending simulation!
    let hazard = HazardItem {
        diag_code: String::from("E5010"),
        title: String::from("Unwind drain 312 bps"),
        detail: String::from("Exceeds mandate ceiling"),
        blocks_approval: true,
    };
    let gate_hazard = evaluate_sign_gate(&SignGateInput {
        now_unix_ms: now,
        operating_mode: OperatingMode::Live,
        connectivity: ConnectivityState::Online,
        simulation_status: SimulationStatus::Certified,
        certificate: Some(&cert_nominal),
        hazards: &[hazard],
        max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
        current_source_blake3_hex: None,
    });
    assert!(!gate_hazard.is_ready());
    assert_eq!(gate_hazard.tone(), StatusTone::Garnet);
    assert!(matches!(
        gate_hazard,
        SignGateState::BlockedByHazard { ref diag_codes, .. } if diag_codes.first().map(String::as_str) == Some("E5010")
    ));
}

// ============================================================================
// 2. Pure Zero-Float Monetary Formatter
// ============================================================================

#[test]
fn formatter_enforces_unicode_minus_locale_grouping_bps_and_redaction() {
    let pos_us = format_amount_i128(
        42_630_509_999,
        AmountFormatSpec::usdc(
            Locale::EnUs,
            SignDisplay::ExplicitPlus,
            PrivacyMode::Visible,
        ),
    );
    assert_eq!(pos_us.display, "+42,630.50 USDC");

    let pos_ch = format_amount_i128(
        1_428_910_400_000,
        AmountFormatSpec::usdc(Locale::DeCh, SignDisplay::Standard, PrivacyMode::Visible),
    );
    assert_eq!(
        pos_ch.display,
        format!("1{DE_CH_GROUP_SEP}428{DE_CH_GROUP_SEP}910.40 USDC")
    );

    let neg_ch = format_amount_i128(
        -185_255_000,
        AmountFormatSpec {
            raw_decimals: 6,
            display_decimals: 2,
            locale: Locale::DeCh,
            sign: SignDisplay::ExplicitPlus,
            privacy: PrivacyMode::Visible,
            rounding: TruncateMode::HalfAwayFromZero,
            unit: "USDC",
        },
    );
    assert_eq!(neg_ch.display, format!("{UNICODE_MINUS}185.26 USDC"));
    assert!(
        !neg_ch.display.contains('-'),
        "must never emit ASCII hyphen-minus for negative monetary amounts"
    );

    let redacted = format_amount_i128(
        42_630_500_000,
        AmountFormatSpec::usdc(Locale::EnUs, SignDisplay::Standard, PrivacyMode::Redacted),
    );
    assert_eq!(redacted.display, format!("{REDACTED_MASK} USDC"));

    assert_eq!(
        format_bps(
            -1_420,
            Locale::DeCh,
            SignDisplay::ExplicitPlus,
            PrivacyMode::Visible
        ),
        format!("{UNICODE_MINUS}1{DE_CH_GROUP_SEP}420 bps")
    );
    assert_eq!(
        format_bps(
            41,
            Locale::EnUs,
            SignDisplay::ExplicitPlus,
            PrivacyMode::Visible
        ),
        "+41 bps"
    );
    assert_eq!(format_grouped_u128(54_218_400, Locale::EnUs), "54,218,400");
    assert_eq!(
        format_grouped_u128(54_218_400, Locale::DeCh),
        format!("54{DE_CH_GROUP_SEP}218{DE_CH_GROUP_SEP}400")
    );
    assert_eq!(format_health_factor_bps(21_400, Locale::EnUs), "2.14");
    assert_eq!(format_ttl_clock(125), "02:05");
    assert_eq!(format_ttl_clock(3_661), "01:01:01");
    assert_eq!(align_tabular_right("42.10", 8), "   42.10");
    assert_eq!(
        short_approval_digest_tail(DEMO_CLEAN_APPROVAL_DIGEST).as_deref(),
        Some("bc8299")
    );
    assert_eq!(short_approval_digest_tail("0xzz"), None);
    assert_eq!(abbreviate_hex_id(DEMO_HOLDER_ADDRESS), "0x1111\u{2026}1111");
}

// ============================================================================
// 3. Offline HCL Language Intelligence (< 5 ms target)
// ============================================================================

#[test]
fn intel_parses_sample_hcl_extracts_symbols_diagnostics_and_runs_fast() {
    let clean = analyze_hcl_offline("positions/rebalance.hcl", SAMPLE_HCL_STRATEGY, 1, 0);
    assert!(
        clean.ok,
        "demo HCL strategy must compile cleanly offline; got diagnostics: {:?}",
        clean.diagnostics
    );
    assert_eq!(clean.error_count, 0);
    assert!(clean.symbols.len() >= 5, "expected >= 5 top-level blocks");
    assert_eq!(clean.flow_summary.mode, "solved");
    assert_eq!(clean.flow_summary.position_count, 1);
    assert!(clean.flow_summary.program_id.is_some());

    let keywords = block_keyword_completions();
    assert!(
        keywords.iter().any(|k| k.label == "workspace"),
        "block completions must include `workspace`"
    );

    // Syntax error recovery produces structured line/col diagnostic without panicking.
    let broken = "workspace \"bad\" {\n  schema_version = \"1.0.0\"\n  unclosed = {\n";
    let err_res = analyze_hcl_offline("broken.hcl", broken, 2, 10);
    assert!(!err_res.ok);
    assert!(err_res.error_count >= 1);
    assert!(
        err_res
            .diagnostics
            .iter()
            .any(|d| d.severity == HclDiagSeverity::Error && d.line >= 1 && !d.code.is_empty())
    );

    // Latency check: 20 warm offline analyses averaged — comfortably under 5 ms!
    let mut cache = hpm_app_core::HclIntelCache::new();
    let _warm = cache.analyze("positions/rebalance.hcl", SAMPLE_HCL_STRATEGY, 1, 0);
    let iterations = 20u32;
    let start = Instant::now();
    for i in 0..iterations {
        let out = cache.analyze(
            "positions/rebalance.hcl",
            SAMPLE_HCL_STRATEGY,
            u64::from(i),
            24,
        );
        assert!(out.ok);
    }
    let avg_micros = start.elapsed().as_micros() / u128::from(iterations);
    assert!(
        avg_micros < 5_000,
        "average offline HCL analysis took {avg_micros} us (budget < 5000 us)"
    );
}

// ============================================================================
// 4. Durable `redb` SigningIntentJournal (`NAT-004` Zero Double-Broadcast)
// ============================================================================

#[test]
fn signing_journal_survives_crash_and_blocks_double_broadcast() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("signing_journal.redb");
    let now = DEFAULT_FROZEN_CLOCK_MS;

    // 1. Write-ahead commit BEFORE external wallet switch, then simulate crash (`drop`).
    {
        let journal = SigningIntentJournal::open(&db_path).expect("open journal");
        let rec = sample_intent("intent_eoa_84", 84, now);
        journal.record_prepared(rec).expect("record prepared");
        journal
            .record_handoff("intent_eoa_84", now + 1_000)
            .expect("record handoff");

        // Second intent at the same `(chain_id, submitter, nonce=84)` MUST fail closed!
        let dup_nonce = sample_intent("intent_eoa_84_retry", 84, now + 2_000);
        let err = journal
            .record_prepared(dup_nonce)
            .expect_err("duplicate active nonce must be blocked");
        assert!(matches!(err, JournalError::DoubleBroadcastBlocked { .. }));
    }

    // 2. Cold restart after simulated OS kill / Jetsam: intent MUST survive!
    let journal = SigningIntentJournal::open(&db_path).expect("reopen journal");
    let pending = journal.list_pending_intents().expect("list pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending.first().map(|r| r.status),
        Some(SigningIntentStatus::HandedOffToExternalWallet)
    );

    // 3. Pending nonce already advanced (`85 > 84`) with unresolved tx -> stays ReconcilingOnChain.
    let (rec_ambig, out_ambig) = journal
        .reconcile_nonce_observation(
            "intent_eoa_84",
            &NonceObservation {
                now_unix_ms: now + 5_000,
                account: AccountNonceObservation::Eoa {
                    pending_nonce: 85,
                    tx_at_leased_nonce: None,
                },
                wallet_feedback: WalletFeedback::None,
            },
        )
        .expect("reconcile");
    assert_eq!(rec_ambig.status, SigningIntentStatus::ReconcilingOnChain);
    assert!(!out_ambig.allows_retry());
    assert!(journal.assert_safe_to_retry("intent_eoa_84").is_err());

    // 4. Explicit wallet rejection (WC 4001) STILL blocks retry until nonce reconciled unused!
    journal
        .record_wallet_rejected("intent_eoa_84", now + 6_000, "WC 4001 gas spike")
        .expect("record rejection");
    assert!(journal.assert_safe_to_retry("intent_eoa_84").is_err());

    // 5. Reconcile confirms `pending_nonce == 84` and no tx -> AbandonedSafeToRetry!
    let (rec_safe, out_safe) = journal
        .reconcile_nonce_observation(
            "intent_eoa_84",
            &NonceObservation {
                now_unix_ms: now + 7_000,
                account: AccountNonceObservation::Eoa {
                    pending_nonce: 84,
                    tx_at_leased_nonce: None,
                },
                wallet_feedback: WalletFeedback::Rejected {
                    code: 4001,
                    reason: String::from("User rejected"),
                },
            },
        )
        .expect("reconcile safe");
    assert_eq!(rec_safe.status, SigningIntentStatus::AbandonedSafeToRetry);
    assert!(out_safe.allows_retry());
    assert!(journal.assert_safe_to_retry("intent_eoa_84").is_ok());

    // 6. Now a clean retry at nonce #84 is permitted; simulate direct wallet broadcast + kill!
    let retry = sample_intent("intent_eoa_84_v2", 84, now + 8_000);
    journal
        .record_prepared(retry)
        .expect("retry now allowed after verified unused nonce");
    journal
        .record_handoff("intent_eoa_84_v2", now + 9_000)
        .expect("handoff v2");

    let (rec_attached, out_attached) = journal
        .reconcile_nonce_observation(
            "intent_eoa_84_v2",
            &NonceObservation {
                now_unix_ms: now + 15_000,
                account: AccountNonceObservation::Eoa {
                    pending_nonce: 85,
                    tx_at_leased_nonce: Some(ObservedOnChainTx {
                        tx_hash: String::from("0x7c4e0000000000000000000000000000000039b4"),
                        calldata_keccak: String::from(
                            "0xDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF",
                        ),
                    }),
                },
                wallet_feedback: WalletFeedback::None,
            },
        )
        .expect("attach existing broadcast");
    assert_eq!(rec_attached.status, SigningIntentStatus::BroadcastConfirmed);
    assert!(matches!(
        out_attached,
        ReconciliationOutcome::AttachedExistingBroadcast { .. }
    ));
    // Re-exporting nonce #84 after confirmed broadcast MUST stay permanently blocked!
    let third = sample_intent("intent_eoa_84_v3", 84, now + 16_000);
    assert!(matches!(
        journal.record_prepared(third),
        Err(JournalError::DoubleBroadcastBlocked { .. })
    ));
}

#[test]
fn signing_journal_reconciles_safe_execution_logs_fail_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let journal = SigningIntentJournal::open(dir.path().join("safe.redb")).expect("open");
    let now = DEFAULT_FROZEN_CLOCK_MS;
    let mut rec = sample_intent("intent_safe_12", 12, now);
    rec.safe_tx_hash = Some(String::from("0x1234abcd"));
    journal.record_prepared(rec).expect("prepared");
    journal
        .record_handoff("intent_safe_12", now + 500)
        .expect("handoff");

    // Unverified Safe log blocks retry.
    let (r1, o1) = journal
        .reconcile_nonce_observation(
            "intent_safe_12",
            &NonceObservation {
                now_unix_ms: now + 2_000,
                account: AccountNonceObservation::Safe {
                    safe_nonce: 12,
                    execution_log: SafeExecutionLog::Unverified,
                },
                wallet_feedback: WalletFeedback::Abandoned,
            },
        )
        .expect("reconcile");
    assert_eq!(r1.status, SigningIntentStatus::ReconcilingOnChain);
    assert!(!o1.allows_retry());

    // ExecutionSuccess attaches with zero double-broadcast.
    let (r2, _) = journal
        .reconcile_nonce_observation(
            "intent_safe_12",
            &NonceObservation {
                now_unix_ms: now + 4_000,
                account: AccountNonceObservation::Safe {
                    safe_nonce: 13,
                    execution_log: SafeExecutionLog::ExecutionSuccess {
                        tx_hash: String::from("0x9999aaaa"),
                    },
                },
                wallet_feedback: WalletFeedback::None,
            },
        )
        .expect("reconcile success");
    assert_eq!(r2.status, SigningIntentStatus::BroadcastConfirmed);
    assert_eq!(r2.observed_tx_hash.as_deref(), Some("0x9999aaaa"));
}

// ============================================================================
// 5. Cross-Chain Bridge Saga (`NAT-006`) + Reorg Rollback + Wave-1 Re-Sim Guard
// ============================================================================

#[test]
fn bridge_saga_handles_reorg_rollback_and_refuses_unresimulated_wave1() {
    let now = DEFAULT_FROZEN_CLOCK_MS;
    let mut saga = fresh_saga(now);

    saga.confirm_source(21_402_880, now + 12_000)
        .expect("confirm source");
    assert_eq!(saga.state, BridgeSagaState::SourceConfirmed);

    // Observe unfinalized fill at orphaned block hash `0xbad...`.
    saga.observe_dest_unfinalized(54_218_390, "0xbad1", 49_972_000_000, 3, now + 20_000)
        .expect("observe dest");
    assert_eq!(saga.state, BridgeSagaState::DestObservedUnfinalized);

    // Insufficient confirmations refused fail-closed.
    assert!(matches!(
        saga.settle_and_reserve("0xbad1", 49_972_000_000, 5, now + 22_000),
        Err(SagaError::InsufficientConfirmations {
            current: 5,
            required: 6
        })
    ));

    // Explicit destination reorg rollback: `DestObservedUnfinalized -> SourceConfirmed`.
    saga.rollback_dest_reorg("2-block L2 reorg", now + 25_000)
        .expect("reorg rollback");
    assert_eq!(saga.state, BridgeSagaState::SourceConfirmed);
    assert_eq!(saga.reorg_rollback_count, 1);
    assert!(saga.dst_block_hash.is_none());
    assert!(saga.actual_delivered_amount_raw.is_none());

    // Canonical replacement fill arrives with slightly lower delivered amount (`49_965_000_000`).
    saga.observe_dest_unfinalized(54_218_393, "0xgood2", 49_965_000_000, 6, now + 35_000)
        .expect("canonical fill");
    saga.settle_and_reserve("0xgood2", 49_965_000_000, 6, now + 36_000)
        .expect("settle reserved");
    assert_eq!(saga.state, BridgeSagaState::SettledReserved);

    saga.require_wave1_resim(now + 37_000)
        .expect("require resim");
    assert_eq!(saga.state, BridgeSagaState::Wave1ResimRequired);

    // Wave 1 approval MUST fail closed without a fresh re-sim!
    assert_eq!(
        saga.approve_wave1(&Wave1Approval {
            approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
            now_unix_ms: now + 38_000,
        }),
        Err(SagaError::Wave1ResimulationRequired)
    );

    // Wave 1 re-sim using stale expected amount (`50_000_000_000`) MUST fail closed!
    let stale_resim = Wave1ResimReceipt {
        dst_block_number: 54_218_393,
        dst_block_hash: String::from("0xgood2"),
        simulated_input_amount_raw: 50_000_000_000,
        execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
        approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
        market_drift_bps: 4,
        expires_at_unix_ms: now + 180_000,
    };
    assert!(matches!(
        saga.record_wave1_resim(stale_resim, now + 39_000),
        Err(SagaError::DeliveredAmountMismatch {
            simulated_raw: 50_000_000_000,
            delivered_raw: 49_965_000_000
        })
    ));

    // Fresh re-sim sized strictly to `49_965_000_000` succeeds without auto-approving!
    let valid_resim = Wave1ResimReceipt {
        dst_block_number: 54_218_393,
        dst_block_hash: String::from("0xgood2"),
        simulated_input_amount_raw: 49_965_000_000,
        execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
        approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
        market_drift_bps: 2,
        expires_at_unix_ms: now + 180_000,
    };
    saga.record_wave1_resim(valid_resim, now + 40_000)
        .expect("record valid resim");
    assert_eq!(saga.state, BridgeSagaState::Wave1ResimRequired);

    // Wrong digest rejected; expired rejected; exact digest approved -> Completed!
    assert_eq!(
        saga.approve_wave1(&Wave1Approval {
            approval_digest: String::from("0x0000"),
            now_unix_ms: now + 41_000,
        }),
        Err(SagaError::ApprovalDigestMismatch)
    );
    assert_eq!(
        saga.approve_wave1(&Wave1Approval {
            approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
            now_unix_ms: now + 180_000,
        }),
        Err(SagaError::ApprovalExpired)
    );
    saga.approve_wave1(&Wave1Approval {
        approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
        now_unix_ms: now + 42_000,
    })
    .expect("approve wave 1");
    assert_eq!(saga.state, BridgeSagaState::Wave1Approved);

    saga.complete("0xwave1final", now + 50_000)
        .expect("complete");
    assert_eq!(saga.state, BridgeSagaState::Completed);
}

// ============================================================================
// 6. WatchSnapshotV1 16 KiB Cap & Disarm-Only PolicyPauseCapability (`NAT-007`)
// ============================================================================

#[test]
fn watch_snapshot_enforces_16kib_cap_and_binary_roundtrip() {
    let core = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
    let snap = core.project_watch_snapshot_v1();
    assert_eq!(snap.smart_stack_relevance(), 90); // demo has High sentinel alert

    let json_bytes = snap.encode_json_strict().expect("compact json");
    assert!(json_bytes.len() <= WATCH_SNAPSHOT_MAX_BYTES);

    let bin_bytes = snap.encode_binary().expect("compact binary");
    assert!(bin_bytes.len() <= WATCH_SNAPSHOT_MAX_BYTES);
    let decoded = WatchSnapshotV1::decode_binary(&bin_bytes).expect("decode binary");
    assert_eq!(decoded, snap);

    // Flip 1 byte in binary checksum -> rejected fail-closed!
    let mut tampered = bin_bytes;
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    assert!(matches!(
        WatchSnapshotV1::decode_binary(&tampered),
        Err(WatchError::FrameIntegrity(_))
    ));

    // Oversized snapshot (> 16,384 bytes) MUST fail strict encode, then fit after deterministic prune!
    let mut bloated = snap;
    for i in 0..80u32 {
        bloated.active_alerts.push(WatchAlertSummary {
            event_id: format!("evt_{i:04}"),
            chain_label: String::from("Base"),
            trigger_kind: "X".repeat(300),
            severity: 1,
            avoided_loss_bps: Some(10),
            acknowledged: false,
        });
    }
    assert!(matches!(
        bloated.encode_json_strict(),
        Err(WatchError::WatchSnapshotTooLarge {
            max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
            ..
        })
    ));
    let pruned_bytes = bloated.encode_json_pruned().expect("pruned fits 16 KiB");
    assert!(pruned_bytes.len() <= WATCH_SNAPSHOT_MAX_BYTES);
}

#[test]
fn policy_pause_capability_is_strictly_disarm_only_and_revocable() {
    let now = DEFAULT_FROZEN_CLOCK_MS;
    let key_bytes = [0x42u8; 32];
    let mint_key = PauseCapabilityKey::from_bytes(key_bytes);
    let cap = mint_key
        .mint_pause_capability("cap_001", "base_clmm_shield", 1, 14_400, now + 600_000)
        .expect("mint capability");
    assert_eq!(cap.scope, PauseCapabilityScope::DisarmPauseOnly);

    let mut verifier = PolicyPauseVerifier::new(PauseCapabilityKey::from_bytes(key_bytes));

    // Valid pause passes.
    assert!(
        verifier
            .verify(
                &cap,
                CapabilityOperation::PausePolicy,
                "base_clmm_shield",
                3_600,
                now + 1_000
            )
            .is_ok()
    );

    // Structurally forbidden non-pause operations MUST ALWAYS fail closed!
    for forbidden in [
        CapabilityOperation::ResumePolicy,
        CapabilityOperation::AuthorizeTransactionExecution,
        CapabilityOperation::ModifyRiskMandate,
    ] {
        assert_eq!(
            verifier.verify(&cap, forbidden, "base_clmm_shield", 3_600, now + 1_000),
            Err(WatchError::OperationForbiddenByDisarmScope {
                operation: forbidden
            })
        );
    }

    // Wrong policy, excess TTL, tampered MAC, and revocation all fail closed.
    assert!(
        verifier
            .verify(
                &cap,
                CapabilityOperation::PausePolicy,
                "other_policy",
                3_600,
                now + 1_000
            )
            .is_err()
    );
    assert!(matches!(
        verifier.verify(
            &cap,
            CapabilityOperation::PausePolicy,
            "base_clmm_shield",
            28_800,
            now + 1_000
        ),
        Err(WatchError::InvalidPauseDuration { .. })
    ));

    let mut bad_mac = cap.clone();
    bad_mac.mac_tag_hex = "00".repeat(32);
    assert!(
        verifier
            .verify(
                &bad_mac,
                CapabilityOperation::PausePolicy,
                "base_clmm_shield",
                3_600,
                now + 1_000
            )
            .is_err()
    );

    verifier.revoke("cap_001");
    assert!(matches!(
        verifier.verify(
            &cap,
            CapabilityOperation::PausePolicy,
            "base_clmm_shield",
            3_600,
            now + 1_000
        ),
        Err(WatchError::CapabilityRevoked { .. })
    ));

    // Deserializing any forged capability scope fails closed.
    let forged_json = r#"{"capability_id":"c","policy_id":"p","scope":"resume_or_sign","nonce":1,"max_pause_ttl_secs":3600,"expires_at_unix_ms":9999999999999,"mac_tag_hex":"00"}"#;
    assert!(serde_json::from_str::<PolicyPauseCapability>(forged_json).is_err());
}

// ============================================================================
// 7. Zero-PII Push Validator (`NAT-008`) & Rate Limiter (`NAT-010`)
// ============================================================================

#[test]
fn zero_pii_validator_rejects_cleartext_addresses_and_currency_amounts() {
    let valid = ZeroPiiPushEnvelope {
        notification_id: String::from("0193a8b2-0001-7000-8000-000000000001"),
        topic_kind: PushTopicKind::Saga,
        tier: NotificationTier::Active,
        collapse_id: String::from("hpm.saga.milestone"),
        ciphertext_b64: String::from("aGVsbG8tZW5jcnlwdGVkLWJ5dGVz"),
        title_generic: Some(String::from("Glacier update available")),
    };
    assert!(validate_zero_pii_envelope(&valid).is_ok());

    let raw_ok = serde_json::to_string(&valid).expect("serialize");
    assert!(validate_zero_pii_json(&raw_ok).is_ok());

    // Cleartext 0x 40-hex address leaked in title_generic -> rejected!
    let mut leaky_addr = valid.clone();
    leaky_addr.title_generic = Some(format!("Update for {DEMO_HOLDER_ADDRESS}"));
    assert!(matches!(
        validate_zero_pii_envelope(&leaky_addr),
        Err(NotifyError::CleartextAddressDetected { .. })
    ));
    assert!(contains_evm_address(DEMO_HOLDER_ADDRESS));
    assert!(!contains_evm_address("digest 0xbc8299"));

    // Cleartext currency amounts leaked -> rejected!
    for bad in [
        "Received $50,000",
        "Transfer 42,630.50 USDC",
        "Swapped 12.5 ETH",
        "CHF 1\u{2019}200 settled",
        "Sent 500usdc",
        "\u{20AC}100 fee",
    ] {
        assert!(
            contains_currency_amount(bad),
            "expected `{bad}` to be detected as cleartext amount"
        );
        let mut env = valid.clone();
        env.title_generic = Some(String::from(bad));
        assert!(matches!(
            validate_zero_pii_envelope(&env),
            Err(NotifyError::CleartextAmountDetected { .. })
        ));
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end 5-tier rate-limiter rolling-hour, 90s coalescing, and Focus matrix"
)]
fn notification_rate_limiter_enforces_hourly_cap_90s_coalescing_and_focus() {
    let mut limiter = NotificationRateLimiter::new();
    let t0 = DEFAULT_FROZEN_CLOCK_MS;
    let normal = FocusPolicy::default();

    // Tier-2 #1 delivers.
    let d1 = limiter.evaluate(
        &NotificationCandidate {
            tier: NotificationTier::Active,
            topic: PushTopicKind::Saga,
            collapse_id: String::from("saga.1"),
            now_unix_ms: t0,
        },
        normal,
    );
    assert!(matches!(
        d1,
        NotificationDecision::Deliver {
            effective_tier: NotificationTier::Active,
            bypasses_dnd: false,
            ..
        }
    ));

    // Same `collapse_id` inside 90s window coalesces (does NOT consume hourly quota!).
    let d_coal = limiter.evaluate(
        &NotificationCandidate {
            tier: NotificationTier::Active,
            topic: PushTopicKind::Saga,
            collapse_id: String::from("saga.1"),
            now_unix_ms: t0 + CORRELATION_COALESCE_WINDOW_MS - 1,
        },
        normal,
    );
    assert!(matches!(
        d_coal,
        NotificationDecision::Coalesced {
            merged_count: 2,
            ..
        }
    ));
    assert_eq!(limiter.tier2_count_in_window(t0 + 60_000), 1);

    // Tier-2 #2 delivers (distinct collapse_id).
    let d2 = limiter.evaluate(
        &NotificationCandidate {
            tier: NotificationTier::Active,
            topic: PushTopicKind::Saga,
            collapse_id: String::from("saga.2"),
            now_unix_ms: t0 + 120_000,
        },
        normal,
    );
    assert!(matches!(d2, NotificationDecision::Deliver { .. }));

    // Tier-2 #3 within rolling 3600s hour MUST coalesce into hourly summary!
    let d3 = limiter.evaluate(
        &NotificationCandidate {
            tier: NotificationTier::Active,
            topic: PushTopicKind::Saga,
            collapse_id: String::from("saga.3"),
            now_unix_ms: t0 + 240_000,
        },
        normal,
    );
    assert!(matches!(
        d3,
        NotificationDecision::Coalesced {
            ref collapse_id,
            merged_count: 3,
            ..
        } if collapse_id == "hpm.tier2.hourly-summary"
    ));

    // After rolling 3600s expires past `t0`, slot #1 frees up cleanly!
    let d4 = limiter.evaluate(
        &NotificationCandidate {
            tier: NotificationTier::Active,
            topic: PushTopicKind::Saga,
            collapse_id: String::from("saga.4"),
            now_unix_ms: t0 + ROLLING_HOUR_MS + 1,
        },
        normal,
    );
    assert!(matches!(d4, NotificationDecision::Deliver { .. }));

    // Quiet Hours / Focus defers Tier-2 AND non-opted-in Tier-4 Critical-Shield.
    let quiet_no_opt = FocusPolicy {
        quiet_hours: QuietHoursState::Active,
        critical_shield: CriticalShieldOptIn::Disabled,
        time_sensitive_breaks_focus: TimeSensitiveBreakFocus::Disabled,
    };
    let dq = limiter.evaluate(
        &NotificationCandidate {
            tier: NotificationTier::CriticalShield,
            topic: PushTopicKind::Sentinel,
            collapse_id: String::from("sent.crit.1"),
            now_unix_ms: t0 + ROLLING_HOUR_MS + 10_000,
        },
        quiet_no_opt,
    );
    assert!(matches!(
        dq,
        NotificationDecision::DeferredQuietHours { .. }
    ));

    // Explicitly opted-in Tier-4 Critical-Shield bypasses DND!
    let quiet_opt_in = FocusPolicy {
        quiet_hours: QuietHoursState::Active,
        critical_shield: CriticalShieldOptIn::Enabled,
        time_sensitive_breaks_focus: TimeSensitiveBreakFocus::Disabled,
    };
    let dc = limiter.evaluate(
        &NotificationCandidate {
            tier: NotificationTier::CriticalShield,
            topic: PushTopicKind::Sentinel,
            collapse_id: String::from("sent.crit.1"),
            now_unix_ms: t0 + ROLLING_HOUR_MS + 11_000,
        },
        quiet_opt_in,
    );
    assert!(matches!(
        dc,
        NotificationDecision::Deliver {
            effective_tier: NotificationTier::CriticalShield,
            bypasses_dnd: true,
            ..
        }
    ));
}

// ============================================================================
// 8. `HPM-LINK/1` Pairing, Visual SAS & 1-Byte Tamper `E8100` (`NAT-009`)
// ============================================================================

#[test]
fn hpm_link_pairing_sas_and_every_single_byte_tamper_fails_with_e8100() {
    let now = DEFAULT_FROZEN_CLOCK_MS;
    let init_pk = [0x11u8; 32];
    let resp_pk = [0x22u8; 32];
    let salt = [0x33u8; 16];

    let (mut session, qr) = PairingSession::start_initiator(PairingStartParams {
        session_id: String::from("link_01"),
        local_device_id: String::from("linux-desk-01"),
        local_label: String::from("Linux Workstation"),
        local_platform: String::from("linux"),
        initiator_pk: init_pk,
        sas_salt: salt,
        self_hosted_relay_url: None,
        now_unix_ms: now,
        ttl_ms: 300_000,
    });
    assert_eq!(qr.proto, "hpm-link/1");
    assert_eq!(qr.lan_mdns_service, "_hpm-link._tcp.local");
    assert_eq!(session.state, PairingSessionState::AwaitingPeerScan);

    let desktop_sas = session
        .accept_peer_handshake("pixel-10", "Pixel 10", "android", resp_pk, now + 5_000)
        .expect("accept peer");
    let phone_sas = derive_visual_sas(&init_pk, &resp_pk, &salt);
    assert_eq!(desktop_sas.len(), 6);
    assert_eq!(desktop_sas, phone_sas);

    session
        .confirm_sas(&phone_sas, now + 8_000)
        .expect("confirm sas");
    assert_eq!(session.state, PairingSessionState::Paired);

    // Replay sequence guard.
    assert_eq!(session.allocate_tx_seq().expect("tx1"), 1);
    assert_eq!(session.allocate_tx_seq().expect("tx2"), 2);
    assert!(session.record_rx_seq(1).is_ok());
    let replay_err = session.record_rx_seq(1).expect_err("replay rejected");
    assert_eq!(replay_err.diag_code(), DiagCode::E8100);

    // Seal & open authenticated envelope.
    let key = LinkSharedKey::from_bytes([0xABu8; 32]);
    let nonce = [0xCDu8; 24];
    let aad = b"session:link_01";
    let payload = SigningHandoffPayload {
        execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
        approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
        chain_id: 8453,
        nonce: 84,
        unsigned_payload_json: String::from(r#"{"type":"0x02","nonce":"0x54"}"#),
        expires_at_unix_ms: now + 120_000,
        sender_device_id: String::from("linux-desk-01"),
    };
    let sealed = seal_envelope(&key, nonce, 1, aad, &payload).expect("seal");

    // Verify full 64-hex digest and 6-hex anti-phishing tail both succeed.
    let v_full =
        verify_envelope_and_digest(&key, &sealed, aad, DEMO_CLEAN_APPROVAL_DIGEST).expect("full");
    assert_eq!(v_full.payload, payload);
    assert!(verify_envelope_and_digest(&key, &sealed, aad, "bc8299").is_ok());

    // Wrong digest or ambiguous length fails closed with E8100!
    let bad_digest = verify_envelope_and_digest(&key, &sealed, aad, "000000")
        .expect_err("wrong digest rejected");
    assert_eq!(bad_digest.diag_code(), DiagCode::E8100);
    let partial_digest = verify_envelope_and_digest(&key, &sealed, aad, "02bc8299")
        .expect_err("ambiguous length rejected");
    assert_eq!(partial_digest.diag_code(), DiagCode::E8100);

    // Sweep 1-byte flip across EVERY byte position of the wire envelope -> ALWAYS E8100!
    for idx in 0..sealed.len() {
        let mut mutated = sealed.clone();
        if let Some(byte) = mutated.get_mut(idx) {
            *byte ^= 0x80;
        }
        let err = open_envelope(&key, &mutated, aad).expect_err("1-byte tamper must fail closed");
        assert_eq!(
            err.diag_code(),
            DiagCode::E8100,
            "tamper at byte {idx} must report E8100"
        );
        assert_eq!(err, LinkError::IntegrityCheckFailed);
    }

    // Wrong AAD & wrong key also fail closed with E8100.
    assert_eq!(
        open_envelope(&key, &sealed, b"wrong-aad")
            .expect_err("bad aad")
            .diag_code(),
        DiagCode::E8100
    );
    let wrong_key = LinkSharedKey::from_bytes([0x01u8; 32]);
    assert_eq!(
        open_envelope(&wrong_key, &sealed, aad)
            .expect_err("bad key")
            .diag_code(),
        DiagCode::E8100
    );
}

// ============================================================================
// 9. Deterministic `HPM_TEST_*` Harness Hooks (All 9 Env Vars)
// ============================================================================

#[test]
fn test_harness_config_parses_all_nine_env_vars_and_a11y_grammar() {
    assert_eq!(ALL_TEST_ENV_VARS.len(), 9);
    let mut env_map = BTreeMap::new();
    env_map.insert("HPM_TEST_FROZEN_CLOCK_MS", "1795876200000");
    env_map.insert("HPM_TEST_DISABLE_MOTION", "1");
    env_map.insert("HPM_TEST_MOTION_PHASE", "0.375");
    env_map.insert("HPM_TEST_THEME", "dark");
    env_map.insert("HPM_TEST_CVD", "plus");
    env_map.insert("HPM_TEST_CONTRAST", "more");
    env_map.insert("HPM_TEST_DYNAMIC_TYPE", "AX3");
    env_map.insert("HPM_TEST_LOCALE", "de-CH");
    env_map.insert("HPM_TEST_FIXTURE_MODE", "1");

    let cfg = TestHarnessConfig::from_lookup(|k| env_map.get(k).map(|v| String::from(*v)));
    assert_eq!(cfg.frozen_clock_ms, Some(1_795_876_200_000));
    assert_eq!(cfg.motion, MotionMode::Disabled);
    assert!(cfg.is_motion_disabled());
    assert_eq!(cfg.motion_phase_bps, Some(3_750));
    assert_eq!(cfg.theme, Some(ThemeMode::Dark));
    assert_eq!(cfg.cvd, Some(CvdMode::Plus));
    assert_eq!(cfg.contrast, Some(ContrastMode::More));
    assert_eq!(cfg.dynamic_type, Some(DynamicTypeSize::Ax3));
    assert_eq!(cfg.locale, Some(Locale::DeCh));
    assert!(cfg.fixture_mode);

    assert_eq!(parse_unit_interval_to_bps("0.0"), Some(0));
    assert_eq!(parse_unit_interval_to_bps("1.0"), Some(10_000));
    assert_eq!(parse_unit_interval_to_bps("1.01"), None);
    assert_eq!(parse_unit_interval_to_bps("-0.2"), None);

    assert!(is_valid_a11y_id("hpm.review.export-cta"));
    assert!(is_valid_a11y_id("hpm.railmap.node.w0_across_bridge"));
    assert!(!is_valid_a11y_id("bad.review.btn"));
    assert!(!is_valid_a11y_id("hpm.unknown.btn"));
    assert_eq!(
        build_a11y_id("strata", "row", Some("pos_1")),
        "hpm.strata.row.pos_1"
    );
}

// ============================================================================
// 10. AppCore End-to-End Slice Isolation & Orchestration
// ============================================================================

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end AppCore slice isolation, Tier-3 handoff, scenario, Watch, and HPM-LINK/1 scenario"
)]
fn app_core_isolates_dirty_slices_and_orchestrates_handoff_and_scenarios() {
    let mut core = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
    let now = DEFAULT_FROZEN_CLOCK_MS;

    // Every single one of the 10 slices serializes cleanly via `slice_json`.
    for name in [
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
    ] {
        let json = core
            .slice_json(name)
            .expect("known slice")
            .expect("valid json");
        assert!(
            json.starts_with('{'),
            "slice {name} should serialize as object"
        );
    }
    assert!(core.slice_json("nonexistent").is_none());

    // HCL edit bumps ONLY `score_rev`!
    let prev_revs = core.snapshot().slice_revs;
    let edit_out = core.dispatch(AppCommand::EditHclBuffer {
        buffer: String::from(SAMPLE_HCL_STRATEGY),
        cursor_utf16: 12,
    });
    assert_eq!(edit_out.dirty.mask, DirtySlices::SCORE);
    assert_eq!(
        core.snapshot().slice_revs.score_rev,
        prev_revs.score_rev + 1
    );
    assert_eq!(core.snapshot().slice_revs.review_rev, prev_revs.review_rev);
    assert_eq!(core.snapshot().slice_revs.fleet_rev, prev_revs.fleet_rev);

    // Fleet filter bumps ONLY `fleet_rev`!
    let fleet_out = core.dispatch(AppCommand::UpdateFleetFilter {
        search_query: String::from("aerodrome"),
        chain_filter: Some(String::from("base")),
        sort_by: FleetSortBy::ExitGapDesc,
    });
    assert_eq!(fleet_out.dirty.mask, DirtySlices::FLEET);
    assert_eq!(core.snapshot().fleet.rows.len(), 1);

    // Navigation bumps ONLY `shell_rev`!
    let nav_out = core.dispatch(AppCommand::Navigate {
        route: Route::Score,
    });
    assert_eq!(nav_out.dirty.mask, DirtySlices::SHELL);
    assert_eq!(core.snapshot().shell.route, Route::Score);

    // Locale switch to `de-CH` + PrivacyMode toggle propagate `U+2019` and `••••`.
    let _ = core.dispatch(AppCommand::SetLocale {
        locale: Locale::DeCh,
    });
    assert!(
        core.snapshot()
            .review
            .ice_realizable
            .display
            .contains(DE_CH_GROUP_SEP)
    );
    let _ = core.dispatch(AppCommand::TogglePrivacyMode);
    assert!(
        core.snapshot()
            .review
            .ice_realizable
            .display
            .contains(REDACTED_MASK)
    );
    let watch_redacted = core.project_watch_snapshot_v1();
    assert!(watch_redacted.privacy_redacted);
    assert!(
        watch_redacted
            .net_realizable_display
            .contains(REDACTED_MASK)
    );
    let _ = core.dispatch(AppCommand::TogglePrivacyMode);

    // DemoLocked categorically refuses outbound signing handoff (`P0-01`)!
    let demo_refused = core.dispatch(AppCommand::InitiateSigningHandoff(Box::new(
        InitiateHandoffParams {
            transport: ExternalSignerTransport::WalletConnectV2,
            wallet_name: String::from("Safe Mobile"),
            nonce: 42,
            safe_tx_hash: Some(String::from(DEMO_SAFE_TX_HASH)),
            expected_calldata_keccak: String::from(DEMO_BASE_BLOCK_HASH),
            max_fee_ceiling_wei: String::from("1000000000000000"),
            gas_ceiling: 300_000,
        },
    )));
    assert_eq!(demo_refused.effects, Vec::<AppEffect>::new());
    assert!(core.snapshot().signing_handoff.active_intent.is_none());
    assert!(
        !core
            .snapshot()
            .review
            .export_authorization
            .can_launch_wallet
    );

    // Tier-3 live signing handoff uses strict two-phase write-ahead persistence (`P0-05`):
    // `InitiateSigningHandoff` emits ONLY `PersistSigningIntent`; `SigningIntentPersisted`
    // then unlocks `LaunchExternalWalletHandoff`!
    let mut live_core = AppCore::with_live_backend(
        TestHarnessConfig::default(),
        String::from("http://127.0.0.1:8080"),
    );
    let live_sim_seq = request_sim_seq(&mut live_core).expect("live sim seq");
    let _ = live_core.dispatch(AppCommand::SimulationCompleted(Box::new(
        SimulationResultPayload {
            request_seq: live_sim_seq,
            certificate: Some(sample_cert(now, 120_000, 4_000)),
            guard_checks: Vec::new(),
            hazards: Vec::new(),
            firn_mark_raw: 1_000_000,
            ice_realizable_raw: 999_000,
            joint_realizable_raw: None,
            gap_bps: 10,
            gas_cost_raw: 500,
            protocol_exit_fees_raw: 500,
            slippage_raw: 0,
            unexplained_leak_raw: 0,
        },
    )));
    let handoff_out = live_core.dispatch(AppCommand::InitiateSigningHandoff(Box::new(
        InitiateHandoffParams {
            transport: ExternalSignerTransport::WalletConnectV2,
            wallet_name: String::from("Safe Mobile"),
            nonce: 42,
            safe_tx_hash: Some(String::from(DEMO_SAFE_TX_HASH)),
            expected_calldata_keccak: String::from(DEMO_BASE_BLOCK_HASH),
            max_fee_ceiling_wei: String::from("1000000000000000"),
            gas_ceiling: 300_000,
        },
    )));
    assert!(handoff_out.dirty.contains(DirtySlices::SIGNING_HANDOFF));
    assert!(
        handoff_out
            .effects
            .iter()
            .any(|e| matches!(e, AppEffect::PersistSigningIntent(_))),
        "InitiateSigningHandoff must emit PersistSigningIntent"
    );
    assert!(
        !handoff_out
            .effects
            .iter()
            .any(|e| matches!(e, AppEffect::LaunchExternalWalletHandoff { .. })),
        "external wallet launch MUST NOT fire before durable journal commit (P0-05)"
    );
    let intent_id = live_core
        .snapshot()
        .signing_handoff
        .active_intent
        .as_ref()
        .expect("active intent")
        .intent_id
        .clone();
    let persist_ack = live_core.dispatch(AppCommand::SigningIntentPersisted {
        intent_id: intent_id.clone(),
    });
    assert!(
        persist_ack
            .effects
            .iter()
            .any(|e| matches!(e, AppEffect::LaunchExternalWalletHandoff { .. })),
        "SigningIntentPersisted must unlock LaunchExternalWalletHandoff"
    );

    // Ticking forward to T+102s (18s remaining) triggers Saffron TTL warning on BOTH Review & Handoff!
    let tick_saffron = live_core.dispatch(AppCommand::Tick {
        now_unix_ms: now + 102_000,
    });
    assert!(tick_saffron.dirty.contains(DirtySlices::REVIEW));
    assert_eq!(live_core.sign_gate().ttl_band(), Some(TtlBand::Caution));
    assert_eq!(
        live_core.snapshot().signing_handoff.tone,
        StatusTone::Saffron
    );

    // Ticking to T+120s (0s remaining) triggers Garnet expiry `"Expired — Do not sign"`.
    let _ = live_core.dispatch(AppCommand::Tick {
        now_unix_ms: now + 120_000,
    });
    assert_eq!(live_core.sign_gate().primary_label(), EXPIRED_SIGN_LABEL);
    assert_eq!(
        live_core.snapshot().signing_handoff.tone,
        StatusTone::Garnet
    );

    // Attempting to cancel unverified handoff MUST fail closed while unverified!
    let _ = live_core.dispatch(AppCommand::CancelSigningHandoff {
        intent_id: intent_id.clone(),
    });
    assert!(live_core.snapshot().signing_handoff.active_intent.is_some());

    // Reconcile Safe ExecutionSuccess -> BroadcastConfirmed -> now dismissing sheet succeeds.
    let _ = live_core.dispatch(AppCommand::ReconcileSigningIntent {
        intent_id: intent_id.clone(),
        observation: Box::new(NonceObservation {
            now_unix_ms: now + 121_000,
            account: AccountNonceObservation::Safe {
                safe_nonce: 43,
                execution_log: SafeExecutionLog::ExecutionSuccess {
                    tx_hash: String::from("0xfacefeed"),
                },
            },
            wallet_feedback: WalletFeedback::None,
        }),
    });
    assert_eq!(
        live_core.snapshot().signing_handoff.status,
        Some(SigningIntentStatus::BroadcastConfirmed)
    );
    let _ = live_core.dispatch(AppCommand::CancelSigningHandoff { intent_id });
    assert!(live_core.snapshot().signing_handoff.active_intent.is_none());

    // Load GarnetHazard demo scenario -> VerdictKind::HazardSlab & handoff refused fail-closed!
    let _ = core.dispatch(AppCommand::LoadDemoScenario {
        scenario: DemoScenario::GarnetHazard,
    });
    assert_eq!(core.snapshot().review.verdict, VerdictKind::HazardSlab);
    assert!(!core.sign_gate().is_ready());
    let blocked_out = core.dispatch(AppCommand::InitiateSigningHandoff(Box::new(
        InitiateHandoffParams {
            transport: ExternalSignerTransport::WalletConnectV2,
            wallet_name: String::from("Rabby"),
            nonce: 43,
            safe_tx_hash: None,
            expected_calldata_keccak: String::from("0x5678"),
            max_fee_ceiling_wei: String::from("1000000000000000"),
            gas_ceiling: 250_000,
        },
    )));
    assert_eq!(blocked_out.effects, Vec::<AppEffect>::new());
    assert!(core.snapshot().signing_handoff.active_intent.is_none());

    // Stale Tier-2 simulation response is dropped cleanly when superseded.
    let sim1 = core.dispatch(AppCommand::RequestSimulation);
    let seq1 = sim1
        .effects
        .iter()
        .find_map(|e| match e {
            AppEffect::SimulateStrategy { request_seq, .. } => Some(*request_seq),
            _ => None,
        })
        .expect("seq1");
    let sim2 = core.dispatch(AppCommand::RequestSimulation);
    assert!(
        sim2.effects
            .iter()
            .any(|e| matches!(e, AppEffect::CancelRequest { request_seq } if *request_seq == seq1))
    );
    let rev_before_stale = core.revision();
    let _ = core.dispatch(AppCommand::SimulationCompleted(Box::new(
        SimulationResultPayload {
            request_seq: seq1,
            certificate: Some(sample_cert(now + 121_000, 120_000, 1_000)),
            guard_checks: Vec::new(),
            hazards: Vec::new(),
            firn_mark_raw: 1_000_000,
            ice_realizable_raw: 999_000,
            joint_realizable_raw: None,
            gap_bps: 10,
            gas_cost_raw: 500,
            protocol_exit_fees_raw: 500,
            slippage_raw: 0,
            unexplained_leak_raw: 0,
        },
    )));
    assert_eq!(core.revision(), rev_before_stale);
    assert!(matches!(
        core.sign_gate(),
        SignGateState::SimulationPending { .. }
    ));

    // Sentinel acknowledge stops wrist haptics but NEVER clears unresolved risk (`P1-16`);
    // only verified resolution clears overall_severity to Nominal!
    let _ = core.dispatch(AppCommand::DispatchWatchAction(Box::new(
        WatchActionIntent::AcknowledgeSentinelEvent {
            event_id: String::from("sent_base_001"),
        },
    )));
    let _ = core.dispatch(AppCommand::SilenceSentinelAlert {
        event_id: String::from("sent_op_002"),
        duration_secs: 3_600,
    });
    assert_eq!(core.snapshot().sentinel.unresolved_count, 1);
    assert_eq!(
        core.snapshot().sentinel.overall_severity,
        SentinelSeverity::High
    );
    let _ = core.dispatch(AppCommand::ResolveSentinelAlert {
        event_id: String::from("sent_base_001"),
        resolution_tx_hash: Some(String::from(DEMO_CLEAN_EXECUTION_ID)),
        note: String::from("Emergency unwind confirmed on Base"),
    });
    assert_eq!(core.snapshot().sentinel.unresolved_count, 0);
    assert_eq!(
        core.snapshot().sentinel.overall_severity,
        SentinelSeverity::Nominal
    );

    // Command palette visibility & SSE resync fail-closed.
    let _ = core.dispatch(AppCommand::SetCommandPalette {
        visibility: PanelVisibility::Open,
    });
    assert_eq!(core.snapshot().shell.command_palette, PanelVisibility::Open);
    let resync = core.dispatch(AppCommand::SseStreamResyncRequired {
        reason: String::from("gap"),
    });
    assert_eq!(
        core.snapshot().shell.connectivity,
        ConnectivityState::Offline503
    );
    assert!(
        resync
            .effects
            .iter()
            .any(|e| matches!(e, AppEffect::ResyncSseStream { .. }))
    );

    // HPM-LINK/1 commands through AppCore.
    let link_out = core.dispatch(AppCommand::StartLinkPairing(Box::new(PairingStartParams {
        session_id: String::from("sess_9"),
        local_device_id: String::from("desk_9"),
        local_label: String::from("Workstation"),
        local_platform: String::from("linux"),
        initiator_pk: [0x09u8; 32],
        sas_salt: [0x08u8; 16],
        self_hosted_relay_url: None,
        now_unix_ms: now + 121_000,
        ttl_ms: 120_000,
    })));
    assert!(
        link_out
            .effects
            .iter()
            .any(|e| matches!(e, AppEffect::DisplayLinkPairingQr(_)))
    );
    let _ = core.dispatch(AppCommand::AcceptLinkPeerHandshake(Box::new(
        LinkPeerHandshakeParams {
            peer_device_id: String::from("ios_9"),
            peer_label: String::from("iPhone"),
            peer_platform: String::from("ios"),
            responder_pk: [0x07u8; 32],
        },
    )));
    let expected_sas = derive_visual_sas(&[0x09u8; 32], &[0x07u8; 32], &[0x08u8; 16]);
    let _ = core.dispatch(AppCommand::ConfirmLinkSas {
        sas_code: expected_sas,
    });
    assert_eq!(
        core.snapshot()
            .signing_handoff
            .link_session
            .as_ref()
            .map(|d| d.state),
        Some(PairingSessionState::Paired)
    );

    // Watch export fits strictly inside 16 KiB.
    let exported = core.export_watch_snapshot_v1().expect("export watch");
    assert!(exported.len() <= WATCH_SNAPSHOT_MAX_BYTES);
}

fn restore_for_expiry(intent: SigningIntentRecord) -> (AppCore, u64) {
    let mut core = AppCore::with_live_backend(
        TestHarnessConfig::default(),
        String::from("http://127.0.0.1:8080"),
    );
    let expiry = intent.expires_at_unix_ms;
    let restored = core.dispatch(AppCommand::RestorePendingIntents {
        intents: vec![intent],
    });
    assert!(
        restored.dirty.contains(DirtySlices::SIGNING_HANDOFF),
        "restore must publish the pending handoff"
    );
    assert!(
        matches!(
            restored.effects.as_slice(),
            [AppEffect::ReconcileNonceOnChain { .. }]
        ),
        "restore must reconcile the leased nonce"
    );
    (core, expiry)
}

#[track_caller]
fn tick_handoff(core: &mut AppCore, now_unix_ms: u64) -> hpm_app_core::DispatchOutput {
    let before = core.snapshot().signing_handoff.clone();
    let revs = core.snapshot().slice_revs;
    let out = core.dispatch(AppCommand::Tick { now_unix_ms });
    let after = core.snapshot();
    let changed = before != after.signing_handoff;
    assert_eq!(
        out.dirty.contains(DirtySlices::SIGNING_HANDOFF),
        changed,
        "handoff dirty bit disagrees with the snapshot at {now_unix_ms}"
    );
    assert_eq!(
        after.slice_revs.handoff_rev,
        revs.handoff_rev + u64::from(changed),
        "unexpected handoff revision at {now_unix_ms}"
    );
    assert!(
        out.dirty.contains(DirtySlices::SHELL),
        "missing shell update at {now_unix_ms}"
    );
    assert_eq!(
        after.slice_revs.shell_rev,
        revs.shell_rev + 1,
        "stalled shell clock at {now_unix_ms}"
    );
    out
}

#[test]
fn expired_handoff_ticks_still_advance_review_and_accept_clock_correction() {
    let (mut core, expiry) = restore_for_expiry(sample_intent("stale", 1, DEFAULT_FROZEN_CLOCK_MS));
    let _ = tick_handoff(&mut core, expiry - 1);
    assert_eq!(core.snapshot().signing_handoff.ttl_clock_display, "00:01");
    assert_eq!(core.snapshot().signing_handoff.tone, StatusTone::Saffron);

    // The review certificate expires one tick after the handoff.
    let seq = request_sim_seq(&mut core).expect("simulation");
    let mut sim = clean_sim_payload(seq, expiry - 1);
    sim.certificate = Some(sample_cert(expiry - 1, 2, 0));
    let _ = core.dispatch(AppCommand::SimulationCompleted(sim));
    let expired = tick_handoff(&mut core, expiry);
    assert!(matches!(
        expired.effects.as_slice(),
        [AppEffect::UpdateLiveActivity {
            kind, entity_id, status_label, tone: StatusTone::Garnet, ..
        }] if kind == "signing_handoff" && entity_id == "stale" && status_label == EXPIRED_SIGN_LABEL
    ));
    let snapshot = core.snapshot();
    let handoff = snapshot.signing_handoff.clone();
    assert_eq!(handoff.ttl_clock_display, "00:00");
    assert_eq!(handoff.tone, StatusTone::Garnet);
    assert_eq!(handoff.status_message, EXPIRED_SIGN_LABEL);
    assert_eq!(handoff.status, Some(SigningIntentStatus::Prepared));
    assert!(core.sign_gate().is_ready());
    assert!(!snapshot.review.export_authorization.can_launch_wallet);
    assert!(snapshot.review.export_authorization.can_display_qr);

    let next = tick_handoff(&mut core, expiry + 1);
    assert!(next.dirty.contains(DirtySlices::REVIEW));
    assert_eq!(next.effects, Vec::<AppEffect>::new());
    assert_eq!(core.snapshot().signing_handoff, handoff);
    assert_eq!(next.revision, expired.revision + 1);
    assert!(matches!(core.sign_gate(), SignGateState::Expired { .. }));
    assert!(!core.snapshot().review.export_authorization.can_display_qr);

    let corrected = core.dispatch(AppCommand::SyncClock {
        server_now_unix_ms: expiry - 1,
        monotonic_elapsed_ms: 1_000,
    });
    assert!(corrected.dirty.contains(DirtySlices::SIGNING_HANDOFF));
    assert_eq!(core.snapshot().signing_handoff.ttl_clock_display, "00:01");
    assert_eq!(core.snapshot().signing_handoff.tone, StatusTone::Saffron);
    assert_eq!(tick_handoff(&mut core, expiry).effects, expired.effects);
}

#[test]
fn expired_handoff_repairs_changed_garnet_text_without_repeating_live_activity() {
    let (mut core, expiry) = restore_for_expiry(sample_intent("stale", 1, DEFAULT_FROZEN_CLOCK_MS));
    let _ = tick_handoff(&mut core, expiry);
    let _ = core.dispatch(AppCommand::WalletLaunchFailed {
        intent_id: String::from("stale"),
        reason: String::from("unavailable"),
    });
    let failed = &core.snapshot().signing_handoff;
    assert_eq!(failed.tone, StatusTone::Garnet);
    assert_eq!(failed.ttl_clock_display, "00:00");
    assert_ne!(failed.status_message, EXPIRED_SIGN_LABEL);

    let repaired = tick_handoff(&mut core, expiry + 1);
    assert_eq!(repaired.effects, Vec::<AppEffect>::new());
    let handoff = &core.snapshot().signing_handoff;
    assert_eq!(handoff.status_message, EXPIRED_SIGN_LABEL);
    assert_eq!(handoff.status, Some(SigningIntentStatus::WalletRejected));
    let _ = tick_handoff(&mut core, expiry + 2);
    let blocked = core.dispatch(AppCommand::CancelSigningHandoff {
        intent_id: String::from("stale"),
    });
    assert!(blocked.dirty.contains(DirtySlices::SIGNING_HANDOFF));
    assert!(!core.snapshot().signing_handoff.can_dismiss);
    assert!(core.snapshot().signing_handoff.active_intent.is_some());
}

#[test]
fn expired_handoff_honors_extended_multisig_shelf_life_and_dismissal() {
    let mut intent = sample_intent("safe", 1, DEFAULT_FROZEN_CLOCK_MS);
    intent.safe_tx_hash = Some(String::from(DEMO_SAFE_TX_HASH));
    let deadline = intent.expires_at_unix_ms + 1_000;
    intent.status = SigningIntentStatus::CollectingSignatures {
        signed_count: 1,
        threshold: 2,
        shelf_life_unix_ms: deadline,
    };
    let (mut core, expiry) = restore_for_expiry(intent);
    let _ = tick_handoff(&mut core, expiry);
    let extended = deadline + 1_000;
    let progress = core.dispatch(AppCommand::RecordMultisigProgress(Box::new(
        hpm_app_core::MultisigProgressParams {
            intent_id: String::from("safe"),
            signed_count: 1,
            threshold: 2,
            shelf_life_unix_ms: extended,
            signer_chips: Vec::new(),
            co_signer_brief: None,
        },
    )));
    assert!(matches!(
        progress.effects.as_slice(),
        [AppEffect::PersistSigningIntent(_)]
    ));
    let _ = tick_handoff(&mut core, deadline);
    let _ = tick_handoff(&mut core, extended - 1);
    let pending = &core.snapshot().signing_handoff;
    assert_eq!(pending.status_message, EXPIRED_SIGN_LABEL);
    assert!(!pending.can_dismiss);

    let _ = tick_handoff(&mut core, extended);
    let handoff = &core.snapshot().signing_handoff;
    let status = SigningIntentStatus::ShelfLifeExpired;
    assert_eq!(handoff.status, Some(status));
    assert_eq!(handoff.status_message, status.plain_english_label());
    let active = handoff.active_intent.as_ref().expect("intent");
    assert_eq!(active.status, status);
    assert_eq!(active.updated_at_unix_ms, extended);
    assert!(handoff.can_dismiss);
    let cancel = core.dispatch(AppCommand::CancelSigningHandoff {
        intent_id: String::from("safe"),
    });
    assert!(cancel.dirty.contains(DirtySlices::SIGNING_HANDOFF));
    assert!(core.snapshot().signing_handoff.active_intent.is_none());
    let _ = tick_handoff(&mut core, extended + 1);
}

#[test]
fn signing_journal_edge_cases_eoa_conflict_stale_rpc_and_safe_failure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let journal = SigningIntentJournal::open(dir.path().join("edge.redb")).expect("open");
    let now = DEFAULT_FROZEN_CLOCK_MS;

    // EOA lagging RPC nonce (< leased) & unconfirmed unused nonce both stay ReconcilingOnChain.
    journal
        .record_prepared(sample_intent("eoa_lag", 10, now))
        .expect("prep");
    journal
        .record_handoff("eoa_lag", now + 100)
        .expect("handoff");
    let (r_lag, o_lag) = journal
        .reconcile_nonce_observation(
            "eoa_lag",
            &NonceObservation {
                now_unix_ms: now + 500,
                account: AccountNonceObservation::Eoa {
                    pending_nonce: 9,
                    tx_at_leased_nonce: None,
                },
                wallet_feedback: WalletFeedback::None,
            },
        )
        .expect("lag");
    assert_eq!(r_lag.status, SigningIntentStatus::ReconcilingOnChain);
    assert!(!o_lag.allows_retry());

    let (r_open, o_open) = journal
        .reconcile_nonce_observation(
            "eoa_lag",
            &NonceObservation {
                now_unix_ms: now + 600,
                account: AccountNonceObservation::Eoa {
                    pending_nonce: 10,
                    tx_at_leased_nonce: None,
                },
                wallet_feedback: WalletFeedback::None,
            },
        )
        .expect("open");
    assert_eq!(r_open.status, SigningIntentStatus::ReconcilingOnChain);
    assert!(!o_open.allows_retry());

    // Conflicting tx at leased EOA nonce -> InvalidatedNonceConsumed (Expired).
    let (r_conflict, o_conflict) = journal
        .reconcile_nonce_observation(
            "eoa_lag",
            &NonceObservation {
                now_unix_ms: now + 700,
                account: AccountNonceObservation::Eoa {
                    pending_nonce: 11,
                    tx_at_leased_nonce: Some(ObservedOnChainTx {
                        tx_hash: String::from("0xother"),
                        calldata_keccak: String::from("0x0000"),
                    }),
                },
                wallet_feedback: WalletFeedback::None,
            },
        )
        .expect("conflict");
    assert_eq!(r_conflict.status, SigningIntentStatus::Expired);
    assert!(matches!(
        o_conflict,
        ReconciliationOutcome::InvalidatedNonceConsumed { .. }
    ));

    // Safe ExecutionFailure -> Expired; Safe Absent + Abandoned -> AbandonedSafeToRetry.
    let mut safe_fail = sample_intent("safe_fail", 20, now);
    safe_fail.safe_tx_hash = Some(String::from("0x5afe"));
    journal.record_prepared(safe_fail).expect("prep safe");
    let (rsf, _) = journal
        .reconcile_nonce_observation(
            "safe_fail",
            &NonceObservation {
                now_unix_ms: now + 1_000,
                account: AccountNonceObservation::Safe {
                    safe_nonce: 21,
                    execution_log: SafeExecutionLog::ExecutionFailure {
                        tx_hash: String::from("0xfa11"),
                    },
                },
                wallet_feedback: WalletFeedback::None,
            },
        )
        .expect("safe fail");
    assert_eq!(rsf.status, SigningIntentStatus::Expired);

    let mut safe_ab = sample_intent("safe_ab", 21, now);
    safe_ab.safe_tx_hash = Some(String::from("0x5af2"));
    journal.record_prepared(safe_ab).expect("prep safe 2");
    let (rsa, osa) = journal
        .reconcile_nonce_observation(
            "safe_ab",
            &NonceObservation {
                now_unix_ms: now + 1_000,
                account: AccountNonceObservation::Safe {
                    safe_nonce: 21,
                    execution_log: SafeExecutionLog::Absent,
                },
                wallet_feedback: WalletFeedback::Abandoned,
            },
        )
        .expect("safe abandoned");
    assert_eq!(rsa.status, SigningIntentStatus::AbandonedSafeToRetry);
    assert!(osa.allows_retry());
}

#[test]
fn app_core_saga_reorg_wave1_resim_and_custody_hold() {
    let mut core = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
    let now = DEFAULT_FROZEN_CLOCK_MS;

    // Demo saga `saga_9f3a8c` starts in DestObservedUnfinalized (4/6). Roll back on reorg!
    let _ = core.dispatch(AppCommand::SagaRollbackDestReorg {
        saga_id: String::from("saga_9f3a8c"),
        reason: String::from("Base 1-block reorg"),
    });
    assert_eq!(
        core.snapshot().saga.sagas.first().map(|s| s.state),
        Some(BridgeSagaState::SourceConfirmed)
    );
    assert_eq!(
        core.snapshot()
            .saga
            .sagas
            .first()
            .map(|s| s.reorg_rollback_count),
        Some(1)
    );

    // Observe canonical fill & settle -> emits RequestWave1Resimulation!
    let _ = core.dispatch(AppCommand::SagaObserveDestUnfinalized {
        saga_id: String::from("saga_9f3a8c"),
        dst_block_number: 54_218_405,
        dst_block_hash: String::from("0xcanon"),
        actual_delivered_amount_raw: 49_970_000_000,
        confirmations: 6,
    });
    let settle_out = core.dispatch(AppCommand::SagaSettleReserved {
        saga_id: String::from("saga_9f3a8c"),
        dst_block_hash: String::from("0xcanon"),
        actual_delivered_amount_raw: 49_970_000_000,
        confirmations: 6,
    });
    assert!(settle_out.effects.iter().any(|e| matches!(
        e,
        AppEffect::RequestWave1Resimulation {
            actual_delivered_amount_raw,
            ..
        } if actual_delivered_amount_raw == "49970000000"
    )));
    assert_eq!(core.snapshot().saga.awaiting_wave1_count, 1);

    // Premature approval without resim fails closed (leaves state in Wave1ResimRequired).
    let _ = core.dispatch(AppCommand::SagaApproveWave1 {
        saga_id: String::from("saga_9f3a8c"),
        approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
    });
    assert_eq!(
        core.snapshot().saga.sagas.first().map(|s| s.state),
        Some(BridgeSagaState::Wave1ResimRequired)
    );

    // Record matching fresh resim, approve, and complete!
    let _ = core.dispatch(AppCommand::SagaRecordWave1Resim {
        saga_id: String::from("saga_9f3a8c"),
        receipt: Box::new(Wave1ResimReceipt {
            dst_block_number: 54_218_405,
            dst_block_hash: String::from("0xcanon"),
            simulated_input_amount_raw: 49_970_000_000,
            execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
            approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
            market_drift_bps: 1,
            expires_at_unix_ms: now + 120_000,
        }),
    });
    let _ = core.dispatch(AppCommand::SagaApproveWave1 {
        saga_id: String::from("saga_9f3a8c"),
        approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
    });
    let _ = core.dispatch(AppCommand::SagaComplete {
        saga_id: String::from("saga_9f3a8c"),
        wave1_tx_hash: String::from("0xdone"),
    });
    assert_eq!(
        core.snapshot().saga.sagas.first().map(|s| s.state),
        Some(BridgeSagaState::Completed)
    );
    assert_eq!(core.snapshot().saga.active_count, 0);

    // Verify RecoverableCustodyHold on a separate saga.
    let mut hold_saga = fresh_saga(now);
    hold_saga.confirm_source(100, now + 1).expect("src");
    hold_saga
        .observe_dest_unfinalized(200, "0xh", 1_000, 6, now + 2)
        .expect("obs");
    hold_saga
        .settle_and_reserve("0xh", 1_000, 6, now + 3)
        .expect("settle");
    hold_saga
        .enter_custody_hold("Operator declined Wave 1", now + 4)
        .expect("hold");
    assert_eq!(hold_saga.state, BridgeSagaState::RecoverableCustodyHold);
    assert!(!hold_saga.state.is_active());
}

#[test]
fn watch_relevance_ladder_and_binary_validation() {
    let mut snap = AppCore::new(TestHarnessConfig::default()).project_watch_snapshot_v1();
    assert_eq!(snap.smart_stack_relevance(), 10);

    snap.active_sagas.push(hpm_app_core::WatchSagaSummary {
        saga_id_short: String::from("abc123"),
        route_label: String::from("ETH\u{2192}Base"),
        phase_index: 1,
        phase_label: String::from("Transit"),
        eta_secs: 30,
        confirmations_text: String::from("0/6"),
    });
    assert_eq!(snap.smart_stack_relevance(), 70);

    snap.active_signing_digest_tail = Some(String::from("bc8299"));
    assert_eq!(snap.smart_stack_relevance(), 85);

    snap.sentinel_severity = 1;
    assert_eq!(snap.smart_stack_relevance(), 90);

    snap.sentinel_severity = 3;
    assert_eq!(snap.smart_stack_relevance(), 100);

    assert!(matches!(
        WatchSnapshotV1::decode_binary(&[0u8; 4]),
        Err(WatchError::FrameIntegrity(_))
    ));
    let oversized = vec![0u8; WATCH_SNAPSHOT_MAX_BYTES + 1];
    assert!(matches!(
        WatchSnapshotV1::decode_binary(&oversized),
        Err(WatchError::WatchSnapshotTooLarge { .. })
    ));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers SAS mismatch, expiry, and full two-phase live HPM-LINK/1 cross-device handoff"
)]
fn hpm_link_sas_mismatch_expiry_and_cross_device_handoff() {
    let now = DEFAULT_FROZEN_CLOCK_MS;
    assert_eq!(
        LinkSharedKey::from_slice(&[1u8; 16])
            .expect_err("short key")
            .diag_code(),
        DiagCode::E8100
    );

    let (mut sess, _) = PairingSession::start_initiator(PairingStartParams {
        session_id: String::from("bad_sas"),
        local_device_id: String::from("d1"),
        local_label: String::from("Desktop"),
        local_platform: String::from("linux"),
        initiator_pk: [1u8; 32],
        sas_salt: [2u8; 16],
        self_hosted_relay_url: None,
        now_unix_ms: now,
        ttl_ms: 10_000,
    });
    let _ = sess
        .accept_peer_handshake("p1", "Phone", "ios", [3u8; 32], now + 1_000)
        .expect("handshake");
    let err = sess
        .confirm_sas("000000", now + 2_000)
        .expect_err("bad sas");
    assert_eq!(err.diag_code(), DiagCode::E8100);
    assert_eq!(sess.state, PairingSessionState::Revoked);

    // Expired pairing handshake fails closed with E8101.
    let (mut exp_sess, _) = PairingSession::start_initiator(PairingStartParams {
        session_id: String::from("exp_sas"),
        local_device_id: String::from("d1"),
        local_label: String::from("Desktop"),
        local_platform: String::from("linux"),
        initiator_pk: [4u8; 32],
        sas_salt: [5u8; 16],
        self_hosted_relay_url: None,
        now_unix_ms: now,
        ttl_ms: 5_000,
    });
    let exp_err = exp_sess
        .accept_peer_handshake("p1", "Phone", "android", [6u8; 32], now + 5_000)
        .expect_err("expired");
    assert_eq!(exp_err.diag_code(), DiagCode::E8101);
    assert_eq!(exp_err.code_str(), "E8101");
    assert_eq!(exp_sess.state, PairingSessionState::Revoked);

    // CrossDeviceHpmLink handoff via Live AppCore emits PersistSigningIntent first,
    // then SendLinkHandoff with seq = 1 after SigningIntentPersisted!
    let mut core = AppCore::with_live_backend(
        TestHarnessConfig::default(),
        String::from("http://127.0.0.1:8080"),
    );
    let sim_seq = request_sim_seq(&mut core).expect("live sim seq");
    let _ = core.dispatch(AppCommand::SimulationCompleted(clean_sim_payload(
        sim_seq, now,
    )));
    let _ = core.dispatch(AppCommand::StartLinkPairing(Box::new(PairingStartParams {
        session_id: String::from("s_live"),
        local_device_id: String::from("d_live"),
        local_label: String::from("Desktop"),
        local_platform: String::from("linux"),
        initiator_pk: [7u8; 32],
        sas_salt: [8u8; 16],
        self_hosted_relay_url: None,
        now_unix_ms: now,
        ttl_ms: 60_000,
    })));
    let _ = core.dispatch(AppCommand::AcceptLinkPeerHandshake(Box::new(
        LinkPeerHandshakeParams {
            peer_device_id: String::from("p_live"),
            peer_label: String::from("Android"),
            peer_platform: String::from("android"),
            responder_pk: [9u8; 32],
        },
    )));
    let sas = derive_visual_sas(&[7u8; 32], &[9u8; 32], &[8u8; 16]);
    let _ = core.dispatch(AppCommand::ConfirmLinkSas { sas_code: sas });
    let init_out = core.dispatch(AppCommand::InitiateSigningHandoff(Box::new(
        InitiateHandoffParams {
            transport: ExternalSignerTransport::CrossDeviceHpmLink,
            wallet_name: String::from("Rabby Mobile"),
            nonce: 99,
            safe_tx_hash: None,
            expected_calldata_keccak: String::from(DEMO_BASE_BLOCK_HASH),
            max_fee_ceiling_wei: String::from("1000"),
            gas_ceiling: 210_000,
        },
    )));
    assert!(
        init_out
            .effects
            .iter()
            .any(|e| matches!(e, AppEffect::PersistSigningIntent(_)))
    );
    let intent_id = core
        .snapshot()
        .signing_handoff
        .active_intent
        .as_ref()
        .expect("active link intent")
        .intent_id
        .clone();
    let out = core.dispatch(AppCommand::SigningIntentPersisted { intent_id });
    assert!(out.effects.iter().any(|e| matches!(
        e,
        AppEffect::SendLinkHandoff {
            session_id,
            seq: 1,
            ..
        } if session_id == "s_live"
    )));
}

#[test]
fn all_six_demo_scenarios_and_large_eth_formatting() {
    // DemoLocked categorically locks outbound signing in EVERY demo scenario (`P0-01`)!
    let mut core = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
    let expectations = [
        (DemoScenario::CleanReview, VerdictKind::Clean),
        (DemoScenario::GarnetHazard, VerdictKind::HazardSlab),
        (DemoScenario::SaffronTtlWarning, VerdictKind::Caution),
        (DemoScenario::ExpiredCertificate, VerdictKind::Expired),
        (DemoScenario::StaleBlockPin, VerdictKind::Stale),
        (DemoScenario::OfflineReadOnly, VerdictKind::Stale),
    ];
    for (scenario, expected_verdict) in expectations {
        let _ = core.dispatch(AppCommand::LoadDemoScenario { scenario });
        assert_eq!(core.snapshot().review.verdict, expected_verdict);
        assert!(
            !core.sign_gate().is_ready(),
            "DemoLocked must never produce SignGateState::Ready for {scenario:?}"
        );
        assert!(
            !core
                .snapshot()
                .review
                .export_authorization
                .can_launch_wallet,
            "DemoLocked must never authorize wallet launch for {scenario:?}"
        );
    }

    // 18-decimal ETH formatting on large u128-scale integer (zero float overflow).
    let eth_raw: i128 = 12_500_000_000_000_000_000;
    let eth_fmt = format_amount_i128(
        eth_raw,
        AmountFormatSpec::eth(
            Locale::Pseudo,
            SignDisplay::ExplicitPlus,
            PrivacyMode::Visible,
        ),
    );
    assert_eq!(eth_fmt.display, "[+12.5000 ETH]");
}

// ============================================================================
// 11. Claude Fable 5.2 (xhigh) — 27-Rule Anti-Nagging Worst-Day Replay Test
// ============================================================================

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "mandatory 24-hour ETH -12% flash-crash worst-day replay proving <= 8 pushes/day, <= 2 critical, 0 suppressed loss-imminent"
)]
fn worst_day_volatile_eth_flash_crash_replay_27_rule_policy() {
    use hpm_app_core::{
        AckState, AlertHandlingMode, AntiNagPolicyConfig, HealthHysteresisTracker, HealthReading,
        HysteresisOutcome, IncidentAlertInput, IncidentDecision, IncidentDriverKind, IncidentKey,
        LossImminence, WATCH_REPEAT_BACKOFF_SECS, watch_repeat_schedule,
    };

    let day_start = DEFAULT_FROZEN_CLOCK_MS; // 00:00 anchor for replay
    let mut limiter = NotificationRateLimiter::new();
    let config = AntiNagPolicyConfig {
        focus: FocusPolicy {
            quiet_hours: QuietHoursState::Inactive,
            critical_shield: CriticalShieldOptIn::Enabled,
            time_sensitive_breaks_focus: TimeSensitiveBreakFocus::Enabled,
        },
        wake_on_handled_guardian: false,
        quiet_hours_start_minute: 22 * 60,
        quiet_hours_end_minute: 7 * 60,
    };

    let eth_key = IncidentKey {
        driver_kind: IncidentDriverKind::Asset,
        driver_id: String::from("ETH"),
    };

    let mut total_pushes: u32 = 0;
    let mut critical_pushes: u32 = 0;
    let mut suppressed_loss_imminent: u32 = 0;

    // 6 lending positions all sharing ETH price driver (`trigger = 1.20`, `liq = 1.00`, `rearm = 1.25`).
    let mut trackers = [
        HealthHysteresisTracker::new(12_000, 10_000),
        HealthHysteresisTracker::new(12_000, 10_000),
        HealthHysteresisTracker::new(12_000, 10_000),
        HealthHysteresisTracker::new(12_000, 10_000),
        HealthHysteresisTracker::new(12_000, 10_000),
        HealthHysteresisTracker::new(12_000, 10_000),
    ];
    for t in &trackers {
        assert_eq!(t.rearm_threshold_bps, 12_500);
    }

    // --- Phase 1: Overnight (02:10, 03:14, 05:40) — 3 Guardian-handled events -> 0 wake-ups! ---
    for (idx, minute) in [(1u32, 130u16), (2, 194), (3, 340)] {
        let ts = day_start + u64::from(minute) * 60_000;
        let dec = limiter.evaluate_incident(
            &IncidentAlertInput {
                incident_key: IncidentKey {
                    driver_kind: IncidentDriverKind::Protocol,
                    driver_id: format!("guard_auto_{idx}"),
                },
                position_id: format!("pos_{idx}"),
                driver_summary: format!("Auto-deleverage #{idx} protected collateral"),
                alert_class: String::from("guardian_auto"),
                level: NotificationTier::Active,
                topic: PushTopicKind::Sentinel,
                handling: AlertHandlingMode::GuardianHandled,
                loss_imminence: LossImminence::Standard,
                required_action: None,
                hf_bps: Some(12_800),
                liquidation_hf_bps: Some(10_000),
                projected_ttl_secs: None,
                now_unix_ms: ts,
                local_minute_of_day: Some(minute),
            },
            &config,
            Locale::EnUs,
        );
        assert!(matches!(
            dec,
            IncidentDecision::BatchedOvernightSummary { .. }
        ));
    }
    assert_eq!(total_pushes, 0);

    // Transient 2-reading dip below 1.20 that recovers within 40s MUST NOT fire (dwell = 3 / 60s).
    if let Some(t0) = trackers.first_mut() {
        assert!(matches!(
            t0.observe(HealthReading {
                hf_bps: 11_900,
                projected_ttl_secs: Some(3_600),
                now_unix_ms: day_start + 6 * 3_600_000,
            }),
            HysteresisOutcome::Dwelling {
                consecutive_readings: 1,
                ..
            }
        ));
        assert!(matches!(
            t0.observe(HealthReading {
                hf_bps: 11_850,
                projected_ttl_secs: Some(3_600),
                now_unix_ms: day_start + 6 * 3_600_000 + 25_000,
            }),
            HysteresisOutcome::Dwelling {
                consecutive_readings: 2,
                ..
            }
        ));
        // 3rd reading at 40s (< 60s span!) still dwells!
        assert!(matches!(
            t0.observe(HealthReading {
                hf_bps: 11_880,
                projected_ttl_secs: Some(3_600),
                now_unix_ms: day_start + 6 * 3_600_000 + 40_000,
            }),
            HysteresisOutcome::Dwelling {
                consecutive_readings: 3,
                ..
            }
        ));
        // Bounce back above trigger resets dwell silently.
        assert_eq!(
            t0.observe(HealthReading {
                hf_bps: 12_100,
                projected_ttl_secs: None,
                now_unix_ms: day_start + 6 * 3_600_000 + 50_000,
            }),
            HysteresisOutcome::Nominal
        );
    }

    // --- Phase 2: 07:00 Morning Summary (1 calm digest for 3 overnight events) ---
    let morning = limiter
        .drain_overnight_summary(day_start + 7 * 3_600_000)
        .expect("overnight summary queued");
    assert_eq!(morning.event_count, 3);
    assert_eq!(morning.handled_count, 3);
    assert_eq!(morning.headline, "Overnight: 3 events, all handled.");
    total_pushes += 1; // 1 push for morning summary

    // --- Phase 3: 09:00–14:00 ETH -12% Flash Crash with 6 oscillating positions ---
    let crash_start = day_start + 9 * 3_600_000;
    let crash_hfs: [u32; 6] = [11_600, 11_400, 11_200, 11_100, 10_900, 10_400];
    for (idx, tracker) in trackers.iter_mut().enumerate() {
        let hf = crash_hfs.get(idx).copied().unwrap_or(11_500);
        let fired = if idx == 5 {
            // Position #6 has projected TTL 600s (< 900s = 15m) -> MUST skip dwell immediately!
            let out = tracker.observe(HealthReading {
                hf_bps: hf,
                projected_ttl_secs: Some(600),
                now_unix_ms: crash_start + 70_000,
            });
            assert_eq!(
                out,
                HysteresisOutcome::Fired {
                    skipped_dwell_imminent: true
                }
            );
            true
        } else {
            let _ = tracker.observe(HealthReading {
                hf_bps: hf,
                projected_ttl_secs: Some(2_400),
                now_unix_ms: crash_start,
            });
            let _ = tracker.observe(HealthReading {
                hf_bps: hf,
                projected_ttl_secs: Some(2_400),
                now_unix_ms: crash_start + 30_000,
            });
            matches!(
                tracker.observe(HealthReading {
                    hf_bps: hf,
                    projected_ttl_secs: Some(2_400),
                    now_unix_ms: crash_start + 60_000,
                }),
                HysteresisOutcome::Fired {
                    skipped_dwell_imminent: false
                }
            )
        };
        assert!(fired);

        let dec = limiter.evaluate_incident(
            &IncidentAlertInput {
                incident_key: IncidentKey {
                    driver_kind: IncidentDriverKind::Asset,
                    driver_id: String::from("ETH"),
                },
                position_id: format!("eth_pos_{idx}"),
                driver_summary: String::from("ETH is down 12%"),
                alert_class: String::from("hf_breach"),
                level: NotificationTier::TimeSensitive,
                topic: PushTopicKind::Sentinel,
                handling: AlertHandlingMode::UserActionRequired,
                loss_imminence: if idx == 5 {
                    LossImminence::LossImminent
                } else {
                    LossImminence::Standard
                },
                required_action: Some(String::from("Add collateral or reduce borrow")),
                hf_bps: Some(hf),
                liquidation_hf_bps: Some(10_000),
                projected_ttl_secs: if idx == 5 { Some(600) } else { Some(2_400) },
                now_unix_ms: crash_start + 60_000 + u64::try_from(idx).unwrap_or(0) * 2_000,
                local_minute_of_day: Some(9 * 60 + 1),
            },
            &config,
            Locale::EnUs,
        );
        match dec {
            IncidentDecision::Deliver {
                watch_repeat_backoff_secs,
                ..
            } => {
                assert_eq!(watch_repeat_backoff_secs, WATCH_REPEAT_BACKOFF_SECS);
                total_pushes += 1;
            }
            _ => {
                if idx == 5 {
                    suppressed_loss_imminent += 1;
                }
            }
        }
    }

    // Verify exact grouped plain-English incident headline across all 6 positions!
    let inc = limiter
        .open_incident(&eth_key)
        .expect("ETH incident must be open");
    assert_eq!(inc.affected_positions.len(), 6);
    assert_eq!(inc.closest_hf_bps, Some(10_400));
    assert_eq!(
        inc.headline,
        "ETH is down 12%. Six positions near limits. Closest: 1.04."
    );

    // 4 hours of violent oscillation across 1.12 <-> 1.24 (never holding >= 1.25 for 15m!): ZERO re-fires!
    for step in 1u64..=48 {
        let ts = crash_start + step * 5 * 60_000;
        let oscillating_hf = if step % 2 == 0 { 12_400 } else { 11_300 };
        for tracker in &mut trackers {
            assert_eq!(
                tracker.observe(HealthReading {
                    hf_bps: oscillating_hf,
                    projected_ttl_secs: Some(3_000),
                    now_unix_ms: ts,
                }),
                HysteresisOutcome::StillTriggered
            );
        }
    }

    // Loss-imminent Critical alert fires once, 10 identical repeats coalesce, action change fires 2nd!
    let crit_ts = crash_start + 2 * 3_600_000;
    for repeat in 0u64..11 {
        let dec = limiter.evaluate_incident(
            &IncidentAlertInput {
                incident_key: IncidentKey {
                    driver_kind: IncidentDriverKind::Asset,
                    driver_id: String::from("ETH"),
                },
                position_id: String::from("eth_pos_5"),
                driver_summary: String::from("ETH is down 12%"),
                alert_class: String::from("hf_critical"),
                level: NotificationTier::CriticalShield,
                topic: PushTopicKind::Sentinel,
                handling: AlertHandlingMode::UserActionRequired,
                loss_imminence: LossImminence::LossImminent,
                required_action: Some(String::from("Repay USDC on Aave v3")),
                hf_bps: Some(10_350),
                liquidation_hf_bps: Some(10_000),
                projected_ttl_secs: Some(420),
                now_unix_ms: crit_ts + repeat * 15_000,
                local_minute_of_day: Some(11 * 60),
            },
            &config,
            Locale::EnUs,
        );
        if repeat == 0 {
            assert!(matches!(
                dec,
                IncidentDecision::Deliver {
                    effective_level: NotificationTier::CriticalShield,
                    bypasses_dnd: true,
                    ..
                }
            ));
            total_pushes += 1;
            critical_pushes += 1;
        } else {
            assert!(matches!(
                dec,
                IncidentDecision::CoalescedIntoIncident { .. }
            ));
        }
    }

    // Acknowledge on Watch -> cancels Watch backoff, yet Acknowledge != Handled re-alerts at 180s & 480s!
    assert!(limiter.acknowledge_incident(&eth_key, "watch-01", crit_ts + 1_500));
    assert_eq!(
        watch_repeat_schedule(
            AckState::Acknowledged,
            AlertHandlingMode::UserActionRequired
        ),
        [0u64; 0]
    );
    assert_eq!(
        limiter.poll_critical_unhandled_realert(&eth_key, crit_ts + 179_000),
        None
    );
    assert_eq!(
        limiter.poll_critical_unhandled_realert(&eth_key, crit_ts + 180_000),
        Some(180)
    );
    assert_eq!(
        limiter.poll_critical_unhandled_realert(&eth_key, crit_ts + 479_000),
        None
    );
    assert_eq!(
        limiter.poll_critical_unhandled_realert(&eth_key, crit_ts + 480_000),
        Some(480)
    );
    assert_eq!(
        limiter.poll_critical_unhandled_realert(&eth_key, crit_ts + 900_000),
        None
    );

    // Required action changes -> 2nd Critical push permitted (`<= 2` critical!).
    let crit_change = limiter.evaluate_incident(
        &IncidentAlertInput {
            incident_key: IncidentKey {
                driver_kind: IncidentDriverKind::Asset,
                driver_id: String::from("ETH"),
            },
            position_id: String::from("eth_pos_5"),
            driver_summary: String::from("ETH is down 12%"),
            alert_class: String::from("hf_critical"),
            level: NotificationTier::CriticalShield,
            topic: PushTopicKind::Sentinel,
            handling: AlertHandlingMode::UserActionRequired,
            loss_imminence: LossImminence::LossImminent,
            required_action: Some(String::from("Emergency unwind ETH collateral")),
            hf_bps: Some(10_200),
            liquidation_hf_bps: Some(10_000),
            projected_ttl_secs: Some(180),
            now_unix_ms: crit_ts + 1_000_000,
            local_minute_of_day: Some(11 * 60 + 17),
        },
        &config,
        Locale::EnUs,
    );
    assert!(matches!(
        crit_change,
        IncidentDecision::Deliver {
            effective_level: NotificationTier::CriticalShield,
            severity_step_override: true,
            ..
        }
    ));
    total_pushes += 1;
    critical_pushes += 1;

    // Starting exit cancels future unhandled-critical re-alerts!
    assert!(limiter.mark_incident_exit_started(&eth_key, crit_ts + 1_030_000));
    assert_eq!(
        limiter.poll_critical_unhandled_realert(&eth_key, crit_ts + 1_500_000),
        None
    );

    // --- Phase 4: Afternoon bridge milestones (same hour) + signing TTLs ---
    let bridge_ts = day_start + 15 * 3_600_000;
    for i in 0u64..8 {
        let dec = limiter.evaluate(
            &NotificationCandidate {
                tier: NotificationTier::Active,
                topic: PushTopicKind::Saga,
                collapse_id: format!("bridge.milestone.{i}"),
                now_unix_ms: bridge_ts + i * 120_000,
            },
            config.focus,
        );
        if matches!(dec, NotificationDecision::Deliver { .. }) {
            total_pushes += 1;
        }
    }
    // 6 rapid signing TTL warnings for the same handoff within 20 minutes -> capped to <= 1!
    let ttl_ts = day_start + 16 * 3_600_000;
    for i in 0u64..6 {
        let dec = limiter.evaluate(
            &NotificationCandidate {
                tier: NotificationTier::TimeSensitive,
                topic: PushTopicKind::Signing,
                collapse_id: String::from("signing.ttl.intent_1"),
                now_unix_ms: ttl_ts + i * 180_000,
            },
            config.focus,
        );
        if matches!(dec, NotificationDecision::Deliver { .. }) {
            total_pushes += 1;
        }
    }

    // --- Phase 5: Silent Recovery (`BackInRange`, banner auto-remove @ 600s, re-arm @ 900s) ---
    let rec_ts = day_start + 18 * 3_600_000;
    if let Some(t0) = trackers.first_mut() {
        assert_eq!(
            t0.observe(HealthReading {
                hf_bps: 12_600,
                projected_ttl_secs: None,
                now_unix_ms: rec_ts,
            }),
            HysteresisOutcome::BackInRange {
                elapsed_secs: 0,
                should_remove_banner: false,
            }
        );
        assert_eq!(
            t0.observe(HealthReading {
                hf_bps: 12_650,
                projected_ttl_secs: None,
                now_unix_ms: rec_ts + 600_000,
            }),
            HysteresisOutcome::BackInRange {
                elapsed_secs: 600,
                should_remove_banner: true,
            }
        );
        assert_eq!(
            t0.observe(HealthReading {
                hf_bps: 12_700,
                projected_ttl_secs: None,
                now_unix_ms: rec_ts + 900_000,
            }),
            HysteresisOutcome::Rearmed
        );
    }

    // Visible folded count preserved (coalesce, never silently drop!).
    let final_inc = limiter.open_incident(&eth_key).expect("open incident");
    assert!(final_inc.suppressed_over_cap_count >= 10);

    // HARD CI WORST-DAY REPLAY BUDGETS:
    assert!(
        total_pushes <= 8,
        "worst-day replay emitted {total_pushes} pushes (ceiling <= 8/day)"
    );
    assert!(
        critical_pushes <= 2,
        "worst-day replay emitted {critical_pushes} critical pushes (ceiling <= 2)"
    );
    assert_eq!(
        suppressed_loss_imminent, 0,
        "zero loss-imminent alerts may ever be suppressed"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies snooze defaults, quiet hours, distance-halving break, auto-quieting, and heartbeat"
)]
fn anti_nag_snooze_auto_quiet_backoff_heartbeat_and_40_hex_address_contract() {
    use hpm_app_core::{
        AlertHandlingMode, AntiNagPolicyConfig, AutoQuietSuggestion, HEARTBEAT_FIRST_SILENCE_SECS,
        HEARTBEAT_REPEAT_SILENCE_SECS, HeartbeatSilenceStage, HeartbeatStatus, IncidentAlertInput,
        IncidentDecision, IncidentDriverKind, IncidentKey, LossImminence, NOT_BEING_WATCHED_LABEL,
        PipelineHeartbeat, SNOOZE_ACTIVE_DEFAULT_SECS, SNOOZE_TIME_SENSITIVE_DEFAULT_SECS,
        SnoozeRejection, WATCH_REPEAT_BACKOFF_SECS, default_snooze_secs,
        is_within_quiet_hours_minute, watch_repeat_backoff_secs,
    };

    // Exact 40-hex EVM address vs 64-hex transaction hash (`notify.rs` doc comment fix!).
    assert!(contains_evm_address(DEMO_HOLDER_ADDRESS));
    assert!(!contains_evm_address(DEMO_CLEAN_EXECUTION_ID));

    // Watch backoff schedule: action-required only; empty when Guardian handles it.
    assert_eq!(
        watch_repeat_backoff_secs(AlertHandlingMode::UserActionRequired),
        &WATCH_REPEAT_BACKOFF_SECS
    );
    assert_eq!(
        watch_repeat_backoff_secs(AlertHandlingMode::GuardianHandled),
        [0u64; 0]
    );
    assert_eq!(
        watch_repeat_backoff_secs(AlertHandlingMode::GuardianInFlight),
        [0u64; 0]
    );

    // Snooze defaults & quiet hours wraparound (`22:00–07:00`).
    assert_eq!(
        default_snooze_secs(NotificationTier::Active),
        Some(SNOOZE_ACTIVE_DEFAULT_SECS)
    );
    assert_eq!(
        default_snooze_secs(NotificationTier::TimeSensitive),
        Some(SNOOZE_TIME_SENSITIVE_DEFAULT_SECS)
    );
    assert_eq!(default_snooze_secs(NotificationTier::CriticalShield), None);
    assert!(!is_within_quiet_hours_minute(21 * 60 + 59, 22 * 60, 7 * 60));
    assert!(is_within_quiet_hours_minute(22 * 60, 22 * 60, 7 * 60));
    assert!(is_within_quiet_hours_minute(3 * 60 + 14, 22 * 60, 7 * 60));
    assert!(is_within_quiet_hours_minute(6 * 60 + 59, 22 * 60, 7 * 60));
    assert!(!is_within_quiet_hours_minute(7 * 60, 22 * 60, 7 * 60));

    // Snooze blocks non-stepped TimeSensitive, rejects Critical, and breaks on distance halving!
    let now = DEFAULT_FROZEN_CLOCK_MS;
    let mut limiter = NotificationRateLimiter::new();
    let cfg = AntiNagPolicyConfig::default();
    let key = IncidentKey {
        driver_kind: IncidentDriverKind::Protocol,
        driver_id: String::from("aave_v3"),
    };
    let _ = limiter.evaluate_incident(
        &IncidentAlertInput {
            incident_key: key.clone(),
            position_id: String::from("p1"),
            driver_summary: String::from("Aave ETH drop"),
            alert_class: String::from("hf_warn"),
            level: NotificationTier::TimeSensitive,
            topic: PushTopicKind::Sentinel,
            handling: AlertHandlingMode::UserActionRequired,
            loss_imminence: LossImminence::Standard,
            required_action: None,
            hf_bps: Some(12_000),
            liquidation_hf_bps: Some(10_000),
            projected_ttl_secs: Some(3_600),
            now_unix_ms: now,
            local_minute_of_day: Some(12 * 60),
        },
        &cfg,
        Locale::EnUs,
    );
    assert_eq!(
        limiter.snooze_incident(&key, NotificationTier::CriticalShield, now + 1_000),
        Err(SnoozeRejection::CriticalCannotBeSnoozed)
    );
    let until = limiter
        .snooze_incident(&key, NotificationTier::TimeSensitive, now + 1_000)
        .expect("snooze 1h");
    assert_eq!(until, now + 1_000 + 3_600_000);

    // Distance halved (`2000 -> 1000` bps) breaks snooze immediately and triggers step override!
    let stepped = limiter.evaluate_incident(
        &IncidentAlertInput {
            incident_key: key,
            position_id: String::from("p1"),
            driver_summary: String::from("Aave ETH drop"),
            alert_class: String::from("hf_warn"),
            level: NotificationTier::TimeSensitive,
            topic: PushTopicKind::Sentinel,
            handling: AlertHandlingMode::UserActionRequired,
            loss_imminence: LossImminence::Standard,
            required_action: None,
            hf_bps: Some(11_000),
            liquidation_hf_bps: Some(10_000),
            projected_ttl_secs: Some(1_800),
            now_unix_ms: now + 60_000,
            local_minute_of_day: Some(12 * 60 + 1),
        },
        &cfg,
        Locale::EnUs,
    );
    assert!(matches!(
        stepped,
        IncidentDecision::Deliver {
            severity_step_override: true,
            ..
        }
    ));

    // Auto-quieting: >= 3 dismissals in 7d suggests demote (NEVER for Critical!).
    assert_eq!(
        limiter.record_dismissal("compound_tip", NotificationTier::Active, now),
        None
    );
    assert_eq!(
        limiter.record_dismissal("compound_tip", NotificationTier::Active, now + 86_400_000),
        None
    );
    assert_eq!(
        limiter.record_dismissal(
            "compound_tip",
            NotificationTier::Active,
            now + 2 * 86_400_000
        ),
        Some(AutoQuietSuggestion::SuggestDemote {
            alert_class: String::from("compound_tip"),
            dismissal_count_7d: 3,
        })
    );
    for i in 0u64..5 {
        assert_eq!(
            limiter.record_dismissal(
                "exploit_crit",
                NotificationTier::CriticalShield,
                now + i * 1_000
            ),
            None
        );
    }

    // > 3 incidents opened in 24h -> SuggestWidenLimitOrGuardian.
    for i in 0u64..3 {
        let _ = limiter.evaluate_incident(
            &IncidentAlertInput {
                incident_key: IncidentKey {
                    driver_kind: IncidentDriverKind::Chain,
                    driver_id: format!("chain_{i}"),
                },
                position_id: format!("pos_{i}"),
                driver_summary: String::from("Chain congestion"),
                alert_class: String::from("lag"),
                level: NotificationTier::Passive,
                topic: PushTopicKind::Sentinel,
                handling: AlertHandlingMode::GuardianHandled,
                loss_imminence: LossImminence::Standard,
                required_action: None,
                hf_bps: None,
                liquidation_hf_bps: None,
                projected_ttl_secs: None,
                now_unix_ms: now + 100_000 + i * 1_000,
                local_minute_of_day: Some(12 * 60 + 2),
            },
            &cfg,
            Locale::EnUs,
        );
    }
    assert_eq!(
        limiter.check_high_frequency_incident_suggestion(now + 200_000),
        Some(AutoQuietSuggestion::SuggestWidenLimitOrGuardian {
            incident_count_24h: 4,
        })
    );

    // Alert-pipeline heartbeat: once at 600s (10m), once more at 86_400s (24h).
    let mut hb = PipelineHeartbeat::new(now);
    assert_eq!(
        hb.evaluate(now + (HEARTBEAT_FIRST_SILENCE_SECS - 1) * 1_000),
        HeartbeatStatus::Healthy { silence_secs: 599 }
    );
    assert_eq!(
        hb.evaluate(now + HEARTBEAT_FIRST_SILENCE_SECS * 1_000),
        HeartbeatStatus::EmitAlert {
            label: String::from(NOT_BEING_WATCHED_LABEL),
            silence_secs: 600,
            stage: HeartbeatSilenceStage::TenMinutes,
        }
    );
    assert_eq!(
        hb.evaluate(now + 1_200_000),
        HeartbeatStatus::SilentUnwatched {
            label: String::from(NOT_BEING_WATCHED_LABEL),
            silence_secs: 1_200,
            stage: HeartbeatSilenceStage::TenMinutes,
        }
    );
    assert_eq!(
        hb.evaluate(now + HEARTBEAT_REPEAT_SILENCE_SECS * 1_000),
        HeartbeatStatus::EmitAlert {
            label: String::from(NOT_BEING_WATCHED_LABEL),
            silence_secs: 86_400,
            stage: HeartbeatSilenceStage::TwentyFourHours,
        }
    );
    assert_eq!(
        hb.evaluate(now + 90_000_000),
        HeartbeatStatus::SilentUnwatched {
            label: String::from(NOT_BEING_WATCHED_LABEL),
            silence_secs: 90_000,
            stage: HeartbeatSilenceStage::TwentyFourHours,
        }
    );
    hb.record_heartbeat(now + 90_001_000);
    assert_eq!(
        hb.evaluate(now + 90_010_000),
        HeartbeatStatus::Healthy { silence_secs: 9 }
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies all new SigningIntentStatus variants, redb round-trip, CoSignerBrief, and WalletVerificationView"
)]
fn multisig_collecting_signatures_ambiguous_states_and_wallet_verification() {
    use hpm_app_core::{B256, CoSignerBrief, SignerSignatureChip, WalletVerificationView};

    let now = DEFAULT_FROZEN_CLOCK_MS;
    let ext_hash = B256::from_hex(DEMO_CLEAN_EXECUTION_ID).expect("valid 32-byte hex");
    assert_eq!(ext_hash.to_hex(), DEMO_CLEAN_EXECUTION_ID);

    let variants = [
        SigningIntentStatus::SignatureObserved {
            signed_count: 1,
            threshold: 3,
        },
        SigningIntentStatus::CollectingSignatures {
            signed_count: 1,
            threshold: 3,
            shelf_life_unix_ms: now + 86_400_000,
        },
        SigningIntentStatus::ThresholdMet {
            signed_count: 2,
            threshold: 2,
        },
        SigningIntentStatus::ShelfLifeExpired,
        SigningIntentStatus::SupersededAtNonce,
        SigningIntentStatus::RejectedOnChain,
        SigningIntentStatus::OutcomeUnknownPendingRpc,
        SigningIntentStatus::NonceConsumedByExternalTx {
            observed_tx_hash: ext_hash,
        },
        SigningIntentStatus::BroadcastStuckInMempool {
            is_still_safe: true,
        },
    ];
    for st in variants {
        let json = serde_json::to_string(&st).expect("serialize status");
        let back: SigningIntentStatus = serde_json::from_str(&json).expect("deserialize status");
        assert_eq!(back, st);
    }

    assert_eq!(
        SigningIntentStatus::OutcomeUnknownPendingRpc.plain_english_label(),
        "Can't tell yet \u{2014} waiting on node"
    );
    assert_eq!(
        SigningIntentStatus::NonceConsumedByExternalTx {
            observed_tx_hash: ext_hash,
        }
        .plain_english_label(),
        "A different transaction used this nonce"
    );
    assert!(
        SigningIntentStatus::CollectingSignatures {
            signed_count: 1,
            threshold: 2,
            shelf_life_unix_ms: now + 3_600_000,
        }
        .allows_same_nonce_replacement()
    );

    // Durable redb journal round-trip for CollectingSignatures -> ThresholdMet!
    let dir = tempfile::tempdir().expect("tempdir");
    let journal = SigningIntentJournal::open(dir.path().join("msig.redb")).expect("open");
    journal
        .record_prepared(sample_intent("safe_msig_1", 42, now))
        .expect("prepared");
    let collecting = journal
        .record_multisig_progress("safe_msig_1", 1, 2, now + 86_400_000, now + 5_000)
        .expect("collecting");
    assert_eq!(
        collecting.status,
        SigningIntentStatus::CollectingSignatures {
            signed_count: 1,
            threshold: 2,
            shelf_life_unix_ms: now + 86_400_000,
        }
    );
    assert!(collecting.status.blocks_retry());
    let met = journal
        .record_multisig_progress("safe_msig_1", 2, 2, now + 86_400_000, now + 60_000)
        .expect("threshold met");
    assert_eq!(
        met.status,
        SigningIntentStatus::ThresholdMet {
            signed_count: 2,
            threshold: 2,
        }
    );

    // CoSignerBrief, SignerSignatureChip, and WalletVerificationView round-trip cleanly.
    let brief = CoSignerBrief {
        safe_url: String::from("https://app.safe.global/transactions/tx?id=multisig_0x1111"),
        plain_summary: String::from("Move 50,000 USDC from Ethereum Aave v3 to Base Aerodrome"),
        safe_tx_hash: String::from(DEMO_CLEAN_EXECUTION_ID),
        domain_hash: String::from(DEMO_BASE_BLOCK_HASH),
        message_hash: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
        fixed_nonce: 42,
        shelf_life_unix_ms: now + 86_400_000,
    };
    let chip = SignerSignatureChip {
        label: String::from("Treasury Key A"),
        signer_short: String::from("0x1111\u{2026}1111"),
        signed_at_unix_ms: now + 5_000,
    };
    assert_eq!(
        serde_json::from_str::<CoSignerBrief>(&serde_json::to_string(&brief).expect("ser"))
            .expect("de"),
        brief
    );
    assert_eq!(
        serde_json::from_str::<SignerSignatureChip>(&serde_json::to_string(&chip).expect("ser"))
            .expect("de"),
        chip
    );

    let mut core = AppCore::with_live_backend(
        TestHarnessConfig::default(),
        String::from("http://127.0.0.1:8080"),
    );
    let sim_seq = request_sim_seq(&mut core).expect("sim_seq");
    let _ = core.dispatch(AppCommand::SimulationCompleted(clean_sim_payload(
        sim_seq, now,
    )));
    let _ = core.dispatch(AppCommand::InitiateSigningHandoff(Box::new(
        InitiateHandoffParams {
            transport: ExternalSignerTransport::WalletConnectV2,
            wallet_name: String::from("Safe Mobile"),
            nonce: 42,
            safe_tx_hash: Some(String::from(DEMO_SAFE_TX_HASH)),
            expected_calldata_keccak: String::from(DEMO_BASE_BLOCK_HASH),
            max_fee_ceiling_wei: String::from("5000000000000000"),
            gas_ceiling: 400_000,
        },
    )));
    assert_eq!(
        core.snapshot().signing_handoff.plan_id.as_deref(),
        Some(DEMO_CLEAN_PLAN_ID)
    );
    assert_eq!(
        core.snapshot().signing_handoff.approval_digest.as_deref(),
        Some(DEMO_CLEAN_APPROVAL_DIGEST)
    );
    assert!(matches!(
        core.snapshot().signing_handoff.wallet_verification,
        Some(WalletVerificationView::Safe { nonce: 84, .. })
    ));
}

#[test]
fn long_horizon_parking_op_stack_3_step_and_in_transit_accounting() {
    use hpm_app_core::{
        ACTIVITY_KIT_SELF_PARK_SECS, LiveActivityHorizon, OP_STACK_CHALLENGE_WINDOW_SECS,
        OpStackTransitionError, OpStackWithdrawalPhase, classify_live_activity_horizon,
    };

    assert_eq!(ACTIVITY_KIT_SELF_PARK_SECS, 27_000);
    let t0 = DEFAULT_FROZEN_CLOCK_MS;

    assert_eq!(
        classify_live_activity_horizon(t0, t0 + 60_000, 2_700),
        LiveActivityHorizon::ActiveIsland
    );
    assert!(matches!(
        classify_live_activity_horizon(t0, t0, 28_800),
        LiveActivityHorizon::ParkBeforeCutoff { park_at_unix_ms, .. }
            if park_at_unix_ms == t0 + 27_000_000
    ));
    assert!(matches!(
        classify_live_activity_horizon(t0, t0 + 27_000_000, 600),
        LiveActivityHorizon::ParkBeforeCutoff { park_at_unix_ms, .. }
            if park_at_unix_ms == t0 + 27_000_000
    ));
    assert_eq!(
        classify_live_activity_horizon(t0, t0, OP_STACK_CHALLENGE_WINDOW_SECS),
        LiveActivityHorizon::MultiDayWidget {
            milestone_unix_ms: t0 + OP_STACK_CHALLENGE_WINDOW_SECS * 1_000,
        }
    );

    // OP Stack 3-signature withdrawal lifecycle + ProofInvalidated re-prove recovery.
    let mut saga = fresh_saga(t0);
    saga.advance_op_stack_phase(OpStackWithdrawalPhase::Initiate, t0 + 1)
        .expect("initiate");
    assert_eq!(
        saga.advance_op_stack_phase(OpStackWithdrawalPhase::Finalize, t0 + 2),
        Err(OpStackTransitionError {
            from: OpStackWithdrawalPhase::Initiate,
            to: OpStackWithdrawalPhase::Finalize,
        })
    );
    saga.advance_op_stack_phase(OpStackWithdrawalPhase::Prove, t0 + 3)
        .expect("prove");
    saga.advance_op_stack_phase(OpStackWithdrawalPhase::ProofInvalidated, t0 + 4)
        .expect("invalidated");
    saga.advance_op_stack_phase(OpStackWithdrawalPhase::Prove, t0 + 5)
        .expect("re-prove");
    saga.advance_op_stack_phase(OpStackWithdrawalPhase::Finalize, t0 + 6)
        .expect("finalize");
    assert_eq!(saga.op_stack_phase, Some(OpStackWithdrawalPhase::Finalize));

    // In-transit & awaiting Wave-1 USDC accounting across FleetSlice & SagaSlice.
    let mut core = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
    assert_eq!(
        core.snapshot().fleet.in_transit_usdc_display,
        "49,972.00 USDC"
    );
    assert_eq!(
        core.snapshot().saga.in_transit_usdc_display,
        "49,972.00 USDC"
    );
    assert_eq!(
        core.snapshot().fleet.awaiting_wave1_usdc_display,
        "0.00 USDC"
    );

    let _ = core.dispatch(AppCommand::TogglePrivacyMode);
    assert_eq!(
        core.snapshot().fleet.in_transit_usdc_display,
        format!("{REDACTED_MASK} USDC")
    );
    assert_eq!(
        core.snapshot().saga.in_transit_usdc_display,
        format!("{REDACTED_MASK} USDC")
    );
    let _ = core.dispatch(AppCommand::TogglePrivacyMode);

    let _ = core.dispatch(AppCommand::SagaSettleReserved {
        saga_id: String::from("saga_9f3a8c"),
        dst_block_hash: String::from(
            "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
        ),
        actual_delivered_amount_raw: 49_972_000_000,
        confirmations: 6,
    });
    assert_eq!(core.snapshot().fleet.in_transit_usdc_display, "0.00 USDC");
    assert_eq!(
        core.snapshot().fleet.awaiting_wave1_usdc_display,
        "49,972.00 USDC"
    );
    assert_eq!(
        core.snapshot().saga.awaiting_wave1_usdc_display,
        "49,972.00 USDC"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies log ruler monotonicity, StrataMicrobar, PolicyPauseCapability scope, OnboardingStage, and SentinelAlert"
)]
fn log_exit_gap_ruler_strata_microbar_pause_scope_onboarding_and_sentinel_verdict() {
    use hpm_app_core::{
        AlertLevel, ConfirmationGate, CustodyMode, DEFAULT_MICROBAR_MIN_SLIVER_BPS,
        DEFAULT_PAUSE_DURATION_SECS, LatencyClass, OnboardingStage, SentinelAlert, StrataMicrobar,
        WhoMustAct, is_single_position_id, log_exit_gap_position_bps,
    };

    // Exact log10 ruler landmarks & full monotonicity over 0..=10_500.
    assert_eq!(log_exit_gap_position_bps(0), 0);
    assert_eq!(log_exit_gap_position_bps(1), 0);
    assert_eq!(log_exit_gap_position_bps(10), 2_500);
    assert_eq!(log_exit_gap_position_bps(100), 5_000);
    assert_eq!(log_exit_gap_position_bps(1_000), 7_500);
    assert_eq!(log_exit_gap_position_bps(10_000), 10_000);
    assert_eq!(log_exit_gap_position_bps(50_000), 10_000);
    let mut prev = 0u16;
    for gap in 0u32..=10_500 {
        let pos = log_exit_gap_position_bps(gap);
        assert!(pos >= prev, "non-monotonic at gap={gap}: {pos} < {prev}");
        prev = pos;
    }

    // 3-segment StrataMicrobar omitting slivers below 2px on 120px bar (167 bps).
    assert_eq!(StrataMicrobar::min_sliver_bps_for_width(120, 2), 167);
    let bar = StrataMicrobar::from_bps_parts(10, 8_000, 1_990, DEFAULT_MICROBAR_MIN_SLIVER_BPS);
    assert_eq!(bar.cost_bps, 0, "10 bps sliver (< 167 bps) must be omitted");
    assert_eq!(bar.visible_segment_count(), 2);
    assert_eq!(bar.earned_bps + bar.incentive_bps, 10_000);

    // Pause capability: 1h default auto-resume, single position_id, NEVER cancels in-flight tx!
    assert_eq!(DEFAULT_PAUSE_DURATION_SECS, 3_600);
    assert!(is_single_position_id("pos_base_pendle_pt"));
    for bad_pos in ["", "*", "ALL", "pos_1,pos_2", "pos 1"] {
        assert!(!is_single_position_id(bad_pos));
    }
    let key = PauseCapabilityKey::from_bytes([0x77u8; 32]);
    assert!(
        key.mint_default_pause_capability("c1", "base_clmm_shield", "*", 1, 9_999_999_999_999)
            .is_err()
    );
    let scoped = key
        .mint_default_pause_capability(
            "c2",
            "base_clmm_shield",
            "pos_base_pendle_pt",
            1,
            DEFAULT_FROZEN_CLOCK_MS + 600_000,
        )
        .expect("mint scoped 1h cap");
    assert_eq!(scoped.max_pause_ttl_secs, 3_600);
    assert!(!scoped.cancels_in_flight_tx());
    let verifier = PolicyPauseVerifier::new(PauseCapabilityKey::from_bytes([0x77u8; 32]));
    assert!(
        verifier
            .verify_for_position(
                &scoped,
                CapabilityOperation::PausePolicy,
                "base_clmm_shield",
                "pos_base_pendle_pt",
                3_600,
                DEFAULT_FROZEN_CLOCK_MS + 1_000,
            )
            .is_ok()
    );
    assert!(matches!(
        verifier.verify_for_position(
            &scoped,
            CapabilityOperation::PausePolicy,
            "base_clmm_shield",
            "pos_other",
            3_600,
            DEFAULT_FROZEN_CLOCK_MS + 1_000,
        ),
        Err(WatchError::PositionScopeMismatch { .. })
    ));

    // Distinct namespaces eliminate the 3 colliding "Tier" schemes.
    let _ = (
        LatencyClass::InstantSync,
        AlertLevel::TimeSensitive,
        ConfirmationGate::HoldToArm,
        CustodyMode::IsolatedGuardianDaemon,
    );

    // First-run <60s onboarding stages & 3:14 AM Sentinel verdict fields.
    let mut fresh = AppCore::new(TestHarnessConfig::default());
    assert_eq!(
        fresh.snapshot().shell.onboarding_stage,
        OnboardingStage::Welcome
    );
    let out = fresh.dispatch(AppCommand::SetOnboardingStage {
        stage: OnboardingStage::DiscoveringLocalNode,
    });
    assert_eq!(out.dirty.mask, DirtySlices::SHELL);
    assert_eq!(
        fresh.snapshot().shell.onboarding_stage,
        OnboardingStage::DiscoveringLocalNode
    );

    let mut demo = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
    assert_eq!(
        demo.snapshot().shell.onboarding_stage,
        OnboardingStage::DemoPortfolio
    );
    let first_alert: &SentinelAlert = demo
        .snapshot()
        .sentinel
        .alerts
        .first()
        .expect("demo sentinel alert");
    assert_eq!(first_alert.who_must_act, WhoMustAct::UserActionRequired);
    assert_eq!(first_alert.outcome_label, "Your action needed");
    assert_eq!(first_alert.at_risk_display, "6,078.17 USDC");
    assert_ne!(first_alert.plain_verdict, "");

    let _ = demo.dispatch(AppCommand::TogglePrivacyMode);
    assert_eq!(
        demo.snapshot()
            .sentinel
            .alerts
            .first()
            .map(|a| a.at_risk_display.as_str()),
        Some("\u{2022}\u{2022}\u{2022}\u{2022} USDC")
    );
}

fn request_sim_seq(core: &mut AppCore) -> Option<u64> {
    core.dispatch(AppCommand::RequestSimulation)
        .effects
        .iter()
        .find_map(|e| match e {
            AppEffect::SimulateStrategy { request_seq, .. } => Some(*request_seq),
            _ => None,
        })
}

fn clean_sim_payload(request_seq: u64, now: u64) -> Box<SimulationResultPayload> {
    Box::new(SimulationResultPayload {
        request_seq,
        certificate: Some(sample_cert(now + 120_000, 120_000, 1_000)),
        guard_checks: Vec::new(),
        hazards: Vec::new(),
        firn_mark_raw: 1_000_000,
        ice_realizable_raw: 999_000,
        joint_realizable_raw: None,
        gap_bps: 10,
        gas_cost_raw: 500,
        protocol_exit_fees_raw: 500,
        slippage_raw: 0,
        unexplained_leak_raw: 0,
    })
}

#[test]
fn simulation_responses_rejected_unless_request_is_still_active() {
    let mut core = AppCore::with_live_backend(
        TestHarnessConfig::default(),
        String::from("http://127.0.0.1:8080"),
    );
    let now = core.snapshot().shell.now_unix_ms;
    let init_seq = request_sim_seq(&mut core).expect("init_seq");
    let _ = core.dispatch(AppCommand::SimulationCompleted(clean_sim_payload(
        init_seq, now,
    )));
    assert!(core.sign_gate().is_ready());

    // 1. Unsolicited failure when active_sim_seq == None is rejected.
    let initial_rev = core.revision();
    let _ = core.dispatch(AppCommand::SimulationFailed {
        request_seq: 1,
        detail: String::from("unsolicited failure"),
    });
    assert_eq!(core.revision(), initial_rev);
    assert!(core.sign_gate().is_ready());

    // 2. Sim A superseded by B; wrong future seq ignored while B is active.
    let seq_a = request_sim_seq(&mut core).expect("seq_a");
    let seq_b = request_sim_seq(&mut core).expect("seq_b");
    assert_ne!(seq_a, seq_b);

    let rev_pending = core.revision();
    let _ = core.dispatch(AppCommand::SimulationCompleted(clean_sim_payload(
        seq_b.saturating_add(99),
        now,
    )));
    assert_eq!(core.revision(), rev_pending);

    // B finishes FIRST with a blocking hazard (clearing active_sim_seq = None).
    let _ = core.dispatch(AppCommand::SimulationCompleted(Box::new(
        SimulationResultPayload {
            request_seq: seq_b,
            certificate: None,
            guard_checks: Vec::new(),
            hazards: vec![HazardItem {
                diag_code: String::from("E5010"),
                title: String::from("Post-condition slippage violation"),
                detail: String::from("Exit gap exceeded mandate cap"),
                blocks_approval: true,
            }],
            firn_mark_raw: 1_000_000,
            ice_realizable_raw: 900_000,
            joint_realizable_raw: None,
            gap_bps: 1_000,
            gas_cost_raw: 500,
            protocol_exit_fees_raw: 500,
            slippage_raw: 99_000,
            unexplained_leak_raw: 0,
        },
    )));
    let rev_after_b = core.revision();
    assert!(matches!(
        core.sign_gate(),
        SignGateState::BlockedByHazard { .. }
    ));

    // Late clean A arriving after B cleared active_sim_seq MUST NOT overwrite B's blocked gate.
    let late_a = core.dispatch(AppCommand::SimulationCompleted(clean_sim_payload(
        seq_a, now,
    )));
    assert_eq!(late_a.revision, rev_after_b);
    assert_eq!(late_a.dirty.mask, 0);
    assert!(matches!(
        core.sign_gate(),
        SignGateState::BlockedByHazard { .. }
    ));

    // 3. Sim C superseded by D; D succeeds cleanly, then late failed C MUST NOT erase D.
    let seq_c = request_sim_seq(&mut core).expect("seq_c");
    let seq_d = request_sim_seq(&mut core).expect("seq_d");
    let _ = core.dispatch(AppCommand::SimulationCompleted(clean_sim_payload(
        seq_d, now,
    )));
    let rev_after_d = core.revision();
    assert!(core.sign_gate().is_ready());

    let late_fail = core.dispatch(AppCommand::SimulationFailed {
        request_seq: seq_c,
        detail: String::from("stale cancelled sim C failed"),
    });
    assert_eq!(late_fail.revision, rev_after_d);
    assert_eq!(late_fail.dirty.mask, 0);
    assert!(core.sign_gate().is_ready());
    assert!(core.snapshot().review.certificate.is_some());
}

// ============================================================================
// 11. Wave-3 Performance & Parity Guards (Saga DirtySlices::FLEET, O(1) Index,
//     HclIntelCache Hit/Invalidation, Zero-Alloc Streaming Currency Scanner)
// ============================================================================

fn assert_saga_counters_match_reference(core: &AppCore, label: &str) {
    let snap = core.snapshot();
    let mut expected_active = 0u32;
    let mut expected_awaiting = 0u32;
    for s in &snap.saga.sagas {
        if s.state.is_active() {
            expected_active = expected_active.saturating_add(1);
        }
        if matches!(
            s.state,
            BridgeSagaState::SettledReserved | BridgeSagaState::Wave1ResimRequired
        ) {
            expected_awaiting = expected_awaiting.saturating_add(1);
        }
    }
    assert_eq!(
        snap.saga.active_count, expected_active,
        "{label}: active_count drift"
    );
    assert_eq!(
        snap.saga.awaiting_wave1_count, expected_awaiting,
        "{label}: awaiting_wave1_count drift"
    );

    let (in_transit_raw, awaiting_raw) =
        hpm_app_core::summarize_usdc_saga_balances(&snap.saga.sagas);
    let spec = AmountFormatSpec::usdc(snap.shell.locale, SignDisplay::Standard, snap.shell.privacy);
    let expected_in_transit =
        format_amount_i128(i128::try_from(in_transit_raw).unwrap_or(i128::MAX), spec).display;
    let expected_awaiting_disp =
        format_amount_i128(i128::try_from(awaiting_raw).unwrap_or(i128::MAX), spec).display;

    assert_eq!(
        snap.saga.in_transit_usdc_display, expected_in_transit,
        "{label}: saga.in_transit_usdc_display drift"
    );
    assert_eq!(
        snap.saga.awaiting_wave1_usdc_display, expected_awaiting_disp,
        "{label}: saga.awaiting_wave1_usdc_display drift"
    );
    assert_eq!(
        snap.fleet.in_transit_usdc_display, expected_in_transit,
        "{label}: fleet.in_transit_usdc_display drift"
    );
    assert_eq!(
        snap.fleet.awaiting_wave1_usdc_display, expected_awaiting_disp,
        "{label}: fleet.awaiting_wave1_usdc_display drift"
    );
}

fn live_fleet_payload() -> LiveSnapshotPayload {
    LiveSnapshotPayload {
        server_now_unix_ms: DEFAULT_FROZEN_CLOCK_MS,
        chain_id: 8453,
        chain_label: String::from("Base"),
        block_number: 54_218_400,
        block_hash: String::from(DEMO_BASE_BLOCK_HASH),
        fleet_rows: vec![LiveFleetRowInput {
            id: String::from("pos_base_01"),
            label: String::from("Base Reserve"),
            protocol: String::from("aave_v3"),
            chain: String::from("base"),
            firn_mark_raw: 100_000_000_000,
            ice_realizable_raw: 99_800_000_000,
            delta_24h_raw: 120_000_000,
            exit_gap_bps: 20,
            health_factor_bps: Some(25_000),
            needs_attention: false,
            attention_reason: None,
            tone: StatusTone::Lagoon,
        }],
        sagas: Vec::new(),
    }
}

fn hydrate_and_check_parity(
    core: &mut AppCore,
    payload: &LiveSnapshotPayload,
) -> hpm_app_core::DispatchOutput {
    let mut cached = core.snapshot().clone();
    dispatch_and_verify_incremental_parity(
        core,
        &mut cached,
        &mut std::collections::BTreeSet::new(),
        AppCommand::HydrateLiveSnapshot(Box::new(payload.clone())),
    )
}

#[test]
fn unchanged_live_fleet_still_updates_pin_review_and_watch() {
    let mut core = AppCore::with_live_backend(
        TestHarnessConfig::default(),
        String::from("http://127.0.0.1"),
    );
    let mut payload = live_fleet_payload();
    let first = hydrate_and_check_parity(&mut core, &payload);
    assert!(first.dirty.contains(DirtySlices::FLEET));
    let seq = request_sim_seq(&mut core).expect("simulation request");
    let _ = core.dispatch(AppCommand::SimulationCompleted(clean_sim_payload(
        seq,
        payload.server_now_unix_ms,
    )));
    assert!(core.sign_gate().is_ready());
    let fleet_rev = core.snapshot().slice_revs.fleet_rev;
    let rows = core.snapshot().fleet.rows.as_ptr();
    payload.server_now_unix_ms += 300_000;
    payload.block_number += 1;
    payload.block_hash = format!("0x{:064x}", payload.block_number);
    let next = hydrate_and_check_parity(&mut core, &payload);
    assert_eq!(next.dirty.mask, DirtySlices::SHELL | DirtySlices::REVIEW);
    assert_eq!(core.snapshot().slice_revs.fleet_rev, fleet_rev);
    assert_eq!(core.snapshot().fleet.rows.as_ptr(), rows);
    let shell = &core.snapshot().shell;
    assert_eq!(shell.now_unix_ms, payload.server_now_unix_ms);
    assert_eq!(shell.block_pin.block_number, payload.block_number);
    assert_eq!(
        shell.block_pin.block_hash_short,
        abbreviate_hex_id(&payload.block_hash)
    );
    assert!(matches!(core.sign_gate(), SignGateState::Expired { .. }));
    assert_eq!(
        next.effects,
        vec![AppEffect::PushWatchSnapshot(Box::new(
            core.project_watch_snapshot_v1()
        ))]
    );
}

#[test]
fn live_fleet_refresh_after_clearing_filter_keeps_rows_and_notifies_once() {
    let mut core = AppCore::new(TestHarnessConfig::default());
    let mut payload = live_fleet_payload();
    let template = payload.fleet_rows.first().expect("template").clone();
    payload.fleet_rows.push(LiveFleetRowInput {
        id: String::from("other"),
        label: String::from("Another position"),
        ..template
    });
    let _ = hydrate_and_check_parity(&mut core, &payload);
    for query in ["Another", ""] {
        let _ = core.dispatch(AppCommand::UpdateFleetFilter {
            search_query: String::from(query),
            chain_filter: None,
            sort_by: FleetSortBy::LabelAsc,
        });
    }
    let fleet = core.snapshot().fleet.clone();
    let rows = core.snapshot().fleet.rows.as_ptr();
    payload.block_number += 1;
    let refresh = hydrate_and_check_parity(&mut core, &payload);
    assert!(refresh.dirty.contains(DirtySlices::FLEET));
    assert_eq!(core.snapshot().fleet, fleet);
    assert_eq!(core.snapshot().fleet.rows.as_ptr(), rows);
    let repeat = hydrate_and_check_parity(&mut core, &payload);
    assert!(!repeat.dirty.contains(DirtySlices::FLEET));
}

#[test]
fn empty_live_fleet_projects_on_bootstrap_and_after_reset() {
    let mut core = AppCore::new(TestHarnessConfig::default());
    let mut payload = live_fleet_payload();
    payload.fleet_rows.clear();
    for privacy in [PrivacyMode::Visible, PrivacyMode::Redacted] {
        let first = hydrate_and_check_parity(&mut core, &payload);
        assert!(first.dirty.contains(DirtySlices::FLEET));
        assert_eq!(core.snapshot().fleet.total_firn_mark.privacy, privacy);
        let repeat = hydrate_and_check_parity(&mut core, &payload);
        assert!(!repeat.dirty.contains(DirtySlices::FLEET));
        if privacy == PrivacyMode::Visible {
            let _ = core.dispatch(AppCommand::TogglePrivacyMode);
            let _ = core.dispatch(AppCommand::SetWatchOnlyAddress {
                address: String::from(DEMO_HOLDER_ADDRESS),
            });
        }
    }
}

#[test]
fn live_fleet_compares_every_field_including_filtered_rows() {
    let mutations: [fn(&mut LiveFleetRowInput); 12] = [
        |r| r.id.push('2'),
        |r| r.label.push('2'),
        |r| r.protocol.push('2'),
        |r| r.chain.push('2'),
        |r| r.firn_mark_raw += 1,
        |r| r.ice_realizable_raw -= 1,
        |r| r.delta_24h_raw += 1,
        |r| r.exit_gap_bps += 1,
        |r| r.health_factor_bps = None,
        |r| r.needs_attention = true,
        |r| r.attention_reason = Some(String::from("Check")),
        |r| r.tone = StatusTone::Saffron,
    ];
    let mut core = AppCore::new(TestHarnessConfig::default());
    let _ = core.dispatch(AppCommand::UpdateFleetFilter {
        search_query: String::from("absent"),
        chain_filter: None,
        sort_by: FleetSortBy::LabelAsc,
    });
    let mut payload = live_fleet_payload();
    let _ = hydrate_and_check_parity(&mut core, &payload);
    for mutate in mutations {
        mutate(payload.fleet_rows.last_mut().expect("one row"));
        let update = hydrate_and_check_parity(&mut core, &payload);
        assert!(update.dirty.contains(DirtySlices::FLEET));
        assert_eq!(core.snapshot().fleet.rows.len(), 0);
        let repeat = hydrate_and_check_parity(&mut core, &payload);
        assert!(!repeat.dirty.contains(DirtySlices::FLEET));
    }
    let _ = core.dispatch(AppCommand::UpdateFleetFilter {
        search_query: String::new(),
        chain_filter: None,
        sort_by: FleetSortBy::RealizableDesc,
    });
    let mut cold = AppCore::new(TestHarnessConfig::default());
    let _ = hydrate_and_check_parity(&mut cold, &payload);
    assert_eq!(core.snapshot().fleet, cold.snapshot().fleet);
    payload.fleet_rows.clear();
    assert!(
        hydrate_and_check_parity(&mut core, &payload)
            .dirty
            .contains(DirtySlices::FLEET)
    );
    assert_eq!(core.snapshot().fleet.total_count, 0);
}

#[test]
fn live_fleet_restores_source_order_for_tied_duplicates_and_preserves_display_changes() {
    let mut core = AppCore::new(TestHarnessConfig::default());
    let mut payload = live_fleet_payload();
    let row = payload.fleet_rows.first().expect("one row").clone();
    for label in ["Keep Z", "Keep A"] {
        payload.fleet_rows.push(LiveFleetRowInput {
            label: String::from(label),
            ..row.clone()
        });
    }
    let _ = hydrate_and_check_parity(&mut core, &payload);
    let filter = AppCommand::UpdateFleetFilter {
        search_query: String::from(" keep "),
        chain_filter: Some(String::from("BASE")),
        sort_by: FleetSortBy::ExitGapDesc,
    };
    let _ = core.dispatch(filter.clone());
    let mut cold = AppCore::new(TestHarnessConfig::default());
    let _ = cold.dispatch(filter);
    let _ = hydrate_and_check_parity(&mut cold, &payload);
    // Filtering by swap_remove may permute tied rows compared with a fresh projection.
    let _ = hydrate_and_check_parity(&mut core, &payload);
    assert_eq!(core.snapshot().fleet, cold.snapshot().fleet);
    for command in [
        AppCommand::ToggleFleetPin {
            position_id: row.id,
        },
        AppCommand::SetLocale {
            locale: Locale::DeCh,
        },
        AppCommand::TogglePrivacyMode,
        AppCommand::TogglePrivacyMode,
    ] {
        let _ = core.dispatch(command.clone());
        let _ = cold.dispatch(command);
        let repeat = hydrate_and_check_parity(&mut core, &payload);
        assert!(!repeat.dirty.contains(DirtySlices::FLEET));
        assert_eq!(core.snapshot().fleet, cold.snapshot().fleet);
    }
    payload.fleet_rows.reverse();
    let changed = hydrate_and_check_parity(&mut core, &payload);
    assert!(changed.dirty.contains(DirtySlices::FLEET));
    assert_ne!(core.snapshot().fleet.rows, cold.snapshot().fleet.rows);
}

#[test]
fn live_fleet_single_replacement_matches_source_order_totals_and_a_fresh_sort() {
    for sort_by in [
        FleetSortBy::RealizableDesc,
        FleetSortBy::HealthFactorAsc,
        FleetSortBy::LabelAsc,
        FleetSortBy::ExitGapDesc,
    ] {
        let mut payload = live_fleet_payload();
        let template = payload.fleet_rows.pop().expect("template");
        payload.fleet_rows = [i128::MAX, 1, -1, i128::MIN, 5]
            .into_iter()
            .enumerate()
            .map(|(index, amount)| LiveFleetRowInput {
                id: format!("pos-{index}"),
                label: format!("Vault {index}"),
                firn_mark_raw: amount,
                delta_24h_raw: amount,
                ..template.clone()
            })
            .collect();
        let filter = AppCommand::UpdateFleetFilter {
            search_query: String::new(),
            chain_filter: None,
            sort_by,
        };
        let mut core = AppCore::new(TestHarnessConfig::default());
        let _ = core.dispatch(filter.clone());
        let _ = hydrate_and_check_parity(&mut core, &payload);
        for index in [0, 2, 4] {
            let row = payload.fleet_rows.get_mut(index).expect("position");
            row.label = format!("A-{index}");
            row.firn_mark_raw = 99;
            row.ice_realizable_raw = i128::MAX;
            row.delta_24h_raw = i128::MIN;
            row.health_factor_bps = None;
            row.exit_gap_bps = 10_000;
            row.needs_attention = true;
            row.attention_reason = Some(String::from("Review"));
            row.tone = StatusTone::Saffron;
            let storage = core.snapshot().fleet.rows.as_ptr();
            let update = hydrate_and_check_parity(&mut core, &payload);
            assert!(update.dirty.contains(DirtySlices::FLEET));
            assert_eq!(core.snapshot().fleet.rows.as_ptr(), storage);
            let mut cold = AppCore::new(TestHarnessConfig::default());
            let _ = cold.dispatch(filter.clone());
            let _ = hydrate_and_check_parity(&mut cold, &payload);
            assert_eq!(
                core.snapshot().fleet,
                cold.snapshot().fleet,
                "{sort_by:?} row {index}"
            );
            let repeat = hydrate_and_check_parity(&mut core, &payload);
            assert!(!repeat.dirty.contains(DirtySlices::FLEET));
        }
    }
}

#[test]
fn live_fleet_rebuilds_for_ambiguous_slots_filter_crossings_and_multiple_changes() {
    let mut payload = live_fleet_payload();
    let template = payload.fleet_rows.first().expect("template").clone();
    payload.fleet_rows.push(LiveFleetRowInput {
        label: String::from("Second"),
        ..template.clone()
    });
    payload.fleet_rows.push(LiveFleetRowInput {
        id: String::from("other"),
        ..template
    });
    let filter = AppCommand::UpdateFleetFilter {
        search_query: String::new(),
        chain_filter: Some(String::from("BASE")),
        sort_by: FleetSortBy::RealizableDesc,
    };
    let mut core = AppCore::new(TestHarnessConfig::default());
    let _ = core.dispatch(filter.clone());
    let _ = hydrate_and_check_parity(&mut core, &payload);
    let mut check = |payload: &LiveSnapshotPayload| {
        let update = hydrate_and_check_parity(&mut core, payload);
        assert!(update.dirty.contains(DirtySlices::FLEET));
        let mut cold = AppCore::new(TestHarnessConfig::default());
        let _ = cold.dispatch(filter.clone());
        let _ = hydrate_and_check_parity(&mut cold, payload);
        assert_eq!(core.snapshot().fleet, cold.snapshot().fleet);
    };
    // The changed ID is unique but two unrelated visible rows tie.
    payload
        .fleet_rows
        .last_mut()
        .expect("other")
        .ice_realizable_raw = i128::MAX;
    check(&payload);
    payload
        .fleet_rows
        .get_mut(1)
        .expect("duplicate")
        .ice_realizable_raw = 42;
    check(&payload);
    payload
        .fleet_rows
        .first_mut()
        .expect("first")
        .label
        .push('!');
    check(&payload);
    payload.fleet_rows.last_mut().expect("other").chain = String::from("op");
    check(&payload);
    payload.fleet_rows.last_mut().expect("other").chain = String::from("base");
    check(&payload);
    payload
        .fleet_rows
        .first_mut()
        .expect("first")
        .needs_attention = true;
    payload
        .fleet_rows
        .last_mut()
        .expect("other")
        .attention_reason = Some(String::from("Check"));
    check(&payload);
}

#[test]
fn live_fleet_bulk_updates_match_fresh_projection_across_both_partitions() {
    let mut initial = live_fleet_payload();
    let template = initial.fleet_rows.pop().expect("template");
    initial.fleet_rows = (0..8)
        .map(|i| LiveFleetRowInput {
            id: format!("pos-{}", i % 5),
            label: format!("Vault {i}"),
            attention_reason: Some(format!("Warning {i}")),
            ..template.clone()
        })
        .collect();
    let mut updated = initial.clone();
    for (index, row) in updated.fleet_rows.iter_mut().enumerate() {
        row.ice_realizable_raw = i128::try_from(index).expect("small index");
        match index {
            0 => row.id = String::from("pos-9"),
            1 => row.label = String::from("Vault A"),
            2 => row.protocol = String::from("aave_v2"),
            3 => row.chain = String::from("optimism"),
            4 => row.attention_reason = Some(String::from("Warning X")),
            5 => row.attention_reason = None,
            6 => row.label = String::from("Hidden"),
            _ => row.tone = StatusTone::Saffron,
        }
    }
    let mut warm = AppCore::new(TestHarnessConfig::default());
    let mut cold = AppCore::new(TestHarnessConfig::default());
    for core in [&mut warm, &mut cold] {
        let _ = core.dispatch(AppCommand::UpdateFleetFilter {
            search_query: String::from("vault"),
            chain_filter: Some(String::from("BASE")),
            sort_by: FleetSortBy::LabelAsc,
        });
        let _ = core.dispatch(AppCommand::TogglePrivacyMode);
    }
    let _ = hydrate_and_check_parity(&mut warm, &initial);
    let update = hydrate_and_check_parity(&mut warm, &updated);
    assert!(update.dirty.contains(DirtySlices::FLEET));
    let _ = hydrate_and_check_parity(&mut cold, &updated);
    assert_eq!(warm.snapshot().fleet, cold.snapshot().fleet);
    let repeat = hydrate_and_check_parity(&mut warm, &updated);
    assert!(!repeat.dirty.contains(DirtySlices::FLEET));
    for command in [
        AppCommand::UpdateFleetFilter {
            search_query: String::new(),
            chain_filter: None,
            sort_by: FleetSortBy::RealizableDesc,
        },
        AppCommand::TogglePrivacyMode,
    ] {
        let _ = warm.dispatch(command.clone());
        let _ = cold.dispatch(command);
        assert_eq!(warm.snapshot().fleet, cold.snapshot().fleet);
    }

    // Both the old and new iterators can be shorter, with reordered, repeated IDs.
    updated.fleet_rows.reverse();
    updated.fleet_rows.truncate(4);
    for payload in [&updated, &initial] {
        let _ = hydrate_and_check_parity(&mut warm, payload);
        let mut fresh = AppCore::new(TestHarnessConfig::default());
        let _ = hydrate_and_check_parity(&mut fresh, payload);
        assert_eq!(warm.snapshot().fleet, fresh.snapshot().fleet);
    }
}

#[test]
fn live_fleet_saga_replacement_only_dirties_changed_transit_displays() {
    let mut core = AppCore::new(TestHarnessConfig::default());
    let mut payload = live_fleet_payload();
    let _ = hydrate_and_check_parity(&mut core, &payload);
    let mut saga = fresh_saga(payload.server_now_unix_ms);
    payload.sagas = vec![saga.clone()];
    let added = hydrate_and_check_parity(&mut core, &payload);
    assert!(added.dirty.contains(DirtySlices::SAGA | DirtySlices::FLEET));
    assert_saga_counters_match_reference(&core, "in transit");
    saga.current_confirmations += 1;
    payload.sagas = vec![saga.clone()];
    let progress = hydrate_and_check_parity(&mut core, &payload);
    assert!(progress.dirty.contains(DirtySlices::SAGA));
    assert!(!progress.dirty.contains(DirtySlices::FLEET));
    saga.state = BridgeSagaState::SettledReserved;
    saga.actual_delivered_amount_raw = Some(saga.expected_amount_raw);
    payload.sagas = vec![saga.clone()];
    let settled = hydrate_and_check_parity(&mut core, &payload);
    assert!(
        settled
            .dirty
            .contains(DirtySlices::SAGA | DirtySlices::FLEET)
    );
    assert_saga_counters_match_reference(&core, "awaiting wave 1");
    let _ = core.dispatch(AppCommand::TogglePrivacyMode);
    saga.actual_delivered_amount_raw = Some(42_000_000);
    payload.sagas = vec![saga];
    let redacted = hydrate_and_check_parity(&mut core, &payload);
    assert!(!redacted.dirty.contains(DirtySlices::FLEET));
    payload.sagas.clear();
    let retained = hydrate_and_check_parity(&mut core, &payload);
    assert_eq!(
        retained.dirty.mask,
        DirtySlices::SHELL | DirtySlices::REVIEW
    );
    assert_eq!(core.snapshot().saga.sagas.len(), 1);
    let _ = core.dispatch(AppCommand::TogglePrivacyMode);
    assert_saga_counters_match_reference(&core, "visible again");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies conditional DirtySlices::FLEET across every bridge saga lifecycle edge"
)]
fn saga_mutations_mark_fleet_dirty_only_when_fleet_visible_totals_change() {
    use hpm_app_core::OpStackWithdrawalPhase;

    let now = DEFAULT_FROZEN_CLOCK_MS;
    let mut core = AppCore::with_live_backend(
        TestHarnessConfig::default(),
        String::from("http://127.0.0.1:8787"),
    );

    let _ = hydrate_and_check_parity(&mut core, &live_fleet_payload());
    assert_saga_counters_match_reference(&core, "initial hydrated");

    // 1. Track USDC saga -> fleet.in_transit changes 0.00 -> 50,000.00 USDC -> FLEET dirty!
    let mut usdc_saga = fresh_saga(now);
    usdc_saga.saga_id = String::from("saga_usdc_1");
    let out = core.dispatch(AppCommand::TrackBridgeSaga(Box::new(usdc_saga.clone())));
    assert!(out.dirty.contains(DirtySlices::SAGA | DirtySlices::FLEET));
    assert_saga_counters_match_reference(&core, "track usdc");

    // 2. Duplicate TrackBridgeSaga -> no-op!
    let dup = core.dispatch(AppCommand::TrackBridgeSaga(Box::new(usdc_saga)));
    assert!(dup.dirty.is_empty());

    // 3. Track non-USDC (ETH) saga -> fleet USDC displays unchanged -> FLEET NOT dirty!
    let mut eth_saga = fresh_saga(now);
    eth_saga.saga_id = String::from("saga_eth_1");
    eth_saga.asset_symbol = String::from("ETH");
    eth_saga.asset_decimals = 18;
    let fleet_rev_before = core.snapshot().slice_revs.fleet_rev;
    let out_eth = core.dispatch(AppCommand::TrackBridgeSaga(Box::new(eth_saga)));
    assert!(out_eth.dirty.contains(DirtySlices::SAGA));
    assert!(!out_eth.dirty.contains(DirtySlices::FLEET));
    assert_eq!(core.snapshot().slice_revs.fleet_rev, fleet_rev_before);
    assert_saga_counters_match_reference(&core, "track eth");

    // 4. Wave0Pending -> SourceConfirmed -> in_transit unchanged -> FLEET NOT dirty!
    let out_src = core.dispatch(AppCommand::SagaConfirmSource {
        saga_id: String::from("saga_usdc_1"),
        src_confirmed_block: 21_402_880,
    });
    assert!(out_src.dirty.contains(DirtySlices::SAGA));
    assert!(!out_src.dirty.contains(DirtySlices::FLEET));
    assert_eq!(core.snapshot().slice_revs.fleet_rev, fleet_rev_before);
    assert_saga_counters_match_reference(&core, "confirm source");

    // 5. SourceConfirmed -> DestObservedUnfinalized with delivered != expected -> FLEET dirty!
    let out_obs1 = core.dispatch(AppCommand::SagaObserveDestUnfinalized {
        saga_id: String::from("saga_usdc_1"),
        dst_block_number: 54_218_400,
        dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
        actual_delivered_amount_raw: 49_972_000_000,
        confirmations: 1,
    });
    assert!(
        out_obs1
            .dirty
            .contains(DirtySlices::SAGA | DirtySlices::FLEET)
    );
    assert_saga_counters_match_reference(&core, "observe dest fee delta");

    // 6. Confirmation ticks 2/6 .. 6/6 -> fleet displays unchanged -> FLEET NOT dirty!
    let fleet_rev_after_obs = core.snapshot().slice_revs.fleet_rev;
    for confs in 2..=6 {
        let tick = core.dispatch(AppCommand::SagaObserveDestUnfinalized {
            saga_id: String::from("saga_usdc_1"),
            dst_block_number: 54_218_400,
            dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
            actual_delivered_amount_raw: 49_972_000_000,
            confirmations: confs,
        });
        assert!(tick.dirty.contains(DirtySlices::SAGA));
        assert!(
            !tick.dirty.contains(DirtySlices::FLEET),
            "confirmation tick {confs}/6 must not mark DirtySlices::FLEET"
        );
        assert_eq!(core.snapshot().slice_revs.fleet_rev, fleet_rev_after_obs);
        assert_saga_counters_match_reference(&core, "confirm tick");
    }

    // 7. Reorg rollback reverts 49,972 -> 50,000 expected -> FLEET dirty!
    let out_reorg = core.dispatch(AppCommand::SagaRollbackDestReorg {
        saga_id: String::from("saga_usdc_1"),
        reason: String::from("1-block reorg"),
    });
    assert!(
        out_reorg
            .dirty
            .contains(DirtySlices::SAGA | DirtySlices::FLEET)
    );
    assert_saga_counters_match_reference(&core, "reorg delta");

    // 8. Observe dest with delivered == expected (50,000) -> FLEET NOT dirty!
    let fleet_rev_pre_eq = core.snapshot().slice_revs.fleet_rev;
    let out_obs_eq = core.dispatch(AppCommand::SagaObserveDestUnfinalized {
        saga_id: String::from("saga_usdc_1"),
        dst_block_number: 54_218_405,
        dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
        actual_delivered_amount_raw: 50_000_000_000,
        confirmations: 6,
    });
    assert!(out_obs_eq.dirty.contains(DirtySlices::SAGA));
    assert!(!out_obs_eq.dirty.contains(DirtySlices::FLEET));
    assert_eq!(core.snapshot().slice_revs.fleet_rev, fleet_rev_pre_eq);

    // 9. Settle & reserve moves 50,000 from in_transit -> awaiting_wave1 -> FLEET dirty!
    let out_settle = core.dispatch(AppCommand::SagaSettleReserved {
        saga_id: String::from("saga_usdc_1"),
        dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
        actual_delivered_amount_raw: 50_000_000_000,
        confirmations: 6,
    });
    assert!(
        out_settle
            .dirty
            .contains(DirtySlices::SAGA | DirtySlices::FLEET)
    );
    assert_saga_counters_match_reference(&core, "settle reserved");

    // 10. RecordWave1Resim & ApproveWave1 leave awaiting_wave1_usdc_display identical -> FLEET NOT dirty!
    let fleet_rev_settled = core.snapshot().slice_revs.fleet_rev;
    let out_resim = core.dispatch(AppCommand::SagaRecordWave1Resim {
        saga_id: String::from("saga_usdc_1"),
        receipt: Box::new(Wave1ResimReceipt {
            dst_block_number: 54_218_405,
            dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
            simulated_input_amount_raw: 50_000_000_000,
            execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
            approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
            market_drift_bps: 0,
            expires_at_unix_ms: now + 120_000,
        }),
    });
    assert!(out_resim.dirty.contains(DirtySlices::SAGA));
    assert!(!out_resim.dirty.contains(DirtySlices::FLEET));
    assert_eq!(core.snapshot().slice_revs.fleet_rev, fleet_rev_settled);

    let out_approve = core.dispatch(AppCommand::SagaApproveWave1 {
        saga_id: String::from("saga_usdc_1"),
        approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
    });
    assert!(out_approve.dirty.contains(DirtySlices::SAGA));
    assert!(!out_approve.dirty.contains(DirtySlices::FLEET));
    assert_eq!(core.snapshot().slice_revs.fleet_rev, fleet_rev_settled);
    assert_saga_counters_match_reference(&core, "approve wave1");

    // 11. SagaComplete drops awaiting_wave1 from 50,000 -> 0.00 -> FLEET dirty!
    let out_done = core.dispatch(AppCommand::SagaComplete {
        saga_id: String::from("saga_usdc_1"),
        wave1_tx_hash: String::from(DEMO_CLEAN_EXECUTION_ID),
    });
    assert!(
        out_done
            .dirty
            .contains(DirtySlices::SAGA | DirtySlices::FLEET)
    );
    assert_saga_counters_match_reference(&core, "complete");

    // 12. OP Stack withdrawal: Initiate/Prove/ProofInvalidated do NOT dirty FLEET, Finalize DOES!
    let mut op_saga = fresh_saga(now);
    op_saga.saga_id = String::from("saga_op_usdc");
    let _ = core.dispatch(AppCommand::TrackBridgeSaga(Box::new(op_saga)));
    let fleet_rev_op = core.snapshot().slice_revs.fleet_rev;
    let out_init = core.dispatch(AppCommand::TransitionOpStackPhase {
        saga_id: String::from("saga_op_usdc"),
        next_phase: OpStackWithdrawalPhase::Initiate,
        tx_hash: Some(String::from(DEMO_CLEAN_EXECUTION_ID)),
        evidence_block: Some(100),
    });
    assert!(out_init.dirty.contains(DirtySlices::SAGA));
    assert!(!out_init.dirty.contains(DirtySlices::FLEET));
    assert_eq!(core.snapshot().slice_revs.fleet_rev, fleet_rev_op);

    let out_prove = core.dispatch(AppCommand::TransitionOpStackPhase {
        saga_id: String::from("saga_op_usdc"),
        next_phase: OpStackWithdrawalPhase::Prove,
        tx_hash: Some(String::from(DEMO_CLEAN_PLAN_ID)),
        evidence_block: Some(200),
    });
    assert!(out_prove.dirty.contains(DirtySlices::SAGA));
    assert!(!out_prove.dirty.contains(DirtySlices::FLEET));

    let _ = core.dispatch(AppCommand::Tick {
        now_unix_ms: now + (hpm_app_core::OP_STACK_CHALLENGE_WINDOW_SECS + 10) * 1_000,
    });
    let out_fin = core.dispatch(AppCommand::TransitionOpStackPhase {
        saga_id: String::from("saga_op_usdc"),
        next_phase: OpStackWithdrawalPhase::Finalize,
        tx_hash: Some(String::from(DEMO_BASE_BLOCK_HASH)),
        evidence_block: Some(300),
    });
    assert!(
        out_fin
            .dirty
            .contains(DirtySlices::SAGA | DirtySlices::FLEET)
    );
    assert_saga_counters_match_reference(&core, "op stack finalize");

    // 13. PrivacyMode::Redacted: displays remain `•••• USDC` across USDC transitions -> FLEET NOT dirty!
    let _ = core.dispatch(AppCommand::SetPrivacyMode {
        privacy: PrivacyMode::Redacted,
    });
    let mut red_saga = fresh_saga(now);
    red_saga.saga_id = String::from("saga_redacted");
    let fleet_rev_red = core.snapshot().slice_revs.fleet_rev;
    let out_red = core.dispatch(AppCommand::TrackBridgeSaga(Box::new(red_saga)));
    assert!(out_red.dirty.contains(DirtySlices::SAGA));
    assert!(!out_red.dirty.contains(DirtySlices::FLEET));
    assert_eq!(core.snapshot().slice_revs.fleet_rev, fleet_rev_red);
    assert_saga_counters_match_reference(&core, "redacted mode");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "randomized differential test verifying O(1) saga index + incremental counters + saturation fallback"
)]
fn indexed_saga_tracking_and_incremental_counters_match_full_scan_differentially() {
    use hpm_app_core::{LiveFleetRowInput, LiveSnapshotPayload};

    let mut core = AppCore::with_live_backend(
        TestHarnessConfig::default(),
        String::from("http://127.0.0.1:8787"),
    );
    let mut rng: u64 = 0x5EED_CAFE_1234_ABCD;
    let mut next_rand = || {
        rng = rng
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        rng
    };

    let now = DEFAULT_FROZEN_CLOCK_MS;
    let mut tracked_ids: Vec<String> = Vec::new();
    let mut next_id = 0u64;

    for step in 0..400usize {
        let roll = next_rand() % 100;
        let fleet_before = (
            core.snapshot().fleet.in_transit_usdc_display.clone(),
            core.snapshot().fleet.awaiting_wave1_usdc_display.clone(),
        );

        let is_saga_cmd = if roll < 28 || tracked_ids.is_empty() {
            // Track new or duplicate saga with diverse assets, decimals, and initial states.
            let is_dup = !tracked_ids.is_empty() && (next_rand() % 5 == 0);
            let id = if is_dup {
                let idx = usize::try_from(next_rand() % u64::try_from(tracked_ids.len()).unwrap())
                    .unwrap();
                tracked_ids.get(idx).cloned().unwrap()
            } else {
                next_id = next_id.saturating_add(1);
                let fresh = format!("saga_diff_{next_id:04}");
                tracked_ids.push(fresh.clone());
                fresh
            };
            let mut rec = fresh_saga(now + u64::try_from(step).unwrap());
            rec.saga_id = id;
            rec.asset_symbol = match next_rand() % 4 {
                0 => String::from("USDC"),
                1 => String::from("usdc"),
                2 => String::from("ETH"),
                _ => String::from("WBTC"),
            };
            rec.asset_decimals = if next_rand() % 6 == 0 { 18 } else { 6 };
            rec.expected_amount_raw = u128::from((next_rand() % 100_000) + 1) * 1_000_000;
            rec.state = match next_rand() % 5 {
                0 => BridgeSagaState::Wave0Pending,
                1 => BridgeSagaState::SourceConfirmed,
                2 => {
                    rec.dst_block_hash = Some(String::from(DEMO_BASE_BLOCK_HASH));
                    rec.actual_delivered_amount_raw = Some(rec.expected_amount_raw);
                    BridgeSagaState::DestObservedUnfinalized
                }
                3 => BridgeSagaState::Completed,
                _ => BridgeSagaState::RecoverableCustodyHold,
            };
            let out = core.dispatch(AppCommand::TrackBridgeSaga(Box::new(rec)));
            let fleet_after = (
                core.snapshot().fleet.in_transit_usdc_display.clone(),
                core.snapshot().fleet.awaiting_wave1_usdc_display.clone(),
            );
            assert_eq!(
                out.dirty.contains(DirtySlices::FLEET),
                fleet_before != fleet_after,
                "step {step}: TrackBridgeSaga FLEET dirty bit must match display change"
            );
            true
        } else if roll < 78 {
            // Mutate a random existing saga through valid and invalid transitions.
            let idx =
                usize::try_from(next_rand() % u64::try_from(tracked_ids.len()).unwrap()).unwrap();
            let saga_id = tracked_ids.get(idx).cloned().unwrap();
            let op = next_rand() % 7;
            let out = match op {
                0 => core.dispatch(AppCommand::SagaConfirmSource {
                    saga_id,
                    src_confirmed_block: 21_402_880 + u64::try_from(step).unwrap(),
                }),
                1 => {
                    let delivered = u128::from((next_rand() % 90_000) + 1) * 1_000_000;
                    core.dispatch(AppCommand::SagaObserveDestUnfinalized {
                        saga_id,
                        dst_block_number: 54_218_400,
                        dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
                        actual_delivered_amount_raw: delivered,
                        confirmations: u32::try_from((next_rand() % 6) + 1).unwrap(),
                    })
                }
                2 => core.dispatch(AppCommand::SagaRollbackDestReorg {
                    saga_id,
                    reason: String::from("reorg"),
                }),
                3 => {
                    let delivered = u128::from((next_rand() % 90_000) + 1) * 1_000_000;
                    core.dispatch(AppCommand::SagaSettleReserved {
                        saga_id,
                        dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
                        actual_delivered_amount_raw: delivered,
                        confirmations: 6,
                    })
                }
                4 => {
                    let delivered = core
                        .snapshot()
                        .saga
                        .sagas
                        .iter()
                        .find(|s| s.saga_id == saga_id)
                        .and_then(|s| s.actual_delivered_amount_raw)
                        .unwrap_or(1_000_000);
                    core.dispatch(AppCommand::SagaRecordWave1Resim {
                        saga_id,
                        receipt: Box::new(Wave1ResimReceipt {
                            dst_block_number: 54_218_400,
                            dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
                            simulated_input_amount_raw: delivered,
                            execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
                            approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
                            market_drift_bps: 0,
                            expires_at_unix_ms: now + 600_000,
                        }),
                    })
                }
                5 => core.dispatch(AppCommand::SagaApproveWave1 {
                    saga_id,
                    approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
                }),
                _ => core.dispatch(AppCommand::SagaComplete {
                    saga_id,
                    wave1_tx_hash: String::from(DEMO_CLEAN_EXECUTION_ID),
                }),
            };
            let fleet_after = (
                core.snapshot().fleet.in_transit_usdc_display.clone(),
                core.snapshot().fleet.awaiting_wave1_usdc_display.clone(),
            );
            assert_eq!(
                out.dirty.contains(DirtySlices::FLEET),
                fleet_before != fleet_after,
                "step {step}: mutate_saga op {op} FLEET dirty bit must match display change"
            );
            true
        } else if roll < 86 {
            let _ = core.dispatch(AppCommand::TogglePrivacyMode);
            false
        } else if roll < 92 {
            let locale = if next_rand().is_multiple_of(2) {
                Locale::EnUs
            } else {
                Locale::DeCh
            };
            let _ = core.dispatch(AppCommand::SetLocale { locale });
            false
        } else if roll < 97 {
            // HydrateLiveSnapshot replacing sagas (including duplicate saga IDs).
            let mut s1 = fresh_saga(now);
            s1.saga_id = format!("saga_hyd_{step}_a");
            let mut s2 = fresh_saga(now);
            s2.saga_id = format!("saga_hyd_{step}_b");
            s2.state = BridgeSagaState::SettledReserved;
            s2.actual_delivered_amount_raw = Some(12_345_000_000);
            tracked_ids = vec![s1.saga_id.clone(), s2.saga_id.clone()];
            let _ = core.dispatch(AppCommand::HydrateLiveSnapshot(Box::new(
                LiveSnapshotPayload {
                    server_now_unix_ms: now + u64::try_from(step).unwrap(),
                    chain_id: 8453,
                    chain_label: String::from("Base"),
                    block_number: 54_218_400 + u64::try_from(step).unwrap(),
                    block_hash: String::from(DEMO_BASE_BLOCK_HASH),
                    fleet_rows: vec![LiveFleetRowInput {
                        id: String::from("pos_hyd"),
                        label: String::from("Hydrated"),
                        protocol: String::from("aave_v3"),
                        chain: String::from("base"),
                        firn_mark_raw: 1_000_000,
                        ice_realizable_raw: 990_000,
                        delta_24h_raw: 0,
                        exit_gap_bps: 100,
                        health_factor_bps: None,
                        needs_attention: false,
                        attention_reason: None,
                        tone: StatusTone::Lagoon,
                    }],
                    sagas: vec![s1, s2],
                },
            )));
            false
        } else {
            // EnterDemoMode -> ExitDemoMode -> ConnectLiveBackend cycle.
            let _ = core.dispatch(AppCommand::EnterDemoMode);
            assert_saga_counters_match_reference(&core, "enter demo");
            let _ = core.dispatch(AppCommand::ExitDemoMode);
            assert_eq!(core.snapshot().saga.active_count, 0);
            assert_eq!(core.snapshot().saga.awaiting_wave1_count, 0);
            assert_eq!(core.snapshot().saga.sagas, Vec::new());
            let _ = core.dispatch(AppCommand::ConnectLiveBackend {
                api_base_url: String::from("http://127.0.0.1:8787"),
            });
            tracked_ids.clear();
            // Immediately track a saga (even if PrivacyMode::Redacted persisted across ExitDemoMode)
            // to prove saga_display_key resyncs displays identically to full refresh_saga_counters().
            next_id = next_id.saturating_add(1);
            let resync_id = format!("saga_resync_{next_id:04}");
            let mut rec = fresh_saga(now);
            rec.saga_id = resync_id.clone();
            tracked_ids.push(resync_id);
            let _ = core.dispatch(AppCommand::TrackBridgeSaga(Box::new(rec)));
            false
        };

        let _ = is_saga_cmd;
        assert_saga_counters_match_reference(&core, &format!("diff step {step}"));
    }

    // Saturation fallback test: two sagas exceeding u128::MAX, then settle one -> must still match!
    let mut sat_core = AppCore::new(TestHarnessConfig::default());
    let mut s_max = fresh_saga(now);
    s_max.saga_id = String::from("saga_sat_1");
    s_max.expected_amount_raw = u128::MAX;
    let mut s_extra = fresh_saga(now);
    s_extra.saga_id = String::from("saga_sat_2");
    s_extra.expected_amount_raw = 5_000_000;
    s_extra.state = BridgeSagaState::DestObservedUnfinalized;
    s_extra.dst_block_hash = Some(String::from(DEMO_BASE_BLOCK_HASH));
    s_extra.actual_delivered_amount_raw = Some(5_000_000);
    let _ = sat_core.dispatch(AppCommand::TrackBridgeSaga(Box::new(s_max)));
    let _ = sat_core.dispatch(AppCommand::TrackBridgeSaga(Box::new(s_extra)));
    assert_saga_counters_match_reference(&sat_core, "saturated add");
    let _ = sat_core.dispatch(AppCommand::SagaSettleReserved {
        saga_id: String::from("saga_sat_2"),
        dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
        actual_delivered_amount_raw: 5_000_000,
        confirmations: 6,
    });
    assert_saga_counters_match_reference(&sat_core, "saturated fallback settle");
}

fn assert_focus_matches_scan(core: &mut AppCore) {
    let mut expected = core.snapshot().clone();
    for line in [0, 1, 2, 2, 3, 4, 5, 33, u32::MAX, 1] {
        let mut offset = 0;
        let mut current_line = 1;
        for ch in expected.score.buffer.chars() {
            if current_line >= line {
                break;
            }
            offset += ch.len_utf16();
            current_line += u32::from(ch == '\n');
        }
        expected.score.cursor_utf16 = offset;
        expected.revision += 1;
        expected.slice_revs.score_rev += 1;

        let out = core.dispatch(AppCommand::FocusScoreLine { line });
        assert_eq!(
            out.dirty.mask,
            DirtySlices::SCORE,
            "only Score changes on focus"
        );
        assert!(out.effects.is_empty(), "focus must have no effects");
        assert_eq!(
            out.revision, expected.revision,
            "revision after focusing line {line}"
        );
        assert_eq!(core.snapshot(), &expected, "focus line {line}");
    }
}

#[test]
fn focus_score_line_matches_scan_on_startup_and_after_edits() {
    let mut core = AppCore::new(TestHarnessConfig::default());
    assert_focus_matches_scan(&mut core);
    assert_focus_matches_scan(&mut AppCore::with_fixture_demo(
        TestHarnessConfig::fixture_default(),
    ));

    for source in [
        "abc\nd",
        "a\nbcd",
        "# 📈\r\n\n# café\r\n",
        "locals {\n  x =\n",
        "",
    ] {
        let _ = core.dispatch(AppCommand::EditHclBuffer {
            buffer: String::from(source),
            cursor_utf16: 1,
        });
        assert_focus_matches_scan(&mut core);
    }
}

#[test]
fn focus_score_line_scans_when_analysis_was_displaced_or_uncacheable() {
    let mut core = AppCore::new(TestHarnessConfig::default());
    let _ = core.dispatch(AppCommand::EditHclBuffer {
        buffer: String::from("# 📈\r\n# x"),
        cursor_utf16: 0,
    });
    // Same path, version and byte length, different UTF-16 line boundaries.
    let _ = core.analyze_hcl_ad_hoc("# x\r\n# 📈");
    assert_focus_matches_scan(&mut core);

    let _ = core.dispatch(AppCommand::EditHclBuffer {
        buffer: format!(
            "# 📈\r\n{}",
            "x".repeat(hpm_app_core::intel::MAX_HCL_SOURCE_BYTES)
        ),
        cursor_utf16: 0,
    });
    let _ = core.dispatch(AppCommand::FocusScoreLine { line: 2 });
    assert_eq!(core.snapshot().score.cursor_utf16, 6);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies HclIntelCache hit/cursor/path/oversized/engine interleaving parity against offline analyzer"
)]
fn hcl_intel_cache_hit_and_invalidation_exact_parity() {
    let mut cache = hpm_app_core::HclIntelCache::new();

    // 1. Repeat identical source & cursor with changing version -> exact parity with offline!
    let a1 = cache.analyze("positions/rebalance.hcl", SAMPLE_HCL_STRATEGY, 1, 0);
    assert_eq!(
        a1,
        analyze_hcl_offline("positions/rebalance.hcl", SAMPLE_HCL_STRATEGY, 1, 0)
    );
    let a2 = cache.analyze("positions/rebalance.hcl", SAMPLE_HCL_STRATEGY, 42, 0);
    assert_eq!(
        a2,
        analyze_hcl_offline("positions/rebalance.hcl", SAMPLE_HCL_STRATEGY, 42, 0)
    );
    assert_eq!(
        cache.analyze_ref("positions/rebalance.hcl", SAMPLE_HCL_STRATEGY, 43, 0),
        &analyze_hcl_offline("positions/rebalance.hcl", SAMPLE_HCL_STRATEGY, 43, 0)
    );

    // 2. Cursor-only motion across valid HCL including out-of-bounds cursor_utf16.
    for (idx, cursor) in [0usize, 12, 24, 120, 400, usize::MAX]
        .into_iter()
        .enumerate()
    {
        let ver = u64::try_from(100 + idx).unwrap();
        let got = cache.analyze("positions/rebalance.hcl", SAMPLE_HCL_STRATEGY, ver, cursor);
        let expected =
            analyze_hcl_offline("positions/rebalance.hcl", SAMPLE_HCL_STRATEGY, ver, cursor);
        assert_eq!(got, expected, "valid HCL cursor={cursor} parity mismatch");
    }

    // 3. Path normalization ("" vs "   " vs "strategy.hcl") and distinct path invalidation.
    let p_empty = cache.analyze("", SAMPLE_HCL_STRATEGY, 200, 10);
    let p_spaces = cache.analyze("   ", SAMPLE_HCL_STRATEGY, 201, 10);
    let p_other = cache.analyze("other/strategy.hcl", SAMPLE_HCL_STRATEGY, 202, 10);
    assert_eq!(
        p_empty,
        analyze_hcl_offline("", SAMPLE_HCL_STRATEGY, 200, 10)
    );
    assert_eq!(
        p_spaces,
        analyze_hcl_offline("   ", SAMPLE_HCL_STRATEGY, 201, 10)
    );
    assert_eq!(
        p_other,
        analyze_hcl_offline("other/strategy.hcl", SAMPLE_HCL_STRATEGY, 202, 10)
    );

    // 4. Syntax-error HCL with incomplete cursor lines & multi-byte UTF-8.
    let broken = concat!(
        "# Café € strategy\n",
        "workspace \"demo\" {\n",
        "  schema_version = \"1.0.0\"\n",
        "  base_currency  = asset.\n",
        "}\n",
        "position \"p1\" {\n",
        "  chain = \"base\n",
    );
    for cursor in [0usize, 10, 45, 72, 95, 115, broken.len(), usize::MAX] {
        let got = cache.analyze("broken.hcl", broken, 300, cursor);
        let expected = analyze_hcl_offline("broken.hcl", broken, 300, cursor);
        assert_eq!(got, expected, "broken HCL cursor={cursor} parity mismatch");
    }

    // 5. 1-byte source mutation invalidates cache cleanly.
    let mutated = SAMPLE_HCL_STRATEGY.replace("base_usdc_reserve", "base_usdc_reserv2");
    assert_eq!(
        cache.analyze("positions/rebalance.hcl", &mutated, 400, 12),
        analyze_hcl_offline("positions/rebalance.hcl", &mutated, 400, 12)
    );

    // 6. Oversized source emits E8003 without poisoning subsequent valid analysis.
    let huge = "a".repeat(hpm_app_core::intel::MAX_HCL_SOURCE_BYTES + 1);
    let huge_res = cache.analyze("huge.hcl", &huge, 500, 0);
    assert!(!huge_res.ok);
    assert_eq!(huge_res, analyze_hcl_offline("huge.hcl", &huge, 500, 0));
    assert_eq!(
        cache.analyze("positions/rebalance.hcl", SAMPLE_HCL_STRATEGY, 501, 0),
        analyze_hcl_offline("positions/rebalance.hcl", SAMPLE_HCL_STRATEGY, 501, 0)
    );

    // 7. AppCore interleaving: EditHclBuffer (same/moved cursor), MoveHclCursor, analyze_hcl_ad_hoc.
    let mut core = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
    let file_path = core.snapshot().score.file_path.clone();
    let _ = core.dispatch(AppCommand::EditHclBuffer {
        buffer: String::from(SAMPLE_HCL_STRATEGY),
        cursor_utf16: 24,
    });
    assert_eq!(
        core.snapshot().score.analysis,
        analyze_hcl_offline(
            &file_path,
            SAMPLE_HCL_STRATEGY,
            core.snapshot().score.document_version,
            24
        )
    );

    // MoveHclCursor + ad-hoc analysis on SAME and DIFFERENT source, then unchanged EditHclBuffer.
    let _ = core.dispatch(AppCommand::MoveHclCursor { cursor_utf16: 80 });
    let _ = core.analyze_hcl_ad_hoc(SAMPLE_HCL_STRATEGY);
    let _ = core.dispatch(AppCommand::EditHclBuffer {
        buffer: String::from(SAMPLE_HCL_STRATEGY),
        cursor_utf16: 0,
    });
    assert_eq!(
        core.snapshot().score.analysis,
        analyze_hcl_offline(
            &file_path,
            SAMPLE_HCL_STRATEGY,
            core.snapshot().score.document_version,
            0
        )
    );

    let _ = core.analyze_hcl_ad_hoc(broken);
    let _ = core.dispatch(AppCommand::EditHclBuffer {
        buffer: String::from(SAMPLE_HCL_STRATEGY),
        cursor_utf16: 24,
    });
    assert_eq!(
        core.snapshot().score.analysis,
        analyze_hcl_offline(
            &file_path,
            SAMPLE_HCL_STRATEGY,
            core.snapshot().score.document_version,
            24
        )
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive differential parity check between streaming scanner and original Vec-based reference"
)]
fn streaming_currency_scanner_matches_reference_implementation_exhaustively() {
    const CURRENCY_TOKENS: [&str; 15] = [
        "usdc", "usdt", "dai", "eth", "weth", "wsteth", "btc", "wbtc", "cbbtc", "usd", "eur",
        "chf", "gbp", "wei", "gwei",
    ];

    fn ref_looks_like_amount(token: &str) -> bool {
        let trimmed = token.trim_start_matches(['+', '-', '\u{2212}']);
        if trimmed.is_empty() {
            return false;
        }
        let mut has_digit = false;
        for ch in trimmed.chars() {
            if ch.is_ascii_digit() {
                has_digit = true;
            } else if !matches!(ch, ',' | '.' | '\'' | '\u{2019}' | '_') {
                return false;
            }
        }
        has_digit
    }

    fn reference_contains_currency_amount(text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        for (idx, &ch) in chars.iter().enumerate() {
            if matches!(ch, '$' | '\u{20AC}' | '\u{00A3}' | '\u{00A5}') {
                let mut look = idx.saturating_add(1);
                while chars.get(look).is_some_and(|c| c.is_whitespace()) {
                    look = look.saturating_add(1);
                }
                if chars.get(look).is_some_and(char::is_ascii_digit) {
                    return true;
                }
            }
        }

        let tokens: Vec<String> = text
            .split(|c: char| {
                c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | ':' | ';' | '/' | '|')
            })
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.trim_matches(|c: char| matches!(c, '.' | ',' | '!' | '?'))
                    .to_ascii_lowercase()
            })
            .filter(|s| !s.is_empty())
            .collect();

        for (idx, tok) in tokens.iter().enumerate() {
            for sym in CURRENCY_TOKENS {
                if let Some(prefix) = tok.strip_suffix(sym)
                    && !prefix.is_empty()
                    && ref_looks_like_amount(prefix)
                {
                    return true;
                }
                if let Some(suffix) = tok.strip_prefix(sym)
                    && !suffix.is_empty()
                    && ref_looks_like_amount(suffix)
                {
                    return true;
                }
            }
            if CURRENCY_TOKENS.contains(&tok.as_str()) {
                let prev_is_num = idx
                    .checked_sub(1)
                    .and_then(|p| tokens.get(p))
                    .is_some_and(|t| ref_looks_like_amount(t));
                let next_is_num = tokens
                    .get(idx.saturating_add(1))
                    .is_some_and(|t| ref_looks_like_amount(t));
                if prev_is_num || next_is_num {
                    return true;
                }
            }
        }
        false
    }

    let edge_cases = [
        "",
        "   ",
        "Glacier update available",
        "€£¥ café — naïve without digits",
        "$5",
        "$ 5",
        "$\u{00A0}\u{2003}5",
        "$$5",
        "$ € 5",
        "$a5",
        "$ -5",
        "$",
        "€   ",
        "£0",
        "¥99",
        "50,000 USDC",
        "USDC 50,000",
        "500USDC",
        "500UsDc",
        "USDC500",
        "usdc-500",
        "DAI+10.5",
        "−500ETH",
        "100.usdc!",
        "1,234.56_WSTETH",
        "CHF 1\u{2019}200",
        "500 ... USDC",
        "500 , . ! ? USDC",
        "(500):[USDC]",
        "500/ETH",
        "BTC|0.5",
        "1000 2000 ETH",
        "ETH USDC 500",
        "500 EURUSD",
        "USDCX 500",
        "500XUSDC",
        "ETH foo 500",
        "123abc",
        "block #54218400",
        "v2.0.1",
        "+++ USDC",
        "500 --- USDC",
        ".,!? USDC",
        "€USDC500",
        "500€USDC",
        "äeth1",
        "1äeth",
        "1ethä",
        "gwei0",
        "0wei",
        "cbbtc1_000",
        "wbtc0.001",
    ];

    for case in edge_cases {
        assert_eq!(
            contains_currency_amount(case),
            reference_contains_currency_amount(case),
            "edge case parity mismatch on {case:?}"
        );
    }

    // Deterministic randomized corpus (4,000 strings mixing Unicode, fiat, symbols, digits, delims).
    let atoms = [
        " ",
        "\t",
        "\n",
        "\u{00A0}",
        "(",
        ")",
        "[",
        "]",
        ":",
        ";",
        "/",
        "|",
        ".",
        ",",
        "!",
        "?",
        "$",
        "\u{20AC}",
        "\u{00A3}",
        "\u{00A5}",
        "0",
        "5",
        "42,630.50",
        "1\u{2019}200",
        "-12.5",
        "\u{2212}3",
        "+7_000",
        "USDC",
        "usdc",
        "UsDt",
        "ETH",
        "wstETH",
        "cbBTC",
        "CHF",
        "gwei",
        "wei",
        "DAI",
        "alpha",
        "block",
        "ä",
        "€€",
        "x",
        "---",
        "...",
        "",
    ];
    let mut rng: u64 = 0x1234_5678_9ABC_DEF0;
    for case_idx in 0..4_000usize {
        let mut s = String::new();
        rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let len = usize::try_from((rng >> 32) % 10).unwrap();
        for _ in 0..len {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let idx = usize::try_from((rng >> 32) % u64::try_from(atoms.len()).unwrap()).unwrap();
            if let Some(atom) = atoms.get(idx) {
                s.push_str(atom);
            }
        }
        assert_eq!(
            contains_currency_amount(&s),
            reference_contains_currency_amount(&s),
            "fuzz case #{case_idx} parity mismatch on {s:?}"
        );
    }
}

#[test]
fn app_command_i128_and_u128_round_trip_numbers_strings_and_reject_floats() {
    // 1. HydrateLiveSnapshot with JSON integers, negative i128, and >i64::MAX string-encoded i128.
    let huge_positive: i128 = 123_456_789_012_345_678_901_234_567_i128;
    let huge_negative: i128 = -98_765_432_109_876_543_210_123_i128;
    let payload = LiveSnapshotPayload {
        server_now_unix_ms: 1_795_876_200_000,
        chain_id: 8453,
        chain_label: String::from("Base"),
        block_number: 54_218_400,
        block_hash: String::from(
            "0x8f4c0000000000000000000000000000000000000000000000000000000057e3",
        ),
        fleet_rows: vec![
            LiveFleetRowInput {
                id: String::from("pos_1"),
                label: String::from("Aerodrome CLM"),
                protocol: String::from("Aerodrome"),
                chain: String::from("base"),
                firn_mark_raw: 42_804_010_000,
                ice_realizable_raw: 42_630_500_000,
                delta_24h_raw: -142_100_000,
                exit_gap_bps: 41,
                health_factor_bps: Some(21_400),
                needs_attention: false,
                attention_reason: None,
                tone: StatusTone::Lagoon,
            },
            LiveFleetRowInput {
                id: String::from("pos_wide"),
                label: String::from("18-dec ETH Vault"),
                protocol: String::from("Aave v3"),
                chain: String::from("ethereum"),
                firn_mark_raw: huge_positive,
                ice_realizable_raw: huge_positive - 1_000_000_000_000_000,
                delta_24h_raw: huge_negative,
                exit_gap_bps: 12,
                health_factor_bps: None,
                needs_attention: false,
                attention_reason: None,
                tone: StatusTone::Lagoon,
            },
        ],
        sagas: Vec::new(),
    };

    let cmd = AppCommand::HydrateLiveSnapshot(Box::new(payload));
    let json = serde_json::to_string(&cmd).expect("serialize HydrateLiveSnapshot");
    assert!(
        json.contains("42804010000"),
        "64-bit i128 must serialize as exact JSON integer"
    );
    assert!(
        json.contains("\"123456789012345678901234567\""),
        "wider 128-bit i128 must serialize as lossless decimal string"
    );
    let decoded: AppCommand =
        serde_json::from_str(&json).expect("deserialize tagged HydrateLiveSnapshot");
    assert_eq!(decoded, cmd);

    // 2. Also accepts string-encoded 64-bit integers and rejects floats fail-closed.
    let string_encoded_json = r#"{
        "cmd": "hydrate_live_snapshot",
        "server_now_unix_ms": 1795876200000,
        "chain_id": 8453,
        "chain_label": "Base",
        "block_number": 54218400,
        "block_hash": "0x8f4c0000000000000000000000000000000000000000000000000000000057e3",
        "fleet_rows": [{
            "id": "pos_str",
            "label": "String Encoded",
            "protocol": "Morpho",
            "chain": "base",
            "firn_mark_raw": "50000000000",
            "ice_realizable_raw": "49900000000",
            "delta_24h_raw": "-25000000",
            "exit_gap_bps": 20,
            "health_factor_bps": null,
            "needs_attention": false,
            "attention_reason": null,
            "tone": "lagoon"
        }],
        "sagas": []
    }"#;
    let parsed_str: AppCommand =
        serde_json::from_str(string_encoded_json).expect("string-encoded i128 parses");
    assert!(matches!(parsed_str, AppCommand::HydrateLiveSnapshot(_)));

    let float_json = string_encoded_json.replace("\"50000000000\"", "50000.25");
    assert!(
        serde_json::from_str::<AppCommand>(&float_json).is_err(),
        "floating-point monetary inputs MUST fail closed"
    );
}

#[test]
fn app_command_sim_history_and_saga_128bit_fields_round_trip() {
    let sim_cmd = AppCommand::SimulationCompleted(Box::new(SimulationResultPayload {
        request_seq: 1,
        certificate: None,
        guard_checks: Vec::new(),
        hazards: Vec::new(),
        firn_mark_raw: 1_000_000,
        ice_realizable_raw: 995_000,
        joint_realizable_raw: Some(997_000),
        gap_bps: 50,
        gas_cost_raw: 1_000,
        protocol_exit_fees_raw: 2_000,
        slippage_raw: 2_000,
        unexplained_leak_raw: 0,
    }));
    let sim_json = serde_json::to_string(&sim_cmd).expect("encode SimulationCompleted");
    assert_eq!(
        serde_json::from_str::<AppCommand>(&sim_json).expect("decode SimulationCompleted"),
        sim_cmd
    );

    let hist_cmd = AppCommand::HistoryQueryCompleted(Box::new(HistoryQueryResultPayload {
        request_seq: 2,
        address: String::from("0x1111111111111111111111111111111111111111"),
        window_days: 7,
        twr_bps: 120,
        mwr_bps: 115,
        snapshot_pin_label: String::from("base#54218400"),
        points: vec![
            HistoryPointInput {
                timestamp_unix_ms: 1_795_876_200_000,
                date_label: String::from("2026-11-28"),
                mark_raw: Some(42_804_010_000),
                realizable_raw: Some(42_630_500_000),
                exit_gap_bps: Some(41),
            },
            HistoryPointInput {
                timestamp_unix_ms: 1_795_876_300_000,
                date_label: String::from("2026-11-29"),
                mark_raw: None,
                realizable_raw: None,
                exit_gap_bps: None,
            },
        ],
    }));
    let hist_json = serde_json::to_string(&hist_cmd).expect("encode HistoryQueryCompleted");
    assert_eq!(
        serde_json::from_str::<AppCommand>(&hist_json).expect("decode HistoryQueryCompleted"),
        hist_cmd
    );

    let saga_settle = AppCommand::SagaSettleReserved {
        saga_id: String::from("saga_1"),
        dst_block_hash: String::from("0x1111"),
        actual_delivered_amount_raw: 250_000_000_000_000_000_000_000_u128,
        confirmations: 6,
    };
    let saga_json = serde_json::to_string(&saga_settle).expect("encode SagaSettleReserved");
    assert_eq!(
        serde_json::from_str::<AppCommand>(&saga_json).expect("decode SagaSettleReserved"),
        saga_settle
    );
}

#[test]
fn in_place_fleet_filter_partition_and_o1_strata_toggle_preserve_exact_semantics() {
    let mut core = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
    let total_rows = core.snapshot().fleet.total_count;
    assert!(total_rows >= 4);

    // 1. Filter to 0 hits, then partial hits (case-insensitive), then restore all, then sort.
    let out_zero = core.dispatch(AppCommand::UpdateFleetFilter {
        search_query: String::from("ZZZ_NO_MATCH"),
        chain_filter: None,
        sort_by: FleetSortBy::RealizableDesc,
    });
    assert!(out_zero.dirty.contains(DirtySlices::FLEET));
    assert_eq!(core.snapshot().fleet.rows.len(), 0);
    assert_eq!(core.snapshot().fleet.total_count, total_rows);

    let _ = core.dispatch(AppCommand::UpdateFleetFilter {
        search_query: String::from("  aErO  "),
        chain_filter: Some(String::from("BASE")),
        sort_by: FleetSortBy::ExitGapDesc,
    });
    assert!(
        !core.snapshot().fleet.rows.is_empty(),
        "case-insensitive ASCII filter must match Aerodrome row on Base"
    );
    assert!(
        core.snapshot()
            .fleet
            .rows
            .iter()
            .all(|r| r.chain.eq_ignore_ascii_case("base"))
    );

    // Changing locale/privacy while filtered must re-format BOTH visible and hidden rows!
    let _ = core.dispatch(AppCommand::SetPrivacyMode {
        privacy: PrivacyMode::Redacted,
    });
    assert!(
        core.snapshot()
            .fleet
            .rows
            .iter()
            .all(|r| r.firn_mark.display.contains('\u{2022}'))
    );
    let _ = core.dispatch(AppCommand::UpdateFleetFilter {
        search_query: String::new(),
        chain_filter: None,
        sort_by: FleetSortBy::LabelAsc,
    });
    assert_eq!(core.snapshot().fleet.rows.len(), total_rows);
    assert!(
        core.snapshot()
            .fleet
            .rows
            .iter()
            .all(|r| r.firn_mark.display.contains('\u{2022}')),
        "previously hidden rows restored after privacy toggle must also be redacted"
    );

    // 2. O(1) ToggleStrataNode flips `expanded` in place and preserves it across locale reformat.
    let initial_strata_rev = core.snapshot().slice_revs.strata_rev;
    let first_node = core
        .snapshot()
        .strata
        .nodes
        .first()
        .expect("demo strata node");
    let first_id = first_node.id.clone();
    let initial_expanded = first_node.expanded;

    let toggle1 = core.dispatch(AppCommand::ToggleStrataNode { node_id: first_id });
    assert_eq!(toggle1.dirty.mask, DirtySlices::STRATA);
    assert_eq!(
        core.snapshot().slice_revs.strata_rev,
        initial_strata_rev + 1
    );
    assert_eq!(
        core.snapshot()
            .strata
            .nodes
            .first()
            .expect("first node")
            .expanded,
        !initial_expanded
    );

    // Unknown node is a clean no-op without bumping strata_rev.
    let unknown = core.dispatch(AppCommand::ToggleStrataNode {
        node_id: String::from("does_not_exist"),
    });
    assert_eq!(unknown.dirty.mask, 0);
    assert_eq!(
        core.snapshot().slice_revs.strata_rev,
        initial_strata_rev + 1
    );

    // Locale switch re-projects from raw_strata, preserving the toggled `expanded` flag.
    let _ = core.dispatch(AppCommand::SetLocale {
        locale: Locale::DeCh,
    });
    assert_eq!(
        core.snapshot()
            .strata
            .nodes
            .first()
            .expect("first node")
            .expanded,
        !initial_expanded
    );
}

// ============================================================================
// 12. Exhaustive 86-Variant AppCommand Dirty-Slice Parity Audit Guard
// ============================================================================

/// Exhaustive compile-time variant classifier for [`AppCommand`].
///
/// Intentionally has NO wildcard `_ =>` arm: adding any new `AppCommand` variant causes a
/// compile error here until it is added to the exhaustive dirty-slice parity test below!
const fn exhaustive_app_command_tag(cmd: &AppCommand) -> &'static str {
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

fn apply_dirty_slices_incrementally(
    cached: &mut hpm_app_core::ViewModelSnapshot,
    cold: &hpm_app_core::ViewModelSnapshot,
    dirty: DirtySlices,
) {
    cached.revision = cold.revision;
    cached.slice_revs = cold.slice_revs;
    if dirty.contains(DirtySlices::REVIEW) {
        cached.review = cold.review.clone();
    }
    if dirty.contains(DirtySlices::RAIL_MAP) {
        cached.rail_map = cold.rail_map.clone();
    }
    if dirty.contains(DirtySlices::STRATA) {
        cached.strata = cold.strata.clone();
    }
    if dirty.contains(DirtySlices::FLEET) {
        cached.fleet = cold.fleet.clone();
    }
    if dirty.contains(DirtySlices::HISTORY) {
        cached.history = cold.history.clone();
    }
    if dirty.contains(DirtySlices::SCORE) {
        cached.score = cold.score.clone();
    }
    if dirty.contains(DirtySlices::SENTINEL) {
        cached.sentinel = cold.sentinel.clone();
    }
    if dirty.contains(DirtySlices::SAGA) {
        cached.saga = cold.saga.clone();
    }
    if dirty.contains(DirtySlices::SIGNING_HANDOFF) {
        cached.signing_handoff = cold.signing_handoff.clone();
    }
    if dirty.contains(DirtySlices::SHELL) {
        cached.shell = cold.shell.clone();
    }
}

fn dispatch_and_verify_incremental_parity(
    core: &mut AppCore,
    cached: &mut hpm_app_core::ViewModelSnapshot,
    covered: &mut std::collections::BTreeSet<&'static str>,
    cmd: AppCommand,
) -> hpm_app_core::DispatchOutput {
    let tag = exhaustive_app_command_tag(&cmd);
    covered.insert(tag);
    let prev_revs = core.snapshot().slice_revs;
    let out = core.dispatch(cmd);
    let cold = core.snapshot();

    // Verify per-slice revision counters advance strictly in lockstep with `out.dirty`.
    assert_eq!(
        cold.slice_revs.review_rev > prev_revs.review_rev,
        out.dirty.contains(DirtySlices::REVIEW),
        "{tag}: review_rev mismatch with DirtySlices::REVIEW"
    );
    assert_eq!(
        cold.slice_revs.rail_map_rev > prev_revs.rail_map_rev,
        out.dirty.contains(DirtySlices::RAIL_MAP),
        "{tag}: rail_map_rev mismatch with DirtySlices::RAIL_MAP"
    );
    assert_eq!(
        cold.slice_revs.strata_rev > prev_revs.strata_rev,
        out.dirty.contains(DirtySlices::STRATA),
        "{tag}: strata_rev mismatch with DirtySlices::STRATA"
    );
    assert_eq!(
        cold.slice_revs.fleet_rev > prev_revs.fleet_rev,
        out.dirty.contains(DirtySlices::FLEET),
        "{tag}: fleet_rev mismatch with DirtySlices::FLEET"
    );
    assert_eq!(
        cold.slice_revs.history_rev > prev_revs.history_rev,
        out.dirty.contains(DirtySlices::HISTORY),
        "{tag}: history_rev mismatch with DirtySlices::HISTORY"
    );
    assert_eq!(
        cold.slice_revs.score_rev > prev_revs.score_rev,
        out.dirty.contains(DirtySlices::SCORE),
        "{tag}: score_rev mismatch with DirtySlices::SCORE"
    );
    assert_eq!(
        cold.slice_revs.sentinel_rev > prev_revs.sentinel_rev,
        out.dirty.contains(DirtySlices::SENTINEL),
        "{tag}: sentinel_rev mismatch with DirtySlices::SENTINEL"
    );
    assert_eq!(
        cold.slice_revs.saga_rev > prev_revs.saga_rev,
        out.dirty.contains(DirtySlices::SAGA),
        "{tag}: saga_rev mismatch with DirtySlices::SAGA"
    );
    assert_eq!(
        cold.slice_revs.handoff_rev > prev_revs.handoff_rev,
        out.dirty.contains(DirtySlices::SIGNING_HANDOFF),
        "{tag}: handoff_rev mismatch with DirtySlices::SIGNING_HANDOFF"
    );
    assert_eq!(
        cold.slice_revs.shell_rev > prev_revs.shell_rev,
        out.dirty.contains(DirtySlices::SHELL),
        "{tag}: shell_rev mismatch with DirtySlices::SHELL"
    );

    apply_dirty_slices_incrementally(cached, cold, out.dirty);
    assert_eq!(
        cached,
        cold,
        "{tag}: incremental dirty-slice snapshot diverged structurally from cold snapshot (dirty={:?})",
        out.dirty.slice_names()
    );
    let inc_json = serde_json::to_string(cached);
    let cold_json = core.snapshot_json();
    assert!(
        inc_json.is_ok(),
        "{tag}: failed to serialize incremental snapshot"
    );
    assert_eq!(
        inc_json.ok(),
        cold_json.ok(),
        "{tag}: incremental dirty-slice JSON diverged byte-for-byte from cold snapshot"
    );
    out
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "dispatches all 86 AppCommand variants in realistic lifecycles to prove zero missed dirty slices"
)]
fn exhaustive_all_app_commands_dirty_slices_match_cold_snapshot_structurally_and_byte_for_byte() {
    let mut covered = std::collections::BTreeSet::new();
    let mut core = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
    let mut cached = core.snapshot().clone();
    let mut now = core.snapshot().shell.now_unix_ms;

    // 1. Navigation, shell chrome, locale, privacy, currency, overlays, and demo scenarios.
    let shell_cmds = [
        AppCommand::Navigate {
            route: Route::Fleet,
        },
        AppCommand::SetTheme {
            theme: ThemeMode::Dark,
        },
        AppCommand::SetCvd { cvd: CvdMode::Plus },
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
            base_currency: hpm_app_core::BaseCurrency::Eth,
        },
        AppCommand::SetCommandPalette {
            visibility: PanelVisibility::Open,
        },
        AppCommand::UpdateCommandPaletteQuery {
            query: String::from("aave"),
        },
        AppCommand::SetCommandPalette {
            visibility: PanelVisibility::Closed,
        },
        AppCommand::SetInspector {
            visibility: PanelVisibility::Open,
        },
        AppCommand::LoadDemoScenario {
            scenario: DemoScenario::SaffronTtlWarning,
        },
        AppCommand::SetOnboardingStage {
            stage: hpm_app_core::OnboardingStage::PairedReady,
        },
        AppCommand::ClearStatusBanner,
    ];
    for cmd in shell_cmds {
        let _ = dispatch_and_verify_incremental_parity(&mut core, &mut cached, &mut covered, cmd);
    }

    // 2. Rail map, strata, fleet filter/pin, score editor, and Sentinel / Watch in DemoLocked.
    let first_rail_id = core
        .snapshot()
        .rail_map
        .nodes
        .first()
        .map_or_else(|| String::from("node_1"), |n| n.id.clone());
    let first_strata_id = core
        .snapshot()
        .strata
        .nodes
        .first()
        .map_or_else(|| String::from("strata_1"), |n| n.id.clone());
    let first_fleet_id = core
        .snapshot()
        .fleet
        .rows
        .first()
        .map_or_else(|| String::from("pos_1"), |r| r.id.clone());
    let first_alert_id = core
        .snapshot()
        .sentinel
        .alerts
        .first()
        .map_or_else(|| String::from("sent_base_001"), |a| a.event_id.clone());
    let second_alert_id = core
        .snapshot()
        .sentinel
        .alerts
        .get(1)
        .map_or_else(|| String::from("sent_op_002"), |a| a.event_id.clone());
    let first_policy_id = core
        .snapshot()
        .sentinel
        .policies
        .first()
        .map_or_else(|| String::from("base_clmm_shield"), |p| p.policy_id.clone());
    let first_policy_pos = core
        .snapshot()
        .sentinel
        .policies
        .first()
        .and_then(|p| p.position_id.clone());
    let first_demo_saga_id = core
        .snapshot()
        .saga
        .sagas
        .first()
        .map_or_else(|| String::from("saga_9f3a8c"), |s| s.saga_id.clone());

    // Includes SimulateHeartbeatSilence with small elapsed_secs (keeps Healthy status while
    // mutating `last_heartbeat_unix_ms`) to guard against silent Sentinel drift!
    let demo_interaction_cmds = [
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
            buffer: format!("{SAMPLE_HCL_STRATEGY}\n# audit edit\n"),
            cursor_utf16: 12,
        },
        AppCommand::MoveHclCursor { cursor_utf16: 24 },
        AppCommand::FocusScoreLine { line: 3 },
        AppCommand::UpdateDigestInput {
            input: String::from("bc8299"),
        },
        AppCommand::AdvanceSagaDemo {
            saga_id: first_demo_saga_id,
        },
        AppCommand::RecordHeartbeat {
            observed_at_unix_ms: now.saturating_sub(1_000),
        },
        AppCommand::SimulateHeartbeatSilence { elapsed_secs: 5 },
        AppCommand::SimulateHeartbeatSilence { elapsed_secs: 605 },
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
            reason: String::from("guardian timeout"),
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
            resolution_tx_hash: Some(String::from(
                "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )),
            note: String::from("Resolved on-chain"),
        },
    ];
    for cmd in demo_interaction_cmds {
        let _ = dispatch_and_verify_incremental_parity(&mut core, &mut cached, &mut covered, cmd);
    }

    // 3. Mode transitions: ExitDemoMode -> EnterDemoMode -> ConnectLiveBackend -> WatchOnly -> Live.
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::ExitDemoMode,
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::EnterDemoMode,
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::ConnectLiveBackend {
            api_base_url: String::from("http://127.0.0.1:8787"),
        },
    );
    // Test SetOnboardingStage WatchOnly transition from Live (changes operating_mode + signing permissions).
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SetOnboardingStage {
            stage: hpm_app_core::OnboardingStage::WatchOnlyAddress,
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SetWatchOnlyAddress {
            address: String::from(DEMO_HOLDER_ADDRESS),
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::ConnectLiveBackend {
            api_base_url: String::from("http://127.0.0.1:8787"),
        },
    );

    // 4. Live hydration, clock/connectivity/block/SSE, history query completed + failed + point select.
    now = now.saturating_add(2_000);
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::HydrateLiveSnapshot(Box::new(LiveSnapshotPayload {
            server_now_unix_ms: now,
            chain_id: 8453,
            chain_label: String::from("Base"),
            block_number: 54_218_401,
            block_hash: String::from(DEMO_BASE_BLOCK_HASH),
            fleet_rows: vec![LiveFleetRowInput {
                id: String::from("pos_live_1"),
                label: String::from("Base Vault"),
                protocol: String::from("Aerodrome"),
                chain: String::from("base"),
                firn_mark_raw: 10_000_000_000,
                ice_realizable_raw: 9_950_000_000,
                delta_24h_raw: 25_000_000,
                exit_gap_bps: 50,
                health_factor_bps: Some(22_000),
                needs_attention: false,
                attention_reason: None,
                tone: StatusTone::Lagoon,
            }],
            sagas: vec![fresh_saga(now)],
        })),
    );
    now = now.saturating_add(1_000);
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::Tick { now_unix_ms: now },
    );
    now = now.saturating_add(1_000);
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SyncClock {
            server_now_unix_ms: now,
            monotonic_elapsed_ms: 4_000,
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::BlockHeadObserved {
            chain_id: 8453,
            block_number: 54_218_405,
            block_hash: String::from(DEMO_BASE_BLOCK_HASH),
            observed_at_unix_ms: now,
            lag_ms: 300,
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::DisconnectBackend {
            reason: String::from("probe disconnect"),
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SseStreamResyncRequired {
            reason: String::from("gap"),
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SetConnectivity {
            connectivity: ConnectivityState::Online,
        },
    );

    // History completed + SelectHistoryPoint + HistoryQueryFailed.
    let hist_out = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::QueryHistoryAddress {
            address: String::from(DEMO_HOLDER_ADDRESS),
            window_days: 30,
        },
    );
    let hist_seq = hist_out
        .effects
        .iter()
        .find_map(|e| match e {
            AppEffect::FetchHistoryAnalytics { request_seq, .. } => Some(*request_seq),
            _ => None,
        })
        .expect("FetchHistoryAnalytics seq");
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::HistoryQueryCompleted(Box::new(HistoryQueryResultPayload {
            request_seq: hist_seq,
            address: String::from(DEMO_HOLDER_ADDRESS),
            window_days: 30,
            twr_bps: 410,
            mwr_bps: 395,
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
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SelectHistoryPoint { index: Some(0) },
    );
    let hist_out2 = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::QueryHistoryAddress {
            address: String::from(DEMO_HOLDER_ADDRESS),
            window_days: 90,
        },
    );
    let hist_seq2 = hist_out2
        .effects
        .iter()
        .find_map(|e| match e {
            AppEffect::FetchHistoryAnalytics { request_seq, .. } => Some(*request_seq),
            _ => None,
        })
        .expect("second FetchHistoryAnalytics seq");
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::HistoryQueryFailed {
            request_seq: hist_seq2,
            detail: String::from("rpc timeout"),
        },
    );

    // 5. Simulation lifecycle: RequestSimulation -> SimulationFailed -> RequestSimulation -> SimulationCompleted -> RefreshSnapshot -> re-certify.
    let sim_fail_out = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::RequestSimulation,
    );
    let sim_fail_seq = sim_fail_out
        .effects
        .iter()
        .find_map(|e| match e {
            AppEffect::SimulateStrategy { request_seq, .. } => Some(*request_seq),
            _ => None,
        })
        .expect("SimulateStrategy seq");
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SimulationFailed {
            request_seq: sim_fail_seq,
            detail: String::from("revert"),
        },
    );
    let sim_ok_out = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::RequestSimulation,
    );
    let sim_ok_seq = sim_ok_out
        .effects
        .iter()
        .find_map(|e| match e {
            AppEffect::SimulateStrategy { request_seq, .. } => Some(*request_seq),
            _ => None,
        })
        .expect("second SimulateStrategy seq");
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SimulationCompleted(Box::new(SimulationResultPayload {
            request_seq: sim_ok_seq,
            certificate: Some(sample_cert(now, 120_000, 1_000)),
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
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::RefreshSnapshot,
    );
    // Re-certify so InitiateSigningHandoff runs the full happy path!
    let sim_ready_out = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::RequestSimulation,
    );
    let sim_ready_seq = sim_ready_out
        .effects
        .iter()
        .find_map(|e| match e {
            AppEffect::SimulateStrategy { request_seq, .. } => Some(*request_seq),
            _ => None,
        })
        .expect("ready SimulateStrategy seq");
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SimulationCompleted(Box::new(SimulationResultPayload {
            request_seq: sim_ready_seq,
            certificate: Some(sample_cert(now, 120_000, 1_000)),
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

    // 6. Full Tier-3 External-Wallet Signing Handoff lifecycle (all 14 signing variants + empty RestorePendingIntents!).
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SetSigningSheetVisibility {
            visibility: PanelVisibility::Open,
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SelectSignerTransport {
            transport: ExternalSignerTransport::PasskeySafeCosigner,
        },
    );
    let handoff_params = || {
        Box::new(InitiateHandoffParams {
            transport: ExternalSignerTransport::PasskeySafeCosigner,
            wallet_name: String::from("Safe Mobile"),
            nonce: 42,
            safe_tx_hash: Some(String::from(DEMO_SAFE_TX_HASH)),
            expected_calldata_keccak: String::from(
                "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            ),
            max_fee_ceiling_wei: String::from("2000000000000000"),
            gas_ceiling: 350_000,
        })
    };
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::InitiateSigningHandoff(handoff_params()),
    );
    let fail_id = core
        .snapshot()
        .signing_handoff
        .active_intent
        .as_ref()
        .expect("prepared intent")
        .intent_id
        .clone();
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SigningIntentPersistFailed {
            intent_id: fail_id,
            detail: String::from("disk full"),
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::InitiateSigningHandoff(handoff_params()),
    );
    let active_id = core
        .snapshot()
        .signing_handoff
        .active_intent
        .as_ref()
        .expect("prepared intent 2")
        .intent_id
        .clone();
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SigningIntentPersisted {
            intent_id: active_id.clone(),
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::RecordMultisigProgress(Box::new(hpm_app_core::MultisigProgressParams {
            intent_id: active_id.clone(),
            signed_count: 1,
            threshold: 2,
            shelf_life_unix_ms: now.saturating_add(600_000),
            signer_chips: Vec::new(),
            co_signer_brief: None,
        })),
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::ReplaceAtSameNonce {
            intent_id: active_id.clone(),
            reason: String::from("bump fee"),
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::WalletLaunchFailed {
            intent_id: active_id.clone(),
            reason: String::from("app not installed"),
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SigningHandoffReturned {
            intent_id: active_id.clone(),
            reported_tx_hash: None,
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::SigningHandoffRejected {
            intent_id: active_id.clone(),
            code: 4001,
            reason: String::from("User rejected"),
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::RequestSigningReconciliation {
            intent_id: active_id.clone(),
        },
    );
    let pending_nonce = core
        .snapshot()
        .signing_handoff
        .active_intent
        .as_ref()
        .map_or(0, |i| i.nonce);
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::ReconcileSigningIntent {
            intent_id: active_id.clone(),
            observation: Box::new(NonceObservation {
                now_unix_ms: now.saturating_add(1_000),
                account: AccountNonceObservation::Eoa {
                    pending_nonce,
                    tx_at_leased_nonce: None,
                },
                wallet_feedback: WalletFeedback::Rejected {
                    code: 4001,
                    reason: String::from("User rejected"),
                },
            }),
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::CancelSigningHandoff {
            intent_id: active_id,
        },
    );
    // Restore non-empty then empty pending intents (guards against missing SIGNING_HANDOFF on empty clear!).
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::RestorePendingIntents {
            intents: vec![
                sample_intent("rec_1", 70, now),
                sample_intent("rec_2", 71, now),
            ],
        },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::RestorePendingIntents {
            intents: Vec::new(),
        },
    );

    // 7. Full Tier-4 Bridge Saga lifecycle (all 13 saga variants including OP Stack).
    let mut saga2 = fresh_saga(now);
    saga2.saga_id = String::from("saga_audit_02");
    saga2.saga_id_short = String::from("aud02");
    let saga_id = saga2.saga_id.clone();
    let mut op_saga = fresh_saga(now);
    op_saga.saga_id = String::from("saga_op_audit");
    op_saga.saga_id_short = String::from("opaud");
    op_saga.bridge_protocol = String::from("OP Stack Native");
    op_saga.op_stack_phase = Some(hpm_app_core::OpStackWithdrawalPhase::Initiate);
    let op_saga_id = op_saga.saga_id.clone();

    let saga_cmds = [
        AppCommand::TrackBridgeSaga(Box::new(saga2)),
        AppCommand::TrackBridgeSaga(Box::new(op_saga)),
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
            dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
            actual_delivered_amount_raw: 49_950_000_000,
            confirmations: 2,
        },
        AppCommand::SagaRollbackDestReorg {
            saga_id: saga_id.clone(),
            reason: String::from("reorg depth 1"),
        },
        AppCommand::SagaObserveDestUnfinalized {
            saga_id: saga_id.clone(),
            dst_block_number: 54_218_412,
            dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
            actual_delivered_amount_raw: 49_950_000_000,
            confirmations: 6,
        },
        AppCommand::SagaSettleReserved {
            saga_id: saga_id.clone(),
            dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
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
                dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
                simulated_input_amount_raw: 49_950_000_000,
                execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
                approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
                market_drift_bps: -2,
                expires_at_unix_ms: now.saturating_add(120_000),
            }),
        },
        AppCommand::PrepareSagaWave1Review {
            saga_id: saga_id.clone(),
        },
        AppCommand::SagaApproveWave1 {
            saga_id: saga_id.clone(),
            approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
        },
        AppCommand::SagaComplete {
            saga_id,
            wave1_tx_hash: String::from(
                "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
        },
        AppCommand::TransitionOpStackPhase {
            saga_id: op_saga_id,
            next_phase: hpm_app_core::OpStackWithdrawalPhase::Initiate,
            tx_hash: Some(String::from(
                "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            )),
            evidence_block: Some(54_218_420),
        },
    ];
    for cmd in saga_cmds {
        let _ = dispatch_and_verify_incremental_parity(&mut core, &mut cached, &mut covered, cmd);
    }

    // 8. HPM-LINK/1 pairing continuity lifecycle (all 5 link variants).
    let link_start_out = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::StartLinkPairing(Box::new(PairingStartParams {
            session_id: String::from("link_audit_01"),
            local_device_id: String::from("desk-01"),
            local_label: String::from("Linux Workstation"),
            local_platform: String::from("linux"),
            initiator_pk: [0x11; 32],
            sas_salt: [0x22; 16],
            self_hosted_relay_url: None,
            now_unix_ms: now,
            ttl_ms: 600_000,
        })),
    );
    let qr_payload = link_start_out
        .effects
        .iter()
        .find_map(|e| match e {
            AppEffect::DisplayLinkPairingQr(qr) => Some(qr.clone()),
            _ => None,
        })
        .expect("DisplayLinkPairingQr emitted");
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::AcceptLinkPeerHandshake(Box::new(LinkPeerHandshakeParams {
            peer_device_id: String::from("phone-01"),
            peer_label: String::from("Pixel"),
            peer_platform: String::from("android"),
            responder_pk: [0x33; 32],
        })),
    );
    let sas_code = core
        .snapshot()
        .signing_handoff
        .link_session
        .as_ref()
        .and_then(|s| s.sas_code.clone())
        .expect("derived SAS code");
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::ConfirmLinkSas { sas_code },
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::RegisterHpmLinkPeer(Box::new(hpm_app_core::RegisterLinkPeerParams {
            qr_json: serde_json::to_string(&qr_payload).expect("serialize qr"),
            responder_device_id: String::from("phone-02"),
            responder_label: String::from("iPhone"),
            responder_platform: String::from("ios"),
            responder_pk_hex: hex::encode([0x44; 32]),
        })),
    );
    let _ = dispatch_and_verify_incremental_parity(
        &mut core,
        &mut cached,
        &mut covered,
        AppCommand::RevokeLinkSession,
    );

    assert_eq!(
        covered.len(),
        86,
        "every single one of the 86 AppCommand variants must be dispatched (got {})",
        covered.len()
    );
}
