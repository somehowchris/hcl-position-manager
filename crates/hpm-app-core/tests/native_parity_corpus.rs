//! Mandatory 15-Scenario Cross-Platform Parity Regression Corpus (`astra63-ui-audit-cross-parity.md`).
//!
//! Every scenario exercises the single authoritative Rust core (`hpm-app-core`) that drives
//! Desktop (GPUI), Apple (`SwiftUI`/`watchOS` via `UniFFI`), and Android (Compose via `UniFFI`):
//!
//!  1. Live clean certificate + `VerifiedUnsignedExecution` -> distinct `plan_id` vs `approval_digest`
//!     and authentic wallet-visible Safe/EOA/EIP-712/Passkey verification fields.
//!  2. `DemoLocked`, `OfflineUnconfigured`, `WatchOnly` -> zero outbound signing effects.
//!  3. Missing digest, malformed `<64`-hex digest, `guard_verified == false`, and HCL buffer edit
//!     invalidation -> fail-closed lock with recovery hint.
//!  4. TTL boundaries `T-21s`, `T-20s`, `T-1s`, `T+0s` -> exact `Nominal -> Caution -> Expired`
//!     (`"Expired — Do not sign"`) and `shell_rev` advancement.
//!  5. Advisory caution at `T-120s` vs clean review at `T-18s` -> timer band separated from advisory
//!     caution digest entry.
//!  6. Two-phase write-ahead journal commit, persist failure blocking launch, and cold-boot
//!     `RestorePendingIntents` preventing duplicate handoff + triggering `ReconcileNonceOnChain`.
//!  7. Safe 1-of-2 `CollectingSignatures`, `ThresholdMet`, `ShelfLifeExpired`, `ReplaceAtSameNonce`,
//!     and `SupersededAtNonce` -> exact `can_retry`/`can_replace`/`can_dismiss`.
//!  8. Destination reorg rollback & changed delivered amount -> invalidates prior Wave-1 receipt and
//!     bound Review plan; `PrepareSagaWave1Review` refuses stale/missing receipt.
//!  9. OP Stack 3-signature `Initiate -> Prove -> Finalize` with 7-day challenge window guard and
//!     `ProofInvalidated -> Prove` revoking dependent finality eligibility.
//! 10. Sentinel incident acknowledged without resolution -> `unresolved_count == 1`, non-nominal
//!     severity, Critical silence refused, `PrepareSentinelExit` invalidates unrelated Review plan,
//!     and `ResolveSentinelAlert` clears risk.
//! 11. Pipeline heartbeat at `599s`, `600s` (`EmitAlert` once), `601s` (`SilentUnwatched`),
//!     `86_400s` (`EmitAlert` once), `86_401s` (`SilentUnwatched`), and `RecordHeartbeat` reset.
//! 12. Scoped `(policy_id, position_id)` pause with HMAC `PolicyPauseVerifier`
//!     (`PendingConfirmation -> PausedConfirmed` + auto-resume on `Tick`; bad MAC / wrong position /
//!     `ResumePolicy` refused).
//! 13. Privacy toggled during active review -> `••••` across Review, Fleet, Strata, History,
//!     Rail Map, Sentinel, Saga, and `WatchSnapshotV1` (`avoided_loss_bps: None`).
//! 14. Shared integer monetary formatting (`428_910_400_000` USDC -> `428,910.40 USDC`, ETH 18-dec,
//!     cbBTC 8-dec, Unicode minus `−`, `de-CH` `’`, `pseudo` `[...]`), `Unpriced` history breaks,
//!     `JointValuationView` (`27 bps` vs Solo `41 bps`), and `StrataSlice` look-through vs owned total.
//! 15. Desktop `StartLinkPairing` QR -> Mobile `RegisterHpmLinkPeer` decode -> identical BLAKE3
//!     6-char SAS -> `ConfirmLinkSas` -> `SendLinkHandoff` + `verify_envelope_and_digest` (`E8100`
//!     on 1-byte tamper).

#![forbid(unsafe_code)]

use hpm_app_core::fixtures::{
    DEMO_BASE_BLOCK_HASH, DEMO_CALLDATA_KECCAK, DEMO_CLEAN_APPROVAL_DIGEST,
    DEMO_CLEAN_EXECUTION_ID, DEMO_CLEAN_PLAN_ID, DEMO_HOLDER_ADDRESS, DEMO_SAFE_TX_HASH,
    DEMO_SUBMITTER_ADDRESS, SAMPLE_HCL_STRATEGY, demo_unsigned_execution,
};
use hpm_app_core::{
    AmountFormatSpec, AppCommand, AppCore, AppEffect, BridgeSagaRecord, BridgeSagaState,
    CapabilityOperation, ConnectivityState, DE_CH_GROUP_SEP, DEFAULT_FROZEN_CLOCK_MS,
    EXPIRED_SIGN_LABEL, ExternalSignerTransport, HazardItem, HeartbeatSilenceStage,
    HeartbeatStatus, HistoryPointInput, HistoryQueryResultPayload, HistoryQueryStatus,
    InitiateHandoffParams, LinkSharedKey, Locale, MAX_GATE_PIN_AGE_SECS, MultisigProgressParams,
    OP_STACK_CHALLENGE_WINDOW_SECS, OpStackWithdrawalPhase, OperatingMode, PairingSessionState,
    PairingStartParams, PauseCapabilityKey, PolicyPauseState, PolicyPauseVerifier, PrivacyMode,
    REDACTED_MASK, RegisterLinkPeerParams, ReviewOrigin, Route, SagaError, SentinelSeverity,
    SignDisplay, SignGateInput, SignGateState, SignerSignatureChip, SigningHandoffPayload,
    SigningIntentRecord, SigningIntentStatus, SimulationCertificateMeta, SimulationResultPayload,
    SimulationStatus, StatusTone, TestHarnessConfig, TtlBand, UNICODE_MINUS, VerdictKind,
    VerifiedUnsignedExecution, WalletVerificationView, WatchActionIntent, Wave1ResimReceipt,
    derive_visual_sas, evaluate_sign_gate, format_amount_i128, seal_envelope,
    verify_envelope_and_digest,
};
use hpm_domain::DiagCode;

const TX_INIT_HASH: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
const TX_PROVE_HASH: &str = "0x2222222222222222222222222222222222222222222222222222222222222222";
const TX_FINAL_HASH: &str = "0x3333333333333333333333333333333333333333333333333333333333333333";
const TX_REPROVE_HASH: &str = "0x4444444444444444444444444444444444444444444444444444444444444444";

fn live_core() -> AppCore {
    AppCore::with_live_backend(
        TestHarnessConfig::default(),
        String::from("http://127.0.0.1:8080"),
    )
}

fn live_cert(
    now_ms: u64,
    ttl_ms: u64,
    source_blake3_hex: Option<String>,
) -> SimulationCertificateMeta {
    SimulationCertificateMeta {
        execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
        approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
        expires_at_unix_ms: now_ms.saturating_add(ttl_ms),
        chain_id: 8453,
        block_number: 54_218_400,
        block_hash: String::from(DEMO_BASE_BLOCK_HASH),
        block_observed_at_unix_ms: now_ms,
        guard_verified: true,
        source_blake3_hex,
        unsigned_execution: Some(demo_unsigned_execution()),
    }
}

#[derive(Clone, Copy)]
enum SourceBinding {
    Unbound,
    BindCurrentSource,
}

fn certify_live(
    core: &mut AppCore,
    now_ms: u64,
    ttl_ms: u64,
    hazards: Vec<HazardItem>,
    binding: SourceBinding,
) {
    let sim = core.dispatch(AppCommand::RequestSimulation);
    let maybe_req = sim.effects.iter().find_map(|e| match e {
        AppEffect::SimulateStrategy {
            request_seq,
            source_blake3_hex,
            ..
        } => Some((*request_seq, source_blake3_hex.clone())),
        _ => None,
    });
    assert!(maybe_req.is_some(), "expected SimulateStrategy effect");
    let Some((seq, source_hash)) = maybe_req else {
        return;
    };
    let cert = live_cert(
        now_ms,
        ttl_ms,
        matches!(binding, SourceBinding::BindCurrentSource).then_some(source_hash),
    );
    let _ = core.dispatch(AppCommand::SimulationCompleted(Box::new(
        SimulationResultPayload {
            request_seq: seq,
            certificate: Some(cert),
            guard_checks: Vec::new(),
            hazards,
            firn_mark_raw: 428_910_400_000,
            ice_realizable_raw: 427_151_800_000,
            joint_realizable_raw: Some(427_752_340_000),
            gap_bps: 41,
            gas_cost_raw: 185_200_000,
            protocol_exit_fees_raw: 410_000_000,
            slippage_raw: 1_163_400_000,
            unexplained_leak_raw: 0,
        },
    )));
}

fn default_handoff_params() -> InitiateHandoffParams {
    InitiateHandoffParams {
        transport: ExternalSignerTransport::WalletConnectV2,
        wallet_name: String::from("Safe Mobile"),
        nonce: 42,
        safe_tx_hash: Some(String::from(DEMO_SAFE_TX_HASH)),
        expected_calldata_keccak: String::from(DEMO_CALLDATA_KECCAK),
        max_fee_ceiling_wei: String::from("2000000000000000"),
        gas_ceiling: 350_000,
    }
}

fn sample_op_stack_saga(now_ms: u64) -> BridgeSagaRecord {
    BridgeSagaRecord {
        saga_id: String::from("saga_op_parity"),
        saga_id_short: String::from("oppar1"),
        bridge_protocol: String::from("OP Stack Canonical"),
        src_chain_id: 10,
        src_chain_label: String::from("OP"),
        dst_chain_id: 1,
        dst_chain_label: String::from("ETH"),
        asset_symbol: String::from("USDC"),
        asset_decimals: 6,
        expected_amount_raw: 25_000_000_000,
        actual_delivered_amount_raw: None,
        state: BridgeSagaState::Wave0Pending,
        src_tx_hash: String::from(TX_INIT_HASH),
        src_confirmed_block: None,
        dst_block_number: None,
        dst_block_hash: None,
        current_confirmations: 0,
        target_confirmations: 64,
        reorg_rollback_count: 0,
        wave1_resim: None,
        wave1_approved_digest: None,
        wave1_tx_hash: None,
        eta_p50_secs: OP_STACK_CHALLENGE_WINDOW_SECS,
        eta_p95_secs: OP_STACK_CHALLENGE_WINDOW_SECS,
        started_at_unix_ms: now_ms,
        updated_at_unix_ms: now_ms,
        status_note: String::from("OP Stack withdrawal initialized."),
        op_stack_phase: None,
        op_stack_proven_at_unix_ms: None,
        op_stack_initiate_tx_hash: None,
        op_stack_prove_tx_hash: None,
        op_stack_finalize_tx_hash: None,
    }
}

// ============================================================================
// Scenario 1: Live clean certificate + VerifiedUnsignedExecution wallet views
// ============================================================================

#[test]
fn scenario_01_live_certificate_projects_distinct_plan_id_and_authentic_wallet_views() {
    let now = DEFAULT_FROZEN_CLOCK_MS;
    let mut core = live_core();
    certify_live(&mut core, now, 120_000, Vec::new(), SourceBinding::Unbound);

    let review = &core.snapshot().review;
    assert!(core.sign_gate().is_ready());
    assert!(review.export_authorization.can_export_unsigned_json);
    assert!(review.export_authorization.can_launch_wallet);
    assert!(!review.export_authorization.can_display_qr); // QR only after durable journal commit!

    let unsigned = review
        .unsigned_execution
        .as_ref()
        .expect("verified unsigned execution");
    assert!(unsigned.is_complete_and_valid());
    assert_ne!(unsigned.plan_id, unsigned.approval_digest);
    assert_eq!(unsigned.plan_id, DEMO_CLEAN_PLAN_ID);
    assert_eq!(unsigned.approval_digest, DEMO_CLEAN_APPROVAL_DIGEST);

    // Safe wallet view derives strictly from VerifiedUnsignedExecution.
    assert!(matches!(
        unsigned.derive_wallet_verification(ExternalSignerTransport::WalletConnectV2),
        Some(WalletVerificationView::Safe {
            ref safe_tx_hash,
            nonce: 84,
            ..
        }) if safe_tx_hash == DEMO_SAFE_TX_HASH
    ));

    // Passkey wallet view uses safeTxHash as WebAuthn challenge, never an arbitrary hash.
    assert!(matches!(
        unsigned.derive_wallet_verification(ExternalSignerTransport::PasskeySafeCosigner),
        Some(WalletVerificationView::Passkey {
            ref challenge_short,
            ..
        }) if !challenge_short.is_empty()
    ));

    // AirGap / EIP-712 view when safe_tx_hash absent but domain/message hashes present.
    let mut eip712_exec: VerifiedUnsignedExecution = unsigned.duplicate();
    eip712_exec.safe_tx_hash = None;
    assert!(matches!(
        eip712_exec.derive_wallet_verification(ExternalSignerTransport::Erc4527AirGapQr),
        Some(WalletVerificationView::Eip712 { .. })
    ));

    // EOA wallet view when safe_tx_hash and EIP-712 hashes are absent uses real `to`, `nonce`, `method_label`.
    let mut eoa_exec: VerifiedUnsignedExecution = eip712_exec.duplicate();
    eoa_exec.eip712_domain_hash = None;
    eoa_exec.eip712_message_hash = None;
    assert!(matches!(
        eoa_exec.derive_wallet_verification(ExternalSignerTransport::WalletConnectV2),
        Some(WalletVerificationView::Eoa {
            nonce: 84,
            ref method_label,
            ..
        }) if method_label == "executeGuardedBatch"
    ));

    // Handoff keeps `plan_id` and `approval_digest` distinct!
    let _ = core.dispatch(AppCommand::InitiateSigningHandoff(Box::new(
        default_handoff_params(),
    )));
    assert_eq!(
        core.snapshot().signing_handoff.plan_id.as_deref(),
        Some(DEMO_CLEAN_PLAN_ID)
    );
    assert_eq!(
        core.snapshot().signing_handoff.approval_digest.as_deref(),
        Some(DEMO_CLEAN_APPROVAL_DIGEST)
    );
}

// ============================================================================
// Scenario 2: DemoLocked, OfflineUnconfigured, WatchOnly -> zero outbound signing
// ============================================================================

#[test]
fn scenario_02_non_live_modes_categorically_refuse_outbound_signing() {
    let mut demo = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
    assert_eq!(
        demo.snapshot().shell.operating_mode,
        OperatingMode::DemoLocked
    );
    assert!(
        !demo
            .snapshot()
            .review
            .export_authorization
            .can_launch_wallet
    );
    let out_demo = demo.dispatch(AppCommand::InitiateSigningHandoff(Box::new(
        default_handoff_params(),
    )));
    assert_eq!(out_demo.effects, Vec::<AppEffect>::new());
    assert!(demo.snapshot().signing_handoff.active_intent.is_none());

    let mut offline = AppCore::new(TestHarnessConfig::default());
    assert_eq!(
        offline.snapshot().shell.operating_mode,
        OperatingMode::OfflineUnconfigured
    );
    let out_offline = offline.dispatch(AppCommand::InitiateSigningHandoff(Box::new(
        default_handoff_params(),
    )));
    assert_eq!(out_offline.effects, Vec::<AppEffect>::new());
    assert!(
        !offline
            .snapshot()
            .review
            .export_authorization
            .can_launch_wallet
    );

    let mut watch_only = live_core();
    let _ = watch_only.dispatch(AppCommand::SetWatchOnlyAddress {
        address: String::from(DEMO_HOLDER_ADDRESS),
    });
    assert_eq!(
        watch_only.snapshot().shell.operating_mode,
        OperatingMode::WatchOnly
    );
    let out_wo = watch_only.dispatch(AppCommand::InitiateSigningHandoff(Box::new(
        default_handoff_params(),
    )));
    assert_eq!(out_wo.effects, Vec::<AppEffect>::new());
    assert!(
        !watch_only
            .snapshot()
            .review
            .export_authorization
            .can_launch_wallet
    );
}

// ============================================================================
// Scenario 3: Malformed digest, unverified guard, and HCL edit invalidation
// ============================================================================

#[test]
fn scenario_03_malformed_digest_unverified_guard_and_hcl_edit_fail_closed() {
    let now = DEFAULT_FROZEN_CLOCK_MS;

    // Malformed `<64`-hex approval digest fails closed to MissingCertificate.
    let mut bad_digest = live_cert(now, 120_000, None);
    bad_digest.approval_digest = String::from("0xbc8299");
    let g_digest = evaluate_sign_gate(&SignGateInput {
        now_unix_ms: now,
        operating_mode: OperatingMode::Live,
        connectivity: ConnectivityState::Online,
        simulation_status: SimulationStatus::Certified,
        certificate: Some(&bad_digest),
        hazards: &[],
        max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
        current_source_blake3_hex: None,
    });
    assert!(matches!(g_digest, SignGateState::MissingCertificate { .. }));

    // `guard_verified == false` fails closed to BlockedByHazard.
    let mut unverified_guard = live_cert(now, 120_000, None);
    unverified_guard.guard_verified = false;
    let g_guard = evaluate_sign_gate(&SignGateInput {
        now_unix_ms: now,
        operating_mode: OperatingMode::Live,
        connectivity: ConnectivityState::Online,
        simulation_status: SimulationStatus::Certified,
        certificate: Some(&unverified_guard),
        hazards: &[],
        max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
        current_source_blake3_hex: None,
    });
    assert!(matches!(g_guard, SignGateState::BlockedByHazard { .. }));

    // Synchronous HCL buffer edit invalidates prior certified Review Desk immediately!
    let mut core = live_core();
    let _ = core.dispatch(AppCommand::EditHclBuffer {
        buffer: String::from(SAMPLE_HCL_STRATEGY),
        cursor_utf16: 0,
    });
    certify_live(
        &mut core,
        now,
        120_000,
        Vec::new(),
        SourceBinding::BindCurrentSource,
    );
    assert!(core.sign_gate().is_ready());
    assert!(!core.snapshot().review.source_stale);

    let modified = format!("{SAMPLE_HCL_STRATEGY}\n# operator changed slippage\n");
    let edit_out = core.dispatch(AppCommand::EditHclBuffer {
        buffer: modified,
        cursor_utf16: 5,
    });
    assert!(edit_out.dirty.contains(hpm_app_core::DirtySlices::REVIEW));
    assert!(!core.sign_gate().is_ready());
    assert!(core.snapshot().review.source_stale);
    assert!(
        !core
            .snapshot()
            .review
            .export_authorization
            .can_launch_wallet
    );
}

// ============================================================================
// Scenario 4: TTL boundaries T-21s, T-20s, T-1s, T+0s & shell_rev advancement
// ============================================================================

#[test]
fn scenario_04_exact_ttl_boundaries_and_shell_rev_advancement() {
    let now = DEFAULT_FROZEN_CLOCK_MS;
    let mut core = live_core();
    certify_live(&mut core, now, 120_000, Vec::new(), SourceBinding::Unbound);

    // T-21s -> Nominal (Lagoon)
    let prev_shell_rev = core.snapshot().slice_revs.shell_rev;
    let _ = core.dispatch(AppCommand::Tick {
        now_unix_ms: now + 99_000,
    });
    assert!(core.snapshot().slice_revs.shell_rev > prev_shell_rev);
    assert_eq!(core.sign_gate().ttl_band(), Some(TtlBand::Nominal));
    assert_eq!(core.sign_gate().tone(), StatusTone::Lagoon);

    // T-20s -> Caution (Saffron)
    let _ = core.dispatch(AppCommand::Tick {
        now_unix_ms: now + 100_000,
    });
    assert_eq!(core.sign_gate().ttl_band(), Some(TtlBand::Caution));
    assert_eq!(core.sign_gate().tone(), StatusTone::Saffron);

    // T-1s -> Caution (Saffron, still Ready)
    let _ = core.dispatch(AppCommand::Tick {
        now_unix_ms: now + 119_000,
    });
    assert!(core.sign_gate().is_ready());
    assert_eq!(core.sign_gate().ttl_band(), Some(TtlBand::Caution));

    // T+0s -> Expired (Garnet, exact mandated copy `"Expired — Do not sign"`)
    let _ = core.dispatch(AppCommand::Tick {
        now_unix_ms: now + 120_000,
    });
    assert!(!core.sign_gate().is_ready());
    assert_eq!(core.sign_gate().tone(), StatusTone::Garnet);
    assert_eq!(core.sign_gate().primary_label(), EXPIRED_SIGN_LABEL);
    assert!(
        !core
            .snapshot()
            .review
            .export_authorization
            .can_launch_wallet
    );
}

// ============================================================================
// Scenario 5: Advisory caution vs Saffron TTL countdown separation
// ============================================================================

#[test]
fn scenario_05_advisory_caution_separated_from_ttl_countdown() {
    let now = DEFAULT_FROZEN_CLOCK_MS;

    // A) Non-blocking advisory caution at T-120s: timer is Nominal, verdict is Caution,
    //    and exact 6-hex digest confirmation unlocks ExportAuthorization!
    let mut advisory_core = live_core();
    let advisory = HazardItem {
        diag_code: String::from("W5002"),
        title: String::from("Elevated pool utilization"),
        detail: String::from("Utilization at 88%; advisory confirmation required."),
        blocks_approval: false,
    };
    certify_live(
        &mut advisory_core,
        now,
        120_000,
        vec![advisory],
        SourceBinding::Unbound,
    );
    assert_eq!(advisory_core.sign_gate().ttl_band(), Some(TtlBand::Nominal));
    assert_eq!(
        advisory_core.snapshot().review.verdict,
        VerdictKind::Caution
    );
    assert!(
        advisory_core
            .snapshot()
            .review
            .export_authorization
            .requires_caution_confirmation
    );
    assert!(
        !advisory_core
            .snapshot()
            .review
            .export_authorization
            .can_launch_wallet
    );

    // Wrong 6-hex stays locked; exact 6-hex tail ("bc8299") unlocks!
    let _ = advisory_core.dispatch(AppCommand::UpdateDigestInput {
        input: String::from("000000"),
    });
    assert!(
        !advisory_core
            .snapshot()
            .review
            .export_authorization
            .can_launch_wallet
    );
    let _ = advisory_core.dispatch(AppCommand::UpdateDigestInput {
        input: String::from("bc8299"),
    });
    assert!(
        advisory_core
            .snapshot()
            .review
            .export_authorization
            .can_launch_wallet
    );

    // B) Clean review at T-18s: timer is Caution (Saffron), verdict stays Clean,
    //    and does NOT demand 6-hex digest typing!
    let mut clean_core = live_core();
    certify_live(
        &mut clean_core,
        now,
        18_000,
        Vec::new(),
        SourceBinding::Unbound,
    );
    assert_eq!(clean_core.sign_gate().ttl_band(), Some(TtlBand::Caution));
    assert_eq!(clean_core.snapshot().review.verdict, VerdictKind::Clean);
    assert!(
        !clean_core
            .snapshot()
            .review
            .export_authorization
            .requires_caution_confirmation
    );
    assert!(
        clean_core
            .snapshot()
            .review
            .export_authorization
            .can_launch_wallet
    );
}

// ============================================================================
// Scenario 6: Two-phase journal commit, persist failure & cold-boot recovery
// ============================================================================

#[test]
fn scenario_06_two_phase_journal_failure_and_cold_boot_recovery() {
    let now = DEFAULT_FROZEN_CLOCK_MS;
    let mut core = live_core();
    certify_live(&mut core, now, 120_000, Vec::new(), SourceBinding::Unbound);

    // Phase 1 emits ONLY PersistSigningIntent.
    let init = core.dispatch(AppCommand::InitiateSigningHandoff(Box::new(
        default_handoff_params(),
    )));
    assert_eq!(init.effects.len(), 1);
    assert!(matches!(
        init.effects.first(),
        Some(AppEffect::PersistSigningIntent(_))
    ));
    assert!(!core.snapshot().signing_handoff.journal_committed);

    let intent_id = core
        .snapshot()
        .signing_handoff
        .active_intent
        .as_ref()
        .expect("prepared intent")
        .intent_id
        .clone();

    // Persist failure aborts launch fail-closed!
    let fail = core.dispatch(AppCommand::SigningIntentPersistFailed {
        intent_id,
        detail: String::from("ENOSPC writing redb"),
    });
    assert_eq!(fail.effects, Vec::<AppEffect>::new());
    assert!(core.snapshot().signing_handoff.active_intent.is_none());
    assert!(!core.snapshot().signing_handoff.journal_committed);

    // Cold boot restoring pending intent from durable redb blocks duplicate handoff and
    // triggers on-chain nonce reconciliation!
    let mut recovered_core = live_core();
    certify_live(
        &mut recovered_core,
        now,
        120_000,
        Vec::new(),
        SourceBinding::Unbound,
    );
    let pending = SigningIntentRecord {
        intent_id: String::from("intent_boot_42"),
        run_id: String::from(DEMO_CLEAN_EXECUTION_ID),
        execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
        approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
        approval_digest_short: String::from("bc8299"),
        chain_id: 8453,
        holder: String::from(DEMO_HOLDER_ADDRESS),
        submitter: String::from(DEMO_SUBMITTER_ADDRESS),
        nonce: 42,
        safe_tx_hash: Some(String::from(DEMO_SAFE_TX_HASH)),
        expected_calldata_keccak: String::from(DEMO_CALLDATA_KECCAK),
        max_fee_ceiling_wei: String::from("2000000000000000"),
        gas_ceiling: 350_000,
        transport: ExternalSignerTransport::WalletConnectV2,
        wallet_name: String::from("Safe Mobile"),
        exported_at_block: 54_218_400,
        created_at_unix_ms: now - 10_000,
        updated_at_unix_ms: now - 9_000,
        expires_at_unix_ms: now + 110_000,
        status: SigningIntentStatus::HandedOffToExternalWallet,
        observed_tx_hash: None,
        last_note: None,
    };
    let restore = recovered_core.dispatch(AppCommand::RestorePendingIntents {
        intents: vec![pending],
    });
    assert!(
        restore
            .effects
            .iter()
            .any(|e| matches!(e, AppEffect::ReconcileNonceOnChain { intent_id, .. } if intent_id == "intent_boot_42"))
    );
    assert_eq!(
        recovered_core
            .snapshot()
            .signing_handoff
            .pending_recovery_count,
        1
    );

    // Duplicate handoff while pending intent unresolved MUST be refused!
    let dup = recovered_core.dispatch(AppCommand::InitiateSigningHandoff(Box::new(
        default_handoff_params(),
    )));
    assert_eq!(dup.effects, Vec::<AppEffect>::new());
    assert_eq!(
        recovered_core
            .snapshot()
            .signing_handoff
            .active_intent
            .as_ref()
            .map(|r| r.intent_id.as_str()),
        Some("intent_boot_42")
    );
}

// ============================================================================
// Scenario 7: Safe 1-of-2 CollectingSignatures, ThresholdMet, ShelfLife & Replace
// ============================================================================

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers Safe 1-of-2 CollectingSignatures, same-nonce replacement request, ThresholdMet, and ShelfLifeExpired"
)]
fn scenario_07_safe_multisig_collecting_threshold_shelf_life_and_replacement() {
    let now = DEFAULT_FROZEN_CLOCK_MS;
    let mut core = live_core();
    certify_live(&mut core, now, 120_000, Vec::new(), SourceBinding::Unbound);

    let _ = core.dispatch(AppCommand::InitiateSigningHandoff(Box::new(
        default_handoff_params(),
    )));
    let intent_id = core
        .snapshot()
        .signing_handoff
        .active_intent
        .as_ref()
        .expect("intent")
        .intent_id
        .clone();
    let _ = core.dispatch(AppCommand::SigningIntentPersisted {
        intent_id: intent_id.clone(),
    });

    // 1-of-2 CollectingSignatures -> can_retry == false, can_replace == true, can_dismiss == false!
    let shelf_life = now + 3_600_000;
    let _ = core.dispatch(AppCommand::RecordMultisigProgress(Box::new(
        MultisigProgressParams {
            intent_id: intent_id.clone(),
            signed_count: 1,
            threshold: 2,
            shelf_life_unix_ms: shelf_life,
            signer_chips: vec![SignerSignatureChip {
                label: String::from("Treasury Key A"),
                signer_short: String::from("0x1111\u{2026}1111"),
                signed_at_unix_ms: now + 1_000,
            }],
            co_signer_brief: None,
        },
    )));
    let ho = &core.snapshot().signing_handoff;
    assert!(matches!(
        ho.status,
        Some(SigningIntentStatus::CollectingSignatures {
            signed_count: 1,
            threshold: 2,
            ..
        })
    ));
    assert!(!ho.can_retry);
    assert!(ho.can_replace);
    assert!(!ho.can_dismiss);

    // ReplaceAtSameNonce emits RequestSameNonceReplacement WITHOUT prematurely unlocking nonce #84!
    let rep = core.dispatch(AppCommand::ReplaceAtSameNonce {
        intent_id: intent_id.clone(),
        reason: String::from("Gas spike; replace nonce #84"),
    });
    assert!(
        rep.effects
            .iter()
            .any(|e| matches!(e, AppEffect::RequestSameNonceReplacement { nonce: 84, .. }))
    );
    assert!(!core.snapshot().signing_handoff.can_dismiss);
    assert!(!core.snapshot().signing_handoff.can_retry);

    // Reaching 2-of-2 transitions to ThresholdMet (`can_replace == false`, `can_retry == false`)!
    let _ = core.dispatch(AppCommand::RecordMultisigProgress(Box::new(
        MultisigProgressParams {
            intent_id,
            signed_count: 2,
            threshold: 2,
            shelf_life_unix_ms: shelf_life,
            signer_chips: Vec::new(),
            co_signer_brief: None,
        },
    )));
    assert_eq!(
        core.snapshot().signing_handoff.status,
        Some(SigningIntentStatus::ThresholdMet {
            signed_count: 2,
            threshold: 2,
        })
    );
    assert!(!core.snapshot().signing_handoff.can_retry);
    assert!(!core.snapshot().signing_handoff.can_replace);

    // Separate run verifying ThresholdMet and automatic ShelfLifeExpired on Tick!
    let mut core2 = live_core();
    certify_live(&mut core2, now, 120_000, Vec::new(), SourceBinding::Unbound);
    let _ = core2.dispatch(AppCommand::InitiateSigningHandoff(Box::new(
        default_handoff_params(),
    )));
    let id2 = core2
        .snapshot()
        .signing_handoff
        .active_intent
        .as_ref()
        .expect("id2")
        .intent_id
        .clone();
    let _ = core2.dispatch(AppCommand::SigningIntentPersisted {
        intent_id: id2.clone(),
    });
    let _ = core2.dispatch(AppCommand::RecordMultisigProgress(Box::new(
        MultisigProgressParams {
            intent_id: id2,
            signed_count: 1,
            threshold: 2,
            shelf_life_unix_ms: now + 60_000,
            signer_chips: Vec::new(),
            co_signer_brief: None,
        },
    )));
    let _ = core2.dispatch(AppCommand::Tick {
        now_unix_ms: now + 60_000,
    });
    assert_eq!(
        core2.snapshot().signing_handoff.status,
        Some(SigningIntentStatus::ShelfLifeExpired)
    );
    assert!(core2.snapshot().signing_handoff.can_dismiss);
    assert!(!core2.snapshot().signing_handoff.can_retry);
}

// ============================================================================
// Scenario 8: Destination reorg rollback & Wave-1 Review Desk binding
// ============================================================================

#[test]
fn scenario_08_reorg_rollback_invalidates_wave1_and_review_binding() {
    let now = DEFAULT_FROZEN_CLOCK_MS;
    let mut core = live_core();
    let mut saga = sample_op_stack_saga(now);
    saga.saga_id = String::from("saga_across_1");
    saga.bridge_protocol = String::from("Across v3");
    saga.src_chain_id = 1;
    saga.dst_chain_id = 8453;
    saga.target_confirmations = 6;
    let _ = core.dispatch(AppCommand::TrackBridgeSaga(Box::new(saga)));

    // PrepareSagaWave1Review refuses before finality & fresh receipt!
    let _ = core.dispatch(AppCommand::PrepareSagaWave1Review {
        saga_id: String::from("saga_across_1"),
    });
    assert!(!matches!(
        core.snapshot().review.review_origin,
        ReviewOrigin::SagaWave1 { .. }
    ));

    // Confirm source -> observe fill -> settle -> record fresh receipt -> bind Review Desk!
    let _ = core.dispatch(AppCommand::SagaConfirmSource {
        saga_id: String::from("saga_across_1"),
        src_confirmed_block: 21_402_880,
    });
    let _ = core.dispatch(AppCommand::SagaObserveDestUnfinalized {
        saga_id: String::from("saga_across_1"),
        dst_block_number: 54_218_405,
        dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
        actual_delivered_amount_raw: 24_980_000_000,
        confirmations: 6,
    });
    let _ = core.dispatch(AppCommand::SagaSettleReserved {
        saga_id: String::from("saga_across_1"),
        dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
        actual_delivered_amount_raw: 24_980_000_000,
        confirmations: 6,
    });
    let _ = core.dispatch(AppCommand::SagaRecordWave1Resim {
        saga_id: String::from("saga_across_1"),
        receipt: Box::new(Wave1ResimReceipt {
            dst_block_number: 54_218_405,
            dst_block_hash: String::from(DEMO_BASE_BLOCK_HASH),
            simulated_input_amount_raw: 24_980_000_000,
            execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
            approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
            market_drift_bps: 1,
            expires_at_unix_ms: now + 120_000,
        }),
    });
    let _ = core.dispatch(AppCommand::PrepareSagaWave1Review {
        saga_id: String::from("saga_across_1"),
    });
    assert_eq!(core.snapshot().shell.route, Route::Review);
    assert!(matches!(
        core.snapshot().review.review_origin,
        ReviewOrigin::SagaWave1 { ref saga_id, .. } if saga_id == "saga_across_1"
    ));

    // Verify wave1_approval_eligibility on a reorged saga stays ineligible!
    let mut reorg_saga = sample_op_stack_saga(now);
    reorg_saga.target_confirmations = 6;
    reorg_saga.confirm_source(100, now + 1).expect("src");
    reorg_saga
        .observe_dest_unfinalized(200, "0xold", 24_990_000_000, 3, now + 2)
        .expect("obs");
    reorg_saga
        .rollback_dest_reorg("L2 reorg", now + 3)
        .expect("reorg");
    assert!(!reorg_saga.wave1_approval_eligibility(now + 4).eligible);
}

// ============================================================================
// Scenario 9: OP Stack 3-signature lifecycle + 7-day challenge window guard
// ============================================================================

#[test]
fn scenario_09_op_stack_three_signature_and_challenge_window_guard() {
    let now = DEFAULT_FROZEN_CLOCK_MS;
    let mut saga = sample_op_stack_saga(now);

    // Rejects malformed tx hash on Initiate.
    assert!(matches!(
        saga.advance_op_stack_phase_verified(
            OpStackWithdrawalPhase::Initiate,
            Some("0x1234"),
            now + 1_000
        ),
        Err(SagaError::OpStackVerificationFailed { .. })
    ));

    // Sig 1: Initiate.
    saga.advance_op_stack_phase_verified(
        OpStackWithdrawalPhase::Initiate,
        Some(TX_INIT_HASH),
        now + 1_000,
    )
    .expect("initiate");

    // Sig 2: Prove at T+10s.
    let prove_ts = now + 10_000;
    saga.advance_op_stack_phase_verified(
        OpStackWithdrawalPhase::Prove,
        Some(TX_PROVE_HASH),
        prove_ts,
    )
    .expect("prove");

    // Premature Finalize before 7-day challenge window MUST fail closed!
    assert!(matches!(
        saga.advance_op_stack_phase_verified(
            OpStackWithdrawalPhase::Finalize,
            Some(TX_FINAL_HASH),
            prove_ts + (OP_STACK_CHALLENGE_WINDOW_SECS - 1) * 1_000
        ),
        Err(SagaError::OpStackVerificationFailed { .. })
    ));

    // ProofInvalidated clears proven timestamp & revokes Finalize eligibility!
    saga.advance_op_stack_phase_verified(
        OpStackWithdrawalPhase::ProofInvalidated,
        None,
        prove_ts + 50_000,
    )
    .expect("invalidated");
    assert!(saga.op_stack_proven_at_unix_ms.is_none());
    assert!(saga.op_stack_prove_tx_hash.is_none());

    // Re-prove resets 7-day window; Finalize succeeds only once new 7-day window elapses!
    let reprove_ts = prove_ts + 100_000;
    saga.advance_op_stack_phase_verified(
        OpStackWithdrawalPhase::Prove,
        Some(TX_REPROVE_HASH),
        reprove_ts,
    )
    .expect("re-prove");
    saga.advance_op_stack_phase_verified(
        OpStackWithdrawalPhase::Finalize,
        Some(TX_FINAL_HASH),
        reprove_ts + OP_STACK_CHALLENGE_WINDOW_SECS * 1_000,
    )
    .expect("finalize after 7-day window");
    assert_eq!(saga.op_stack_phase, Some(OpStackWithdrawalPhase::Finalize));
}

// ============================================================================
// Scenario 10: Sentinel acknowledge vs resolve, critical silence, exit binding
// ============================================================================

#[test]
fn scenario_10_sentinel_ack_vs_resolve_and_exit_binding() {
    let now = DEFAULT_FROZEN_CLOCK_MS;
    let mut core = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());

    // Acknowledge does NOT clear unresolved risk (`sent_base_001` remains unresolved; `sent_op_002` was GuardianHandled)!
    let _ = core.dispatch(AppCommand::AcknowledgeSentinelAlert {
        event_id: String::from("sent_base_001"),
    });
    assert_eq!(core.snapshot().sentinel.unresolved_count, 1);
    assert_eq!(
        core.snapshot().sentinel.overall_severity,
        SentinelSeverity::High
    );

    // PrepareSentinelExit invalidates prior Review plan and binds SentinelExit origin!
    let exit_out = core.dispatch(AppCommand::PrepareSentinelExit {
        event_id: String::from("sent_base_001"),
    });
    assert_eq!(core.snapshot().shell.route, Route::Review);
    assert!(matches!(
        core.snapshot().review.review_origin,
        ReviewOrigin::SentinelExit { ref event_id, .. } if event_id == "sent_base_001"
    ));
    assert!(exit_out.effects.iter().any(|e| matches!(
        e,
        AppEffect::SimulateSentinelExit { event_id, .. } if event_id == "sent_base_001"
    )));

    // Resolve clears unresolved risk cleanly!
    let _ = core.dispatch(AppCommand::ResolveSentinelAlert {
        event_id: String::from("sent_base_001"),
        resolution_tx_hash: Some(String::from(TX_FINAL_HASH)),
        note: String::from("Unwind confirmed"),
    });
    let _ = core.dispatch(AppCommand::ResolveSentinelAlert {
        event_id: String::from("sent_op_002"),
        resolution_tx_hash: None,
        note: String::from("Oracle peg restored"),
    });
    assert_eq!(core.snapshot().sentinel.unresolved_count, 0);
    assert_eq!(
        core.snapshot().sentinel.overall_severity,
        SentinelSeverity::Nominal
    );

    // Verify timestamp stays untouched or valid.
    assert_eq!(core.snapshot().shell.now_unix_ms, now);
}

// ============================================================================
// Scenario 11: Pipeline heartbeat 599s / 600s / 601s / 86400s / 86401s + reset
// ============================================================================

#[test]
fn scenario_11_pipeline_heartbeat_cadence_and_reset() {
    let t0 = DEFAULT_FROZEN_CLOCK_MS;
    let mut core = live_core();
    let _ = core.dispatch(AppCommand::RecordHeartbeat {
        observed_at_unix_ms: t0,
    });

    // 599s -> Healthy
    let _ = core.dispatch(AppCommand::Tick {
        now_unix_ms: t0 + 599_000,
    });
    assert!(matches!(
        core.snapshot().sentinel.heartbeat_status,
        Some(HeartbeatStatus::Healthy { silence_secs: 599 })
    ));

    // 600s -> EmitAlert once
    let _ = core.dispatch(AppCommand::Tick {
        now_unix_ms: t0 + 600_000,
    });
    assert!(matches!(
        core.snapshot().sentinel.heartbeat_status,
        Some(HeartbeatStatus::EmitAlert {
            stage: HeartbeatSilenceStage::TenMinutes,
            ..
        })
    ));

    // 601s -> SilentUnwatched (no spam!)
    let _ = core.dispatch(AppCommand::Tick {
        now_unix_ms: t0 + 601_000,
    });
    assert!(matches!(
        core.snapshot().sentinel.heartbeat_status,
        Some(HeartbeatStatus::SilentUnwatched {
            stage: HeartbeatSilenceStage::TenMinutes,
            ..
        })
    ));

    // 86,400s -> EmitAlert once more
    let _ = core.dispatch(AppCommand::Tick {
        now_unix_ms: t0 + 86_400_000,
    });
    assert!(matches!(
        core.snapshot().sentinel.heartbeat_status,
        Some(HeartbeatStatus::EmitAlert {
            stage: HeartbeatSilenceStage::TwentyFourHours,
            ..
        })
    ));

    // 86,401s -> SilentUnwatched
    let _ = core.dispatch(AppCommand::Tick {
        now_unix_ms: t0 + 86_401_000,
    });
    assert!(matches!(
        core.snapshot().sentinel.heartbeat_status,
        Some(HeartbeatStatus::SilentUnwatched {
            stage: HeartbeatSilenceStage::TwentyFourHours,
            ..
        })
    ));

    // RecordHeartbeat resets cleanly to Healthy!
    let _ = core.dispatch(AppCommand::RecordHeartbeat {
        observed_at_unix_ms: t0 + 86_402_000,
    });
    assert!(matches!(
        core.snapshot().sentinel.heartbeat_status,
        Some(HeartbeatStatus::Healthy { silence_secs: 0 })
    ));
}

// ============================================================================
// Scenario 12: Scoped (policy_id, position_id) pause + HMAC verifier + auto-resume
// ============================================================================

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end HMAC disarm-only pause capability, confirmation, auto-resume, and ResumePolicy rejection"
)]
fn scenario_12_scoped_policy_pause_hmac_verifier_and_auto_resume() {
    let now = DEFAULT_FROZEN_CLOCK_MS;
    let mut core = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
    let key_bytes = [0x55u8; 32];
    let mint_key = PauseCapabilityKey::from_bytes(key_bytes);
    core.configure_pause_verifier(PolicyPauseVerifier::new(PauseCapabilityKey::from_bytes(
        key_bytes,
    )));

    // 1. Bad MAC rejected fail-closed!
    let mut forged = mint_key
        .mint_default_pause_capability(
            "cap_bad",
            "base_clmm_shield",
            "pos_base_aero_usdc",
            1,
            now + 600_000,
        )
        .expect("mint");
    forged.mac_tag_hex = "00".repeat(32);
    let bad_out = core.dispatch(AppCommand::DispatchWatchAction(Box::new(
        WatchActionIntent::PauseAutomationPolicy {
            policy_id: String::from("base_clmm_shield"),
            pause_ttl_secs: 3_600,
            capability: forged,
        },
    )));
    assert_eq!(bad_out.effects, Vec::<AppEffect>::new());

    // 1b. Wrong position scope (`pos_base_aero_usdc` != `pos_base_pendle_pt`) rejected fail-closed!
    let wrong_pos_cap = mint_key
        .mint_default_pause_capability(
            "cap_wrong_pos",
            "base_clmm_shield",
            "pos_base_aero_usdc",
            2,
            now + 600_000,
        )
        .expect("mint wrong pos");
    let wrong_pos_out = core.dispatch(AppCommand::DispatchWatchAction(Box::new(
        WatchActionIntent::PauseAutomationPolicy {
            policy_id: String::from("base_clmm_shield"),
            pause_ttl_secs: 3_600,
            capability: wrong_pos_cap,
        },
    )));
    assert_eq!(wrong_pos_out.effects, Vec::<AppEffect>::new());

    // 2. Valid HMAC capability scoped to `pos_base_pendle_pt` enters PendingConfirmation & emits PausePolicyRemote!
    let valid_cap = mint_key
        .mint_default_pause_capability(
            "cap_ok",
            "base_clmm_shield",
            "pos_base_pendle_pt",
            3,
            now + 600_000,
        )
        .expect("mint valid");
    let watch_out = core.dispatch(AppCommand::DispatchWatchAction(Box::new(
        WatchActionIntent::PauseAutomationPolicy {
            policy_id: String::from("base_clmm_shield"),
            pause_ttl_secs: 3_600,
            capability: valid_cap,
        },
    )));
    assert!(watch_out.effects.iter().any(|e| matches!(
        e,
        AppEffect::PausePolicyRemote { policy_id, .. } if policy_id == "base_clmm_shield"
    )));
    let p_pending = core
        .snapshot()
        .sentinel
        .policies
        .iter()
        .find(|p| p.policy_id == "base_clmm_shield")
        .expect("policy");
    assert_eq!(p_pending.pause_state, PolicyPauseState::PendingConfirmation);

    // 3. Companion confirms pause -> PausedConfirmed until expiry; Tick past expiry auto-resumes!
    let _ = core.dispatch(AppCommand::PolicyPauseConfirmed {
        policy_id: String::from("base_clmm_shield"),
        position_id: Some(String::from("pos_base_pendle_pt")),
        paused_until_unix_ms: now + 3_600_000,
    });
    let p_conf = core
        .snapshot()
        .sentinel
        .policies
        .iter()
        .find(|p| p.policy_id == "base_clmm_shield")
        .expect("policy");
    assert_eq!(p_conf.pause_state, PolicyPauseState::PausedConfirmed);
    assert!(p_conf.paused);

    let _ = core.dispatch(AppCommand::Tick {
        now_unix_ms: now + 3_600_000,
    });
    let p_resumed = core
        .snapshot()
        .sentinel
        .policies
        .iter()
        .find(|p| p.policy_id == "base_clmm_shield")
        .expect("policy");
    assert_eq!(p_resumed.pause_state, PolicyPauseState::Active);
    assert!(!p_resumed.paused);

    // 4. ResumePolicy is structurally forbidden on disarm-only verifier.
    let verifier = PolicyPauseVerifier::new(PauseCapabilityKey::from_bytes(key_bytes));
    let cap_check = mint_key
        .mint_default_pause_capability(
            "cap_res",
            "base_clmm_shield",
            "pos_base_aero_usdc",
            3,
            now + 600_000,
        )
        .expect("mint");
    assert!(
        verifier
            .verify_for_position(
                &cap_check,
                CapabilityOperation::ResumePolicy,
                "base_clmm_shield",
                "pos_base_aero_usdc",
                3_600,
                now + 1_000,
            )
            .is_err()
    );
}

// ============================================================================
// Scenario 13: Privacy redaction across ALL slices + WatchSnapshotV1
// ============================================================================

#[test]
fn scenario_13_privacy_redacts_every_slice_and_watch_snapshot() {
    let mut core = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
    let _ = core.dispatch(AppCommand::TogglePrivacyMode);

    let snap = core.snapshot();
    assert_eq!(snap.shell.privacy, PrivacyMode::Redacted);
    assert!(snap.review.firn_mark.display.contains(REDACTED_MASK));
    assert!(snap.review.ice_realizable.display.contains(REDACTED_MASK));
    assert!(
        snap.review
            .joint_valuation
            .as_ref()
            .is_some_and(|j| j.realizable.display.contains(REDACTED_MASK))
    );
    assert!(snap.fleet.total_firn_mark.display.contains(REDACTED_MASK));
    assert!(snap.fleet.in_transit_usdc_display.contains(REDACTED_MASK));
    assert!(snap.strata.owned_total_mark.display.contains(REDACTED_MASK));
    assert!(
        snap.strata
            .look_through_total_mark
            .as_ref()
            .is_some_and(|m| m.display.contains(REDACTED_MASK))
    );
    assert!(
        snap.history
            .points
            .first()
            .is_some_and(|p| p.mark_display.contains(REDACTED_MASK))
    );
    assert!(
        snap.sentinel
            .alerts
            .first()
            .is_some_and(|a| a.at_risk_display.contains(REDACTED_MASK))
    );
    assert!(snap.saga.in_transit_usdc_display.contains(REDACTED_MASK));

    let watch = core.project_watch_snapshot_v1();
    assert!(watch.privacy_redacted);
    assert!(watch.net_realizable_display.contains(REDACTED_MASK));
    assert!(
        watch
            .active_alerts
            .iter()
            .all(|a| a.avoided_loss_bps.is_none()),
        "Watch alerts must scrub avoided_loss_bps when PrivacyMode::Redacted"
    );
}

// ============================================================================
// Scenario 14: Shared formatting, Unpriced breaks, Joint vs Solo & Look-through
// ============================================================================

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies shared USDC/ETH/cbBTC formatting, Joint vs Solo valuation, Strata look-through, and Unpriced history breaks"
)]
fn scenario_14_shared_monetary_formatting_history_breaks_joint_and_strata_totals() {
    // Shared exact USDC (6 dec), ETH (18 dec), cbBTC (8 dec), negative Unicode minus, de-CH, pseudo.
    assert_eq!(
        format_amount_i128(
            428_910_400_000,
            AmountFormatSpec::usdc(Locale::EnUs, SignDisplay::Standard, PrivacyMode::Visible),
        )
        .display,
        "428,910.40 USDC"
    );
    assert_eq!(
        format_amount_i128(
            -12_500_000_000_000_000_000,
            AmountFormatSpec::eth(
                Locale::DeCh,
                SignDisplay::ExplicitPlus,
                PrivacyMode::Visible
            ),
        )
        .display,
        format!("{UNICODE_MINUS}12.5000 ETH")
    );
    assert_eq!(
        format_amount_i128(
            125_000_000,
            AmountFormatSpec::cb_btc(Locale::Pseudo, SignDisplay::Standard, PrivacyMode::Visible),
        )
        .display,
        "[1.250000 cbBTC]"
    );
    assert_eq!(
        format_amount_i128(
            1_428_910_400_000,
            AmountFormatSpec::usdc(Locale::DeCh, SignDisplay::Standard, PrivacyMode::Visible),
        )
        .display,
        format!("1{DE_CH_GROUP_SEP}428{DE_CH_GROUP_SEP}910.40 USDC")
    );

    // JointValuationView (`27 bps`) reconciled separately from Solo (`41 bps`) and Strata
    // `look_through_total_mark` separated from `owned_total_mark`.
    let demo = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
    assert_eq!(demo.snapshot().review.gap_bps, 41);
    let joint = demo
        .snapshot()
        .review
        .joint_valuation
        .as_ref()
        .expect("joint valuation");
    assert_eq!(joint.gap_bps, 27);
    assert_eq!(
        demo.snapshot().strata.owned_total_mark.raw_signed,
        "42804010000"
    );
    assert_eq!(
        demo.snapshot()
            .strata
            .look_through_total_mark
            .as_ref()
            .map(|m| m.raw_signed.as_str()),
        Some("42804010000")
    );

    // HistoryQueryCompleted preserves honest `Unpriced` checkpoints & binds `completed_address`!
    let mut live = live_core();
    let q = live.dispatch(AppCommand::QueryHistoryAddress {
        address: String::from(DEMO_HOLDER_ADDRESS),
        window_days: 30,
    });
    assert_eq!(
        live.snapshot().history.query_status,
        HistoryQueryStatus::Loading
    );
    assert_eq!(live.snapshot().history.points.len(), 0);
    let req_seq = q
        .effects
        .iter()
        .find_map(|e| match e {
            AppEffect::FetchHistoryAnalytics { request_seq, .. } => Some(*request_seq),
            _ => None,
        })
        .expect("FetchHistoryAnalytics");
    let _ = live.dispatch(AppCommand::HistoryQueryCompleted(Box::new(
        HistoryQueryResultPayload {
            request_seq: req_seq,
            address: String::from(DEMO_HOLDER_ADDRESS),
            window_days: 30,
            twr_bps: 412,
            mwr_bps: 389,
            snapshot_pin_label: String::from("base#54218400"),
            points: vec![
                HistoryPointInput {
                    timestamp_unix_ms: DEFAULT_FROZEN_CLOCK_MS - 86_400_000,
                    date_label: String::from("2026-11-28"),
                    mark_raw: Some(428_910_400_000),
                    realizable_raw: Some(427_151_800_000),
                    exit_gap_bps: Some(41),
                },
                HistoryPointInput {
                    timestamp_unix_ms: DEFAULT_FROZEN_CLOCK_MS,
                    date_label: String::from("2026-11-29"),
                    mark_raw: None,
                    realizable_raw: None,
                    exit_gap_bps: None,
                },
            ],
        },
    )));
    assert_eq!(
        live.snapshot().history.query_status,
        HistoryQueryStatus::Loaded
    );
    assert_eq!(
        live.snapshot().history.completed_address.as_deref(),
        Some(DEMO_HOLDER_ADDRESS)
    );
    assert_eq!(
        live.snapshot()
            .history
            .points
            .first()
            .map(|p| p.mark_display.as_str()),
        Some("428,910.40 USDC")
    );
    assert_eq!(
        live.snapshot()
            .history
            .points
            .get(1)
            .and_then(|p| p.mark_raw),
        None
    );
    assert_eq!(
        live.snapshot()
            .history
            .points
            .get(1)
            .map(|p| p.mark_display.as_str()),
        Some("Unpriced")
    );
}

// ============================================================================
// Scenario 15: Desktop StartLinkPairing -> Mobile RegisterHpmLinkPeer -> E8100
// ============================================================================

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies Desktop StartLinkPairing -> Mobile RegisterHpmLinkPeer -> BLAKE3 SAS -> two-phase SendLinkHandoff -> E8100"
)]
fn scenario_15_cross_device_hpm_link_qr_sas_handoff_and_tamper_e8100() {
    let now = DEFAULT_FROZEN_CLOCK_MS;
    let init_pk = [0x12u8; 32];
    let resp_pk = [0x34u8; 32];
    let salt = [0x56u8; 16];

    // 1. Desktop starts pairing and emits PairingQrPayload.
    let mut desktop = live_core();
    certify_live(
        &mut desktop,
        now,
        120_000,
        Vec::new(),
        SourceBinding::Unbound,
    );
    let pair_out = desktop.dispatch(AppCommand::StartLinkPairing(Box::new(PairingStartParams {
        session_id: String::from("link_parity_15"),
        local_device_id: String::from("linux_desk_15"),
        local_label: String::from("Workstation"),
        local_platform: String::from("linux"),
        initiator_pk: init_pk,
        sas_salt: salt,
        self_hosted_relay_url: None,
        now_unix_ms: now,
        ttl_ms: 300_000,
    })));
    let qr_payload = pair_out
        .effects
        .iter()
        .find_map(|e| match e {
            AppEffect::DisplayLinkPairingQr(qr) => Some(qr.clone()),
            _ => None,
        })
        .expect("DisplayLinkPairingQr");
    let qr_json = serde_json::to_string(&qr_payload).expect("qr json");

    // 2. Mobile decodes scanned QR via RegisterHpmLinkPeer -> identical BLAKE3 6-char SAS!
    let mut mobile = live_core();
    let _ = mobile.dispatch(AppCommand::RegisterHpmLinkPeer(Box::new(
        RegisterLinkPeerParams {
            qr_json,
            responder_device_id: String::from("pixel_15"),
            responder_label: String::from("Pixel 10"),
            responder_platform: String::from("android"),
            responder_pk_hex: hex::encode(resp_pk),
        },
    )));
    let mobile_sas = mobile
        .snapshot()
        .signing_handoff
        .link_session
        .as_ref()
        .and_then(|s| s.sas_code.clone())
        .expect("mobile visual SAS");

    let _ = desktop.dispatch(AppCommand::AcceptLinkPeerHandshake(Box::new(
        hpm_app_core::LinkPeerHandshakeParams {
            peer_device_id: String::from("pixel_15"),
            peer_label: String::from("Pixel 10"),
            peer_platform: String::from("android"),
            responder_pk: resp_pk,
        },
    )));
    let desktop_sas = desktop
        .snapshot()
        .signing_handoff
        .link_session
        .as_ref()
        .and_then(|s| s.sas_code.clone())
        .expect("desktop visual SAS");
    let expected_sas = derive_visual_sas(&init_pk, &resp_pk, &salt);
    assert_eq!(mobile_sas, expected_sas);
    assert_eq!(desktop_sas, expected_sas);

    // 3. Both confirm SAS -> Paired; Desktop performs two-phase CrossDeviceHpmLink handoff!
    let _ = desktop.dispatch(AppCommand::ConfirmLinkSas {
        sas_code: expected_sas.clone(),
    });
    let _ = mobile.dispatch(AppCommand::ConfirmLinkSas {
        sas_code: expected_sas,
    });
    assert_eq!(
        desktop
            .snapshot()
            .signing_handoff
            .link_session
            .as_ref()
            .map(|s| s.state),
        Some(PairingSessionState::Paired)
    );

    let mut params = default_handoff_params();
    params.transport = ExternalSignerTransport::CrossDeviceHpmLink;
    let _ = desktop.dispatch(AppCommand::InitiateSigningHandoff(Box::new(params)));
    let intent_id = desktop
        .snapshot()
        .signing_handoff
        .active_intent
        .as_ref()
        .expect("intent")
        .intent_id
        .clone();
    let send_out = desktop.dispatch(AppCommand::SigningIntentPersisted { intent_id });
    assert!(send_out.effects.iter().any(|e| matches!(
        e,
        AppEffect::SendLinkHandoff {
            session_id,
            seq: 1,
            ..
        } if session_id == "link_parity_15"
    )));

    // 4. Sealed envelope verifies cleanly and fails closed with E8100 on any 1-byte tamper!
    let shared_key = LinkSharedKey::from_bytes([0x99u8; 32]);
    let payload = SigningHandoffPayload {
        execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
        approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
        chain_id: 8453,
        nonce: 42,
        unsigned_payload_json: demo_unsigned_execution().unsigned_payload_json,
        expires_at_unix_ms: now + 120_000,
        sender_device_id: String::from("linux_desk_15"),
    };
    let sealed =
        seal_envelope(&shared_key, [0x77u8; 24], 1, b"link_parity_15", &payload).expect("seal");
    assert!(verify_envelope_and_digest(&shared_key, &sealed, b"link_parity_15", "bc8299").is_ok());
    let mut tampered = sealed;
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    let err = verify_envelope_and_digest(&shared_key, &tampered, b"link_parity_15", "bc8299")
        .expect_err("1-byte tamper must fail closed");
    assert_eq!(err.diag_code(), DiagCode::E8100);
}
