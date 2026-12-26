#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

pub mod engine;
pub mod fixtures;
pub mod format;
pub mod intel;
pub mod link;
pub mod model;
pub mod notify;
pub mod saga;
pub mod serde_int128;
pub mod signing_journal;
pub mod test_hooks;
pub mod watch;

pub use engine::{
    AppCommand, AppCore, AppEffect, DirtySlices, DispatchOutput, HistoryPointInput,
    HistoryQueryResultPayload, InitiateHandoffParams, LinkPeerHandshakeParams, LiveFleetRowInput,
    LiveSnapshotPayload, MultisigProgressParams, RegisterLinkPeerParams, SimulationResultPayload,
};
pub use format::{
    AmountFormatSpec, DE_CH_GROUP_SEP, DEFAULT_MICROBAR_MIN_SLIVER_BPS, EN_US_GROUP_SEP,
    FormattedAmount, REDACTED_MASK, SignDisplay, StrataMicrobar, TruncateMode, UNICODE_MINUS,
    abbreviate_hex_id, align_tabular_right, canonical_approval_digest_tail,
    format_amount_display_i128, format_amount_i128, format_bps, format_grouped_u128,
    format_health_factor_bps, format_ttl_clock, is_valid_canonical_b256_hex, is_valid_evm_address,
    log_exit_gap_position_bps, redact_if_needed, short_approval_digest_tail,
};
pub use intel::{
    HclAnalysis, HclCompletionItem, HclDiagSeverity, HclDiagnostic, HclFlowSummary, HclIntelCache,
    HclSymbolOutline, analyze_hcl_offline, block_keyword_completions,
};
pub use link::{
    HPM_LINK_MDNS_SERVICE, HPM_LINK_PROTOCOL, LinkError, LinkSharedKey, PairingQrPayload,
    PairingSession, PairingSessionState, PairingStartParams, SigningHandoffPayload,
    VerifiedHandoffEnvelope, derive_visual_sas, open_envelope, seal_envelope,
    verify_approval_digest_match, verify_envelope_and_digest,
};
pub use model::{
    BaseCurrency, BlockPinView, ChainFeedHealthView, ConfirmationGate, ConnectivityState,
    ContrastMode, CustodyMode, CvdMode, DemoScenario, DynamicTypeSize, EXPIRED_SIGN_LABEL,
    ExportAuthInput, ExportAuthorization, ExternalSignerTransport, FleetRowView, FleetSlice,
    FleetSortBy, FrictionBreakdownView, GuardCheckView, HazardItem, HistoryPointView,
    HistoryQueryStatus, HistorySlice, JointValuationView, LatencyClass, Locale,
    MAX_GATE_PIN_AGE_SECS, OnboardingStage, OperatingMode, PairedDeviceView, PanelVisibility,
    PolicyPauseState, PolicyStatusView, PrivacyMode, RailBundleView, RailEdgeView, RailMapSlice,
    RailNodeView, ReviewOrigin, ReviewSlice, Route, SAFFRON_TTL_WARNING_MS,
    SAFFRON_TTL_WARNING_SECS, SagaSlice, ScoreSlice, SentinelAlert, SentinelAlertView,
    SentinelSeverity, SentinelSlice, ShellSlice, SignGateInput, SignGateState, SigningHandoffSlice,
    SimulationCertificateMeta, SimulationStatus, SliceRevisions, StatusTone, StrataNodeView,
    StrataSlice, ThemeMode, TtlBand, VerdictKind, ViewModelSnapshot, WhoMustAct, derive_verdict,
    evaluate_export_authorization, evaluate_sign_gate,
};
pub use notify::{
    ACK_SYNC_TARGET_MS, AUTO_QUIET_DISMISS_THRESHOLD, AUTO_QUIET_DISMISS_WINDOW_MS,
    AUTO_QUIET_INCIDENTS_24H_THRESHOLD, AckState, AlertHandlingMode, AlertLevel,
    AntiNagPolicyConfig, AutoQuietSuggestion, CORRELATION_COALESCE_WINDOW_MS,
    CRITICAL_UNHANDLED_REALERT_SECS, CriticalShieldOptIn, DWELL_MIN_READINGS, DWELL_MIN_SPAN_MS,
    DWELL_MIN_SPAN_SECS, DWELL_SKIP_TTL_SECS, ExitProgressState, FocusPolicy,
    HEARTBEAT_FIRST_SILENCE_SECS, HEARTBEAT_REPEAT_SILENCE_SECS, HealthHysteresisTracker,
    HealthReading, HeartbeatSilenceStage, HeartbeatStatus, HysteresisOutcome, HysteresisState,
    IncidentAlertInput, IncidentDecision, IncidentDriverKind, IncidentKey, LossImminence,
    MAX_ACTIVE_PER_DAY, MAX_ACTIVE_PER_HOUR, MAX_CRITICAL_PER_INCIDENT, MAX_PUSH_ENVELOPE_BYTES,
    MAX_TIER2_ACTIVE_PER_HOUR, MAX_TIME_SENSITIVE_PER_DAY, MAX_TIME_SENSITIVE_PER_HOUR,
    NOT_BEING_WATCHED_LABEL, NotificationCandidate, NotificationDecision, NotificationRateLimiter,
    NotificationTier, NotifyError, OpenIncident, OvernightHandledEvent, OvernightSummary,
    PipelineHeartbeat, PushTopicKind, QUIET_HOURS_END_MINUTE, QUIET_HOURS_START_MINUTE,
    QuietHoursState, REARM_HOLD_SECS, REARM_MIN_BUFFER_BPS, RECOVERY_REMOVE_AFTER_SECS,
    ROLLING_DAY_MS, ROLLING_HOUR_MS, SNOOZE_ACTIVE_DEFAULT_SECS,
    SNOOZE_TIME_SENSITIVE_DEFAULT_SECS, SnoozeRejection, TIME_SENSITIVE_INCIDENT_COOLDOWN_MS,
    TimeSensitiveBreakFocus, WATCH_REPEAT_BACKOFF_SECS, ZeroPiiPushEnvelope,
    compute_rearm_threshold_bps, contains_currency_amount, contains_evm_address,
    critical_unhandled_realert_schedule, default_snooze_secs, evaluate_pipeline_heartbeat,
    format_incident_headline, is_within_quiet_hours_minute, validate_zero_pii_envelope,
    validate_zero_pii_json, watch_repeat_backoff_secs, watch_repeat_schedule,
};
pub use saga::{
    ACTIVITY_KIT_SELF_PARK_SECS, BridgeSagaRecord, BridgeSagaState, LiveActivityHorizon,
    MULTI_DAY_HORIZON_SECS, OP_STACK_CHALLENGE_WINDOW_SECS, OpStackTransitionError,
    OpStackWithdrawalPhase, SagaError, Wave1Approval, Wave1ApprovalEligibility, Wave1ResimReceipt,
    classify_live_activity_horizon, summarize_usdc_saga_balances,
};
#[cfg(feature = "local-journal")]
pub use signing_journal::SigningIntentJournal;
pub use signing_journal::{
    AccountNonceObservation, B256, CoSignerBrief, JournalError, NonceObservation,
    ObservedOnChainTx, ReconciliationOutcome, SafeExecutionLog, SignerSignatureChip,
    SigningIntentRecord, SigningIntentStatus, VerifiedUnsignedExecution, WalletFeedback,
    WalletVerificationView, apply_reconciliation_outcome, reconcile_nonce_observation,
};
pub use test_hooks::{
    ALL_TEST_ENV_VARS, CANONICAL_A11Y_SURFACES, DEFAULT_FROZEN_CLOCK_MS, MotionMode,
    TestHarnessConfig, build_a11y_id, is_valid_a11y_id, parse_unit_interval_to_bps,
};
pub use watch::{
    CapabilityOperation, DEFAULT_PAUSE_DURATION_SECS, MAX_PAUSE_TTL_SECS, MIN_PAUSE_TTL_SECS,
    PauseCapabilityKey, PauseCapabilityScope, PolicyPauseCapability, PolicyPauseVerifier,
    WATCH_MAX_ALERTS, WATCH_MAX_SAGAS, WATCH_MAX_SUMMARY_CHARS, WATCH_SNAPSHOT_MAX_BYTES,
    WATCH_SNAPSHOT_SCHEMA_VERSION, WatchActionIntent, WatchAlertSummary, WatchError,
    WatchSagaSummary, WatchSnapshotV1, is_single_position_id, project_watch_snapshot,
};
