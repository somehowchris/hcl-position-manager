#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

pub mod antibait;
pub mod dispatcher;
pub mod engine;
pub mod error;
pub mod hot_exit;
pub mod onnx_client;
pub mod optimizer;
pub mod policy;
pub mod prefilter;
pub mod simulator;

pub use antibait::{
    AntiGriefingLedger, AtomicL1Requirement, BuiltPreconditionGuard, CoinbaseBaitProbeStatus,
    FrontrunPreservation, GRIEFING_BUDGET_WINDOW_SECS, GriefingCostCharge, HysteresisDirection,
    MIN_CREDIBLE_TX_GAS_USED, StandaloneCredibilityInput, assemble_precondition_bundle,
    build_trigger_precondition_call, hysteresis_allows_reentry, precondition_check_count,
    select_l1_bundle_conditioning, select_unwind_pct_bps, tier_safety_multiplier_bps,
    verify_standalone_credibility,
};
pub use dispatcher::{
    AtomicExitCommitParams, AtomicExitCommitResult, DEFAULT_GUARDIAN_DISPATCH_TIMEOUT,
    DEFAULT_GUARDIAN_INTENT_TTL_SECS, DispatchFailureDisposition, DispatchSeqReservation,
    GuardianDispatchTransport, GuardianDispatcherConfig, GuardianIntentDispatcher,
    ReplacementUuidCommitMode, SentinelStateStore, Tier0IntentSink, Tier0UnsignedWebhookPayload,
    TriggerIntentBuildParams, derive_replacement_uuid,
};
pub use engine::{
    CandidateEvalContext, CandidateEvalOutcome, ChainEventOutcome, FinishedHeightToken,
    IndexerEventOutcome, SentinelEngine,
};
pub use error::{OnnxTierLabel, SentinelError, SentinelWarning};
pub use hot_exit::{HotExitCache, HotExitCacheKey, HotExitCallStep, HotExitPlan, NativeArgBounds};
pub use onnx_client::{
    DEFAULT_ONNX_HEALTH_TIMEOUT, DEFAULT_ONNX_MAX_CONCURRENT_REQUESTS, DEFAULT_ONNX_MAX_FPR_BPS,
    DEFAULT_ONNX_POOL_CAPACITY, DEFAULT_TIER_A_TIMEOUT, DEFAULT_TIER_B_TIMEOUT,
    OnnxBatchCallOutcome, OnnxCallOutcome, OnnxChainQualification, OnnxClientConfig,
    OnnxInferenceBackend, OnnxPolicyEffect, OnnxRolloutStage, OnnxSidecarClient,
    PINNED_TIER_A_MODEL_SHA256, PINNED_TIER_B_MODEL_SHA256, PinnedOnnxModelManifest,
    TierACodeCache, TierAFeatureInput, TierAFlags, TierBEconomicSignals, TierBFeatureInput,
    apply_onnx_verdict_policy, calldata_entropy_and_nonzero_bps, encode_tier_a_request,
    encode_tier_a_request_cached, encode_tier_b_request, integer_log2_q8_u64, integer_log2_q8_u256,
    integer_shannon_entropy_bps, load_pinned_model_manifest, pack_selector_i32,
    parse_pinned_model_manifest, resolve_effective_onnx_mode, scan_evm_opcodes_18,
};
pub use optimizer::{
    BidTierSpec, ChainFeeBreakdownWei, ChainFeeEnvironment, ExitOptimizationInput,
    ExitOptimizationOutcome, InclusionPlan, InclusionRail, NativePriceQuote,
    estimate_chain_fees_wei, optimize_protection_exit,
};
pub use policy::{
    ActionLadderConfig, AdminMutationFlags, AntiGriefingConfig, AntiGriefingFlags,
    ExitRecipientTarget, LendingHealthRule, LpRangeCliffRule, MAX_HYSTERESIS_MARGIN_BPS,
    MIN_ONNX_SHADOW_BLOCKS, MIN_ONNX_SHADOW_DAYS, MandateConstraintView, OnnxAssistConfig,
    OnnxAssistMode, OracleShockRule, PoolReserveDrainRule, PriceDepegRule, ProtectEconomics,
    ProtectPolicySpec, ProtectScope, ProtectTriggers, ProxyOrAdminMutationRule, TriggerClass,
    VaultShareDropRule, parse_protect_policies_hcl, validate_policy_against_mandate,
    validate_policy_thresholds,
};
pub use prefilter::{
    BLOOM_NUM_BLOCKS, BLOOM_TOTAL_WORDS, BLOOM_WORDS_PER_BLOCK, BlockedBloomFilter,
    CandidateTxSummary, DEFAULT_CRITICAL_SELECTORS, DirectHitReason, PrefilterDecision,
    WRAPPER_PROMOTION_MAX_AGE_BLOCKS, WRAPPER_PROMOTION_MIN_GAS_LIMIT, WatchlistRegistry,
    WrapperEscalationReason,
};
pub use simulator::{
    AdminMutationKind, AdminMutationObservation, CounterfactualSimConfig, CounterfactualSimResult,
    CounterfactualSimSession, CounterfactualTxInput, DEFAULT_SENTINEL_MAX_CALL_FRAMES,
    DEFAULT_SIM_QUEUE_CAPACITY, EIP1967_ADMIN_SLOT, EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT, FiredTrigger, LendingHealthObservation, LpRangeObservation,
    MAX_ORACLE_FEED_DECIMALS, OracleShockObservation, OverlayStateIdentity,
    OwnedCounterfactualSimSession, PoolReserveObservation, PositionProbeBatchItem,
    PositionStateProbe, PositionTriggerEval, PriceDepegObservation, ProbeReadFailure,
    ProbeReadFailureKind, SELECTOR_CHAINLINK_LATEST_ROUND_DATA, SELECTOR_ERC20_APPROVE,
    SELECTOR_ERC20_BALANCE_OF, SELECTOR_ERC4626_CONVERT_TO_ASSETS, SELECTOR_PROXY_ADMIN,
    SELECTOR_PROXY_BEACON, SELECTOR_PROXY_IMPLEMENTATION, SELECTOR_SET_APPROVAL_FOR_ALL,
    SentinelWatchSnapshot, SharedCounterfactualBatch, SharedOverlayReader, SimCandidate,
    SimCandidateQueue, SimPriority, StructuralDiffSignals, StructuralSignalFlags,
    TriggerObservations, VaultShareRateObservation, evaluate_risk_signal, evaluate_triggers,
    extract_structural_diff_signals, probe_coinbase_and_gasprice_bait, simulate_counterfactual_tx,
    simulate_frontrun_preserving,
};
