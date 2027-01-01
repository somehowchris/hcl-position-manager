//! End-to-end Phase-7 `ExEx` #1 [`SentinelEngine`] (`SPEC-14`, `ADR-030`).
//!
//! Orchestrates normalized chain feeds, `ExEx` #2 IPC events, Stage-1 prefiltering, Stage-2
//! counterfactual `evm2` simulation, two-tier raw-bytes ONNX assistance (`INV-SENT-07`), 4-layer
//! anti-bait defense, `HotExitCache`, zero-float `hpm-kernel::protection_math` cost optimization,
//! and zero-custody guardian dispatch.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256};
use hashbrown::{HashMap, HashSet};
use hpm_domain::{BlockRef, CanonicalWriter, Chain};
use hpm_exex_core::{
    BundleConditioningMode, CanonicalBlockFrame, CanonicalStateReader, ChainFeedEvent,
    ExExCheckpoint, ExExCoreError, GuardianConfirmationTier, GuardianCustodyTier,
    GuardianIntentStatus, IndexerIpcEvent, OnnxVerdict, OverlayPin, PreconfApplyOutcome,
    PreconfSubblock, ProtectionIntentAck, ProtectionIntentCancel, ProtectionTriggerIntent,
    SentinelWatchlistSync, StateOverlayStack, WatchlistAck,
};
use hpm_kernel::{BPS_DENOMINATOR, ConfirmationTier, SuppressReason};
use hpm_pool_state::B256Bytes;
use hpm_rpc::SnapshotHeader;
use hpm_sim::{
    ChainSimulator, CoWStateDelta, OfflineWitnessDb, OfflineWitnessSnapshot, SimStateRead,
    WitnessMissPolicy,
};
use smallvec::SmallVec;

use crate::antibait::{
    AntiGriefingLedger, AtomicL1Requirement, FrontrunPreservation, GriefingCostCharge,
    StandaloneCredibilityInput, build_trigger_precondition_call, select_l1_bundle_conditioning,
    select_unwind_pct_bps,
};
use crate::dispatcher::{
    AtomicExitCommitParams, DEFAULT_GUARDIAN_INTENT_TTL_SECS, DispatchFailureDisposition,
    GuardianDispatchTransport, ReplacementUuidCommitMode, SentinelStateStore, Tier0IntentSink,
    Tier0UnsignedWebhookPayload, TriggerIntentBuildParams,
};
use crate::error::{SentinelError, SentinelWarning};
use crate::hot_exit::{HotExitCache, HotExitCacheKey, HotExitPlan};
use crate::onnx_client::{
    OnnxCallOutcome, OnnxChainQualification, OnnxInferenceBackend, OnnxRolloutStage,
    TierACodeCache, TierAFeatureInput, TierAFlags, TierBEconomicSignals, TierBFeatureInput,
    apply_onnx_verdict_policy, encode_tier_a_request_cached, encode_tier_b_request,
    resolve_effective_onnx_mode,
};
use crate::optimizer::{
    BidTierSpec, ChainFeeEnvironment, ExitOptimizationInput, ExitOptimizationOutcome,
    InclusionPlan, NativePriceQuote, optimize_protection_exit,
};
use crate::policy::{AntiGriefingFlags, OnnxAssistConfig, OnnxAssistMode, ProtectPolicySpec};
use crate::prefilter::{
    CandidateTxSummary, DirectHitReason, PrefilterDecision, WRAPPER_PROMOTION_MIN_GAS_LIMIT,
    WatchlistRegistry, WrapperEscalationReason,
};
use crate::simulator::{
    CounterfactualSimConfig, CounterfactualSimResult, CounterfactualTxInput, CowDeltaDigestAcc,
    FiredTrigger, MultiPositionTxCache, OverlayStateIdentity, PositionStateProbe, PreProbeCache,
    SharedMempoolOverlay, SharedOverlayReader, SimCandidate, SimCandidateQueue, SimPriority,
    clear_warm_tls_session_for_engine, evaluate_risk_signal, simulate_counterfactual_tx_warm_tls,
};

static NEXT_SENTINEL_ENGINE_ID: AtomicU64 = AtomicU64::new(1);

/// Canonical BLAKE3 domain separator for `ProtectionTriggerIntent::trigger_evidence_blake3`.
const TRIGGER_EVIDENCE_DIGEST_DOMAIN: &str = "hpm.dev/v2.1/sentinel-trigger-evidence";

/// Explicit pruning-barrier advancement token emitted strictly AFTER durable `redb`
/// (`Durability::Immediate`) checkpoint commit (`SPEC-14 §2.4 & §5.2`).
///
/// Never emitted on `ChainFeedEvent::CanonicalReverted`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FinishedHeightToken {
    /// Network chain.
    pub chain: Chain,
    /// Highest durably checkpointed canonical block height safe to forward to Reth's
    /// `ExExEvent::FinishedHeight`.
    pub block_number: u64,
    /// Canonical block hash at [`Self::block_number`].
    pub block_hash: B256,
}

/// Outcome of processing a single [`ChainFeedEvent`] inside [`SentinelEngine::on_chain_event`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed five-variant normalized ChainFeedEvent processing outcome"
)]
#[derive(Clone, Debug)]
pub enum ChainEventOutcome {
    /// Canonical chain committed one or more blocks and durably persisted `ExExCheckpoint`.
    CanonicalCommitted {
        /// Newly active Layer-0 `OverlayPin`.
        pin: OverlayPin,
        /// Pruning-barrier token safe to forward to Reth's `ExExEvent::FinishedHeight`.
        finished_height: FinishedHeightToken,
    },
    /// Canonical chain reorged: hot exit cache cleared, orphaned Layer-4 charges rolled back,
    /// pending intents cancelled, and automated dispatch suspended until `SnapshotPublished` sync.
    CanonicalReorged {
        /// Newly active post-reorg Layer-0 `OverlayPin` (incremented `reorg_epoch`).
        pin: OverlayPin,
        /// Pruning-barrier token for the replacement canonical tip (when replacement blocks exist).
        finished_height: Option<FinishedHeightToken>,
        /// Number of orphaned Layer-4 griefing charges rolled back.
        rolled_back_charges: usize,
        /// Authenticated cancel frames emitted for orphaned block hashes.
        cancelled_intents: Vec<ProtectionIntentCancel>,
        /// Guardian acknowledgments received for dispatched cancels (empty in Tier-0 mode).
        cancel_acks: Vec<ProtectionIntentAck>,
    },
    /// Canonical chain reverted without replacement: pruning barrier MUST NOT advance!
    CanonicalReverted {
        /// Reverted Layer-0 `OverlayPin` (incremented `reorg_epoch`).
        pin: OverlayPin,
        /// Number of orphaned Layer-4 griefing charges rolled back.
        rolled_back_charges: usize,
        /// Authenticated cancel frames emitted for orphaned block hashes.
        cancelled_intents: Vec<ProtectionIntentCancel>,
        /// Guardian acknowledgments received for dispatched cancels.
        cancel_acks: Vec<ProtectionIntentAck>,
    },
    /// Preconfirmation subblock delta processed (`Applied` or `W9152` discontinuity).
    PreconfProcessed {
        /// Underlying `StateOverlayStack` apply result.
        outcome: PreconfApplyOutcome,
        /// Optional `W9152` discontinuity warning.
        warning: Option<SentinelWarning>,
    },
    /// Pending mempool transaction passed through Stage-1 microsecond prefilter.
    PendingMempoolScreened {
        /// Candidate transaction hash.
        tx_hash: B256,
        /// Stage-1 prefilter decision (`Skip`, `AdmitDirect`, or `ProbeOnnxTierA`).
        decision: PrefilterDecision,
        /// Optional `W9154` simulation queue backpressure warning if shed.
        warning: Option<SentinelWarning>,
    },
}

/// Outcome of processing a single [`IndexerIpcEvent`] from `ExEx` #2 inside
/// [`SentinelEngine::on_indexer_event`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed six-variant ExEx #2 IndexerIpcEvent handling outcome"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IndexerEventOutcome {
    /// `SnapshotPublished` processed; indicates whether post-reorg dispatch suspension was lifted.
    SnapshotSynced {
        /// `true` iff `OverlayPin.matches_snapshot_header(&header)` verified exact alignment.
        pin_matched: bool,
        /// `true` iff automated dispatch is now active (no longer suspended for reorg resync).
        dispatch_active: bool,
    },
    /// `BlockDelta` applied incrementally to `HotExitCache`.
    BlockDeltaApplied {
        /// Number of cached hot exit plans invalidated by `touched_pool_ids`.
        invalidated_plans: usize,
    },
    /// `WatchlistAck` reconciled with active `WatchlistRegistry` revision.
    WatchlistAcknowledged {
        /// Acknowledged watchlist revision.
        revision: u64,
        /// `true` iff `acked_revision >= active_revision`.
        fully_synced: bool,
    },
    /// `EntityReorged` forced dispatch suspension and `HotExitCache` flush.
    ReorgSuspended {
        /// Common-ancestor block height reported by `ExEx` #2.
        reverted_to_block: u64,
    },
    /// High-priority `lane_id = 0` `ProtocolRiskSignal` evaluated immediately.
    RiskSignalEvaluated {
        /// Deterministic fired trigger if the signal matched active policy rules & watchlist.
        fired_trigger: Option<Box<FiredTrigger>>,
    },
    /// Non-blocking informational discovery notification acknowledged.
    DiscoveryAcknowledged,
}

/// Complete context supplied when running [`SentinelEngine::evaluate_candidate_tx`] end-to-end.
#[derive(Clone, Debug)]
pub struct CandidateEvalContext<'a> {
    /// Monitored position identifier.
    pub position_key: B256,
    /// Position holder custody address (`recipient == holder` or mandate-listed).
    pub holder: Address,
    /// Confirmation confidence tier (`Tier0`, `Tier1`, or `Tier2`).
    pub confirmation_tier: ConfirmationTier,
    /// Current Unix wall-clock timestamp in seconds.
    pub now_unix_secs: u64,
    /// Stage-1 prefilter summary for the candidate transaction.
    pub tx_summary: CandidateTxSummary<'a>,
    /// Raw calldata bytes (used for Tier-A ONNX encoding when `ProbeOnnxTierA` fires).
    pub raw_calldata: &'a [u8],
    /// Target runtime bytecode or `CREATE` initcode (used for Tier-A ONNX encoding).
    pub target_code: &'a [u8],
    /// Candidate transaction input executed counterfactually in Stage-2 `evm2`.
    pub tx_input: CounterfactualTxInput,
    /// Active `hpm-sim` chain simulator pinned to `overlay.pin()`.
    pub chain_sim: ChainSimulator,
    /// Position state probes evaluated pre- and post-tx in Stage-2 `evm2`.
    pub probes: &'a [PositionStateProbe],
    /// Chain-specific execution, L1 DA, and operator fee environment.
    pub fee_env: &'a ChainFeeEnvironment,
    /// Exact rational native-gas-token price quote in `base_currency` units.
    pub native_price: NativePriceQuote,
    /// Conservative forgone yield over `forgone_yield_horizon_secs` in `base_currency`.
    pub forgone_yield_base: U256,
    /// Estimated future re-entry gas limit.
    pub reentry_gas_limit: u64,
    /// Deterministic baseline threat materialization probability (`0..=10_000`).
    pub base_p_material_bps: u16,
    /// Candidate priority-fee bid tiers evaluated by `hpm-kernel::protection_math`.
    pub bid_tiers: &'a [BidTierSpec],
    /// Ethereum L1 frontrun-preservation proof status (`simulate_frontrun_preserving`).
    pub frontrun_preservation: FrontrunPreservation,
    /// Optional 5-point Layer-1 standalone anti-bait credibility evidence.
    pub standalone_credibility: Option<StandaloneCredibilityInput>,
    /// Optional custom `HpmPostConditionGuardV2` address (`None` uses canonical CREATE2 address).
    pub guard_v2_address: Option<Address>,
}

/// Complete end-to-end outcome returned by [`SentinelEngine::evaluate_candidate_tx`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed seven-outcome end-to-end Sentinel candidate evaluation ontology"
)]
#[derive(Clone, Debug)]
pub enum CandidateEvalOutcome {
    /// Automated dispatch is currently paused waiting for `SnapshotPublished` post-reorg sync.
    SuspendedForReorgResync,
    /// Skipped in `< 50 µs` by Stage-1 Bloom / `RoaringBitmap` prefilter.
    SkippedByPrefilter,
    /// Skipped after Tier-A ONNX pre-triage scored below `tier_a_escalate_bps`.
    SkippedByTierA {
        /// Validated Tier-A verdict.
        verdict: OnnxVerdict,
    },
    /// Stage-2 counterfactual `evm2` completed cleanly without firing any of the 7 triggers.
    NoTriggerFired {
        /// Counterfactual simulation outcome and telemetry.
        sim_result: Box<CounterfactualSimResult>,
        /// Any operational warnings collected (e.g., `W9151` ONNX degradation).
        warnings: Vec<SentinelWarning>,
    },
    /// Deterministic triggers fired, but `(I1)/(I2)/(I3)` or high ONNX uncertainty suppressed
    /// automated dispatch to `AlertOnly`.
    SuppressedAlertOnly {
        /// Counterfactual simulation outcome and fired triggers.
        sim_result: Box<CounterfactualSimResult>,
        /// Exact suppression cause.
        reason: SuppressReason,
        /// Optional validated Tier-B verdict.
        tier_b_verdict: Option<OnnxVerdict>,
        /// Operational warnings collected (`W9150`, `W9151`, `W9155`).
        warnings: Vec<SentinelWarning>,
    },
    /// Zero-custody default `Tier0UnsignedWebhook` payload emitted (no signing key touched).
    DispatchedTier0Webhook {
        /// Emitted unsigned JSON-serializable Tier-0 payload.
        payload: Box<Tier0UnsignedWebhookPayload>,
        /// Selected multi-chain inclusion plan.
        inclusion_plan: Box<InclusionPlan>,
        /// Operational warnings collected.
        warnings: Vec<SentinelWarning>,
    },
    /// Authenticated HMAC-SHA256 zero-custody `ProtectionTriggerIntent` dispatched over UDS to
    /// the isolated `hpm-exec` guardian daemon.
    DispatchedGuardianIntent {
        /// Signed `ProtectionTriggerIntent` transmitted on `GUARDIAN_LANE_TRIGGER_INTENT`.
        intent: Box<ProtectionTriggerIntent>,
        /// Guardian daemon acknowledgment returned on `GUARDIAN_LANE_INTENT_ACK`.
        ack: Box<ProtectionIntentAck>,
        /// Selected multi-chain inclusion plan.
        inclusion_plan: Box<InclusionPlan>,
        /// Operational warnings collected.
        warnings: Vec<SentinelWarning>,
    },
}

enum Stage1GateOutcome {
    ProceedToStage2,
    EarlyReturn(CandidateEvalOutcome),
}

struct TierBEvalOutcome {
    effective_p_material_bps: u16,
    verdict: Option<OnnxVerdict>,
    forced_alert_only: bool,
}

struct PreparedExitMeta {
    exit_plan_digest: B256,
    expected_gas_units: u64,
    unwind_pct_bps: u16,
    bundle_conditioning: BundleConditioningMode,
    opt_outcome: ExitOptimizationOutcome,
}

const MAX_MEMPOOL_ACCOUNT_META_CACHE_ENTRIES: usize = 4_096;
const MAX_MEMPOOL_CODE_META_CACHE_ENTRIES: usize = 4_096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreconfLayerState {
    Absent,
    Active,
}

impl PreconfLayerState {
    const fn from_overlay(overlay: &StateOverlayStack) -> Self {
        if overlay.preconf.is_some() {
            Self::Active
        } else {
            Self::Absent
        }
    }
}

/// Bounded per-pin cache of `(code_len, is_eip7702)` for Stage-1 pending mempool screening.
///
/// - `accounts` is strictly scoped to `(pin, preconf_state)`, cleared on every canonical commit,
///   reorg, revert, and preconf overlay transition, and bypassed whenever `overlay.mempool` is
///   active.
/// - `codes` is keyed by immutable content-addressed `code_hash` (`keccak256(runtime_bytecode)`).
#[derive(Debug)]
struct MempoolAccountMetaCache {
    pin: OverlayPin,
    preconf_state: PreconfLayerState,
    accounts: HashMap<Address, (usize, bool)>,
    codes: HashMap<B256, (usize, bool)>,
}

impl MempoolAccountMetaCache {
    fn new(pin: OverlayPin, preconf_state: PreconfLayerState) -> Self {
        Self {
            pin,
            preconf_state,
            accounts: HashMap::new(),
            codes: HashMap::new(),
        }
    }

    fn clear_accounts(&mut self, pin: OverlayPin, preconf_state: PreconfLayerState) {
        self.pin = pin;
        self.preconf_state = preconf_state;
        self.accounts.clear();
    }

    fn sync_overlay(&mut self, overlay: &StateOverlayStack) {
        let pin = overlay.pin();
        let preconf_state = PreconfLayerState::from_overlay(overlay);
        if self.pin != pin || self.preconf_state != preconf_state {
            self.clear_accounts(pin, preconf_state);
        }
    }
}

/// Phase-7 `ExEx` #1 Live Sentinel Engine (`SPEC-14`, `ADR-030`, zero `dyn`, zero `unsafe`,
/// zero custody).
#[derive(Debug)]
pub struct SentinelEngine {
    engine_id: u64,
    chain: Chain,
    overlay: StateOverlayStack,
    warm_canonical_arc: Arc<CanonicalStateReader>,
    // The private reader may omit the ordered transaction digest until the first
    // observer of this revision. Only publish via `published_overlay_reader`.
    warm_overlay_reader: Arc<SharedOverlayReader>,
    published_mempool_reader: OnceLock<Arc<SharedOverlayReader>>,
    overlay_swap_sentinel: Arc<SharedOverlayReader>,
    mempool_digest_acc: Option<CowDeltaDigestAcc>,
    state_store: SentinelStateStore,
    policy: ProtectPolicySpec,
    policy_id: B256,
    watchlist: WatchlistRegistry,
    sim_queue: SimCandidateQueue,
    hot_exit_cache: HotExitCache,
    anti_griefing: AntiGriefingLedger,
    onnx_backend: OnnxInferenceBackend,
    onnx_rollout_stage: OnnxRolloutStage,
    onnx_qualification: Option<OnnxChainQualification>,
    guardian_transport: GuardianDispatchTransport,
    tier0_sink: Tier0IntentSink,
    pinned_codehashes: HashSet<B256>,
    watch_snapshot: Option<(u64, usize, Arc<crate::simulator::SentinelWatchSnapshot>)>,
    fresh_contracts: HashSet<Address>,
    proxy_addresses: HashSet<Address>,
    sim_config: CounterfactualSimConfig,
    pre_probe_cache: PreProbeCache,
    multi_pos_tx_cache: MultiPositionTxCache,
    tier_a_code_cache: TierACodeCache,
    mempool_account_meta_cache: MempoolAccountMetaCache,
    suspended_until_snapshot_sync: bool,
    last_finished_height: u64,
    wal_generation: u64,
    last_snapshot_file: String,
    warnings: Vec<SentinelWarning>,
}

impl Drop for SentinelEngine {
    fn drop(&mut self) {
        clear_warm_tls_session_for_engine(self.engine_id);
    }
}

impl SentinelEngine {
    /// Constructs a new [`SentinelEngine`], rehydrating persisted Layer-4 anti-griefing charges
    /// and checkpoint metadata from `state_store`.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) if loading persisted charges or
    /// checkpoint metadata fails.
    pub fn new(
        overlay: StateOverlayStack,
        state_store: SentinelStateStore,
        policy: ProtectPolicySpec,
        watchlist: WatchlistRegistry,
        onnx_backend: OnnxInferenceBackend,
        guardian_transport: GuardianDispatchTransport,
    ) -> Result<Self, SentinelError> {
        let pin = overlay.pin();
        let chain = pin.chain;
        let policy_id = policy.policy_id();
        let persisted_charges = state_store.load_griefing_charges()?;
        let anti_griefing = AntiGriefingLedger::from_charges(persisted_charges);
        let prev_ckpt = state_store.load_checkpoint(chain.chain_id().0)?;
        let (last_finished_height, wal_generation, last_snapshot_file) = match prev_ckpt {
            Some(c) => (c.finished_height, c.wal_generation, c.rkyv_snapshot_file),
            None => (pin.canonical_block_number, 0, String::new()),
        };

        let hot_exit_cache = HotExitCache::new(
            chain,
            pin.canonical_block_number,
            pin.canonical_block_hash,
            wal_generation,
        );

        let warm_canonical_arc = Arc::new(overlay.canonical.share());
        let preconf_state = PreconfLayerState::from_overlay(&overlay);
        let warm_overlay_reader = Arc::new(SharedOverlayReader::from_overlay_stack(
            &overlay,
            Arc::clone(&warm_canonical_arc),
        ));
        let overlay_swap_sentinel = Arc::new(SharedOverlayReader::canonical_only(
            pin,
            Arc::clone(&warm_canonical_arc),
        ));
        let mempool_digest_acc = overlay.mempool.as_ref().map(CowDeltaDigestAcc::from_delta);
        let engine_id = NEXT_SENTINEL_ENGINE_ID.fetch_add(1, Ordering::Relaxed);

        Ok(Self {
            engine_id,
            chain,
            overlay,
            warm_canonical_arc,
            warm_overlay_reader,
            published_mempool_reader: OnceLock::new(),
            overlay_swap_sentinel,
            mempool_digest_acc,
            state_store,
            policy,
            policy_id,
            watchlist,
            sim_queue: SimCandidateQueue::default(),
            hot_exit_cache,
            anti_griefing,
            onnx_backend,
            onnx_rollout_stage: OnnxRolloutStage::Shadow,
            onnx_qualification: None,
            guardian_transport,
            tier0_sink: Tier0IntentSink::new(),
            pinned_codehashes: HashSet::new(),
            watch_snapshot: None,
            fresh_contracts: HashSet::new(),
            proxy_addresses: HashSet::new(),
            sim_config: CounterfactualSimConfig::default(),
            pre_probe_cache: PreProbeCache::default(),
            multi_pos_tx_cache: MultiPositionTxCache::default(),
            tier_a_code_cache: TierACodeCache::new(),
            mempool_account_meta_cache: MempoolAccountMetaCache::new(pin, preconf_state),
            suspended_until_snapshot_sync: false,
            last_finished_height,
            wal_generation,
            last_snapshot_file,
            warnings: Vec::new(),
        })
    }

    /// Returns the active [`OverlayPin`] of the 3-layer `StateOverlayStack`.
    #[must_use]
    pub const fn overlay_pin(&self) -> OverlayPin {
        self.overlay.pin()
    }

    /// Returns the full immutable 3-layer [`OverlayStateIdentity`] (`L0` canonical + `L1` preconf
    /// + `L2` mempool) of the active overlay stack.
    #[must_use]
    pub fn overlay_identity(&self) -> OverlayStateIdentity {
        self.published_overlay_reader().identity()
    }

    fn published_overlay_reader(&self) -> &Arc<SharedOverlayReader> {
        let hashes = self.overlay.pending_tx_hashes();
        let reader = &self.warm_overlay_reader;
        if hashes.is_empty() || reader.identity().mempool_txs_digest.is_some() {
            return reader;
        }
        // The hash count is part of the prefix. Scan once for a revision that
        // reaches a worker or simulation, skipping superseded revisions entirely.
        self.published_mempool_reader
            .get_or_init(|| Arc::new(reader.share_with_pending_hashes(hashes)))
    }

    /// Returns a shared `Arc<SharedOverlayReader>` reflecting the full active 3-layer overlay
    /// (`L2 -> L1 -> L0`), enabling off-reactor worker threads to run
    /// [`crate::simulator::OwnedCounterfactualSimSession::new_with_overlay`] across canonical
    /// (`L0`), Flashblocks (`L1`, `preconf = Some`), and mempool (`L2`, `mempool = Some`) states.
    #[must_use]
    pub fn shared_overlay_reader(&self) -> Arc<SharedOverlayReader> {
        Arc::clone(self.published_overlay_reader())
    }

    /// Returns a shared `Arc<CanonicalStateReader>` for the active canonical pin when no L1/L2
    /// subblock or mempool overlay is layered on top, enabling off-reactor worker threads to run
    /// [`crate::simulator::OwnedCounterfactualSimSession::new`] without borrowing `self`.
    ///
    /// For full L0/L1/L2 support including Flashblocks (`preconf = Some`) and mempool
    /// (`mempool = Some`), prefer [`Self::shared_overlay_reader`].
    #[must_use]
    pub fn shared_canonical_reader(&self) -> Option<Arc<CanonicalStateReader>> {
        if self.overlay.preconf.is_none() && self.overlay.mempool.is_none() {
            Some(Arc::clone(&self.warm_canonical_arc))
        } else {
            None
        }
    }

    /// Merges a pre-computed Layer-2 pending mempool [`CoWStateDelta`] onto the active overlay
    /// stack and invalidates the shared reader and warm simulation caches. The first reader,
    /// identity query or simulation for this revision computes the ordered digest in
    /// `O(pending transactions)`. Superseded revisions skip that work.
    pub fn apply_pending_mempool_delta(&mut self, tx_hash: B256, delta: CoWStateDelta) {
        // 1. Update additive L2 content digest accumulator against pre-merge state in `O(|delta|)`.
        match (
            self.overlay.mempool.as_ref(),
            self.mempool_digest_acc.as_mut(),
        ) {
            (Some(existing), Some(acc)) => acc.apply_incoming(existing, &delta),
            (Some(existing), None) => {
                let mut acc = CowDeltaDigestAcc::from_delta(existing);
                acc.apply_incoming(existing, &delta);
                self.mempool_digest_acc = Some(acc);
            }
            (None, _) => {
                self.mempool_digest_acc = Some(CowDeltaDigestAcc::from_delta(&delta));
            }
        }

        // 2. Reuse L1 `preconf` in `O(1)` and advance L2 mempool storage in `O(|delta|)` BEFORE
        //    moving `delta` into `self.overlay`. Temporarily swap the private sentinel into
        //    `self.warm_overlay_reader` with zero allocation so `Arc::try_unwrap` succeeds
        //    whenever no external worker holds an older snapshot.
        let prev_reader = core::mem::replace(
            &mut self.warm_overlay_reader,
            Arc::clone(&self.overlay_swap_sentinel),
        );
        // Release our publication before testing unique ownership of shared layers.
        drop(self.published_mempool_reader.take());
        let prev_identity = prev_reader.identity();
        let (preconf_arc, mempool_step) =
            SharedOverlayReader::advance_mempool_layer(prev_reader, &delta);

        // 3. Move `delta` into `self.overlay` (`O(|delta|)` `merge_owned`).
        self.overlay.apply_pending_delta(tx_hash, delta);

        // 4. Stage the new reader. Its ordered transaction digest is filled on first use.
        let mempool_digest = self
            .overlay
            .mempool
            .as_ref()
            .zip(self.mempool_digest_acc)
            .map(|(merged, acc)| acc.finalize(merged));
        let next_mempool = mempool_step.finish(self.overlay.mempool.as_ref());
        let identity = OverlayStateIdentity {
            pin: self.overlay.pin(),
            preconf_payload_id: self.overlay.active_preconf_payload_id(),
            preconf_digest: prev_identity.preconf_digest,
            mempool_txs_digest: None,
            mempool_digest,
        };
        self.warm_overlay_reader = Arc::new(SharedOverlayReader::from_parts(
            &identity,
            Arc::clone(&self.warm_canonical_arc),
            preconf_arc,
            next_mempool,
        ));
        self.clear_overlay_dependent_caches();
    }

    /// Evicts Layer-2 speculative pending mempool overlay state and atomically refreshes the
    /// shared overlay reader and warm simulation caches in `O(1)` (reusing unchanged Layer-1
    /// `preconf` via `Arc::clone`).
    pub fn evict_pending_mempool(&mut self) {
        self.overlay.evict_pending_mempool();
        self.mempool_digest_acc = None;
        let prev_identity = self.warm_overlay_reader.identity();
        let preconf_arc = self.warm_overlay_reader.clone_preconf_arc();
        let identity = OverlayStateIdentity {
            pin: self.overlay.pin(),
            preconf_payload_id: self.overlay.active_preconf_payload_id(),
            preconf_digest: prev_identity.preconf_digest,
            mempool_txs_digest: None,
            mempool_digest: None,
        };
        self.warm_overlay_reader = Arc::new(SharedOverlayReader::from_parts(
            &identity,
            Arc::clone(&self.warm_canonical_arc),
            preconf_arc,
            SharedMempoolOverlay::Empty,
        ));
        self.clear_overlay_dependent_caches();
    }

    /// Clears Layer-1 preconfirmation overlay state, evicts any dependent Layer-2 pending mempool
    /// overlay state derived atop that preconfirmation, and atomically refreshes the shared
    /// overlay reader and warm simulation caches in `O(1)`.
    pub fn clear_preconf_overlay(&mut self) {
        self.overlay.clear_preconf();
        self.overlay.evict_pending_mempool();
        self.mempool_digest_acc = None;
        self.warm_overlay_reader = Arc::new(SharedOverlayReader::canonical_only(
            self.overlay.pin(),
            Arc::clone(&self.warm_canonical_arc),
        ));
        self.clear_overlay_dependent_caches();
    }

    fn refresh_canonical_and_overlay_state(&mut self) {
        self.warm_canonical_arc = Arc::new(self.overlay.canonical.share());
        self.overlay_swap_sentinel = Arc::new(SharedOverlayReader::canonical_only(
            self.overlay.pin(),
            Arc::clone(&self.warm_canonical_arc),
        ));
        self.refresh_overlay_state();
    }

    fn refresh_overlay_state(&mut self) {
        self.warm_overlay_reader = Arc::new(SharedOverlayReader::from_overlay_stack(
            &self.overlay,
            Arc::clone(&self.warm_canonical_arc),
        ));
        self.mempool_digest_acc = self
            .overlay
            .mempool
            .as_ref()
            .map(CowDeltaDigestAcc::from_delta);
        self.clear_overlay_dependent_caches();
    }

    fn clear_overlay_dependent_caches(&mut self) {
        drop(self.published_mempool_reader.take());
        self.pre_probe_cache.clear();
        self.multi_pos_tx_cache.clear();
        self.mempool_account_meta_cache.clear_accounts(
            self.overlay.pin(),
            PreconfLayerState::from_overlay(&self.overlay),
        );
    }

    /// Returns a cheaply shared `Arc<SentinelWatchSnapshot>` capturing active manifest-pinned
    /// codehashes and watched addresses, rebuilt only when watchlist revision or pinned codehash
    /// count changes.
    #[must_use]
    pub fn watch_snapshot(&mut self) -> Arc<crate::simulator::SentinelWatchSnapshot> {
        let rev = self.watchlist.revision();
        let pinned_len = self.pinned_codehashes.len();
        if let Some((cached_rev, cached_len, snap)) = self.watch_snapshot.as_ref()
            && *cached_rev == rev
            && *cached_len == pinned_len
        {
            return Arc::clone(snap);
        }
        let snap = Arc::new(crate::simulator::SentinelWatchSnapshot::from_iters(
            self.pinned_codehashes.iter().copied(),
            self.watchlist.all_watched_addresses().iter().copied(),
        ));
        self.watch_snapshot = Some((rev, pinned_len, Arc::clone(&snap)));
        snap
    }

    /// Returns the active set of manifest-pinned runtime codehashes.
    #[must_use]
    pub const fn pinned_codehashes(&self) -> &HashSet<B256> {
        &self.pinned_codehashes
    }

    /// Returns the active Stage-2 counterfactual simulation resource configuration.
    #[must_use]
    pub const fn sim_config(&self) -> CounterfactualSimConfig {
        self.sim_config
    }

    /// Returns a reference to the active [`ProtectPolicySpec`].
    #[must_use]
    pub const fn policy(&self) -> &ProtectPolicySpec {
        &self.policy
    }

    /// Returns the canonical BLAKE3 policy digest (`policy_id`).
    #[must_use]
    pub const fn policy_id(&self) -> B256 {
        self.policy_id
    }

    /// Returns `true` iff automated dispatch is currently suspended awaiting post-reorg snapshot sync.
    #[must_use]
    pub const fn is_suspended_for_reorg_sync(&self) -> bool {
        self.suspended_until_snapshot_sync
    }

    /// Returns a mutable reference to [`HotExitCache`] for background route population/refresh.
    #[must_use]
    pub const fn hot_exit_cache_mut(&mut self) -> &mut HotExitCache {
        &mut self.hot_exit_cache
    }

    /// Returns a reference to [`HotExitCache`].
    #[must_use]
    pub const fn hot_exit_cache(&self) -> &HotExitCache {
        &self.hot_exit_cache
    }

    /// Registers a manifest-pinned runtime codehash used by Stage-2 & Tier-B unpinned-delegatecall detection.
    pub fn register_pinned_codehash(&mut self, codehash: B256) {
        self.pinned_codehashes.insert(codehash);
        self.watch_snapshot = None;
    }

    /// Marks an address as a monitored proxy contract for Tier-B frame metadata.
    pub fn register_proxy_address(&mut self, proxy: Address) {
        self.proxy_addresses.insert(proxy);
    }

    /// Configures the manifest-declared ONNX rollout stage (defaults to [`OnnxRolloutStage::Shadow`]).
    pub const fn set_onnx_rollout_stage(&mut self, stage: OnnxRolloutStage) {
        self.onnx_rollout_stage = stage;
    }

    /// Registers an explicit per-chain ONNX shadow qualification record unlocking promotion out of
    /// `"shadow"` rollout mode when chain, pinned model digests, shadow soak, and FPR bounds match.
    pub const fn set_onnx_chain_qualification(&mut self, qualification: OnnxChainQualification) {
        self.onnx_qualification = Some(qualification);
    }

    /// Clears any active per-chain ONNX qualification record (reverts to manifest rollout gating).
    pub const fn clear_onnx_chain_qualification(&mut self) {
        self.onnx_qualification = None;
    }

    /// Returns the effective [`OnnxAssistMode`] after enforcing manifest rollout stage, pinned
    /// model digests, and per-chain shadow qualification (`SPEC-14 §4.3`).
    #[must_use]
    pub fn effective_onnx_mode(&self) -> OnnxAssistMode {
        let (expected_a, expected_b) = match &self.onnx_backend {
            OnnxInferenceBackend::Disabled => (None, None),
            OnnxInferenceBackend::UdsSidecar(client) => (
                client.config().expected_tier_a_sha256,
                client.config().expected_tier_b_sha256,
            ),
        };
        resolve_effective_onnx_mode(
            self.policy.onnx_assist.mode,
            self.onnx_rollout_stage,
            self.onnx_qualification.as_ref(),
            self.chain,
            expected_a,
            expected_b,
        )
    }

    /// Non-destructively peeks durable, unacknowledged L1 builder `replacementUuid`s still
    /// persisted for `orphaned_block_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on storage failure.
    pub fn pending_reorg_cancellation_uuids(
        &self,
        orphaned_block_hash: B256,
    ) -> Result<Vec<[u8; 16]>, SentinelError> {
        self.state_store
            .peek_pending_replacement_uuids(orphaned_block_hash)
    }

    /// Retries dispatching durable, unacknowledged L1 builder reorg cancellations for
    /// `orphaned_blocks`. Pending UUIDs are deleted from `SentinelStateStore` ONLY after the
    /// guardian returns [`GuardianIntentStatus::Cancelled`].
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::GuardianIpcAuthFailed`] (`E9130`) if the guardian rejects or fails
    /// to acknowledge cancellation (leaving UUIDs durably persisted for subsequent retry), or
    /// transport / storage errors.
    pub async fn retry_pending_reorg_cancellations(
        &self,
        orphaned_blocks: &[BlockRef],
        now_unix_secs: u64,
    ) -> Result<(Vec<ProtectionIntentCancel>, Vec<ProtectionIntentAck>), SentinelError> {
        let reorg_epoch = self.overlay.pin().reorg_epoch;
        self.emit_reorg_cancellations(orphaned_blocks, reorg_epoch, now_unix_secs)
            .await
    }

    /// Marks an address as a recently deployed / fresh contract (`age <= 50_000` blocks).
    pub fn register_fresh_contract(&mut self, addr: Address) {
        self.fresh_contracts.insert(addr);
    }

    /// Returns a reference to the [`WatchlistRegistry`].
    #[must_use]
    pub const fn watchlist(&self) -> &WatchlistRegistry {
        &self.watchlist
    }

    /// Builds a [`SentinelWatchlistSync`] frame ready for transmission to `ExEx` #2 on
    /// `INDEXER_LANE_WATCHLIST_SYNC` (`lane_id = 2`).
    #[must_use]
    pub fn build_watchlist_sync(&self) -> SentinelWatchlistSync {
        self.watchlist.to_watchlist_sync()
    }

    /// Checks whether the active watchlist revision lags behind `ExEx` #2 acknowledgment (`W9153`).
    #[must_use]
    pub const fn check_watchlist_sync_warning(&self) -> Option<SentinelWarning> {
        self.watchlist.check_sync_warning()
    }

    /// Returns a reference to the Stage-2 bounded priority simulation queue.
    #[must_use]
    pub const fn sim_queue(&self) -> &SimCandidateQueue {
        &self.sim_queue
    }

    /// Pops the next highest-priority candidate from the Stage-2 simulation queue.
    #[must_use]
    pub fn pop_next_sim_candidate(&mut self) -> Option<SimCandidate> {
        self.sim_queue.dequeue()
    }

    /// Returns all buffered zero-custody Tier-0 unsigned webhook payloads.
    #[must_use]
    pub const fn tier0_sink(&self) -> &Tier0IntentSink {
        &self.tier0_sink
    }

    /// Drains accumulated non-blocking operational warnings (`W9150..=W9155`).
    pub fn drain_warnings(&mut self) -> Vec<SentinelWarning> {
        core::mem::take(&mut self.warnings)
    }

    /// Convenience helper inserting a pre-computed [`HotExitPlan`] into the engine's [`HotExitCache`].
    ///
    /// # Errors
    ///
    /// Propagates `E7100` or `E9110` validation failures from [`HotExitCache::upsert_plan`].
    pub fn upsert_hot_exit_plan(&mut self, plan: HotExitPlan) -> Result<B256, SentinelError> {
        self.hot_exit_cache.upsert_plan(plan)
    }

    /// Processes a normalized [`ChainFeedEvent`] (`CanonicalCommitted`, `CanonicalReorged`,
    /// `CanonicalReverted`, `PreconfDelta`, or `PendingMempoolTx`) (`SPEC-14 §2.2 & §2.4`).
    ///
    /// Guarantees:
    /// - Commits `ExExCheckpoint` with `Durability::Immediate` BEFORE returning
    ///   [`FinishedHeightToken`].
    /// - On `CanonicalReorged` / `CanonicalReverted`: suspends dispatch until matching
    ///   `SnapshotPublished`, clears `HotExitCache`, rolls back orphaned Layer-4 griefing charges,
    ///   and emits authenticated `ProtectionIntentCancel` notices.
    /// - NEVER advances `FinishedHeight` on `CanonicalReverted`.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::Core`], [`SentinelError::WalOrCheckpoint`], or
    /// [`SentinelError::GuardianIpcAuthFailed`].
    pub async fn on_chain_event(
        &mut self,
        event: ChainFeedEvent,
        next_canonical: Option<CanonicalStateReader>,
        preconf_sim: Option<&ChainSimulator>,
        now_unix_secs: u64,
    ) -> Result<ChainEventOutcome, SentinelError> {
        if event.chain() != self.chain {
            return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                "ChainFeedEvent chain {} != engine chain {}",
                event.chain(),
                self.chain
            )));
        }

        match event {
            ChainFeedEvent::CanonicalCommitted { blocks, .. } => {
                self.handle_canonical_committed(&blocks, next_canonical)
            }
            ChainFeedEvent::CanonicalReorged {
                reverted_blocks,
                committed_blocks,
                ..
            } => {
                self.handle_canonical_reorged(
                    &reverted_blocks,
                    &committed_blocks,
                    next_canonical,
                    now_unix_secs,
                )
                .await
            }
            ChainFeedEvent::CanonicalReverted {
                reverted_blocks,
                reverted_to,
                ..
            } => {
                self.handle_canonical_reverted(
                    &reverted_blocks,
                    reverted_to,
                    next_canonical,
                    now_unix_secs,
                )
                .await
            }
            ChainFeedEvent::PreconfDelta {
                chain,
                parent_block_hash,
                payload_id,
                preconf_index,
                timestamp_ms,
                txs_raw_rlp,
            } => self.handle_preconf_delta(
                chain,
                PreconfSubblock {
                    parent_block_hash,
                    payload_id,
                    preconf_index,
                    timestamp_ms,
                    txs_raw_rlp: &txs_raw_rlp,
                },
                preconf_sim,
            ),
            ChainFeedEvent::PendingMempoolTx {
                tx_hash,
                raw_eip2718,
                seen_at_unix_ms,
                from,
                to,
                gas_limit,
                ..
            } => Ok(self.handle_pending_mempool_tx(
                tx_hash,
                raw_eip2718,
                seen_at_unix_ms,
                from,
                to,
                gas_limit,
            )),
        }
    }

    fn handle_canonical_committed(
        &mut self,
        blocks: &[CanonicalBlockFrame],
        next_canonical: Option<CanonicalStateReader>,
    ) -> Result<ChainEventOutcome, SentinelError> {
        if blocks.is_empty() {
            let pin = self.overlay.pin();
            return Ok(ChainEventOutcome::CanonicalCommitted {
                pin,
                finished_height: FinishedHeightToken {
                    chain: self.chain,
                    block_number: pin.canonical_block_number,
                    block_hash: pin.canonical_block_hash,
                },
            });
        }
        let reader = next_canonical.ok_or_else(|| {
            SentinelError::WalOrCheckpoint(
                "CanonicalCommitted requires CanonicalStateReader for the new tip".to_owned(),
            )
        })?;

        // D2-01: Pre-validate strict contiguous continuity N+1..=N+k atomically before mutating overlay!
        let mut expected_block = self.overlay.pin().canonical_block_number;
        let mut expected_parent = self.overlay.pin().canonical_block_hash;
        for blk in blocks {
            let next_expected = expected_block.saturating_add(1);
            if blk.header.chain != self.chain
                || blk.header.number != next_expected
                || blk.header.parent_hash != expected_parent
            {
                return Err(SentinelError::Core(
                    ExExCoreError::OverlayPinContinuityMismatch {
                        chain: self.chain,
                        expected_block: next_expected,
                        observed_block: blk.header.number,
                        expected_parent,
                        observed_parent: blk.header.parent_hash,
                    },
                ));
            }
            expected_block = blk.header.number;
            expected_parent = blk.header.hash;
        }

        // Commit each contiguous block N+1..=N+k in order, attaching `reader` to tip N+k.
        let last_idx = blocks.len().saturating_sub(1);
        let mut pin = self.overlay.pin();
        let mut tip_reader = Some(reader);
        for (idx, blk) in blocks.iter().enumerate() {
            let blk_reader = if idx == last_idx {
                tip_reader.take().ok_or_else(|| {
                    SentinelError::WalOrCheckpoint(
                        "missing tip CanonicalStateReader during multi-block commit".to_owned(),
                    )
                })?
            } else {
                intermediate_block_state_reader(blk)
            };
            pin = self.overlay.commit_canonical_block(blk, blk_reader)?;
        }

        self.refresh_canonical_and_overlay_state();
        self.sim_queue.clear();
        self.last_finished_height = pin.canonical_block_number;
        self.persist_checkpoint(pin)?;

        Ok(ChainEventOutcome::CanonicalCommitted {
            pin,
            finished_height: FinishedHeightToken {
                chain: self.chain,
                block_number: pin.canonical_block_number,
                block_hash: pin.canonical_block_hash,
            },
        })
    }

    async fn handle_canonical_reorged(
        &mut self,
        reverted_blocks: &[BlockRef],
        committed_blocks: &[CanonicalBlockFrame],
        next_canonical: Option<CanonicalStateReader>,
        now_unix_secs: u64,
    ) -> Result<ChainEventOutcome, SentinelError> {
        let reader = next_canonical.ok_or_else(|| {
            SentinelError::WalOrCheckpoint(
                "CanonicalReorged requires CanonicalStateReader for the replacement tip".to_owned(),
            )
        })?;
        let reverted_to_num = reverted_blocks
            .iter()
            .map(|b| b.number)
            .min()
            .map_or(0, |n| n.saturating_sub(1));

        self.suspended_until_snapshot_sync = true;
        self.sim_queue.clear();
        let rolled_back_charges = self.rollback_orphaned_charges(reverted_to_num)?;

        let old_pin = self.overlay.pin();
        let (new_ref, base_fee, prevrandao) = if let Some(tip) = committed_blocks.last() {
            (tip.header, tip.base_fee_per_gas, tip.prevrandao)
        } else {
            let fallback_ref = reverted_blocks.first().map_or(
                BlockRef {
                    chain: self.chain,
                    number: reverted_to_num,
                    hash: old_pin.canonical_parent_hash,
                    parent_hash: B256::ZERO,
                    state_root: B256::ZERO,
                    timestamp: now_unix_secs,
                },
                |first| BlockRef {
                    chain: self.chain,
                    number: reverted_to_num,
                    hash: first.parent_hash,
                    parent_hash: B256::ZERO,
                    state_root: B256::ZERO,
                    timestamp: first.timestamp.saturating_sub(1),
                },
            );
            (
                fallback_ref,
                old_pin.effective_base_fee_wei,
                old_pin.prevrandao,
            )
        };

        let pin = self
            .overlay
            .handle_reorg(new_ref, base_fee, prevrandao, reader)?;
        self.refresh_canonical_and_overlay_state();
        self.hot_exit_cache
            .invalidate_all_on_reorg(pin.canonical_block_number, pin.canonical_block_hash);

        let (cancelled_intents, cancel_acks) = self
            .emit_reorg_cancellations(reverted_blocks, pin.reorg_epoch, now_unix_secs)
            .await?;

        let finished_height = if committed_blocks.is_empty() {
            None
        } else {
            self.last_finished_height = pin.canonical_block_number;
            Some(FinishedHeightToken {
                chain: self.chain,
                block_number: pin.canonical_block_number,
                block_hash: pin.canonical_block_hash,
            })
        };
        self.persist_checkpoint(pin)?;

        Ok(ChainEventOutcome::CanonicalReorged {
            pin,
            finished_height,
            rolled_back_charges,
            cancelled_intents,
            cancel_acks,
        })
    }

    async fn handle_canonical_reverted(
        &mut self,
        reverted_blocks: &[BlockRef],
        reverted_to: BlockRef,
        next_canonical: Option<CanonicalStateReader>,
        now_unix_secs: u64,
    ) -> Result<ChainEventOutcome, SentinelError> {
        let reader = next_canonical.ok_or_else(|| {
            SentinelError::WalOrCheckpoint(
                "CanonicalReverted requires CanonicalStateReader for reverted_to block".to_owned(),
            )
        })?;

        self.suspended_until_snapshot_sync = true;
        self.sim_queue.clear();
        let rolled_back_charges = self.rollback_orphaned_charges(reverted_to.number)?;

        let old_pin = self.overlay.pin();
        let pin = self.overlay.handle_reorg(
            reverted_to,
            old_pin.effective_base_fee_wei,
            old_pin.prevrandao,
            reader,
        )?;
        self.refresh_canonical_and_overlay_state();
        self.hot_exit_cache
            .invalidate_all_on_reorg(pin.canonical_block_number, pin.canonical_block_hash);

        let (cancelled_intents, cancel_acks) = self
            .emit_reorg_cancellations(reverted_blocks, pin.reorg_epoch, now_unix_secs)
            .await?;

        // SPEC-14 §2.4: NEVER advance last_finished_height on CanonicalReverted!
        self.persist_checkpoint(pin)?;

        Ok(ChainEventOutcome::CanonicalReverted {
            pin,
            rolled_back_charges,
            cancelled_intents,
            cancel_acks,
        })
    }

    fn handle_preconf_delta(
        &mut self,
        chain: Chain,
        subblock: PreconfSubblock<'_>,
        preconf_sim: Option<&ChainSimulator>,
    ) -> Result<ChainEventOutcome, SentinelError> {
        let sim = preconf_sim.ok_or_else(|| {
            SentinelError::WalOrCheckpoint("PreconfDelta requires active ChainSimulator".to_owned())
        })?;
        let outcome = self.overlay.apply_preconf_subblock(
            sim,
            subblock,
            self.sim_config.memory_limit_bytes,
        )?;
        // When a contiguous non-initial Flashblock carries 0 txs, Layer-1 `preconf` state is
        // unchanged and Layer-2 mempool was evicted: reuse `preconf` `Arc` + digest in `O(1)`.
        if matches!(
            outcome,
            PreconfApplyOutcome::Applied {
                preconf_index,
                tx_count: 0,
                ..
            } if preconf_index > 0
        ) && self.warm_overlay_reader.has_preconf() == self.overlay.preconf.is_some()
        {
            self.mempool_digest_acc = None;
            let prev_identity = self.warm_overlay_reader.identity();
            let preconf_arc = self.warm_overlay_reader.clone_preconf_arc();
            let identity = OverlayStateIdentity {
                pin: self.overlay.pin(),
                preconf_payload_id: self.overlay.active_preconf_payload_id(),
                preconf_digest: prev_identity.preconf_digest,
                mempool_txs_digest: None,
                mempool_digest: None,
            };
            self.warm_overlay_reader = Arc::new(SharedOverlayReader::from_parts(
                &identity,
                Arc::clone(&self.warm_canonical_arc),
                preconf_arc,
                SharedMempoolOverlay::Empty,
            ));
            self.clear_overlay_dependent_caches();
        } else {
            self.refresh_overlay_state();
        }
        let warning = match &outcome {
            PreconfApplyOutcome::Applied { .. } => None,
            PreconfApplyOutcome::Discontinuity { reason, .. } => {
                let w = SentinelWarning::PreconfBaseMismatch {
                    chain,
                    reason: reason.clone(),
                };
                self.warnings.push(w.clone());
                Some(w)
            }
        };
        Ok(ChainEventOutcome::PreconfProcessed { outcome, warning })
    }

    fn inspect_account_overlay_cached(&mut self, addr: Address) -> (usize, bool) {
        // Bypass account-level caching whenever a mempool state overlay is active so pending
        // state mutations are always observed live.
        if self.overlay.mempool.is_some() {
            return inspect_target_account_overlay(&self.overlay, Some(addr));
        }

        self.mempool_account_meta_cache.sync_overlay(&self.overlay);

        if let Some(&cached) = self.mempool_account_meta_cache.accounts.get(&addr) {
            return cached;
        }

        let Ok(account_opt) = self.overlay.basic_account(addr) else {
            return (0, false);
        };
        let meta = if let Some(acc) = account_opt {
            let code_hash = acc.normalized_code_hash();
            if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
                (0, false)
            } else if let Some(&cached_code) = self.mempool_account_meta_cache.codes.get(&code_hash)
            {
                cached_code
            } else {
                let Ok(code) = self.overlay.code_by_hash(code_hash) else {
                    return (0, false);
                };
                let raw = code.original_byte_slice();
                let is_eip7702 = code.is_eip7702()
                    || raw.get(..3).is_some_and(|p| p == EIP7702_DELEGATION_PREFIX);
                let code_meta = (raw.len(), is_eip7702);
                if self.mempool_account_meta_cache.codes.len()
                    >= MAX_MEMPOOL_CODE_META_CACHE_ENTRIES
                {
                    self.mempool_account_meta_cache.codes.clear();
                }
                self.mempool_account_meta_cache
                    .codes
                    .insert(code_hash, code_meta);
                code_meta
            }
        } else {
            (0, false)
        };

        if self.mempool_account_meta_cache.accounts.len() >= MAX_MEMPOOL_ACCOUNT_META_CACHE_ENTRIES
        {
            self.mempool_account_meta_cache.accounts.clear();
        }
        self.mempool_account_meta_cache.accounts.insert(addr, meta);
        meta
    }

    fn screen_unwatched_pending_tx(
        &mut self,
        raw: &[u8],
        from: Address,
        to: Option<Address>,
        gas_limit: u64,
    ) -> PrefilterDecision {
        // Streaming zero-allocation RLP scan for EIP-2930/1559/4844/7702 access lists & EIP-7702
        // authorizations. Legacy (`>= 0xc0`), OP deposit (`0x7e`), and empty/unknown bytes carry
        // neither an access list nor EIP-7702 authorizations, so they skip RLP parsing entirely.
        let mut has_eip7702_authorizations = false;
        if let Some(&first) = raw.first()
            && matches!(first, 0x01..=0x04)
            && let Some(parsed) = scan_typed_rlp_prefilter_slices(first, raw)
        {
            has_eip7702_authorizations = parsed.has_eip7702_authorizations;
            if !parsed.access_list.is_empty()
                && let Some(hit) =
                    match_streaming_access_list(&self.watchlist, parsed.access_list, parsed.input)
            {
                return hit;
            }
        }

        // Step 5: Unknown-Wrapper Bypass Defense (`SPEC-14 §3.2`, `SENT-004`).
        if gas_limit < WRAPPER_PROMOTION_MIN_GAS_LIMIT {
            return PrefilterDecision::Skip;
        }
        let Some(target) = to else {
            return PrefilterDecision::ProbeOnnxTierA {
                reason: WrapperEscalationReason::ContractCreation,
            };
        };
        if has_eip7702_authorizations {
            return PrefilterDecision::ProbeOnnxTierA {
                reason: WrapperEscalationReason::Eip7702DelegatedTarget,
            };
        }
        let (target_code_len, target_eip7702) = self.inspect_account_overlay_cached(target);
        if target_eip7702 || self.inspect_account_overlay_cached(from).1 {
            return PrefilterDecision::ProbeOnnxTierA {
                reason: WrapperEscalationReason::Eip7702DelegatedTarget,
            };
        }
        if target_code_len > 0
            && self.fresh_contracts.contains(&target)
            && !self.watchlist.is_manifest_pinned(target)
        {
            return PrefilterDecision::ProbeOnnxTierA {
                reason: WrapperEscalationReason::FreshUnverifiedWrapper,
            };
        }
        PrefilterDecision::Skip
    }

    fn handle_pending_mempool_tx(
        &mut self,
        tx_hash: B256,
        raw_eip2718: Bytes,
        seen_at_unix_ms: u64,
        from: Address,
        to: Option<Address>,
        gas_limit: u64,
    ) -> ChainEventOutcome {
        // Steps 1 & 2: Direct watched target / sender checks evaluated ONCE before any RLP
        // parsing or overlay lookups. Only extract the calldata slice when `to` or `from` hits.
        let decision = if let Some(target) = to
            && self.watchlist.is_watched_address(target)
        {
            let input = extract_rlp_input_only(raw_eip2718.as_ref());
            let selector_hit = self.watchlist.matched_critical_selector(input);
            let reason = if selector_hit.is_some() {
                DirectHitReason::CriticalSelectorOnWatchedTarget
            } else {
                DirectHitReason::WatchedTargetAddress
            };
            PrefilterDecision::AdmitDirect {
                reason,
                matched_address: Some(target),
                matched_selector: selector_hit,
            }
        } else if self.watchlist.is_watched_address(from) {
            let input = extract_rlp_input_only(raw_eip2718.as_ref());
            PrefilterDecision::AdmitDirect {
                reason: DirectHitReason::WatchedSenderAddress,
                matched_address: Some(from),
                matched_selector: self.watchlist.matched_critical_selector(input),
            }
        } else {
            self.screen_unwatched_pending_tx(raw_eip2718.as_ref(), from, to, gas_limit)
        };

        let warning = match decision {
            PrefilterDecision::Skip => None,
            PrefilterDecision::AdmitDirect { .. } => self.sim_queue.enqueue(SimCandidate {
                tx_hash,
                priority: SimPriority::WatchedContractHit,
                seen_at_unix_ms,
                raw_eip2718,
                sender_override: Some(from),
            }),
            PrefilterDecision::ProbeOnnxTierA { .. } => self.sim_queue.enqueue(SimCandidate {
                tx_hash,
                priority: SimPriority::OnnxTierAEscalated,
                seen_at_unix_ms,
                raw_eip2718,
                sender_override: Some(from),
            }),
        };
        if let Some(ref w) = warning {
            self.warnings.push(w.clone());
        }
        ChainEventOutcome::PendingMempoolScreened {
            tx_hash,
            decision,
            warning,
        }
    }

    fn rollback_orphaned_charges(
        &mut self,
        reverted_to_block: u64,
    ) -> Result<usize, SentinelError> {
        let mem = self
            .anti_griefing
            .rollback_orphaned_blocks(reverted_to_block);
        let db = self
            .state_store
            .rollback_griefing_charges_above(reverted_to_block)?;
        Ok(mem.max(db))
    }

    /// Processes a single [`IndexerIpcEvent`] streamed from `ExEx` #2 (`hpm-exex-indexer`) over
    /// `/run/hpm/exex-indexer.sock` (`SPEC-14 §2.4 & §5.2`).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::Core`] if a snapshot header has an invalid format version or a
    /// block delta fails BLAKE3 integrity verification.
    pub fn on_indexer_event(
        &mut self,
        event: IndexerIpcEvent,
    ) -> Result<IndexerEventOutcome, SentinelError> {
        match event {
            IndexerIpcEvent::SnapshotPublished(header) => {
                header.validate_format_version()?;
                self.hot_exit_cache.on_snapshot_published(&header);
                let pin_matched = self.overlay.pin().matches_snapshot_header(&header);
                if pin_matched {
                    self.suspended_until_snapshot_sync = false;
                }
                self.last_snapshot_file = header.rkyv_snapshot_path;
                Ok(IndexerEventOutcome::SnapshotSynced {
                    pin_matched,
                    dispatch_active: !self.suspended_until_snapshot_sync,
                })
            }
            IndexerIpcEvent::BlockDelta(delta) => {
                if !delta.block_delta_rkyv.is_empty() || !delta.aux_delta_rkyv.is_empty() {
                    delta.verify_payload_blake3()?;
                }
                let invalidated_plans = self.hot_exit_cache.on_block_delta(&delta);
                Ok(IndexerEventOutcome::BlockDeltaApplied { invalidated_plans })
            }
            IndexerIpcEvent::WatchlistAck { chain_id, revision } => {
                let synced = self
                    .watchlist
                    .on_watchlist_ack(WatchlistAck { chain_id, revision });
                Ok(IndexerEventOutcome::WatchlistAcknowledged {
                    revision,
                    fully_synced: synced,
                })
            }
            IndexerIpcEvent::EntityReorged {
                reverted_to_block,
                reverted_to_hash,
                ..
            } => {
                self.suspended_until_snapshot_sync = true;
                self.hot_exit_cache
                    .invalidate_all_on_reorg(reverted_to_block, B256::from(reverted_to_hash.0));
                Ok(IndexerEventOutcome::ReorgSuspended { reverted_to_block })
            }
            IndexerIpcEvent::ProtocolRiskSignal(signal) => {
                let fired_trigger = evaluate_risk_signal(
                    &self.policy.triggers,
                    &signal,
                    self.watchlist.all_watched_addresses(),
                )
                .map(Box::new);
                Ok(IndexerEventOutcome::RiskSignalEvaluated { fired_trigger })
            }
            IndexerIpcEvent::EntityDiscovered(_) => Ok(IndexerEventOutcome::DiscoveryAcknowledged),
        }
    }

    /// Runs Stage-1 Bloom/`RoaringBitmap` prefiltering and optional Tier-A ONNX screening,
    /// returning `Ok(Some(outcome))` if the candidate terminates early (suspended, skipped by
    /// prefilter, or skipped by Tier A) or `Ok(None)` when Stage-2 simulation should proceed.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError`] if Tier-A ONNX screening encounters a fatal configuration error.
    pub async fn screen_candidate_stage1(
        &mut self,
        eval: &CandidateEvalContext<'_>,
    ) -> Result<Option<CandidateEvalOutcome>, SentinelError> {
        if self.suspended_until_snapshot_sync {
            return Ok(Some(CandidateEvalOutcome::SuspendedForReorgResync));
        }
        let mut local_warnings = Vec::new();
        match self
            .run_prefilter_and_tier_a(eval, &mut local_warnings)
            .await?
        {
            Stage1GateOutcome::ProceedToStage2 => Ok(None),
            Stage1GateOutcome::EarlyReturn(early) => Ok(Some(early)),
        }
    }

    /// Executes Tier-B ONNX policy, `HotExitCache`, anti-bait verification, exact integer cost
    /// optimization, and zero-custody dispatch using a precomputed Stage-2
    /// [`CounterfactualSimResult`] (e.g., from an off-reactor
    /// [`crate::simulator::OwnedCounterfactualSimSession`] batch evaluation).
    ///
    /// # Errors
    ///
    /// Returns typed [`SentinelError`] codes on policy, math, WAL, or transport failure.
    pub async fn evaluate_candidate_tx_with_precomputed_sim(
        &mut self,
        eval: &CandidateEvalContext<'_>,
        sim_result: CounterfactualSimResult,
    ) -> Result<CandidateEvalOutcome, SentinelError> {
        if self.suspended_until_snapshot_sync {
            return Ok(CandidateEvalOutcome::SuspendedForReorgResync);
        }
        let mut local_warnings: Vec<SentinelWarning> = Vec::new();
        if let Some(w) = self.watchlist.check_sync_warning() {
            local_warnings.push(w);
        }
        self.finish_candidate_eval_after_stage2(eval, sim_result, local_warnings)
            .await
    }

    /// Executes the complete Stage-1 -> Tier-A -> Stage-2 `evm2` -> Tier-B (`INV-SENT-07`) ->
    /// `HotExitCache` + `GuardV2` -> Anti-Bait -> `hpm-kernel::protection_math` -> Zero-Custody
    /// Dispatch pipeline for a candidate transaction (`SPEC-14 §2–§4`).
    ///
    /// # Errors
    ///
    /// Returns typed [`SentinelError`] codes (`E9110`, `E9111`, `E9112`, `E9120..=E9122`, `E9130`,
    /// `E7100`, `E9001`, or underlying simulation/math errors).
    pub async fn evaluate_candidate_tx(
        &mut self,
        eval: &CandidateEvalContext<'_>,
    ) -> Result<CandidateEvalOutcome, SentinelError> {
        if self.suspended_until_snapshot_sync {
            return Ok(CandidateEvalOutcome::SuspendedForReorgResync);
        }

        let mut local_warnings: Vec<SentinelWarning> = Vec::new();
        if let Some(w) = self.watchlist.check_sync_warning() {
            local_warnings.push(w);
        }

        if let Stage1GateOutcome::EarlyReturn(early) = self
            .run_prefilter_and_tier_a(eval, &mut local_warnings)
            .await?
        {
            return Ok(early);
        }

        let sim_result = simulate_counterfactual_tx_warm_tls(
            self.engine_id,
            &self.shared_overlay_reader(),
            &eval.chain_sim,
            eval.position_key,
            &eval.tx_input,
            eval.probes,
            &self.policy.triggers,
            &self.pinned_codehashes,
            self.watchlist.all_watched_addresses(),
            self.watchlist.revision(),
            self.sim_config,
            &mut self.pre_probe_cache,
            &mut self.multi_pos_tx_cache,
        )?;
        self.finish_candidate_eval_after_stage2(eval, sim_result, local_warnings)
            .await
    }

    async fn finish_candidate_eval_after_stage2(
        &mut self,
        eval: &CandidateEvalContext<'_>,
        sim_result: CounterfactualSimResult,
        mut local_warnings: Vec<SentinelWarning>,
    ) -> Result<CandidateEvalOutcome, SentinelError> {
        if sim_result.fired_triggers.is_empty() {
            return Ok(CandidateEvalOutcome::NoTriggerFired {
                sim_result: Box::new(sim_result),
                warnings: local_warnings,
            });
        }

        let tier_b = self
            .run_tier_b_onnx_policy(eval, &sim_result, &mut local_warnings)
            .await?;
        if tier_b.forced_alert_only {
            return Ok(CandidateEvalOutcome::SuppressedAlertOnly {
                sim_result: Box::new(sim_result),
                reason: SuppressReason::HighOnnxUncertainty,
                tier_b_verdict: tier_b.verdict,
                warnings: local_warnings,
            });
        }

        let prepared =
            self.prepare_hot_exit_and_optimize(eval, &sim_result, tier_b.effective_p_material_bps)?;
        let inclusion_plan = match prepared.opt_outcome {
            ExitOptimizationOutcome::Fire(plan) => plan,
            ExitOptimizationOutcome::SuppressAlertOnly { reason, .. } => {
                return Ok(CandidateEvalOutcome::SuppressedAlertOnly {
                    sim_result: Box::new(sim_result),
                    reason,
                    tier_b_verdict: tier_b.verdict,
                    warnings: local_warnings,
                });
            }
        };

        self.finalize_and_dispatch_exit(
            eval,
            &sim_result,
            prepared.exit_plan_digest,
            prepared.expected_gas_units,
            prepared.unwind_pct_bps,
            prepared.bundle_conditioning,
            inclusion_plan,
            local_warnings,
        )
        .await
    }

    fn build_tier_a_feature_request(
        &mut self,
        eval: &CandidateEvalContext<'_>,
    ) -> Box<hpm_exex_core::TierAInferenceRequest> {
        let tx_feats = extract_tx_features_from_input(&eval.tx_input);
        let (overlay_code, target_eip7702, target_codehash) = if eval.target_code.is_empty() {
            load_target_code_from_overlay(&self.overlay, eval.tx_summary.to)
        } else {
            let (is_7702, codehash) =
                inspect_target_eip7702_and_hash(&self.overlay, eval.tx_summary.to);
            (Vec::new(), is_7702, codehash)
        };
        let (_, from_eip7702) =
            inspect_target_account_overlay(&self.overlay, Some(eval.tx_summary.from));

        let calldata = if !eval.raw_calldata.is_empty() {
            eval.raw_calldata
        } else if !eval.tx_summary.input.is_empty() {
            eval.tx_summary.input
        } else {
            tx_feats.input
        };
        let target_code = if eval.target_code.is_empty() {
            overlay_code.as_slice()
        } else {
            eval.target_code
        };

        let mut flag_bits: u8 = 0;
        if eval.tx_summary.to.is_none() {
            flag_bits |= TierAFlags::IS_CREATE_TX;
        }
        if eval.tx_summary.is_eip7702_delegated
            || target_eip7702
            || from_eip7702
            || tx_feats.has_eip7702_authorizations
        {
            flag_bits |= TierAFlags::IS_EIP7702_DELEGATED;
        }
        if eval
            .tx_summary
            .to
            .is_some_and(|t| self.watchlist.is_manifest_pinned(t))
            || target_codehash.is_some_and(|h| self.pinned_codehashes.contains(&h))
        {
            flag_bits |= TierAFlags::IS_MANIFEST_PINNED_TARGET;
        }

        let priority_fee_ratio_bps = compute_priority_fee_ratio_bps(
            tx_feats.max_priority_fee_per_gas,
            tx_feats.max_fee_per_gas,
        );
        let touches_watched_pool_bitmap = compute_watched_pool_bitmap(
            &self.watchlist,
            eval.tx_summary.to,
            eval.tx_summary.access_list_addresses,
            eval.tx_summary.access_list_slots,
            &tx_feats.access_list_addresses,
            &tx_feats.access_list_slots,
        );

        encode_tier_a_request_cached(
            &TierAFeatureInput {
                calldata,
                target_code,
                tx_value_wei: tx_feats.value_wei,
                gas_limit: eval.tx_summary.gas_limit,
                priority_fee_ratio_bps,
                sender_nonce: tx_feats.nonce,
                target_age_blocks: eval.tx_summary.target_age_blocks,
                flags: TierAFlags::from_bits(flag_bits),
                touches_watched_pool_bitmap,
            },
            &mut self.tier_a_code_cache,
        )
    }

    async fn run_prefilter_and_tier_a(
        &mut self,
        eval: &CandidateEvalContext<'_>,
        local_warnings: &mut Vec<SentinelWarning>,
    ) -> Result<Stage1GateOutcome, SentinelError> {
        match self.watchlist.filter_tx(&eval.tx_summary) {
            PrefilterDecision::Skip => Ok(Stage1GateOutcome::EarlyReturn(
                CandidateEvalOutcome::SkippedByPrefilter,
            )),
            PrefilterDecision::AdmitDirect { .. } => Ok(Stage1GateOutcome::ProceedToStage2),
            PrefilterDecision::ProbeOnnxTierA { .. } => {
                let effective_mode = self.effective_onnx_mode();
                if effective_mode == OnnxAssistMode::Disabled {
                    return Ok(Stage1GateOutcome::EarlyReturn(
                        CandidateEvalOutcome::SkippedByPrefilter,
                    ));
                }
                if !matches!(self.onnx_backend, OnnxInferenceBackend::UdsSidecar(_)) {
                    return Ok(Stage1GateOutcome::EarlyReturn(
                        CandidateEvalOutcome::SkippedByPrefilter,
                    ));
                }
                let tier_a_req = self.build_tier_a_feature_request(eval);
                let OnnxInferenceBackend::UdsSidecar(client) = &self.onnx_backend else {
                    return Ok(Stage1GateOutcome::EarlyReturn(
                        CandidateEvalOutcome::SkippedByPrefilter,
                    ));
                };
                match client.infer_tier_a_encoded(&tier_a_req).await? {
                    OnnxCallOutcome::Degraded(w9151) => {
                        local_warnings.push(w9151);
                        self.warnings.append(local_warnings);
                        Ok(Stage1GateOutcome::EarlyReturn(
                            CandidateEvalOutcome::SkippedByPrefilter,
                        ))
                    }
                    OnnxCallOutcome::Verdict(verdict) => {
                        // D2-11: In Shadow mode, record telemetry ONLY and NEVER let Tier-A score
                        // alter whether a transaction reaches Stage-2 / dispatch!
                        if effective_mode == OnnxAssistMode::Shadow {
                            let malicious_bps = verdict.malicious_prob_bps();
                            if malicious_bps >= self.policy.onnx_assist.tier_a_escalate_bps {
                                let (top_class, top_prob) = verdict.top_class();
                                self.warnings.push(SentinelWarning::ShadowModeAlert {
                                    policy_label: self.policy.label.as_str().to_owned(),
                                    position_key: eval.position_key,
                                    summary: format!(
                                        "ONNX Tier-A shadow verdict class={} prob={}bps malicious={}bps (escalation suppressed)",
                                        top_class.label(),
                                        top_prob,
                                        malicious_bps
                                    ),
                                });
                            }
                            return Ok(Stage1GateOutcome::EarlyReturn(
                                CandidateEvalOutcome::SkippedByPrefilter,
                            ));
                        }
                        if verdict.malicious_prob_bps()
                            < self.policy.onnx_assist.tier_a_escalate_bps
                        {
                            Ok(Stage1GateOutcome::EarlyReturn(
                                CandidateEvalOutcome::SkippedByTierA { verdict },
                            ))
                        } else {
                            Ok(Stage1GateOutcome::ProceedToStage2)
                        }
                    }
                }
            }
        }
    }

    async fn run_tier_b_onnx_policy(
        &self,
        eval: &CandidateEvalContext<'_>,
        sim_result: &CounterfactualSimResult,
        local_warnings: &mut Vec<SentinelWarning>,
    ) -> Result<TierBEvalOutcome, SentinelError> {
        let mut out = TierBEvalOutcome {
            effective_p_material_bps: eval.base_p_material_bps,
            verdict: None,
            forced_alert_only: false,
        };
        let effective_mode = self.effective_onnx_mode();
        if effective_mode == OnnxAssistMode::Disabled {
            return Ok(out);
        }
        let OnnxInferenceBackend::UdsSidecar(client) = &self.onnx_backend else {
            return Ok(out);
        };

        let mut logs_by_addr: HashMap<Address, u32> = HashMap::new();
        for log in &sim_result.outcome.logs {
            let entry = logs_by_addr.entry(log.address).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        let tier_b_req = encode_tier_b_request(&TierBFeatureInput {
            call_frames: &sim_result.outcome.call_frames,
            structural: &sim_result.structural,
            economic: build_tier_b_economic_signals(sim_result),
            watched_addresses: self.watchlist.all_watched_addresses(),
            pinned_codehashes: &self.pinned_codehashes,
            fresh_contracts: &self.fresh_contracts,
            proxy_addresses: &self.proxy_addresses,
            budget_exceeded: false,
            emitted_logs_by_address: &logs_by_addr,
        });

        let effective_cfg = OnnxAssistConfig {
            mode: effective_mode,
            ..self.policy.onnx_assist
        };
        match client.infer_tier_b_encoded(&tier_b_req).await? {
            OnnxCallOutcome::Degraded(w9151) => {
                local_warnings.push(w9151);
            }
            OnnxCallOutcome::Verdict(verdict) => {
                let effect = apply_onnx_verdict_policy(
                    &effective_cfg,
                    &verdict,
                    eval.base_p_material_bps,
                    &self.policy.label,
                    eval.position_key,
                )?;
                if let Some(w) = effect.warning {
                    local_warnings.push(w);
                }
                out.effective_p_material_bps = effect.effective_p_material_bps;
                out.forced_alert_only = effect.forced_alert_only;
                out.verdict = Some(verdict);
            }
        }
        Ok(out)
    }

    const fn requires_guard_v2_precondition(&self) -> bool {
        self.policy
            .anti_griefing
            .flags
            .contains(AntiGriefingFlags::REQUIRE_GUARD_V2_PRECONDITION)
            && matches!(
                self.policy.custody_tier,
                GuardianCustodyTier::Tier1MakinaLeaf
                    | GuardianCustodyTier::Tier2SafePresigned
                    | GuardianCustodyTier::Tier2SafeModule
            )
    }

    fn prepare_hot_exit_and_optimize(
        &mut self,
        eval: &CandidateEvalContext<'_>,
        sim_result: &CounterfactualSimResult,
        effective_p_material_bps: u16,
    ) -> Result<PreparedExitMeta, SentinelError> {
        let delta_loss_bps = compute_loss_bps(sim_result.delta_loss_base, sim_result.v_pre_base);
        let unwind_pct_bps = select_unwind_pct_bps(
            &self.policy.action_ladder,
            eval.confirmation_tier,
            delta_loss_bps,
            &sim_result.fired_triggers,
        );

        let atomic_req = if self
            .policy
            .anti_griefing
            .flags
            .contains(AntiGriefingFlags::REQUIRE_ATOMIC_L1_BUNDLE_COND)
        {
            AtomicL1Requirement::Required
        } else {
            AtomicL1Requirement::Optional
        };
        let bundle_conditioning = select_l1_bundle_conditioning(
            self.chain,
            eval.confirmation_tier,
            &sim_result.fired_triggers,
            eval.frontrun_preservation,
            eval.standalone_credibility.as_ref(),
            atomic_req,
        )?;

        // D2-04 & D2-05: Bind strictly to the authorized unwind fraction (never silently pair a
        // partial `unwind_pct_bps` with a 100% plan digest!) AND verify chain/holder/custody_tier.
        let pin = self.overlay.pin();
        let active_key = HotExitCacheKey::new(eval.position_key, unwind_pct_bps);
        let _ = self.hot_exit_cache.lookup_fresh_verified(
            active_key,
            pin.canonical_block_hash,
            self.chain,
            eval.holder,
            self.policy.custody_tier,
        )?;

        let requires_guard_v2 = self.requires_guard_v2_precondition();
        if requires_guard_v2 {
            let deadline = U256::from(
                eval.now_unix_secs
                    .saturating_add(DEFAULT_GUARDIAN_INTENT_TTL_SECS),
            );
            let built_guard = build_trigger_precondition_call(
                eval.guard_v2_address,
                deadline,
                &sim_result.fired_triggers,
            )?;
            let _ = self
                .hot_exit_cache
                .attach_precondition_call(active_key, built_guard.call)?;
        }

        let plan = self.hot_exit_cache.lookup_fresh_verified(
            active_key,
            pin.canonical_block_hash,
            self.chain,
            eval.holder,
            self.policy.custody_tier,
        )?;
        let exit_plan_digest = plan.plan_digest;
        let expected_gas_units = plan.expected_gas_units;
        let estimated_slippage_base = plan.estimated_slippage_base;
        let representative_tx_rlp = Bytes::clone(&plan.representative_tx_rlp);

        // D2-04(b): Scale optimizer saved-loss benefit proportionally by `unwind_pct_bps / 10_000`.
        let (effective_v_pre, effective_v_post, effective_forgone_yield) =
            scale_partial_exit_amounts(
                sim_result.v_pre_base,
                sim_result.v_post_unprotected_base,
                sim_result.delta_loss_base,
                eval.forgone_yield_base,
                unwind_pct_bps,
            )?;

        let opt_outcome = optimize_protection_exit(&ExitOptimizationInput {
            policy: &self.policy,
            confirmation_tier: eval.confirmation_tier,
            fee_env: eval.fee_env,
            native_price: eval.native_price,
            v_pre_base: effective_v_pre,
            v_post_unprotected_base: effective_v_post,
            c_slippage_base: estimated_slippage_base,
            forgone_yield_base: effective_forgone_yield,
            exit_gas_limit: expected_gas_units,
            reentry_gas_limit: eval.reentry_gas_limit,
            exit_tx_rlp: representative_tx_rlp.as_ref(),
            p_material_bps: effective_p_material_bps,
            l1_bundle_mode: Some(bundle_conditioning),
            bid_tiers: eval.bid_tiers,
        })?;

        Ok(PreparedExitMeta {
            exit_plan_digest,
            expected_gas_units,
            unwind_pct_bps,
            bundle_conditioning,
            opt_outcome,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal finalization stage receiving explicit verified outputs from prior stages"
    )]
    async fn finalize_and_dispatch_exit(
        &mut self,
        eval: &CandidateEvalContext<'_>,
        sim_result: &CounterfactualSimResult,
        exit_plan_digest: B256,
        expected_gas_units: u64,
        unwind_pct_bps: u16,
        bundle_conditioning: BundleConditioningMode,
        inclusion_plan: Box<InclusionPlan>,
        warnings: Vec<SentinelWarning>,
    ) -> Result<CandidateEvalOutcome, SentinelError> {
        let pin = self.overlay.pin();
        self.anti_griefing.check_cooldown(
            eval.position_key,
            eval.now_unix_secs,
            self.policy.anti_griefing.cooldown_secs,
        )?;
        let _ = self.anti_griefing.check_24h_griefing_budget(
            eval.position_key,
            eval.now_unix_secs,
            sim_result.v_pre_base,
            inclusion_plan.c_total_base,
            self.policy.anti_griefing.max_protection_cost_bps_per_24h,
        )?;

        let uuid_mode = if self.chain == Chain::EthereumMainnet {
            ReplacementUuidCommitMode::RecordForEthereum
        } else {
            ReplacementUuidCommitMode::Skip
        };
        let commit_params = AtomicExitCommitParams {
            chain: self.chain,
            position_key: eval.position_key,
            block_number: pin.canonical_block_number,
            block_hash: pin.canonical_block_hash,
            timestamp_secs: eval.now_unix_secs,
            cost_base: inclusion_plan.c_total_base,
            exit_plan_digest,
            uuid_mode,
        };
        // D2-09: Reserve strictly monotonic `intent_seq` durably BEFORE dispatch, deferring
        // cooldown & 24h budget charging until transport delivery outcome is reconciled.
        let reserved = self.state_store.reserve_exit_dispatch_seq(&commit_params)?;
        let charge = GriefingCostCharge {
            position_key: eval.position_key,
            block_number: pin.canonical_block_number,
            timestamp_secs: eval.now_unix_secs,
            cost_base: inclusion_plan.c_total_base,
        };

        let trigger_evidence_blake3 =
            compute_trigger_evidence_digest(sim_result.tx_hash, &sim_result.fired_triggers);
        let c_bribe_max_wei = inclusion_plan
            .max_priority_fee_per_gas_wei
            .saturating_mul(u128::from(expected_gas_units));

        let build_params = TriggerIntentBuildParams {
            intent_seq: reserved.intent_seq,
            overlay_pin: pin,
            policy_id: self.policy_id,
            holder: eval.holder,
            position_key: eval.position_key,
            confirmation_tier: GuardianConfirmationTier::from(eval.confirmation_tier),
            custody_tier: self.policy.custody_tier,
            trigger_evidence_blake3,
            threat_tx_hash: Some(sim_result.tx_hash),
            exit_plan_digest,
            unwind_pct_bps,
            c_bribe_max_wei,
            bundle_conditioning,
            replacement_uuid: reserved.replacement_uuid,
            now_unix_secs: eval.now_unix_secs,
        };

        if self.policy.custody_tier == GuardianCustodyTier::Tier0UnsignedWebhook
            || matches!(
                self.guardian_transport,
                GuardianDispatchTransport::Tier0UnsignedOnly
            )
        {
            self.record_committed_griefing_charge(reserved.intent_seq, charge)?;
            return Ok(self.emit_tier0_webhook_outcome(&build_params, inclusion_plan, warnings));
        }

        self.dispatch_authenticated_uds_exit(
            &build_params,
            pin.canonical_block_hash,
            reserved.intent_seq,
            reserved.replacement_uuid,
            charge,
            inclusion_plan,
            warnings,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal UDS dispatch reconciliation receiving verified reservation and griefing charge"
    )]
    async fn dispatch_authenticated_uds_exit(
        &mut self,
        build_params: &TriggerIntentBuildParams,
        block_hash: B256,
        intent_seq: u64,
        replacement_uuid: Option<[u8; 16]>,
        charge: GriefingCostCharge,
        inclusion_plan: Box<InclusionPlan>,
        warnings: Vec<SentinelWarning>,
    ) -> Result<CandidateEvalOutcome, SentinelError> {
        let dispatch_res = {
            let GuardianDispatchTransport::AuthenticatedUds(dispatcher) = &self.guardian_transport
            else {
                self.record_committed_griefing_charge(intent_seq, charge)?;
                return Ok(self.emit_tier0_webhook_outcome(build_params, inclusion_plan, warnings));
            };
            let intent = match dispatcher.build_signed_trigger_intent(build_params) {
                Ok(i) => i,
                Err(err) => {
                    self.release_unused_replacement_uuid(block_hash, replacement_uuid);
                    return Err(err);
                }
            };
            let res = dispatcher.dispatch_trigger_intent_classified(&intent).await;
            (intent, res)
        };

        let (intent, outcome) = dispatch_res;
        match outcome {
            Ok(ack) => {
                if matches!(
                    ack.status,
                    GuardianIntentStatus::Accepted | GuardianIntentStatus::Submitted
                ) {
                    self.record_committed_griefing_charge(intent_seq, charge)?;
                } else {
                    self.release_unused_replacement_uuid(block_hash, replacement_uuid);
                }
                Ok(CandidateEvalOutcome::DispatchedGuardianIntent {
                    intent: Box::new(intent),
                    ack: Box::new(ack),
                    inclusion_plan,
                    warnings,
                })
            }
            Err(DispatchFailureDisposition::DefinitelyNotDelivered(err)) => {
                self.release_unused_replacement_uuid(block_hash, replacement_uuid);
                Err(err)
            }
            Err(DispatchFailureDisposition::AmbiguousInFlight(err)) => {
                self.record_committed_griefing_charge(intent_seq, charge)?;
                Err(err)
            }
        }
    }

    fn record_committed_griefing_charge(
        &mut self,
        intent_seq: u64,
        charge: GriefingCostCharge,
    ) -> Result<(), SentinelError> {
        self.state_store
            .record_griefing_charge_pruned(intent_seq, charge)?;
        self.anti_griefing.record_charge(charge);
        Ok(())
    }

    fn release_unused_replacement_uuid(
        &self,
        block_hash: B256,
        replacement_uuid: Option<[u8; 16]>,
    ) {
        if let Some(uuid) = replacement_uuid {
            let _ = self
                .state_store
                .ack_pending_replacement_uuids(block_hash, &[uuid]);
        }
    }

    fn emit_tier0_webhook_outcome(
        &mut self,
        build_params: &TriggerIntentBuildParams,
        inclusion_plan: Box<InclusionPlan>,
        warnings: Vec<SentinelWarning>,
    ) -> CandidateEvalOutcome {
        let payload = Tier0UnsignedWebhookPayload::from_params(
            &self.policy.label,
            build_params,
            DEFAULT_GUARDIAN_INTENT_TTL_SECS,
        );
        self.tier0_sink.emit(payload.clone());
        CandidateEvalOutcome::DispatchedTier0Webhook {
            payload: Box::new(payload),
            inclusion_plan,
            warnings,
        }
    }

    async fn emit_reorg_cancellations(
        &self,
        reverted_blocks: &[BlockRef],
        reorg_epoch: u64,
        now_unix_secs: u64,
    ) -> Result<(Vec<ProtectionIntentCancel>, Vec<ProtectionIntentAck>), SentinelError> {
        if reverted_blocks.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        // D2-08: Peek all pending UUIDs durably in ONE read txn FIRST; delete ONLY after guardian
        // returns `GuardianIntentStatus::Cancelled` (or atomically for local Tier-0 webhooks)!
        let hashes: Vec<B256> = reverted_blocks.iter().map(|b| b.hash).collect();
        let pending = self
            .state_store
            .peek_pending_replacement_uuids_batch(&hashes)?;
        if pending.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }

        let chain_id = self.chain.chain_id().0;
        let count = u64::try_from(pending.len()).map_err(|_| {
            SentinelError::WalOrCheckpoint("reorg cancellation count exceeds u64".to_owned())
        })?;
        let mut cancels = Vec::with_capacity(pending.len());
        let mut acks = Vec::new();

        match &self.guardian_transport {
            GuardianDispatchTransport::Tier0UnsignedOnly => {
                let ack_refs: Vec<(B256, &[[u8; 16]])> = pending
                    .iter()
                    .map(|(h, uuids)| (*h, uuids.as_slice()))
                    .collect();
                let (first_seq, _) = self
                    .state_store
                    .reserve_seq_and_ack_pending_uuids_atomic(chain_id, count, &ack_refs)?;
                for (idx, (block_hash, uuids)) in pending.into_iter().enumerate() {
                    let offset = u64::try_from(idx).map_err(|_| {
                        SentinelError::WalOrCheckpoint("reorg cancel index overflow".to_owned())
                    })?;
                    let seq = first_seq.checked_add(offset).ok_or_else(|| {
                        SentinelError::WalOrCheckpoint(
                            "guardian intent_seq overflowed u64::MAX".to_owned(),
                        )
                    })?;
                    cancels.push(ProtectionIntentCancel {
                        intent_seq: seq,
                        chain_id,
                        reorg_epoch,
                        orphaned_block_hash: B256Bytes(block_hash.0),
                        replacement_uuids: uuids,
                        expires_at_unix_secs: now_unix_secs
                            .saturating_add(DEFAULT_GUARDIAN_INTENT_TTL_SECS),
                        ipc_auth_hmac: [0u8; 32],
                    });
                }
            }
            GuardianDispatchTransport::AuthenticatedUds(dispatcher) => {
                // D2-08 two-phase IPC split:
                // Phase 1: Durably reserve `[first_seq .. first_seq + count)` in ONE fsync BEFORE
                // any outbound UDS frame is transmitted (zero UUID deletions yet!).
                let first_seq = self.state_store.reserve_intent_seq_range(chain_id, count)?;
                acks.reserve(pending.len());

                // Phase 2: Dispatch signed cancellations in order. If any block fails or returns
                // a non-Cancelled status, durably ack ONLY the previously-Cancelled prefix so
                // failed and remaining blocks stay persisted in redb for retry!
                for (idx, (block_hash, uuids)) in pending.into_iter().enumerate() {
                    let offset = u64::try_from(idx).map_err(|_| {
                        SentinelError::WalOrCheckpoint("reorg cancel index overflow".to_owned())
                    })?;
                    let seq = first_seq.checked_add(offset).ok_or_else(|| {
                        SentinelError::WalOrCheckpoint(
                            "guardian intent_seq overflowed u64::MAX".to_owned(),
                        )
                    })?;
                    let cancel = match dispatcher.build_signed_cancel_intent(
                        seq,
                        self.chain,
                        reorg_epoch,
                        block_hash,
                        uuids,
                        now_unix_secs,
                    ) {
                        Ok(c) => c,
                        Err(err) => {
                            ack_confirmed_reorg_cancels(&self.state_store, &cancels)?;
                            return Err(err);
                        }
                    };
                    let ack = match dispatcher.dispatch_cancel_intent(&cancel).await {
                        Ok(a) => a,
                        Err(err) => {
                            ack_confirmed_reorg_cancels(&self.state_store, &cancels)?;
                            return Err(err);
                        }
                    };
                    if ack.status != GuardianIntentStatus::Cancelled {
                        ack_confirmed_reorg_cancels(&self.state_store, &cancels)?;
                        return Err(SentinelError::GuardianIpcAuthFailed(format!(
                            "guardian did not acknowledge reorg cancellation for block {block_hash}: status={:?} detail={}",
                            ack.status, ack.detail
                        )));
                    }
                    cancels.push(cancel);
                    acks.push(ack);
                }

                // Phase 3: Batch-ack all guardian-confirmed Cancelled UUIDs in ONE single fsync.
                ack_confirmed_reorg_cancels(&self.state_store, &cancels)?;
            }
        }

        Ok((cancels, acks))
    }

    fn persist_checkpoint(&mut self, pin: OverlayPin) -> Result<(), SentinelError> {
        self.wal_generation = self.wal_generation.saturating_add(1);
        let ckpt = ExExCheckpoint {
            chain_id: pin.chain.chain_id().0,
            block_number: pin.canonical_block_number,
            block_hash: B256Bytes(pin.canonical_block_hash.0),
            parent_hash: B256Bytes(pin.canonical_parent_hash.0),
            state_root: B256Bytes(pin.canonical_state_root.0),
            reorg_epoch: pin.reorg_epoch,
            wal_generation: self.wal_generation,
            finished_height: self.last_finished_height,
            rkyv_snapshot_file: self.last_snapshot_file.clone(),
            watchlist_revision: self.watchlist.acked_revision(),
        };
        self.state_store.save_checkpoint(&ckpt)
    }
}

fn ack_confirmed_reorg_cancels(
    state_store: &SentinelStateStore,
    confirmed: &[ProtectionIntentCancel],
) -> Result<(), SentinelError> {
    if confirmed.is_empty() {
        return Ok(());
    }
    let ack_refs: Vec<(B256, &[[u8; 16]])> = confirmed
        .iter()
        .map(|cancel| {
            (
                B256::from(cancel.orphaned_block_hash.0),
                cancel.replacement_uuids.as_slice(),
            )
        })
        .collect();
    let _ = state_store.ack_pending_replacement_uuids_batch(&ack_refs)?;
    Ok(())
}

fn intermediate_block_state_reader(blk: &CanonicalBlockFrame) -> CanonicalStateReader {
    let header = SnapshotHeader {
        chain: blk.header.chain,
        block_number: blk.header.number,
        block_hash: blk.header.hash,
        parent_hash: blk.header.parent_hash,
        state_root: blk.header.state_root,
        timestamp: blk.header.timestamp,
        base_fee_per_gas: blk.base_fee_per_gas,
        excess_blob_gas: None,
        prevrandao: Some(blk.prevrandao),
    };
    CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
        OfflineWitnessSnapshot::pinned_to(header),
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ))
}

fn scale_u256_bps_floor(amount: U256, bps: u16) -> Result<U256, SentinelError> {
    if amount.is_zero() || bps == 0 {
        return Ok(U256::ZERO);
    }
    hpm_kernel::mul_div_floor_u256(
        amount.into_limbs(),
        U256::from(bps).into_limbs(),
        U256::from(BPS_DENOMINATOR).into_limbs(),
    )
    .map(U256::from_limbs)
    .map_err(|_| {
        SentinelError::ProtectPolicyInvalidThresholdBps(
            "partial unwind floor scaling overflow".to_owned(),
        )
    })
}

fn scale_u256_bps_ceil(amount: U256, bps: u16) -> Result<U256, SentinelError> {
    if amount.is_zero() || bps == 0 {
        return Ok(U256::ZERO);
    }
    hpm_kernel::mul_div_ceil_u256(
        amount.into_limbs(),
        U256::from(bps).into_limbs(),
        U256::from(BPS_DENOMINATOR).into_limbs(),
    )
    .map(U256::from_limbs)
    .map_err(|_| {
        SentinelError::ProtectPolicyInvalidThresholdBps(
            "partial unwind ceil scaling overflow".to_owned(),
        )
    })
}

const MAX_EXTRACTED_ACCESS_LIST_ADDRS: usize = 1_024;
const MAX_EXTRACTED_ACCESS_LIST_SLOTS: usize = 4_096;
const EIP7702_DELEGATION_PREFIX: [u8; 3] = [0xef, 0x01, 0x00];

type SmallAccessListAddrs = SmallVec<[Address; 8]>;
type SmallAccessListSlots = SmallVec<[(Address, B256); 8]>;

#[derive(Default)]
struct ExtractedTxFeatures<'a> {
    input: &'a [u8],
    value_wei: U256,
    nonce: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    access_list_addresses: SmallAccessListAddrs,
    access_list_slots: SmallAccessListSlots,
    has_eip7702_authorizations: bool,
}

#[derive(Clone, Copy)]
struct TypedRlpPrefilterSlices<'a> {
    input: &'a [u8],
    access_list: &'a [u8],
    has_eip7702_authorizations: bool,
}

fn scale_partial_exit_amounts(
    v_pre_base: U256,
    v_post_unprotected_base: U256,
    delta_loss_base: U256,
    forgone_yield_base: U256,
    unwind_pct_bps: u16,
) -> Result<(U256, U256, U256), SentinelError> {
    if unwind_pct_bps >= 10_000 {
        return Ok((v_pre_base, v_post_unprotected_base, forgone_yield_base));
    }
    let scaled_v_pre = scale_u256_bps_floor(v_pre_base, unwind_pct_bps)?;
    let scaled_delta_loss = scale_u256_bps_floor(delta_loss_base, unwind_pct_bps)?;
    let scaled_v_post = scaled_v_pre.saturating_sub(scaled_delta_loss);
    let scaled_yield = scale_u256_bps_ceil(forgone_yield_base, unwind_pct_bps)?;
    Ok((scaled_v_pre, scaled_v_post, scaled_yield))
}

fn extract_tx_features_from_input(tx_input: &CounterfactualTxInput) -> ExtractedTxFeatures<'_> {
    match tx_input {
        CounterfactualTxInput::RawEip2718 { raw_eip2718, .. } => {
            extract_eip2718_tx_features(raw_eip2718.as_ref())
        }
        CounterfactualTxInput::Structured { request, .. } => {
            let mut addrs = SmallAccessListAddrs::new();
            let mut slots = SmallAccessListSlots::new();
            for item in request
                .access_list
                .0
                .iter()
                .take(MAX_EXTRACTED_ACCESS_LIST_ADDRS)
            {
                addrs.push(item.address);
                for &slot in &item.storage_keys {
                    if slots.len() >= MAX_EXTRACTED_ACCESS_LIST_SLOTS {
                        break;
                    }
                    slots.push((item.address, slot));
                }
            }
            let max_priority = if request.is_legacy {
                request.max_fee_per_gas
            } else {
                request.max_priority_fee_per_gas
            };
            ExtractedTxFeatures {
                input: request.data.as_ref(),
                value_wei: request.value,
                nonce: request.nonce,
                max_fee_per_gas: request.max_fee_per_gas,
                max_priority_fee_per_gas: max_priority,
                access_list_addresses: addrs,
                access_list_slots: slots,
                has_eip7702_authorizations: false,
            }
        }
    }
}

#[derive(Clone, Copy)]
enum RlpItem<'a> {
    Bytes(&'a [u8]),
    List(&'a [u8]),
}

#[inline]
fn skip_rlp_item(buf: &[u8]) -> Option<&[u8]> {
    let (&prefix, rest) = buf.split_first()?;
    if prefix <= 0x7f {
        return Some(rest);
    }
    if prefix <= 0xb7 {
        let len = usize::from(prefix.saturating_sub(0x80));
        return rest.get(len..);
    }
    if prefix <= 0xbf {
        let len_bytes = usize::from(prefix.saturating_sub(0xb7));
        let len = decode_rlp_len(rest.get(..len_bytes)?)?;
        let end = len_bytes.checked_add(len)?;
        return rest.get(end..);
    }
    if prefix <= 0xf7 {
        let len = usize::from(prefix.saturating_sub(0xc0));
        return rest.get(len..);
    }
    let len_bytes = usize::from(prefix.saturating_sub(0xf7));
    let len = decode_rlp_len(rest.get(..len_bytes)?)?;
    let end = len_bytes.checked_add(len)?;
    rest.get(end..)
}

#[inline]
fn skip_rlp_items(mut buf: &[u8], count: usize) -> Option<&[u8]> {
    for _ in 0..count {
        buf = skip_rlp_item(buf)?;
    }
    Some(buf)
}

fn extract_rlp_input_only(raw: &[u8]) -> &[u8] {
    let Some(&first) = raw.first() else {
        return &[];
    };
    let (payload, skip_count) = if first >= 0xc0 {
        let Some((RlpItem::List(payload), _)) = decode_rlp_item(raw) else {
            return &[];
        };
        (payload, 5usize)
    } else {
        let skip_count = match first {
            0x01 => 6usize,
            0x02..=0x04 | 0x7e => 7usize,
            _ => return &[],
        };
        let Some(body) = raw.get(1..) else {
            return &[];
        };
        let Some((RlpItem::List(payload), _)) = decode_rlp_item(body) else {
            return &[];
        };
        (payload, skip_count)
    };
    let Some(at_input) = skip_rlp_items(payload, skip_count) else {
        return &[];
    };
    decode_rlp_item(at_input)
        .and_then(|(item, _)| rlp_item_bytes(&item))
        .unwrap_or(&[])
}

fn scan_typed_rlp_prefilter_slices(first: u8, raw: &[u8]) -> Option<TypedRlpPrefilterSlices<'_>> {
    let body = raw.get(1..)?;
    let (RlpItem::List(payload), _) = decode_rlp_item(body)? else {
        return None;
    };
    let skip_before_input = if first == 0x01 { 6usize } else { 7usize };
    let at_input = skip_rlp_items(payload, skip_before_input)?;
    let (input_item, after_input) = decode_rlp_item(at_input)?;
    let input = rlp_item_bytes(&input_item).unwrap_or(&[]);
    let Some((al_item, after_al)) = decode_rlp_item(after_input) else {
        return Some(TypedRlpPrefilterSlices {
            input,
            access_list: &[],
            has_eip7702_authorizations: false,
        });
    };
    let access_list = match al_item {
        RlpItem::List(entries) => entries,
        RlpItem::Bytes(_) => &[],
    };
    let has_eip7702_authorizations = first == 0x04
        && matches!(
            decode_rlp_item(after_al),
            Some((RlpItem::List(auth), _)) if !auth.is_empty()
        );
    Some(TypedRlpPrefilterSlices {
        input,
        access_list,
        has_eip7702_authorizations,
    })
}

fn match_streaming_access_list(
    watchlist: &WatchlistRegistry,
    access_list_entries: &[u8],
    input: &[u8],
) -> Option<PrefilterDecision> {
    // Pass 1 (Step 3): Check access-list addresses in O(1) per entry (skipping each slot list
    // without decoding any storage keys), preserving strict Step-3-before-Step-4 precedence and
    // `MAX_EXTRACTED_ACCESS_LIST_ADDRS` truncation semantics.
    if watchlist.has_watched_addresses() {
        let mut entries = access_list_entries;
        let mut addr_count = 0usize;
        while !entries.is_empty() && addr_count < MAX_EXTRACTED_ACCESS_LIST_ADDRS {
            let Some((RlpItem::List(entry_buf), tail)) = decode_rlp_item(entries) else {
                break;
            };
            entries = tail;
            let Some((RlpItem::Bytes(addr_bytes), _)) = decode_rlp_item(entry_buf) else {
                continue;
            };
            let Ok(addr_arr) = <[u8; 20]>::try_from(addr_bytes) else {
                continue;
            };
            let addr = Address::from(addr_arr);
            addr_count = addr_count.saturating_add(1);
            if watchlist.is_watched_address(addr) {
                return Some(PrefilterDecision::AdmitDirect {
                    reason: DirectHitReason::WatchedAccessListAddress,
                    matched_address: Some(addr),
                    matched_selector: watchlist.matched_critical_selector(input),
                });
            }
        }
    }

    // Pass 2 (Step 4): Only decode storage slots when the watchlist actively watches storage slots.
    if watchlist.has_watched_storage_slots() {
        let mut entries = access_list_entries;
        let mut addr_count = 0usize;
        let mut slot_count = 0usize;
        while !entries.is_empty()
            && addr_count < MAX_EXTRACTED_ACCESS_LIST_ADDRS
            && slot_count < MAX_EXTRACTED_ACCESS_LIST_SLOTS
        {
            let Some((RlpItem::List(entry_buf), tail)) = decode_rlp_item(entries) else {
                break;
            };
            entries = tail;
            let Some((RlpItem::Bytes(addr_bytes), after_addr)) = decode_rlp_item(entry_buf) else {
                continue;
            };
            let Ok(addr_arr) = <[u8; 20]>::try_from(addr_bytes) else {
                continue;
            };
            let addr = Address::from(addr_arr);
            addr_count = addr_count.saturating_add(1);
            if let Some((RlpItem::List(mut slot_list), _)) = decode_rlp_item(after_addr) {
                while !slot_list.is_empty() && slot_count < MAX_EXTRACTED_ACCESS_LIST_SLOTS {
                    let Some((RlpItem::Bytes(slot_bytes), slot_tail)) = decode_rlp_item(slot_list)
                    else {
                        break;
                    };
                    slot_list = slot_tail;
                    if let Ok(slot_arr) = <[u8; 32]>::try_from(slot_bytes) {
                        slot_count = slot_count.saturating_add(1);
                        let slot = B256::from(slot_arr);
                        if watchlist.is_watched_storage_slot(addr, slot) {
                            return Some(PrefilterDecision::AdmitDirect {
                                reason: DirectHitReason::WatchedStorageSlot,
                                matched_address: Some(addr),
                                matched_selector: watchlist.matched_critical_selector(input),
                            });
                        }
                    }
                }
            }
        }
    }

    None
}

fn extract_eip2718_tx_features(raw: &[u8]) -> ExtractedTxFeatures<'_> {
    let Some(&first) = raw.first() else {
        return ExtractedTxFeatures::default();
    };
    if first >= 0xc0 {
        let Some((RlpItem::List(payload), _)) = decode_rlp_item(raw) else {
            return ExtractedTxFeatures::default();
        };
        let items = decode_rlp_list_items(payload, 10);
        let gas_price = items.get(1).and_then(rlp_item_u128).unwrap_or(0);
        return ExtractedTxFeatures {
            nonce: items.first().and_then(rlp_item_u64).unwrap_or(0),
            max_fee_per_gas: gas_price,
            max_priority_fee_per_gas: gas_price,
            value_wei: items.get(4).and_then(rlp_item_u256).unwrap_or(U256::ZERO),
            input: items.get(5).and_then(rlp_item_bytes).unwrap_or(&[]),
            ..ExtractedTxFeatures::default()
        };
    }

    let Some(body) = raw.get(1..) else {
        return ExtractedTxFeatures::default();
    };
    let Some((RlpItem::List(payload), _)) = decode_rlp_item(body) else {
        return ExtractedTxFeatures::default();
    };
    let items = decode_rlp_list_items(payload, 14);
    match first {
        0x01 => {
            let gas_price = items.get(2).and_then(rlp_item_u128).unwrap_or(0);
            let (addrs, slots) = items.get(7).map_or_else(
                || (SmallAccessListAddrs::new(), SmallAccessListSlots::new()),
                decode_rlp_access_list,
            );
            ExtractedTxFeatures {
                nonce: items.get(1).and_then(rlp_item_u64).unwrap_or(0),
                max_fee_per_gas: gas_price,
                max_priority_fee_per_gas: gas_price,
                value_wei: items.get(5).and_then(rlp_item_u256).unwrap_or(U256::ZERO),
                input: items.get(6).and_then(rlp_item_bytes).unwrap_or(&[]),
                access_list_addresses: addrs,
                access_list_slots: slots,
                has_eip7702_authorizations: false,
            }
        }
        0x02..=0x04 => {
            let (addrs, slots) = items.get(8).map_or_else(
                || (SmallAccessListAddrs::new(), SmallAccessListSlots::new()),
                decode_rlp_access_list,
            );
            let has_eip7702_authorizations = first == 0x04
                && matches!(items.get(9), Some(RlpItem::List(auth)) if !auth.is_empty());
            ExtractedTxFeatures {
                nonce: items.get(1).and_then(rlp_item_u64).unwrap_or(0),
                max_priority_fee_per_gas: items.get(2).and_then(rlp_item_u128).unwrap_or(0),
                max_fee_per_gas: items.get(3).and_then(rlp_item_u128).unwrap_or(0),
                value_wei: items.get(6).and_then(rlp_item_u256).unwrap_or(U256::ZERO),
                input: items.get(7).and_then(rlp_item_bytes).unwrap_or(&[]),
                access_list_addresses: addrs,
                access_list_slots: slots,
                has_eip7702_authorizations,
            }
        }
        0x7e => ExtractedTxFeatures {
            value_wei: items.get(4).and_then(rlp_item_u256).unwrap_or(U256::ZERO),
            input: items.get(7).and_then(rlp_item_bytes).unwrap_or(&[]),
            ..ExtractedTxFeatures::default()
        },
        _ => ExtractedTxFeatures::default(),
    }
}

fn decode_rlp_item(buf: &[u8]) -> Option<(RlpItem<'_>, &[u8])> {
    let (&prefix, rest) = buf.split_first()?;
    if prefix <= 0x7f {
        return Some((RlpItem::Bytes(buf.get(..1)?), rest));
    }
    if prefix <= 0xb7 {
        let len = usize::from(prefix.saturating_sub(0x80));
        return Some((RlpItem::Bytes(rest.get(..len)?), rest.get(len..)?));
    }
    if prefix <= 0xbf {
        let len_bytes = usize::from(prefix.saturating_sub(0xb7));
        let len = decode_rlp_len(rest.get(..len_bytes)?)?;
        let end = len_bytes.checked_add(len)?;
        return Some((RlpItem::Bytes(rest.get(len_bytes..end)?), rest.get(end..)?));
    }
    if prefix <= 0xf7 {
        let len = usize::from(prefix.saturating_sub(0xc0));
        return Some((RlpItem::List(rest.get(..len)?), rest.get(len..)?));
    }
    let len_bytes = usize::from(prefix.saturating_sub(0xf7));
    let len = decode_rlp_len(rest.get(..len_bytes)?)?;
    let end = len_bytes.checked_add(len)?;
    Some((RlpItem::List(rest.get(len_bytes..end)?), rest.get(end..)?))
}

fn decode_rlp_len(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() || bytes.first() == Some(&0) || bytes.len() > size_of::<usize>() {
        return None;
    }
    let mut acc: usize = 0;
    for &b in bytes {
        acc = acc.checked_shl(8)?.checked_add(usize::from(b))?;
    }
    Some(acc)
}

fn decode_rlp_list_items(mut buf: &[u8], max_items: usize) -> SmallVec<[RlpItem<'_>; 14]> {
    let mut items = SmallVec::new();
    while !buf.is_empty() && items.len() < max_items {
        let Some((item, tail)) = decode_rlp_item(buf) else {
            break;
        };
        items.push(item);
        buf = tail;
    }
    items
}

fn decode_rlp_access_list(item: &RlpItem<'_>) -> (SmallAccessListAddrs, SmallAccessListSlots) {
    let RlpItem::List(mut entries) = *item else {
        return (SmallAccessListAddrs::new(), SmallAccessListSlots::new());
    };
    let mut addrs = SmallAccessListAddrs::new();
    let mut slots = SmallAccessListSlots::new();
    while !entries.is_empty() && addrs.len() < MAX_EXTRACTED_ACCESS_LIST_ADDRS {
        let Some((RlpItem::List(entry_buf), tail)) = decode_rlp_item(entries) else {
            break;
        };
        entries = tail;
        let Some((RlpItem::Bytes(addr_bytes), after_addr)) = decode_rlp_item(entry_buf) else {
            continue;
        };
        let Ok(addr_arr) = <[u8; 20]>::try_from(addr_bytes) else {
            continue;
        };
        let addr = Address::from(addr_arr);
        addrs.push(addr);
        if let Some((RlpItem::List(mut slot_list), _)) = decode_rlp_item(after_addr) {
            while !slot_list.is_empty() && slots.len() < MAX_EXTRACTED_ACCESS_LIST_SLOTS {
                let Some((RlpItem::Bytes(slot_bytes), slot_tail)) = decode_rlp_item(slot_list)
                else {
                    break;
                };
                slot_list = slot_tail;
                if let Ok(slot_arr) = <[u8; 32]>::try_from(slot_bytes) {
                    slots.push((addr, B256::from(slot_arr)));
                }
            }
        }
    }
    (addrs, slots)
}

const fn rlp_item_bytes<'a>(item: &RlpItem<'a>) -> Option<&'a [u8]> {
    match *item {
        RlpItem::Bytes(b) => Some(b),
        RlpItem::List(_) => None,
    }
}

fn rlp_item_u64(item: &RlpItem<'_>) -> Option<u64> {
    let b = rlp_item_bytes(item)?;
    if b.len() > 8 {
        return None;
    }
    let mut arr = [0u8; 8];
    let offset = 8usize.saturating_sub(b.len());
    arr.get_mut(offset..)?.copy_from_slice(b);
    Some(u64::from_be_bytes(arr))
}

fn rlp_item_u128(item: &RlpItem<'_>) -> Option<u128> {
    let b = rlp_item_bytes(item)?;
    if b.len() > 16 {
        return None;
    }
    let mut arr = [0u8; 16];
    let offset = 16usize.saturating_sub(b.len());
    arr.get_mut(offset..)?.copy_from_slice(b);
    Some(u128::from_be_bytes(arr))
}

fn rlp_item_u256(item: &RlpItem<'_>) -> Option<U256> {
    let b = rlp_item_bytes(item)?;
    if b.len() > 32 {
        return None;
    }
    Some(U256::from_be_slice(b))
}

fn compute_priority_fee_ratio_bps(max_priority_fee_per_gas: u128, max_fee_per_gas: u128) -> u32 {
    if max_fee_per_gas == 0 {
        return 0;
    }
    let clamped_prio = max_priority_fee_per_gas.min(max_fee_per_gas);
    let ratio = clamped_prio
        .saturating_mul(u128::from(BPS_DENOMINATOR))
        .checked_div(max_fee_per_gas)
        .unwrap_or(0);
    u32::try_from(ratio.min(u128::from(BPS_DENOMINATOR))).unwrap_or(BPS_DENOMINATOR)
}

fn inspect_target_account_overlay(
    overlay: &StateOverlayStack,
    target: Option<Address>,
) -> (usize, bool) {
    let Some(addr) = target else {
        return (0, false);
    };
    let Ok(Some(acc)) = overlay.basic_account(addr) else {
        return (0, false);
    };
    let code_hash = acc.normalized_code_hash();
    if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
        return (0, false);
    }
    let Ok(code) = overlay.code_by_hash(code_hash) else {
        return (0, false);
    };
    let raw = code.original_byte_slice();
    let is_eip7702 =
        code.is_eip7702() || raw.get(..3).is_some_and(|p| p == EIP7702_DELEGATION_PREFIX);
    (raw.len(), is_eip7702)
}

fn inspect_target_eip7702_and_hash(
    overlay: &StateOverlayStack,
    target: Option<Address>,
) -> (bool, Option<B256>) {
    let Some(addr) = target else {
        return (false, None);
    };
    let Ok(Some(acc)) = overlay.basic_account(addr) else {
        return (false, None);
    };
    let code_hash = acc.normalized_code_hash();
    if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
        return (false, None);
    }
    let Ok(code) = overlay.code_by_hash(code_hash) else {
        return (false, Some(code_hash));
    };
    let raw = code.original_byte_slice();
    let is_eip7702 =
        code.is_eip7702() || raw.get(..3).is_some_and(|p| p == EIP7702_DELEGATION_PREFIX);
    (is_eip7702, Some(code_hash))
}

fn load_target_code_from_overlay(
    overlay: &StateOverlayStack,
    target: Option<Address>,
) -> (Vec<u8>, bool, Option<B256>) {
    let Some(addr) = target else {
        return (Vec::new(), false, None);
    };
    let Ok(Some(acc)) = overlay.basic_account(addr) else {
        return (Vec::new(), false, None);
    };
    let code_hash = acc.normalized_code_hash();
    if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
        return (Vec::new(), false, None);
    }
    let Ok(code) = overlay.code_by_hash(code_hash) else {
        return (Vec::new(), false, Some(code_hash));
    };
    let raw = code.original_byte_slice();
    let is_eip7702 =
        code.is_eip7702() || raw.get(..3).is_some_and(|p| p == EIP7702_DELEGATION_PREFIX);
    (raw.to_vec(), is_eip7702, Some(code_hash))
}

fn compute_watched_pool_bitmap(
    watchlist: &WatchlistRegistry,
    to: Option<Address>,
    summary_addrs: &[Address],
    summary_slots: &[(Address, B256)],
    parsed_addrs: &[Address],
    parsed_slots: &[(Address, B256)],
) -> u32 {
    let mut bitmap: u32 = 0;
    let mut mark_if_watched = |addr: Address| {
        if watchlist.is_watched_address(addr) {
            let bit = u32::from(addr.as_slice().first().copied().unwrap_or(0) & 31);
            bitmap |= 1u32 << bit;
        }
    };
    if let Some(target) = to {
        mark_if_watched(target);
    }
    for &addr in summary_addrs {
        mark_if_watched(addr);
    }
    for &(addr, _) in summary_slots {
        mark_if_watched(addr);
    }
    for &addr in parsed_addrs {
        mark_if_watched(addr);
    }
    for &(addr, _) in parsed_slots {
        mark_if_watched(addr);
    }
    bitmap
}

fn build_tier_b_economic_signals(sim: &CounterfactualSimResult) -> TierBEconomicSignals {
    let mut econ = TierBEconomicSignals {
        watched_position_delta_loss_bps: u32::from(compute_loss_bps(
            sim.delta_loss_base,
            sim.v_pre_base,
        )),
        ..TierBEconomicSignals::default()
    };

    for trigger in &sim.fired_triggers {
        match trigger {
            FiredTrigger::PoolReserveDrain {
                observed_drain_bps, ..
            } => {
                econ.max_watched_pool_reserve_drop_bps = econ
                    .max_watched_pool_reserve_drop_bps
                    .max(u32::from(*observed_drain_bps));
            }
            FiredTrigger::PriceDepegBps {
                observed_depeg_bps, ..
            } => {
                econ.spot_twap_divergence_bps =
                    econ.spot_twap_divergence_bps.max(*observed_depeg_bps);
            }
            FiredTrigger::VaultSharePriceDrop {
                observed_drop_bps, ..
            } => {
                let neg = i32::from(*observed_drop_bps).saturating_neg();
                if neg < econ.erc4626_share_rate_delta_bps {
                    econ.erc4626_share_rate_delta_bps = neg;
                }
            }
            FiredTrigger::LendingHealthFactor {
                pre_hf_bps,
                post_hf_bps,
                ..
            } => {
                let drop = pre_hf_bps.saturating_sub(*post_hf_bps);
                econ.lending_hf_drop_bps = econ.lending_hf_drop_bps.max(drop);
            }
            FiredTrigger::LpRangeCliff { .. }
            | FiredTrigger::OracleShock { .. }
            | FiredTrigger::ProxyOrAdminMutation { .. } => {}
        }
    }

    econ
}

fn compute_loss_bps(delta_loss_base: U256, v_pre_base: U256) -> u16 {
    if v_pre_base.is_zero() || delta_loss_base.is_zero() {
        return 0;
    }
    hpm_kernel::mul_div_floor_u256(
        delta_loss_base.into_limbs(),
        U256::from(BPS_DENOMINATOR).into_limbs(),
        v_pre_base.into_limbs(),
    )
    .map_or(10_000, |limbs| {
        let val = U256::from_limbs(limbs);
        u16::try_from(val.min(U256::from(10_000u64))).unwrap_or(10_000)
    })
}

fn compute_trigger_evidence_digest(tx_hash: B256, triggers: &[FiredTrigger]) -> B256 {
    let mut w = CanonicalWriter::new(TRIGGER_EVIDENCE_DIGEST_DOMAIN);
    w.write_b256(tx_hash).write_len(triggers.len());
    for t in triggers {
        w.write_str(t.class().as_str());
        match t {
            FiredTrigger::PoolReserveDrain {
                pool,
                token,
                post_balance,
                observed_drain_bps,
                ..
            } => {
                w.write_address(*pool)
                    .write_address(*token)
                    .write_u256(*post_balance)
                    .write_u16(*observed_drain_bps);
            }
            FiredTrigger::PriceDepegBps {
                pool,
                spot_price_e18,
                twap_price_e18,
                ..
            } => {
                w.write_address(*pool)
                    .write_u256(*spot_price_e18)
                    .write_u256(*twap_price_e18);
            }
            FiredTrigger::LpRangeCliff {
                pool,
                post_tick,
                observed_skew_bps,
                ..
            } => {
                w.write_address(*pool)
                    .write_u32(u32::from_be_bytes(post_tick.to_be_bytes()))
                    .write_u16(*observed_skew_bps);
            }
            FiredTrigger::LendingHealthFactor {
                pool,
                account,
                post_hf_bps,
                ..
            } => {
                w.write_address(*pool)
                    .write_address(*account)
                    .write_u32(*post_hf_bps);
            }
            FiredTrigger::VaultSharePriceDrop {
                vault,
                post_assets_out,
                observed_drop_bps,
                ..
            } => {
                w.write_address(*vault)
                    .write_u256(*post_assets_out)
                    .write_u16(*observed_drop_bps);
            }
            FiredTrigger::OracleShock {
                oracle,
                new_price_e18,
                stale_secs,
                sequencer_down,
                ..
            } => {
                w.write_address(*oracle)
                    .write_u256(*new_price_e18)
                    .write_u64(*stale_secs)
                    .write_u8(u8::from(*sequencer_down));
            }
            FiredTrigger::ProxyOrAdminMutation {
                target,
                old_codehash,
                new_codehash,
                ..
            } => {
                w.write_address(*target)
                    .write_b256(old_codehash.unwrap_or(B256::ZERO))
                    .write_b256(new_codehash.unwrap_or(B256::ZERO));
            }
        }
    }
    w.finalize()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use alloy_primitives::{address, bytes};
    use hpm_domain::DiagCode;
    use hpm_exex_core::{
        GUARDIAN_LANE_INTENT_ACK, GUARDIAN_LANE_TRIGGER_INTENT, GuardianIntentStatus,
        GuardianIntentVerifier, HPMX_FLAG_RESPONSE, MAX_GUARDIAN_FRAME_BYTES, PeerUidAllowlist,
        PublishedSnapshotHeader, SecureUdsListener, read_hpmx_frame, write_hpmx_rkyv,
    };
    use hpm_pool_state::PoolSnapshot;
    use hpm_rpc::{RollupDaModel, SnapshotHeader};
    use hpm_sim::{
        BaseL1FeeConfig, BaseUpgradeId, OfflineWitnessDb, OfflineWitnessSnapshot, ReplayTxRequest,
        SimulationBlockMode, WitnessMissPolicy,
    };
    use roaring::RoaringBitmap;
    use zeroize::Zeroizing;

    use super::*;
    use crate::dispatcher::{GuardianDispatcherConfig, GuardianIntentDispatcher};
    use crate::hot_exit::HotExitCallStep;
    use crate::policy::parse_protect_policies_hcl;
    use crate::simulator::EIP1967_IMPLEMENTATION_SLOT;

    fn sample_policy(custody_tier: &str) -> ProtectPolicySpec {
        let hcl = format!(
            r#"
policy "protect" "e2e_shield" {{
  version = "1.0.0"
  risk_mandate = risk_mandate.guard
  custody {{
    tier = "{custody_tier}"
  }}
  scope {{
    positions = [position.main_vault]
    base_currency = asset.usdc
    exit_sink_asset = asset.usdc
    exit_recipient = "holder"
  }}
  triggers {{
    pool_reserve_drain {{
      max_reserve_drain_bps = bps(1500)
    }}
    protocol_pause_or_upgrade {{
      on_proxy_impl_change = true
      on_codehash_drift = true
    }}
  }}
  economics {{
    max_exit_cost_bps = bps(250)
    reentry_slippage_bps = bps(35)
    forgone_yield_horizon_secs = 86400
  }}
}}
"#
        );
        parse_protect_policies_hcl(&hcl)
            .expect("valid policy")
            .into_iter()
            .next()
            .expect("one policy")
    }

    fn build_drain_fixture(
        header: SnapshotHeader,
        caller: Address,
        pool: Address,
        token: Address,
    ) -> CanonicalStateReader {
        let code_bytes: Vec<u8> = vec![
            0x36, 0x60, 0x04, 0x14, 0x60, 0x12, 0x57, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60,
            0x20, 0x60, 0x00, 0xf3, 0x5b, 0x64, 0xa2, 0xfb, 0x40, 0x58, 0x00, 0x60, 0x00, 0x55,
            0x00,
        ];
        assert_eq!(code_bytes.get(18).copied(), Some(0x5b));

        let mut snapshot = OfflineWitnessSnapshot::pinned_to(header);
        snapshot.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        snapshot.insert_contract(token, &code_bytes, U256::ZERO, 1);
        snapshot.insert_storage(token, U256::ZERO, U256::from(1_000_000_000_000u64));
        snapshot.insert_eoa(pool, U256::ZERO, 1);

        CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snapshot,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ))
    }

    fn sample_base_header(
        block_number: u64,
        hash_byte: u8,
        parent_byte: u8,
        ts: u64,
    ) -> SnapshotHeader {
        SnapshotHeader {
            chain: Chain::Base,
            block_number,
            block_hash: B256::repeat_byte(hash_byte),
            parent_hash: B256::repeat_byte(parent_byte),
            state_root: B256::repeat_byte(hash_byte.wrapping_add(0x10)),
            timestamp: ts,
            base_fee_per_gas: 10_000_000,
            excess_blob_gas: None,
            prevrandao: Some(B256::repeat_byte(0x33)),
        }
    }

    fn sample_base_fee_env(now_secs: u64) -> ChainFeeEnvironment {
        ChainFeeEnvironment::BasePostDenim {
            l2_base_fee_wei: 10_000_000,
            da_model: RollupDaModel::OpStack {
                l1_base_fee_wei: 10_000_000_000,
                blob_base_fee_wei: 1_000_000_000,
                base_fee_scalar: 1_368,
                blob_fee_scalar: 810_949,
                is_fjord: true,
                operator_fee_scalar: 100,
                operator_fee_constant: 100_000,
            },
            l1_block_info: None,
            upgrade: BaseUpgradeId::Denim,
            block_timestamp: now_secs,
        }
    }

    fn sample_hot_exit_plan(
        position_key: B256,
        holder: Address,
        pool: Address,
        token: Address,
        header: SnapshotHeader,
    ) -> HotExitPlan {
        let mut touched_pools = RoaringBitmap::new();
        touched_pools.insert(1);
        HotExitPlan {
            key: HotExitCacheKey::new(position_key, 10_000),
            chain: Chain::Base,
            holder,
            custody_tier: GuardianCustodyTier::Tier2SafePresigned,
            pinned_block_number: header.block_number,
            pinned_block_hash: header.block_hash,
            snapshot_generation: 1,
            exit_sink_asset: token,
            expected_gas_units: 350_000,
            estimated_slippage_base: U256::from(1_500_000_000u64),
            expected_net_output_base: U256::from(498_500_000_000u64),
            min_amount_out_base: U256::from(495_000_000_000u64),
            representative_tx_rlp: Bytes::from_static(&[0x02, 0xf8, 0x01]),
            touched_pool_ids: touched_pools,
            has_native_arg_bounds: false,
            precondition_call: None,
            steps: vec![HotExitCallStep {
                target: pool,
                selector: Some([0x2e, 0x1a, 0x7d, 0x4d]),
                calldata: Bytes::from_static(&[0x2e, 0x1a, 0x7d, 0x4d]),
                native_value: U256::ZERO,
                is_static: false,
            }],
            plan_digest: B256::ZERO,
        }
    }

    async fn serve_single_guardian_intent(
        listener: SecureUdsListener,
        server_secret: Vec<u8>,
        now_secs: u64,
    ) {
        let mut verifier = GuardianIntentVerifier::new(None);
        let (mut stream, _) = listener.accept_verified().await.expect("accept intent");
        let frame = read_hpmx_frame(&mut stream, MAX_GUARDIAN_FRAME_BYTES)
            .await
            .expect("read frame");
        assert_eq!(frame.header.lane_id, GUARDIAN_LANE_TRIGGER_INTENT);
        let intent: ProtectionTriggerIntent = frame.deserialize_payload().expect("decode");
        verifier
            .verify_and_advance_trigger(&server_secret, &intent, now_secs)
            .expect("verify HMAC + seq + TTL");

        let ack = ProtectionIntentAck {
            intent_seq: intent.intent_seq,
            chain_id: intent.chain_id,
            status: GuardianIntentStatus::Submitted,
            diag_code: None,
            tx_hash: Some(B256Bytes([0xfa; 32])),
            detail: "submitted".to_owned(),
        };
        write_hpmx_rkyv(
            &mut stream,
            GUARDIAN_LANE_INTENT_ACK,
            HPMX_FLAG_RESPONSE,
            &ack,
            MAX_GUARDIAN_FRAME_BYTES,
        )
        .await
        .expect("write ack");
    }

    struct DrainHarness {
        caller: Address,
        pool: Address,
        token: Address,
        holder: Address,
        position_key: B256,
        header: SnapshotHeader,
        now_secs: u64,
        fee_env: ChainFeeEnvironment,
        probes: [PositionStateProbe; 1],
        tiers: [BidTierSpec; 1],
    }

    fn build_drain_harness(now_secs: u64) -> DrainHarness {
        let caller = address!("0x1000000000000000000000000000000000000001");
        let pool = address!("0x2000000000000000000000000000000000000002");
        let token = address!("0x3000000000000000000000000000000000000003");
        let holder = address!("0x4000000000000000000000000000000000000004");
        let position_key = B256::repeat_byte(0xab);
        let header = sample_base_header(25_000_000, 0x11, 0x10, now_secs);
        DrainHarness {
            caller,
            pool,
            token,
            holder,
            position_key,
            header,
            now_secs,
            fee_env: sample_base_fee_env(now_secs),
            probes: [PositionStateProbe::PoolTokenBalance {
                pool,
                token,
                fallback_storage_slot: Some(U256::ZERO),
                position_share_bps: 5_000,
                unit_price_base_num: U256::from(1u64),
                unit_price_base_den: U256::from(1u64),
            }],
            tiers: [BidTierSpec {
                label: "p90",
                priority_fee_per_gas_wei: 100_000_000,
                p_incl_bps: 9_800,
            }],
        }
    }

    fn build_drain_eval_ctx(
        harness: &DrainHarness,
        confirmation_tier: ConfirmationTier,
    ) -> CandidateEvalContext<'_> {
        let chain_sim = ChainSimulator::for_header(
            harness.header,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(harness.header.block_number),
        )
        .expect("base sim");
        let tx_hash = B256::repeat_byte(0xd1);
        CandidateEvalContext {
            position_key: harness.position_key,
            holder: harness.holder,
            confirmation_tier,
            now_unix_secs: harness.now_secs,
            tx_summary: CandidateTxSummary {
                tx_hash,
                from: harness.caller,
                to: Some(harness.token),
                input: &[0xde, 0xad, 0xbe, 0xef],
                gas_limit: 200_000,
                access_list_addresses: &[],
                access_list_slots: &[],
                target_code_len: 29,
                target_age_blocks: 100_000,
                is_eip7702_delegated: false,
            },
            raw_calldata: &[0xde, 0xad, 0xbe, 0xef],
            target_code: &[],
            tx_input: CounterfactualTxInput::Structured {
                tx_hash,
                request: Box::new(ReplayTxRequest::eip1559_call(
                    harness.caller,
                    harness.token,
                    U256::ZERO,
                    bytes!("deadbeef"),
                    0,
                    200_000,
                    2_000_000_000,
                    100_000_000,
                )),
            },
            chain_sim,
            probes: &harness.probes,
            fee_env: &harness.fee_env,
            native_price: NativePriceQuote::per_eth(U256::from(3_000_000_000u64)),
            forgone_yield_base: U256::from(100_000_000u64),
            reentry_gas_limit: 300_000,
            base_p_material_bps: 10_000,
            bid_tiers: &harness.tiers,
            frontrun_preservation: FrontrunPreservation::DoesNotPreserve,
            standalone_credibility: None,
            guard_v2_address: None,
        }
    }

    fn build_drain_engine(
        dir: &std::path::Path,
        harness: &DrainHarness,
        policy: ProtectPolicySpec,
        onnx: OnnxInferenceBackend,
        transport: GuardianDispatchTransport,
    ) -> SentinelEngine {
        let reader =
            build_drain_fixture(harness.header, harness.caller, harness.pool, harness.token);
        let pin = OverlayPin::from_block_ref(
            harness.header.to_block_ref(),
            harness.header.base_fee_per_gas,
            B256::repeat_byte(0x33),
            0,
        );
        let store = SentinelStateStore::open(dir.join("sentinel.redb")).expect("store");
        let mut watchlist = WatchlistRegistry::new(Chain::Base);
        watchlist.watch_pool(harness.token);
        watchlist.watch_pool(harness.pool);
        watchlist.on_watchlist_ack(WatchlistAck {
            chain_id: Chain::Base.chain_id().0,
            revision: watchlist.revision(),
        });
        let mut engine = SentinelEngine::new(
            StateOverlayStack::new(pin, reader),
            store,
            policy,
            watchlist,
            onnx,
            transport,
        )
        .expect("engine");
        let mut plan = sample_hot_exit_plan(
            harness.position_key,
            harness.holder,
            harness.pool,
            harness.token,
            harness.header,
        );
        plan.custody_tier = engine.policy().custody_tier;
        if plan.custody_tier == GuardianCustodyTier::Tier2EoaGuardian {
            plan.has_native_arg_bounds = true;
        }
        engine
            .upsert_hot_exit_plan(plan)
            .expect("insert hot exit plan");
        engine
    }

    #[tokio::test]
    async fn end_to_end_sentinel_pipeline_simulates_and_dispatches_hmac_intent_to_mock_guardian() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("sentinel-exec.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let secret = vec![0x77u8; 32];
        let now_secs = 1_793_901_700u64;
        let harness = build_drain_harness(now_secs);

        let listener =
            SecureUdsListener::bind(&sock_path, allowlist.clone()).expect("bind mock guardian");
        let guardian_task = tokio::spawn(serve_single_guardian_intent(
            listener,
            secret.clone(),
            now_secs,
        ));

        let dispatcher = GuardianIntentDispatcher::new(GuardianDispatcherConfig {
            socket_path: sock_path,
            hmac_secret: Zeroizing::new(secret),
            allowed_peer_uids: Some(allowlist),
            request_timeout: Duration::from_secs(2),
            intent_ttl_secs: 10,
        })
        .expect("dispatcher");

        let mut engine = build_drain_engine(
            dir.path(),
            &harness,
            sample_policy("tier2_safe_presigned"),
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::AuthenticatedUds(dispatcher),
        );
        let eval_ctx = build_drain_eval_ctx(&harness, ConfirmationTier::Tier2CanonicalBlock);

        let outcome = engine
            .evaluate_candidate_tx(&eval_ctx)
            .await
            .expect("pipeline must succeed");
        let (intent, ack) = match outcome {
            CandidateEvalOutcome::DispatchedGuardianIntent { intent, ack, .. } => {
                Some((intent, ack))
            }
            _ => None,
        }
        .expect("expected DispatchedGuardianIntent");
        assert_eq!(intent.intent_seq, 1);
        assert_eq!(ack.status, GuardianIntentStatus::Submitted);

        let cached = engine
            .hot_exit_cache_mut()
            .lookup_fresh(
                HotExitCacheKey::new(harness.position_key, 10_000),
                harness.header.block_hash,
            )
            .expect("fresh cached plan");
        assert_eq!(
            cached.precondition_call.as_ref().and_then(|c| c.selector),
            Some([0xf0, 0x4f, 0x06, 0xa7])
        );

        guardian_task.await.expect("mock guardian exited cleanly");
    }

    fn snapshot_header_event(block_ref: BlockRef, generation: u64, path: &str) -> IndexerIpcEvent {
        IndexerIpcEvent::SnapshotPublished(PublishedSnapshotHeader {
            chain_id: block_ref.chain.chain_id().0,
            block_number: block_ref.number,
            block_hash: B256Bytes(block_ref.hash.0),
            parent_hash: B256Bytes(block_ref.parent_hash.0),
            state_root: B256Bytes(block_ref.state_root.0),
            timestamp: block_ref.timestamp,
            generation,
            format_version: PoolSnapshot::FORMAT_VERSION,
            pool_snapshot_blake3: B256Bytes([0xaa; 32]),
            rkyv_snapshot_path: path.to_owned(),
            bridge_snapshot_path: None,
            protocol_snapshot_path: None,
        })
    }

    #[tokio::test]
    async fn reorg_suspends_dispatch_never_advances_finished_height_and_resumes_on_matching_snapshot()
     {
        let dir = tempfile::tempdir().expect("tempdir");
        let now_secs = 1_793_901_700u64;
        let h100 = sample_base_header(100, 0x10, 0x09, now_secs);
        let h99 = sample_base_header(99, 0x09, 0x08, now_secs.saturating_sub(1));

        let reader100 = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            OfflineWitnessSnapshot::pinned_to(h100),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let reader99 = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            OfflineWitnessSnapshot::pinned_to(h99),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let pin100 = OverlayPin::from_block_ref(
            h100.to_block_ref(),
            h100.base_fee_per_gas,
            B256::repeat_byte(0x33),
            0,
        );
        let store = SentinelStateStore::open(dir.path().join("reorg.redb")).expect("store");
        let mut engine = SentinelEngine::new(
            StateOverlayStack::new(pin100, reader100),
            store,
            sample_policy("tier0_unsigned_webhook"),
            WatchlistRegistry::new(Chain::Base),
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        )
        .expect("engine");

        let rev_out = engine
            .on_chain_event(
                ChainFeedEvent::CanonicalReverted {
                    chain: Chain::Base,
                    reverted_blocks: vec![h100.to_block_ref()],
                    reverted_to: h99.to_block_ref(),
                },
                Some(reader99),
                None,
                now_secs,
            )
            .await
            .expect("revert handled");
        assert!(matches!(
            rev_out,
            ChainEventOutcome::CanonicalReverted { .. }
        ));
        assert!(engine.is_suspended_for_reorg_sync());
        assert_eq!(engine.overlay_pin().reorg_epoch, 1);

        let bad_snap = engine
            .on_indexer_event(snapshot_header_event(
                h100.to_block_ref(),
                2,
                "/run/hpm/snapshots/base-2.rkyv",
            ))
            .expect("bad snap handled");
        assert_eq!(
            bad_snap,
            IndexerEventOutcome::SnapshotSynced {
                pin_matched: false,
                dispatch_active: false,
            }
        );
        assert!(engine.is_suspended_for_reorg_sync());

        let good_snap = engine
            .on_indexer_event(snapshot_header_event(
                h99.to_block_ref(),
                3,
                "/run/hpm/snapshots/base-3.rkyv",
            ))
            .expect("good snap handled");
        assert_eq!(
            good_snap,
            IndexerEventOutcome::SnapshotSynced {
                pin_matched: true,
                dispatch_active: true,
            }
        );
        assert!(!engine.is_suspended_for_reorg_sync());
        assert_ne!(EIP1967_IMPLEMENTATION_SLOT, B256::ZERO);
        assert_eq!(DiagCode::E9130.as_str(), "E9130");
    }

    fn sample_policy_with_onnx(custody_tier: &str, onnx_mode: &str) -> ProtectPolicySpec {
        let hcl = format!(
            r#"
policy "protect" "onnx_e2e_shield" {{
  version = "1.0.0"
  risk_mandate = risk_mandate.guard
  custody {{
    tier = "{custody_tier}"
  }}
  scope {{
    positions = [position.main_vault]
    base_currency = asset.usdc
    exit_sink_asset = asset.usdc
    exit_recipient = "holder"
  }}
  triggers {{
    pool_reserve_drain {{
      max_reserve_drain_bps = bps(1500)
    }}
  }}
  economics {{
    max_exit_cost_bps = bps(250)
    reentry_slippage_bps = bps(35)
    forgone_yield_horizon_secs = 86400
  }}
  onnx_assist {{
    mode = "{onnx_mode}"
    tier_a_escalate_bps = 6500
    tier_b_alert_bps = 7500
    p_material_floor_bps = 2500
    p_material_ceil_bps = 9500
    max_uncertainty_bps = 2500
  }}
}}
"#
        );
        parse_protect_policies_hcl(&hcl)
            .expect("valid onnx policy")
            .into_iter()
            .next()
            .expect("one policy")
    }

    #[tokio::test]
    async fn tier0_unsigned_webhook_dispatches_and_enforces_cooldown_e9111() {
        let dir = tempfile::tempdir().expect("tempdir");
        let harness = build_drain_harness(1_793_901_700);
        let mut engine = build_drain_engine(
            dir.path(),
            &harness,
            sample_policy("tier0_unsigned_webhook"),
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        );

        // 1) Credible canonical drain emits unsigned Tier-0 webhook payload with zero custody.
        let ctx = build_drain_eval_ctx(&harness, ConfirmationTier::Tier2CanonicalBlock);
        let out = engine
            .evaluate_candidate_tx(&ctx)
            .await
            .expect("tier0 webhook dispatch");
        assert!(matches!(
            out,
            CandidateEvalOutcome::DispatchedTier0Webhook { .. }
        ));
        assert_eq!(engine.tier0_sink().emitted().len(), 1);
        let payload = engine.tier0_sink().emitted().first().expect("one payload");
        assert_eq!(payload.intent_seq, 1);
        assert!(
            payload
                .to_json_string()
                .expect("json")
                .contains("\"intent_seq\":1")
        );

        // 2) Immediate repeat trigger on the same position hits Layer-4 cooldown -> E9111.
        let repeat_err = engine
            .evaluate_candidate_tx(&ctx)
            .await
            .expect_err("immediate repeat must hit Layer-4 cooldown");
        assert_eq!(repeat_err.diag_code(), DiagCode::E9111);
    }

    #[tokio::test]
    async fn onnx_tier_b_timeout_degrades_gracefully_with_w9151_and_dispatches_deterministically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let onnx_sock = dir.path().join("onnx-timeout.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let listener = SecureUdsListener::bind(&onnx_sock, allowlist.clone()).expect("bind onnx");

        // Release the stalled mock sidecar immediately once the engine returns its W9151
        // degradation instead of burning a fixed 60ms wall-clock sleep.
        let release_slow = Arc::new(tokio::sync::Notify::new());
        let release_slow_srv = Arc::clone(&release_slow);
        let server = tokio::spawn(async move {
            tokio::select! {
                accepted = listener.accept_verified() => {
                    let (mut stream, _) = accepted.expect("accept tier b");
                    let _ = read_hpmx_frame(&mut stream, hpm_exex_core::MAX_ONNX_FRAME_BYTES).await;
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        release_slow_srv.notified(),
                    )
                    .await;
                }
                () = release_slow_srv.notified() => {}
            }
        });

        let onnx_client =
            crate::onnx_client::OnnxSidecarClient::new(crate::onnx_client::OnnxClientConfig {
                socket_path: onnx_sock,
                tier_a_timeout: Duration::from_millis(3),
                tier_b_timeout: Duration::from_millis(3),
                health_timeout: Duration::from_millis(50),
                allowed_peer_uids: Some(allowlist),
                expected_tier_a_sha256: Some([0x11; 32]),
                expected_tier_b_sha256: Some([0x11; 32]),
            });

        let harness = build_drain_harness(1_793_901_700);
        let mut engine = build_drain_engine(
            dir.path(),
            &harness,
            sample_policy_with_onnx("tier0_unsigned_webhook", "policy_gated"),
            OnnxInferenceBackend::UdsSidecar(Box::new(onnx_client)),
            GuardianDispatchTransport::Tier0UnsignedOnly,
        );
        // D2-11: Explicitly qualify Base + pinned digests to promote out of default shadow rollout.
        engine.set_onnx_chain_qualification(OnnxChainQualification {
            chain: Chain::Base,
            tier_a_sha256: [0x11; 32],
            tier_b_sha256: [0x11; 32],
            shadow_blocks_observed: crate::policy::MIN_ONNX_SHADOW_BLOCKS,
            shadow_days_observed: crate::policy::MIN_ONNX_SHADOW_DAYS,
            observed_fpr_bps: 1,
            max_fpr_bps: 5,
        });

        let ctx = build_drain_eval_ctx(&harness, ConfirmationTier::Tier2CanonicalBlock);
        let out = engine
            .evaluate_candidate_tx(&ctx)
            .await
            .expect("degrades safely and dispatches");
        release_slow.notify_one();
        let warnings = match out {
            CandidateEvalOutcome::DispatchedTier0Webhook { warnings, .. } => Some(warnings),
            _ => None,
        }
        .expect("expected DispatchedTier0Webhook");
        assert!(warnings.iter().any(|w| w.diag_code() == DiagCode::W9151));
        server.await.expect("mock onnx exited");
    }

    async fn serve_tier_a_then_tier_b_verdicts(listener: SecureUdsListener) {
        let respond = |probs: [u16; 8]| OnnxVerdict {
            class_probs_bps: probs,
            uncertainty_bps: 100,
            top_frame_indices: [0; 4],
            model_sha256: [0x11; 32],
            inference_us: 80,
        };
        // 1st call: Tier-A benign (1000 bps < 6500) -> short-circuits
        let (mut s1, _) = listener.accept_verified().await.expect("accept 1");
        let _ = read_hpmx_frame(&mut s1, hpm_exex_core::MAX_ONNX_FRAME_BYTES).await;
        write_hpmx_rkyv(
            &mut s1,
            hpm_exex_core::ONNX_LANE_TIER_A,
            HPMX_FLAG_RESPONSE,
            &respond([9_000, 1_000, 0, 0, 0, 0, 0, 0]),
            hpm_exex_core::MAX_ONNX_FRAME_BYTES,
        )
        .await
        .expect("write benign");
        drop(s1);

        // 2nd call: Tier-A malicious (9000 bps >= 6500) -> escalates to Stage-2 evm2
        let (mut s2, _) = listener.accept_verified().await.expect("accept 2");
        let _ = read_hpmx_frame(&mut s2, hpm_exex_core::MAX_ONNX_FRAME_BYTES).await;
        write_hpmx_rkyv(
            &mut s2,
            hpm_exex_core::ONNX_LANE_TIER_A,
            HPMX_FLAG_RESPONSE,
            &respond([1_000, 9_000, 0, 0, 0, 0, 0, 0]),
            hpm_exex_core::MAX_ONNX_FRAME_BYTES,
        )
        .await
        .expect("write malicious tier A");
        drop(s2);

        // 3rd call: Tier-B malicious (9500 bps) -> clamped by INV-SENT-07 & fires exit
        let (mut s3, _) = listener.accept_verified().await.expect("accept 3");
        let _ = read_hpmx_frame(&mut s3, hpm_exex_core::MAX_ONNX_FRAME_BYTES).await;
        write_hpmx_rkyv(
            &mut s3,
            hpm_exex_core::ONNX_LANE_TIER_B,
            HPMX_FLAG_RESPONSE,
            &respond([500, 9_500, 0, 0, 0, 0, 0, 0]),
            hpm_exex_core::MAX_ONNX_FRAME_BYTES,
        )
        .await
        .expect("write malicious tier B");
    }

    #[tokio::test]
    async fn fresh_empty_calldata_wrapper_tier_a_onnx_filters_benign_and_escalates_malicious() {
        let dir = tempfile::tempdir().expect("tempdir");
        let onnx_sock = dir.path().join("onnx-tier-a.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let listener = SecureUdsListener::bind(&onnx_sock, allowlist.clone()).expect("bind onnx");
        let server = tokio::spawn(serve_tier_a_then_tier_b_verdicts(listener));

        let onnx_client =
            crate::onnx_client::OnnxSidecarClient::new(crate::onnx_client::OnnxClientConfig {
                socket_path: onnx_sock,
                tier_a_timeout: Duration::from_millis(50),
                tier_b_timeout: Duration::from_millis(50),
                health_timeout: Duration::from_millis(50),
                allowed_peer_uids: Some(allowlist),
                expected_tier_a_sha256: Some([0x11; 32]),
                expected_tier_b_sha256: Some([0x11; 32]),
            });

        let harness = build_drain_harness(1_793_901_700);
        let mut engine = build_drain_engine(
            dir.path(),
            &harness,
            sample_policy_with_onnx("tier0_unsigned_webhook", "policy_gated"),
            OnnxInferenceBackend::UdsSidecar(Box::new(onnx_client)),
            GuardianDispatchTransport::Tier0UnsignedOnly,
        );
        // D2-11: Explicitly qualify Base + pinned digests to promote out of default shadow rollout.
        engine.set_onnx_chain_qualification(OnnxChainQualification {
            chain: Chain::Base,
            tier_a_sha256: [0x11; 32],
            tier_b_sha256: [0x11; 32],
            shadow_blocks_observed: crate::policy::MIN_ONNX_SHADOW_BLOCKS,
            shadow_days_observed: crate::policy::MIN_ONNX_SHADOW_DAYS,
            observed_fpr_bps: 1,
            max_fpr_bps: 5,
        });

        let unknown_wrapper = address!("0x9000000000000000000000000000000000000099");
        let mut ctx = build_drain_eval_ctx(&harness, ConfirmationTier::Tier2CanonicalBlock);
        ctx.tx_summary.to = Some(unknown_wrapper);
        ctx.tx_summary.input = &[];
        ctx.tx_summary.gas_limit = 500_000;
        ctx.tx_summary.target_code_len = 64;
        ctx.tx_summary.target_age_blocks = 2;
        ctx.raw_calldata = &[];
        ctx.target_code = &[0x60, 0x00, 0x60, 0x00, 0xf4, 0x00]; // DELEGATECALL fresh wrapper

        let out_benign = engine
            .evaluate_candidate_tx(&ctx)
            .await
            .expect("tier A benign");
        assert!(matches!(
            out_benign,
            CandidateEvalOutcome::SkippedByTierA { .. }
        ));

        let out_mal = engine
            .evaluate_candidate_tx(&ctx)
            .await
            .expect("tier A malicious escalates through Stage-2 and Tier-B");
        assert!(matches!(
            out_mal,
            CandidateEvalOutcome::DispatchedTier0Webhook { .. }
        ));

        server.await.expect("mock onnx server done");
    }

    // =========================================================================
    // D2-01..D2-12 Regression Tests
    // =========================================================================

    #[tokio::test]
    async fn contiguous_multi_block_commit_n_to_n_plus_3_succeeds_and_gap_fails_atomically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let now_secs = 1_793_901_700u64;
        let h100 = sample_base_header(100, 0x10, 0x09, now_secs);
        let h101 = sample_base_header(101, 0x11, 0x10, now_secs + 2);
        let h102 = sample_base_header(102, 0x12, 0x11, now_secs + 4);
        let h103 = sample_base_header(103, 0x13, 0x12, now_secs + 6);

        let reader100 = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            OfflineWitnessSnapshot::pinned_to(h100),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let reader103 = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            OfflineWitnessSnapshot::pinned_to(h103),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let pin100 = OverlayPin::from_block_ref(
            h100.to_block_ref(),
            h100.base_fee_per_gas,
            B256::repeat_byte(0x33),
            0,
        );
        let store = SentinelStateStore::open(dir.path().join("multiblock.redb")).expect("store");
        let mut engine = SentinelEngine::new(
            StateOverlayStack::new(pin100, reader100),
            store,
            sample_policy("tier0_unsigned_webhook"),
            WatchlistRegistry::new(Chain::Base),
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        )
        .expect("engine");

        let frame = |hdr: SnapshotHeader| CanonicalBlockFrame {
            header: hdr.to_block_ref(),
            base_fee_per_gas: hdr.base_fee_per_gas,
            excess_blob_gas: hdr.excess_blob_gas,
            prevrandao: B256::repeat_byte(0x33),
            timestamp_ms: Some(hdr.timestamp.saturating_mul(1_000)),
            transactions: Vec::new(),
        };

        // Non-contiguous batch (missing block 102) must fail atomically without mutating pin 100!
        let bad_reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            OfflineWitnessSnapshot::pinned_to(h103),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let gap_err = engine
            .on_chain_event(
                ChainFeedEvent::CanonicalCommitted {
                    chain: Chain::Base,
                    blocks: vec![frame(h101), frame(h103)],
                    diff: Arc::new(hpm_exex_core::BundleDiffView::default()),
                },
                Some(bad_reader),
                None,
                now_secs + 6,
            )
            .await
            .expect_err("non-contiguous batch must fail");
        assert_eq!(engine.overlay_pin().canonical_block_number, 100);
        assert_eq!(gap_err.diag_code(), DiagCode::E9003);

        // Contiguous multi-block commit 101..=103 advances cleanly to tip 103!
        let out = engine
            .on_chain_event(
                ChainFeedEvent::CanonicalCommitted {
                    chain: Chain::Base,
                    blocks: vec![frame(h101), frame(h102), frame(h103)],
                    diff: Arc::new(hpm_exex_core::BundleDiffView::default()),
                },
                Some(reader103),
                None,
                now_secs + 6,
            )
            .await
            .expect("contiguous multi-block commit N -> N+3 must succeed");
        assert!(matches!(
            out,
            ChainEventOutcome::CanonicalCommitted {
                pin,
                finished_height,
            } if pin.canonical_block_number == 103
                && pin.canonical_block_hash == h103.block_hash
                && finished_height.block_number == 103
        ));
    }

    #[expect(
        clippy::too_many_lines,
        reason = "unit test validates both partial fallback refusal and proportional optimizer scaling"
    )]
    #[tokio::test]
    async fn partial_exit_refuses_100pct_fallback_and_scales_optimizer_saved_loss() {
        let dir = tempfile::tempdir().expect("tempdir");
        let now_secs = 1_793_901_700u64;
        let caller = address!("0x1000000000000000000000000000000000000001");
        let pool = address!("0x2000000000000000000000000000000000000002");
        let token = address!("0x3000000000000000000000000000000000000003");
        let holder = address!("0x4000000000000000000000000000000000000004");
        let position_key = B256::repeat_byte(0x77);
        let header = sample_base_header(25_000_000, 0x11, 0x10, now_secs);

        // Drain 400 bps (4%: 1_000_000 -> 960_000). Policy trigger threshold is 300 bps, while
        // Tier-0 severe full-exit threshold is 500 bps -> select_unwind_pct_bps returns 5_000 (50%)!
        let mut write_code = Vec::new();
        write_code.push(0x62); // PUSH3 960_000 = 0x0ea600
        write_code.extend_from_slice(&[0x0e, 0xa6, 0x00]);
        write_code.extend_from_slice(&[0x60, 0x01, 0x55, 0x00]); // PUSH1 1; SSTORE; STOP
        let mut snap = OfflineWitnessSnapshot::pinned_to(header);
        snap.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_contract(token, &write_code, U256::ZERO, 1);
        snap.insert_storage(token, U256::from(1u64), U256::from(1_000_000u64));
        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let pin = OverlayPin::from_block_ref(
            header.to_block_ref(),
            header.base_fee_per_gas,
            B256::repeat_byte(0x33),
            0,
        );

        let mut policy = sample_policy("tier0_unsigned_webhook");
        policy.triggers.pool_reserve_drain = Some(crate::policy::PoolReserveDrainRule {
            max_reserve_drain_bps: 300,
        });
        policy.economics.max_exit_cost_bps = 2_000;
        policy.economics.reentry_slippage_bps = 0;
        policy.economics.tier0_safety_mult_bps = 10_000;
        policy.economics.tier1_safety_mult_bps = 10_000;
        policy.economics.tier2_safety_mult_bps = 10_000;
        policy.anti_griefing.flags = AntiGriefingFlags::from_bits(0);
        let store = SentinelStateStore::open(dir.path().join("partial.redb")).expect("store");
        let mut watchlist = WatchlistRegistry::new(Chain::Base);
        watchlist.watch_pool(token);
        watchlist.on_watchlist_ack(WatchlistAck {
            chain_id: Chain::Base.chain_id().0,
            revision: watchlist.revision(),
        });
        let mut engine = SentinelEngine::new(
            StateOverlayStack::new(pin, reader),
            store,
            policy,
            watchlist,
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        )
        .expect("engine");

        // Cache ONLY a 100% plan (missing 50% partial plan): must fail closed with E9110 instead
        // of silently attaching the 100% plan digest to a 50% partial intent!
        let mut full_plan = sample_hot_exit_plan(position_key, holder, pool, token, header);
        full_plan.custody_tier = GuardianCustodyTier::Tier0UnsignedWebhook;
        full_plan.estimated_slippage_base = U256::from(25_000u64);
        engine.upsert_hot_exit_plan(full_plan).expect("upsert 100%");

        let fee_env = sample_base_fee_env(now_secs);
        let probes = [PositionStateProbe::PoolTokenBalance {
            pool,
            token,
            fallback_storage_slot: Some(U256::from(1u64)),
            position_share_bps: 10_000,
            unit_price_base_num: U256::from(1u64), // v_pre = 1_000_000, delta_loss = 40_000
            unit_price_base_den: U256::from(1u64),
        }];
        let tiers = [BidTierSpec {
            label: "p90",
            priority_fee_per_gas_wei: 100_000_000,
            p_incl_bps: 10_000,
        }];
        let chain_sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(header.block_number),
        )
        .expect("chain sim");
        let eval_ctx = CandidateEvalContext {
            position_key,
            holder,
            confirmation_tier: ConfirmationTier::Tier0UnconfirmedMempool,
            now_unix_secs: now_secs,
            tx_summary: CandidateTxSummary {
                tx_hash: B256::repeat_byte(0xab),
                from: caller,
                to: Some(token),
                input: &[0xde, 0xad, 0xbe, 0xef],
                gas_limit: 200_000,
                access_list_addresses: &[],
                access_list_slots: &[],
                target_code_len: 10,
                target_age_blocks: 100,
                is_eip7702_delegated: false,
            },
            raw_calldata: &[0xde, 0xad, 0xbe, 0xef],
            target_code: &[],
            tx_input: CounterfactualTxInput::Structured {
                tx_hash: B256::repeat_byte(0xab),
                request: Box::new(ReplayTxRequest::eip1559_call(
                    caller,
                    token,
                    U256::ZERO,
                    bytes!("deadbeef"),
                    0,
                    200_000,
                    2_000_000_000,
                    100_000_000,
                )),
            },
            chain_sim,
            probes: &probes,
            fee_env: &fee_env,
            native_price: NativePriceQuote::per_eth(U256::from(1_000_000u64)),
            forgone_yield_base: U256::ZERO,
            reentry_gas_limit: 100_000,
            base_p_material_bps: 10_000,
            bid_tiers: &tiers,
            frontrun_preservation: FrontrunPreservation::DoesNotPreserve,
            standalone_credibility: None,
            guard_v2_address: None,
        };

        // Part (a): Missing 50% plan MUST fail closed with E9110 (never fall back to 100% plan!).
        let missing_err = engine
            .evaluate_candidate_tx(&eval_ctx)
            .await
            .expect_err("missing 50% partial plan must refuse 100% fallback");
        assert_eq!(missing_err.diag_code(), DiagCode::E9110);

        // Part (b): Insert 50% plan whose slippage cost is 25_000.
        // Full loss = 40_000 (> 25_000), but 50% scaled saved loss = 20_000 (< 25_000)!
        // Optimizer MUST suppress instead of justifying a 50% exit with 100% of loss!
        let mut partial_plan = sample_hot_exit_plan(position_key, holder, pool, token, header);
        partial_plan.key = HotExitCacheKey::new(position_key, 5_000);
        partial_plan.custody_tier = GuardianCustodyTier::Tier0UnsignedWebhook;
        partial_plan.estimated_slippage_base = U256::from(25_000u64);
        engine
            .upsert_hot_exit_plan(partial_plan)
            .expect("upsert 50% plan");

        let out = engine
            .evaluate_candidate_tx(&eval_ctx)
            .await
            .expect("marginal 50% partial exit evaluates cleanly");
        assert!(
            matches!(out, CandidateEvalOutcome::SuppressedAlertOnly { .. }),
            "50% partial exit with 20k scaled saved loss vs 25k cost must suppress, got {out:?}"
        );
    }

    #[tokio::test]
    async fn dispatch_rejects_cached_plan_with_mismatched_custody_tier_or_holder() {
        let dir = tempfile::tempdir().expect("tempdir");
        let harness = build_drain_harness(1_793_901_700);
        let mut engine = build_drain_engine(
            dir.path(),
            &harness,
            sample_policy("tier2_eoa_guardian"),
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        );

        // Replace cached plan with a Safe plan (lacking EOA NativeArg bounds): must fail closed!
        let safe_plan = sample_hot_exit_plan(
            harness.position_key,
            harness.holder,
            harness.pool,
            harness.token,
            harness.header,
        );
        assert_eq!(
            safe_plan.custody_tier,
            GuardianCustodyTier::Tier2SafePresigned
        );
        engine
            .upsert_hot_exit_plan(safe_plan)
            .expect("upsert Safe plan");

        let ctx = build_drain_eval_ctx(&harness, ConfirmationTier::Tier2CanonicalBlock);
        let tier_err = engine
            .evaluate_candidate_tx(&ctx)
            .await
            .expect_err("Safe plan must not attach to Tier2EoaGuardian intent");
        assert_eq!(tier_err.diag_code(), DiagCode::E9110);

        // Replace with EOA plan for a DIFFERENT holder: must fail closed!
        let mut wrong_holder_plan = sample_hot_exit_plan(
            harness.position_key,
            Address::repeat_byte(0x99),
            harness.pool,
            harness.token,
            harness.header,
        );
        wrong_holder_plan.custody_tier = GuardianCustodyTier::Tier2EoaGuardian;
        wrong_holder_plan.has_native_arg_bounds = true;
        engine
            .upsert_hot_exit_plan(wrong_holder_plan)
            .expect("upsert wrong-holder plan");
        let holder_err = engine
            .evaluate_candidate_tx(&ctx)
            .await
            .expect_err("wrong-holder plan must fail closed");
        assert_eq!(holder_err.diag_code(), DiagCode::E9110);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "unit test exercises durable redb persistence across failed and acknowledged UDS cancel"
    )]
    #[tokio::test]
    async fn reorg_cancellation_uuids_stay_durable_across_failed_cancel_and_clear_on_ack() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("reorg-cancel.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let secret = vec![0x66u8; 32];
        let now_secs = 1_793_901_700u64;

        let h100 = sample_base_header(100, 0xaa, 0x99, now_secs);
        let h99 = sample_base_header(99, 0x99, 0x88, now_secs.saturating_sub(2));
        let reader100 = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            OfflineWitnessSnapshot::pinned_to(h100),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let reader99 = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            OfflineWitnessSnapshot::pinned_to(h99),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let pin100 = OverlayPin::from_block_ref(
            h100.to_block_ref(),
            h100.base_fee_per_gas,
            B256::repeat_byte(0x33),
            0,
        );
        let store = SentinelStateStore::open(dir.path().join("reorg_dur.redb")).expect("store");
        let uuid = [0x42u8; 16];
        store
            .record_pending_replacement_uuid(Chain::Base.chain_id().0, h100.block_hash, uuid)
            .expect("record uuid");

        // No guardian listening yet -> first cancel attempt fails!
        let dispatcher = GuardianIntentDispatcher::new(GuardianDispatcherConfig {
            socket_path: sock_path.clone(),
            hmac_secret: Zeroizing::new(secret.clone()),
            allowed_peer_uids: Some(allowlist.clone()),
            request_timeout: Duration::from_millis(200),
            intent_ttl_secs: 10,
        })
        .expect("dispatcher");
        let mut engine = SentinelEngine::new(
            StateOverlayStack::new(pin100, reader100),
            store,
            sample_policy("tier2_safe_presigned"),
            WatchlistRegistry::new(Chain::Base),
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::AuthenticatedUds(dispatcher),
        )
        .expect("engine");

        let orphaned = vec![h100.to_block_ref()];
        let first_err = engine
            .on_chain_event(
                ChainFeedEvent::CanonicalReverted {
                    chain: Chain::Base,
                    reverted_blocks: orphaned.clone(),
                    reverted_to: h99.to_block_ref(),
                },
                Some(reader99),
                None,
                now_secs,
            )
            .await
            .expect_err("missing guardian must fail cancel");
        assert!(matches!(first_err, SentinelError::Io(_)));

        // Pending UUID MUST still be durably stored!
        assert_eq!(
            engine
                .pending_reorg_cancellation_uuids(h100.block_hash)
                .expect("peek uuids"),
            vec![uuid]
        );

        // Now start mock guardian returning Cancelled ack and retry!
        let listener = SecureUdsListener::bind(&sock_path, allowlist).expect("bind guardian");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept_verified().await.expect("accept cancel");
            let frame = read_hpmx_frame(&mut stream, MAX_GUARDIAN_FRAME_BYTES)
                .await
                .expect("read cancel");
            let cancel: ProtectionIntentCancel = frame.deserialize_payload().expect("decode");
            assert_eq!(cancel.replacement_uuids, vec![uuid]);
            let ack = ProtectionIntentAck {
                intent_seq: cancel.intent_seq,
                chain_id: cancel.chain_id,
                status: GuardianIntentStatus::Cancelled,
                diag_code: None,
                tx_hash: None,
                detail: "cancelled".to_owned(),
            };
            write_hpmx_rkyv(
                &mut stream,
                GUARDIAN_LANE_INTENT_ACK,
                HPMX_FLAG_RESPONSE,
                &ack,
                MAX_GUARDIAN_FRAME_BYTES,
            )
            .await
            .expect("write cancel ack");
        });

        let (cancels, acks) = engine
            .retry_pending_reorg_cancellations(&orphaned, now_secs + 1)
            .await
            .expect("retry cancel must succeed");
        assert_eq!(cancels.len(), 1);
        assert_eq!(acks.len(), 1);
        assert_eq!(
            acks.first().expect("one cancel ack").status,
            GuardianIntentStatus::Cancelled
        );
        assert!(
            engine
                .pending_reorg_cancellation_uuids(h100.block_hash)
                .expect("peek cleared")
                .is_empty(),
            "acknowledged UUIDs must be deleted after GuardianIntentStatus::Cancelled"
        );
        server.await.expect("mock guardian done");
    }

    #[tokio::test]
    async fn connection_refused_dispatch_does_not_charge_cooldown_or_budget_for_next_valid_exit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("reconcile-guardian.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let secret = vec![0x88u8; 32];
        let now_secs = 1_793_901_700u64;
        let harness = build_drain_harness(now_secs);

        let dispatcher = GuardianIntentDispatcher::new(GuardianDispatcherConfig {
            socket_path: sock_path.clone(),
            hmac_secret: Zeroizing::new(secret.clone()),
            allowed_peer_uids: Some(allowlist.clone()),
            request_timeout: Duration::from_millis(250),
            intent_ttl_secs: 10,
        })
        .expect("dispatcher");
        let mut engine = build_drain_engine(
            dir.path(),
            &harness,
            sample_policy("tier2_safe_presigned"),
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::AuthenticatedUds(dispatcher),
        );
        let ctx = build_drain_eval_ctx(&harness, ConfirmationTier::Tier2CanonicalBlock);

        // 1) Guardian offline -> connection refused (DefinitelyNotDelivered).
        let first_err = engine
            .evaluate_candidate_tx(&ctx)
            .await
            .expect_err("offline guardian must fail");
        assert!(matches!(first_err, SentinelError::Io(_)));

        // 2) Bring guardian online immediately (same timestamp -> would fail cooldown if charged!).
        let listener = SecureUdsListener::bind(&sock_path, allowlist).expect("bind guardian");
        let server = tokio::spawn(serve_single_guardian_intent(listener, secret, now_secs));

        let out = engine
            .evaluate_candidate_tx(&ctx)
            .await
            .expect("retry after connection-refused must NOT be blocked by cooldown or budget");
        let CandidateEvalOutcome::DispatchedGuardianIntent { intent, ack, .. } = out else {
            assert!(
                matches!(out, CandidateEvalOutcome::DispatchedGuardianIntent { .. }),
                "expected DispatchedGuardianIntent, got {out:?}"
            );
            return;
        };
        assert_eq!(
            intent.intent_seq, 2,
            "monotonic intent_seq must advance even across failed pre-send attempt"
        );
        assert_eq!(ack.status, GuardianIntentStatus::Submitted);
        server.await.expect("mock guardian done");
    }

    #[tokio::test]
    async fn shadow_mode_and_unqualified_policy_gated_never_alter_dispatch_regardless_of_ml_score()
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let onnx_sock = dir.path().join("onnx-shadow.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let listener = SecureUdsListener::bind(&onnx_sock, allowlist.clone()).expect("bind onnx");

        // Serve 2 extreme Tier-A verdicts (9800 bps malicious, then 0 bps benign) for the same
        // fresh wrapper under unqualified HCL `policy_gated` (capped to Shadow by D2-11!).
        let server = tokio::spawn(async move {
            for probs in [
                [200u16, 9_800, 0, 0, 0, 0, 0, 0],
                [10_000, 0, 0, 0, 0, 0, 0, 0],
            ] {
                let (mut stream, _) = listener.accept_verified().await.expect("accept shadow");
                let _ = read_hpmx_frame(&mut stream, hpm_exex_core::MAX_ONNX_FRAME_BYTES).await;
                let verdict = OnnxVerdict {
                    class_probs_bps: probs,
                    uncertainty_bps: 50,
                    top_frame_indices: [0; 4],
                    model_sha256: [0x22; 32],
                    inference_us: 70,
                };
                write_hpmx_rkyv(
                    &mut stream,
                    hpm_exex_core::ONNX_LANE_TIER_A,
                    HPMX_FLAG_RESPONSE,
                    &verdict,
                    hpm_exex_core::MAX_ONNX_FRAME_BYTES,
                )
                .await
                .expect("write shadow verdict");
            }
        });

        let onnx_client =
            crate::onnx_client::OnnxSidecarClient::new(crate::onnx_client::OnnxClientConfig {
                socket_path: onnx_sock,
                tier_a_timeout: Duration::from_millis(50),
                tier_b_timeout: Duration::from_millis(50),
                health_timeout: Duration::from_millis(50),
                allowed_peer_uids: Some(allowlist),
                expected_tier_a_sha256: Some([0x22; 32]),
                expected_tier_b_sha256: Some([0x22; 32]),
            });

        let harness = build_drain_harness(1_793_901_700);
        // HCL declares `policy_gated`, but engine starts with default `Shadow` rollout and no qualification!
        let mut engine = build_drain_engine(
            dir.path(),
            &harness,
            sample_policy_with_onnx("tier0_unsigned_webhook", "policy_gated"),
            OnnxInferenceBackend::UdsSidecar(Box::new(onnx_client)),
            GuardianDispatchTransport::Tier0UnsignedOnly,
        );
        assert_eq!(engine.effective_onnx_mode(), OnnxAssistMode::Shadow);

        let unknown_wrapper = address!("0x9000000000000000000000000000000000000099");
        let mut ctx = build_drain_eval_ctx(&harness, ConfirmationTier::Tier2CanonicalBlock);
        ctx.tx_summary.to = Some(unknown_wrapper);
        ctx.tx_summary.input = &[];
        ctx.tx_summary.gas_limit = 500_000;
        ctx.tx_summary.target_code_len = 64;
        ctx.tx_summary.target_age_blocks = 2;
        ctx.raw_calldata = &[];
        ctx.target_code = &[0x60, 0x00, 0x60, 0x00, 0xf4, 0x00];

        // Malicious 9800 bps score MUST still yield SkippedByPrefilter (telemetry only!)
        let out_high = engine
            .evaluate_candidate_tx(&ctx)
            .await
            .expect("shadow high score");
        assert!(matches!(out_high, CandidateEvalOutcome::SkippedByPrefilter));

        // Benign 0 bps score produces the EXACT same outcome!
        let out_low = engine
            .evaluate_candidate_tx(&ctx)
            .await
            .expect("shadow low score");
        assert!(matches!(out_low, CandidateEvalOutcome::SkippedByPrefilter));
        assert_eq!(engine.tier0_sink().emitted().len(), 0);
        assert!(
            engine
                .drain_warnings()
                .iter()
                .any(|w| w.diag_code() == DiagCode::W9150),
            "shadow mode must still record W9150 telemetry"
        );
        server.await.expect("shadow mock done");
    }

    #[expect(
        clippy::too_many_lines,
        reason = "unit test validates EIP-1559/EIP-7702 RLP extraction, prefilter access list, and Tier-A features"
    )]
    #[tokio::test]
    async fn mempool_prefilter_and_tier_a_extract_real_tx_features_access_list_and_eip7702() {
        use alloy_consensus::{Signed, TxEip1559, TxEip7702, TxEnvelope};
        use alloy_eips::eip2718::Encodable2718;
        use alloy_eips::eip2930::{AccessList, AccessListItem};
        use alloy_eips::eip7702::{Authorization, SignedAuthorization};
        use alloy_primitives::{Signature, TxKind};

        let dir = tempfile::tempdir().expect("tempdir");
        let now_secs = 1_793_901_700u64;
        let caller = address!("0x1000000000000000000000000000000000000001");
        let router = address!("0x2000000000000000000000000000000000000002");
        let watched_pool = address!("0x3000000000000000000000000000000000000003");
        let eip7702_target = address!("0x4000000000000000000000000000000000000004");
        let header = sample_base_header(25_000_000, 0x11, 0x10, now_secs);

        let mut snap = OfflineWitnessSnapshot::pinned_to(header);
        snap.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 7);
        snap.insert_contract(router, &[0x60, 0x00, 0xf4, 0x00], U256::ZERO, 1);
        // EIP-7702 delegation designator bytecode: 0xef0100 || 20-byte delegate address.
        let mut delegation_code = vec![0xef, 0x01, 0x00];
        delegation_code.extend_from_slice(router.as_slice());
        snap.insert_contract(eip7702_target, &delegation_code, U256::ZERO, 1);

        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let pin = OverlayPin::from_block_ref(
            header.to_block_ref(),
            header.base_fee_per_gas,
            B256::repeat_byte(0x33),
            0,
        );
        let store = SentinelStateStore::open(dir.path().join("mempool_feat.redb")).expect("store");
        let mut watchlist = WatchlistRegistry::new(Chain::Base);
        watchlist.watch_pool(watched_pool);
        let mut engine = SentinelEngine::new(
            StateOverlayStack::new(pin, reader),
            store,
            sample_policy("tier0_unsigned_webhook"),
            watchlist,
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        )
        .expect("engine");

        let dummy_sig = Signature::new(U256::from(1u64), U256::from(2u64), false);

        // 1) EIP-1559 tx targeting unwatched `router`, touching `watched_pool` via accessList!
        let tx_1559 = TxEip1559 {
            chain_id: Chain::Base.chain_id().0,
            nonce: 7,
            gas_limit: 500_000,
            max_fee_per_gas: 4_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000, // 2500 bps fee ratio!
            to: TxKind::Call(router),
            value: U256::from(2_000_000_000_000_000_000u128),
            input: bytes!("aabbccdd01020304"),
            access_list: AccessList(vec![AccessListItem {
                address: watched_pool,
                storage_keys: vec![B256::repeat_byte(0x05)],
            }]),
        };
        let env_1559 = TxEnvelope::Eip1559(Signed::new_unhashed(tx_1559, dummy_sig));
        let raw_1559 = Bytes::from(env_1559.encoded_2718());

        let screened = engine
            .on_chain_event(
                ChainFeedEvent::PendingMempoolTx {
                    chain: Chain::Base,
                    tx_hash: B256::repeat_byte(0xa1),
                    raw_eip2718: Bytes::clone(&raw_1559),
                    seen_at_unix_ms: 1_000,
                    from: caller,
                    to: Some(router),
                    nonce: 7,
                    max_fee_per_gas: 4_000_000_000,
                    max_priority_fee_per_gas: 1_000_000_000,
                    gas_limit: 500_000,
                },
                None,
                None,
                now_secs,
            )
            .await
            .expect("screen 1559");
        assert!(matches!(
            screened,
            ChainEventOutcome::PendingMempoolScreened {
                decision: PrefilterDecision::AdmitDirect {
                    matched_address: Some(addr),
                    ..
                },
                ..
            } if addr == watched_pool
        ));

        // 2) EIP-7702 tx to unwatched `eip7702_target` promotes to ProbeOnnxTierA!
        let auth = SignedAuthorization::new_unchecked(
            Authorization {
                chain_id: U256::from(Chain::Base.chain_id().0),
                address: router,
                nonce: 0,
            },
            0,
            U256::from(1u64),
            U256::from(2u64),
        );
        let tx_7702 = TxEip7702 {
            chain_id: Chain::Base.chain_id().0,
            nonce: 9,
            gas_limit: 500_000,
            max_fee_per_gas: 4_000_000_000,
            max_priority_fee_per_gas: 2_000_000_000, // 5000 bps ratio
            to: eip7702_target,
            value: U256::from(5_000_000_000_000_000_000u128),
            input: bytes!("11223344"),
            access_list: AccessList::default(),
            authorization_list: vec![auth],
        };
        let env_7702 = TxEnvelope::Eip7702(Signed::new_unhashed(tx_7702, dummy_sig));
        let raw_7702 = Bytes::from(env_7702.encoded_2718());

        let screened_7702 = engine
            .on_chain_event(
                ChainFeedEvent::PendingMempoolTx {
                    chain: Chain::Base,
                    tx_hash: B256::repeat_byte(0xa2),
                    raw_eip2718: Bytes::clone(&raw_7702),
                    seen_at_unix_ms: 2_000,
                    from: caller,
                    to: Some(eip7702_target),
                    nonce: 9,
                    max_fee_per_gas: 4_000_000_000,
                    max_priority_fee_per_gas: 2_000_000_000,
                    gas_limit: 500_000,
                },
                None,
                None,
                now_secs,
            )
            .await
            .expect("screen 7702");
        assert!(matches!(
            screened_7702,
            ChainEventOutcome::PendingMempoolScreened {
                decision: PrefilterDecision::ProbeOnnxTierA { .. },
                ..
            }
        ));

        // 3) Verify Tier-A feature builder populates real value, nonce, fee ratio, calldata,
        //    target_code_len (from overlay), watched pool bitmap, and EIP-7702 flag!
        let harness = build_drain_harness(now_secs);
        let mut ctx = build_drain_eval_ctx(&harness, ConfirmationTier::Tier0UnconfirmedMempool);
        ctx.tx_summary.to = Some(router);
        ctx.tx_summary.input = &[];
        ctx.raw_calldata = &[];
        ctx.target_code = &[];
        ctx.tx_input = CounterfactualTxInput::RawEip2718 {
            tx_hash: B256::repeat_byte(0xa1),
            raw_eip2718: raw_1559,
            sender_override: Some(caller),
        };
        let req_1559 = engine.build_tier_a_feature_request(&ctx);
        assert_eq!(req_1559.calldata_tokens[0], 0xaa);
        assert_eq!(req_1559.target_code_tokens[0], 0x60);
        assert_eq!(req_1559.tier_a_meta[0], 8); // calldata_len
        assert!(req_1559.tier_a_meta[4] > 0); // tx_value_wei log2_q8 > 0 (1.5 ETH)
        assert!(req_1559.tier_a_meta[5] > 0); // gas_limit log2_q8 > 0
        assert_eq!(req_1559.tier_a_meta[6], 2_500); // priority_fee_ratio_bps = 1g/4g = 2500
        assert!(req_1559.tier_a_meta[7] > 0); // sender_nonce=7 in Q8 fixed-point log2
        assert_eq!(req_1559.tier_a_meta[8], 4); // target_code_len from overlay
        assert!(req_1559.tier_a_meta[13] > 0); // touches_watched_pool_bitmap popcount > 0

        ctx.tx_summary.to = Some(eip7702_target);
        ctx.tx_input = CounterfactualTxInput::RawEip2718 {
            tx_hash: B256::repeat_byte(0xa2),
            raw_eip2718: raw_7702,
            sender_override: Some(caller),
        };
        let req_7702 = engine.build_tier_a_feature_request(&ctx);
        assert_eq!(req_7702.tier_a_meta[6], 5_000); // 2g/4g = 5000 bps
        assert!(req_7702.tier_a_meta[7] > req_1559.tier_a_meta[7]); // nonce 9 > nonce 7
        assert_eq!(req_7702.tier_a_meta[11], 1); // is_eip7702_delegated flag!
    }

    #[tokio::test]
    async fn multi_position_warm_tls_and_owned_batch_match_cold_single_execution() {
        let now_secs = 1_793_901_800;
        let harness = build_drain_harness(now_secs);
        let dir = tempfile::tempdir().expect("tempdir");
        let mut engine = build_drain_engine(
            dir.path(),
            &harness,
            sample_policy("tier0_unsigned_webhook"),
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        );

        let mut position_keys = Vec::with_capacity(10);
        for i in 1u8..=10 {
            let key = B256::repeat_byte(i);
            position_keys.push(key);
            let mut plan = sample_hot_exit_plan(
                key,
                harness.holder,
                harness.pool,
                harness.token,
                harness.header,
            );
            plan.custody_tier = engine.policy().custody_tier;
            engine
                .upsert_hot_exit_plan(plan)
                .expect("upsert hot exit plan");
        }
        for (idx, &key) in position_keys.iter().enumerate() {
            let mut eval =
                build_drain_eval_ctx(&harness, ConfirmationTier::Tier0UnconfirmedMempool);
            eval.position_key = key;
            let outcome = engine
                .evaluate_candidate_tx(&eval)
                .await
                .expect("eval position");
            assert!(
                matches!(
                    outcome,
                    CandidateEvalOutcome::DispatchedTier0Webhook { ref payload, .. }
                        if payload.unwind_pct_bps == 10_000
                ),
                "position {idx} must dispatch Tier0 webhook, got {outcome:?}"
            );
        }

        // Re-evaluating position #1 after cooldown MUST re-execute the EVM cleanly and dispatch.
        let mut repeat_eval =
            build_drain_eval_ctx(&harness, ConfirmationTier::Tier0UnconfirmedMempool);
        repeat_eval.position_key = position_keys.first().copied().expect("first key");
        repeat_eval.now_unix_secs = now_secs.saturating_add(601);
        let repeat_outcome = engine
            .evaluate_candidate_tx(&repeat_eval)
            .await
            .expect("repeat eval position 1");
        assert!(
            matches!(
                repeat_outcome,
                CandidateEvalOutcome::DispatchedTier0Webhook { ref payload, .. }
                    if payload.unwind_pct_bps == 10_000
            ),
            "repeat eval must re-execute EVM cleanly, got {repeat_outcome:?}"
        );
        assert_eq!(engine.tier0_sink().emitted().len(), 11);

        // Verify OwnedCounterfactualSimSession batch matches exact per-position results.
        let canonical = engine
            .shared_canonical_reader()
            .expect("canonical reader when no L1/L2 overlays");
        let watch_snapshot = engine.watch_snapshot();
        let triggers = engine.policy().triggers;
        let mut owned = crate::simulator::OwnedCounterfactualSimSession::new(
            engine.overlay_pin(),
            canonical,
            repeat_eval.chain_sim.share(),
        );
        let items: Vec<crate::simulator::PositionProbeBatchItem<'_>> = position_keys
            .iter()
            .map(|&key| crate::simulator::PositionProbeBatchItem {
                position_key: key,
                probes: &harness.probes,
                triggers: &triggers,
            })
            .collect();
        let batch = owned
            .simulate_counterfactual_tx_for_positions_with_snapshot(
                &repeat_eval.tx_input,
                &items,
                &watch_snapshot,
                engine.sim_config(),
            )
            .expect("owned multi-position batch");
        assert_eq!(batch.positions.len(), 10);
        for (pos_eval, &expected_key) in batch.positions.iter().zip(&position_keys) {
            assert_eq!(pos_eval.position_key, expected_key);
            assert!(pos_eval.delta_loss_base > U256::ZERO);
            assert_ne!(pos_eval.fired_triggers.len(), 0);
        }
    }

    fn make_reorg_block_ref(block_number: u64, salt: u8, now_secs: u64) -> BlockRef {
        let mut h = [0u8; 32];
        h[0] = salt;
        h[24..32].copy_from_slice(&block_number.to_be_bytes());
        let mut p = [0u8; 32];
        p[0] = salt;
        p[24..32].copy_from_slice(&block_number.saturating_sub(1).to_be_bytes());
        BlockRef {
            chain: Chain::Base,
            number: block_number,
            hash: B256::from(h),
            parent_hash: B256::from(p),
            state_root: B256::repeat_byte(0x22),
            timestamp: now_secs.saturating_add(block_number.saturating_mul(2)),
        }
    }

    fn seed_reorg_blocks_with_uuids(
        store: &SentinelStateStore,
        base_blk: u64,
        count: u64,
        salt: u8,
        now_secs: u64,
    ) -> Vec<BlockRef> {
        let chain_id = Chain::Base.chain_id().0;
        let mut blocks = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for i in 0..count {
            let blk = make_reorg_block_ref(base_blk.saturating_add(i), salt, now_secs);
            for slot in 0u8..2 {
                let mut uuid = [0u8; 16];
                uuid[..8].copy_from_slice(&blk.number.to_be_bytes());
                uuid[8] = salt;
                uuid[9] = slot;
                store
                    .record_pending_replacement_uuid(chain_id, blk.hash, uuid)
                    .expect("record uuid");
            }
            blocks.push(blk);
        }
        blocks
    }

    fn build_reorg_test_engine(
        store: SentinelStateStore,
        tip: BlockRef,
        policy_tier: &str,
        transport: GuardianDispatchTransport,
    ) -> SentinelEngine {
        let pin = OverlayPin::from_block_ref(tip, 1_000_000_000, B256::repeat_byte(0x33), 0);
        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            OfflineWitnessSnapshot::new(),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        SentinelEngine::new(
            StateOverlayStack::new(pin, reader),
            store,
            sample_policy(policy_tier),
            WatchlistRegistry::new(Chain::Base),
            OnnxInferenceBackend::Disabled,
            transport,
        )
        .expect("engine")
    }

    #[tokio::test]
    async fn reorg_cancel_batch_tier0_zero_orphan_r8_and_r64_parity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let now_secs = 1_793_902_000u64;
        let store = SentinelStateStore::open(dir.path().join("tier0_batch.redb")).expect("store");
        let tip = make_reorg_block_ref(1_000, 0x10, now_secs);
        let engine = build_reorg_test_engine(
            store,
            tip,
            "tier0_unsigned_webhook",
            GuardianDispatchTransport::Tier0UnsignedOnly,
        );

        // 1. Empty slice and non-seeded blocks execute zero write txns (seq stays 0).
        let (empty_c, empty_a) = engine
            .retry_pending_reorg_cancellations(&[], now_secs)
            .await
            .expect("empty slice");
        assert!(empty_c.is_empty() && empty_a.is_empty());
        let unseeded: Vec<BlockRef> = (0..8)
            .map(|i| make_reorg_block_ref(2_000u64.saturating_add(i), 0x11, now_secs))
            .collect();
        let (none_c, none_a) = engine
            .retry_pending_reorg_cancellations(&unseeded, now_secs)
            .await
            .expect("zero pending uuids");
        assert!(none_c.is_empty() && none_a.is_empty());
        assert_eq!(
            engine
                .state_store
                .current_intent_seq(Chain::Base.chain_id().0)
                .expect("seq stays 0"),
            0,
            "zero-orphan fast path must not allocate intent_seq"
        );

        // 2. R=8 (with a duplicate block entry) -> exact 8 cancels, seq 1..=8, all cleared.
        let mut r8 = seed_reorg_blocks_with_uuids(&engine.state_store, 5_000, 8, 0x12, now_secs);
        if let Some(&first) = r8.first() {
            r8.push(first);
        }
        let (c8, a8) = engine
            .retry_pending_reorg_cancellations(&r8, now_secs)
            .await
            .expect("r8 tier0");
        assert_eq!(c8.len(), 8);
        assert_eq!(a8.len(), 0);
        for (idx, cancel) in c8.iter().enumerate() {
            let expected_seq = u64::try_from(idx).unwrap_or(0).saturating_add(1);
            assert_eq!(cancel.intent_seq, expected_seq);
            assert_eq!(cancel.replacement_uuids.len(), 2);
            let h = B256::from(cancel.orphaned_block_hash.0);
            assert_eq!(
                engine
                    .pending_reorg_cancellation_uuids(h)
                    .expect("cleared")
                    .len(),
                0
            );
        }

        // 3. R=64 deep reorg -> exact 64 cancels, seq 9..=72, all cleared.
        let r64 = seed_reorg_blocks_with_uuids(&engine.state_store, 6_000, 64, 0x13, now_secs);
        let (c64, a64) = engine
            .retry_pending_reorg_cancellations(&r64, now_secs)
            .await
            .expect("r64 tier0");
        assert_eq!(c64.len(), 64);
        assert_eq!(a64.len(), 0);
        assert_eq!(c64.first().map(|c| c.intent_seq), Some(9));
        assert_eq!(c64.last().map(|c| c.intent_seq), Some(72));
        for blk in &r64 {
            assert_eq!(
                engine
                    .pending_reorg_cancellation_uuids(blk.hash)
                    .expect("r64 cleared")
                    .len(),
                0
            );
        }
    }

    async fn run_reorg_cancel_batch_uds_ipc_case(count: u64) {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join(format!("batch-cancel-{count}.sock"));
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let secret = vec![0x51u8; 32];
        let now_secs = 1_793_902_100u64;

        let store = SentinelStateStore::open(dir.path().join("ipc_batch.redb")).expect("store");
        let blocks = seed_reorg_blocks_with_uuids(&store, 10_000, count, 0x21, now_secs);
        let tip = blocks.last().copied().expect("non-empty");
        let dispatcher = GuardianIntentDispatcher::new(GuardianDispatcherConfig {
            socket_path: sock_path.clone(),
            hmac_secret: Zeroizing::new(secret),
            allowed_peer_uids: Some(allowlist.clone()),
            request_timeout: Duration::from_secs(2),
            intent_ttl_secs: 10,
        })
        .expect("dispatcher");
        let engine = build_reorg_test_engine(
            store,
            tip,
            "tier2_safe_presigned",
            GuardianDispatchTransport::AuthenticatedUds(dispatcher),
        );

        let listener = SecureUdsListener::bind(&sock_path, allowlist).expect("bind");
        let server = tokio::spawn(async move {
            for expected_seq in 1..=count {
                let (mut stream, _) = listener.accept_verified().await.expect("accept");
                let frame = read_hpmx_frame(&mut stream, MAX_GUARDIAN_FRAME_BYTES)
                    .await
                    .expect("read cancel");
                let cancel: ProtectionIntentCancel = frame.deserialize_payload().expect("decode");
                assert_eq!(cancel.intent_seq, expected_seq);
                assert_eq!(cancel.replacement_uuids.len(), 2);
                let ack = ProtectionIntentAck {
                    intent_seq: cancel.intent_seq,
                    chain_id: cancel.chain_id,
                    status: GuardianIntentStatus::Cancelled,
                    diag_code: None,
                    tx_hash: None,
                    detail: "cancelled".to_owned(),
                };
                write_hpmx_rkyv(
                    &mut stream,
                    GUARDIAN_LANE_INTENT_ACK,
                    HPMX_FLAG_RESPONSE,
                    &ack,
                    MAX_GUARDIAN_FRAME_BYTES,
                )
                .await
                .expect("write ack");
            }
        });

        let (cancels, acks) = engine
            .retry_pending_reorg_cancellations(&blocks, now_secs)
            .await
            .expect("ipc batch cancel");
        assert_eq!(cancels.len(), usize::try_from(count).unwrap_or(0));
        assert_eq!(acks.len(), usize::try_from(count).unwrap_or(0));
        for blk in &blocks {
            assert_eq!(
                engine
                    .pending_reorg_cancellation_uuids(blk.hash)
                    .expect("ipc cleared")
                    .len(),
                0
            );
        }
        server.await.expect("server clean");
    }

    // Keep separate runtimes so synchronous fixture writes cannot stall the other
    // case's acknowledgement while its request timeout is running.
    #[tokio::test]
    async fn reorg_cancel_batch_uds_ipc_r8_preserves_order_and_clears_store() {
        run_reorg_cancel_batch_uds_ipc_case(8).await;
    }

    #[tokio::test]
    async fn reorg_cancel_batch_uds_ipc_r64_preserves_order_and_clears_store() {
        run_reorg_cancel_batch_uds_ipc_case(64).await;
    }

    async fn serve_cancel_statuses(
        listener: SecureUdsListener,
        statuses: Vec<GuardianIntentStatus>,
    ) {
        for status in statuses {
            let (mut stream, _) = listener.accept_verified().await.expect("accept");
            let frame = read_hpmx_frame(&mut stream, MAX_GUARDIAN_FRAME_BYTES)
                .await
                .expect("read cancel");
            let cancel: ProtectionIntentCancel = frame.deserialize_payload().expect("decode");
            let ack = ProtectionIntentAck {
                intent_seq: cancel.intent_seq,
                chain_id: cancel.chain_id,
                status,
                diag_code: None,
                tx_hash: None,
                detail: format!("status={status:?}"),
            };
            write_hpmx_rkyv(
                &mut stream,
                GUARDIAN_LANE_INTENT_ACK,
                HPMX_FLAG_RESPONSE,
                &ack,
                MAX_GUARDIAN_FRAME_BYTES,
            )
            .await
            .expect("write ack");
        }
    }

    #[tokio::test]
    async fn reorg_cancel_batch_ipc_partial_failure_acks_cancelled_and_retains_unacked_uuids() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("partial-cancel.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let secret = vec![0x62u8; 32];
        let now_secs = 1_793_902_200u64;

        let store = SentinelStateStore::open(dir.path().join("partial.redb")).expect("store");
        let blocks = seed_reorg_blocks_with_uuids(&store, 20_000, 6, 0x31, now_secs);
        let tip = blocks.last().copied().expect("tip");
        let dispatcher = GuardianIntentDispatcher::new(GuardianDispatcherConfig {
            socket_path: sock_path.clone(),
            hmac_secret: Zeroizing::new(secret),
            allowed_peer_uids: Some(allowlist.clone()),
            request_timeout: Duration::from_millis(300),
            intent_ttl_secs: 10,
        })
        .expect("dispatcher");
        let engine = build_reorg_test_engine(
            store,
            tip,
            "tier2_safe_presigned",
            GuardianDispatchTransport::AuthenticatedUds(dispatcher),
        );

        // Phase A: B0, B1 return Cancelled; B2 returns RejectedAuth (non-Cancelled!).
        // D2-08: B0..B1 MUST be atomically acked; B2..B5 MUST stay persisted in redb!
        let listener_a = SecureUdsListener::bind(&sock_path, allowlist.clone()).expect("bind a");
        let srv_a = tokio::spawn(serve_cancel_statuses(
            listener_a,
            vec![
                GuardianIntentStatus::Cancelled,
                GuardianIntentStatus::Cancelled,
                GuardianIntentStatus::RejectedAuth,
            ],
        ));
        let err_a = engine
            .retry_pending_reorg_cancellations(&blocks, now_secs)
            .await
            .expect_err("non-Cancelled status must fail");
        assert!(matches!(err_a, SentinelError::GuardianIpcAuthFailed(_)));
        srv_a.await.expect("srv_a done");
        for (idx, blk) in blocks.iter().enumerate() {
            let rem = engine
                .pending_reorg_cancellation_uuids(blk.hash)
                .expect("peek phase A");
            if idx < 2 {
                assert!(rem.is_empty(), "Cancelled block {idx} must be acked");
            } else {
                assert_eq!(rem.len(), 2, "unacked block {idx} must remain durable");
            }
        }

        // Phase B: B2, B3 return Cancelled; listener drops before B4 (transport IO failure!).
        // D2-08: B2..B3 MUST be acked; B4..B5 MUST remain persisted in redb!
        let _ = std::fs::remove_file(&sock_path);
        let listener_b = SecureUdsListener::bind(&sock_path, allowlist.clone()).expect("bind b");
        let srv_b = tokio::spawn(serve_cancel_statuses(
            listener_b,
            vec![
                GuardianIntentStatus::Cancelled,
                GuardianIntentStatus::Cancelled,
            ],
        ));
        let err_b = engine
            .retry_pending_reorg_cancellations(&blocks, now_secs.saturating_add(1))
            .await
            .expect_err("listener drop mid-batch must fail");
        assert!(matches!(err_b, SentinelError::Io(_)));
        srv_b.await.expect("srv_b done");
        for (idx, blk) in blocks.iter().enumerate() {
            let rem = engine
                .pending_reorg_cancellation_uuids(blk.hash)
                .expect("peek phase B");
            if idx < 4 {
                assert!(rem.is_empty(), "Cancelled block {idx} must be acked");
            } else {
                assert_eq!(rem.len(), 2, "failed block {idx} must remain durable");
            }
        }

        // Phase C: Final retry cancels remaining B4, B5 with strictly monotonic intent_seq.
        let _ = std::fs::remove_file(&sock_path);
        let listener_c = SecureUdsListener::bind(&sock_path, allowlist).expect("bind c");
        let srv_c = tokio::spawn(serve_cancel_statuses(
            listener_c,
            vec![
                GuardianIntentStatus::Cancelled,
                GuardianIntentStatus::Cancelled,
            ],
        ));
        let (final_c, final_a) = engine
            .retry_pending_reorg_cancellations(&blocks, now_secs.saturating_add(2))
            .await
            .expect("final retry must clear remaining blocks");
        srv_c.await.expect("srv_c done");
        assert_eq!(final_c.len(), 2);
        assert_eq!(final_a.len(), 2);
        // Phase A reserved 6 (1..=6), Phase B reserved 4 (7..=10), Phase C reserved 2 (11..=12)!
        assert_eq!(final_c.first().map(|c| c.intent_seq), Some(11));
        assert_eq!(final_c.get(1).map(|c| c.intent_seq), Some(12));
        for blk in &blocks {
            assert_eq!(
                engine
                    .pending_reorg_cancellation_uuids(blk.hash)
                    .expect("all cleared")
                    .len(),
                0
            );
        }
    }

    /// Reference Stage-1 pending mempool screener matching pre-optimization behavior 1:1.
    fn reference_screen_pending_mempool(
        engine: &SentinelEngine,
        tx_hash: B256,
        raw_eip2718: &[u8],
        from: Address,
        to: Option<Address>,
        gas_limit: u64,
    ) -> PrefilterDecision {
        let parsed = extract_eip2718_tx_features(raw_eip2718);
        let (target_code_len, target_eip7702) = inspect_target_account_overlay(&engine.overlay, to);
        let (_, from_eip7702) = inspect_target_account_overlay(&engine.overlay, Some(from));
        let is_eip7702_delegated =
            target_eip7702 || from_eip7702 || parsed.has_eip7702_authorizations;
        let target_age_blocks = if to.is_some_and(|t| engine.fresh_contracts.contains(&t)) {
            0
        } else {
            u64::MAX
        };
        let summary = CandidateTxSummary {
            tx_hash,
            from,
            to,
            input: parsed.input,
            gas_limit,
            access_list_addresses: &parsed.access_list_addresses,
            access_list_slots: &parsed.access_list_slots,
            target_code_len,
            target_age_blocks,
            is_eip7702_delegated,
        };
        engine.watchlist.filter_tx(&summary)
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive differential parity test covering all EIP-2718/legacy/OP-deposit tx kinds and edge cases"
    )]
    async fn mempool_fast_prefilter_differential_parity_across_all_tx_kinds() {
        use alloy_consensus::{Signed, TxEip1559, TxEip2930, TxEip7702, TxEnvelope, TxLegacy};
        use alloy_eips::eip2718::Encodable2718 as _;
        use alloy_eips::eip2930::{AccessList, AccessListItem};
        use alloy_eips::eip7702::{Authorization, SignedAuthorization};
        use alloy_primitives::{Signature, TxKind};

        let now_secs = 1_793_902_000;
        let dir = tempfile::tempdir().expect("tempdir");
        let header = SnapshotHeader {
            chain: Chain::Base,
            block_number: 64_100_000,
            block_hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x10),
            state_root: B256::repeat_byte(0x12),
            timestamp: now_secs,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: None,
            prevrandao: Some(B256::repeat_byte(0x13)),
        };
        let pin = OverlayPin::from_block_ref(
            header.to_block_ref(),
            header.base_fee_per_gas,
            B256::repeat_byte(0x13),
            0,
        );

        let watched_pool = address!("0x1000000000000000000000000000000000000001");
        let watched_sender = address!("0x1000000000000000000000000000000000000002");
        let watched_slot_target = address!("0x1000000000000000000000000000000000000003");
        let watched_slot = B256::repeat_byte(0x77);
        let watched_proxy_router = address!("0x1000000000000000000000000000000000000004");
        let watched_oracle = address!("0x1000000000000000000000000000000000000005");
        let watched_bridge = address!("0x1000000000000000000000000000000000000006");
        let watched_token = address!("0x1000000000000000000000000000000000000007");
        let pinned_router = address!("0x2000000000000000000000000000000000000001");
        let fresh_wrapper = address!("0x2000000000000000000000000000000000000002");
        let eip7702_target = address!("0x2000000000000000000000000000000000000003");
        let eip7702_sender = address!("0x2000000000000000000000000000000000000004");
        let plain_eoa = address!("0x3000000000000000000000000000000000000001");
        let plain_eoa_2 = address!("0x3000000000000000000000000000000000000002");

        let mut witness = OfflineWitnessSnapshot::pinned_to(header);
        witness.insert_eoa(plain_eoa, U256::from(10u64), 0);
        witness.insert_eoa(plain_eoa_2, U256::from(10u64), 0);
        witness.insert_eoa(watched_sender, U256::from(10u64), 0);
        let _ = witness.insert_contract(
            pinned_router,
            &[0x60, 0x00, 0x60, 0x00, 0xf3],
            U256::ZERO,
            1,
        );
        let _ = witness.insert_contract(
            fresh_wrapper,
            &[0x60, 0x01, 0x60, 0x00, 0xf3],
            U256::ZERO,
            1,
        );
        let mut del_code = Vec::from(EIP7702_DELEGATION_PREFIX);
        del_code.extend_from_slice(pinned_router.as_slice());
        let _ = witness.insert_contract(eip7702_target, &del_code, U256::ZERO, 1);
        let _ = witness.insert_contract(eip7702_sender, &del_code, U256::from(1u64), 2);

        let mut watchlist = WatchlistRegistry::new(Chain::Base);
        watchlist.watch_pool(watched_pool);
        watchlist.watch_protocol_or_proxy(watched_proxy_router);
        watchlist.watch_oracle(watched_oracle);
        watchlist.watch_bridge(watched_bridge);
        watchlist.watch_token(watched_token);
        watchlist.watch_custody_account(watched_sender);
        watchlist.watch_storage_slot(watched_slot_target, watched_slot);
        watchlist.register_manifest_pinned_target(pinned_router);

        let overlay = StateOverlayStack::new(
            pin,
            CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
                witness,
                WitnessMissPolicy::AllowEmptyAccountLookup,
            )),
        );
        let store = SentinelStateStore::open(dir.path().join("parity.redb")).expect("store");
        let mut engine = SentinelEngine::new(
            overlay,
            store,
            sample_policy("tier0_unsigned_webhook"),
            watchlist,
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        )
        .expect("engine");
        engine.register_fresh_contract(fresh_wrapper);

        let sig = Signature::test_signature();
        let pause_calldata = bytes!("8456cb59"); // critical selector: pause()
        let transfer_calldata = bytes!("a9059cbb00000000");

        let mk_legacy = |to: Option<Address>, gas: u64, input: Bytes| -> Bytes {
            let tx = TxLegacy {
                chain_id: Some(Chain::Base.chain_id().0),
                nonce: 1,
                gas_price: 1_000_000_000,
                gas_limit: gas,
                to: to.map_or(TxKind::Create, TxKind::Call),
                value: U256::ZERO,
                input,
            };
            Bytes::from(TxEnvelope::Legacy(Signed::new_unhashed(tx, sig)).encoded_2718())
        };
        let mk_2930 = |to: Option<Address>, gas: u64, al: AccessList| -> Bytes {
            let tx = TxEip2930 {
                chain_id: Chain::Base.chain_id().0,
                nonce: 1,
                gas_price: 1_000_000_000,
                gas_limit: gas,
                to: to.map_or(TxKind::Create, TxKind::Call),
                value: U256::ZERO,
                access_list: al,
                input: transfer_calldata.clone(),
            };
            Bytes::from(TxEnvelope::Eip2930(Signed::new_unhashed(tx, sig)).encoded_2718())
        };
        let mk_1559 = |to: Option<Address>, gas: u64, input: Bytes, al: AccessList| -> Bytes {
            let tx = TxEip1559 {
                chain_id: Chain::Base.chain_id().0,
                nonce: 1,
                gas_limit: gas,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 100_000_000,
                to: to.map_or(TxKind::Create, TxKind::Call),
                value: U256::ZERO,
                access_list: al,
                input,
            };
            Bytes::from(TxEnvelope::Eip1559(Signed::new_unhashed(tx, sig)).encoded_2718())
        };
        let mk_7702_al = |to: Address, gas: u64, al: AccessList| -> Bytes {
            let auth = SignedAuthorization::new_unchecked(
                Authorization {
                    chain_id: U256::from(Chain::Base.chain_id().0),
                    address: pinned_router,
                    nonce: 0,
                },
                0,
                U256::from(1u64),
                U256::from(2u64),
            );
            let tx = TxEip7702 {
                chain_id: Chain::Base.chain_id().0,
                nonce: 1,
                gas_limit: gas,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 100_000_000,
                to,
                value: U256::ZERO,
                access_list: al,
                authorization_list: vec![auth],
                input: transfer_calldata.clone(),
            };
            Bytes::from(TxEnvelope::Eip7702(Signed::new_unhashed(tx, sig)).encoded_2718())
        };
        let mk_7702 =
            |to: Address, gas: u64| -> Bytes { mk_7702_al(to, gas, AccessList::default()) };
        let mk_4844_al = |to: Address, gas: u64, al: AccessList| -> Bytes {
            let tx = alloy_consensus::TxEip4844 {
                chain_id: Chain::Base.chain_id().0,
                nonce: 1,
                gas_limit: gas,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 100_000_000,
                to,
                value: U256::ZERO,
                access_list: al,
                blob_versioned_hashes: vec![B256::repeat_byte(0x01)],
                max_fee_per_blob_gas: 1_000_000_000,
                input: transfer_calldata.clone(),
            };
            Bytes::from(
                TxEnvelope::Eip4844(Signed::new_unhashed(
                    alloy_consensus::TxEip4844Variant::TxEip4844(tx),
                    sig,
                ))
                .encoded_2718(),
            )
        };
        // Minimal valid OP deposit tx (type 0x7e) with 8 RLP fields (input at index 7).
        let op_deposit_raw =
            Bytes::from_static(&[0x7e, 0xc8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80]);

        // Spill SmallVec<[_; 8]> (>8 access-list entries) with watched pool at index 11.
        let mut spilled_items = Vec::new();
        for k in 0u8..11 {
            spilled_items.push(AccessListItem {
                address: Address::repeat_byte(0x40u8.saturating_add(k)),
                storage_keys: vec![B256::repeat_byte(k)],
            });
        }
        spilled_items.push(AccessListItem {
            address: watched_pool,
            storage_keys: vec![B256::repeat_byte(0xaa)],
        });
        let spilled_al = AccessList(spilled_items);

        let cases: Vec<(&str, Address, Option<Address>, u64, Bytes)> = vec![
            (
                "legacy_lowgas_unwatched",
                plain_eoa,
                Some(plain_eoa_2),
                21_000,
                mk_legacy(Some(plain_eoa_2), 21_000, Bytes::new()),
            ),
            (
                "legacy_lowgas_watched_to_crit",
                plain_eoa,
                Some(watched_pool),
                65_000,
                mk_legacy(Some(watched_pool), 65_000, pause_calldata.clone()),
            ),
            (
                "legacy_lowgas_watched_from",
                watched_sender,
                Some(plain_eoa_2),
                21_000,
                mk_legacy(Some(plain_eoa_2), 21_000, Bytes::new()),
            ),
            (
                "op_deposit_lowgas_unwatched",
                plain_eoa,
                Some(plain_eoa_2),
                50_000,
                op_deposit_raw.clone(),
            ),
            (
                "op_deposit_lowgas_watched_to",
                plain_eoa,
                Some(watched_pool),
                50_000,
                op_deposit_raw,
            ),
            (
                "eip2930_lowgas_watched_al_addr",
                plain_eoa,
                Some(pinned_router),
                80_000,
                mk_2930(
                    Some(pinned_router),
                    80_000,
                    AccessList(vec![AccessListItem {
                        address: watched_pool,
                        storage_keys: Vec::new(),
                    }]),
                ),
            ),
            (
                "eip1559_lowgas_unwatched_empty_al",
                plain_eoa,
                Some(pinned_router),
                65_000,
                mk_1559(
                    Some(pinned_router),
                    65_000,
                    transfer_calldata.clone(),
                    AccessList::default(),
                ),
            ),
            (
                "eip1559_lowgas_watched_slot",
                plain_eoa,
                Some(pinned_router),
                65_000,
                mk_1559(
                    Some(pinned_router),
                    65_000,
                    transfer_calldata.clone(),
                    AccessList(vec![AccessListItem {
                        address: watched_slot_target,
                        storage_keys: vec![watched_slot],
                    }]),
                ),
            ),
            (
                "eip1559_lowgas_spilled_al",
                plain_eoa,
                Some(pinned_router),
                90_000,
                mk_1559(
                    Some(pinned_router),
                    90_000,
                    transfer_calldata.clone(),
                    spilled_al,
                ),
            ),
            (
                "eip1559_lowgas_create",
                plain_eoa,
                None,
                80_000,
                mk_1559(None, 80_000, Bytes::new(), AccessList::default()),
            ),
            (
                "eip1559_highgas_create",
                plain_eoa,
                None,
                250_000,
                mk_1559(None, 250_000, Bytes::new(), AccessList::default()),
            ),
            (
                "eip1559_lowgas_fresh_wrapper",
                plain_eoa,
                Some(fresh_wrapper),
                80_000,
                mk_1559(
                    Some(fresh_wrapper),
                    80_000,
                    transfer_calldata.clone(),
                    AccessList::default(),
                ),
            ),
            (
                "eip1559_highgas_fresh_wrapper",
                plain_eoa,
                Some(fresh_wrapper),
                250_000,
                mk_1559(
                    Some(fresh_wrapper),
                    250_000,
                    transfer_calldata.clone(),
                    AccessList::default(),
                ),
            ),
            (
                "eip1559_highgas_pinned_router",
                plain_eoa,
                Some(pinned_router),
                250_000,
                mk_1559(
                    Some(pinned_router),
                    250_000,
                    transfer_calldata.clone(),
                    AccessList::default(),
                ),
            ),
            (
                "eip1559_highgas_eip7702_target",
                plain_eoa,
                Some(eip7702_target),
                250_000,
                mk_1559(
                    Some(eip7702_target),
                    250_000,
                    transfer_calldata.clone(),
                    AccessList::default(),
                ),
            ),
            (
                "eip1559_highgas_eip7702_sender",
                eip7702_sender,
                Some(pinned_router),
                250_000,
                mk_1559(
                    Some(pinned_router),
                    250_000,
                    transfer_calldata.clone(),
                    AccessList::default(),
                ),
            ),
            (
                "eip7702_lowgas_with_auth",
                plain_eoa,
                Some(pinned_router),
                80_000,
                mk_7702(pinned_router, 80_000),
            ),
            (
                "eip7702_highgas_with_auth",
                plain_eoa,
                Some(pinned_router),
                250_000,
                mk_7702(pinned_router, 250_000),
            ),
            (
                "legacy_lowgas_watched_proxy_router",
                plain_eoa,
                Some(watched_proxy_router),
                45_000,
                mk_legacy(Some(watched_proxy_router), 45_000, pause_calldata.clone()),
            ),
            (
                "legacy_lowgas_watched_oracle",
                plain_eoa,
                Some(watched_oracle),
                45_000,
                mk_legacy(Some(watched_oracle), 45_000, transfer_calldata.clone()),
            ),
            (
                "legacy_lowgas_watched_bridge",
                plain_eoa,
                Some(watched_bridge),
                45_000,
                mk_legacy(Some(watched_bridge), 45_000, transfer_calldata.clone()),
            ),
            (
                "legacy_lowgas_watched_token",
                plain_eoa,
                Some(watched_token),
                45_000,
                mk_legacy(Some(watched_token), 45_000, transfer_calldata.clone()),
            ),
            (
                "legacy_exact_threshold_create",
                plain_eoa,
                None,
                WRAPPER_PROMOTION_MIN_GAS_LIMIT,
                mk_legacy(None, WRAPPER_PROMOTION_MIN_GAS_LIMIT, Bytes::new()),
            ),
            (
                "legacy_below_threshold_create",
                plain_eoa,
                None,
                WRAPPER_PROMOTION_MIN_GAS_LIMIT.saturating_sub(1),
                mk_legacy(
                    None,
                    WRAPPER_PROMOTION_MIN_GAS_LIMIT.saturating_sub(1),
                    Bytes::new(),
                ),
            ),
            (
                "eip4844_lowgas_watched_al_proxy",
                plain_eoa,
                Some(pinned_router),
                70_000,
                mk_4844_al(
                    pinned_router,
                    70_000,
                    AccessList(vec![AccessListItem {
                        address: watched_proxy_router,
                        storage_keys: Vec::new(),
                    }]),
                ),
            ),
            (
                "eip7702_lowgas_watched_al_slot",
                plain_eoa,
                Some(pinned_router),
                70_000,
                mk_7702_al(
                    pinned_router,
                    70_000,
                    AccessList(vec![AccessListItem {
                        address: watched_slot_target,
                        storage_keys: vec![watched_slot],
                    }]),
                ),
            ),
        ];

        let mut non_skip_hits = 0_usize;
        for (idx, (label, from, to, gas_limit, raw)) in cases.into_iter().enumerate() {
            let tx_hash = B256::repeat_byte(u8::try_from(idx.saturating_add(1)).expect("idx"));
            let expected = reference_screen_pending_mempool(
                &engine,
                tx_hash,
                raw.as_ref(),
                from,
                to,
                gas_limit,
            );
            let outcome = engine
                .on_chain_event(
                    ChainFeedEvent::PendingMempoolTx {
                        chain: Chain::Base,
                        tx_hash,
                        raw_eip2718: raw,
                        seen_at_unix_ms: 1_000u64.saturating_add(u64::try_from(idx).expect("idx")),
                        from,
                        to,
                        nonce: 1,
                        max_fee_per_gas: 2_000_000_000,
                        max_priority_fee_per_gas: 100_000_000,
                        gas_limit,
                    },
                    None,
                    None,
                    now_secs,
                )
                .await
                .expect("screen");
            if !matches!(expected, PrefilterDecision::Skip) {
                non_skip_hits = non_skip_hits.saturating_add(1);
                assert!(
                    !matches!(
                        outcome,
                        ChainEventOutcome::PendingMempoolScreened {
                            decision: PrefilterDecision::Skip,
                            ..
                        }
                    ),
                    "ZERO-FALSE-NEGATIVE VIOLATION on {label}: fast prefilter skipped threat (expected {expected:?})"
                );
            }
            assert!(
                matches!(
                    outcome,
                    ChainEventOutcome::PendingMempoolScreened { ref decision, .. }
                        if *decision == expected
                ),
                "parity mismatch for case {label}: got {outcome:?}, expected {expected:?}"
            );
        }
        assert!(
            non_skip_hits >= 15,
            "expected >= 15 threat/escalation cases verified with 0 false negatives, got {non_skip_hits}"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end cache hit/miss, mempool bypass, commit/revert/preconf invalidation, and capacity bound verification"
    )]
    async fn mempool_account_meta_cache_invalidation_bypass_and_bounds() {
        use std::sync::mpsc;
        use std::thread;

        use alloy_consensus::{Signed, TxEip1559, TxEnvelope};
        use alloy_eips::eip2718::Encodable2718 as _;
        use alloy_eips::eip2930::AccessList;
        use alloy_primitives::{Signature, TxKind};
        use hpm_exex_core::{MdbxSnapshotHandle, StateReadRequest};
        use hpm_sim::{CoWStateDelta, SimAccountInfo, SimBytecode};

        let now_secs = 1_793_902_500;
        let dir = tempfile::tempdir().expect("tempdir");
        let h0 = SnapshotHeader {
            chain: Chain::Base,
            block_number: 64_200_000,
            block_hash: B256::repeat_byte(0x21),
            parent_hash: B256::repeat_byte(0x20),
            state_root: B256::repeat_byte(0x22),
            timestamp: now_secs,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: None,
            prevrandao: Some(B256::repeat_byte(0x23)),
        };
        let pin0 = OverlayPin::from_block_ref(
            h0.to_block_ref(),
            h0.base_fee_per_gas,
            B256::repeat_byte(0x23),
            0,
        );

        let sender = address!("0x4000000000000000000000000000000000000001");
        let contract_a = address!("0x4000000000000000000000000000000000000002");
        let contract_b = address!("0x4000000000000000000000000000000000000003");
        let mutating_target = address!("0x4000000000000000000000000000000000000004");
        let delegate_impl = address!("0x4000000000000000000000000000000000000005");

        let shared_code = vec![0x60u8, 0x00, 0x60, 0x00, 0xf3];
        let mut del_code = Vec::from(EIP7702_DELEGATION_PREFIX);
        del_code.extend_from_slice(delegate_impl.as_slice());

        let mut witness0 = OfflineWitnessSnapshot::pinned_to(h0);
        witness0.insert_eoa(sender, U256::from(100u64), 0);
        witness0.insert_eoa(mutating_target, U256::from(10u64), 0);
        let _ = witness0.insert_contract(contract_a, &shared_code, U256::ZERO, 1);
        let _ = witness0.insert_contract(contract_b, &shared_code, U256::ZERO, 1);
        let db0 = Arc::new(OfflineWitnessDb::new(
            witness0.clone(),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));

        let acct_reads = Arc::new(AtomicU64::new(0));
        let code_reads = Arc::new(AtomicU64::new(0));
        let (tx, rx) = mpsc::sync_channel::<StateReadRequest>(64);
        let db_worker = Arc::clone(&db0);
        let acct_c = Arc::clone(&acct_reads);
        let code_c = Arc::clone(&code_reads);
        let worker = thread::spawn(move || {
            while let Ok(req) = rx.recv() {
                match req {
                    StateReadRequest::BasicAccount { address, reply } => {
                        acct_c.fetch_add(1, Ordering::SeqCst);
                        let _ = reply.send(db_worker.basic_account(address));
                    }
                    StateReadRequest::CodeByHash { code_hash, reply } => {
                        code_c.fetch_add(1, Ordering::SeqCst);
                        let _ = reply.send(db_worker.code_by_hash(code_hash));
                    }
                    StateReadRequest::StorageAt {
                        address,
                        slot,
                        reply,
                    } => {
                        let _ = reply.send(db_worker.storage_at(address, slot));
                    }
                    StateReadRequest::BlockHash { number, reply } => {
                        let _ = reply.send(db_worker.block_hash(number));
                    }
                }
            }
        });

        let mdbx = MdbxSnapshotHandle::new(Chain::Base, h0.block_number, h0.block_hash, tx);
        let overlay = StateOverlayStack::new(pin0, CanonicalStateReader::MdbxLocal(mdbx));
        let store = SentinelStateStore::open(dir.path().join("cache.redb")).expect("store");
        let mut engine = SentinelEngine::new(
            overlay,
            store,
            sample_policy("tier0_unsigned_webhook"),
            WatchlistRegistry::new(Chain::Base),
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        )
        .expect("engine");

        let sig = Signature::test_signature();
        let mk_1559 = |to: Option<Address>, gas: u64| -> Bytes {
            let tx = TxEip1559 {
                chain_id: Chain::Base.chain_id().0,
                nonce: 1,
                gas_limit: gas,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 100_000_000,
                to: to.map_or(TxKind::Create, TxKind::Call),
                value: U256::ZERO,
                access_list: AccessList::default(),
                input: bytes!("a9059cbb"),
            };
            Bytes::from(TxEnvelope::Eip1559(Signed::new_unhashed(tx, sig)).encoded_2718())
        };

        // 1) Low-gas unwatched EIP-1559 tx AND high-gas contract creation execute ZERO MDBX reads!
        let _ = engine.handle_pending_mempool_tx(
            B256::repeat_byte(1),
            mk_1559(Some(contract_a), 65_000),
            1,
            sender,
            Some(contract_a),
            65_000,
        );
        let _ = engine.handle_pending_mempool_tx(
            B256::repeat_byte(2),
            mk_1559(None, 250_000),
            2,
            sender,
            None,
            250_000,
        );
        assert_eq!(acct_reads.load(Ordering::SeqCst), 0);
        assert_eq!(code_reads.load(Ordering::SeqCst), 0);

        // 2) First high-gas tx to contract_a populates accounts + codes; second hit does ZERO reads!
        let _ = engine.handle_pending_mempool_tx(
            B256::repeat_byte(3),
            mk_1559(Some(contract_a), 250_000),
            3,
            sender,
            Some(contract_a),
            250_000,
        );
        assert_eq!(acct_reads.load(Ordering::SeqCst), 2); // contract_a + sender
        assert_eq!(code_reads.load(Ordering::SeqCst), 1); // shared_code
        let _ = engine.handle_pending_mempool_tx(
            B256::repeat_byte(4),
            mk_1559(Some(contract_a), 250_000),
            4,
            sender,
            Some(contract_a),
            250_000,
        );
        assert_eq!(acct_reads.load(Ordering::SeqCst), 2);
        assert_eq!(code_reads.load(Ordering::SeqCst), 1);

        // 3) contract_b shares identical code_hash -> 1 basic_account read, ZERO code_by_hash reads!
        let _ = engine.handle_pending_mempool_tx(
            B256::repeat_byte(5),
            mk_1559(Some(contract_b), 250_000),
            5,
            sender,
            Some(contract_b),
            250_000,
        );
        assert_eq!(acct_reads.load(Ordering::SeqCst), 3);
        assert_eq!(code_reads.load(Ordering::SeqCst), 1);

        // 4) Cache mutating_target as EOA (Skip), then verify overlay.mempool BYPASSES account cache!
        let out_eoa = engine.handle_pending_mempool_tx(
            B256::repeat_byte(6),
            mk_1559(Some(mutating_target), 250_000),
            6,
            sender,
            Some(mutating_target),
            250_000,
        );
        assert!(matches!(
            out_eoa,
            ChainEventOutcome::PendingMempoolScreened {
                decision: PrefilterDecision::Skip,
                ..
            }
        ));

        let mut mempool_delta = CoWStateDelta::new();
        let del_bc = SimBytecode::from_raw_checked(del_code.clone().into()).expect("del bytecode");
        let del_hash = alloy_primitives::keccak256(&del_code);
        mempool_delta.insert_contract(del_hash, del_bc);
        mempool_delta.insert_account(
            mutating_target,
            SimAccountInfo::new(U256::ZERO, 1, del_hash, None),
        );
        engine.overlay.mempool = Some(mempool_delta);

        let out_mempool_7702 = engine.handle_pending_mempool_tx(
            B256::repeat_byte(7),
            mk_1559(Some(mutating_target), 250_000),
            7,
            sender,
            Some(mutating_target),
            250_000,
        );
        assert!(matches!(
            out_mempool_7702,
            ChainEventOutcome::PendingMempoolScreened {
                decision: PrefilterDecision::ProbeOnnxTierA {
                    reason: WrapperEscalationReason::Eip7702DelegatedTarget,
                },
                ..
            }
        ));
        engine.overlay.mempool = None;

        // 5) CanonicalCommitted to block N+1 where mutating_target becomes EIP-7702 clears cache!
        let h1 = SnapshotHeader {
            chain: Chain::Base,
            block_number: h0.block_number.saturating_add(1),
            block_hash: B256::repeat_byte(0x31),
            parent_hash: h0.block_hash,
            state_root: B256::repeat_byte(0x32),
            timestamp: now_secs.saturating_add(2),
            base_fee_per_gas: h0.base_fee_per_gas,
            excess_blob_gas: None,
            prevrandao: Some(B256::repeat_byte(0x33)),
        };
        let mut witness1 = OfflineWitnessSnapshot::pinned_to(h1);
        witness1.insert_eoa(sender, U256::from(100u64), 0);
        let _ = witness1.insert_contract(mutating_target, &del_code, U256::ZERO, 1);

        let frame1 = CanonicalBlockFrame {
            header: h1.to_block_ref(),
            base_fee_per_gas: h1.base_fee_per_gas,
            excess_blob_gas: None,
            prevrandao: B256::repeat_byte(0x33),
            timestamp_ms: Some(h1.timestamp.saturating_mul(1_000)),
            transactions: Vec::new(),
        };
        let _ = engine
            .on_chain_event(
                ChainFeedEvent::CanonicalCommitted {
                    chain: Chain::Base,
                    blocks: vec![frame1],
                    diff: Arc::new(hpm_exex_core::BundleDiffView::default()),
                },
                Some(CanonicalStateReader::InMemoryFixture(
                    OfflineWitnessDb::new(witness1, WitnessMissPolicy::AllowEmptyAccountLookup),
                )),
                None,
                now_secs.saturating_add(2),
            )
            .await
            .expect("commit block N+1");
        assert!(engine.mempool_account_meta_cache.accounts.is_empty());

        let out_b1 = engine.handle_pending_mempool_tx(
            B256::repeat_byte(8),
            mk_1559(Some(mutating_target), 250_000),
            8,
            sender,
            Some(mutating_target),
            250_000,
        );
        assert!(matches!(
            out_b1,
            ChainEventOutcome::PendingMempoolScreened {
                decision: PrefilterDecision::ProbeOnnxTierA {
                    reason: WrapperEscalationReason::Eip7702DelegatedTarget,
                },
                ..
            }
        ));

        // 6) CanonicalReverted back to block N clears cache and sees EOA (Skip) again!
        let _ = engine
            .on_chain_event(
                ChainFeedEvent::CanonicalReverted {
                    chain: Chain::Base,
                    reverted_blocks: vec![h1.to_block_ref()],
                    reverted_to: h0.to_block_ref(),
                },
                Some(CanonicalStateReader::InMemoryFixture(
                    OfflineWitnessDb::new(witness0, WitnessMissPolicy::AllowEmptyAccountLookup),
                )),
                None,
                now_secs.saturating_add(3),
            )
            .await
            .expect("revert to block N");
        assert!(engine.mempool_account_meta_cache.accounts.is_empty());

        let out_reverted = engine.handle_pending_mempool_tx(
            B256::repeat_byte(9),
            mk_1559(Some(mutating_target), 250_000),
            9,
            sender,
            Some(mutating_target),
            250_000,
        );
        assert!(matches!(
            out_reverted,
            ChainEventOutcome::PendingMempoolScreened {
                decision: PrefilterDecision::Skip,
                ..
            }
        ));

        // 7) Preconf overlay add/clear auto-invalidates via `sync_overlay(pin, has_preconf)`!
        let mut preconf_delta = CoWStateDelta::new();
        let del_hash2 = alloy_primitives::keccak256(&del_code);
        let del_bc2 = SimBytecode::from_raw_checked(del_code.into()).expect("del bytecode");
        preconf_delta.insert_contract(del_hash2, del_bc2);
        preconf_delta.insert_account(
            mutating_target,
            SimAccountInfo::new(U256::ZERO, 1, del_hash2, None),
        );
        engine.overlay.preconf = Some(preconf_delta);
        let out_preconf = engine.handle_pending_mempool_tx(
            B256::repeat_byte(10),
            mk_1559(Some(mutating_target), 250_000),
            10,
            sender,
            Some(mutating_target),
            250_000,
        );
        assert!(matches!(
            out_preconf,
            ChainEventOutcome::PendingMempoolScreened {
                decision: PrefilterDecision::ProbeOnnxTierA {
                    reason: WrapperEscalationReason::Eip7702DelegatedTarget,
                },
                ..
            }
        ));
        engine.overlay.preconf = None;
        let out_preconf_cleared = engine.handle_pending_mempool_tx(
            B256::repeat_byte(11),
            mk_1559(Some(mutating_target), 250_000),
            11,
            sender,
            Some(mutating_target),
            250_000,
        );
        assert!(matches!(
            out_preconf_cleared,
            ChainEventOutcome::PendingMempoolScreened {
                decision: PrefilterDecision::Skip,
                ..
            }
        ));

        // 8) Bounded eviction: populating > MAX_MEMPOOL_ACCOUNT_META_CACHE_ENTRIES stays bounded.
        let limit = u32::try_from(MAX_MEMPOOL_ACCOUNT_META_CACHE_ENTRIES)
            .expect("u32")
            .saturating_add(64);
        for i in 0u32..limit {
            let mut addr_bytes = [0u8; 20];
            addr_bytes[0] = 0x55;
            addr_bytes[16..20].copy_from_slice(&i.to_be_bytes());
            let _ = engine.inspect_account_overlay_cached(Address::from(addr_bytes));
        }
        assert!(
            engine.mempool_account_meta_cache.accounts.len()
                <= MAX_MEMPOOL_ACCOUNT_META_CACHE_ENTRIES
        );

        drop(engine);
        let _ = worker.join();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end SentinelEngine test across L0, L1 Flashblocks subblocks, L2 mempool mutations, and reorg invalidation"
    )]
    async fn engine_warm_tls_and_shared_overlay_reader_invalidate_across_flashblocks_mempool_and_reorg()
     {
        let now_secs = 1_793_901_800;
        let harness = build_drain_harness(now_secs);
        let dir = tempfile::tempdir().expect("tempdir");
        let mut engine = build_drain_engine(
            dir.path(),
            &harness,
            sample_policy("tier0_unsigned_webhook"),
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        );

        let pos1 = B256::repeat_byte(0x01);
        let pos2 = B256::repeat_byte(0x02);
        // Use a non-firing threshold probe override via a benign no-op tx so we inspect exact
        // Stage-2 `sim_result` across L0 -> L1 subblock 0 -> L1 subblock 1 -> L2 mempool ->
        // evict L2 -> CanonicalReorged without triggering Tier0 cooldowns.
        let benign_tx = CounterfactualTxInput::Structured {
            tx_hash: B256::repeat_byte(0xb1),
            request: Box::new(ReplayTxRequest::eip1559_call(
                harness.caller,
                harness.pool, // EOA call -> 21k gas no-op, leaves token slot 0 untouched
                U256::ZERO,
                Bytes::new(),
                0,
                100_000,
                2_000_000_000,
                100_000_000,
            )),
        };

        let make_eval = |pos_key: B256| {
            let mut eval = build_drain_eval_ctx(&harness, ConfirmationTier::Tier1SequencerPreconf);
            eval.position_key = pos_key;
            eval.tx_input = benign_tx.clone();
            eval.tx_summary.tx_hash = B256::repeat_byte(0xb1);
            eval.tx_summary.to = Some(harness.pool);
            eval
        };

        let chain_sim = ChainSimulator::for_header(
            harness.header,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(harness.header.block_number),
        )
        .expect("base sim");

        // 1. L0 canonical baseline: token balance = 1_000_000_000_000 (share 50% => 500_000_000_000).
        let id_l0 = engine.overlay_identity();
        assert!(engine.shared_canonical_reader().is_some());
        assert!(engine.shared_overlay_reader().is_canonical_only());
        let out_l0 = engine
            .evaluate_candidate_tx(&make_eval(pos1))
            .await
            .expect("L0 eval");
        assert!(
            matches!(
                out_l0,
                CandidateEvalOutcome::NoTriggerFired { ref sim_result, .. }
                    if sim_result.v_pre_base == U256::from(500_000_000_000u64)
            ),
            "expected L0 v_pre_base == 500B, got {out_l0:?}"
        );

        // 2. Apply L1 Flashblock subblock 0 (empty tx list just attaches preconf_index=Some(0)),
        //    then layer L2 mempool delta overriding token slot 0 -> 800_000_000_000 (share 50% => 400B).
        let subblock0_outcome = engine
            .on_chain_event(
                ChainFeedEvent::PreconfDelta {
                    chain: Chain::Base,
                    parent_block_hash: harness.header.block_hash,
                    payload_id: B256::repeat_byte(0xaa),
                    preconf_index: 0,
                    timestamp_ms: now_secs.saturating_mul(1_000).saturating_add(200),
                    txs_raw_rlp: Vec::new(),
                },
                None,
                Some(&chain_sim),
                now_secs,
            )
            .await
            .expect("apply preconf subblock 0");
        assert!(matches!(
            subblock0_outcome,
            ChainEventOutcome::PreconfProcessed {
                outcome: PreconfApplyOutcome::Applied {
                    preconf_index: 0,
                    ..
                },
                warning: None,
            }
        ));
        assert!(
            engine.shared_canonical_reader().is_none(),
            "shared_canonical_reader stays None when L1 preconf is active"
        );
        let reader_l1 = engine.shared_overlay_reader();
        assert!(!reader_l1.is_canonical_only());
        assert_ne!(id_l0, engine.overlay_identity());

        // Apply L2 mempool delta on top of L1 (same canonical block + same OverlayPin!).
        let mut l2_delta_a = CoWStateDelta::new();
        l2_delta_a.insert_storage(harness.token, U256::ZERO, U256::from(800_000_000_000u64));
        let pin_before_l2 = engine.overlay_pin();
        engine.apply_pending_mempool_delta(B256::repeat_byte(0xc1), l2_delta_a);
        assert_eq!(engine.overlay_pin(), pin_before_l2);
        let id_l2_a = engine.overlay_identity();
        assert_ne!(id_l2_a, reader_l1.identity());

        // Evaluate pos1 & pos2 on L1+L2 via warm TLS AND OwnedCounterfactualSimSession::new_with_overlay!
        for key in [pos1, pos2] {
            let out_l2 = engine
                .evaluate_candidate_tx(&make_eval(key))
                .await
                .expect("L1+L2 eval");
            assert!(
                matches!(
                    out_l2,
                    CandidateEvalOutcome::NoTriggerFired { ref sim_result, .. }
                        if sim_result.v_pre_base == U256::from(400_000_000_000u64)
                ),
                "expected L1+L2 v_pre_base == 400B, got {out_l2:?}"
            );
        }

        let shared_l2 = engine.shared_overlay_reader();
        let watch = engine.watch_snapshot();
        let triggers = engine.policy().triggers;
        let mut owned = crate::simulator::OwnedCounterfactualSimSession::new_with_overlay(
            shared_l2,
            chain_sim.share(),
        );
        let items = [
            crate::simulator::PositionProbeBatchItem {
                position_key: pos1,
                probes: &harness.probes,
                triggers: &triggers,
            },
            crate::simulator::PositionProbeBatchItem {
                position_key: pos2,
                probes: &harness.probes,
                triggers: &triggers,
            },
        ];
        let batch = owned
            .simulate_counterfactual_tx_for_positions_with_snapshot(
                &benign_tx,
                &items,
                &watch,
                engine.sim_config(),
            )
            .expect("owned L1+L2 batch");
        assert_eq!(
            batch.positions.first().expect("pos 0").v_pre_base,
            U256::from(400_000_000_000u64)
        );
        assert_eq!(
            batch.positions.get(1).expect("pos 1").v_pre_base,
            U256::from(400_000_000_000u64)
        );

        // 3. Mutate L2 mempool again on the SAME canonical block & pin -> 600B (share 50% => 300B).
        let mut l2_delta_b = CoWStateDelta::new();
        l2_delta_b.insert_storage(harness.token, U256::ZERO, U256::from(600_000_000_000u64));
        engine.apply_pending_mempool_delta(B256::repeat_byte(0xc2), l2_delta_b);
        assert_ne!(engine.overlay_identity(), id_l2_a);
        let out_l2_b = engine
            .evaluate_candidate_tx(&make_eval(pos2))
            .await
            .expect("L2 mutated eval");
        assert!(
            matches!(
                out_l2_b,
                CandidateEvalOutcome::NoTriggerFired { ref sim_result, .. }
                    if sim_result.v_pre_base == U256::from(300_000_000_000u64)
            ),
            "expected mutated L2 v_pre_base == 300B, got {out_l2_b:?}"
        );

        // 4. Evict L2 mempool -> immediately sees L1/L0 state (500B)!
        engine.evict_pending_mempool();
        let out_evicted = engine
            .evaluate_candidate_tx(&make_eval(pos1))
            .await
            .expect("post-evict eval");
        assert!(
            matches!(
                out_evicted,
                CandidateEvalOutcome::NoTriggerFired { ref sim_result, .. }
                    if sim_result.v_pre_base == U256::from(500_000_000_000u64)
            ),
            "expected post-evict v_pre_base == 500B, got {out_evicted:?}"
        );

        // 5. CanonicalReorged -> lifts into replacement canonical block with 200B balance (100B share)
        //    and zeroes L1/L2 overlays.
        let mut reorg_hdr = harness.header;
        reorg_hdr.block_hash = B256::repeat_byte(0xee);
        let mut reorg_snap = OfflineWitnessSnapshot::pinned_to(reorg_hdr);
        reorg_snap.insert_eoa(
            harness.caller,
            U256::from(10_000_000_000_000_000_000u128),
            0,
        );
        reorg_snap.insert_eoa(
            harness.holder,
            U256::from(10_000_000_000_000_000_000u128),
            0,
        );
        let view_slot0_code = [
            0x60u8, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        let _ = reorg_snap.insert_contract(harness.token, &view_slot0_code, U256::ZERO, 1);
        reorg_snap.insert_storage(harness.token, U256::ZERO, U256::from(200_000_000_000u64));
        reorg_snap.insert_eoa(harness.pool, U256::ZERO, 1);
        let reorg_reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            reorg_snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let reorg_frame = CanonicalBlockFrame {
            header: reorg_hdr.to_block_ref(),
            base_fee_per_gas: reorg_hdr.base_fee_per_gas,
            excess_blob_gas: reorg_hdr.excess_blob_gas,
            prevrandao: reorg_hdr.prevrandao.unwrap_or(B256::ZERO),
            timestamp_ms: Some(reorg_hdr.timestamp.saturating_mul(1_000)),
            transactions: Vec::new(),
        };
        let reorg_out = engine
            .on_chain_event(
                ChainFeedEvent::CanonicalReorged {
                    chain: Chain::Base,
                    reverted_blocks: vec![harness.header.to_block_ref()],
                    committed_blocks: vec![reorg_frame],
                    new_diff: Arc::new(hpm_exex_core::BundleDiffView::default()),
                },
                Some(reorg_reader),
                None,
                now_secs,
            )
            .await
            .expect("reorg");
        assert!(matches!(
            reorg_out,
            ChainEventOutcome::CanonicalReorged { .. }
        ));
        assert_eq!(engine.overlay_pin().reorg_epoch, 1);
        assert!(engine.shared_overlay_reader().is_canonical_only());

        // Verify shared_overlay_reader immediately reflects the replacement canonical tip!
        let mut post_reorg_owned =
            crate::simulator::OwnedCounterfactualSimSession::new_with_overlay(
                engine.shared_overlay_reader(),
                chain_sim,
            );
        let reorg_batch = post_reorg_owned
            .simulate_counterfactual_tx_for_positions_with_snapshot(
                &benign_tx,
                &items,
                &watch,
                engine.sim_config(),
            )
            .expect("post-reorg owned batch");
        assert_eq!(
            reorg_batch
                .positions
                .first()
                .expect("reorg pos 0")
                .v_pre_base,
            U256::from(100_000_000_000u64)
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies clear_preconf_overlay evicts dependent L2 mempool deltas and restores exact canonical trigger verdicts"
    )]
    async fn clear_preconf_overlay_evicts_dependent_mempool_and_restores_canonical_verdicts() {
        let now_secs = 1_793_901_800;
        let harness = build_drain_harness(now_secs);
        let dir = tempfile::tempdir().expect("tempdir");
        let mut engine = build_drain_engine(
            dir.path(),
            &harness,
            sample_policy("tier0_unsigned_webhook"),
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        );
        let chain_sim = ChainSimulator::for_header(
            harness.header,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(harness.header.block_number),
        )
        .expect("base sim");

        // 1. Attach L1 preconfirmation subblock 0.
        let preconf_out = engine
            .on_chain_event(
                ChainFeedEvent::PreconfDelta {
                    chain: Chain::Base,
                    parent_block_hash: harness.header.block_hash,
                    payload_id: B256::repeat_byte(0x55),
                    preconf_index: 0,
                    timestamp_ms: now_secs.saturating_mul(1_000).saturating_add(200),
                    txs_raw_rlp: Vec::new(),
                },
                None,
                Some(&chain_sim),
                now_secs,
            )
            .await
            .expect("apply preconf subblock 0");
        assert!(matches!(
            preconf_out,
            ChainEventOutcome::PreconfProcessed {
                outcome: PreconfApplyOutcome::Applied {
                    preconf_index: 0,
                    ..
                },
                warning: None,
            }
        ));

        // 2. Stack a dependent L2 pending mempool delta atop L1 reducing slot 0 from 1_000B to
        //    750B so the candidate drain tx (setting slot 0 -> 700B) is only a ~6.67% drop (< 15%
        //    threshold) and therefore produces NoTriggerFired while L1+L2 is active.
        let mut dependent_l2 = CoWStateDelta::new();
        dependent_l2.insert_storage(harness.token, U256::ZERO, U256::from(750_000_000_000u64));
        engine.apply_pending_mempool_delta(B256::repeat_byte(0xd9), dependent_l2);

        let id_stacked = engine.overlay_identity();
        assert!(id_stacked.preconf_digest.is_some());
        assert!(id_stacked.mempool_digest.is_some());
        assert!(id_stacked.mempool_txs_digest.is_some());
        assert!(engine.shared_canonical_reader().is_none());
        assert!(!engine.shared_overlay_reader().is_canonical_only());

        let eval_l1_l2 = build_drain_eval_ctx(&harness, ConfirmationTier::Tier1SequencerPreconf);
        let outcome_l1_l2 = engine
            .evaluate_candidate_tx(&eval_l1_l2)
            .await
            .expect("eval under L1+L2");
        assert!(
            matches!(
                outcome_l1_l2,
                CandidateEvalOutcome::NoTriggerFired { ref sim_result, .. }
                    if sim_result.v_pre_base == U256::from(375_000_000_000u64)
                        && sim_result.v_post_unprotected_base == U256::from(350_000_000_000u64)
                        && sim_result.fired_triggers.is_empty()
            ),
            "expected NoTriggerFired under stacked L1+L2 mempool delta, got {outcome_l1_l2:?}"
        );

        // 3. Clear L1 preconfirmation -> MUST also evict dependent L2 mempool delta & hashes!
        engine.clear_preconf_overlay();

        let id_after_clear = engine.overlay_identity();
        assert!(id_after_clear.preconf_payload_id.is_none());
        assert!(id_after_clear.preconf_digest.is_none());
        assert!(id_after_clear.mempool_digest.is_none());
        assert!(id_after_clear.mempool_txs_digest.is_none());
        assert_eq!(engine.overlay.pending_tx_hashes().len(), 0);
        assert!(engine.shared_canonical_reader().is_some());
        assert!(engine.shared_overlay_reader().is_canonical_only());

        // 4. Re-evaluate the exact same candidate tx: must restore canonical L0 state (1_000B ->
        //    700B = 30% drain), fire PoolReserveDrain, and match cold canonical simulation!
        let eval_canonical = build_drain_eval_ctx(&harness, ConfirmationTier::Tier2CanonicalBlock);
        let cold = crate::simulator::simulate_counterfactual_tx(
            &engine.overlay,
            chain_sim.share(),
            &eval_canonical.tx_input,
            eval_canonical.probes,
            &engine.policy().triggers,
            engine.pinned_codehashes(),
            engine.watchlist().all_watched_addresses(),
            engine.sim_config(),
        )
        .expect("cold canonical sim");
        assert_eq!(cold.v_pre_base, U256::from(500_000_000_000u64));
        assert_eq!(cold.v_post_unprotected_base, U256::from(350_000_000_000u64));
        assert_eq!(cold.delta_loss_base, U256::from(150_000_000_000u64));
        assert_ne!(cold.fired_triggers.len(), 0);

        let watch = engine.watch_snapshot();
        let triggers = engine.policy().triggers;
        let mut owned = crate::simulator::OwnedCounterfactualSimSession::new_with_overlay(
            engine.shared_overlay_reader(),
            chain_sim,
        );
        let items = [crate::simulator::PositionProbeBatchItem {
            position_key: harness.position_key,
            probes: &harness.probes,
            triggers: &triggers,
        }];
        let owned_batch = owned
            .simulate_counterfactual_tx_for_positions_with_snapshot(
                &eval_canonical.tx_input,
                &items,
                &watch,
                engine.sim_config(),
            )
            .expect("owned canonical batch after clear_preconf_overlay");
        let owned_pos = owned_batch.positions.first().expect("owned pos 0");
        assert_eq!(owned_pos.v_pre_base, cold.v_pre_base);
        assert_eq!(
            owned_pos.v_post_unprotected_base,
            cold.v_post_unprotected_base
        );
        assert_eq!(owned_pos.delta_loss_base, cold.delta_loss_base);
        assert_eq!(owned_pos.fired_triggers, cold.fired_triggers);

        let outcome_canonical = engine
            .evaluate_candidate_tx(&eval_canonical)
            .await
            .expect("warm TLS canonical eval after clear_preconf_overlay");
        assert!(
            matches!(
                outcome_canonical,
                CandidateEvalOutcome::DispatchedTier0Webhook { ref payload, .. }
                    if payload.unwind_pct_bps == 10_000
            ),
            "expected DispatchedTier0Webhook restoring canonical verdict, got {outcome_canonical:?}"
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "randomized 240-step differential parity & snapshot immutability audit across Flat, Layered, Compaction, and Evict paths"
    )]
    #[test]
    fn incremental_overlay_digest_and_reader_randomized_differential_parity() {
        use hpm_sim::{AccountStorageOverlay, SimAccountInfo, SimBytecode};

        struct SnapshotCheck {
            reader: Arc<SharedOverlayReader>,
            identity: OverlayStateIdentity,
            accounts: Vec<Option<SimAccountInfo>>,
            storage: Vec<U256>,
            block_hashes: Vec<B256>,
        }

        let mut rng: u64 = 0x5EED_CAFE_BABE_1337;
        let mut next_u64 = || -> u64 {
            rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        let addrs: Vec<Address> = (0u8..10)
            .map(|i| Address::repeat_byte(0x10u8.wrapping_add(i)))
            .collect();
        let slots: Vec<U256> = (0u64..5).map(U256::from).collect();
        let codes: Vec<(B256, SimBytecode)> = (0u8..4)
            .map(|i| {
                let raw = vec![0x60u8, i.wrapping_add(1), 0x00, 0xfe];
                let hash = alloy_primitives::keccak256(&raw);
                let bc = SimBytecode::from_raw_checked(raw.into()).expect("valid bytecode");
                (hash, bc)
            })
            .collect();
        let block_nums: [u64; 4] = [100, 101, 102, 103];

        let now_secs = 1_793_901_800;
        let hdr = SnapshotHeader {
            chain: Chain::Base,
            block_number: 25_000_000,
            block_hash: B256::repeat_byte(0x71),
            parent_hash: B256::repeat_byte(0x70),
            state_root: B256::repeat_byte(0x72),
            timestamp: now_secs,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: None,
            prevrandao: Some(B256::repeat_byte(0x73)),
        };

        // Seed L0 canonical witness with accounts, storage, contracts, and block hashes.
        let mut witness = OfflineWitnessSnapshot::pinned_to(hdr);
        for (idx, &addr) in addrs.iter().enumerate() {
            let idx_u64 = u64::try_from(idx).unwrap_or(0);
            witness.insert_eoa(addr, U256::from(10_000u64.saturating_add(idx_u64)), idx_u64);
            for (s_idx, &slot) in slots.iter().enumerate() {
                let s_u64 = u64::try_from(s_idx).unwrap_or(0);
                witness.insert_storage(
                    addr,
                    slot,
                    U256::from(1_000u64.saturating_add(idx_u64 * 10 + s_u64)),
                );
            }
        }
        for &bn in &block_nums {
            witness.insert_block_hash(bn, B256::repeat_byte(u8::try_from(bn & 0xff).unwrap_or(1)));
        }

        let canonical = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            witness,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let mut stack = StateOverlayStack::new(
            OverlayPin::from_block_ref(
                hdr.to_block_ref(),
                hdr.base_fee_per_gas,
                hdr.prevrandao.unwrap_or(B256::ZERO),
                0,
            ),
            canonical,
        );

        // Seed non-trivial L1 preconf overlay on top of L0.
        let mut preconf = CoWStateDelta::new();
        for (idx, &addr) in addrs.iter().take(6).enumerate() {
            let idx_u64 = u64::try_from(idx).unwrap_or(0);
            preconf.insert_account(
                addr,
                SimAccountInfo::new(
                    U256::from(50_000u64.saturating_add(idx_u64)),
                    idx_u64.saturating_add(10),
                    KECCAK256_EMPTY,
                    None,
                ),
            );
            for &slot in slots.iter().take(3) {
                preconf.insert_storage(addr, slot, U256::from(777u64.saturating_add(idx_u64)));
            }
        }
        preconf.insert_block_hash(100, B256::repeat_byte(0xaa));
        stack.preconf = Some(preconf);

        let dir = tempfile::tempdir().expect("tempdir");
        let store = SentinelStateStore::open(dir.path().join("sentinel.redb")).expect("store");
        let mut engine = SentinelEngine::new(
            stack,
            store,
            sample_policy("tier0_unsigned_webhook"),
            WatchlistRegistry::new(Chain::Base),
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        )
        .expect("engine");

        let capture_state = |reader: &Arc<SharedOverlayReader>| -> SnapshotCheck {
            let mut accounts = Vec::with_capacity(addrs.len());
            let mut storage = Vec::with_capacity(addrs.len() * slots.len());
            for &addr in &addrs {
                accounts.push(reader.basic_account(addr).expect("basic_account"));
                for &slot in &slots {
                    storage.push(reader.storage_at(addr, slot).expect("storage_at"));
                }
            }
            let block_hashes = block_nums
                .iter()
                .map(|&bn| reader.block_hash(bn).expect("block_hash"))
                .collect();
            SnapshotCheck {
                identity: reader.identity(),
                reader: Arc::clone(reader),
                accounts,
                storage,
                block_hashes,
            }
        };

        let verify_reader_matches_stack = |engine: &SentinelEngine, step: usize| {
            let expected_id = OverlayStateIdentity::from_overlay_stack(&engine.overlay);
            assert_eq!(
                engine.overlay_identity(),
                expected_id,
                "step {step}: incremental OverlayStateIdentity drifted from full scan"
            );
            let reader = engine.shared_overlay_reader();
            assert_eq!(
                reader.is_canonical_only(),
                engine.overlay.preconf.is_none() && engine.overlay.mempool.is_none(),
                "step {step}: is_canonical_only drifted"
            );
            for &addr in &addrs {
                assert_eq!(
                    reader.basic_account(addr).expect("reader basic_account"),
                    engine
                        .overlay
                        .basic_account(addr)
                        .expect("stack basic_account"),
                    "step {step}: basic_account mismatch for {addr}"
                );
                for &slot in &slots {
                    assert_eq!(
                        reader.storage_at(addr, slot).expect("reader storage_at"),
                        engine
                            .overlay
                            .storage_at(addr, slot)
                            .expect("stack storage_at"),
                        "step {step}: storage_at mismatch for ({addr}, {slot})"
                    );
                }
            }
            for (hash, _) in &codes {
                assert_eq!(
                    reader.code_by_hash(*hash).ok().map(|c| c.original_bytes()),
                    engine
                        .overlay
                        .code_by_hash(*hash)
                        .ok()
                        .map(|c| c.original_bytes()),
                    "step {step}: code_by_hash mismatch for {hash}"
                );
            }
            assert_eq!(
                reader
                    .code_by_hash(KECCAK256_EMPTY)
                    .expect("empty code")
                    .len(),
                0
            );
            assert_eq!(reader.code_by_hash(B256::ZERO).expect("zero code").len(), 0);
            for &bn in &block_nums {
                assert_eq!(
                    reader.block_hash(bn).expect("reader block_hash"),
                    engine.overlay.block_hash(bn).expect("stack block_hash"),
                    "step {step}: block_hash mismatch for {bn}"
                );
            }
        };

        let mut retained: Vec<SnapshotCheck> = Vec::new();

        // Explicit adversarial edge sequence first:
        // 1) Empty delta as first mempool delta (`is_canonical_only` must become false).
        engine.apply_pending_mempool_delta(B256::repeat_byte(0x01), CoWStateDelta::new());
        verify_reader_matches_stack(&engine, 0);
        retained.push(capture_state(&engine.shared_overlay_reader()));

        // 2) Manual `accounts.insert(addr, None)` WITHOUT `storage[addr].wiped = true`, followed
        //    by recreating `Some(info)` on the same address while `retained` forces `Layered`!
        let first_target = *addrs.first().expect("first_target");
        let second_slot = *slots.get(1).expect("second_slot");
        let mut del_only = CoWStateDelta::new();
        del_only.accounts.insert(first_target, None);
        engine.apply_pending_mempool_delta(B256::repeat_byte(0x02), del_only);
        verify_reader_matches_stack(&engine, 1);
        retained.push(capture_state(&engine.shared_overlay_reader()));

        let mut recreate = CoWStateDelta::new();
        recreate.insert_account(
            first_target,
            SimAccountInfo::new(U256::from(42u64), 9, KECCAK256_EMPTY, None),
        );
        recreate.insert_storage(first_target, second_slot, U256::from(999u64));
        engine.apply_pending_mempool_delta(B256::repeat_byte(0x03), recreate);
        verify_reader_matches_stack(&engine, 2);
        retained.push(capture_state(&engine.shared_overlay_reader()));

        // 3) 240 pseudo-random operations covering wipes, empty storage overlays, overwrites,
        //    multi-compaction retained snapshots (> 16 layers), snapshot drops (fold-back to Flat),
        //    evict_pending_mempool, and clear_preconf_overlay.
        for step in 3usize..243 {
            let op = next_u64() % 100;
            match op.cmp(&5) {
                core::cmp::Ordering::Less => {
                    engine.evict_pending_mempool();
                }
                core::cmp::Ordering::Equal => {
                    engine.clear_preconf_overlay();
                }
                core::cmp::Ordering::Greater => {
                    let mut delta = CoWStateDelta::new();
                    if op < 12 {
                        // Explicitly exercise empty delta on Flat & Layered paths.
                    } else {
                        let num_mutations = usize::try_from((next_u64() % 5) + 1).unwrap_or(1);
                        for _ in 0..num_mutations {
                            let a_idx = usize::try_from(next_u64() % 10).unwrap_or(0);
                            let addr = *addrs.get(a_idx).expect("addr");
                            match next_u64() % 9 {
                                0 => {
                                    delta.insert_account(
                                        addr,
                                        SimAccountInfo::new(
                                            U256::from(next_u64() % 1_000_000),
                                            next_u64() % 50,
                                            KECCAK256_EMPTY,
                                            None,
                                        ),
                                    );
                                }
                                1 => {
                                    delta.delete_account(addr);
                                }
                                2 => {
                                    // Manual account-only deletion without storage wipe.
                                    delta.accounts.insert(addr, None);
                                }
                                3 => {
                                    let s_idx = usize::try_from(next_u64() % 5).unwrap_or(0);
                                    let slot = *slots.get(s_idx).expect("slot");
                                    delta.insert_storage(addr, slot, U256::from(next_u64() % 100));
                                }
                                4 => {
                                    delta.wipe_storage(addr);
                                }
                                5 => {
                                    delta.wipe_storage(addr);
                                    let s_idx = usize::try_from(next_u64() % 5).unwrap_or(0);
                                    let slot = *slots.get(s_idx).expect("slot");
                                    delta.insert_storage(addr, slot, U256::from(next_u64() % 100));
                                }
                                6 => {
                                    // Empty AccountStorageOverlay (`wiped=false, slots={}`).
                                    let _: &mut AccountStorageOverlay =
                                        delta.storage.entry(addr).or_default();
                                }
                                7 => {
                                    let c_idx = usize::try_from(next_u64() % 4).unwrap_or(0);
                                    let (ch, ref bc) = *codes.get(c_idx).expect("code");
                                    delta.insert_contract(ch, bc.share());
                                }
                                _ => {
                                    let b_idx = usize::try_from(next_u64() % 4).unwrap_or(0);
                                    let bn = *block_nums.get(b_idx).expect("block_num");
                                    delta.insert_block_hash(
                                        bn,
                                        B256::repeat_byte(
                                            u8::try_from((next_u64() & 0xfe) | 1).unwrap_or(1),
                                        ),
                                    );
                                }
                            }
                        }
                    }
                    let mut tx_bytes = [0u8; 32];
                    let step_u64 = u64::try_from(step).unwrap_or(0);
                    tx_bytes[..8].copy_from_slice(&step_u64.to_le_bytes());
                    engine.apply_pending_mempool_delta(B256::from(tx_bytes), delta);
                }
            }

            verify_reader_matches_stack(&engine, step);

            // Retain snapshots heavily between steps 10..70 (crossing 16-entry compaction multiple
            // times), then release them around step 70 and 150 to exercise sole-owner fold-back.
            if (10..70).contains(&step) && step % 2 == 0 {
                retained.push(capture_state(&engine.shared_overlay_reader()));
            } else if step == 72 || step == 150 {
                retained.clear();
            } else if step > 150 && step % 15 == 0 {
                retained.push(capture_state(&engine.shared_overlay_reader()));
            }

            // Assert ALL retained historical snapshots remained 100% immutable!
            for (snap_idx, snap) in retained.iter().enumerate() {
                assert_eq!(
                    snap.reader.identity(),
                    snap.identity,
                    "step {step} snap {snap_idx}: historical identity mutated"
                );
                for (a_i, &addr) in addrs.iter().enumerate() {
                    assert_eq!(
                        snap.reader.basic_account(addr).expect("snap basic_account"),
                        *snap.accounts.get(a_i).expect("snap account"),
                        "step {step} snap {snap_idx}: historical account mutated for {addr}"
                    );
                    for (s_i, &slot) in slots.iter().enumerate() {
                        assert_eq!(
                            snap.reader.storage_at(addr, slot).expect("snap storage_at"),
                            *snap
                                .storage
                                .get(a_i * slots.len() + s_i)
                                .expect("snap storage"),
                            "step {step} snap {snap_idx}: historical storage mutated"
                        );
                    }
                }
                for (b_i, &bn) in block_nums.iter().enumerate() {
                    assert_eq!(
                        snap.reader.block_hash(bn).expect("snap block_hash"),
                        *snap.block_hashes.get(b_i).expect("snap block_hash"),
                        "step {step} snap {snap_idx}: historical block_hash mutated"
                    );
                }
            }
        }
    }

    #[test]
    fn superseded_pending_updates_skip_hashing_but_publish_exact_immutable_readers() {
        let harness = build_drain_harness(1_793_901_800);
        let dir = tempfile::tempdir().expect("tempdir");
        let mut engine = build_drain_engine(
            dir.path(),
            &harness,
            sample_policy("tier0_unsigned_webhook"),
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        );

        let mut retained = Vec::new();
        for tag in 1..=96_u8 {
            let mut delta = CoWStateDelta::new();
            delta.insert_storage(harness.token, U256::ZERO, U256::from(tag));
            engine.apply_pending_mempool_delta(B256::repeat_byte(tag), delta);
            assert_eq!(
                engine.warm_overlay_reader.identity().mempool_txs_digest,
                None,
                "the private update path must not rescan the transaction list"
            );
            if tag % 3 == 0 {
                let expected = OverlayStateIdentity::from_overlay_stack(&engine.overlay);
                let reader = engine.shared_overlay_reader();
                assert_eq!(
                    reader.identity(),
                    expected,
                    "published reader includes all hashes"
                );
                assert_eq!(engine.overlay_identity(), expected, "engine identity");
                assert!(
                    Arc::ptr_eq(&reader, &engine.shared_overlay_reader()),
                    "one published reader per revision"
                );
                retained.push((reader, expected, tag));
            }
        }

        engine.evict_pending_mempool();
        assert_eq!(
            engine.overlay_identity().mempool_txs_digest,
            None,
            "evicted"
        );
        engine.apply_pending_mempool_delta(B256::repeat_byte(42), CoWStateDelta::new());
        assert_eq!(
            engine.overlay_identity(),
            OverlayStateIdentity::from_overlay_stack(&engine.overlay),
            "a new list after eviction must not reuse the previous publication"
        );
        for (reader, expected, tag) in retained {
            assert_eq!(reader.identity(), expected, "historical transaction digest");
            assert_eq!(
                reader.storage_at(harness.token, U256::ZERO).expect("slot"),
                U256::from(tag),
                "historical slot after tail compaction"
            );
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies WARM_TLS_SIM_SESSION invalidation across 3 sole-owner in-place mempool advances plus 0-tx Flashblock L1 reuse"
    )]
    async fn sole_owner_in_place_mempool_advance_invalidates_warm_tls_and_preconf_zero_tx() {
        let now_secs = 1_793_901_800;
        let harness = build_drain_harness(now_secs);
        let dir = tempfile::tempdir().expect("tempdir");
        let mut engine = build_drain_engine(
            dir.path(),
            &harness,
            sample_policy("tier0_unsigned_webhook"),
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        );
        let chain_sim = ChainSimulator::for_header(
            harness.header,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(harness.header.block_number),
        )
        .expect("base sim");

        // Apply L1 preconf subblock 0, then verify contiguous empty subblock 1 reuses L1 cleanly.
        let _ = engine
            .on_chain_event(
                ChainFeedEvent::PreconfDelta {
                    chain: Chain::Base,
                    parent_block_hash: harness.header.block_hash,
                    payload_id: B256::repeat_byte(0x66),
                    preconf_index: 0,
                    timestamp_ms: now_secs.saturating_mul(1_000).saturating_add(200),
                    txs_raw_rlp: Vec::new(),
                },
                None,
                Some(&chain_sim),
                now_secs,
            )
            .await
            .expect("preconf 0");
        assert_eq!(
            engine.overlay_identity(),
            OverlayStateIdentity::from_overlay_stack(&engine.overlay)
        );

        // Apply 3 consecutive sole-owner pending mempool deltas (NO external Arc clones held!)
        // oscillating slot 0 between 750B (NoTrigger) -> 1_100B (Fire) -> 720B (NoTrigger),
        // verifying WARM_TLS_SIM_SESSION invalidates on EVERY in-place update!
        let cases = [
            (0x01u8, 750_000_000_000u64, false),
            (0x02u8, 1_100_000_000_000u64, true),
            (0x03u8, 720_000_000_000u64, false),
        ];
        for (tag, pre_slot_val, should_fire) in cases {
            let mut d = CoWStateDelta::new();
            d.insert_storage(harness.token, U256::ZERO, U256::from(pre_slot_val));
            engine.apply_pending_mempool_delta(B256::repeat_byte(tag), d);
            assert_eq!(
                engine.overlay_identity(),
                OverlayStateIdentity::from_overlay_stack(&engine.overlay)
            );
            let eval = build_drain_eval_ctx(&harness, ConfirmationTier::Tier1SequencerPreconf);
            let out = engine
                .evaluate_candidate_tx(&eval)
                .await
                .expect("warm eval");
            if should_fire {
                assert!(
                    matches!(out, CandidateEvalOutcome::DispatchedTier0Webhook { .. }),
                    "tag {tag}: expected fire, got {out:?}"
                );
            } else {
                assert!(
                    matches!(
                        out,
                        CandidateEvalOutcome::NoTriggerFired { ref sim_result, .. }
                            if sim_result.v_pre_base == U256::from(pre_slot_val / 2)
                    ),
                    "tag {tag}: expected NoTriggerFired with exact pre_base, got {out:?}"
                );
            }
        }

        // Contiguous empty Flashblock subblock 1 (`tx_count == 0`): evicts L2, preserves L1.
        let out_sub1 = engine
            .on_chain_event(
                ChainFeedEvent::PreconfDelta {
                    chain: Chain::Base,
                    parent_block_hash: harness.header.block_hash,
                    payload_id: B256::repeat_byte(0x66),
                    preconf_index: 1,
                    timestamp_ms: now_secs.saturating_mul(1_000).saturating_add(400),
                    txs_raw_rlp: Vec::new(),
                },
                None,
                Some(&chain_sim),
                now_secs,
            )
            .await
            .expect("preconf 1");
        assert!(matches!(
            out_sub1,
            ChainEventOutcome::PreconfProcessed {
                outcome: PreconfApplyOutcome::Applied {
                    preconf_index: 1,
                    tx_count: 0,
                    ..
                },
                warning: None,
            }
        ));
        assert_eq!(
            engine.overlay_identity(),
            OverlayStateIdentity::from_overlay_stack(&engine.overlay)
        );
        assert!(engine.overlay_identity().mempool_digest.is_none());
        assert!(engine.overlay_identity().preconf_digest.is_some());
    }

    #[test]
    fn streaming_rlp_mempool_prefilter_matches_filter_tx_precedence_across_eip2718_types() {
        use alloy_consensus::{Signed, TxEip1559, TxEip2930};
        use alloy_eips::eip2718::Encodable2718;
        use alloy_eips::eip2930::{AccessList, AccessListItem};
        use alloy_primitives::Signature;

        const CRITICAL_SEL: [u8; 4] = [0x36, 0x59, 0xcf, 0xe6];

        let mut watchlist = WatchlistRegistry::new(Chain::EthereumMainnet);
        let watched_al_addr = Address::repeat_byte(0x41);
        let watched_slot_addr = Address::repeat_byte(0x42);
        let watched_slot_key = B256::repeat_byte(0x77);
        let watched_target = Address::repeat_byte(0x43);
        watchlist.watch_pool(watched_al_addr);
        watchlist.watch_protocol_or_proxy(watched_target);
        watchlist.watch_storage_slot(watched_slot_addr, watched_slot_key);

        let dummy_sig = Signature::test_signature();

        // 1. Large EIP-1559 tx (>16 slots, spilling SmallVec on legacy path) with slot hit BEFORE
        //    address hit: Step 3 (WatchedAccessListAddress) MUST win over Step 4 (WatchedStorageSlot)!
        let mut al_items: Vec<AccessListItem> = vec![AccessListItem {
            address: watched_slot_addr,
            storage_keys: (0u8..12)
                .map(|i| {
                    if i == 10 {
                        watched_slot_key
                    } else {
                        B256::repeat_byte(i)
                    }
                })
                .collect(),
        }];
        al_items.push(AccessListItem {
            address: watched_al_addr,
            storage_keys: vec![B256::repeat_byte(0xaa); 6],
        });
        let tx_both = TxEip1559 {
            chain_id: 1,
            nonce: 1,
            gas_limit: 210_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: alloy_primitives::TxKind::Call(Address::repeat_byte(0x99)),
            value: U256::ZERO,
            input: Bytes::from_static(&CRITICAL_SEL),
            access_list: AccessList(al_items),
        };
        let raw_both = Signed::new_unchecked(tx_both, dummy_sig, B256::ZERO).encoded_2718();
        let slices = scan_typed_rlp_prefilter_slices(0x02, &raw_both).expect("valid eip1559");
        let decision = match_streaming_access_list(&watchlist, slices.access_list, slices.input)
            .expect("must match access list");
        assert_eq!(
            decision,
            PrefilterDecision::AdmitDirect {
                reason: DirectHitReason::WatchedAccessListAddress,
                matched_address: Some(watched_al_addr),
                matched_selector: Some(CRITICAL_SEL),
            },
            "Step 3 address hit must strictly precede Step 4 storage-slot hit"
        );

        // 2. EIP-2930 tx matching ONLY storage slot (no watched address in access list).
        let tx_slot_only = TxEip2930 {
            chain_id: 1,
            nonce: 2,
            gas_limit: 100_000,
            gas_price: 2_000_000_000,
            to: alloy_primitives::TxKind::Call(Address::repeat_byte(0x98)),
            value: U256::ZERO,
            input: Bytes::from_static(&CRITICAL_SEL),
            access_list: AccessList(vec![AccessListItem {
                address: watched_slot_addr,
                storage_keys: vec![B256::repeat_byte(0x01), watched_slot_key],
            }]),
        };
        let raw_slot = Signed::new_unchecked(tx_slot_only, dummy_sig, B256::ZERO).encoded_2718();
        let slices_slot = scan_typed_rlp_prefilter_slices(0x01, &raw_slot).expect("valid eip2930");
        assert_eq!(
            match_streaming_access_list(&watchlist, slices_slot.access_list, slices_slot.input),
            Some(PrefilterDecision::AdmitDirect {
                reason: DirectHitReason::WatchedStorageSlot,
                matched_address: Some(watched_slot_addr),
                matched_selector: Some(CRITICAL_SEL),
            }),
            "Step 4 storage slot match must preserve exact address and critical selector"
        );

        // 3. Direct input extraction parity for EIP-1559 & EIP-2930.
        assert_eq!(
            extract_rlp_input_only(&raw_both),
            &CRITICAL_SEL,
            "EIP-1559 direct input extraction must match calldata"
        );
        assert_eq!(
            extract_rlp_input_only(&raw_slot),
            &CRITICAL_SEL,
            "EIP-2930 direct input extraction must match calldata"
        );
    }
}
