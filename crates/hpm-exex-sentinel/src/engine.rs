//! End-to-end Phase-7 `ExEx` #1 [`SentinelEngine`] (`SPEC-14`, `ADR-030`).
//!
//! Orchestrates normalized chain feeds, `ExEx` #2 IPC events, Stage-1 prefiltering, Stage-2
//! counterfactual `evm2` simulation, two-tier raw-bytes ONNX assistance (`INV-SENT-07`), 4-layer
//! anti-bait defense, `HotExitCache`, zero-float `hpm-kernel::protection_math` cost optimization,
//! and zero-custody guardian dispatch.

use alloy_primitives::{Address, B256, Bytes, U256};
use hashbrown::{HashMap, HashSet};
use hpm_domain::{BlockRef, CanonicalWriter, Chain};
use hpm_exex_core::{
    BundleConditioningMode, CanonicalBlockFrame, CanonicalStateReader, ChainFeedEvent,
    ExExCheckpoint, GuardianConfirmationTier, GuardianCustodyTier, IndexerIpcEvent, OnnxVerdict,
    OverlayPin, PreconfApplyOutcome, PreconfSubblock, ProtectionIntentAck, ProtectionIntentCancel,
    ProtectionTriggerIntent, SentinelWatchlistSync, StateOverlayStack, WatchlistAck,
};
use hpm_kernel::{BPS_DENOMINATOR, ConfirmationTier, SuppressReason};
use hpm_pool_state::B256Bytes;
use hpm_sim::ChainSimulator;

use crate::antibait::{
    AntiGriefingLedger, AtomicL1Requirement, FrontrunPreservation, StandaloneCredibilityInput,
    build_trigger_precondition_call, select_l1_bundle_conditioning, select_unwind_pct_bps,
};
use crate::dispatcher::{
    AtomicExitCommitParams, DEFAULT_GUARDIAN_INTENT_TTL_SECS, GuardianDispatchTransport,
    ReplacementUuidCommitMode, SentinelStateStore, Tier0IntentSink, Tier0UnsignedWebhookPayload,
    TriggerIntentBuildParams,
};
use crate::error::{SentinelError, SentinelWarning};
use crate::hot_exit::{HotExitCache, HotExitCacheKey, HotExitPlan};
use crate::onnx_client::{
    OnnxCallOutcome, OnnxInferenceBackend, TierACodeCache, TierAFeatureInput, TierAFlags,
    TierBEconomicSignals, TierBFeatureInput, apply_onnx_verdict_policy,
    encode_tier_a_request_cached, encode_tier_b_request,
};
use crate::optimizer::{
    BidTierSpec, ChainFeeEnvironment, ExitOptimizationInput, ExitOptimizationOutcome,
    InclusionPlan, NativePriceQuote, optimize_protection_exit,
};
use crate::policy::{AntiGriefingFlags, OnnxAssistMode, ProtectPolicySpec};
use crate::prefilter::{CandidateTxSummary, PrefilterDecision, WatchlistRegistry};
use crate::simulator::{
    CounterfactualSimConfig, CounterfactualSimResult, CounterfactualTxInput, FiredTrigger,
    PositionStateProbe, PreProbeCache, SimCandidate, SimCandidateQueue, SimPriority,
    evaluate_risk_signal, simulate_counterfactual_tx_with_pre_cache,
};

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

/// Phase-7 `ExEx` #1 Live Sentinel Engine (`SPEC-14`, `ADR-030`, zero `dyn`, zero `unsafe`,
/// zero custody).
#[derive(Debug)]
pub struct SentinelEngine {
    chain: Chain,
    overlay: StateOverlayStack,
    state_store: SentinelStateStore,
    policy: ProtectPolicySpec,
    policy_id: B256,
    watchlist: WatchlistRegistry,
    sim_queue: SimCandidateQueue,
    hot_exit_cache: HotExitCache,
    anti_griefing: AntiGriefingLedger,
    onnx_backend: OnnxInferenceBackend,
    guardian_transport: GuardianDispatchTransport,
    tier0_sink: Tier0IntentSink,
    pinned_codehashes: HashSet<B256>,
    fresh_contracts: HashSet<Address>,
    proxy_addresses: HashSet<Address>,
    sim_config: CounterfactualSimConfig,
    pre_probe_cache: PreProbeCache,
    tier_a_code_cache: TierACodeCache,
    suspended_until_snapshot_sync: bool,
    last_finished_height: u64,
    wal_generation: u64,
    last_snapshot_file: String,
    warnings: Vec<SentinelWarning>,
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

        Ok(Self {
            chain,
            overlay,
            state_store,
            policy,
            policy_id,
            watchlist,
            sim_queue: SimCandidateQueue::default(),
            hot_exit_cache,
            anti_griefing,
            onnx_backend,
            guardian_transport,
            tier0_sink: Tier0IntentSink::new(),
            pinned_codehashes: HashSet::new(),
            fresh_contracts: HashSet::new(),
            proxy_addresses: HashSet::new(),
            sim_config: CounterfactualSimConfig::default(),
            pre_probe_cache: PreProbeCache::default(),
            tier_a_code_cache: TierACodeCache::new(),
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
    }

    /// Marks an address as a monitored proxy contract for Tier-B frame metadata.
    pub fn register_proxy_address(&mut self, proxy: Address) {
        self.proxy_addresses.insert(proxy);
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
        let Some(tip) = blocks.last() else {
            let pin = self.overlay.pin();
            return Ok(ChainEventOutcome::CanonicalCommitted {
                pin,
                finished_height: FinishedHeightToken {
                    chain: self.chain,
                    block_number: pin.canonical_block_number,
                    block_hash: pin.canonical_block_hash,
                },
            });
        };
        let reader = next_canonical.ok_or_else(|| {
            SentinelError::WalOrCheckpoint(
                "CanonicalCommitted requires CanonicalStateReader for the new tip".to_owned(),
            )
        })?;
        let pin = self.overlay.commit_canonical_block(tip, reader)?;
        self.pre_probe_cache.clear();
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
        self.pre_probe_cache.clear();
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
        self.pre_probe_cache.clear();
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
        self.pre_probe_cache.clear();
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

    fn handle_pending_mempool_tx(
        &mut self,
        tx_hash: B256,
        raw_eip2718: Bytes,
        seen_at_unix_ms: u64,
        from: Address,
        to: Option<Address>,
        gas_limit: u64,
    ) -> ChainEventOutcome {
        let summary = CandidateTxSummary {
            tx_hash,
            from,
            to,
            input: &[],
            gas_limit,
            access_list_addresses: &[],
            access_list_slots: &[],
            target_code_len: 0,
            target_age_blocks: 0,
            is_eip7702_delegated: false,
        };
        let decision = self.watchlist.filter_tx(&summary);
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

        let sim_result = simulate_counterfactual_tx_with_pre_cache(
            &self.overlay,
            eval.chain_sim.clone(),
            &eval.tx_input,
            eval.probes,
            &self.policy.triggers,
            &self.pinned_codehashes,
            self.watchlist.all_watched_addresses(),
            self.sim_config,
            &mut self.pre_probe_cache,
        )?;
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
                if self.policy.onnx_assist.mode == OnnxAssistMode::Disabled {
                    return Ok(Stage1GateOutcome::EarlyReturn(
                        CandidateEvalOutcome::SkippedByPrefilter,
                    ));
                }
                let OnnxInferenceBackend::UdsSidecar(client) = &self.onnx_backend else {
                    return Ok(Stage1GateOutcome::EarlyReturn(
                        CandidateEvalOutcome::SkippedByPrefilter,
                    ));
                };
                let mut flag_bits: u8 = 0;
                if eval.tx_summary.to.is_none() {
                    flag_bits |= TierAFlags::IS_CREATE_TX;
                }
                if eval.tx_summary.is_eip7702_delegated {
                    flag_bits |= TierAFlags::IS_EIP7702_DELEGATED;
                }
                let tier_a_req = encode_tier_a_request_cached(
                    &TierAFeatureInput {
                        calldata: eval.raw_calldata,
                        target_code: eval.target_code,
                        tx_value_wei: U256::ZERO,
                        gas_limit: eval.tx_summary.gas_limit,
                        priority_fee_ratio_bps: 10_000,
                        sender_nonce: 0,
                        target_age_blocks: eval.tx_summary.target_age_blocks,
                        flags: TierAFlags::from_bits(flag_bits),
                        touches_watched_pool_bitmap: 0,
                    },
                    &mut self.tier_a_code_cache,
                );
                match client.infer_tier_a_encoded(&tier_a_req).await? {
                    OnnxCallOutcome::Degraded(w9151) => {
                        local_warnings.push(w9151);
                        self.warnings.append(local_warnings);
                        Ok(Stage1GateOutcome::EarlyReturn(
                            CandidateEvalOutcome::SkippedByPrefilter,
                        ))
                    }
                    OnnxCallOutcome::Verdict(verdict) => {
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
        if self.policy.onnx_assist.mode == OnnxAssistMode::Disabled {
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

        match client.infer_tier_b_encoded(&tier_b_req).await? {
            OnnxCallOutcome::Degraded(w9151) => {
                local_warnings.push(w9151);
            }
            OnnxCallOutcome::Verdict(verdict) => {
                let effect = apply_onnx_verdict_policy(
                    &self.policy.onnx_assist,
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

        let pin = self.overlay.pin();
        let primary_key = HotExitCacheKey::new(eval.position_key, unwind_pct_bps);
        let full_key = HotExitCacheKey::new(eval.position_key, 10_000);
        let active_key = if self
            .hot_exit_cache
            .lookup_fresh(primary_key, pin.canonical_block_hash)
            .is_ok()
        {
            primary_key
        } else {
            let _ = self
                .hot_exit_cache
                .lookup_fresh(full_key, pin.canonical_block_hash)?;
            full_key
        };

        let requires_guard_v2 = self
            .policy
            .anti_griefing
            .flags
            .contains(AntiGriefingFlags::REQUIRE_GUARD_V2_PRECONDITION)
            && matches!(
                self.policy.custody_tier,
                GuardianCustodyTier::Tier1MakinaLeaf
                    | GuardianCustodyTier::Tier2SafePresigned
                    | GuardianCustodyTier::Tier2SafeModule
            );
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

        let plan = self
            .hot_exit_cache
            .lookup_fresh(active_key, pin.canonical_block_hash)?;
        let exit_plan_digest = plan.plan_digest;
        let expected_gas_units = plan.expected_gas_units;
        let estimated_slippage_base = plan.estimated_slippage_base;
        let representative_tx_rlp = Bytes::clone(&plan.representative_tx_rlp);

        let opt_outcome = optimize_protection_exit(&ExitOptimizationInput {
            policy: &self.policy,
            confirmation_tier: eval.confirmation_tier,
            fee_env: eval.fee_env,
            native_price: eval.native_price,
            v_pre_base: sim_result.v_pre_base,
            v_post_unprotected_base: sim_result.v_post_unprotected_base,
            c_slippage_base: estimated_slippage_base,
            forgone_yield_base: eval.forgone_yield_base,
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
        let committed = self
            .state_store
            .commit_exit_dispatch_state(&AtomicExitCommitParams {
                chain: self.chain,
                position_key: eval.position_key,
                block_number: pin.canonical_block_number,
                block_hash: pin.canonical_block_hash,
                timestamp_secs: eval.now_unix_secs,
                cost_base: inclusion_plan.c_total_base,
                exit_plan_digest,
                uuid_mode,
            })?;
        let intent_seq = committed.intent_seq;
        self.anti_griefing.record_charge(committed.charge);
        let replacement_uuid = committed.replacement_uuid;

        let trigger_evidence_blake3 =
            compute_trigger_evidence_digest(sim_result.tx_hash, &sim_result.fired_triggers);

        let c_bribe_max_wei = inclusion_plan
            .max_priority_fee_per_gas_wei
            .saturating_mul(u128::from(expected_gas_units));

        let build_params = TriggerIntentBuildParams {
            intent_seq,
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
            replacement_uuid,
            now_unix_secs: eval.now_unix_secs,
        };

        if self.policy.custody_tier == GuardianCustodyTier::Tier0UnsignedWebhook {
            return Ok(self.emit_tier0_webhook_outcome(&build_params, inclusion_plan, warnings));
        }

        match &self.guardian_transport {
            GuardianDispatchTransport::Tier0UnsignedOnly => {
                Ok(self.emit_tier0_webhook_outcome(&build_params, inclusion_plan, warnings))
            }
            GuardianDispatchTransport::AuthenticatedUds(dispatcher) => {
                let intent = dispatcher.build_signed_trigger_intent(&build_params)?;
                let ack = dispatcher.dispatch_trigger_intent(&intent).await?;
                Ok(CandidateEvalOutcome::DispatchedGuardianIntent {
                    intent: Box::new(intent),
                    ack: Box::new(ack),
                    inclusion_plan,
                    warnings,
                })
            }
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
        let mut cancels = Vec::new();
        let mut acks = Vec::new();

        for block in reverted_blocks {
            let uuids = self
                .state_store
                .take_pending_replacement_uuids(block.hash)?;
            if uuids.is_empty() {
                continue;
            }
            let seq = self.state_store.next_intent_seq(self.chain.chain_id().0)?;
            match &self.guardian_transport {
                GuardianDispatchTransport::Tier0UnsignedOnly => {
                    cancels.push(ProtectionIntentCancel {
                        intent_seq: seq,
                        chain_id: self.chain.chain_id().0,
                        reorg_epoch,
                        orphaned_block_hash: B256Bytes(block.hash.0),
                        replacement_uuids: uuids,
                        expires_at_unix_secs: now_unix_secs
                            .saturating_add(DEFAULT_GUARDIAN_INTENT_TTL_SECS),
                        ipc_auth_hmac: [0u8; 32],
                    });
                }
                GuardianDispatchTransport::AuthenticatedUds(dispatcher) => {
                    let cancel = dispatcher.build_signed_cancel_intent(
                        seq,
                        self.chain,
                        reorg_epoch,
                        block.hash,
                        uuids,
                        now_unix_secs,
                    )?;
                    let ack = dispatcher.dispatch_cancel_intent(&cancel).await?;
                    cancels.push(cancel);
                    acks.push(ack);
                }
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
        engine
            .upsert_hot_exit_plan(sample_hot_exit_plan(
                harness.position_key,
                harness.holder,
                harness.pool,
                harness.token,
                harness.header,
            ))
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

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept_verified().await.expect("accept tier b");
            let _ = read_hpmx_frame(&mut stream, hpm_exex_core::MAX_ONNX_FRAME_BYTES).await;
            tokio::time::sleep(Duration::from_millis(60)).await;
        });

        let onnx_client =
            crate::onnx_client::OnnxSidecarClient::new(crate::onnx_client::OnnxClientConfig {
                socket_path: onnx_sock,
                tier_a_timeout: Duration::from_millis(15),
                tier_b_timeout: Duration::from_millis(15),
                health_timeout: Duration::from_millis(50),
                allowed_peer_uids: Some(allowlist),
                expected_tier_a_sha256: None,
                expected_tier_b_sha256: None,
            });

        let harness = build_drain_harness(1_793_901_700);
        let mut engine = build_drain_engine(
            dir.path(),
            &harness,
            sample_policy_with_onnx("tier0_unsigned_webhook", "policy_gated"),
            OnnxInferenceBackend::UdsSidecar(Box::new(onnx_client)),
            GuardianDispatchTransport::Tier0UnsignedOnly,
        );

        let ctx = build_drain_eval_ctx(&harness, ConfirmationTier::Tier2CanonicalBlock);
        let out = engine
            .evaluate_candidate_tx(&ctx)
            .await
            .expect("degrades safely and dispatches");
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
}
