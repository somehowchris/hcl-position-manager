//! Base Denim (`200 ms` canonical blocks) dual Reth `ExEx` host wiring `"hpm-indexer"`
//! (`SPEC-15`) and `"hpm-sentinel"` (`SPEC-14`) onto `base-node-runner` (`ADR-030`).
//!
//! Architectural guarantees:
//! - **Strict Base Mainnet binding (`W2-09`):** Validates `chain_id == 8453` (`Chain::Base`)
//!   fail-closed before installing or running either `ExEx`.
//! - **Post-Denim 200 ms canonical blocks only:** Tracks sub-second millisecond timestamps via
//!   `BaseTime` (`0x4200000000000000000000000000000000000030` / [`BaseTimeUpdateTx`]), keeps
//!   Layer-1 `PreconfOverlay` strictly pass-through, and links **ZERO** retired Base Flashblocks
//!   crates or WebSocket clients.
//! - **Fail-closed historical MDBX state pinning (`W2-03`) & checkpoint-first warm startup
//!   (`W2-04`):** NEVER falls back to `provider.latest()` or mixes a newer `ctx.head`'s reader or
//!   header metadata (`timestamp`, `base_fee_per_gas`, `prevrandao`) with an older persisted
//!   checkpoint.
//! - **Per-block transitions, parent-block Channel-3 pre-state, and non-genesis bootstrap
//!   (`W2-05`):** Decomposes multi-block `ExecutionOutcome`s into exact per-block
//!   [`CommittedBlockTransition`]s, attaches the exact parent-block pre-state reader for
//!   sequential Channel-3 replay, emits [`reth_exex::ExExEvent::FinishedHeight`] directly from
//!   `step.finished_block_to_emit` (preserving mid-batch `GroupCommit` barriers), and refuses to
//!   commit an empty snapshot at a non-genesis head unless seeded via `--hpm.seed-snapshot` or
//!   hydrated from live MDBX state.
//! - **Live Sentinel evaluation (`W2-01`):** Drives canonical Base Denim block candidates touching
//!   watched positions through [`SentinelEngine::evaluate_candidate_tx`] and drives fired
//!   `lane_id = 0` [`ProtocolRiskSignal`] alerts through live Sentinel exit evaluation producing
//!   observable Tier-0 webhook / Guardian intent / `AlertOnly` outcomes.
//! - **Pinned ONNX model digests & `SO_PEERCRED` (`W2-08`):** Pins both Tier-A and Tier-B SHA-256
//!   digests alongside `PeerUidAllowlist::same_effective_uid()`.
//! - **Zero custody (`INV-CLI-06`):** Strictly read-only execution extensions with zero `hpm-exec`
//!   or private-key dependencies.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_consensus::transaction::TxHashRef;
use alloy_consensus::{BlockHeader, Header, Transaction};
use alloy_eips::BlockNumHash;
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_primitives::{Address, B256, Bytes, U256};
use base_common_consensus::{
    BaseBlock, BasePrimitives, BaseTimeUpdateTx, BaseTxEnvelope, Predeploys,
};
use base_execution_chainspec::BaseChainSpec;
use base_node_runner::{BaseNodeExtension, BaseNodeRunner, FromExtensionConfig, NodeHooks};
use futures::TryStreamExt;
use hpm_domain::{BlockRef, CanonicalWriter, Chain};
use hpm_exex_core::{
    BundleConditioningMode, CanonicalBlockFrame, CanonicalStateReader, ChainFeedEvent,
    DEFAULT_INDEXER_SOCKET_PATH, DEFAULT_STATE_CHANNEL_CAPACITY, DualLaneItem, ExExCheckpoint,
    ExExCoreError, GuardianConfirmationTier, GuardianCustodyTier, IndexerIpcEvent, OverlayPin,
    PeerUidAllowlist, ProtocolRiskKind, ProtocolRiskSignal, RawCommittedTx, SentinelWatchlistSync,
    SharedCodeCache, StateOverlayStack, WatchlistAck,
};
use hpm_exex_indexer::{
    DEFAULT_WATCHLIST_CHANNEL_CAPACITY, ExExIndexerConfig, ExExIndexerEngine, ExExIndexerError,
    ExExUndoWal, IndexerStepOutcome, IndexerSubscriberReceiver, IndexerUdsServer,
    PublishedSnapshot, SnapshotPublisher, WalDurabilityPolicy,
};
use hpm_exex_sentinel::{
    ActionLadderConfig, AdminMutationFlags, AntiGriefingConfig, BidTierSpec, CandidateEvalContext,
    CandidateEvalOutcome, CandidateTxSummary, ChainEventOutcome, ChainFeeEnvironment,
    CounterfactualTxInput, DEFAULT_GUARDIAN_INTENT_TTL_SECS, ExitOptimizationInput,
    ExitOptimizationOutcome, ExitRecipientTarget, FiredTrigger, FrontrunPreservation,
    GuardianDispatchTransport, HotExitCacheKey, InclusionPlan, IndexerEventOutcome,
    NativePriceQuote, OnnxAssistConfig, OnnxAssistMode, OnnxClientConfig, OnnxInferenceBackend,
    OnnxSidecarClient, PINNED_TIER_A_MODEL_SHA256, PINNED_TIER_B_MODEL_SHA256,
    PinnedOnnxModelManifest, PoolReserveDrainRule, PositionStateProbe, PrefilterDecision,
    ProtectEconomics, ProtectPolicySpec, ProtectScope, ProtectTriggers, ProxyOrAdminMutationRule,
    SentinelEngine, SentinelError, SentinelStateStore, Tier0UnsignedWebhookPayload, TriggerClass,
    TriggerIntentBuildParams, WRAPPER_PROMOTION_MIN_GAS_LIMIT, WatchlistRegistry,
    optimize_protection_exit, select_unwind_pct_bps,
};
use hpm_kernel::ConfirmationTier;
use hpm_rpc::{RollupDaModel, SnapshotHeader};
use hpm_sim::{
    BaseL1FeeConfig, BaseUpgradeId, BaseUpgradeSchedule, ChainSimulator, SimulationBlockMode,
    resolve_base_upgrade,
};
use parking_lot::Mutex;
use reth_execution_types::Chain as RethChain;
use reth_exex::{ExExContext, ExExHead, ExExNotification};
use reth_node_api::{FullNodeComponents, NodeTypes};
use reth_primitives_traits::RecoveredBlock;
use reth_storage_api::{BlockReader, HeaderProvider, StateProviderFactory};
use smallvec::SmallVec;
use tokio::sync::{Notify, mpsc, watch};

pub use crate::bootstrap::{
    BaseBootstrapPoolSeed, DEFAULT_MAX_BOOTSTRAP_POOLS_PER_FACTORY, build_empty_base_snapshot,
    hydrate_base_bootstrap_snapshot_from_mdbx, load_and_verify_seed_snapshot,
    load_and_verify_seed_snapshot_at_anchor,
};
use crate::mdbx_bridge::{BaseMdbxStateBridge, MdbxBridgeError, PersistentBaseMdbxBridge};
pub use crate::transitions::{
    TierAProbePolicy, chain_to_block_frames, chain_to_block_frames_filtered,
    chain_to_block_frames_for_sentinel_with_policy, chain_to_bundle_diff,
    chain_to_committed_transitions, chain_to_committed_transitions_filtered,
    chain_to_committed_transitions_for_sentinel,
    chain_to_committed_transitions_for_sentinel_with_policy,
    chain_to_committed_transitions_for_watch, execution_outcome_to_bundle_diff,
    extract_base_timestamp_ms, header_to_block_ref, recovered_block_to_ref, translate_notification,
    translate_notification_with_provider,
};

/// Target chain owned by `hpm-reth-base` (`chain_id = 8453`).
pub const BASE_CHAIN: Chain = Chain::Base;

/// Canonical Reth `ExEx` identifier for HPM's universal state discovery and indexer extension.
pub const BASE_INDEXER_EXEX_ID: &str = "hpm-indexer";

/// Canonical Reth `ExEx` identifier for HPM's live protection sentinel extension.
pub const BASE_SENTINEL_EXEX_ID: &str = "hpm-sentinel";

/// Base Denim activation Unix timestamp in seconds (November 5, 2026; native 200 ms blocks).
pub const BASE_DENIM_TIMESTAMP: u64 = hpm_sim::BASE_DENIM_TIMESTAMP;

/// Canonical Base Denim block interval in milliseconds (`200 ms`, `5 blocks/s`).
pub const BASE_DENIM_BLOCK_INTERVAL_MS: u64 = 200;

const _: () = assert!(BaseTimeUpdateTx::BLOCK_INTERVAL_MILLIS == 200);

/// Maximum recent [`BaseSentinelSignalAction`] records retained in memory on
/// [`BaseSentinelExExDriver`] before oldest entries are evicted (prevents unbounded daemon growth
/// across 432,000 blocks/day on 200 ms Base Denim).
pub const MAX_RETAINED_SIGNAL_ACTIONS: usize = 4_096;

/// Maximum recent [`Tier0UnsignedWebhookPayload`] risk-signal alerts retained in memory on
/// [`BaseSentinelExExDriver`] before oldest entries are evicted.
pub const MAX_RETAINED_TIER0_ALERTS: usize = 1_024;

fn push_bounded<T>(buf: &mut Vec<T>, item: T, max_retained: usize) {
    let cap = max_retained.max(1);
    if buf.len() >= cap {
        let drop_count = buf.len().saturating_add(1).saturating_sub(cap);
        let _ = buf.drain(..drop_count);
    }
    buf.push(item);
}

fn extend_bounded<T>(buf: &mut Vec<T>, items: impl IntoIterator<Item = T>, max_retained: usize) {
    let cap = max_retained.max(1);
    buf.extend(items);
    if buf.len() > cap {
        let drop_count = buf.len().saturating_sub(cap);
        let _ = buf.drain(..drop_count);
    }
}

/// Default cadenced crash-atomic `.rkyv` snapshot persistence interval on Base Denim
/// (`5` canonical blocks = `1 s`, while the `redb` ACID undo WAL commits every block;
/// `SPEC-15 §6.1`).
pub const BASE_DENIM_RKYV_CADENCE_BLOCKS: u64 = 5;

/// Canonical Base Denim `BaseTime` predeploy address (`0x4200000000000000000000000000000000000030`).
pub const BASE_TIME_PREDEPLOY: Address = Predeploys::BASE_TIME;

/// Canonical BLAKE3 domain separator for Base risk-signal trigger evidence digests.
const RISK_SIGNAL_EVIDENCE_DOMAIN: &str = "hpm.dev/v2.1/base-risk-signal-evidence";

/// Basis-point denominator (`10_000`).
const BPS_DENOM: u64 = 10_000;

/// Errors surfaced by the Base Reth `ExEx` host adapter.
#[derive(Debug, thiserror::Error)]
pub enum BaseExExError {
    /// Underlying `ExEx` #2 indexer engine error (`SPEC-15`).
    #[error("hpm-indexer error: {0}")]
    Indexer(#[from] ExExIndexerError),
    /// Underlying `ExEx` #1 sentinel engine error (`SPEC-14`).
    #[error("hpm-sentinel error: {0}")]
    Sentinel(#[from] SentinelError),
    /// Shared `hpm-exex-core` feed/overlay/IPC error.
    #[error("hpm-exex-core error: {0}")]
    Core(#[from] ExExCoreError),
    /// Local MDBX state bridge construction failure.
    #[error("MDBX bridge error: {0}")]
    MdbxBridge(#[from] MdbxBridgeError),
    /// Reth header or storage provider lookup failure.
    #[error("Reth provider error: {0}")]
    Provider(String),
    /// Received an empty `Chain` inside an `ExExNotification`.
    #[error("received ExExNotification with empty block range")]
    EmptyChainNotification,
    /// Invalid host configuration or policy loading failure.
    #[error("invalid Base ExEx host configuration: {0}")]
    Config(String),
    /// Host launched against a non-Base-Mainnet chain specification (`W2-09`).
    #[error(
        "hpm-reth-base is strictly bound to Base Mainnet (chain_id={expected}), refusing chain_id={observed}"
    )]
    UnsupportedChainId {
        /// Expected Base Mainnet chain ID (`8453`).
        expected: u64,
        /// Observed chain ID from the Reth chain spec.
        observed: u64,
    },
    /// Warm restart attempted to pair an anchor or MDBX reader from a different block with an
    /// older persisted checkpoint (`W2-04`).
    #[error(
        "persisted checkpoint pin mismatch: expected block {expected_block} ({expected_hash}), observed block {observed_block} ({observed_hash})"
    )]
    CheckpointPinMismatch {
        /// Persisted checkpoint block number.
        expected_block: u64,
        /// Persisted checkpoint block hash.
        expected_hash: B256,
        /// Caller-supplied or reader-pinned block number.
        observed_block: u64,
        /// Caller-supplied or reader-pinned block hash.
        observed_hash: B256,
    },
    /// Multi-block notification carried non-empty state diffs without matching per-block `revm`
    /// reverts (`W2-05a`).
    #[error(
        "multi-block notification ({block_count} blocks) carried state diffs with {revert_count} per-block reverts; refusing aggregate collapse"
    )]
    MissingPerBlockReverts {
        /// Number of blocks in the notification.
        block_count: usize,
        /// Number of per-block revert entries present in `BundleState::reverts`.
        revert_count: usize,
    },
    /// Cold start at a non-genesis Base head refused to commit an empty pool snapshot (`W2-05b`).
    #[error(
        "refusing to commit empty PoolSnapshot at non-genesis Base head block {block_number} ({block_hash}): {reason}"
    )]
    BootstrapRequired {
        /// Non-genesis head block number.
        block_number: u64,
        /// Non-genesis head block hash.
        block_hash: B256,
        /// Actionable explanation (pass `--hpm.seed-snapshot <PATH>` or hydrate from MDBX state).
        reason: String,
    },
    /// Seed snapshot file or MDBX hydration failed validation/alignment (`W2-05b`).
    #[error("Base pool bootstrap verification failed: {0}")]
    BootstrapMismatch(String),
    /// Reth `ExExManager` closed the `FinishedHeight` event channel unexpectedly.
    #[error("ExEx FinishedHeight channel closed at block {block_number} ({block_hash})")]
    FinishedHeightChannelClosed {
        /// Canonical height that could not be reported.
        block_number: u64,
        /// Canonical block hash that could not be reported.
        block_hash: B256,
    },
}

/// Validates that `chain_id` matches Base Mainnet (`Chain::Base`, `8453`) (`W2-09`).
///
/// Fails closed with [`BaseExExError::UnsupportedChainId`] when Base Sepolia (`84532`), devnet,
/// or any non-8453 chain spec is supplied.
///
/// # Errors
///
/// Returns [`BaseExExError::UnsupportedChainId`] if `chain_id != BASE_CHAIN.chain_id().0`.
pub const fn validate_base_mainnet_chain_id(chain_id: u64) -> Result<(), BaseExExError> {
    let expected = BASE_CHAIN.chain_id().0;
    if chain_id != expected {
        return Err(BaseExExError::UnsupportedChainId {
            expected,
            observed: chain_id,
        });
    }
    Ok(())
}

/// Validates that `spec` targets Base Mainnet (`chain_id = 8453`) (`W2-09`).
///
/// # Errors
///
/// Returns [`BaseExExError::UnsupportedChainId`] if `spec.chain.id() != 8453`.
pub fn validate_base_chain_spec(spec: &BaseChainSpec) -> Result<(), BaseExExError> {
    validate_base_mainnet_chain_id(spec.chain.id())
}

/// Builds a validated, fail-closed [`OnnxClientConfig`] for Base's `"hpm-sentinel"` sidecar
/// client (`W2-08`, `SPEC-14 §4.1`, `E9120`, `E9121`), pinning **BOTH** `expected_tier_a_sha256`
/// and `expected_tier_b_sha256` alongside `PeerUidAllowlist::same_effective_uid()`.
///
/// - When `manifest_path` is `Some(path)`, loads digests and rollout metadata via
///   [`OnnxClientConfig::from_manifest_file`].
/// - When `manifest_path` is `None`, constructs from [`OnnxClientConfig::with_default_socket`]
///   pinning [`PINNED_TIER_A_MODEL_SHA256`] and [`PINNED_TIER_B_MODEL_SHA256`], overrides
///   `socket_path`, and runs [`OnnxClientConfig::validate`].
///
/// # Errors
///
/// Returns [`BaseExExError::Sentinel`] if peer UID resolution fails, the manifest cannot be
/// loaded, or either model SHA-256 digest is missing/all-zero.
pub fn build_base_onnx_client_config(
    socket_path: PathBuf,
    manifest_path: Option<&Path>,
) -> Result<(OnnxClientConfig, Option<PinnedOnnxModelManifest>), BaseExExError> {
    if let Some(manifest_file) = manifest_path {
        let (cfg, manifest) = OnnxClientConfig::from_manifest_file(socket_path, manifest_file)?;
        return Ok((cfg, Some(manifest)));
    }
    let mut cfg = OnnxClientConfig::with_default_socket()?;
    cfg.socket_path = socket_path;
    cfg.allowed_peer_uids = Some(PeerUidAllowlist::same_effective_uid()?);
    cfg.expected_tier_a_sha256 = Some(PINNED_TIER_A_MODEL_SHA256);
    cfg.expected_tier_b_sha256 = Some(PINNED_TIER_B_MODEL_SHA256);
    cfg.validate()?;
    Ok((cfg, None))
}

/// Default conservative post-Denim Base OP Stack DA & operator fee model used when constructing
/// [`ChainFeeEnvironment::BasePostDenim`] (`W2-01`).
pub const fn default_base_post_denim_da_model() -> RollupDaModel {
    RollupDaModel::OpStack {
        l1_base_fee_wei: 10_000_000_000,
        blob_base_fee_wei: 1_000_000_000,
        base_fee_scalar: 1_368,
        blob_fee_scalar: 810_949,
        is_fjord: true,
        operator_fee_scalar: 100,
        operator_fee_constant: 100_000,
    }
}

const DEFAULT_BASE_BID_TIERS: [BidTierSpec; 2] = [
    BidTierSpec {
        label: "base_p50",
        priority_fee_per_gas_wei: 10_000_000,
        p_incl_bps: 8_500,
    },
    BidTierSpec {
        label: "base_p90",
        priority_fee_per_gas_wei: 100_000_000,
        p_incl_bps: 9_800,
    },
];

/// Default Base post-Denim priority-fee bid ladder evaluated by `hpm-kernel::protection_math`.
pub fn default_base_bid_tiers() -> Vec<BidTierSpec> {
    DEFAULT_BASE_BID_TIERS.to_vec()
}

/// Monitored position configuration enabling [`BaseSentinelExExDriver`] to drive canonical Base
/// Denim candidate transactions and `lane_id = 0` [`ProtocolRiskSignal`] alerts through the live
/// [`SentinelEngine`] protection pipeline (`W2-01`, `SPEC-14`).
#[derive(Clone, Debug)]
pub struct BaseMonitoredPosition {
    /// Monitored position identifier (matching `HotExitCacheKey::position_key`).
    pub position_key: B256,
    /// Position holder custody address (`recipient == holder` or mandate-listed).
    pub holder: Address,
    /// Contracts, pools, proxies, vaults, or oracles associated with this position (registered on
    /// `WatchlistRegistry` and matched against incoming `ProtocolRiskSignal` subjects).
    pub watched_addresses: Vec<Address>,
    /// Stage-2 counterfactual `evm2` position state probes.
    pub probes: Vec<PositionStateProbe>,
    /// Exact rational native-gas-token price quote in `base_currency` units.
    pub native_price: NativePriceQuote,
    /// Conservative forgone yield over `forgone_yield_horizon_secs` in `base_currency`.
    pub forgone_yield_base: U256,
    /// Estimated future re-entry gas limit.
    pub reentry_gas_limit: u64,
    /// Deterministic baseline threat materialization probability (`0..=10_000`).
    pub base_p_material_bps: u16,
    /// Candidate priority-fee bid tiers evaluated by `hpm-kernel::protection_math`.
    pub bid_tiers: Vec<BidTierSpec>,
    /// Optional custom `HpmPostConditionGuardV2` address (`None` uses canonical CREATE2 address).
    pub guard_v2_address: Option<Address>,
    /// Conservative pre-threat position value in `base_currency` smallest units (used when
    /// optimizing exits triggered by `lane_id = 0` [`ProtocolRiskSignal`] events).
    pub estimated_position_value_base: U256,
}

/// Observable outcome produced when `"hpm-sentinel"` drives a canonical Base Denim transaction
/// candidate or a fired `lane_id = 0` [`ProtocolRiskSignal`] through the live [`SentinelEngine`]
/// pipeline (`W2-01`, `SPEC-14`).
#[derive(Clone, Debug)]
pub enum BaseSentinelSignalAction {
    /// Canonical or pending transaction touching a watched position/contract was evaluated
    /// end-to-end through [`SentinelEngine::evaluate_candidate_tx`].
    CandidateEvaluated {
        /// Monitored position identifier.
        position_key: B256,
        /// Evaluated transaction hash.
        tx_hash: B256,
        /// Full [`SentinelEngine::evaluate_candidate_tx`] outcome (`DispatchedTier0Webhook`,
        /// `DispatchedGuardianIntent`, `SuppressedAlertOnly`, `NoTriggerFired`, etc.).
        outcome: Box<CandidateEvalOutcome>,
    },
    /// Fired `lane_id = 0` [`ProtocolRiskSignal`] passed `HotExitCache` verification and
    /// `hpm-kernel::protection_math` `(I1)/(I2)/(I3)` optimization, emitting an observable
    /// zero-custody Tier-0 protection payload.
    RiskSignalExitDispatched {
        /// Monitored position identifier.
        position_key: B256,
        /// Trigger fired by `evaluate_risk_signal`.
        trigger: Box<FiredTrigger>,
        /// Emitted unsigned Tier-0 protection payload.
        payload: Box<Tier0UnsignedWebhookPayload>,
        /// Selected Base post-Denim inclusion plan.
        inclusion_plan: Box<InclusionPlan>,
    },
    /// Fired risk signal or candidate trigger was downgraded to observable `AlertOnly` (e.g.,
    /// suppressed by `(I1)/(I2)/(I3)`, reorg sync suspension, missing/stale `HotExitPlan`, or
    /// anti-griefing cooldown/budget).
    AlertOnly {
        /// Monitored position identifier (`B256::ZERO` when policy-global without configured
        /// positions).
        position_key: B256,
        /// Threat transaction hash, when associated with a transaction.
        tx_hash: Option<B256>,
        /// Trigger class that fired (or `ProxyOrAdminMutation` for unmapped evaluation errors).
        trigger_class: TriggerClass,
        /// Structured reason why automated exit dispatch was downgraded to `AlertOnly`.
        reason: String,
    },
}

/// Configuration for the standalone Base Denim dual-`ExEx` host (`"hpm-indexer"` +
/// `"hpm-sentinel"`).
///
/// Strictly zero-custody (`INV-CLI-06`): carries no EVM private keys or keystore paths.
#[derive(Clone, Debug)]
pub struct HpmBaseHostConfig {
    /// Root data directory storing `redb` undo WALs, Sentinel state, and crash-atomic `.rkyv`
    /// snapshots.
    pub data_dir: PathBuf,
    /// Crash-atomic `.rkyv` disk publication cadence in canonical blocks (defaults to
    /// [`BASE_DENIM_RKYV_CADENCE_BLOCKS`] = `5`, i.e., `1 s` at 200 ms blocks).
    pub rkyv_checkpoint_cadence_blocks: u64,
    /// Whether to expose the optional `HPMX` Unix-domain-socket server (`IndexerUdsServer`) for
    /// out-of-process consumers (`hpm-api`, `hpm-runtime`, `hpm-routing`).
    pub enable_uds_server: bool,
    /// Unix-domain-socket path for [`IndexerUdsServer`] when [`Self::enable_uds_server`] is set.
    pub indexer_socket_path: PathBuf,
    /// Optional Unix-domain-socket path to the isolated out-of-process ONNX sidecar
    /// (`integrations/hpm-onnx-sidecar`). When `None`, Sentinel runs purely deterministic
    /// Bloom + `evm2` + 7-trigger protection (`OnnxInferenceBackend::Disabled`).
    pub onnx_socket_path: Option<PathBuf>,
    /// Optional path to `models/manifest.toml` pinning Tier-A and Tier-B ONNX model SHA-256
    /// digests and rollout stage (`W2-08`). When `None`, uses compile-time pinned digests
    /// (`PINNED_TIER_A_MODEL_SHA256` and `PINNED_TIER_B_MODEL_SHA256`).
    pub onnx_models_manifest_path: Option<PathBuf>,
    /// Optional `.rkyv` seed [`hpm_pool_state::PoolSnapshot`] file used to bootstrap a fresh HPM
    /// data directory at a non-genesis Base head (`--hpm.seed-snapshot`, `W2-05b`).
    pub seed_snapshot_path: Option<PathBuf>,
    /// Optional explicit Base AMM pool seeds hydrated from live local MDBX state when cold-starting
    /// at a non-genesis head without `--hpm.seed-snapshot` (`W2-05b`).
    pub bootstrap_seed_pools: Vec<BaseBootstrapPoolSeed>,
    /// Maximum pools enumerated per Base manifest factory during cold-start MDBX hydration
    /// (`W2-05b`).
    pub max_bootstrap_pools_per_factory: usize,
    /// WAL durability policy for `"hpm-indexer"` (defaults to [`WalDurabilityPolicy::Immediate`]).
    pub wal_durability_policy: WalDurabilityPolicy,
    /// Active declarative protection policy governing `"hpm-sentinel"`.
    pub policy: ProtectPolicySpec,
    /// Optional initial contract/proxy/pool addresses registered in `"hpm-sentinel"`'s watchlist
    /// and synchronized to `"hpm-indexer"` on startup.
    pub initial_watchlist_addresses: Vec<Address>,
    /// Monitored positions driving live Sentinel candidate and risk-signal evaluation (`W2-01`).
    pub monitored_positions: Vec<BaseMonitoredPosition>,
    /// Base post-Denim OP Stack DA & operator fee model for Sentinel optimization (`W2-01`).
    pub base_da_model: RollupDaModel,
    /// Whether `"hpm-indexer"` enables bounded Channel-3 selective `evm2` `HpmInspector` replay
    /// (5 ms Base Denim cap; `true` by default).
    pub enable_channel3_replay: bool,
    /// Bounded request channel depth for [`BaseMdbxStateBridge`].
    pub mdbx_channel_capacity: usize,
}

impl HpmBaseHostConfig {
    /// Creates a canonical Base Denim (`200 ms`) configuration rooted at `data_dir`.
    ///
    /// Configures:
    /// - `rkyv_checkpoint_cadence_blocks = 5` (`1 s` disk cadence with per-block `redb` ACID WAL),
    /// - `GuardianCustodyTier::Tier0UnsignedWebhook` (strict zero-custody default),
    /// - `OnnxInferenceBackend::Disabled` unless explicitly enabled (with compile-time or
    ///   manifest-pinned SHA-256 digests + `SO_PEERCRED` whenever enabled),
    /// - zero retired Base Flashblocks state.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            rkyv_checkpoint_cadence_blocks: BASE_DENIM_RKYV_CADENCE_BLOCKS,
            enable_uds_server: false,
            indexer_socket_path: PathBuf::from(DEFAULT_INDEXER_SOCKET_PATH),
            onnx_socket_path: None,
            onnx_models_manifest_path: None,
            seed_snapshot_path: None,
            bootstrap_seed_pools: Vec::new(),
            max_bootstrap_pools_per_factory: DEFAULT_MAX_BOOTSTRAP_POOLS_PER_FACTORY,
            wal_durability_policy: WalDurabilityPolicy::Immediate,
            policy: default_base_denim_protect_policy(),
            initial_watchlist_addresses: Vec::new(),
            monitored_positions: Vec::new(),
            base_da_model: default_base_post_denim_da_model(),
            enable_channel3_replay: true,
            mdbx_channel_capacity: DEFAULT_STATE_CHANNEL_CAPACITY,
        }
    }

    /// Builds the [`ExExIndexerConfig`] pinned to [`Chain::Base`] with cadenced `.rkyv`
    /// publication (`rkyv_checkpoint_cadence_blocks`) and configured WAL durability policy.
    pub fn indexer_config(&self) -> ExExIndexerConfig {
        let mut cfg = ExExIndexerConfig::new(BASE_CHAIN, &self.data_dir);
        cfg.publisher.rkyv_checkpoint_cadence_blocks = self.rkyv_checkpoint_cadence_blocks.max(1);
        cfg.enable_channel3_replay = self.enable_channel3_replay;
        cfg.wal_durability_policy = self.wal_durability_policy;
        cfg
    }

    /// Returns the durable `redb` state store path for `"hpm-sentinel"`.
    pub fn sentinel_wal_path(&self) -> PathBuf {
        self.data_dir
            .join(format!("sentinel-state-{}.redb", BASE_CHAIN.chain_id().0))
    }

    /// Builds and validates Base's [`OnnxClientConfig`] when [`Self::onnx_socket_path`] is set
    /// (`W2-08`), pinning both Tier-A and Tier-B SHA-256 digests alongside
    /// `PeerUidAllowlist::same_effective_uid()`.
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError::Sentinel`] if manifest loading, UID allowlist construction, or
    /// digest validation fails.
    pub fn build_onnx_client_config(
        &self,
    ) -> Result<Option<(OnnxClientConfig, Option<PinnedOnnxModelManifest>)>, BaseExExError> {
        let Some(socket_path) = &self.onnx_socket_path else {
            return Ok(None);
        };
        build_base_onnx_client_config(
            socket_path.clone(),
            self.onnx_models_manifest_path.as_deref(),
        )
        .map(Some)
    }
}

/// Constructs the default zero-custody Base Denim protection policy (`Tier0UnsignedWebhook`,
/// `OnnxAssistMode::Disabled`, zero hardcoded user addresses per `ADR-010`).
pub fn default_base_denim_protect_policy() -> ProtectPolicySpec {
    ProtectPolicySpec {
        label: "base_denim_default_shield".to_owned(),
        version: "1.0.0".to_owned(),
        risk_mandate_ref: "risk_mandate.default".to_owned(),
        scope: ProtectScope {
            positions: vec!["position.base_watched".to_owned()],
            base_currency: "asset.usdc_base".to_owned(),
            exit_sink_asset: "asset.usdc_base".to_owned(),
            exit_recipient: ExitRecipientTarget::Holder,
        },
        triggers: ProtectTriggers {
            pool_reserve_drain: Some(PoolReserveDrainRule {
                max_reserve_drain_bps: 1_500,
            }),
            price_depeg: None,
            lp_range_cliff: None,
            lending_health: None,
            vault_share_drop: None,
            oracle_shock: None,
            proxy_or_admin_mutation: Some(ProxyOrAdminMutationRule {
                flags: AdminMutationFlags::ALL,
            }),
        },
        economics: ProtectEconomics::default(),
        anti_griefing: AntiGriefingConfig::default(),
        onnx_assist: OnnxAssistConfig::default(),
        custody_tier: GuardianCustodyTier::Tier0UnsignedWebhook,
        allowed_sentinel_module: None,
        action_ladder: ActionLadderConfig::default(),
    }
}

/// Lock-free in-process coordination bus connecting co-hosted `"hpm-indexer"` (`ExEx` #2) and
/// `"hpm-sentinel"` (`ExEx` #1) inside the same `hpm-reth-base` node process (`ADR-030`).
///
/// Provides:
/// - Zero-copy `Arc<PublishedSnapshot>` publication via `tokio::sync::watch` and `scc::HashMap`,
/// - Dual-lane `IndexerIpcEvent` subscription (`lane_id = 0` non-droppable `ProtocolRiskSignal` /
///   `EntityReorged` / `WatchlistAck` strictly ahead of `lane_id = 1` snapshots/deltas),
/// - Direct reverse `SentinelWatchlistSync` delivery from `"hpm-sentinel"` -> `"hpm-indexer"`.
#[derive(Debug)]
pub struct SharedBaseExExBus {
    publisher: OnceLock<Arc<SnapshotPublisher>>,
    publisher_ready: Notify,
    watchlist_tx: mpsc::Sender<SentinelWatchlistSync>,
    watchlist_rx: Mutex<Option<mpsc::Receiver<SentinelWatchlistSync>>>,
    code_cache: SharedCodeCache,
}

impl Default for SharedBaseExExBus {
    fn default() -> Self {
        let (watchlist_tx, watchlist_rx) = mpsc::channel(DEFAULT_WATCHLIST_CHANNEL_CAPACITY);
        Self {
            publisher: OnceLock::new(),
            publisher_ready: Notify::new(),
            watchlist_tx,
            watchlist_rx: Mutex::new(Some(watchlist_rx)),
            code_cache: SharedCodeCache::default(),
        }
    }
}

impl SharedBaseExExBus {
    /// Creates a new shared in-process bus for co-hosted Base `ExEx`es.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Returns a shared handle to the bounded cross-block immutable bytecode cache shared between
    /// co-hosted `"hpm-indexer"` and `"hpm-sentinel"` persistent MDBX bridges.
    pub fn code_cache(&self) -> SharedCodeCache {
        self.code_cache.share()
    }

    /// Registers `"hpm-indexer"`'s [`SnapshotPublisher`] and wakes any waiting `"hpm-sentinel"`
    /// initialization task.
    pub fn register_publisher(&self, publisher: Arc<SnapshotPublisher>) {
        let _ = self.publisher.set(publisher);
        self.publisher_ready.notify_waiters();
    }

    /// Returns the registered [`SnapshotPublisher`], if `"hpm-indexer"` has initialized.
    pub fn publisher(&self) -> Option<Arc<SnapshotPublisher>> {
        self.publisher.get().map(Arc::clone)
    }

    /// Awaits `"hpm-indexer"`'s [`SnapshotPublisher`] registration without polling or lost wakeups.
    pub async fn wait_for_publisher(&self) -> Arc<SnapshotPublisher> {
        loop {
            if let Some(publisher) = self.publisher.get() {
                return Arc::clone(publisher);
            }
            let notified = self.publisher_ready.notified();
            if let Some(publisher) = self.publisher.get() {
                return Arc::clone(publisher);
            }
            notified.await;
        }
    }

    /// Returns the latest immutable [`PublishedSnapshot`] for Base directly from `scc::HashMap`.
    pub fn latest_snapshot(&self) -> Option<Arc<PublishedSnapshot>> {
        self.publisher
            .get()
            .and_then(|publisher| publisher.latest_for_chain(BASE_CHAIN))
    }

    /// Subscribes an in-process `tokio::sync::watch` receiver to immutable snapshot pointer swaps.
    pub fn subscribe_watch(&self) -> Option<watch::Receiver<Option<Arc<PublishedSnapshot>>>> {
        self.publisher
            .get()
            .map(|publisher| publisher.subscribe_watch())
    }

    /// Clones the reverse `SentinelWatchlistSync` sender targeting `"hpm-indexer"`.
    pub fn watchlist_sender(&self) -> mpsc::Sender<SentinelWatchlistSync> {
        self.watchlist_tx.clone()
    }

    /// Claims the single-consumer `SentinelWatchlistSync` receiver for `"hpm-indexer"`.
    pub fn take_watchlist_receiver(&self) -> Option<mpsc::Receiver<SentinelWatchlistSync>> {
        self.watchlist_rx.lock().take()
    }
}

/// Opens a strict block-hash-pinned [`CanonicalStateReader::MdbxLocal`] from Reth's
/// [`StateProviderFactory`] (`W2-03`).
///
/// **Fail-closed:** NEVER falls back to `provider.latest()` or another block hash.
///
/// # Errors
///
/// Returns [`BaseExExError::MdbxBridge`] if Reth cannot resolve `state_by_block_hash(block_hash)`
/// or `history_by_block_hash(block_hash)`.
pub fn open_pinned_state_reader<P>(
    provider: &P,
    block_number: u64,
    block_hash: B256,
    capacity: usize,
) -> Result<CanonicalStateReader, BaseExExError>
where
    P: StateProviderFactory,
{
    let bridge = BaseMdbxStateBridge::from_factory(
        provider,
        BASE_CHAIN,
        block_number,
        block_hash,
        capacity,
    )?;
    Ok(bridge.into_reader())
}

fn resolve_header_metadata_from_provider<P>(
    provider: &P,
    expected_number: u64,
    block_hash: B256,
) -> Result<(BlockRef, u128, B256), BaseExExError>
where
    P: HeaderProvider<Header = Header>,
{
    let header = provider
        .header(block_hash)
        .map_err(|err| BaseExExError::Provider(format!("header({block_hash}): {err}")))?
        .ok_or_else(|| {
            BaseExExError::Provider(format!(
                "missing canonical header for Base block {expected_number} ({block_hash})"
            ))
        })?;
    if header.number() != expected_number {
        return Err(BaseExExError::Provider(format!(
            "header number mismatch for {block_hash}: expected {expected_number}, observed {}",
            header.number()
        )));
    }
    Ok((
        header_to_block_ref(&header, block_hash),
        u128::from(header.base_fee_per_gas().unwrap_or(0)),
        header.mix_hash().unwrap_or(B256::ZERO),
    ))
}

fn peek_existing_indexer_checkpoint(
    idx_cfg: &ExExIndexerConfig,
) -> Result<Option<ExExCheckpoint>, BaseExExError> {
    if !idx_cfg.wal_path.exists() {
        return Ok(None);
    }
    let wal = ExExUndoWal::open(&idx_cfg.wal_path)?;
    let ckpt = wal.load_checkpoint(BASE_CHAIN)?;
    drop(wal);
    Ok(ckpt)
}

/// Outcome returned by [`BaseIndexerExExDriver::handle_notification`].
#[derive(Debug)]
pub struct BaseIndexerNotificationOutcome {
    /// Safe canonical height to emit via Reth [`reth_exex::ExExEvent::FinishedHeight`].
    ///
    /// Derived directly from [`IndexerStepOutcome::finished_block_to_emit`] `(u64, B256)`
    /// (`W2-05a`, preserving mid-batch `GroupCommit` durable barriers), strictly `Some` ONLY
    /// post-`redb` `Durability::Immediate` commit on `ChainCommitted` / `ChainReorged`, and
    /// **ALWAYS `None`** on `ChainReverted`.
    pub finished_height: Option<BlockNumHash>,
    /// Underlying `ExEx` #2 indexing step telemetry and alerts.
    pub step: IndexerStepOutcome,
}

/// Single-writer driver wrapping [`ExExIndexerEngine`] for Base Denim (`200 ms`) Reth `ExEx`
/// notifications.
#[derive(Debug)]
pub struct BaseIndexerExExDriver {
    engine: ExExIndexerEngine,
    bus: Arc<SharedBaseExExBus>,
    watchlist_rx: Option<mpsc::Receiver<SentinelWatchlistSync>>,
    mdbx_capacity: usize,
    enable_channel3_replay: bool,
    mdbx_bridge: Option<PersistentBaseMdbxBridge>,
}

impl BaseIndexerExExDriver {
    /// Opens (or cold-starts) `"hpm-indexer"` anchored at `anchor` and registers its
    /// [`SnapshotPublisher`] onto `bus` for immediate in-process sharing with `"hpm-sentinel"`.
    ///
    /// Enforces `W2-05b` non-genesis bootstrap safety:
    /// - If a persisted `redb` checkpoint exists, warm-restarts cleanly from disk.
    /// - Else if [`HpmBaseHostConfig::seed_snapshot_path`] is set, loads & verifies the seed
    ///   snapshot against `anchor`.
    /// - Else if `anchor.number == 0`, initializes the genesis empty snapshot.
    /// - Else (`anchor.number > 0`), hydrates existing Base pools from `initial_reader` via
    ///   [`hydrate_base_bootstrap_snapshot_from_mdbx`] and **fails closed** with
    ///   [`BaseExExError::BootstrapRequired`] if zero pools could be hydrated (never silently
    ///   writing an empty snapshot checkpoint at a synced head).
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError::BootstrapRequired`], [`BaseExExError::BootstrapMismatch`], or
    /// [`BaseExExError::Indexer`] on bootstrap/WAL/invariant failure.
    pub fn open(
        config: &HpmBaseHostConfig,
        anchor: BlockRef,
        initial_reader: Option<CanonicalStateReader>,
        bus: Arc<SharedBaseExExBus>,
    ) -> Result<Self, BaseExExError> {
        let idx_cfg = config.indexer_config();
        let existing_ckpt = peek_existing_indexer_checkpoint(&idx_cfg)?;

        let initial_pools = if let Some(ckpt) = existing_ckpt {
            build_empty_base_snapshot(BlockRef {
                chain: BASE_CHAIN,
                number: ckpt.block_number,
                hash: ckpt.block_hash.to_b256(),
                parent_hash: ckpt.parent_hash.to_b256(),
                state_root: ckpt.state_root.to_b256(),
                timestamp: anchor.timestamp,
            })
        } else if let Some(seed_path) = &config.seed_snapshot_path {
            load_and_verify_seed_snapshot_at_anchor(seed_path, anchor)?
        } else if anchor.number == 0 {
            build_empty_base_snapshot(anchor)
        } else {
            let Some(reader) = initial_reader.as_ref() else {
                return Err(BaseExExError::BootstrapRequired {
                    block_number: anchor.number,
                    block_hash: anchor.hash,
                    reason: "supply --hpm.seed-snapshot <PATH> or provide a pinned MDBX state reader to hydrate existing Base pools before checkpointing".to_owned(),
                });
            };
            let hydrated =
                hydrate_base_bootstrap_snapshot_from_mdbx(anchor, 0, B256::ZERO, reader, config)?;
            if hydrated.csr.num_pools == 0 {
                return Err(BaseExExError::BootstrapRequired {
                    block_number: anchor.number,
                    block_hash: anchor.hash,
                    reason: "MDBX manifest/seed pool hydration discovered 0 pools; supply --hpm.seed-snapshot <PATH> or configure bootstrap_seed_pools before checkpointing".to_owned(),
                });
            }
            hydrated
        };

        let engine = ExExIndexerEngine::open(idx_cfg, initial_pools, initial_reader)?;
        bus.register_publisher(Arc::clone(engine.publisher()));
        let watchlist_rx = bus.take_watchlist_receiver();

        Ok(Self {
            engine,
            bus,
            watchlist_rx,
            mdbx_capacity: config.mdbx_channel_capacity.max(1),
            enable_channel3_replay: config.enable_channel3_replay,
            mdbx_bridge: None,
        })
    }

    /// Opens `"hpm-indexer"` directly against Reth's `StateProviderFactory + HeaderProvider`
    /// anchored at `node_head` (`W2-03`, `W2-04`, `W2-05b`).
    ///
    /// - **Warm restart:** Loads the persisted `redb` checkpoint FIRST, verifies its canonical
    ///   header, and opens the startup MDBX reader strictly at `(ckpt.block_number,
    ///   ckpt.block_hash)` (never `node_head` and never `latest()`).
    /// - **Cold start with `--hpm.seed-snapshot`:** Verifies the seed snapshot against `node_head`
    ///   or its canonical ancestor header in `provider` and pins the startup MDBX reader strictly
    ///   at the seed snapshot's block.
    /// - **Cold start without seed snapshot at non-genesis head:** Hydrates live Base pools from
    ///   MDBX state at `node_head` and fails closed with [`BaseExExError::BootstrapRequired`] if
    ///   zero pools are discovered.
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError`] if header lookup, fail-closed MDBX state pinning, bootstrap
    /// verification, or WAL initialization fails.
    pub fn open_from_provider<P>(
        config: &HpmBaseHostConfig,
        node_head: BlockNumHash,
        provider: &P,
        bus: Arc<SharedBaseExExBus>,
    ) -> Result<Self, BaseExExError>
    where
        P: StateProviderFactory + HeaderProvider<Header = Header>,
    {
        let idx_cfg = config.indexer_config();
        let existing_ckpt = peek_existing_indexer_checkpoint(&idx_cfg)?;
        let mdbx_capacity = config.mdbx_channel_capacity.max(1);
        let mut mdbx_bridge = PersistentBaseMdbxBridge::spawn_idle_with_code_cache(
            BASE_CHAIN,
            mdbx_capacity,
            bus.code_cache(),
        )?;

        let (initial_pools, initial_reader) = if let Some(ckpt) = existing_ckpt {
            let ckpt_hash = ckpt.block_hash.to_b256();
            let (ckpt_ref, _, _) =
                resolve_header_metadata_from_provider(provider, ckpt.block_number, ckpt_hash)?;
            let reader =
                mdbx_bridge.switch_head_from_factory(provider, ckpt.block_number, ckpt_hash)?;
            (build_empty_base_snapshot(ckpt_ref), Some(reader))
        } else {
            let (anchor, base_fee_wei, prevrandao) =
                resolve_header_metadata_from_provider(provider, node_head.number, node_head.hash)?;
            if let Some(seed_path) = &config.seed_snapshot_path {
                let seed_pools = load_and_verify_seed_snapshot(seed_path, anchor, provider)?;
                let seed_reader = mdbx_bridge.switch_head_from_factory(
                    provider,
                    seed_pools.header.block_number,
                    seed_pools.header.block_hash.to_b256(),
                )?;
                (seed_pools, Some(seed_reader))
            } else if anchor.number == 0 {
                let reader =
                    mdbx_bridge.switch_head_from_factory(provider, anchor.number, anchor.hash)?;
                (build_empty_base_snapshot(anchor), Some(reader))
            } else {
                let reader =
                    mdbx_bridge.switch_head_from_factory(provider, anchor.number, anchor.hash)?;
                let hydrated = hydrate_base_bootstrap_snapshot_from_mdbx(
                    anchor,
                    base_fee_wei,
                    prevrandao,
                    &reader,
                    config,
                )?;
                if hydrated.csr.num_pools == 0 {
                    return Err(BaseExExError::BootstrapRequired {
                        block_number: anchor.number,
                        block_hash: anchor.hash,
                        reason: "MDBX manifest/seed pool hydration discovered 0 pools; supply --hpm.seed-snapshot <PATH> or hydrate existing Base pools before checkpointing".to_owned(),
                    });
                }
                (hydrated, Some(reader))
            }
        };

        let engine = ExExIndexerEngine::open(idx_cfg, initial_pools, initial_reader)?;
        bus.register_publisher(Arc::clone(engine.publisher()));
        let watchlist_rx = bus.take_watchlist_receiver();

        Ok(Self {
            engine,
            bus,
            watchlist_rx,
            mdbx_capacity,
            enable_channel3_replay: config.enable_channel3_replay,
            mdbx_bridge: Some(mdbx_bridge),
        })
    }

    /// Returns the durable [`ExExHead`] recovered from `redb` `exex_checkpoints` for startup
    /// notification stream alignment (`ctx.set_notifications_with_head`).
    pub fn startup_exex_head(&self) -> ExExHead {
        let ckpt = self.engine.checkpoint();
        ExExHead::new(BlockNumHash::new(
            ckpt.block_number,
            ckpt.block_hash.to_b256(),
        ))
    }

    /// Returns a read-only view of the durable [`ExExCheckpoint`].
    pub fn checkpoint(&self) -> &ExExCheckpoint {
        self.engine.checkpoint()
    }

    /// Returns the underlying [`ExExIndexerEngine`] for inspection or watch-set configuration.
    pub const fn engine(&self) -> &ExExIndexerEngine {
        &self.engine
    }

    /// Returns a mutable reference to the underlying [`ExExIndexerEngine`].
    pub const fn engine_mut(&mut self) -> &mut ExExIndexerEngine {
        &mut self.engine
    }

    /// Returns the shared [`SnapshotPublisher`].
    pub fn publisher(&self) -> Arc<SnapshotPublisher> {
        Arc::clone(self.engine.publisher())
    }

    /// Returns the shared in-process coordination bus.
    pub fn bus(&self) -> &Arc<SharedBaseExExBus> {
        &self.bus
    }

    /// Forces an explicit `redb::Durability::Immediate` `fdatasync` barrier on the underlying
    /// WAL and returns the exact durable [`BlockNumHash`] safe to report via
    /// [`reth_exex::ExExEvent::FinishedHeight`] (`W2-05a`).
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError::Indexer`] on WAL persistence failure.
    pub fn flush_durable_block(&mut self) -> Result<Option<BlockNumHash>, BaseExExError> {
        Ok(self
            .engine
            .flush_durable_block()?
            .map(|(num, hash)| BlockNumHash::new(num, hash)))
    }

    /// Applies a single incoming [`SentinelWatchlistSync`] and broadcasts [`WatchlistAck`] on
    /// `lane_id = 0`.
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError::Indexer`] on chain mismatch or WAL persistence failure.
    pub fn apply_watchlist_sync(
        &mut self,
        sync: &SentinelWatchlistSync,
    ) -> Result<WatchlistAck, BaseExExError> {
        Ok(self.engine.apply_watchlist_sync(sync)?)
    }

    /// Non-blockingly drains all queued in-process [`SentinelWatchlistSync`] frames from
    /// `"hpm-sentinel"`.
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError::Indexer`] if applying any sync fails.
    pub fn drain_watchlist_syncs(&mut self) -> Result<Vec<WatchlistAck>, BaseExExError> {
        let mut pending = Vec::new();
        if let Some(rx) = self.watchlist_rx.as_mut() {
            while let Ok(sync) = rx.try_recv() {
                pending.push(sync);
            }
        }
        let mut acks = Vec::with_capacity(pending.len());
        for sync in &pending {
            acks.push(self.engine.apply_watchlist_sync(sync)?);
        }
        Ok(acks)
    }

    /// Awaits the next in-process [`SentinelWatchlistSync`] from `"hpm-sentinel"`.
    pub async fn recv_watchlist_sync(&mut self) -> Option<SentinelWatchlistSync> {
        match self.watchlist_rx.as_mut() {
            Some(rx) => rx.recv().await,
            None => std::future::pending().await,
        }
    }

    /// Processes a single Reth [`ExExNotification<BasePrimitives>`] end-to-end (`W2-03`,
    /// `W2-05a`):
    /// 1. Drains pending watchlist syncs,
    /// 2. Decomposes multi-block `ChainCommitted` / `ChainReorged` notifications into exact
    ///    per-block [`CommittedBlockTransition`]s,
    /// 3. Pins a strict fail-closed local MDBX [`BaseMdbxStateBridge`] reader at the exact
    ///    parent-block pre-state (`first.number - 1`, `first.parent_hash`) so Channel-3 sequential
    ///    replay (`D1-09`) and materialization read exact pre-block state (NEVER falling back to
    ///    `tip` or `latest()`),
    /// 4. Calls `process_committed_transitions` / `process_reorg_transitions` / `process_event`,
    /// 5. Derives `finished_height` directly from `step.finished_block_to_emit` `(u64, B256)`
    ///    (preserving mid-batch `GroupCommit` durable barriers and **NEVER** advancing on
    ///    `ChainReverted`).
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError`] on translation, missing per-block reverts, unavailable historical
    /// MDBX state, continuity, invariant, or WAL errors.
    fn switch_mdbx_head<P>(
        &mut self,
        provider: &P,
        block_number: u64,
        block_hash: B256,
    ) -> Result<CanonicalStateReader, BaseExExError>
    where
        P: StateProviderFactory,
    {
        if self.mdbx_bridge.is_none() {
            self.mdbx_bridge = Some(PersistentBaseMdbxBridge::spawn_idle_with_code_cache(
                BASE_CHAIN,
                self.mdbx_capacity,
                self.bus.code_cache(),
            )?);
        }
        let bridge = self.mdbx_bridge.as_mut().ok_or_else(|| {
            BaseExExError::Provider("persistent MDBX bridge unavailable".to_owned())
        })?;
        Ok(bridge.switch_head_from_factory(provider, block_number, block_hash)?)
    }

    /// Processes one Reth [`ExExNotification<BasePrimitives>`] inside `"hpm-indexer"`, reusing the
    /// persistent MDBX bridge worker and lazily EIP-2718-encoding only Channel-3 candidate txs.
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError`] if watchlist sync, transition extraction, fail-closed MDBX state
    /// pinning, or indexer WAL/continuity processing fails.
    pub fn handle_notification<P>(
        &mut self,
        notification: &ExExNotification<BasePrimitives>,
        provider: &P,
    ) -> Result<BaseIndexerNotificationOutcome, BaseExExError>
    where
        P: StateProviderFactory + HeaderProvider<Header = Header>,
    {
        let _ = self.drain_watchlist_syncs()?;

        let step = match notification {
            ExExNotification::ChainCommitted { new } => {
                let watch = self
                    .enable_channel3_replay
                    .then(|| self.engine.watch_sets());
                let transitions = chain_to_committed_transitions_for_watch(new, watch)?;
                let first = new.first();
                let parent_num = first.number().checked_sub(1).ok_or_else(|| {
                    BaseExExError::Provider(format!(
                        "ChainCommitted block {} has no parent pre-state block",
                        first.number()
                    ))
                })?;
                let pre_reader =
                    self.switch_mdbx_head(provider, parent_num, first.parent_hash())?;
                self.engine.set_state_reader(Some(pre_reader));
                self.engine.process_committed_transitions(&transitions)?
            }
            ExExNotification::ChainReorged { old, new } => {
                if old.is_empty() || new.is_empty() {
                    return Err(BaseExExError::EmptyChainNotification);
                }
                let reverted_blocks: Vec<BlockRef> = old
                    .blocks_iter()
                    .map(|b| recovered_block_to_ref(b))
                    .collect();
                let watch = self
                    .enable_channel3_replay
                    .then(|| self.engine.watch_sets());
                let transitions = chain_to_committed_transitions_for_watch(new, watch)?;
                let first = new.first();
                let parent_num = first.number().checked_sub(1).ok_or_else(|| {
                    BaseExExError::Provider(format!(
                        "ChainReorged replacement block {} has no ancestor pre-state block",
                        first.number()
                    ))
                })?;
                let pre_reader =
                    self.switch_mdbx_head(provider, parent_num, first.parent_hash())?;
                self.engine.set_state_reader(Some(pre_reader));
                self.engine
                    .process_reorg_transitions(&reverted_blocks, &transitions)?
            }
            ExExNotification::ChainReverted { .. } => {
                let feed_event = translate_notification_with_provider(notification, provider)?;
                if let ChainFeedEvent::CanonicalReverted { reverted_to, .. } = &feed_event {
                    let ancestor_reader =
                        self.switch_mdbx_head(provider, reverted_to.number, reverted_to.hash)?;
                    self.engine.set_state_reader(Some(ancestor_reader));
                }
                self.engine.process_event(feed_event)?
            }
        };

        // SAFETY BARRIER (W2-05a / D1-14): Emit FinishedHeight strictly from the WAL's exact
        // durable `finished_block_to_emit` `(block_number, block_hash)` pair — preserving
        // mid-batch GroupCommit durable barriers and NEVER advancing on `ChainReverted`!
        let finished_height = match (notification, step.finished_block_to_emit) {
            (ExExNotification::ChainReverted { .. }, _) | (_, None) => None,
            (_, Some((block_number, block_hash))) => {
                Some(BlockNumHash::new(block_number, block_hash))
            }
        };

        Ok(BaseIndexerNotificationOutcome {
            finished_height,
            step,
        })
    }
}

/// Outcome returned by [`BaseSentinelExExDriver::handle_notification`].
#[derive(Debug)]
pub struct BaseSentinelNotificationOutcome {
    /// Safe canonical height to emit via Reth [`reth_exex::ExExEvent::FinishedHeight`].
    ///
    /// Strictly `Some` ONLY post-`redb` `Durability::Immediate` checkpoint commit on
    /// `ChainCommitted` / `ChainReorged`, and **ALWAYS `None`** on `ChainReverted`.
    pub finished_height: Option<BlockNumHash>,
    /// Per-block `SentinelEngine` chain-event outcomes.
    pub chain_outcomes: Vec<ChainEventOutcome>,
    /// Any in-process `ExEx` #2 events (`ProtocolRiskSignal`, `SnapshotPublished`, `WatchlistAck`,
    /// `EntityReorged`, `BlockDelta`) drained alongside this notification.
    pub indexer_outcomes: Vec<IndexerEventOutcome>,
    /// Observable live Sentinel evaluation/dispatch/alert outcomes produced for canonical Base
    /// Denim block candidates and fired `lane_id = 0` [`ProtocolRiskSignal`] triggers (`W2-01`).
    pub signal_actions: Vec<BaseSentinelSignalAction>,
}

/// Live driver wrapping [`SentinelEngine`] for Base Denim (`200 ms` canonical blocks, zero retired
/// Base Flashblocks, immediate in-process `watch`/`scc` + `lane_id = 0` risk sharing from
/// `"hpm-indexer"`).
#[derive(Debug)]
pub struct BaseSentinelExExDriver {
    engine: SentinelEngine,
    bus: Arc<SharedBaseExExBus>,
    snapshot_watch: watch::Receiver<Option<Arc<PublishedSnapshot>>>,
    indexer_events: IndexerSubscriberReceiver,
    publisher: Arc<SnapshotPublisher>,
    subscriber_id: u64,
    mdbx_capacity: usize,
    mdbx_bridge: Option<PersistentBaseMdbxBridge>,
    monitored_positions: Vec<BaseMonitoredPosition>,
    position_index_by_addr: HashMap<Address, SmallVec<[usize; 2]>>,
    base_da_model: RollupDaModel,
    signal_actions: Vec<BaseSentinelSignalAction>,
    emitted_tier0_alerts: Vec<Tier0UnsignedWebhookPayload>,
    deferred_risk_signals: Vec<(ProtocolRiskSignal, Box<FiredTrigger>)>,
    risk_signal_intent_seq: u64,
}

impl Drop for BaseSentinelExExDriver {
    fn drop(&mut self) {
        self.publisher.unsubscribe_events(self.subscriber_id);
    }
}

impl BaseSentinelExExDriver {
    /// Opens `"hpm-sentinel"` with an explicit caller-provided anchor and MDBX state reader,
    /// connecting in-process to `"hpm-indexer"`'s [`SnapshotPublisher`] on `bus` and transmitting
    /// its initial [`SentinelWatchlistSync`].
    ///
    /// **Checkpoint pin consistency (`W2-04`):** If a persisted `redb` checkpoint exists, `anchor`
    /// AND `initial_reader` (when `MdbxLocal`) MUST match `(ckpt.block_number, ckpt.block_hash)`;
    /// otherwise this constructor fails closed with [`BaseExExError::CheckpointPinMismatch`].
    /// Prefer [`Self::open_from_provider`] when opening against Reth's provider factory so the
    /// checkpoint block's header and MDBX state are loaded automatically.
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError`] if the publisher is missing on `bus`, if `anchor`/`initial_reader`
    /// disagrees with a persisted checkpoint, if `redb` recovery fails, or if ONNX config is
    /// invalid.
    pub fn open(
        config: &HpmBaseHostConfig,
        anchor: BlockRef,
        base_fee_wei: u128,
        prevrandao: B256,
        initial_reader: CanonicalStateReader,
        bus: Arc<SharedBaseExExBus>,
    ) -> Result<Self, BaseExExError> {
        let publisher = bus.publisher().ok_or_else(|| {
            BaseExExError::Config(
                "SharedBaseExExBus publisher not registered before opening BaseSentinelExExDriver"
                    .to_owned(),
            )
        })?;
        let state_store = open_sentinel_state_store(config)?;
        let persisted_ckpt = state_store.load_checkpoint(BASE_CHAIN.chain_id().0)?;

        let (pin_ref, reorg_epoch) = if let Some(ckpt) = persisted_ckpt {
            let ckpt_hash = ckpt.block_hash.to_b256();
            if anchor.number != ckpt.block_number || anchor.hash != ckpt_hash {
                return Err(BaseExExError::CheckpointPinMismatch {
                    expected_block: ckpt.block_number,
                    expected_hash: ckpt_hash,
                    observed_block: anchor.number,
                    observed_hash: anchor.hash,
                });
            }
            if let CanonicalStateReader::MdbxLocal(ref handle) = initial_reader
                && (handle.pinned_block_number() != ckpt.block_number
                    || handle.pinned_block_hash() != ckpt_hash)
            {
                return Err(BaseExExError::CheckpointPinMismatch {
                    expected_block: ckpt.block_number,
                    expected_hash: ckpt_hash,
                    observed_block: handle.pinned_block_number(),
                    observed_hash: handle.pinned_block_hash(),
                });
            }
            (
                BlockRef {
                    chain: BASE_CHAIN,
                    number: ckpt.block_number,
                    hash: ckpt_hash,
                    parent_hash: ckpt.parent_hash.to_b256(),
                    state_root: ckpt.state_root.to_b256(),
                    timestamp: anchor.timestamp,
                },
                ckpt.reorg_epoch,
            )
        } else {
            if let CanonicalStateReader::MdbxLocal(ref handle) = initial_reader
                && (handle.pinned_block_number() != anchor.number
                    || handle.pinned_block_hash() != anchor.hash)
            {
                return Err(BaseExExError::CheckpointPinMismatch {
                    expected_block: anchor.number,
                    expected_hash: anchor.hash,
                    observed_block: handle.pinned_block_number(),
                    observed_hash: handle.pinned_block_hash(),
                });
            }
            (anchor, 0)
        };

        Self::finish_open(
            config,
            state_store,
            pin_ref,
            base_fee_wei,
            prevrandao,
            reorg_epoch,
            initial_reader,
            None,
            bus,
            publisher,
        )
    }

    /// Opens `"hpm-sentinel"` directly against Reth's `StateProviderFactory + HeaderProvider`
    /// anchored at `node_head`, loading any persisted `redb` [`ExExCheckpoint`] **FIRST**
    /// (`W2-03`, `W2-04`).
    ///
    /// - **Warm restart (persisted checkpoint exists):** Reads the checkpoint block's actual
    ///   canonical header (`timestamp`, `base_fee_per_gas`, `prevrandao`) from `provider` AND opens
    ///   `initial_reader` strictly at `(ckpt.block_number, ckpt.block_hash)` — NEVER combining a
    ///   newer `node_head`'s reader/timestamp/fee/randomness with an older checkpoint!
    /// - **Cold start (no persisted checkpoint):** Reads `node_head`'s actual canonical header and
    ///   opens `initial_reader` strictly at `node_head`.
    /// - **Fail-closed:** Returns an error if the target block's header or historical MDBX state
    ///   cannot be resolved (never falls back to `provider.latest()`).
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError`] if the publisher is missing on `bus`, if header or historical
    /// MDBX lookup fails, or if checkpoint/ONNX validation fails.
    pub fn open_from_provider<P>(
        config: &HpmBaseHostConfig,
        node_head: BlockNumHash,
        provider: &P,
        bus: Arc<SharedBaseExExBus>,
    ) -> Result<Self, BaseExExError>
    where
        P: StateProviderFactory + HeaderProvider<Header = Header>,
    {
        let publisher = bus.publisher().ok_or_else(|| {
            BaseExExError::Config(
                "SharedBaseExExBus publisher not registered before opening BaseSentinelExExDriver"
                    .to_owned(),
            )
        })?;
        Self::open_from_provider_with_publisher(config, node_head, provider, bus, publisher)
    }

    fn open_from_provider_with_publisher<P>(
        config: &HpmBaseHostConfig,
        node_head: BlockNumHash,
        provider: &P,
        bus: Arc<SharedBaseExExBus>,
        publisher: Arc<SnapshotPublisher>,
    ) -> Result<Self, BaseExExError>
    where
        P: StateProviderFactory + HeaderProvider<Header = Header>,
    {
        let state_store = open_sentinel_state_store(config)?;
        let persisted_ckpt = state_store.load_checkpoint(BASE_CHAIN.chain_id().0)?;
        let mdbx_capacity = config.mdbx_channel_capacity.max(1);
        let mut mdbx_bridge = PersistentBaseMdbxBridge::spawn_idle_with_code_cache(
            BASE_CHAIN,
            mdbx_capacity,
            bus.code_cache(),
        )?;

        let (pin_ref, base_fee_wei, prevrandao, reorg_epoch, initial_reader) = if let Some(ckpt) =
            persisted_ckpt
        {
            let ckpt_hash = ckpt.block_hash.to_b256();
            let (hdr_ref, fee_wei, randao) =
                resolve_header_metadata_from_provider(provider, ckpt.block_number, ckpt_hash)?;
            if hdr_ref.parent_hash != ckpt.parent_hash.to_b256()
                || hdr_ref.state_root != ckpt.state_root.to_b256()
            {
                return Err(BaseExExError::CheckpointPinMismatch {
                    expected_block: ckpt.block_number,
                    expected_hash: ckpt_hash,
                    observed_block: hdr_ref.number,
                    observed_hash: hdr_ref.hash,
                });
            }
            let reader =
                mdbx_bridge.switch_head_from_factory(provider, ckpt.block_number, ckpt_hash)?;
            (hdr_ref, fee_wei, randao, ckpt.reorg_epoch, reader)
        } else {
            let (head_ref, fee_wei, randao) =
                resolve_header_metadata_from_provider(provider, node_head.number, node_head.hash)?;
            let reader =
                mdbx_bridge.switch_head_from_factory(provider, head_ref.number, head_ref.hash)?;
            (head_ref, fee_wei, randao, 0, reader)
        };

        Self::finish_open(
            config,
            state_store,
            pin_ref,
            base_fee_wei,
            prevrandao,
            reorg_epoch,
            initial_reader,
            Some(mdbx_bridge),
            bus,
            publisher,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal constructor receiving verified state store, resolved pin metadata, reader, persistent bridge, bus, and publisher"
    )]
    fn finish_open(
        config: &HpmBaseHostConfig,
        state_store: SentinelStateStore,
        pin_ref: BlockRef,
        base_fee_wei: u128,
        prevrandao: B256,
        reorg_epoch: u64,
        initial_reader: CanonicalStateReader,
        mdbx_bridge: Option<PersistentBaseMdbxBridge>,
        bus: Arc<SharedBaseExExBus>,
        publisher: Arc<SnapshotPublisher>,
    ) -> Result<Self, BaseExExError> {
        let mut initial_pin =
            OverlayPin::from_block_ref(pin_ref, base_fee_wei, prevrandao, reorg_epoch);
        if pin_ref.timestamp >= BASE_DENIM_TIMESTAMP {
            initial_pin.effective_timestamp_ms = Some(pin_ref.timestamp.saturating_mul(1_000));
        }

        let mut watchlist = WatchlistRegistry::new(BASE_CHAIN);
        for &addr in &config.initial_watchlist_addresses {
            watchlist.watch_protocol_or_proxy(addr);
        }
        let mut proxy_addrs = Vec::new();
        for pos in &config.monitored_positions {
            register_position_on_watchlist(&mut watchlist, pos, &mut proxy_addrs);
        }

        let (onnx_backend, manifest_opt) = match config.build_onnx_client_config()? {
            Some((onnx_cfg, manifest)) => (
                OnnxInferenceBackend::UdsSidecar(Box::new(OnnxSidecarClient::new(onnx_cfg))),
                manifest,
            ),
            None => (OnnxInferenceBackend::Disabled, None),
        };

        let overlay = StateOverlayStack::new(initial_pin, initial_reader);
        let mut engine = SentinelEngine::new(
            overlay,
            state_store,
            config.policy.clone(),
            watchlist,
            onnx_backend,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        )?;
        if let Some(manifest) = manifest_opt {
            engine.set_onnx_rollout_stage(manifest.effective_rollout_stage());
        }
        for proxy in proxy_addrs {
            engine.register_proxy_address(proxy);
        }

        let snapshot_watch = publisher.subscribe_watch();
        let (subscriber_id, indexer_events) = publisher.subscribe_events();

        // Emit initial watchlist sync in-process to "hpm-indexer".
        let initial_sync = engine.build_watchlist_sync();
        let _ = bus.watchlist_sender().try_send(initial_sync);

        let monitored_positions = config.monitored_positions.clone();
        let position_index_by_addr = build_position_address_index(&monitored_positions);

        Ok(Self {
            engine,
            bus,
            snapshot_watch,
            indexer_events,
            publisher,
            subscriber_id,
            mdbx_capacity: config.mdbx_channel_capacity.max(1),
            mdbx_bridge,
            monitored_positions,
            position_index_by_addr,
            base_da_model: config.base_da_model,
            signal_actions: Vec::new(),
            emitted_tier0_alerts: Vec::new(),
            deferred_risk_signals: Vec::new(),
            risk_signal_intent_seq: 0,
        })
    }

    /// Returns the durable [`ExExHead`] derived from `"hpm-sentinel"`'s active [`OverlayPin`]
    /// (rehydrated from `redb` on warm restart) for `ctx.set_notifications_with_head`.
    pub fn startup_exex_head(&self) -> ExExHead {
        let pin = self.engine.overlay_pin();
        ExExHead::new(BlockNumHash::new(
            pin.canonical_block_number,
            pin.canonical_block_hash,
        ))
    }

    /// Returns the underlying [`SentinelEngine`].
    pub const fn engine(&self) -> &SentinelEngine {
        &self.engine
    }

    /// Returns a mutable reference to the underlying [`SentinelEngine`].
    pub const fn engine_mut(&mut self) -> &mut SentinelEngine {
        &mut self.engine
    }

    /// Returns the latest immutable [`PublishedSnapshot`] shared in-process by `"hpm-indexer"`
    /// through `scc::HashMap` (zero serialization, zero file I/O).
    pub fn latest_shared_snapshot(&self) -> Option<Arc<PublishedSnapshot>> {
        self.publisher.latest_for_chain(BASE_CHAIN)
    }

    /// Returns the latest immutable [`PublishedSnapshot`] observed on `tokio::sync::watch`.
    pub fn latest_watched_snapshot(&self) -> Option<Arc<PublishedSnapshot>> {
        self.snapshot_watch.borrow().as_ref().map(Arc::clone)
    }

    /// Returns the shared in-process coordination bus.
    pub fn bus(&self) -> &Arc<SharedBaseExExBus> {
        &self.bus
    }

    /// Returns all accumulated observable [`BaseSentinelSignalAction`] outcomes (`W2-01`).
    pub fn signal_actions(&self) -> &[BaseSentinelSignalAction] {
        &self.signal_actions
    }

    /// Drains all accumulated [`BaseSentinelSignalAction`] outcomes (`W2-01`).
    pub fn drain_signal_actions(&mut self) -> Vec<BaseSentinelSignalAction> {
        core::mem::take(&mut self.signal_actions)
    }

    /// Returns all retained zero-custody [`Tier0UnsignedWebhookPayload`] alerts emitted from fired
    /// `lane_id = 0` [`ProtocolRiskSignal`] evaluations (`W2-01`).
    ///
    /// Note: Candidate transactions evaluated via [`SentinelEngine::evaluate_candidate_tx`] emit
    /// into [`SentinelEngine::tier0_sink`].
    pub fn emitted_tier0_alerts(&self) -> &[Tier0UnsignedWebhookPayload] {
        &self.emitted_tier0_alerts
    }

    /// Drains all retained risk-signal [`Tier0UnsignedWebhookPayload`] alerts (`W2-01`).
    pub fn drain_emitted_tier0_alerts(&mut self) -> Vec<Tier0UnsignedWebhookPayload> {
        core::mem::take(&mut self.emitted_tier0_alerts)
    }

    /// Evaluates a single candidate transaction directly through the live
    /// [`SentinelEngine::evaluate_candidate_tx`] pipeline (`W2-01`).
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError::Sentinel`] on fatal simulation, policy, or persistence errors.
    pub async fn evaluate_candidate_tx(
        &mut self,
        eval: &CandidateEvalContext<'_>,
    ) -> Result<CandidateEvalOutcome, BaseExExError> {
        let outcome = self.engine.evaluate_candidate_tx(eval).await?;
        push_bounded(
            &mut self.signal_actions,
            BaseSentinelSignalAction::CandidateEvaluated {
                position_key: eval.position_key,
                tx_hash: eval.tx_summary.tx_hash,
                outcome: Box::new(outcome.clone()),
            },
            MAX_RETAINED_SIGNAL_ACTIONS,
        );
        Ok(outcome)
    }

    /// Awaits the next dual-lane event from `"hpm-indexer"` (`lane_id = 0` priority biased).
    pub async fn recv_indexer_item(
        &mut self,
    ) -> Option<DualLaneItem<Arc<IndexerIpcEvent>, Arc<IndexerIpcEvent>>> {
        self.indexer_events.recv().await
    }

    /// Applies one dual-lane event from `"hpm-indexer"` into [`SentinelEngine`] AND drives any
    /// fired [`ProtocolRiskSignal`] trigger or priority resync through live Sentinel evaluation
    /// (`W2-01`).
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError::Sentinel`] if snapshot/delta integrity checks fail.
    pub fn apply_indexer_item_with_actions(
        &mut self,
        item: DualLaneItem<Arc<IndexerIpcEvent>, Arc<IndexerIpcEvent>>,
    ) -> Result<(IndexerEventOutcome, Vec<BaseSentinelSignalAction>), BaseExExError> {
        let event_arc = match item {
            DualLaneItem::Priority(ev) | DualLaneItem::Bulk(ev) => ev,
        };
        let event = Arc::unwrap_or_clone(event_arc);
        let signal_opt = match &event {
            IndexerIpcEvent::ProtocolRiskSignal(sig) => Some(sig.clone()),
            _ => None,
        };
        let outcome = self.engine.on_indexer_event(event)?;
        let mut actions = Vec::new();

        match &outcome {
            IndexerEventOutcome::WatchlistAcknowledged {
                fully_synced: false,
                ..
            } => {
                // Priority resync: re-transmit active watchlist to "hpm-indexer".
                let sync = self.engine.build_watchlist_sync();
                let _ = self.bus.watchlist_sender().try_send(sync);
            }
            IndexerEventOutcome::SnapshotSynced {
                dispatch_active: true,
                ..
            } => {
                // Post-reorg snapshot sync lifted suspension: evaluate any deferred risk signals!
                let deferred = core::mem::take(&mut self.deferred_risk_signals);
                for (sig, trigger) in deferred {
                    actions.extend(self.evaluate_fired_risk_signal(&sig, trigger));
                }
            }
            IndexerEventOutcome::RiskSignalEvaluated {
                fired_trigger: Some(trigger),
            } => {
                if let Some(sig) = signal_opt {
                    actions.extend(self.evaluate_fired_risk_signal(&sig, trigger.clone()));
                }
            }
            _ => {}
        }

        extend_bounded(
            &mut self.signal_actions,
            actions.iter().cloned(),
            MAX_RETAINED_SIGNAL_ACTIONS,
        );
        Ok((outcome, actions))
    }

    /// Applies one dual-lane event from `"hpm-indexer"` directly into [`SentinelEngine`] (and
    /// records any resulting [`BaseSentinelSignalAction`]s on [`Self::signal_actions`]).
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError::Sentinel`] if snapshot/delta integrity checks fail.
    pub fn apply_indexer_item(
        &mut self,
        item: DualLaneItem<Arc<IndexerIpcEvent>, Arc<IndexerIpcEvent>>,
    ) -> Result<IndexerEventOutcome, BaseExExError> {
        let (outcome, _) = self.apply_indexer_item_with_actions(item)?;
        Ok(outcome)
    }

    /// Non-blockingly drains all currently queued dual-lane events from `"hpm-indexer"`
    /// (`lane_id = 0` strictly ahead of `lane_id = 1`) and drives all fired `ProtocolRiskSignal`
    /// triggers through live Sentinel exit evaluation (`W2-01`).
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError::Sentinel`] if any event fails validation.
    pub fn drain_indexer_events_with_actions(
        &mut self,
    ) -> Result<(Vec<IndexerEventOutcome>, Vec<BaseSentinelSignalAction>), BaseExExError> {
        let mut outcomes = Vec::new();
        let mut fired_signals: Vec<(ProtocolRiskSignal, Box<FiredTrigger>)> = Vec::new();
        let mut actions = Vec::new();

        while let Some(item) = self.indexer_events.try_recv() {
            let event_arc = match item {
                DualLaneItem::Priority(ev) | DualLaneItem::Bulk(ev) => ev,
            };
            let event = Arc::unwrap_or_clone(event_arc);
            let signal_opt = match &event {
                IndexerIpcEvent::ProtocolRiskSignal(sig) => Some(sig.clone()),
                _ => None,
            };
            let outcome = self.engine.on_indexer_event(event)?;
            match &outcome {
                IndexerEventOutcome::WatchlistAcknowledged {
                    fully_synced: false,
                    ..
                } => {
                    let sync = self.engine.build_watchlist_sync();
                    let _ = self.bus.watchlist_sender().try_send(sync);
                }
                IndexerEventOutcome::RiskSignalEvaluated {
                    fired_trigger: Some(trigger),
                } => {
                    if let Some(sig) = signal_opt {
                        fired_signals.push((sig, trigger.clone()));
                    }
                }
                IndexerEventOutcome::SnapshotSynced {
                    dispatch_active: true,
                    ..
                } => {
                    let deferred = core::mem::take(&mut self.deferred_risk_signals);
                    fired_signals.extend(deferred);
                }
                _ => {}
            }
            outcomes.push(outcome);
        }

        // Evaluate all fired risk signals AFTER applying queued BlockDelta / SnapshotPublished
        // events in the same drain so HotExitCache reflects the current canonical block pin!
        for (sig, trigger) in fired_signals {
            actions.extend(self.evaluate_fired_risk_signal(&sig, trigger));
        }
        extend_bounded(
            &mut self.signal_actions,
            actions.iter().cloned(),
            MAX_RETAINED_SIGNAL_ACTIONS,
        );

        Ok((outcomes, actions))
    }

    /// Non-blockingly drains all currently queued dual-lane events from `"hpm-indexer"`
    /// (`lane_id = 0` `ProtocolRiskSignal` / `EntityReorged` / `WatchlistAck` strictly before
    /// `lane_id = 1` snapshots and deltas), recording resulting Sentinel actions in
    /// [`Self::signal_actions`].
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError::Sentinel`] if any event fails validation.
    pub fn drain_indexer_events(&mut self) -> Result<Vec<IndexerEventOutcome>, BaseExExError> {
        let (outcomes, _) = self.drain_indexer_events_with_actions()?;
        Ok(outcomes)
    }

    /// Processes a single Reth [`ExExNotification<BasePrimitives>`] in `"hpm-sentinel"`:
    /// - Keeps Layer-1 `PreconfOverlay` strictly pass-through (Base Denim 200 ms canonical blocks,
    ///   zero retired Base Flashblocks),
    /// - Decomposes multi-block notifications into exact per-block [`CommittedBlockTransition`]s,
    /// - Drives canonical block transactions touching watched positions through the live
    ///   [`SentinelEngine::evaluate_candidate_tx`] pipeline against pre-block state (`W2-01`),
    /// - Opens fail-closed local MDBX [`BaseMdbxStateBridge`] readers strictly at each block hash
    ///   (ZERO `latest()` fallback, `W2-03`),
    /// - Drains in-process `"hpm-indexer"` events and drives fired `lane_id = 0`
    ///   [`ProtocolRiskSignal`] triggers through live Sentinel exit evaluation (`W2-01`),
    /// - Emits `finished_height` strictly post-`redb` `fsync` and **NEVER** on `ChainReverted`.
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError`] on translation, unavailable historical MDBX state, continuity,
    /// or durable checkpoint failure.
    fn switch_mdbx_head<P>(
        &mut self,
        provider: &P,
        block_number: u64,
        block_hash: B256,
    ) -> Result<CanonicalStateReader, BaseExExError>
    where
        P: StateProviderFactory,
    {
        if self.mdbx_bridge.is_none() {
            self.mdbx_bridge = Some(PersistentBaseMdbxBridge::spawn_idle_with_code_cache(
                BASE_CHAIN,
                self.mdbx_capacity,
                self.bus.code_cache(),
            )?);
        }
        let bridge = self.mdbx_bridge.as_mut().ok_or_else(|| {
            BaseExExError::Provider("persistent MDBX bridge unavailable".to_owned())
        })?;
        Ok(bridge.switch_head_from_factory(provider, block_number, block_hash)?)
    }

    /// Processes one Reth [`ExExNotification<BasePrimitives>`] inside `"hpm-sentinel"`, reusing
    /// the persistent MDBX bridge worker and lazily EIP-2718-encoding only watchlisted candidate
    /// transactions.
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError`] if notification translation, fail-closed MDBX head pinning, or
    /// sentinel chain-event evaluation fails.
    pub async fn handle_notification<P>(
        &mut self,
        notification: &ExExNotification<BasePrimitives>,
        provider: &P,
    ) -> Result<BaseSentinelNotificationOutcome, BaseExExError>
    where
        P: StateProviderFactory + HeaderProvider<Header = Header>,
    {
        let now_unix_secs = current_unix_secs();
        let mut signal_actions = Vec::new();

        let (finished_height, chain_outcomes) = match notification {
            ExExNotification::ChainCommitted { new } => {
                let probe_policy = if !self.engine.is_suspended_for_reorg_sync()
                    && self.engine.policy().onnx_assist.mode == OnnxAssistMode::Disabled
                {
                    TierAProbePolicy::Skip
                } else {
                    TierAProbePolicy::Include
                };
                self.handle_committed_chain(
                    new,
                    probe_policy,
                    provider,
                    now_unix_secs,
                    &mut signal_actions,
                )
                .await?
            }
            ExExNotification::ChainReorged { old, new } => {
                if old.is_empty() || new.is_empty() {
                    return Err(BaseExExError::EmptyChainNotification);
                }
                let reverted_blocks: Vec<BlockRef> = old
                    .blocks_iter()
                    .map(|b| recovered_block_to_ref(b))
                    .collect();
                // SentinelEngine::handle_canonical_reorged only inspects `committed_blocks.last()`
                // and `is_empty()`, so emitting a single header-only tip frame avoids O(K*N) dead
                // `RawCommittedTx` allocations across replacement blocks.
                let frames = vec![header_only_block_frame(new.tip())];
                let consolidated_diff = Arc::new(hpm_exex_core::BundleDiffView::default());
                self.handle_reorged_chain(
                    BASE_CHAIN,
                    reverted_blocks,
                    frames,
                    consolidated_diff,
                    provider,
                    now_unix_secs,
                )
                .await?
            }
            ExExNotification::ChainReverted { .. } => {
                let feed_event = translate_notification_with_provider(notification, provider)?;
                let ChainFeedEvent::CanonicalReverted {
                    chain,
                    reverted_blocks,
                    reverted_to,
                } = feed_event
                else {
                    return Err(BaseExExError::EmptyChainNotification);
                };
                let reader =
                    self.switch_mdbx_head(provider, reverted_to.number, reverted_to.hash)?;
                let outcome = self
                    .engine
                    .on_chain_event(
                        ChainFeedEvent::CanonicalReverted {
                            chain,
                            reverted_blocks,
                            reverted_to,
                        },
                        Some(reader),
                        None,
                        now_unix_secs,
                    )
                    .await?;
                // SAFETY BARRIER: CanonicalReverted NEVER advances ExExEvent::FinishedHeight!
                (None, vec![outcome])
            }
        };

        let (indexer_outcomes, indexer_actions) = self.drain_indexer_events_with_actions()?;
        signal_actions.extend(indexer_actions);

        Ok(BaseSentinelNotificationOutcome {
            finished_height,
            chain_outcomes,
            indexer_outcomes,
            signal_actions,
        })
    }

    async fn flush_committed_header_frames<P>(
        &mut self,
        pending_frames: &mut Vec<CanonicalBlockFrame>,
        empty_diff: &Arc<hpm_exex_core::BundleDiffView>,
        provider: &P,
        now_unix_secs: u64,
        finished_height: &mut Option<BlockNumHash>,
        chain_outcomes: &mut Vec<ChainEventOutcome>,
    ) -> Result<(), BaseExExError>
    where
        P: StateProviderFactory,
    {
        let Some(tip) = pending_frames.last() else {
            return Ok(());
        };
        let reader = self.switch_mdbx_head(provider, tip.header.number, tip.header.hash)?;
        let blocks = core::mem::take(pending_frames);
        let batch_event = ChainFeedEvent::CanonicalCommitted {
            chain: BASE_CHAIN,
            blocks,
            diff: Arc::clone(empty_diff),
        };
        let outcome = self
            .engine
            .on_chain_event(batch_event, Some(reader), None, now_unix_secs)
            .await?;
        if let ChainEventOutcome::CanonicalCommitted {
            finished_height: token,
            ..
        } = &outcome
        {
            *finished_height = Some(BlockNumHash::new(token.block_number, token.block_hash));
        }
        chain_outcomes.push(outcome);
        Ok(())
    }

    /// Direct single-pass canonical `ChainCommitted` handler:
    /// - Skips allocating dead `Vec<RawCommittedTx>` frames (`SentinelEngine::on_chain_event`
    ///   never reads `CanonicalBlockFrame.transactions`).
    /// - Screens borrowed `&BaseTxEnvelope`s in one pass, only computing `tx_hash()`,
    ///   `encode_2718()`, and lazy `ChainSimulator` construction on admitted candidates.
    /// - Batches contiguous hit-free runs into ONE `switch_mdbx_head` + ONE `redb`
    ///   `Durability::Immediate` checkpoint commit while flushing immediately before any
    ///   candidate-bearing block so pre-block overlay state (`W2-01`/`W2-03`) stays exact.
    async fn handle_committed_chain<P>(
        &mut self,
        chain: &RethChain<BasePrimitives>,
        probe_policy: TierAProbePolicy,
        provider: &P,
        now_unix_secs: u64,
        signal_actions: &mut Vec<BaseSentinelSignalAction>,
    ) -> Result<(Option<BlockNumHash>, Vec<ChainEventOutcome>), BaseExExError>
    where
        P: StateProviderFactory,
    {
        if chain.is_empty() {
            return Err(BaseExExError::EmptyChainNotification);
        }

        let mut pending_frames: Vec<CanonicalBlockFrame> = Vec::with_capacity(chain.blocks().len());
        let mut chain_outcomes: Vec<ChainEventOutcome> = Vec::with_capacity(1);
        let mut finished_height: Option<BlockNumHash> = None;
        let empty_diff = Arc::new(hpm_exex_core::BundleDiffView::default());
        let has_watched = !self.engine.watchlist().all_watched_addresses().is_empty();
        let mut encode_scratch: Vec<u8> = Vec::new();
        let mut expected_block = self.engine.overlay_pin().canonical_block_number;
        let mut expected_parent = self.engine.overlay_pin().canonical_block_hash;

        for block in chain.blocks_iter() {
            let header_frame = header_only_block_frame(block);
            let next_expected = expected_block.saturating_add(1);
            let is_continuous = header_frame.header.number == next_expected
                && header_frame.header.parent_hash == expected_parent;
            if !is_continuous {
                // Flush any valid prefix first so error point & committed prefix match sequential
                // per-block handling, then immediately submit the discontinuous block to fail
                // closed without screening it or any trailing blocks.
                self.flush_committed_header_frames(
                    &mut pending_frames,
                    &empty_diff,
                    provider,
                    now_unix_secs,
                    &mut finished_height,
                    &mut chain_outcomes,
                )
                .await?;
                pending_frames.push(header_frame);
                self.flush_committed_header_frames(
                    &mut pending_frames,
                    &empty_diff,
                    provider,
                    now_unix_secs,
                    &mut finished_height,
                    &mut chain_outcomes,
                )
                .await?;
                break;
            }
            expected_block = header_frame.header.number;
            expected_parent = header_frame.header.hash;

            if has_watched {
                self.screen_and_eval_committed_block(
                    block,
                    &header_frame,
                    probe_policy,
                    provider,
                    now_unix_secs,
                    &empty_diff,
                    &mut encode_scratch,
                    &mut pending_frames,
                    &mut finished_height,
                    &mut chain_outcomes,
                    signal_actions,
                )
                .await?;
            }

            pending_frames.push(header_frame);
        }

        self.flush_committed_header_frames(
            &mut pending_frames,
            &empty_diff,
            provider,
            now_unix_secs,
            &mut finished_height,
            &mut chain_outcomes,
        )
        .await?;

        Ok((finished_height, chain_outcomes))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "single-pass borrowed block screener forwarding batch flush state and reusable RLP scratch buffer"
    )]
    async fn screen_and_eval_committed_block<P>(
        &mut self,
        block: &RecoveredBlock<BaseBlock>,
        header_frame: &CanonicalBlockFrame,
        probe_policy: TierAProbePolicy,
        provider: &P,
        now_unix_secs: u64,
        empty_diff: &Arc<hpm_exex_core::BundleDiffView>,
        encode_scratch: &mut Vec<u8>,
        pending_frames: &mut Vec<CanonicalBlockFrame>,
        finished_height: &mut Option<BlockNumHash>,
        chain_outcomes: &mut Vec<ChainEventOutcome>,
        signal_actions: &mut Vec<BaseSentinelSignalAction>,
    ) -> Result<(), BaseExExError>
    where
        P: StateProviderFactory,
    {
        let mut block_actions = Vec::new();
        let mut sim_env: Option<(ChainSimulator, ChainFeeEnvironment)> = None;
        let mut sim_build_failed = false;

        for tx_recovered in block.transactions_recovered() {
            let sender = tx_recovered.signer();
            let to = tx_recovered.to();
            let envelope = tx_recovered.inner();
            if envelope_can_fast_skip(sender, to, envelope, self.engine.watchlist(), probe_policy) {
                continue;
            }
            let Some((decision, al_addrs, al_slots, is_7702)) = screen_borrowed_base_envelope(
                sender,
                to,
                envelope,
                self.engine.watchlist(),
                probe_policy,
            ) else {
                continue;
            };

            if !pending_frames.is_empty() {
                self.flush_committed_header_frames(
                    pending_frames,
                    empty_diff,
                    provider,
                    now_unix_secs,
                    finished_height,
                    chain_outcomes,
                )
                .await?;
            }

            let pin = self.engine.overlay_pin();
            if pin.canonical_block_hash != header_frame.header.parent_hash {
                break;
            }
            if sim_env.is_none() && !sim_build_failed {
                sim_env = self.build_canonical_block_sim_and_fee_env(header_frame, pin);
                if sim_env.is_none() {
                    sim_build_failed = true;
                }
            }
            let Some((ref chain_sim, ref fee_env)) = sim_env else {
                break;
            };

            let tx_hash = *tx_recovered.tx_hash();
            encode_scratch.clear();
            envelope.encode_2718(encode_scratch);
            let raw_eip2718 = Bytes::copy_from_slice(encode_scratch.as_slice());
            let raw_calldata: &[u8] = <BaseTxEnvelope as Transaction>::input(envelope).as_ref();
            let summary = CandidateTxSummary {
                tx_hash,
                from: sender,
                to,
                input: raw_calldata,
                gas_limit: <BaseTxEnvelope as Transaction>::gas_limit(envelope),
                access_list_addresses: &al_addrs,
                access_list_slots: &al_slots,
                target_code_len: 0,
                target_age_blocks: u64::MAX,
                is_eip7702_delegated: is_7702,
            };
            let tx_ref = CandidateTxRef {
                tx_hash,
                sender,
                to,
                raw_eip2718: &raw_eip2718,
            };
            self.dispatch_admitted_candidate(
                decision,
                tx_ref,
                summary,
                &al_addrs,
                raw_calldata,
                chain_sim,
                fee_env,
                now_unix_secs,
                &mut block_actions,
            )
            .await;
        }

        if !block_actions.is_empty() {
            extend_bounded(
                &mut self.signal_actions,
                block_actions.iter().cloned(),
                MAX_RETAINED_SIGNAL_ACTIONS,
            );
            signal_actions.extend(block_actions);
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shared candidate dispatch forwarding pre-screened decision, tx metadata, simulator, and output buffer"
    )]
    async fn dispatch_admitted_candidate(
        &mut self,
        decision: PrefilterDecision,
        tx: CandidateTxRef<'_>,
        summary: CandidateTxSummary<'_>,
        access_list_addresses: &[Address],
        raw_calldata: &[u8],
        chain_sim: &ChainSimulator,
        fee_env: &ChainFeeEnvironment,
        now_unix_secs: u64,
        actions: &mut Vec<BaseSentinelSignalAction>,
    ) {
        let matched_indices: SmallVec<[usize; 4]> = match decision {
            PrefilterDecision::ProbeOnnxTierA { .. } => {
                (0..self.monitored_positions.len()).collect()
            }
            PrefilterDecision::AdmitDirect { .. } => lookup_position_indices_for_tx(
                &self.position_index_by_addr,
                tx.to,
                access_list_addresses,
            ),
            PrefilterDecision::Skip => return,
        };

        if matched_indices.is_empty() {
            if let Some(action) = Self::evaluate_fallback_watchlist_tx(
                &mut self.engine,
                tx,
                summary,
                raw_calldata,
                chain_sim,
                fee_env,
                now_unix_secs,
            )
            .await
            {
                actions.push(action);
            }
            return;
        }

        for idx in matched_indices {
            let Some(pos) = self.monitored_positions.get(idx) else {
                continue;
            };
            if let Some(action) = Self::evaluate_monitored_position_tx(
                &mut self.engine,
                pos,
                tx,
                summary,
                raw_calldata,
                chain_sim,
                fee_env,
                now_unix_secs,
            )
            .await
            {
                actions.push(action);
            }
        }
    }

    fn build_canonical_block_sim_and_fee_env(
        &self,
        frame: &CanonicalBlockFrame,
        pin: OverlayPin,
    ) -> Option<(ChainSimulator, ChainFeeEnvironment)> {
        let snap_header = SnapshotHeader {
            chain: BASE_CHAIN,
            block_number: pin.canonical_block_number,
            block_hash: pin.canonical_block_hash,
            parent_hash: pin.canonical_parent_hash,
            state_root: pin.canonical_state_root,
            timestamp: pin.effective_timestamp,
            base_fee_per_gas: pin.effective_base_fee_wei,
            excess_blob_gas: frame.excess_blob_gas,
            prevrandao: Some(pin.prevrandao),
        };
        let chain_sim_base = ChainSimulator::for_header(
            snap_header,
            SimulationBlockMode::HypotheticalChildBlock {
                next_block_number: frame.header.number,
                next_timestamp: frame.header.timestamp,
                next_base_fee: u64::try_from(frame.base_fee_per_gas).ok(),
            },
            Address::ZERO,
            BaseL1FeeConfig::zero(frame.header.number),
        )
        .ok()?;
        let chain_sim = chain_sim_base.with_prevrandao(frame.prevrandao);
        let upgrade = resolve_base_upgrade(&BaseUpgradeSchedule::mainnet(), frame.header.timestamp)
            .unwrap_or(BaseUpgradeId::Denim);
        let fee_env = ChainFeeEnvironment::BasePostDenim {
            l2_base_fee_wei: frame.base_fee_per_gas,
            da_model: self.base_da_model,
            l1_block_info: None,
            upgrade,
            block_timestamp: frame.header.timestamp,
        };
        Some((chain_sim, fee_env))
    }

    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "retained for unit tests exercising frame-level screening"
        )
    )]
    async fn evaluate_canonical_block_candidates(
        &mut self,
        frame: &CanonicalBlockFrame,
        now_unix_secs: u64,
    ) -> Vec<BaseSentinelSignalAction> {
        let mut actions = Vec::new();
        if frame.transactions.is_empty()
            || self.engine.watchlist().all_watched_addresses().is_empty()
        {
            return actions;
        }

        let pin = self.engine.overlay_pin();
        // Only run counterfactual pre-state simulation when the current overlay matches the
        // block's parent pre-state.
        if pin.canonical_block_hash != frame.header.parent_hash {
            return actions;
        }

        let probe_policy = if !self.engine.is_suspended_for_reorg_sync()
            && self.engine.policy().onnx_assist.mode == OnnxAssistMode::Disabled
        {
            TierAProbePolicy::Skip
        } else {
            TierAProbePolicy::Include
        };
        let mut sim_env: Option<(ChainSimulator, ChainFeeEnvironment)> = None;
        let mut sim_build_failed = false;

        for tx in &frame.transactions {
            if prescreen_committed_base_tx_can_skip(tx, self.engine.watchlist(), probe_policy) {
                continue;
            }
            let parsed = decode_committed_base_tx(tx);
            let summary = CandidateTxSummary {
                tx_hash: tx.tx_hash,
                from: tx.sender,
                to: tx.to,
                input: parsed.input.as_ref(),
                gas_limit: parsed.gas_limit,
                access_list_addresses: &parsed.access_list_addresses,
                access_list_slots: &parsed.access_list_slots,
                target_code_len: 0,
                target_age_blocks: u64::MAX,
                is_eip7702_delegated: parsed.is_eip7702_delegated,
            };
            let decision = self.engine.watchlist().filter_tx(&summary);
            if matches!(decision, PrefilterDecision::Skip)
                || (matches!(probe_policy, TierAProbePolicy::Skip)
                    && matches!(decision, PrefilterDecision::ProbeOnnxTierA { .. }))
            {
                continue;
            }

            if sim_env.is_none() && !sim_build_failed {
                sim_env = self.build_canonical_block_sim_and_fee_env(frame, pin);
                if sim_env.is_none() {
                    sim_build_failed = true;
                }
            }
            let Some((ref chain_sim, ref fee_env)) = sim_env else {
                break;
            };

            let tx_ref = CandidateTxRef {
                tx_hash: tx.tx_hash,
                sender: tx.sender,
                to: tx.to,
                raw_eip2718: &tx.raw_eip2718,
            };
            self.dispatch_admitted_candidate(
                decision,
                tx_ref,
                summary,
                &parsed.access_list_addresses,
                parsed.input.as_ref(),
                chain_sim,
                fee_env,
                now_unix_secs,
                &mut actions,
            )
            .await;
        }

        actions
    }

    async fn evaluate_fallback_watchlist_tx(
        engine: &mut SentinelEngine,
        tx: CandidateTxRef<'_>,
        summary: CandidateTxSummary<'_>,
        raw_calldata: &[u8],
        chain_sim: &ChainSimulator,
        fee_env: &ChainFeeEnvironment,
        now_unix_secs: u64,
    ) -> Option<BaseSentinelSignalAction> {
        let default_probes: Vec<PositionStateProbe> = tx
            .to
            .map_or_default(|target| vec![PositionStateProbe::ProxyAndCodehash { target }]);
        let eval_ctx = CandidateEvalContext {
            position_key: B256::ZERO,
            holder: Address::ZERO,
            confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
            now_unix_secs,
            tx_summary: summary,
            raw_calldata,
            target_code: &[],
            tx_input: CounterfactualTxInput::RawEip2718 {
                tx_hash: tx.tx_hash,
                raw_eip2718: Bytes::clone(tx.raw_eip2718),
                sender_override: Some(tx.sender),
            },
            chain_sim: chain_sim.share(),
            probes: &default_probes,
            fee_env,
            native_price: NativePriceQuote {
                native_price_base_num: U256::from(3_000_000_000u64),
                native_price_base_den: U256::from(1_000_000_000_000_000_000u128),
            },
            forgone_yield_base: U256::ZERO,
            reentry_gas_limit: 250_000,
            base_p_material_bps: 10_000,
            bid_tiers: &DEFAULT_BASE_BID_TIERS,
            frontrun_preservation: FrontrunPreservation::DoesNotPreserve,
            standalone_credibility: None,
            guard_v2_address: None,
        };
        match engine.evaluate_candidate_tx(&eval_ctx).await {
            Ok(CandidateEvalOutcome::SkippedByPrefilter) => None,
            Ok(outcome) => Some(BaseSentinelSignalAction::CandidateEvaluated {
                position_key: B256::ZERO,
                tx_hash: tx.tx_hash,
                outcome: Box::new(outcome),
            }),
            Err(err) => Some(BaseSentinelSignalAction::AlertOnly {
                position_key: B256::ZERO,
                tx_hash: Some(tx.tx_hash),
                trigger_class: TriggerClass::ProxyOrAdminMutation,
                reason: err.to_string(),
            }),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal single-position candidate evaluation forwarding pre-built simulator and fee environment"
    )]
    async fn evaluate_monitored_position_tx(
        engine: &mut SentinelEngine,
        pos: &BaseMonitoredPosition,
        tx: CandidateTxRef<'_>,
        summary: CandidateTxSummary<'_>,
        raw_calldata: &[u8],
        chain_sim: &ChainSimulator,
        fee_env: &ChainFeeEnvironment,
        now_unix_secs: u64,
    ) -> Option<BaseSentinelSignalAction> {
        let eval_ctx = CandidateEvalContext {
            position_key: pos.position_key,
            holder: pos.holder,
            confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
            now_unix_secs,
            tx_summary: summary,
            raw_calldata,
            target_code: &[],
            tx_input: CounterfactualTxInput::RawEip2718 {
                tx_hash: tx.tx_hash,
                raw_eip2718: Bytes::clone(tx.raw_eip2718),
                sender_override: Some(tx.sender),
            },
            chain_sim: chain_sim.share(),
            probes: &pos.probes,
            fee_env,
            native_price: pos.native_price,
            forgone_yield_base: pos.forgone_yield_base,
            reentry_gas_limit: pos.reentry_gas_limit,
            base_p_material_bps: pos.base_p_material_bps,
            bid_tiers: &pos.bid_tiers,
            frontrun_preservation: FrontrunPreservation::DoesNotPreserve,
            standalone_credibility: None,
            guard_v2_address: pos.guard_v2_address,
        };
        match engine.evaluate_candidate_tx(&eval_ctx).await {
            Ok(CandidateEvalOutcome::SkippedByPrefilter) => None,
            Ok(outcome) => Some(BaseSentinelSignalAction::CandidateEvaluated {
                position_key: pos.position_key,
                tx_hash: tx.tx_hash,
                outcome: Box::new(outcome),
            }),
            Err(err) => Some(BaseSentinelSignalAction::AlertOnly {
                position_key: pos.position_key,
                tx_hash: Some(tx.tx_hash),
                trigger_class: TriggerClass::ProxyOrAdminMutation,
                reason: err.to_string(),
            }),
        }
    }

    fn evaluate_fired_risk_signal(
        &mut self,
        signal: &ProtocolRiskSignal,
        trigger: Box<FiredTrigger>,
    ) -> Vec<BaseSentinelSignalAction> {
        let tx_hash_opt = {
            let h = signal.tx_hash.to_b256();
            (!h.is_zero()).then_some(h)
        };
        let trigger_class = trigger.class();

        if self.engine.is_suspended_for_reorg_sync() {
            self.deferred_risk_signals.push((signal.clone(), trigger));
            return vec![BaseSentinelSignalAction::AlertOnly {
                position_key: B256::ZERO,
                tx_hash: tx_hash_opt,
                trigger_class,
                reason: "sentinel suspended for post-reorg snapshot resync; risk signal deferred"
                    .to_owned(),
            }];
        }

        let subjects = risk_signal_subject_addresses(&signal.kind);
        let matched_indices =
            lookup_position_indices_for_addrs(&self.position_index_by_addr, &subjects);

        if matched_indices.is_empty() {
            return vec![BaseSentinelSignalAction::AlertOnly {
                position_key: B256::ZERO,
                tx_hash: tx_hash_opt,
                trigger_class,
                reason: format!(
                    "fired {} risk signal for watched subject(s) with no configured BaseMonitoredPosition exit plan",
                    trigger_class.as_str()
                ),
            }];
        }

        let pin = self.engine.overlay_pin();
        let policy = self.engine.policy().clone();
        let policy_id = self.engine.policy_id();
        let now_unix_secs = current_unix_secs();
        let upgrade =
            resolve_base_upgrade(&BaseUpgradeSchedule::mainnet(), pin.effective_timestamp)
                .unwrap_or(BaseUpgradeId::Denim);
        let fee_env = ChainFeeEnvironment::BasePostDenim {
            l2_base_fee_wei: pin.effective_base_fee_wei,
            da_model: self.base_da_model,
            l1_block_info: None,
            upgrade,
            block_timestamp: pin.effective_timestamp,
        };

        let eval_env = RiskSignalEvalEnv {
            pin,
            policy: &policy,
            policy_id,
            fee_env: &fee_env,
            now_unix_secs,
            tx_hash_opt,
        };
        let mut actions = Vec::with_capacity(matched_indices.len());
        let engine = &mut self.engine;
        let risk_signal_intent_seq = &mut self.risk_signal_intent_seq;
        let emitted_tier0_alerts = &mut self.emitted_tier0_alerts;
        for idx in matched_indices {
            let Some(pos) = self.monitored_positions.get(idx) else {
                continue;
            };
            actions.push(Self::evaluate_risk_signal_for_position(
                engine,
                risk_signal_intent_seq,
                emitted_tier0_alerts,
                pos,
                signal,
                &trigger,
                &eval_env,
            ));
        }

        actions
    }

    fn evaluate_risk_signal_for_position(
        engine: &mut SentinelEngine,
        risk_signal_intent_seq: &mut u64,
        emitted_tier0_alerts: &mut Vec<Tier0UnsignedWebhookPayload>,
        pos: &BaseMonitoredPosition,
        signal: &ProtocolRiskSignal,
        trigger: &FiredTrigger,
        env: &RiskSignalEvalEnv<'_>,
    ) -> BaseSentinelSignalAction {
        let trigger_class = trigger.class();
        let trigger_slice = [trigger.clone()];
        let (v_pre_base, v_post_unprotected_base, delta_loss_bps) =
            estimate_risk_signal_loss(pos.estimated_position_value_base, &signal.kind);
        let unwind_pct_bps = select_unwind_pct_bps(
            &env.policy.action_ladder,
            ConfirmationTier::Tier2CanonicalBlock,
            delta_loss_bps,
            &trigger_slice,
        );
        let cache_key = HotExitCacheKey::new(pos.position_key, unwind_pct_bps);

        let plan_lookup = engine
            .hot_exit_cache_mut()
            .lookup_fresh_verified(
                cache_key,
                env.pin.canonical_block_hash,
                BASE_CHAIN,
                pos.holder,
                env.policy.custody_tier,
            )
            .map(|p| {
                (
                    p.plan_digest,
                    p.expected_gas_units,
                    p.estimated_slippage_base,
                    Bytes::clone(&p.representative_tx_rlp),
                )
            });

        let (exit_plan_digest, expected_gas_units, estimated_slippage_base, rep_tx_rlp) =
            match plan_lookup {
                Ok(tuple) => tuple,
                Err(err) => {
                    return BaseSentinelSignalAction::AlertOnly {
                        position_key: pos.position_key,
                        tx_hash: env.tx_hash_opt,
                        trigger_class,
                        reason: format!(
                            "hot exit plan unavailable for {} risk signal: {err}",
                            trigger_class.as_str()
                        ),
                    };
                }
            };

        let opt_outcome = match optimize_protection_exit(&ExitOptimizationInput {
            policy: env.policy,
            confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
            fee_env: env.fee_env,
            native_price: pos.native_price,
            v_pre_base,
            v_post_unprotected_base,
            c_slippage_base: estimated_slippage_base,
            forgone_yield_base: pos.forgone_yield_base,
            exit_gas_limit: expected_gas_units,
            reentry_gas_limit: pos.reentry_gas_limit,
            exit_tx_rlp: rep_tx_rlp.as_ref(),
            p_material_bps: pos.base_p_material_bps,
            l1_bundle_mode: Some(BundleConditioningMode::L2SequencerPga),
            bid_tiers: &pos.bid_tiers,
        }) {
            Ok(out) => out,
            Err(err) => {
                return BaseSentinelSignalAction::AlertOnly {
                    position_key: pos.position_key,
                    tx_hash: env.tx_hash_opt,
                    trigger_class,
                    reason: format!("exit optimizer failed for risk signal: {err}"),
                };
            }
        };

        match opt_outcome {
            ExitOptimizationOutcome::Fire(inclusion_plan) => Self::dispatch_risk_signal_exit(
                risk_signal_intent_seq,
                emitted_tier0_alerts,
                pos,
                signal,
                trigger,
                env,
                exit_plan_digest,
                unwind_pct_bps,
                expected_gas_units,
                inclusion_plan,
            ),
            ExitOptimizationOutcome::SuppressAlertOnly { reason, .. } => {
                BaseSentinelSignalAction::AlertOnly {
                    position_key: pos.position_key,
                    tx_hash: env.tx_hash_opt,
                    trigger_class,
                    reason: format!("suppressed by protection optimizer: {reason:?}"),
                }
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal webhook payload builder for a fired risk-signal exit"
    )]
    fn dispatch_risk_signal_exit(
        risk_signal_intent_seq: &mut u64,
        emitted_tier0_alerts: &mut Vec<Tier0UnsignedWebhookPayload>,
        pos: &BaseMonitoredPosition,
        signal: &ProtocolRiskSignal,
        trigger: &FiredTrigger,
        env: &RiskSignalEvalEnv<'_>,
        exit_plan_digest: B256,
        unwind_pct_bps: u16,
        expected_gas_units: u64,
        inclusion_plan: Box<InclusionPlan>,
    ) -> BaseSentinelSignalAction {
        *risk_signal_intent_seq = risk_signal_intent_seq.saturating_add(1);
        let evidence = compute_risk_signal_evidence_digest(signal, trigger);
        let c_bribe_max_wei = inclusion_plan
            .max_priority_fee_per_gas_wei
            .saturating_mul(u128::from(expected_gas_units));
        let build_params = TriggerIntentBuildParams {
            intent_seq: *risk_signal_intent_seq,
            overlay_pin: env.pin,
            policy_id: env.policy_id,
            holder: pos.holder,
            position_key: pos.position_key,
            confirmation_tier: GuardianConfirmationTier::from(
                ConfirmationTier::Tier2CanonicalBlock,
            ),
            custody_tier: env.policy.custody_tier,
            trigger_evidence_blake3: evidence,
            threat_tx_hash: env.tx_hash_opt,
            exit_plan_digest,
            unwind_pct_bps,
            c_bribe_max_wei,
            bundle_conditioning: BundleConditioningMode::L2SequencerPga,
            replacement_uuid: None,
            now_unix_secs: env.now_unix_secs,
        };
        let payload = Tier0UnsignedWebhookPayload::from_params(
            &env.policy.label,
            &build_params,
            DEFAULT_GUARDIAN_INTENT_TTL_SECS,
        );
        push_bounded(
            emitted_tier0_alerts,
            payload.clone(),
            MAX_RETAINED_TIER0_ALERTS,
        );
        BaseSentinelSignalAction::RiskSignalExitDispatched {
            position_key: pos.position_key,
            trigger: Box::new(trigger.clone()),
            payload: Box::new(payload),
            inclusion_plan,
        }
    }

    async fn handle_reorged_chain<P>(
        &mut self,
        chain: Chain,
        reverted_blocks: Vec<BlockRef>,
        committed_blocks: Vec<CanonicalBlockFrame>,
        new_diff: Arc<hpm_exex_core::BundleDiffView>,
        provider: &P,
        now_unix_secs: u64,
    ) -> Result<(Option<BlockNumHash>, Vec<ChainEventOutcome>), BaseExExError>
    where
        P: StateProviderFactory,
    {
        let (target_num, target_hash) = committed_blocks.last().map_or_else(
            || {
                let pin = self.engine.overlay_pin();
                (pin.canonical_block_number, pin.canonical_block_hash)
            },
            |tip| (tip.header.number, tip.header.hash),
        );
        let reader = self.switch_mdbx_head(provider, target_num, target_hash)?;
        let outcome = self
            .engine
            .on_chain_event(
                ChainFeedEvent::CanonicalReorged {
                    chain,
                    reverted_blocks,
                    committed_blocks,
                    new_diff,
                },
                Some(reader),
                None,
                now_unix_secs,
            )
            .await?;
        let finished_height = match &outcome {
            ChainEventOutcome::CanonicalReorged {
                finished_height: Some(token),
                ..
            } => Some(BlockNumHash::new(token.block_number, token.block_hash)),
            _ => None,
        };
        Ok((finished_height, vec![outcome]))
    }
}

fn open_sentinel_state_store(
    config: &HpmBaseHostConfig,
) -> Result<SentinelStateStore, BaseExExError> {
    let wal_path = config.sentinel_wal_path();
    if let Some(parent) = wal_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|err| {
            BaseExExError::Config(format!("create sentinel data_dir failed: {err}"))
        })?;
    }
    Ok(SentinelStateStore::open(wal_path)?)
}

fn register_position_on_watchlist(
    watchlist: &mut WatchlistRegistry,
    pos: &BaseMonitoredPosition,
    proxy_addrs: &mut Vec<Address>,
) {
    for &addr in &pos.watched_addresses {
        watchlist.watch_protocol_or_proxy(addr);
    }
    for probe in &pos.probes {
        match probe {
            PositionStateProbe::PoolTokenBalance { pool, token, .. } => {
                watchlist.watch_pool(*pool);
                watchlist.watch_token(*token);
            }
            PositionStateProbe::VaultShareRate { vault, .. } => {
                watchlist.watch_protocol_or_proxy(*vault);
            }
            PositionStateProbe::ProxyAndCodehash { target } => {
                watchlist.watch_protocol_or_proxy(*target);
                proxy_addrs.push(*target);
            }
            PositionStateProbe::SpotTwapDepeg { pool, .. }
            | PositionStateProbe::LpRange { pool, .. } => {
                watchlist.watch_pool(*pool);
            }
            PositionStateProbe::LendingHealth { pool, .. } => {
                watchlist.watch_protocol_or_proxy(*pool);
            }
            PositionStateProbe::OracleFeed {
                oracle,
                sequencer_uptime_feed,
                ..
            } => {
                watchlist.watch_oracle(*oracle);
                if let Some(seq) = sequencer_uptime_feed {
                    watchlist.watch_oracle(*seq);
                }
            }
            _ => {}
        }
    }
}

/// Decodes one canonical RLP item header from `buf` without heap allocation, returning
/// `(is_list, header_len, payload_len)` or `None` if malformed/truncated.
fn decode_rlp_item_header(buf: &[u8]) -> Option<(bool, usize, usize)> {
    let first = *buf.first()?;
    if first < 0x80 {
        return Some((false, 0, 1));
    }
    if first <= 0xb7 {
        let len = usize::from(first.saturating_sub(0x80));
        return (buf.len() >= len.saturating_add(1)).then_some((false, 1, len));
    }
    if first <= 0xbf {
        let len_of_len = usize::from(first.saturating_sub(0xb7));
        let header_len = 1usize.checked_add(len_of_len)?;
        let len_bytes = buf.get(1..header_len)?;
        if *len_bytes.first()? == 0 || len_of_len > core::mem::size_of::<usize>() {
            return None;
        }
        let mut payload_len = 0usize;
        for &b in len_bytes {
            payload_len = payload_len.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        let total = header_len.checked_add(payload_len)?;
        return (payload_len >= 56 && buf.len() >= total).then_some((
            false,
            header_len,
            payload_len,
        ));
    }
    if first <= 0xf7 {
        let len = usize::from(first.saturating_sub(0xc0));
        return (buf.len() >= len.saturating_add(1)).then_some((true, 1, len));
    }
    let len_of_len = usize::from(first.saturating_sub(0xf7));
    let header_len = 1usize.checked_add(len_of_len)?;
    let len_bytes = buf.get(1..header_len)?;
    if *len_bytes.first()? == 0 || len_of_len > core::mem::size_of::<usize>() {
        return None;
    }
    let mut payload_len = 0usize;
    for &b in len_bytes {
        payload_len = payload_len.checked_shl(8)?.checked_add(usize::from(b))?;
    }
    let total = header_len.checked_add(payload_len)?;
    (payload_len >= 56 && buf.len() >= total).then_some((true, header_len, payload_len))
}

fn rlp_skip_field(buf: &[u8]) -> Option<&[u8]> {
    let (_is_list, header_len, payload_len) = decode_rlp_item_header(buf)?;
    let next_start = header_len.checked_add(payload_len)?;
    buf.get(next_start..)
}

/// Zero-allocation borrowed pre-screen for [`RawCommittedTx`] proving whether `tx` is
/// guaranteed to be skipped by `WatchlistRegistry::filter_tx` (or ignored as `ProbeOnnxTierA`
/// under [`TierAProbePolicy::Skip`]) without calling `BaseTxEnvelope::decode_2718`.
///
/// Returns `false` (falling back to [`decode_committed_base_tx`]) for any watched target/sender,
/// non-empty access list, active Tier-A creation/EIP-7702 probe, or malformed RLP header,
/// preserving 100% bit-exact parity with full envelope decoding across all valid and invalid bytes.
fn prescreen_committed_base_tx_can_skip(
    tx: &RawCommittedTx,
    watchlist: &WatchlistRegistry,
    probe_policy: TierAProbePolicy,
) -> bool {
    let skip_probe_tier_a = matches!(probe_policy, TierAProbePolicy::Skip);
    if tx.to.is_some_and(|to| watchlist.is_watched_address(to))
        || watchlist.is_watched_address(tx.sender)
    {
        return false;
    }

    let raw = tx.raw_eip2718.as_ref();
    let Some(&first) = raw.first() else {
        // Empty raw bytes match `decode_committed_base_tx`'s fallback (`gas_limit = gas_used.max(21_000)`).
        return skip_probe_tier_a || tx.to.is_some() || tx.gas_used.max(21_000) < 150_000;
    };

    // Legacy (`>= 0xc0`) and OP Deposit (`0x7e`) transactions carry neither EIP-2930 access lists
    // nor EIP-7702 authorization lists; when neither `to` nor `from` is watched, only contract
    // creations with active ONNX Tier-A probing require full decoding.
    if first >= 0xc0 || first == 0x7e {
        return skip_probe_tier_a || tx.to.is_some();
    }

    // Typed transactions with an access list field:
    // - 0x01 (EIP-2930): 7 fields precede `access_list`
    // - 0x02 (EIP-1559), 0x03 (EIP-4844), 0x04 (EIP-7702): 8 fields precede `access_list`
    let fields_before_access_list = match first {
        0x01 => 7usize,
        0x02..=0x04 => 8usize,
        _ => return false,
    };

    if !skip_probe_tier_a && tx.to.is_none() {
        return false;
    }

    let Some(body_slice) = raw.get(1..) else {
        return false;
    };
    let Some((true, outer_hdr, outer_len)) = decode_rlp_item_header(body_slice) else {
        return false;
    };
    let Some(outer_end) = outer_hdr.checked_add(outer_len) else {
        return false;
    };
    let Some(mut cur) = body_slice.get(outer_hdr..outer_end) else {
        return false;
    };
    for _ in 0..fields_before_access_list {
        let Some(next) = rlp_skip_field(cur) else {
            return false;
        };
        cur = next;
    }
    // `access_list` must be an empty RLP list (`0xc0`) to skip without full decoding.
    let Some((true, al_hdr, al_len)) = decode_rlp_item_header(cur) else {
        return false;
    };
    if al_len != 0 {
        return false;
    }
    if first == 0x04 && !skip_probe_tier_a {
        let Some(after_al) = al_hdr.checked_add(al_len).and_then(|s| cur.get(s..)) else {
            return false;
        };
        let Some((true, _auth_hdr, auth_len)) = decode_rlp_item_header(after_al) else {
            return false;
        };
        if auth_len != 0 {
            return false;
        }
    }

    true
}

struct DecodedCommittedBaseTx {
    input: Bytes,
    gas_limit: u64,
    access_list_addresses: SmallVec<[Address; 4]>,
    access_list_slots: SmallVec<[(Address, B256); 4]>,
    is_eip7702_delegated: bool,
}

fn decode_committed_base_tx(tx: &RawCommittedTx) -> DecodedCommittedBaseTx {
    let mut slice = tx.raw_eip2718.as_ref();
    if let Ok(envelope) = BaseTxEnvelope::decode_2718(&mut slice) {
        let mut access_list_addresses = SmallVec::new();
        let mut access_list_slots = SmallVec::new();
        if let Some(al) = envelope.access_list() {
            for item in &al.0 {
                access_list_addresses.push(item.address);
                for &key in &item.storage_keys {
                    access_list_slots.push((item.address, key));
                }
            }
        }
        let is_eip7702_delegated = envelope
            .authorization_list()
            .is_some_and(|auths| !auths.is_empty());
        return DecodedCommittedBaseTx {
            input: Bytes::clone(envelope.input()),
            gas_limit: envelope.gas_limit(),
            access_list_addresses,
            access_list_slots,
            is_eip7702_delegated,
        };
    }
    DecodedCommittedBaseTx {
        input: Bytes::new(),
        gas_limit: tx.gas_used.max(21_000),
        access_list_addresses: SmallVec::new(),
        access_list_slots: SmallVec::new(),
        is_eip7702_delegated: false,
    }
}

#[derive(Clone, Copy)]
struct CandidateTxRef<'a> {
    tx_hash: B256,
    sender: Address,
    to: Option<Address>,
    raw_eip2718: &'a Bytes,
}

fn header_only_block_frame(block: &RecoveredBlock<BaseBlock>) -> CanonicalBlockFrame {
    let header = block.header();
    CanonicalBlockFrame {
        header: recovered_block_to_ref(block),
        base_fee_per_gas: u128::from(header.base_fee_per_gas().unwrap_or(0)),
        excess_blob_gas: header.excess_blob_gas(),
        prevrandao: header.mix_hash().unwrap_or(B256::ZERO),
        timestamp_ms: extract_base_timestamp_ms(block),
        transactions: Vec::new(),
    }
}

/// Zero-allocation borrowed pre-screen directly on `&BaseTxEnvelope`, proving that
/// `watchlist.filter_tx` (with `target_code_len = 0`, `target_age_blocks = u64::MAX`)
/// will strictly return `Skip` (or an ignored `ProbeOnnxTierA` when `probe_policy == Skip`).
fn envelope_can_fast_skip(
    sender: Address,
    to: Option<Address>,
    envelope: &BaseTxEnvelope,
    watchlist: &WatchlistRegistry,
    probe_policy: TierAProbePolicy,
) -> bool {
    if to.is_some_and(|target| watchlist.is_watched_address(target))
        || watchlist.is_watched_address(sender)
    {
        return false;
    }
    if let Some(al) = envelope.access_list() {
        let has_watched = !watchlist.all_watched_addresses().is_empty();
        for item in &al.0 {
            if (has_watched && watchlist.is_watched_address(item.address))
                || !item.storage_keys.is_empty()
            {
                return false;
            }
        }
    }
    if matches!(probe_policy, TierAProbePolicy::Skip)
        || envelope.gas_limit() < WRAPPER_PROMOTION_MIN_GAS_LIMIT
    {
        return true;
    }
    if to.is_none()
        || envelope
            .authorization_list()
            .is_some_and(|auths| !auths.is_empty())
    {
        return false;
    }
    true
}

type ScreenedBorrowedTx = (
    PrefilterDecision,
    SmallVec<[Address; 4]>,
    SmallVec<[(Address, B256); 4]>,
    bool,
);

fn screen_borrowed_base_envelope(
    sender: Address,
    to: Option<Address>,
    envelope: &BaseTxEnvelope,
    watchlist: &WatchlistRegistry,
    probe_policy: TierAProbePolicy,
) -> Option<ScreenedBorrowedTx> {
    let mut al_addrs: SmallVec<[Address; 4]> = SmallVec::new();
    let mut al_slots: SmallVec<[(Address, B256); 4]> = SmallVec::new();
    if let Some(al) = envelope.access_list() {
        for item in &al.0 {
            al_addrs.push(item.address);
            for &key in &item.storage_keys {
                al_slots.push((item.address, key));
            }
        }
    }
    let is_7702 = envelope
        .authorization_list()
        .is_some_and(|auths| !auths.is_empty());
    let summary = CandidateTxSummary {
        tx_hash: B256::ZERO,
        from: sender,
        to,
        input: Transaction::input(envelope).as_ref(),
        gas_limit: Transaction::gas_limit(envelope),
        access_list_addresses: &al_addrs,
        access_list_slots: &al_slots,
        target_code_len: 0,
        target_age_blocks: u64::MAX,
        is_eip7702_delegated: is_7702,
    };
    let decision = watchlist.filter_tx(&summary);
    if matches!(decision, PrefilterDecision::Skip)
        || (matches!(probe_policy, TierAProbePolicy::Skip)
            && matches!(decision, PrefilterDecision::ProbeOnnxTierA { .. }))
    {
        return None;
    }
    Some((decision, al_addrs, al_slots, is_7702))
}

fn build_position_address_index(
    positions: &[BaseMonitoredPosition],
) -> HashMap<Address, SmallVec<[usize; 2]>> {
    let mut index: HashMap<Address, SmallVec<[usize; 2]>> = HashMap::new();
    let mut insert = |addr: Address, pos_idx: usize| {
        let entry = index.entry(addr).or_default();
        if entry.last().copied() != Some(pos_idx) {
            entry.push(pos_idx);
        }
    };
    for (pos_idx, pos) in positions.iter().enumerate() {
        for &addr in &pos.watched_addresses {
            insert(addr, pos_idx);
        }
        for probe in &pos.probes {
            match probe {
                PositionStateProbe::PoolTokenBalance { pool, token, .. } => {
                    insert(*pool, pos_idx);
                    insert(*token, pos_idx);
                }
                PositionStateProbe::VaultShareRate { vault, .. } => insert(*vault, pos_idx),
                PositionStateProbe::ProxyAndCodehash { target } => insert(*target, pos_idx),
                PositionStateProbe::SpotTwapDepeg { pool, .. }
                | PositionStateProbe::LpRange { pool, .. }
                | PositionStateProbe::LendingHealth { pool, .. } => insert(*pool, pos_idx),
                PositionStateProbe::OracleFeed {
                    oracle,
                    sequencer_uptime_feed,
                    ..
                } => {
                    insert(*oracle, pos_idx);
                    if let Some(feed) = sequencer_uptime_feed {
                        insert(*feed, pos_idx);
                    }
                }
                _ => {}
            }
        }
    }
    index
}

fn lookup_position_indices_for_tx(
    index: &HashMap<Address, SmallVec<[usize; 2]>>,
    to: Option<Address>,
    access_list_addresses: &[Address],
) -> SmallVec<[usize; 4]> {
    if index.is_empty() {
        return SmallVec::new();
    }
    let mut out: SmallVec<[usize; 4]> = SmallVec::new();
    let mut matched_lists: usize = 0;
    if let Some(target) = to
        && let Some(list) = index.get(&target)
    {
        out.extend_from_slice(list);
        matched_lists = matched_lists.saturating_add(1);
    }
    for addr in access_list_addresses {
        if let Some(list) = index.get(addr) {
            out.extend_from_slice(list);
            matched_lists = matched_lists.saturating_add(1);
        }
    }
    if matched_lists > 1 {
        out.sort_unstable();
        out.dedup();
    }
    out
}

fn lookup_position_indices_for_addrs(
    index: &HashMap<Address, SmallVec<[usize; 2]>>,
    addrs: &[Address],
) -> SmallVec<[usize; 4]> {
    if index.is_empty() {
        return SmallVec::new();
    }
    let mut out: SmallVec<[usize; 4]> = SmallVec::new();
    let mut matched_lists: usize = 0;
    for addr in addrs {
        if let Some(list) = index.get(addr) {
            out.extend_from_slice(list);
            matched_lists = matched_lists.saturating_add(1);
        }
    }
    if matched_lists > 1 {
        out.sort_unstable();
        out.dedup();
    }
    out
}

fn risk_signal_subject_addresses(kind: &ProtocolRiskKind) -> SmallVec<[Address; 2]> {
    let mut out = SmallVec::new();
    match kind {
        ProtocolRiskKind::ProxyImplementationChanged { contract, .. }
        | ProtocolRiskKind::BridgeRiskStateChanged { contract, .. }
        | ProtocolRiskKind::MetamorphicOrSelfdestructDetected { contract, .. } => {
            out.push(contract.to_address());
        }
        ProtocolRiskKind::BeaconImplementationChanged { beacon, .. } => {
            out.push(beacon.to_address());
        }
        ProtocolRiskKind::DiamondFacetCut { diamond, .. } => {
            out.push(diamond.to_address());
        }
        ProtocolRiskKind::ProtocolPausedOrCapChanged { target, .. } => {
            out.push(target.to_address());
        }
        ProtocolRiskKind::GovernanceTimelockEvent {
            timelock, target, ..
        } => {
            out.push(timelock.to_address());
            out.push(target.to_address());
        }
        ProtocolRiskKind::OracleAnomaly { oracle, .. } => {
            out.push(oracle.to_address());
        }
        ProtocolRiskKind::UnexpectedEip7702Delegation { account, delegate } => {
            out.push(account.to_address());
            out.push(delegate.to_address());
        }
    }
    out
}

fn estimate_risk_signal_loss(v_pre_base: U256, kind: &ProtocolRiskKind) -> (U256, U256, u16) {
    match kind {
        ProtocolRiskKind::OracleAnomaly { deviation_bps, .. } => {
            let capped_bps = u64::from(*deviation_bps).min(BPS_DENOM);
            let loss = v_pre_base
                .saturating_mul(U256::from(capped_bps))
                .checked_div(U256::from(BPS_DENOM))
                .unwrap_or(U256::ZERO);
            let v_post = v_pre_base.saturating_sub(loss);
            let bps_u16 = u16::try_from(capped_bps).unwrap_or(10_000);
            (v_pre_base, v_post, bps_u16)
        }
        _ => (v_pre_base, U256::ZERO, 10_000),
    }
}

struct RiskSignalEvalEnv<'a> {
    pin: OverlayPin,
    policy: &'a ProtectPolicySpec,
    policy_id: B256,
    fee_env: &'a ChainFeeEnvironment,
    now_unix_secs: u64,
    tx_hash_opt: Option<B256>,
}

fn compute_risk_signal_evidence_digest(
    signal: &ProtocolRiskSignal,
    trigger: &FiredTrigger,
) -> B256 {
    let mut writer = CanonicalWriter::new(RISK_SIGNAL_EVIDENCE_DOMAIN);
    writer.write_u64(signal.chain_id);
    writer.write_u64(signal.block_number);
    writer.write_b256(signal.block_hash.to_b256());
    writer.write_b256(signal.tx_hash.to_b256());
    writer.write_u32(signal.tx_index);
    writer.write_str(trigger.class().as_str());
    writer.finalize()
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(BASE_DENIM_TIMESTAMP, |dur| dur.as_secs())
}

/// Long-running async Reth `ExEx` task driving `"hpm-indexer"` on a live Base Mainnet node.
///
/// # Errors
///
/// Returns an `eyre::Result` error if Base Mainnet chain validation (`W2-09`), fail-closed
/// bootstrap/MDBX pinning (`W2-03`, `W2-04`, `W2-05b`), `ExExNotification` processing (`W2-05a`),
/// or `FinishedHeight` channel emission fails.
pub async fn run_base_indexer_exex<Node>(
    mut ctx: ExExContext<Node>,
    config: HpmBaseHostConfig,
    bus: Arc<SharedBaseExExBus>,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<
        Types: NodeTypes<Primitives = BasePrimitives, ChainSpec = BaseChainSpec>,
    >,
    Node::Provider: StateProviderFactory
        + HeaderProvider<Header = Header>
        + BlockReader
        + Clone
        + Unpin
        + 'static,
{
    validate_base_chain_spec(ctx.config.chain.as_ref())?;

    let mut driver =
        BaseIndexerExExDriver::open_from_provider(&config, ctx.head, ctx.provider(), bus)?;
    let startup_head = driver.startup_exex_head();
    ctx.set_notifications_with_head(startup_head);

    tracing::info!(
        target: "hpm::reth_base::indexer",
        exex_id = BASE_INDEXER_EXEX_ID,
        head_block = startup_head.block.number,
        head_hash = %startup_head.block.hash,
        rkyv_cadence_blocks = config.rkyv_checkpoint_cadence_blocks,
        "initialized Base Denim hpm-indexer ExEx"
    );

    // Optional out-of-process HPMX UDS server (0600 + SO_PEERCRED) for hpm-api / hpm-runtime.
    let (_uds_shutdown_tx, mut uds_watchlist_rx) = if config.enable_uds_server {
        let allowlist = PeerUidAllowlist::same_effective_uid()?;
        let (server, rx) =
            IndexerUdsServer::bind(&config.indexer_socket_path, allowlist, driver.publisher())?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = Arc::new(server);
        let _uds_handle = ctx
            .task_executor()
            .spawn_with_graceful_shutdown_signal(move |signal| {
                let server = Arc::clone(&server);
                async move {
                    tokio::select! {
                        () = server.serve(shutdown_rx) => {}
                        _ = signal => {}
                    }
                }
            });
        (Some(shutdown_tx), Some(rx))
    } else {
        (None, None)
    };

    loop {
        tokio::select! {
            biased;
            Some(sync) = driver.recv_watchlist_sync() => {
                let ack = driver.apply_watchlist_sync(&sync)?;
                tracing::debug!(
                    target: "hpm::reth_base::indexer",
                    revision = ack.revision,
                    "applied in-process SentinelWatchlistSync"
                );
            }
            Some(sync) = recv_optional_mpsc(&mut uds_watchlist_rx) => {
                let ack = driver.apply_watchlist_sync(&sync)?;
                tracing::debug!(
                    target: "hpm::reth_base::indexer",
                    revision = ack.revision,
                    "applied UDS SentinelWatchlistSync"
                );
            }
            next = ctx.notifications.try_next() => {
                let Some(notification) = next? else {
                    break;
                };
                let outcome = driver.handle_notification(&notification, ctx.provider())?;
                if let Some(finished_height) = outcome.finished_height {
                    ctx.send_finished_height(finished_height).map_err(|_| {
                        BaseExExError::FinishedHeightChannelClosed {
                            block_number: finished_height.number,
                            block_hash: finished_height.hash,
                        }
                    })?;
                }
            }
        }
    }

    if let Some(durable_height) = driver.flush_durable_block()? {
        let _ = ctx.send_finished_height(durable_height);
    }

    Ok(())
}

/// Long-running async Reth `ExEx` task driving `"hpm-sentinel"` on a live Base Mainnet node.
///
/// # Errors
///
/// Returns an `eyre::Result` error if Base Mainnet chain validation (`W2-09`), checkpoint-first
/// fail-closed startup (`W2-03`, `W2-04`), ONNX digest validation (`W2-08`), `ExExNotification`
/// processing, or `FinishedHeight` channel emission fails.
pub async fn run_base_sentinel_exex<Node>(
    mut ctx: ExExContext<Node>,
    config: HpmBaseHostConfig,
    bus: Arc<SharedBaseExExBus>,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<
        Types: NodeTypes<Primitives = BasePrimitives, ChainSpec = BaseChainSpec>,
    >,
    Node::Provider: StateProviderFactory
        + HeaderProvider<Header = Header>
        + BlockReader
        + Clone
        + Unpin
        + 'static,
{
    validate_base_chain_spec(ctx.config.chain.as_ref())?;

    let publisher = bus.wait_for_publisher().await;
    let mut driver = BaseSentinelExExDriver::open_from_provider_with_publisher(
        &config,
        ctx.head,
        ctx.provider(),
        bus,
        publisher,
    )?;
    let startup_head = driver.startup_exex_head();
    ctx.set_notifications_with_head(startup_head);

    tracing::info!(
        target: "hpm::reth_base::sentinel",
        exex_id = BASE_SENTINEL_EXEX_ID,
        head_block = startup_head.block.number,
        head_hash = %startup_head.block.hash,
        "initialized Base Denim hpm-sentinel ExEx"
    );

    loop {
        tokio::select! {
            biased;
            Some(item) = driver.recv_indexer_item() => {
                let (_outcome, actions) = driver.apply_indexer_item_with_actions(item)?;
                for action in &actions {
                    log_sentinel_action(action);
                }
                let _ = driver.drain_signal_actions();
                let _ = driver.drain_emitted_tier0_alerts();
            }
            next = ctx.notifications.try_next() => {
                let Some(notification) = next? else {
                    break;
                };
                let outcome = driver.handle_notification(&notification, ctx.provider()).await?;
                for action in &outcome.signal_actions {
                    log_sentinel_action(action);
                }
                let _ = driver.drain_signal_actions();
                let _ = driver.drain_emitted_tier0_alerts();
                if let Some(finished_height) = outcome.finished_height {
                    ctx.send_finished_height(finished_height).map_err(|_| {
                        BaseExExError::FinishedHeightChannelClosed {
                            block_number: finished_height.number,
                            block_hash: finished_height.hash,
                        }
                    })?;
                }
            }
        }
    }

    Ok(())
}

fn log_sentinel_action(action: &BaseSentinelSignalAction) {
    match action {
        BaseSentinelSignalAction::CandidateEvaluated {
            position_key,
            tx_hash,
            outcome,
        } => {
            tracing::info!(
                target: "hpm::reth_base::sentinel",
                position_key = %position_key,
                tx_hash = %tx_hash,
                outcome = ?outcome,
                "Base Denim sentinel evaluated canonical candidate transaction"
            );
        }
        BaseSentinelSignalAction::RiskSignalExitDispatched {
            position_key,
            trigger,
            payload,
            ..
        } => {
            tracing::warn!(
                target: "hpm::reth_base::sentinel",
                position_key = %position_key,
                class = trigger.class().as_str(),
                intent_seq = payload.intent_seq,
                unwind_pct_bps = payload.unwind_pct_bps,
                "Base Denim sentinel dispatched Tier-0 protection payload from lane_id=0 ProtocolRiskSignal"
            );
        }
        BaseSentinelSignalAction::AlertOnly {
            position_key,
            tx_hash,
            trigger_class,
            reason,
        } => {
            tracing::warn!(
                target: "hpm::reth_base::sentinel",
                position_key = %position_key,
                tx_hash = ?tx_hash,
                class = trigger_class.as_str(),
                reason = %reason,
                "Base Denim sentinel emitted AlertOnly outcome"
            );
        }
    }
}

async fn recv_optional_mpsc<T>(rx: &mut Option<mpsc::Receiver<T>>) -> Option<T> {
    match rx.as_mut() {
        Some(inner) => inner.recv().await,
        None => std::future::pending().await,
    }
}

/// Real `base-node-runner` [`BaseNodeExtension`] installing both `"hpm-indexer"` and
/// `"hpm-sentinel"` onto Base's Reth `NodeBuilder` via [`NodeHooks::install_exex`].
#[derive(Debug)]
pub struct HpmBaseExExExtension {
    config: HpmBaseHostConfig,
}

impl HpmBaseExExExtension {
    /// Creates a new [`HpmBaseExExExtension`] from `config`.
    pub const fn new(config: HpmBaseHostConfig) -> Self {
        Self { config }
    }
}

impl FromExtensionConfig for HpmBaseExExExtension {
    type Config = HpmBaseHostConfig;

    fn from_config(config: Self::Config) -> Self {
        Self::new(config)
    }
}

impl BaseNodeExtension for HpmBaseExExExtension {
    fn apply(self: Box<Self>, hooks: NodeHooks) -> NodeHooks {
        install_hpm_exexes_on_hooks(hooks, self.config)
    }
}

/// Installs both `"hpm-indexer"` and `"hpm-sentinel"` onto a [`NodeHooks`] accumulator sharing
/// one lock-free [`SharedBaseExExBus`], enforcing strict Base Mainnet (`8453`) chain binding
/// (`W2-09`) inside each `ExEx` initializer.
pub fn install_hpm_exexes_on_hooks(hooks: NodeHooks, config: HpmBaseHostConfig) -> NodeHooks {
    let bus = SharedBaseExExBus::new();
    let indexer_config = config.clone();
    let indexer_bus = Arc::clone(&bus);
    let sentinel_config = config;
    let sentinel_bus = bus;

    hooks
        .install_exex(BASE_INDEXER_EXEX_ID, move |ctx| async move {
            validate_base_chain_spec(ctx.config.chain.as_ref())?;
            Ok(run_base_indexer_exex(ctx, indexer_config, indexer_bus))
        })
        .install_exex(BASE_SENTINEL_EXEX_ID, move |ctx| async move {
            validate_base_chain_spec(ctx.config.chain.as_ref())?;
            Ok(run_base_sentinel_exex(ctx, sentinel_config, sentinel_bus))
        })
}

/// Registers [`HpmBaseExExExtension`] on a [`BaseNodeRunner`] (which wires both `"hpm-indexer"`
/// and `"hpm-sentinel"` via `NodeBuilder::install_exex` at launch).
pub fn install_hpm_base_exexes(runner: &mut BaseNodeRunner, config: HpmBaseHostConfig) {
    runner.install_ext::<HpmBaseExExExtension>(config);
}

#[cfg(test)]
mod base_screening_tests {
    use alloy_consensus::{Signed, TxEip1559, TxEip7702};
    use alloy_eips::eip2718::Encodable2718;
    use alloy_eips::eip2930::{AccessList, AccessListItem};
    use alloy_eips::eip7702::{Authorization, SignedAuthorization};
    use alloy_primitives::{Sealable, Signature, TxKind};
    use base_common_consensus::TxDeposit;
    use hpm_exex_core::TxExecutionStatus;
    use hpm_exex_indexer::SnapshotPublisherConfig;
    use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};
    use tempfile::TempDir;

    use super::*;

    fn raw_tx_from_envelope(
        tx_index: u32,
        sender: Address,
        to: Option<Address>,
        envelope: &BaseTxEnvelope,
    ) -> RawCommittedTx {
        let mut raw = Vec::new();
        envelope.encode_2718(&mut raw);
        let tx_hash = alloy_primitives::keccak256(&raw);
        RawCommittedTx {
            tx_index,
            tx_hash,
            sender,
            to,
            raw_eip2718: Bytes::from(raw),
            status_code: TxExecutionStatus::Succeeded,
            gas_used: 25_000,
        }
    }

    fn make_deposit_raw(tx_index: u32, sender: Address, to: Address) -> RawCommittedTx {
        let mut src = [0u8; 32];
        if let Some(head) = src.get_mut(..4) {
            head.copy_from_slice(&tx_index.to_be_bytes());
        }
        let dep = TxDeposit {
            source_hash: B256::from(src),
            from: sender,
            to: TxKind::Call(to),
            mint: 0,
            value: U256::ZERO,
            gas_limit: 40_000,
            is_system_transaction: false,
            input: Bytes::new(),
        };
        let env = BaseTxEnvelope::Deposit(dep.seal_slow());
        raw_tx_from_envelope(tx_index, sender, Some(to), &env)
    }

    fn build_test_driver(
        dir: &TempDir,
        anchor: BlockRef,
        positions: Vec<BaseMonitoredPosition>,
        onnx_mode: OnnxAssistMode,
        snap: OfflineWitnessSnapshot,
    ) -> Result<BaseSentinelExExDriver, BaseExExError> {
        let mut cfg = HpmBaseHostConfig::new(dir.path());
        cfg.monitored_positions = positions;
        cfg.policy.onnx_assist.mode = onnx_mode;
        let state_store = open_sentinel_state_store(&cfg)?;
        let bus = SharedBaseExExBus::new();
        let publisher = Arc::new(SnapshotPublisher::new(SnapshotPublisherConfig::new(
            dir.path().join("snapshots"),
        ))?);
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let reader = CanonicalStateReader::InMemoryFixture(db);
        BaseSentinelExExDriver::finish_open(
            &cfg,
            state_store,
            anchor,
            1_000_000,
            B256::repeat_byte(0x22),
            0,
            reader,
            None,
            bus,
            publisher,
        )
    }

    fn make_monitored_pos(idx: u8) -> BaseMonitoredPosition {
        let pool = Address::repeat_byte(idx.saturating_add(0x40));
        let token = Address::repeat_byte(idx.saturating_add(0x60));
        BaseMonitoredPosition {
            position_key: B256::repeat_byte(idx.saturating_add(0x80)),
            holder: Address::repeat_byte(idx.saturating_add(0xa0)),
            watched_addresses: vec![pool, token],
            probes: Vec::new(),
            native_price: NativePriceQuote {
                native_price_base_num: U256::from(3_000_000_000u64),
                native_price_base_den: U256::from(1_000_000_000_000_000_000u128),
            },
            forgone_yield_base: U256::ZERO,
            reentry_gas_limit: 200_000,
            base_p_material_bps: 10_000,
            bid_tiers: default_base_bid_tiers(),
            guard_v2_address: None,
            estimated_position_value_base: U256::from(100_000_000_000u64),
        }
    }

    fn hash_actions_deterministic(actions: &[BaseSentinelSignalAction]) -> B256 {
        let mut cw = CanonicalWriter::new("w13.base_cand.parity");
        cw.write_u64(u64::try_from(actions.len()).unwrap_or(0));
        for action in actions {
            match action {
                BaseSentinelSignalAction::CandidateEvaluated {
                    position_key,
                    tx_hash,
                    outcome,
                } => {
                    cw.write_u8(1);
                    cw.write_b256(*position_key);
                    cw.write_b256(*tx_hash);
                    match outcome.as_ref() {
                        CandidateEvalOutcome::NoTriggerFired {
                            sim_result,
                            warnings,
                        } => {
                            cw.write_u8(10);
                            cw.write_b256(sim_result.tx_hash);
                            cw.write_u64(sim_result.outcome.gas_used);
                            cw.write_str(&format!(
                                "{:?}|{:?}|{}|{}|{}|{:?}",
                                sim_result.outcome.status,
                                sim_result.fired_triggers,
                                sim_result.v_pre_base,
                                sim_result.v_post_unprotected_base,
                                sim_result.delta_loss_base,
                                warnings,
                            ));
                        }
                        CandidateEvalOutcome::SuspendedForReorgResync => {
                            cw.write_u8(11);
                        }
                        other => {
                            cw.write_u8(12);
                            cw.write_str(&format!("{other:?}"));
                        }
                    }
                }
                other => {
                    cw.write_u8(2);
                    cw.write_str(&format!("{other:?}"));
                }
            }
        }
        cw.finalize()
    }

    #[test]
    fn decode_committed_base_tx_handles_access_list_eip7702_deposit_and_fallback() {
        let al_addr = Address::repeat_byte(0x55);
        let al_slot = B256::repeat_byte(0x99);
        let eip1559 = BaseTxEnvelope::Eip1559(Signed::new_unhashed(
            TxEip1559 {
                chain_id: BASE_CHAIN.chain_id().0,
                nonce: 0,
                gas_limit: 120_000,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 100_000_000,
                to: TxKind::Call(Address::repeat_byte(0x11)),
                value: U256::ZERO,
                access_list: AccessList(vec![AccessListItem {
                    address: al_addr,
                    storage_keys: vec![al_slot],
                }]),
                input: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
            },
            Signature::test_signature(),
        ));
        let raw_1559 = raw_tx_from_envelope(
            0,
            Address::repeat_byte(0x01),
            Some(Address::repeat_byte(0x11)),
            &eip1559,
        );
        let dec_1559 = decode_committed_base_tx(&raw_1559);
        assert_eq!(dec_1559.gas_limit, 120_000);
        assert_eq!(dec_1559.input.as_ref(), &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(dec_1559.access_list_addresses.as_slice(), &[al_addr]);
        assert_eq!(dec_1559.access_list_slots.as_slice(), &[(al_addr, al_slot)]);
        assert!(!dec_1559.is_eip7702_delegated);

        let auth = SignedAuthorization::new_unchecked(
            Authorization {
                chain_id: U256::from(BASE_CHAIN.chain_id().0),
                address: Address::repeat_byte(0x77),
                nonce: 0,
            },
            0,
            U256::from(1u64),
            U256::from(2u64),
        );
        let eip7702 = BaseTxEnvelope::Eip7702(Signed::new_unhashed(
            TxEip7702 {
                chain_id: BASE_CHAIN.chain_id().0,
                nonce: 0,
                gas_limit: 200_000,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 100_000_000,
                to: Address::repeat_byte(0x22),
                value: U256::ZERO,
                access_list: AccessList::default(),
                authorization_list: vec![auth],
                input: Bytes::new(),
            },
            Signature::test_signature(),
        ));
        let raw_7702 = raw_tx_from_envelope(
            1,
            Address::repeat_byte(0x02),
            Some(Address::repeat_byte(0x22)),
            &eip7702,
        );
        let dec_7702 = decode_committed_base_tx(&raw_7702);
        assert!(dec_7702.is_eip7702_delegated);
        assert_eq!(dec_7702.gas_limit, 200_000);

        // Undecodable RLP falls back to `gas_used.max(21_000)`.
        let bad = RawCommittedTx {
            tx_index: 2,
            tx_hash: B256::repeat_byte(0xcc),
            sender: Address::repeat_byte(0x03),
            to: Some(Address::repeat_byte(0x33)),
            raw_eip2718: Bytes::from_static(&[0x02, 0xff]),
            status_code: TxExecutionStatus::Succeeded,
            gas_used: 10_000,
        };
        let dec_bad = decode_committed_base_tx(&bad);
        assert_eq!(dec_bad.gas_limit, 21_000);
        assert!(dec_bad.access_list_addresses.is_empty());
        assert!(!dec_bad.is_eip7702_delegated);
    }

    #[tokio::test]
    async fn canonical_block_candidate_eval_preserves_matched_positions_and_blake3_parity()
    -> Result<(), BaseExExError> {
        let dir = TempDir::new()
            .map_err(|err| BaseExExError::Config(format!("tempdir failed: {err}")))?;
        let anchor_ts = BASE_DENIM_TIMESTAMP.saturating_add(10);
        let anchor = BlockRef {
            chain: BASE_CHAIN,
            number: 50_000_000,
            hash: B256::repeat_byte(0x10),
            parent_hash: B256::repeat_byte(0x09),
            state_root: B256::repeat_byte(0x11),
            timestamp: anchor_ts,
        };
        let positions: Vec<BaseMonitoredPosition> = (0..8_u8).map(make_monitored_pos).collect();
        let watched_pool_2 = Address::repeat_byte(0x42);
        let benign_target = Address::repeat_byte(0xee);
        let sender = Address::repeat_byte(0x05);

        let mut snap = OfflineWitnessSnapshot::new();
        snap.insert_eoa(sender, U256::from(100_000_000_000_000_000_000u128), 0);
        let mut driver =
            build_test_driver(&dir, anchor, positions, OnnxAssistMode::Disabled, snap)?;

        let mut txs = Vec::with_capacity(41);
        for i in 0..40_u32 {
            let target = if i == 17 {
                watched_pool_2
            } else {
                benign_target
            };
            txs.push(make_deposit_raw(i, sender, target));
        }
        // High-gas contract creation must be skipped when ONNX is Disabled.
        let create_env = BaseTxEnvelope::Eip1559(Signed::new_unhashed(
            TxEip1559 {
                chain_id: BASE_CHAIN.chain_id().0,
                nonce: 0,
                gas_limit: 250_000,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 100_000_000,
                to: TxKind::Create,
                value: U256::ZERO,
                access_list: AccessList::default(),
                input: Bytes::new(),
            },
            Signature::test_signature(),
        ));
        txs.push(raw_tx_from_envelope(40, sender, None, &create_env));

        let frame = CanonicalBlockFrame {
            header: BlockRef {
                chain: BASE_CHAIN,
                number: anchor.number.saturating_add(1),
                hash: B256::repeat_byte(0x20),
                parent_hash: anchor.hash,
                state_root: B256::repeat_byte(0x21),
                timestamp: anchor_ts.saturating_add(1),
            },
            timestamp_ms: Some(anchor_ts.saturating_add(1).saturating_mul(1_000)),
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: Some(0),
            prevrandao: B256::repeat_byte(0x22),
            transactions: txs,
        };

        let actions = driver
            .evaluate_canonical_block_candidates(&frame, anchor_ts.saturating_add(1))
            .await;
        assert_eq!(actions.len(), 1);
        assert!(matches!(
            actions.first(),
            Some(BaseSentinelSignalAction::CandidateEvaluated { position_key, .. })
                if *position_key == B256::repeat_byte(0x82)
        ));
        // Repeated evaluation against identical pre-state must be deterministically BLAKE3 equal.
        let actions_repeat = driver
            .evaluate_canonical_block_candidates(&frame, anchor_ts.saturating_add(1))
            .await;
        assert_eq!(
            hash_actions_deterministic(&actions),
            hash_actions_deterministic(&actions_repeat),
        );
        Ok(())
    }

    #[tokio::test]
    async fn canonical_block_eval_respects_reorg_suspension_for_probe_tier_a()
    -> Result<(), BaseExExError> {
        let dir = TempDir::new()
            .map_err(|err| BaseExExError::Config(format!("tempdir failed: {err}")))?;
        let anchor_ts = BASE_DENIM_TIMESTAMP.saturating_add(10);
        let anchor = BlockRef {
            chain: BASE_CHAIN,
            number: 50_000_000,
            hash: B256::repeat_byte(0x10),
            parent_hash: B256::repeat_byte(0x09),
            state_root: B256::repeat_byte(0x11),
            timestamp: anchor_ts,
        };
        let positions = vec![make_monitored_pos(0), make_monitored_pos(1)];
        let mut driver = build_test_driver(
            &dir,
            anchor,
            positions,
            OnnxAssistMode::Disabled,
            OfflineWitnessSnapshot::new(),
        )?;

        // Suspend engine for reorg resync; high-gas contract creation must NOT be skipped.
        let reverted_to = BlockRef {
            number: anchor.number.saturating_sub(1),
            hash: anchor.parent_hash,
            ..anchor
        };
        let revert_reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            OfflineWitnessSnapshot::new(),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let _ = driver
            .engine
            .on_chain_event(
                ChainFeedEvent::CanonicalReverted {
                    chain: BASE_CHAIN,
                    reverted_blocks: vec![anchor],
                    reverted_to,
                },
                Some(revert_reader),
                None,
                anchor_ts.saturating_add(1),
            )
            .await?;
        assert!(driver.engine.is_suspended_for_reorg_sync());

        let create_env = BaseTxEnvelope::Eip1559(Signed::new_unhashed(
            TxEip1559 {
                chain_id: BASE_CHAIN.chain_id().0,
                nonce: 0,
                gas_limit: 250_000,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 100_000_000,
                to: TxKind::Create,
                value: U256::ZERO,
                access_list: AccessList::default(),
                input: Bytes::new(),
            },
            Signature::test_signature(),
        ));
        let frame = CanonicalBlockFrame {
            header: BlockRef {
                chain: BASE_CHAIN,
                number: reverted_to.number.saturating_add(1),
                hash: B256::repeat_byte(0x30),
                parent_hash: reverted_to.hash,
                state_root: B256::repeat_byte(0x31),
                timestamp: anchor_ts.saturating_add(2),
            },
            timestamp_ms: Some(anchor_ts.saturating_add(2).saturating_mul(1_000)),
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: Some(0),
            prevrandao: B256::repeat_byte(0x22),
            transactions: vec![raw_tx_from_envelope(
                0,
                Address::repeat_byte(0x08),
                None,
                &create_env,
            )],
        };

        let actions = driver
            .evaluate_canonical_block_candidates(&frame, anchor_ts.saturating_add(2))
            .await;
        assert_eq!(actions.len(), 2);
        assert!(actions.iter().all(|a| matches!(
            a,
            BaseSentinelSignalAction::CandidateEvaluated { outcome, .. }
                if matches!(outcome.as_ref(), CandidateEvalOutcome::SuspendedForReorgResync)
        )));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all EIP-2718 and OP deposit transaction envelopes plus malformed edge cases"
    )]
    fn prescreen_raw_eip2718_matches_full_decode_across_all_tx_types_and_malformed_inputs() {
        use alloy_consensus::{Signed, TxEip1559, TxEip2930, TxEip7702, TxLegacy};
        use alloy_eips::eip2930::{AccessList, AccessListItem};
        use alloy_eips::eip7702::{Authorization, SignedAuthorization};
        use alloy_primitives::{Signature, TxKind};
        use base_common_consensus::TxDeposit;
        use hpm_exex_core::TxExecutionStatus;

        let watched_pool = Address::repeat_byte(0xAA);
        let watched_sender = Address::repeat_byte(0xBB);
        let unwatched_sender = Address::repeat_byte(0x11);
        let unwatched_to = Address::repeat_byte(0x22);

        let mut watchlist = WatchlistRegistry::new(BASE_CHAIN);
        watchlist.watch_pool(watched_pool);
        watchlist.watch_custody_account(watched_sender);

        let sig = Signature::test_signature();
        let big_calldata = Bytes::from(vec![0xab; 1024]);
        let al_watched = AccessList(vec![AccessListItem {
            address: watched_pool,
            storage_keys: vec![B256::repeat_byte(0x01)],
        }]);
        let al_unwatched = AccessList(vec![AccessListItem {
            address: Address::repeat_byte(0x33),
            storage_keys: vec![B256::repeat_byte(0x02)],
        }]);
        let signed_auth = SignedAuthorization::new_unchecked(
            Authorization {
                chain_id: U256::from(8453u64),
                address: unwatched_to,
                nonce: 0,
            },
            0,
            U256::from(1u64),
            U256::from(2u64),
        );

        let cases: Vec<RawCommittedTx> = vec![
            // Unwatched Legacy transfer & creation
            raw_tx_from_envelope(
                0,
                unwatched_sender,
                Some(unwatched_to),
                &BaseTxEnvelope::Legacy(Signed::new_unhashed(
                    TxLegacy {
                        gas_limit: 300_000,
                        to: TxKind::Call(unwatched_to),
                        input: Bytes::clone(&big_calldata),
                        ..Default::default()
                    },
                    sig,
                )),
            ),
            raw_tx_from_envelope(
                1,
                unwatched_sender,
                None,
                &BaseTxEnvelope::Legacy(Signed::new_unhashed(
                    TxLegacy {
                        gas_limit: 300_000,
                        to: TxKind::Create,
                        input: Bytes::clone(&big_calldata),
                        ..Default::default()
                    },
                    sig,
                )),
            ),
            // EIP-2930 empty vs watched vs unwatched access list
            raw_tx_from_envelope(
                2,
                unwatched_sender,
                Some(unwatched_to),
                &BaseTxEnvelope::Eip2930(Signed::new_unhashed(
                    TxEip2930 {
                        chain_id: 8453,
                        gas_limit: 200_000,
                        to: TxKind::Call(unwatched_to),
                        access_list: AccessList::default(),
                        input: Bytes::clone(&big_calldata),
                        ..Default::default()
                    },
                    sig,
                )),
            ),
            raw_tx_from_envelope(
                3,
                unwatched_sender,
                Some(unwatched_to),
                &BaseTxEnvelope::Eip2930(Signed::new_unhashed(
                    TxEip2930 {
                        chain_id: 8453,
                        gas_limit: 200_000,
                        to: TxKind::Call(unwatched_to),
                        access_list: al_watched.clone(),
                        ..Default::default()
                    },
                    sig,
                )),
            ),
            // EIP-1559 empty, watched to, watched sender, watched AL, unwatched AL, creation
            raw_tx_from_envelope(
                4,
                unwatched_sender,
                Some(unwatched_to),
                &BaseTxEnvelope::Eip1559(Signed::new_unhashed(
                    TxEip1559 {
                        chain_id: 8453,
                        gas_limit: 250_000,
                        to: TxKind::Call(unwatched_to),
                        input: Bytes::clone(&big_calldata),
                        ..Default::default()
                    },
                    sig,
                )),
            ),
            raw_tx_from_envelope(
                5,
                unwatched_sender,
                Some(watched_pool),
                &BaseTxEnvelope::Eip1559(Signed::new_unhashed(
                    TxEip1559 {
                        chain_id: 8453,
                        gas_limit: 250_000,
                        to: TxKind::Call(watched_pool),
                        ..Default::default()
                    },
                    sig,
                )),
            ),
            raw_tx_from_envelope(
                6,
                watched_sender,
                Some(unwatched_to),
                &BaseTxEnvelope::Eip1559(Signed::new_unhashed(
                    TxEip1559 {
                        chain_id: 8453,
                        gas_limit: 250_000,
                        to: TxKind::Call(unwatched_to),
                        ..Default::default()
                    },
                    sig,
                )),
            ),
            raw_tx_from_envelope(
                7,
                unwatched_sender,
                Some(unwatched_to),
                &BaseTxEnvelope::Eip1559(Signed::new_unhashed(
                    TxEip1559 {
                        chain_id: 8453,
                        gas_limit: 250_000,
                        to: TxKind::Call(unwatched_to),
                        access_list: al_watched,
                        ..Default::default()
                    },
                    sig,
                )),
            ),
            raw_tx_from_envelope(
                8,
                unwatched_sender,
                Some(unwatched_to),
                &BaseTxEnvelope::Eip1559(Signed::new_unhashed(
                    TxEip1559 {
                        chain_id: 8453,
                        gas_limit: 250_000,
                        to: TxKind::Call(unwatched_to),
                        access_list: al_unwatched,
                        ..Default::default()
                    },
                    sig,
                )),
            ),
            raw_tx_from_envelope(
                9,
                unwatched_sender,
                None,
                &BaseTxEnvelope::Eip1559(Signed::new_unhashed(
                    TxEip1559 {
                        chain_id: 8453,
                        gas_limit: 250_000,
                        to: TxKind::Create,
                        ..Default::default()
                    },
                    sig,
                )),
            ),
            // EIP-7702 with and without authorizations
            raw_tx_from_envelope(
                10,
                unwatched_sender,
                Some(unwatched_to),
                &BaseTxEnvelope::Eip7702(Signed::new_unhashed(
                    TxEip7702 {
                        chain_id: 8453,
                        gas_limit: 250_000,
                        to: unwatched_to,
                        authorization_list: vec![signed_auth],
                        ..Default::default()
                    },
                    sig,
                )),
            ),
            raw_tx_from_envelope(
                11,
                unwatched_sender,
                Some(unwatched_to),
                &BaseTxEnvelope::Eip7702(Signed::new_unhashed(
                    TxEip7702 {
                        chain_id: 8453,
                        gas_limit: 250_000,
                        to: unwatched_to,
                        authorization_list: Vec::new(),
                        ..Default::default()
                    },
                    sig,
                )),
            ),
            // OP Deposit 0x7e
            raw_tx_from_envelope(
                12,
                unwatched_sender,
                Some(unwatched_to),
                &BaseTxEnvelope::Deposit(alloy_primitives::Sealed::new_unchecked(
                    TxDeposit {
                        from: unwatched_sender,
                        to: TxKind::Call(unwatched_to),
                        gas_limit: 300_000,
                        ..Default::default()
                    },
                    B256::repeat_byte(0x7e),
                )),
            ),
            // Empty bytes & malformed truncated bytes
            RawCommittedTx {
                tx_index: 13,
                tx_hash: B256::repeat_byte(0x13),
                sender: unwatched_sender,
                to: Some(unwatched_to),
                raw_eip2718: Bytes::new(),
                status_code: TxExecutionStatus::Succeeded,
                gas_used: 21_000,
            },
            RawCommittedTx {
                tx_index: 14,
                tx_hash: B256::repeat_byte(0x14),
                sender: unwatched_sender,
                to: None,
                raw_eip2718: Bytes::new(),
                status_code: TxExecutionStatus::Succeeded,
                gas_used: 200_000,
            },
            RawCommittedTx {
                tx_index: 15,
                tx_hash: B256::repeat_byte(0x15),
                sender: unwatched_sender,
                to: Some(unwatched_to),
                raw_eip2718: Bytes::from_static(&[0x02, 0xf8, 0x05, 0x80]),
                status_code: TxExecutionStatus::Succeeded,
                gas_used: 21_000,
            },
        ];

        for probe_policy in [TierAProbePolicy::Skip, TierAProbePolicy::Include] {
            let skip_probe_tier_a = matches!(probe_policy, TierAProbePolicy::Skip);
            for tx in &cases {
                let fast_skip = prescreen_committed_base_tx_can_skip(tx, &watchlist, probe_policy);
                let parsed = decode_committed_base_tx(tx);
                let summary = CandidateTxSummary {
                    tx_hash: tx.tx_hash,
                    from: tx.sender,
                    to: tx.to,
                    input: parsed.input.as_ref(),
                    gas_limit: parsed.gas_limit,
                    access_list_addresses: &parsed.access_list_addresses,
                    access_list_slots: &parsed.access_list_slots,
                    target_code_len: 0,
                    target_age_blocks: u64::MAX,
                    is_eip7702_delegated: parsed.is_eip7702_delegated,
                };
                let decision = watchlist.filter_tx(&summary);
                let ref_skip = matches!(decision, PrefilterDecision::Skip)
                    || (skip_probe_tier_a
                        && matches!(decision, PrefilterDecision::ProbeOnnxTierA { .. }));
                if fast_skip {
                    assert!(
                        ref_skip,
                        "fast prescreen skipped tx_index={} (probe_policy={probe_policy:?}) but reference decision was {decision:?}",
                        tx.tx_index
                    );
                }
            }
        }
        // Confirm common unwatched EIP-1559, Legacy, and Deposit txs actually took the fast skip path.
        for idx in [0usize, 2, 4, 11, 12, 13] {
            assert!(
                prescreen_committed_base_tx_can_skip(
                    cases.get(idx).expect("case"),
                    &watchlist,
                    TierAProbePolicy::Skip
                ),
                "expected fast skip for case {idx}"
            );
        }
    }

    #[test]
    fn bounded_retention_caps_signal_actions_and_tier0_alerts() {
        let mut actions: Vec<u64> = Vec::new();
        for i in 0u64..10_000 {
            push_bounded(&mut actions, i, MAX_RETAINED_SIGNAL_ACTIONS);
        }
        assert_eq!(actions.len(), MAX_RETAINED_SIGNAL_ACTIONS);
        assert_eq!(
            actions.first().copied(),
            Some(
                10_000u64.saturating_sub(u64::try_from(MAX_RETAINED_SIGNAL_ACTIONS).expect("u64"))
            )
        );
        assert_eq!(actions.last().copied(), Some(9_999));

        let mut alerts: Vec<u64> = Vec::new();
        for batch in 0u64..200 {
            let base = batch.saturating_mul(20);
            extend_bounded(
                &mut alerts,
                base..base.saturating_add(20),
                MAX_RETAINED_TIER0_ALERTS,
            );
        }
        assert_eq!(alerts.len(), MAX_RETAINED_TIER0_ALERTS);
        assert_eq!(
            alerts.first().copied(),
            Some(4_000u64.saturating_sub(u64::try_from(MAX_RETAINED_TIER0_ALERTS).expect("u64")))
        );
        assert_eq!(alerts.last().copied(), Some(3_999));
    }

    #[test]
    fn position_address_index_matches_linear_scan() {
        let mk_addr = |n: u32| -> Address {
            let mut b = [0u8; 20];
            if let Some(tail) = b.get_mut(16..20) {
                tail.copy_from_slice(&n.to_be_bytes());
            }
            Address::from(b)
        };

        let mut positions = Vec::with_capacity(64);
        for i in 0u32..64 {
            let mut pos = make_monitored_pos(u8::try_from(i).unwrap_or(0));
            pos.position_key = B256::from(U256::from(i));
            pos.watched_addresses = vec![mk_addr(100u32.saturating_add(i % 16))];
            pos.probes = vec![
                PositionStateProbe::PoolTokenBalance {
                    pool: mk_addr(200u32.saturating_add(i % 8)),
                    token: mk_addr(300u32.saturating_add(i % 4)),
                    fallback_storage_slot: None,
                    position_share_bps: 10_000,
                    unit_price_base_num: U256::from(1u64),
                    unit_price_base_den: U256::from(1u64),
                },
                PositionStateProbe::OracleFeed {
                    oracle: mk_addr(400u32.saturating_add(i % 12)),
                    price_call_data: Bytes::new(),
                    price_word_offset: 0,
                    updated_at_word_offset: Some(1),
                    feed_decimals: 8,
                    sequencer_uptime_feed: Some(mk_addr(500u32.saturating_add(i % 5))),
                },
            ];
            positions.push(pos);
        }
        let idx = build_position_address_index(&positions);

        let ref_match_addr = |pos: &BaseMonitoredPosition, addr: Address| -> bool {
            pos.watched_addresses.contains(&addr)
                || pos.probes.iter().any(|p| match p {
                    PositionStateProbe::PoolTokenBalance { pool, token, .. } => {
                        *pool == addr || *token == addr
                    }
                    PositionStateProbe::OracleFeed {
                        oracle,
                        sequencer_uptime_feed,
                        ..
                    } => *oracle == addr || *sequencer_uptime_feed == Some(addr),
                    _ => false,
                })
        };

        for (to_opt, al) in [
            (Some(mk_addr(103)), vec![]),
            (Some(mk_addr(202)), vec![mk_addr(301), mk_addr(504)]),
            (None, vec![mk_addr(405), mk_addr(103), mk_addr(202)]),
            (Some(mk_addr(999)), vec![mk_addr(998)]),
        ] {
            let got = lookup_position_indices_for_tx(&idx, to_opt, &al);
            let want: SmallVec<[usize; 4]> = positions
                .iter()
                .enumerate()
                .filter(|(_, pos)| {
                    to_opt.is_some_and(|a| ref_match_addr(pos, a))
                        || al.iter().copied().any(|a| ref_match_addr(pos, a))
                })
                .map(|(i, _)| i)
                .collect();
            assert_eq!(got, want, "tx index mismatch for to={to_opt:?} al={al:?}");
        }

        let subjects = [mk_addr(405), mk_addr(504)];
        let got_subj = lookup_position_indices_for_addrs(&idx, &subjects);
        let want_subj: SmallVec<[usize; 4]> = positions
            .iter()
            .enumerate()
            .filter(|(_, pos)| subjects.iter().copied().any(|a| ref_match_addr(pos, a)))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(got_subj, want_subj);
    }

    #[test]
    fn borrowed_envelope_fast_skip_matches_full_screen() {
        use alloy_consensus::{Signed, TxEip1559};
        use alloy_eips::eip2930::{AccessList, AccessListItem};
        use alloy_primitives::{Signature, TxKind};

        let watched_to = Address::repeat_byte(0x11);
        let watched_sender = Address::repeat_byte(0x22);
        let slot_addr = Address::repeat_byte(0x33);
        let watched_slot = B256::repeat_byte(0x55);
        let plain = Address::repeat_byte(0x44);
        let mut wl = WatchlistRegistry::new(BASE_CHAIN);
        wl.watch_protocol_or_proxy(watched_to);
        wl.watch_custody_account(watched_sender);
        wl.watch_storage_slot(slot_addr, watched_slot);

        let mk_env = |to: TxKind, gas: u64, al: AccessList| -> BaseTxEnvelope {
            BaseTxEnvelope::Eip1559(Signed::new_unhashed(
                TxEip1559 {
                    chain_id: 8453,
                    nonce: 1,
                    gas_limit: gas,
                    max_fee_per_gas: 1_000_000,
                    max_priority_fee_per_gas: 100_000,
                    to,
                    value: U256::ZERO,
                    access_list: al,
                    input: Bytes::from_static(&[0x01, 0x02, 0x03, 0x04]),
                },
                Signature::test_signature(),
            ))
        };

        let tx_cases = [
            (
                plain,
                Some(plain),
                mk_env(TxKind::Call(plain), 21_000, AccessList::default()),
            ),
            (
                plain,
                Some(plain),
                mk_env(TxKind::Call(plain), 300_000, AccessList::default()),
            ),
            (
                plain,
                None,
                mk_env(TxKind::Create, 300_000, AccessList::default()),
            ),
            (
                plain,
                Some(watched_to),
                mk_env(TxKind::Call(watched_to), 50_000, AccessList::default()),
            ),
            (
                watched_sender,
                Some(plain),
                mk_env(TxKind::Call(plain), 21_000, AccessList::default()),
            ),
            (
                plain,
                Some(plain),
                mk_env(
                    TxKind::Call(plain),
                    50_000,
                    AccessList(vec![AccessListItem {
                        address: slot_addr,
                        storage_keys: vec![watched_slot],
                    }]),
                ),
            ),
        ];

        for policy in [TierAProbePolicy::Skip, TierAProbePolicy::Include] {
            for (sender, to, env) in &tx_cases {
                let fast_skip = envelope_can_fast_skip(*sender, *to, env, &wl, policy);
                let ref_admitted =
                    screen_borrowed_base_envelope(*sender, *to, env, &wl, policy).is_some();
                if fast_skip {
                    assert!(!ref_admitted, "fast_skip must never skip admitted tx");
                }
            }
        }
    }
}
