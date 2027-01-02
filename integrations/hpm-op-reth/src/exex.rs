//! Optimism Mainnet dual `op-reth` Execution Extensions (`hpm-indexer` + `hpm-sentinel`) paired
//! with the 200 ms Flashblocks WebSocket stream (`SPEC-14`, `SPEC-15`, `ADR-030`).
//!
//! Architectural guarantees:
//! - Strictly bound to Optimism Mainnet (`Chain::Optimism`, `chain_id = 10`) before `ExEx`
//!   installation (`W2-09`).
//! - Wires real `reth_optimism_node::OpNode` (`OpPrimitives`) installing `"hpm-indexer"` and
//!   `"hpm-sentinel"` in-process via a race-free `SharedOpExExBus` (`W2-02`).
//! - Translates `ExExNotification<OpPrimitives>::{ChainCommitted, ChainReorged, ChainReverted}`
//!   into exact per-block [`CommittedBlockTransition`]s, pinning the parent-block (`parent_hash`)
//!   pre-state MDBX reader fail-closed for Channel-3 `evm2` replay (`W2-03`, `W2-05`).
//! - Supports cold-start pool bootstrapping via `--hpm.seed-snapshot <PATH>` and/or
//!   `--hpm.seed-pools-manifest <PATH>` live MDBX hydration before committing the initial
//!   checkpoint (`W2-05`).
//! - Streams Optimism 200 ms `FlashblocksPayloadV1` (`index 0..10`) with the exact announced
//!   `ExecutionPayloadBaseV1` environment carried across subblocks `0..=9` (`W2-06`), applying
//!   block-start system transitions via `derive_subblock_overlay_with_system_context`, driving
//!   Flashblock candidate transactions and fired indexer risk signals live through
//!   [`SentinelEngine::evaluate_candidate_tx`] (`W2-01`), and clearing Layer-1 state + restoring
//!   canonical Layer-0 timestamp on any discontinuity or derivation failure (`W2-07`).
//! - Authenticates the ONNX sidecar via `SO_PEERCRED` (`PeerUidAllowlist::same_effective_uid`)
//!   and pinned Tier-A/Tier-B SHA-256 digests (`W2-08`).
//! - Advances canonical `redb` undo WALs and `ExExEvent::FinishedHeight` STRICTLY on durable
//!   2-second canonical `ChainCommitted` / replacement `ChainReorged` barriers
//!   (`outcome.finished_block_to_emit`), NEVER on 200 ms `PreconfDelta` and NEVER on
//!   `ChainReverted`!

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_consensus::transaction::SignerRecoverable;
use alloy_consensus::{BlockHeader, Transaction, TxReceipt};
use alloy_eips::BlockNumHash;
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, keccak256};
use clap::Args;
use futures_util::TryStreamExt;
use hpm_domain::{BlockRef, Chain};
use hpm_exex_core::{
    AccountDiff, AccountTransitionKind, BundleDiffView, CanonicalBlockFrame, CanonicalStateReader,
    ChainFeedEvent, CommittedBlockTransition, CommittedReceiptLog, DEFAULT_STATE_CHANNEL_CAPACITY,
    DeployedCodeDiff, DiscoveredEntityKind, DiscoveryTrustTier, DualLaneItem, ExExCheckpoint,
    GuardianCustodyTier, IndexerIpcEvent, MAX_PRECONF_SUBBLOCK_COUNT, OverlayPin, ProtocolRiskKind,
    ProtocolRiskSignal, RawCommittedTx, SentinelWatchlistSync, SharedCodeCache, StateOverlayStack,
    StorageSlotDiff, TxExecutionStatus,
};
use hpm_exex_indexer::discovery::SAFETY_FLAGS_ALL_CLEAN;
use hpm_exex_indexer::{
    Ch3TxMeta, DEFAULT_EXEX_UNDO_DEPTH, DEFAULT_WATCHLIST_CHANNEL_CAPACITY, DiscoveredEntityRecord,
    DiscoveredPoolParams, ExExIndexerConfig, ExExIndexerEngine, ExExUndoWal, ExtractionWatchSets,
    InitialLiquidity, PoolSnapshotMutator, SlotDecoderRegistry, SnapshotPublisher,
    build_pool_addr_index, channel3_replay_prefix_end, diff_may_expand_watch_sets,
};
use hpm_exex_sentinel::{
    ActionLadderConfig, AdminMutationFlags, AntiGriefingConfig, AntiGriefingFlags, BidTierSpec,
    CandidateEvalContext, CandidateEvalOutcome, CandidateTxSummary, ChainEventOutcome,
    ChainFeeEnvironment, CounterfactualTxInput, ExitRecipientTarget, FrontrunPreservation,
    GuardianDispatchTransport, IndexerEventOutcome, NativePriceQuote, OnnxAssistConfig,
    OnnxAssistMode, OnnxClientConfig, OnnxInferenceBackend, OnnxRolloutStage, OnnxSidecarClient,
    PinnedOnnxModelManifest, PositionStateProbe, PrefilterDecision, ProtectEconomics,
    ProtectPolicySpec, ProtectScope, ProtectTriggers, ProxyOrAdminMutationRule, SentinelEngine,
    SentinelStateStore, WatchlistRegistry, load_pinned_model_manifest, parse_protect_policies_hcl,
};
use hpm_indexer::ReversibleAuxiliaryDelta;
use hpm_kernel::ConfirmationTier;
use hpm_pool_state::{
    AddressBytes, B256Bytes, PoolBitmaps, PoolGraphCsr, PoolKindTag, PoolSnapshot,
    PoolSnapshotHeader, ReversibleBlockDelta,
};
use hpm_rpc::RollupDaModel;
use hpm_sim::{
    BaseL1FeeConfig, BaseUpgradeId, BlockStartSystemContext, ChainSimulator, CoWStateDelta,
    DEFAULT_SIM_MEMORY_LIMIT_BYTES, DEFAULT_VIEW_CALLER, Evm2ReplaySession, LayeredOverlayDb,
    ReplayTxRequest, SimStateRead, SimulationBlockMode, derive_subblock_overlay_with_senders,
    derive_subblock_overlay_with_session,
};
use op_alloy_consensus::OpTxEnvelope;
use reth_execution_types::Chain as RethChain;
use reth_exex::{ExExContext, ExExEvent, ExExNotification, ExExNotificationsStream};
use reth_exex_types::ExExHead;
use reth_node_api::{FullNodeComponents, NodeTypes};
use reth_optimism_node::args::RollupArgs;
use reth_optimism_primitives::OpPrimitives;
use reth_provider::{HeaderProvider, StateProviderFactory};
use revm::database::states::reverts::AccountInfoRevert;
use revm::database::states::{AccountRevert, AccountStatus, BundleState, RevertToSlot};
use revm::state::AccountInfo;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use tokio::sync::{Mutex, mpsc, watch};
use tracing::{debug, info, warn};

use crate::flashblocks::{
    DEFAULT_OP_FLASHBLOCKS_WS_URL, ExecutionPayloadBaseV1, FlashblocksPayloadV1,
    FlashblocksSequenceValidator, FlashblocksValidationOutcome, FlashblocksWsConfig,
    run_flashblocks_ws_loop,
};
use crate::mdbx_bridge::{PersistentMdbxBridge, pin_canonical_mdbx_reader};

/// Canonical Reth `ExEx` registration identifier for `ExEx` #2 (Discovery & Indexer).
pub const INDEXER_EXEX_ID: &str = "hpm-indexer";

/// Canonical Reth `ExEx` registration identifier for `ExEx` #1 (Live Protection Sentinel).
pub const SENTINEL_EXEX_ID: &str = "hpm-sentinel";

/// Bounded channel capacity connecting the Flashblocks WS client task to `"hpm-sentinel"`.
pub const DEFAULT_FLASHBLOCKS_CHANNEL_CAPACITY: usize = 128;

/// Maximum committed transactions retained in memory by `"hpm-sentinel"` for correlating
/// incoming `lane_id = 0` [`ProtocolRiskSignal`] events (`W2-01`).
const RECENT_COMMITTED_TX_CACHE_CAPACITY: usize = 2_048;

/// Default Optimism Mainnet PGA bid tiers evaluated by `hpm-kernel::protection_math`.
const DEFAULT_OP_BID_TIERS: [BidTierSpec; 3] = [
    BidTierSpec {
        label: "op-p50",
        priority_fee_per_gas_wei: 1_000_000,
        p_incl_bps: 6_500,
    },
    BidTierSpec {
        label: "op-p75",
        priority_fee_per_gas_wei: 10_000_000,
        p_incl_bps: 8_500,
    },
    BidTierSpec {
        label: "op-p95",
        priority_fee_per_gas_wei: 50_000_000,
        p_incl_bps: 9_800,
    },
];

/// Validates that the configured `op-reth` chainspec matches Optimism Mainnet
/// (`Chain::Optimism`, chain ID `10`), failing closed on OP Sepolia or any other chain (`W2-09`).
///
/// # Errors
///
/// Returns an error if `chain_id != Chain::Optimism.chain_id().0` (`10`).
pub fn ensure_optimism_mainnet_chain_id(chain_id: u64) -> eyre::Result<()> {
    let expected = Chain::Optimism.chain_id().0;
    if chain_id != expected {
        eyre::bail!(
            "hpm-op-reth is strictly bound to Optimism Mainnet (chain_id={expected}), \
             refusing to install ExExes on chain_id={chain_id}"
        );
    }
    Ok(())
}

/// HPM-specific CLI arguments flattened alongside `op-reth`'s [`RollupArgs`].
#[derive(Clone, Debug, Args)]
pub struct OpHpmArgs {
    /// Directory storing durable `redb` undo WALs, Sentinel state, and crash-atomic `.rkyv`
    /// snapshots.
    #[arg(
        long = "hpm.data-dir",
        env = "HPM_OP_RETH_DATA_DIR",
        default_value = "./hpm-op-reth-data"
    )]
    pub data_dir: PathBuf,

    /// Optional HCL schema 2.1 `policy "protect"` file path. When omitted, the sentinel runs in
    /// safe zero-custody `Tier0UnsignedWebhook` observation mode.
    #[arg(long = "hpm.policy-file", env = "HPM_PROTECT_POLICY_FILE")]
    pub policy_file: Option<PathBuf>,

    /// Optimism 200 ms Flashblocks WebSocket URL (`ws://` or `wss://`).
    #[arg(
        long = "hpm.flashblocks-ws-url",
        env = "HPM_OP_FLASHBLOCKS_WS_URL",
        default_value = DEFAULT_OP_FLASHBLOCKS_WS_URL
    )]
    pub flashblocks_ws_url: String,

    /// Disable the Optimism 200 ms Flashblocks WebSocket client (run 2 s canonical-only mode).
    #[arg(long = "hpm.disable-flashblocks", default_value_t = false)]
    pub disable_flashblocks: bool,

    /// Optional Unix domain socket path for the isolated `hpm-onnx-sidecar` (`HPMX`).
    #[arg(long = "hpm.onnx-socket", env = "HPM_ONNX_SIDECAR_SOCKET")]
    pub onnx_socket: Option<PathBuf>,

    /// Optional ONNX model manifest TOML path (`models/manifest.toml`) pinning Tier-A/Tier-B
    /// SHA-256 digests and rollout stage (`W2-08`).
    #[arg(long = "hpm.models-manifest", env = "HPM_ONNX_MODELS_MANIFEST")]
    pub models_manifest: Option<PathBuf>,

    /// Optional pre-built crash-atomic `PoolSnapshot` v8 `.rkyv` file used to bootstrap an
    /// already-synced node on a fresh data directory before committing the initial checkpoint
    /// (`W2-05`).
    #[arg(long = "hpm.seed-snapshot", env = "HPM_OP_SEED_SNAPSHOT")]
    pub seed_snapshot: Option<PathBuf>,

    /// Optional JSON pool bootstrap manifest hydrated directly from local `op-reth` MDBX state
    /// at head on a fresh data directory before committing the initial checkpoint (`W2-05`).
    #[arg(long = "hpm.seed-pools-manifest", env = "HPM_OP_SEED_POOLS_MANIFEST")]
    pub seed_pools_manifest: Option<PathBuf>,

    /// Rolling reversible undo window in blocks for `ExEx` #2 (`DEFAULT_EXEX_UNDO_DEPTH = 256`).
    #[arg(
        long = "hpm.max-undo-depth",
        env = "HPM_EXEX_MAX_UNDO_DEPTH",
        default_value_t = DEFAULT_EXEX_UNDO_DEPTH
    )]
    pub max_undo_depth: u64,

    /// Disable selective Channel-3 `evm2` deep-call replay inside `ExEx` #2 (enabled by default).
    #[arg(long = "hpm.disable-ch3-replay", default_value_t = false)]
    pub disable_ch3_replay: bool,
}

impl Default for OpHpmArgs {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./hpm-op-reth-data"),
            policy_file: None,
            flashblocks_ws_url: DEFAULT_OP_FLASHBLOCKS_WS_URL.to_owned(),
            disable_flashblocks: false,
            onnx_socket: None,
            models_manifest: None,
            seed_snapshot: None,
            seed_pools_manifest: None,
            max_undo_depth: DEFAULT_EXEX_UNDO_DEPTH,
            disable_ch3_replay: false,
        }
    }
}

/// Composite CLI extension args passed to `reth_optimism_cli::Cli<OpHostExtArgs>`.
#[derive(Debug, Args)]
pub struct OpHostExtArgs {
    /// Upstream `op-reth` rollup node arguments.
    #[command(flatten)]
    pub rollup: RollupArgs,

    /// HPM dual-ExEx & Flashblocks arguments.
    #[command(flatten)]
    pub hpm: OpHpmArgs,
}

/// Monitored Optimism position profile evaluated live by [`SentinelEngine::evaluate_candidate_tx`]
/// whenever Flashblock subblock transactions or indexer risk signals arrive (`W2-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpMonitoredPosition {
    /// Deterministic 32-byte position identifier matching cached [`hpm_exex_sentinel::HotExitPlan`]s.
    pub position_key: B256,
    /// Position holder custody address (`recipient == holder`).
    pub holder: Address,
    /// Position state probes evaluated pre- and post-tx inside Stage-2 `evm2`.
    pub probes: Vec<PositionStateProbe>,
    /// Conservative forgone yield over `forgone_yield_horizon_secs` in `base_currency`.
    pub forgone_yield_base: U256,
    /// Estimated future re-entry gas limit.
    pub reentry_gas_limit: u64,
}

/// Live Optimism Sentinel evaluation parameters driving [`SentinelEngine::evaluate_candidate_tx`]
/// across Flashblock subblocks and fired indexer risk signals (`W2-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpSentinelEvalConfig {
    /// Monitored positions evaluated on every candidate Flashblock transaction or risk signal.
    pub monitored_positions: Vec<OpMonitoredPosition>,
    /// Exact rational ETH-to-`base_currency` quote used by `hpm-kernel::protection_math`.
    pub native_price: NativePriceQuote,
    /// Deterministic baseline threat materialization probability (`0..=10_000`).
    pub base_p_material_bps: u16,
    /// Competitive OP Flashblocks PGA bid tiers evaluated for minimum all-in cost.
    pub bid_tiers: Vec<BidTierSpec>,
    /// Optional custom `HpmPostConditionGuardV2` contract address.
    pub guard_v2_address: Option<Address>,
    /// Caller address used for post-state structured probe evaluations when a raw pre-state tx is
    /// unavailable (defaults to [`DEFAULT_VIEW_CALLER`]).
    pub probe_caller: Address,
}

impl Default for OpSentinelEvalConfig {
    fn default() -> Self {
        Self {
            monitored_positions: Vec::new(),
            native_price: NativePriceQuote::per_eth(U256::from(3_000_000_000u64)),
            base_p_material_bps: 10_000,
            bid_tiers: DEFAULT_OP_BID_TIERS.to_vec(),
            guard_v2_address: None,
            probe_caller: DEFAULT_VIEW_CALLER,
        }
    }
}

/// Concrete runtime configuration shared by the Optimism `"hpm-indexer"` and `"hpm-sentinel"`
/// `ExEx` tasks.
#[derive(Clone, Debug)]
pub struct OpExExConfig {
    /// Root data directory holding `redb` checkpoints, undo WALs, and `.rkyv` snapshots.
    pub data_dir: PathBuf,
    /// Active declarative `policy "protect"` specification for `hpm-sentinel`.
    pub protect_policy: ProtectPolicySpec,
    /// Optional Optimism 200 ms Flashblocks WebSocket configuration (`None` disables Layer 1).
    pub flashblocks: Option<FlashblocksWsConfig>,
    /// Optional ONNX sidecar Unix domain socket path (`Disabled` when `None`).
    pub onnx_socket: Option<PathBuf>,
    /// Optional ONNX model manifest TOML path (`models/manifest.toml`) pinning SHA-256 digests.
    pub models_manifest: Option<PathBuf>,
    /// Optional cold-start seed `PoolSnapshot` v8 `.rkyv` file path (`W2-05`).
    pub seed_snapshot: Option<PathBuf>,
    /// Optional cold-start JSON pool manifest hydrated from local MDBX state at head (`W2-05`).
    pub seed_pools_manifest: Option<PathBuf>,
    /// Rolling reversible undo WAL window in blocks.
    pub max_undo_depth: u64,
    /// Whether Channel-3 selective `evm2` replay is enabled in `ExEx` #2.
    pub enable_channel3_replay: bool,
    /// Optional initial watched contract/pool/oracle/proxy addresses registered in Sentinel.
    pub initial_watchlist_addresses: Vec<Address>,
    /// Live Sentinel candidate evaluation configuration (`W2-01`).
    pub sentinel_eval: OpSentinelEvalConfig,
}

impl OpExExConfig {
    /// Constructs a production configuration from parsed [`OpHpmArgs`].
    ///
    /// # Errors
    ///
    /// Returns an error if `--hpm.policy-file` fails to parse, `--hpm.flashblocks-ws-url` is
    /// not a valid `ws://` / `wss://` URL, or `--hpm.models-manifest` cannot be validated.
    pub fn from_args(args: &OpHpmArgs) -> eyre::Result<Self> {
        let protect_policy = match &args.policy_file {
            Some(path) => load_protect_policy_file(path)?,
            None => default_optimism_protect_policy(),
        };
        let flashblocks = if args.disable_flashblocks {
            None
        } else {
            Some(FlashblocksWsConfig::parse(&args.flashblocks_ws_url)?)
        };
        if let Some(manifest_path) = &args.models_manifest {
            let _ = load_pinned_model_manifest(manifest_path)?;
        }
        Ok(Self {
            data_dir: args.data_dir.clone(),
            protect_policy,
            flashblocks,
            onnx_socket: args.onnx_socket.clone(),
            models_manifest: args.models_manifest.clone(),
            seed_snapshot: args.seed_snapshot.clone(),
            seed_pools_manifest: args.seed_pools_manifest.clone(),
            max_undo_depth: args.max_undo_depth,
            enable_channel3_replay: !args.disable_ch3_replay,
            initial_watchlist_addresses: Vec::new(),
            sentinel_eval: OpSentinelEvalConfig::default(),
        })
    }

    /// Creates a self-contained configuration rooted at `data_dir` with Flashblocks optional.
    #[must_use]
    pub fn new(data_dir: impl Into<PathBuf>, flashblocks: Option<FlashblocksWsConfig>) -> Self {
        Self {
            data_dir: data_dir.into(),
            protect_policy: default_optimism_protect_policy(),
            flashblocks,
            onnx_socket: None,
            models_manifest: None,
            seed_snapshot: None,
            seed_pools_manifest: None,
            max_undo_depth: DEFAULT_EXEX_UNDO_DEPTH,
            enable_channel3_replay: true,
            initial_watchlist_addresses: Vec::new(),
            sentinel_eval: OpSentinelEvalConfig::default(),
        }
    }

    /// Path to `sentinel_state.redb` (`Durability::Immediate` checkpoint + Layer-4 ledger).
    #[must_use]
    pub fn sentinel_db_path(&self) -> PathBuf {
        self.data_dir.join(format!(
            "sentinel-state-{}.redb",
            Chain::Optimism.chain_id().0
        ))
    }
}

/// Builds a validated [`OnnxClientConfig`] with `SO_PEERCRED` peer UID verification
/// (`PeerUidAllowlist::same_effective_uid`) and pinned Tier-A/Tier-B SHA-256 model digests
/// (`W2-08`).
///
/// When `models_manifest` is `Some`, loads and validates the manifest via
/// [`OnnxClientConfig::from_manifest_file`]; otherwise starts from
/// [`OnnxClientConfig::with_default_socket`] (carrying `PINNED_TIER_A_MODEL_SHA256` and
/// `PINNED_TIER_B_MODEL_SHA256`) and binds `socket_path`.
///
/// # Errors
///
/// Returns an error if effective UID resolution fails, `models_manifest` is missing/malformed,
/// or either pinned model digest fails validation.
pub fn build_op_onnx_client_config(
    socket_path: &Path,
    models_manifest: Option<&Path>,
) -> eyre::Result<(OnnxClientConfig, OnnxRolloutStage)> {
    if let Some(manifest_path) = models_manifest {
        let (cfg, manifest) =
            OnnxClientConfig::from_manifest_file(socket_path.to_path_buf(), manifest_path)?;
        return Ok((cfg, manifest.effective_rollout_stage()));
    }

    let mut cfg = OnnxClientConfig::with_default_socket()?;
    cfg.socket_path = socket_path.to_path_buf();
    cfg.validate()?;
    let stage = PinnedOnnxModelManifest::canonical_default().effective_rollout_stage();
    Ok((cfg, stage))
}

/// Constructs the authenticated [`OnnxInferenceBackend`] and manifest rollout stage for
/// `"hpm-sentinel"` (`W2-08`).
///
/// # Errors
///
/// Returns an error if `config.onnx_socket` is set and ONNX peer authentication or model digest
/// validation fails.
pub fn build_op_onnx_backend(
    config: &OpExExConfig,
) -> eyre::Result<(OnnxInferenceBackend, OnnxRolloutStage)> {
    match &config.onnx_socket {
        Some(socket_path) => {
            let (cfg, stage) =
                build_op_onnx_client_config(socket_path, config.models_manifest.as_deref())?;
            Ok((
                OnnxInferenceBackend::UdsSidecar(Box::new(OnnxSidecarClient::new(cfg))),
                stage,
            ))
        }
        None => Ok((OnnxInferenceBackend::Disabled, OnnxRolloutStage::Shadow)),
    }
}

/// In-process lock-free coordination bus pairing `"hpm-indexer"` and `"hpm-sentinel"` inside the
/// same `op-reth` process (`SPEC-14 §2.4`, `SPEC-15 §5.3`, `ADR-030`).
///
/// Retains an internal live `watch::Receiver` and publishes via `watch::Sender::send_replace` so
/// `"hpm-sentinel"` ALWAYS observes `"hpm-indexer"`'s [`SnapshotPublisher`] even when the indexer
/// publishes before Sentinel subscribes (`W2-02`).
#[derive(Clone, Debug)]
pub struct SharedOpExExBus {
    publisher_tx: Arc<watch::Sender<Option<Arc<SnapshotPublisher>>>>,
    _publisher_rx: watch::Receiver<Option<Arc<SnapshotPublisher>>>,
    watchlist_tx: mpsc::Sender<SentinelWatchlistSync>,
    watchlist_rx: Arc<Mutex<Option<mpsc::Receiver<SentinelWatchlistSync>>>>,
    code_cache: SharedCodeCache,
}

impl Default for SharedOpExExBus {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedOpExExBus {
    /// Creates a new in-process `ExEx` coordination bus with a live retained `watch` receiver.
    #[must_use]
    pub fn new() -> Self {
        let (publisher_tx, publisher_rx) = watch::channel(None);
        let (watchlist_tx, watchlist_rx) = mpsc::channel(DEFAULT_WATCHLIST_CHANNEL_CAPACITY);
        Self {
            publisher_tx: Arc::new(publisher_tx),
            _publisher_rx: publisher_rx,
            watchlist_tx,
            watchlist_rx: Arc::new(Mutex::new(Some(watchlist_rx))),
            code_cache: SharedCodeCache::default(),
        }
    }

    /// Returns a shared handle to the cross-block immutable bytecode cache shared across
    /// co-hosted `"hpm-indexer"` and `"hpm-sentinel"` persistent MDBX bridges.
    #[must_use]
    pub fn code_cache(&self) -> SharedCodeCache {
        self.code_cache.share()
    }

    /// Publishes `"hpm-indexer"`'s live [`SnapshotPublisher`] handle to co-hosted consumers
    /// race-freely via `send_replace` (`W2-02`).
    pub fn publish_indexer(&self, publisher: Arc<SnapshotPublisher>) {
        let _ = self.publisher_tx.send_replace(Some(publisher));
    }

    /// Returns a `watch` receiver observing when `"hpm-indexer"` publishes its
    /// [`SnapshotPublisher`].
    #[must_use]
    pub fn subscribe_publisher(&self) -> watch::Receiver<Option<Arc<SnapshotPublisher>>> {
        self.publisher_tx.subscribe()
    }

    /// Returns a sender for pushing [`SentinelWatchlistSync`] updates to `"hpm-indexer"`.
    #[must_use]
    pub fn watchlist_sender(&self) -> mpsc::Sender<SentinelWatchlistSync> {
        self.watchlist_tx.clone()
    }

    /// Claims the single-consumer receiver for incoming [`SentinelWatchlistSync`] frames inside
    /// `"hpm-indexer"`.
    pub async fn take_watchlist_receiver(&self) -> Option<mpsc::Receiver<SentinelWatchlistSync>> {
        let mut guard = self.watchlist_rx.lock().await;
        guard.take()
    }
}

/// Single existing Optimism AMM pool entry for cold-start MDBX hydration (`W2-05`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpPoolSeedEntry {
    /// On-chain pool contract address.
    pub address: Address,
    /// Pool family (`"uni_v2"`, `"aero_v2"`, `"uni_v3"`, `"aero_cl"`).
    pub kind: String,
    /// Ordered underlying ERC-20 token addresses `[token0, token1]`.
    pub tokens: Vec<Address>,
    /// Optional factory address (used for Solidly/Velodrome `getFee(pool, stable)` queries).
    #[serde(default)]
    pub factory: Option<Address>,
    /// Optional pre-known fee in PPM (hydrated live from MDBX when omitted).
    #[serde(default)]
    pub fee_ppm: Option<u32>,
    /// Optional pre-known CLMM tick spacing (hydrated live from MDBX when omitted).
    #[serde(default)]
    pub tick_spacing: Option<i32>,
    /// Optional Solidly v2 stable flag (hydrated live from MDBX when omitted).
    #[serde(default)]
    pub is_stable: Option<bool>,
}

/// JSON manifest listing pre-existing Optimism Mainnet pools to hydrate directly from live
/// `op-reth` MDBX state at head before committing the initial checkpoint (`W2-05`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpPoolSeedManifest {
    /// Pre-existing Optimism pools to hydrate from local MDBX state.
    pub pools: Vec<OpPoolSeedEntry>,
}

/// Loads and validates a pre-built crash-atomic `PoolSnapshot` v8 `.rkyv` seed file against
/// `expected_head` (`W2-05`).
///
/// Fails closed if the snapshot belongs to another chain, violates `PoolSnapshot` v8 invariants,
/// lies ahead of `expected_head`, disagrees with `expected_head`'s hash/state root at equal
/// height, or references an ancestor hash whose header disagrees with `header_lookup`.
///
/// # Errors
///
/// Returns an error on file I/O, `rkyv` bytecheck/decode failure, invariant violation, chain
/// mismatch, or head/anchor divergence.
pub fn load_seed_pool_snapshot<F>(
    path: &Path,
    expected_head: BlockRef,
    header_lookup: F,
) -> eyre::Result<PoolSnapshot>
where
    F: FnOnce(B256) -> Option<u64>,
{
    let aligned = PoolSnapshot::read_aligned_file(path)?;
    let snapshot = PoolSnapshot::from_rkyv_bytes(aligned.as_slice())?;
    let expected_cid = Chain::Optimism.chain_id().0;
    if snapshot.header.chain_id != expected_cid {
        eyre::bail!(
            "seed snapshot {} targets chain_id={}, expected Optimism Mainnet ({expected_cid})",
            path.display(),
            snapshot.header.chain_id
        );
    }
    snapshot.validate_invariants()?;

    let seed_num = snapshot.header.block_number;
    let seed_hash = snapshot.header.block_hash.to_b256();
    let seed_root = snapshot.header.state_root.to_b256();

    if seed_num > expected_head.number {
        eyre::bail!(
            "seed snapshot {} block {seed_num} is ahead of op-reth head {}",
            path.display(),
            expected_head.number
        );
    }
    if seed_num == expected_head.number {
        if seed_hash != expected_head.hash {
            eyre::bail!(
                "seed snapshot {} hash {seed_hash} != op-reth head hash {} at block {seed_num}",
                path.display(),
                expected_head.hash
            );
        }
        if !expected_head.state_root.is_zero()
            && !seed_root.is_zero()
            && seed_root != expected_head.state_root
        {
            eyre::bail!(
                "seed snapshot {} state_root {seed_root} != op-reth head state_root {} at block {seed_num}",
                path.display(),
                expected_head.state_root
            );
        }
    } else if let Some(found_num) = header_lookup(seed_hash)
        && found_num != seed_num
    {
        eyre::bail!(
            "seed snapshot {} hash {seed_hash} resolves to block {found_num}, expected {seed_num}",
            path.display()
        );
    }

    Ok(snapshot)
}

fn parse_seed_pool_kind(kind: &str) -> eyre::Result<(PoolKindTag, u8, u8)> {
    match kind {
        "uni_v2" | "UniV2" => Ok((PoolKindTag::UniV2, 0, 0)),
        "aero_v2" | "AeroV2" | "solidly_v2" | "velodrome_v2" => Ok((PoolKindTag::AeroV2, 1, 1)),
        "uni_v3" | "UniV3" => Ok((PoolKindTag::UniV3, 2, 2)),
        "aero_cl" | "AeroCl" | "slipstream_cl" => Ok((PoolKindTag::AeroCl, 3, 4)),
        other => eyre::bail!("unsupported Optimism bootstrap pool kind `{other}`"),
    }
}

fn build_hydrated_seed_records<B: SimStateRead>(
    snapshot: &PoolSnapshot,
    head_ref: BlockRef,
    manifest: &OpPoolSeedManifest,
    state_reader: &B,
    session: &mut Evm2ReplaySession<'_, B>,
) -> eyre::Result<Vec<(DiscoveredEntityRecord, Address)>> {
    let mut records: Vec<(DiscoveredEntityRecord, Address)> =
        Vec::with_capacity(manifest.pools.len());
    // Cache resolved ERC-20 `decimals()` across pools so hub tokens (`WETH`, `USDC`, `OP`, etc.)
    // execute at most ONE `evm2` static view call across the entire manifest instead of `2 * N`.
    let mut token_decimals_cache: HashMap<Address, u8> = HashMap::new();
    for entry in &manifest.pools {
        let (_kind, kind_tag_u8, wire_abi_u8) = parse_seed_pool_kind(&entry.kind)?;
        let [tok0, tok1] = entry.tokens.as_slice() else {
            eyre::bail!(
                "seed pool {} must declare exactly 2 tokens, got {}",
                entry.address,
                entry.tokens.len()
            );
        };
        let codehash = state_reader
            .basic_account(entry.address)
            .ok()
            .flatten()
            .map_or(KECCAK256_EMPTY, |info| info.normalized_code_hash());
        let entity = DiscoveredEntityKind::AmmPool {
            address: AddressBytes::from(entry.address),
            singleton_pool_id: None,
            pool_kind_tag: kind_tag_u8,
            wire_abi: wire_abi_u8,
            tokens: vec![AddressBytes::from(*tok0), AddressBytes::from(*tok1)],
            trust_tier: DiscoveryTrustTier::ManifestPinned,
        };
        let mut record = DiscoveredEntityRecord {
            chain_id: Chain::Optimism.chain_id().0,
            block_number: head_ref.number,
            block_hash: B256Bytes::from(head_ref.hash),
            tx_hash: B256Bytes::from(B256::ZERO),
            codehash: B256Bytes::from(codehash),
            impl_address: None,
            impl_codehash: None,
            safety_flags: SAFETY_FLAGS_ALL_CLEAN,
            entity,
            pool_params: DiscoveredPoolParams {
                fee_ppm: entry.fee_ppm,
                tick_spacing: entry.tick_spacing,
                is_stable: entry.is_stable,
                token0_decimals: token_decimals_cache.get(tok0).copied(),
                token1_decimals: token_decimals_cache.get(tok1).copied(),
                factory_address: entry.factory.map(AddressBytes::from),
            },
        };
        PoolSnapshotMutator::hydrate_discovered_pool_params(snapshot, &mut record, session);
        if let Some(d0) = record.pool_params.token0_decimals {
            token_decimals_cache.entry(*tok0).or_insert(d0);
        }
        if let Some(d1) = record.pool_params.token1_decimals {
            token_decimals_cache.entry(*tok1).or_insert(d1);
        }
        records.push((record, entry.address));
    }
    Ok(records)
}

fn materialize_admitted_seed_pools<B: SimStateRead>(
    snapshot: &mut PoolSnapshot,
    head_ref: BlockRef,
    admitted_entries: &[(Address, PoolKindTag, u32, B256)],
    state_reader: &B,
    session: &mut Evm2ReplaySession<'_, B>,
) -> eyre::Result<()> {
    let mut decoders = SlotDecoderRegistry::new();
    let mut block_delta = ReversibleBlockDelta {
        block_number: head_ref.number,
        block_hash: B256Bytes::from(head_ref.hash),
        parent_hash: B256Bytes::from(head_ref.parent_hash),
        uni_v2_deltas: Vec::new(),
        clmm_deltas: Vec::new(),
    };
    let mut aux_delta = ReversibleAuxiliaryDelta {
        block_number: head_ref.number,
        block_hash: B256Bytes::from(head_ref.hash),
        aero_v2_deltas: Vec::new(),
        erc4626_deltas: Vec::new(),
        clmm_tick_net_deltas: Vec::new(),
        curve_ng_deltas: Vec::new(),
        balancer_deltas: Vec::new(),
        pendle_deltas: Vec::new(),
        extended_pool_deltas: Vec::new(),
        structural_swap: None,
    };
    let mut touched_ids = Vec::with_capacity(admitted_entries.len());

    for &(pool_addr, kind, row_index, codehash) in admitted_entries {
        match kind {
            PoolKindTag::UniV2 => {
                let mat = decoders.materialize_univ2_reserves(
                    pool_addr,
                    codehash,
                    head_ref.number,
                    state_reader,
                    Some(session),
                )?;
                PoolSnapshotMutator::apply_univ2_reserves(
                    snapshot,
                    row_index,
                    mat.value.reserve0,
                    mat.value.reserve1,
                    &mut block_delta,
                    &mut touched_ids,
                )?;
            }
            PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
                let mat = decoders.materialize_clmm_state(
                    pool_addr,
                    codehash,
                    head_ref.number,
                    state_reader,
                    Some(session),
                )?;
                PoolSnapshotMutator::apply_clmm_state(
                    snapshot,
                    kind,
                    row_index,
                    mat.value.0.sqrt_price_x96,
                    mat.value.0.tick,
                    mat.value.1,
                    &mut block_delta,
                    &mut touched_ids,
                )?;
            }
            PoolKindTag::AeroV2 => {
                let mat = decoders.materialize_solidly_v2_reserves(
                    pool_addr,
                    codehash,
                    head_ref.number,
                    state_reader,
                    Some(session),
                )?;
                PoolSnapshotMutator::apply_aero_v2_reserves(
                    snapshot,
                    row_index,
                    mat.value.reserve0,
                    mat.value.reserve1,
                    &mut aux_delta,
                    &mut touched_ids,
                )?;
            }
            _ => {}
        }
    }

    Ok(())
}

/// Hydrates existing Optimism pools listed in `manifest` directly from live local MDBX state
/// (`state_reader`) at `head_ref`, admitting their parameters and live on-chain reserves/`slot0`
/// into `snapshot` before the initial checkpoint commits (`W2-05`).
///
/// # Errors
///
/// Returns an error if any manifest entry is malformed, `ChainSimulator` initialization fails,
/// admission fails, live reserve/slot0 materialization fails, or final invariant validation fails.
pub fn hydrate_manifest_pools_from_mdbx<B: SimStateRead>(
    snapshot: &mut PoolSnapshot,
    head_ref: BlockRef,
    manifest: &OpPoolSeedManifest,
    state_reader: &B,
) -> eyre::Result<usize> {
    if manifest.pools.is_empty() {
        return Ok(0);
    }

    let head_pin = OverlayPin::from_block_ref(head_ref, 0, B256::ZERO, 0);
    let sim = ChainSimulator::for_header(
        head_pin.to_snapshot_header(None),
        SimulationBlockMode::HistoricalReplay,
        Address::ZERO,
        BaseL1FeeConfig::zero(head_ref.number),
    )?;
    let mut session = Evm2ReplaySession::new(sim, state_reader);
    let records =
        build_hydrated_seed_records(snapshot, head_ref, manifest, state_reader, &mut session)?;

    let mut pool_addr_index = build_pool_addr_index(snapshot);
    let batch: Vec<(
        &DiscoveredEntityRecord,
        Option<hpm_pool_state::PoolVenueMeta>,
    )> = records.iter().map(|(rec, _)| (rec, None)).collect();
    let admitted = PoolSnapshotMutator::admit_discovered_amm_pools_batch(
        snapshot,
        &batch,
        InitialLiquidity::NonZero,
        &mut pool_addr_index,
    )?;

    let admitted_entries: Vec<(Address, PoolKindTag, u32, B256)> = records
        .iter()
        .filter_map(|(rec, pool_addr)| {
            pool_addr_index
                .get(&AddressBytes::from(*pool_addr))
                .map(|&(kind, row_index, _pid)| {
                    (*pool_addr, kind, row_index, rec.codehash.to_b256())
                })
        })
        .collect();

    materialize_admitted_seed_pools(
        snapshot,
        head_ref,
        &admitted_entries,
        state_reader,
        &mut session,
    )?;

    PoolSnapshotMutator::finalize_and_validate(
        snapshot,
        PoolSnapshotHeader::from_block_ref(head_ref),
    )?;
    Ok(admitted.len())
}

/// Bootstraps the initial Optimism [`PoolSnapshot`] on a fresh data directory before
/// [`ExExIndexerEngine::open`] commits its genesis checkpoint (`W2-05`).
///
/// - On a warm restart (an existing `redb` checkpoint is already stored in `config.data_dir`),
///   returns [`empty_pool_snapshot`] immediately so [`ExExIndexerEngine::open`] recovers from its
///   persisted `.rkyv` + WAL.
/// - On a fresh data directory, loads `--hpm.seed-snapshot` (if provided) and/or hydrates
///   `--hpm.seed-pools-manifest` from `state_reader` at `head_ref`.
///
/// # Errors
///
/// Returns an error if checking the WAL fails, the seed snapshot fails validation, the pool
/// manifest cannot be parsed/hydrated, or MDBX state is required for manifest hydration and absent.
pub fn bootstrap_op_initial_pools<P>(
    config: &OpExExConfig,
    head_ref: BlockRef,
    provider: &P,
    state_reader: Option<&CanonicalStateReader>,
) -> eyre::Result<PoolSnapshot>
where
    P: HeaderProvider,
{
    let idx_cfg = ExExIndexerConfig::new(Chain::Optimism, &config.data_dir);
    if idx_cfg.wal_path.exists() {
        let wal = ExExUndoWal::open(&idx_cfg.wal_path)?;
        if wal.load_checkpoint(Chain::Optimism)?.is_some() {
            return empty_pool_snapshot(head_ref);
        }
    }

    let mut snapshot = if let Some(seed_path) = &config.seed_snapshot {
        load_seed_pool_snapshot(seed_path, head_ref, |hash| {
            provider
                .sealed_header_by_hash(hash)
                .ok()
                .flatten()
                .map(|hdr| hdr.number())
        })?
    } else {
        empty_pool_snapshot(head_ref)?
    };

    if let Some(manifest_path) = &config.seed_pools_manifest {
        if snapshot.header.block_number != head_ref.number
            || snapshot.header.block_hash.to_b256() != head_ref.hash
        {
            eyre::bail!(
                "cannot combine historical --hpm.seed-snapshot at block {} with live head --hpm.seed-pools-manifest at block {}",
                snapshot.header.block_number,
                head_ref.number
            );
        }
        let reader = state_reader.ok_or_else(|| {
            eyre::eyre!(
                "live MDBX state reader at head block {} ({}) is required to hydrate --hpm.seed-pools-manifest",
                head_ref.number,
                head_ref.hash
            )
        })?;
        let raw_json = std::fs::read_to_string(manifest_path)?;
        let manifest: OpPoolSeedManifest = serde_json::from_str(&raw_json)?;
        let hydrated =
            hydrate_manifest_pools_from_mdbx(&mut snapshot, head_ref, &manifest, reader)?;
        info!(
            target: "hpm::op_reth::indexer",
            block_number = head_ref.number,
            hydrated_pools = hydrated,
            manifest = %manifest_path.display(),
            "hydrated existing Optimism pools from live op-reth MDBX state before initial checkpoint"
        );
    } else if config.seed_snapshot.is_none() && head_ref.number > 0 {
        warn!(
            target: "hpm::op_reth::indexer",
            block_number = head_ref.number,
            "cold-starting hpm-indexer on an already-synced Optimism node without --hpm.seed-snapshot or --hpm.seed-pools-manifest; pre-existing pools will not be tracked until seeded or discovered"
        );
    }

    Ok(snapshot)
}

/// Loads the first `policy "protect"` declaration from an HCL file on disk.
///
/// # Errors
///
/// Returns an error if the file cannot be read, contains invalid HCL, or declares zero protect
/// policies.
pub fn load_protect_policy_file(path: &Path) -> eyre::Result<ProtectPolicySpec> {
    let source = std::fs::read_to_string(path)?;
    let mut specs = parse_protect_policies_hcl(&source)?;
    let Some(first) = specs.drain(..).next() else {
        eyre::bail!(
            "HCL policy file {} declared no `policy \"protect\"` blocks",
            path.display()
        );
    };
    Ok(first)
}

/// Builds the default fail-safe zero-custody (`Tier0UnsignedWebhook`) Optimism Mainnet protection
/// policy used when no custom HCL policy file is provided.
#[must_use]
pub fn default_optimism_protect_policy() -> ProtectPolicySpec {
    ProtectPolicySpec {
        label: "optimism_mainnet_default_shield".to_owned(),
        version: "1.0.0".to_owned(),
        risk_mandate_ref: "risk_mandate.default".to_owned(),
        scope: ProtectScope {
            positions: vec!["position.default_monitor".to_owned()],
            base_currency: "asset.usdc_optimism".to_owned(),
            exit_sink_asset: "asset.usdc_optimism".to_owned(),
            exit_recipient: ExitRecipientTarget::Holder,
        },
        triggers: ProtectTriggers {
            pool_reserve_drain: None,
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
        anti_griefing: AntiGriefingConfig {
            cooldown_secs: 600,
            hysteresis_reenter_margin_bps: 50,
            max_protection_cost_bps_per_24h: 300,
            flags: AntiGriefingFlags::from_bits(AntiGriefingFlags::REQUIRE_GUARD_V2_PRECONDITION),
        },
        onnx_assist: OnnxAssistConfig {
            mode: OnnxAssistMode::Disabled,
            tier_a_escalate_bps: 6_500,
            tier_b_alert_bps: 7_500,
            p_material_floor_bps: 2_500,
            p_material_ceil_bps: 9_500,
            max_uncertainty_bps: 2_500,
        },
        custody_tier: GuardianCustodyTier::Tier0UnsignedWebhook,
        allowed_sentinel_module: None,
        action_ladder: ActionLadderConfig {
            tier0_unconfirmed_default_pct_bps: 5_000,
            tier0_severe_full_exit_loss_bps: 500,
            tier1_and_tier2_pct_bps: 10_000,
        },
    }
}

/// Constructs an invariant-valid empty [`PoolSnapshot`] v8 anchored at `anchor`.
///
/// # Errors
///
/// Returns an error if empty CSR construction unexpectedly fails.
pub fn empty_pool_snapshot(anchor: BlockRef) -> eyre::Result<PoolSnapshot> {
    let header = PoolSnapshotHeader::from_block_ref(anchor);
    let csr = PoolGraphCsr::build(0, &[], Vec::new())?;
    let bitmaps = PoolBitmaps::from_csr(&csr);
    Ok(PoolSnapshot::new(header, Vec::new(), csr, bitmaps))
}

/// Converts a durable [`ExExCheckpoint`] into a Reth [`ExExHead`] for startup catch-up/revert
/// alignment via `ExExNotificationsStream::set_with_head`.
#[must_use]
pub const fn checkpoint_to_exex_head(checkpoint: &ExExCheckpoint) -> ExExHead {
    ExExHead::new(BlockNumHash::new(
        checkpoint.block_number,
        checkpoint.block_hash.to_b256(),
    ))
}

/// Maps REVM's [`AccountStatus`] and pre-/post-block [`AccountInfo`] presence to HPM's Reth-free
/// [`AccountTransitionKind`].
#[must_use]
pub const fn map_account_status(
    status: AccountStatus,
    original_info: Option<&AccountInfo>,
    next_info: Option<&AccountInfo>,
) -> Option<AccountTransitionKind> {
    match status {
        AccountStatus::LoadedNotExisting
        | AccountStatus::Loaded
        | AccountStatus::LoadedEmptyEIP161 => None,
        AccountStatus::Changed | AccountStatus::InMemoryChange => {
            if original_info.is_none() && next_info.is_some() {
                Some(AccountTransitionKind::Created)
            } else {
                Some(AccountTransitionKind::Changed)
            }
        }
        AccountStatus::Destroyed => Some(AccountTransitionKind::Destroyed),
        AccountStatus::DestroyedChanged => Some(AccountTransitionKind::DestroyedChanged),
        AccountStatus::DestroyedAgain => Some(AccountTransitionKind::DestroyedAgain),
    }
}

/// Extracts Reth's consolidated [`BundleState`] account, storage, and bytecode diffs into
/// [`BundleDiffView`] (Channel 2) with deterministic ordering.
#[must_use]
pub fn extract_bundle_state_diffs(first_block: u64, bundle: &BundleState) -> BundleDiffView {
    let mut sorted_accounts: Vec<(Address, &revm::database::states::BundleAccount)> =
        Vec::with_capacity(bundle.state.len());
    let mut storage_cap: usize = 0;
    for (&address, bundle_acct) in &bundle.state {
        storage_cap = storage_cap.saturating_add(bundle_acct.storage.len());
        sorted_accounts.push((address, bundle_acct));
    }
    // `bundle.state` keys are strictly unique, so unstable sort on 32-byte `(Address, &_)` refs
    // produces exact canonical order with zero scratch allocation and lets per-account storage
    // slices sort locally in L1 cache instead of running a global 120-byte merge sort.
    sorted_accounts.sort_unstable_by_key(|&(addr, _)| addr);

    let mut account_diffs = Vec::with_capacity(sorted_accounts.len());
    let mut storage_diffs = Vec::with_capacity(storage_cap);

    for (address, bundle_acct) in sorted_accounts {
        if let Some(status) = map_account_status(
            bundle_acct.status,
            bundle_acct.original_info.as_ref(),
            bundle_acct.info.as_ref(),
        ) {
            let (prev_nonce, prev_balance, prev_codehash) = match &bundle_acct.original_info {
                Some(info) => (info.nonce, info.balance, info.code_hash),
                None => (0, U256::ZERO, KECCAK256_EMPTY),
            };
            let (next_nonce, next_balance, next_codehash) = match &bundle_acct.info {
                Some(info) => (info.nonce, info.balance, info.code_hash),
                None => (0, U256::ZERO, KECCAK256_EMPTY),
            };
            account_diffs.push(AccountDiff {
                address,
                status,
                prev_nonce,
                next_nonce,
                prev_balance,
                next_balance,
                prev_codehash,
                next_codehash,
            });
        }

        let slot_start = storage_diffs.len();
        for (&slot, slot_change) in &bundle_acct.storage {
            if slot_change.previous_or_original_value != slot_change.present_value {
                storage_diffs.push(StorageSlotDiff {
                    address,
                    slot,
                    prev_value: slot_change.previous_or_original_value,
                    next_value: slot_change.present_value,
                });
            }
        }
        if let Some(acct_slots) = storage_diffs.get_mut(slot_start..)
            && acct_slots.len() > 1
        {
            acct_slots.sort_unstable_by_key(|s| s.slot);
        }
    }

    let mut deployed_codes = Vec::with_capacity(bundle.contracts.len());
    for (&codehash, bytecode) in &bundle.contracts {
        deployed_codes.push(DeployedCodeDiff {
            codehash,
            bytecode: bytecode.original_bytes(),
        });
    }
    if deployed_codes.len() > 1 {
        deployed_codes.sort_unstable_by_key(|c| c.codehash);
    }

    BundleDiffView {
        first_block,
        account_diffs,
        storage_diffs,
        deployed_codes,
        receipt_logs: Vec::new(),
    }
}

fn extract_block_receipt_logs(
    block: &reth_primitives_traits::RecoveredBlock<reth_optimism_primitives::OpBlock>,
    receipts: &[op_alloy_consensus::OpReceipt],
) -> Vec<CommittedReceiptLog> {
    let block_number = block.number();
    let mut block_log_index: u32 = 0;
    let total_logs: usize = receipts
        .iter()
        .fold(0usize, |acc, r| acc.saturating_add(r.logs().len()));
    let mut logs = Vec::with_capacity(total_logs);

    for (tx_idx, (tx, receipt)) in block
        .body()
        .transactions
        .iter()
        .zip(receipts.iter())
        .enumerate()
    {
        let tx_index = u32::try_from(tx_idx).unwrap_or(u32::MAX);
        let tx_hash = B256::new(*tx.tx_hash());

        for log in receipt.logs() {
            logs.push(CommittedReceiptLog {
                block_number,
                tx_index,
                tx_hash,
                log_index: block_log_index,
                address: log.address,
                topics: SmallVec::from_slice(log.topics()),
                data: Bytes::clone(&log.data.data),
            });
            block_log_index = block_log_index.saturating_add(1);
        }
    }

    logs
}

/// Extracts both Channel-2 [`BundleState`] transitions and Channel-1 committed `OpReceipt` logs
/// from a Reth Optimism [`RethChain<OpPrimitives>`].
#[must_use]
pub fn extract_op_chain_bundle_diff(chain: &RethChain<OpPrimitives>) -> BundleDiffView {
    let outcome = chain.execution_outcome();
    let mut diff = extract_bundle_state_diffs(outcome.first_block, &outcome.bundle);

    for (block, receipts) in chain.blocks_and_receipts() {
        diff.receipt_logs
            .extend(extract_block_receipt_logs(block, receipts));
    }

    diff
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StorageDeltaPresence {
    Absent,
    Present,
}

fn classify_per_block_transition(
    acct_revert: &AccountRevert,
    post_status: AccountStatus,
    pre_info: Option<&AccountInfo>,
    post_info: Option<&AccountInfo>,
    storage_delta: StorageDeltaPresence,
) -> Option<AccountTransitionKind> {
    let has_storage_delta = matches!(storage_delta, StorageDeltaPresence::Present);
    if acct_revert.wipe_storage {
        return Some(match (post_status, post_info) {
            (AccountStatus::DestroyedAgain, _) => AccountTransitionKind::DestroyedAgain,
            (_, None) => AccountTransitionKind::Destroyed,
            (_, Some(_)) => AccountTransitionKind::DestroyedChanged,
        });
    }
    match post_status {
        AccountStatus::Destroyed => Some(AccountTransitionKind::Destroyed),
        AccountStatus::DestroyedAgain => Some(AccountTransitionKind::DestroyedAgain),
        AccountStatus::DestroyedChanged => Some(AccountTransitionKind::DestroyedChanged),
        _ => match (pre_info, post_info) {
            (None, Some(_)) => Some(AccountTransitionKind::Created),
            (Some(_), None) => Some(AccountTransitionKind::Destroyed),
            (Some(pre), Some(post)) if pre != post || has_storage_delta => {
                Some(AccountTransitionKind::Changed)
            }
            (None, None) if has_storage_delta => Some(AccountTransitionKind::Changed),
            _ => None,
        },
    }
}

#[inline]
fn encode_tx_2718_reusing<T: Encodable2718>(tx: &T, scratch: &mut Vec<u8>) -> Bytes {
    scratch.clear();
    tx.encode_2718(scratch);
    Bytes::copy_from_slice(scratch.as_slice())
}

/// Borrowed sparse reverse-state overlay walking `&bundle.reverts` without cloning `BundleState`,
/// `BundleAccount`, `AccountRevert`, `AccountInfo`, or `bundle.contracts`.
struct SparseAccountOverlay<'a> {
    info: Option<&'a AccountInfo>,
    status: AccountStatus,
    storage_wiped: bool,
    storage_overrides: revm::primitives::HashMap<U256, Option<U256>>,
}

enum AccountOverlayState<'b, 'a> {
    Unmodified,
    Deleted,
    Overridden(&'b SparseAccountOverlay<'a>),
}

struct SparseAccountView<'b, 'a> {
    base_acct: Option<&'a revm::database::BundleAccount>,
    overlay: AccountOverlayState<'b, 'a>,
}

impl<'a> SparseAccountView<'_, 'a> {
    #[inline]
    fn info(&self) -> Option<&'a AccountInfo> {
        match self.overlay {
            AccountOverlayState::Overridden(ov) => ov.info,
            AccountOverlayState::Deleted => None,
            AccountOverlayState::Unmodified => self.base_acct.and_then(|a| a.info.as_ref()),
        }
    }

    #[inline]
    fn status(&self) -> AccountStatus {
        match self.overlay {
            AccountOverlayState::Overridden(ov) => ov.status,
            AccountOverlayState::Deleted => AccountStatus::LoadedNotExisting,
            AccountOverlayState::Unmodified => self
                .base_acct
                .map_or(AccountStatus::LoadedNotExisting, |a| a.status),
        }
    }

    #[inline]
    fn slot_value(&self, slot: U256) -> U256 {
        match self.overlay {
            AccountOverlayState::Deleted => U256::ZERO,
            AccountOverlayState::Overridden(ov) => {
                if let Some(overridden) = ov.storage_overrides.get(&slot) {
                    return overridden.unwrap_or(U256::ZERO);
                }
                if ov.storage_wiped {
                    return U256::ZERO;
                }
                self.base_acct
                    .and_then(|a| a.storage.get(&slot))
                    .map_or(U256::ZERO, |s| s.present_value)
            }
            AccountOverlayState::Unmodified => self
                .base_acct
                .and_then(|a| a.storage.get(&slot))
                .map_or(U256::ZERO, |s| s.present_value),
        }
    }

    fn for_each_nonzero_slot(&self, mut f: impl FnMut(U256, U256)) {
        match self.overlay {
            AccountOverlayState::Deleted => {}
            AccountOverlayState::Overridden(ov) => {
                for (&slot, &val_opt) in &ov.storage_overrides {
                    if let Some(v) = val_opt
                        && !v.is_zero()
                    {
                        f(slot, v);
                    }
                }
                if !ov.storage_wiped
                    && let Some(base_acct) = self.base_acct
                {
                    for (&slot, s_val) in &base_acct.storage {
                        if !ov.storage_overrides.contains_key(&slot)
                            && !s_val.present_value.is_zero()
                        {
                            f(slot, s_val.present_value);
                        }
                    }
                }
            }
            AccountOverlayState::Unmodified => {
                if let Some(base_acct) = self.base_acct {
                    for (&slot, s_val) in &base_acct.storage {
                        if !s_val.present_value.is_zero() {
                            f(slot, s_val.present_value);
                        }
                    }
                }
            }
        }
    }
}

struct SparseRevertOverlay<'a> {
    base: &'a BundleState,
    overlays: revm::primitives::HashMap<Address, Option<SparseAccountOverlay<'a>>>,
}

impl<'a> SparseRevertOverlay<'a> {
    fn new(base: &'a BundleState) -> Self {
        Self {
            base,
            overlays: revm::primitives::HashMap::default(),
        }
    }

    #[inline]
    fn account_view<'b>(&'b self, address: &Address) -> SparseAccountView<'b, 'a> {
        let overlay = if self.overlays.is_empty() {
            AccountOverlayState::Unmodified
        } else {
            match self.overlays.get(address) {
                Some(Some(ov)) => AccountOverlayState::Overridden(ov),
                Some(None) => AccountOverlayState::Deleted,
                None => AccountOverlayState::Unmodified,
            }
        };
        let base_acct = match overlay {
            AccountOverlayState::Deleted => None,
            AccountOverlayState::Overridden(ov) if ov.storage_wiped => None,
            AccountOverlayState::Overridden(_) | AccountOverlayState::Unmodified => {
                self.base.state.get(address)
            }
        };
        SparseAccountView { base_acct, overlay }
    }

    fn apply_revert(&mut self, address: Address, revert: &'a AccountRevert) {
        let base_acct = self.base.state.get(&address);
        let original_info_is_none = base_acct.is_none_or(|a| a.original_info.is_none());

        let slot = self.overlays.entry(address).or_insert_with(|| {
            base_acct.map(|acct| SparseAccountOverlay {
                info: acct.info.as_ref(),
                status: acct.status,
                storage_wiped: false,
                storage_overrides: revm::primitives::HashMap::default(),
            })
        });

        let ov = slot.get_or_insert_with(|| SparseAccountOverlay {
            info: None,
            status: AccountStatus::LoadedNotExisting,
            storage_wiped: true,
            storage_overrides: revm::primitives::HashMap::default(),
        });

        ov.status = revert.previous_status;
        match &revert.account {
            AccountInfoRevert::DoNothing => {}
            AccountInfoRevert::DeleteIt => {
                ov.info = None;
                ov.storage_wiped = true;
                ov.storage_overrides.clear();
                if original_info_is_none {
                    *slot = None;
                }
                return;
            }
            AccountInfoRevert::RevertTo(info) => {
                ov.info = Some(info);
            }
        }

        for (&key, &rev_slot) in &revert.storage {
            match rev_slot {
                RevertToSlot::Some(value) => {
                    ov.storage_overrides.insert(key, Some(value));
                }
                RevertToSlot::Destroyed => {
                    ov.storage_overrides.insert(key, None);
                }
            }
        }
    }
}

fn collect_account_storage_diffs_sparse(
    address: Address,
    acct_revert: &AccountRevert,
    view: &SparseAccountView<'_, '_>,
    storage_diffs: &mut Vec<StorageSlotDiff>,
) -> StorageDeltaPresence {
    let mut has_delta = false;

    for (&slot, &rev_slot) in &acct_revert.storage {
        let prev_value = match rev_slot {
            RevertToSlot::Some(v) => v,
            RevertToSlot::Destroyed => U256::ZERO,
        };
        let next_value = view.slot_value(slot);
        if prev_value != next_value {
            has_delta = true;
            storage_diffs.push(StorageSlotDiff {
                address,
                slot,
                prev_value,
                next_value,
            });
        }
    }

    if matches!(acct_revert.account, AccountInfoRevert::DeleteIt) {
        view.for_each_nonzero_slot(|slot, present_value| {
            if !acct_revert.storage.contains_key(&slot) {
                has_delta = true;
                storage_diffs.push(StorageSlotDiff {
                    address,
                    slot,
                    prev_value: U256::ZERO,
                    next_value: present_value,
                });
            }
        });
    }

    if has_delta {
        StorageDeltaPresence::Present
    } else {
        StorageDeltaPresence::Absent
    }
}

fn extract_single_block_diff_from_sparse_overlay<'a>(
    block_number: u64,
    overlay: &SparseRevertOverlay<'a>,
    full_contracts: &'a revm::primitives::B256Map<revm::bytecode::Bytecode>,
    block_reverts: &'a [(Address, AccountRevert)],
    sorted_reverts: &mut Vec<(Address, &'a AccountRevert)>,
    receipt_logs: Vec<CommittedReceiptLog>,
) -> BundleDiffView {
    sorted_reverts.clear();
    sorted_reverts.reserve(block_reverts.len());
    let mut storage_cap: usize = 0;
    for (address, acct_revert) in block_reverts {
        storage_cap = storage_cap.saturating_add(acct_revert.storage.len());
        sorted_reverts.push((*address, acct_revert));
    }
    // Stable sort on compact 32-byte `(Address, &AccountRevert)` pairs preserves exact input
    // order for any duplicate addresses in synthetic revert slices while allowing per-address
    // L1-local slot sorting with pre-sized output buffers.
    sorted_reverts.sort_by_key(|&(addr, _)| addr);

    let mut account_diffs = Vec::with_capacity(block_reverts.len());
    let mut storage_diffs: Vec<StorageSlotDiff> = Vec::with_capacity(storage_cap);
    let mut deployed_codes: Vec<DeployedCodeDiff> = Vec::new();
    let mut run_addr: Option<Address> = None;
    let mut run_slot_start: usize = 0;

    for &(address, acct_revert) in sorted_reverts.iter() {
        if run_addr != Some(address) {
            if let Some(prev_slots) = storage_diffs.get_mut(run_slot_start..)
                && prev_slots.len() > 1
            {
                prev_slots.sort_by_key(|s| s.slot);
            }
            run_addr = Some(address);
            run_slot_start = storage_diffs.len();
        }

        let view = overlay.account_view(&address);
        let post_info = view.info();
        let post_status = view.status();

        let pre_info = match &acct_revert.account {
            AccountInfoRevert::DoNothing => post_info,
            AccountInfoRevert::DeleteIt => None,
            AccountInfoRevert::RevertTo(info) => Some(info),
        };
        let storage_delta =
            collect_account_storage_diffs_sparse(address, acct_revert, &view, &mut storage_diffs);

        if let Some(status) = classify_per_block_transition(
            acct_revert,
            post_status,
            pre_info,
            post_info,
            storage_delta,
        ) {
            let (prev_nonce, prev_balance, prev_codehash) = match pre_info {
                Some(info) => (info.nonce, info.balance, info.code_hash),
                None => (0, U256::ZERO, KECCAK256_EMPTY),
            };
            let (next_nonce, next_balance, next_codehash) = match post_info {
                Some(info) => (info.nonce, info.balance, info.code_hash),
                None => (0, U256::ZERO, KECCAK256_EMPTY),
            };
            if next_codehash != KECCAK256_EMPTY
                && !next_codehash.is_zero()
                && next_codehash != prev_codehash
            {
                if let Some(code) = full_contracts.get(&next_codehash) {
                    deployed_codes.push(DeployedCodeDiff {
                        codehash: next_codehash,
                        bytecode: code.original_bytes(),
                    });
                } else if let Some(code) = post_info.and_then(|info| info.code.as_ref()) {
                    deployed_codes.push(DeployedCodeDiff {
                        codehash: next_codehash,
                        bytecode: code.original_bytes(),
                    });
                }
            }
            account_diffs.push(AccountDiff {
                address,
                status,
                prev_nonce,
                next_nonce,
                prev_balance,
                next_balance,
                prev_codehash,
                next_codehash,
            });
        }
    }

    if let Some(tail_slots) = storage_diffs.get_mut(run_slot_start..)
        && tail_slots.len() > 1
    {
        tail_slots.sort_by_key(|s| s.slot);
    }
    if deployed_codes.len() > 1 {
        deployed_codes.sort_unstable_by_key(|c| c.codehash);
        deployed_codes.dedup_by_key(|c| c.codehash);
    }

    BundleDiffView {
        first_block: block_number,
        account_diffs,
        storage_diffs,
        deployed_codes,
        receipt_logs,
    }
}

fn decompose_op_per_block_diffs(
    chain: &RethChain<OpPrimitives>,
) -> eyre::Result<Vec<BundleDiffView>> {
    let block_numbers: Vec<u64> = chain
        .blocks_iter()
        .map(alloy_consensus::BlockHeader::number)
        .collect();
    if block_numbers.is_empty() {
        return Ok(Vec::new());
    }

    let mut per_block_logs: Vec<Vec<CommittedReceiptLog>> = chain
        .blocks_and_receipts()
        .map(|(block, receipts)| extract_block_receipt_logs(block, receipts))
        .collect();
    while per_block_logs.len() < block_numbers.len() {
        per_block_logs.push(Vec::new());
    }

    let outcome = chain.execution_outcome();
    if block_numbers.len() == 1 {
        let mut diff = extract_bundle_state_diffs(outcome.first_block, &outcome.bundle);
        if let Some(logs) = per_block_logs.into_iter().next() {
            diff.receipt_logs = logs;
        }
        return Ok(vec![diff]);
    }

    if outcome.bundle.reverts.len() != block_numbers.len() {
        let has_state_mutations =
            !outcome.bundle.state.is_empty() || !outcome.bundle.contracts.is_empty();
        if has_state_mutations {
            eyre::bail!(
                "cannot split {}-block OP ExecutionOutcome with non-empty BundleState: expected {} per-block revert entries, got {}",
                block_numbers.len(),
                block_numbers.len(),
                outcome.bundle.reverts.len()
            );
        }
        return Ok(block_numbers
            .into_iter()
            .zip(per_block_logs)
            .map(|(first_block, receipt_logs)| BundleDiffView {
                first_block,
                account_diffs: Vec::new(),
                storage_diffs: Vec::new(),
                deployed_codes: Vec::new(),
                receipt_logs,
            })
            .collect());
    }

    let prefix_len = outcome.bundle.reverts.len().saturating_sub(1);
    let earliest_cap: usize = outcome
        .bundle
        .reverts
        .iter()
        .take(prefix_len)
        .fold(0usize, |acc, r| acc.saturating_add(r.len()));
    let mut earliest_revert_block: revm::primitives::HashMap<Address, usize> =
        revm::primitives::HashMap::default();
    earliest_revert_block.reserve(earliest_cap);
    for (idx, block_reverts) in outcome.bundle.reverts.iter().take(prefix_len).enumerate() {
        for (addr, _) in block_reverts {
            earliest_revert_block.entry(*addr).or_insert(idx);
        }
    }

    let mut overlay = SparseRevertOverlay::new(&outcome.bundle);
    let mut diffs_rev: Vec<BundleDiffView> = Vec::with_capacity(block_numbers.len());
    let mut sorted_reverts_scratch: Vec<(Address, &AccountRevert)> = Vec::new();

    for (idx, block_reverts) in outcome.bundle.reverts.iter().enumerate().rev() {
        let block_number = block_numbers.get(idx).copied().unwrap_or(0);
        let logs = per_block_logs.get_mut(idx).map_or_default(core::mem::take);
        let diff = extract_single_block_diff_from_sparse_overlay(
            block_number,
            &overlay,
            &outcome.bundle.contracts,
            block_reverts,
            &mut sorted_reverts_scratch,
            logs,
        );
        if idx > 0 {
            for (address, acct_revert) in block_reverts {
                if earliest_revert_block
                    .get(address)
                    .is_some_and(|&first_idx| first_idx < idx)
                {
                    overlay.apply_revert(*address, acct_revert);
                }
            }
        }
        diffs_rev.push(diff);
    }
    diffs_rev.reverse();
    Ok(diffs_rev)
}

fn compute_op_block_ch3_prefix_end(
    block: &reth_primitives_traits::RecoveredBlock<reth_optimism_primitives::OpBlock>,
    receipts: &[op_alloy_consensus::OpReceipt],
    diff: &BundleDiffView,
    watch: &ExtractionWatchSets,
    tx_metas: &mut Vec<Ch3TxMeta>,
) -> Option<usize> {
    let tx_count = block.body().transactions.len();
    if tx_count == 0 {
        return None;
    }
    tx_metas.clear();
    tx_metas.reserve(tx_count);
    for (tx_idx, (tx, &sender)) in block
        .body()
        .transactions
        .iter()
        .zip(block.senders().iter())
        .enumerate()
    {
        let succeeded = receipts.get(tx_idx).is_none_or(TxReceipt::status);
        tx_metas.push(Ch3TxMeta {
            tx_index: u32::try_from(tx_idx).unwrap_or(u32::MAX),
            sender,
            to: tx.to(),
            succeeded,
        });
    }
    channel3_replay_prefix_end(block.number(), tx_metas, diff, watch)
        .and_then(|idx| usize::try_from(idx).ok())
}

/// Extracts exact per-block [`CommittedBlockTransition`]s from an `op-reth`
/// [`RethChain<OpPrimitives>`] by reversing REVM's per-block `BundleState.reverts` stack without
/// cloning `BundleState` (`W2-05`).
///
/// Guarantees every intermediate block in a multi-block commit or reorg carries its own exact
/// pre/post state diff and receipt logs without collapsing state diffs onto the tip block.
///
/// # Errors
///
/// Fails closed if a multi-block chain contains state mutations in `BundleState` whose `reverts`
/// length does not match the block count (preventing silent tip-collapse corruption).
pub fn extract_op_block_transitions(
    chain: &RethChain<OpPrimitives>,
) -> eyre::Result<Vec<CommittedBlockTransition>> {
    extract_op_block_transitions_filtered(chain, |_, _, _, _, _| true)
}

/// Extracts exact per-block [`CommittedBlockTransition`]s from an `op-reth`
/// [`RethChain<OpPrimitives>`] without cloning `BundleState`, lazily EIP-2718-encoding ONLY
/// transactions accepted by `should_encode` using a single reusable scratch `Vec<u8>`.
///
/// # Errors
///
/// Fails closed if a multi-block chain contains non-empty `BundleState` without matching per-block
/// reverts.
pub fn extract_op_block_transitions_filtered<F>(
    chain: &RethChain<OpPrimitives>,
    should_encode: F,
) -> eyre::Result<Vec<CommittedBlockTransition>>
where
    F: FnMut(usize, usize, Address, Option<Address>, &op_alloy_consensus::OpReceipt) -> bool,
{
    let diffs = decompose_op_per_block_diffs(chain)?;
    if diffs.is_empty() {
        return Ok(Vec::new());
    }
    let frames = extract_op_block_frames_filtered(chain, should_encode);
    Ok(frames
        .into_iter()
        .zip(diffs)
        .map(|(frame, diff)| CommittedBlockTransition {
            frame,
            diff: Arc::new(diff),
        })
        .collect())
}

/// Extracts exact per-block [`CommittedBlockTransition`]s for `"hpm-indexer"` without cloning
/// `BundleState`, lazily EIP-2718-encoding ONLY the exact replay prefix `0..=max_admitted_tx_index`
/// required by `ThreeChannelExtractor` when `watch` is `Some` (zero encoded bytes when `watch` is
/// `None` or zero Channel-3 candidates are admitted).
///
/// # Errors
///
/// Fails closed if a multi-block chain contains non-empty `BundleState` without matching per-block
/// reverts.
pub fn extract_op_block_transitions_for_watch(
    chain: &RethChain<OpPrimitives>,
    watch: Option<&ExtractionWatchSets>,
) -> eyre::Result<Vec<CommittedBlockTransition>> {
    let diffs = decompose_op_per_block_diffs(chain)?;
    if diffs.is_empty() {
        return Ok(Vec::new());
    }
    let per_block_prefix_ends: Vec<Option<usize>> = if let Some(watch_sets) = watch {
        let mut tx_metas: Vec<Ch3TxMeta> = Vec::new();
        let last_block_idx = diffs.len().saturating_sub(1);
        let mut prior_block_may_discover = false;
        let mut ends = Vec::with_capacity(diffs.len());
        for (idx, (block, receipts)) in chain.blocks_and_receipts().enumerate() {
            let prefix_end = if prior_block_may_discover {
                block.body().transactions.len().checked_sub(1)
            } else {
                diffs.get(idx).and_then(|diff| {
                    compute_op_block_ch3_prefix_end(
                        block,
                        receipts,
                        diff,
                        watch_sets,
                        &mut tx_metas,
                    )
                })
            };
            ends.push(prefix_end);
            if idx < last_block_idx
                && !prior_block_may_discover
                && diffs.get(idx).is_some_and(diff_may_expand_watch_sets)
            {
                prior_block_may_discover = true;
            }
        }
        ends
    } else {
        vec![None; diffs.len()]
    };
    let frames = extract_op_block_frames_filtered(chain, |block_idx, tx_idx, _, _, _| {
        per_block_prefix_ends
            .get(block_idx)
            .and_then(|opt| *opt)
            .is_some_and(|max_inclusive| tx_idx <= max_inclusive)
    });
    Ok(frames
        .into_iter()
        .zip(diffs)
        .map(|(frame, diff)| CommittedBlockTransition {
            frame,
            diff: Arc::new(diff),
        })
        .collect())
}

/// Extracts ordered [`CanonicalBlockFrame`]s from an `op-reth` [`RethChain<OpPrimitives>`], lazily
/// EIP-2718-encoding ONLY transactions accepted by `should_encode` with one reusable scratch
/// `Vec<u8>`.
#[must_use]
pub fn extract_op_block_frames_filtered<F>(
    chain: &RethChain<OpPrimitives>,
    mut should_encode: F,
) -> Vec<CanonicalBlockFrame>
where
    F: FnMut(usize, usize, Address, Option<Address>, &op_alloy_consensus::OpReceipt) -> bool,
{
    let mut frames = Vec::with_capacity(chain.len());
    let mut scratch = Vec::new();

    for (block_idx, (block, receipts)) in chain.blocks_and_receipts().enumerate() {
        let header = block.header();
        let block_ref = BlockRef {
            chain: Chain::Optimism,
            number: header.number(),
            hash: block.hash(),
            parent_hash: header.parent_hash(),
            state_root: header.state_root(),
            timestamp: header.timestamp(),
        };

        let mut prev_cumulative_gas: u64 = 0;
        let mut transactions = Vec::with_capacity(block.body().transactions.len());

        for (tx_idx, ((tx, &sender), receipt)) in block
            .body()
            .transactions
            .iter()
            .zip(block.senders().iter())
            .zip(receipts.iter())
            .enumerate()
        {
            let cumulative = receipt.cumulative_gas_used();
            let gas_used = cumulative.saturating_sub(prev_cumulative_gas);
            prev_cumulative_gas = cumulative;

            let to = tx.to();
            let raw_eip2718 = if should_encode(block_idx, tx_idx, sender, to, receipt) {
                encode_tx_2718_reusing(tx, &mut scratch)
            } else {
                Bytes::new()
            };
            let status_code = if receipt.status() {
                TxExecutionStatus::Succeeded
            } else {
                TxExecutionStatus::Reverted
            };

            transactions.push(RawCommittedTx {
                tx_index: u32::try_from(tx_idx).unwrap_or(u32::MAX),
                tx_hash: B256::new(*tx.tx_hash()),
                sender,
                to,
                raw_eip2718,
                status_code,
                gas_used,
            });
        }

        frames.push(CanonicalBlockFrame {
            header: block_ref,
            base_fee_per_gas: header.base_fee_per_gas().map_or(0, u128::from),
            excess_blob_gas: header.excess_blob_gas(),
            prevrandao: header.mix_hash().unwrap_or(B256::ZERO),
            timestamp_ms: Some(header.timestamp().saturating_mul(1_000)),
            transactions,
        });
    }

    frames
}

/// Extracts ordered [`CanonicalBlockFrame`]s from an `op-reth` [`RethChain<OpPrimitives>`].
#[must_use]
pub fn extract_op_block_frames(chain: &RethChain<OpPrimitives>) -> Vec<CanonicalBlockFrame> {
    extract_op_block_frames_filtered(chain, |_, _, _, _, _| true)
}

/// Extracts ascending [`BlockRef`] metadata for every block in an `op-reth`
/// [`RethChain<OpPrimitives>`].
#[must_use]
pub fn extract_op_block_refs(chain: &RethChain<OpPrimitives>) -> Vec<BlockRef> {
    chain
        .blocks_iter()
        .map(|block| {
            let header = block.header();
            BlockRef {
                chain: Chain::Optimism,
                number: header.number(),
                hash: block.hash(),
                parent_hash: header.parent_hash(),
                state_root: header.state_root(),
                timestamp: header.timestamp(),
            }
        })
        .collect()
}

/// Translates a real `op-reth` [`ExExNotification<OpPrimitives>`] into HPM's Reth-free
/// [`ChainFeedEvent`].
#[must_use]
pub fn translate_op_notification_with_lookup<F>(
    notification: &ExExNotification<OpPrimitives>,
    lookup_reverted_to: F,
) -> ChainFeedEvent
where
    F: FnOnce(u64, B256) -> Option<BlockRef>,
{
    match notification {
        ExExNotification::ChainCommitted { new } => ChainFeedEvent::CanonicalCommitted {
            chain: Chain::Optimism,
            blocks: extract_op_block_frames(new),
            diff: Arc::new(extract_op_chain_bundle_diff(new)),
        },
        ExExNotification::ChainReorged { old, new } => ChainFeedEvent::CanonicalReorged {
            chain: Chain::Optimism,
            reverted_blocks: extract_op_block_refs(old),
            committed_blocks: extract_op_block_frames(new),
            new_diff: Arc::new(extract_op_chain_bundle_diff(new)),
        },
        ExExNotification::ChainReverted { old } => {
            let first = old.first();
            let reverted_number = first.number().saturating_sub(1);
            let reverted_hash = first.parent_hash();
            let reverted_to =
                lookup_reverted_to(reverted_number, reverted_hash).unwrap_or(BlockRef {
                    chain: Chain::Optimism,
                    number: reverted_number,
                    hash: reverted_hash,
                    parent_hash: B256::ZERO,
                    state_root: B256::ZERO,
                    timestamp: first.timestamp().saturating_sub(2),
                });
            ChainFeedEvent::CanonicalReverted {
                chain: Chain::Optimism,
                reverted_blocks: extract_op_block_refs(old),
                reverted_to,
            }
        }
    }
}

/// Translates an `op-reth` [`ExExNotification<OpPrimitives>`] using a [`HeaderProvider`] to
/// resolve exact reverted ancestor metadata.
#[must_use]
pub fn translate_op_notification<P>(
    notification: &ExExNotification<OpPrimitives>,
    provider: &P,
) -> ChainFeedEvent
where
    P: HeaderProvider,
{
    translate_op_notification_with_lookup(notification, |reverted_number, reverted_hash| {
        provider
            .sealed_header_by_hash(reverted_hash)
            .ok()
            .flatten()
            .map(|hdr| BlockRef {
                chain: Chain::Optimism,
                number: reverted_number,
                hash: reverted_hash,
                parent_hash: hdr.parent_hash(),
                state_root: hdr.state_root(),
                timestamp: hdr.timestamp(),
            })
    })
}

/// Resolves the post-commit canonical `(block_number, block_hash)` whose `op-reth` MDBX snapshot
/// should be pinned for `"hpm-sentinel"`'s Layer-0 canonical reader.
#[must_use]
pub fn notification_state_pin(notification: &ExExNotification<OpPrimitives>) -> (u64, B256) {
    match notification {
        ExExNotification::ChainCommitted { new } | ExExNotification::ChainReorged { new, .. } => {
            let tip = new.tip();
            (tip.number(), tip.hash())
        }
        ExExNotification::ChainReverted { old } => {
            let first = old.first();
            (first.number().saturating_sub(1), first.parent_hash())
        }
    }
}

/// Resolves the parent-block pre-state `(block_number, parent_hash)` whose `op-reth` MDBX
/// snapshot MUST be pinned for `"hpm-indexer"`'s Channel-3 `evm2` replay (`W2-05`).
///
/// Unlike [`notification_state_pin`] (which returns the post-execution tip for Sentinel Layer 0),
/// Channel 3 replays committed transactions against the block's PRE-state (layered with prior
/// per-block diffs in multi-block batches).
#[must_use]
pub fn indexer_prestate_pin(notification: &ExExNotification<OpPrimitives>) -> (u64, B256) {
    match notification {
        ExExNotification::ChainCommitted { new } => {
            let first = new.first();
            (first.number().saturating_sub(1), first.parent_hash())
        }
        ExExNotification::ChainReorged { old, new } => {
            let anchor = if new.is_empty() {
                old.first()
            } else {
                new.first()
            };
            (anchor.number().saturating_sub(1), anchor.parent_hash())
        }
        ExExNotification::ChainReverted { old } => {
            let first = old.first();
            (first.number().saturating_sub(1), first.parent_hash())
        }
    }
}

/// Builds an Optimism [`ChainSimulator`] anchored to Layer-0 `pin` and the EXACT announced
/// [`ExecutionPayloadBaseV1`] fields (`block_number`, `timestamp`, `base_fee_per_gas`,
/// `fee_recipient`, `prev_randao`, `gas_limit`, `parent_hash`) carried from Flashblock index 0
/// across subblocks `0..=9` (`W2-06`).
///
/// NEVER shifts `timestamp` by `+ 2` across sibling subblocks and NEVER substitutes parent fee,
/// parent `prevrandao`, or `Address::ZERO` beneficiary for the announced base environment.
///
/// # Errors
///
/// Returns an error if `base.base_fee_per_gas` overflows `u64` or `base.timestamp` falls outside
/// the supported Optimism hardfork schedule (`FC-08`).
pub fn build_op_preconf_simulator(
    pin: OverlayPin,
    base: &ExecutionPayloadBaseV1,
) -> eyre::Result<ChainSimulator> {
    let mut header = pin.to_snapshot_header(None);
    header.block_hash = base.parent_hash;
    let next_base_fee = u64::try_from(base.base_fee_per_gas).map_err(|_| {
        eyre::eyre!(
            "OP Flashblocks base_fee_per_gas {} overflows u64 for pending block {}",
            base.base_fee_per_gas,
            base.block_number
        )
    })?;
    let l1_fee_cfg = BaseL1FeeConfig::realistic_offline_post_jovian(base.block_number);
    let mode = SimulationBlockMode::HypotheticalChildBlock {
        next_block_number: base.block_number,
        next_timestamp: base.timestamp,
        next_base_fee: Some(next_base_fee),
    };
    let mut sim = ChainSimulator::for_header(header, mode, base.fee_recipient, l1_fee_cfg)?
        .with_prevrandao(base.prev_randao);
    if base.gas_limit > 0
        && let ChainSimulator::Optimism(ref mut ctx) = sim
    {
        ctx.block_gas_limit = base.gas_limit;
    }
    Ok(sim)
}

/// Builds the [`BlockStartSystemContext`] (`EIP-4788` `parent_beacon_block_root` + `EIP-2935`
/// `parent_hash`) applied at Flashblock index 0 (`W2-06`).
#[must_use]
pub const fn build_op_preconf_system_context(
    base: &ExecutionPayloadBaseV1,
) -> BlockStartSystemContext {
    BlockStartSystemContext {
        parent_beacon_block_root: base.parent_beacon_block_root,
        parent_block_hash: Some(base.parent_hash),
    }
}

const OP_DEPOSIT_TX_TYPE: u8 = 0x7e;
const OP_PARALLEL_RECOVERY_MIN_TXS: usize = 4;
const OP_RECOVERY_MAX_WORKERS: usize = 16;

enum RecoveryJob {
    Senders {
        txs: Vec<Bytes>,
        next_idx: std::sync::atomic::AtomicUsize,
    },
    SuspendedDecode {
        txs: Vec<Bytes>,
        next_idx: std::sync::atomic::AtomicUsize,
    },
}

enum WorkerReply {
    Senders(Vec<(usize, Option<Address>)>),
    SuspendedDecode(Vec<(usize, ScreenedFlashblockTx)>),
}

struct WorkerTask {
    job: Arc<RecoveryJob>,
    reply: std::sync::mpsc::SyncSender<WorkerReply>,
}

struct PoolLease<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for PoolLease<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

struct OpTxRecoveryPool {
    busy: std::sync::atomic::AtomicBool,
    workers: Vec<std::sync::mpsc::SyncSender<WorkerTask>>,
}

fn recover_op_tx_sender(raw_tx: &Bytes) -> Option<Address> {
    let envelope = OpTxEnvelope::decode_2718_exact(raw_tx.as_ref()).ok()?;
    match &envelope {
        OpTxEnvelope::Deposit(sealed) => Some(sealed.from),
        _ => envelope.recover_signer().ok(),
    }
}

fn execute_recovery_job(job: &RecoveryJob) -> WorkerReply {
    match job {
        RecoveryJob::Senders { txs, next_idx } => {
            let mut local = Vec::with_capacity(8);
            loop {
                let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(raw_tx) = txs.get(idx) else {
                    break;
                };
                local.push((idx, recover_op_tx_sender(raw_tx)));
            }
            WorkerReply::Senders(local)
        }
        RecoveryJob::SuspendedDecode { txs, next_idx } => {
            let mut local = Vec::with_capacity(8);
            loop {
                let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(raw_tx) = txs.get(idx) else {
                    break;
                };
                local.push((idx, decode_suspended_item(raw_tx)));
            }
            WorkerReply::SuspendedDecode(local)
        }
    }
}

impl OpTxRecoveryPool {
    fn global() -> &'static Self {
        static POOL: std::sync::OnceLock<OpTxRecoveryPool> = std::sync::OnceLock::new();
        POOL.get_or_init(Self::new)
    }

    fn new() -> Self {
        let desired_total = std::thread::available_parallelism()
            .map_or(1, core::num::NonZeroUsize::get)
            .clamp(1, OP_RECOVERY_MAX_WORKERS);
        let desired_bg = desired_total.saturating_sub(1);
        let mut workers = Vec::with_capacity(desired_bg);

        for worker_id in 0..desired_bg {
            let (tx, rx) = std::sync::mpsc::sync_channel::<WorkerTask>(1);
            let spawn_res = std::thread::Builder::new()
                .name(format!("hpm-op-k256-{worker_id}"))
                .spawn(move || {
                    while let Ok(task) = rx.recv() {
                        let reply = execute_recovery_job(task.job.as_ref());
                        let _ = task.reply.send(reply);
                    }
                });
            if spawn_res.is_ok() {
                workers.push(tx);
            } else {
                break;
            }
        }

        Self {
            busy: std::sync::atomic::AtomicBool::new(false),
            workers,
        }
    }

    fn try_acquire(&self) -> Option<PoolLease<'_>> {
        if self.workers.is_empty() {
            return None;
        }
        self.busy
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .ok()
            .map(|_| PoolLease(&self.busy))
    }

    fn dispatch(
        &self,
        job: &Arc<RecoveryJob>,
        active_bg: usize,
        mut on_reply: impl FnMut(WorkerReply),
    ) {
        let active_bg = active_bg.min(self.workers.len());
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel::<WorkerReply>(active_bg.max(1));
        let mut dispatched = 0usize;
        for worker_tx in self.workers.iter().take(active_bg) {
            if worker_tx
                .send(WorkerTask {
                    job: Arc::clone(job),
                    reply: reply_tx.clone(),
                })
                .is_ok()
            {
                dispatched = dispatched.saturating_add(1);
            }
        }
        drop(reply_tx);

        on_reply(execute_recovery_job(job.as_ref()));
        for _ in 0..dispatched {
            if let Ok(reply) = reply_rx.recv() {
                on_reply(reply);
            }
        }
    }
}

fn try_recover_op_tx_senders_parallel(raw_txs: &[Bytes]) -> Option<Vec<Address>> {
    let non_deposit_count = raw_txs
        .iter()
        .filter(|tx| tx.first() != Some(&OP_DEPOSIT_TX_TYPE))
        .count();
    if non_deposit_count < OP_PARALLEL_RECOVERY_MIN_TXS {
        return None;
    }
    let pool = OpTxRecoveryPool::global();
    let _lease = pool.try_acquire()?;
    let active_bg = (non_deposit_count / 2).min(pool.workers.len()).max(1);
    let txs = raw_txs.iter().map(Bytes::clone).collect();
    let job = Arc::new(RecoveryJob::Senders {
        txs,
        next_idx: std::sync::atomic::AtomicUsize::new(0),
    });

    let mut recovered = vec![None; raw_txs.len()];
    pool.dispatch(&job, active_bg, |reply| {
        if let WorkerReply::Senders(entries) = reply {
            for (idx, addr) in entries {
                if let Some(slot) = recovered.get_mut(idx) {
                    *slot = addr;
                }
            }
        }
    });

    let mut senders = Vec::with_capacity(recovered.len());
    for addr_opt in recovered {
        senders.push(addr_opt?);
    }
    Some(senders)
}

/// Derives a Flashblock subblock [`CoWStateDelta`] overlay using the exact announced
/// [`ExecutionPayloadBaseV1`] environment (`W2-06`).
///
/// - On `preconf_index == 0`, executes block-start system transitions (`EIP-2935`, `EIP-4788`,
///   and OP Stack fork transitions) via [`derive_subblock_overlay_with_senders`] using
///   [`build_op_preconf_system_context`].
/// - On `preconf_index > 0`, replays `raw_txs` incrementally over `prior_preconf` using
///   [`derive_subblock_overlay_with_session`] with the exact same announced `base` simulator
///   environment without re-running block-start transitions.
///
/// # Errors
///
/// Returns an error if simulator construction, block-start system transitions, or transaction
/// execution fails.
pub fn derive_op_flashblock_overlay<B: SimStateRead>(
    pin: OverlayPin,
    base: &ExecutionPayloadBaseV1,
    preconf_index: u32,
    canonical_base: &B,
    prior_preconf: Option<&CoWStateDelta>,
    raw_txs: &[Bytes],
    memory_limit_bytes: u64,
) -> eyre::Result<CoWStateDelta> {
    let sim = build_op_preconf_simulator(pin, base)?;
    let effective_limit = if memory_limit_bytes == 0 {
        DEFAULT_SIM_MEMORY_LIMIT_BYTES
    } else {
        memory_limit_bytes
    };

    if preconf_index == 0 {
        let sys_ctx = build_op_preconf_system_context(base);
        let pre_recovered = try_recover_op_tx_senders_parallel(raw_txs);
        let delta = derive_subblock_overlay_with_senders(
            &sim,
            canonical_base,
            raw_txs,
            pre_recovered.as_deref(),
            effective_limit,
            sys_ctx,
        )?;
        return Ok(delta);
    }

    if raw_txs.is_empty() {
        return Ok(CoWStateDelta::new());
    }

    let pre_recovered = try_recover_op_tx_senders_parallel(raw_txs);
    let layered = LayeredOverlayDb::with_layers(canonical_base, prior_preconf, None, None);
    let mut session =
        Evm2ReplaySession::new(sim.with_memory_limit_bytes(effective_limit), &layered);
    derive_subblock_overlay_with_session(
        &mut session,
        raw_txs,
        pre_recovered.as_deref(),
        effective_limit,
        None,
    )?;
    Ok(session.into_delta())
}

/// Builds an Optimism Flashblocks [`ChainFeeEnvironment`] from the effective L2 base fee,
/// timestamp, and block number (`W2-01`).
#[must_use]
pub fn build_op_flashblocks_fee_env(
    l2_base_fee_wei: u128,
    block_timestamp: u64,
    block_number: u64,
) -> ChainFeeEnvironment {
    let l1_info = match BaseL1FeeConfig::realistic_offline_post_jovian(block_number) {
        BaseL1FeeConfig::Explicit(info) => Some(info.as_ref().clone()),
        BaseL1FeeConfig::LoadFromPredeploy => None,
    };
    ChainFeeEnvironment::OptimismFlashblocks {
        l2_base_fee_wei,
        da_model: RollupDaModel::OpStack {
            l1_base_fee_wei: 2_000_000_000,
            blob_base_fee_wei: 1_000_000,
            base_fee_scalar: 2_269,
            blob_fee_scalar: 1_055_762,
            is_fjord: true,
            operator_fee_scalar: 2,
            operator_fee_constant: 1_000,
        },
        l1_block_info: l1_info,
        upgrade: BaseUpgradeId::Jovian,
        block_timestamp,
    }
}

/// Outcome recorded for one `(tx_hash, position_key)` evaluation driven through
/// [`SentinelEngine::evaluate_candidate_tx`] (`W2-01`).
#[derive(Clone, Debug)]
pub struct OpSentinelEvalRecord {
    /// Evaluated candidate transaction hash (or triggering risk signal tx hash).
    pub tx_hash: B256,
    /// Monitored position identifier evaluated.
    pub position_key: B256,
    /// End-to-end [`CandidateEvalOutcome`] returned by [`SentinelEngine::evaluate_candidate_tx`].
    pub outcome: CandidateEvalOutcome,
}

/// Structured outcome of handling an [`IndexerIpcEvent`] inside `"hpm-sentinel"`, combining
/// [`SentinelEngine::on_indexer_event`] with live [`SentinelEngine::evaluate_candidate_tx`]
/// evaluation of fired risk signals (`W2-01`).
#[derive(Clone, Debug)]
pub struct OpIndexerEventDispatchResult {
    /// Immediate [`IndexerEventOutcome`] returned by [`SentinelEngine::on_indexer_event`].
    pub indexer_outcome: IndexerEventOutcome,
    /// Live [`SentinelEngine::evaluate_candidate_tx`] outcomes produced when a risk signal fired.
    pub eval_records: Vec<OpSentinelEvalRecord>,
}

/// Result of applying a single 200 ms Optimism Flashblocks payload to `hpm-sentinel`.
#[derive(Clone, Debug)]
pub enum FlashblocksApplyResult {
    /// Subblock passed sequence validation, drove its candidate transactions through live
    /// [`SentinelEngine::evaluate_candidate_tx`], and executed via local `evm2`
    /// `derive_subblock_overlay`.
    Applied {
        /// Underlying Layer-1 overlay apply outcome from [`SentinelEngine::on_chain_event`].
        outcome: Box<ChainEventOutcome>,
        /// Live Sentinel evaluation records produced for candidate transactions in this subblock.
        eval_records: Vec<OpSentinelEvalRecord>,
    },
    /// Subblock failed parent-hash or contiguous `(payload_id, index 0..10)` validation
    /// (`DiagCode::W9152`); Layer-1 overlay was cleared and canonical Layer-0 timestamp restored.
    Discontinuity {
        /// Diagnostic warning code ([`hpm_domain::DiagCode::W9152`]).
        code: hpm_domain::DiagCode,
        /// Human-readable discontinuity detail.
        reason: String,
    },
}

struct DecodedOpCandidateTx {
    tx_hash: B256,
    from: Address,
    to: Option<Address>,
    input: Bytes,
    gas_limit: u64,
    access_list_addresses: SmallVec<[Address; 4]>,
    access_list_slots: SmallVec<[(Address, B256); 4]>,
}

fn decode_op_candidate_tx(raw_eip2718: &Bytes) -> Option<DecodedOpCandidateTx> {
    let envelope = OpTxEnvelope::decode_2718_exact(raw_eip2718.as_ref()).ok()?;
    let from = match &envelope {
        OpTxEnvelope::Deposit(sealed) => sealed.from,
        _ => envelope.recover_signer().ok()?,
    };
    let tx_hash = match &envelope {
        OpTxEnvelope::Deposit(_) => keccak256(raw_eip2718.as_ref()),
        _ => B256::new(*envelope.tx_hash()),
    };
    let to = envelope.to();
    let input = Bytes::copy_from_slice(envelope.input());
    let gas_limit = envelope.gas_limit();
    let mut access_list_addresses = SmallVec::new();
    let mut access_list_slots = SmallVec::new();
    if let Some(list) = envelope.access_list() {
        for item in list.iter() {
            access_list_addresses.push(item.address);
            for &slot in &item.storage_keys {
                access_list_slots.push((item.address, slot));
            }
        }
    }
    Some(DecodedOpCandidateTx {
        tx_hash,
        from,
        to,
        input,
        gas_limit,
        access_list_addresses,
        access_list_slots,
    })
}

enum ScreenedFlashblockTx {
    Undecodable,
    Skipped,
    Admitted(Box<DecodedOpCandidateTx>),
}

fn screen_single_flashblock_tx(
    raw_eip2718: &Bytes,
    watchlist: &WatchlistRegistry,
    onnx_mode: OnnxAssistMode,
) -> ScreenedFlashblockTx {
    let Ok(envelope) = OpTxEnvelope::decode_2718_exact(raw_eip2718.as_ref()) else {
        return ScreenedFlashblockTx::Undecodable;
    };
    let from = match &envelope {
        OpTxEnvelope::Deposit(sealed) => sealed.from,
        _ => match envelope.recover_signer() {
            Ok(signer) => signer,
            Err(_) => return ScreenedFlashblockTx::Undecodable,
        },
    };
    let to = envelope.to();
    let input_slice = envelope.input();
    let gas_limit = envelope.gas_limit();
    let mut access_list_addresses: SmallVec<[Address; 4]> = SmallVec::new();
    let mut access_list_slots: SmallVec<[(Address, B256); 4]> = SmallVec::new();
    if let Some(list) = envelope.access_list() {
        for item in list.iter() {
            access_list_addresses.push(item.address);
            for &slot in &item.storage_keys {
                access_list_slots.push((item.address, slot));
            }
        }
    }
    let summary = CandidateTxSummary {
        tx_hash: B256::ZERO,
        from,
        to,
        input: input_slice,
        gas_limit,
        access_list_addresses: &access_list_addresses,
        access_list_slots: &access_list_slots,
        target_code_len: 0,
        target_age_blocks: u64::MAX,
        is_eip7702_delegated: false,
    };
    match watchlist.filter_tx(&summary) {
        PrefilterDecision::Skip => ScreenedFlashblockTx::Skipped,
        PrefilterDecision::ProbeOnnxTierA { .. } if onnx_mode == OnnxAssistMode::Disabled => {
            ScreenedFlashblockTx::Skipped
        }
        PrefilterDecision::AdmitDirect { .. } | PrefilterDecision::ProbeOnnxTierA { .. } => {
            let tx_hash = match &envelope {
                OpTxEnvelope::Deposit(_) => keccak256(raw_eip2718.as_ref()),
                _ => B256::new(*envelope.tx_hash()),
            };
            ScreenedFlashblockTx::Admitted(Box::new(DecodedOpCandidateTx {
                tx_hash,
                from,
                to,
                input: Bytes::copy_from_slice(input_slice),
                gas_limit,
                access_list_addresses,
                access_list_slots,
            }))
        }
    }
}

fn flashblock_screen_worker_count(tx_count: usize) -> usize {
    static MAX_WORKERS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let max_workers = *MAX_WORKERS.get_or_init(|| {
        std::thread::available_parallelism()
            .map_or(1, core::num::NonZeroUsize::get)
            .clamp(1, 8)
    });
    tx_count.div_ceil(8).min(max_workers).max(1)
}

fn screen_flashblock_txs(
    txs_raw_rlp: &[Bytes],
    watchlist: &WatchlistRegistry,
    onnx_mode: OnnxAssistMode,
) -> Vec<(usize, ScreenedFlashblockTx)> {
    let workers = if txs_raw_rlp.len() >= 16 {
        flashblock_screen_worker_count(txs_raw_rlp.len())
    } else {
        1
    };
    if workers <= 1 {
        let mut out = Vec::new();
        for (idx, raw_tx) in txs_raw_rlp.iter().enumerate() {
            let screened = screen_single_flashblock_tx(raw_tx, watchlist, onnx_mode);
            if !matches!(screened, ScreenedFlashblockTx::Skipped) {
                out.push((idx, screened));
            }
        }
        return out;
    }

    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let mut buckets: Vec<Vec<(usize, ScreenedFlashblockTx)>> =
        (0..workers).map(|_| Vec::new()).collect();
    std::thread::scope(|scope| {
        for bucket in &mut buckets {
            let next_ref = &next_idx;
            scope.spawn(move || {
                loop {
                    let idx = next_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(raw_tx) = txs_raw_rlp.get(idx) else {
                        break;
                    };
                    let screened = screen_single_flashblock_tx(raw_tx, watchlist, onnx_mode);
                    if !matches!(screened, ScreenedFlashblockTx::Skipped) {
                        bucket.push((idx, screened));
                    }
                }
            });
        }
    });

    let total: usize = buckets.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for mut bucket in buckets {
        out.append(&mut bucket);
    }
    out.sort_unstable_by_key(|(idx, _)| *idx);
    out
}

fn decode_suspended_item(raw_tx: &Bytes) -> ScreenedFlashblockTx {
    decode_op_candidate_tx(raw_tx).map_or(ScreenedFlashblockTx::Undecodable, |decoded| {
        ScreenedFlashblockTx::Admitted(Box::new(decoded))
    })
}

fn decode_all_flashblock_txs_suspended(
    txs_raw_rlp: &[Bytes],
) -> Vec<(usize, ScreenedFlashblockTx)> {
    if txs_raw_rlp.len() >= OP_PARALLEL_RECOVERY_MIN_TXS {
        let pool = OpTxRecoveryPool::global();
        if let Some(_lease) = pool.try_acquire() {
            let active_bg = (txs_raw_rlp.len() / 2).min(pool.workers.len()).max(1);
            let txs = txs_raw_rlp.iter().map(Bytes::clone).collect();
            let job = Arc::new(RecoveryJob::SuspendedDecode {
                txs,
                next_idx: std::sync::atomic::AtomicUsize::new(0),
            });
            let mut slots: Vec<Option<ScreenedFlashblockTx>> =
                (0..txs_raw_rlp.len()).map(|_| None).collect();
            pool.dispatch(&job, active_bg, |reply| {
                if let WorkerReply::SuspendedDecode(entries) = reply {
                    for (idx, item) in entries {
                        if let Some(slot) = slots.get_mut(idx) {
                            *slot = Some(item);
                        }
                    }
                }
            });
            return slots
                .into_iter()
                .enumerate()
                .map(|(idx, opt)| (idx, opt.unwrap_or(ScreenedFlashblockTx::Undecodable)))
                .collect();
        }
    }

    txs_raw_rlp
        .iter()
        .enumerate()
        .map(|(idx, raw_tx)| (idx, decode_suspended_item(raw_tx)))
        .collect()
}

fn collect_admitted_flashblock_txs(
    engine: &SentinelEngine,
    block_number: u64,
    txs_raw_rlp: &[Bytes],
    eval_cfg: &OpSentinelEvalConfig,
) -> Vec<(usize, Box<DecodedOpCandidateTx>)> {
    if txs_raw_rlp.is_empty() || eval_cfg.monitored_positions.is_empty() {
        return Vec::new();
    }
    let raw_admitted = if engine.is_suspended_for_reorg_sync() {
        decode_all_flashblock_txs_suspended(txs_raw_rlp)
    } else {
        screen_flashblock_txs(
            txs_raw_rlp,
            engine.watchlist(),
            engine.policy().onnx_assist.mode,
        )
    };
    let mut admitted = Vec::with_capacity(raw_admitted.len());
    for (idx, screened) in raw_admitted {
        match screened {
            ScreenedFlashblockTx::Admitted(decoded) => admitted.push((idx, decoded)),
            ScreenedFlashblockTx::Undecodable => {
                debug!(
                    target: "hpm::op_reth::sentinel",
                    block_number,
                    "skipping undecodable Flashblock transaction during live Sentinel screening"
                );
            }
            ScreenedFlashblockTx::Skipped => {}
        }
    }
    admitted
}

async fn evaluate_admitted_flashblock_txs(
    engine: &mut SentinelEngine,
    base: &ExecutionPayloadBaseV1,
    sim: &ChainSimulator,
    txs_raw_rlp: &[Bytes],
    admitted: Vec<(usize, Box<DecodedOpCandidateTx>)>,
    now_unix_secs: u64,
    eval_cfg: &OpSentinelEvalConfig,
) -> Vec<OpSentinelEvalRecord> {
    let fee_env = build_op_flashblocks_fee_env(
        u128::from(sim.base_fee()),
        base.timestamp,
        base.block_number,
    );
    let mut records = Vec::new();
    for (tx_idx, decoded) in admitted {
        let Some(raw_tx) = txs_raw_rlp.get(tx_idx) else {
            continue;
        };

        for pos in &eval_cfg.monitored_positions {
            let eval_ctx = CandidateEvalContext {
                position_key: pos.position_key,
                holder: pos.holder,
                confirmation_tier: ConfirmationTier::Tier1SequencerPreconf,
                now_unix_secs,
                tx_summary: CandidateTxSummary {
                    tx_hash: decoded.tx_hash,
                    from: decoded.from,
                    to: decoded.to,
                    input: decoded.input.as_ref(),
                    gas_limit: decoded.gas_limit,
                    access_list_addresses: &decoded.access_list_addresses,
                    access_list_slots: &decoded.access_list_slots,
                    target_code_len: 0,
                    target_age_blocks: u64::MAX,
                    is_eip7702_delegated: false,
                },
                raw_calldata: decoded.input.as_ref(),
                target_code: &[],
                tx_input: CounterfactualTxInput::RawEip2718 {
                    tx_hash: decoded.tx_hash,
                    raw_eip2718: Bytes::clone(raw_tx),
                    sender_override: Some(decoded.from),
                },
                chain_sim: sim.share(),
                probes: &pos.probes,
                fee_env: &fee_env,
                native_price: eval_cfg.native_price,
                forgone_yield_base: pos.forgone_yield_base,
                reentry_gas_limit: pos.reentry_gas_limit,
                base_p_material_bps: eval_cfg.base_p_material_bps,
                bid_tiers: &eval_cfg.bid_tiers,
                frontrun_preservation: FrontrunPreservation::DoesNotPreserve,
                standalone_credibility: None,
                guard_v2_address: eval_cfg.guard_v2_address,
            };

            match engine.evaluate_candidate_tx(&eval_ctx).await {
                Ok(outcome) => {
                    log_eval_outcome("flashblock", decoded.tx_hash, pos.position_key, &outcome);
                    if !matches!(outcome, CandidateEvalOutcome::SkippedByPrefilter) {
                        records.push(OpSentinelEvalRecord {
                            tx_hash: decoded.tx_hash,
                            position_key: pos.position_key,
                            outcome,
                        });
                    }
                }
                Err(err) => {
                    warn!(
                        target: "hpm::op_reth::sentinel",
                        tx_hash = %decoded.tx_hash,
                        position_key = %pos.position_key,
                        error = %err,
                        "live Flashblock Sentinel evaluation returned non-fatal error"
                    );
                }
            }
        }
    }

    records
}

fn log_eval_outcome(
    source: &'static str,
    tx_hash: B256,
    position_key: B256,
    outcome: &CandidateEvalOutcome,
) {
    match outcome {
        CandidateEvalOutcome::DispatchedTier0Webhook { payload, .. } => {
            warn!(
                target: "hpm::op_reth::sentinel",
                source,
                tx_hash = %tx_hash,
                position_key = %position_key,
                intent_seq = payload.intent_seq,
                unwind_pct_bps = payload.unwind_pct_bps,
                "OP Sentinel dispatched Tier-0 protection webhook"
            );
        }
        CandidateEvalOutcome::DispatchedGuardianIntent { intent, ack, .. } => {
            warn!(
                target: "hpm::op_reth::sentinel",
                source,
                tx_hash = %tx_hash,
                position_key = %position_key,
                intent_seq = intent.intent_seq,
                status = ?ack.status,
                "OP Sentinel dispatched authenticated Guardian trigger intent"
            );
        }
        CandidateEvalOutcome::SuppressedAlertOnly { reason, .. } => {
            warn!(
                target: "hpm::op_reth::sentinel",
                source,
                tx_hash = %tx_hash,
                position_key = %position_key,
                reason = ?reason,
                "OP Sentinel trigger fired and suppressed to AlertOnly"
            );
        }
        CandidateEvalOutcome::SuspendedForReorgResync
        | CandidateEvalOutcome::SkippedByPrefilter
        | CandidateEvalOutcome::SkippedByTierA { .. }
        | CandidateEvalOutcome::NoTriggerFired { .. } => {}
    }
}

fn extract_risk_signal_target(kind: &ProtocolRiskKind) -> Address {
    match kind {
        ProtocolRiskKind::ProxyImplementationChanged { contract, .. }
        | ProtocolRiskKind::BridgeRiskStateChanged { contract, .. }
        | ProtocolRiskKind::MetamorphicOrSelfdestructDetected { contract, .. } => {
            contract.to_address()
        }
        ProtocolRiskKind::BeaconImplementationChanged { beacon, .. } => beacon.to_address(),
        ProtocolRiskKind::DiamondFacetCut { diamond, .. } => diamond.to_address(),
        ProtocolRiskKind::ProtocolPausedOrCapChanged { target, .. }
        | ProtocolRiskKind::GovernanceTimelockEvent { target, .. } => target.to_address(),
        ProtocolRiskKind::OracleAnomaly { oracle, .. } => oracle.to_address(),
        ProtocolRiskKind::UnexpectedEip7702Delegation { account, .. } => account.to_address(),
    }
}

fn build_canonical_replay_sim(pin: OverlayPin) -> eyre::Result<ChainSimulator> {
    let header = pin.to_snapshot_header(None);
    let l1_fee_cfg = BaseL1FeeConfig::realistic_offline_post_jovian(pin.canonical_block_number);
    let sim = ChainSimulator::for_header(
        header,
        SimulationBlockMode::HistoricalReplay,
        Address::ZERO,
        l1_fee_cfg,
    )?
    .with_prevrandao(pin.prevrandao);
    Ok(sim)
}

/// Clears any applied Layer-1 Flashblock overlay inside `engine` and restores the canonical
/// Layer-0 `effective_timestamp` / `effective_timestamp_ms` without mutating `reorg_epoch`,
/// suspending dispatch, or touching canonical checkpoints (`W2-07`).
pub async fn clear_sentinel_flashblock_overlay(
    engine: &mut SentinelEngine,
    canonical_pin: OverlayPin,
    now_unix_secs: u64,
) {
    let current_pin = engine.overlay_pin();
    let restore_ts_ms = canonical_pin
        .effective_timestamp_ms
        .unwrap_or_else(|| canonical_pin.effective_timestamp.saturating_mul(1_000));
    let needs_reset = current_pin.preconf_index.is_some()
        || current_pin.effective_timestamp != canonical_pin.effective_timestamp;
    if !needs_reset {
        return;
    }

    let canonical_sim = match build_canonical_replay_sim(canonical_pin) {
        Ok(sim) => sim,
        Err(err) => {
            warn!(
                target: "hpm::op_reth::sentinel",
                block_number = canonical_pin.canonical_block_number,
                error = %err,
                "failed to construct canonical replay simulator while resetting Layer-1 overlay"
            );
            return;
        }
    };

    // Step 1: Restore canonical Layer-0 effective_timestamp / effective_timestamp_ms via an empty
    // index-0 subblock anchor (sets `pin.effective_timestamp = restore_ts_ms / 1_000`).
    let _ = engine
        .on_chain_event(
            ChainFeedEvent::PreconfDelta {
                chain: Chain::Optimism,
                parent_block_hash: canonical_pin.canonical_block_hash,
                payload_id: B256::ZERO,
                preconf_index: 0,
                timestamp_ms: restore_ts_ms,
                txs_raw_rlp: Vec::new(),
            },
            None,
            Some(&canonical_sim),
            now_unix_secs,
        )
        .await;

    // Step 2: Immediately clear Layer-1 preconf overlay (`preconf = None`, `preconf_index = None`)
    // and evict Layer-2 mempool + pre-probe cache while keeping canonical Layer-0 timestamp intact.
    let _ = engine
        .on_chain_event(
            ChainFeedEvent::PreconfDelta {
                chain: Chain::Optimism,
                parent_block_hash: canonical_pin.canonical_block_hash,
                payload_id: B256::ZERO,
                preconf_index: MAX_PRECONF_SUBBLOCK_COUNT,
                timestamp_ms: restore_ts_ms,
                txs_raw_rlp: Vec::new(),
            },
            None,
            Some(&canonical_sim),
            now_unix_secs,
        )
        .await;
}

fn canonical_pin_from_validator(
    validator: &FlashblocksSequenceValidator,
    current_pin: OverlayPin,
) -> OverlayPin {
    let mut restored = current_pin;
    restored.preconf_index = None;
    if let Some(ts) = validator.canonical_timestamp() {
        restored.effective_timestamp = ts;
        restored.effective_timestamp_ms = validator
            .canonical_timestamp_ms()
            .or_else(|| Some(ts.saturating_mul(1_000)));
    }
    restored
}

/// Drives a single incoming Optimism [`FlashblocksPayloadV1`] through
/// [`FlashblocksSequenceValidator`], evaluates every candidate transaction live through
/// [`SentinelEngine::evaluate_candidate_tx`] (`W2-01`), and applies the subblock onto Layer 1
/// using the exact announced `base` environment (`W2-06`).
///
/// Clears Sentinel's Layer-1 overlay and restores the canonical Layer-0 pin/timestamp on ANY
/// validator discontinuity or derivation error (`W2-07`). Never mutates canonical `redb`
/// checkpoints and NEVER advances `FinishedHeight`!
///
/// # Errors
///
/// Returns an error if constructing the Optimism `ChainSimulator` or executing local `evm2`
/// derivation fails (after clearing Layer-1 state and restoring canonical Layer-0 timestamp).
pub async fn apply_flashblock_to_sentinel_with_eval(
    validator: &mut FlashblocksSequenceValidator,
    engine: &mut SentinelEngine,
    payload: FlashblocksPayloadV1,
    now_unix_secs: u64,
    eval_cfg: &OpSentinelEvalConfig,
) -> eyre::Result<FlashblocksApplyResult> {
    let current_pin = engine.overlay_pin();
    if current_pin.preconf_index.is_none() {
        validator.remember_canonical_timestamp(
            current_pin.effective_timestamp,
            current_pin.effective_timestamp_ms,
        );
    }
    let canonical_pin = canonical_pin_from_validator(validator, current_pin);

    match validator.validate_and_translate(payload) {
        FlashblocksValidationOutcome::Discontinuity { code, reason } => {
            warn!(
                target: "hpm::op_reth::sentinel",
                code = %code,
                reason = %reason,
                "OP Flashblocks discontinuity detected; clearing Layer-1 overlay and restoring canonical Layer-0 pin"
            );
            clear_sentinel_flashblock_overlay(engine, canonical_pin, now_unix_secs).await;
            Ok(FlashblocksApplyResult::Discontinuity { code, reason })
        }
        FlashblocksValidationOutcome::Accepted(event) => {
            let Some(active_base) = validator.active_base().cloned() else {
                validator.invalidate_sequence();
                clear_sentinel_flashblock_overlay(engine, canonical_pin, now_unix_secs).await;
                eyre::bail!("OP Flashblocks validator accepted subblock without active base");
            };

            let sim = match build_op_preconf_simulator(canonical_pin, &active_base) {
                Ok(sim) => sim,
                Err(err) => {
                    validator.invalidate_sequence();
                    clear_sentinel_flashblock_overlay(engine, canonical_pin, now_unix_secs).await;
                    return Err(err);
                }
            };

            let eval_records = {
                let raw_txs: &[Bytes] = match event.as_ref() {
                    ChainFeedEvent::PreconfDelta { txs_raw_rlp, .. } => txs_raw_rlp.as_slice(),
                    _ => &[],
                };
                let admitted = collect_admitted_flashblock_txs(
                    engine,
                    active_base.block_number,
                    raw_txs,
                    eval_cfg,
                );
                if admitted.is_empty() {
                    Vec::new()
                } else {
                    Box::pin(evaluate_admitted_flashblock_txs(
                        engine,
                        &active_base,
                        &sim,
                        raw_txs,
                        admitted,
                        now_unix_secs,
                        eval_cfg,
                    ))
                    .await
                }
            };

            match engine
                .on_chain_event(*event, None, Some(&sim), now_unix_secs)
                .await
            {
                Ok(ChainEventOutcome::PreconfProcessed {
                    outcome: hpm_exex_core::PreconfApplyOutcome::Discontinuity { code, reason },
                    ..
                }) => {
                    validator.invalidate_sequence();
                    clear_sentinel_flashblock_overlay(engine, canonical_pin, now_unix_secs).await;
                    Ok(FlashblocksApplyResult::Discontinuity { code, reason })
                }
                Ok(outcome) => Ok(FlashblocksApplyResult::Applied {
                    outcome: Box::new(outcome),
                    eval_records,
                }),
                Err(err) => {
                    validator.invalidate_sequence();
                    clear_sentinel_flashblock_overlay(engine, canonical_pin, now_unix_secs).await;
                    Err(err.into())
                }
            }
        }
    }
}

/// Convenience wrapper over [`apply_flashblock_to_sentinel_with_eval`] using default
/// [`OpSentinelEvalConfig`].
///
/// # Errors
///
/// Propagates simulator construction or local `evm2` derivation failures after clearing Layer 1.
pub async fn apply_flashblock_to_sentinel(
    validator: &mut FlashblocksSequenceValidator,
    engine: &mut SentinelEngine,
    payload: FlashblocksPayloadV1,
    now_unix_secs: u64,
) -> eyre::Result<FlashblocksApplyResult> {
    apply_flashblock_to_sentinel_with_eval(
        validator,
        engine,
        payload,
        now_unix_secs,
        &OpSentinelEvalConfig::default(),
    )
    .await
}

struct RiskSignalCandidateParts {
    from: Address,
    to: Option<Address>,
    input: Bytes,
    gas_limit: u64,
    access_list_addresses: SmallVec<[Address; 4]>,
    access_list_slots: SmallVec<[(Address, B256); 4]>,
    tx_input: CounterfactualTxInput,
}

fn build_risk_signal_candidate_parts(
    signal_tx_hash: B256,
    target_addr: Address,
    base_fee_wei: u128,
    probe_caller: Address,
    prestate_tx: Option<&RawCommittedTx>,
    decoded_prestate: Option<&DecodedOpCandidateTx>,
) -> RiskSignalCandidateParts {
    if let (Some(raw_tx), Some(decoded)) = (prestate_tx, decoded_prestate) {
        return RiskSignalCandidateParts {
            from: raw_tx.sender,
            to: raw_tx.to.or(decoded.to).or(Some(target_addr)),
            input: Bytes::clone(&decoded.input),
            gas_limit: decoded.gas_limit,
            access_list_addresses: decoded.access_list_addresses.clone(),
            access_list_slots: decoded.access_list_slots.clone(),
            tx_input: CounterfactualTxInput::RawEip2718 {
                tx_hash: signal_tx_hash,
                raw_eip2718: Bytes::clone(&raw_tx.raw_eip2718),
                sender_override: Some(raw_tx.sender),
            },
        };
    }

    let req = ReplayTxRequest::eip1559_call(
        probe_caller,
        target_addr,
        U256::ZERO,
        Bytes::new(),
        0,
        250_000,
        base_fee_wei,
        0,
    );
    RiskSignalCandidateParts {
        from: probe_caller,
        to: Some(target_addr),
        input: Bytes::new(),
        gas_limit: 250_000,
        access_list_addresses: SmallVec::new(),
        access_list_slots: SmallVec::new(),
        tx_input: CounterfactualTxInput::Structured {
            tx_hash: signal_tx_hash,
            request: Box::new(req),
        },
    }
}

struct RiskSignalEvalEnv<'a> {
    signal_tx_hash: B256,
    now_unix_secs: u64,
    sim: &'a ChainSimulator,
    fee_env: &'a ChainFeeEnvironment,
    eval_cfg: &'a OpSentinelEvalConfig,
}

async fn evaluate_risk_signal_for_position(
    engine: &mut SentinelEngine,
    pos: &OpMonitoredPosition,
    parts: RiskSignalCandidateParts,
    env: &RiskSignalEvalEnv<'_>,
) -> Option<OpSentinelEvalRecord> {
    let eval_ctx = CandidateEvalContext {
        position_key: pos.position_key,
        holder: pos.holder,
        confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
        now_unix_secs: env.now_unix_secs,
        tx_summary: CandidateTxSummary {
            tx_hash: env.signal_tx_hash,
            from: parts.from,
            to: parts.to,
            input: parts.input.as_ref(),
            gas_limit: parts.gas_limit,
            access_list_addresses: &parts.access_list_addresses,
            access_list_slots: &parts.access_list_slots,
            target_code_len: 0,
            target_age_blocks: u64::MAX,
            is_eip7702_delegated: false,
        },
        raw_calldata: parts.input.as_ref(),
        target_code: &[],
        tx_input: parts.tx_input,
        chain_sim: env.sim.share(),
        probes: &pos.probes,
        fee_env: env.fee_env,
        native_price: env.eval_cfg.native_price,
        forgone_yield_base: pos.forgone_yield_base,
        reentry_gas_limit: pos.reentry_gas_limit,
        base_p_material_bps: env.eval_cfg.base_p_material_bps,
        bid_tiers: &env.eval_cfg.bid_tiers,
        frontrun_preservation: FrontrunPreservation::DoesNotPreserve,
        standalone_credibility: None,
        guard_v2_address: env.eval_cfg.guard_v2_address,
    };

    match engine.evaluate_candidate_tx(&eval_ctx).await {
        Ok(outcome) => {
            log_eval_outcome(
                "indexer_risk_signal",
                env.signal_tx_hash,
                pos.position_key,
                &outcome,
            );
            (!matches!(outcome, CandidateEvalOutcome::SkippedByPrefilter)).then_some(
                OpSentinelEvalRecord {
                    tx_hash: env.signal_tx_hash,
                    position_key: pos.position_key,
                    outcome,
                },
            )
        }
        Err(err) => {
            warn!(
                target: "hpm::op_reth::sentinel",
                tx_hash = %env.signal_tx_hash,
                position_key = %pos.position_key,
                error = %err,
                "live indexer risk-signal Sentinel evaluation returned non-fatal error"
            );
            None
        }
    }
}

async fn evaluate_fired_risk_signal<F>(
    engine: &mut SentinelEngine,
    signal: &ProtocolRiskSignal,
    now_unix_secs: u64,
    eval_cfg: &OpSentinelEvalConfig,
    lookup_committed_tx: F,
) -> Vec<OpSentinelEvalRecord>
where
    F: Fn(B256) -> Option<RawCommittedTx>,
{
    if eval_cfg.monitored_positions.is_empty() {
        return Vec::new();
    }

    let pin = engine.overlay_pin();
    let Ok(sim) = build_canonical_replay_sim(pin) else {
        warn!(
            target: "hpm::op_reth::sentinel",
            block_number = pin.canonical_block_number,
            "failed to build canonical simulator for fired indexer risk signal"
        );
        return Vec::new();
    };
    let fee_env = build_op_flashblocks_fee_env(
        u128::from(sim.base_fee()),
        pin.effective_timestamp,
        pin.canonical_block_number,
    );
    let signal_tx_hash = signal.tx_hash.to_b256();
    let target_addr = extract_risk_signal_target(&signal.kind);
    let prestate_tx = if pin.canonical_block_number < signal.block_number {
        lookup_committed_tx(signal_tx_hash)
    } else {
        None
    };
    let decoded_prestate = prestate_tx
        .as_ref()
        .and_then(|tx| decode_op_candidate_tx(&tx.raw_eip2718));

    let sim = if prestate_tx.is_some() || eval_cfg.probe_caller != DEFAULT_VIEW_CALLER {
        sim
    } else {
        let mut probe_sim = sim;
        if let ChainSimulator::Optimism(ref mut ctx) = probe_sim {
            ctx.base_fee = 0;
        }
        probe_sim
    };

    let env = RiskSignalEvalEnv {
        signal_tx_hash,
        now_unix_secs,
        sim: &sim,
        fee_env: &fee_env,
        eval_cfg,
    };
    let mut records = Vec::new();
    for pos in &eval_cfg.monitored_positions {
        let parts = build_risk_signal_candidate_parts(
            signal_tx_hash,
            target_addr,
            u128::from(sim.base_fee()),
            eval_cfg.probe_caller,
            prestate_tx.as_ref(),
            decoded_prestate.as_ref(),
        );
        if let Some(rec) = evaluate_risk_signal_for_position(engine, pos, parts, &env).await {
            records.push(rec);
        }
    }

    records
}

/// Processes a single incoming [`IndexerIpcEvent`] from `"hpm-indexer"` through
/// [`SentinelEngine::on_indexer_event`], and whenever a [`ProtocolRiskSignal`] fires a
/// deterministic policy trigger, drives it live through [`SentinelEngine::evaluate_candidate_tx`]
/// (`W2-01`).
///
/// # Errors
///
/// Propagates integrity or schema errors from [`SentinelEngine::on_indexer_event`].
pub async fn handle_op_indexer_event_with_sentinel<F>(
    engine: &mut SentinelEngine,
    event: IndexerIpcEvent,
    now_unix_secs: u64,
    eval_cfg: &OpSentinelEvalConfig,
    lookup_committed_tx: F,
) -> eyre::Result<OpIndexerEventDispatchResult>
where
    F: Fn(B256) -> Option<RawCommittedTx>,
{
    let risk_signal = match &event {
        IndexerIpcEvent::ProtocolRiskSignal(sig) => Some(sig.clone()),
        _ => None,
    };

    let indexer_outcome = engine.on_indexer_event(event)?;
    let eval_records = match (&indexer_outcome, risk_signal.as_ref()) {
        (
            IndexerEventOutcome::RiskSignalEvaluated {
                fired_trigger: Some(_),
            },
            Some(signal),
        ) => {
            evaluate_fired_risk_signal(engine, signal, now_unix_secs, eval_cfg, lookup_committed_tx)
                .await
        }
        _ => Vec::new(),
    };

    Ok(OpIndexerEventDispatchResult {
        indexer_outcome,
        eval_records,
    })
}

fn resolve_head_block_ref<P>(provider: &P, head: BlockNumHash) -> (BlockRef, u128, B256)
where
    P: HeaderProvider,
{
    if let Ok(Some(hdr)) = provider.sealed_header_by_hash(head.hash) {
        let block_ref = BlockRef {
            chain: Chain::Optimism,
            number: head.number,
            hash: head.hash,
            parent_hash: hdr.parent_hash(),
            state_root: hdr.state_root(),
            timestamp: hdr.timestamp(),
        };
        let base_fee = hdr.base_fee_per_gas().map_or(0, u128::from);
        let prevrandao = hdr.mix_hash().unwrap_or(B256::ZERO);
        return (block_ref, base_fee, prevrandao);
    }

    (
        BlockRef {
            chain: Chain::Optimism,
            number: head.number,
            hash: head.hash,
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: current_unix_secs(),
        },
        0,
        B256::ZERO,
    )
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn empty_bundle_diff() -> &'static Arc<BundleDiffView> {
    static EMPTY: OnceLock<Arc<BundleDiffView>> = OnceLock::new();
    EMPTY.get_or_init(|| Arc::new(BundleDiffView::default()))
}

/// Extracts header-only [`CanonicalBlockFrame`]s (`transactions: Vec::new()`) for
/// `"hpm-sentinel"`, since [`SentinelEngine::on_chain_event`] never inspects
/// `CanonicalBlockFrame::transactions`.
fn extract_op_header_only_block_frames(
    chain: &RethChain<OpPrimitives>,
) -> Vec<CanonicalBlockFrame> {
    let mut frames = Vec::with_capacity(chain.len());
    for block in chain.blocks_iter() {
        let header = block.header();
        frames.push(CanonicalBlockFrame {
            header: BlockRef {
                chain: Chain::Optimism,
                number: header.number(),
                hash: block.hash(),
                parent_hash: header.parent_hash(),
                state_root: header.state_root(),
                timestamp: header.timestamp(),
            },
            base_fee_per_gas: header.base_fee_per_gas().map_or(0, u128::from),
            excess_blob_gas: header.excess_blob_gas(),
            prevrandao: header.mix_hash().unwrap_or(B256::ZERO),
            timestamp_ms: Some(header.timestamp().saturating_mul(1_000)),
            transactions: Vec::new(),
        });
    }
    frames
}

fn translate_op_notification_for_sentinel_header_only<P>(
    notification: &ExExNotification<OpPrimitives>,
    provider: &P,
) -> ChainFeedEvent
where
    P: HeaderProvider,
{
    match notification {
        ExExNotification::ChainCommitted { new } => ChainFeedEvent::CanonicalCommitted {
            chain: Chain::Optimism,
            blocks: extract_op_header_only_block_frames(new),
            diff: Arc::clone(empty_bundle_diff()),
        },
        ExExNotification::ChainReorged { old, new } => ChainFeedEvent::CanonicalReorged {
            chain: Chain::Optimism,
            reverted_blocks: extract_op_block_refs(old),
            committed_blocks: extract_op_header_only_block_frames(new),
            new_diff: Arc::clone(empty_bundle_diff()),
        },
        ExExNotification::ChainReverted { .. } => translate_op_notification(notification, provider),
    }
}

#[cfg(test)]
fn translate_op_notification_for_sentinel<P>(
    notification: &ExExNotification<OpPrimitives>,
    provider: &P,
    monitored_watchlist: Option<&WatchlistRegistry>,
) -> ChainFeedEvent
where
    P: HeaderProvider,
{
    let should_encode =
        |sender: Address, to: Option<Address>, receipt: &op_alloy_consensus::OpReceipt| -> bool {
            let Some(watchlist) = monitored_watchlist else {
                return false;
            };
            if watchlist.all_watched_addresses().is_empty() {
                return false;
            }
            watchlist.is_watched_address(sender)
                || to.is_some_and(|addr| watchlist.is_watched_address(addr))
                || receipt
                    .logs()
                    .iter()
                    .any(|log| watchlist.is_watched_address(log.address))
        };

    match notification {
        ExExNotification::ChainCommitted { new } => ChainFeedEvent::CanonicalCommitted {
            chain: Chain::Optimism,
            blocks: extract_op_block_frames_filtered(new, |_, _, sender, to, receipt| {
                should_encode(sender, to, receipt)
            }),
            // SentinelEngine::on_chain_event consumes `blocks` only and ignores `diff`, matching
            // `hpm-reth-mainnet` (`translate_notification_for_sentinel`).
            diff: Arc::new(BundleDiffView::default()),
        },
        ExExNotification::ChainReorged { old, new } => ChainFeedEvent::CanonicalReorged {
            chain: Chain::Optimism,
            reverted_blocks: extract_op_block_refs(old),
            committed_blocks: extract_op_block_frames_filtered(new, |_, _, sender, to, receipt| {
                should_encode(sender, to, receipt)
            }),
            new_diff: Arc::new(BundleDiffView::default()),
        },
        ExExNotification::ChainReverted { .. } => translate_op_notification(notification, provider),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpChannel3TxEncoding {
    Disabled,
    Selective,
}

/// Processes a single `op-reth` [`ExExNotification<OpPrimitives>`] inside `"hpm-indexer"` reusing
/// a long-lived [`PersistentMdbxBridge`] worker thread and cross-block [`SharedCodeCache`]
/// (`W2-03`, `W2-05`).
///
/// # Errors
///
/// Fails closed if the parent-block MDBX state cannot be pinned, multi-block transitions cannot
/// be split cleanly, or the indexer WAL/continuity check fails.
pub fn process_op_indexer_notification_with_bridge<P>(
    engine: &mut ExExIndexerEngine,
    provider: &P,
    mdbx_bridge: &mut PersistentMdbxBridge,
    notification: &ExExNotification<OpPrimitives>,
) -> eyre::Result<Option<BlockNumHash>>
where
    P: HeaderProvider + StateProviderFactory,
{
    process_op_indexer_notification_inner(
        engine,
        provider,
        mdbx_bridge,
        OpChannel3TxEncoding::Selective,
        notification,
    )
}

fn process_op_indexer_notification_inner<P>(
    engine: &mut ExExIndexerEngine,
    provider: &P,
    mdbx_bridge: &mut PersistentMdbxBridge,
    ch3_encoding: OpChannel3TxEncoding,
    notification: &ExExNotification<OpPrimitives>,
) -> eyre::Result<Option<BlockNumHash>>
where
    P: HeaderProvider + StateProviderFactory,
{
    let is_reverted = matches!(notification, ExExNotification::ChainReverted { .. });
    let (pre_num, pre_hash) = indexer_prestate_pin(notification);
    let prestate_reader = mdbx_bridge.switch_head_from_factory(provider, pre_num, pre_hash)?;
    engine.set_state_reader(Some(prestate_reader));

    let watch = match ch3_encoding {
        OpChannel3TxEncoding::Selective => Some(engine.watch_sets()),
        OpChannel3TxEncoding::Disabled => None,
    };

    let step_result = match notification {
        ExExNotification::ChainCommitted { new } => {
            let transitions = extract_op_block_transitions_for_watch(new, watch)?;
            engine.process_committed_transitions(&transitions)
        }
        ExExNotification::ChainReorged { old, new } => {
            let reverted_blocks = extract_op_block_refs(old);
            let transitions = extract_op_block_transitions_for_watch(new, watch)?;
            engine.process_reorg_transitions(&reverted_blocks, &transitions)
        }
        ExExNotification::ChainReverted { .. } => {
            let feed_event = translate_op_notification(notification, provider);
            engine.process_event(feed_event)
        }
    };

    engine.set_state_reader(None);
    mdbx_bridge.release_head();
    let outcome = step_result?;

    if is_reverted {
        return Ok(None);
    }

    Ok(outcome
        .finished_block_to_emit
        .map(|(finished_height, finished_hash)| BlockNumHash::new(finished_height, finished_hash)))
}

/// Processes a single `op-reth` [`ExExNotification<OpPrimitives>`] inside `"hpm-indexer"`
/// (`W2-03`, `W2-05`):
///
/// 1. Pins the parent-block (`parent_hash`) pre-state MDBX reader fail-closed for Channel 3.
/// 2. Extracts exact per-block [`CommittedBlockTransition`]s and dispatches
///    `process_committed_transitions` / `process_reorg_transitions` (or `process_event` on
///    `ChainReverted`).
/// 3. Returns `Some(BlockNumHash)` from `outcome.finished_block_to_emit` ONLY on durable
///    non-revert barriers (NEVER on `ChainReverted`!).
///
/// # Errors
///
/// Fails closed if the parent-block MDBX state cannot be pinned, multi-block transitions cannot
/// be split cleanly, or the indexer WAL/continuity check fails.
pub fn process_op_indexer_notification<P>(
    engine: &mut ExExIndexerEngine,
    provider: &P,
    notification: &ExExNotification<OpPrimitives>,
) -> eyre::Result<Option<BlockNumHash>>
where
    P: HeaderProvider + StateProviderFactory,
{
    let is_reverted = matches!(notification, ExExNotification::ChainReverted { .. });
    let (pre_num, pre_hash) = indexer_prestate_pin(notification);
    let prestate_reader = pin_canonical_mdbx_reader(provider, Chain::Optimism, pre_num, pre_hash)?;
    engine.set_state_reader(Some(prestate_reader));

    let outcome = match notification {
        ExExNotification::ChainCommitted { new } => {
            let transitions =
                extract_op_block_transitions_for_watch(new, Some(engine.watch_sets()))?;
            engine.process_committed_transitions(&transitions)?
        }
        ExExNotification::ChainReorged { old, new } => {
            let reverted_blocks = extract_op_block_refs(old);
            let transitions =
                extract_op_block_transitions_for_watch(new, Some(engine.watch_sets()))?;
            engine.process_reorg_transitions(&reverted_blocks, &transitions)?
        }
        ExExNotification::ChainReverted { .. } => {
            let feed_event = translate_op_notification(notification, provider);
            engine.process_event(feed_event)?
        }
    };

    if is_reverted {
        return Ok(None);
    }

    Ok(outcome
        .finished_block_to_emit
        .map(|(finished_height, finished_hash)| BlockNumHash::new(finished_height, finished_hash)))
}

/// Runs the Optimism Mainnet `ExEx` #2 (`"hpm-indexer"`) task inside `op-reth`'s `ExExManager`.
///
/// Advances canonical `redb` undo WALs and emits `ExExEvent::FinishedHeight` STRICTLY on durable
/// 2-second canonical `ChainCommitted` / replacement `ChainReorged` barriers (NEVER on
/// `ChainReverted`).
///
/// # Errors
///
/// Returns an error on bootstrap, MDBX pinning, storage, WAL, or continuity failure.
pub async fn run_op_indexer_exex<Node>(
    mut ctx: ExExContext<Node>,
    config: OpExExConfig,
    bus: SharedOpExExBus,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = OpPrimitives>>,
{
    std::fs::create_dir_all(&config.data_dir)?;
    let (head_ref, _, _) = resolve_head_block_ref(ctx.provider(), ctx.head);
    let mut mdbx_bridge = PersistentMdbxBridge::from_factory_with_code_cache(
        ctx.provider(),
        Chain::Optimism,
        ctx.head.number,
        ctx.head.hash,
        DEFAULT_STATE_CHANNEL_CAPACITY,
        bus.code_cache(),
    )?;
    let initial_reader = mdbx_bridge
        .canonical_reader()
        .ok_or_else(|| eyre::eyre!("missing initial persistent OP MDBX reader"))?;
    let initial_pools =
        bootstrap_op_initial_pools(&config, head_ref, ctx.provider(), Some(&initial_reader))?;

    let mut idx_cfg = ExExIndexerConfig::new(Chain::Optimism, &config.data_dir);
    idx_cfg.max_undo_depth = config.max_undo_depth;
    idx_cfg.enable_channel3_replay = config.enable_channel3_replay;

    let mut engine = ExExIndexerEngine::open(idx_cfg, initial_pools, Some(initial_reader))?;
    engine.set_state_reader(None);
    mdbx_bridge.release_head();

    let startup_head = checkpoint_to_exex_head(engine.checkpoint());
    ctx.notifications.set_with_head(startup_head);
    bus.publish_indexer(Arc::clone(engine.publisher()));

    info!(
        target: "hpm::op_reth::indexer",
        block_number = startup_head.block.number,
        block_hash = %startup_head.block.hash,
        "hpm-indexer OP ExEx started and aligned to ExExCheckpoint"
    );

    let mut watchlist_rx = bus.take_watchlist_receiver().await;

    loop {
        tokio::select! {
            biased;
            maybe_sync = async {
                match watchlist_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(sync) = maybe_sync {
                    match engine.apply_watchlist_sync(&sync) {
                        Ok(ack) => {
                            debug!(
                                target: "hpm::op_reth::indexer",
                                revision = ack.revision,
                                "applied in-process OP SentinelWatchlistSync"
                            );
                        }
                        Err(err) => {
                            warn!(
                                target: "hpm::op_reth::indexer",
                                error = %err,
                                "rejected OP SentinelWatchlistSync"
                            );
                        }
                    }
                } else {
                    watchlist_rx = None;
                }
            }
            maybe_notif = ctx.notifications.try_next() => {
                let Some(notification) = maybe_notif? else {
                    if let Some((num, hash)) = engine.flush_durable_block()? {
                        let _ = ctx.events.send(ExExEvent::FinishedHeight(BlockNumHash::new(num, hash)));
                    }
                    break;
                };
                let ch3_mode = if config.enable_channel3_replay {
                    OpChannel3TxEncoding::Selective
                } else {
                    OpChannel3TxEncoding::Disabled
                };
                if let Some(finished) = process_op_indexer_notification_inner(
                    &mut engine,
                    ctx.provider(),
                    &mut mdbx_bridge,
                    ch3_mode,
                    &notification,
                )? {
                    ctx.events.send(ExExEvent::FinishedHeight(finished))?;
                }
            }
        }
    }

    Ok(())
}

fn populate_watchlist_from_config(watchlist: &mut WatchlistRegistry, config: &OpExExConfig) {
    for &addr in &config.initial_watchlist_addresses {
        watchlist.watch_protocol_or_proxy(addr);
    }
    for pos in &config.sentinel_eval.monitored_positions {
        watchlist.watch_custody_account(pos.holder);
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
                }
                PositionStateProbe::SpotTwapDepeg {
                    pool,
                    spot_call_target,
                    twap_call_target,
                    ..
                } => {
                    watchlist.watch_pool(*pool);
                    watchlist.watch_protocol_or_proxy(*spot_call_target);
                    watchlist.watch_protocol_or_proxy(*twap_call_target);
                }
                PositionStateProbe::LpRange {
                    pool,
                    state_call_target,
                    ..
                } => {
                    watchlist.watch_pool(*pool);
                    watchlist.watch_protocol_or_proxy(*state_call_target);
                }
                PositionStateProbe::LendingHealth { pool, account, .. } => {
                    watchlist.watch_protocol_or_proxy(*pool);
                    watchlist.watch_custody_account(*account);
                }
                PositionStateProbe::OracleFeed {
                    oracle,
                    sequencer_uptime_feed,
                    ..
                } => {
                    watchlist.watch_oracle(*oracle);
                    if let Some(seq_feed) = sequencer_uptime_feed {
                        watchlist.watch_oracle(*seq_feed);
                    }
                }
                _ => {}
            }
        }
    }
}

fn init_op_sentinel<Node>(
    ctx: &mut ExExContext<Node>,
    config: &OpExExConfig,
    code_cache: SharedCodeCache,
) -> eyre::Result<(SentinelEngine, PersistentMdbxBridge, OverlayPin, ExExHead)>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = OpPrimitives>>,
{
    std::fs::create_dir_all(&config.data_dir)?;
    let state_store = SentinelStateStore::open(config.sentinel_db_path())?;
    let persisted_ckpt = state_store.load_checkpoint(Chain::Optimism.chain_id().0)?;

    let (initial_pin, startup_head) = if let Some(ckpt) = persisted_ckpt {
        let head = checkpoint_to_exex_head(&ckpt);
        let (block_ref, base_fee, prevrandao) = resolve_head_block_ref(ctx.provider(), head.block);
        let pin = OverlayPin::from_block_ref(block_ref, base_fee, prevrandao, ckpt.reorg_epoch);
        (pin, head)
    } else {
        let (block_ref, base_fee, prevrandao) = resolve_head_block_ref(ctx.provider(), ctx.head);
        let pin = OverlayPin::from_block_ref(block_ref, base_fee, prevrandao, 0);
        (pin, ExExHead::new(ctx.head))
    };

    ctx.notifications.set_with_head(startup_head);

    let mdbx_bridge = PersistentMdbxBridge::from_factory_with_code_cache(
        ctx.provider(),
        Chain::Optimism,
        initial_pin.canonical_block_number,
        initial_pin.canonical_block_hash,
        DEFAULT_STATE_CHANNEL_CAPACITY,
        code_cache,
    )?;
    let initial_reader = mdbx_bridge
        .canonical_reader()
        .ok_or_else(|| eyre::eyre!("missing initial persistent OP Sentinel MDBX reader"))?;
    let overlay = StateOverlayStack::new(initial_pin, initial_reader);

    let (onnx_backend, rollout_stage) = build_op_onnx_backend(config)?;

    let mut watchlist = WatchlistRegistry::new(Chain::Optimism);
    populate_watchlist_from_config(&mut watchlist, config);

    let mut engine = SentinelEngine::new(
        overlay,
        state_store,
        config.protect_policy.clone(),
        watchlist,
        onnx_backend,
        GuardianDispatchTransport::Tier0UnsignedOnly,
    )?;
    engine.set_onnx_rollout_stage(rollout_stage);
    Ok((engine, mdbx_bridge, initial_pin, startup_head))
}

#[derive(Debug, Default)]
struct RecentCommittedTxCache {
    order: VecDeque<B256>,
    by_hash: revm::primitives::HashMap<B256, RawCommittedTx>,
}

impl RecentCommittedTxCache {
    /// Streams committed transactions directly from `chain` into the bounded cache without
    /// building intermediate `Vec<RawCommittedTx>` frames or cloning `RawCommittedTx`, lazily
    /// EIP-2718-encoding ONLY watched transactions via one reusable scratch buffer.
    fn insert_chain(&mut self, chain: &RethChain<OpPrimitives>, watchlist: &WatchlistRegistry) {
        let has_watched = !watchlist.all_watched_addresses().is_empty();
        let total_txs: usize = chain.blocks_iter().fold(0usize, |acc, b| {
            acc.saturating_add(b.body().transactions.len())
        });
        let target_cap = self
            .by_hash
            .len()
            .saturating_add(total_txs)
            .min(RECENT_COMMITTED_TX_CACHE_CAPACITY);
        if self.by_hash.capacity() < target_cap {
            self.by_hash
                .reserve(target_cap.saturating_sub(self.by_hash.len()));
        }
        if self.order.capacity() < target_cap {
            self.order
                .reserve(target_cap.saturating_sub(self.order.len()));
        }

        let mut scratch = Vec::new();
        for (block, receipts) in chain.blocks_and_receipts() {
            let mut prev_cumulative_gas: u64 = 0;
            for (tx_idx, ((tx, &sender), receipt)) in block
                .body()
                .transactions
                .iter()
                .zip(block.senders().iter())
                .zip(receipts.iter())
                .enumerate()
            {
                let cumulative = receipt.cumulative_gas_used();
                let gas_used = cumulative.saturating_sub(prev_cumulative_gas);
                prev_cumulative_gas = cumulative;

                let to = tx.to();
                let should_encode = has_watched
                    && (watchlist.is_watched_address(sender)
                        || to.is_some_and(|addr| watchlist.is_watched_address(addr))
                        || receipt
                            .logs()
                            .iter()
                            .any(|log| watchlist.is_watched_address(log.address)));
                let raw_eip2718 = if should_encode {
                    encode_tx_2718_reusing(tx, &mut scratch)
                } else {
                    Bytes::new()
                };
                let status_code = if receipt.status() {
                    TxExecutionStatus::Succeeded
                } else {
                    TxExecutionStatus::Reverted
                };
                let tx_hash = B256::new(*tx.tx_hash());
                let committed = RawCommittedTx {
                    tx_index: u32::try_from(tx_idx).unwrap_or(u32::MAX),
                    tx_hash,
                    sender,
                    to,
                    raw_eip2718,
                    status_code,
                    gas_used,
                };
                match self.by_hash.entry(tx_hash) {
                    revm::primitives::map::Entry::Occupied(mut occ) => {
                        occ.insert(committed);
                    }
                    revm::primitives::map::Entry::Vacant(vac) => {
                        vac.insert(committed);
                        self.order.push_back(tx_hash);
                        while self.order.len() > RECENT_COMMITTED_TX_CACHE_CAPACITY {
                            if let Some(oldest) = self.order.pop_front() {
                                self.by_hash.remove(&oldest);
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(test)]
    fn insert_frames(&mut self, frames: &[CanonicalBlockFrame]) {
        for frame in frames {
            for tx in &frame.transactions {
                if !self.by_hash.contains_key(&tx.tx_hash) {
                    self.order.push_back(tx.tx_hash);
                }
                self.by_hash.insert(tx.tx_hash, tx.clone());
                while self.order.len() > RECENT_COMMITTED_TX_CACHE_CAPACITY {
                    if let Some(oldest) = self.order.pop_front() {
                        self.by_hash.remove(&oldest);
                    }
                }
            }
        }
    }

    fn get(&self, tx_hash: &B256) -> Option<RawCommittedTx> {
        self.by_hash.get(tx_hash).cloned()
    }
}

async fn process_op_sentinel_notification<Node>(
    ctx: &ExExContext<Node>,
    engine: &mut SentinelEngine,
    mdbx_bridge: &mut PersistentMdbxBridge,
    fb_validator: &mut FlashblocksSequenceValidator,
    recent_txs: &mut RecentCommittedTxCache,
    eval_cfg: &OpSentinelEvalConfig,
    notification: &ExExNotification<OpPrimitives>,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = OpPrimitives>>,
{
    let (pin_num, pin_hash) = notification_state_pin(notification);
    let next_reader = mdbx_bridge.switch_head_from_factory(ctx.provider(), pin_num, pin_hash)?;
    if !eval_cfg.monitored_positions.is_empty() {
        match notification {
            ExExNotification::ChainCommitted { new }
            | ExExNotification::ChainReorged { new, .. } => {
                recent_txs.insert_chain(new, engine.watchlist());
            }
            ExExNotification::ChainReverted { .. } => {}
        }
    }
    let feed_event =
        translate_op_notification_for_sentinel_header_only(notification, ctx.provider());

    let outcome = engine
        .on_chain_event(feed_event, Some(next_reader), None, current_unix_secs())
        .await?;

    match outcome {
        ChainEventOutcome::CanonicalCommitted {
            pin,
            finished_height,
        } => {
            fb_validator.on_canonical_committed_with_timestamp(
                pin.canonical_block_number,
                pin.canonical_block_hash,
                pin.effective_timestamp,
                pin.effective_timestamp_ms,
            );
            ctx.events
                .send(ExExEvent::FinishedHeight(BlockNumHash::new(
                    finished_height.block_number,
                    finished_height.block_hash,
                )))?;
        }
        ChainEventOutcome::CanonicalReorged {
            pin,
            finished_height,
            ..
        } => {
            fb_validator.on_canonical_reorg_or_revert_with_timestamp(
                pin.canonical_block_number,
                pin.canonical_block_hash,
                pin.effective_timestamp,
                pin.effective_timestamp_ms,
            );
            if let Some(token) = finished_height {
                ctx.events
                    .send(ExExEvent::FinishedHeight(BlockNumHash::new(
                        token.block_number,
                        token.block_hash,
                    )))?;
            }
        }
        ChainEventOutcome::CanonicalReverted { pin, .. } => {
            fb_validator.on_canonical_reorg_or_revert_with_timestamp(
                pin.canonical_block_number,
                pin.canonical_block_hash,
                pin.effective_timestamp,
                pin.effective_timestamp_ms,
            );
            // NEVER emit or advance FinishedHeight on ChainReverted!
        }
        ChainEventOutcome::PreconfProcessed { .. }
        | ChainEventOutcome::PendingMempoolScreened { .. } => {}
    }

    Ok(())
}

async fn process_live_flashblock_payload<Node>(
    ctx: &ExExContext<Node>,
    fb_validator: &mut FlashblocksSequenceValidator,
    engine: &mut SentinelEngine,
    payload: FlashblocksPayloadV1,
    eval_cfg: &OpSentinelEvalConfig,
) where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = OpPrimitives>>,
{
    let now_unix_secs = current_unix_secs();
    if payload.index == 0
        && let Some(base) = payload.base.as_ref()
        && base.parent_beacon_block_root.is_some()
    {
        let canonical_pin = canonical_pin_from_validator(fb_validator, engine.overlay_pin());
        let parent_reader_opt = if canonical_pin.canonical_block_hash == base.parent_hash {
            engine
                .shared_canonical_reader()
                .map(|r| r.share())
                .or_else(|| {
                    pin_canonical_mdbx_reader(
                        ctx.provider(),
                        Chain::Optimism,
                        fb_validator.canonical_block_number(),
                        base.parent_hash,
                    )
                    .ok()
                })
        } else {
            pin_canonical_mdbx_reader(
                ctx.provider(),
                Chain::Optimism,
                fb_validator.canonical_block_number(),
                base.parent_hash,
            )
            .ok()
        };
        if let Some(parent_reader) = parent_reader_opt
            && let Err(err) = derive_op_flashblock_overlay(
                canonical_pin,
                base,
                0,
                &parent_reader,
                None,
                &payload.diff.transactions,
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
        {
            warn!(
                target: "hpm::op_reth::sentinel",
                error = %err,
                "OP Flashblock index-0 system-context derivation failed; clearing Layer 1"
            );
            fb_validator.invalidate_sequence();
            clear_sentinel_flashblock_overlay(engine, canonical_pin, now_unix_secs).await;
            return;
        }
    }

    // 200ms Flashblocks updates Layer-1 overlay ONLY; NEVER advances FinishedHeight!
    if let Err(err) = apply_flashblock_to_sentinel_with_eval(
        fb_validator,
        engine,
        payload,
        now_unix_secs,
        eval_cfg,
    )
    .await
    {
        warn!(
            target: "hpm::op_reth::sentinel",
            error = %err,
            "local evm2 OP Flashblocks subblock derivation failed; Layer 1 cleared"
        );
    }
}

fn spawn_flashblocks_receiver(
    flashblocks: Option<FlashblocksWsConfig>,
    shutdown_rx: watch::Receiver<bool>,
) -> Option<mpsc::Receiver<FlashblocksPayloadV1>> {
    flashblocks.map(|fb_cfg| {
        let (fb_tx, rx) =
            mpsc::channel::<FlashblocksPayloadV1>(DEFAULT_FLASHBLOCKS_CHANNEL_CAPACITY);
        tokio::spawn(run_flashblocks_ws_loop(fb_cfg, fb_tx, shutdown_rx));
        rx
    })
}

async fn process_dual_lane_indexer_item(
    engine: &mut SentinelEngine,
    item: DualLaneItem<Arc<IndexerIpcEvent>, Arc<IndexerIpcEvent>>,
    eval_cfg: &OpSentinelEvalConfig,
    recent_txs: &RecentCommittedTxCache,
) {
    let event = match item {
        DualLaneItem::Priority(ev) | DualLaneItem::Bulk(ev) => ev,
    };
    if let Err(err) = handle_op_indexer_event_with_sentinel(
        engine,
        event.as_ref().clone(),
        current_unix_secs(),
        eval_cfg,
        |tx_hash| recent_txs.get(&tx_hash),
    )
    .await
    {
        warn!(
            target: "hpm::op_reth::sentinel",
            error = %err,
            "failed to handle OP indexer IPC event in Sentinel"
        );
    }
}

/// Runs the Optimism Mainnet `ExEx` #1 (`"hpm-sentinel"`) task inside `op-reth`'s `ExExManager`,
/// combining 2-second canonical `ExExNotification<OpPrimitives>` with 200 ms Flashblocks
/// Layer-1 local `evm2` derivation and live [`SentinelEngine::evaluate_candidate_tx`] screening.
///
/// Guarantees:
/// - Resumes from `ExExCheckpoint` via `ctx.notifications.set_with_head(ExExHead)`.
/// - Pins historical MDBX state fail-closed (`W2-03`).
/// - Authenticates the ONNX sidecar via `SO_PEERCRED` + pinned SHA-256 digests (`W2-08`).
/// - Validates incoming 200 ms `FlashblocksPayloadV1` frames via [`FlashblocksSequenceValidator`],
///   derives Layer-1 state locally via `evm2` with exact announced `base` fields (`W2-06`),
///   drives candidate Flashblock txs and fired indexer risk signals through
///   [`SentinelEngine::evaluate_candidate_tx`] (`W2-01`), and clears Layer 1 + restores canonical
///   Layer-0 timestamp on discontinuity or derivation failure (`W2-07`).
/// - Advances canonical WAL and emits `ExExEvent::FinishedHeight` STRICTLY on 2-second canonical
///   `ChainCommitted` (or replacement `ChainReorged`) — NEVER on `PreconfDelta` and NEVER on
///   `ChainReverted`!
///
/// # Errors
///
/// Returns an error on storage, MDBX pinning, ONNX auth config, WAL, or continuity failure.
pub async fn run_op_sentinel_exex<Node>(
    mut ctx: ExExContext<Node>,
    config: OpExExConfig,
    bus: SharedOpExExBus,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = OpPrimitives>>,
{
    let (mut engine, mut mdbx_bridge, initial_pin, startup_head) =
        init_op_sentinel(&mut ctx, &config, bus.code_cache())?;
    let mut fb_validator = FlashblocksSequenceValidator::new_with_timestamp(
        initial_pin.canonical_block_number,
        initial_pin.canonical_block_hash,
        initial_pin.effective_timestamp,
        initial_pin.effective_timestamp_ms,
    );
    let mut recent_txs = RecentCommittedTxCache::default();

    let (fb_shutdown_tx, fb_shutdown_rx) = watch::channel(false);
    let mut fb_rx = spawn_flashblocks_receiver(config.flashblocks.clone(), fb_shutdown_rx);

    let watchlist_tx = bus.watchlist_sender();
    let _ = watchlist_tx.try_send(engine.build_watchlist_sync());

    let mut publisher_rx = bus.subscribe_publisher();
    let mut active_publisher: Option<Arc<SnapshotPublisher>> =
        publisher_rx.borrow_and_update().clone();
    let mut indexer_event_rx = active_publisher
        .as_ref()
        .map(|pub_ref| pub_ref.subscribe_events().1);

    info!(
        target: "hpm::op_reth::sentinel",
        block_number = startup_head.block.number,
        block_hash = %startup_head.block.hash,
        flashblocks_enabled = fb_rx.is_some(),
        "hpm-sentinel OP ExEx started"
    );

    loop {
        tokio::select! {
            biased;
            Ok(()) = publisher_rx.changed(), if active_publisher.is_none() => {
                if let Some(pub_ref) = publisher_rx.borrow_and_update().clone() {
                    let (_sub_id, rx) = pub_ref.subscribe_events();
                    indexer_event_rx = Some(rx);
                    active_publisher = Some(pub_ref);
                    let _ = watchlist_tx.try_send(engine.build_watchlist_sync());
                }
            }
            maybe_item = async {
                match indexer_event_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(item) = maybe_item {
                    process_dual_lane_indexer_item(
                        &mut engine,
                        item,
                        &config.sentinel_eval,
                        &recent_txs,
                    )
                    .await;
                } else {
                    indexer_event_rx = None;
                }
            }
            maybe_notif = ctx.notifications.try_next() => {
                let Some(notification) = maybe_notif? else {
                    break;
                };
                process_op_sentinel_notification(
                    &ctx,
                    &mut engine,
                    &mut mdbx_bridge,
                    &mut fb_validator,
                    &mut recent_txs,
                    &config.sentinel_eval,
                    &notification,
                )
                .await?;
            }
            maybe_fb = async {
                match fb_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(payload) = maybe_fb {
                    process_live_flashblock_payload(
                        &ctx,
                        &mut fb_validator,
                        &mut engine,
                        payload,
                        &config.sentinel_eval,
                    )
                    .await;
                } else {
                    fb_rx = None;
                }
            }
        }
    }

    let _ = fb_shutdown_tx.send(true);
    Ok(())
}

#[cfg(test)]
mod flashblock_screening_tests {
    use alloy_consensus::{SignableTransaction, TxEip1559};
    use alloy_eips::eip2930::{AccessList, AccessListItem};
    use alloy_primitives::{Signature, TxKind};
    use hpm_domain::CanonicalWriter;
    use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};
    use k256::ecdsa::SigningKey;
    use op_alloy_consensus::TxDeposit;
    use tempfile::TempDir;

    use super::*;
    use crate::flashblocks::ExecutionPayloadFlashblockDeltaV1;

    fn sign_eip1559_tx(
        key_seed: u8,
        nonce: u64,
        to: TxKind,
        gas_limit: u64,
        access_list: AccessList,
    ) -> eyre::Result<(Address, B256, Bytes)> {
        let mut key_bytes = [0u8; 32];
        key_bytes[31] = key_seed.max(1);
        let signing_key = SigningKey::from_slice(&key_bytes)?;
        let verifying_key = signing_key.verifying_key();
        let uncompressed = verifying_key.to_encoded_point(false);
        let pubkey_tail = uncompressed
            .as_bytes()
            .get(1..)
            .ok_or_else(|| eyre::eyre!("missing uncompressed pubkey tail"))?;
        let pubkey_hash = keccak256(pubkey_tail);
        let sender_slice = pubkey_hash
            .as_slice()
            .get(12..)
            .ok_or_else(|| eyre::eyre!("missing sender slice"))?;
        let sender = Address::from_slice(sender_slice);

        let tx = TxEip1559 {
            chain_id: Chain::Optimism.chain_id().0,
            nonce,
            gas_limit,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 100_000_000,
            to,
            value: U256::from(100u64),
            access_list,
            input: Bytes::new(),
        };
        let sighash = tx.signature_hash();
        let (sig, recid) = signing_key.sign_prehash_recoverable(sighash.as_slice())?;
        let raw_sig = sig.to_bytes();
        let r = U256::from_be_slice(
            raw_sig
                .as_slice()
                .get(..32)
                .ok_or_else(|| eyre::eyre!("missing r bytes"))?,
        );
        let s = U256::from_be_slice(
            raw_sig
                .as_slice()
                .get(32..)
                .ok_or_else(|| eyre::eyre!("missing s bytes"))?,
        );
        let signed = tx.into_signed(Signature::new(r, s, recid.is_y_odd()));
        let envelope = OpTxEnvelope::Eip1559(signed);
        let tx_hash = B256::new(*envelope.tx_hash());
        Ok((sender, tx_hash, Bytes::from(envelope.encoded_2718())))
    }

    fn make_deposit_tx(from: Address, to: Address, nonce: u64) -> (B256, Bytes) {
        let mut src = [0u8; 32];
        src[..8].copy_from_slice(&nonce.to_be_bytes());
        let dep = TxDeposit {
            source_hash: B256::from(src),
            from,
            to: TxKind::Call(to),
            mint: U256::from(10_000u64),
            value: U256::from(100u64),
            gas_limit: 30_000,
            is_system_transaction: false,
            input: Bytes::new(),
        };
        let raw =
            Bytes::from(OpTxEnvelope::Deposit(alloy_primitives::Sealed::new(dep)).encoded_2718());
        (keccak256(raw.as_ref()), raw)
    }

    fn build_test_engine(
        dir: &TempDir,
        genesis_ref: BlockRef,
        snap: OfflineWitnessSnapshot,
        watchlist: WatchlistRegistry,
    ) -> eyre::Result<SentinelEngine> {
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let pin = OverlayPin::from_block_ref(genesis_ref, 1_000_000, B256::repeat_byte(0x55), 0);
        let overlay = StateOverlayStack::new(pin, CanonicalStateReader::InMemoryFixture(db));
        let cfg = OpExExConfig::new(dir.path(), None);
        let state_store = SentinelStateStore::open(cfg.sentinel_db_path())?;
        state_store.save_checkpoint(&ExExCheckpoint {
            chain_id: Chain::Optimism.chain_id().0,
            block_number: genesis_ref.number,
            block_hash: B256Bytes::from(genesis_ref.hash),
            parent_hash: B256Bytes::from(genesis_ref.parent_hash),
            state_root: B256Bytes::from(genesis_ref.state_root),
            reorg_epoch: 0,
            wal_generation: 0,
            finished_height: genesis_ref.number,
            rkyv_snapshot_file: String::new(),
            watchlist_revision: 0,
        })?;
        Ok(SentinelEngine::new(
            overlay,
            state_store,
            default_optimism_protect_policy(),
            watchlist,
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        )?)
    }

    fn make_base(parent_hash: B256, block_number: u64, timestamp: u64) -> ExecutionPayloadBaseV1 {
        ExecutionPayloadBaseV1 {
            parent_hash,
            fee_recipient: Address::ZERO,
            block_number,
            gas_limit: 60_000_000,
            timestamp,
            extra_data: Bytes::new(),
            base_fee_per_gas: U256::from(1_000_000u64),
            prev_randao: B256::repeat_byte(0x22),
            parent_beacon_block_root: None,
        }
    }

    #[test]
    fn parallel_flashblock_screening_preserves_exact_order_and_matches_sequential()
    -> eyre::Result<()> {
        let watched_target = Address::repeat_byte(0x71);
        let watched_sender = Address::repeat_byte(0x72);
        let watched_al_addr = Address::repeat_byte(0x73);
        let benign_target = Address::repeat_byte(0xee);

        let mut watchlist = WatchlistRegistry::new(Chain::Optimism);
        watchlist.watch_token(watched_target);
        watchlist.watch_custody_account(watched_sender);
        watchlist.watch_pool(watched_al_addr);

        let mut txs = Vec::with_capacity(24);
        for i in 0..24_u64 {
            let raw = match i {
                2 | 11 | 21 => {
                    sign_eip1559_tx(
                        3,
                        i,
                        TxKind::Call(watched_target),
                        30_000,
                        AccessList::default(),
                    )?
                    .2
                }
                5 | 19 => Bytes::from_static(&[0x02, 0xff, 0x00, 0x01]),
                7 => make_deposit_tx(watched_sender, benign_target, i).1,
                17 => {
                    sign_eip1559_tx(
                        4,
                        i,
                        TxKind::Call(benign_target),
                        40_000,
                        AccessList(vec![AccessListItem {
                            address: watched_al_addr,
                            storage_keys: vec![B256::repeat_byte(0x09)],
                        }]),
                    )?
                    .2
                }
                _ => {
                    sign_eip1559_tx(
                        1,
                        i,
                        TxKind::Call(benign_target),
                        25_000,
                        AccessList::default(),
                    )?
                    .2
                }
            };
            txs.push(raw);
        }

        let parallel = screen_flashblock_txs(&txs, &watchlist, OnnxAssistMode::Disabled);
        let mut sequential = Vec::new();
        for (idx, raw) in txs.iter().enumerate() {
            let s = screen_single_flashblock_tx(raw, &watchlist, OnnxAssistMode::Disabled);
            if !matches!(s, ScreenedFlashblockTx::Skipped) {
                sequential.push((idx, s));
            }
        }

        let par_indices: Vec<usize> = parallel.iter().map(|(i, _)| *i).collect();
        let seq_indices: Vec<usize> = sequential.iter().map(|(i, _)| *i).collect();
        assert_eq!(par_indices, vec![2, 5, 7, 11, 17, 19, 21]);
        assert_eq!(par_indices, seq_indices);

        for ((_, p_item), (_, s_item)) in parallel.iter().zip(sequential.iter()) {
            match (p_item, s_item) {
                (ScreenedFlashblockTx::Undecodable, ScreenedFlashblockTx::Undecodable) => {}
                (ScreenedFlashblockTx::Admitted(p), ScreenedFlashblockTx::Admitted(s)) => {
                    assert_eq!(p.tx_hash, s.tx_hash);
                    assert_eq!(p.from, s.from);
                    assert_eq!(p.to, s.to);
                    assert_eq!(p.gas_limit, s.gas_limit);
                    assert_eq!(p.access_list_addresses, s.access_list_addresses);
                    assert_eq!(p.access_list_slots, s.access_list_slots);
                }
                _ => eyre::bail!("parallel vs sequential ScreenedFlashblockTx variant mismatch"),
            }
        }
        Ok(())
    }

    #[test]
    fn onnx_disabled_skips_probe_tier_a_while_enabled_modes_admit() -> eyre::Result<()> {
        let watchlist = WatchlistRegistry::new(Chain::Optimism);
        let (_, tx_hash, create_tx) =
            sign_eip1559_tx(5, 0, TxKind::Create, 250_000, AccessList::default())?;

        assert!(matches!(
            screen_single_flashblock_tx(&create_tx, &watchlist, OnnxAssistMode::Disabled),
            ScreenedFlashblockTx::Skipped
        ));
        for enabled_mode in [
            OnnxAssistMode::Shadow,
            OnnxAssistMode::AdvisoryClamp,
            OnnxAssistMode::PolicyGated,
        ] {
            assert!(matches!(
                screen_single_flashblock_tx(&create_tx, &watchlist, enabled_mode),
                ScreenedFlashblockTx::Admitted(ref d) if d.tx_hash == tx_hash && d.to.is_none()
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn reorg_suspension_fallback_emits_records_for_every_decodable_tx_and_position()
    -> eyre::Result<()> {
        let dir = TempDir::new()?;
        let block_ts = 1_794_000_000_u64;
        let genesis_ref = BlockRef {
            chain: Chain::Optimism,
            number: 130_000_000,
            hash: B256::repeat_byte(0x41),
            parent_hash: B256::repeat_byte(0x40),
            state_root: B256::repeat_byte(0x42),
            timestamp: block_ts,
        };
        let benign_target = Address::repeat_byte(0xee);
        let (sender, h0, tx0) = sign_eip1559_tx(
            2,
            0,
            TxKind::Call(benign_target),
            25_000,
            AccessList::default(),
        )?;
        let (h1, dep1) = make_deposit_tx(sender, benign_target, 1);
        let bad_rlp = Bytes::from_static(&[0x02, 0xff]);

        let mut snap = OfflineWitnessSnapshot::new();
        snap.insert_eoa(sender, U256::from(10_000_000_000_000_000_000u128), 0);
        let mut engine = build_test_engine(
            &dir,
            genesis_ref,
            snap,
            WatchlistRegistry::new(Chain::Optimism),
        )?;

        // Trigger canonical revert so SentinelEngine enters reorg-resync suspension.
        let revert_reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            OfflineWitnessSnapshot::new(),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let revert_ev = ChainFeedEvent::CanonicalReverted {
            chain: Chain::Optimism,
            reverted_blocks: vec![genesis_ref],
            reverted_to: BlockRef {
                number: genesis_ref.number.saturating_sub(1),
                hash: genesis_ref.parent_hash,
                ..genesis_ref
            },
        };
        let _ = engine
            .on_chain_event(revert_ev, Some(revert_reader), None, block_ts + 1)
            .await?;
        assert!(engine.is_suspended_for_reorg_sync());

        let pos_a = B256::repeat_byte(0xa1);
        let pos_b = B256::repeat_byte(0xa2);
        let mk_pos = |position_key, holder_byte| OpMonitoredPosition {
            position_key,
            holder: Address::repeat_byte(holder_byte),
            probes: Vec::new(),
            forgone_yield_base: U256::ZERO,
            reentry_gas_limit: 180_000,
        };
        let eval_cfg = OpSentinelEvalConfig {
            monitored_positions: vec![mk_pos(pos_a, 0xb1), mk_pos(pos_b, 0xb2)],
            ..OpSentinelEvalConfig::default()
        };

        let base = make_base(genesis_ref.hash, genesis_ref.number + 1, block_ts + 2);
        let sim = build_op_preconf_simulator(engine.overlay_pin(), &base)?;
        let raw_txs = vec![tx0, bad_rlp, dep1];
        let admitted =
            collect_admitted_flashblock_txs(&engine, base.block_number, &raw_txs, &eval_cfg);
        assert_eq!(admitted.len(), 2);

        let records = evaluate_admitted_flashblock_txs(
            &mut engine,
            &base,
            &sim,
            &raw_txs,
            admitted,
            block_ts + 2,
            &eval_cfg,
        )
        .await;
        assert_eq!(records.len(), 4);
        let observed: Vec<(B256, B256, bool)> = records
            .iter()
            .map(|r| {
                (
                    r.tx_hash,
                    r.position_key,
                    matches!(r.outcome, CandidateEvalOutcome::SuspendedForReorgResync),
                )
            })
            .collect();
        assert_eq!(
            observed,
            vec![
                (h0, pos_a, true),
                (h0, pos_b, true),
                (h1, pos_a, true),
                (h1, pos_b, true),
            ]
        );
        Ok(())
    }

    async fn eval_flashblock_txs_reference(
        engine: &mut SentinelEngine,
        base: &ExecutionPayloadBaseV1,
        sim: &ChainSimulator,
        txs: &[Bytes],
        now_unix_secs: u64,
        eval_cfg: &OpSentinelEvalConfig,
    ) -> eyre::Result<Vec<OpSentinelEvalRecord>> {
        let fee_env = build_op_flashblocks_fee_env(
            u128::from(sim.base_fee()),
            base.timestamp,
            base.block_number,
        );
        let mut ref_records = Vec::new();
        for raw_tx in txs {
            let Some(decoded) = decode_op_candidate_tx(raw_tx) else {
                continue;
            };
            for pos in &eval_cfg.monitored_positions {
                let ctx = CandidateEvalContext {
                    position_key: pos.position_key,
                    holder: pos.holder,
                    confirmation_tier: ConfirmationTier::Tier1SequencerPreconf,
                    now_unix_secs,
                    tx_summary: CandidateTxSummary {
                        tx_hash: decoded.tx_hash,
                        from: decoded.from,
                        to: decoded.to,
                        input: decoded.input.as_ref(),
                        gas_limit: decoded.gas_limit,
                        access_list_addresses: &decoded.access_list_addresses,
                        access_list_slots: &decoded.access_list_slots,
                        target_code_len: 0,
                        target_age_blocks: u64::MAX,
                        is_eip7702_delegated: false,
                    },
                    raw_calldata: decoded.input.as_ref(),
                    target_code: &[],
                    tx_input: CounterfactualTxInput::RawEip2718 {
                        tx_hash: decoded.tx_hash,
                        raw_eip2718: Bytes::clone(raw_tx),
                        sender_override: Some(decoded.from),
                    },
                    chain_sim: sim.share(),
                    probes: &pos.probes,
                    fee_env: &fee_env,
                    native_price: eval_cfg.native_price,
                    forgone_yield_base: pos.forgone_yield_base,
                    reentry_gas_limit: pos.reentry_gas_limit,
                    base_p_material_bps: eval_cfg.base_p_material_bps,
                    bid_tiers: &eval_cfg.bid_tiers,
                    frontrun_preservation: FrontrunPreservation::DoesNotPreserve,
                    standalone_credibility: None,
                    guard_v2_address: eval_cfg.guard_v2_address,
                };
                let outcome = engine.evaluate_candidate_tx(&ctx).await?;
                if !matches!(outcome, CandidateEvalOutcome::SkippedByPrefilter) {
                    ref_records.push(OpSentinelEvalRecord {
                        tx_hash: decoded.tx_hash,
                        position_key: pos.position_key,
                        outcome,
                    });
                }
            }
        }
        Ok(ref_records)
    }

    fn build_mixed_flashblock_fixture(
        watched_target: Address,
    ) -> eyre::Result<(OfflineWitnessSnapshot, Vec<Bytes>, B256)> {
        let benign_target = Address::repeat_byte(0xee);
        let mut snap = OfflineWitnessSnapshot::new();
        let mut txs = Vec::with_capacity(20);
        let mut nonces = [0u64; 4];
        for seed in 1..=5_u8 {
            let (addr, _, _) = sign_eip1559_tx(
                seed,
                0,
                TxKind::Call(benign_target),
                25_000,
                AccessList::default(),
            )?;
            snap.insert_eoa(addr, U256::from(100_000_000_000_000_000_000u128), 0);
        }
        let deposit_sender = Address::repeat_byte(0x19);
        snap.insert_eoa(
            deposit_sender,
            U256::from(100_000_000_000_000_000_000u128),
            0,
        );

        let mut expected_watched_hash = B256::ZERO;
        for i in 0..20_usize {
            if i == 9 {
                let (_, raw) = make_deposit_tx(deposit_sender, benign_target, 9);
                txs.push(raw);
            } else if i == 14 {
                // Dedicated sender (seed 5, nonce 0) so counterfactual replay against Layer-0
                // pre-state and full subblock derivation both observe exact nonce 0.
                let (_, hash, raw) = sign_eip1559_tx(
                    5,
                    0,
                    TxKind::Call(watched_target),
                    25_000,
                    AccessList::default(),
                )?;
                expected_watched_hash = hash;
                txs.push(raw);
            } else {
                let slot = i % 4;
                let seed = u8::try_from(slot + 1)?;
                let n = nonces.get_mut(slot).ok_or_else(|| eyre::eyre!("slot"))?;
                let (_, _, raw) = sign_eip1559_tx(
                    seed,
                    *n,
                    TxKind::Call(benign_target),
                    25_000,
                    AccessList::default(),
                )?;
                *n = n.saturating_add(1);
                txs.push(raw);
            }
        }
        Ok((snap, txs, expected_watched_hash))
    }

    fn hash_eval_records_deterministic(records: &[OpSentinelEvalRecord]) -> B256 {
        let mut cw = CanonicalWriter::new("w13.op_fb.parity");
        cw.write_u64(u64::try_from(records.len()).unwrap_or(0));
        for rec in records {
            cw.write_b256(rec.tx_hash);
            cw.write_b256(rec.position_key);
            match &rec.outcome {
                CandidateEvalOutcome::NoTriggerFired {
                    sim_result,
                    warnings,
                } => {
                    cw.write_u8(1);
                    cw.write_b256(sim_result.tx_hash);
                    cw.write_u64(sim_result.outcome.gas_used);
                    cw.write_str(&format!(
                        "{:?}|{:?}|{}|{}|{}|{:?}|{:?}",
                        sim_result.outcome.status,
                        sim_result.fired_triggers,
                        sim_result.v_pre_base,
                        sim_result.v_post_unprotected_base,
                        sim_result.delta_loss_base,
                        sim_result.probe_failures,
                        warnings,
                    ));
                }
                other => {
                    cw.write_u8(2);
                    cw.write_str(&format!("{other:?}"));
                }
            }
        }
        cw.finalize()
    }

    #[tokio::test]
    async fn mixed_deposit_and_eip1559_flashblock_matches_reference_blake3_parity()
    -> eyre::Result<()> {
        let block_ts = 1_794_000_000_u64;
        let genesis_ref = BlockRef {
            chain: Chain::Optimism,
            number: 130_000_000,
            hash: B256::repeat_byte(0x41),
            parent_hash: B256::repeat_byte(0x40),
            state_root: B256::repeat_byte(0x42),
            timestamp: block_ts,
        };
        let watched_target = Address::repeat_byte(0x71);
        let (snap, txs, expected_watched_hash) = build_mixed_flashblock_fixture(watched_target)?;

        let eval_cfg = OpSentinelEvalConfig {
            monitored_positions: (0..4_u8)
                .map(|p| OpMonitoredPosition {
                    position_key: B256::repeat_byte(0x80 + p),
                    holder: Address::repeat_byte(0x90 + p),
                    probes: Vec::new(),
                    forgone_yield_base: U256::ZERO,
                    reentry_gas_limit: 180_000,
                })
                .collect(),
            ..OpSentinelEvalConfig::default()
        };

        let dir_fast = TempDir::new()?;
        let mut wl_fast = WatchlistRegistry::new(Chain::Optimism);
        wl_fast.watch_token(watched_target);
        let mut eng_fast = build_test_engine(&dir_fast, genesis_ref, snap.clone(), wl_fast)?;
        let mut val_fast = FlashblocksSequenceValidator::new_with_timestamp(
            genesis_ref.number,
            genesis_ref.hash,
            block_ts,
            Some(block_ts * 1_000),
        );
        let base = make_base(genesis_ref.hash, genesis_ref.number + 1, block_ts + 2);
        let payload = FlashblocksPayloadV1 {
            payload_id: B256::repeat_byte(0xd5),
            index: 0,
            base: Some(base.clone()),
            diff: ExecutionPayloadFlashblockDeltaV1 {
                transactions: txs.clone(),
                ..Default::default()
            },
            timestamp_ms: Some((block_ts + 2) * 1_000),
        };
        let fast_res = apply_flashblock_to_sentinel_with_eval(
            &mut val_fast,
            &mut eng_fast,
            payload,
            block_ts + 2,
            &eval_cfg,
        )
        .await?;

        let dir_ref = TempDir::new()?;
        let mut wl_ref = WatchlistRegistry::new(Chain::Optimism);
        wl_ref.watch_token(watched_target);
        let mut eng_ref = build_test_engine(&dir_ref, genesis_ref, snap, wl_ref)?;
        let sim_ref = build_op_preconf_simulator(eng_ref.overlay_pin(), &base)?;
        let ref_records = eval_flashblock_txs_reference(
            &mut eng_ref,
            &base,
            &sim_ref,
            &txs,
            block_ts + 2,
            &eval_cfg,
        )
        .await?;

        let fast_records = match fast_res {
            FlashblocksApplyResult::Applied { eval_records, .. } => eval_records,
            FlashblocksApplyResult::Discontinuity { reason, .. } => {
                eyre::bail!("unexpected discontinuity: {reason}");
            }
        };
        assert_eq!(fast_records.len(), 4);
        assert!(
            fast_records
                .iter()
                .all(|r| r.tx_hash == expected_watched_hash)
        );
        assert_eq!(
            hash_eval_records_deterministic(&fast_records),
            hash_eval_records_deterministic(&ref_records),
        );
        Ok(())
    }

    fn build_selector_router_bytecode(entries: &[([u8; 4], Vec<u8>)]) -> Vec<u8> {
        let mut code = Vec::new();
        code.extend_from_slice(&[0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c]);
        let dispatch_len = entries.len().saturating_mul(11);
        let header_len = 6usize.saturating_add(dispatch_len).saturating_add(5);
        let mut handler_offsets = Vec::with_capacity(entries.len());
        let mut cursor = header_len;
        for (_, ret) in entries {
            handler_offsets.push(cursor);
            let words = ret.len().div_ceil(32);
            cursor = cursor.saturating_add(
                1usize
                    .saturating_add(words.saturating_mul(36))
                    .saturating_add(6),
            );
        }
        for ((sel, _), &offset) in entries.iter().zip(&handler_offsets) {
            let pc = u16::try_from(offset).unwrap_or(u16::MAX);
            code.push(0x80);
            code.push(0x63);
            code.extend_from_slice(sel);
            code.push(0x14);
            code.push(0x61);
            code.extend_from_slice(&pc.to_be_bytes());
            code.push(0x57);
        }
        code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]);
        for (_, ret) in entries {
            code.push(0x5b);
            let words = ret.len().div_ceil(32);
            for w in 0..words {
                let start = w.saturating_mul(32);
                let mut word = [0u8; 32];
                if let Some(src) = ret.get(start..) {
                    let copy_len = src.len().min(32);
                    if let (Some(dst), Some(slice)) =
                        (word.get_mut(..copy_len), src.get(..copy_len))
                    {
                        dst.copy_from_slice(slice);
                    }
                }
                code.push(0x7f);
                code.extend_from_slice(&word);
                code.push(0x60);
                code.push(u8::try_from(start).unwrap_or(0));
                code.push(0x52);
            }
            let ret_len = u16::try_from(ret.len()).unwrap_or(u16::MAX);
            code.push(0x61);
            code.extend_from_slice(&ret_len.to_be_bytes());
            code.extend_from_slice(&[0x60, 0x00, 0xf3]);
        }
        code
    }

    #[test]
    fn hydrate_manifest_pools_caches_hub_token_decimals_with_exact_parity() -> eyre::Result<()> {
        let head_ref = BlockRef {
            chain: Chain::Optimism,
            number: 130_000_000,
            hash: B256::repeat_byte(0x41),
            parent_hash: B256::repeat_byte(0x40),
            state_root: B256::repeat_byte(0x42),
            timestamp: 1_794_000_000,
        };
        let mut snap = OfflineWitnessSnapshot::new();
        let decimals_spec: [u8; 4] = [18, 6, 8, 18];
        let mut hub_tokens = Vec::with_capacity(decimals_spec.len());
        for (idx, &dec) in decimals_spec.iter().enumerate() {
            let mut addr_bytes = [0u8; 20];
            addr_bytes[0] = 0xAA;
            addr_bytes[19] = u8::try_from(idx + 1)?;
            let addr = Address::from(addr_bytes);
            let code = build_selector_router_bytecode(&[(
                [0x31, 0x3c, 0xe5, 0x67],
                U256::from(dec).to_be_bytes::<32>().to_vec(),
            )]);
            snap.insert_contract(addr, &code, U256::ZERO, 1);
            hub_tokens.push(addr);
        }

        let mut reserves_ret = Vec::with_capacity(96);
        reserves_ret.extend_from_slice(&U256::from(1_000_000u64).to_be_bytes::<32>());
        reserves_ret.extend_from_slice(&U256::from(2_000_000u64).to_be_bytes::<32>());
        reserves_ret.extend_from_slice(&U256::from(1_794_000_000u64).to_be_bytes::<32>());
        let pool_code = Bytes::from(build_selector_router_bytecode(&[(
            [0x09, 0x02, 0xf1, 0xac],
            reserves_ret,
        )]));

        let mut pools = Vec::with_capacity(24);
        for i in 0..24_usize {
            let mut addr_bytes = [0u8; 20];
            addr_bytes[0] = 0xBB;
            addr_bytes[19] = u8::try_from(i + 1)?;
            let pool_addr = Address::from(addr_bytes);
            let packed = U256::from(1_000_000u128)
                | (U256::from(2_000_000u128) << 112)
                | (U256::from(1_794_000_000u128) << 224);
            snap.insert_contract(pool_addr, pool_code.as_ref(), U256::ZERO, 1);
            snap.insert_storage(pool_addr, U256::from(8u64), packed);
            let t0 = *hub_tokens
                .get(i % hub_tokens.len())
                .ok_or_else(|| eyre::eyre!("missing t0"))?;
            let t1 = *hub_tokens
                .get((i + 1) % hub_tokens.len())
                .ok_or_else(|| eyre::eyre!("missing t1"))?;
            pools.push(OpPoolSeedEntry {
                address: pool_addr,
                kind: "uni_v2".to_owned(),
                tokens: vec![t0, t1],
                fee_ppm: Some(3_000),
                tick_spacing: None,
                is_stable: None,
                factory: None,
            });
        }
        let manifest = OpPoolSeedManifest { pools };
        let reader = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

        let mut hydrated = empty_pool_snapshot(head_ref)?;
        let count = hydrate_manifest_pools_from_mdbx(&mut hydrated, head_ref, &manifest, &reader)?;
        assert_eq!(count, 24);
        assert_eq!(hydrated.tokens.len(), 4);
        for (addr, expected_dec) in hub_tokens.iter().zip(decimals_spec) {
            let meta = hydrated
                .tokens
                .iter()
                .find(|t| t.address == AddressBytes::from(*addr))
                .ok_or_else(|| eyre::eyre!("missing hydrated token {addr}"))?;
            assert_eq!(meta.decimals, expected_dec);
        }
        Ok(())
    }

    fn mk_op_chain_with_bundle(
        number: u64,
        parent_hash: B256,
        sender: Address,
        to: Address,
        bundle_accounts: u8,
    ) -> Arc<RethChain<OpPrimitives>> {
        use alloy_consensus::{Header, Receipt, TxLegacy};
        use alloy_primitives::KECCAK256_EMPTY;
        use op_alloy_consensus::{OpReceipt, OpTxEnvelope};
        use reth_execution_types::ExecutionOutcome;
        use reth_optimism_primitives::{OpBlock, OpBlockBody};
        use reth_primitives_traits::{RecoveredBlock, SealedBlock};
        use revm::database::states::{AccountStatus, BundleAccount, StorageSlot};
        use revm::primitives::HashMap as RevmHashMap;
        use revm::state::AccountInfo;

        let legacy = TxLegacy {
            chain_id: Some(10),
            nonce: number,
            gas_price: 1_000_000,
            gas_limit: 21_000,
            to: TxKind::Call(to),
            value: U256::from(100u64),
            input: Bytes::new(),
        };
        let tx = OpTxEnvelope::Legacy(alloy_consensus::Signed::new_unhashed(
            legacy,
            Signature::test_signature(),
        ));
        let header = Header {
            number,
            parent_hash,
            timestamp: 1_794_000_000 + number,
            base_fee_per_gas: Some(1_000_000),
            gas_limit: 30_000_000,
            gas_used: 21_000,
            ..Default::default()
        };
        let block = OpBlock {
            header,
            body: OpBlockBody {
                transactions: vec![tx],
                ommers: Vec::new(),
                withdrawals: None,
            },
        };
        let recovered = RecoveredBlock::new_sealed(SealedBlock::seal_slow(block), vec![sender]);
        let receipt = OpReceipt::Legacy(Receipt {
            status: alloy_consensus::Eip658Value::Eip658(true),
            cumulative_gas_used: 21_000,
            logs: Vec::new(),
        });
        let mut bundle = BundleState::default();
        for i in 1u8..=bundle_accounts {
            let mut slots = RevmHashMap::default();
            slots.insert(
                U256::from(u64::from(i)),
                StorageSlot::new_changed(U256::ZERO, U256::from(u64::from(i))),
            );
            bundle.state.insert(
                Address::repeat_byte(0x40_u8.wrapping_add(i)),
                BundleAccount {
                    info: Some(AccountInfo::new(
                        U256::from(1_000u64),
                        1,
                        KECCAK256_EMPTY,
                        revm::bytecode::Bytecode::default(),
                    )),
                    original_info: None,
                    storage: slots,
                    status: AccountStatus::Changed,
                },
            );
        }
        Arc::new(RethChain::new(
            vec![recovered],
            ExecutionOutcome::new(bundle, vec![vec![receipt]], number, Vec::new()),
            std::collections::BTreeMap::new(),
        ))
    }

    #[test]
    fn sentinel_notification_translation_skips_bundle_diff_and_preserves_blocks() {
        use reth_provider::test_utils::MockEthProvider;

        let sender = Address::repeat_byte(0x11);
        let watched = Address::repeat_byte(0x22);
        let unwatched = Address::repeat_byte(0x33);

        let old_chain = mk_op_chain_with_bundle(100, B256::repeat_byte(0x01), sender, watched, 8);
        let new_chain = mk_op_chain_with_bundle(101, B256::repeat_byte(0x02), sender, watched, 8);
        let provider = MockEthProvider::default();

        let mut watchlist = WatchlistRegistry::new(Chain::Optimism);
        watchlist.watch_pool(watched);

        let committed_notif = ExExNotification::ChainCommitted {
            new: Arc::clone(&new_chain),
        };
        let committed_event =
            translate_op_notification_for_sentinel(&committed_notif, &provider, Some(&watchlist));
        assert!(matches!(
            committed_event,
            ChainFeedEvent::CanonicalCommitted {
                chain: Chain::Optimism,
                ref blocks,
                ref diff,
            } if blocks.len() == 1
                && blocks.first().is_some_and(|b| {
                    b.header.number == 101
                        && b.transactions.len() == 1
                        && b.transactions.first().is_some_and(|t| !t.raw_eip2718.is_empty())
                })
                && diff.account_diffs.is_empty()
                && diff.storage_diffs.is_empty()
                && diff.receipt_logs.is_empty()
        ));

        let reorg_notif = ExExNotification::ChainReorged {
            old: old_chain,
            new: new_chain,
        };
        let mut unwatched_list = WatchlistRegistry::new(Chain::Optimism);
        unwatched_list.watch_pool(unwatched);
        let reorg_event =
            translate_op_notification_for_sentinel(&reorg_notif, &provider, Some(&unwatched_list));
        assert!(matches!(
            reorg_event,
            ChainFeedEvent::CanonicalReorged {
                chain: Chain::Optimism,
                ref reverted_blocks,
                ref committed_blocks,
                ref new_diff,
            } if reverted_blocks.len() == 1
                && reverted_blocks.first().is_some_and(|b| b.number == 100)
                && committed_blocks.len() == 1
                && committed_blocks.first().is_some_and(|b| {
                    b.header.number == 101
                        && b.transactions.first().is_some_and(|t| t.raw_eip2718.is_empty())
                })
                && new_diff.account_diffs.is_empty()
                && new_diff.storage_diffs.is_empty()
                && new_diff.receipt_logs.is_empty()
        ));
    }

    fn hash_cow_delta_keccak(delta: &CoWStateDelta) -> B256 {
        type AccountSnapshot = (Address, Option<(U256, u64, B256)>);
        let mut buf = Vec::new();
        let mut accts: Vec<AccountSnapshot> = delta
            .accounts
            .iter()
            .map(|(&addr, info_opt)| {
                (
                    addr,
                    info_opt.as_ref().map(|i| (i.balance, i.nonce, i.code_hash)),
                )
            })
            .collect();
        accts.sort_unstable_by_key(|(a, _)| *a);
        for (addr, info_opt) in accts {
            buf.extend_from_slice(addr.as_slice());
            match info_opt {
                Some((bal, nonce, ch)) => {
                    buf.push(1);
                    buf.extend_from_slice(&bal.to_be_bytes::<32>());
                    buf.extend_from_slice(&nonce.to_be_bytes());
                    buf.extend_from_slice(ch.as_slice());
                }
                None => buf.push(0),
            }
        }
        let mut storage_addrs: Vec<Address> = delta.storage.keys().copied().collect();
        storage_addrs.sort_unstable();
        for addr in storage_addrs {
            if let Some(ov) = delta.storage.get(&addr) {
                buf.extend_from_slice(addr.as_slice());
                buf.push(u8::from(ov.wiped));
                let mut slots: Vec<(U256, U256)> = ov.slots.iter().map(|(&k, &v)| (k, v)).collect();
                slots.sort_unstable_by_key(|(k, _)| *k);
                for (k, v) in slots {
                    buf.extend_from_slice(&k.to_be_bytes::<32>());
                    buf.extend_from_slice(&v.to_be_bytes::<32>());
                }
            }
        }
        let mut code_hashes: Vec<B256> = delta.contracts.keys().copied().collect();
        code_hashes.sort_unstable();
        for ch in code_hashes {
            buf.extend_from_slice(ch.as_slice());
            if let Some(bc) = delta.contracts.get(&ch) {
                buf.extend_from_slice(bc.original_byte_slice());
            }
        }
        keccak256(&buf)
    }

    fn build_overlay_bench_fixture(
        tx_count: usize,
        deposit_every: usize,
    ) -> eyre::Result<(
        OverlayPin,
        ExecutionPayloadBaseV1,
        OfflineWitnessDb,
        CoWStateDelta,
        Vec<Bytes>,
    )> {
        let block_ts = 1_794_000_000_u64;
        let genesis_ref = BlockRef {
            chain: Chain::Optimism,
            number: 130_000_000,
            hash: B256::repeat_byte(0x41),
            parent_hash: B256::repeat_byte(0x40),
            state_root: B256::repeat_byte(0x42),
            timestamp: block_ts,
        };
        let pin = OverlayPin::from_block_ref(genesis_ref, 1_000_000, B256::repeat_byte(0x11), 0);
        let base = make_base(genesis_ref.hash, genesis_ref.number + 1, block_ts + 2);
        let mut snap = OfflineWitnessSnapshot::new();
        let num_senders: usize = 16;
        let mut sender_addrs = Vec::with_capacity(num_senders);
        for s in 0..num_senders {
            let seed = u8::try_from(s + 1)?;
            let (addr, _, _) = sign_eip1559_tx(
                seed,
                0,
                TxKind::Call(Address::repeat_byte(0xee)),
                25_000,
                AccessList::default(),
            )?;
            snap.insert_eoa(addr, U256::from(100_000_000_000_000_000_000u128), 0);
            sender_addrs.push(addr);
        }
        let deposit_sender = Address::repeat_byte(0x99);
        snap.insert_eoa(
            deposit_sender,
            U256::from(100_000_000_000_000_000_000u128),
            0,
        );
        let recipient = Address::repeat_byte(0xee);
        snap.insert_eoa(recipient, U256::from(1_000_000u64), 0);
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

        // Build a realistic prior_preconf from subblock 0 advancing nonce 0 -> 1 for first 4 senders.
        let mut sb0_txs = Vec::with_capacity(4);
        let mut nonces = vec![0u64; num_senders];
        for s in 0..4usize {
            let seed = u8::try_from(s + 1)?;
            let (_, _, raw) = sign_eip1559_tx(
                seed,
                0,
                TxKind::Call(recipient),
                25_000,
                AccessList::default(),
            )?;
            sb0_txs.push(raw);
            if let Some(n) = nonces.get_mut(s) {
                *n = 1;
            }
        }
        let prior_preconf = derive_op_flashblock_overlay(
            pin,
            &base,
            0,
            &db,
            None,
            &sb0_txs,
            DEFAULT_SIM_MEMORY_LIMIT_BYTES,
        )?;

        let mut txs = Vec::with_capacity(tx_count);
        for i in 0..tx_count {
            if deposit_every > 0 && i % deposit_every == deposit_every - 1 {
                let (_, raw) = make_deposit_tx(deposit_sender, recipient, u64::try_from(i)?);
                txs.push(raw);
            } else {
                let slot = i % num_senders;
                let seed = u8::try_from(slot + 1)?;
                let n = nonces.get_mut(slot).ok_or_else(|| eyre::eyre!("slot"))?;
                let target = Address::repeat_byte(u8::try_from(0xd0 + (i % 16))?);
                let (_, _, raw) = sign_eip1559_tx(
                    seed,
                    *n,
                    TxKind::Call(target),
                    25_000,
                    AccessList::default(),
                )?;
                *n = n.saturating_add(1);
                txs.push(raw);
            }
        }
        let _ = sender_addrs;
        Ok((pin, base, db, prior_preconf, txs))
    }

    fn derive_op_flashblock_overlay_serial_oracle<B: SimStateRead>(
        pin: OverlayPin,
        base: &ExecutionPayloadBaseV1,
        canonical_base: &B,
        prior_preconf: Option<&CoWStateDelta>,
        raw_txs: &[Bytes],
        memory_limit_bytes: u64,
    ) -> eyre::Result<CoWStateDelta> {
        let sim = build_op_preconf_simulator(pin, base)?;
        let effective_limit = if memory_limit_bytes == 0 {
            DEFAULT_SIM_MEMORY_LIMIT_BYTES
        } else {
            memory_limit_bytes
        };
        let layered = LayeredOverlayDb::with_layers(canonical_base, prior_preconf, None, None);
        let mut session =
            Evm2ReplaySession::new(sim.with_memory_limit_bytes(effective_limit), &layered);
        let opts = hpm_sim::ReplayOptions::fast_uninspected(effective_limit);
        for raw_tx in raw_txs {
            let _ = session.execute_raw_eip2718_tx(raw_tx.as_ref(), None, opts)?;
        }
        Ok(session.into_delta())
    }

    #[test]
    fn derive_op_flashblock_overlay_parallel_fast_path_matches_serial_oracle_keccak_parity()
    -> eyre::Result<()> {
        for (preconf_idx, tx_count, dep_every) in [
            (1u32, 0usize, 0usize),
            (1, 1, 0),
            (2, 3, 0),
            (1, 16, 0),
            (5, 32, 8),
        ] {
            let (pin, base, db, prior, txs) = build_overlay_bench_fixture(tx_count, dep_every)?;
            let fast = derive_op_flashblock_overlay(
                pin,
                &base,
                preconf_idx,
                &db,
                Some(&prior),
                &txs,
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )?;
            let serial = derive_op_flashblock_overlay_serial_oracle(
                pin,
                &base,
                &db,
                Some(&prior),
                &txs,
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )?;
            assert_eq!(
                hash_cow_delta_keccak(&fast),
                hash_cow_delta_keccak(&serial),
                "CoWStateDelta Keccak-256 mismatch at preconf_index={preconf_idx} tx_count={tx_count}"
            );
        }

        // Empty follow-up subblock MUST still validate base_fee_per_gas u64 overflow fail-closed.
        let (pin, mut overflow_base, db, prior, _) = build_overlay_bench_fixture(0, 0)?;
        overflow_base.base_fee_per_gas = U256::from(u64::MAX) + U256::from(1u64);
        assert!(
            derive_op_flashblock_overlay(
                pin,
                &overflow_base,
                1,
                &db,
                Some(&prior),
                &[],
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .is_err(),
            "empty follow-up subblock must still validate base_fee_per_gas overflow"
        );

        // Malformed tx in a parallel batch must fail cleanly with identical error precedence.
        let (pin, base, db, prior, mut bad_txs) = build_overlay_bench_fixture(16, 0)?;
        if let Some(slot) = bad_txs.get_mut(7) {
            *slot = Bytes::from_static(&[0x02, 0xff, 0x00]);
        }
        assert!(
            derive_op_flashblock_overlay(
                pin,
                &base,
                1,
                &db,
                Some(&prior),
                &bad_txs,
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .is_err(),
            "malformed RLP tx in parallel batch must fail closed"
        );
        Ok(())
    }

    #[test]
    fn decode_all_flashblock_txs_suspended_parallel_matches_sequential_order_and_fields()
    -> eyre::Result<()> {
        let (_, _, _, _, mut txs) = build_overlay_bench_fixture(24, 6)?;
        if let Some(slot) = txs.get_mut(5) {
            *slot = Bytes::from_static(&[0x02, 0xff]);
        }
        if let Some(slot) = txs.get_mut(19) {
            *slot = Bytes::new();
        }
        let parallel = decode_all_flashblock_txs_suspended(&txs);
        assert_eq!(parallel.len(), txs.len());
        for (expected_idx, (actual_idx, item)) in parallel.iter().enumerate() {
            assert_eq!(*actual_idx, expected_idx);
            let raw = txs
                .get(expected_idx)
                .ok_or_else(|| eyre::eyre!("missing tx"))?;
            match (decode_op_candidate_tx(raw), item) {
                (None, ScreenedFlashblockTx::Undecodable) => {}
                (Some(seq), ScreenedFlashblockTx::Admitted(par)) => {
                    assert_eq!(par.tx_hash, seq.tx_hash);
                    assert_eq!(par.from, seq.from);
                    assert_eq!(par.to, seq.to);
                    assert_eq!(par.gas_limit, seq.gas_limit);
                    assert_eq!(par.input, seq.input);
                    assert_eq!(par.access_list_addresses, seq.access_list_addresses);
                    assert_eq!(par.access_list_slots, seq.access_list_slots);
                }
                _ => eyre::bail!(
                    "parallel vs sequential suspended decode mismatch at {expected_idx}"
                ),
            }
        }
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies OP BundleState and synthetic duplicate-Address revert diff ordering, duplicate slot stability, and inline bytecode fallback"
    )]
    fn extract_bundle_and_revert_diffs_preserve_exact_ordering_and_duplicate_stability() {
        use revm::database::states::{BundleAccount, StorageSlot};

        let mut bundle = BundleState::default();
        let code_a = revm::bytecode::Bytecode::new_raw(Bytes::from_static(&[0x60, 0x01, 0x00]));
        let code_b = revm::bytecode::Bytecode::new_raw(Bytes::from_static(&[0x60, 0x02, 0x00]));
        let code_inline =
            revm::bytecode::Bytecode::new_raw(Bytes::from_static(&[0x60, 0x03, 0x00]));
        let hash_a = code_a.hash_slow();
        let hash_b = code_b.hash_slow();
        let hash_inline = code_inline.hash_slow();
        bundle.contracts.insert(hash_b, code_b);
        bundle.contracts.insert(hash_a, code_a);

        for idx in (1u8..=8u8).rev() {
            let addr = Address::repeat_byte(idx.wrapping_mul(17));
            let mut storage = revm::primitives::HashMap::default();
            for s in [9u64, 2, 7, 1, 5] {
                storage.insert(
                    U256::from(s),
                    StorageSlot::new_changed(U256::from(s), U256::from(s.saturating_add(100))),
                );
            }
            storage.insert(
                U256::from(42u64),
                StorageSlot::new_changed(U256::from(77u64), U256::from(77u64)),
            );
            let info = if idx == 2 {
                AccountInfo::new(
                    U256::from(u64::from(idx)),
                    u64::from(idx),
                    hash_inline,
                    code_inline.clone(),
                )
            } else {
                AccountInfo::new(
                    U256::from(u64::from(idx)),
                    u64::from(idx),
                    hash_a,
                    revm::bytecode::Bytecode::default(),
                )
            };
            bundle.state.insert(
                addr,
                BundleAccount {
                    info: Some(info),
                    original_info: None,
                    storage,
                    status: AccountStatus::Changed,
                },
            );
        }

        let diff = extract_bundle_state_diffs(130_000_001, &bundle);
        assert_eq!(diff.account_diffs.len(), 8);
        assert!(
            diff.account_diffs
                .windows(2)
                .all(|w| matches!(w, [a, b] if a.address < b.address)),
            "account_diffs must be strictly sorted by address"
        );
        assert_eq!(diff.storage_diffs.len(), 40);
        assert!(
            diff.storage_diffs
                .windows(2)
                .all(|w| matches!(w, [a, b] if (a.address, a.slot) < (b.address, b.slot))),
            "storage_diffs must be strictly sorted by (address, slot)"
        );
        assert!(
            matches!(diff.deployed_codes.as_slice(), [a, b] if a.codehash < b.codehash),
            "deployed_codes must contain 2 codehashes in strictly ascending order"
        );

        let dup_addr = Address::repeat_byte(17);
        let inline_addr = Address::repeat_byte(34);
        let mut rev1 = AccountRevert {
            account: AccountInfoRevert::DeleteIt,
            ..AccountRevert::default()
        };
        rev1.storage
            .insert(U256::from(5u64), RevertToSlot::Some(U256::from(1u64)));
        rev1.storage
            .insert(U256::from(2u64), RevertToSlot::Some(U256::from(2u64)));

        let mut rev2 = AccountRevert {
            account: AccountInfoRevert::DeleteIt,
            ..AccountRevert::default()
        };
        rev2.storage
            .insert(U256::from(5u64), RevertToSlot::Some(U256::from(9u64)));
        rev2.storage
            .insert(U256::from(1u64), RevertToSlot::Some(U256::from(3u64)));

        let mut rev_inline = AccountRevert {
            account: AccountInfoRevert::DeleteIt,
            ..AccountRevert::default()
        };
        rev_inline
            .storage
            .insert(U256::from(7u64), RevertToSlot::Some(U256::from(4u64)));

        let block_reverts = vec![
            (inline_addr, rev_inline),
            (dup_addr, rev1),
            (dup_addr, rev2),
        ];
        let overlay = SparseRevertOverlay::new(&bundle);
        let mut scratch = Vec::new();
        let rev_diff = extract_single_block_diff_from_sparse_overlay(
            130_000_001,
            &overlay,
            &bundle.contracts,
            &block_reverts,
            &mut scratch,
            Vec::new(),
        );
        // Must contain both `hash_a` (deduplicated from dup_addr) and inline `hash_inline` sorted.
        assert_eq!(rev_diff.deployed_codes.len(), 2);
        assert!(
            matches!(rev_diff.deployed_codes.as_slice(), [a, b] if a.codehash < b.codehash),
            "revert deployed_codes must be deduplicated and sorted ascending"
        );
        let slot5_prevs: Vec<U256> = rev_diff
            .storage_diffs
            .iter()
            .filter(|s| s.address == dup_addr && s.slot == U256::from(5u64))
            .map(|s| s.prev_value)
            .collect();
        assert_eq!(slot5_prevs, vec![U256::from(1u64), U256::from(9u64)]);
        assert!(
            rev_diff
                .storage_diffs
                .windows(2)
                .all(|w| matches!(w, [a, b] if (a.address, a.slot) <= (b.address, b.slot))),
            "revert storage_diffs must be non-decreasing by (address, slot)"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies header-only OP sentinel translation matches full frames in SentinelEngine and insert_chain matches insert_frames"
    )]
    async fn sentinel_header_only_and_direct_tx_cache_match_legacy_translation_and_engine_outcomes()
    -> eyre::Result<()> {
        use alloy_consensus::{Header, Receipt, Signed, TxLegacy};
        use alloy_primitives::{Log, LogData};
        use op_alloy_consensus::OpReceipt;
        use reth_execution_types::ExecutionOutcome;
        use reth_optimism_primitives::{OpBlock, OpBlockBody};
        use reth_primitives_traits::{RecoveredBlock, SealedBlock};
        use reth_provider::test_utils::MockEthProvider;

        let watched_sender = Address::repeat_byte(0xa1);
        let watched_to = Address::repeat_byte(0xa2);
        let watched_log_addr = Address::repeat_byte(0xa3);
        let plain_sender = Address::repeat_byte(0xb1);
        let plain_to = Address::repeat_byte(0xb2);

        let mk_tx = |nonce: u64, to: Address| {
            OpTxEnvelope::Legacy(Signed::new_unhashed(
                TxLegacy {
                    chain_id: Some(10),
                    nonce,
                    gas_price: 1_000_000,
                    gas_limit: 50_000,
                    to: TxKind::Call(to),
                    value: U256::from(10u64),
                    input: Bytes::new(),
                },
                Signature::test_signature(),
            ))
        };

        let dir_fast = TempDir::new()?;
        let dir_full = TempDir::new()?;
        let genesis = BlockRef {
            chain: Chain::Optimism,
            number: 130_000_000,
            hash: B256::repeat_byte(0x41),
            parent_hash: B256::repeat_byte(0x40),
            state_root: B256::repeat_byte(0x42),
            timestamp: 1_794_000_000,
        };
        let mk_wl = || {
            let mut wl = WatchlistRegistry::new(Chain::Optimism);
            wl.watch_custody_account(watched_sender);
            wl.watch_pool(watched_to);
            wl.watch_protocol_or_proxy(watched_log_addr);
            wl
        };
        let wl = mk_wl();

        let mut eng_fast =
            build_test_engine(&dir_fast, genesis, OfflineWitnessSnapshot::new(), mk_wl())?;
        let mut eng_full =
            build_test_engine(&dir_full, genesis, OfflineWitnessSnapshot::new(), mk_wl())?;
        let provider = MockEthProvider::default();

        let txs = vec![
            mk_tx(0, plain_to),
            mk_tx(1, watched_to),
            mk_tx(2, plain_to),
            mk_tx(3, plain_to),
        ];
        let senders = vec![watched_sender, plain_sender, plain_sender, plain_sender];
        let receipts = vec![
            OpReceipt::Legacy(Receipt {
                status: alloy_consensus::Eip658Value::Eip658(true),
                cumulative_gas_used: 21_000,
                logs: Vec::new(),
            }),
            OpReceipt::Legacy(Receipt {
                status: alloy_consensus::Eip658Value::Eip658(true),
                cumulative_gas_used: 42_000,
                logs: Vec::new(),
            }),
            OpReceipt::Legacy(Receipt {
                status: alloy_consensus::Eip658Value::Eip658(true),
                cumulative_gas_used: 63_000,
                logs: vec![Log {
                    address: watched_log_addr,
                    data: LogData::new_unchecked(Vec::new(), Bytes::new()),
                }],
            }),
            OpReceipt::Legacy(Receipt {
                status: alloy_consensus::Eip658Value::Eip658(false),
                cumulative_gas_used: 84_000,
                logs: Vec::new(),
            }),
        ];
        let header = Header {
            number: genesis.number.saturating_add(1),
            parent_hash: genesis.hash,
            timestamp: genesis.timestamp.saturating_add(2),
            base_fee_per_gas: Some(1_000_000),
            gas_limit: 30_000_000,
            gas_used: 84_000,
            ..Default::default()
        };
        let block = RecoveredBlock::new_sealed(
            SealedBlock::seal_slow(OpBlock {
                header,
                body: OpBlockBody {
                    transactions: txs,
                    ommers: Vec::new(),
                    withdrawals: None,
                },
            }),
            senders,
        );
        let chain = Arc::new(RethChain::<OpPrimitives>::new(
            vec![block],
            ExecutionOutcome::new(
                BundleState::default(),
                vec![receipts],
                genesis.number.saturating_add(1),
                Vec::new(),
            ),
            std::collections::BTreeMap::new(),
        ));
        let notif = ExExNotification::ChainCommitted {
            new: Arc::clone(&chain),
        };

        let fast_ev = translate_op_notification_for_sentinel_header_only(&notif, &provider);
        let full_ev = translate_op_notification_for_sentinel(&notif, &provider, Some(&wl));

        assert!(matches!(
            &fast_ev,
            ChainFeedEvent::CanonicalCommitted { blocks, diff, .. }
                if blocks.len() == 1
                    && blocks.first().is_some_and(|b| b.transactions.is_empty())
                    && diff.account_diffs.is_empty()
        ));

        let mut cache_fast = RecentCommittedTxCache::default();
        cache_fast.insert_chain(&chain, &wl);
        let mut cache_full = RecentCommittedTxCache::default();
        if let ChainFeedEvent::CanonicalCommitted { blocks, .. } = &full_ev {
            cache_full.insert_frames(blocks);
        }
        assert_eq!(cache_fast.order, cache_full.order);
        assert_eq!(cache_fast.by_hash.len(), cache_full.by_hash.len());
        for (k, expected_tx) in &cache_full.by_hash {
            assert_eq!(cache_fast.by_hash.get(k), Some(expected_tx));
        }

        let mk_reader = || {
            CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
                OfflineWitnessSnapshot::new(),
                WitnessMissPolicy::AllowEmptyAccountLookup,
            ))
        };
        let out_fast = eng_fast
            .on_chain_event(
                fast_ev,
                Some(mk_reader()),
                None,
                genesis.timestamp.saturating_add(4),
            )
            .await?;
        let out_full = eng_full
            .on_chain_event(
                full_ev,
                Some(mk_reader()),
                None,
                genesis.timestamp.saturating_add(4),
            )
            .await?;
        assert_eq!(format!("{out_fast:?}"), format!("{out_full:?}"));
        assert_eq!(eng_fast.overlay_pin(), eng_full.overlay_pin());
        Ok(())
    }
}
