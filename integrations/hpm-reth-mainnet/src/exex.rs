//! Ethereum Mainnet L1 dual Reth Execution Extensions (`hpm-indexer` + `hpm-sentinel`)
//! (`SPEC-14`, `SPEC-15`, `ADR-030`).
//!
//! Wires:
//! - Strict Ethereum Mainnet (`chain_id = 1`) chain-spec validation before installing `ExEx`es
//!   (`W2-09`).
//! - Real `ExExNotification::{ChainCommitted, ChainReorged, ChainReverted}` per-block
//!   [`CommittedBlockTransition`] extraction (headers, EIP-2718 txs, receipt logs, and REVM
//!   per-block `BundleState` / `reverts` decomposition -> `BundleDiffView`) paired with
//!   parent-block (`parent_hash`) pre-state MDBX readers for Channel-3 replay (`W2-05(a)`).
//! - Fresh-directory non-genesis pool bootstrap via verified `--hpm.seed-snapshot <PATH>` `.rkyv`
//!   loading and/or live MDBX pool hydration (`W2-05(b)`).
//! - Live Ethereum L1 P2P mempool listener (`ctx.pool().new_transactions_listener()`) driving
//!   admitted candidates through [`SentinelEngine::evaluate_candidate_tx`] BEFORE canonical commit
//!   queue flush, plus live `lane_id = 0` [`ProtocolRiskSignal`] escalation and
//!   `priority_resync_required()` recovery (`W2-01`).
//! - Authenticated `SO_PEERCRED` + SHA-256 model-pinned ONNX sidecar client configuration
//!   (`W2-08`).
//! - Startup checkpoint resume via `ctx.notifications.set_with_head(ExExHead)`.
//! - Lock-free in-process `watch`/`scc` [`SnapshotPublisher`] sharing with late-subscriber
//!   retention (`W2-02`) + bidirectional `SentinelWatchlistSync` <-> `WatchlistAck` /
//!   `ProtocolRiskSignal` bus.
//! - Fail-closed block-hash-pinned MDBX snapshots (`W2-03`) and strict post-`fsync`
//!   `ExExEvent::FinishedHeight` emission from `outcome.finished_block_to_emit` (never advancing
//!   on `ChainReverted`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_consensus::transaction::SignerRecoverable;
use alloy_consensus::{BlockHeader, Transaction, TxReceipt};
use alloy_eips::BlockNumHash;
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, address};
use clap::Args;
use futures_util::TryStreamExt;
use hpm_domain::{BlockRef, CanonicalWriter, Chain, SwapWireAbi};
use hpm_exex_core::{
    AccountDiff, AccountTransitionKind, BundleConditioningMode, BundleDiffView,
    CanonicalBlockFrame, CanonicalStateReader, ChainFeedEvent, CommittedBlockTransition,
    CommittedReceiptLog, DEFAULT_STATE_CHANNEL_CAPACITY, DeployedCodeDiff, DiscoveredEntityKind,
    DiscoveryTrustTier, DualLaneItem, ExExCheckpoint, GuardianConfirmationTier,
    GuardianCustodyTier, IndexerIpcEvent, OverlayPin, ProtocolRiskSignal, RawCommittedTx,
    SentinelWatchlistSync, SharedCodeCache, StateOverlayStack, StorageSlotDiff, TxExecutionStatus,
};
use hpm_exex_indexer::discovery::SAFETY_FLAGS_ALL_CLEAN;
use hpm_exex_indexer::{
    Ch3TxMeta, DEFAULT_EXEX_UNDO_DEPTH, DEFAULT_WATCHLIST_CHANNEL_CAPACITY, DiscoveredEntityRecord,
    DiscoveredPoolParams, ExExIndexerConfig, ExExIndexerEngine, ExExUndoWal, ExtractionWatchSets,
    IndexerSubscriberReceiver, InitialLiquidity, PoolSnapshotMutator, SnapshotPublisher,
    channel3_replay_prefix_end, decode_univ2_slot8, decode_univ3_slot0, diff_may_expand_watch_sets,
    find_pool_by_address,
};
use hpm_exex_sentinel::{
    ActionLadderConfig, AdminMutationFlags, AntiGriefingConfig, AntiGriefingFlags, BidTierSpec,
    CandidateEvalContext, CandidateEvalOutcome, CandidateTxSummary, ChainEventOutcome,
    ChainFeeEnvironment, CounterfactualSimConfig, CounterfactualSimResult, CounterfactualTxInput,
    DEFAULT_GUARDIAN_INTENT_TTL_SECS, DEFAULT_SIM_QUEUE_CAPACITY, EIP1967_ADMIN_SLOT,
    EIP1967_BEACON_SLOT, EIP1967_IMPLEMENTATION_SLOT, ExitRecipientTarget, FiredTrigger,
    FrontrunPreservation, GuardianDispatchTransport, HotExitCacheKey, HotExitPlan,
    IndexerEventOutcome, NativePriceQuote, OnnxAssistConfig, OnnxAssistMode, OnnxClientConfig,
    OnnxInferenceBackend, OnnxRolloutStage, OnnxSidecarClient, OwnedCounterfactualSimSession,
    PinnedOnnxModelManifest, PositionProbeBatchItem, PositionStateProbe, PrefilterDecision,
    ProtectEconomics, ProtectPolicySpec, ProtectScope, ProtectTriggers, ProxyOrAdminMutationRule,
    SentinelEngine, SentinelError, SentinelStateStore, SentinelWatchSnapshot,
    SharedCounterfactualBatch, SimCandidate, Tier0UnsignedWebhookPayload, TriggerIntentBuildParams,
    WRAPPER_PROMOTION_MIN_GAS_LIMIT, WatchlistRegistry, parse_protect_policies_hcl,
    select_unwind_pct_bps,
};
use hpm_kernel::ConfirmationTier;
use hpm_pool_state::{
    AddressBytes, B256Bytes, PoolBitmaps, PoolGraphCsr, PoolKindTag, PoolSnapshot,
    PoolSnapshotHeader, ReversibleBlockDelta,
};
use hpm_sim::{
    BaseL1FeeConfig, ChainSimulator, Evm2ReplaySession, MAINNET_CANCUN_TIMESTAMP, SimStateRead,
    SimulationBlockMode,
};
use reth_chainspec::{ChainSpec, ChainSpecProvider, EthChainSpec};
use reth_ethereum_primitives::{EthPrimitives, TransactionSigned};
use reth_execution_types::Chain as RethChain;
use reth_exex::{ExExContext, ExExEvent, ExExNotification, ExExNotificationsStream};
use reth_exex_types::ExExHead;
use reth_node_api::{FullNodeComponents, NodeTypes};
use reth_provider::{HeaderProvider, StateProviderFactory};
use reth_transaction_pool::{PoolTransaction, TransactionPool, ValidPoolTransaction};
use revm::database::states::reverts::AccountInfoRevert;
use revm::database::states::{AccountRevert, AccountStatus, BundleState, RevertToSlot};
use revm::state::AccountInfo;
use smallvec::SmallVec;
use tokio::sync::{Mutex, broadcast, mpsc, watch};
use tracing::{debug, info, warn};

use crate::mdbx_bridge::{PersistentMdbxBridge, pin_canonical_mdbx_reader};

/// Canonical Reth `ExEx` registration identifier for `ExEx` #2 (Discovery & Indexer).
pub const INDEXER_EXEX_ID: &str = "hpm-indexer";

/// Canonical Reth `ExEx` registration identifier for `ExEx` #1 (Live Protection Sentinel).
pub const SENTINEL_EXEX_ID: &str = "hpm-sentinel";

/// Default capacity for the observable [`SentinelHostOutcome`] broadcast bus.
const DEFAULT_SENTINEL_OUTCOME_CAPACITY: usize = 2_048;

/// Canonical BLAKE3 domain separator for `ProtocolRiskSignal` trigger evidence digests.
const RISK_SIGNAL_EVIDENCE_DOMAIN: &str = "hpm.dev/v2.1/mainnet-host-risk-signal-evidence";

/// Canonical Ethereum Mainnet `USDC` token address (`6` decimals).
const MAINNET_USDC: Address = address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
/// Canonical Ethereum Mainnet `WETH` token address (`18` decimals).
const MAINNET_WETH: Address = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
/// Canonical Ethereum Mainnet `USDT` token address (`6` decimals).
const MAINNET_USDT: Address = address!("dAC17F958D2ee523a2206206994597C13D831ec7");

/// Canonical Ethereum Mainnet Uniswap v2 `USDC/WETH` pair.
const MAINNET_UNIV2_USDC_WETH: Address = address!("B4e16d0168e52d35CaCD2c6185b44281Ec28C9Dc");
/// Canonical Ethereum Mainnet Uniswap v2 `WETH/USDT` pair.
const MAINNET_UNIV2_WETH_USDT: Address = address!("0d4a11d5EEaaC28EC3F61d100daF4d40471f1852");
/// Canonical Ethereum Mainnet Uniswap v3 `USDC/WETH` (`500` ppm, tick spacing `10`).
const MAINNET_UNIV3_USDC_WETH_500: Address = address!("88e6A0c2dDD26FEEb64F039a2c41296FcB3f5640");
/// Canonical Ethereum Mainnet Uniswap v3 `USDC/WETH` (`3_000` ppm, tick spacing `60`).
const MAINNET_UNIV3_USDC_WETH_3000: Address = address!("8ad599c3A0ff1De082011EFDDc58f1908eb6e6D8");

/// Default conservative `ETH/USDC` quote (`$3,000` USDC(6) per `1 ETH`) used when a monitored
/// position omits an explicit quote override.
const DEFAULT_MAINNET_ETH_PRICE_USDC6: u64 = 3_000_000_000;

/// Default future re-entry gas limit for protection cost optimization.
const DEFAULT_REENTRY_GAS_LIMIT: u64 = 300_000;

/// Default Ethereum Mainnet EIP-1559 competitive priority-fee bid tiers (`1 / 2 / 5 gwei`).
const DEFAULT_MAINNET_BID_TIERS: [BidTierSpec; 3] = [
    BidTierSpec {
        label: "p50",
        priority_fee_per_gas_wei: 1_000_000_000,
        p_incl_bps: 8_000,
    },
    BidTierSpec {
        label: "p75",
        priority_fee_per_gas_wei: 2_000_000_000,
        p_incl_bps: 9_200,
    },
    BidTierSpec {
        label: "p90",
        priority_fee_per_gas_wei: 5_000_000_000,
        p_incl_bps: 9_800,
    },
];

/// Validates that a numeric chain ID matches Ethereum Mainnet (`1`) (`W2-09`).
///
/// # Errors
///
/// Fails closed if `chain_id != Chain::EthereumMainnet.chain_id().0`.
pub fn validate_mainnet_chain_id(chain_id: u64) -> eyre::Result<()> {
    let expected = Chain::EthereumMainnet.chain_id().0;
    if chain_id != expected {
        eyre::bail!(
            "hpm-reth-mainnet is strictly bound to Ethereum Mainnet (chain_id = {expected}); \
             refusing to run on chain_id = {chain_id}"
        );
    }
    Ok(())
}

/// Validates that a Reth [`ChainSpec`] targets Ethereum Mainnet (`chain_id = 1`) (`W2-09`).
///
/// # Errors
///
/// Fails closed if `chain_spec.chain.id() != Chain::EthereumMainnet.chain_id().0`.
pub fn validate_mainnet_chain_spec(chain_spec: &ChainSpec) -> eyre::Result<()> {
    validate_mainnet_chain_id(chain_spec.chain.id())
}

/// CLI extension arguments attached to `reth_ethereum_cli::Cli` for HPM `ExEx` configuration.
#[derive(Clone, Debug, Args)]
pub struct MainnetHostArgs {
    /// Directory storing durable `redb` undo WALs, Sentinel state, and crash-atomic `.rkyv`
    /// snapshots.
    #[arg(
        long = "hpm.data-dir",
        env = "HPM_RETH_MAINNET_DATA_DIR",
        default_value = "./hpm-reth-mainnet-data"
    )]
    pub data_dir: PathBuf,

    /// Optional HCL schema 2.1 `policy "protect"` file path. When omitted, the sentinel runs in
    /// safe zero-custody `Tier0UnsignedWebhook` observation mode.
    #[arg(long = "hpm.policy-file", env = "HPM_PROTECT_POLICY_FILE")]
    pub policy_file: Option<PathBuf>,

    /// Optional Unix domain socket path for the isolated `hpm-onnx-sidecar` (`HPMX`).
    #[arg(long = "hpm.onnx-socket", env = "HPM_ONNX_SIDECAR_SOCKET")]
    pub onnx_socket: Option<PathBuf>,

    /// Optional ONNX `models/manifest.toml` path pinning Tier-A and Tier-B SHA-256 digests and
    /// rollout stages (`W2-08`). When omitted while `--hpm.onnx-socket` is set, compile-time
    /// pinned digests (`PINNED_TIER_A_MODEL_SHA256` / `PINNED_TIER_B_MODEL_SHA256`) and
    /// `PeerUidAllowlist::same_effective_uid()` are enforced.
    #[arg(long = "hpm.models-manifest", env = "HPM_ONNX_MODELS_MANIFEST")]
    pub models_manifest: Option<PathBuf>,

    /// Optional pre-existing verified `.rkyv` [`PoolSnapshot`] path used to bootstrap a fresh
    /// HPM data directory on an already-synced non-genesis Reth node (`W2-05(b)`).
    #[arg(long = "hpm.seed-snapshot", env = "HPM_SEED_SNAPSHOT_PATH")]
    pub seed_snapshot: Option<PathBuf>,

    /// Explicit opt-in allowing a fresh HPM data directory to checkpoint an empty pool snapshot
    /// at a non-genesis head when neither `--hpm.seed-snapshot` nor live MDBX pools are present.
    /// Defaults to `false` (fail closed, `W2-05(b)`).
    #[arg(long = "hpm.allow-empty-bootstrap", default_value_t = false)]
    pub allow_empty_bootstrap: bool,

    /// Rolling reversible undo window in blocks for `ExEx` #2 (`DEFAULT_EXEX_UNDO_DEPTH = 256`).
    #[arg(
        long = "hpm.max-undo-depth",
        env = "HPM_EXEX_MAX_UNDO_DEPTH",
        default_value_t = DEFAULT_EXEX_UNDO_DEPTH
    )]
    pub max_undo_depth: u64,

    /// Periodic full `.rkyv` disk checkpoint cadence in blocks (`redb` WAL stays immediate every
    /// block; genesis, structural pool admissions, and reorgs always write `.rkyv` immediately).
    #[arg(
        long = "hpm.rkyv-checkpoint-cadence-blocks",
        env = "HPM_EXEX_RKYV_CHECKPOINT_CADENCE_BLOCKS",
        default_value_t = DEFAULT_RKYV_CHECKPOINT_CADENCE_BLOCKS
    )]
    pub rkyv_checkpoint_cadence_blocks: u64,

    /// Disable selective Channel-3 `evm2` deep-call replay inside `ExEx` #2 (enabled by default).
    #[arg(long = "hpm.disable-ch3-replay", default_value_t = false)]
    pub disable_ch3_replay: bool,
}

/// Default `.rkyv` full-snapshot disk checkpoint cadence in blocks for Ethereum Mainnet `ExEx` #2.
pub const DEFAULT_RKYV_CHECKPOINT_CADENCE_BLOCKS: u64 = 32;

impl Default for MainnetHostArgs {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./hpm-reth-mainnet-data"),
            policy_file: None,
            onnx_socket: None,
            models_manifest: None,
            seed_snapshot: None,
            allow_empty_bootstrap: false,
            max_undo_depth: DEFAULT_EXEX_UNDO_DEPTH,
            rkyv_checkpoint_cadence_blocks: DEFAULT_RKYV_CHECKPOINT_CADENCE_BLOCKS,
            disable_ch3_replay: false,
        }
    }
}

/// Static seed descriptor for hydrating an existing Ethereum Mainnet AMM pool directly from local
/// Reth MDBX state during fresh-directory cold bootstrap (`W2-05(b)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapPoolSpec {
    /// Deployed AMM pool contract address.
    pub address: Address,
    /// Pool family partition (`UniV2`, `UniV3`, `AeroV2`, `AeroCl`).
    pub pool_kind: PoolKindTag,
    /// Ordered constituent ERC-20 token addresses `[token0, token1]`.
    pub tokens: [Address; 2],
    /// Protocol swap wire ABI tag.
    pub wire_abi: SwapWireAbi,
    /// Optional swap fee in parts-per-million (`None` hydrates live via `fee()`).
    pub fee_ppm: Option<u32>,
    /// Optional CLMM tick spacing (`None` hydrates live via `tickSpacing()`).
    pub tick_spacing: Option<i32>,
    /// Optional token 0 ERC-20 decimals (`None` hydrates live via `decimals()`).
    pub token0_decimals: Option<u8>,
    /// Optional token 1 ERC-20 decimals (`None` hydrates live via `decimals()`).
    pub token1_decimals: Option<u8>,
}

/// Returns canonical public Ethereum Mainnet flagship Uniswap v2/v3 pool descriptors used for
/// live MDBX bootstrap on already-synced nodes when no `--hpm.seed-snapshot` is supplied
/// (`W2-05(b)`).
#[must_use]
pub fn canonical_mainnet_bootstrap_pools() -> Vec<BootstrapPoolSpec> {
    vec![
        BootstrapPoolSpec {
            address: MAINNET_UNIV2_USDC_WETH,
            pool_kind: PoolKindTag::UniV2,
            tokens: [MAINNET_USDC, MAINNET_WETH],
            wire_abi: SwapWireAbi::UniV2,
            fee_ppm: Some(3_000),
            tick_spacing: None,
            token0_decimals: Some(6),
            token1_decimals: Some(18),
        },
        BootstrapPoolSpec {
            address: MAINNET_UNIV2_WETH_USDT,
            pool_kind: PoolKindTag::UniV2,
            tokens: [MAINNET_WETH, MAINNET_USDT],
            wire_abi: SwapWireAbi::UniV2,
            fee_ppm: Some(3_000),
            tick_spacing: None,
            token0_decimals: Some(18),
            token1_decimals: Some(6),
        },
        BootstrapPoolSpec {
            address: MAINNET_UNIV3_USDC_WETH_500,
            pool_kind: PoolKindTag::UniV3,
            tokens: [MAINNET_USDC, MAINNET_WETH],
            wire_abi: SwapWireAbi::UniV3Router02,
            fee_ppm: Some(500),
            tick_spacing: Some(10),
            token0_decimals: Some(6),
            token1_decimals: Some(18),
        },
        BootstrapPoolSpec {
            address: MAINNET_UNIV3_USDC_WETH_3000,
            pool_kind: PoolKindTag::UniV3,
            tokens: [MAINNET_USDC, MAINNET_WETH],
            wire_abi: SwapWireAbi::UniV3Router02,
            fee_ppm: Some(3_000),
            tick_spacing: Some(60),
            token0_decimals: Some(6),
            token1_decimals: Some(18),
        },
    ]
}

/// Active Ethereum Mainnet position descriptor monitored by `"hpm-sentinel"` for Stage-1
/// prefiltering, Stage-2 counterfactual `evm2` simulation, and `ProtocolRiskSignal` escalation
/// (`W2-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitoredPositionSpec {
    /// Deterministic 32-byte monitored position key.
    pub position_key: B256,
    /// Position holder custody address (`recipient == holder`).
    pub holder: Address,
    /// Position state probes evaluated pre- and post-tx inside Stage-2 `evm2`.
    pub probes: Vec<PositionStateProbe>,
    /// Watched AMM pool addresses registered on [`WatchlistRegistry`].
    pub watched_pools: Vec<Address>,
    /// Watched protocol, vault, lending market, or proxy/beacon/diamond addresses.
    pub watched_protocols_and_proxies: Vec<Address>,
    /// Watched price oracle feeds.
    pub watched_oracles: Vec<Address>,
    /// Watched ERC-20 tokens.
    pub watched_tokens: Vec<Address>,
    /// Pre-computed unsigned [`HotExitPlan`]s (templates with `pinned_block_hash == B256::ZERO`
    /// automatically re-anchor to the active canonical pin on block advance).
    pub hot_exit_plans: Vec<HotExitPlan>,
    /// Exact rational native ETH price quote in `base_currency` smallest units.
    pub native_price: NativePriceQuote,
    /// Conservative forgone yield over horizon in `base_currency` smallest units.
    pub forgone_yield_base: U256,
    /// Estimated future re-entry gas limit.
    pub reentry_gas_limit: u64,
    /// Deterministic baseline threat materialization probability (`0..=10_000` bps).
    pub base_p_material_bps: u16,
    /// Candidate Ethereum Mainnet EIP-1559 priority-fee bid tiers.
    pub bid_tiers: Vec<BidTierSpec>,
    /// Optional custom `HpmPostConditionGuardV2` address (`None` uses canonical CREATE2 address).
    pub guard_v2_address: Option<Address>,
}

impl MonitoredPositionSpec {
    /// Creates a monitored position descriptor with conservative Ethereum Mainnet economic defaults.
    #[must_use]
    pub fn new(position_key: B256, holder: Address) -> Self {
        Self {
            position_key,
            holder,
            probes: Vec::new(),
            watched_pools: Vec::new(),
            watched_protocols_and_proxies: Vec::new(),
            watched_oracles: Vec::new(),
            watched_tokens: Vec::new(),
            hot_exit_plans: Vec::new(),
            native_price: NativePriceQuote::per_eth(U256::from(DEFAULT_MAINNET_ETH_PRICE_USDC6)),
            forgone_yield_base: U256::ZERO,
            reentry_gas_limit: DEFAULT_REENTRY_GAS_LIMIT,
            base_p_material_bps: 10_000,
            bid_tiers: DEFAULT_MAINNET_BID_TIERS.to_vec(),
            guard_v2_address: None,
        }
    }

    /// Returns `true` iff `target` matches any address watched or probed by this position.
    #[must_use]
    pub fn matches_target(&self, target: Address) -> bool {
        if self.holder == target
            || self.watched_pools.contains(&target)
            || self.watched_protocols_and_proxies.contains(&target)
            || self.watched_oracles.contains(&target)
            || self.watched_tokens.contains(&target)
        {
            return true;
        }
        self.probes
            .iter()
            .any(|probe| probe_mentions_target(probe, target))
    }
}

/// Observable alert, intent, or resync outcome produced by the live `"hpm-sentinel"` `ExEx`
/// pipeline (`W2-01`).
#[derive(Clone, Debug)]
pub enum SentinelHostOutcome {
    /// An admitted mempool candidate completed live [`SentinelEngine::evaluate_candidate_tx`]
    /// evaluation.
    CandidateEvaluated {
        /// Monitored position key evaluated.
        position_key: B256,
        /// Candidate transaction hash.
        tx_hash: B256,
        /// Complete typed Sentinel evaluation outcome.
        outcome: Box<CandidateEvalOutcome>,
    },
    /// A `lane_id = 0` [`ProtocolRiskSignal`] from `"hpm-indexer"` fired a deterministic trigger
    /// and was escalated by Sentinel.
    RiskSignalEscalated {
        /// Monitored position key escalated.
        position_key: B256,
        /// Originating risk signal from `"hpm-indexer"`.
        signal: Box<ProtocolRiskSignal>,
        /// Deterministic fired trigger matching active policy rules.
        fired_trigger: Box<FiredTrigger>,
        /// Zero-custody unsigned Tier-0 alert payload emitted when dispatch is not suspended.
        tier0_payload: Option<Box<Tier0UnsignedWebhookPayload>>,
    },
    /// `lane_id = 0` priority overflow set `priority_resync_required()`, triggering a mandatory
    /// watchlist and canonical snapshot resync.
    PriorityResyncPerformed {
        /// Cumulative missed priority frame count reported by `DualLaneReceiver`.
        missed_priority_count: u64,
        /// Latest canonical block height resynchronized from [`SnapshotPublisher`], if available.
        synced_block_number: Option<u64>,
    },
}

/// Concrete runtime configuration shared by the Ethereum Mainnet `hpm-indexer` and `hpm-sentinel`
/// `ExEx` tasks.
#[derive(Clone, Debug)]
pub struct MainnetExExConfig {
    /// Root data directory holding `redb` checkpoints, undo WALs, and `.rkyv` snapshots.
    pub data_dir: PathBuf,
    /// Active declarative `policy "protect"` specification for `hpm-sentinel`.
    pub protect_policy: ProtectPolicySpec,
    /// Optional ONNX sidecar Unix domain socket path (`Disabled` when `None`).
    pub onnx_socket: Option<PathBuf>,
    /// Optional ONNX `models/manifest.toml` path overriding compile-time pinned digests (`W2-08`).
    pub models_manifest: Option<PathBuf>,
    /// Optional pre-existing verified `.rkyv` [`PoolSnapshot`] path for fresh non-genesis
    /// bootstrap (`W2-05(b)`).
    pub seed_snapshot: Option<PathBuf>,
    /// Explicit opt-in permitting an empty bootstrap snapshot at non-genesis head (default `false`).
    pub allow_empty_bootstrap: bool,
    /// Optional explicit Ethereum Mainnet pools to hydrate from live MDBX on cold non-genesis start.
    pub bootstrap_pools: Vec<BootstrapPoolSpec>,
    /// Active monitored positions wired into `"hpm-sentinel"`'s watchlist, probes, and hot-exit
    /// cache (`W2-01`).
    pub monitored_positions: Vec<MonitoredPositionSpec>,
    /// Rolling reversible undo WAL window in blocks.
    pub max_undo_depth: u64,
    /// Periodic `.rkyv` snapshot checkpoint cadence in blocks (`>= 1`).
    pub rkyv_checkpoint_cadence_blocks: u64,
    /// Whether Channel-3 selective `evm2` replay is enabled in `ExEx` #2.
    pub enable_channel3_replay: bool,
}

impl MainnetExExConfig {
    /// Constructs a production configuration from parsed [`MainnetHostArgs`].
    ///
    /// # Errors
    ///
    /// Returns an error if `--hpm.policy-file` cannot be read or contains invalid HCL.
    pub fn from_args(args: &MainnetHostArgs) -> eyre::Result<Self> {
        let protect_policy = match &args.policy_file {
            Some(path) => load_protect_policy_file(path)?,
            None => default_mainnet_protect_policy(),
        };
        Ok(Self {
            data_dir: args.data_dir.clone(),
            protect_policy,
            onnx_socket: args.onnx_socket.clone(),
            models_manifest: args.models_manifest.clone(),
            seed_snapshot: args.seed_snapshot.clone(),
            allow_empty_bootstrap: args.allow_empty_bootstrap,
            bootstrap_pools: Vec::new(),
            monitored_positions: Vec::new(),
            max_undo_depth: args.max_undo_depth,
            rkyv_checkpoint_cadence_blocks: args.rkyv_checkpoint_cadence_blocks.max(1),
            enable_channel3_replay: !args.disable_ch3_replay,
        })
    }

    /// Creates a self-contained configuration rooted at `data_dir` using the default safe
    /// zero-custody `Tier0UnsignedWebhook` protection policy.
    #[must_use]
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            protect_policy: default_mainnet_protect_policy(),
            onnx_socket: None,
            models_manifest: None,
            seed_snapshot: None,
            allow_empty_bootstrap: false,
            bootstrap_pools: Vec::new(),
            monitored_positions: Vec::new(),
            max_undo_depth: DEFAULT_EXEX_UNDO_DEPTH,
            rkyv_checkpoint_cadence_blocks: DEFAULT_RKYV_CHECKPOINT_CADENCE_BLOCKS,
            enable_channel3_replay: true,
        }
    }

    /// Path to `sentinel_state.redb` (`Durability::Immediate` checkpoint + Layer-4 ledger).
    #[must_use]
    pub fn sentinel_db_path(&self) -> PathBuf {
        self.data_dir.join(format!(
            "sentinel-state-{}.redb",
            Chain::EthereumMainnet.chain_id().0
        ))
    }
}

/// Builds a validated, peer-authenticated, SHA-256-pinned [`OnnxClientConfig`] and
/// [`PinnedOnnxModelManifest`] from [`MainnetExExConfig`] (`W2-08`).
///
/// Returns `Ok(None)` when `config.onnx_socket` is `None`. When `config.onnx_socket` is `Some`,
/// enforces `SO_PEERCRED` (`PeerUidAllowlist::same_effective_uid()`) and non-zero Tier-A / Tier-B
/// SHA-256 digests loaded either from `config.models_manifest` (`OnnxClientConfig::from_manifest_file`)
/// or from the compile-time pinned manifest (`OnnxClientConfig::with_default_socket()`).
///
/// # Errors
///
/// Fails closed if `models_manifest` cannot be read/parsed, if effective UID resolution fails, or
/// if `OnnxClientConfig::validate` rejects missing/zero digests or missing UID allowlists.
pub fn build_mainnet_onnx_client_config(
    config: &MainnetExExConfig,
) -> eyre::Result<Option<(OnnxClientConfig, PinnedOnnxModelManifest)>> {
    let Some(socket_path) = &config.onnx_socket else {
        return Ok(None);
    };

    if let Some(manifest_path) = &config.models_manifest {
        let (cfg, manifest) =
            OnnxClientConfig::from_manifest_file(socket_path.clone(), manifest_path)?;
        return Ok(Some((cfg, manifest)));
    }

    let mut cfg = OnnxClientConfig::with_default_socket()?;
    cfg.socket_path.clone_from(socket_path);
    cfg.validate()?;
    Ok(Some((cfg, PinnedOnnxModelManifest::canonical_default())))
}

/// In-process lock-free coordination bus pairing `"hpm-indexer"` and `"hpm-sentinel"` inside the
/// same Reth process (`SPEC-14 §2.4`, `SPEC-15 §5.3`, `ADR-030`).
///
/// Shares [`SnapshotPublisher`] (`scc::HashMap` + `tokio::sync::watch` + dual-lane
/// `IndexerSubscriberReceiver`) zero-copy across both `ExEx` tasks, retains published handles for
/// late subscribers even when `"hpm-indexer"` starts before `"hpm-sentinel"` (`W2-02`), carries
/// reverse [`SentinelWatchlistSync`] control updates back into `"hpm-indexer"`, and broadcasts
/// observable [`SentinelHostOutcome`]s (`W2-01`).
#[derive(Clone, Debug)]
pub struct SharedMainnetExExBus {
    publisher_tx: Arc<watch::Sender<Option<Arc<SnapshotPublisher>>>>,
    _publisher_keepalive_rx: watch::Receiver<Option<Arc<SnapshotPublisher>>>,
    watchlist_tx: mpsc::Sender<SentinelWatchlistSync>,
    watchlist_rx: Arc<Mutex<Option<mpsc::Receiver<SentinelWatchlistSync>>>>,
    sentinel_outcomes_tx: broadcast::Sender<SentinelHostOutcome>,
    code_cache: SharedCodeCache,
}

impl Default for SharedMainnetExExBus {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedMainnetExExBus {
    /// Creates a new in-process `ExEx` coordination bus.
    #[must_use]
    pub fn new() -> Self {
        let (publisher_tx, publisher_keepalive_rx) = watch::channel(None);
        let (watchlist_tx, watchlist_rx) = mpsc::channel(DEFAULT_WATCHLIST_CHANNEL_CAPACITY);
        let (sentinel_outcomes_tx, _) = broadcast::channel(DEFAULT_SENTINEL_OUTCOME_CAPACITY);
        Self {
            publisher_tx: Arc::new(publisher_tx),
            _publisher_keepalive_rx: publisher_keepalive_rx,
            watchlist_tx,
            watchlist_rx: Arc::new(Mutex::new(Some(watchlist_rx))),
            sentinel_outcomes_tx,
            code_cache: SharedCodeCache::default(),
        }
    }

    /// Returns a shared handle to the bounded cross-block immutable bytecode cache shared between
    /// co-hosted `"hpm-indexer"` and `"hpm-sentinel"` persistent MDBX bridges.
    #[must_use]
    pub fn code_cache(&self) -> SharedCodeCache {
        self.code_cache.share()
    }

    /// Publishes `"hpm-indexer"`'s live [`SnapshotPublisher`] handle to co-hosted consumers.
    ///
    /// Uses `send_replace` alongside an internal keepalive receiver so late subscribers calling
    /// [`Self::subscribe_publisher`] after startup always observe the published handle (`W2-02`).
    pub fn publish_indexer(&self, publisher: Arc<SnapshotPublisher>) {
        let _ = self.publisher_tx.send_replace(Some(publisher));
    }

    /// Returns a `watch` receiver observing `"hpm-indexer"`'s published [`SnapshotPublisher`].
    #[must_use]
    pub fn subscribe_publisher(&self) -> watch::Receiver<Option<Arc<SnapshotPublisher>>> {
        self.publisher_tx.subscribe()
    }

    /// Returns the currently published [`SnapshotPublisher`], if `"hpm-indexer"` has published it.
    #[must_use]
    pub fn latest_publisher(&self) -> Option<Arc<SnapshotPublisher>> {
        self.publisher_tx.borrow().clone()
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

    /// Emits an observable [`SentinelHostOutcome`] to any subscribed monitors or tests (`W2-01`).
    pub fn emit_sentinel_outcome(&self, outcome: SentinelHostOutcome) {
        let _ = self.sentinel_outcomes_tx.send(outcome);
    }

    /// Subscribes to live [`SentinelHostOutcome`] events emitted by `"hpm-sentinel"` (`W2-01`).
    #[must_use]
    pub fn subscribe_sentinel_outcomes(&self) -> broadcast::Receiver<SentinelHostOutcome> {
        self.sentinel_outcomes_tx.subscribe()
    }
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

/// Builds the default fail-safe zero-custody (`Tier0UnsignedWebhook`) Ethereum Mainnet protection
/// policy used when no custom HCL policy file is provided.
#[must_use]
pub fn default_mainnet_protect_policy() -> ProtectPolicySpec {
    ProtectPolicySpec {
        label: "ethereum_mainnet_default_shield".to_owned(),
        version: "1.0.0".to_owned(),
        risk_mandate_ref: "risk_mandate.default".to_owned(),
        scope: ProtectScope {
            positions: vec!["position.default_monitor".to_owned()],
            base_currency: "asset.usdc_ethereum".to_owned(),
            exit_sink_asset: "asset.usdc_ethereum".to_owned(),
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
            flags: AntiGriefingFlags::ALL,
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

/// Loads and validates a pre-existing `.rkyv` [`PoolSnapshot`] seed file (`--hpm.seed-snapshot`)
/// before bootstrapping a fresh Ethereum Mainnet HPM data directory (`W2-05(b)`).
///
/// Validates `rkyv` bytecheck integrity, Ethereum Mainnet chain parity (`chain_id = 1`),
/// [`PoolSnapshot::validate_invariants`], and canonical block-anchor compatibility against
/// `head_ref` and `provider`.
///
/// # Errors
///
/// Fails closed if the file cannot be read, fails `rkyv`/invariant validation, targets a non-mainnet
/// chain, is ahead of `head_ref`, or diverges from the node's canonical header hash/state root.
pub fn load_verified_seed_snapshot<P>(
    path: &Path,
    head_ref: BlockRef,
    provider: &P,
) -> eyre::Result<PoolSnapshot>
where
    P: HeaderProvider,
{
    let aligned = PoolSnapshot::read_aligned_file(path)?;
    let snapshot = PoolSnapshot::from_rkyv_bytes(aligned.as_slice())?;
    validate_mainnet_chain_id(snapshot.header.chain_id)?;
    snapshot.validate_invariants()?;

    let snap_num = snapshot.header.block_number;
    let snap_hash = snapshot.header.block_hash.to_b256();
    let snap_root = snapshot.header.state_root.to_b256();

    if snap_num > head_ref.number {
        eyre::bail!(
            "seed snapshot {} is anchored at future block {snap_num} ahead of node head {}",
            path.display(),
            head_ref.number
        );
    }

    if snap_num == head_ref.number {
        if snap_hash != head_ref.hash {
            eyre::bail!(
                "seed snapshot {} block hash {snap_hash} != node head hash {} at block {snap_num}",
                path.display(),
                head_ref.hash
            );
        }
        if head_ref.state_root != B256::ZERO
            && snap_root != B256::ZERO
            && snap_root != head_ref.state_root
        {
            eyre::bail!(
                "seed snapshot {} state root {snap_root} != node head state root {} at block {snap_num}",
                path.display(),
                head_ref.state_root
            );
        }
    } else if let Ok(Some(hdr)) = provider.sealed_header_by_hash(snap_hash) {
        if hdr.number() != snap_num {
            eyre::bail!(
                "seed snapshot {} header height {snap_num} != provider header height {} for hash {snap_hash}",
                path.display(),
                hdr.number()
            );
        }
    } else if let Ok(Some(hdr_by_num)) = provider.sealed_header(snap_num)
        && hdr_by_num.hash() != snap_hash
    {
        eyre::bail!(
            "seed snapshot {} block hash {snap_hash} != canonical header hash {} at block {snap_num}",
            path.display(),
            hdr_by_num.hash()
        );
    }

    info!(
        target: "hpm::reth_mainnet::bootstrap",
        seed_path = %path.display(),
        block_number = snap_num,
        block_hash = %snap_hash,
        pool_count = snapshot.csr.num_pools,
        active_pools = snapshot.bitmaps.active_pools.len(),
        "loaded and verified seed PoolSnapshot for fresh indexer bootstrap"
    );
    Ok(snapshot)
}

/// Hydrates existing Ethereum Mainnet AMM pools (`specs`) directly from a pinned live Reth MDBX
/// [`CanonicalStateReader`] at `head_ref`, populating live reserves/CLMM `slot0`/liquidity and
/// validating [`PoolSnapshot`] v8 invariants (`W2-05(b)`).
///
/// Returns `(hydrated_snapshot, newly_hydrated_pool_count)`.
///
/// # Errors
///
/// Returns an error if snapshot construction, pool admission, reserve/CLMM materialization, or
/// invariant validation fails.
pub fn bootstrap_pool_snapshot_from_mdbx(
    head_ref: BlockRef,
    excess_blob_gas: Option<u64>,
    reader: &CanonicalStateReader,
    specs: &[BootstrapPoolSpec],
) -> eyre::Result<(PoolSnapshot, usize)> {
    let mut snapshot = empty_pool_snapshot(head_ref)?;
    let hydrated =
        hydrate_specs_into_snapshot(&mut snapshot, head_ref, excess_blob_gas, reader, specs)?;
    Ok((snapshot, hydrated))
}

enum DecodedBootstrapState {
    UniV2 {
        reserve0: u128,
        reserve1: u128,
    },
    Clmm {
        kind: PoolKindTag,
        sqrt_price: U256,
        tick: i32,
        liquidity: u128,
    },
}

struct PreparedBootstrapPool {
    address: Address,
    pool_kind: PoolKindTag,
    record: DiscoveredEntityRecord,
    init_liq: InitialLiquidity,
    state: DecodedBootstrapState,
}

const MAX_BOOTSTRAP_TOKEN_DECIMALS: u8 = 36;
const BOOTSTRAP_PPM_DENOMINATOR: u32 = 1_000_000;

#[inline]
const fn is_supported_bootstrap_kind(kind: PoolKindTag) -> bool {
    matches!(
        kind,
        PoolKindTag::UniV2 | PoolKindTag::UniV3 | PoolKindTag::AeroCl
    )
}

#[inline]
const fn pool_needs_venue_hydration(kind: PoolKindTag, params: &DiscoveredPoolParams) -> bool {
    match kind {
        PoolKindTag::UniV2 => params.fee_ppm.is_none(),
        PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
            params.fee_ppm.is_none() || params.tick_spacing.is_none()
        }
        _ => false,
    }
}

struct LazyBootstrapSession<'a> {
    head_ref: BlockRef,
    excess_blob_gas: Option<u64>,
    hydration_enabled: bool,
    init_attempted: bool,
    reader: &'a CanonicalStateReader,
    session: Option<Evm2ReplaySession<'a, CanonicalStateReader>>,
}

impl<'a> LazyBootstrapSession<'a> {
    const fn new(
        head_ref: BlockRef,
        excess_blob_gas: Option<u64>,
        reader: &'a CanonicalStateReader,
    ) -> Self {
        Self {
            head_ref,
            excess_blob_gas,
            hydration_enabled: head_ref.timestamp >= MAINNET_CANCUN_TIMESTAMP,
            init_attempted: false,
            reader,
            session: None,
        }
    }

    #[inline]
    const fn hydration_enabled(&self) -> bool {
        self.hydration_enabled
    }

    fn get_or_init(&mut self) -> Option<&mut Evm2ReplaySession<'a, CanonicalStateReader>> {
        if !self.hydration_enabled {
            return None;
        }
        if !self.init_attempted {
            self.init_attempted = true;
            let pin = OverlayPin::from_block_ref(self.head_ref, 0, B256::ZERO, 0);
            let sim_header = pin.to_snapshot_header(self.excess_blob_gas.or(Some(0)));
            self.session = ChainSimulator::for_header(
                sim_header,
                SimulationBlockMode::HistoricalReplay,
                Address::ZERO,
                BaseL1FeeConfig::zero(self.head_ref.number),
            )
            .ok()
            .map(|sim| Evm2ReplaySession::new(sim, self.reader));
        }
        self.session.as_mut()
    }
}

struct BootstrapHydrationCaches {
    /// Lazily initialized verified on-chain ERC-20 `decimals()` results (`Some(dec)` or `None` if
    /// view call failed/exceeded 36), pre-seeded from `snapshot.tokens` only on the first spec
    /// missing explicit decimals and never populated from unverified `spec.token{0,1}_decimals`.
    token_decimals: Option<revm::primitives::HashMap<Address, Option<u8>>>,
    /// Inline cache of EIP-7702 delegation prefix (`0xef0100`) checks keyed by `code_hash`
    /// (typically 1–4 factory codehashes across hundreds of pools), populated strictly on
    /// `Ok(code)` so `Err(_)` keeps identical non-rejecting fallback semantics.
    eip7702_by_codehash: SmallVec<[(B256, bool); 4]>,
    /// Tokens already in `snapshot.tokens` or guaranteed to be admitted by an earlier spec in
    /// the current batch, mirroring `admit_discovered_amm_pools_batch`'s `BatchTokenLookup`.
    batch_known_tokens: revm::primitives::HashSet<Address>,
    /// Pool addresses guaranteed to be admitted by an earlier spec in the current batch.
    seen_admissible_addrs: revm::primitives::HashSet<Address>,
    /// Whether `snapshot` already contained pools before this batch started.
    had_existing_pools: bool,
}

impl BootstrapHydrationCaches {
    fn from_snapshot(snapshot: &PoolSnapshot, specs_len: usize) -> Self {
        let mut batch_known_tokens = revm::primitives::HashSet::default();
        if !snapshot.tokens.is_empty() {
            batch_known_tokens.reserve(snapshot.tokens.len());
            for meta in &snapshot.tokens {
                batch_known_tokens.insert(meta.address.to_address());
            }
        }
        let mut seen_admissible_addrs = revm::primitives::HashSet::default();
        seen_admissible_addrs.reserve(specs_len);
        Self {
            token_decimals: None,
            eip7702_by_codehash: SmallVec::new(),
            batch_known_tokens,
            seen_admissible_addrs,
            had_existing_pools: snapshot.csr.num_pools > 0,
        }
    }

    fn is_eip7702_delegated(&mut self, reader: &CanonicalStateReader, code_hash: B256) -> bool {
        for &(cached_hash, delegated) in &self.eip7702_by_codehash {
            if cached_hash == code_hash {
                return delegated;
            }
        }
        if let Ok(code) = reader.code_by_hash(code_hash) {
            let delegated = code.original_byte_slice().starts_with(&[0xef, 0x01, 0x00]);
            if self.eip7702_by_codehash.len() < 32 {
                self.eip7702_by_codehash.push((code_hash, delegated));
            }
            return delegated;
        }
        false
    }

    fn ensure_token_decimals_map(
        &mut self,
        snapshot: &PoolSnapshot,
    ) -> &mut revm::primitives::HashMap<Address, Option<u8>> {
        self.token_decimals.get_or_insert_with(|| {
            let mut map = revm::primitives::HashMap::default();
            map.reserve(snapshot.tokens.len().saturating_add(16));
            for meta in &snapshot.tokens {
                map.insert(meta.address.to_address(), Some(meta.decimals));
            }
            map
        })
    }

    fn hydrate_record_params(
        &mut self,
        snapshot: &PoolSnapshot,
        spec: &BootstrapPoolSpec,
        record: &mut DiscoveredEntityRecord,
        lazy_session: &mut LazyBootstrapSession<'_>,
    ) {
        if !lazy_session.hydration_enabled() {
            return;
        }
        let missing_tok0 = record.pool_params.token0_decimals.is_none();
        let missing_tok1 = record.pool_params.token1_decimals.is_none();
        let venue_needs_evm = pool_needs_venue_hydration(spec.pool_kind, &record.pool_params);
        if !(missing_tok0 || missing_tok1 || venue_needs_evm) {
            return;
        }

        let [tok0, tok1] = spec.tokens;
        let mut tok0_cached_failed = false;
        let mut tok0_needs_evm = false;
        let mut tok1_cached_failed = false;
        let mut tok1_needs_evm = false;

        if missing_tok0 || missing_tok1 {
            let map = self.ensure_token_decimals_map(snapshot);
            if missing_tok0 {
                if tok0.is_zero() {
                    record.pool_params.token0_decimals = Some(18);
                } else if let Some(&cached) = map.get(&tok0) {
                    if let Some(dec) = cached {
                        record.pool_params.token0_decimals = Some(dec);
                    } else {
                        tok0_cached_failed = true;
                    }
                } else {
                    tok0_needs_evm = true;
                }
            }
            if missing_tok1 {
                if tok1.is_zero() {
                    record.pool_params.token1_decimals = Some(18);
                } else if let Some(&cached) = map.get(&tok1) {
                    if let Some(dec) = cached {
                        record.pool_params.token1_decimals = Some(dec);
                    } else {
                        tok1_cached_failed = true;
                    }
                } else {
                    tok1_needs_evm = true;
                }
            }
        }

        if !(tok0_needs_evm || tok1_needs_evm || venue_needs_evm) {
            return;
        }

        // Mask already-failed tokens across the call so `hydrate_discovered_pool_params` does not
        // re-execute reverting `decimals()` calls while still hydrating venue fee/tickSpacing.
        if tok0_cached_failed {
            record.pool_params.token0_decimals = Some(0);
        }
        if tok1_cached_failed {
            record.pool_params.token1_decimals = Some(0);
        }
        if let Some(session) = lazy_session.get_or_init() {
            PoolSnapshotMutator::hydrate_discovered_pool_params(snapshot, record, session);
        }
        if tok0_cached_failed {
            record.pool_params.token0_decimals = None;
        }
        if tok1_cached_failed {
            record.pool_params.token1_decimals = None;
        }

        if (tok0_needs_evm || tok1_needs_evm)
            && let Some(map) = self.token_decimals.as_mut()
        {
            if tok0_needs_evm {
                map.insert(tok0, record.pool_params.token0_decimals);
            }
            if tok1_needs_evm {
                map.insert(tok1, record.pool_params.token1_decimals);
            }
        }
    }

    #[inline]
    fn token_decimals_resolvable(&self, tok: Address, param_dec: Option<u8>) -> bool {
        param_dec.is_some_and(|d| d <= MAX_BOOTSTRAP_TOKEN_DECIMALS)
            || tok.is_zero()
            || self.batch_known_tokens.contains(&tok)
    }

    fn record_guaranteed_admissible(
        &self,
        spec: &BootstrapPoolSpec,
        params: &DiscoveredPoolParams,
    ) -> bool {
        let [tok0, tok1] = spec.tokens;
        if tok0 == tok1
            || !self.token_decimals_resolvable(tok0, params.token0_decimals)
            || !self.token_decimals_resolvable(tok1, params.token1_decimals)
        {
            return false;
        }
        match spec.pool_kind {
            PoolKindTag::UniV2 => params
                .fee_ppm
                .is_some_and(|f| f < BOOTSTRAP_PPM_DENOMINATOR),
            PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
                params
                    .fee_ppm
                    .is_some_and(|f| f < BOOTSTRAP_PPM_DENOMINATOR)
                    && params.tick_spacing.is_some_and(|ts| ts > 0)
            }
            _ => false,
        }
    }

    #[inline]
    fn mark_admissible(&mut self, spec: &BootstrapPoolSpec) {
        let [tok0, tok1] = spec.tokens;
        self.seen_admissible_addrs.insert(spec.address);
        self.batch_known_tokens.insert(tok0);
        self.batch_known_tokens.insert(tok1);
    }
}

fn hydrate_specs_into_snapshot(
    snapshot: &mut PoolSnapshot,
    head_ref: BlockRef,
    excess_blob_gas: Option<u64>,
    reader: &CanonicalStateReader,
    specs: &[BootstrapPoolSpec],
) -> eyre::Result<usize> {
    if specs.is_empty() {
        return Ok(0);
    }

    let mut lazy_session = LazyBootstrapSession::new(head_ref, excess_blob_gas, reader);

    let mut scratch_delta = ReversibleBlockDelta {
        block_number: head_ref.number,
        block_hash: B256Bytes::from(head_ref.hash),
        parent_hash: B256Bytes::from(head_ref.parent_hash),
        uni_v2_deltas: Vec::new(),
        clmm_deltas: Vec::new(),
    };
    let mut scratch_touched = Vec::new();

    if let [single] = specs {
        let hydrated = hydrate_single_bootstrap_pool(
            snapshot,
            head_ref,
            reader,
            &mut lazy_session,
            single,
            &mut scratch_delta,
            &mut scratch_touched,
        )?;
        snapshot.validate_invariants()?;
        return Ok(usize::from(hydrated));
    }

    let mut pool_addr_index = hpm_exex_indexer::build_pool_addr_index(snapshot);
    let mut caches = BootstrapHydrationCaches::from_snapshot(snapshot, specs.len());
    let mut prepared = Vec::with_capacity(specs.len());
    for spec in specs {
        if (caches.had_existing_pools
            && pool_addr_index.contains_key(&AddressBytes::from(spec.address)))
            || caches.seen_admissible_addrs.contains(&spec.address)
        {
            continue;
        }
        if let Some(item) = prepare_bootstrap_pool(
            snapshot,
            head_ref,
            reader,
            &mut lazy_session,
            &mut caches,
            spec,
        )? {
            if caches.record_guaranteed_admissible(spec, &item.record.pool_params) {
                caches.mark_admissible(spec);
            }
            prepared.push(item);
        }
    }

    if prepared.is_empty() {
        snapshot.validate_invariants()?;
        return Ok(0);
    }

    let pre_existing_pools = snapshot.csr.num_pools;
    let batch_refs: Vec<(&DiscoveredEntityRecord, Option<_>)> =
        prepared.iter().map(|item| (&item.record, None)).collect();
    let admitted = PoolSnapshotMutator::admit_discovered_amm_pools_batch(
        snapshot,
        &batch_refs,
        InitialLiquidity::NonZero,
        &mut pool_addr_index,
    )?;

    let hydrated_count = materialize_prepared_bootstrap_pools(
        snapshot,
        &prepared,
        pre_existing_pools,
        admitted.len(),
        |addr| pool_addr_index.get(&addr).copied(),
        &mut scratch_delta,
        &mut scratch_touched,
    )?;

    snapshot.validate_invariants()?;
    Ok(hydrated_count)
}

fn prepare_bootstrap_pool(
    snapshot: &PoolSnapshot,
    head_ref: BlockRef,
    reader: &CanonicalStateReader,
    lazy_session: &mut LazyBootstrapSession<'_>,
    caches: &mut BootstrapHydrationCaches,
    spec: &BootstrapPoolSpec,
) -> eyre::Result<Option<PreparedBootstrapPool>> {
    let Some(acct) = reader.basic_account(spec.address)? else {
        debug!(
            target: "hpm::reth_mainnet::bootstrap",
            pool = %spec.address,
            block_number = head_ref.number,
            "bootstrap pool not deployed at head block; skipping"
        );
        return Ok(None);
    };
    if acct.code_hash == KECCAK256_EMPTY || acct.code_hash.is_zero() {
        return Ok(None);
    }
    let [tok0, tok1] = spec.tokens;
    if tok0 == tok1 {
        return Ok(None);
    }
    if !is_supported_bootstrap_kind(spec.pool_kind) {
        debug!(
            target: "hpm::reth_mainnet::bootstrap",
            pool = %spec.address,
            kind = ?spec.pool_kind,
            "skipping unsupported pool kind during live MDBX bootstrap"
        );
        return Ok(None);
    }
    // Reject EIP-7702 delegated EOAs (`0xef0100`) masquerading as pools (`E3034`).
    if caches.is_eip7702_delegated(reader, acct.code_hash) {
        warn!(
            target: "hpm::reth_mainnet::bootstrap",
            pool = %spec.address,
            "skipping EIP-7702 delegated account during MDBX pool bootstrap"
        );
        return Ok(None);
    }

    let (init_liq, state) = match spec.pool_kind {
        PoolKindTag::UniV2 => {
            let slot8 = reader.storage_at(spec.address, U256::from(8u64))?;
            let decoded = decode_univ2_slot8(slot8);
            let init_liq = if decoded.reserve0 > 0 && decoded.reserve1 > 0 {
                InitialLiquidity::NonZero
            } else {
                InitialLiquidity::Empty
            };
            (
                init_liq,
                DecodedBootstrapState::UniV2 {
                    reserve0: decoded.reserve0,
                    reserve1: decoded.reserve1,
                },
            )
        }
        PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
            let slot0_word = reader.storage_at(spec.address, U256::ZERO)?;
            let decoded = decode_univ3_slot0(slot0_word);
            let liq_word = reader.storage_at(spec.address, U256::from(4u64))?;
            let liquidity = u128::try_from(liq_word & U256::from(u128::MAX)).unwrap_or(0);
            let init_liq = if liquidity > 0 && !decoded.sqrt_price_x96.is_zero() {
                InitialLiquidity::NonZero
            } else {
                InitialLiquidity::Empty
            };
            let sqrt_price = if decoded.sqrt_price_x96.is_zero() {
                U256::from(1u128 << 96)
            } else {
                decoded.sqrt_price_x96
            };
            (
                init_liq,
                DecodedBootstrapState::Clmm {
                    kind: spec.pool_kind,
                    sqrt_price,
                    tick: decoded.tick,
                    liquidity,
                },
            )
        }
        _ => return Ok(None),
    };

    let mut record = build_bootstrap_discovery_record(head_ref, acct.code_hash, spec);
    caches.hydrate_record_params(snapshot, spec, &mut record, lazy_session);

    Ok(Some(PreparedBootstrapPool {
        address: spec.address,
        pool_kind: spec.pool_kind,
        record,
        init_liq,
        state,
    }))
}

fn materialize_prepared_bootstrap_pools<F>(
    snapshot: &mut PoolSnapshot,
    prepared: &[PreparedBootstrapPool],
    pre_existing_pools: u32,
    admitted_len: usize,
    lookup_pool: F,
    scratch_delta: &mut ReversibleBlockDelta,
    scratch_touched: &mut Vec<u32>,
) -> eyre::Result<usize>
where
    F: Fn(AddressBytes) -> Option<(PoolKindTag, u32, hpm_pool_state::PoolId)>,
{
    if admitted_len == 0 {
        return Ok(0);
    }

    let mut applied_newly_admitted = vec![false; admitted_len];
    let mut hydrated_count: usize = 0;

    for item in prepared {
        let Some((admitted_kind, row_idx, pid)) = lookup_pool(AddressBytes::from(item.address))
        else {
            continue;
        };
        if admitted_kind != item.pool_kind {
            continue;
        }
        let Some(new_offset) = pid.0.checked_sub(pre_existing_pools) else {
            continue;
        };
        let Ok(slot_idx) = usize::try_from(new_offset) else {
            continue;
        };
        let Some(applied_flag) = applied_newly_admitted.get_mut(slot_idx) else {
            continue;
        };
        if *applied_flag {
            continue;
        }
        *applied_flag = true;

        if matches!(item.init_liq, InitialLiquidity::Empty) {
            if let Ok(pid_us) = usize::try_from(pid.0)
                && let Some(locator) = snapshot.csr.pool_locator.get_mut(pid_us)
            {
                locator.flags = hpm_pool_state::PoolFlags::new(
                    locator.flags.bits() & !hpm_pool_state::PoolFlags::ACTIVE,
                );
            }
            snapshot.bitmaps.active_pools.remove(pid.0);
        }

        match item.state {
            DecodedBootstrapState::UniV2 { reserve0, reserve1 } => {
                PoolSnapshotMutator::apply_univ2_reserves(
                    snapshot,
                    row_idx,
                    reserve0,
                    reserve1,
                    scratch_delta,
                    scratch_touched,
                )?;
            }
            DecodedBootstrapState::Clmm {
                kind,
                sqrt_price,
                tick,
                liquidity,
            } => {
                PoolSnapshotMutator::apply_clmm_state(
                    snapshot,
                    kind,
                    row_idx,
                    sqrt_price,
                    tick,
                    liquidity,
                    scratch_delta,
                    scratch_touched,
                )?;
            }
        }
        hydrated_count = hydrated_count.saturating_add(1);
    }

    Ok(hydrated_count)
}

fn hydrate_single_record_if_needed(
    snapshot: &PoolSnapshot,
    spec: &BootstrapPoolSpec,
    record: &mut DiscoveredEntityRecord,
    lazy_session: &mut LazyBootstrapSession<'_>,
) {
    if !lazy_session.hydration_enabled() {
        return;
    }
    let [tok0, tok1] = spec.tokens;
    let needs_tok0 = record.pool_params.token0_decimals.is_none()
        && !tok0.is_zero()
        && !snapshot
            .tokens
            .iter()
            .any(|m| m.address.to_address() == tok0);
    let needs_tok1 = record.pool_params.token1_decimals.is_none()
        && !tok1.is_zero()
        && !snapshot
            .tokens
            .iter()
            .any(|m| m.address.to_address() == tok1);
    if (needs_tok0 || needs_tok1 || pool_needs_venue_hydration(spec.pool_kind, &record.pool_params))
        && let Some(session) = lazy_session.get_or_init()
    {
        PoolSnapshotMutator::hydrate_discovered_pool_params(snapshot, record, session);
    }
}

fn hydrate_single_bootstrap_pool(
    snapshot: &mut PoolSnapshot,
    head_ref: BlockRef,
    reader: &CanonicalStateReader,
    lazy_session: &mut LazyBootstrapSession<'_>,
    spec: &BootstrapPoolSpec,
    scratch_delta: &mut ReversibleBlockDelta,
    scratch_touched: &mut Vec<u32>,
) -> eyre::Result<bool> {
    let Some(acct) = reader.basic_account(spec.address)? else {
        debug!(
            target: "hpm::reth_mainnet::bootstrap",
            pool = %spec.address,
            block_number = head_ref.number,
            "bootstrap pool not deployed at head block; skipping"
        );
        return Ok(false);
    };
    if acct.code_hash == KECCAK256_EMPTY || acct.code_hash.is_zero() {
        return Ok(false);
    }
    let [tok0, tok1] = spec.tokens;
    if tok0 == tok1 {
        return Ok(false);
    }
    if !is_supported_bootstrap_kind(spec.pool_kind) {
        debug!(
            target: "hpm::reth_mainnet::bootstrap",
            pool = %spec.address,
            kind = ?spec.pool_kind,
            "skipping unsupported pool kind during live MDBX bootstrap"
        );
        return Ok(false);
    }
    // Reject EIP-7702 delegated EOAs (`0xef0100`) masquerading as pools (`E3034`).
    if let Ok(code) = reader.code_by_hash(acct.code_hash)
        && code.original_byte_slice().starts_with(&[0xef, 0x01, 0x00])
    {
        warn!(
            target: "hpm::reth_mainnet::bootstrap",
            pool = %spec.address,
            "skipping EIP-7702 delegated account during MDBX pool bootstrap"
        );
        return Ok(false);
    }

    let mut record = build_bootstrap_discovery_record(head_ref, acct.code_hash, spec);
    hydrate_single_record_if_needed(snapshot, spec, &mut record, lazy_session);

    match spec.pool_kind {
        PoolKindTag::UniV2 => {
            let slot8 = reader.storage_at(spec.address, U256::from(8u64))?;
            let decoded = decode_univ2_slot8(slot8);
            let init_liq = if decoded.reserve0 > 0 && decoded.reserve1 > 0 {
                InitialLiquidity::NonZero
            } else {
                InitialLiquidity::Empty
            };
            if PoolSnapshotMutator::admit_discovered_amm_pool(snapshot, &record, None, init_liq)?
                .is_some()
                && let Some((_, row_idx, _)) = find_pool_by_address(snapshot, spec.address)
            {
                PoolSnapshotMutator::apply_univ2_reserves(
                    snapshot,
                    row_idx,
                    decoded.reserve0,
                    decoded.reserve1,
                    scratch_delta,
                    scratch_touched,
                )?;
                return Ok(true);
            }
        }
        PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
            let slot0_word = reader.storage_at(spec.address, U256::ZERO)?;
            let decoded = decode_univ3_slot0(slot0_word);
            let liq_word = reader.storage_at(spec.address, U256::from(4u64))?;
            let liquidity = u128::try_from(liq_word & U256::from(u128::MAX)).unwrap_or(0);
            let init_liq = if liquidity > 0 && !decoded.sqrt_price_x96.is_zero() {
                InitialLiquidity::NonZero
            } else {
                InitialLiquidity::Empty
            };
            if PoolSnapshotMutator::admit_discovered_amm_pool(snapshot, &record, None, init_liq)?
                .is_some()
                && let Some((_, row_idx, _)) = find_pool_by_address(snapshot, spec.address)
            {
                let sqrt_price = if decoded.sqrt_price_x96.is_zero() {
                    U256::from(1u128 << 96)
                } else {
                    decoded.sqrt_price_x96
                };
                PoolSnapshotMutator::apply_clmm_state(
                    snapshot,
                    spec.pool_kind,
                    row_idx,
                    sqrt_price,
                    decoded.tick,
                    liquidity,
                    scratch_delta,
                    scratch_touched,
                )?;
                return Ok(true);
            }
        }
        _ => {}
    }

    Ok(false)
}

fn build_bootstrap_discovery_record(
    head_ref: BlockRef,
    code_hash: B256,
    spec: &BootstrapPoolSpec,
) -> DiscoveredEntityRecord {
    DiscoveredEntityRecord {
        chain_id: Chain::EthereumMainnet.chain_id().0,
        block_number: head_ref.number,
        block_hash: B256Bytes::from(head_ref.hash),
        tx_hash: B256Bytes::default(),
        codehash: B256Bytes::from(code_hash),
        impl_address: None,
        impl_codehash: None,
        safety_flags: SAFETY_FLAGS_ALL_CLEAN,
        entity: DiscoveredEntityKind::AmmPool {
            address: AddressBytes::from(spec.address),
            singleton_pool_id: None,
            pool_kind_tag: spec.pool_kind as u8,
            wire_abi: spec.wire_abi as u8,
            tokens: vec![
                AddressBytes::from(spec.tokens[0]),
                AddressBytes::from(spec.tokens[1]),
            ],
            trust_tier: DiscoveryTrustTier::ManifestPinned,
        },
        pool_params: DiscoveredPoolParams {
            fee_ppm: spec.fee_ppm,
            tick_spacing: spec.tick_spacing,
            is_stable: None,
            token0_decimals: spec.token0_decimals,
            token1_decimals: spec.token1_decimals,
            factory_address: None,
        },
    }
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
///
/// Returns `None` for read-only loaded accounts that experienced no state transition.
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
            let (prev_nonce, prev_balance, prev_codehash) =
                account_info_fields(bundle_acct.original_info.as_ref());
            let (next_nonce, next_balance, next_codehash) =
                account_info_fields(bundle_acct.info.as_ref());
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

fn account_info_fields(info: Option<&AccountInfo>) -> (u64, U256, B256) {
    match info {
        Some(acc) => (acc.nonce, acc.balance, acc.code_hash),
        None => (0, U256::ZERO, KECCAK256_EMPTY),
    }
}

fn extract_per_block_receipt_logs(
    chain: &RethChain<EthPrimitives>,
) -> Vec<Vec<CommittedReceiptLog>> {
    let mut per_block = Vec::with_capacity(chain.len());

    for (block, receipts) in chain.blocks_and_receipts() {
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
            let tx_hash = *tx.tx_hash();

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

        per_block.push(logs);
    }

    per_block
}

/// Extracts both Channel-2 [`BundleState`] transitions and Channel-1 committed receipt logs from
/// a Reth Ethereum [`RethChain<EthPrimitives>`].
#[must_use]
pub fn extract_chain_bundle_diff(chain: &RethChain<EthPrimitives>) -> BundleDiffView {
    let outcome = chain.execution_outcome();
    let mut diff = extract_bundle_state_diffs(outcome.first_block, &outcome.bundle);
    for mut logs in extract_per_block_receipt_logs(chain) {
        diff.receipt_logs.append(&mut logs);
    }
    diff
}

#[inline]
fn encode_tx_2718_reusing<T: Encodable2718>(tx: &T, scratch: &mut Vec<u8>) -> Bytes {
    scratch.clear();
    tx.encode_2718(scratch);
    Bytes::copy_from_slice(scratch.as_slice())
}

fn decompose_mainnet_per_block_diffs(
    chain: &RethChain<EthPrimitives>,
) -> eyre::Result<Vec<BundleDiffView>> {
    let block_numbers: Vec<u64> = chain
        .blocks_iter()
        .map(alloy_consensus::BlockHeader::number)
        .collect();
    if block_numbers.is_empty() {
        return Ok(Vec::new());
    }

    let mut logs_by_block = extract_per_block_receipt_logs(chain);
    if block_numbers.len() == 1 {
        let outcome = chain.execution_outcome();
        let mut diff = extract_bundle_state_diffs(outcome.first_block, &outcome.bundle);
        diff.receipt_logs = logs_by_block.into_iter().next().unwrap_or_default();
        return Ok(vec![diff]);
    }

    let outcome = chain.execution_outcome();
    let bundle = &outcome.bundle;

    if bundle.state.is_empty() && bundle.contracts.is_empty() {
        let mut diffs = Vec::with_capacity(block_numbers.len());
        let mut logs_iter = logs_by_block.into_iter();
        for block_number in block_numbers {
            diffs.push(BundleDiffView {
                first_block: block_number,
                receipt_logs: logs_iter.next().unwrap_or_default(),
                ..BundleDiffView::default()
            });
        }
        return Ok(diffs);
    }

    if bundle.reverts.len() != block_numbers.len() {
        eyre::bail!(
            "refusing multi-block transition extraction ({} blocks) with non-empty aggregate \
             BundleState but bundle.reverts.len() == {} (expected exact per-block reverts)",
            block_numbers.len(),
            bundle.reverts.len()
        );
    }

    let prefix_len = bundle.reverts.len().saturating_sub(1);
    let earliest_cap: usize = bundle
        .reverts
        .iter()
        .take(prefix_len)
        .fold(0usize, |acc, r| acc.saturating_add(r.len()));
    let mut earliest_revert_block: revm::primitives::HashMap<Address, usize> =
        revm::primitives::HashMap::default();
    earliest_revert_block.reserve(earliest_cap);
    for (idx, block_reverts) in bundle.reverts.iter().take(prefix_len).enumerate() {
        for (addr, _) in block_reverts {
            earliest_revert_block.entry(*addr).or_insert(idx);
        }
    }

    let mut cursor = SparseRevertOverlay::new(bundle);
    let mut diffs_rev: Vec<BundleDiffView> = Vec::with_capacity(block_numbers.len());
    let mut sorted_reverts_scratch: Vec<(Address, &AccountRevert)> = Vec::new();

    for (idx, block_reverts) in bundle.reverts.iter().enumerate().rev() {
        let Some(&block_number) = block_numbers.get(idx) else {
            eyre::bail!("missing block number at index {idx} during transition decomposition");
        };
        let mut diff = extract_single_block_diff_from_revert(
            block_number,
            &cursor,
            bundle,
            block_reverts,
            &mut sorted_reverts_scratch,
        );
        if idx > 0 {
            for (address, acct_revert) in block_reverts {
                if earliest_revert_block
                    .get(address)
                    .is_some_and(|&first_idx| first_idx < idx)
                {
                    cursor.apply_revert(*address, acct_revert);
                }
            }
        }
        if let Some(logs) = logs_by_block.get_mut(idx) {
            diff.receipt_logs = core::mem::take(logs);
        }
        diffs_rev.push(diff);
    }

    diffs_rev.reverse();
    Ok(diffs_rev)
}

fn compute_mainnet_block_ch3_prefix_end(
    block: &reth_primitives_traits::RecoveredBlock<reth_ethereum_primitives::Block>,
    receipts: &[reth_ethereum_primitives::Receipt],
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

/// Extracts exact per-block [`CommittedBlockTransition`]s from a Reth Ethereum
/// [`RethChain<EthPrimitives>`], decomposing multi-block [`BundleState`] transitions via REVM's
/// per-block `reverts` without cloning `BundleState` or `BundleAccount` (`W2-05(a)`, `D1-03`).
///
/// # Errors
///
/// Fails closed if a multi-block chain contains non-empty aggregate state diffs without matching
/// per-block `bundle.reverts` entries.
pub fn extract_committed_transitions(
    chain: &RethChain<EthPrimitives>,
) -> eyre::Result<Vec<CommittedBlockTransition>> {
    extract_committed_transitions_filtered(chain, |_, _, _, _, _| true)
}

/// Extracts exact per-block [`CommittedBlockTransition`]s from a Reth Ethereum
/// [`RethChain<EthPrimitives>`] without cloning `BundleState`, lazily EIP-2718-encoding ONLY
/// transactions accepted by `should_encode` using a single reusable scratch `Vec<u8>`.
///
/// # Errors
///
/// Fails closed if a multi-block chain contains non-empty aggregate state diffs without matching
/// per-block `bundle.reverts` entries.
pub fn extract_committed_transitions_filtered<F>(
    chain: &RethChain<EthPrimitives>,
    should_encode: F,
) -> eyre::Result<Vec<CommittedBlockTransition>>
where
    F: FnMut(usize, usize, Address, Option<Address>, &reth_ethereum_primitives::Receipt) -> bool,
{
    let diffs = decompose_mainnet_per_block_diffs(chain)?;
    if diffs.is_empty() {
        return Ok(Vec::new());
    }
    let frames = extract_block_frames_filtered(chain, should_encode);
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
/// Fails closed if a multi-block chain contains non-empty aggregate state diffs without matching
/// per-block `bundle.reverts` entries.
pub fn extract_committed_transitions_for_watch(
    chain: &RethChain<EthPrimitives>,
    watch: Option<&ExtractionWatchSets>,
) -> eyre::Result<Vec<CommittedBlockTransition>> {
    let diffs = decompose_mainnet_per_block_diffs(chain)?;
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
                    compute_mainnet_block_ch3_prefix_end(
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
    let frames = extract_block_frames_filtered(chain, |block_idx, tx_idx, _, _, _| {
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

/// Borrowed sparse reverse-state overlay avoiding `BundleState::clone()`, `BundleAccount::clone()`,
/// and `AccountRevert::clone()` during per-block revert decomposition.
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
    fn status(&self) -> Option<AccountStatus> {
        match self.overlay {
            AccountOverlayState::Overridden(ov) => Some(ov.status),
            AccountOverlayState::Deleted => None,
            AccountOverlayState::Unmodified => self.base_acct.map(|a| a.status),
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

#[expect(
    clippy::too_many_lines,
    reason = "extracts per-block account, storage, and deployed bytecode diffs from a revert slice using compact address-grouped local sorting"
)]
fn extract_single_block_diff_from_revert<'a>(
    block_number: u64,
    cursor: &SparseRevertOverlay<'a>,
    full_bundle: &'a BundleState,
    block_reverts: &'a [(Address, AccountRevert)],
    sorted_reverts: &mut Vec<(Address, &'a AccountRevert)>,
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

        let view = cursor.account_view(&address);
        let post_info = view.info();
        let post_status = view.status();

        let pre_info = match &acct_revert.account {
            AccountInfoRevert::DoNothing => post_info,
            AccountInfoRevert::DeleteIt => None,
            AccountInfoRevert::RevertTo(info) => Some(info),
        };

        let mut addr_had_storage_diff = false;
        for (&slot, &rev_slot) in &acct_revert.storage {
            let prev_value = match rev_slot {
                RevertToSlot::Some(v) => v,
                RevertToSlot::Destroyed => U256::ZERO,
            };
            let next_value = view.slot_value(slot);
            if prev_value != next_value {
                storage_diffs.push(StorageSlotDiff {
                    address,
                    slot,
                    prev_value,
                    next_value,
                });
                addr_had_storage_diff = true;
            }
        }

        if matches!(acct_revert.account, AccountInfoRevert::DeleteIt) || acct_revert.wipe_storage {
            view.for_each_nonzero_slot(|slot, present_value| {
                if !acct_revert.storage.contains_key(&slot) {
                    storage_diffs.push(StorageSlotDiff {
                        address,
                        slot,
                        prev_value: U256::ZERO,
                        next_value: present_value,
                    });
                    addr_had_storage_diff = true;
                }
            });
        }

        let storage_presence = if addr_had_storage_diff {
            StorageDeltaPresence::Present
        } else {
            StorageDeltaPresence::Absent
        };
        let status_opt = classify_reverted_block_account_transition(
            acct_revert,
            post_status,
            pre_info,
            post_info,
            storage_presence,
        );
        if let Some(status) = status_opt {
            let (prev_nonce, prev_balance, prev_codehash) = account_info_fields(pre_info);
            let (next_nonce, next_balance, next_codehash) = account_info_fields(post_info);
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
            if next_codehash != KECCAK256_EMPTY
                && !next_codehash.is_zero()
                && next_codehash != prev_codehash
                && let Some(bytecode) = full_bundle.contracts.get(&next_codehash)
            {
                deployed_codes.push(DeployedCodeDiff {
                    codehash: next_codehash,
                    bytecode: bytecode.original_bytes(),
                });
            }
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
        receipt_logs: Vec::new(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StorageDeltaPresence {
    Absent,
    Present,
}

fn classify_reverted_block_account_transition(
    acct_revert: &AccountRevert,
    post_status: Option<AccountStatus>,
    pre_info: Option<&AccountInfo>,
    post_info: Option<&AccountInfo>,
    storage_presence: StorageDeltaPresence,
) -> Option<AccountTransitionKind> {
    if acct_revert.wipe_storage {
        return if post_info.is_none() {
            if acct_revert.previous_status == AccountStatus::Destroyed {
                Some(AccountTransitionKind::DestroyedAgain)
            } else {
                Some(AccountTransitionKind::Destroyed)
            }
        } else {
            Some(AccountTransitionKind::DestroyedChanged)
        };
    }

    match post_status {
        Some(AccountStatus::Destroyed) => return Some(AccountTransitionKind::Destroyed),
        Some(AccountStatus::DestroyedAgain) => return Some(AccountTransitionKind::DestroyedAgain),
        Some(AccountStatus::DestroyedChanged) => {
            return Some(AccountTransitionKind::DestroyedChanged);
        }
        _ => {}
    }

    if pre_info.is_none() && post_info.is_some() {
        Some(AccountTransitionKind::Created)
    } else if pre_info.is_some() && post_info.is_none() {
        Some(AccountTransitionKind::Destroyed)
    } else if pre_info != post_info
        || (storage_presence == StorageDeltaPresence::Present && post_info.is_some())
    {
        Some(AccountTransitionKind::Changed)
    } else {
        None
    }
}

/// Extracts ordered [`CanonicalBlockFrame`]s from a Reth Ethereum [`RethChain<EthPrimitives>`],
/// lazily EIP-2718-encoding ONLY transactions accepted by `should_encode` with one reusable
/// scratch `Vec<u8>`.
#[must_use]
pub fn extract_block_frames_filtered<F>(
    chain: &RethChain<EthPrimitives>,
    mut should_encode: F,
) -> Vec<CanonicalBlockFrame>
where
    F: FnMut(usize, usize, Address, Option<Address>, &reth_ethereum_primitives::Receipt) -> bool,
{
    let mut frames = Vec::with_capacity(chain.len());
    let mut scratch = Vec::new();

    for (block_idx, (block, receipts)) in chain.blocks_and_receipts().enumerate() {
        let header = block.header();
        let block_ref = BlockRef {
            chain: Chain::EthereumMainnet,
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
                tx_hash: *tx.tx_hash(),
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
            timestamp_ms: None,
            transactions,
        });
    }

    frames
}

/// Extracts ordered [`CanonicalBlockFrame`]s from a Reth Ethereum [`RethChain<EthPrimitives>`].
#[must_use]
pub fn extract_block_frames(chain: &RethChain<EthPrimitives>) -> Vec<CanonicalBlockFrame> {
    extract_block_frames_filtered(chain, |_, _, _, _, _| true)
}

/// Extracts ascending [`BlockRef`] metadata for every block in a Reth [`RethChain<EthPrimitives>`].
#[must_use]
pub fn extract_block_refs(chain: &RethChain<EthPrimitives>) -> Vec<BlockRef> {
    chain
        .blocks_iter()
        .map(|block| {
            let header = block.header();
            BlockRef {
                chain: Chain::EthereumMainnet,
                number: header.number(),
                hash: block.hash(),
                parent_hash: header.parent_hash(),
                state_root: header.state_root(),
                timestamp: header.timestamp(),
            }
        })
        .collect()
}

/// Translates a real Reth [`ExExNotification<EthPrimitives>`] into HPM's Reth-free
/// [`ChainFeedEvent`].
///
/// When handling [`ExExNotification::ChainReverted`], `lookup_reverted_to` is invoked with
/// `(parent_number, parent_hash)` so callers backed by a Reth [`HeaderProvider`] can supply the
/// exact ancestor `parent_hash`, `state_root`, and `timestamp`.
#[must_use]
pub fn translate_notification_with_lookup<F>(
    notification: &ExExNotification<EthPrimitives>,
    lookup_reverted_to: F,
) -> ChainFeedEvent
where
    F: FnOnce(u64, B256) -> Option<BlockRef>,
{
    match notification {
        ExExNotification::ChainCommitted { new } => ChainFeedEvent::CanonicalCommitted {
            chain: Chain::EthereumMainnet,
            blocks: extract_block_frames(new),
            diff: Arc::new(extract_chain_bundle_diff(new)),
        },
        ExExNotification::ChainReorged { old, new } => ChainFeedEvent::CanonicalReorged {
            chain: Chain::EthereumMainnet,
            reverted_blocks: extract_block_refs(old),
            committed_blocks: extract_block_frames(new),
            new_diff: Arc::new(extract_chain_bundle_diff(new)),
        },
        ExExNotification::ChainReverted { old } => {
            let first = old.first();
            let reverted_number = first.number().saturating_sub(1);
            let reverted_hash = first.parent_hash();
            let reverted_to =
                lookup_reverted_to(reverted_number, reverted_hash).unwrap_or(BlockRef {
                    chain: Chain::EthereumMainnet,
                    number: reverted_number,
                    hash: reverted_hash,
                    parent_hash: B256::ZERO,
                    state_root: B256::ZERO,
                    timestamp: first.timestamp().saturating_sub(12),
                });
            ChainFeedEvent::CanonicalReverted {
                chain: Chain::EthereumMainnet,
                reverted_blocks: extract_block_refs(old),
                reverted_to,
            }
        }
    }
}

/// Translates a Reth [`ExExNotification<EthPrimitives>`] using a [`HeaderProvider`] to resolve
/// exact reverted ancestor metadata.
#[must_use]
pub fn translate_notification<P>(
    notification: &ExExNotification<EthPrimitives>,
    provider: &P,
) -> ChainFeedEvent
where
    P: HeaderProvider,
{
    translate_notification_with_lookup(notification, |reverted_number, reverted_hash| {
        provider
            .sealed_header_by_hash(reverted_hash)
            .ok()
            .flatten()
            .map(|hdr| BlockRef {
                chain: Chain::EthereumMainnet,
                number: reverted_number,
                hash: reverted_hash,
                parent_hash: hdr.parent_hash(),
                state_root: hdr.state_root(),
                timestamp: hdr.timestamp(),
            })
    })
}

fn empty_bundle_diff() -> &'static Arc<BundleDiffView> {
    static EMPTY: OnceLock<Arc<BundleDiffView>> = OnceLock::new();
    EMPTY.get_or_init(|| Arc::new(BundleDiffView::default()))
}

/// Extracts header-only [`CanonicalBlockFrame`]s (`transactions: Vec::new()`) for
/// `"hpm-sentinel"`, which only consumes canonical block headers/pins in
/// [`SentinelEngine::on_chain_event`] and never inspects `CanonicalBlockFrame::transactions`.
fn extract_header_only_block_frames(chain: &RethChain<EthPrimitives>) -> Vec<CanonicalBlockFrame> {
    let mut frames = Vec::with_capacity(chain.len());
    for block in chain.blocks_iter() {
        let header = block.header();
        frames.push(CanonicalBlockFrame {
            header: BlockRef {
                chain: Chain::EthereumMainnet,
                number: header.number(),
                hash: block.hash(),
                parent_hash: header.parent_hash(),
                state_root: header.state_root(),
                timestamp: header.timestamp(),
            },
            base_fee_per_gas: header.base_fee_per_gas().map_or(0, u128::from),
            excess_blob_gas: header.excess_blob_gas(),
            prevrandao: header.mix_hash().unwrap_or(B256::ZERO),
            timestamp_ms: None,
            transactions: Vec::new(),
        });
    }
    frames
}

fn translate_notification_for_sentinel<P>(
    notification: &ExExNotification<EthPrimitives>,
    provider: &P,
) -> ChainFeedEvent
where
    P: HeaderProvider,
{
    match notification {
        ExExNotification::ChainCommitted { new } => ChainFeedEvent::CanonicalCommitted {
            chain: Chain::EthereumMainnet,
            blocks: extract_header_only_block_frames(new),
            diff: Arc::clone(empty_bundle_diff()),
        },
        ExExNotification::ChainReorged { old, new } => ChainFeedEvent::CanonicalReorged {
            chain: Chain::EthereumMainnet,
            reverted_blocks: extract_block_refs(old),
            committed_blocks: extract_header_only_block_frames(new),
            new_diff: Arc::clone(empty_bundle_diff()),
        },
        ExExNotification::ChainReverted { .. } => translate_notification(notification, provider),
    }
}

/// Translates an Ethereum L1 P2P transaction pool notification (`ValidPoolTransaction`) into
/// [`ChainFeedEvent::PendingMempoolTx`].
#[must_use]
pub fn translate_pool_transaction<T>(
    tx: &ValidPoolTransaction<T>,
    seen_at_unix_ms: u64,
) -> ChainFeedEvent
where
    T: PoolTransaction,
    T::Consensus: Encodable2718,
{
    let raw_eip2718 = Bytes::from(tx.transaction.clone_into_consensus().encoded_2718());
    ChainFeedEvent::PendingMempoolTx {
        chain: Chain::EthereumMainnet,
        tx_hash: *tx.hash(),
        raw_eip2718,
        seen_at_unix_ms,
        from: tx.sender(),
        to: tx.to(),
        nonce: tx.nonce(),
        max_fee_per_gas: tx.max_fee_per_gas(),
        max_priority_fee_per_gas: tx.priority_fee_or_price(),
        gas_limit: tx.gas_limit(),
    }
}

/// Resolves the target post-state canonical `(block_number, block_hash)` pinned by `"hpm-sentinel"`
/// for counterfactual next-block simulation after `notification`.
#[must_use]
pub fn notification_state_pin(notification: &ExExNotification<EthPrimitives>) -> (u64, B256) {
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

/// Resolves the canonical **pre-state** `(parent_block_number, parent_block_hash)` required by
/// `"hpm-indexer"` for selective Channel-3 `evm2` replay and multi-block overlay layering
/// (`W2-05(a)`).
///
/// For both `ChainCommitted` and `ChainReorged`, the pre-state before executing `new` is the
/// parent block of `new.first()` — NEVER the post-state tip of `new`!
#[must_use]
pub fn notification_pre_state_pin(notification: &ExExNotification<EthPrimitives>) -> (u64, B256) {
    match notification {
        ExExNotification::ChainCommitted { new } | ExExNotification::ChainReorged { new, .. } => {
            let first = new.first();
            (first.number().saturating_sub(1), first.parent_hash())
        }
        ExExNotification::ChainReverted { old } => {
            let first = old.first();
            (first.number().saturating_sub(1), first.parent_hash())
        }
    }
}

fn resolve_head_block_ref<P>(
    provider: &P,
    head: BlockNumHash,
) -> (BlockRef, u128, B256, Option<u64>)
where
    P: HeaderProvider,
{
    if let Ok(Some(hdr)) = provider.sealed_header_by_hash(head.hash) {
        let block_ref = BlockRef {
            chain: Chain::EthereumMainnet,
            number: head.number,
            hash: head.hash,
            parent_hash: hdr.parent_hash(),
            state_root: hdr.state_root(),
            timestamp: hdr.timestamp(),
        };
        let base_fee = hdr.base_fee_per_gas().map_or(0, u128::from);
        let prevrandao = hdr.mix_hash().unwrap_or(B256::ZERO);
        return (block_ref, base_fee, prevrandao, hdr.excess_blob_gas());
    }

    (
        BlockRef {
            chain: Chain::EthereumMainnet,
            number: head.number,
            hash: head.hash,
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: current_unix_secs(),
        },
        0,
        B256::ZERO,
        None,
    )
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn has_persisted_indexer_checkpoint(wal_path: &Path) -> eyre::Result<bool> {
    if !wal_path.exists() {
        return Ok(false);
    }
    let wal = ExExUndoWal::open(wal_path)?;
    Ok(wal.load_checkpoint(Chain::EthereumMainnet)?.is_some())
}

fn resolve_initial_indexer_pools<P>(
    provider: &P,
    config: &MainnetExExConfig,
    idx_cfg: &ExExIndexerConfig,
    head_ref: BlockRef,
    excess_blob_gas: Option<u64>,
) -> eyre::Result<PoolSnapshot>
where
    P: HeaderProvider + StateProviderFactory,
{
    if has_persisted_indexer_checkpoint(&idx_cfg.wal_path)? {
        // Warm restart: ExExIndexerEngine::open recovers pools & subsystems from redb + .rkyv.
        return empty_pool_snapshot(head_ref);
    }

    if let Some(seed_path) = &config.seed_snapshot {
        let mut snap = load_verified_seed_snapshot(seed_path, head_ref, provider)?;
        if !config.bootstrap_pools.is_empty()
            && let Ok(reader) = pin_canonical_mdbx_reader(
                provider,
                Chain::EthereumMainnet,
                snap.header.block_number,
                snap.header.block_hash.to_b256(),
            )
        {
            let snap_ref = BlockRef {
                chain: Chain::EthereumMainnet,
                number: snap.header.block_number,
                hash: snap.header.block_hash.to_b256(),
                parent_hash: snap.header.parent_hash.to_b256(),
                state_root: snap.header.state_root.to_b256(),
                timestamp: snap.header.timestamp,
            };
            let _ = hydrate_specs_into_snapshot(
                &mut snap,
                snap_ref,
                excess_blob_gas,
                &reader,
                &config.bootstrap_pools,
            )?;
        }
        if head_ref.number > 0 && snap.csr.num_pools == 0 && !config.allow_empty_bootstrap {
            eyre::bail!(
                "seed snapshot {} contains zero pools at non-genesis block {}; refusing to \
                 checkpoint an empty market",
                seed_path.display(),
                head_ref.number
            );
        }
        return Ok(snap);
    }

    if head_ref.number == 0 {
        if !config.bootstrap_pools.is_empty()
            && let Ok(reader) = pin_canonical_mdbx_reader(
                provider,
                Chain::EthereumMainnet,
                head_ref.number,
                head_ref.hash,
            )
        {
            let (snap, _) = bootstrap_pool_snapshot_from_mdbx(
                head_ref,
                excess_blob_gas,
                &reader,
                &config.bootstrap_pools,
            )?;
            return Ok(snap);
        }
        return empty_pool_snapshot(head_ref);
    }

    // Cold start on a non-genesis already-synced node: hydrate existing pools from live MDBX
    // before committing the initial checkpoint, failing closed if zero pools can be hydrated.
    let head_reader = pin_canonical_mdbx_reader(
        provider,
        Chain::EthereumMainnet,
        head_ref.number,
        head_ref.hash,
    )?;
    let default_specs;
    let specs = if config.bootstrap_pools.is_empty() {
        default_specs = canonical_mainnet_bootstrap_pools();
        default_specs.as_slice()
    } else {
        config.bootstrap_pools.as_slice()
    };
    let (snap, hydrated_count) =
        bootstrap_pool_snapshot_from_mdbx(head_ref, excess_blob_gas, &head_reader, specs)?;

    if hydrated_count == 0 && !config.allow_empty_bootstrap {
        eyre::bail!(
            "refusing to silently checkpoint an empty PoolSnapshot on fresh HPM data directory \
             at non-genesis block {} ({}); provide --hpm.seed-snapshot <PATH> or ensure \
             configured Ethereum Mainnet pools exist in local MDBX state (or pass \
             --hpm.allow-empty-bootstrap for synthetic testing)",
            head_ref.number,
            head_ref.hash
        );
    }

    info!(
        target: "hpm::reth_mainnet::bootstrap",
        block_number = head_ref.number,
        block_hash = %head_ref.hash,
        hydrated_pools = hydrated_count,
        active_pools = snap.bitmaps.active_pools.len(),
        "bootstrapped initial PoolSnapshot from live Reth MDBX state"
    );
    Ok(snap)
}

/// Runs the Ethereum Mainnet `ExEx` #2 (`"hpm-indexer"`) task inside Reth's `ExExManager`.
///
/// Guarantees:
/// - Validates Ethereum Mainnet (`chain_id = 1`) before touching storage (`W2-09`).
/// - Bootstraps existing pools via `--hpm.seed-snapshot` or live MDBX hydration on cold non-genesis
///   startup instead of silently writing an empty market checkpoint (`W2-05(b)`).
/// - Opens or resumes `ExExIndexerEngine` from durable `redb` checkpoint (`Durability::Immediate`).
/// - Calls `ctx.notifications.set_with_head(ExExHead)` so Reth replays missed reverts/commits.
/// - Publishes `Arc<SnapshotPublisher>` onto `bus` with late-subscriber retention (`W2-02`).
/// - Pins the **parent pre-state** zero-`dyn` `MdbxSnapshotHandle` per canonical notification and
///   drives exact per-block [`CommittedBlockTransition`]s into `process_committed_transitions` /
///   `process_reorg_transitions` (`W2-05(a)`).
/// - Emits `ExExEvent::FinishedHeight` strictly post-`fsync` from `outcome.finished_block_to_emit`
///   and NEVER on `ChainReverted`.
///
/// # Errors
///
/// Returns an error on chain-ID mismatch, bootstrap validation, storage, WAL, or continuity
/// failure.
pub async fn run_indexer_exex<Node>(
    mut ctx: ExExContext<Node>,
    config: MainnetExExConfig,
    bus: SharedMainnetExExBus,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = EthPrimitives>>,
{
    validate_mainnet_chain_id(ctx.config.chain.chain().id())?;
    validate_mainnet_chain_id(ctx.provider().chain_spec().chain().id())?;

    std::fs::create_dir_all(&config.data_dir)?;
    let (head_ref, _, _, excess_blob_gas) = resolve_head_block_ref(ctx.provider(), ctx.head);

    let mut idx_cfg = ExExIndexerConfig::new(Chain::EthereumMainnet, &config.data_dir);
    idx_cfg.max_undo_depth = config.max_undo_depth;
    idx_cfg.enable_channel3_replay = config.enable_channel3_replay;
    idx_cfg.publisher.rkyv_checkpoint_cadence_blocks = config.rkyv_checkpoint_cadence_blocks.max(1);

    let initial_pools = resolve_initial_indexer_pools(
        ctx.provider(),
        &config,
        &idx_cfg,
        head_ref,
        excess_blob_gas,
    )?;

    let mut engine = ExExIndexerEngine::open(idx_cfg, initial_pools, None)?;
    let startup_head = checkpoint_to_exex_head(engine.checkpoint());
    ctx.notifications.set_with_head(startup_head);
    bus.publish_indexer(Arc::clone(engine.publisher()));

    info!(
        target: "hpm::reth_mainnet::indexer",
        block_number = startup_head.block.number,
        block_hash = %startup_head.block.hash,
        pool_count = engine.working_pools().csr.num_pools,
        "hpm-indexer ExEx started and aligned to ExExCheckpoint"
    );

    let mut mdbx_bridge = PersistentMdbxBridge::spawn_idle_with_code_cache(
        Chain::EthereumMainnet,
        DEFAULT_STATE_CHANNEL_CAPACITY,
        bus.code_cache(),
    )?;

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
                    apply_indexer_watchlist_sync(&mut engine, &sync);
                } else {
                    watchlist_rx = None;
                }
            }
            maybe_notif = ctx.notifications.try_next() => {
                let Some(notification) = maybe_notif? else {
                    break;
                };
                run_off_reactor_blocking(|| {
                    process_indexer_notification(
                        &ctx,
                        &mut engine,
                        &mut mdbx_bridge,
                        &config,
                        &notification,
                    )
                })?;
            }
        }
    }

    Ok(())
}

fn run_off_reactor_blocking<R>(f: impl FnOnce() -> R) -> R {
    if tokio::runtime::Handle::try_current().is_ok_and(|h| {
        matches!(
            h.runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        )
    }) {
        tokio::task::block_in_place(f)
    } else {
        f()
    }
}

fn apply_indexer_watchlist_sync(engine: &mut ExExIndexerEngine, sync: &SentinelWatchlistSync) {
    match engine.apply_watchlist_sync(sync) {
        Ok(ack) => {
            debug!(
                target: "hpm::reth_mainnet::indexer",
                revision = ack.revision,
                "applied in-process SentinelWatchlistSync and broadcast WatchlistAck"
            );
        }
        Err(err) => {
            warn!(
                target: "hpm::reth_mainnet::indexer",
                error = %err,
                "rejected SentinelWatchlistSync"
            );
        }
    }
}

fn process_indexer_notification<Node>(
    ctx: &ExExContext<Node>,
    engine: &mut ExExIndexerEngine,
    mdbx_bridge: &mut PersistentMdbxBridge,
    config: &MainnetExExConfig,
    notification: &ExExNotification<EthPrimitives>,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = EthPrimitives>>,
{
    let is_reverted = matches!(notification, ExExNotification::ChainReverted { .. });
    let (pre_num, pre_hash) = notification_pre_state_pin(notification);
    match mdbx_bridge.switch_head_from_factory(ctx.provider(), pre_num, pre_hash) {
        Ok(reader) => engine.set_state_reader(Some(reader)),
        Err(err) => {
            warn!(
                target: "hpm::reth_mainnet::indexer",
                parent_block_number = pre_num,
                parent_block_hash = %pre_hash,
                error = %err,
                "unable to pin pre-state MDBX reader for notification; proceeding with diff-only view"
            );
            engine.set_state_reader(None);
            mdbx_bridge.release_head();
        }
    }

    let watch = config.enable_channel3_replay.then(|| engine.watch_sets());
    let step_result = match notification {
        ExExNotification::ChainCommitted { new } => {
            let transitions = extract_committed_transitions_for_watch(new, watch)?;
            engine.process_committed_transitions(&transitions)
        }
        ExExNotification::ChainReorged { old, new } => {
            let reverted_blocks = extract_block_refs(old);
            let transitions = extract_committed_transitions_for_watch(new, watch)?;
            engine.process_reorg_transitions(&reverted_blocks, &transitions)
        }
        ExExNotification::ChainReverted { .. } => {
            let feed_event = translate_notification(notification, ctx.provider());
            engine.process_event(feed_event)
        }
    };

    // Release the MDBX read transaction promptly between notifications while retaining the
    // persistent worker thread and immutable SharedCodeCache.
    engine.set_state_reader(None);
    mdbx_bridge.release_head();
    let outcome = step_result?;

    // Strict post-fsync FinishedHeight barrier from exact durable block pair:
    // NEVER advance on ChainReverted!
    if !is_reverted && let Some((finished_num, finished_hash)) = outcome.finished_block_to_emit {
        let finished = BlockNumHash::new(finished_num, finished_hash);
        ctx.events.send(ExExEvent::FinishedHeight(finished))?;
    }

    Ok(())
}

#[derive(Clone, Debug)]
struct PendingTxMeta {
    from: Address,
    to: Option<Address>,
    input: Bytes,
    gas_limit: u64,
    access_list_addresses: Vec<Address>,
    access_list_slots: Vec<(Address, B256)>,
    is_eip7702_delegated: bool,
}

impl PendingTxMeta {
    fn from_pool_tx<T>(tx: &ValidPoolTransaction<T>) -> Self
    where
        T: PoolTransaction,
    {
        let mut access_list_addresses = Vec::new();
        let mut access_list_slots = Vec::new();
        if let Some(list) = tx.transaction.access_list() {
            for item in &list.0 {
                access_list_addresses.push(item.address);
                for &slot in &item.storage_keys {
                    access_list_slots.push((item.address, slot));
                }
            }
        }
        let is_eip7702_delegated = tx
            .transaction
            .authorization_list()
            .is_some_and(|auths| !auths.is_empty());
        Self {
            from: tx.sender(),
            to: tx.to(),
            input: Bytes::copy_from_slice(tx.transaction.input()),
            gas_limit: tx.gas_limit(),
            access_list_addresses,
            access_list_slots,
            is_eip7702_delegated,
        }
    }

    fn decode_from_candidate(candidate: &SimCandidate) -> Option<Self> {
        let mut slice = candidate.raw_eip2718.as_ref();
        let signed = TransactionSigned::decode_2718(&mut slice).ok()?;
        let from = candidate
            .sender_override
            .or_else(|| signed.recover_signer().ok())
            .unwrap_or(Address::ZERO);
        let mut access_list_addresses = Vec::new();
        let mut access_list_slots = Vec::new();
        if let Some(list) = signed.access_list() {
            for item in &list.0 {
                access_list_addresses.push(item.address);
                for &slot in &item.storage_keys {
                    access_list_slots.push((item.address, slot));
                }
            }
        }
        let is_eip7702_delegated = signed
            .authorization_list()
            .is_some_and(|auths| !auths.is_empty());
        Some(Self {
            from,
            to: signed.to(),
            input: Bytes::copy_from_slice(signed.input()),
            gas_limit: signed.gas_limit(),
            access_list_addresses,
            access_list_slots,
            is_eip7702_delegated,
        })
    }
}

fn derive_default_monitored_positions(policy: &ProtectPolicySpec) -> Vec<MonitoredPositionSpec> {
    if policy.scope.positions.is_empty() {
        let mut w = CanonicalWriter::new("hpm.dev/v2.1/mainnet-default-position");
        w.write_bytes(policy.label.as_bytes());
        return vec![MonitoredPositionSpec::new(w.finalize(), Address::ZERO)];
    }

    policy
        .scope
        .positions
        .iter()
        .map(|label| {
            let mut w = CanonicalWriter::new("hpm.dev/v2.1/mainnet-policy-position");
            w.write_bytes(policy.label.as_bytes())
                .write_bytes(label.as_bytes());
            MonitoredPositionSpec::new(w.finalize(), Address::ZERO)
        })
        .collect()
}

fn populate_watchlist_from_positions(
    watchlist: &mut WatchlistRegistry,
    positions: &[MonitoredPositionSpec],
) {
    for pos in positions {
        if !pos.holder.is_zero() {
            watchlist.watch_custody_account(pos.holder);
        }
        for &pool in &pos.watched_pools {
            watchlist.watch_pool(pool);
        }
        for &proto in &pos.watched_protocols_and_proxies {
            watchlist.watch_protocol_or_proxy(proto);
        }
        for &oracle in &pos.watched_oracles {
            watchlist.watch_oracle(oracle);
        }
        for &token in &pos.watched_tokens {
            watchlist.watch_token(token);
        }
        for probe in &pos.probes {
            register_probe_watchlist_entries(watchlist, probe);
        }
    }
}

fn register_probe_watchlist_entries(watchlist: &mut WatchlistRegistry, probe: &PositionStateProbe) {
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
            watchlist.watch_storage_slot(*target, EIP1967_IMPLEMENTATION_SLOT);
            watchlist.watch_storage_slot(*target, EIP1967_ADMIN_SLOT);
            watchlist.watch_storage_slot(*target, EIP1967_BEACON_SLOT);
        }
        PositionStateProbe::SpotTwapDepeg { pool, .. }
        | PositionStateProbe::LpRange { pool, .. } => {
            watchlist.watch_pool(*pool);
        }
        PositionStateProbe::LendingHealth { pool, account, .. } => {
            watchlist.watch_protocol_or_proxy(*pool);
            if !account.is_zero() {
                watchlist.watch_custody_account(*account);
            }
        }
        PositionStateProbe::OracleFeed { oracle, .. } => {
            watchlist.watch_oracle(*oracle);
        }
        _ => {}
    }
}

fn probe_mentions_target(probe: &PositionStateProbe, target: Address) -> bool {
    match probe {
        PositionStateProbe::PoolTokenBalance { pool, token, .. } => {
            *pool == target || *token == target
        }
        PositionStateProbe::VaultShareRate { vault, .. } => *vault == target,
        PositionStateProbe::ProxyAndCodehash { target: proxy } => *proxy == target,
        PositionStateProbe::SpotTwapDepeg { pool, .. }
        | PositionStateProbe::LpRange { pool, .. } => *pool == target,
        PositionStateProbe::LendingHealth { pool, account, .. } => {
            *pool == target || *account == target
        }
        PositionStateProbe::OracleFeed { oracle, .. } => *oracle == target,
        _ => false,
    }
}

/// Precomputed `Address -> ascending position indices` lookup table for O(1), zero-allocation
/// routing of confirmed `ProtocolRiskSignal`s to matching [`MonitoredPositionSpec`]s.
#[derive(Debug, Default)]
struct PositionAddressIndex {
    by_addr: revm::primitives::HashMap<Address, SmallVec<[usize; 2]>>,
}

impl PositionAddressIndex {
    fn build(positions: &[MonitoredPositionSpec]) -> Self {
        let mut by_addr: revm::primitives::HashMap<Address, SmallVec<[usize; 2]>> =
            revm::primitives::HashMap::default();
        let estimated_entries = positions.iter().fold(0usize, |acc, pos| {
            acc.saturating_add(1)
                .saturating_add(pos.watched_pools.len())
                .saturating_add(pos.watched_protocols_and_proxies.len())
                .saturating_add(pos.watched_oracles.len())
                .saturating_add(pos.watched_tokens.len())
                .saturating_add(pos.probes.len())
        });
        by_addr.reserve(estimated_entries);

        for (idx, pos) in positions.iter().enumerate() {
            Self::insert_addr(&mut by_addr, pos.holder, idx);
            for &addr in &pos.watched_pools {
                Self::insert_addr(&mut by_addr, addr, idx);
            }
            for &addr in &pos.watched_protocols_and_proxies {
                Self::insert_addr(&mut by_addr, addr, idx);
            }
            for &addr in &pos.watched_oracles {
                Self::insert_addr(&mut by_addr, addr, idx);
            }
            for &addr in &pos.watched_tokens {
                Self::insert_addr(&mut by_addr, addr, idx);
            }
            for probe in &pos.probes {
                match probe {
                    PositionStateProbe::PoolTokenBalance { pool, token, .. } => {
                        Self::insert_addr(&mut by_addr, *pool, idx);
                        Self::insert_addr(&mut by_addr, *token, idx);
                    }
                    PositionStateProbe::VaultShareRate { vault, .. } => {
                        Self::insert_addr(&mut by_addr, *vault, idx);
                    }
                    PositionStateProbe::ProxyAndCodehash { target } => {
                        Self::insert_addr(&mut by_addr, *target, idx);
                    }
                    PositionStateProbe::SpotTwapDepeg { pool, .. }
                    | PositionStateProbe::LpRange { pool, .. } => {
                        Self::insert_addr(&mut by_addr, *pool, idx);
                    }
                    PositionStateProbe::LendingHealth { pool, account, .. } => {
                        Self::insert_addr(&mut by_addr, *pool, idx);
                        Self::insert_addr(&mut by_addr, *account, idx);
                    }
                    PositionStateProbe::OracleFeed { oracle, .. } => {
                        Self::insert_addr(&mut by_addr, *oracle, idx);
                    }
                    _ => {}
                }
            }
        }

        Self { by_addr }
    }

    #[inline]
    fn insert_addr(
        by_addr: &mut revm::primitives::HashMap<Address, SmallVec<[usize; 2]>>,
        addr: Address,
        idx: usize,
    ) {
        let slot = by_addr.entry(addr).or_default();
        if slot.last().copied() != Some(idx) {
            slot.push(idx);
        }
    }

    #[inline]
    fn matching_indices(&self, target: Address) -> Option<&[usize]> {
        self.by_addr
            .get(&target)
            .map(SmallVec::as_slice)
            .filter(|s| !s.is_empty())
    }
}

fn hot_exit_plan_matches_template(
    existing: &HotExitPlan,
    template: &HotExitPlan,
    expected_block_number: u64,
    expected_block_hash: B256,
    custody_tier: GuardianCustodyTier,
) -> bool {
    let HotExitPlan {
        key,
        chain,
        holder,
        custody_tier: existing_tier,
        pinned_block_number,
        pinned_block_hash,
        snapshot_generation,
        exit_sink_asset,
        expected_gas_units,
        estimated_slippage_base,
        expected_net_output_base,
        min_amount_out_base,
        representative_tx_rlp,
        touched_pool_ids,
        has_native_arg_bounds,
        precondition_call,
        steps,
        plan_digest: _,
    } = existing;

    *key == template.key
        && *chain == template.chain
        && *holder == template.holder
        && *existing_tier == custody_tier
        && *pinned_block_number == expected_block_number
        && *pinned_block_hash == expected_block_hash
        && *snapshot_generation == template.snapshot_generation
        && *exit_sink_asset == template.exit_sink_asset
        && *expected_gas_units == template.expected_gas_units
        && *estimated_slippage_base == template.estimated_slippage_base
        && *expected_net_output_base == template.expected_net_output_base
        && *min_amount_out_base == template.min_amount_out_base
        && *representative_tx_rlp == template.representative_tx_rlp
        && *touched_pool_ids == template.touched_pool_ids
        && *has_native_arg_bounds == template.has_native_arg_bounds
        && *precondition_call == template.precondition_call
        && *steps == template.steps
}

fn refresh_position_hot_exit_plans(
    engine: &mut SentinelEngine,
    positions: &[MonitoredPositionSpec],
) {
    let pin = engine.overlay_pin();
    let custody_tier = engine.policy().custody_tier;

    for pos in positions {
        for template in &pos.hot_exit_plans {
            let (expected_block_number, expected_block_hash) =
                if template.pinned_block_hash.is_zero() {
                    (pin.canonical_block_number, pin.canonical_block_hash)
                } else {
                    (template.pinned_block_number, template.pinned_block_hash)
                };
            if let Ok(existing) = engine
                .hot_exit_cache_mut()
                .lookup_fresh(template.key, expected_block_hash)
                && hot_exit_plan_matches_template(
                    existing,
                    template,
                    expected_block_number,
                    expected_block_hash,
                    custody_tier,
                )
            {
                continue;
            }
            let mut plan = template.clone();
            plan.pinned_block_number = expected_block_number;
            plan.pinned_block_hash = expected_block_hash;
            plan.custody_tier = custody_tier;
            // `SentinelEngine::upsert_hot_exit_plan` recomputes `plan.refresh_digest()` once;
            // avoid hashing BLAKE3 twice per plan refresh.
            if let Err(err) = engine.upsert_hot_exit_plan(plan) {
                warn!(
                    target: "hpm::reth_mainnet::sentinel",
                    position_key = %pos.position_key,
                    error = %err,
                    "failed to upsert hot exit plan into Sentinel HotExitCache"
                );
            }
        }
    }
}

fn init_mainnet_sentinel<Node>(
    ctx: &mut ExExContext<Node>,
    config: &MainnetExExConfig,
    code_cache: SharedCodeCache,
) -> eyre::Result<(
    SentinelEngine,
    PersistentMdbxBridge,
    ExExHead,
    Vec<MonitoredPositionSpec>,
)>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = EthPrimitives>>,
{
    std::fs::create_dir_all(&config.data_dir)?;
    let state_store = SentinelStateStore::open(config.sentinel_db_path())?;
    let persisted_ckpt = state_store.load_checkpoint(Chain::EthereumMainnet.chain_id().0)?;

    let (initial_pin, startup_head) = if let Some(ckpt) = persisted_ckpt {
        let head = checkpoint_to_exex_head(&ckpt);
        let (block_ref, base_fee, prevrandao, _) =
            resolve_head_block_ref(ctx.provider(), head.block);
        let pin = OverlayPin::from_block_ref(block_ref, base_fee, prevrandao, ckpt.reorg_epoch);
        (pin, head)
    } else {
        let (block_ref, base_fee, prevrandao, _) = resolve_head_block_ref(ctx.provider(), ctx.head);
        let pin = OverlayPin::from_block_ref(block_ref, base_fee, prevrandao, 0);
        (pin, ExExHead::new(ctx.head))
    };

    ctx.notifications.set_with_head(startup_head);

    // W2-03: Strict fail-closed historical/canonical MDBX state pin (NEVER substitute latest()).
    let mdbx_bridge = PersistentMdbxBridge::from_factory_with_code_cache(
        ctx.provider(),
        Chain::EthereumMainnet,
        initial_pin.canonical_block_number,
        initial_pin.canonical_block_hash,
        DEFAULT_STATE_CHANNEL_CAPACITY,
        code_cache,
    )?;
    let initial_reader = mdbx_bridge
        .canonical_reader()
        .ok_or_else(|| eyre::eyre!("missing initial persistent Mainnet Sentinel MDBX reader"))?;
    let overlay = StateOverlayStack::new(initial_pin, initial_reader);

    // W2-08: Enforce SO_PEERCRED + pinned Tier-A / Tier-B SHA-256 digests when ONNX is enabled.
    let (onnx_backend, rollout_stage) = match build_mainnet_onnx_client_config(config)? {
        Some((onnx_cfg, manifest)) => (
            OnnxInferenceBackend::UdsSidecar(Box::new(OnnxSidecarClient::new(onnx_cfg))),
            manifest.effective_rollout_stage(),
        ),
        None => (OnnxInferenceBackend::Disabled, OnnxRolloutStage::Shadow),
    };

    let active_positions = if config.monitored_positions.is_empty() {
        derive_default_monitored_positions(&config.protect_policy)
    } else {
        config.monitored_positions.clone()
    };

    let mut watchlist = WatchlistRegistry::new(Chain::EthereumMainnet);
    populate_watchlist_from_positions(&mut watchlist, &active_positions);

    let mut engine = SentinelEngine::new(
        overlay,
        state_store,
        config.protect_policy.clone(),
        watchlist,
        onnx_backend,
        GuardianDispatchTransport::Tier0UnsignedOnly,
    )?;
    engine.set_onnx_rollout_stage(rollout_stage);

    for pos in &active_positions {
        for probe in &pos.probes {
            if let PositionStateProbe::ProxyAndCodehash { target } = probe {
                engine.register_proxy_address(*target);
            }
        }
    }
    refresh_position_hot_exit_plans(&mut engine, &active_positions);

    Ok((engine, mdbx_bridge, startup_head, active_positions))
}

struct SimBatchRequest {
    pin: OverlayPin,
    canonical: Arc<CanonicalStateReader>,
    chain_sim: ChainSimulator,
    tx_input: CounterfactualTxInput,
    triggers: ProtectTriggers,
    watch_snapshot: Arc<SentinelWatchSnapshot>,
    sim_config: CounterfactualSimConfig,
    reply: std::sync::mpsc::SyncSender<Result<SharedCounterfactualBatch, SentinelError>>,
}

/// Persistent off-reactor simulation worker owning a single warm [`OwnedCounterfactualSimSession`]
/// so speculative mempool simulation executes strictly ONCE per candidate across all monitored
/// positions without stalling Reth's async `ExEx` reactor (`SPEC-14 §3.4`).
struct MainnetSimWorker {
    tx: std::sync::mpsc::SyncSender<SimBatchRequest>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MainnetSimWorker {
    fn spawn_for_positions(positions: &[MonitoredPositionSpec]) -> Option<Self> {
        let position_specs: Vec<(B256, Vec<PositionStateProbe>)> = positions
            .iter()
            .map(|pos| (pos.position_key, pos.probes.clone()))
            .collect();
        let (tx, rx) = std::sync::mpsc::sync_channel::<SimBatchRequest>(DEFAULT_SIM_QUEUE_CAPACITY);
        let handle = std::thread::Builder::new()
            .name("hpm-sentinel-sim-worker".to_owned())
            .spawn(move || {
                let mut warm: Option<(OverlayPin, usize, OwnedCounterfactualSimSession)> = None;
                while let Ok(req) = rx.recv() {
                    let canonical_ptr = Arc::as_ptr(&req.canonical).addr();
                    let needs_new = warm
                        .as_ref()
                        .is_none_or(|(p, ptr, _)| *p != req.pin || *ptr != canonical_ptr);
                    if needs_new {
                        warm = Some((
                            req.pin,
                            canonical_ptr,
                            OwnedCounterfactualSimSession::new(
                                req.pin,
                                Arc::clone(&req.canonical),
                                req.chain_sim.share(),
                            ),
                        ));
                    } else if let Some((_, _, sess)) = warm.as_mut() {
                        sess.reset_for_chain_sim(req.chain_sim.share());
                    }

                    let batch_items: Vec<PositionProbeBatchItem<'_>> = position_specs
                        .iter()
                        .map(|(key, probes)| PositionProbeBatchItem {
                            position_key: *key,
                            probes: probes.as_slice(),
                            triggers: &req.triggers,
                        })
                        .collect();

                    let res = match warm.as_mut() {
                        Some((_, _, sess)) => sess
                            .simulate_counterfactual_tx_for_positions_with_snapshot(
                                &req.tx_input,
                                &batch_items,
                                &req.watch_snapshot,
                                req.sim_config,
                            ),
                        None => Err(SentinelError::WalOrCheckpoint(
                            "missing warm OwnedCounterfactualSimSession".to_owned(),
                        )),
                    };
                    let _ = req.reply.send(res);
                }
            })
            .ok()?;
        Some(Self {
            tx,
            handle: Some(handle),
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "dispatches pinned state reader, simulator, candidate tx, triggers, and watch snapshot to off-reactor worker"
    )]
    fn simulate_batch_blocking(
        &self,
        pin: OverlayPin,
        canonical: Arc<CanonicalStateReader>,
        chain_sim: ChainSimulator,
        tx_input: CounterfactualTxInput,
        triggers: ProtectTriggers,
        watch_snapshot: Arc<SentinelWatchSnapshot>,
        sim_config: CounterfactualSimConfig,
    ) -> Option<Result<SharedCounterfactualBatch, SentinelError>> {
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        let req = SimBatchRequest {
            pin,
            canonical,
            chain_sim,
            tx_input,
            triggers,
            watch_snapshot,
            sim_config,
            reply: reply_tx,
        };
        if self.tx.try_send(req).is_err() {
            return None;
        }
        reply_rx.recv().ok()
    }
}

impl Drop for MainnetSimWorker {
    fn drop(&mut self) {
        // Dropping `self.tx` (by replacing it) or after `self` fields drop closes `rx`.
        // Only detach gracefully if handle is still running; channel closes immediately after Drop.
        let _ = self.handle.take();
    }
}

async fn drain_admitted_mempool_candidates<Node>(
    ctx: &ExExContext<Node>,
    engine: &mut SentinelEngine,
    positions: &[MonitoredPositionSpec],
    pending_meta: &mut HashMap<B256, PendingTxMeta>,
    sim_worker: Option<&MainnetSimWorker>,
    bus: &SharedMainnetExExBus,
) where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = EthPrimitives>>,
{
    let mut evaluated: usize = 0;
    while evaluated < DEFAULT_SIM_QUEUE_CAPACITY {
        let Some(candidate) = engine.pop_next_sim_candidate() else {
            break;
        };
        evaluated = evaluated.saturating_add(1);
        evaluate_single_sim_candidate(
            ctx,
            engine,
            positions,
            pending_meta,
            candidate,
            sim_worker,
            bus,
        )
        .await;
    }
}

fn build_candidate_chain_simulator(pin: OverlayPin, tx_hash: B256) -> Option<ChainSimulator> {
    let sim_header = pin.to_snapshot_header(None);
    let mode = SimulationBlockMode::HypotheticalChildBlock {
        next_block_number: pin.canonical_block_number.saturating_add(1),
        next_timestamp: pin.effective_timestamp.saturating_add(12),
        next_base_fee: None,
    };
    match ChainSimulator::for_header(
        sim_header,
        mode,
        Address::ZERO,
        BaseL1FeeConfig::zero(pin.canonical_block_number),
    ) {
        Ok(sim) => Some(sim.with_prevrandao(pin.prevrandao)),
        Err(err) => {
            warn!(
                target: "hpm::reth_mainnet::sentinel",
                tx_hash = %tx_hash,
                block_number = pin.canonical_block_number,
                timestamp = pin.effective_timestamp,
                error = %err,
                "cannot construct Ethereum Mainnet ChainSimulator at active overlay pin"
            );
            None
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "constructs borrowed CandidateEvalContext tying position, tx metadata, and fee environment to one lifetime"
)]
fn build_candidate_eval_ctx<'a>(
    pos: &'a MonitoredPositionSpec,
    tx_hash: B256,
    meta: &'a PendingTxMeta,
    tx_input: CounterfactualTxInput,
    chain_sim: ChainSimulator,
    fee_env: &'a ChainFeeEnvironment,
    now_unix_secs: u64,
    target_code_len: usize,
    target_age_blocks: u64,
) -> CandidateEvalContext<'a> {
    CandidateEvalContext {
        position_key: pos.position_key,
        holder: pos.holder,
        confirmation_tier: ConfirmationTier::Tier0UnconfirmedMempool,
        now_unix_secs,
        tx_summary: CandidateTxSummary {
            tx_hash,
            from: meta.from,
            to: meta.to,
            input: meta.input.as_ref(),
            gas_limit: meta.gas_limit,
            access_list_addresses: &meta.access_list_addresses,
            access_list_slots: &meta.access_list_slots,
            target_code_len,
            target_age_blocks,
            is_eip7702_delegated: meta.is_eip7702_delegated,
        },
        raw_calldata: meta.input.as_ref(),
        target_code: &[],
        tx_input,
        chain_sim,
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
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "screens Stage-1 once, executes Stage-2 once off-reactor across all positions, and finalizes per-position dispatch"
)]
async fn evaluate_single_sim_candidate<Node>(
    ctx: &ExExContext<Node>,
    engine: &mut SentinelEngine,
    positions: &[MonitoredPositionSpec],
    pending_meta: &mut HashMap<B256, PendingTxMeta>,
    candidate: SimCandidate,
    sim_worker: Option<&MainnetSimWorker>,
    bus: &SharedMainnetExExBus,
) where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = EthPrimitives>>,
{
    if positions.is_empty() {
        return;
    }
    let tx_hash = candidate.tx_hash;
    let Some(meta) = pending_meta
        .remove(&tx_hash)
        .or_else(|| PendingTxMeta::decode_from_candidate(&candidate))
    else {
        warn!(
            target: "hpm::reth_mainnet::sentinel",
            tx_hash = %tx_hash,
            "unable to decode metadata for admitted mempool candidate; skipping evaluation"
        );
        return;
    };

    let pin = engine.overlay_pin();
    let Some(chain_sim) = build_candidate_chain_simulator(pin, tx_hash) else {
        return;
    };

    let target_code_len = resolve_unwatched_target_code_len(ctx, engine, pin, meta.to);
    let target_age_blocks =
        if candidate.priority == hpm_exex_sentinel::SimPriority::OnnxTierAEscalated {
            0
        } else {
            u64::MAX
        };
    let fee_env = ChainFeeEnvironment::EthereumMainnet {
        base_fee_wei: pin.effective_base_fee_wei,
    };
    let now_unix_secs = current_unix_secs().max(pin.effective_timestamp);
    let tx_input = CounterfactualTxInput::RawEip2718 {
        tx_hash,
        raw_eip2718: Bytes::clone(&candidate.raw_eip2718),
        sender_override: candidate.sender_override.or(Some(meta.from)),
    };

    // Fast off-reactor single-execution path: screen Stage-1/Tier-A ONCE, execute Stage-2 ONCE
    // on the dedicated warm OwnedCounterfactualSimSession across all monitored positions, verify
    // the pin is still current, and finalize per-position economics/dispatch.
    if let (Some(worker), Some(canonical_arc), Some(first_pos)) = (
        sim_worker,
        engine.shared_canonical_reader(),
        positions.first(),
    ) {
        let first_eval = build_candidate_eval_ctx(
            first_pos,
            tx_hash,
            &meta,
            tx_input.clone(),
            chain_sim.share(),
            &fee_env,
            now_unix_secs,
            target_code_len,
            target_age_blocks,
        );
        match engine.screen_candidate_stage1(&first_eval).await {
            Ok(Some(early_outcome)) => {
                for pos in positions {
                    log_candidate_eval_outcome(pos.position_key, tx_hash, &early_outcome);
                    bus.emit_sentinel_outcome(SentinelHostOutcome::CandidateEvaluated {
                        position_key: pos.position_key,
                        tx_hash,
                        outcome: Box::new(early_outcome.clone()),
                    });
                }
                return;
            }
            Ok(None) => {}
            Err(err) => {
                warn!(
                    target: "hpm::reth_mainnet::sentinel",
                    tx_hash = %tx_hash,
                    error = %err,
                    "SentinelEngine::screen_candidate_stage1 failed for candidate mempool tx"
                );
                return;
            }
        }

        let watch_snapshot = engine.watch_snapshot();
        let triggers = engine.policy().triggers;
        let sim_config = engine.sim_config();
        let batch_opt = run_off_reactor_blocking(|| {
            worker.simulate_batch_blocking(
                pin,
                canonical_arc,
                chain_sim.share(),
                tx_input.clone(),
                triggers,
                watch_snapshot,
                sim_config,
            )
        });
        if let Some(batch_res) = batch_opt {
            // Drop stale speculative batch if canonical block or reorg epoch moved while simulating.
            if engine.overlay_pin() != pin {
                return;
            }
            match batch_res {
                Ok(batch) => {
                    let SharedCounterfactualBatch {
                        tx_hash: batch_tx_hash,
                        outcome,
                        structural,
                        positions: pos_evals,
                    } = batch;
                    let mut outcome_opt = Some(outcome);
                    let mut structural_opt = Some(structural);
                    let mut pairs = positions.iter().zip(pos_evals).peekable();
                    while let Some((pos, pos_eval)) = pairs.next() {
                        let (pos_outcome, pos_structural) = if pairs.peek().is_none() {
                            match (outcome_opt.take(), structural_opt.take()) {
                                (Some(o), Some(s)) => (o, s),
                                _ => break,
                            }
                        } else {
                            match (outcome_opt.as_ref(), structural_opt.as_ref()) {
                                (Some(o), Some(s)) => (o.clone(), s.clone()),
                                _ => break,
                            }
                        };
                        let sim_result = CounterfactualSimResult {
                            tx_hash: batch_tx_hash,
                            outcome: pos_outcome,
                            structural: pos_structural,
                            observations: pos_eval.observations,
                            probe_failures: pos_eval.probe_failures,
                            fired_triggers: pos_eval.fired_triggers,
                            v_pre_base: pos_eval.v_pre_base,
                            v_post_unprotected_base: pos_eval.v_post_unprotected_base,
                            delta_loss_base: pos_eval.delta_loss_base,
                        };
                        let eval_ctx = build_candidate_eval_ctx(
                            pos,
                            tx_hash,
                            &meta,
                            tx_input.clone(),
                            chain_sim.share(),
                            &fee_env,
                            now_unix_secs,
                            target_code_len,
                            target_age_blocks,
                        );
                        match engine
                            .evaluate_candidate_tx_with_precomputed_sim(&eval_ctx, sim_result)
                            .await
                        {
                            Ok(eval_outcome) => {
                                log_candidate_eval_outcome(
                                    pos.position_key,
                                    tx_hash,
                                    &eval_outcome,
                                );
                                bus.emit_sentinel_outcome(
                                    SentinelHostOutcome::CandidateEvaluated {
                                        position_key: pos.position_key,
                                        tx_hash,
                                        outcome: Box::new(eval_outcome),
                                    },
                                );
                            }
                            Err(err) => {
                                warn!(
                                    target: "hpm::reth_mainnet::sentinel",
                                    position_key = %pos.position_key,
                                    tx_hash = %tx_hash,
                                    error = %err,
                                    "SentinelEngine::evaluate_candidate_tx_with_precomputed_sim returned error"
                                );
                            }
                        }
                    }
                    return;
                }
                Err(err) => {
                    warn!(
                        target: "hpm::reth_mainnet::sentinel",
                        tx_hash = %tx_hash,
                        error = %err,
                        "off-reactor OwnedCounterfactualSimSession returned error for candidate mempool tx"
                    );
                    return;
                }
            }
        }
    }

    for pos in positions {
        let eval_ctx = build_candidate_eval_ctx(
            pos,
            tx_hash,
            &meta,
            tx_input.clone(),
            chain_sim.share(),
            &fee_env,
            now_unix_secs,
            target_code_len,
            target_age_blocks,
        );
        match engine.evaluate_candidate_tx(&eval_ctx).await {
            Ok(outcome) => {
                log_candidate_eval_outcome(pos.position_key, tx_hash, &outcome);
                bus.emit_sentinel_outcome(SentinelHostOutcome::CandidateEvaluated {
                    position_key: pos.position_key,
                    tx_hash,
                    outcome: Box::new(outcome),
                });
            }
            Err(err) => {
                warn!(
                    target: "hpm::reth_mainnet::sentinel",
                    position_key = %pos.position_key,
                    tx_hash = %tx_hash,
                    error = %err,
                    "SentinelEngine::evaluate_candidate_tx returned error for candidate mempool tx"
                );
            }
        }
    }
}

fn resolve_unwatched_target_code_len<Node>(
    ctx: &ExExContext<Node>,
    engine: &SentinelEngine,
    pin: OverlayPin,
    to: Option<Address>,
) -> usize
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = EthPrimitives>>,
{
    let Some(target) = to else {
        return 0;
    };
    if engine.watchlist().is_watched_address(target) {
        return 0;
    }
    if engine.overlay_pin().canonical_block_hash == pin.canonical_block_hash
        && let Some(reader) = engine.shared_canonical_reader()
        && let Ok(account_opt) = reader.basic_account(target)
    {
        let Some(acc) = account_opt else {
            return 0;
        };
        let code_hash = acc.normalized_code_hash();
        if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return 0;
        }
        if let Ok(code) = reader.code_by_hash(code_hash) {
            return code.original_byte_slice().len();
        }
    }
    ctx.provider()
        .state_by_block_hash(pin.canonical_block_hash)
        .ok()
        .and_then(|state| state.account_code(&target).ok().flatten())
        .map_or(0, |code| code.len())
}

const EIP7702_DELEGATION_PREFIX: [u8; 3] = [0xef, 0x01, 0x00];
const MEMPOOL_ACCOUNT_META_CACHE_MAX: usize = 4_096;

#[derive(Default)]
struct MainnetMempoolAccountCache {
    canonical_block_hash: B256,
    accounts: HashMap<Address, (usize, bool)>,
    codes: HashMap<B256, (usize, bool)>,
}

impl MainnetMempoolAccountCache {
    fn sync_block(&mut self, canonical_block_hash: B256) {
        if self.canonical_block_hash != canonical_block_hash {
            self.canonical_block_hash = canonical_block_hash;
            self.accounts.clear();
            self.codes.clear();
        }
    }

    fn inspect_canonical(
        &mut self,
        canonical_block_hash: B256,
        reader: &CanonicalStateReader,
        addr: Address,
    ) -> (usize, bool) {
        self.sync_block(canonical_block_hash);
        if let Some(&cached) = self.accounts.get(&addr) {
            return cached;
        }
        let Ok(account_opt) = reader.basic_account(addr) else {
            return (0, false);
        };
        let meta = if let Some(acc) = account_opt {
            let code_hash = acc.normalized_code_hash();
            if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
                (0, false)
            } else if let Some(&cached_code) = self.codes.get(&code_hash) {
                cached_code
            } else {
                let Ok(code) = reader.code_by_hash(code_hash) else {
                    return (0, false);
                };
                let raw = code.original_byte_slice();
                let is_eip7702 = code.is_eip7702()
                    || raw.get(..3).is_some_and(|p| p == EIP7702_DELEGATION_PREFIX);
                let code_meta = (raw.len(), is_eip7702);
                if self.codes.len() < MEMPOOL_ACCOUNT_META_CACHE_MAX {
                    self.codes.insert(code_hash, code_meta);
                }
                code_meta
            }
        } else {
            (0, false)
        };
        if self.accounts.len() < MEMPOOL_ACCOUNT_META_CACHE_MAX {
            self.accounts.insert(addr, meta);
        }
        meta
    }
}

/// Zero-allocation borrowed pre-screen over `ValidPoolTransaction<T>` proving that
/// `SentinelEngine::on_chain_event(PendingMempoolTx)` would strictly return
/// `PrefilterDecision::Skip` with zero side effects — avoiding consensus tx cloning,
/// EIP-2718 RLP encoding, and `PendingTxMeta` heap allocations for >95% of L1 P2P traffic.
fn can_fast_skip_pool_tx<T>(
    valid_tx: &ValidPoolTransaction<T>,
    engine: &SentinelEngine,
    account_cache: &mut MainnetMempoolAccountCache,
) -> bool
where
    T: PoolTransaction,
{
    let watchlist = engine.watchlist();
    let to = valid_tx.to();
    if to.is_some_and(|target| watchlist.is_watched_address(target)) {
        return false;
    }
    let from = valid_tx.sender();
    if watchlist.is_watched_address(from) {
        return false;
    }
    if let Some(list) = valid_tx.transaction.access_list() {
        let has_watched_addrs = !watchlist.all_watched_addresses().is_empty();
        for item in &list.0 {
            if (has_watched_addrs && watchlist.is_watched_address(item.address))
                || !item.storage_keys.is_empty()
            {
                return false;
            }
        }
    }

    if valid_tx.gas_limit() < WRAPPER_PROMOTION_MIN_GAS_LIMIT {
        return true;
    }

    let Some(target) = to else {
        return false;
    };
    if valid_tx
        .transaction
        .authorization_list()
        .is_some_and(|auths| !auths.is_empty())
    {
        return false;
    }
    if !engine.shared_overlay_reader().is_canonical_only() {
        return false;
    }
    let Some(canonical) = engine.shared_canonical_reader() else {
        return false;
    };
    let canonical_block_hash = engine.overlay_pin().canonical_block_hash;
    let (target_code_len, target_eip7702) =
        account_cache.inspect_canonical(canonical_block_hash, &canonical, target);
    if target_eip7702 {
        return false;
    }
    if target_code_len > 0 && !watchlist.is_manifest_pinned(target) {
        return false;
    }
    let (_, from_eip7702) = account_cache.inspect_canonical(canonical_block_hash, &canonical, from);
    !from_eip7702
}

/// Screens an incoming L1 P2P pool transaction with zero-allocation fast-skip and lazy
/// `PendingTxMeta` materialization, returning `Ok(true)` iff the transaction was admitted
/// into `engine`'s simulation queue (not `PrefilterDecision::Skip`).
async fn ingest_mainnet_pool_tx<T>(
    valid_tx: &ValidPoolTransaction<T>,
    engine: &mut SentinelEngine,
    pending_meta: &mut HashMap<B256, PendingTxMeta>,
    account_cache: &mut MainnetMempoolAccountCache,
    seen_at_unix_ms: u64,
    now_unix_secs: u64,
) -> Result<bool, SentinelError>
where
    T: PoolTransaction,
    T::Consensus: Encodable2718,
{
    if can_fast_skip_pool_tx(valid_tx, engine, account_cache) {
        return Ok(false);
    }
    let pending_event = translate_pool_transaction(valid_tx, seen_at_unix_ms);
    let outcome = engine
        .on_chain_event(pending_event, None, None, now_unix_secs)
        .await?;
    if matches!(
        outcome,
        ChainEventOutcome::PendingMempoolScreened {
            decision: PrefilterDecision::Skip,
            ..
        }
    ) {
        return Ok(false);
    }
    pending_meta.insert(*valid_tx.hash(), PendingTxMeta::from_pool_tx(valid_tx));
    Ok(true)
}

fn log_candidate_eval_outcome(position_key: B256, tx_hash: B256, outcome: &CandidateEvalOutcome) {
    match outcome {
        CandidateEvalOutcome::DispatchedTier0Webhook { payload, .. } => {
            warn!(
                target: "hpm::reth_mainnet::sentinel",
                position_key = %position_key,
                tx_hash = %tx_hash,
                intent_seq = payload.intent_seq,
                unwind_pct_bps = payload.unwind_pct_bps,
                exit_plan_digest = %payload.exit_plan_digest,
                "dispatched Tier-0 unsigned protection webhook for mempool threat"
            );
        }
        CandidateEvalOutcome::DispatchedGuardianIntent { intent, ack, .. } => {
            warn!(
                target: "hpm::reth_mainnet::sentinel",
                position_key = %position_key,
                tx_hash = %tx_hash,
                intent_seq = intent.intent_seq,
                guardian_status = ?ack.status,
                "dispatched authenticated guardian protection intent for mempool threat"
            );
        }
        CandidateEvalOutcome::SuppressedAlertOnly {
            reason, sim_result, ..
        } => {
            warn!(
                target: "hpm::reth_mainnet::sentinel",
                position_key = %position_key,
                tx_hash = %tx_hash,
                fired_triggers = sim_result.fired_triggers.len(),
                suppress_reason = ?reason,
                "mempool threat fired triggers (suppressed to AlertOnly)"
            );
        }
        CandidateEvalOutcome::NoTriggerFired { .. }
        | CandidateEvalOutcome::SkippedByPrefilter
        | CandidateEvalOutcome::SkippedByTierA { .. }
        | CandidateEvalOutcome::SuspendedForReorgResync => {
            debug!(
                target: "hpm::reth_mainnet::sentinel",
                position_key = %position_key,
                tx_hash = %tx_hash,
                outcome = ?outcome,
                "evaluated candidate mempool tx without dispatch"
            );
        }
    }
}

const fn fired_trigger_target(trigger: &FiredTrigger) -> Address {
    match trigger {
        FiredTrigger::PoolReserveDrain { pool, .. }
        | FiredTrigger::PriceDepegBps { pool, .. }
        | FiredTrigger::LpRangeCliff { pool, .. }
        | FiredTrigger::LendingHealthFactor { pool, .. } => *pool,
        FiredTrigger::VaultSharePriceDrop { vault, .. } => *vault,
        FiredTrigger::OracleShock { oracle, .. } => *oracle,
        FiredTrigger::ProxyOrAdminMutation { target, .. } => *target,
    }
}

fn compute_risk_signal_evidence_digest(
    signal: &ProtocolRiskSignal,
    trigger: &FiredTrigger,
) -> B256 {
    let mut w = CanonicalWriter::new(RISK_SIGNAL_EVIDENCE_DOMAIN);
    w.write_u64(signal.chain_id)
        .write_u64(signal.block_number)
        .write_b256(signal.block_hash.to_b256())
        .write_b256(signal.tx_hash.to_b256())
        .write_u32(signal.tx_index)
        .write_u8(signal.severity as u8)
        .write_u8(trigger.class() as u8)
        .write_address(fired_trigger_target(trigger));
    w.finalize()
}

fn handle_indexer_priority_resync(
    rx: &IndexerSubscriberReceiver,
    engine: &mut SentinelEngine,
    active_publisher: Option<&Arc<SnapshotPublisher>>,
    watchlist_tx: &mpsc::Sender<SentinelWatchlistSync>,
    bus: &SharedMainnetExExBus,
) {
    if !rx.take_priority_resync_required() {
        return;
    }

    let missed = rx.missed_priority_count();
    let _ = watchlist_tx.try_send(engine.build_watchlist_sync());

    let mut synced_block_number = None;
    if let Some(pub_ref) = active_publisher
        && let Some(latest_snap) = pub_ref.latest_for_chain(Chain::EthereumMainnet)
    {
        synced_block_number = Some(latest_snap.header.block_number);
        if let Err(err) = engine.on_indexer_event(IndexerIpcEvent::SnapshotPublished(
            latest_snap.header.clone(),
        )) {
            warn!(
                target: "hpm::reth_mainnet::sentinel",
                error = %err,
                "failed to apply latest snapshot header during lane_id = 0 priority resync"
            );
        }
    }

    warn!(
        target: "hpm::reth_mainnet::sentinel",
        missed_priority_count = missed,
        synced_block_number = ?synced_block_number,
        "lane_id = 0 overflow detected; completed Sentinel watchlist & snapshot resync"
    );
    bus.emit_sentinel_outcome(SentinelHostOutcome::PriorityResyncPerformed {
        missed_priority_count: missed,
        synced_block_number,
    });
}

fn handle_sentinel_indexer_event(
    engine: &mut SentinelEngine,
    positions: &[MonitoredPositionSpec],
    position_index: &PositionAddressIndex,
    event: &Arc<IndexerIpcEvent>,
    bus: &SharedMainnetExExBus,
    risk_alert_seq: &mut u64,
) {
    match engine.on_indexer_event(event.as_ref().clone()) {
        Ok(IndexerEventOutcome::RiskSignalEvaluated {
            fired_trigger: Some(fired_trigger),
        }) => {
            if let IndexerIpcEvent::ProtocolRiskSignal(signal) = event.as_ref() {
                escalate_fired_risk_signal(
                    engine,
                    positions,
                    position_index,
                    signal,
                    fired_trigger.as_ref(),
                    bus,
                    risk_alert_seq,
                );
            }
        }
        Ok(IndexerEventOutcome::SnapshotSynced {
            pin_matched,
            dispatch_active,
        }) => {
            debug!(
                target: "hpm::reth_mainnet::sentinel",
                pin_matched,
                dispatch_active,
                "processed IndexerIpcEvent::SnapshotPublished"
            );
        }
        Ok(IndexerEventOutcome::ReorgSuspended { reverted_to_block }) => {
            warn!(
                target: "hpm::reth_mainnet::sentinel",
                reverted_to_block,
                "automated dispatch suspended awaiting post-reorg SnapshotPublished alignment"
            );
        }
        Ok(IndexerEventOutcome::WatchlistAcknowledged {
            revision,
            fully_synced,
        }) => {
            debug!(
                target: "hpm::reth_mainnet::sentinel",
                revision,
                fully_synced,
                "reconciled IndexerIpcEvent::WatchlistAck"
            );
        }
        Ok(
            IndexerEventOutcome::BlockDeltaApplied { .. }
            | IndexerEventOutcome::DiscoveryAcknowledged
            | IndexerEventOutcome::RiskSignalEvaluated {
                fired_trigger: None,
            },
        ) => {}
        Err(err) => {
            warn!(
                target: "hpm::reth_mainnet::sentinel",
                error = %err,
                "failed to process IndexerIpcEvent in hpm-sentinel"
            );
        }
    }
}

struct EscalationSharedParams {
    pin: OverlayPin,
    suspended: bool,
    now_unix_secs: u64,
    trigger_evidence_blake3: B256,
    unwind_pct_bps: u16,
}

fn emit_risk_signal_escalation_for_position(
    engine: &mut SentinelEngine,
    pos: &MonitoredPositionSpec,
    signal: &ProtocolRiskSignal,
    fired_trigger: &FiredTrigger,
    params: &EscalationSharedParams,
    bus: &SharedMainnetExExBus,
    risk_alert_seq: &mut u64,
) {
    let tier0_payload = if params.suspended {
        None
    } else {
        *risk_alert_seq = risk_alert_seq.saturating_add(1);
        let plan_key = HotExitCacheKey::new(pos.position_key, params.unwind_pct_bps);
        let (exit_plan_digest, expected_gas_units) = engine
            .hot_exit_cache_mut()
            .lookup_fresh(plan_key, params.pin.canonical_block_hash)
            .map_or((B256::ZERO, 300_000), |p| {
                (p.plan_digest, p.expected_gas_units)
            });
        let max_priority = pos
            .bid_tiers
            .last()
            .map_or(2_000_000_000u128, |t| t.priority_fee_per_gas_wei);
        let c_bribe_max_wei = max_priority.saturating_mul(u128::from(expected_gas_units));
        let build_params = TriggerIntentBuildParams {
            intent_seq: *risk_alert_seq,
            overlay_pin: params.pin,
            policy_id: engine.policy_id(),
            holder: pos.holder,
            position_key: pos.position_key,
            confirmation_tier: GuardianConfirmationTier::Tier2CanonicalBlock,
            custody_tier: engine.policy().custody_tier,
            trigger_evidence_blake3: params.trigger_evidence_blake3,
            threat_tx_hash: Some(signal.tx_hash.to_b256()),
            exit_plan_digest,
            unwind_pct_bps: params.unwind_pct_bps,
            c_bribe_max_wei,
            bundle_conditioning: BundleConditioningMode::L1PrivateStandaloneCredible,
            replacement_uuid: None,
            now_unix_secs: params.now_unix_secs,
        };
        Some(Box::new(Tier0UnsignedWebhookPayload::from_params(
            &engine.policy().label,
            &build_params,
            DEFAULT_GUARDIAN_INTENT_TTL_SECS,
        )))
    };

    warn!(
        target: "hpm::reth_mainnet::sentinel",
        position_key = %pos.position_key,
        signal_block = signal.block_number,
        signal_tx = %signal.tx_hash.to_b256(),
        trigger_class = ?fired_trigger.class(),
        suspended = params.suspended,
        emitted_tier0 = tier0_payload.is_some(),
        "escalated confirmed lane_id = 0 ProtocolRiskSignal through Sentinel response pipeline"
    );
    bus.emit_sentinel_outcome(SentinelHostOutcome::RiskSignalEscalated {
        position_key: pos.position_key,
        signal: Box::new(signal.clone()),
        fired_trigger: Box::new(fired_trigger.clone()),
        tier0_payload,
    });
}

fn escalate_fired_risk_signal(
    engine: &mut SentinelEngine,
    positions: &[MonitoredPositionSpec],
    position_index: &PositionAddressIndex,
    signal: &ProtocolRiskSignal,
    fired_trigger: &FiredTrigger,
    bus: &SharedMainnetExExBus,
    risk_alert_seq: &mut u64,
) {
    if positions.is_empty() {
        return;
    }
    let target = fired_trigger_target(fired_trigger);
    let matched_indices = position_index.matching_indices(target);

    let pin = engine.overlay_pin();
    let params = EscalationSharedParams {
        pin,
        suspended: engine.is_suspended_for_reorg_sync(),
        now_unix_secs: current_unix_secs().max(pin.effective_timestamp),
        trigger_evidence_blake3: compute_risk_signal_evidence_digest(signal, fired_trigger),
        unwind_pct_bps: select_unwind_pct_bps(
            &engine.policy().action_ladder,
            ConfirmationTier::Tier2CanonicalBlock,
            10_000,
            std::slice::from_ref(fired_trigger),
        ),
    };

    if let Some(indices) = matched_indices {
        for &idx in indices {
            if let Some(pos) = positions.get(idx) {
                emit_risk_signal_escalation_for_position(
                    engine,
                    pos,
                    signal,
                    fired_trigger,
                    &params,
                    bus,
                    risk_alert_seq,
                );
            }
        }
    } else {
        for pos in positions {
            emit_risk_signal_escalation_for_position(
                engine,
                pos,
                signal,
                fired_trigger,
                &params,
                bus,
                risk_alert_seq,
            );
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "forwards ExEx context, sentinel engine, persistent MDBX bridge, active positions, pending metadata, sim worker, and bus"
)]
async fn process_sentinel_notification<Node>(
    ctx: &ExExContext<Node>,
    engine: &mut SentinelEngine,
    mdbx_bridge: &mut PersistentMdbxBridge,
    positions: &[MonitoredPositionSpec],
    pending_meta: &mut HashMap<B256, PendingTxMeta>,
    notification: &ExExNotification<EthPrimitives>,
    sim_worker: Option<&MainnetSimWorker>,
    bus: &SharedMainnetExExBus,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = EthPrimitives>>,
{
    // W2-01: Drain any queued admitted mempool candidates BEFORE canonical commit clears sim_queue.
    if !engine.sim_queue().is_empty() {
        drain_admitted_mempool_candidates(ctx, engine, positions, pending_meta, sim_worker, bus)
            .await;
    }

    let (pin_num, pin_hash) = notification_state_pin(notification);
    // W2-03: Strictly fail closed if requested canonical/historical MDBX state is unavailable!
    let next_reader = mdbx_bridge.switch_head_from_factory(ctx.provider(), pin_num, pin_hash)?;
    let feed_event = translate_notification_for_sentinel(notification, ctx.provider());
    let outcome = engine
        .on_chain_event(feed_event, Some(next_reader), None, current_unix_secs())
        .await?;

    pending_meta.clear();
    refresh_position_hot_exit_plans(engine, positions);

    // Strict post-fsync FinishedHeight emission: NEVER advance on CanonicalReverted!
    match outcome {
        ChainEventOutcome::CanonicalCommitted {
            finished_height, ..
        } => {
            ctx.events
                .send(ExExEvent::FinishedHeight(BlockNumHash::new(
                    finished_height.block_number,
                    finished_height.block_hash,
                )))?;
        }
        ChainEventOutcome::CanonicalReorged {
            finished_height: Some(token),
            ..
        } => {
            ctx.events
                .send(ExExEvent::FinishedHeight(BlockNumHash::new(
                    token.block_number,
                    token.block_hash,
                )))?;
        }
        ChainEventOutcome::CanonicalReorged {
            finished_height: None,
            ..
        }
        | ChainEventOutcome::CanonicalReverted { .. }
        | ChainEventOutcome::PreconfProcessed { .. }
        | ChainEventOutcome::PendingMempoolScreened { .. } => {}
    }

    Ok(())
}

/// Runs the Ethereum Mainnet `ExEx` #1 (`"hpm-sentinel"`) task inside Reth's `ExExManager`.
///
/// Guarantees:
/// - Validates Ethereum Mainnet (`chain_id = 1`) before touching storage (`W2-09`).
/// - Opens `SentinelStateStore` (`Durability::Immediate`) and resumes from persisted
///   `ExExCheckpoint` via `ctx.notifications.set_with_head(ExExHead)`.
/// - Pins block-hash-locked MDBX snapshots fail-closed (`W2-03`) and enforces `SO_PEERCRED` +
///   pinned Tier-A / Tier-B SHA-256 ONNX digests when ONNX is enabled (`W2-08`).
/// - Subscribes in-process to `"hpm-indexer"`'s `SnapshotPublisher` (`watch` + `scc::HashMap` +
///   dual-lane `IndexerSubscriberReceiver`, surviving indexer-first startup via `W2-02`) and
///   transmits initial `SentinelWatchlistSync`.
/// - Streams live Ethereum L1 P2P mempool transactions via
///   `ctx.pool().new_transactions_listener()` -> `ChainFeedEvent::PendingMempoolTx` ->
///   [`SentinelEngine::evaluate_candidate_tx`] BEFORE canonical commits clear the queue (`W2-01`).
/// - Escalates fired `lane_id = 0` `ProtocolRiskSignal`s and handles `priority_resync_required()`
///   overflow recovery (`W2-01`).
/// - Emits `ExExEvent::FinishedHeight` strictly after `SentinelStateStore::save_checkpoint`
///   (`FinishedHeightToken`) and NEVER on `ChainReverted`.
///
/// # Errors
///
/// Returns an error on chain-ID mismatch, MDBX pin failure, ONNX manifest validation failure,
/// storage, WAL, or continuity failure.
#[expect(
    clippy::too_many_lines,
    reason = "main async select loop multiplexing Reth chain notifications, live L1 mempool listener, and indexer IPC events"
)]
pub async fn run_sentinel_exex<Node>(
    mut ctx: ExExContext<Node>,
    config: MainnetExExConfig,
    bus: SharedMainnetExExBus,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = EthPrimitives>>,
    <<Node::Pool as TransactionPool>::Transaction as PoolTransaction>::Consensus: Encodable2718,
{
    validate_mainnet_chain_id(ctx.config.chain.chain().id())?;
    validate_mainnet_chain_id(ctx.provider().chain_spec().chain().id())?;

    let (mut engine, mut mdbx_bridge, startup_head, active_positions) =
        init_mainnet_sentinel(&mut ctx, &config, bus.code_cache())?;

    // Push initial watchlist sync to co-hosted hpm-indexer.
    let watchlist_tx = bus.watchlist_sender();
    let _ = watchlist_tx.try_send(engine.build_watchlist_sync());

    let mut publisher_rx = bus.subscribe_publisher();
    let mut active_publisher: Option<Arc<SnapshotPublisher>> =
        publisher_rx.borrow_and_update().clone();
    let mut indexer_event_rx = active_publisher
        .as_ref()
        .map(|pub_ref| pub_ref.subscribe_events().1);

    let mut pending_tx_rx = ctx.pool().new_transactions_listener();
    let mut pending_meta: HashMap<B256, PendingTxMeta> = HashMap::new();
    let mut mempool_account_cache = MainnetMempoolAccountCache::default();
    let mut risk_alert_seq: u64 = 0;
    let position_index = PositionAddressIndex::build(&active_positions);
    let sim_worker = MainnetSimWorker::spawn_for_positions(&active_positions);

    info!(
        target: "hpm::reth_mainnet::sentinel",
        block_number = startup_head.block.number,
        block_hash = %startup_head.block.hash,
        monitored_positions = active_positions.len(),
        "hpm-sentinel ExEx started with live L1 mempool evaluation pipeline"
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
                if let Some(rx) = indexer_event_rx.as_ref() {
                    handle_indexer_priority_resync(
                        rx,
                        &mut engine,
                        active_publisher.as_ref(),
                        &watchlist_tx,
                        &bus,
                    );
                }
                if let Some(item) = maybe_item {
                    let event = match item {
                        DualLaneItem::Priority(ev) | DualLaneItem::Bulk(ev) => ev,
                    };
                    handle_sentinel_indexer_event(
                        &mut engine,
                        &active_positions,
                        &position_index,
                        &event,
                        &bus,
                        &mut risk_alert_seq,
                    );
                } else {
                    indexer_event_rx = None;
                }
            }
            maybe_notif = ctx.notifications.try_next() => {
                let Some(notification) = maybe_notif? else {
                    break;
                };
                process_sentinel_notification(
                    &ctx,
                    &mut engine,
                    &mut mdbx_bridge,
                    &active_positions,
                    &mut pending_meta,
                    &notification,
                    sim_worker.as_ref(),
                    &bus,
                )
                .await?;
            }
            maybe_tx = pending_tx_rx.recv() => {
                if let Some(new_tx) = maybe_tx {
                    let valid_tx = new_tx.transaction.as_ref();
                    if ingest_mainnet_pool_tx(
                        valid_tx,
                        &mut engine,
                        &mut pending_meta,
                        &mut mempool_account_cache,
                        current_unix_ms(),
                        current_unix_secs(),
                    )
                    .await?
                    {
                        drain_admitted_mempool_candidates(
                            &ctx,
                            &mut engine,
                            &active_positions,
                            &mut pending_meta,
                            sim_worker.as_ref(),
                            &bus,
                        )
                        .await;
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod mainnet_mempool_prescreen_tests {
    use alloy_eips::eip2930::{AccessList, AccessListItem};
    use alloy_primitives::TxKind;
    use hpm_sim::{CoWStateDelta, OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};
    use reth_transaction_pool::test_utils::{MockTransaction, MockTransactionFactory};
    use tempfile::TempDir;

    use super::*;

    struct TestAddrs {
        watched_pool: Address,
        watched_sender: Address,
        slot_target: Address,
        watched_slot: B256,
        pinned_router: Address,
        fresh_wrapper: Address,
        mature_contract: Address,
        eip7702_eoa: Address,
        plain_eoa: Address,
        plain_sender: Address,
    }

    impl TestAddrs {
        fn new() -> Self {
            Self {
                watched_pool: Address::repeat_byte(0xaa),
                watched_sender: Address::repeat_byte(0xab),
                slot_target: Address::repeat_byte(0xac),
                watched_slot: B256::repeat_byte(0x77),
                pinned_router: Address::repeat_byte(0xb1),
                fresh_wrapper: Address::repeat_byte(0xb2),
                mature_contract: Address::repeat_byte(0xb3),
                eip7702_eoa: Address::repeat_byte(0xb4),
                plain_eoa: Address::repeat_byte(0xc1),
                plain_sender: Address::repeat_byte(0xc2),
            }
        }

        fn build_snapshot(&self) -> OfflineWitnessSnapshot {
            let mut snap = OfflineWitnessSnapshot::new();
            let code = [0x60, 0x00, 0x60, 0x00, 0xf3];
            snap.insert_contract(self.pinned_router, &code, U256::ZERO, 1);
            snap.insert_contract(self.fresh_wrapper, &code, U256::ZERO, 1);
            snap.insert_contract(self.mature_contract, &code, U256::ZERO, 1);
            let mut eip7702_code = vec![0xef, 0x01, 0x00];
            eip7702_code.extend_from_slice(self.pinned_router.as_slice());
            snap.insert_contract(self.eip7702_eoa, &eip7702_code, U256::ZERO, 1);
            snap.insert_eoa(self.plain_eoa, U256::from(1_000u64), 0);
            snap.insert_eoa(self.plain_sender, U256::from(1_000u64), 0);
            snap
        }

        fn build_watchlist(&self) -> WatchlistRegistry {
            let mut watchlist = WatchlistRegistry::new(Chain::EthereumMainnet);
            watchlist.watch_pool(self.watched_pool);
            watchlist.watch_custody_account(self.watched_sender);
            watchlist.watch_storage_slot(self.slot_target, self.watched_slot);
            watchlist.register_manifest_pinned_target(self.pinned_router);
            watchlist
        }
    }

    fn mk_test_engine(
        dir: &TempDir,
        snap: OfflineWitnessSnapshot,
        watchlist: WatchlistRegistry,
    ) -> eyre::Result<SentinelEngine> {
        let store = SentinelStateStore::open(dir.path().join("sentinel.redb"))?;
        let head = BlockRef {
            chain: Chain::EthereumMainnet,
            number: 22_000_000,
            hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x10),
            state_root: B256::repeat_byte(0x12),
            timestamp: MAINNET_CANCUN_TIMESTAMP.saturating_add(120),
        };
        let pin = OverlayPin::from_block_ref(head, 15_000_000_000, B256::ZERO, 0);
        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let overlay = StateOverlayStack::new(pin, reader);
        let cfg = MainnetExExConfig::new(dir.path());
        let engine = SentinelEngine::new(
            overlay,
            store,
            cfg.protect_policy,
            watchlist,
            OnnxInferenceBackend::Disabled,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        )?;
        Ok(engine)
    }

    fn mk_pool_tx(
        factory: &mut MockTransactionFactory,
        hash_seed: u8,
        sender: Address,
        to: Option<Address>,
        gas_limit: u64,
        access_list: AccessList,
    ) -> ValidPoolTransaction<MockTransaction> {
        let tx = MockTransaction::Eip1559 {
            chain_id: 1,
            hash: B256::repeat_byte(hash_seed),
            sender,
            nonce: u64::from(hash_seed),
            max_fee_per_gas: 20_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            gas_limit,
            to: to.map_or(TxKind::Create, TxKind::Call),
            value: U256::ZERO,
            input: Bytes::from_static(&[0xa9, 0x05, 0x9c, 0xbb, 0x01, 0x02]),
            access_list,
            size: 128,
            cost: U256::ZERO,
        };
        factory.validated(tx)
    }

    fn mk_test_cases(
        f: &mut MockTransactionFactory,
        a: &TestAddrs,
    ) -> Vec<(&'static str, ValidPoolTransaction<MockTransaction>, bool)> {
        let empty = AccessList::default;
        let slot_al = AccessList(vec![AccessListItem {
            address: a.slot_target,
            storage_keys: vec![a.watched_slot],
        }]);
        vec![
            (
                "unwatched_low_eoa",
                mk_pool_tx(f, 1, a.plain_sender, Some(a.plain_eoa), 21_000, empty()),
                false,
            ),
            (
                "unwatched_high_eoa",
                mk_pool_tx(f, 2, a.plain_sender, Some(a.plain_eoa), 250_000, empty()),
                false,
            ),
            (
                "unwatched_high_pinned",
                mk_pool_tx(
                    f,
                    3,
                    a.plain_sender,
                    Some(a.pinned_router),
                    300_000,
                    empty(),
                ),
                false,
            ),
            (
                "unwatched_high_mature",
                mk_pool_tx(
                    f,
                    4,
                    a.plain_sender,
                    Some(a.mature_contract),
                    300_000,
                    empty(),
                ),
                false,
            ),
            (
                "unwatched_high_create",
                mk_pool_tx(f, 5, a.plain_sender, None, 300_000, empty()),
                true,
            ),
            (
                "unwatched_high_fresh",
                mk_pool_tx(
                    f,
                    6,
                    a.plain_sender,
                    Some(a.fresh_wrapper),
                    300_000,
                    empty(),
                ),
                true,
            ),
            (
                "unwatched_high_7702_from",
                mk_pool_tx(f, 7, a.eip7702_eoa, Some(a.pinned_router), 300_000, empty()),
                true,
            ),
            (
                "unwatched_high_7702_to",
                mk_pool_tx(f, 8, a.plain_sender, Some(a.eip7702_eoa), 300_000, empty()),
                true,
            ),
            (
                "watched_to_low",
                mk_pool_tx(f, 9, a.plain_sender, Some(a.watched_pool), 50_000, empty()),
                true,
            ),
            (
                "watched_from_low",
                mk_pool_tx(f, 10, a.watched_sender, Some(a.plain_eoa), 21_000, empty()),
                true,
            ),
            (
                "watched_slot_low",
                mk_pool_tx(f, 11, a.plain_sender, Some(a.plain_eoa), 60_000, slot_al),
                true,
            ),
        ]
    }

    #[tokio::test]
    async fn ingest_mainnet_pool_tx_matches_legacy_screening_across_all_tx_classes()
    -> eyre::Result<()> {
        let addrs = TestAddrs::new();
        let snap = addrs.build_snapshot();
        let dir_fast = TempDir::new()?;
        let dir_ref = TempDir::new()?;
        let mut eng_fast = mk_test_engine(&dir_fast, snap.clone(), addrs.build_watchlist())?;
        let mut eng_ref = mk_test_engine(&dir_ref, snap, addrs.build_watchlist())?;
        eng_fast.register_fresh_contract(addrs.fresh_wrapper);
        eng_ref.register_fresh_contract(addrs.fresh_wrapper);

        let mut factory = MockTransactionFactory::default();
        let cases = mk_test_cases(&mut factory, &addrs);
        let mut pending_meta = HashMap::new();
        let mut account_cache = MainnetMempoolAccountCache::default();

        for (label, tx, expect_admitted) in &cases {
            let admitted_fast = ingest_mainnet_pool_tx(
                tx,
                &mut eng_fast,
                &mut pending_meta,
                &mut account_cache,
                1_750_000_000_000,
                1_750_000_000,
            )
            .await?;
            let ref_event = translate_pool_transaction(tx, 1_750_000_000_000);
            let ref_outcome = eng_ref
                .on_chain_event(ref_event, None, None, 1_750_000_000)
                .await?;
            let admitted_ref = !matches!(
                ref_outcome,
                ChainEventOutcome::PendingMempoolScreened {
                    decision: PrefilterDecision::Skip,
                    ..
                }
            );
            assert_eq!(admitted_fast, *expect_admitted, "case {label}");
            assert_eq!(admitted_fast, admitted_ref, "parity mismatch on {label}");
            assert_eq!(
                pending_meta.contains_key(tx.hash()),
                *expect_admitted,
                "pending_meta presence mismatch on {label}"
            );
            let fast_cand = eng_fast.pop_next_sim_candidate();
            let ref_cand = eng_ref.pop_next_sim_candidate();
            assert_eq!(
                fast_cand
                    .as_ref()
                    .map(|c| (c.tx_hash, c.priority, &c.raw_eip2718)),
                ref_cand
                    .as_ref()
                    .map(|c| (c.tx_hash, c.priority, &c.raw_eip2718)),
                "queued SimCandidate mismatch on {label}"
            );
        }

        // Non-canonical mempool overlay must disable canonical-only high-gas fast-skip.
        let overlay_tx = mk_pool_tx(
            &mut factory,
            99,
            addrs.plain_sender,
            Some(addrs.plain_eoa),
            250_000,
            AccessList::default(),
        );
        eng_fast.apply_pending_mempool_delta(B256::repeat_byte(0x99), CoWStateDelta::default());
        assert!(
            !can_fast_skip_pool_tx(&overlay_tx, &eng_fast, &mut account_cache),
            "non-canonical overlay must bypass canonical account fast-skip"
        );
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies lazy EVM bootstrap hydration caches decimals and EIP-7702 checks across pools and preserves pre/post-Cancun and error/duplicate parity"
    )]
    fn bootstrap_lazy_hydration_caches_decimals_eip7702_and_preserves_edge_parity()
    -> eyre::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use alloy_primitives::keccak256;
        use hpm_exex_core::{MdbxSnapshotHandle, StateReadRequest};
        use hpm_sim::{SimAccountInfo, SimBytecode, SimError};

        // Minimal ERC-20 `decimals()` runtime bytecode: PUSH1 dec, PUSH1 0, MSTORE, PUSH1 32, PUSH1 0, RETURN.
        let mk_erc20_dec = |dec: u8| -> Bytes {
            Bytes::from(vec![
                0x60, dec, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3,
            ])
        };
        let reverting_code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xFD]);
        let pool_code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xF3]);
        let eip7702_code = Bytes::from_static(&[
            0xEF, 0x01, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
            0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44,
        ]);

        let tok_weth = Address::repeat_byte(0xA1);
        let tok_usdc = Address::repeat_byte(0xA2);
        let tok_broken = Address::repeat_byte(0xA3);
        let pool_eip7702 = Address::repeat_byte(0xE7);
        let pool_err_code = Address::repeat_byte(0xE8);

        let weth_code = mk_erc20_dec(18);
        let usdc_code = mk_erc20_dec(6);
        let weth_hash = keccak256(&weth_code);
        let usdc_hash = keccak256(&usdc_code);
        let broken_hash = keccak256(&reverting_code);
        let pool_hash = keccak256(&pool_code);
        let eip7702_hash = keccak256(&eip7702_code);
        let err_code_hash = B256::repeat_byte(0xEE);

        let code_reads = Arc::new(AtomicUsize::new(0));
        let token_acct_reads = Arc::new(AtomicUsize::new(0));
        let (handle, rx) = MdbxSnapshotHandle::channel_pair(
            Chain::EthereumMainnet,
            21_000_000,
            B256::repeat_byte(0x21),
            DEFAULT_STATE_CHANNEL_CAPACITY,
        );
        let cr = Arc::clone(&code_reads);
        let tr = Arc::clone(&token_acct_reads);
        let worker = std::thread::spawn(move || {
            while let Ok(req) = rx.recv() {
                match req {
                    StateReadRequest::BasicAccount { address, reply } => {
                        let resp = if address == tok_weth {
                            tr.fetch_add(1, Ordering::Relaxed);
                            Some(SimAccountInfo::new(U256::ZERO, 1, weth_hash, None))
                        } else if address == tok_usdc {
                            tr.fetch_add(1, Ordering::Relaxed);
                            Some(SimAccountInfo::new(U256::ZERO, 1, usdc_hash, None))
                        } else if address == tok_broken {
                            tr.fetch_add(1, Ordering::Relaxed);
                            Some(SimAccountInfo::new(U256::ZERO, 1, broken_hash, None))
                        } else if address == pool_eip7702 {
                            Some(SimAccountInfo::new(U256::ZERO, 1, eip7702_hash, None))
                        } else if address == pool_err_code {
                            Some(SimAccountInfo::new(U256::ZERO, 1, err_code_hash, None))
                        } else {
                            Some(SimAccountInfo::new(U256::ZERO, 1, pool_hash, None))
                        };
                        let _ = reply.send(Ok(resp));
                    }
                    StateReadRequest::CodeByHash { code_hash, reply } => {
                        cr.fetch_add(1, Ordering::Relaxed);
                        if code_hash == err_code_hash {
                            let _ = reply.send(Err(SimError::RpcUnavailable {
                                chain: Chain::EthereumMainnet,
                                block_hash: B256::repeat_byte(0x21),
                                reason: "synthetic code miss".to_owned(),
                            }));
                        } else if code_hash == weth_hash {
                            let _ =
                                reply.send(Ok(SimBytecode::from_stored(Bytes::clone(&weth_code))));
                        } else if code_hash == usdc_hash {
                            let _ =
                                reply.send(Ok(SimBytecode::from_stored(Bytes::clone(&usdc_code))));
                        } else if code_hash == broken_hash {
                            let _ = reply
                                .send(Ok(SimBytecode::from_stored(Bytes::clone(&reverting_code))));
                        } else if code_hash == eip7702_hash {
                            let _ = reply
                                .send(Ok(SimBytecode::from_stored(Bytes::clone(&eip7702_code))));
                        } else {
                            let _ =
                                reply.send(Ok(SimBytecode::from_stored(Bytes::clone(&pool_code))));
                        }
                    }
                    StateReadRequest::StorageAt { slot, reply, .. } => {
                        let val = if slot == U256::from(8u64) {
                            (U256::from(1_000_000u64) << 112) | U256::from(2_000_000u64)
                        } else {
                            U256::ZERO
                        };
                        let _ = reply.send(Ok(val));
                    }
                    StateReadRequest::BlockHash { number, reply } => {
                        let _ = reply.send(Ok(keccak256(number.to_le_bytes())));
                    }
                }
            }
        });

        let reader = CanonicalStateReader::MdbxLocal(handle);
        let head_post_cancun = BlockRef {
            chain: Chain::EthereumMainnet,
            number: 21_000_000,
            hash: B256::repeat_byte(0x21),
            parent_hash: B256::repeat_byte(0x20),
            state_root: B256::repeat_byte(0x31),
            timestamp: MAINNET_CANCUN_TIMESTAMP.saturating_add(1_000),
        };

        // 1. Pre-populated post-Cancun specs must NEVER initialize Evm2ReplaySession or read tokens,
        //    and must query `code_by_hash` only ONCE for shared pool factory bytecode.
        let mut pre_specs = Vec::new();
        for i in 1u8..=12u8 {
            pre_specs.push(BootstrapPoolSpec {
                address: Address::repeat_byte(0x30u8.saturating_add(i)),
                pool_kind: PoolKindTag::UniV2,
                tokens: [tok_weth, tok_usdc],
                wire_abi: SwapWireAbi::UniV2,
                fee_ppm: Some(3_000),
                tick_spacing: None,
                token0_decimals: Some(18),
                token1_decimals: Some(6),
            });
        }
        let (pre_snap, pre_count) =
            bootstrap_pool_snapshot_from_mdbx(head_post_cancun, Some(0), &reader, &pre_specs)?;
        assert_eq!(pre_count, 12);
        assert_eq!(pre_snap.csr.num_pools, 12);
        assert_eq!(
            token_acct_reads.load(Ordering::Relaxed),
            0,
            "pre-populated bootstrap must not invoke EVM decimals() calls"
        );
        assert_eq!(
            code_reads.load(Ordering::Relaxed),
            1,
            "identical pool factory code_hash must be fetched once"
        );

        // 2. Live-hydrated post-Cancun batch covering:
        //    - unverified invalid `Some(99)` override never poisoning token_decimals cache,
        //    - explicit override for reverting `tok_broken` allowing later `None` pool to inherit via token_lookup,
        //    - EIP-7702 rejection (`pool_eip7702`),
        //    - `code_by_hash` `Err(_)` non-rejection (`pool_err_code`),
        //    - invalid `tok0 == tok1` duplicate followed by valid spec for same address.
        let mut live_specs = Vec::new();
        let p_bad_override = Address::repeat_byte(0x50);
        live_specs.push(BootstrapPoolSpec {
            address: p_bad_override,
            pool_kind: PoolKindTag::UniV2,
            tokens: [tok_weth, tok_usdc],
            wire_abi: SwapWireAbi::UniV2,
            fee_ppm: Some(3_000),
            tick_spacing: None,
            token0_decimals: Some(99), // invalid > 36; must NOT poison cache for tok_weth!
            token1_decimals: Some(6),
        });
        // Valid pool supplying explicit decimals for reverting `tok_broken`.
        live_specs.push(BootstrapPoolSpec {
            address: Address::repeat_byte(0x51),
            pool_kind: PoolKindTag::UniV2,
            tokens: [tok_weth, tok_broken],
            wire_abi: SwapWireAbi::UniV2,
            fee_ppm: Some(3_000),
            tick_spacing: None,
            token0_decimals: None,
            token1_decimals: Some(8),
        });
        // Two pools referencing reverting `tok_broken` with `None` -> must inherit `8` via token_lookup!
        for i in 2u8..=3u8 {
            live_specs.push(BootstrapPoolSpec {
                address: Address::repeat_byte(0x50u8.saturating_add(i)),
                pool_kind: PoolKindTag::UniV2,
                tokens: [tok_usdc, tok_broken],
                wire_abi: SwapWireAbi::UniV2,
                fee_ppm: Some(3_000),
                tick_spacing: None,
                token0_decimals: None,
                token1_decimals: None,
            });
        }
        // EIP-7702 delegated pool (rejected) + `code_by_hash` Err pool (accepted!).
        live_specs.push(BootstrapPoolSpec {
            address: pool_eip7702,
            pool_kind: PoolKindTag::UniV2,
            tokens: [tok_weth, tok_usdc],
            wire_abi: SwapWireAbi::UniV2,
            fee_ppm: Some(3_000),
            tick_spacing: None,
            token0_decimals: None,
            token1_decimals: None,
        });
        live_specs.push(BootstrapPoolSpec {
            address: pool_err_code,
            pool_kind: PoolKindTag::UniV2,
            tokens: [tok_weth, tok_usdc],
            wire_abi: SwapWireAbi::UniV2,
            fee_ppm: Some(3_000),
            tick_spacing: None,
            token0_decimals: None,
            token1_decimals: None,
        });
        // Duplicate: invalid `tok0 == tok1` followed by valid spec.
        let p_dup = Address::repeat_byte(0x59);
        live_specs.push(BootstrapPoolSpec {
            address: p_dup,
            pool_kind: PoolKindTag::UniV2,
            tokens: [tok_weth, tok_weth],
            wire_abi: SwapWireAbi::UniV2,
            fee_ppm: Some(3_000),
            tick_spacing: None,
            token0_decimals: None,
            token1_decimals: None,
        });
        live_specs.push(BootstrapPoolSpec {
            address: p_dup,
            pool_kind: PoolKindTag::UniV2,
            tokens: [tok_weth, tok_usdc],
            wire_abi: SwapWireAbi::UniV2,
            fee_ppm: Some(3_000),
            tick_spacing: None,
            token0_decimals: None,
            token1_decimals: None,
        });
        // 10 more pools reusing the same hub tokens (0 extra EVM calls!).
        for i in 0u8..10u8 {
            live_specs.push(BootstrapPoolSpec {
                address: Address::repeat_byte(0x60u8.saturating_add(i)),
                pool_kind: PoolKindTag::UniV2,
                tokens: [tok_weth, tok_usdc],
                wire_abi: SwapWireAbi::UniV2,
                fee_ppm: Some(3_000),
                tick_spacing: None,
                token0_decimals: None,
                token1_decimals: None,
            });
        }

        let (live_snap, live_count) =
            bootstrap_pool_snapshot_from_mdbx(head_post_cancun, Some(0), &reader, &live_specs)?;
        // Expected admitted: 0x51, 0x52, 0x53, pool_err_code, p_dup, 0x60..0x69 = 15 pools.
        // Rejected: p_bad_override (dec=99), pool_eip7702, duplicate invalid tok0==tok1.
        assert_eq!(live_count, 15);
        assert_eq!(live_snap.csr.num_pools, 15);
        // Each of the 3 unique tokens (tok_weth, tok_usdc, tok_broken) is read at most once.
        assert_eq!(token_acct_reads.load(Ordering::Relaxed), 3);

        // 3. Pre-Cancun gating: `token0_decimals: None` on non-zero token must NOT hydrate.
        let mut head_pre_cancun = head_post_cancun;
        head_pre_cancun.timestamp = MAINNET_CANCUN_TIMESTAMP.saturating_sub(12);
        let (_, pre_cancun_count) = bootstrap_pool_snapshot_from_mdbx(
            head_pre_cancun,
            None,
            &reader,
            &[BootstrapPoolSpec {
                address: Address::repeat_byte(0x70),
                pool_kind: PoolKindTag::UniV2,
                tokens: [tok_weth, tok_usdc],
                wire_abi: SwapWireAbi::UniV2,
                fee_ppm: Some(3_000),
                tick_spacing: None,
                token0_decimals: None,
                token1_decimals: None,
            }],
        )?;
        assert_eq!(pre_cancun_count, 0);

        drop(reader);
        assert!(worker.join().is_ok());
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies BundleState and synthetic duplicate-Address revert diff ordering and codehash deduplication"
    )]
    fn extract_bundle_and_revert_diffs_preserve_exact_ordering_and_duplicate_stability() {
        use revm::database::states::{BundleAccount, StorageSlot};

        let mut bundle = BundleState::default();
        let code_a = revm::bytecode::Bytecode::new_raw(Bytes::from_static(&[0x60, 0x01, 0x00]));
        let code_b = revm::bytecode::Bytecode::new_raw(Bytes::from_static(&[0x60, 0x02, 0x00]));
        let hash_a = code_a.hash_slow();
        let hash_b = code_b.hash_slow();
        bundle.contracts.insert(hash_b, code_b);
        bundle.contracts.insert(hash_a, code_a);

        // Insert accounts and storage slots in reverse/scrambled order.
        for idx in (1u8..=8u8).rev() {
            let addr = Address::repeat_byte(idx.wrapping_mul(17));
            let mut storage = revm::primitives::HashMap::default();
            for s in [9u64, 2, 7, 1, 5] {
                storage.insert(
                    U256::from(s),
                    StorageSlot::new_changed(U256::from(s), U256::from(s.saturating_add(100))),
                );
            }
            // No-op slot must be omitted.
            storage.insert(
                U256::from(42u64),
                StorageSlot::new_changed(U256::from(77u64), U256::from(77u64)),
            );
            let info = AccountInfo::new(
                U256::from(u64::from(idx)),
                u64::from(idx),
                hash_a,
                revm::bytecode::Bytecode::default(),
            );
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

        let diff = extract_bundle_state_diffs(123, &bundle);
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

        // Synthetic `block_reverts` with duplicate `Address` entries and duplicate deployed codehash:
        // verify stable ordering matches global stable sort on `(address, slot)`.
        let dup_addr = Address::repeat_byte(17);
        let other_addr = Address::repeat_byte(34);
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

        let mut rev_other = AccountRevert {
            account: AccountInfoRevert::DeleteIt,
            ..AccountRevert::default()
        };
        rev_other
            .storage
            .insert(U256::from(7u64), RevertToSlot::Some(U256::from(4u64)));

        let block_reverts = vec![(other_addr, rev_other), (dup_addr, rev1), (dup_addr, rev2)];
        let cursor = SparseRevertOverlay::new(&bundle);
        let mut scratch = Vec::new();
        let rev_diff = extract_single_block_diff_from_revert(
            123,
            &cursor,
            &bundle,
            &block_reverts,
            &mut scratch,
        );
        // Duplicate codehash across multiple accounts must deduplicate to 1 entry.
        assert_eq!(rev_diff.deployed_codes.len(), 1);
        assert_eq!(
            rev_diff.deployed_codes.first().map(|c| c.codehash),
            Some(hash_a)
        );
        // Duplicate slot 5 on `dup_addr` must preserve rev1 (prev=1) BEFORE rev2 (prev=9)!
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
        reason = "verifies header-only sentinel frame translation matches full-transaction frames across SentinelEngine commit and reorg"
    )]
    async fn sentinel_header_only_translation_matches_full_frames_in_engine_commit_and_reorg()
    -> eyre::Result<()> {
        use alloy_consensus::{BlockBody, EthereumTypedTransaction, Header, TxEip1559};
        use alloy_primitives::{Signature, TxKind};
        use reth_ethereum_primitives::{Block, Receipt as EthReceipt};
        use reth_execution_types::ExecutionOutcome;
        use reth_primitives_traits::{RecoveredBlock, SealedBlock};
        use reth_provider::test_utils::MockEthProvider;
        use std::collections::BTreeMap;

        let mk_chain =
            |start_num: u64, initial_parent: B256, blocks_n: usize, txs_per_blk: usize| {
                let mut blocks = Vec::with_capacity(blocks_n);
                let mut receipts = Vec::with_capacity(blocks_n);
                let mut parent = initial_parent;
                for b in 0..blocks_n {
                    let num = start_num.saturating_add(u64::try_from(b).unwrap_or(0));
                    let mut txs = Vec::with_capacity(txs_per_blk);
                    let mut senders = Vec::with_capacity(txs_per_blk);
                    let mut rcpts = Vec::with_capacity(txs_per_blk);
                    let mut cum_gas: u64 = 0;
                    for i in 0..txs_per_blk {
                        let seed = u8::try_from((i % 250) + 1).unwrap_or(1);
                        txs.push(TransactionSigned::new_unhashed(
                            EthereumTypedTransaction::Eip1559(TxEip1559 {
                                chain_id: 1,
                                nonce: u64::try_from(i).unwrap_or(0),
                                gas_limit: 80_000,
                                max_fee_per_gas: 20_000_000_000,
                                max_priority_fee_per_gas: 1_000_000_000,
                                to: TxKind::Call(Address::repeat_byte(seed)),
                                value: U256::from(1u64),
                                access_list: AccessList::default(),
                                input: Bytes::new(),
                            }),
                            Signature::test_signature(),
                        ));
                        senders.push(Address::repeat_byte(seed));
                        cum_gas = cum_gas.saturating_add(21_000);
                        rcpts.push(EthReceipt {
                            tx_type: reth_ethereum_primitives::TxType::Eip1559,
                            success: true,
                            cumulative_gas_used: cum_gas,
                            logs: Vec::new(),
                        });
                    }
                    let header = Header {
                        number: num,
                        parent_hash: parent,
                        timestamp: MAINNET_CANCUN_TIMESTAMP.saturating_add(num.saturating_mul(12)),
                        base_fee_per_gas: Some(15_000_000_000),
                        excess_blob_gas: Some(131_072),
                        mix_hash: B256::repeat_byte(u8::try_from(num & 0xff).unwrap_or(1)),
                        gas_limit: 30_000_000,
                        gas_used: cum_gas,
                        ..Default::default()
                    };
                    let block = Block {
                        header,
                        body: BlockBody {
                            transactions: txs,
                            ommers: Vec::new(),
                            withdrawals: None,
                        },
                    };
                    let recovered =
                        RecoveredBlock::new_sealed(SealedBlock::seal_slow(block), senders);
                    parent = recovered.hash();
                    blocks.push(recovered);
                    receipts.push(rcpts);
                }
                let outcome =
                    ExecutionOutcome::new(BundleState::default(), receipts, start_num, Vec::new());
                Arc::new(RethChain::<EthPrimitives>::new(
                    blocks,
                    outcome,
                    BTreeMap::new(),
                ))
            };

        let dir_fast = TempDir::new()?;
        let dir_full = TempDir::new()?;
        let addrs = TestAddrs::new();
        let mut eng_fast =
            mk_test_engine(&dir_fast, addrs.build_snapshot(), addrs.build_watchlist())?;
        let mut eng_full =
            mk_test_engine(&dir_full, addrs.build_snapshot(), addrs.build_watchlist())?;
        let provider = MockEthProvider::default();

        let head_pin = eng_fast.overlay_pin();
        let commit_chain = mk_chain(
            head_pin.canonical_block_number.saturating_add(1),
            head_pin.canonical_block_hash,
            2,
            16,
        );
        let commit_notif = ExExNotification::ChainCommitted {
            new: Arc::clone(&commit_chain),
        };
        let fast_commit = translate_notification_for_sentinel(&commit_notif, &provider);
        let full_commit = ChainFeedEvent::CanonicalCommitted {
            chain: Chain::EthereumMainnet,
            blocks: extract_block_frames(&commit_chain),
            diff: Arc::new(BundleDiffView::default()),
        };

        assert!(matches!(
            &fast_commit,
            ChainFeedEvent::CanonicalCommitted { blocks, diff, .. }
                if blocks.len() == 2
                    && blocks.iter().all(|b| b.transactions.is_empty())
                    && diff.account_diffs.is_empty()
        ));

        let mk_reader = || {
            CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
                addrs.build_snapshot(),
                WitnessMissPolicy::AllowEmptyAccountLookup,
            ))
        };
        let out_fast = eng_fast
            .on_chain_event(
                fast_commit,
                Some(mk_reader()),
                None,
                MAINNET_CANCUN_TIMESTAMP.saturating_add(500),
            )
            .await?;
        let out_full = eng_full
            .on_chain_event(
                full_commit,
                Some(mk_reader()),
                None,
                MAINNET_CANCUN_TIMESTAMP.saturating_add(500),
            )
            .await?;
        assert_eq!(format!("{out_fast:?}"), format!("{out_full:?}"));
        assert_eq!(eng_fast.overlay_pin(), eng_full.overlay_pin());

        let repl_chain = mk_chain(
            head_pin.canonical_block_number.saturating_add(1),
            head_pin.canonical_block_hash,
            3,
            12,
        );
        let reorg_notif = ExExNotification::ChainReorged {
            old: Arc::clone(&commit_chain),
            new: Arc::clone(&repl_chain),
        };
        let fast_reorg = translate_notification_for_sentinel(&reorg_notif, &provider);
        let full_reorg = ChainFeedEvent::CanonicalReorged {
            chain: Chain::EthereumMainnet,
            reverted_blocks: extract_block_refs(&commit_chain),
            committed_blocks: extract_block_frames(&repl_chain),
            new_diff: Arc::new(BundleDiffView::default()),
        };
        assert!(matches!(
            &fast_reorg,
            ChainFeedEvent::CanonicalReorged {
                reverted_blocks,
                committed_blocks,
                new_diff,
                ..
            } if reverted_blocks.len() == 2
                && committed_blocks.len() == 3
                && committed_blocks.iter().all(|b| b.transactions.is_empty())
                && new_diff.account_diffs.is_empty()
        ));
        let out_fast_r = eng_fast
            .on_chain_event(
                fast_reorg,
                Some(mk_reader()),
                None,
                MAINNET_CANCUN_TIMESTAMP.saturating_add(600),
            )
            .await?;
        let out_full_r = eng_full
            .on_chain_event(
                full_reorg,
                Some(mk_reader()),
                None,
                MAINNET_CANCUN_TIMESTAMP.saturating_add(600),
            )
            .await?;
        assert_eq!(format!("{out_fast_r:?}"), format!("{out_full_r:?}"));
        assert_eq!(eng_fast.overlay_pin(), eng_full.overlay_pin());
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies PositionAddressIndex parity against linear matches_target scan across all address and probe fields"
    )]
    fn position_address_index_matches_linear_scan_across_all_fields_and_edge_cases()
    -> eyre::Result<()> {
        use hpm_exex_core::{ProtocolRiskKind, RiskSeverity};
        use hpm_exex_sentinel::AdminMutationKind;

        let hub_pool = Address::repeat_byte(0xee);
        let shared_token = Address::repeat_byte(0xdd);
        let probe_vault = Address::repeat_byte(0xcc);
        let probe_pool = Address::repeat_byte(0xc1);
        let probe_lending_pool = Address::repeat_byte(0xc2);
        let probe_lending_acct = Address::repeat_byte(0xc3);
        let probe_oracle = Address::repeat_byte(0xc4);
        let probe_proxy = Address::repeat_byte(0xc5);
        let unmatched = Address::repeat_byte(0xfe);

        let mut p0 = MonitoredPositionSpec::new(B256::repeat_byte(0x01), Address::ZERO);
        p0.watched_pools.push(hub_pool);
        p0.watched_pools.push(hub_pool); // duplicate inside same position must dedup
        p0.watched_tokens.push(shared_token);
        p0.probes.push(PositionStateProbe::PoolTokenBalance {
            pool: hub_pool,
            token: shared_token,
            fallback_storage_slot: None,
            position_share_bps: 10_000,
            unit_price_base_num: U256::from(1u64),
            unit_price_base_den: U256::from(1u64),
        });
        p0.probes.push(PositionStateProbe::VaultShareRate {
            vault: probe_vault,
            scale_shares: U256::from(1_000_000u64),
            held_shares: U256::from(100u64),
            asset_price_base_num: U256::from(1u64),
            asset_price_base_den: U256::from(1u64),
        });

        let mut p1 =
            MonitoredPositionSpec::new(B256::repeat_byte(0x02), Address::repeat_byte(0x21));
        p1.watched_protocols_and_proxies.push(probe_proxy);
        p1.watched_oracles.push(probe_oracle);
        p1.probes.push(PositionStateProbe::ProxyAndCodehash {
            target: probe_proxy,
        });
        p1.probes.push(PositionStateProbe::SpotTwapDepeg {
            pool: probe_pool,
            spot_call_target: probe_pool,
            spot_call_data: Bytes::new(),
            spot_word_offset: 0,
            spot_scale_num: U256::from(1u64),
            spot_scale_den: U256::from(1u64),
            twap_call_target: probe_pool,
            twap_call_data: Bytes::new(),
            twap_word_offset: 0,
            twap_scale_num: U256::from(1u64),
            twap_scale_den: U256::from(1u64),
        });
        p1.probes.push(PositionStateProbe::LendingHealth {
            pool: probe_lending_pool,
            account: probe_lending_acct,
            hf_call_data: Bytes::new(),
            hf_word_offset: 0,
            hf_bps_to_raw_scale: U256::from(1u64),
        });

        let mut p2 =
            MonitoredPositionSpec::new(B256::repeat_byte(0x03), Address::repeat_byte(0x22));
        p2.watched_pools.push(hub_pool);
        p2.probes.push(PositionStateProbe::OracleFeed {
            oracle: probe_oracle,
            price_call_data: Bytes::new(),
            price_word_offset: 0,
            updated_at_word_offset: None,
            feed_decimals: 8,
            sequencer_uptime_feed: None,
        });

        let positions = vec![p0, p1, p2];
        let index = PositionAddressIndex::build(&positions);

        for probe_target in [
            Address::ZERO,
            Address::repeat_byte(0x21),
            Address::repeat_byte(0x22),
            hub_pool,
            shared_token,
            probe_vault,
            probe_pool,
            probe_lending_pool,
            probe_lending_acct,
            probe_oracle,
            probe_proxy,
            unmatched,
        ] {
            let expected: Vec<usize> = positions
                .iter()
                .enumerate()
                .filter_map(|(idx, p)| p.matches_target(probe_target).then_some(idx))
                .collect();
            let actual: Vec<usize> = index
                .matching_indices(probe_target)
                .map_or_else(Vec::new, <[usize]>::to_vec);
            assert_eq!(actual, expected, "index mismatch for target {probe_target}");
        }

        // Verify escalate_fired_risk_signal emits exact positions on hit, multi-hit, and fallback.
        let dir = TempDir::new()?;
        let addrs = TestAddrs::new();
        let mut engine = mk_test_engine(&dir, addrs.build_snapshot(), addrs.build_watchlist())?;
        let bus = SharedMainnetExExBus::new();
        let mut rx = bus.subscribe_sentinel_outcomes();
        let mut seq: u64 = 0;

        for (target, expected_keys) in [
            (
                hub_pool,
                vec![B256::repeat_byte(0x01), B256::repeat_byte(0x03)],
            ),
            (probe_proxy, vec![B256::repeat_byte(0x02)]),
            (
                unmatched,
                vec![
                    B256::repeat_byte(0x01),
                    B256::repeat_byte(0x02),
                    B256::repeat_byte(0x03),
                ],
            ),
        ] {
            let sig = ProtocolRiskSignal {
                chain_id: Chain::EthereumMainnet.chain_id().0,
                block_number: 22_000_000,
                block_hash: B256Bytes::from(B256::repeat_byte(0x11)),
                tx_hash: B256Bytes::from(B256::repeat_byte(0x44)),
                tx_index: 0,
                severity: RiskSeverity::Critical,
                kind: ProtocolRiskKind::ProxyImplementationChanged {
                    contract: AddressBytes::from(target),
                    proxy_kind: 0,
                    old_impl: AddressBytes::from(Address::repeat_byte(0x01)),
                    new_impl: AddressBytes::from(Address::repeat_byte(0x02)),
                    old_codehash: B256Bytes::from(B256::repeat_byte(0xaa)),
                    new_codehash: B256Bytes::from(B256::repeat_byte(0xbb)),
                },
            };
            let trig = FiredTrigger::ProxyOrAdminMutation {
                target,
                kind: AdminMutationKind::ProxyImplChanged,
                old_codehash: Some(B256::repeat_byte(0xaa)),
                new_codehash: Some(B256::repeat_byte(0xbb)),
                old_impl: Some(Address::repeat_byte(0x01)),
                new_impl: Some(Address::repeat_byte(0x02)),
                impl_getter_selector: None,
                storage_slot: None,
            };
            escalate_fired_risk_signal(
                &mut engine,
                &positions,
                &index,
                &sig,
                &trig,
                &bus,
                &mut seq,
            );
            let mut got_keys = Vec::new();
            while let Ok(out) = rx.try_recv() {
                if let SentinelHostOutcome::RiskSignalEscalated { position_key, .. } = out {
                    got_keys.push(position_key);
                }
            }
            assert_eq!(got_keys, expected_keys, "escalation mismatch for {target}");
        }
        Ok(())
    }

    #[test]
    #[expect(
        clippy::default_trait_access,
        reason = "RoaringBitmap is transitive through hpm-exex-sentinel; Default avoids adding a direct dep"
    )]
    fn refresh_position_hot_exit_plans_preserves_exact_digests_across_steady_state_and_reorg()
    -> eyre::Result<()> {
        use hpm_exex_sentinel::HotExitCallStep;

        let dir = TempDir::new()?;
        let addrs = TestAddrs::new();
        let mut engine = mk_test_engine(&dir, addrs.build_snapshot(), addrs.build_watchlist())?;
        let pin = engine.overlay_pin();

        let mk_plan = |key_byte: u8, unwind_bps: u16, pinned_num: u64, pinned_hash: B256| {
            let mut p = HotExitPlan {
                key: HotExitCacheKey::new(B256::repeat_byte(key_byte), unwind_bps),
                chain: Chain::EthereumMainnet,
                holder: Address::repeat_byte(0x41),
                custody_tier: GuardianCustodyTier::Tier0UnsignedWebhook,
                pinned_block_number: pinned_num,
                pinned_block_hash: pinned_hash,
                snapshot_generation: 1,
                exit_sink_asset: MAINNET_USDC,
                expected_gas_units: 180_000,
                estimated_slippage_base: U256::from(1_000u64),
                expected_net_output_base: U256::from(100_000u64),
                min_amount_out_base: U256::from(95_000u64),
                representative_tx_rlp: Bytes::from_static(&[0x02, 0xf8, 0x40]),
                touched_pool_ids: Default::default(),
                has_native_arg_bounds: true,
                precondition_call: None,
                steps: vec![HotExitCallStep {
                    target: MAINNET_USDC,
                    selector: Some([0x2e, 0x1a, 0x7d, 0x4d]),
                    calldata: Bytes::from_static(&[0x2e, 0x1a, 0x7d, 0x4d]),
                    native_value: U256::ZERO,
                    is_static: false,
                }],
                plan_digest: B256::ZERO,
            };
            let _ = p.refresh_digest();
            p
        };

        let static_plan = mk_plan(
            0x51,
            5_000,
            pin.canonical_block_number,
            pin.canonical_block_hash,
        );
        let dyn_plan = mk_plan(0x51, 10_000, 0, B256::ZERO);
        let mut expected_dyn = dyn_plan.clone();
        expected_dyn.pinned_block_number = pin.canonical_block_number;
        expected_dyn.pinned_block_hash = pin.canonical_block_hash;
        expected_dyn.custody_tier = engine.policy().custody_tier;
        let expected_dyn_digest = expected_dyn.refresh_digest();

        let mut pos =
            MonitoredPositionSpec::new(B256::repeat_byte(0x51), Address::repeat_byte(0x41));
        pos.hot_exit_plans.push(static_plan.clone());
        pos.hot_exit_plans.push(dyn_plan);
        let positions = vec![pos];

        // First populate + steady-state skip must both leave exact digests in HotExitCache.
        refresh_position_hot_exit_plans(&mut engine, &positions);
        refresh_position_hot_exit_plans(&mut engine, &positions);
        assert_eq!(
            engine
                .hot_exit_cache_mut()
                .lookup_fresh(static_plan.key, pin.canonical_block_hash)?
                .plan_digest,
            static_plan.plan_digest
        );
        assert_eq!(
            engine
                .hot_exit_cache_mut()
                .lookup_fresh(expected_dyn.key, pin.canonical_block_hash)?
                .plan_digest,
            expected_dyn_digest
        );

        // After a reorg wipes HotExitCache, refresh must immediately repopulate both plans.
        engine
            .hot_exit_cache_mut()
            .invalidate_all_on_reorg(pin.canonical_block_number, pin.canonical_block_hash);
        assert!(
            engine
                .hot_exit_cache_mut()
                .lookup_fresh(static_plan.key, pin.canonical_block_hash)
                .is_err()
        );
        refresh_position_hot_exit_plans(&mut engine, &positions);
        assert_eq!(
            engine
                .hot_exit_cache_mut()
                .lookup_fresh(static_plan.key, pin.canonical_block_hash)?
                .plan_digest,
            static_plan.plan_digest
        );
        assert_eq!(
            engine
                .hot_exit_cache_mut()
                .lookup_fresh(expected_dyn.key, pin.canonical_block_hash)?
                .plan_digest,
            expected_dyn_digest
        );
        Ok(())
    }
}
