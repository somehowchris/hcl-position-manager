//! Ethereum Mainnet L1 dual Reth Execution Extensions (`hpm-indexer` + `hpm-sentinel`)
//! (`SPEC-14`, `SPEC-15`, `ADR-030`).
//!
//! Wires:
//! - Real `ExExNotification::{ChainCommitted, ChainReorged, ChainReverted}` translation
//!   (headers, EIP-2718 txs, receipt logs, and `BundleState` transitions -> `BundleDiffView`).
//! - Live Ethereum L1 P2P mempool listener (`ctx.pool().new_transactions_listener()`) ->
//!   `ChainFeedEvent::PendingMempoolTx`.
//! - Startup checkpoint resume via `ctx.notifications.set_with_head(ExExHead)`.
//! - Lock-free in-process `watch`/`scc` `SnapshotPublisher` sharing + bidirectional
//!   `SentinelWatchlistSync` <-> `WatchlistAck` / `ProtocolRiskSignal` bus.
//! - Strict post-`fsync` `ExExEvent::FinishedHeight` barrier emission (never advancing on
//!   `ChainReverted`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_consensus::{BlockHeader, Transaction, TxReceipt};
use alloy_eips::BlockNumHash;
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{B256, Bytes, KECCAK256_EMPTY, U256};
use clap::Args;
use futures_util::TryStreamExt;
use hpm_domain::{BlockRef, Chain};
use hpm_exex_core::{
    AccountDiff, AccountTransitionKind, BundleDiffView, CanonicalBlockFrame, ChainFeedEvent,
    CommittedReceiptLog, DeployedCodeDiff, DualLaneItem, ExExCheckpoint, GuardianCustodyTier,
    OverlayPin, RawCommittedTx, SentinelWatchlistSync, StateOverlayStack, StorageSlotDiff,
    TxExecutionStatus,
};
use hpm_exex_indexer::{
    DEFAULT_EXEX_UNDO_DEPTH, DEFAULT_WATCHLIST_CHANNEL_CAPACITY, ExExIndexerConfig,
    ExExIndexerEngine, SnapshotPublisher,
};
use hpm_exex_sentinel::{
    ActionLadderConfig, AdminMutationFlags, AntiGriefingConfig, AntiGriefingFlags,
    ChainEventOutcome, ExitRecipientTarget, GuardianDispatchTransport, OnnxAssistConfig,
    OnnxAssistMode, OnnxClientConfig, OnnxInferenceBackend, OnnxSidecarClient, ProtectEconomics,
    ProtectPolicySpec, ProtectScope, ProtectTriggers, ProxyOrAdminMutationRule, SentinelEngine,
    SentinelStateStore, WatchlistRegistry, parse_protect_policies_hcl,
};
use hpm_pool_state::{PoolBitmaps, PoolGraphCsr, PoolSnapshot, PoolSnapshotHeader};
use reth_ethereum_primitives::EthPrimitives;
use reth_execution_types::Chain as RethChain;
use reth_exex::{ExExContext, ExExEvent, ExExNotification, ExExNotificationsStream};
use reth_exex_types::ExExHead;
use reth_node_api::{FullNodeComponents, NodeTypes};
use reth_provider::HeaderProvider;
use reth_transaction_pool::{PoolTransaction, TransactionPool, ValidPoolTransaction};
use revm::database::states::{AccountStatus, BundleState};
use revm::state::AccountInfo;
use smallvec::SmallVec;
use tokio::sync::{Mutex, mpsc, watch};
use tracing::{debug, info, warn};

use crate::mdbx_bridge::{pin_canonical_mdbx_reader, pin_canonical_mdbx_reader_or_latest};

/// Canonical Reth `ExEx` registration identifier for `ExEx` #2 (Discovery & Indexer).
pub const INDEXER_EXEX_ID: &str = "hpm-indexer";

/// Canonical Reth `ExEx` registration identifier for `ExEx` #1 (Live Protection Sentinel).
pub const SENTINEL_EXEX_ID: &str = "hpm-sentinel";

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

impl Default for MainnetHostArgs {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./hpm-reth-mainnet-data"),
            policy_file: None,
            onnx_socket: None,
            max_undo_depth: DEFAULT_EXEX_UNDO_DEPTH,
            disable_ch3_replay: false,
        }
    }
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
    /// Rolling reversible undo WAL window in blocks.
    pub max_undo_depth: u64,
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
            max_undo_depth: args.max_undo_depth,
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
            max_undo_depth: DEFAULT_EXEX_UNDO_DEPTH,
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

/// In-process lock-free coordination bus pairing `"hpm-indexer"` and `"hpm-sentinel"` inside the
/// same Reth process (`SPEC-14 §2.4`, `SPEC-15 §5.3`, `ADR-030`).
///
/// Shares [`SnapshotPublisher`] (`scc::HashMap` + `tokio::sync::watch` + dual-lane
/// `IndexerSubscriberReceiver`) zero-copy across both `ExEx` tasks and carries reverse
/// [`SentinelWatchlistSync`] control updates back into `"hpm-indexer"`.
#[derive(Clone, Debug)]
pub struct SharedMainnetExExBus {
    publisher_tx: Arc<watch::Sender<Option<Arc<SnapshotPublisher>>>>,
    watchlist_tx: mpsc::Sender<SentinelWatchlistSync>,
    watchlist_rx: Arc<Mutex<Option<mpsc::Receiver<SentinelWatchlistSync>>>>,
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
        let (publisher_tx, _publisher_rx) = watch::channel(None);
        let (watchlist_tx, watchlist_rx) = mpsc::channel(DEFAULT_WATCHLIST_CHANNEL_CAPACITY);
        Self {
            publisher_tx: Arc::new(publisher_tx),
            watchlist_tx,
            watchlist_rx: Arc::new(Mutex::new(Some(watchlist_rx))),
        }
    }

    /// Publishes `"hpm-indexer"`'s live [`SnapshotPublisher`] handle to co-hosted consumers.
    pub fn publish_indexer(&self, publisher: Arc<SnapshotPublisher>) {
        let _ = self.publisher_tx.send(Some(publisher));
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
    let mut account_diffs = Vec::with_capacity(bundle.state.len());
    let mut storage_diffs = Vec::new();

    for (&address, bundle_acct) in &bundle.state {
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
    }

    let mut deployed_codes = Vec::with_capacity(bundle.contracts.len());
    for (&codehash, bytecode) in &bundle.contracts {
        deployed_codes.push(DeployedCodeDiff {
            codehash,
            bytecode: bytecode.original_bytes(),
        });
    }

    account_diffs.sort_by_key(|a| a.address);
    storage_diffs.sort_by_key(|s| (s.address, s.slot));
    deployed_codes.sort_by_key(|c| c.codehash);

    BundleDiffView {
        first_block,
        account_diffs,
        storage_diffs,
        deployed_codes,
        receipt_logs: Vec::new(),
    }
}

/// Extracts both Channel-2 [`BundleState`] transitions and Channel-1 committed receipt logs from
/// a Reth Ethereum [`RethChain<EthPrimitives>`].
#[must_use]
pub fn extract_chain_bundle_diff(chain: &RethChain<EthPrimitives>) -> BundleDiffView {
    let outcome = chain.execution_outcome();
    let mut diff = extract_bundle_state_diffs(outcome.first_block, &outcome.bundle);

    for (block, receipts) in chain.blocks_and_receipts() {
        let block_number = block.number();
        let mut block_log_index: u32 = 0;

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
                let mut topics: SmallVec<[B256; 4]> = SmallVec::new();
                for &topic in log.topics() {
                    topics.push(topic);
                }
                diff.receipt_logs.push(CommittedReceiptLog {
                    block_number,
                    tx_index,
                    tx_hash,
                    log_index: block_log_index,
                    address: log.address,
                    topics,
                    data: Bytes::clone(&log.data.data),
                });
                block_log_index = block_log_index.saturating_add(1);
            }
        }
    }

    diff
}

/// Extracts ordered [`CanonicalBlockFrame`]s from a Reth Ethereum [`RethChain<EthPrimitives>`].
#[must_use]
pub fn extract_block_frames(chain: &RethChain<EthPrimitives>) -> Vec<CanonicalBlockFrame> {
    let mut frames = Vec::with_capacity(chain.len());

    for (block, receipts) in chain.blocks_and_receipts() {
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

            let raw_eip2718 = Bytes::from(tx.encoded_2718());
            let status_code = if receipt.status() {
                TxExecutionStatus::Succeeded
            } else {
                TxExecutionStatus::Reverted
            };

            transactions.push(RawCommittedTx {
                tx_index: u32::try_from(tx_idx).unwrap_or(u32::MAX),
                tx_hash: *tx.tx_hash(),
                sender,
                to: tx.to(),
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

/// Resolves the target canonical `(block_number, block_hash)` whose Reth MDBX state snapshot
/// should be pinned for `notification`.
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

fn resolve_head_block_ref<P>(provider: &P, head: BlockNumHash) -> (BlockRef, u128, B256)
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
        return (block_ref, base_fee, prevrandao);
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

/// Runs the Ethereum Mainnet `ExEx` #2 (`"hpm-indexer"`) task inside Reth's `ExExManager`.
///
/// Guarantees:
/// - Opens or resumes `ExExIndexerEngine` from durable `redb` checkpoint (`Durability::Immediate`).
/// - Calls `ctx.notifications.set_with_head(ExExHead)` so Reth replays missed reverts/commits.
/// - Publishes `Arc<SnapshotPublisher>` onto `bus` for lock-free in-process sharing with
///   `"hpm-sentinel"`.
/// - Pins a fresh zero-`dyn` `MdbxSnapshotHandle` per canonical notification.
/// - Emits `ExExEvent::FinishedHeight` strictly post-`fsync` and NEVER on `ChainReverted`.
///
/// # Errors
///
/// Returns an error on storage, WAL, or continuity failure.
pub async fn run_indexer_exex<Node>(
    mut ctx: ExExContext<Node>,
    config: MainnetExExConfig,
    bus: SharedMainnetExExBus,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = EthPrimitives>>,
{
    std::fs::create_dir_all(&config.data_dir)?;
    let (head_ref, _, _) = resolve_head_block_ref(ctx.provider(), ctx.head);
    let initial_pools = empty_pool_snapshot(head_ref)?;
    let initial_reader = pin_canonical_mdbx_reader(
        ctx.provider(),
        Chain::EthereumMainnet,
        ctx.head.number,
        ctx.head.hash,
    )
    .ok();

    let mut idx_cfg = ExExIndexerConfig::new(Chain::EthereumMainnet, &config.data_dir);
    idx_cfg.max_undo_depth = config.max_undo_depth;
    idx_cfg.enable_channel3_replay = config.enable_channel3_replay;

    let mut engine = ExExIndexerEngine::open(idx_cfg, initial_pools, initial_reader)?;
    let startup_head = checkpoint_to_exex_head(engine.checkpoint());
    ctx.notifications.set_with_head(startup_head);
    bus.publish_indexer(Arc::clone(engine.publisher()));

    info!(
        target: "hpm::reth_mainnet::indexer",
        block_number = startup_head.block.number,
        block_hash = %startup_head.block.hash,
        "hpm-indexer ExEx started and aligned to ExExCheckpoint"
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
                } else {
                    watchlist_rx = None;
                }
            }
            maybe_notif = ctx.notifications.try_next() => {
                let Some(notification) = maybe_notif? else {
                    break;
                };
                let is_reverted = matches!(notification, ExExNotification::ChainReverted { .. });
                let (pin_num, pin_hash) = notification_state_pin(&notification);
                match pin_canonical_mdbx_reader(ctx.provider(), Chain::EthereumMainnet, pin_num, pin_hash) {
                    Ok(reader) => engine.set_state_reader(Some(reader)),
                    Err(err) => {
                        warn!(
                            target: "hpm::reth_mainnet::indexer",
                            block_number = pin_num,
                            block_hash = %pin_hash,
                            error = %err,
                            "unable to pin MDBX state reader for notification; proceeding with diff-only view"
                        );
                        engine.set_state_reader(None);
                    }
                }

                let feed_event = translate_notification(&notification, ctx.provider());
                let outcome = engine.process_event(feed_event)?;

                // Strict post-fsync FinishedHeight barrier: NEVER advance on ChainReverted!
                if !is_reverted && let Some(finished_height) = outcome.finished_height_to_emit {
                    let finished = BlockNumHash::new(
                        finished_height,
                        outcome.checkpoint.block_hash.to_b256(),
                    );
                    ctx.events.send(ExExEvent::FinishedHeight(finished))?;
                }
            }
        }
    }

    Ok(())
}

fn init_mainnet_sentinel<Node>(
    ctx: &mut ExExContext<Node>,
    config: MainnetExExConfig,
) -> eyre::Result<(SentinelEngine, ExExHead)>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = EthPrimitives>>,
{
    std::fs::create_dir_all(&config.data_dir)?;
    let state_store = SentinelStateStore::open(config.sentinel_db_path())?;
    let persisted_ckpt = state_store.load_checkpoint(Chain::EthereumMainnet.chain_id().0)?;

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

    let initial_reader = pin_canonical_mdbx_reader_or_latest(
        ctx.provider(),
        Chain::EthereumMainnet,
        initial_pin.canonical_block_number,
        initial_pin.canonical_block_hash,
    )?;
    let overlay = StateOverlayStack::new(initial_pin, initial_reader);

    let onnx_backend = match &config.onnx_socket {
        Some(socket_path) => {
            OnnxInferenceBackend::UdsSidecar(Box::new(OnnxSidecarClient::new(OnnxClientConfig {
                socket_path: socket_path.clone(),
                ..OnnxClientConfig::default()
            })))
        }
        None => OnnxInferenceBackend::Disabled,
    };

    let watchlist = WatchlistRegistry::new(Chain::EthereumMainnet);
    let engine = SentinelEngine::new(
        overlay,
        state_store,
        config.protect_policy,
        watchlist,
        onnx_backend,
        GuardianDispatchTransport::Tier0UnsignedOnly,
    )?;
    Ok((engine, startup_head))
}

async fn process_sentinel_notification<Node>(
    ctx: &ExExContext<Node>,
    engine: &mut SentinelEngine,
    notification: &ExExNotification<EthPrimitives>,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = EthPrimitives>>,
{
    let (pin_num, pin_hash) = notification_state_pin(notification);
    let next_reader = pin_canonical_mdbx_reader_or_latest(
        ctx.provider(),
        Chain::EthereumMainnet,
        pin_num,
        pin_hash,
    )?;
    let feed_event = translate_notification(notification, ctx.provider());
    let outcome = engine
        .on_chain_event(feed_event, Some(next_reader), None, current_unix_secs())
        .await?;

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
/// - Opens `SentinelStateStore` (`Durability::Immediate`) and resumes from persisted
///   `ExExCheckpoint` via `ctx.notifications.set_with_head(ExExHead)`.
/// - Subscribes in-process to `"hpm-indexer"`'s `SnapshotPublisher` (`watch` + `scc::HashMap` +
///   dual-lane `IndexerSubscriberReceiver`) and transmits initial `SentinelWatchlistSync`.
/// - Subscribes to live Ethereum L1 P2P mempool transactions via
///   `ctx.pool().new_transactions_listener()` -> `ChainFeedEvent::PendingMempoolTx`.
/// - Emits `ExExEvent::FinishedHeight` strictly after `SentinelStateStore::save_checkpoint`
///   (`FinishedHeightToken`) and NEVER on `ChainReverted`.
///
/// # Errors
///
/// Returns an error on storage, WAL, or continuity failure.
pub async fn run_sentinel_exex<Node>(
    mut ctx: ExExContext<Node>,
    config: MainnetExExConfig,
    bus: SharedMainnetExExBus,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = EthPrimitives>>,
    <<Node::Pool as TransactionPool>::Transaction as PoolTransaction>::Consensus: Encodable2718,
{
    let (mut engine, startup_head) = init_mainnet_sentinel(&mut ctx, config)?;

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

    info!(
        target: "hpm::reth_mainnet::sentinel",
        block_number = startup_head.block.number,
        block_hash = %startup_head.block.hash,
        "hpm-sentinel ExEx started with live L1 mempool listener"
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
                    let event = match item {
                        DualLaneItem::Priority(ev) | DualLaneItem::Bulk(ev) => ev,
                    };
                    let _ = engine.on_indexer_event(event.as_ref().clone());
                } else {
                    indexer_event_rx = None;
                }
            }
            maybe_notif = ctx.notifications.try_next() => {
                let Some(notification) = maybe_notif? else {
                    break;
                };
                process_sentinel_notification(&ctx, &mut engine, &notification).await?;
            }
            maybe_tx = pending_tx_rx.recv() => {
                if let Some(new_tx) = maybe_tx {
                    let pending_event = translate_pool_transaction(
                        new_tx.transaction.as_ref(),
                        current_unix_ms(),
                    );
                    let _ = engine
                        .on_chain_event(pending_event, None, None, current_unix_secs())
                        .await?;
                }
            }
        }
    }

    Ok(())
}
