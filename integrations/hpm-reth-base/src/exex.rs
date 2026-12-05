//! Base Denim (`200 ms` canonical blocks) dual Reth `ExEx` host wiring `"hpm-indexer"`
//! (`SPEC-15`) and `"hpm-sentinel"` (`SPEC-14`) onto `base-node-runner` (`ADR-030`).
//!
//! Architectural guarantees:
//! - **Post-Denim 200 ms canonical blocks only:** Tracks sub-second millisecond timestamps via
//!   `BaseTime` (`0x4200000000000000000000000000000000000030` / [`BaseTimeUpdateTx`]), keeps
//!   Layer-1 `PreconfOverlay` strictly pass-through, and links **ZERO** retired Base Flashblocks
//!   crates or WebSocket clients.
//! - **Per-block `redb` ACID WAL + cadenced `.rkyv` publication:** Every 200 ms canonical block
//!   commits atomically to `redb` (`Durability::Immediate`) and publishes immediately in-process
//!   via `tokio::sync::watch` and `scc::HashMap`, while crash-atomic `.rkyv` disk checkpoints
//!   default to every **5 canonical blocks (`1 s`)** via [`SnapshotDiskPolicy`] (with forced disk
//!   writes on genesis, structural AMM admissions, and reorgs/reverts).
//! - **Strict `ExExHead` startup recovery & `FinishedHeight` safety barrier:** Both `ExEx`
//!   extensions align Reth's notification stream on startup via
//!   `ctx.set_notifications_with_head(ExExHead)` from their persisted `redb` [`ExExCheckpoint`],
//!   emit [`ExExEvent::FinishedHeight`] strictly AFTER durable `fsync`, and **NEVER** advance
//!   `FinishedHeight` on [`ExExNotification::ChainReverted`].
//! - **Zero custody (`INV-CLI-06`):** Strictly read-only execution extensions with zero `hpm-exec`
//!   or private-key dependencies.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_consensus::transaction::TxHashRef;
use alloy_consensus::{BlockHeader, Header, Transaction, TxReceipt};
use alloy_eips::BlockNumHash;
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256};
use base_common_consensus::{BaseBlock, BasePrimitives, BaseReceipt, BaseTimeUpdateTx, Predeploys};
use base_node_runner::{BaseNodeExtension, BaseNodeRunner, FromExtensionConfig, NodeHooks};
use futures::TryStreamExt;
use hpm_domain::{BlockRef, Chain};
use hpm_exex_core::{
    AccountDiff, AccountTransitionKind, BundleDiffView, CanonicalBlockFrame, CanonicalStateReader,
    ChainFeedEvent, CommittedReceiptLog, DEFAULT_INDEXER_SOCKET_PATH,
    DEFAULT_STATE_CHANNEL_CAPACITY, DeployedCodeDiff, DualLaneItem, ExExCheckpoint, ExExCoreError,
    GuardianCustodyTier, IndexerIpcEvent, OverlayPin, PeerUidAllowlist, RawCommittedTx,
    SentinelWatchlistSync, StateOverlayStack, StorageSlotDiff, TxExecutionStatus, WatchlistAck,
};
use hpm_exex_indexer::{
    DEFAULT_WATCHLIST_CHANNEL_CAPACITY, ExExIndexerConfig, ExExIndexerEngine, ExExIndexerError,
    IndexerStepOutcome, IndexerSubscriberReceiver, IndexerUdsServer, PublishedSnapshot,
    SnapshotPublisher,
};
use hpm_exex_sentinel::{
    ActionLadderConfig, AdminMutationFlags, AntiGriefingConfig, ChainEventOutcome,
    ExitRecipientTarget, GuardianDispatchTransport, IndexerEventOutcome, OnnxAssistConfig,
    OnnxClientConfig, OnnxInferenceBackend, OnnxSidecarClient, PoolReserveDrainRule,
    ProtectEconomics, ProtectPolicySpec, ProtectScope, ProtectTriggers, ProxyOrAdminMutationRule,
    SentinelEngine, SentinelError, SentinelStateStore, WatchlistRegistry,
};
use hpm_pool_state::{PoolBitmaps, PoolGraphCsr, PoolSnapshot, PoolSnapshotHeader};
use parking_lot::Mutex;
use reth_execution_types::{Chain as RethChain, ExecutionOutcome};
use reth_exex::{ExExContext, ExExHead, ExExNotification};
use reth_node_api::{FullNodeComponents, NodeTypes};
use reth_primitives_traits::RecoveredBlock;
use reth_storage_api::{BlockReader, HeaderProvider, StateProviderFactory};
use revm::database::states::AccountStatus;
use smallvec::SmallVec;
use tokio::sync::{Notify, mpsc, watch};

use crate::mdbx_bridge::{BaseMdbxStateBridge, MdbxBridgeError};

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

/// Default cadenced crash-atomic `.rkyv` snapshot persistence interval on Base Denim
/// (`5` canonical blocks = `1 s`, while the `redb` ACID undo WAL commits every block;
/// `SPEC-15 §6.1`).
pub const BASE_DENIM_RKYV_CADENCE_BLOCKS: u64 = 5;

/// Canonical Base Denim `BaseTime` predeploy address (`0x4200000000000000000000000000000000000030`).
pub const BASE_TIME_PREDEPLOY: Address = Predeploys::BASE_TIME;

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
    /// Reth `ExExManager` closed the `FinishedHeight` event channel unexpectedly.
    #[error("ExEx FinishedHeight channel closed at block {block_number} ({block_hash})")]
    FinishedHeightChannelClosed {
        /// Canonical height that could not be reported.
        block_number: u64,
        /// Canonical block hash that could not be reported.
        block_hash: B256,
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
    /// Active declarative protection policy governing `"hpm-sentinel"`.
    pub policy: ProtectPolicySpec,
    /// Optional initial contract/proxy/pool addresses registered in `"hpm-sentinel"`'s watchlist
    /// and synchronized to `"hpm-indexer"` on startup.
    pub initial_watchlist_addresses: Vec<Address>,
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
    /// - `OnnxInferenceBackend::Disabled` unless explicitly enabled,
    /// - zero retired Base Flashblocks state.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            rkyv_checkpoint_cadence_blocks: BASE_DENIM_RKYV_CADENCE_BLOCKS,
            enable_uds_server: false,
            indexer_socket_path: PathBuf::from(DEFAULT_INDEXER_SOCKET_PATH),
            onnx_socket_path: None,
            policy: default_base_denim_protect_policy(),
            initial_watchlist_addresses: Vec::new(),
            enable_channel3_replay: true,
            mdbx_channel_capacity: DEFAULT_STATE_CHANNEL_CAPACITY,
        }
    }

    /// Builds the [`ExExIndexerConfig`] pinned to [`Chain::Base`] with cadenced `.rkyv`
    /// publication (`rkyv_checkpoint_cadence_blocks`).
    pub fn indexer_config(&self) -> ExExIndexerConfig {
        let mut cfg = ExExIndexerConfig::new(BASE_CHAIN, &self.data_dir);
        cfg.publisher.rkyv_checkpoint_cadence_blocks = self.rkyv_checkpoint_cadence_blocks.max(1);
        cfg.enable_channel3_replay = self.enable_channel3_replay;
        cfg
    }

    /// Returns the durable `redb` state store path for `"hpm-sentinel"`.
    pub fn sentinel_wal_path(&self) -> PathBuf {
        self.data_dir
            .join(format!("sentinel-state-{}.redb", BASE_CHAIN.chain_id().0))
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

/// Builds an invariant-valid empty `PoolSnapshot` v8 anchored at `anchor` for cold-start bootstrap.
pub fn build_empty_base_snapshot(anchor: BlockRef) -> PoolSnapshot {
    let empty_csr = PoolGraphCsr {
        num_tokens: 0,
        num_pools: 0,
        token_offsets: vec![0],
        token_pool_indices: Vec::new(),
        pool_offsets: vec![0],
        pool_token_indices: Vec::new(),
        pool_locator: Vec::new(),
    };
    PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(anchor),
        Vec::new(),
        empty_csr,
        PoolBitmaps::default(),
    )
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
}

impl Default for SharedBaseExExBus {
    fn default() -> Self {
        let (watchlist_tx, watchlist_rx) = mpsc::channel(DEFAULT_WATCHLIST_CHANNEL_CAPACITY);
        Self {
            publisher: OnceLock::new(),
            publisher_ready: Notify::new(),
            watchlist_tx,
            watchlist_rx: Mutex::new(Some(watchlist_rx)),
        }
    }
}

impl SharedBaseExExBus {
    /// Creates a new shared in-process bus for co-hosted Base `ExEx`es.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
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

/// Extracts Base Denim's millisecond block timestamp from `block`.
///
/// Resolution order:
/// 1. Strict deposit validation via [`BaseTimeUpdateTx::extract_timestamp_ms`] on `tx[1]` targeting
///    `BaseTime` (`0x4200000000000000000000000000000000000030`).
/// 2. Consensus-validated calldata decode via [`BaseTimeUpdateTx::decode_timestamp_ms`] on `tx[1]`.
/// 3. Post-Denim fallback (`header.timestamp >= BASE_DENIM_TIMESTAMP`) returning exact second
///    boundary `header.timestamp * 1_000`. Pre-Denim blocks without a `BaseTime` update return
///    `None`.
pub fn extract_base_timestamp_ms(block: &RecoveredBlock<BaseBlock>) -> Option<u64> {
    let header = block.header();
    let txs = &block.body().transactions;
    if let Ok(ts_ms) =
        BaseTimeUpdateTx::extract_timestamp_ms(txs, header.number(), header.timestamp())
    {
        return Some(ts_ms);
    }
    if let Some(ts_ms) = BaseTimeUpdateTx::decode_timestamp_ms(txs, header.timestamp()) {
        return Some(ts_ms);
    }
    if header.timestamp() >= BASE_DENIM_TIMESTAMP {
        return Some(header.timestamp().saturating_mul(1_000));
    }
    None
}

/// Converts a Reth [`Header`] and canonical block hash into an HPM domain [`BlockRef`] on
/// [`Chain::Base`].
pub fn header_to_block_ref(header: &Header, hash: B256) -> BlockRef {
    BlockRef {
        chain: BASE_CHAIN,
        number: header.number(),
        hash,
        parent_hash: header.parent_hash(),
        state_root: header.state_root(),
        timestamp: header.timestamp(),
    }
}

/// Converts a Reth [`RecoveredBlock<BaseBlock>`] header into an HPM [`BlockRef`].
pub fn recovered_block_to_ref(block: &RecoveredBlock<BaseBlock>) -> BlockRef {
    header_to_block_ref(block.header(), block.hash())
}

/// Converts Reth's [`ExecutionOutcome<BaseReceipt>`] (`BundleState` + committed receipts) paired
/// with its ascending block list into HPM's Reth-free [`BundleDiffView`] (`Channel 1` +
/// `Channel 2`).
///
/// Output vectors are deterministically ordered (`account_diffs` by `Address`, `storage_diffs` by
/// `(Address, U256)`, `deployed_codes` by `B256` codehash, `receipt_logs` in canonical execution
/// order).
pub fn execution_outcome_to_bundle_diff(
    outcome: &ExecutionOutcome<BaseReceipt>,
    blocks: &[&RecoveredBlock<BaseBlock>],
) -> BundleDiffView {
    let bundle = outcome.state();

    // Deterministically sort accounts by Address.
    let mut sorted_accounts: Vec<(Address, &revm::database::BundleAccount)> = bundle
        .state
        .iter()
        .map(|(&addr, acct)| (addr, acct))
        .collect();
    sorted_accounts.sort_unstable_by_key(|(addr, _)| *addr);

    let mut account_diffs = Vec::with_capacity(sorted_accounts.len());
    let mut storage_diffs = Vec::new();
    let mut codes_by_hash: BTreeMap<B256, Bytes> = BTreeMap::new();

    for (&codehash, bytecode) in &bundle.contracts {
        if codehash != KECCAK256_EMPTY && !codehash.is_zero() {
            let raw = bytecode.original_bytes();
            if !raw.is_empty() {
                codes_by_hash.insert(codehash, raw);
            }
        }
    }

    for (address, acct) in sorted_accounts {
        let has_storage_change = acct.status.was_destroyed()
            || acct
                .storage
                .values()
                .any(revm::database::states::StorageSlot::is_changed);
        if acct.status.is_not_modified() && !has_storage_change {
            continue;
        }

        let status = map_account_status(acct);
        let (prev_nonce, prev_balance, prev_codehash) = acct
            .original_info
            .as_ref()
            .map_or((0, U256::ZERO, KECCAK256_EMPTY), |info| {
                (info.nonce, info.balance, normalize_codehash(info.code_hash))
            });
        let (next_nonce, next_balance, next_codehash) =
            acct.info
                .as_ref()
                .map_or((0, U256::ZERO, KECCAK256_EMPTY), |info| {
                    let ch = normalize_codehash(info.code_hash);
                    // TMPO19-29 safety net: capture inline bytecode if absent from `bundle.contracts`.
                    if ch != KECCAK256_EMPTY
                        && let Some(inline_code) = info.code.as_ref()
                    {
                        let raw = inline_code.original_bytes();
                        if !raw.is_empty() {
                            codes_by_hash.entry(ch).or_insert(raw);
                        }
                    }
                    (info.nonce, info.balance, ch)
                });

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

        append_sorted_storage_diffs(address, acct, &mut storage_diffs);
    }

    let deployed_codes: Vec<DeployedCodeDiff> = codes_by_hash
        .into_iter()
        .map(|(codehash, bytecode)| DeployedCodeDiff { codehash, bytecode })
        .collect();
    let receipt_logs = collect_receipt_logs(outcome, blocks);

    BundleDiffView {
        first_block: outcome.first_block,
        account_diffs,
        storage_diffs,
        deployed_codes,
        receipt_logs,
    }
}

fn append_sorted_storage_diffs(
    address: Address,
    acct: &revm::database::BundleAccount,
    storage_diffs: &mut Vec<StorageSlotDiff>,
) {
    if acct.storage.is_empty() {
        return;
    }
    let mut sorted_slots: Vec<(U256, U256, U256)> = acct
        .storage
        .iter()
        .filter(|(_, slot_val)| acct.status.was_destroyed() || slot_val.is_changed())
        .map(|(&slot, slot_val)| {
            (
                slot,
                slot_val.previous_or_original_value,
                slot_val.present_value,
            )
        })
        .collect();
    sorted_slots.sort_unstable_by_key(|(slot, _, _)| *slot);

    for (slot, prev_value, next_value) in sorted_slots {
        storage_diffs.push(StorageSlotDiff {
            address,
            slot,
            prev_value,
            next_value,
        });
    }
}

fn collect_receipt_logs(
    outcome: &ExecutionOutcome<BaseReceipt>,
    blocks: &[&RecoveredBlock<BaseBlock>],
) -> Vec<CommittedReceiptLog> {
    let mut receipt_logs = Vec::new();
    for (&block, block_receipts) in blocks.iter().zip(outcome.receipts().iter()) {
        let block_number = block.number();
        let mut log_index: u32 = 0;
        for (tx_idx, (tx_recovered, receipt)) in block
            .transactions_recovered()
            .zip(block_receipts.iter())
            .enumerate()
        {
            let tx_index = u32::try_from(tx_idx).unwrap_or(u32::MAX);
            let tx_hash = *tx_recovered.tx_hash();
            for log in receipt.logs() {
                receipt_logs.push(CommittedReceiptLog {
                    block_number,
                    tx_index,
                    tx_hash,
                    log_index,
                    address: log.address,
                    topics: SmallVec::from_slice(log.topics()),
                    data: Bytes::clone(&log.data.data),
                });
                log_index = log_index.saturating_add(1);
            }
        }
    }
    receipt_logs
}

/// Converts a Reth [`RethChain<BasePrimitives>`] into its consolidated [`BundleDiffView`].
pub fn chain_to_bundle_diff(chain: &RethChain<BasePrimitives>) -> BundleDiffView {
    let blocks: Vec<&RecoveredBlock<BaseBlock>> = chain.blocks_iter().map(Arc::as_ref).collect();
    execution_outcome_to_bundle_diff(chain.execution_outcome(), &blocks)
}

/// Converts every block in a Reth [`RethChain<BasePrimitives>`] into ascending
/// [`CanonicalBlockFrame`]s preserving Base Denim `BaseTime` millisecond timestamps and raw
/// EIP-2718 / OP-deposit (`0x7e`) transaction encodings.
pub fn chain_to_block_frames(chain: &RethChain<BasePrimitives>) -> Vec<CanonicalBlockFrame> {
    let receipts_by_block = chain.execution_outcome().receipts();
    let mut frames = Vec::with_capacity(chain.blocks().len());

    for (block_idx, block) in chain.blocks_iter().enumerate() {
        let header = block.header();
        let block_receipts = receipts_by_block
            .get(block_idx)
            .map_or(&[][..], Vec::as_slice);
        let mut prev_cumulative_gas: u64 = 0;
        let mut transactions = Vec::with_capacity(block.body().transactions.len());

        for (tx_idx, tx_recovered) in block.transactions_recovered().enumerate() {
            let receipt_opt = block_receipts.get(tx_idx);
            let (status_code, gas_used) = if let Some(receipt) = receipt_opt {
                let cum = receipt.cumulative_gas_used();
                let used = cum.saturating_sub(prev_cumulative_gas);
                prev_cumulative_gas = cum;
                let status = if receipt.status() {
                    TxExecutionStatus::Succeeded
                } else {
                    TxExecutionStatus::Reverted
                };
                (status, used)
            } else {
                (TxExecutionStatus::Succeeded, 0)
            };

            transactions.push(RawCommittedTx {
                tx_index: u32::try_from(tx_idx).unwrap_or(u32::MAX),
                tx_hash: *tx_recovered.tx_hash(),
                sender: tx_recovered.signer(),
                to: tx_recovered.to(),
                raw_eip2718: Bytes::from(tx_recovered.inner().encoded_2718()),
                status_code,
                gas_used,
            });
        }

        frames.push(CanonicalBlockFrame {
            header: recovered_block_to_ref(block),
            base_fee_per_gas: u128::from(header.base_fee_per_gas().unwrap_or(0)),
            excess_blob_gas: header.excess_blob_gas(),
            prevrandao: header.mix_hash().unwrap_or(B256::ZERO),
            timestamp_ms: extract_base_timestamp_ms(block),
            transactions,
        });
    }

    frames
}

/// Translates a Reth [`ExExNotification<BasePrimitives>`] into HPM's Reth-free
/// [`ChainFeedEvent`] without querying a header provider (using fallback parent coordinates on
/// `ChainReverted`).
///
/// # Errors
///
/// Returns [`BaseExExError::EmptyChainNotification`] if any contained [`RethChain`] has zero
/// blocks.
pub fn translate_notification(
    notification: &ExExNotification<BasePrimitives>,
) -> Result<ChainFeedEvent, BaseExExError> {
    translate_notification_inner(notification, None)
}

/// Translates a Reth [`ExExNotification<BasePrimitives>`] into HPM's Reth-free
/// [`ChainFeedEvent`], hydrating the `reverted_to` ancestor header from `provider` on
/// `ChainReverted`.
///
/// # Errors
///
/// Returns [`BaseExExError::EmptyChainNotification`] if any contained [`RethChain`] has zero
/// blocks, or [`BaseExExError::Provider`] if reading the ancestor header fails.
pub fn translate_notification_with_provider<P>(
    notification: &ExExNotification<BasePrimitives>,
    provider: &P,
) -> Result<ChainFeedEvent, BaseExExError>
where
    P: HeaderProvider<Header = Header>,
{
    let ancestor_override = match notification {
        ExExNotification::ChainReverted { old } => {
            if old.is_empty() {
                return Err(BaseExExError::EmptyChainNotification);
            }
            let parent_hash = old.first().parent_hash();
            provider
                .header(parent_hash)
                .map_err(|err| BaseExExError::Provider(format!("header({parent_hash}): {err}")))?
                .map(|hdr| header_to_block_ref(&hdr, parent_hash))
        }
        ExExNotification::ChainCommitted { .. } | ExExNotification::ChainReorged { .. } => None,
    };
    translate_notification_inner(notification, ancestor_override)
}

fn translate_notification_inner(
    notification: &ExExNotification<BasePrimitives>,
    reverted_to_override: Option<BlockRef>,
) -> Result<ChainFeedEvent, BaseExExError> {
    match notification {
        ExExNotification::ChainCommitted { new } => {
            if new.is_empty() {
                return Err(BaseExExError::EmptyChainNotification);
            }
            let blocks = chain_to_block_frames(new);
            let diff = Arc::new(chain_to_bundle_diff(new));
            Ok(ChainFeedEvent::CanonicalCommitted {
                chain: BASE_CHAIN,
                blocks,
                diff,
            })
        }
        ExExNotification::ChainReorged { old, new } => {
            if old.is_empty() || new.is_empty() {
                return Err(BaseExExError::EmptyChainNotification);
            }
            let reverted_blocks: Vec<BlockRef> = old
                .blocks_iter()
                .map(|b| recovered_block_to_ref(b))
                .collect();
            let committed_blocks = chain_to_block_frames(new);
            let new_diff = Arc::new(chain_to_bundle_diff(new));
            Ok(ChainFeedEvent::CanonicalReorged {
                chain: BASE_CHAIN,
                reverted_blocks,
                committed_blocks,
                new_diff,
            })
        }
        ExExNotification::ChainReverted { old } => {
            if old.is_empty() {
                return Err(BaseExExError::EmptyChainNotification);
            }
            let reverted_blocks: Vec<BlockRef> = old
                .blocks_iter()
                .map(|b| recovered_block_to_ref(b))
                .collect();
            let first = old.first();
            let reverted_to = reverted_to_override.unwrap_or_else(|| BlockRef {
                chain: BASE_CHAIN,
                number: first.number().saturating_sub(1),
                hash: first.parent_hash(),
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: first.timestamp().saturating_sub(1),
            });
            Ok(ChainFeedEvent::CanonicalReverted {
                chain: BASE_CHAIN,
                reverted_blocks,
                reverted_to,
            })
        }
    }
}

#[inline]
const fn map_account_status(acct: &revm::database::BundleAccount) -> AccountTransitionKind {
    match acct.status {
        AccountStatus::Destroyed => AccountTransitionKind::Destroyed,
        AccountStatus::DestroyedAgain => AccountTransitionKind::DestroyedAgain,
        AccountStatus::DestroyedChanged => AccountTransitionKind::DestroyedChanged,
        AccountStatus::InMemoryChange | AccountStatus::Changed
            if acct.original_info.is_none() && acct.info.is_some() =>
        {
            AccountTransitionKind::Created
        }
        AccountStatus::InMemoryChange
        | AccountStatus::Changed
        | AccountStatus::Loaded
        | AccountStatus::LoadedEmptyEIP161
        | AccountStatus::LoadedNotExisting => AccountTransitionKind::Changed,
    }
}

#[inline]
fn normalize_codehash(hash: B256) -> B256 {
    if hash.is_zero() {
        KECCAK256_EMPTY
    } else {
        hash
    }
}

/// Outcome returned by [`BaseIndexerExExDriver::handle_notification`].
#[derive(Debug)]
pub struct BaseIndexerNotificationOutcome {
    /// Safe canonical height to emit via Reth [`reth_exex::ExExEvent::FinishedHeight`].
    ///
    /// Strictly `Some` ONLY post-`redb` `Durability::Immediate` commit on `ChainCommitted` /
    /// `ChainReorged`, and **ALWAYS `None`** on `ChainReverted`.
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
}

impl BaseIndexerExExDriver {
    /// Opens (or cold-starts) `"hpm-indexer"` anchored at `anchor` and registers its
    /// [`SnapshotPublisher`] onto `bus` for immediate in-process sharing with `"hpm-sentinel"`.
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError::Indexer`] on WAL/bootstrap/invariant failure.
    pub fn open(
        config: &HpmBaseHostConfig,
        anchor: BlockRef,
        initial_reader: Option<CanonicalStateReader>,
        bus: Arc<SharedBaseExExBus>,
    ) -> Result<Self, BaseExExError> {
        let initial_pools = build_empty_base_snapshot(anchor);
        let engine =
            ExExIndexerEngine::open(config.indexer_config(), initial_pools, initial_reader)?;
        bus.register_publisher(Arc::clone(engine.publisher()));
        let watchlist_rx = bus.take_watchlist_receiver();

        Ok(Self {
            engine,
            bus,
            watchlist_rx,
            mdbx_capacity: config.mdbx_channel_capacity.max(1),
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

    /// Processes a single Reth [`ExExNotification<BasePrimitives>`] end-to-end:
    /// 1. Drains pending watchlist syncs,
    /// 2. Pins a fresh local MDBX [`BaseMdbxStateBridge`] reader for the notification's base state,
    /// 3. Executes 3-channel indexing, discovery, hybrid materialization, single-txn `redb` ACID
    ///    WAL commit, cadenced `.rkyv` disk flush (every 5 blocks / 1 s), and immediate in-process
    ///    `watch`/`scc` + dual-lane publication,
    /// 4. Returns [`BaseIndexerNotificationOutcome::finished_height`] strictly post-`fsync` and
    ///    NEVER on `ChainReverted`.
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError`] on translation, continuity, invariant, or WAL errors.
    pub fn handle_notification<P>(
        &mut self,
        notification: &ExExNotification<BasePrimitives>,
        provider: &P,
    ) -> Result<BaseIndexerNotificationOutcome, BaseExExError>
    where
        P: StateProviderFactory + HeaderProvider<Header = Header>,
    {
        let _ = self.drain_watchlist_syncs()?;
        let feed_event = translate_notification_with_provider(notification, provider)?;

        // ExExIndexerEngine layers `BundleDiffView` on top of `state_reader` and runs Channel-3
        // replay against pre-block state; pin the parent hash of the first committed block when
        // available (falling back to the tip hash when running against synthetic providers).
        let reader_opt = pin_indexer_state_reader(notification, provider, self.mdbx_capacity);
        self.engine.set_state_reader(reader_opt);

        let step = self.engine.process_event(feed_event)?;

        // SAFETY BARRIER: FinishedHeight is emitted ONLY after `ExExUndoWal::commit_block_atomic`
        // minted a `FinishedHeightBarrier` post-fsync, and NEVER on `ChainReverted`!
        let finished_height = match (notification, step.finished_height_to_emit) {
            (ExExNotification::ChainReverted { .. }, _) | (_, None) => None,
            (_, Some(height)) => {
                let ckpt = self.engine.checkpoint();
                if ckpt.block_number == height {
                    Some(BlockNumHash::new(
                        ckpt.block_number,
                        ckpt.block_hash.to_b256(),
                    ))
                } else {
                    None
                }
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
    /// `EntityReorged`, `BlockDelta`) drained and evaluated alongside this notification.
    pub indexer_outcomes: Vec<IndexerEventOutcome>,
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
}

impl Drop for BaseSentinelExExDriver {
    fn drop(&mut self) {
        self.publisher.unsubscribe_events(self.subscriber_id);
    }
}

impl BaseSentinelExExDriver {
    /// Opens `"hpm-sentinel"` aligned to its durable `redb` [`ExExCheckpoint`] (or cold-start
    /// `anchor`), connects in-process to `"hpm-indexer"`'s [`SnapshotPublisher`] on `bus`, and
    /// transmits its initial [`SentinelWatchlistSync`].
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError`] if the publisher has not been registered on `bus`, if `redb`
    /// checkpoint recovery fails, or if ONNX sidecar config is invalid.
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
        Self::open_with_publisher(
            config,
            anchor,
            base_fee_wei,
            prevrandao,
            initial_reader,
            bus,
            publisher,
        )
    }

    fn open_with_publisher(
        config: &HpmBaseHostConfig,
        anchor: BlockRef,
        base_fee_wei: u128,
        prevrandao: B256,
        initial_reader: CanonicalStateReader,
        bus: Arc<SharedBaseExExBus>,
        publisher: Arc<SnapshotPublisher>,
    ) -> Result<Self, BaseExExError> {
        if let Some(parent) = config.sentinel_wal_path().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| {
                BaseExExError::Config(format!("create sentinel data_dir failed: {err}"))
            })?;
        }
        let state_store = SentinelStateStore::open(config.sentinel_wal_path())?;
        let persisted_ckpt = state_store.load_checkpoint(BASE_CHAIN.chain_id().0)?;

        let initial_pin = if let Some(ckpt) = persisted_ckpt {
            OverlayPin {
                chain: BASE_CHAIN,
                canonical_block_number: ckpt.block_number,
                canonical_block_hash: ckpt.block_hash.to_b256(),
                canonical_parent_hash: ckpt.parent_hash.to_b256(),
                canonical_state_root: ckpt.state_root.to_b256(),
                preconf_index: None,
                effective_timestamp: anchor.timestamp,
                effective_timestamp_ms: (anchor.timestamp >= BASE_DENIM_TIMESTAMP)
                    .then_some(anchor.timestamp.saturating_mul(1_000)),
                effective_base_fee_wei: base_fee_wei,
                prevrandao,
                reorg_epoch: ckpt.reorg_epoch,
            }
        } else {
            let mut pin = OverlayPin::from_block_ref(anchor, base_fee_wei, prevrandao, 0);
            if anchor.timestamp >= BASE_DENIM_TIMESTAMP {
                pin.effective_timestamp_ms = Some(anchor.timestamp.saturating_mul(1_000));
            }
            pin
        };

        let mut watchlist = WatchlistRegistry::new(BASE_CHAIN);
        for &addr in &config.initial_watchlist_addresses {
            watchlist.watch_protocol_or_proxy(addr);
        }

        let onnx_backend = match &config.onnx_socket_path {
            Some(socket_path) => {
                let onnx_cfg = OnnxClientConfig {
                    socket_path: socket_path.clone(),
                    allowed_peer_uids: Some(PeerUidAllowlist::same_effective_uid()?),
                    ..OnnxClientConfig::default()
                };
                OnnxInferenceBackend::UdsSidecar(Box::new(OnnxSidecarClient::new(onnx_cfg)))
            }
            None => OnnxInferenceBackend::Disabled,
        };

        let overlay = StateOverlayStack::new(initial_pin, initial_reader);
        let engine = SentinelEngine::new(
            overlay,
            state_store,
            config.policy.clone(),
            watchlist,
            onnx_backend,
            GuardianDispatchTransport::Tier0UnsignedOnly,
        )?;

        let snapshot_watch = publisher.subscribe_watch();
        let (subscriber_id, indexer_events) = publisher.subscribe_events();

        // Emit initial watchlist sync in-process to "hpm-indexer".
        let initial_sync = engine.build_watchlist_sync();
        let _ = bus.watchlist_sender().try_send(initial_sync);

        Ok(Self {
            engine,
            bus,
            snapshot_watch,
            indexer_events,
            publisher,
            subscriber_id,
            mdbx_capacity: config.mdbx_channel_capacity.max(1),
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

    /// Awaits the next dual-lane event from `"hpm-indexer"` (`lane_id = 0` priority biased).
    pub async fn recv_indexer_item(
        &mut self,
    ) -> Option<DualLaneItem<Arc<IndexerIpcEvent>, Arc<IndexerIpcEvent>>> {
        self.indexer_events.recv().await
    }

    /// Applies one dual-lane event from `"hpm-indexer"` directly into [`SentinelEngine`].
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError::Sentinel`] if snapshot/delta integrity checks fail.
    pub fn apply_indexer_item(
        &mut self,
        item: DualLaneItem<Arc<IndexerIpcEvent>, Arc<IndexerIpcEvent>>,
    ) -> Result<IndexerEventOutcome, BaseExExError> {
        let event_arc = match item {
            DualLaneItem::Priority(ev) | DualLaneItem::Bulk(ev) => ev,
        };
        Ok(self.engine.on_indexer_event((*event_arc).clone())?)
    }

    /// Non-blockingly drains all currently queued dual-lane events from `"hpm-indexer"`
    /// (`lane_id = 0` `ProtocolRiskSignal` / `EntityReorged` / `WatchlistAck` strictly before
    /// `lane_id = 1` snapshots and deltas).
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError::Sentinel`] if any event fails validation.
    pub fn drain_indexer_events(&mut self) -> Result<Vec<IndexerEventOutcome>, BaseExExError> {
        let mut outcomes = Vec::new();
        while let Some(item) = self.indexer_events.try_recv() {
            outcomes.push(self.apply_indexer_item(item)?);
        }
        Ok(outcomes)
    }

    /// Processes a single Reth [`ExExNotification<BasePrimitives>`] in `"hpm-sentinel"`:
    /// - Keeps Layer-1 `PreconfOverlay` strictly pass-through (Base Denim 200 ms canonical blocks,
    ///   zero retired Base Flashblocks),
    /// - Steps multi-block `ChainCommitted` notifications sequentially so `OverlayPin` continuity
    ///   (`E9003`) is enforced on every block,
    /// - Pins a fresh local MDBX [`BaseMdbxStateBridge`] reader at each committed/reverted tip,
    /// - Drains in-process `"hpm-indexer"` events (`ProtocolRiskSignal`, `SnapshotPublished`,
    ///   `WatchlistAck`, `EntityReorged`, `BlockDelta`),
    /// - Emits `finished_height` strictly post-`redb` `fsync` and **NEVER** on `ChainReverted`.
    ///
    /// # Errors
    ///
    /// Returns [`BaseExExError`] on translation, continuity, or durable checkpoint failure.
    pub async fn handle_notification<P>(
        &mut self,
        notification: &ExExNotification<BasePrimitives>,
        provider: &P,
    ) -> Result<BaseSentinelNotificationOutcome, BaseExExError>
    where
        P: StateProviderFactory + HeaderProvider<Header = Header>,
    {
        let feed_event = translate_notification_with_provider(notification, provider)?;
        let now_unix_secs = current_unix_secs();
        let (finished_height, chain_outcomes) = match feed_event {
            ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks,
                diff,
            } => {
                self.handle_committed_frames(chain, blocks, &diff, provider, now_unix_secs)
                    .await?
            }
            ChainFeedEvent::CanonicalReorged {
                chain,
                reverted_blocks,
                committed_blocks,
                new_diff,
            } => {
                self.handle_reorged_chain(
                    chain,
                    reverted_blocks,
                    committed_blocks,
                    new_diff,
                    provider,
                    now_unix_secs,
                )
                .await?
            }
            ChainFeedEvent::CanonicalReverted {
                chain,
                reverted_blocks,
                reverted_to,
            } => {
                let reader = open_sentinel_state_reader(
                    provider,
                    reverted_to.number,
                    reverted_to.hash,
                    self.mdbx_capacity,
                )?;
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
            other => {
                let outcome = self
                    .engine
                    .on_chain_event(other, None, None, now_unix_secs)
                    .await?;
                (None, vec![outcome])
            }
        };

        let indexer_outcomes = self.drain_indexer_events()?;
        Ok(BaseSentinelNotificationOutcome {
            finished_height,
            chain_outcomes,
            indexer_outcomes,
        })
    }

    async fn handle_committed_frames<P>(
        &mut self,
        chain: Chain,
        blocks: Vec<CanonicalBlockFrame>,
        diff: &Arc<BundleDiffView>,
        provider: &P,
        now_unix_secs: u64,
    ) -> Result<(Option<BlockNumHash>, Vec<ChainEventOutcome>), BaseExExError>
    where
        P: StateProviderFactory,
    {
        let mut chain_outcomes = Vec::with_capacity(blocks.len());
        let mut finished_height: Option<BlockNumHash> = None;
        // Step each canonical block sequentially so StateOverlayStack verifies strict
        // (prev_number + 1, parent_hash == prev_hash) continuity on catch-up batches.
        for frame in blocks {
            let reader = open_sentinel_state_reader(
                provider,
                frame.header.number,
                frame.header.hash,
                self.mdbx_capacity,
            )?;
            let single_event = ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![frame],
                diff: Arc::clone(diff),
            };
            let outcome = self
                .engine
                .on_chain_event(single_event, Some(reader), None, now_unix_secs)
                .await?;
            if let ChainEventOutcome::CanonicalCommitted {
                finished_height: token,
                ..
            } = &outcome
            {
                finished_height = Some(BlockNumHash::new(token.block_number, token.block_hash));
            }
            chain_outcomes.push(outcome);
        }
        Ok((finished_height, chain_outcomes))
    }

    async fn handle_reorged_chain<P>(
        &mut self,
        chain: Chain,
        reverted_blocks: Vec<BlockRef>,
        committed_blocks: Vec<CanonicalBlockFrame>,
        new_diff: Arc<BundleDiffView>,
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
        let reader =
            open_sentinel_state_reader(provider, target_num, target_hash, self.mdbx_capacity)?;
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

fn pin_indexer_state_reader<P>(
    notification: &ExExNotification<BasePrimitives>,
    provider: &P,
    capacity: usize,
) -> Option<CanonicalStateReader>
where
    P: StateProviderFactory,
{
    let (primary_num, primary_hash, fallback) = match notification {
        ExExNotification::ChainCommitted { new } | ExExNotification::ChainReorged { new, .. } => {
            if new.is_empty() {
                return None;
            }
            let first = new.first();
            let tip = new.tip();
            (
                first.number().saturating_sub(1),
                first.parent_hash(),
                Some((tip.number(), tip.hash())),
            )
        }
        ExExNotification::ChainReverted { old } => {
            if old.is_empty() {
                return None;
            }
            let first = old.first();
            (first.number().saturating_sub(1), first.parent_hash(), None)
        }
    };

    if let Ok(bridge) =
        BaseMdbxStateBridge::from_factory(provider, BASE_CHAIN, primary_num, primary_hash, capacity)
    {
        return Some(bridge.into_reader());
    }
    if let Some((fb_num, fb_hash)) = fallback
        && let Ok(bridge) =
            BaseMdbxStateBridge::from_factory(provider, BASE_CHAIN, fb_num, fb_hash, capacity)
    {
        return Some(bridge.into_reader());
    }
    None
}

fn open_sentinel_state_reader<P>(
    provider: &P,
    block_number: u64,
    block_hash: B256,
    capacity: usize,
) -> Result<CanonicalStateReader, BaseExExError>
where
    P: StateProviderFactory,
{
    if let Ok(bridge) =
        BaseMdbxStateBridge::from_factory(provider, BASE_CHAIN, block_number, block_hash, capacity)
    {
        return Ok(bridge.into_reader());
    }
    // Fallback to Reth's latest state provider if historical hash lookup is unavailable on a
    // pruned/ephemeral test provider; still strictly confines Box<dyn StateProvider + Send>.
    let latest = provider.latest().map_err(|err| {
        BaseExExError::Provider(format!("latest() fallback for block {block_hash}: {err}"))
    })?;
    Ok(
        BaseMdbxStateBridge::spawn(BASE_CHAIN, block_number, block_hash, latest, capacity)?
            .into_reader(),
    )
}

fn resolve_anchor_from_provider<P>(provider: &P, head: BlockNumHash) -> (BlockRef, u128, B256)
where
    P: HeaderProvider<Header = Header>,
{
    match provider.header(head.hash) {
        Ok(Some(header)) => (
            header_to_block_ref(&header, head.hash),
            u128::from(header.base_fee_per_gas().unwrap_or(0)),
            header.mix_hash().unwrap_or(B256::ZERO),
        ),
        _ => (
            BlockRef {
                chain: BASE_CHAIN,
                number: head.number,
                hash: head.hash,
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: BASE_DENIM_TIMESTAMP,
            },
            0,
            B256::ZERO,
        ),
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(BASE_DENIM_TIMESTAMP, |dur| dur.as_secs())
}

/// Long-running async Reth `ExEx` task driving `"hpm-indexer"` on a live Base node.
///
/// # Errors
///
/// Returns an `eyre::Result` error if initialization, `ExExNotification` processing, or
/// `FinishedHeight` channel emission fails.
pub async fn run_base_indexer_exex<Node>(
    mut ctx: ExExContext<Node>,
    config: HpmBaseHostConfig,
    bus: Arc<SharedBaseExExBus>,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = BasePrimitives>>,
    Node::Provider: StateProviderFactory
        + HeaderProvider<Header = Header>
        + BlockReader
        + Clone
        + Unpin
        + 'static,
{
    let (anchor, _, _) = resolve_anchor_from_provider(ctx.provider(), ctx.head);
    let initial_reader = BaseMdbxStateBridge::from_factory(
        ctx.provider(),
        BASE_CHAIN,
        anchor.number,
        anchor.hash,
        config.mdbx_channel_capacity,
    )
    .ok()
    .map(BaseMdbxStateBridge::into_reader);

    let mut driver = BaseIndexerExExDriver::open(&config, anchor, initial_reader, bus)?;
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

    Ok(())
}

/// Long-running async Reth `ExEx` task driving `"hpm-sentinel"` on a live Base node.
///
/// # Errors
///
/// Returns an `eyre::Result` error if initialization, `ExExNotification` processing, or
/// `FinishedHeight` channel emission fails.
pub async fn run_base_sentinel_exex<Node>(
    mut ctx: ExExContext<Node>,
    config: HpmBaseHostConfig,
    bus: Arc<SharedBaseExExBus>,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = BasePrimitives>>,
    Node::Provider: StateProviderFactory
        + HeaderProvider<Header = Header>
        + BlockReader
        + Clone
        + Unpin
        + 'static,
{
    let publisher = bus.wait_for_publisher().await;
    let (anchor, base_fee_wei, prevrandao) = resolve_anchor_from_provider(ctx.provider(), ctx.head);
    let initial_reader = open_sentinel_state_reader(
        ctx.provider(),
        anchor.number,
        anchor.hash,
        config.mdbx_channel_capacity,
    )?;

    let mut driver = BaseSentinelExExDriver::open_with_publisher(
        &config,
        anchor,
        base_fee_wei,
        prevrandao,
        initial_reader,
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
                let outcome = driver.apply_indexer_item(item)?;
                if let IndexerEventOutcome::RiskSignalEvaluated { fired_trigger: Some(trigger) } = outcome {
                    tracing::warn!(
                        target: "hpm::reth_base::sentinel",
                        class = trigger.class().as_str(),
                        trigger = ?trigger,
                        "Base Denim sentinel evaluated high-priority lane_id=0 ProtocolRiskSignal"
                    );
                }
            }
            next = ctx.notifications.try_next() => {
                let Some(notification) = next? else {
                    break;
                };
                let outcome = driver.handle_notification(&notification, ctx.provider()).await?;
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
/// one lock-free [`SharedBaseExExBus`].
pub fn install_hpm_exexes_on_hooks(hooks: NodeHooks, config: HpmBaseHostConfig) -> NodeHooks {
    let bus = SharedBaseExExBus::new();
    let indexer_config = config.clone();
    let indexer_bus = Arc::clone(&bus);
    let sentinel_config = config;
    let sentinel_bus = bus;

    hooks
        .install_exex(BASE_INDEXER_EXEX_ID, move |ctx| async move {
            Ok(run_base_indexer_exex(ctx, indexer_config, indexer_bus))
        })
        .install_exex(BASE_SENTINEL_EXEX_ID, move |ctx| async move {
            Ok(run_base_sentinel_exex(ctx, sentinel_config, sentinel_bus))
        })
}

/// Registers [`HpmBaseExExExtension`] on a [`BaseNodeRunner`] (which wires both `"hpm-indexer"`
/// and `"hpm-sentinel"` via `NodeBuilder::install_exex` at launch).
pub fn install_hpm_base_exexes(runner: &mut BaseNodeRunner, config: HpmBaseHostConfig) {
    runner.install_ext::<HpmBaseExExExtension>(config);
}
