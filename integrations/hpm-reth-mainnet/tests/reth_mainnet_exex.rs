//! Integration tests for `hpm-reth-mainnet` verifying real Reth `v2.8.1` `ExEx` lifecycle,
//! MDBX `StateProvider` bridge (`TMPO19-13/19/29`), fail-closed historical pinning (`W2-03`),
//! `BundleState` / REVM `reverts` per-block transition extraction & parent pre-state pinning
//! (`W2-05(a)`), non-genesis pool bootstrap via live MDBX and `.rkyv` seed snapshots (`W2-05(b)`),
//! live P2P mempool & `ProtocolRiskSignal` evaluation through `SentinelEngine` (`W2-01`),
//! late-subscriber `SharedMainnetExExBus` publisher retention (`W2-02`), authenticated &
//! SHA-256-pinned ONNX client config (`W2-08`), strict Ethereum Mainnet `chain_id = 1` binding
//! (`W2-09`), startup `ExExHead` resume, and strict post-`fsync` `ExExEvent::FinishedHeight`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::{Arc, OnceLock};

use alloy_consensus::{Header, TxLegacy};
use alloy_eips::BlockNumHash;
use alloy_primitives::{
    Address, B256, Bytes, KECCAK256_EMPTY, Log, LogData, Signature, TxKind, U256, b256,
};
use hpm_domain::{BlockRef, Chain, SwapWireAbi};
use hpm_exex_core::{
    AccountTransitionKind, BundleConditioningMode, CanonicalStateReader, ChainFeedEvent,
    DEFAULT_PRIORITY_LANE_CAPACITY, ExExCheckpoint, GuardianCustodyTier, IndexerIpcEvent,
    MdbxSnapshotHandle, OverlayPin, ProtocolRiskKind, ProtocolRiskSignal, RiskSeverity,
    StateOverlayStack, current_effective_uid,
};
use hpm_exex_indexer::{
    ExExIndexerConfig, ExExIndexerEngine, SnapshotPublisher, SnapshotPublisherConfig,
    encode_univ2_slot8,
};
use hpm_exex_sentinel::{
    CandidateEvalOutcome, EIP1967_IMPLEMENTATION_SLOT, FiredTrigger, HotExitCacheKey,
    HotExitCallStep, HotExitPlan, InclusionRail, OnnxRolloutStage, PINNED_TIER_A_MODEL_SHA256,
    PINNED_TIER_B_MODEL_SHA256, PositionStateProbe, SentinelStateStore,
};
use hpm_pool_state::{AddressBytes, B256Bytes, PoolKindTag};
use hpm_reth_mainnet::{
    BootstrapPoolSpec, MainnetExExConfig, MainnetHostArgs, MdbxBridgeError, MdbxStateBridge,
    MonitoredPositionSpec, PersistentMdbxBridge, SentinelHostOutcome, SharedMainnetExExBus,
    build_mainnet_onnx_client_config, checkpoint_to_exex_head, empty_pool_snapshot,
    extract_chain_bundle_diff, extract_committed_transitions,
    extract_committed_transitions_for_watch, map_account_status, notification_pre_state_pin,
    notification_state_pin, pin_canonical_mdbx_reader, run_indexer_exex, run_sentinel_exex,
    translate_notification_with_lookup, translate_pool_transaction, validate_mainnet_chain_id,
    validate_mainnet_chain_spec,
};
use hpm_sim::{SimError, SimStateRead};
use reth_chainspec::{
    Chain as RethChainId, ChainSpec, ChainSpecBuilder, HOLESKY, MAINNET, SEPOLIA,
};
use reth_db::test_utils::create_test_rw_db_with_path;
use reth_ethereum_primitives::{
    Block, BlockBody, EthPrimitives, Receipt, Transaction, TransactionSigned, TxType,
};
use reth_execution_types::{Chain as RethChain, ExecutionOutcome};
use reth_exex::{ExExContext, ExExEvent, ExExNotification, ExExNotifications, Wal};
use reth_exex_test_utils::{
    Adapter as TestExExAdapter, PollOnce, TestExExHandle, TestNode, TmpDB,
    test_exex_context_with_chain_spec,
};
use reth_node_api::{FullNodeComponents, NodeTypesWithDBAdapter};
use reth_node_builder::NodeAdapter;
use reth_node_builder::components::Components;
use reth_primitives_traits::{RecoveredBlock, SealedBlock};
use reth_provider::providers::{BlockchainProvider, ProviderFactory, StaticFileProvider};
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider, NoopProvider};
use reth_provider::{
    BlockWriter, MetadataWriter, RocksDBProviderFactory, StateProviderFactory,
    StaticFileProviderFactory, StorageSettings, StorageSettingsCache,
};
use reth_transaction_pool::test_utils::{MockTransaction, testing_pool};
use reth_transaction_pool::{TransactionOrigin, TransactionPool, ValidPoolTransaction};
use revm::database::states::{AccountStatus, BundleAccount, BundleState, StorageSlot};
use revm::primitives::HashMap as RevmHashMap;
use revm::state::AccountInfo;
use tempfile::TempDir;

/// Lightweight Ethereum Mainnet (`chain_id = 1`, Cancun activated) [`ChainSpec`] with an empty
/// genesis allocation so integration tests avoid repeatedly initializing all 8,893 historical
/// mainnet genesis accounts in fresh MDBX/MPT instances.
#[expect(
    clippy::default_trait_access,
    reason = "Genesis is transitive through reth-chainspec; Default avoids adding a direct dep"
)]
fn lightweight_mainnet_spec() -> Arc<ChainSpec> {
    static SPEC: OnceLock<Arc<ChainSpec>> = OnceLock::new();
    Arc::clone(SPEC.get_or_init(|| {
        Arc::new(
            ChainSpecBuilder::default()
                .chain(RethChainId::mainnet())
                .genesis(Default::default())
                .cancun_activated()
                .build(),
        )
    }))
}

async fn lightweight_test_exex_context()
-> eyre::Result<(ExExContext<TestExExAdapter>, TestExExHandle)> {
    Box::pin(test_exex_context_with_chain_spec(lightweight_mainnet_spec())).await
}

/// Lightweight per-ExEx handle attached to an already-booted Reth test node, mirroring a real
/// multi-ExEx Reth host where `hpm-indexer` and `hpm-sentinel` share one node/MDBX provider while
/// receiving independent notification/event channels and WAL handles.
struct ForkedExExHandle {
    events_rx: tokio::sync::mpsc::UnboundedReceiver<ExExEvent>,
    notifications_tx: tokio::sync::mpsc::Sender<ExExNotification>,
    _wal_dir: TempDir,
}

impl ForkedExExHandle {
    async fn send_notification_chain_committed(
        &self,
        chain: RethChain<EthPrimitives>,
    ) -> eyre::Result<()> {
        self.notifications_tx
            .send(ExExNotification::ChainCommitted {
                new: Arc::new(chain),
            })
            .await?;
        Ok(())
    }

    async fn send_notification_chain_reorged(
        &self,
        old: RethChain<EthPrimitives>,
        new: RethChain<EthPrimitives>,
    ) -> eyre::Result<()> {
        self.notifications_tx
            .send(ExExNotification::ChainReorged {
                old: Arc::new(old),
                new: Arc::new(new),
            })
            .await?;
        Ok(())
    }

    async fn send_notification_chain_reverted(
        &self,
        chain: RethChain<EthPrimitives>,
    ) -> eyre::Result<()> {
        self.notifications_tx
            .send(ExExNotification::ChainReverted {
                old: Arc::new(chain),
            })
            .await?;
        Ok(())
    }
}

fn fork_exex_context(
    base: &ExExContext<TestExExAdapter>,
) -> (ExExContext<TestExExAdapter>, ForkedExExHandle) {
    let wal_dir = TempDir::new().expect("forked wal tempdir");
    let wal = Wal::new(wal_dir.path()).expect("forked wal");
    let (events_tx, events_rx) = tokio::sync::mpsc::unbounded_channel();
    let (notifications_tx, notifications_rx) = tokio::sync::mpsc::channel(1);
    let notifications = ExExNotifications::new(
        base.head,
        base.provider().clone(),
        base.components.evm_config().clone(),
        notifications_rx,
        wal.handle(),
    );
    let ctx = ExExContext {
        head: base.head,
        config: base.config.clone(),
        reth_config: base.reth_config.clone(),
        events: events_tx,
        notifications,
        components: base.components.clone(),
    };
    (
        ctx,
        ForkedExExHandle {
            events_rx,
            notifications_tx,
            _wal_dir: wal_dir,
        },
    )
}

struct GenesisDiskTemplate {
    mdbx_dat: Vec<u8>,
    static_files: Vec<(String, Vec<u8>)>,
}

struct SharedGenesisNode {
    ctx: ExExContext<TestExExAdapter>,
    handle: TestExExHandle,
    template: GenesisDiskTemplate,
    _rt: tokio::runtime::Runtime,
}

fn shared_genesis_node() -> &'static SharedGenesisNode {
    static SHARED: OnceLock<SharedGenesisNode> = OnceLock::new();
    SHARED.get_or_init(|| {
        // Initialize on a dedicated OS thread with its own persistent Tokio runtime so Reth's
        // `Runtime::test()` attaches to `_rt` rather than a transient `#[tokio::test]` runtime.
        std::thread::spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .expect("shared genesis tokio runtime");
            let (ctx, handle) = rt
                .block_on(lightweight_test_exex_context())
                .expect("shared genesis test_exex_context");
            // Switch genesis storage settings to `v1` (pure MDBX, zero RocksDB writes) before
            // snapshotting `mdbx.dat` so cloned per-test writable MDBX instances stay 100% isolated
            // without opening a fresh C++ RocksDB column-family environment per test.
            {
                let rw = handle.provider_factory.provider_rw().expect("v1 rw");
                rw.write_storage_settings(StorageSettings::v1())
                    .expect("write v1 storage settings");
                rw.commit().expect("commit v1 storage settings");
            }
            handle
                .provider_factory
                .set_storage_settings_cache(StorageSettings::v1());
            let db_path = handle.provider_factory.clone().into_db();
            let mdbx_dat =
                std::fs::read(db_path.path().join("mdbx.dat")).expect("read genesis mdbx.dat");
            let sf_dir = handle.provider_factory.static_file_provider();
            let mut static_files = Vec::new();
            for entry in std::fs::read_dir(sf_dir.directory()).expect("read genesis static_files") {
                let entry = entry.expect("static_file entry");
                if entry.file_type().expect("file_type").is_file() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let bytes = std::fs::read(entry.path()).expect("read static_file bytes");
                    static_files.push((name, bytes));
                }
            }
            SharedGenesisNode {
                ctx,
                handle,
                template: GenesisDiskTemplate {
                    mdbx_dat,
                    static_files,
                },
                _rt: rt,
            }
        })
        .join()
        .expect("shared genesis init thread")
    })
}

/// Forks an independent [`ExExContext`] from a single read-only genesis Mainnet Reth node for
/// tests that never write blocks to MDBX or submit mempool transactions.
fn shared_genesis_exex_context() -> (ExExContext<TestExExAdapter>, ForkedExExHandle) {
    fork_exex_context(&shared_genesis_node().ctx)
}

/// Writable per-test `ExEx` handle backed by isolated MDBX + static files + `TestPool` (using
/// `StorageSettings::v1()` so zero writes touch `RocksDB`), reusing the shared Reth `Runtime` and
/// `NetworkHandle` to avoid spawning 32 Rayon threads and network sockets per test.
struct WritableExExHandle {
    provider_factory: ProviderFactory<NodeTypesWithDBAdapter<TestNode, TmpDB>>,
    events_rx: tokio::sync::mpsc::UnboundedReceiver<ExExEvent>,
    notifications_tx: tokio::sync::mpsc::Sender<ExExNotification>,
    _sf_dir: TempDir,
    _wal_dir: TempDir,
}

impl WritableExExHandle {
    async fn send_notification_chain_committed(
        &self,
        chain: RethChain<EthPrimitives>,
    ) -> eyre::Result<()> {
        self.notifications_tx
            .send(ExExNotification::ChainCommitted {
                new: Arc::new(chain),
            })
            .await?;
        Ok(())
    }
}

fn fresh_writable_exex_context() -> (ExExContext<TestExExAdapter>, WritableExExHandle) {
    let shared = shared_genesis_node();
    let db_dir = TempDir::new().expect("cloned mdbx tempdir");
    std::fs::write(db_dir.path().join("mdbx.dat"), &shared.template.mdbx_dat)
        .expect("write cloned mdbx.dat");
    let db = create_test_rw_db_with_path(db_dir.keep());

    let sf_dir = TempDir::new().expect("cloned static_files tempdir");
    for (name, bytes) in &shared.template.static_files {
        std::fs::write(sf_dir.path().join(name), bytes).expect("write cloned static_file");
    }
    let static_files =
        StaticFileProvider::read_write(sf_dir.path()).expect("cloned static file provider");

    let provider_factory = ProviderFactory::<NodeTypesWithDBAdapter<TestNode, TmpDB>>::new(
        db,
        lightweight_mainnet_spec(),
        static_files,
        shared.handle.provider_factory.rocksdb_provider(),
        shared.ctx.components.task_executor.clone(),
    )
    .expect("cloned provider_factory");
    provider_factory.set_storage_settings_cache(StorageSettings::v1());
    let provider =
        BlockchainProvider::new(provider_factory.clone()).expect("cloned blockchain provider");

    let base_components = &shared.ctx.components.components;
    let components = NodeAdapter {
        components: Components {
            transaction_pool: testing_pool(),
            evm_config: base_components.evm_config.clone(),
            consensus: base_components.consensus.clone(),
            network: base_components.network.clone(),
            payload_builder_handle: base_components.payload_builder_handle.clone(),
        },
        task_executor: shared.ctx.components.task_executor.clone(),
        provider: provider.clone(),
    };

    let wal_dir = TempDir::new().expect("cloned wal tempdir");
    let wal = Wal::new(wal_dir.path()).expect("cloned wal");
    let (events_tx, events_rx) = tokio::sync::mpsc::unbounded_channel();
    let (notifications_tx, notifications_rx) = tokio::sync::mpsc::channel(1);
    let notifications = ExExNotifications::new(
        shared.ctx.head,
        provider,
        base_components.evm_config.clone(),
        notifications_rx,
        wal.handle(),
    );

    let ctx = ExExContext {
        head: shared.ctx.head,
        config: shared.ctx.config.clone(),
        reth_config: shared.ctx.reth_config.clone(),
        events: events_tx,
        notifications,
        components,
    };

    (
        ctx,
        WritableExExHandle {
            provider_factory,
            events_rx,
            notifications_tx,
            _sf_dir: sf_dir,
            _wal_dir: wal_dir,
        },
    )
}

/// Builds a read-only [`ExExContext`] bound to an alternate [`ChainSpec`] (e.g. `SEPOLIA`) without
/// spawning a fresh Reth `Runtime`, `NetworkManager`, or `RocksDB` instance.
fn read_only_exex_context_with_spec(
    chain_spec: Arc<ChainSpec>,
) -> (ExExContext<TestExExAdapter>, ForkedExExHandle) {
    let shared = shared_genesis_node();
    let base_pf = &shared.handle.provider_factory;
    let provider_factory = ProviderFactory::<NodeTypesWithDBAdapter<TestNode, TmpDB>>::new(
        base_pf.clone().into_db(),
        chain_spec,
        base_pf.static_file_provider(),
        base_pf.rocksdb_provider(),
        shared.ctx.components.task_executor.clone(),
    )
    .expect("alt spec provider_factory");
    let provider = BlockchainProvider::new(provider_factory).expect("alt spec blockchain provider");

    let base_components = &shared.ctx.components.components;
    let components = NodeAdapter {
        components: Components {
            transaction_pool: base_components.transaction_pool.clone(),
            evm_config: base_components.evm_config.clone(),
            consensus: base_components.consensus.clone(),
            network: base_components.network.clone(),
            payload_builder_handle: base_components.payload_builder_handle.clone(),
        },
        task_executor: shared.ctx.components.task_executor.clone(),
        provider: provider.clone(),
    };
    let wal_dir = TempDir::new().expect("alt spec wal tempdir");
    let wal = Wal::new(wal_dir.path()).expect("alt spec wal");
    let (events_tx, events_rx) = tokio::sync::mpsc::unbounded_channel();
    let (notifications_tx, notifications_rx) = tokio::sync::mpsc::channel(1);
    let notifications = ExExNotifications::new(
        shared.ctx.head,
        provider,
        base_components.evm_config.clone(),
        notifications_rx,
        wal.handle(),
    );
    let ctx = ExExContext {
        head: shared.ctx.head,
        config: shared.ctx.config.clone(),
        reth_config: shared.ctx.reth_config.clone(),
        events: events_tx,
        notifications,
        components,
    };
    (
        ctx,
        ForkedExExHandle {
            events_rx,
            notifications_tx,
            _wal_dir: wal_dir,
        },
    )
}

fn make_signed_legacy_tx(nonce: u64, to: Address) -> TransactionSigned {
    let tx = TxLegacy {
        chain_id: Some(1),
        nonce,
        gas_price: 20_000_000_000,
        gas_limit: 50_000,
        to: TxKind::Call(to),
        value: U256::from(1_000u64),
        input: Bytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd]),
    };
    let sig = Signature::test_signature();
    TransactionSigned::new_unhashed(Transaction::Legacy(tx), sig)
}

fn make_recovered_block(
    number: u64,
    parent_hash: B256,
    timestamp: u64,
    txs: Vec<(TransactionSigned, Address)>,
) -> RecoveredBlock<Block> {
    let (transactions, senders): (Vec<_>, Vec<_>) = txs.into_iter().unzip();
    let header = Header {
        number,
        parent_hash,
        timestamp,
        base_fee_per_gas: Some(15_000_000_000),
        excess_blob_gas: Some(0),
        gas_limit: 30_000_000,
        gas_used: 21_000,
        mix_hash: B256::repeat_byte(u8::try_from(number % 251).unwrap_or(1)),
        ..Default::default()
    };
    let block = Block {
        header,
        body: BlockBody {
            transactions,
            ommers: Vec::new(),
            withdrawals: None,
        },
    };
    let sealed = SealedBlock::seal_slow(block);
    RecoveredBlock::new_sealed(sealed, senders)
}

fn make_empty_chain(
    number: u64,
    parent_hash: B256,
    timestamp: u64,
) -> (RethChain<EthPrimitives>, B256) {
    let block = make_recovered_block(number, parent_hash, timestamp, Vec::new());
    let hash = block.hash();
    let chain = RethChain::<EthPrimitives>::new(
        vec![block],
        ExecutionOutcome::new(BundleState::default(), vec![Vec::new()], number, Vec::new()),
        BTreeMap::new(),
    );
    (chain, hash)
}

fn commit_chain_blocks_to_handle(handle: &WritableExExHandle, chain: &RethChain<EthPrimitives>) {
    let hashed_state = handle
        .provider_factory
        .latest()
        .expect("latest state provider")
        .hashed_post_state(chain.execution_outcome().state())
        .expect("hashed_post_state")
        .into_sorted();
    let provider_rw = handle.provider_factory.provider_rw().expect("provider_rw");
    let blocks: Vec<_> = chain.blocks_iter().map(|b| (**b).clone()).collect();
    provider_rw
        .append_blocks_with_state(blocks, chain.execution_outcome(), hashed_state)
        .expect("append_blocks_with_state");
    provider_rw.commit().expect("commit provider_rw");
}

fn build_sample_bundle_chain(
    sender: Address,
    pool_addr: Address,
    created_addr: Address,
    parent_hash: B256,
) -> (Arc<RethChain<EthPrimitives>>, B256) {
    let tx = make_signed_legacy_tx(0, pool_addr);
    let block = make_recovered_block(10, parent_hash, 1_750_000_000, vec![(tx, sender)]);
    let block_hash = block.hash();

    let log = Log {
        address: pool_addr,
        data: LogData::new_unchecked(
            vec![B256::repeat_byte(0xaa)],
            Bytes::from_static(&[1, 2, 3, 4]),
        ),
    };
    let receipt = Receipt {
        tx_type: TxType::Legacy,
        success: true,
        cumulative_gas_used: 31_000,
        logs: vec![log],
    };

    let code_bytes = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
    let codehash = alloy_primitives::keccak256(&code_bytes);

    let mut bundle = BundleState::default();
    let mut storage = RevmHashMap::default();
    storage.insert(
        U256::from(8u64),
        StorageSlot::new_changed(U256::from(100u64), U256::from(250u64)),
    );
    bundle.state.insert(
        pool_addr,
        BundleAccount {
            info: Some(AccountInfo::new(
                U256::from(500u64),
                2,
                KECCAK256_EMPTY,
                revm::bytecode::Bytecode::default(),
            )),
            original_info: Some(AccountInfo::new(
                U256::from(400u64),
                1,
                KECCAK256_EMPTY,
                revm::bytecode::Bytecode::default(),
            )),
            storage,
            status: AccountStatus::Changed,
        },
    );
    bundle.state.insert(
        created_addr,
        BundleAccount {
            info: Some(AccountInfo::new(
                U256::ZERO,
                1,
                codehash,
                revm::bytecode::Bytecode::default(),
            )),
            original_info: None,
            storage: RevmHashMap::default(),
            status: AccountStatus::Changed,
        },
    );
    bundle.contracts.insert(
        codehash,
        revm::bytecode::Bytecode::new_raw(Bytes::clone(&code_bytes)),
    );

    let outcome = ExecutionOutcome::new(bundle, vec![vec![receipt]], 10, Vec::new());
    let chain = Arc::new(RethChain::<EthPrimitives>::new(
        vec![block],
        outcome,
        BTreeMap::new(),
    ));
    (chain, block_hash)
}

/// Builds EVM runtime bytecode that:
/// 1. Writes `new_impl` into `EIP1967_IMPLEMENTATION_SLOT` (`SSTORE`), triggering
///    `FiredTrigger::ProxyOrAdminMutation { kind: ProxyImplChanged }`.
/// 2. Zeroes slot `0` (`SSTORE(0, 0)`), modeling a full vault/pool drain on `PoolTokenBalance`
///    `fallback_storage_slot = Some(0)` so `hpm-kernel::protection_math` sees positive net savings.
fn build_proxy_upgrade_and_drain_bytecode(new_impl: Address) -> Bytes {
    let mut code = Vec::with_capacity(80);
    // PUSH32 new_impl_word
    code.push(0x7f);
    let mut impl_word = [0u8; 32];
    if let Some(tail) = impl_word.get_mut(12..32) {
        tail.copy_from_slice(new_impl.as_slice());
    }
    code.extend_from_slice(&impl_word);
    // PUSH32 EIP1967_IMPLEMENTATION_SLOT
    code.push(0x7f);
    code.extend_from_slice(EIP1967_IMPLEMENTATION_SLOT.as_slice());
    // SSTORE
    code.push(0x55);
    // PUSH1 0; PUSH1 0; SSTORE (drains balance slot 0 -> 0)
    code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x55]);
    // STOP
    code.push(0x00);
    Bytes::from(code)
}

#[expect(
    clippy::default_trait_access,
    reason = "RoaringBitmap is transitive through hpm-exex-sentinel; Default avoids adding a direct dep"
)]
fn make_template_hot_exit_plan(
    position_key: B256,
    holder: Address,
    unwind_pct_bps: u16,
    sink_asset: Address,
) -> HotExitPlan {
    let mut plan = HotExitPlan {
        key: HotExitCacheKey::new(position_key, unwind_pct_bps),
        chain: Chain::EthereumMainnet,
        holder,
        custody_tier: GuardianCustodyTier::Tier0UnsignedWebhook,
        pinned_block_number: 0,
        pinned_block_hash: B256::ZERO,
        snapshot_generation: 1,
        exit_sink_asset: sink_asset,
        expected_gas_units: 180_000,
        estimated_slippage_base: U256::from(10_000_000u64), // $10 USDC
        expected_net_output_base: U256::from(9_900_000_000u64),
        min_amount_out_base: U256::from(9_500_000_000u64),
        representative_tx_rlp: Bytes::from_static(&[0x02, 0xf8, 0x40]),
        touched_pool_ids: Default::default(),
        has_native_arg_bounds: true,
        precondition_call: None,
        steps: vec![HotExitCallStep {
            target: sink_asset,
            selector: Some([0x2e, 0x1a, 0x7d, 0x4d]),
            calldata: Bytes::from_static(&[0x2e, 0x1a, 0x7d, 0x4d]),
            native_value: U256::ZERO,
            is_static: false,
        }],
        plan_digest: B256::ZERO,
    };
    let _ = plan.refresh_digest();
    plan
}

fn build_two_block_reverts_chain(
    genesis_hash: B256,
    pool_addr: Address,
    created_addr: Address,
    code_bytes: &Bytes,
) -> (RethChain<EthPrimitives>, B256, B256) {
    let codehash = alloy_primitives::keccak256(code_bytes);
    let block1 = make_recovered_block(
        1,
        genesis_hash,
        1_750_000_012,
        vec![(
            make_signed_legacy_tx(0, pool_addr),
            Address::repeat_byte(0x11),
        )],
    );
    let block1_hash = block1.hash();
    let block2 = make_recovered_block(
        2,
        block1_hash,
        1_750_000_024,
        vec![(
            make_signed_legacy_tx(1, pool_addr),
            Address::repeat_byte(0x11),
        )],
    );
    let block2_hash = block2.hash();

    let receipt1 = Receipt {
        tx_type: TxType::Legacy,
        success: true,
        cumulative_gas_used: 30_000,
        logs: vec![Log {
            address: pool_addr,
            data: LogData::new_unchecked(vec![B256::repeat_byte(0x11)], Bytes::from_static(&[1])),
        }],
    };
    let receipt2 = Receipt {
        tx_type: TxType::Legacy,
        success: true,
        cumulative_gas_used: 40_000,
        logs: vec![Log {
            address: pool_addr,
            data: LogData::new_unchecked(vec![B256::repeat_byte(0x22)], Bytes::from_static(&[2])),
        }],
    };

    let info_pre = AccountInfo::new(
        U256::from(100u64),
        0,
        KECCAK256_EMPTY,
        revm::bytecode::Bytecode::default(),
    );
    let info_b1 = AccountInfo::new(
        U256::from(200u64),
        1,
        KECCAK256_EMPTY,
        revm::bytecode::Bytecode::default(),
    );
    let info_b2 = AccountInfo::new(
        U256::from(350u64),
        2,
        KECCAK256_EMPTY,
        revm::bytecode::Bytecode::default(),
    );
    let created_info =
        AccountInfo::new(U256::ZERO, 1, codehash, revm::bytecode::Bytecode::default());

    let bundle = BundleState::builder(1..=2)
        // Final state after block 2
        .state_original_account_info(pool_addr, info_pre.clone())
        .state_present_account_info(pool_addr, info_b2)
        .state_storage(
            pool_addr,
            RevmHashMap::from_iter([(U256::from(8u64), (U256::ZERO, U256::from(250u64)))]),
        )
        .state_present_account_info(created_addr, created_info)
        .contract(
            codehash,
            revm::bytecode::Bytecode::new_raw(Bytes::clone(code_bytes)),
        )
        // Per-block reverts: block 1 reverted pool_addr to info_pre / slot 8 = 0 and deleted created_addr
        .revert_account_info(1, pool_addr, Some(Some(info_pre)))
        .revert_storage(1, pool_addr, vec![(U256::from(8u64), U256::ZERO)])
        .revert_account_info(1, created_addr, Some(None))
        // Per-block reverts: block 2 reverted pool_addr to info_b1 / slot 8 = 100
        .revert_account_info(2, pool_addr, Some(Some(info_b1)))
        .revert_storage(2, pool_addr, vec![(U256::from(8u64), U256::from(100u64))])
        .build();

    let outcome =
        ExecutionOutcome::new(bundle, vec![vec![receipt1], vec![receipt2]], 1, Vec::new());
    let chain = RethChain::<EthPrimitives>::new(vec![block1, block2], outcome, BTreeMap::new());
    (chain, block1_hash, block2_hash)
}

#[test]
fn mdbx_state_bridge_enforces_tmpo19_13_19_and_29() {
    let contract_addr = Address::repeat_byte(0x42);
    let empty_addr = Address::repeat_byte(0x43);
    let missing_addr = Address::repeat_byte(0x44);
    let runtime_bytes =
        Bytes::from_static(&[0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    let codehash = alloy_primitives::keccak256(&runtime_bytes);
    let slot_key = U256::from(9u64);
    let slot_val = U256::from(0xdead_beef_u64);
    let block_hash = b256!("1111111111111111111111111111111111111111111111111111111111111111");

    let provider = MockEthProvider::default();
    provider.add_header(
        block_hash,
        Header {
            number: 99,
            ..Default::default()
        },
    );
    provider.add_account(
        contract_addr,
        ExtendedAccount::new(7, U256::from(5_000u64))
            .with_bytecode(Bytes::clone(&runtime_bytes))
            .extend_storage([(B256::from(slot_key), slot_val)]),
    );
    provider.add_account(empty_addr, ExtendedAccount::new(0, U256::ZERO));

    let state_box = provider
        .state_by_block_hash(block_hash)
        .expect("state_by_block_hash");
    let handle: MdbxSnapshotHandle =
        MdbxStateBridge::spawn(Chain::EthereumMainnet, 100, block_hash, state_box, 32)
            .expect("spawn MDBX bridge");
    let reader = CanonicalStateReader::MdbxLocal(handle);

    let acct = reader
        .basic_account(contract_addr)
        .expect("read contract")
        .expect("contract exists");
    assert_eq!(acct.nonce, 7);
    assert_eq!(acct.balance, U256::from(5_000u64));
    assert_eq!(acct.code_hash, codehash);
    assert!(
        acct.code.is_none(),
        "TMPO19-29 requires inline code == None"
    );

    let loaded_code = reader.code_by_hash(codehash).expect("read bytecode");
    assert_eq!(loaded_code.original_byte_slice(), runtime_bytes.as_ref());

    assert_eq!(reader.basic_account(empty_addr).expect("empty"), None);
    assert_eq!(reader.basic_account(missing_addr).expect("missing"), None);
    assert_eq!(
        reader.storage_at(contract_addr, slot_key).expect("slot"),
        slot_val
    );
    assert_eq!(
        reader
            .storage_at(contract_addr, U256::from(10u64))
            .expect("zero slot"),
        U256::ZERO
    );

    let unknown_hash = B256::repeat_byte(0xfe);
    assert!(matches!(
        reader.code_by_hash(unknown_hash),
        Err(SimError::MissingWitness { .. })
    ));
    assert_eq!(reader.block_hash(99).expect("block hash"), block_hash);
    assert!(matches!(
        reader.block_hash(999),
        Err(SimError::MissingWitness { .. })
    ));
}

#[test]
fn chain_notification_translation_extracts_bundle_diffs_and_logs() {
    let sender = Address::repeat_byte(0x11);
    let pool_addr = Address::repeat_byte(0x22);
    let created_addr = Address::repeat_byte(0x33);
    let parent_hash = B256::repeat_byte(0x01);

    let (chain, block_hash) =
        build_sample_bundle_chain(sender, pool_addr, created_addr, parent_hash);

    let diff = extract_chain_bundle_diff(&chain);
    assert_eq!(diff.first_block, 10);
    assert_eq!(diff.account_diffs.len(), 2);
    assert_eq!(diff.storage_diffs.len(), 1);
    assert_eq!(
        diff.storage_diffs.first().expect("slot diff").next_value,
        U256::from(250u64)
    );
    assert_eq!(diff.deployed_codes.len(), 1);
    assert_eq!(diff.receipt_logs.len(), 1);
    assert_eq!(diff.receipt_logs.first().expect("log").address, pool_addr);

    let created = diff
        .account_diffs
        .iter()
        .find(|a| a.address == created_addr)
        .expect("created diff");
    assert_eq!(created.status, AccountTransitionKind::Created);

    let committed = ExExNotification::ChainCommitted {
        new: Arc::clone(&chain),
    };
    let feed = translate_notification_with_lookup(&committed, |_, _| None);
    assert!(matches!(
        feed,
        ChainFeedEvent::CanonicalCommitted {
            chain: Chain::EthereumMainnet,
            ref blocks,
            ref diff,
        } if blocks.len() == 1
            && blocks.first().is_some_and(|f| f.header.hash == block_hash && f.transactions.len() == 1)
            && diff.storage_diffs.len() == 1
    ));

    let reverted = ExExNotification::ChainReverted { old: chain };
    let rev_feed = translate_notification_with_lookup(&reverted, |num, hash| {
        Some(BlockRef {
            chain: Chain::EthereumMainnet,
            number: num,
            hash,
            parent_hash: B256::ZERO,
            state_root: B256::repeat_byte(0x09),
            timestamp: 1_749_999_988,
        })
    });
    assert!(matches!(
        rev_feed,
        ChainFeedEvent::CanonicalReverted {
            chain: Chain::EthereumMainnet,
            ref reverted_blocks,
            reverted_to,
        } if reverted_blocks.len() == 1 && reverted_to.number == 9 && reverted_to.hash == parent_hash
    ));
}

fn assert_indexer_warm_restart(dir: &std::path::Path, genesis_hash: B256, fork_hash: B256) {
    let restart_anchor = BlockRef {
        chain: Chain::EthereumMainnet,
        number: 1,
        hash: fork_hash,
        parent_hash: genesis_hash,
        state_root: B256::ZERO,
        timestamp: 1_750_000_018,
    };
    let idx_cfg = ExExIndexerConfig::new(Chain::EthereumMainnet, dir);
    let resumed = ExExIndexerEngine::open(
        idx_cfg,
        empty_pool_snapshot(restart_anchor).expect("empty snap"),
        None,
    )
    .expect("warm restart ExExIndexerEngine");
    assert_eq!(
        checkpoint_to_exex_head(resumed.checkpoint()).block,
        BlockNumHash::new(1, fork_hash)
    );
}

fn seed_genesis_sentinel_checkpoint(config: &MainnetExExConfig, genesis_hash: B256) {
    let store = SentinelStateStore::open(config.sentinel_db_path()).expect("open sentinel store");
    store
        .save_checkpoint(&ExExCheckpoint {
            chain_id: Chain::EthereumMainnet.chain_id().0,
            block_number: 0,
            block_hash: B256Bytes::from(genesis_hash),
            parent_hash: B256Bytes::from(B256::ZERO),
            state_root: B256Bytes::from(B256::ZERO),
            reorg_epoch: 0,
            wal_generation: 0,
            finished_height: 0,
            rkyv_snapshot_file: String::new(),
            watchlist_revision: 0,
        })
        .expect("seed genesis checkpoint");
}

fn assert_sentinel_reverted_state(config: &MainnetExExConfig, genesis_hash: B256) {
    let reopened = SentinelStateStore::open(config.sentinel_db_path()).expect("reopen store");
    let ckpt = reopened
        .load_checkpoint(Chain::EthereumMainnet.chain_id().0)
        .expect("load ckpt")
        .expect("ckpt exists");
    assert_eq!(ckpt.block_number, 0);
    assert_eq!(ckpt.block_hash.to_b256(), genesis_hash);
    assert_eq!(ckpt.reorg_epoch, 1);

    let mock = NoopProvider::default();
    let state_box = mock.state_by_block_hash(genesis_hash).expect("mock state");
    let handle_db = MdbxStateBridge::spawn(Chain::EthereumMainnet, 0, genesis_hash, state_box, 8)
        .expect("spawn bridge");
    let overlay = StateOverlayStack::new(
        OverlayPin::from_block_ref(
            BlockRef {
                chain: Chain::EthereumMainnet,
                number: 0,
                hash: genesis_hash,
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: 0,
            },
            0,
            B256::ZERO,
            ckpt.reorg_epoch,
        ),
        CanonicalStateReader::MdbxLocal(handle_db),
    );
    assert_eq!(overlay.reorg_epoch(), 1);
}

#[tokio::test]
async fn reth_mainnet_indexer_exex_commits_reverts_and_reorgs_with_strict_finished_height() {
    let (ctx, mut handle) = shared_genesis_exex_context();
    let genesis_hash = ctx.head.hash;
    assert_eq!(ctx.head.number, 0);

    let genesis_reader = pin_canonical_mdbx_reader(
        ctx.provider(),
        Chain::EthereumMainnet,
        ctx.head.number,
        genesis_hash,
    )
    .expect("pin live Reth MDBX state at genesis");
    let _ = genesis_reader
        .basic_account(Address::repeat_byte(0x99))
        .expect("MDBX read succeeds");

    let dir = TempDir::new().expect("tempdir");
    let config = MainnetExExConfig::new(dir.path());
    let bus = SharedMainnetExExBus::new();
    let mut publisher_rx = bus.subscribe_publisher();

    let block1_fork_hash = {
        let mut exex = pin!(run_indexer_exex(ctx, config, bus));
        exex.poll_once().await.expect("initial indexer poll");

        let publisher = publisher_rx
            .borrow_and_update()
            .clone()
            .expect("indexer published SnapshotPublisher");
        let mut watch_snap = publisher.subscribe_watch();

        let (chain1, block1_hash) = make_empty_chain(1, genesis_hash, 1_750_000_012);
        handle
            .send_notification_chain_committed(chain1.clone())
            .await
            .expect("send chain1 committed");
        exex.poll_once().await.expect("poll chain1");
        assert_eq!(
            handle.events_rx.try_recv().expect("FinishedHeight(1)"),
            ExExEvent::FinishedHeight(BlockNumHash::new(1, block1_hash))
        );
        assert_eq!(
            publisher
                .latest_for_chain(Chain::EthereumMainnet)
                .expect("scc latest")
                .header
                .block_number,
            1
        );
        assert_eq!(
            watch_snap
                .borrow_and_update()
                .as_ref()
                .expect("watch snapshot")
                .header
                .block_number,
            1
        );

        let (chain2, block2_hash) = make_empty_chain(2, block1_hash, 1_750_000_024);
        handle
            .send_notification_chain_committed(chain2.clone())
            .await
            .expect("send chain2 committed");
        exex.poll_once().await.expect("poll chain2");
        assert_eq!(
            handle.events_rx.try_recv().expect("FinishedHeight(2)"),
            ExExEvent::FinishedHeight(BlockNumHash::new(2, block2_hash))
        );

        // Revert block 2 -> NEVER emit FinishedHeight on ChainReverted!
        handle
            .send_notification_chain_reverted(chain2)
            .await
            .expect("send chain2 reverted");
        exex.poll_once().await.expect("poll revert");
        assert!(
            handle.events_rx.try_recv().is_err(),
            "ChainReverted MUST NEVER emit or advance ExExEvent::FinishedHeight"
        );
        assert_eq!(
            publisher
                .latest_for_chain(Chain::EthereumMainnet)
                .expect("reverted scc snapshot")
                .header
                .block_number,
            1
        );

        let (chain1_fork, block1_fork_hash) = make_empty_chain(1, genesis_hash, 1_750_000_018);
        assert_ne!(block1_fork_hash, block1_hash);
        handle
            .send_notification_chain_reorged(chain1, chain1_fork)
            .await
            .expect("send chain1 reorged");
        exex.poll_once().await.expect("poll reorg");
        assert_eq!(
            handle.events_rx.try_recv().expect("FinishedHeight(1')"),
            ExExEvent::FinishedHeight(BlockNumHash::new(1, block1_fork_hash))
        );

        block1_fork_hash
    };

    assert_indexer_warm_restart(dir.path(), genesis_hash, block1_fork_hash);
}

#[tokio::test]
async fn reth_mainnet_sentinel_exex_streams_mempool_shares_bus_and_guards_revert() {
    let (idx_ctx, mut idx_handle) = fresh_writable_exex_context();
    let (sent_ctx, mut sent_handle) = fork_exex_context(&idx_ctx);
    let genesis_hash = sent_ctx.head.hash;
    let pool = sent_ctx.pool().clone();

    let dir = TempDir::new().expect("tempdir");
    let config = MainnetExExConfig::new(dir.path());
    let bus = SharedMainnetExExBus::new();
    seed_genesis_sentinel_checkpoint(&config, genesis_hash);

    {
        let mut indexer = pin!(run_indexer_exex(idx_ctx, config.clone(), bus.clone()));
        let mut sentinel = pin!(run_sentinel_exex(sent_ctx, config.clone(), bus));

        indexer.poll_once().await.expect("indexer init poll");
        sentinel.poll_once().await.expect("sentinel init poll");
        indexer.poll_once().await.expect("indexer watchlist poll");
        sentinel.poll_once().await.expect("sentinel ack poll");

        let mut mempool_rx = pool.new_transactions_listener();
        let mock_tx = MockTransaction::eip1559();
        let expected_hash = *mock_tx.get_hash();
        let _ = pool
            .add_transaction(TransactionOrigin::External, mock_tx)
            .await
            .expect("insert pending tx into Reth TestPool");
        let pool_event = mempool_rx.recv().await.expect("receive pool event");
        let valid_tx: &ValidPoolTransaction<MockTransaction> = pool_event.transaction.as_ref();
        let pending_feed = translate_pool_transaction(valid_tx, 1_750_000_005_000);
        assert!(matches!(
            pending_feed,
            ChainFeedEvent::PendingMempoolTx {
                chain: Chain::EthereumMainnet,
                tx_hash,
                ref raw_eip2718,
                ..
            } if tx_hash == expected_hash && !raw_eip2718.is_empty()
        ));
        sentinel
            .poll_once()
            .await
            .expect("sentinel screens pending pool tx cleanly");

        let (chain1, block1_hash) = make_empty_chain(1, genesis_hash, 1_750_000_012);
        // Commit block 1 into the shared Reth MDBX so strict fail-closed W2-03 pinning finds block 1 state!
        commit_chain_blocks_to_handle(&idx_handle, &chain1);

        idx_handle
            .send_notification_chain_committed(chain1.clone())
            .await
            .expect("idx send committed");
        sent_handle
            .send_notification_chain_committed(chain1.clone())
            .await
            .expect("sent send committed");
        indexer.poll_once().await.expect("idx poll committed");
        sentinel.poll_once().await.expect("sent poll committed");

        assert_eq!(
            idx_handle.events_rx.try_recv().expect("idx finished"),
            ExExEvent::FinishedHeight(BlockNumHash::new(1, block1_hash))
        );
        assert_eq!(
            sent_handle.events_rx.try_recv().expect("sent finished"),
            ExExEvent::FinishedHeight(BlockNumHash::new(1, block1_hash))
        );

        sent_handle
            .send_notification_chain_reverted(chain1)
            .await
            .expect("send reverted");
        sentinel.poll_once().await.expect("poll reverted");
        assert!(
            sent_handle.events_rx.try_recv().is_err(),
            "sentinel MUST NEVER emit FinishedHeight on ChainReverted"
        );
    }

    assert_sentinel_reverted_state(&config, genesis_hash);
}

#[test]
fn mainnet_host_args_and_default_policy_preserve_zero_custody_defaults() {
    let dir = TempDir::new().expect("tempdir");
    let args = MainnetHostArgs {
        data_dir: dir.path().to_path_buf(),
        ..Default::default()
    };
    let cfg = MainnetExExConfig::from_args(&args).expect("build mainnet config");
    assert_eq!(
        cfg.protect_policy.custody_tier,
        GuardianCustodyTier::Tier0UnsignedWebhook
    );
    assert!(cfg.enable_channel3_replay);
    assert_eq!(cfg.max_undo_depth, 256);
    assert!(!cfg.allow_empty_bootstrap);

    let dummy_info = AccountInfo::default();
    assert_eq!(
        map_account_status(AccountStatus::Loaded, Some(&dummy_info), Some(&dummy_info)),
        None
    );
    assert_eq!(
        map_account_status(AccountStatus::Changed, None, Some(&dummy_info)),
        Some(AccountTransitionKind::Created)
    );
    assert_eq!(
        map_account_status(AccountStatus::Changed, Some(&dummy_info), Some(&dummy_info)),
        Some(AccountTransitionKind::Changed)
    );
    assert_eq!(
        map_account_status(AccountStatus::Destroyed, Some(&dummy_info), None),
        Some(AccountTransitionKind::Destroyed)
    );
}

fn build_w2_01_fixture_block(
    genesis_hash: B256,
    proxy_addr: Address,
    attacker: Address,
    old_impl: Address,
    new_impl: Address,
) -> (RethChain<EthPrimitives>, B256, B256) {
    let proxy_code = build_proxy_upgrade_and_drain_bytecode(new_impl);
    let proxy_codehash = alloy_primitives::keccak256(&proxy_code);

    let mut old_impl_word = [0u8; 32];
    if let Some(tail) = old_impl_word.get_mut(12..32) {
        tail.copy_from_slice(old_impl.as_slice());
    }
    let impl_slot_key = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);

    let block1 = make_recovered_block(1, genesis_hash, 1_750_000_012, Vec::new());
    let block1_hash = block1.hash();

    let mut bundle1 = BundleState::default();
    let mut proxy_storage = RevmHashMap::default();
    proxy_storage.insert(
        impl_slot_key,
        StorageSlot::new_changed(U256::ZERO, U256::from_be_bytes(old_impl_word)),
    );
    proxy_storage.insert(
        U256::ZERO,
        StorageSlot::new_changed(U256::ZERO, U256::from(10_000_000_000u64)),
    );
    bundle1.state.insert(
        proxy_addr,
        BundleAccount {
            info: Some(AccountInfo::new(
                U256::ZERO,
                1,
                proxy_codehash,
                revm::bytecode::Bytecode::default(),
            )),
            original_info: None,
            storage: proxy_storage,
            status: AccountStatus::Changed,
        },
    );
    bundle1.state.insert(
        attacker,
        BundleAccount {
            info: Some(AccountInfo::new(
                U256::from(10_000_000_000_000_000_000u128),
                0,
                KECCAK256_EMPTY,
                revm::bytecode::Bytecode::default(),
            )),
            original_info: None,
            storage: RevmHashMap::default(),
            status: AccountStatus::Changed,
        },
    );
    bundle1.contracts.insert(
        proxy_codehash,
        revm::bytecode::Bytecode::new_raw(proxy_code),
    );
    let chain1 = RethChain::<EthPrimitives>::new(
        vec![block1],
        ExecutionOutcome::new(bundle1, vec![Vec::new()], 1, Vec::new()),
        BTreeMap::new(),
    );
    (chain1, block1_hash, proxy_codehash)
}

fn build_w2_01_config(
    data_dir: &std::path::Path,
    position_key: B256,
    holder: Address,
    proxy_addr: Address,
    sink_usdc: Address,
) -> MainnetExExConfig {
    let mut config = MainnetExExConfig::new(data_dir);
    let mut monitored = MonitoredPositionSpec::new(position_key, holder);
    monitored.watched_protocols_and_proxies.push(proxy_addr);
    monitored
        .probes
        .push(PositionStateProbe::ProxyAndCodehash { target: proxy_addr });
    monitored.probes.push(PositionStateProbe::PoolTokenBalance {
        pool: proxy_addr,
        token: proxy_addr,
        fallback_storage_slot: Some(U256::ZERO),
        position_share_bps: 10_000,
        unit_price_base_num: U256::from(1u64),
        unit_price_base_den: U256::from(1u64),
    });
    monitored.hot_exit_plans.push(make_template_hot_exit_plan(
        position_key,
        holder,
        5_000,
        sink_usdc,
    ));
    monitored.hot_exit_plans.push(make_template_hot_exit_plan(
        position_key,
        holder,
        10_000,
        sink_usdc,
    ));
    config.monitored_positions.push(monitored);
    config
}

fn assert_mempool_tier0_dispatch(
    outcome: SentinelHostOutcome,
    expected_position_key: B256,
    expected_tx_hash: B256,
) {
    let (pk, tx_hash, eval_outcome) = match outcome {
        SentinelHostOutcome::CandidateEvaluated {
            position_key,
            tx_hash,
            outcome,
        } => Some((position_key, tx_hash, outcome)),
        _ => None,
    }
    .expect("expected CandidateEvaluated outcome");
    assert_eq!(pk, expected_position_key);
    assert_eq!(tx_hash, expected_tx_hash);

    let (payload, inclusion_plan) = match *eval_outcome {
        CandidateEvalOutcome::DispatchedTier0Webhook {
            payload,
            inclusion_plan,
            ..
        } => Some((payload, inclusion_plan)),
        _ => None,
    }
    .expect("expected DispatchedTier0Webhook from live mempool evaluation");
    assert_eq!(payload.canonical_block_number, 1);
    assert_eq!(payload.unwind_pct_bps, 10_000);
    assert_eq!(
        payload.threat_tx_hash.as_deref(),
        Some(format!("{expected_tx_hash:#x}").as_str())
    );
    assert_eq!(
        inclusion_plan.rail,
        InclusionRail::EthereumPbsBundle {
            mode: BundleConditioningMode::L1AtomicBackrun
        }
    );
}

fn assert_risk_signal_escalation(
    outcome: SentinelHostOutcome,
    expected_position_key: B256,
    expected_proxy: Address,
    expected_risk_tx_hash: B256,
) {
    let (pk, got_signal, fired_trigger, tier0_payload) = match outcome {
        SentinelHostOutcome::RiskSignalEscalated {
            position_key,
            signal,
            fired_trigger,
            tier0_payload,
        } => Some((position_key, signal, fired_trigger, tier0_payload)),
        _ => None,
    }
    .expect("expected RiskSignalEscalated outcome");
    assert_eq!(pk, expected_position_key);
    assert_eq!(got_signal.tx_hash.to_b256(), expected_risk_tx_hash);
    assert!(matches!(
        *fired_trigger,
        FiredTrigger::ProxyOrAdminMutation { target, .. } if target == expected_proxy
    ));
    let payload = tier0_payload.expect("expected emitted Tier-0 alert payload");
    assert_eq!(payload.canonical_block_number, 1);
    assert_eq!(payload.unwind_pct_bps, 10_000);
    assert_eq!(
        payload.threat_tx_hash.as_deref(),
        Some(format!("{expected_risk_tx_hash:#x}").as_str())
    );
}

fn build_w2_01_threat_tx(
    attacker: Address,
    proxy_addr: Address,
    new_impl: Address,
) -> (MockTransaction, B256) {
    let mut calldata = vec![0x36, 0x59, 0xcf, 0xe6];
    calldata.extend_from_slice(&[0u8; 12]);
    calldata.extend_from_slice(new_impl.as_slice());
    let mut threat_tx = MockTransaction::eip1559()
        .with_sender(attacker)
        .with_nonce(0)
        .with_gas_limit(200_000)
        .with_max_fee(30_000_000_000)
        .with_priority_fee(2_000_000_000)
        .with_input(Bytes::from(calldata));
    if let MockTransaction::Eip1559 { to, .. } = &mut threat_tx {
        *to = TxKind::Call(proxy_addr);
    }
    let threat_tx_hash = *threat_tx.get_hash();
    (threat_tx, threat_tx_hash)
}

fn build_w2_01_risk_signal(
    block1_hash: B256,
    risk_tx_hash: B256,
    proxy_addr: Address,
    old_impl: Address,
    new_impl: Address,
    proxy_codehash: B256,
) -> ProtocolRiskSignal {
    ProtocolRiskSignal {
        chain_id: Chain::EthereumMainnet.chain_id().0,
        block_number: 1,
        block_hash: B256Bytes::from(block1_hash),
        tx_hash: B256Bytes::from(risk_tx_hash),
        tx_index: 0,
        severity: RiskSeverity::Critical,
        kind: ProtocolRiskKind::ProxyImplementationChanged {
            contract: AddressBytes::from(proxy_addr),
            proxy_kind: 0,
            old_impl: AddressBytes::from(old_impl),
            new_impl: AddressBytes::from(new_impl),
            old_codehash: B256Bytes::from(proxy_codehash),
            new_codehash: B256Bytes::from(B256::repeat_byte(0xee)),
        },
    }
}

fn flood_priority_lane_past_overflow(publisher: &SnapshotPublisher, extra_events: usize) {
    let total = DEFAULT_PRIORITY_LANE_CAPACITY
        .saturating_mul(2)
        .saturating_add(extra_events);
    for i in 0..total {
        let _ = publisher.broadcast_event(&Arc::new(IndexerIpcEvent::WatchlistAck {
            chain_id: Chain::EthereumMainnet.chain_id().0,
            revision: u64::try_from(i).unwrap_or(u64::MAX),
        }));
    }
}

/// `W2-01` regression test: drives a real pending EIP-1559 mempool tx (calling a deployed proxy
/// contract in real Reth MDBX) through `SentinelEngine::evaluate_candidate_tx` BEFORE the next
/// canonical block clears `sim_queue`, producing an observable `DispatchedTier0Webhook`, AND
/// drives a `lane_id = 0` `ProtocolRiskSignal` + `priority_resync_required()` overflow through the
/// live mainnet Sentinel pipeline!
#[tokio::test]
async fn w2_01_live_mempool_tx_and_risk_signal_drive_sentinel_pipeline_to_observable_outcomes() {
    let (idx_ctx, idx_handle) = fresh_writable_exex_context();
    let (sent_ctx, mut sent_handle) = fork_exex_context(&idx_ctx);
    let genesis_hash = sent_ctx.head.hash;
    let pool = sent_ctx.pool().clone();

    let attacker = Address::repeat_byte(0xaa);
    let holder = Address::repeat_byte(0x77);
    let proxy_addr = Address::repeat_byte(0x42);
    let old_impl = Address::repeat_byte(0x11);
    let new_impl = Address::repeat_byte(0xbe);
    let position_key = B256::repeat_byte(0x99);

    let (chain1, block1_hash, proxy_codehash) =
        build_w2_01_fixture_block(genesis_hash, proxy_addr, attacker, old_impl, new_impl);

    let dir = TempDir::new().expect("tempdir");
    let config = build_w2_01_config(
        dir.path(),
        position_key,
        holder,
        proxy_addr,
        Address::repeat_byte(0x55),
    );
    let bus = SharedMainnetExExBus::new();
    let mut outcome_rx = bus.subscribe_sentinel_outcomes();

    let mut indexer = pin!(run_indexer_exex(idx_ctx, config.clone(), bus.clone()));
    let mut sentinel = pin!(run_sentinel_exex(sent_ctx, config, bus.clone()));

    indexer.poll_once().await.expect("indexer init");
    sentinel.poll_once().await.expect("sentinel init");
    indexer.poll_once().await.expect("indexer watchlist sync");
    sentinel.poll_once().await.expect("sentinel watchlist ack");

    commit_chain_blocks_to_handle(&idx_handle, &chain1);
    idx_handle
        .send_notification_chain_committed(chain1.clone())
        .await
        .expect("idx commit block 1");
    sent_handle
        .send_notification_chain_committed(chain1)
        .await
        .expect("sent commit block 1");
    indexer.poll_once().await.expect("idx poll block 1");
    for _ in 0..5 {
        sentinel.poll_once().await.expect("drain block 1 events");
    }
    while outcome_rx.try_recv().is_ok() {}
    assert_eq!(
        sent_handle.events_rx.try_recv().expect("sent finished 1"),
        ExExEvent::FinishedHeight(BlockNumHash::new(1, block1_hash))
    );

    // 1. Real candidate mempool tx targeting `proxy_addr` -> `SentinelEngine::evaluate_candidate_tx`.
    let (threat_tx, threat_tx_hash) = build_w2_01_threat_tx(attacker, proxy_addr, new_impl);
    let _ = pool
        .add_transaction(TransactionOrigin::External, threat_tx)
        .await
        .expect("add threat tx");
    sentinel.poll_once().await.expect("eval mempool tx");
    assert_mempool_tier0_dispatch(
        outcome_rx.try_recv().expect("mempool outcome"),
        position_key,
        threat_tx_hash,
    );

    // 2. Broadcast a real `lane_id = 0` `ProtocolRiskSignal` and verify escalation.
    let publisher = bus.latest_publisher().expect("indexer publisher");
    let risk_tx_hash = B256::repeat_byte(0xde);
    let signal = build_w2_01_risk_signal(
        block1_hash,
        risk_tx_hash,
        proxy_addr,
        old_impl,
        new_impl,
        proxy_codehash,
    );
    let _ = publisher.broadcast_event(&Arc::new(IndexerIpcEvent::ProtocolRiskSignal(signal)));
    sentinel.poll_once().await.expect("escalate risk signal");
    assert_risk_signal_escalation(
        outcome_rx.try_recv().expect("risk outcome"),
        position_key,
        proxy_addr,
        risk_tx_hash,
    );

    // 3. Saturate `lane_id = 0` primary + overflow rings so `priority_resync_required()` fires.
    flood_priority_lane_past_overflow(&publisher, 16);
    sentinel.poll_once().await.expect("handle priority resync");
    assert!(matches!(
        outcome_rx.try_recv(),
        Ok(SentinelHostOutcome::PriorityResyncPerformed {
            missed_priority_count: 16,
            synced_block_number: Some(1),
        })
    ));
}

/// `W2-02` regression test: verifies `SharedMainnetExExBus` retains the published
/// `SnapshotPublisher` when `"hpm-indexer"` starts and publishes BEFORE `"hpm-sentinel"` calls
/// `subscribe_publisher()`!
#[tokio::test]
async fn w2_02_shared_bus_retains_publisher_when_indexer_publishes_before_sentinel_subscribes() {
    // 1. Direct unit test: publish BEFORE any subscriber exists.
    let dir = TempDir::new().expect("tempdir");
    let pub_cfg = SnapshotPublisherConfig::new(dir.path().join("snapshots"));
    let publisher = Arc::new(SnapshotPublisher::new(pub_cfg).expect("SnapshotPublisher"));
    let bus = SharedMainnetExExBus::new();

    bus.publish_indexer(Arc::clone(&publisher));

    let mut late_rx = bus.subscribe_publisher();
    let observed = late_rx
        .borrow_and_update()
        .clone()
        .expect("late subscriber MUST receive publisher published prior to subscribe");
    assert!(Arc::ptr_eq(&observed, &publisher));
    assert!(Arc::ptr_eq(
        &bus.latest_publisher().expect("latest_publisher"),
        &publisher
    ));

    // 2. End-to-end dual-ExEx test: poll indexer to completion of init BEFORE constructing
    //    `run_sentinel_exex`!
    let (idx_ctx, _idx_handle) = shared_genesis_exex_context();
    let (sent_ctx, _sent_handle) = fork_exex_context(&idx_ctx);
    let dir2 = TempDir::new().expect("tempdir2");
    let proxy_addr = Address::repeat_byte(0x66);
    let mut cfg = MainnetExExConfig::new(dir2.path());
    let mut pos = MonitoredPositionSpec::new(B256::repeat_byte(0x21), Address::repeat_byte(0x22));
    pos.watched_protocols_and_proxies.push(proxy_addr);
    cfg.monitored_positions.push(pos);

    let dual_bus = SharedMainnetExExBus::new();
    let mut outcomes = dual_bus.subscribe_sentinel_outcomes();

    let mut indexer = pin!(run_indexer_exex(idx_ctx, cfg.clone(), dual_bus.clone()));
    // Indexer starts and publishes BEFORE Sentinel even exists or subscribes!
    indexer.poll_once().await.expect("indexer starts first");
    let published_ptr = dual_bus
        .latest_publisher()
        .expect("bus retained indexer publisher with zero subscribers");

    let mut sentinel = pin!(run_sentinel_exex(sent_ctx, cfg, dual_bus));
    sentinel.poll_once().await.expect("late sentinel attaches");

    // Verify Sentinel actually subscribed to `published_ptr`'s event stream!
    let _ = published_ptr.broadcast_event(&Arc::new(IndexerIpcEvent::ProtocolRiskSignal(
        ProtocolRiskSignal {
            chain_id: Chain::EthereumMainnet.chain_id().0,
            block_number: 0,
            block_hash: B256Bytes::default(),
            tx_hash: B256Bytes::from(B256::repeat_byte(0x44)),
            tx_index: 0,
            severity: RiskSeverity::Critical,
            kind: ProtocolRiskKind::ProtocolPausedOrCapChanged {
                protocol_id: 1,
                target: AddressBytes::from(proxy_addr),
                pause_mask: 1,
                new_supply_cap: None,
                new_borrow_cap: None,
            },
        },
    )));
    sentinel
        .poll_once()
        .await
        .expect("late sentinel receives indexer event");
    assert!(
        matches!(
            outcomes.try_recv(),
            Ok(SentinelHostOutcome::RiskSignalEscalated { .. })
        ),
        "late-subscribing Sentinel must receive live events from indexer published earlier"
    );
}

/// `W2-03` regression test: verifies unavailable historical MDBX state fails closed with
/// `MdbxBridgeError::ProviderPin` instead of substituting `provider_factory.latest()`!
#[tokio::test]
async fn w2_03_mdbx_pin_fails_closed_when_historical_block_unavailable_never_substituting_latest() {
    let (ctx, handle) = shared_genesis_exex_context();
    let genesis_hash = ctx.head.hash;

    // Confirm `latest()` succeeds on this Reth provider so we prove we did NOT fall back to it!
    let _latest_ok = ctx
        .provider()
        .latest()
        .expect("provider.latest() succeeds at genesis");

    let missing_hash = b256!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
    assert_ne!(missing_hash, genesis_hash);

    let err = pin_canonical_mdbx_reader(ctx.provider(), Chain::EthereumMainnet, 42, missing_hash)
        .expect_err("unavailable historical block MUST fail closed instead of returning latest()");
    assert!(
        matches!(
            err,
            MdbxBridgeError::ProviderPin {
                block_number: 42,
                block_hash,
                ..
            } if block_hash == missing_hash
        ),
        "expected MdbxBridgeError::ProviderPin for missing block 42, got {err:?}"
    );

    // End-to-end Sentinel test: sending ChainCommitted for a block NOT present in MDBX MUST fail
    // closed instead of mislabeling `latest()`!
    let dir = TempDir::new().expect("tempdir");
    let cfg = MainnetExExConfig::new(dir.path());
    let bus = SharedMainnetExExBus::new();
    let mut sentinel = pin!(run_sentinel_exex(ctx, cfg, bus));
    sentinel
        .poll_once()
        .await
        .expect("sentinel init at genesis");

    let (unpersisted_chain1, _) = make_empty_chain(1, genesis_hash, 1_750_000_012);
    handle
        .send_notification_chain_committed(unpersisted_chain1)
        .await
        .expect("send unpersisted chain1");
    let poll_err = sentinel
        .poll_once()
        .await
        .expect_err("Sentinel MUST fail closed when block 1 MDBX state is absent");
    assert!(
        poll_err
            .to_string()
            .contains("failed to pin Reth MDBX state"),
        "unexpected error message: {poll_err}"
    );
}

/// `W2-05(a)` regression test: verifies multi-block `RethChain` decomposition into exact
/// per-block `CommittedBlockTransition`s, parent-block (`parent_hash`) pre-state pinning for
/// Channel-3 replay, fail-closed rejection of aggregate multi-block diffs without reverts, and
/// `ExExEvent::FinishedHeight` emission from `outcome.finished_block_to_emit`!
#[tokio::test]
async fn w2_05a_multi_block_transitions_decompose_per_block_diffs_and_pin_parent_pre_state() {
    let (ctx, mut handle) = shared_genesis_exex_context();
    let genesis_hash = ctx.head.hash;
    let pool_addr = Address::repeat_byte(0x22);
    let created_addr = Address::repeat_byte(0x33);
    let code_bytes = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
    let codehash = alloy_primitives::keccak256(&code_bytes);

    let (two_block_chain, block1_hash, block2_hash) =
        build_two_block_reverts_chain(genesis_hash, pool_addr, created_addr, &code_bytes);

    let committed_notif = ExExNotification::ChainCommitted {
        new: Arc::new(two_block_chain.clone()),
    };
    // Indexer pre-state pin MUST be parent of first block `(0, genesis_hash)`, NOT tip `(2, block2_hash)`!
    assert_eq!(
        notification_pre_state_pin(&committed_notif),
        (0, genesis_hash)
    );
    assert_eq!(notification_state_pin(&committed_notif), (2, block2_hash));

    // Per-block decomposition MUST split block 1 and block 2 diffs cleanly!
    let transitions =
        extract_committed_transitions(&two_block_chain).expect("decompose 2-block chain");
    assert_eq!(transitions.len(), 2);

    let t1 = transitions.first().expect("block 1 transition");
    assert_eq!(t1.frame.header.number, 1);
    assert_eq!(t1.frame.header.hash, block1_hash);
    assert_eq!(t1.diff.receipt_logs.len(), 1);
    assert_eq!(
        t1.diff.receipt_logs.first().expect("b1 log").block_number,
        1
    );
    assert_eq!(t1.diff.deployed_codes.len(), 1);
    assert_eq!(
        t1.diff.deployed_codes.first().expect("b1 code").codehash,
        codehash
    );
    let b1_slot = t1.diff.storage_diffs.first().expect("b1 slot diff");
    assert_eq!(b1_slot.prev_value, U256::ZERO);
    assert_eq!(b1_slot.next_value, U256::from(100u64));

    let t2 = transitions.get(1).expect("block 2 transition");
    assert_eq!(t2.frame.header.number, 2);
    assert_eq!(t2.frame.header.hash, block2_hash);
    assert_eq!(t2.diff.receipt_logs.len(), 1);
    assert_eq!(
        t2.diff.receipt_logs.first().expect("b2 log").block_number,
        2
    );
    assert!(
        t2.diff.deployed_codes.is_empty(),
        "block 1 deployed bytecode MUST NOT leak into block 2"
    );
    let b2_slot = t2.diff.storage_diffs.first().expect("b2 slot diff");
    assert_eq!(b2_slot.prev_value, U256::from(100u64));
    assert_eq!(b2_slot.next_value, U256::from(250u64));

    // Fail-closed check: multi-block chain with aggregate state diffs and stripped reverts MUST error!
    let mut stripped_chain = two_block_chain.clone();
    stripped_chain
        .execution_outcome_mut()
        .bundle
        .reverts
        .clear();
    let err = extract_committed_transitions(&stripped_chain)
        .expect_err("multi-block aggregate BundleState without reverts MUST fail closed");
    assert!(err.to_string().contains("bundle.reverts.len()"));

    // Drive the multi-block commit through live `run_indexer_exex`, verifying
    // `process_committed_transitions` + `finished_block_to_emit` + partial tip revert!
    let dir = TempDir::new().expect("tempdir");
    let cfg = MainnetExExConfig::new(dir.path());
    let bus = SharedMainnetExExBus::new();
    let mut indexer = pin!(run_indexer_exex(ctx, cfg, bus.clone()));
    indexer.poll_once().await.expect("indexer init");

    handle
        .send_notification_chain_committed(two_block_chain)
        .await
        .expect("send 2-block commit");
    indexer.poll_once().await.expect("poll 2-block commit");
    assert_eq!(
        handle.events_rx.try_recv().expect("FinishedHeight(2)"),
        ExExEvent::FinishedHeight(BlockNumHash::new(2, block2_hash))
    );

    let (block2_only, _) = make_empty_chain(2, block1_hash, 1_750_000_024);
    handle
        .send_notification_chain_reverted(block2_only)
        .await
        .expect("revert block 2 only");
    indexer.poll_once().await.expect("poll revert block 2");
    assert!(handle.events_rx.try_recv().is_err());
    assert_eq!(
        bus.latest_publisher()
            .expect("publisher")
            .latest_for_chain(Chain::EthereumMainnet)
            .expect("reverted snap")
            .header
            .block_number,
        1
    );
}

#[derive(Clone, Copy)]
enum SyncedPoolPresence {
    Empty,
    DeployedUniV2 {
        pool_addr: Address,
        slot8_word: U256,
    },
}

fn build_synced_block1_context(
    presence: SyncedPoolPresence,
) -> (
    reth_exex::ExExContext<reth_exex_test_utils::Adapter>,
    WritableExExHandle,
    B256,
) {
    let (mut ctx, handle) = fresh_writable_exex_context();
    let genesis_hash = ctx.head.hash;
    let block1 = make_recovered_block(1, genesis_hash, 1_750_000_012, Vec::new());
    let block1_hash = block1.hash();

    let mut bundle = BundleState::default();
    if let SyncedPoolPresence::DeployedUniV2 {
        pool_addr,
        slot8_word,
    } = presence
    {
        let dummy_pool_code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
        let pool_codehash = alloy_primitives::keccak256(&dummy_pool_code);
        let mut storage = RevmHashMap::default();
        storage.insert(
            U256::from(8u64),
            StorageSlot::new_changed(U256::ZERO, slot8_word),
        );
        bundle.state.insert(
            pool_addr,
            BundleAccount {
                info: Some(AccountInfo::new(
                    U256::ZERO,
                    1,
                    pool_codehash,
                    revm::bytecode::Bytecode::default(),
                )),
                original_info: None,
                storage,
                status: AccountStatus::Changed,
            },
        );
        bundle.contracts.insert(
            pool_codehash,
            revm::bytecode::Bytecode::new_raw(dummy_pool_code),
        );
    }
    let chain1 = RethChain::<EthPrimitives>::new(
        vec![block1],
        ExecutionOutcome::new(bundle, vec![Vec::new()], 1, Vec::new()),
        BTreeMap::new(),
    );
    commit_chain_blocks_to_handle(&handle, &chain1);
    ctx.head = BlockNumHash::new(1, block1_hash);
    (ctx, handle, block1_hash)
}

/// `W2-05(b)` regression test: verifies fresh-directory startup at a non-genesis head:
/// 1. Refuses to silently checkpoint an empty market when neither seed snapshot nor live MDBX
///    pools exist.
/// 2. Hydrates existing pools directly from live Reth MDBX state before committing the initial
///    checkpoint.
/// 3. Loads and validates `--hpm.seed-snapshot <PATH>` `.rkyv` snapshots into a fresh directory.
#[tokio::test]
async fn w2_05b_fresh_non_genesis_bootstrap_loads_seed_snapshot_hydrates_mdbx_and_refuses_empty() {
    let pool_addr = Address::repeat_byte(0xb4);
    let token0 = Address::repeat_byte(0xa0);
    let token1 = Address::repeat_byte(0xc0);
    let reserve0: u128 = 5_000_000_000_000;
    let reserve1: u128 = 1_500_000_000_000_000_000_000;
    let slot8_word = encode_univ2_slot8(reserve0, reserve1, 1_750_000_012);

    // Build the empty-MDBX and deployed-pool-MDBX block-1 contexts, and fork the read-only
    // seed-snapshot context from `ctx_empty` (identical empty block-1 MDBX state).
    let (ctx_empty, _h1, empty_b1_hash) = build_synced_block1_context(SyncedPoolPresence::Empty);
    let (ctx_mdbx, _h2, block1_hash) =
        build_synced_block1_context(SyncedPoolPresence::DeployedUniV2 {
            pool_addr,
            slot8_word,
        });
    let (ctx_seed, _h3) = fork_exex_context(&ctx_empty);
    let seed_head_hash = empty_b1_hash;

    // 1. Fresh dir at non-genesis block 1 with NO seed snapshot and NO pools in MDBX MUST fail closed!
    let empty_dir = TempDir::new().expect("empty_dir");
    let cfg_empty = MainnetExExConfig::new(empty_dir.path());
    let mut indexer_empty = pin!(run_indexer_exex(
        ctx_empty,
        cfg_empty,
        SharedMainnetExExBus::new()
    ));
    let err = indexer_empty
        .poll_once()
        .await
        .expect_err("fresh non-genesis dir with zero pools MUST fail closed");
    assert!(
        err.to_string()
            .contains("refusing to silently checkpoint an empty PoolSnapshot"),
        "unexpected error: {err}"
    );

    // 2. Fresh dir at non-genesis block 1 WITH live pool in MDBX hydrates reserves before checkpoint!
    let mdbx_dir = TempDir::new().expect("mdbx_dir");
    let mut cfg_mdbx = MainnetExExConfig::new(mdbx_dir.path());
    cfg_mdbx.bootstrap_pools.push(BootstrapPoolSpec {
        address: pool_addr,
        pool_kind: PoolKindTag::UniV2,
        tokens: [token0, token1],
        wire_abi: SwapWireAbi::UniV2,
        fee_ppm: Some(3_000),
        tick_spacing: None,
        token0_decimals: Some(6),
        token1_decimals: Some(18),
    });
    let bus_mdbx = SharedMainnetExExBus::new();
    let seed_rkyv_path = {
        let mut indexer_mdbx = pin!(run_indexer_exex(ctx_mdbx, cfg_mdbx, bus_mdbx.clone()));
        indexer_mdbx
            .poll_once()
            .await
            .expect("live MDBX bootstrap succeeds");
        let published = bus_mdbx
            .latest_publisher()
            .expect("published")
            .latest_for_chain(Chain::EthereumMainnet)
            .expect("hydrated snapshot");
        assert_eq!(published.header.block_number, 1);
        assert_eq!(published.header.block_hash.to_b256(), block1_hash);
        assert_eq!(published.pools.csr.num_pools, 1);
        assert_eq!(published.pools.bitmaps.active_pools.len(), 1);
        assert_eq!(
            published.pools.uni_v2.reserve0.first().copied(),
            Some(reserve0)
        );
        assert_eq!(
            published.pools.uni_v2.reserve1.first().copied(),
            Some(reserve1)
        );
        PathBuf::from(&published.header.rkyv_snapshot_path)
    };
    assert!(seed_rkyv_path.exists());

    // 3. Fresh dir at non-genesis block 1 loading `--hpm.seed-snapshot <PATH>` restores the exact
    //    pre-existing `.rkyv` pool market without touching live MDBX pools!
    assert_eq!(seed_head_hash, block1_hash);
    let seed_dir = TempDir::new().expect("seed_dir");
    let mut cfg_seed = MainnetExExConfig::new(seed_dir.path());
    cfg_seed.seed_snapshot = Some(seed_rkyv_path);
    let bus_seed = SharedMainnetExExBus::new();
    let mut indexer_seed = pin!(run_indexer_exex(ctx_seed, cfg_seed, bus_seed.clone()));
    indexer_seed
        .poll_once()
        .await
        .expect("seed-snapshot bootstrap succeeds");
    let loaded = bus_seed
        .latest_publisher()
        .expect("seed publisher")
        .latest_for_chain(Chain::EthereumMainnet)
        .expect("seed snapshot");
    assert_eq!(loaded.header.block_number, 1);
    assert_eq!(loaded.pools.csr.num_pools, 1);
    assert_eq!(
        loaded.pools.uni_v2.reserve0.first().copied(),
        Some(reserve0)
    );
    assert_eq!(
        loaded.pools.uni_v2.reserve1.first().copied(),
        Some(reserve1)
    );
}

/// `W2-08` regression test: verifies ONNX client configuration enforces `SO_PEERCRED` effective
/// UID allowlist and non-zero pinned Tier-A / Tier-B SHA-256 model digests (both default compile-
/// time pins and `--hpm.models-manifest <PATH>`).
#[test]
fn w2_08_onnx_client_config_enforces_peer_uid_allowlist_and_pinned_model_digests() {
    let dir = TempDir::new().expect("tempdir");
    let euid = current_effective_uid().expect("current_effective_uid");

    // Disabled when no `--hpm.onnx-socket` is provided.
    let cfg_disabled = MainnetExExConfig::new(dir.path());
    assert!(
        build_mainnet_onnx_client_config(&cfg_disabled)
            .expect("disabled onnx")
            .is_none()
    );

    // Enabled with `--hpm.onnx-socket` ONLY: preserves `PeerUidAllowlist::same_effective_uid()`
    // and compile-time `PINNED_TIER_A_MODEL_SHA256` / `PINNED_TIER_B_MODEL_SHA256`.
    let args = MainnetHostArgs {
        data_dir: dir.path().to_path_buf(),
        onnx_socket: Some(PathBuf::from("/run/hpm/custom-onnx.sock")),
        ..Default::default()
    };
    let cfg_default_pins = MainnetExExConfig::from_args(&args).expect("from_args");
    let (onnx_cfg, manifest) = build_mainnet_onnx_client_config(&cfg_default_pins)
        .expect("build default-pinned ONNX config")
        .expect("ONNX enabled");
    assert_eq!(
        onnx_cfg.socket_path,
        PathBuf::from("/run/hpm/custom-onnx.sock")
    );
    let allowlist = onnx_cfg
        .allowed_peer_uids
        .as_ref()
        .expect("SO_PEERCRED allowlist MUST be populated");
    assert!(allowlist.contains(euid));
    assert!(!allowlist.contains(euid.wrapping_add(1)));
    assert_eq!(
        onnx_cfg.expected_tier_a_sha256,
        Some(PINNED_TIER_A_MODEL_SHA256)
    );
    assert_eq!(
        onnx_cfg.expected_tier_b_sha256,
        Some(PINNED_TIER_B_MODEL_SHA256)
    );
    assert_eq!(manifest.effective_rollout_stage(), OnnxRolloutStage::Shadow);
    onnx_cfg.validate().expect("ONNX config validates cleanly");

    // Enabled with explicit `--hpm.models-manifest <PATH>`: parses custom digests & rollout stage.
    let manifest_path = dir.path().join("manifest.toml");
    let custom_a = "1111111111111111111111111111111111111111111111111111111111111111";
    let custom_b = "2222222222222222222222222222222222222222222222222222222222222222";
    std::fs::write(
        &manifest_path,
        format!(
            "[[models]]\ntier = \"tier_a\"\nonnx_sha256 = \"{custom_a}\"\nrollout_mode = \"advisory_clamp\"\nmax_fpr_bps = 5\n\n[[models]]\ntier = \"tier_b\"\nonnx_sha256 = \"{custom_b}\"\nrollout_mode = \"advisory_clamp\"\nmax_fpr_bps = 5\n"
        ),
    )
    .expect("write custom manifest");

    let args_manifest = MainnetHostArgs {
        data_dir: dir.path().to_path_buf(),
        onnx_socket: Some(PathBuf::from("/run/hpm/manifest-onnx.sock")),
        models_manifest: Some(manifest_path),
        ..Default::default()
    };
    let cfg_manifest = MainnetExExConfig::from_args(&args_manifest).expect("from_args manifest");
    let (custom_cfg, custom_manifest) = build_mainnet_onnx_client_config(&cfg_manifest)
        .expect("build manifest-pinned ONNX config")
        .expect("ONNX enabled");
    assert_eq!(custom_cfg.expected_tier_a_sha256, Some([0x11u8; 32]));
    assert_eq!(custom_cfg.expected_tier_b_sha256, Some([0x22u8; 32]));
    assert!(
        custom_cfg
            .allowed_peer_uids
            .as_ref()
            .is_some_and(|a| a.contains(euid))
    );
    assert_eq!(
        custom_manifest.effective_rollout_stage(),
        OnnxRolloutStage::AdvisoryClamp
    );

    // Fail-closed check: all-zero digest in manifest MUST be rejected!
    let bad_manifest = dir.path().join("bad-manifest.toml");
    let zero_hex = "0000000000000000000000000000000000000000000000000000000000000000";
    std::fs::write(
        &bad_manifest,
        format!(
            "[[models]]\ntier = \"tier_a\"\nonnx_sha256 = \"{zero_hex}\"\n\n[[models]]\ntier = \"tier_b\"\nonnx_sha256 = \"{custom_b}\"\n"
        ),
    )
    .expect("write bad manifest");
    let mut cfg_bad = cfg_manifest;
    cfg_bad.models_manifest = Some(bad_manifest);
    assert!(
        build_mainnet_onnx_client_config(&cfg_bad).is_err(),
        "all-zero ONNX model SHA-256 digest MUST fail closed"
    );
}

/// `W2-09` regression test: verifies strict Ethereum Mainnet (`chain_id = 1`) binding rejects
/// Sepolia (`11_155_111`), Holesky (`17_000`), and arbitrary non-mainnet chain IDs both at
/// validation helpers and inside `run_indexer_exex` / `run_sentinel_exex`.
#[tokio::test]
async fn w2_09_mainnet_host_rejects_non_mainnet_chain_ids_and_sepolia_exex_context() {
    validate_mainnet_chain_id(1).expect("mainnet chain_id 1 accepted");
    assert!(validate_mainnet_chain_id(11_155_111).is_err());
    assert!(validate_mainnet_chain_id(17_000).is_err());
    assert!(validate_mainnet_chain_id(8_453).is_err());

    validate_mainnet_chain_spec(MAINNET.as_ref()).expect("MAINNET chain spec accepted");
    assert!(validate_mainnet_chain_spec(SEPOLIA.as_ref()).is_err());
    assert!(validate_mainnet_chain_spec(HOLESKY.as_ref()).is_err());

    let (sepolia_idx_ctx, _h1) = read_only_exex_context_with_spec(SEPOLIA.clone());
    let (sepolia_sent_ctx, _h2) = fork_exex_context(&sepolia_idx_ctx);
    let dir = TempDir::new().expect("tempdir");
    let cfg = MainnetExExConfig::new(dir.path());

    let idx_err = run_indexer_exex(sepolia_idx_ctx, cfg.clone(), SharedMainnetExExBus::new())
        .await
        .expect_err("run_indexer_exex MUST reject Sepolia");
    assert!(
        idx_err.to_string().contains("chain_id = 11155111"),
        "unexpected indexer chain mismatch error: {idx_err}"
    );

    let sent_err = Box::pin(run_sentinel_exex(
        sepolia_sent_ctx,
        cfg,
        SharedMainnetExExBus::new(),
    ))
    .await
    .expect_err("run_sentinel_exex MUST reject Sepolia");
    assert!(
        sent_err.to_string().contains("chain_id = 11155111"),
        "unexpected sentinel chain mismatch error: {sent_err}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn w3_mainnet_persistent_mdbx_bridge_reorg_safety_code_cache_and_lazy_transitions() {
    use alloy_primitives::keccak256;
    use hpm_domain::DiagCode;
    use hpm_exex_core::{DEFAULT_STATE_CHANNEL_CAPACITY, SharedCodeCache};
    use hpm_exex_indexer::ExtractionWatchSets;

    let pool = Address::repeat_byte(0x44);
    let slot = U256::from(8u64);
    let valid_code = Bytes::from_static(&[0x60, 0x05, 0x60, 0x00, 0x52, 0x00]);
    let valid_hash = keccak256(&valid_code);
    let forged_hash = B256::repeat_byte(0xdd);

    let blk1_hash = B256::repeat_byte(0x11);
    let blk2_hash = B256::repeat_byte(0x22);
    let reorg_hash = B256::repeat_byte(0x33);

    let provider = MockEthProvider::default();
    provider.add_account(
        pool,
        ExtendedAccount::new(1, U256::from(10u64))
            .with_bytecode(Bytes::clone(&valid_code))
            .extend_storage([(B256::from(slot), U256::from(111u64))]),
    );

    let shared_cache = SharedCodeCache::new(64);
    assert!(matches!(
        shared_cache.insert_verified(
            forged_hash,
            hpm_sim::SimBytecode::from_stored(Bytes::from_static(&[0xfe]))
        ),
        Err(SimError::VerificationFailed {
            code: DiagCode::E3031,
            ..
        })
    ));
    let mut bridge = PersistentMdbxBridge::spawn_with_code_cache(
        Chain::EthereumMainnet,
        10,
        blk1_hash,
        provider.latest().expect("p1 provider"),
        DEFAULT_STATE_CHANNEL_CAPACITY,
        shared_cache.share(),
    )
    .expect("spawn persistent Mainnet bridge");

    let r1 = bridge.canonical_reader().expect("reader blk1");
    assert_eq!(
        r1.storage_at(pool, slot).expect("slot blk1"),
        U256::from(111u64)
    );
    assert_eq!(
        r1.code_by_hash(valid_hash)
            .expect("cold bytecode")
            .original_byte_slice(),
        valid_code.as_ref()
    );
    assert!(matches!(
        r1.code_by_hash(forged_hash),
        Err(SimError::MissingWitness { .. })
    ));

    provider.accounts.lock().clear();
    provider.add_account(
        pool,
        ExtendedAccount::new(2, U256::from(20u64))
            .extend_storage([(B256::from(slot), U256::from(222u64))]),
    );
    let h2 = bridge
        .switch_head(11, blk2_hash, provider.latest().expect("p2 provider"))
        .expect("switch blk2");
    assert_eq!(
        h2.storage_at(pool, slot).expect("slot blk2"),
        U256::from(222u64)
    );
    assert!(matches!(
        r1.storage_at(pool, slot),
        Err(SimError::ReorgDetected { expected, observed })
            if expected == blk1_hash && observed == blk2_hash
    ));
    assert_eq!(
        h2.code_by_hash(valid_hash)
            .expect("warm cross-block hit despite p2 lacking bytecode")
            .original_byte_slice(),
        valid_code.as_ref()
    );

    provider.accounts.lock().clear();
    provider.add_account(
        pool,
        ExtendedAccount::new(9, U256::from(90u64))
            .extend_storage([(B256::from(slot), U256::from(999u64))]),
    );
    let h_reorg = bridge
        .switch_head(11, reorg_hash, provider.latest().expect("reorg provider"))
        .expect("switch reorg");
    assert_eq!(
        h_reorg.storage_at(pool, slot).expect("slot reorg"),
        U256::from(999u64)
    );
    assert!(matches!(
        h2.basic_account(pool),
        Err(SimError::ReorgDetected { expected, observed })
            if expected == blk2_hash && observed == reorg_hash
    ));
    assert_eq!(
        h_reorg
            .code_by_hash(valid_hash)
            .expect("code warm across reorg")
            .original_byte_slice(),
        valid_code.as_ref()
    );

    bridge.release_head();
    assert!(matches!(
        h_reorg.storage_at(pool, slot),
        Err(SimError::ReorgDetected { .. })
    ));
    bridge.shutdown();

    // Verify lazy EIP-2718 encoding on Ethereum Mainnet block.
    let watched_target = Address::repeat_byte(0xaa);
    let unrelated = Address::repeat_byte(0xbb);
    let eoa = Address::repeat_byte(0x12);
    let blk = make_recovered_block(
        20_000_000,
        blk1_hash,
        1_750_000_000,
        vec![
            (
                make_signed_legacy_tx(0, unrelated),
                Address::repeat_byte(0x21),
            ),
            (make_signed_legacy_tx(1, unrelated), eoa), // D1-09 same-sender predecessor
            (
                make_signed_legacy_tx(2, unrelated),
                Address::repeat_byte(0x22),
            ),
            (make_signed_legacy_tx(3, watched_target), eoa), // Watched target
            (
                make_signed_legacy_tx(4, unrelated),
                Address::repeat_byte(0x23),
            ),
        ],
    );
    let receipts: Vec<Receipt> = (0..5u64)
        .map(|i| Receipt {
            tx_type: TxType::Legacy,
            success: true,
            cumulative_gas_used: (i + 1) * 21_000,
            logs: Vec::new(),
        })
        .collect();
    let chain = RethChain::<EthPrimitives>::new(
        vec![blk],
        ExecutionOutcome::new(
            BundleState::default(),
            vec![receipts],
            20_000_000,
            Vec::new(),
        ),
        BTreeMap::new(),
    );

    let trs_disabled = extract_committed_transitions_for_watch(&chain, None).expect("disabled");
    assert!(
        trs_disabled
            .first()
            .expect("blk 0")
            .frame
            .transactions
            .iter()
            .all(|tx| tx.raw_eip2718.is_empty())
    );

    let mut watch = ExtractionWatchSets::for_chain(Chain::EthereumMainnet);
    watch.watched_custody_accounts.insert(watched_target);
    watch.rebuild_addr_flags();
    let trs_watched =
        extract_committed_transitions_for_watch(&chain, Some(&watch)).expect("watched");
    let txs = &trs_watched.first().expect("blk 0").frame.transactions;
    for idx in 0..=3usize {
        assert!(
            txs.get(idx).is_some_and(|t| !t.raw_eip2718.is_empty()),
            "complete prefix tx {idx} (0..=3) must be encoded for sound D1-09 replay"
        );
    }
    assert!(
        txs.get(4).is_some_and(|t| t.raw_eip2718.is_empty()),
        "tail tx 4 after last candidate must remain empty"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn w3_mainnet_codex_p1_ch3_prefix_preserves_other_sender_predecessors_and_post_32_candidates() {
    use alloy_primitives::keccak256;
    use hpm_exex_indexer::{Channel3TriggerReason, ExtractionWatchSets, ThreeChannelExtractor};
    use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

    let funder_a = Address::repeat_byte(0xa1);
    let sender_b = Address::repeat_byte(0xb2);
    let watched_vault = Address::repeat_byte(0xb9);
    let reverter_c = Address::repeat_byte(0xc3);
    let other_d = Address::repeat_byte(0xd4);
    let ordinary_to = Address::repeat_byte(0x99);
    let deployed_addr = Address::repeat_byte(0xf6);

    let mut watch = ExtractionWatchSets::for_chain(Chain::EthereumMainnet);
    watch.watched_custody_accounts.insert(watched_vault);
    watch.rebuild_addr_flags();

    let make_l1_tx = |nonce: u64, to: TxKind, value: U256| -> TransactionSigned {
        let tx = TxLegacy {
            chain_id: Some(1),
            nonce,
            gas_price: 20_000_000_000,
            gas_limit: 50_000,
            to,
            value,
            input: Bytes::new(),
        };
        TransactionSigned::new_unhashed(Transaction::Legacy(tx), Signature::test_signature())
    };

    // === P1 #1: Completely non-watched tx 0 (sender A -> sender B) funds sender B's tx 3 to watched_vault ===
    let two_eth = U256::from(2_000_000_000_000_000_000u128);
    let one_eth = U256::from(1_000_000_000_000_000_000u128);
    let tiny_eth = U256::from(1_000_000_000_000_000u128);

    let mut p1_txs = vec![
        (make_l1_tx(0, TxKind::Call(sender_b), two_eth), funder_a),
        (
            make_l1_tx(0, TxKind::Call(ordinary_to), U256::from(1u64)),
            reverter_c,
        ),
        (
            make_l1_tx(0, TxKind::Call(ordinary_to), U256::from(10u64)),
            other_d,
        ),
        (
            make_l1_tx(0, TxKind::Call(watched_vault), one_eth),
            sender_b,
        ),
    ];
    let mut p1_receipts = vec![
        Receipt {
            tx_type: TxType::Legacy,
            success: true,
            cumulative_gas_used: 21_000,
            logs: Vec::new(),
        },
        Receipt {
            tx_type: TxType::Legacy,
            success: false,
            cumulative_gas_used: 42_000,
            logs: Vec::new(),
        },
        Receipt {
            tx_type: TxType::Legacy,
            success: true,
            cumulative_gas_used: 63_000,
            logs: Vec::new(),
        },
        Receipt {
            tx_type: TxType::Legacy,
            success: true,
            cumulative_gas_used: 84_000,
            logs: Vec::new(),
        },
    ];
    for i in 4..10usize {
        p1_txs.push((
            make_l1_tx(0, TxKind::Call(ordinary_to), U256::from(5u64)),
            Address::repeat_byte(u8::try_from(i.saturating_add(40)).unwrap_or(40)),
        ));
        p1_receipts.push(Receipt {
            tx_type: TxType::Legacy,
            success: true,
            cumulative_gas_used: u64::try_from(i.saturating_add(1))
                .unwrap_or(1)
                .saturating_mul(21_000),
            logs: Vec::new(),
        });
    }

    let p1_blk = make_recovered_block(20_000_100, B256::repeat_byte(0x01), 1_750_000_100, p1_txs);
    let p1_chain = RethChain::<EthPrimitives>::new(
        vec![p1_blk],
        ExecutionOutcome::new(
            BundleState::default(),
            vec![p1_receipts],
            20_000_100,
            Vec::new(),
        ),
        BTreeMap::new(),
    );

    let full_trs = extract_committed_transitions(&p1_chain).expect("full");
    let lazy_trs = extract_committed_transitions_for_watch(&p1_chain, Some(&watch)).expect("lazy");
    let full_tr = full_trs.first().expect("full tr");
    let lazy_tr = lazy_trs.first().expect("lazy tr");

    for idx in 0..=3usize {
        assert!(
            lazy_tr
                .frame
                .transactions
                .get(idx)
                .is_some_and(|t| !t.raw_eip2718.is_empty()),
            "P1 #1 (Mainnet): prefix tx {idx} must be encoded"
        );
    }
    for idx in 4..10usize {
        assert!(
            lazy_tr
                .frame
                .transactions
                .get(idx)
                .is_some_and(|t| t.raw_eip2718.is_empty()),
            "P1 #1 (Mainnet): tail tx {idx} must remain empty"
        );
    }

    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(funder_a, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_eoa(sender_b, tiny_eth, 0);
    snap.insert_eoa(reverter_c, one_eth, 0);
    snap.insert_eoa(other_d, one_eth, 0);
    let parent_reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));

    let extractor = ThreeChannelExtractor::new(Chain::EthereumMainnet);
    let full_res = extractor
        .extract_block(
            &full_tr.frame,
            full_tr.diff.as_ref(),
            &watch,
            Some(&parent_reader),
        )
        .expect("full extract");
    let lazy_res = extractor
        .extract_block(
            &lazy_tr.frame,
            lazy_tr.diff.as_ref(),
            &watch,
            Some(&parent_reader),
        )
        .expect("lazy extract");
    assert_eq!(lazy_res.ch3_admitted, full_res.ch3_admitted);
    assert_eq!(lazy_res.ch3_admitted.len(), 1);
    assert_eq!(lazy_res.ch3_traces.len(), 1);
    let lazy_trace = lazy_res.ch3_traces.first().expect("lazy trace");
    let full_trace = full_res.ch3_traces.first().expect("full trace");
    assert_eq!(lazy_trace.tx_index, 3);
    assert!(
        lazy_trace.succeeded,
        "Mainnet custody tx 3 must succeed using ETH funded by non-watched sender A's tx 0"
    );
    assert_eq!(lazy_trace.gas_used, full_trace.gas_used);
    assert_eq!(lazy_trace.state_delta, full_trace.state_delta);

    // === P1 #2: Contract creation at tx 0 + 38 ordinary successes + custody tx at index 39 ===
    let mut p2_txs = Vec::with_capacity(55);
    let mut p2_receipts = Vec::with_capacity(55);
    for i in 0..55usize {
        let sender = Address::repeat_byte(u8::try_from(i.saturating_add(1)).unwrap_or(1));
        let kind = if i == 0 {
            TxKind::Create
        } else if i == 39 {
            TxKind::Call(watched_vault)
        } else {
            TxKind::Call(ordinary_to)
        };
        p2_txs.push((make_l1_tx(0, kind, U256::from(1u64)), sender));
        p2_receipts.push(Receipt {
            tx_type: TxType::Legacy,
            success: true,
            cumulative_gas_used: u64::try_from(i.saturating_add(1))
                .unwrap_or(1)
                .saturating_mul(21_000),
            logs: Vec::new(),
        });
    }
    let code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
    let codehash = keccak256(&code);
    let mut p2_bundle = BundleState::default();
    p2_bundle.contracts.insert(
        codehash,
        revm::bytecode::Bytecode::new_raw(Bytes::clone(&code)),
    );
    p2_bundle.state.insert(
        deployed_addr,
        BundleAccount::new(
            None,
            Some(AccountInfo::new(
                U256::ZERO,
                1,
                codehash,
                revm::bytecode::Bytecode::default(),
            )),
            RevmHashMap::default(),
            AccountStatus::InMemoryChange,
        ),
    );
    let p2_blk = make_recovered_block(20_000_101, B256::repeat_byte(0x02), 1_750_000_112, p2_txs);
    let p2_chain = RethChain::<EthPrimitives>::new(
        vec![p2_blk],
        ExecutionOutcome::new(p2_bundle, vec![p2_receipts], 20_000_101, Vec::new()),
        BTreeMap::new(),
    );

    let p2_transitions =
        extract_committed_transitions_for_watch(&p2_chain, Some(&watch)).expect("p2");
    let p2_transition = p2_transitions.first().expect("p2 tr");
    for idx in 0..=39usize {
        assert!(
            p2_transition
                .frame
                .transactions
                .get(idx)
                .is_some_and(|t| !t.raw_eip2718.is_empty()),
            "P1 #2 (Mainnet): prefix tx {idx} (0..=39) must be encoded"
        );
    }
    for idx in 40..55usize {
        assert!(
            p2_transition
                .frame
                .transactions
                .get(idx)
                .is_some_and(|t| t.raw_eip2718.is_empty()),
            "P1 #2 (Mainnet): tail tx {idx} must remain empty"
        );
    }
    let p2_extract = extractor
        .extract_block(
            &p2_transition.frame,
            p2_transition.diff.as_ref(),
            &watch,
            None,
        )
        .expect("p2 extract");
    assert!(p2_extract.ch3_admitted.iter().any(|c| {
        c.tx_index == 39 && c.reason == Channel3TriggerReason::CustodyOrBridgeDeepWrapper
    }));

    // === Zero-candidate block -> 0 txs encoded ===
    let z_txs: Vec<_> = (0..40usize)
        .map(|i| {
            (
                make_l1_tx(0, TxKind::Call(ordinary_to), U256::from(1u64)),
                Address::repeat_byte(u8::try_from(i.saturating_add(1)).unwrap_or(1)),
            )
        })
        .collect();
    let z_receipts: Vec<_> = (0..40u64)
        .map(|i| Receipt {
            tx_type: TxType::Legacy,
            success: true,
            cumulative_gas_used: (i + 1) * 21_000,
            logs: Vec::new(),
        })
        .collect();
    let z_blk = make_recovered_block(20_000_102, B256::repeat_byte(0x03), 1_750_000_124, z_txs);
    let z_chain = RethChain::<EthPrimitives>::new(
        vec![z_blk],
        ExecutionOutcome::new(
            BundleState::default(),
            vec![z_receipts],
            20_000_102,
            Vec::new(),
        ),
        BTreeMap::new(),
    );
    let zero_transitions =
        extract_committed_transitions_for_watch(&z_chain, Some(&watch)).expect("zero");
    assert!(
        zero_transitions
            .first()
            .expect("z tr")
            .frame
            .transactions
            .iter()
            .all(|t| t.raw_eip2718.is_empty()),
        "Mainnet zero-candidate block must encode 0 txs"
    );
}
