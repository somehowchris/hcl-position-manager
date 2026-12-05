//! Integration tests for `hpm-reth-mainnet` verifying real Reth `v2.8.1` `ExEx` lifecycle,
//! MDBX `StateProvider` bridge (`TMPO19-13/19/29`), `BundleState` -> `BundleDiffView` extraction,
//! live P2P mempool listener, in-process `hpm-indexer` <-> `hpm-sentinel` sharing, startup
//! `ExExHead` resume, and strict post-`fsync` `ExExEvent::FinishedHeight` invariants.

use std::collections::BTreeMap;
use std::pin::pin;
use std::sync::Arc;

use alloy_consensus::{Header, TxLegacy};
use alloy_eips::BlockNumHash;
use alloy_primitives::{
    Address, B256, Bytes, KECCAK256_EMPTY, Log, LogData, Signature, TxKind, U256, b256,
};
use hpm_domain::{BlockRef, Chain};
use hpm_exex_core::{
    AccountTransitionKind, CanonicalStateReader, ChainFeedEvent, ExExCheckpoint,
    MdbxSnapshotHandle, OverlayPin, StateOverlayStack,
};
use hpm_exex_indexer::{ExExIndexerConfig, ExExIndexerEngine};
use hpm_exex_sentinel::SentinelStateStore;
use hpm_pool_state::B256Bytes;
use hpm_reth_mainnet::{
    MainnetExExConfig, MainnetHostArgs, MdbxStateBridge, SharedMainnetExExBus,
    checkpoint_to_exex_head, empty_pool_snapshot, extract_chain_bundle_diff, map_account_status,
    pin_canonical_mdbx_reader, run_indexer_exex, run_sentinel_exex,
    translate_notification_with_lookup, translate_pool_transaction,
};
use hpm_sim::{SimError, SimStateRead};
use reth_ethereum_primitives::{
    Block, BlockBody, EthPrimitives, Receipt, Transaction, TransactionSigned, TxType,
};
use reth_execution_types::{Chain as RethChain, ExecutionOutcome};
use reth_exex::{ExExEvent, ExExNotification};
use reth_exex_test_utils::{PollOnce, test_exex_context};
use reth_primitives_traits::{RecoveredBlock, SealedBlock};
use reth_provider::StateProviderFactory;
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_transaction_pool::test_utils::MockTransaction;
use reth_transaction_pool::{TransactionOrigin, TransactionPool, ValidPoolTransaction};
use revm::database::states::{AccountStatus, BundleAccount, BundleState, StorageSlot};
use revm::primitives::HashMap as RevmHashMap;
use revm::state::AccountInfo;
use tempfile::TempDir;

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

    let mock = MockEthProvider::default();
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
    let (ctx, mut handle) = Box::pin(test_exex_context())
        .await
        .expect("reth test_exex_context");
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
    let (idx_ctx, mut idx_handle) = Box::pin(test_exex_context())
        .await
        .expect("indexer test_exex_context");
    let (sent_ctx, mut sent_handle) = Box::pin(test_exex_context())
        .await
        .expect("sentinel test_exex_context");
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
        hpm_exex_core::GuardianCustodyTier::Tier0UnsignedWebhook
    );
    assert!(cfg.enable_channel3_replay);
    assert_eq!(cfg.max_undo_depth, 256);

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
