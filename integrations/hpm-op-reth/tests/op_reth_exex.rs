//! Integration tests for `hpm-op-reth` verifying real `op-reth` (`op-reth/v2.10.0` /
//! `OpPrimitives`) `ExEx` translation, MDBX `StateProvider` bridge (`TMPO19-13/19/29`), Optimism
//! 200 ms Flashblocks loopback WebSocket streaming + contiguous `(payload_id, index 0..10)` &
//! parent-hash validation (`W9152`), local `evm2` `derive_subblock_overlay` Layer-1 state
//! derivation, and strict 2-second canonical `FinishedHeight` invariants.

use std::collections::{BTreeMap, HashSet};
use std::ops::RangeBounds;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use alloy_consensus::{Header, Receipt, SignableTransaction, TxEip1559, TxLegacy};
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip2930::AccessList;
use alloy_eips::{BlockNumHash, BlockNumberOrTag};
use alloy_primitives::{
    Address, B256, Bytes, KECCAK256_EMPTY, Log, LogData, Signature, TxKind, U256, address, b256,
    keccak256,
};
use futures_util::SinkExt;
use hpm_domain::{BlockRef, Chain, DiagCode};
use hpm_exex_core::{
    AccountTransitionKind, CanonicalStateReader, ChainFeedEvent, ExExCheckpoint, IndexerIpcEvent,
    MdbxSnapshotHandle, OverlayPin, PreconfApplyOutcome, ProtocolRiskKind, ProtocolRiskSignal,
    RawCommittedTx, RiskSeverity, StateOverlayStack, TxExecutionStatus, current_effective_uid,
};
use hpm_exex_indexer::{
    ExExIndexerConfig, ExExIndexerEngine, SnapshotPublisher, SnapshotPublisherConfig,
    WalDurabilityPolicy,
};
use hpm_exex_sentinel::{
    CandidateEvalOutcome, ChainEventOutcome, EIP1967_IMPLEMENTATION_SLOT,
    GuardianDispatchTransport, HotExitCacheKey, HotExitCallStep, HotExitPlan, InclusionRail,
    IndexerEventOutcome, OnnxInferenceBackend, OnnxRolloutStage, PINNED_TIER_A_MODEL_SHA256,
    PINNED_TIER_B_MODEL_SHA256, PoolReserveDrainRule, PositionStateProbe, SentinelEngine,
    SentinelStateStore, WatchlistRegistry,
};
use hpm_op_reth::{
    ExecutionPayloadBaseV1, ExecutionPayloadFlashblockDeltaV1, FlashblocksApplyResult,
    FlashblocksPayloadV1, FlashblocksSequenceValidator, FlashblocksValidationOutcome,
    FlashblocksWsConfig, MdbxBridgeError, MdbxStateBridge, OpExExConfig, OpHpmArgs,
    OpMonitoredPosition, OpPoolSeedEntry, OpPoolSeedManifest, OpSentinelEvalConfig,
    PersistentMdbxBridge, SharedOpExExBus, apply_flashblock_to_sentinel,
    apply_flashblock_to_sentinel_with_eval, bootstrap_op_initial_pools,
    build_op_onnx_client_config, build_op_preconf_simulator, checkpoint_to_exex_head,
    default_optimism_protect_policy, derive_op_flashblock_overlay, empty_pool_snapshot,
    ensure_optimism_mainnet_chain_id, extract_op_block_transitions,
    extract_op_block_transitions_for_watch, extract_op_chain_bundle_diff,
    handle_op_indexer_event_with_sentinel, indexer_prestate_pin, parse_flashblock_json,
    pin_canonical_mdbx_reader, process_op_indexer_notification, stream_flashblocks_once,
    translate_op_notification_with_lookup,
};
use hpm_pool_state::{AddressBytes, B256Bytes, PoolSnapshot};
use hpm_sim::{
    DEFAULT_SIM_MEMORY_LIMIT_BYTES, OfflineWitnessDb, OfflineWitnessSnapshot, SimError,
    SimStateRead, WitnessMissPolicy,
};
use k256::ecdsa::SigningKey;
use op_alloy_consensus::{OpReceipt, OpTxEnvelope, OpTxType, TxDeposit};
use reth_chain_state::ExecutedBlock;
use reth_chainspec::ChainInfo;
use reth_execution_types::{Chain as RethChain, ExecutionOutcome};
use reth_exex::ExExNotification;
use reth_optimism_primitives::{OpBlock, OpBlockBody, OpPrimitives, OpTransactionSigned};
use reth_primitives_traits::{RecoveredBlock, SealedBlock, SealedHeader};
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_provider::{
    BlockHashReader, BlockIdReader, BlockNumReader, HeaderProvider, ProviderResult,
    StateProviderBox, StateProviderFactory,
};
use reth_storage_errors::provider::ProviderError;
use revm::database::states::reverts::{AccountInfoRevert, Reverts};
use revm::database::states::{
    AccountRevert, AccountStatus, BundleAccount, BundleState, RevertToSlot, StorageSlot,
};
use revm::primitives::HashMap as RevmHashMap;
use revm::state::AccountInfo;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;

fn sign_op_eip1559_transfer(
    key_seed: u8,
    nonce: u64,
    to: Address,
    value: U256,
) -> (Address, Bytes) {
    let mut key_bytes = [0u8; 32];
    key_bytes[31] = key_seed.max(1);
    let signing_key = SigningKey::from_slice(&key_bytes).expect("valid test secp256k1 key");
    let verifying_key = signing_key.verifying_key();
    let uncompressed = verifying_key.to_encoded_point(false);
    let pubkey_tail = uncompressed
        .as_bytes()
        .get(1..)
        .expect("uncompressed point");
    let pubkey_hash = alloy_primitives::keccak256(pubkey_tail);
    let sender = Address::from_slice(pubkey_hash.as_slice().get(12..).expect("20B addr"));

    let tx = TxEip1559 {
        chain_id: Chain::Optimism.chain_id().0,
        nonce,
        gas_limit: 25_000,
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 100_000_000,
        to: TxKind::Call(to),
        value,
        access_list: AccessList::default(),
        input: Bytes::new(),
    };
    let sighash = tx.signature_hash();
    let (sig, recid) = signing_key
        .sign_prehash_recoverable(sighash.as_slice())
        .expect("sign prehash");
    let raw_sig = sig.to_bytes();
    let r = U256::from_be_slice(raw_sig.as_slice().get(..32).expect("r bytes"));
    let s = U256::from_be_slice(raw_sig.as_slice().get(32..).expect("s bytes"));
    let alloy_sig = Signature::new(r, s, recid.is_y_odd());
    let signed = tx.into_signed(alloy_sig);
    let envelope = OpTxEnvelope::Eip1559(signed);
    (sender, Bytes::from(envelope.encoded_2718()))
}

fn make_op_block(
    number: u64,
    parent_hash: B256,
    timestamp: u64,
    txs: Vec<(OpTransactionSigned, Address)>,
) -> RecoveredBlock<OpBlock> {
    let (transactions, senders): (Vec<_>, Vec<_>) = txs.into_iter().unzip();
    let header = Header {
        number,
        parent_hash,
        timestamp,
        base_fee_per_gas: Some(1_000_000),
        gas_limit: 30_000_000,
        gas_used: 42_000,
        mix_hash: B256::repeat_byte(u8::try_from(number % 251).unwrap_or(1)),
        ..Default::default()
    };
    let block = OpBlock {
        header,
        body: OpBlockBody {
            transactions,
            ommers: Vec::new(),
            withdrawals: None,
        },
    };
    let sealed = SealedBlock::seal_slow(block);
    RecoveredBlock::new_sealed(sealed, senders)
}

fn make_op_base(parent_hash: B256, block_number: u64, timestamp: u64) -> ExecutionPayloadBaseV1 {
    ExecutionPayloadBaseV1 {
        parent_hash,
        fee_recipient: Address::ZERO,
        block_number,
        gas_limit: 30_000_000,
        timestamp,
        extra_data: Bytes::new(),
        base_fee_per_gas: U256::from(1_000_000u64),
        prev_randao: B256::repeat_byte(0x22),
        parent_beacon_block_root: None,
    }
}

fn build_sample_op_chain(
    depositor: Address,
    target: Address,
    parent_hash: B256,
) -> (Arc<RethChain<OpPrimitives>>, B256) {
    let deposit = TxDeposit {
        source_hash: B256::repeat_byte(0x77),
        from: depositor,
        to: TxKind::Call(target),
        mint: U256::from(1_000_000u64),
        value: U256::from(500u64),
        gas_limit: 50_000,
        is_system_transaction: false,
        input: Bytes::from_static(&[0xde, 0xad]),
    };
    let deposit_tx = OpTransactionSigned::Deposit(alloy_primitives::Sealed::new(deposit));

    let legacy = TxLegacy {
        chain_id: Some(10),
        nonce: 1,
        gas_price: 1_000_000,
        gas_limit: 21_000,
        to: TxKind::Call(target),
        value: U256::from(100u64),
        input: Bytes::new(),
    };
    let legacy_tx = OpTransactionSigned::Legacy(alloy_consensus::Signed::new_unhashed(
        legacy,
        Signature::test_signature(),
    ));

    let block = make_op_block(
        50,
        parent_hash,
        1_794_000_000,
        vec![(deposit_tx, depositor), (legacy_tx, depositor)],
    );
    let block_hash = block.hash();

    let log = Log {
        address: target,
        data: LogData::new_unchecked(vec![B256::repeat_byte(0xbb)], Bytes::from_static(&[9, 8])),
    };
    let deposit_receipt = OpReceipt::Deposit(op_alloy_consensus::OpDepositReceipt {
        inner: Receipt {
            status: alloy_consensus::Eip658Value::Eip658(true),
            cumulative_gas_used: 21_000,
            logs: vec![log],
        },
        deposit_nonce: Some(1),
        deposit_receipt_version: Some(1),
    });
    let legacy_receipt = OpReceipt::Legacy(Receipt {
        status: alloy_consensus::Eip658Value::Eip658(true),
        cumulative_gas_used: 42_000,
        logs: Vec::new(),
    });

    let mut bundle = BundleState::default();
    let mut slots = RevmHashMap::default();
    slots.insert(
        U256::from(1u64),
        StorageSlot::new_changed(U256::ZERO, U256::from(99u64)),
    );
    bundle.state.insert(
        target,
        BundleAccount {
            info: Some(AccountInfo::new(
                U256::from(600u64),
                0,
                KECCAK256_EMPTY,
                revm::bytecode::Bytecode::default(),
            )),
            original_info: None,
            storage: slots,
            status: AccountStatus::Changed,
        },
    );

    let outcome = ExecutionOutcome::new(
        bundle,
        vec![vec![deposit_receipt, legacy_receipt]],
        50,
        Vec::new(),
    );
    let chain = Arc::new(RethChain::<OpPrimitives>::new(
        vec![block],
        outcome,
        BTreeMap::new(),
    ));
    (chain, block_hash)
}

async fn spawn_loopback_flashblocks_server(
    frames: Vec<String>,
) -> (FlashblocksWsConfig, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback WS");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept ws");
        let mut ws = tokio_tungstenite::accept_async(stream)
            .await
            .expect("ws handshake");
        for frame in frames {
            ws.send(Message::Text(frame.into()))
                .await
                .expect("send ws frame");
        }
        let _ = ws.close(None).await;
    });
    let mut ws_cfg = FlashblocksWsConfig::parse(&format!("ws://{addr}")).expect("ws url");
    ws_cfg.idle_timeout = Duration::from_secs(2);
    (ws_cfg, handle)
}

fn build_seeded_op_sentinel(
    genesis_ref: BlockRef,
    sender: Address,
    recipient: Address,
    cfg: &OpExExConfig,
) -> SentinelEngine {
    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(sender, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_eoa(recipient, U256::ZERO, 0);
    let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

    let pin = OverlayPin::from_block_ref(genesis_ref, 1_000_000, B256::repeat_byte(0x55), 0);
    let overlay = StateOverlayStack::new(pin, CanonicalStateReader::InMemoryFixture(db));

    let state_store = SentinelStateStore::open(cfg.sentinel_db_path()).expect("open store");
    state_store
        .save_checkpoint(&ExExCheckpoint {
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
        })
        .expect("seed checkpoint");

    SentinelEngine::new(
        overlay,
        state_store,
        default_optimism_protect_policy(),
        WatchlistRegistry::new(Chain::Optimism),
        OnnxInferenceBackend::Disabled,
        GuardianDispatchTransport::Tier0UnsignedOnly,
    )
    .expect("construct OP SentinelEngine")
}

#[test]
fn op_mdbx_state_bridge_enforces_tmpo19_invariants() {
    let contract = Address::repeat_byte(0x51);
    let empty_acct = Address::repeat_byte(0x52);
    let bytecode = Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0xf3]);
    let codehash = alloy_primitives::keccak256(&bytecode);
    let slot = U256::from(3u64);
    let slot_val = U256::from(777u64);
    let block_hash = b256!("2222222222222222222222222222222222222222222222222222222222222222");

    let provider = MockEthProvider::default();
    provider.add_header(
        block_hash,
        Header {
            number: 120_000_000,
            ..Default::default()
        },
    );
    provider.add_account(
        contract,
        ExtendedAccount::new(4, U256::from(99_000u64))
            .with_bytecode(Bytes::clone(&bytecode))
            .extend_storage([(B256::from(slot), slot_val)]),
    );
    provider.add_account(empty_acct, ExtendedAccount::new(0, U256::ZERO));

    let state_box = provider
        .state_by_block_hash(block_hash)
        .expect("state_by_block_hash");
    let handle: MdbxSnapshotHandle =
        MdbxStateBridge::spawn(Chain::Optimism, 120_000_001, block_hash, state_box, 32)
            .expect("spawn op MDBX bridge");
    let reader = CanonicalStateReader::MdbxLocal(handle);

    let info = reader
        .basic_account(contract)
        .expect("read account")
        .expect("contract exists");
    assert_eq!(info.nonce, 4);
    assert!(
        info.code.is_none(),
        "TMPO19-29 requires inline code == None"
    );
    assert_eq!(
        reader
            .code_by_hash(codehash)
            .expect("code_by_hash")
            .original_byte_slice(),
        bytecode.as_ref()
    );
    assert_eq!(reader.basic_account(empty_acct).expect("empty"), None);
    assert_eq!(reader.storage_at(contract, slot).expect("slot"), slot_val);
    assert_eq!(
        reader.block_hash(120_000_000).expect("block_hash"),
        block_hash
    );
    assert!(matches!(
        reader.code_by_hash(B256::repeat_byte(0xab)),
        Err(SimError::MissingWitness { .. })
    ));
}

#[test]
fn op_exex_notification_translation_handles_deposit_and_legacy_txs_plus_bundle_state() {
    let depositor = Address::repeat_byte(0x10);
    let target = Address::repeat_byte(0x20);
    let parent_hash = B256::repeat_byte(0x05);

    let (chain, block_hash) = build_sample_op_chain(depositor, target, parent_hash);

    let diff = extract_op_chain_bundle_diff(&chain);
    assert_eq!(diff.account_diffs.len(), 1);
    assert_eq!(
        diff.account_diffs.first().expect("acct").status,
        AccountTransitionKind::Created
    );
    assert_eq!(diff.storage_diffs.len(), 1);
    assert_eq!(diff.receipt_logs.len(), 1);

    let committed = ExExNotification::ChainCommitted {
        new: Arc::clone(&chain),
    };
    let feed = translate_op_notification_with_lookup(&committed, |_, _| None);
    assert!(matches!(
        feed,
        ChainFeedEvent::CanonicalCommitted {
            chain: Chain::Optimism,
            ref blocks,
            ref diff,
        } if blocks.len() == 1
            && blocks.first().is_some_and(|frame| {
                frame.header.hash == block_hash
                    && frame.transactions.len() == 2
                    && frame
                        .transactions
                        .first()
                        .and_then(|t| t.raw_eip2718.first().copied())
                        == Some(OpTxType::Deposit as u8)
            })
            && diff.receipt_logs.len() == 1
    ));

    let reverted = ExExNotification::ChainReverted { old: chain };
    let rev_feed = translate_op_notification_with_lookup(&reverted, |_, _| None);
    assert!(matches!(
        rev_feed,
        ChainFeedEvent::CanonicalReverted {
            chain: Chain::Optimism,
            ref reverted_blocks,
            reverted_to,
        } if reverted_blocks.len() == 1 && reverted_to.number == 49 && reverted_to.hash == parent_hash
    ));
}

#[test]
fn flashblocks_validator_accepts_contiguous_0_to_9_and_emits_w9152_on_discontinuity() {
    let parent_hash = B256::repeat_byte(0x11);
    let wrong_parent = B256::repeat_byte(0x99);
    let payload_a = B256::repeat_byte(0xaa);
    let payload_b = B256::repeat_byte(0xbb);

    let mut validator = FlashblocksSequenceValidator::new(100, parent_hash);

    // 1. Mismatched parent hash at index 0 -> W9152.
    let bad_parent = FlashblocksPayloadV1 {
        payload_id: payload_a,
        index: 0,
        base: Some(make_op_base(wrong_parent, 101, 1_794_000_002)),
        diff: ExecutionPayloadFlashblockDeltaV1::default(),
        timestamp_ms: None,
    };
    assert!(bad_parent.requires_local_evm2_derivation());
    assert!(matches!(
        validator.validate_and_translate(bad_parent),
        FlashblocksValidationOutcome::Discontinuity {
            code: DiagCode::W9152,
            ..
        }
    ));

    // 2. Valid contiguous sequence index 0..10 (0..=9).
    for idx in 0..10u32 {
        let fb = FlashblocksPayloadV1 {
            payload_id: payload_a,
            index: idx,
            base: (idx == 0).then(|| make_op_base(parent_hash, 101, 1_794_000_002)),
            diff: ExecutionPayloadFlashblockDeltaV1::default(),
            timestamp_ms: None,
        };
        let expected_ts = 1_794_000_002_000 + u64::from(idx) * 200;
        let out = validator.validate_and_translate(fb);
        assert!(matches!(
            out,
            FlashblocksValidationOutcome::Accepted(ref ev)
                if matches!(
                    ev.as_ref(),
                    ChainFeedEvent::PreconfDelta {
                        chain: Chain::Optimism,
                        parent_block_hash,
                        payload_id,
                        preconf_index,
                        timestamp_ms,
                        ..
                    } if *parent_block_hash == parent_hash
                        && *payload_id == payload_a
                        && *preconf_index == idx
                        && *timestamp_ms == expected_ts
                )
        ));
    }

    // 3. Index == 10 exceeds 0..10 window -> W9152.
    assert!(matches!(
        validator.validate_and_translate(FlashblocksPayloadV1 {
            payload_id: payload_a,
            index: 10,
            base: None,
            diff: ExecutionPayloadFlashblockDeltaV1::default(),
            timestamp_ms: None,
        }),
        FlashblocksValidationOutcome::Discontinuity {
            code: DiagCode::W9152,
            ..
        }
    ));

    // 4. Restart with index 0, then switch payload_id on index 1 -> W9152.
    assert!(matches!(
        validator.validate_and_translate(FlashblocksPayloadV1 {
            payload_id: payload_a,
            index: 0,
            base: Some(make_op_base(parent_hash, 101, 1_794_000_002)),
            diff: ExecutionPayloadFlashblockDeltaV1::default(),
            timestamp_ms: None,
        }),
        FlashblocksValidationOutcome::Accepted(_)
    ));
    assert!(matches!(
        validator.validate_and_translate(FlashblocksPayloadV1 {
            payload_id: payload_b,
            index: 1,
            base: None,
            diff: ExecutionPayloadFlashblockDeltaV1::default(),
            timestamp_ms: None,
        }),
        FlashblocksValidationOutcome::Discontinuity {
            code: DiagCode::W9152,
            ..
        }
    ));

    // 5. Short 8-byte PayloadId JSON deserialization (real OP Flashblocks wire format).
    let raw_json = format!(
        r#"{{"payload_id":"0x0102030405060708","index":0,"base":{{"parent_hash":"{parent_hash:#x}","block_number":"0x65","gas_limit":"0x1c9c380","timestamp":"0x6af2a802","base_fee_per_gas":"0xf4240","prev_randao":"0x2222222222222222222222222222222222222222222222222222222222222222"}},"diff":{{"state_root":"0x0000000000000000000000000000000000000000000000000000000000000000","block_hash":"0x0000000000000000000000000000000000000000000000000000000000000000","gas_used":"0x5208","transactions":[]}}}}"#
    );
    let parsed = parse_flashblock_json(raw_json.as_bytes()).expect("parse 8-byte payload_id JSON");
    assert_eq!(parsed.index, 0);
    assert_eq!(
        parsed.payload_id.as_slice().get(24..),
        Some([1, 2, 3, 4, 5, 6, 7, 8].as_slice())
    );
    assert!(parsed.requires_local_evm2_derivation());
}

fn build_loopback_flashblock_frames(
    parent_hash: B256,
    payload_id: B256,
    block_ts: u64,
    raw_tx_0: Bytes,
    raw_tx_1: Bytes,
) -> Vec<String> {
    vec![
        serde_json::to_string(&FlashblocksPayloadV1 {
            payload_id,
            index: 0,
            base: Some(make_op_base(parent_hash, 130_000_001, block_ts + 2)),
            diff: ExecutionPayloadFlashblockDeltaV1 {
                transactions: vec![raw_tx_0],
                ..Default::default()
            },
            timestamp_ms: Some((block_ts + 2) * 1_000),
        })
        .expect("json fb0"),
        serde_json::to_string(&FlashblocksPayloadV1 {
            payload_id,
            index: 1,
            base: None,
            diff: ExecutionPayloadFlashblockDeltaV1 {
                transactions: vec![raw_tx_1],
                ..Default::default()
            },
            timestamp_ms: Some((block_ts + 2) * 1_000 + 200),
        })
        .expect("json fb1"),
        serde_json::to_string(&FlashblocksPayloadV1 {
            payload_id,
            index: 5,
            base: None,
            diff: ExecutionPayloadFlashblockDeltaV1::default(),
            timestamp_ms: None,
        })
        .expect("json fb_gap"),
    ]
}

fn assert_flashblock_applied(
    res: &FlashblocksApplyResult,
    expected_index: u32,
    expected_tx_count: usize,
) {
    assert!(matches!(
        res,
        FlashblocksApplyResult::Applied { outcome, .. }
            if matches!(
                outcome.as_ref(),
                ChainEventOutcome::PreconfProcessed {
                    outcome: PreconfApplyOutcome::Applied { preconf_index, tx_count, .. },
                    warning: None,
                } if *preconf_index == expected_index && *tx_count == expected_tx_count
            )
    ));
}

#[tokio::test]
async fn flashblocks_loopback_ws_drives_local_evm2_overlay_without_advancing_finished_height() {
    let recipient = Address::repeat_byte(0x7e);
    let (sender, raw_tx_0) = sign_op_eip1559_transfer(7, 0, recipient, U256::from(10_000u64));
    let (_sender2, raw_tx_1) = sign_op_eip1559_transfer(7, 1, recipient, U256::from(25_000u64));

    let parent_hash = B256::repeat_byte(0x41);
    let block_ts: u64 = 1_794_000_000;
    let genesis_ref = BlockRef {
        chain: Chain::Optimism,
        number: 130_000_000,
        hash: parent_hash,
        parent_hash: B256::repeat_byte(0x40),
        state_root: B256::repeat_byte(0x42),
        timestamp: block_ts,
    };

    let dir = TempDir::new().expect("tempdir");
    let cfg = OpExExConfig::new(dir.path(), None);
    let mut sentinel = build_seeded_op_sentinel(genesis_ref, sender, recipient, &cfg);

    let payload_id = B256::repeat_byte(0xc1);
    let server_frames =
        build_loopback_flashblock_frames(parent_hash, payload_id, block_ts, raw_tx_0, raw_tx_1);

    let (ws_cfg, server_task) = spawn_loopback_flashblocks_server(server_frames).await;
    let (tx, mut rx) = mpsc::channel(16);
    let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let delivered = stream_flashblocks_once(&ws_cfg, &tx, &mut shutdown_rx)
        .await
        .expect("stream loopback flashblocks");
    assert_eq!(delivered, 3);
    server_task.await.expect("server join");

    let mut validator = FlashblocksSequenceValidator::new(genesis_ref.number, genesis_ref.hash);

    // Apply subblock 0 & 1 via local `evm2` derive_subblock_overlay, then gap -> W9152.
    let res0 = apply_flashblock_to_sentinel(
        &mut validator,
        &mut sentinel,
        rx.recv().await.expect("fb0"),
        block_ts + 2,
    )
    .await
    .expect("apply fb0");
    assert_flashblock_applied(&res0, 0, 1);
    assert_eq!(sentinel.overlay_pin().preconf_index, Some(0));

    let res1 = apply_flashblock_to_sentinel(
        &mut validator,
        &mut sentinel,
        rx.recv().await.expect("fb1"),
        block_ts + 2,
    )
    .await
    .expect("apply fb1");
    assert_flashblock_applied(&res1, 1, 1);
    assert_eq!(sentinel.overlay_pin().preconf_index, Some(1));

    let res_gap = apply_flashblock_to_sentinel(
        &mut validator,
        &mut sentinel,
        rx.recv().await.expect("fb_gap"),
        block_ts + 3,
    )
    .await
    .expect("apply gap");
    assert!(matches!(
        res_gap,
        FlashblocksApplyResult::Discontinuity {
            code: DiagCode::W9152,
            ..
        }
    ));

    // Verify canonical checkpoint & FinishedHeight NEVER advanced from 200ms Flashblocks.
    drop(sentinel);
    let reopened = SentinelStateStore::open(cfg.sentinel_db_path()).expect("reopen");
    let ckpt = reopened
        .load_checkpoint(Chain::Optimism.chain_id().0)
        .expect("load ckpt")
        .expect("ckpt present");
    assert_eq!(ckpt.block_number, 130_000_000);
    assert_eq!(ckpt.finished_height, 130_000_000);
}

#[test]
fn op_indexer_advances_finished_height_strictly_on_canonical_commit_never_preconf_or_revert() {
    let block_ts: u64 = 1_794_000_000;
    let genesis_ref = BlockRef {
        chain: Chain::Optimism,
        number: 130_000_000,
        hash: B256::repeat_byte(0x41),
        parent_hash: B256::repeat_byte(0x40),
        state_root: B256::repeat_byte(0x42),
        timestamp: block_ts,
    };

    let idx_dir = TempDir::new().expect("idx dir");
    let idx_cfg = ExExIndexerConfig::new(Chain::Optimism, idx_dir.path());
    let mut indexer = ExExIndexerEngine::open(
        idx_cfg,
        empty_pool_snapshot(genesis_ref).expect("empty op snapshot"),
        None,
    )
    .expect("open OP indexer");

    let preconf_step = indexer
        .process_event(ChainFeedEvent::PreconfDelta {
            chain: Chain::Optimism,
            parent_block_hash: genesis_ref.hash,
            payload_id: B256::repeat_byte(0xc1),
            preconf_index: 0,
            timestamp_ms: (block_ts + 2) * 1_000,
            txs_raw_rlp: Vec::new(),
        })
        .expect("process PreconfDelta in indexer");
    assert_eq!(
        preconf_step.finished_height_to_emit, None,
        "PreconfDelta MUST NEVER advance canonical FinishedHeight"
    );

    let next_block = make_op_block(130_000_001, genesis_ref.hash, block_ts + 2, Vec::new());
    let next_hash = next_block.hash();
    let next_chain = Arc::new(RethChain::<OpPrimitives>::new(
        vec![next_block],
        ExecutionOutcome::new(
            BundleState::default(),
            vec![Vec::new()],
            130_000_001,
            Vec::new(),
        ),
        BTreeMap::new(),
    ));
    let commit_event = translate_op_notification_with_lookup(
        &ExExNotification::ChainCommitted {
            new: Arc::clone(&next_chain),
        },
        |_, _| None,
    );
    let commit_step = indexer
        .process_event(commit_event)
        .expect("commit 2s canonical block");
    assert_eq!(commit_step.finished_height_to_emit, Some(130_000_001));
    assert_eq!(
        checkpoint_to_exex_head(&commit_step.checkpoint).block,
        BlockNumHash::new(130_000_001, next_hash)
    );

    let revert_event = translate_op_notification_with_lookup(
        &ExExNotification::ChainReverted { old: next_chain },
        |_, _| Some(genesis_ref),
    );
    let revert_step = indexer
        .process_event(revert_event)
        .expect("revert canonical block");
    assert_eq!(
        revert_step.finished_height_to_emit, None,
        "CanonicalReverted MUST NEVER emit or advance FinishedHeight"
    );
    assert_eq!(revert_step.checkpoint.block_number, 130_000_000);
}

#[test]
fn op_host_config_validates_ws_scheme_and_canonical_commit_flushes_flashblocks_validator() {
    assert!(FlashblocksWsConfig::parse("wss://op-mainnet-fb-ws-pub.optimism.io/ws").is_ok());
    assert!(FlashblocksWsConfig::parse("ws://127.0.0.1:9546").is_ok());
    assert!(FlashblocksWsConfig::parse("https://invalid.example").is_err());

    let dir = TempDir::new().expect("tempdir");
    let args = OpHpmArgs {
        data_dir: dir.path().to_path_buf(),
        ..Default::default()
    };
    let cfg = OpExExConfig::from_args(&args).expect("build OP config from args");
    assert!(cfg.flashblocks.is_some());
    assert_eq!(
        cfg.protect_policy.custody_tier,
        hpm_exex_core::GuardianCustodyTier::Tier0UnsignedWebhook
    );

    let tip0 = B256::repeat_byte(0x10);
    let tip1 = B256::repeat_byte(0x20);
    let payload_id = B256::repeat_byte(0x30);
    let mut validator = FlashblocksSequenceValidator::new(100, tip0);

    let fb0 = FlashblocksPayloadV1 {
        payload_id,
        index: 0,
        base: Some(make_op_base(tip0, 101, 1_794_000_002)),
        diff: ExecutionPayloadFlashblockDeltaV1::default(),
        timestamp_ms: None,
    };
    assert!(matches!(
        validator.validate_and_translate(fb0),
        FlashblocksValidationOutcome::Accepted(_)
    ));
    assert_eq!(validator.last_applied_index(), Some(0));

    validator.on_canonical_committed(101, tip1);
    assert_eq!(validator.canonical_block_number(), 101);
    assert_eq!(validator.canonical_block_hash(), tip1);
    assert_eq!(validator.active_payload_id(), None);
    assert_eq!(validator.last_applied_index(), None);

    let stale_fb1 = FlashblocksPayloadV1 {
        payload_id,
        index: 1,
        base: None,
        diff: ExecutionPayloadFlashblockDeltaV1::default(),
        timestamp_ms: None,
    };
    assert!(matches!(
        validator.validate_and_translate(stale_fb1),
        FlashblocksValidationOutcome::Discontinuity {
            code: DiagCode::W9152,
            ..
        }
    ));
}

fn sign_op_eip1559_call(
    key_seed: u8,
    nonce: u64,
    to: Address,
    input: Bytes,
    gas_limit: u64,
    max_fee_per_gas: u128,
) -> (Address, B256, Bytes) {
    let mut key_bytes = [0u8; 32];
    if let Some(last) = key_bytes.last_mut() {
        *last = key_seed.max(1);
    }
    let signing_key = SigningKey::from_slice(&key_bytes).expect("valid test secp256k1 key");
    let verifying_key = signing_key.verifying_key();
    let uncompressed = verifying_key.to_encoded_point(false);
    let pubkey_tail = uncompressed
        .as_bytes()
        .get(1..)
        .expect("uncompressed point");
    let pubkey_hash = keccak256(pubkey_tail);
    let sender = Address::from_slice(pubkey_hash.as_slice().get(12..).expect("20B addr"));

    let tx = TxEip1559 {
        chain_id: Chain::Optimism.chain_id().0,
        nonce,
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas: 100_000_000.min(max_fee_per_gas),
        to: TxKind::Call(to),
        value: U256::ZERO,
        access_list: AccessList::default(),
        input,
    };
    let sighash = tx.signature_hash();
    let (sig, recid) = signing_key
        .sign_prehash_recoverable(sighash.as_slice())
        .expect("sign prehash");
    let raw_sig = sig.to_bytes();
    let r = U256::from_be_slice(raw_sig.as_slice().get(..32).expect("r bytes"));
    let s = U256::from_be_slice(raw_sig.as_slice().get(32..).expect("s bytes"));
    let alloy_sig = Signature::new(r, s, recid.is_y_odd());
    let signed = tx.into_signed(alloy_sig);
    let tx_hash = *signed.hash();
    let envelope = OpTxEnvelope::Eip1559(signed);
    (sender, tx_hash, Bytes::from(envelope.encoded_2718()))
}

/// Minimal EVM bytecode:
/// - If `CALLDATASIZE == 36` (`balanceOf(address)`), returns `SLOAD(0)`.
/// - Otherwise writes `SSTORE(0, CALLDATALOAD(0))` (and if `CALLDATASIZE >= 64`, also writes
///   `SSTORE(EIP1967_IMPLEMENTATION_SLOT, CALLDATALOAD(32))`).
fn mock_drain_and_upgrade_token_bytecode() -> Bytes {
    let mut code = Vec::new();
    // If CALLDATASIZE == 36 (`balanceOf(address)`), jump to `ret_off`.
    code.extend_from_slice(&[0x36, 0x60, 0x24, 0x14, 0x60]);
    let ret_off_pos = code.len();
    code.push(0x00);
    code.push(0x57);
    // SSTORE(0, CALLDATALOAD(0))
    code.extend_from_slice(&[0x60, 0x00, 0x35, 0x60, 0x00, 0x55]);
    // If CALLDATASIZE < 64, jump to `stop_off`.
    code.extend_from_slice(&[0x36, 0x60, 0x40, 0x10, 0x60]);
    let stop_off_pos = code.len();
    code.push(0x00);
    code.push(0x57);
    // SSTORE(EIP1967_IMPLEMENTATION_SLOT, CALLDATALOAD(32))
    code.extend_from_slice(&[0x60, 0x20, 0x35, 0x7f]);
    code.extend_from_slice(EIP1967_IMPLEMENTATION_SLOT.as_slice());
    code.push(0x55);
    // JUMPDEST; STOP
    let stop_off = u8::try_from(code.len()).expect("bytecode fits in u8");
    code.extend_from_slice(&[0x5b, 0x00]);
    // JUMPDEST; RETURN SLOAD(0)
    let ret_off = u8::try_from(code.len()).expect("bytecode fits in u8");
    code.extend_from_slice(&[
        0x5b, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ]);
    if let Some(slot) = code.get_mut(stop_off_pos) {
        *slot = stop_off;
    }
    if let Some(slot) = code.get_mut(ret_off_pos) {
        *slot = ret_off;
    }
    Bytes::from(code)
}

/// Minimal EVM bytecode storing `(TIMESTAMP, BASEFEE, PREVRANDAO, COINBASE)` at slots
/// `(s, s+1, s+2, s+3)` where `s = CALLDATALOAD(0)`.
fn block_env_probe_bytecode() -> Bytes {
    Bytes::from_static(&[
        0x60, 0x00, 0x35, // PUSH1 0; CALLDATALOAD -> [s]
        0x42, 0x81, 0x55, // TIMESTAMP; DUP2; SSTORE -> sstore(s, ts)
        0x60, 0x01, 0x01, // PUSH1 1; ADD -> [s+1]
        0x48, 0x81, 0x55, // BASEFEE; DUP2; SSTORE -> sstore(s+1, basefee)
        0x60, 0x01, 0x01, // PUSH1 1; ADD -> [s+2]
        0x44, 0x81, 0x55, // PREVRANDAO; DUP2; SSTORE -> sstore(s+2, prevrandao)
        0x60, 0x01, 0x01, // PUSH1 1; ADD -> [s+3]
        0x41, 0x81, 0x55, // COINBASE; DUP2; SSTORE -> sstore(s+3, coinbase)
        0x00, // STOP
    ])
}

/// Minimal EIP-4788 stub storing `CALLDATALOAD(0)` at slot 0 and `TIMESTAMP` at slot 1.
fn beacon_roots_stub_bytecode() -> Bytes {
    Bytes::from_static(&[
        0x60, 0x00, 0x35, 0x60, 0x00, 0x55, // sstore(0, calldataload(0))
        0x42, 0x60, 0x01, 0x55, // sstore(1, timestamp)
        0x00,
    ])
}

fn build_test_hot_exit_plan(
    position_key: B256,
    holder: Address,
    genesis_ref: BlockRef,
) -> HotExitPlan {
    let mut plan = HotExitPlan {
        key: HotExitCacheKey::new(position_key, 10_000),
        chain: Chain::Optimism,
        holder,
        custody_tier: hpm_exex_core::GuardianCustodyTier::Tier0UnsignedWebhook,
        pinned_block_number: genesis_ref.number,
        pinned_block_hash: genesis_ref.hash,
        snapshot_generation: 0,
        exit_sink_asset: Address::repeat_byte(0xaa),
        expected_gas_units: 180_000,
        estimated_slippage_base: U256::from(5_000_000u64),
        expected_net_output_base: U256::from(990_000_000_000u64),
        min_amount_out_base: U256::from(950_000_000_000u64),
        representative_tx_rlp: Bytes::from_static(&[0x02, 0xc0]),
        #[expect(
            clippy::default_trait_access,
            reason = "roaring::RoaringBitmap is transitive via hpm-exex-sentinel"
        )]
        touched_pool_ids: Default::default(),
        has_native_arg_bounds: true,
        precondition_call: None,
        steps: vec![HotExitCallStep {
            target: Address::repeat_byte(0xbb),
            selector: Some([0x2e, 0x1a, 0x7d, 0x4d]),
            calldata: Bytes::from_static(&[0x2e, 0x1a, 0x7d, 0x4d]),
            native_value: U256::ZERO,
            is_static: false,
        }],
        plan_digest: B256::ZERO,
    };
    plan.refresh_digest();
    plan
}

fn build_drain_sentinel_fixture(
    dir: &TempDir,
    genesis_ref: BlockRef,
    caller: Address,
    holder: Address,
    pool_addr: Address,
    token_addr: Address,
    position_key: B256,
) -> (SentinelEngine, OpSentinelEvalConfig) {
    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_contract(
        token_addr,
        mock_drain_and_upgrade_token_bytecode().as_ref(),
        U256::ZERO,
        1,
    );
    snap.insert_storage(token_addr, U256::ZERO, U256::from(1_000_000_000_000u64));
    let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

    let pin = OverlayPin::from_block_ref(genesis_ref, 1_000_000, B256::repeat_byte(0x55), 0);
    let overlay = StateOverlayStack::new(pin, CanonicalStateReader::InMemoryFixture(db));

    let cfg = OpExExConfig::new(dir.path(), None);
    let state_store = SentinelStateStore::open(cfg.sentinel_db_path()).expect("open store");
    state_store
        .save_checkpoint(&ExExCheckpoint {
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
        })
        .expect("seed checkpoint");

    let mut policy = default_optimism_protect_policy();
    policy.triggers.pool_reserve_drain = Some(PoolReserveDrainRule {
        max_reserve_drain_bps: 1_500,
    });

    let mut watchlist = WatchlistRegistry::new(Chain::Optimism);
    watchlist.watch_pool(pool_addr);
    watchlist.watch_token(token_addr);
    watchlist.watch_protocol_or_proxy(token_addr);

    let mut engine = SentinelEngine::new(
        overlay,
        state_store,
        policy,
        watchlist,
        OnnxInferenceBackend::Disabled,
        GuardianDispatchTransport::Tier0UnsignedOnly,
    )
    .expect("construct SentinelEngine");
    engine
        .upsert_hot_exit_plan(build_test_hot_exit_plan(position_key, holder, genesis_ref))
        .expect("upsert hot exit plan");

    let eval_cfg = OpSentinelEvalConfig {
        monitored_positions: vec![OpMonitoredPosition {
            position_key,
            holder,
            probes: vec![PositionStateProbe::PoolTokenBalance {
                pool: pool_addr,
                token: token_addr,
                fallback_storage_slot: None,
                position_share_bps: 10_000,
                unit_price_base_num: U256::from(1u64),
                unit_price_base_den: U256::from(1u64),
            }],
            forgone_yield_base: U256::from(100_000u64),
            reentry_gas_limit: 180_000,
        }],
        ..OpSentinelEvalConfig::default()
    };

    (engine, eval_cfg)
}

#[tokio::test]
async fn w2_01_flashblock_candidate_tx_drives_live_sentinel_to_tier0_webhook_intent() {
    let dir = TempDir::new().expect("tempdir");
    let block_ts: u64 = 1_794_000_000;
    let genesis_ref = BlockRef {
        chain: Chain::Optimism,
        number: 130_000_000,
        hash: B256::repeat_byte(0x41),
        parent_hash: B256::repeat_byte(0x40),
        state_root: B256::repeat_byte(0x42),
        timestamp: block_ts,
    };
    let pool_addr = Address::repeat_byte(0x70);
    let token_addr = Address::repeat_byte(0x71);
    let holder = Address::repeat_byte(0x72);
    let position_key = B256::repeat_byte(0x73);

    let drain_calldata =
        Bytes::copy_from_slice(&U256::from(400_000_000_000u64).to_be_bytes::<32>());
    let (caller, tx_hash, raw_tx) =
        sign_op_eip1559_call(9, 0, token_addr, drain_calldata, 200_000, 2_000_000_000);

    let (mut sentinel, eval_cfg) = build_drain_sentinel_fixture(
        &dir,
        genesis_ref,
        caller,
        holder,
        pool_addr,
        token_addr,
        position_key,
    );
    let mut validator = FlashblocksSequenceValidator::new_with_timestamp(
        genesis_ref.number,
        genesis_ref.hash,
        block_ts,
        Some(block_ts * 1_000),
    );

    let fb0 = FlashblocksPayloadV1 {
        payload_id: B256::repeat_byte(0xd1),
        index: 0,
        base: Some(make_op_base(genesis_ref.hash, 130_000_001, block_ts + 2)),
        diff: ExecutionPayloadFlashblockDeltaV1 {
            transactions: vec![raw_tx],
            ..Default::default()
        },
        timestamp_ms: Some((block_ts + 2) * 1_000),
    };

    let apply_res = apply_flashblock_to_sentinel_with_eval(
        &mut validator,
        &mut sentinel,
        fb0,
        block_ts + 2,
        &eval_cfg,
    )
    .await
    .expect("apply flashblock with live Sentinel pipeline");

    let eval_records = match apply_res {
        FlashblocksApplyResult::Applied { eval_records, .. } => eval_records,
        FlashblocksApplyResult::Discontinuity { reason, .. } => {
            assert_eq!(reason, "", "unexpected discontinuity");
            Vec::new()
        }
    };
    assert_eq!(eval_records.len(), 1);
    let rec = eval_records.first().expect("one live evaluation record");
    assert_eq!(rec.tx_hash, tx_hash);
    assert_eq!(rec.position_key, position_key);
    assert!(
        matches!(
            &rec.outcome,
            CandidateEvalOutcome::DispatchedTier0Webhook {
                payload,
                inclusion_plan,
                ..
            } if payload.threat_tx_hash == Some(tx_hash.to_string())
                && inclusion_plan.rail == InclusionRail::OptimismFlashblocks200msPga
        ),
        "expected DispatchedTier0Webhook on OptimismFlashblocks200msPga, got {:?}",
        rec.outcome
    );
    assert_eq!(sentinel.tier0_sink().emitted().len(), 1);
}

#[tokio::test]
async fn w2_01_fired_indexer_risk_signal_drives_live_sentinel_pipeline() {
    let dir = TempDir::new().expect("tempdir");
    let block_ts: u64 = 1_794_000_000;
    let genesis_ref = BlockRef {
        chain: Chain::Optimism,
        number: 130_000_000,
        hash: B256::repeat_byte(0x51),
        parent_hash: B256::repeat_byte(0x50),
        state_root: B256::repeat_byte(0x52),
        timestamp: block_ts,
    };
    let pool_addr = Address::repeat_byte(0x80);
    let proxy_token = Address::repeat_byte(0x81);
    let holder = Address::repeat_byte(0x82);
    let position_key = B256::repeat_byte(0x83);

    let mut calldata = Vec::with_capacity(64);
    calldata.extend_from_slice(&U256::from(350_000_000_000u64).to_be_bytes::<32>());
    calldata.extend_from_slice(Address::repeat_byte(0xee).into_word().as_slice());
    let (caller, tx_hash, raw_tx) = sign_op_eip1559_call(
        11,
        0,
        proxy_token,
        Bytes::from(calldata),
        250_000,
        2_000_000_000,
    );

    let (mut sentinel, eval_cfg) = build_drain_sentinel_fixture(
        &dir,
        genesis_ref,
        caller,
        holder,
        pool_addr,
        proxy_token,
        position_key,
    );

    let signal = ProtocolRiskSignal {
        chain_id: Chain::Optimism.chain_id().0,
        block_number: 130_000_001,
        block_hash: B256Bytes::from(B256::repeat_byte(0x61)),
        tx_hash: B256Bytes::from(tx_hash),
        tx_index: 0,
        severity: RiskSeverity::Critical,
        kind: ProtocolRiskKind::ProxyImplementationChanged {
            contract: AddressBytes::from(proxy_token),
            proxy_kind: 0,
            old_impl: AddressBytes::from(Address::repeat_byte(0x01)),
            new_impl: AddressBytes::from(Address::repeat_byte(0xee)),
            old_codehash: B256Bytes::from(B256::repeat_byte(0x11)),
            new_codehash: B256Bytes::from(B256::repeat_byte(0x22)),
        },
    };
    let committed_tx = RawCommittedTx {
        tx_index: 0,
        tx_hash,
        sender: caller,
        to: Some(proxy_token),
        raw_eip2718: raw_tx,
        status_code: TxExecutionStatus::Succeeded,
        gas_used: 85_000,
    };

    let res = handle_op_indexer_event_with_sentinel(
        &mut sentinel,
        IndexerIpcEvent::ProtocolRiskSignal(signal),
        block_ts + 2,
        &eval_cfg,
        |h| (h == tx_hash).then(|| committed_tx.clone()),
    )
    .await
    .expect("handle indexer risk signal");

    assert!(matches!(
        res.indexer_outcome,
        IndexerEventOutcome::RiskSignalEvaluated {
            fired_trigger: Some(_)
        }
    ));
    assert_eq!(res.eval_records.len(), 1);
    let rec = res.eval_records.first().expect("risk-signal eval record");
    assert_eq!(rec.tx_hash, tx_hash);
    assert!(
        matches!(
            rec.outcome,
            CandidateEvalOutcome::DispatchedTier0Webhook { .. }
        ),
        "expected DispatchedTier0Webhook from fired risk signal, got {:?}",
        rec.outcome
    );
    assert_eq!(sentinel.tier0_sink().emitted().len(), 1);
}

#[tokio::test]
async fn w2_02_shared_bus_delivers_publisher_when_indexer_publishes_before_sentinel_subscribes() {
    let dir = TempDir::new().expect("tempdir");
    let publisher = Arc::new(
        SnapshotPublisher::new(SnapshotPublisherConfig::new(dir.path().join("snapshots")))
            .expect("create publisher"),
    );

    // Case 1: Indexer publishes BEFORE Sentinel subscribes.
    let bus_publish_first = SharedOpExExBus::new();
    bus_publish_first.publish_indexer(Arc::clone(&publisher));

    let mut late_rx = bus_publish_first.subscribe_publisher();
    let observed = late_rx.borrow_and_update().clone().expect(
        "late Sentinel subscriber MUST immediately receive already-published SnapshotPublisher",
    );
    assert!(Arc::ptr_eq(&observed, &publisher));

    // Case 2: Sentinel subscribes BEFORE Indexer publishes.
    let bus_subscribe_first = SharedOpExExBus::new();
    let mut early_rx = bus_subscribe_first.subscribe_publisher();
    assert!(early_rx.borrow().is_none());

    let pub_clone = Arc::clone(&publisher);
    let bus_clone = bus_subscribe_first.clone();
    let pub_task = tokio::spawn(async move {
        bus_clone.publish_indexer(pub_clone);
    });
    early_rx
        .changed()
        .await
        .expect("early subscriber wakes when indexer publishes");
    pub_task.await.expect("publish task");
    let observed_early = early_rx
        .borrow_and_update()
        .clone()
        .expect("publisher present after wakeup");
    assert!(Arc::ptr_eq(&observed_early, &publisher));
}

#[derive(Clone, Debug)]
struct StrictHashStateProvider {
    inner: MockEthProvider,
    allowed_hashes: HashSet<B256>,
    latest_called: Arc<AtomicBool>,
    expected_pin_hash: Option<B256>,
    expected_pin_observed: Arc<AtomicBool>,
}

impl StrictHashStateProvider {
    fn new(inner: MockEthProvider, allowed_hashes: impl IntoIterator<Item = B256>) -> Self {
        Self {
            inner,
            allowed_hashes: allowed_hashes.into_iter().collect(),
            latest_called: Arc::new(AtomicBool::new(false)),
            expected_pin_hash: None,
            expected_pin_observed: Arc::new(AtomicBool::new(false)),
        }
    }

    fn expecting_pin(mut self, hash: B256) -> Self {
        self.expected_pin_hash = Some(hash);
        self
    }
}

impl BlockHashReader for StrictHashStateProvider {
    fn block_hash(&self, number: u64) -> ProviderResult<Option<B256>> {
        self.inner.block_hash(number)
    }

    fn canonical_hashes_range(&self, start: u64, end: u64) -> ProviderResult<Vec<B256>> {
        self.inner.canonical_hashes_range(start, end)
    }
}

impl BlockNumReader for StrictHashStateProvider {
    fn chain_info(&self) -> ProviderResult<ChainInfo> {
        self.inner.chain_info()
    }

    fn best_block_number(&self) -> ProviderResult<u64> {
        self.inner.best_block_number()
    }

    fn last_block_number(&self) -> ProviderResult<u64> {
        self.inner.last_block_number()
    }

    fn block_number(&self, hash: B256) -> ProviderResult<Option<u64>> {
        self.inner.block_number(hash)
    }
}

impl BlockIdReader for StrictHashStateProvider {
    fn pending_block_num_hash(&self) -> ProviderResult<Option<BlockNumHash>> {
        self.inner.pending_block_num_hash()
    }

    fn safe_block_num_hash(&self) -> ProviderResult<Option<BlockNumHash>> {
        self.inner.safe_block_num_hash()
    }

    fn finalized_block_num_hash(&self) -> ProviderResult<Option<BlockNumHash>> {
        self.inner.finalized_block_num_hash()
    }
}

impl HeaderProvider for StrictHashStateProvider {
    type Header = Header;

    fn header(&self, block_hash: B256) -> ProviderResult<Option<Self::Header>> {
        self.inner.header(block_hash)
    }

    fn header_by_number(&self, num: u64) -> ProviderResult<Option<Self::Header>> {
        self.inner.header_by_number(num)
    }

    fn headers_range(&self, range: impl RangeBounds<u64>) -> ProviderResult<Vec<Self::Header>> {
        self.inner.headers_range(range)
    }

    fn sealed_header(&self, number: u64) -> ProviderResult<Option<SealedHeader<Self::Header>>> {
        self.inner.sealed_header(number)
    }

    fn sealed_headers_while(
        &self,
        range: impl RangeBounds<u64>,
        predicate: impl FnMut(&SealedHeader<Self::Header>) -> bool,
    ) -> ProviderResult<Vec<SealedHeader<Self::Header>>> {
        self.inner.sealed_headers_while(range, predicate)
    }
}

impl StateProviderFactory for StrictHashStateProvider {
    type Primitives = <MockEthProvider as StateProviderFactory>::Primitives;

    fn latest(&self) -> ProviderResult<StateProviderBox> {
        self.latest_called.store(true, Ordering::SeqCst);
        self.inner.latest()
    }

    fn state_with_block_appended(
        &self,
        parent_hash: B256,
        block: ExecutedBlock<Self::Primitives>,
    ) -> ProviderResult<StateProviderBox> {
        self.inner.state_with_block_appended(parent_hash, block)
    }

    fn state_by_block_number_or_tag(
        &self,
        number_or_tag: BlockNumberOrTag,
    ) -> ProviderResult<StateProviderBox> {
        self.inner.state_by_block_number_or_tag(number_or_tag)
    }

    fn history_by_block_number(&self, block: u64) -> ProviderResult<StateProviderBox> {
        self.inner.history_by_block_number(block)
    }

    fn history_by_block_hash(&self, block: B256) -> ProviderResult<StateProviderBox> {
        self.state_by_block_hash(block)
    }

    fn state_by_block_hash(&self, block: B256) -> ProviderResult<StateProviderBox> {
        if !self.allowed_hashes.contains(&block) {
            return Err(ProviderError::BlockHashNotFound(block));
        }
        if self.expected_pin_hash == Some(block) {
            self.expected_pin_observed.store(true, Ordering::SeqCst);
        }
        self.inner.state_by_block_hash(block)
    }

    fn pending(&self) -> ProviderResult<StateProviderBox> {
        self.inner.pending()
    }

    fn pending_state_by_hash(&self, block_hash: B256) -> ProviderResult<Option<StateProviderBox>> {
        self.inner.pending_state_by_hash(block_hash)
    }

    fn maybe_pending(&self) -> ProviderResult<Option<StateProviderBox>> {
        self.inner.maybe_pending()
    }
}

#[test]
fn w2_03_mdbx_pin_fails_closed_when_historical_state_unavailable() {
    let latest_hash = B256::repeat_byte(0x99);
    let missing_historical_hash = B256::repeat_byte(0x12);
    let mock = MockEthProvider::default();
    mock.add_header(
        latest_hash,
        Header {
            number: 130_000_050,
            ..Default::default()
        },
    );
    let provider = StrictHashStateProvider::new(mock, [latest_hash]);

    let err = pin_canonical_mdbx_reader(
        &provider,
        Chain::Optimism,
        130_000_000,
        missing_historical_hash,
    )
    .expect_err("missing historical MDBX state MUST fail closed");

    assert!(matches!(
        err,
        MdbxBridgeError::ProviderPin {
            block_number: 130_000_000,
            block_hash,
            ..
        } if block_hash == missing_historical_hash
    ));
    assert!(
        !provider.latest_called.load(Ordering::SeqCst),
        "pin_canonical_mdbx_reader MUST NEVER fall back to provider.latest()"
    );
}

fn build_three_block_op_batch_with_reverts(
    parent_hash: B256,
    base_ts: u64,
    contract: Address,
) -> (Arc<RethChain<OpPrimitives>>, [B256; 3]) {
    let b1 = make_op_block(101, parent_hash, base_ts + 2, Vec::new());
    let h1 = b1.hash();
    let b2 = make_op_block(102, h1, base_ts + 4, Vec::new());
    let h2 = b2.hash();
    let b3 = make_op_block(103, h2, base_ts + 6, Vec::new());
    let h3 = b3.hash();

    let mut bundle = BundleState::default();
    let mut slots = RevmHashMap::default();
    slots.insert(
        U256::from(1u64),
        StorageSlot::new_changed(U256::ZERO, U256::from(33u64)),
    );
    let info = AccountInfo::new(
        U256::ZERO,
        1,
        KECCAK256_EMPTY,
        revm::bytecode::Bytecode::default(),
    );
    bundle.state.insert(
        contract,
        BundleAccount {
            info: Some(info.clone()),
            original_info: Some(info),
            storage: slots,
            status: AccountStatus::Changed,
        },
    );

    let mk_rev = |prev: u64| {
        let mut s = RevmHashMap::default();
        s.insert(U256::from(1u64), RevertToSlot::Some(U256::from(prev)));
        vec![(
            contract,
            AccountRevert {
                account: AccountInfoRevert::DoNothing,
                storage: s,
                previous_status: AccountStatus::Changed,
                wipe_storage: false,
            },
        )]
    };
    bundle.reverts = Reverts::new(vec![mk_rev(0), mk_rev(11), mk_rev(22)]);

    let outcome = ExecutionOutcome::new(
        bundle,
        vec![Vec::new(), Vec::new(), Vec::new()],
        101,
        Vec::new(),
    );
    let chain = Arc::new(RethChain::<OpPrimitives>::new(
        vec![b1, b2, b3],
        outcome,
        BTreeMap::new(),
    ));
    (chain, [h1, h2, h3])
}

#[test]
fn w2_05a_per_block_transitions_parent_prestate_pin_and_group_commit_barrier() {
    let base_ts: u64 = 1_794_000_000;
    let parent_hash = B256::repeat_byte(0x41);
    let contract = Address::repeat_byte(0x90);
    let genesis_ref = BlockRef {
        chain: Chain::Optimism,
        number: 100,
        hash: parent_hash,
        parent_hash: B256::repeat_byte(0x40),
        state_root: B256::repeat_byte(0x42),
        timestamp: base_ts,
    };

    let (chain, [_h1, h2, h3]) =
        build_three_block_op_batch_with_reverts(parent_hash, base_ts, contract);

    let transitions = extract_op_block_transitions(&chain).expect("extract per-block transitions");
    assert_eq!(transitions.len(), 3);
    let expected_pairs = [(101u64, 0u64, 11u64), (102, 11, 22), (103, 22, 33)];
    for (tr, (blk_num, prev_v, next_v)) in transitions.iter().zip(expected_pairs) {
        assert_eq!(tr.frame.header.number, blk_num);
        let slot_diff = tr
            .diff
            .storage_diffs
            .first()
            .expect("each block preserves exact slot delta");
        assert_eq!(slot_diff.prev_value, U256::from(prev_v));
        assert_eq!(slot_diff.next_value, U256::from(next_v));
    }

    let notif = ExExNotification::ChainCommitted { new: chain };
    assert_eq!(indexer_prestate_pin(&notif), (100, parent_hash));

    // Provider ONLY allows pinning parent block 100 (and FAILS on tip 103!).
    let mock = MockEthProvider::default();
    mock.add_header(
        parent_hash,
        Header {
            number: 100,
            timestamp: base_ts,
            ..Default::default()
        },
    );
    let provider = StrictHashStateProvider::new(mock, [parent_hash]).expecting_pin(parent_hash);

    let idx_dir = TempDir::new().expect("idx dir");
    let mut idx_cfg = ExExIndexerConfig::new(Chain::Optimism, idx_dir.path());
    idx_cfg.wal_durability_policy = WalDurabilityPolicy::GroupCommit {
        fsync_every_blocks: 2,
    };
    let mut engine = ExExIndexerEngine::open(
        idx_cfg,
        empty_pool_snapshot(genesis_ref).expect("empty snap"),
        None,
    )
    .expect("open indexer");

    let finished = process_op_indexer_notification(&mut engine, &provider, &notif)
        .expect("process 3-block batch");
    assert!(
        provider.expected_pin_observed.load(Ordering::SeqCst),
        "Channel-3 prestate reader MUST pin parent block 100 (NOT tip 103!)"
    );
    assert_eq!(
        finished,
        Some(BlockNumHash::new(102, h2)),
        "GroupCommit(2) over blocks 101..=103 MUST emit mid-batch durable barrier (102, h2), NOT tip (103, h3)!"
    );

    let flushed = engine.flush_durable_block().expect("flush durable");
    assert_eq!(flushed, Some((103, h3)));
}

fn constant_u8_return_bytecode(val: u8) -> Bytes {
    Bytes::from(vec![
        0x60, val, // PUSH1 val
        0x60, 0x00, // PUSH1 0
        0x52, // MSTORE
        0x60, 0x20, // PUSH1 32
        0x60, 0x00, // PUSH1 0
        0xf3, // RETURN
    ])
}

/// Minimal `UniV2` `getReserves()` stub returning `(sload(0), sload(1), sload(2))`.
fn mock_univ2_get_reserves_bytecode() -> Bytes {
    Bytes::from_static(&[
        0x60, 0x00, 0x54, 0x60, 0x00, 0x52, // mstore(0, sload(0))
        0x60, 0x01, 0x54, 0x60, 0x20, 0x52, // mstore(32, sload(1))
        0x60, 0x02, 0x54, 0x60, 0x40, 0x52, // mstore(64, sload(2))
        0x60, 0x60, 0x60, 0x00, 0xf3, // return(0, 96)
    ])
}

fn seed_mock_univ2_mdbx_provider(
    head_ref: BlockRef,
    token0: Address,
    token1: Address,
    pool: Address,
) -> MockEthProvider {
    let mock = MockEthProvider::default();
    mock.add_header(
        head_ref.hash,
        Header {
            number: head_ref.number,
            parent_hash: head_ref.parent_hash,
            state_root: head_ref.state_root,
            timestamp: head_ref.timestamp,
            ..Default::default()
        },
    );
    mock.add_account(
        token0,
        ExtendedAccount::new(1, U256::ZERO).with_bytecode(constant_u8_return_bytecode(6)),
    );
    mock.add_account(
        token1,
        ExtendedAccount::new(1, U256::ZERO).with_bytecode(constant_u8_return_bytecode(18)),
    );
    mock.add_account(
        pool,
        ExtendedAccount::new(1, U256::ZERO)
            .with_bytecode(mock_univ2_get_reserves_bytecode())
            .extend_storage([
                (B256::from(U256::from(0u64)), U256::from(500_000_000u64)),
                (
                    B256::from(U256::from(1u64)),
                    U256::from(250_000_000_000_000_000_000u128),
                ),
                (B256::from(U256::from(2u64)), U256::from(head_ref.timestamp)),
            ]),
    );
    mock
}

#[test]
fn w2_05b_bootstrap_existing_pools_via_seed_snapshot_and_manifest_mdbx_hydration() {
    let block_ts: u64 = 1_794_000_000;
    let head_hash = B256::repeat_byte(0x41);
    let head_ref = BlockRef {
        chain: Chain::Optimism,
        number: 130_000_000,
        hash: head_hash,
        parent_hash: B256::repeat_byte(0x40),
        state_root: B256::repeat_byte(0x42),
        timestamp: block_ts,
    };

    let token0 = Address::repeat_byte(0x21);
    let token1 = Address::repeat_byte(0x22);
    let pool = Address::repeat_byte(0x23);
    let mock = seed_mock_univ2_mdbx_provider(head_ref, token0, token1, pool);

    // Subtest 1: Manifest-seeded pool hydration from live MDBX state on fresh data dir.
    let dir_manifest = TempDir::new().expect("tempdir manifest");
    let manifest_path = dir_manifest.path().join("seed-pools.json");
    let manifest = OpPoolSeedManifest {
        pools: vec![OpPoolSeedEntry {
            address: pool,
            kind: "uni_v2".to_owned(),
            tokens: vec![token0, token1],
            factory: None,
            fee_ppm: Some(3_000),
            tick_spacing: None,
            is_stable: None,
        }],
    };
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");

    let args_manifest = OpHpmArgs {
        data_dir: dir_manifest.path().to_path_buf(),
        seed_pools_manifest: Some(manifest_path),
        ..Default::default()
    };
    let cfg_manifest = OpExExConfig::from_args(&args_manifest).expect("config from args");
    let reader = pin_canonical_mdbx_reader(&mock, Chain::Optimism, head_ref.number, head_hash)
        .expect("pin head reader");
    let hydrated_snap = bootstrap_op_initial_pools(&cfg_manifest, head_ref, &mock, Some(&reader))
        .expect("bootstrap pools from MDBX manifest");
    assert_eq!(hydrated_snap.uni_v2.addresses.len(), 1);
    assert_eq!(
        hydrated_snap.uni_v2.reserve0.first().copied(),
        Some(500_000_000u128)
    );
    assert_eq!(
        hydrated_snap.uni_v2.reserve1.first().copied(),
        Some(250_000_000_000_000_000_000u128)
    );

    // Subtest 2: Cold-start via `--hpm.seed-snapshot <PATH>` on a brand-new data directory.
    let seed_rkyv_path = dir_manifest.path().join("op-seed.rkyv");
    hydrated_snap
        .write_rkyv_file(&seed_rkyv_path)
        .expect("write seed rkyv");

    let dir_seed = TempDir::new().expect("tempdir seed");
    let args_seed = OpHpmArgs {
        data_dir: dir_seed.path().to_path_buf(),
        seed_snapshot: Some(seed_rkyv_path),
        ..Default::default()
    };
    let cfg_seed = OpExExConfig::from_args(&args_seed).expect("seed config");
    let seeded_snap =
        bootstrap_op_initial_pools(&cfg_seed, head_ref, &mock, None).expect("load seed snapshot");
    let idx_cfg = ExExIndexerConfig::new(Chain::Optimism, dir_seed.path());
    let engine = ExExIndexerEngine::open(idx_cfg, seeded_snap, None).expect("open seeded indexer");
    assert_eq!(engine.checkpoint().block_number, head_ref.number);
    assert_eq!(engine.working_pools().uni_v2.addresses.len(), 1);

    // Subtest 3: Wrong-chain seed snapshot MUST fail closed.
    let wrong_chain_path = dir_seed.path().join("base-seed.rkyv");
    let wrong_snap: PoolSnapshot = empty_pool_snapshot(BlockRef {
        chain: Chain::Base,
        ..head_ref
    })
    .expect("base snap");
    wrong_snap
        .write_rkyv_file(&wrong_chain_path)
        .expect("write base snap");
    let dir_wrong = TempDir::new().expect("tempdir wrong");
    let mut cfg_wrong = OpExExConfig::new(dir_wrong.path(), None);
    cfg_wrong.seed_snapshot = Some(wrong_chain_path);
    assert!(
        bootstrap_op_initial_pools(&cfg_wrong, head_ref, &mock, None).is_err(),
        "wrong-chain seed snapshot MUST fail closed"
    );
}

fn assert_probe_slots_match_base(
    accumulated: &hpm_sim::CoWStateDelta,
    probe_addr: Address,
    base: &ExecutionPayloadBaseV1,
) {
    let probe_storage = accumulated
        .storage
        .get(&probe_addr)
        .expect("probe storage recorded");
    for base_slot in [0u64, 10, 20] {
        assert_eq!(
            probe_storage.slots.get(&U256::from(base_slot)).copied(),
            Some(U256::from(base.timestamp)),
            "subblock slot {base_slot} MUST see exact announced timestamp (NEVER +2s shifted!)"
        );
        assert_eq!(
            probe_storage.slots.get(&U256::from(base_slot + 1)).copied(),
            Some(base.base_fee_per_gas),
            "subblock slot {base_slot} MUST see exact announced base_fee_per_gas"
        );
        assert_eq!(
            probe_storage.slots.get(&U256::from(base_slot + 2)).copied(),
            Some(U256::from_be_bytes(base.prev_randao.0)),
            "subblock slot {base_slot} MUST see exact announced prev_randao"
        );
        assert_eq!(
            probe_storage.slots.get(&U256::from(base_slot + 3)).copied(),
            Some(U256::from_be_slice(base.fee_recipient.as_slice())),
            "subblock slot {base_slot} MUST see exact announced fee_recipient"
        );
    }
}

async fn replay_flashblocks_0_1_2_through_sentinel(
    genesis_ref: BlockRef,
    pin: OverlayPin,
    snap: OfflineWitnessSnapshot,
    announced_base: &ExecutionPayloadBaseV1,
    txs: [Bytes; 3],
) {
    let dir = TempDir::new().expect("tempdir");
    let cfg = OpExExConfig::new(dir.path(), None);
    let state_store = SentinelStateStore::open(cfg.sentinel_db_path()).expect("open store");
    let overlay = StateOverlayStack::new(
        pin,
        CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        )),
    );
    let mut sentinel = SentinelEngine::new(
        overlay,
        state_store,
        default_optimism_protect_policy(),
        WatchlistRegistry::new(Chain::Optimism),
        OnnxInferenceBackend::Disabled,
        GuardianDispatchTransport::Tier0UnsignedOnly,
    )
    .expect("construct sentinel");
    let mut validator = FlashblocksSequenceValidator::new_with_timestamp(
        genesis_ref.number,
        genesis_ref.hash,
        genesis_ref.timestamp,
        Some(genesis_ref.timestamp * 1_000),
    );
    let payload_id = B256::repeat_byte(0xc7);
    let announced_base_fee = u64::try_from(announced_base.base_fee_per_gas).expect("u64 base fee");

    let [tx0, tx1, tx2] = txs;
    for (idx, tx_bytes) in [(0u32, tx0), (1, tx1), (2, tx2)] {
        let fb = FlashblocksPayloadV1 {
            payload_id,
            index: idx,
            base: (idx == 0).then(|| announced_base.clone()),
            diff: ExecutionPayloadFlashblockDeltaV1 {
                transactions: vec![tx_bytes],
                ..Default::default()
            },
            timestamp_ms: Some(announced_base.timestamp * 1_000 + u64::from(idx) * 200),
        };
        let res = apply_flashblock_to_sentinel(
            &mut validator,
            &mut sentinel,
            fb,
            announced_base.timestamp,
        )
        .await
        .expect("apply subblock");
        assert_flashblock_applied(&res, idx, 1);

        let active_base = validator
            .active_base()
            .expect("announced base MUST persist across subblocks 0, 1, 2");
        let sim = build_op_preconf_simulator(sentinel.overlay_pin(), active_base)
            .expect("build simulator for active base");
        assert_eq!(sim.timestamp(), announced_base.timestamp);
        assert_eq!(sim.base_fee(), announced_base_fee);
        assert_eq!(sim.prevrandao(), announced_base.prev_randao);
        assert_eq!(sim.beneficiary(), announced_base.fee_recipient);
    }
}

#[tokio::test]
async fn w2_06_flashblocks_announced_base_env_preserved_across_subblocks_0_1_2_with_system_context()
{
    let parent_ts: u64 = 1_794_000_000;
    let parent_hash = B256::repeat_byte(0x41);
    let genesis_ref = BlockRef {
        chain: Chain::Optimism,
        number: 130_000_000,
        hash: parent_hash,
        parent_hash: B256::repeat_byte(0x40),
        state_root: B256::repeat_byte(0x42),
        timestamp: parent_ts,
    };

    let probe_addr = Address::repeat_byte(0x66);
    let beacon_roots_addr = address!("000F3df6D732807Ef1319fB7B8bB8522d0Beac02");
    let announced_ts = parent_ts + 2;
    let announced_beacon_root = B256::repeat_byte(0xbe);
    let announced_base = ExecutionPayloadBaseV1 {
        parent_hash,
        fee_recipient: Address::repeat_byte(0xfe),
        block_number: 130_000_001,
        gas_limit: 45_000_000,
        timestamp: announced_ts,
        extra_data: Bytes::new(),
        base_fee_per_gas: U256::from(7_777_777u64),
        prev_randao: B256::repeat_byte(0xaa),
        parent_beacon_block_root: Some(announced_beacon_root),
    };

    let slot_arg = |s: u64| Bytes::copy_from_slice(&U256::from(s).to_be_bytes::<32>());
    let (sender, _, tx0) =
        sign_op_eip1559_call(13, 0, probe_addr, slot_arg(0), 200_000, 10_000_000_000);
    let (_, _, tx1) =
        sign_op_eip1559_call(13, 1, probe_addr, slot_arg(10), 200_000, 10_000_000_000);
    let (_, _, tx2) =
        sign_op_eip1559_call(13, 2, probe_addr, slot_arg(20), 200_000, 10_000_000_000);

    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(sender, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_contract(
        probe_addr,
        block_env_probe_bytecode().as_ref(),
        U256::ZERO,
        1,
    );
    snap.insert_contract(
        beacon_roots_addr,
        beacon_roots_stub_bytecode().as_ref(),
        U256::ZERO,
        1,
    );
    let db = OfflineWitnessDb::new(snap.clone(), WitnessMissPolicy::AllowEmptyAccountLookup);

    // Distinct parent canonical values (`base_fee = 1_000_000`, `prevrandao = 0x11`, `ts = parent_ts`).
    let pin = OverlayPin::from_block_ref(genesis_ref, 1_000_000, B256::repeat_byte(0x11), 0);

    // 1. Direct overlay derivation across subblocks 0, 1, 2 (index 0 runs EIP-4788 system context!).
    let mut accumulated = derive_op_flashblock_overlay(
        pin,
        &announced_base,
        0,
        &db,
        None,
        &[Bytes::clone(&tx0)],
        DEFAULT_SIM_MEMORY_LIMIT_BYTES,
    )
    .expect("derive subblock 0");
    for (idx, tx_bytes) in [(1u32, &tx1), (2, &tx2)] {
        let delta = derive_op_flashblock_overlay(
            pin,
            &announced_base,
            idx,
            &db,
            Some(&accumulated),
            &[Bytes::clone(tx_bytes)],
            DEFAULT_SIM_MEMORY_LIMIT_BYTES,
        )
        .expect("derive subblock");
        accumulated.merge_owned(delta);
    }

    // Verify EIP-4788 beacon root written at subblock 0 via derive_subblock_overlay_with_system_context.
    let beacon_storage = accumulated
        .storage
        .get(&beacon_roots_addr)
        .expect("beacon roots storage mutated at index 0");
    assert_eq!(
        beacon_storage.slots.get(&U256::ZERO).copied(),
        Some(U256::from_be_bytes(announced_beacon_root.0))
    );
    assert_eq!(
        beacon_storage.slots.get(&U256::from(1u64)).copied(),
        Some(U256::from(announced_ts))
    );

    // Verify EVERY subblock (0, 1, 2) observed the EXACT announced base env inside EVM execution!
    assert_probe_slots_match_base(&accumulated, probe_addr, &announced_base);

    // 2. Also replay subblocks 0, 1, 2 through SentinelEngine + FlashblocksSequenceValidator.
    Box::pin(replay_flashblocks_0_1_2_through_sentinel(
        genesis_ref,
        pin,
        snap,
        &announced_base,
        [tx0, tx1, tx2],
    ))
    .await;
}

fn make_single_tx_flashblock(
    payload_id: B256,
    index: u32,
    base: Option<ExecutionPayloadBaseV1>,
    raw_tx: Bytes,
    timestamp_ms: u64,
) -> FlashblocksPayloadV1 {
    FlashblocksPayloadV1 {
        payload_id,
        index,
        base,
        diff: ExecutionPayloadFlashblockDeltaV1 {
            transactions: vec![raw_tx],
            ..Default::default()
        },
        timestamp_ms: Some(timestamp_ms),
    }
}

fn assert_overlay_restored_to_canonical(
    sentinel: &SentinelEngine,
    canonical_ts: u64,
    context: &str,
) {
    assert_eq!(
        sentinel.overlay_pin().preconf_index,
        None,
        "Layer-1 preconf_index MUST be cleared on {context}"
    );
    assert_eq!(
        sentinel.overlay_pin().effective_timestamp,
        canonical_ts,
        "canonical Layer-0 timestamp MUST be restored on {context}"
    );
    assert_eq!(sentinel.overlay_pin().reorg_epoch, 0);
    assert!(!sentinel.is_suspended_for_reorg_sync());
}

#[tokio::test]
async fn w2_07_flashblock_invalidation_clears_overlay_and_restores_canonical_timestamp() {
    let recipient = Address::repeat_byte(0x7e);
    let (sender, raw_tx_nonce0_a) =
        sign_op_eip1559_transfer(17, 0, recipient, U256::from(10_000u64));
    let (_, raw_tx_nonce0_b) = sign_op_eip1559_transfer(17, 0, recipient, U256::from(20_000u64));
    let (_, raw_tx_nonce0_c) = sign_op_eip1559_transfer(17, 0, recipient, U256::from(30_000u64));

    let parent_hash = B256::repeat_byte(0x41);
    let canonical_ts: u64 = 1_794_000_000;
    let next_ts = canonical_ts + 2;
    let genesis_ref = BlockRef {
        chain: Chain::Optimism,
        number: 130_000_000,
        hash: parent_hash,
        parent_hash: B256::repeat_byte(0x40),
        state_root: B256::repeat_byte(0x42),
        timestamp: canonical_ts,
    };

    let dir = TempDir::new().expect("tempdir");
    let cfg = OpExExConfig::new(dir.path(), None);
    let mut sentinel = build_seeded_op_sentinel(genesis_ref, sender, recipient, &cfg);
    let mut validator = FlashblocksSequenceValidator::new_with_timestamp(
        genesis_ref.number,
        genesis_ref.hash,
        canonical_ts,
        Some(canonical_ts * 1_000),
    );

    // Subcase A: Validator discontinuity clears Layer-1 overlay AND restores canonical timestamp.
    let fb0_a = make_single_tx_flashblock(
        B256::repeat_byte(0xa1),
        0,
        Some(make_op_base(parent_hash, 130_000_001, next_ts)),
        raw_tx_nonce0_a,
        next_ts * 1_000,
    );
    let res0 = apply_flashblock_to_sentinel(&mut validator, &mut sentinel, fb0_a, next_ts)
        .await
        .expect("apply fb0_a");
    assert_flashblock_applied(&res0, 0, 1);
    assert_eq!(sentinel.overlay_pin().preconf_index, Some(0));
    assert_eq!(sentinel.overlay_pin().effective_timestamp, next_ts);

    let gap_fb = FlashblocksPayloadV1 {
        payload_id: B256::repeat_byte(0xa1),
        index: 5,
        base: None,
        diff: ExecutionPayloadFlashblockDeltaV1::default(),
        timestamp_ms: None,
    };
    let gap_res = apply_flashblock_to_sentinel(&mut validator, &mut sentinel, gap_fb, next_ts)
        .await
        .expect("discontinuity returns Ok(Discontinuity)");
    assert!(matches!(
        gap_res,
        FlashblocksApplyResult::Discontinuity {
            code: DiagCode::W9152,
            ..
        }
    ));
    assert_overlay_restored_to_canonical(&sentinel, canonical_ts, "validator discontinuity");

    // Proves old Layer-1 nonce=0 mutation is genuinely gone: a fresh nonce=0 tx succeeds cleanly!
    let fb0_b = make_single_tx_flashblock(
        B256::repeat_byte(0xb2),
        0,
        Some(make_op_base(parent_hash, 130_000_001, next_ts)),
        raw_tx_nonce0_b,
        next_ts * 1_000,
    );
    let res0_b = apply_flashblock_to_sentinel(&mut validator, &mut sentinel, fb0_b, next_ts)
        .await
        .expect("fresh nonce=0 tx MUST succeed after discontinuity cleared Layer 1");
    assert_flashblock_applied(&res0_b, 0, 1);

    // Subcase B: Local evm2 derivation error clears Layer-1 overlay AND restores canonical timestamp.
    let corrupt_fb1 = make_single_tx_flashblock(
        B256::repeat_byte(0xb2),
        1,
        None,
        Bytes::from_static(&[0xff, 0xde, 0xad, 0xbe, 0xef]),
        next_ts * 1_000 + 200,
    );
    assert!(
        apply_flashblock_to_sentinel(&mut validator, &mut sentinel, corrupt_fb1, next_ts)
            .await
            .is_err(),
        "malformed RLP tx in subblock 1 MUST fail derivation"
    );
    assert_eq!(validator.active_payload_id(), None);
    assert_eq!(validator.active_base(), None);
    assert_overlay_restored_to_canonical(&sentinel, canonical_ts, "derivation error");

    // Proves subblock 0's Layer-1 nonce=0 mutation was wiped on subblock 1 derivation failure!
    let fb0_c = make_single_tx_flashblock(
        B256::repeat_byte(0xc3),
        0,
        Some(make_op_base(parent_hash, 130_000_001, next_ts)),
        raw_tx_nonce0_c,
        next_ts * 1_000,
    );
    let res0_c = apply_flashblock_to_sentinel(&mut validator, &mut sentinel, fb0_c, next_ts)
        .await
        .expect("fresh nonce=0 tx MUST succeed after derivation error cleared Layer 1");
    assert_flashblock_applied(&res0_c, 0, 1);
}

#[test]
fn w2_08_onnx_config_enforces_peer_uid_allowlist_and_pinned_model_digests() {
    let dir = TempDir::new().expect("tempdir");
    let sock = dir.path().join("onnx-sidecar.sock");
    let uid = current_effective_uid().expect("resolve effective uid");

    // 1. Default pinned config (no explicit manifest path).
    let (default_cfg, default_stage) =
        build_op_onnx_client_config(&sock, None).expect("build default pinned ONNX config");
    assert_eq!(default_cfg.socket_path, sock);
    assert_eq!(
        default_cfg.expected_tier_a_sha256,
        Some(PINNED_TIER_A_MODEL_SHA256)
    );
    assert_eq!(
        default_cfg.expected_tier_b_sha256,
        Some(PINNED_TIER_B_MODEL_SHA256)
    );
    let allowlist = default_cfg
        .allowed_peer_uids
        .as_ref()
        .expect("SO_PEERCRED allowlist MUST be enabled");
    assert!(allowlist.contains(uid));
    assert!(!allowlist.contains(uid.saturating_add(1)));
    assert!(default_cfg.validate().is_ok());
    assert_eq!(default_stage, OnnxRolloutStage::Shadow);

    // 2. Explicit `--hpm.models-manifest <PATH>` overrides digests and rollout stage.
    let manifest_path = dir.path().join("models-manifest.toml");
    let first_model_digest = "1111111111111111111111111111111111111111111111111111111111111111";
    let second_model_sha256 = "2222222222222222222222222222222222222222222222222222222222222222";
    let manifest_toml = format!(
        r#"schema_version = "1.0.0"

[[models]]
model_id = "hpm-sentinel-tier-a-v1"
tier = "tier_a"
onnx_sha256 = "{first_model_digest}"
max_fpr_bps = 5
rollout_mode = "advisory_clamp"

[[models]]
model_id = "hpm-sentinel-tier-b-v1"
tier = "tier_b"
onnx_sha256 = "{second_model_sha256}"
max_fpr_bps = 5
rollout_mode = "policy_gated"
"#
    );
    std::fs::write(&manifest_path, manifest_toml).expect("write models manifest");

    let args = OpHpmArgs {
        data_dir: dir.path().to_path_buf(),
        onnx_socket: Some(sock.clone()),
        models_manifest: Some(manifest_path.clone()),
        ..Default::default()
    };
    let host_cfg = OpExExConfig::from_args(&args).expect("parse args with models manifest");
    assert_eq!(
        host_cfg.models_manifest.as_deref(),
        Some(manifest_path.as_path())
    );

    let (manifest_cfg, manifest_stage) = build_op_onnx_client_config(&sock, Some(&manifest_path))
        .expect("build manifest-pinned ONNX config");
    assert_eq!(manifest_cfg.expected_tier_a_sha256, Some([0x11u8; 32]));
    assert_eq!(manifest_cfg.expected_tier_b_sha256, Some([0x22u8; 32]));
    assert!(
        manifest_cfg
            .allowed_peer_uids
            .as_ref()
            .is_some_and(|uids| uids.contains(uid))
    );
    assert_eq!(manifest_stage, OnnxRolloutStage::AdvisoryClamp);

    // 3. Invalid all-zero manifest fails closed.
    let bad_manifest = dir.path().join("bad-manifest.toml");
    std::fs::write(
        &bad_manifest,
        r#"schema_version = "1.0.0"
[[models]]
tier = "tier_a"
onnx_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
[[models]]
tier = "tier_b"
onnx_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
"#,
    )
    .expect("write bad manifest");
    assert!(build_op_onnx_client_config(&sock, Some(&bad_manifest)).is_err());
}

#[test]
fn w2_09_host_strictly_enforces_optimism_mainnet_chain_id_10() {
    assert!(ensure_optimism_mainnet_chain_id(Chain::Optimism.chain_id().0).is_ok());

    for wrong_chain_id in [11_155_420u64, 8_453, 1, 42_161, 0] {
        let err = ensure_optimism_mainnet_chain_id(wrong_chain_id)
            .expect_err("non-10 chain spec MUST fail closed before installing ExExes");
        let msg = err.to_string();
        assert!(
            msg.contains("10") && msg.contains(&wrong_chain_id.to_string()),
            "error should identify expected chain 10 and rejected chain {wrong_chain_id}: {msg}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn w3_op_persistent_mdbx_bridge_reorg_safety_code_cache_and_lazy_transitions() {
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

    let p1 = MockEthProvider::default();
    p1.add_account(
        pool,
        ExtendedAccount::new(1, U256::from(10u64))
            .with_bytecode(Bytes::clone(&valid_code))
            .extend_storage([(B256::from(slot), U256::from(111u64))]),
    );

    let p2 = MockEthProvider::default();
    p2.add_account(
        pool,
        ExtendedAccount::new(2, U256::from(20u64))
            .extend_storage([(B256::from(slot), U256::from(222u64))]),
    );
    // Intentionally omit `valid_code` from p2 & p_reorg to prove cross-block caller-side
    // SharedCodeCache hit serves it without touching the worker/provider!
    let p_reorg = MockEthProvider::default();
    p_reorg.add_account(
        pool,
        ExtendedAccount::new(9, U256::from(90u64))
            .extend_storage([(B256::from(slot), U256::from(999u64))]),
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
        Chain::Optimism,
        10,
        blk1_hash,
        p1.latest().expect("p1 provider"),
        DEFAULT_STATE_CHANNEL_CAPACITY,
        shared_cache.share(),
    )
    .expect("spawn persistent OP bridge");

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

    // Switch head to blk2: mutable storage reflects blk2, stale r1 fails closed, cached code hits!
    let h2 = bridge
        .switch_head(11, blk2_hash, p2.latest().expect("p2 provider"))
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

    // Reorg to alternative blk 11: mutable storage updates, h2 fails closed, cached code stays warm!
    let h_reorg = bridge
        .switch_head(11, reorg_hash, p_reorg.latest().expect("reorg provider"))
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

    // Verify lazy EIP-2718 encoding on OP multi-tx block: None -> 0 bytes, Some(watch) -> watched + D1-09 predecessor only.
    let watched_target = Address::repeat_byte(0xaa);
    let unrelated = Address::repeat_byte(0xbb);
    let eoa = Address::repeat_byte(0x12);
    let make_tx = |nonce: u64, to: Address| {
        OpTransactionSigned::Legacy(alloy_consensus::Signed::new_unhashed(
            TxLegacy {
                chain_id: Some(10),
                nonce,
                gas_price: 1_000_000,
                gas_limit: 21_000,
                to: TxKind::Call(to),
                value: U256::from(1u64),
                input: Bytes::from_static(&[0xca, 0xfe]),
            },
            Signature::test_signature(),
        ))
    };
    let blk = make_op_block(
        200,
        blk1_hash,
        1_794_000_100,
        vec![
            (make_tx(0, unrelated), Address::repeat_byte(0x21)),
            (make_tx(1, unrelated), eoa), // D1-09 same-sender predecessor
            (make_tx(2, unrelated), Address::repeat_byte(0x22)),
            (make_tx(3, watched_target), eoa), // Watched target
            (make_tx(4, unrelated), Address::repeat_byte(0x23)),
        ],
    );
    let receipts: Vec<OpReceipt> = (0..5u64)
        .map(|i| {
            OpReceipt::Legacy(Receipt {
                status: alloy_consensus::Eip658Value::Eip658(true),
                cumulative_gas_used: (i + 1) * 21_000,
                logs: Vec::new(),
            })
        })
        .collect();
    let chain = RethChain::new(
        vec![blk],
        ExecutionOutcome::new(BundleState::default(), vec![receipts], 200, Vec::new()),
        BTreeMap::new(),
    );

    let trs_disabled = extract_op_block_transitions_for_watch(&chain, None).expect("disabled");
    assert!(
        trs_disabled
            .first()
            .expect("blk 0")
            .frame
            .transactions
            .iter()
            .all(|tx| tx.raw_eip2718.is_empty())
    );

    let mut watch = ExtractionWatchSets::for_chain(Chain::Optimism);
    watch.watched_custody_accounts.insert(watched_target);
    watch.rebuild_addr_flags();
    let trs_watched =
        extract_op_block_transitions_for_watch(&chain, Some(&watch)).expect("watched");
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
fn w3_op_codex_p1_ch3_prefix_preserves_other_sender_predecessors_and_post_32_candidates() {
    use hpm_exex_indexer::{Channel3TriggerReason, ExtractionWatchSets, ThreeChannelExtractor};

    let funder_a = Address::repeat_byte(0xa1);
    let sender_b = Address::repeat_byte(0xb2);
    let watched_vault = Address::repeat_byte(0xb9);
    let reverter_c = Address::repeat_byte(0xc3);
    let other_d = Address::repeat_byte(0xd4);
    let ordinary_to = Address::repeat_byte(0x99);
    let deployed_addr = Address::repeat_byte(0xf6);

    let mut watch = ExtractionWatchSets::for_chain(Chain::Optimism);
    watch.watched_custody_accounts.insert(watched_vault);
    watch.rebuild_addr_flags();

    let make_op_tx = |nonce: u64, to: TxKind, value: U256| -> OpTransactionSigned {
        OpTransactionSigned::Legacy(alloy_consensus::Signed::new_unhashed(
            TxLegacy {
                chain_id: Some(Chain::Optimism.chain_id().0),
                nonce,
                gas_price: 1_000_000,
                gas_limit: 50_000,
                to,
                value,
                input: Bytes::new(),
            },
            Signature::test_signature(),
        ))
    };

    // === P1 #1: Completely non-watched tx 0 (sender A -> sender B) funds sender B's tx 3 to watched_vault ===
    let two_eth = U256::from(2_000_000_000_000_000_000u128);
    let one_eth = U256::from(1_000_000_000_000_000_000u128);
    let tiny_eth = U256::from(1_000_000_000_000_000u128);

    let mut p1_txs = vec![
        (make_op_tx(0, TxKind::Call(sender_b), two_eth), funder_a),
        (
            make_op_tx(0, TxKind::Call(ordinary_to), U256::from(1u64)),
            reverter_c,
        ),
        (
            make_op_tx(0, TxKind::Call(ordinary_to), U256::from(10u64)),
            other_d,
        ),
        (
            make_op_tx(0, TxKind::Call(watched_vault), one_eth),
            sender_b,
        ),
    ];
    let mut p1_receipts = vec![
        OpReceipt::Legacy(Receipt {
            status: alloy_consensus::Eip658Value::Eip658(true),
            cumulative_gas_used: 21_000,
            logs: Vec::new(),
        }),
        OpReceipt::Legacy(Receipt {
            status: alloy_consensus::Eip658Value::Eip658(false),
            cumulative_gas_used: 42_000,
            logs: Vec::new(),
        }),
        OpReceipt::Legacy(Receipt {
            status: alloy_consensus::Eip658Value::Eip658(true),
            cumulative_gas_used: 63_000,
            logs: Vec::new(),
        }),
        OpReceipt::Legacy(Receipt {
            status: alloy_consensus::Eip658Value::Eip658(true),
            cumulative_gas_used: 84_000,
            logs: Vec::new(),
        }),
    ];
    for i in 4..10usize {
        p1_txs.push((
            make_op_tx(0, TxKind::Call(ordinary_to), U256::from(5u64)),
            Address::repeat_byte(u8::try_from(i.saturating_add(40)).unwrap_or(40)),
        ));
        p1_receipts.push(OpReceipt::Legacy(Receipt {
            status: alloy_consensus::Eip658Value::Eip658(true),
            cumulative_gas_used: u64::try_from(i.saturating_add(1))
                .unwrap_or(1)
                .saturating_mul(21_000),
            logs: Vec::new(),
        }));
    }

    let p1_blk = make_op_block(300, B256::repeat_byte(0x01), 1_794_000_300, p1_txs);
    let p1_chain = RethChain::new(
        vec![p1_blk],
        ExecutionOutcome::new(BundleState::default(), vec![p1_receipts], 300, Vec::new()),
        BTreeMap::new(),
    );

    let full_trs = extract_op_block_transitions(&p1_chain).expect("full");
    let lazy_trs = extract_op_block_transitions_for_watch(&p1_chain, Some(&watch)).expect("lazy");
    let full_tr = full_trs.first().expect("full tr");
    let lazy_tr = lazy_trs.first().expect("lazy tr");

    for idx in 0..=3usize {
        assert!(
            lazy_tr
                .frame
                .transactions
                .get(idx)
                .is_some_and(|t| !t.raw_eip2718.is_empty()),
            "P1 #1 (OP): prefix tx {idx} must be encoded"
        );
    }
    for idx in 4..10usize {
        assert!(
            lazy_tr
                .frame
                .transactions
                .get(idx)
                .is_some_and(|t| t.raw_eip2718.is_empty()),
            "P1 #1 (OP): tail tx {idx} must remain empty"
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

    let extractor = ThreeChannelExtractor::new(Chain::Optimism);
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
        "OP custody tx 3 must succeed using ETH funded by non-watched sender A's tx 0"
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
        p2_txs.push((make_op_tx(0, kind, U256::from(1u64)), sender));
        p2_receipts.push(OpReceipt::Legacy(Receipt {
            status: alloy_consensus::Eip658Value::Eip658(true),
            cumulative_gas_used: u64::try_from(i.saturating_add(1))
                .unwrap_or(1)
                .saturating_mul(21_000),
            logs: Vec::new(),
        }));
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
    let p2_blk = make_op_block(301, B256::repeat_byte(0x02), 1_794_000_302, p2_txs);
    let p2_chain = RethChain::new(
        vec![p2_blk],
        ExecutionOutcome::new(p2_bundle, vec![p2_receipts], 301, Vec::new()),
        BTreeMap::new(),
    );

    let p2_transitions =
        extract_op_block_transitions_for_watch(&p2_chain, Some(&watch)).expect("p2");
    let p2_transition = p2_transitions.first().expect("p2 tr");
    for idx in 0..=39usize {
        assert!(
            p2_transition
                .frame
                .transactions
                .get(idx)
                .is_some_and(|t| !t.raw_eip2718.is_empty()),
            "P1 #2 (OP): prefix tx {idx} (0..=39) must be encoded"
        );
    }
    for idx in 40..55usize {
        assert!(
            p2_transition
                .frame
                .transactions
                .get(idx)
                .is_some_and(|t| t.raw_eip2718.is_empty()),
            "P1 #2 (OP): tail tx {idx} must remain empty"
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
                make_op_tx(0, TxKind::Call(ordinary_to), U256::from(1u64)),
                Address::repeat_byte(u8::try_from(i.saturating_add(1)).unwrap_or(1)),
            )
        })
        .collect();
    let z_receipts: Vec<_> = (0..40u64)
        .map(|i| {
            OpReceipt::Legacy(Receipt {
                status: alloy_consensus::Eip658Value::Eip658(true),
                cumulative_gas_used: (i + 1) * 21_000,
                logs: Vec::new(),
            })
        })
        .collect();
    let z_blk = make_op_block(302, B256::repeat_byte(0x03), 1_794_000_304, z_txs);
    let z_chain = RethChain::new(
        vec![z_blk],
        ExecutionOutcome::new(BundleState::default(), vec![z_receipts], 302, Vec::new()),
        BTreeMap::new(),
    );
    let zero_transitions =
        extract_op_block_transitions_for_watch(&z_chain, Some(&watch)).expect("zero");
    assert!(
        zero_transitions
            .first()
            .expect("z tr")
            .frame
            .transactions
            .iter()
            .all(|t| t.raw_eip2718.is_empty()),
        "OP zero-candidate block must encode 0 txs"
    );
}
