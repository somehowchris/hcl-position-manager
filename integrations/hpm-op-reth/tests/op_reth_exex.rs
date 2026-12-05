//! Integration tests for `hpm-op-reth` verifying real `op-reth` (`op-reth/v2.10.0` /
//! `OpPrimitives`) `ExEx` translation, MDBX `StateProvider` bridge (`TMPO19-13/19/29`), Optimism
//! 200 ms Flashblocks loopback WebSocket streaming + contiguous `(payload_id, index 0..10)` &
//! parent-hash validation (`W9152`), local `evm2` `derive_subblock_overlay` Layer-1 state
//! derivation, and strict 2-second canonical `FinishedHeight` invariants.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use alloy_consensus::{Header, Receipt, SignableTransaction, TxEip1559, TxLegacy};
use alloy_eips::BlockNumHash;
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{
    Address, B256, Bytes, KECCAK256_EMPTY, Log, LogData, Signature, TxKind, U256, b256,
};
use futures_util::SinkExt;
use hpm_domain::{BlockRef, Chain, DiagCode};
use hpm_exex_core::{
    AccountTransitionKind, CanonicalStateReader, ChainFeedEvent, ExExCheckpoint,
    MdbxSnapshotHandle, OverlayPin, PreconfApplyOutcome, StateOverlayStack,
};
use hpm_exex_indexer::{ExExIndexerConfig, ExExIndexerEngine};
use hpm_exex_sentinel::{
    ChainEventOutcome, GuardianDispatchTransport, OnnxInferenceBackend, SentinelEngine,
    SentinelStateStore, WatchlistRegistry,
};
use hpm_op_reth::{
    ExecutionPayloadBaseV1, ExecutionPayloadFlashblockDeltaV1, FlashblocksApplyResult,
    FlashblocksPayloadV1, FlashblocksSequenceValidator, FlashblocksValidationOutcome,
    FlashblocksWsConfig, MdbxStateBridge, OpExExConfig, OpHpmArgs, apply_flashblock_to_sentinel,
    checkpoint_to_exex_head, default_optimism_protect_policy, empty_pool_snapshot,
    extract_op_chain_bundle_diff, parse_flashblock_json, stream_flashblocks_once,
    translate_op_notification_with_lookup,
};
use hpm_pool_state::B256Bytes;
use hpm_sim::{
    OfflineWitnessDb, OfflineWitnessSnapshot, SimError, SimStateRead, WitnessMissPolicy,
};
use k256::ecdsa::SigningKey;
use op_alloy_consensus::{OpReceipt, OpTxEnvelope, OpTxType, TxDeposit};
use reth_execution_types::{Chain as RethChain, ExecutionOutcome};
use reth_exex::ExExNotification;
use reth_optimism_primitives::{OpBlock, OpBlockBody, OpPrimitives, OpTransactionSigned};
use reth_primitives_traits::{RecoveredBlock, SealedBlock};
use reth_provider::StateProviderFactory;
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use revm::database::states::{AccountStatus, BundleAccount, BundleState, StorageSlot};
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
        FlashblocksApplyResult::Applied(o)
            if matches!(
                o.as_ref(),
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
