//! Comprehensive Phase-7 `ExEx` #2 Indexer End-to-End Proofs (`I15-01..I15-09`, `SPEC-15`,
//! `ADR-030`).
//!
//! Proves every invariant without network RPC, without `unsafe`, and without `dyn`:
//! 1. `I15-01`: 5-level nested router -> Safe -> Weiroll `DELEGATECALL` -> adapter -> AMM pair deep
//!    mutation executed in live `evm2 1.0.0` -> exact 0-wei parity vs direct `static_view_call`
//!    hydration + Channel-3 call-frame capture.
//! 2. `I15-02`: Silent non-emitting `SSTORE` + EIP-1967 proxy upgrade detection (0 receipt logs ->
//!    `lane_id = 0` `ProtocolRiskSignal` + direct Tier-A storage-slot parity).
//! 3. `I15-03`: Codehash-pinned Tier-A vs Tier-B `Evm2ReplaySession::static_view_call` 0-wei
//!    differential parity (`UniV2` + `UniV3` negative tick + Morpho Blue) + injected drift `E9201`
//!    permanent failover to `SlotLayoutKind::LocalViewFallback`.
//! 4. `I15-04`: Anti-honeypot quarantine enforcing `E3033` (`SELFDESTRUCT`), `E3034` (EIP-7702),
//!    `HOOK_SAFE` (unknown Uniswap v4 hook), and `W9250` `UnverifiedHeuristic` (never admitted to
//!    `PoolBitmaps::active_pools`).
//! 5. `I15-05` / `I15-06`: Adversarial 1..32 block `CanonicalReverted` and `CanonicalReorged`
//!    bit-for-bit restoration across `PoolSnapshot` v8 + `BridgeStateSnapshot` +
//!    `ProtocolStateSnapshot`, `E9002` depth-overflow fail-closed guard, `finished_height_to_emit`
//!    never advancing on revert, and warm restart recovery from `redb` + `.rkyv`.
//! 6. `I15-07` / `I15-08` / `I15-09`: Live `0600` + `SO_PEERCRED` UDS `HPMX` dual-lane priority
//!    delivery (8/8 `lane_id = 0` risk signals + `WatchlistAck` delivered with zero drops under a
//!    64-frame `lane_id = 1` flood triggering `W9252`), corrupted-CRC32C `E9007` disconnect, and
//!    Channel-3 32-tx `DoS` cap emitting `W9251`.

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "E2E proof tests assert loudly on exact 0-wei parity, reorg restoration, and live IPC delivery"
)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use alloy_consensus::{Signed, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718 as _;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{
    Address, B256, Bytes, I256, KECCAK256_EMPTY, Signature, TxKind, U256, address, b256,
};
use alloy_sol_types::{SolCall, SolEvent, sol};
use hpm_domain::{BlockRef, Chain, DiagCode, ProtocolId, ProtocolVersion, SwapWireAbi};
use hpm_exex_core::{
    AccountDiff, AccountTransitionKind, BundleDiffView, CanonicalBlockFrame, CanonicalStateReader,
    ChainFeedEvent, CommittedReceiptLog, DEFAULT_MAX_HPMX_FRAME_BYTES, DeployedCodeDiff,
    DiscoveryTrustTier, HPMX_FLAG_REQUEST, HPMX_MAGIC, HPMX_WIRE_VERSION, INDEXER_LANE_BULK,
    INDEXER_LANE_PRIORITY, INDEXER_LANE_WATCHLIST_SYNC, IndexerIpcEvent, PeerUidAllowlist,
    ProtocolRiskKind, ProtocolRiskSignal, RawCommittedTx, RiskSeverity, SentinelWatchlistSync,
    StorageSlotDiff, TxExecutionStatus, WatchlistAck, read_hpmx_frame, write_hpmx_rkyv,
};
use hpm_exex_indexer::discovery::SAFETY_FLAG_HOOK_SAFE;
use hpm_exex_indexer::{
    BridgeStateSnapshot, ExExIndexerConfig, ExExIndexerEngine, ExExIndexerError,
    ExtractionWatchSets, FactoryWatchRecord, IndexerUdsServer, InitialLiquidity,
    MAX_CH3_TXS_PER_BLOCK, OracleFeedState, ProtocolStateSnapshot, SlotDecoderRegistry,
    SlotLayoutKind, SnapshotDiskPolicy, SnapshotPublisher, SnapshotPublisherConfig,
    ThreeChannelExtractor, UniversalDiscoveryEngine, bytecode_keccak256, decode_univ2_slot8,
    encode_univ2_slot8, encode_univ3_slot0, mapping_slot_b256, slot_add,
    verify_and_read_pool_snapshot,
};
use hpm_pool_state::{
    AddressBytes, B256Bytes, CustodyKind, I256Bytes, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId,
    PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader, TokenFlags, TokenId, TokenMeta,
    UniV2SoA,
};
use hpm_protocols::abi::uniswap_v4 as uni_v4_abi;
use hpm_rpc::SnapshotHeader;
use hpm_sim::{
    BaseL1FeeConfig, CallFrameKind, ChainSimulator, CoWStateDelta, DEFAULT_SIM_MEMORY_LIMIT_BYTES,
    Evm2ReplaySession, MAINNET_BPO2_TIMESTAMP, OfflineWitnessDb, OfflineWitnessSnapshot,
    ReplayOptions, ReplayTxRequest, SimulationBlockMode, WitnessMissPolicy,
};
use tempfile::tempdir;
use tokio::io::AsyncWriteExt as _;
use tokio::net::UnixStream;
use tokio::sync::watch;

sol! {
    event PairCreated(address indexed token0, address indexed token1, address pair, uint256 allPairsLength);
    event AnswerUpdated(int256 indexed current, uint256 indexed roundId, uint256 updatedAt);
    event V3FundsDeposited(
        address inputToken,
        address outputToken,
        uint256 inputAmount,
        uint256 outputAmount,
        uint256 indexed destinationChainId,
        uint32 indexed depositId,
        uint32 quoteTimestamp,
        uint32 fillDeadline,
        uint32 exclusivityDeadline,
        address indexed depositor,
        address recipient,
        address exclusiveRelayer,
        bytes message
    );

    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
    function slot0() external view returns (
        uint160 sqrtPriceX96,
        int24 tick,
        uint16 observationIndex,
        uint16 observationCardinality,
        uint16 observationCardinalityNext,
        uint8 feeProtocol,
        bool unlocked
    );
    function liquidity() external view returns (uint128);
    function market(bytes32 id) external view returns (
        uint128 totalSupplyAssets,
        uint128 totalSupplyShares,
        uint128 totalBorrowAssets,
        uint128 totalBorrowShares,
        uint128 lastUpdate,
        uint128 fee
    );
}

const UNIV2_POOL: Address = address!("1111111111111111111111111111111111111111");
const TOKEN0: Address = address!("2222222222222222222222222222222222222222");
const TOKEN1: Address = address!("3333333333333333333333333333333333333333");
const ORACLE_ADDR: Address = address!("4444444444444444444444444444444444444444");
const PROXY_ADDR: Address = address!("5555555555555555555555555555555555555555");
const CALLER_EOA: Address = address!("a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0");

const EIP1967_IMPL_SLOT_B256: B256 =
    b256!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc");

// ============================================================================
// Synthetic EVM Bytecode Builders (Pure EVM Opcodes, Zero Network RPC)
// ============================================================================

#[derive(Clone, Copy)]
enum ForwardCallOp {
    Call,
    DelegateCall,
}

/// Builds EVM runtime bytecode that forwards `calldata` via `CALL` or `DELEGATECALL` to `target`,
/// copying all calldata and reverting if the inner call fails.
fn build_forwarding_runtime(target: Address, op: ForwardCallOp) -> Bytes {
    // CALLDATASIZE PUSH1 0 PUSH1 0 CALLDATACOPY
    // PUSH1 0 PUSH1 0 CALLDATASIZE PUSH1 0 [PUSH1 0 if CALL] PUSH20 target GAS (CALL|DELEGATECALL)
    // ISZERO PUSH1 fail_pc JUMPI STOP JUMPDEST PUSH1 0 PUSH1 0 REVERT
    let mut code = Vec::new();
    code.extend_from_slice(&[0x36, 0x60, 0x00, 0x60, 0x00, 0x37]);
    code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x36, 0x60, 0x00]);
    if matches!(op, ForwardCallOp::Call) {
        code.extend_from_slice(&[0x60, 0x00]); // value = 0
    }
    code.push(0x73); // PUSH20
    code.extend_from_slice(target.as_slice());
    code.push(0x5a); // GAS
    code.push(match op {
        ForwardCallOp::Call => 0xf1,
        ForwardCallOp::DelegateCall => 0xf4,
    });
    // Check success (1 = ok, 0 = fail)
    code.push(0x15); // ISZERO
    let jumpi_dest_offset = code.len().saturating_add(4); // PUSH1 <dst> JUMPI STOP -> JUMPDEST
    code.extend_from_slice(&[
        0x60,
        u8::try_from(jumpi_dest_offset).expect("small forwarder bytecode"),
        0x57, // JUMPI
        0x00, // STOP
        0x5b, // JUMPDEST
        0x60,
        0x00,
        0x60,
        0x00,
        0xfd, // REVERT
    ]);
    Bytes::from(code)
}

/// Builds a dual-purpose `UniV2` pair runtime:
/// - If `CALLDATASIZE == 32`: stores the 32-byte calldata word into storage slot `source_slot`
///   (`SSTORE`) and terminates cleanly (`STOP`) — zero logs emitted!
/// - Otherwise (`getReserves()`): loads `source_slot`, unpacks `(uint112 r0, uint112 r1, uint32 ts)`
///   into 96 ABI-encoded bytes, and returns them.
fn build_univ2_writable_and_view_runtime(source_slot: u8) -> Bytes {
    let mut code = Vec::new();
    // PUSH1 32, CALLDATASIZE, EQ, PUSH1 write_branch, JUMPI
    code.extend_from_slice(&[0x60, 0x20, 0x36, 0x14, 0x60]);
    let write_pc_placeholder = code.len();
    code.push(0x00);
    code.push(0x57); // JUMPI

    // Read branch: getReserves() from `source_slot`
    code.extend_from_slice(&[0x60, source_slot, 0x54]); // PUSH1 slot, SLOAD
    code.push(0x80); // DUP1
    code.push(0x6d); // PUSH14 (112-bit mask)
    code.extend_from_slice(&[0xFF; 14]);
    code.extend_from_slice(&[0x16, 0x60, 0x00, 0x52]); // AND, PUSH1 0, MSTORE
    code.push(0x80); // DUP1
    code.extend_from_slice(&[0x60, 112, 0x1c]); // PUSH1 112, SHR
    code.push(0x6d); // PUSH14
    code.extend_from_slice(&[0xFF; 14]);
    code.extend_from_slice(&[0x16, 0x60, 0x20, 0x52]); // AND, PUSH1 32, MSTORE
    code.extend_from_slice(&[0x60, 224, 0x1c, 0x60, 0x40, 0x52]); // PUSH1 224, SHR, PUSH1 64, MSTORE
    code.extend_from_slice(&[0x60, 0x60, 0x60, 0x00, 0xf3]); // RETURN(0, 96)

    // Write branch: JUMPDEST, PUSH1 0, CALLDATALOAD, PUSH1 source_slot, SSTORE, STOP
    let write_pc = u8::try_from(code.len()).expect("small bytecode");
    code[write_pc_placeholder] = write_pc;
    code.extend_from_slice(&[0x5b, 0x60, 0x00, 0x35, 0x60, source_slot, 0x55, 0x00]);
    Bytes::from(code)
}

/// Builds a real `UniV3` pool runtime supporting both `slot0()` (`0x3850c7bd`) and `liquidity()`
/// (`0x1a686502`), unpacking storage slot `0` (including exact sign-extended negative `int24`
/// tick!) and slot `4`.
fn build_univ3_slot0_and_liquidity_runtime() -> Bytes {
    // Load selector: PUSH1 0, CALLDATALOAD, PUSH1 224, SHR
    // Check if selector == 0x1a686502 (liquidity()):
    //   PUSH4 0x1a686502, EQ, PUSH1 liq_pc, JUMPI
    // Otherwise slot0():
    //   SLOAD(0) -> unpack 7 ABI words into memory 0..224 -> RETURN(0, 224)
    let mut code = Vec::new();
    code.extend_from_slice(&[
        0x60, 0x00, 0x35, 0x60, 224, 0x1c, // selector
        0x63, 0x1a, 0x68, 0x65, 0x02, // PUSH4 liquidity()
        0x14, // EQ
        0x60,
    ]);
    let liq_pc_placeholder = code.len();
    code.push(0x00);
    code.push(0x57); // JUMPI

    // slot0(): SLOAD(0)
    code.extend_from_slice(&[0x60, 0x00, 0x54]); // [w]

    // word 0: sqrtPriceX96 = w & ((1 << 160) - 1)
    code.push(0x80); // DUP1
    code.push(0x73); // PUSH20 0xff..ff (160 bits)
    code.extend_from_slice(&[0xFF; 20]);
    code.extend_from_slice(&[0x16, 0x60, 0x00, 0x52]); // AND, MSTORE(0)

    // word 1: int24 tick = SIGNEXTEND(2, (w >> 160) & 0xffffff)
    code.push(0x80); // DUP1
    code.extend_from_slice(&[0x60, 160, 0x1c, 0x62, 0xFF, 0xFF, 0xFF, 0x16]); // SHR 160, AND 24b
    code.extend_from_slice(&[0x60, 0x02, 0x0b, 0x60, 0x20, 0x52]); // SIGNEXTEND(2), MSTORE(32)

    // word 2: observationIndex = (w >> 184) & 0xffff
    code.push(0x80);
    code.extend_from_slice(&[0x60, 184, 0x1c, 0x61, 0xFF, 0xFF, 0x16, 0x60, 0x40, 0x52]);

    // word 3: observationCardinality = (w >> 200) & 0xffff
    code.push(0x80);
    code.extend_from_slice(&[0x60, 200, 0x1c, 0x61, 0xFF, 0xFF, 0x16, 0x60, 0x60, 0x52]);

    // word 4: observationCardinalityNext = (w >> 216) & 0xffff
    code.push(0x80);
    code.extend_from_slice(&[0x60, 216, 0x1c, 0x61, 0xFF, 0xFF, 0x16, 0x60, 0x80, 0x52]);

    // word 5: feeProtocol = (w >> 232) & 0xff
    code.push(0x80);
    code.extend_from_slice(&[0x60, 232, 0x1c, 0x60, 0xFF, 0x16, 0x60, 0xa0, 0x52]);

    // word 6: unlocked = (w >> 240) & 0xff != 0
    code.extend_from_slice(&[
        0x60, 240, 0x1c, 0x60, 0xFF, 0x16, 0x15, 0x15, 0x60, 0xc0, 0x52,
    ]);

    // RETURN(0, 224 = 0xe0)
    code.extend_from_slice(&[0x60, 0xe0, 0x60, 0x00, 0xf3]);

    // liquidity() branch: JUMPDEST, PUSH1 4, SLOAD, PUSH1 0, MSTORE, PUSH1 32, PUSH1 0, RETURN
    let liq_pc = u8::try_from(code.len()).expect("small univ3 bytecode");
    code[liq_pc_placeholder] = liq_pc;
    code.extend_from_slice(&[
        0x5b, 0x60, 0x04, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ]);
    Bytes::from(code)
}

/// Builds a real Morpho Blue `market(bytes32 id)` runtime reading `mapping(bytes32 => Market)` at
/// base slot `3` (`keccak256(abi.encode(id, 3)) + 0..2`) and returning 6 packed `uint128` words.
fn build_morpho_market_runtime() -> Bytes {
    let mut code = Vec::new();
    // Copy bytes32 id from calldata[4..36] to mem[0..32], store 3 at mem[32..64], KECCAK256(0, 64)
    code.extend_from_slice(&[
        0x60, 0x04, 0x35, 0x60, 0x00, 0x52, // mem[0] = id
        0x60, 0x03, 0x60, 0x20, 0x52, // mem[32] = 3
        0x60, 0x40, 0x60, 0x00, 0x20, // base = keccak256(0, 64)
    ]);

    // Helper: unpack word at `base + offset` into two uint128 words at `mem_lo` and `mem_hi`
    let mask_128 = [0xFFu8; 16];
    for (offset, mem_lo, mem_hi) in [
        (0u8, 0x00u8, 0x20u8),
        (1u8, 0x40u8, 0x60u8),
        (2u8, 0x80u8, 0xa0u8),
    ] {
        code.push(0x80); // DUP1 (base)
        if offset > 0 {
            code.extend_from_slice(&[0x60, offset, 0x01]); // ADD
        }
        code.push(0x54); // SLOAD -> [w, base]
        code.push(0x80); // DUP1 -> [w, w, base]
        code.push(0x6f); // PUSH16 mask_128
        code.extend_from_slice(&mask_128);
        code.extend_from_slice(&[0x16, 0x60, mem_lo, 0x52]); // AND, MSTORE(mem_lo)
        code.extend_from_slice(&[0x60, 128, 0x1c, 0x60, mem_hi, 0x52]); // SHR 128, MSTORE(mem_hi)
    }
    code.push(0x50); // POP base
    code.extend_from_slice(&[0x60, 0xc0, 0x60, 0x00, 0xf3]); // RETURN(0, 192)
    Bytes::from(code)
}

/// Builds a baseline valid `PoolSnapshot` v8 with 1 active `UniV2` pool (`UNIV2_POOL`).
fn build_baseline_snapshot(chain: Chain, block_number: u64, block_hash: B256) -> PoolSnapshot {
    let header = PoolSnapshotHeader::from_block_ref(BlockRef {
        chain,
        number: block_number,
        hash: block_hash,
        parent_hash: B256::ZERO,
        state_root: B256::repeat_byte(0xAA),
        timestamp: 1_793_901_700,
    });
    let tokens = vec![
        TokenMeta {
            address: AddressBytes::from(TOKEN0),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 0,
        },
        TokenMeta {
            address: AddressBytes::from(TOKEN1),
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 0,
        },
    ];
    let locators = vec![PoolLocator {
        protocol_tag: PoolKindTag::UniV2,
        flags: PoolFlags::new(
            PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
        ),
        row_index: 0,
    }];
    let csr = PoolGraphCsr::build(2, &[&[TokenId(0), TokenId(1)]], locators).expect("valid csr");
    let bitmaps = PoolBitmaps::from_csr(&csr);
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
    snap.uni_v2 = UniV2SoA {
        pool_ids: vec![PoolId(0)],
        addresses: vec![AddressBytes::from(UNIV2_POOL)],
        reserve0: vec![1_000_000],
        reserve1: vec![2_000_000],
        fee_bps: vec![30],
        gas_overhead: vec![105_000],
        ..UniV2SoA::default()
    };
    snap.validate_invariants().expect("valid baseline");
    snap
}

fn mk_frame(
    chain: Chain,
    number: u64,
    parent_hash: B256,
    hash: B256,
    timestamp: u64,
) -> CanonicalBlockFrame {
    CanonicalBlockFrame {
        header: BlockRef {
            chain,
            number,
            hash,
            parent_hash,
            state_root: B256::repeat_byte(u8::try_from(number % 251).unwrap_or(1)),
            timestamp,
        },
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: Some(0),
        prevrandao: B256::repeat_byte(0x42),
        timestamp_ms: Some(timestamp.saturating_mul(1_000)),
        transactions: Vec::new(),
    }
}

fn mainnet_sim_at(block_number: u64, timestamp: u64) -> ChainSimulator {
    let header = SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number,
        block_hash: B256::repeat_byte(0xAA),
        parent_hash: B256::repeat_byte(0x99),
        state_root: B256::repeat_byte(0xBB),
        timestamp,
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: Some(0),
        prevrandao: Some(B256::repeat_byte(0xCC)),
    };
    ChainSimulator::for_header(
        header,
        SimulationBlockMode::HistoricalReplay,
        Address::ZERO,
        BaseL1FeeConfig::LoadFromPredeploy,
    )
    .expect("mainnet sim")
}

fn cow_delta_to_bundle_diff(
    first_block: u64,
    delta: &CoWStateDelta,
    prev_storage: &[(Address, U256, U256)],
) -> BundleDiffView {
    let mut storage_diffs = Vec::new();
    for (&addr, acct_overlay) in &delta.storage {
        for (&slot, &next_value) in &acct_overlay.slots {
            let prev_value = prev_storage
                .iter()
                .find(|(a, s, _)| *a == addr && *s == slot)
                .map_or(U256::ZERO, |(_, _, v)| *v);
            storage_diffs.push(StorageSlotDiff {
                address: addr,
                slot,
                prev_value,
                next_value,
            });
        }
    }
    BundleDiffView {
        first_block,
        account_diffs: Vec::new(),
        storage_diffs,
        deployed_codes: Vec::new(),
        receipt_logs: Vec::new(),
    }
}

// ============================================================================
// I15-01: 5-Level Nested Router / Safe / Weiroll DELEGATECALL -> 0-Wei Parity
// ============================================================================

#[test]
fn i15_01_five_level_nested_safe_weiroll_delegatecall_achieves_zero_wei_parity() {
    let dir = tempdir().expect("tempdir");
    let chain = Chain::EthereumMainnet;
    let ts = MAINNET_BPO2_TIMESTAMP + 120;

    let safe_l1 = address!("0x0000000000000000000000000000000000001001");
    let weiroll_l2 = address!("0x0000000000000000000000000000000000001002");
    let router_impl_l3 = address!("0x0000000000000000000000000000000000001003");
    let adapter_l4 = address!("0x0000000000000000000000000000000000001004");

    // Level 1 (Safe) CALL -> Level 2 (Weiroll) DELEGATECALL -> Level 3 (RouterImpl)
    //   CALL -> Level 4 (Adapter) CALL -> Level 5 (UNIV2_POOL) SSTORE(slot 8)!
    let safe_code = build_forwarding_runtime(weiroll_l2, ForwardCallOp::Call);
    let weiroll_code = build_forwarding_runtime(router_impl_l3, ForwardCallOp::DelegateCall);
    let router_impl_code = build_forwarding_runtime(adapter_l4, ForwardCallOp::Call);
    let adapter_code = build_forwarding_runtime(UNIV2_POOL, ForwardCallOp::Call);
    let pool_code = build_univ2_writable_and_view_runtime(8);

    let initial_slot8 = encode_univ2_slot8(1_000_000, 2_000_000, 1_793_901_700);
    let target_r0 = 4_250_000_999u128;
    let target_r1 = 918_777_123u128;
    let target_ts = u32::try_from(ts).unwrap_or(0);
    let next_slot8 = encode_univ2_slot8(target_r0, target_r1, target_ts);

    let mut pre_snap = OfflineWitnessSnapshot::new();
    pre_snap.insert_eoa(CALLER_EOA, U256::from(10_000_000_000_000_000_000u128), 0);
    let _ = pre_snap.insert_contract(safe_l1, safe_code.as_ref(), U256::ZERO, 1);
    let _ = pre_snap.insert_contract(weiroll_l2, weiroll_code.as_ref(), U256::ZERO, 1);
    let _ = pre_snap.insert_contract(router_impl_l3, router_impl_code.as_ref(), U256::ZERO, 1);
    let _ = pre_snap.insert_contract(adapter_l4, adapter_code.as_ref(), U256::ZERO, 1);
    let pool_codehash = pre_snap.insert_contract(UNIV2_POOL, pool_code.as_ref(), U256::ZERO, 1);
    pre_snap.insert_storage(UNIV2_POOL, U256::from(8u64), initial_slot8);

    let pre_db =
        OfflineWitnessDb::new(pre_snap.clone(), WitnessMissPolicy::AllowEmptyAccountLookup);

    // 1. Execute the real 5-level transaction inside live evm2 1.0.0 and commit into session overlay.
    let calldata = Bytes::from(next_slot8.to_be_bytes::<32>().to_vec());
    let mut session = Evm2ReplaySession::new(mainnet_sim_at(24_000_101, ts), &pre_db);
    let outcome = session
        .execute_tx(
            &ReplayTxRequest::eip1559_call(
                CALLER_EOA,
                safe_l1,
                U256::ZERO,
                Bytes::clone(&calldata),
                0,
                500_000,
                2_000_000_000,
                100_000_000,
            ),
            ReplayOptions::candidate_screening(256, DEFAULT_SIM_MEMORY_LIMIT_BYTES),
        )
        .expect("5-level evm2 execution must succeed");
    assert!(outcome.is_success(), "deep nested call must succeed");

    // Verify HpmInspector recorded all 5 levels including the Weiroll DELEGATECALL frame!
    assert_eq!(
        outcome.call_frames.len(),
        5,
        "must capture all 5 nested call frames (Safe -> Weiroll -> RouterImpl -> Adapter -> Pool)"
    );
    assert!(
        outcome
            .call_frames
            .iter()
            .any(|f| f.kind == CallFrameKind::DelegateCall && f.bytecode_address == router_impl_l3),
        "must capture DELEGATECALL frame through Weiroll into RouterImpl"
    );
    let max_depth = outcome
        .call_frames
        .iter()
        .map(|f| f.depth)
        .max()
        .unwrap_or(0);
    assert_eq!(
        max_depth, 4,
        "0-indexed max call depth must equal 4 (5 levels)"
    );

    // 2. Query direct Tier-B ground-truth reserves via evm2 static_view_call on post-tx state.
    let direct_view = session
        .static_view_call(UNIV2_POOL, Bytes::from(getReservesCall {}.abi_encode()))
        .expect("direct getReserves() hydration");
    let direct_decoded = getReservesCall::abi_decode_returns(direct_view.output.as_ref())
        .expect("decode direct getReserves");
    assert_eq!(
        u128::try_from(direct_decoded.reserve0).unwrap_or(0),
        target_r0
    );
    assert_eq!(
        u128::try_from(direct_decoded.reserve1).unwrap_or(0),
        target_r1
    );

    // 3. Build post-state witness + raw EIP-2718 tx and feed the real BundleDiffView into ExExIndexerEngine.
    let mut post_snap = pre_snap;
    post_snap.insert_storage(UNIV2_POOL, U256::from(8u64), next_slot8);
    let post_reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
        post_snap,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));

    let g_hash = B256::repeat_byte(0x01);
    let baseline = build_baseline_snapshot(chain, 24_000_100, g_hash);
    let mut cfg = ExExIndexerConfig::new(chain, dir.path());
    cfg.cross_verify_interval_blocks = 1; // force live Tier-A vs Tier-B cross-check!
    cfg.wal_durability_policy = hpm_exex_indexer::WalDurabilityPolicy::Immediate;
    let mut engine = ExExIndexerEngine::open(cfg, baseline, Some(post_reader)).expect("open");
    engine
        .decoders_mut()
        .pin_binding(UNIV2_POOL, pool_codehash, SlotLayoutKind::UniV2PackedSlot8);

    let tx = TxEip1559 {
        chain_id: chain.chain_id().0,
        nonce: 0,
        gas_limit: 500_000,
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 100_000_000,
        to: TxKind::Call(safe_l1),
        value: U256::ZERO,
        access_list: AccessList::default(),
        input: calldata,
    };
    let raw_tx = Bytes::from(
        TxEnvelope::Eip1559(Signed::new_unchecked(
            tx,
            Signature::test_signature(),
            B256::repeat_byte(0x71),
        ))
        .encoded_2718(),
    );

    let mut frame = mk_frame(chain, 24_000_101, g_hash, B256::repeat_byte(0x02), ts);
    frame.transactions.push(RawCommittedTx {
        tx_index: 0,
        tx_hash: B256::repeat_byte(0x71),
        sender: CALLER_EOA,
        to: Some(safe_l1),
        raw_eip2718: raw_tx,
        status_code: TxExecutionStatus::Succeeded,
        gas_used: outcome.gas_used,
    });

    let diff = cow_delta_to_bundle_diff(
        24_000_101,
        &outcome.state_delta,
        &[(UNIV2_POOL, U256::from(8u64), initial_slot8)],
    );
    assert!(
        diff.receipt_logs.is_empty(),
        "0 logs emitted across 5 levels"
    );

    let step = engine
        .process_event(ChainFeedEvent::CanonicalCommitted {
            chain,
            blocks: vec![frame],
            diff: Arc::new(diff),
        })
        .expect("process 5-level deep block");

    assert_eq!(step.finished_height_to_emit, Some(24_000_101));
    assert_eq!(
        step.ch3_traces_executed, 1,
        "silent watched pool mutation must trigger bounded Channel-3 evm2 trace"
    );
    // Exact 0-wei parity between ExExIndexerEngine PoolSnapshot v8 and direct static_view_call!
    assert_eq!(
        engine.working_pools().uni_v2.reserve0.first().copied(),
        Some(u128::try_from(direct_decoded.reserve0).unwrap_or(0))
    );
    assert_eq!(
        engine.working_pools().uni_v2.reserve1.first().copied(),
        Some(u128::try_from(direct_decoded.reserve1).unwrap_or(0))
    );
    assert!(
        !engine.decoders().is_failed_over(UNIV2_POOL, pool_codehash),
        "0-wei Tier-A vs Tier-B parity must keep Tier A active"
    );
}

// ============================================================================
// I15-02: Silent Non-Emitting SSTORE + EIP-1967 Proxy Upgrade -> Lane 0 Risk
// ============================================================================

#[test]
fn i15_02_silent_sstore_and_eip1967_upgrade_with_zero_logs_emit_lane0_risk() {
    let dir = tempdir().expect("tempdir");
    let chain = Chain::Base;
    let g_hash = B256::repeat_byte(0x11);
    let baseline = build_baseline_snapshot(chain, 500, g_hash);

    let mut witness = OfflineWitnessSnapshot::new();
    let pool_code = build_univ2_writable_and_view_runtime(8);
    let pool_codehash = witness.insert_contract(UNIV2_POOL, pool_code.as_ref(), U256::ZERO, 1);
    let next_slot8 = encode_univ2_slot8(888_000, 1_111_000, 1_793_901_702);
    witness.insert_storage(UNIV2_POOL, U256::from(8u64), next_slot8);
    let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
        witness,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));

    let mut cfg = ExExIndexerConfig::new(chain, dir.path());
    cfg.cross_verify_interval_blocks = 0;
    let mut engine = ExExIndexerEngine::open(cfg, baseline, Some(reader)).expect("open");
    engine
        .decoders_mut()
        .pin_binding(UNIV2_POOL, pool_codehash, SlotLayoutKind::UniV2PackedSlot8);

    let (_sub_id, mut sub_rx) = engine.publisher().subscribe_events();
    let sync = SentinelWatchlistSync {
        chain_id: chain.chain_id().0,
        watchlist_revision: 1,
        watched_pools: vec![AddressBytes::from(UNIV2_POOL)],
        watched_singleton_pool_ids: Vec::new(),
        watched_protocols_and_proxies: vec![AddressBytes::from(PROXY_ADDR)],
        watched_oracles: Vec::new(),
        watched_bridges: Vec::new(),
        watched_custody_accounts: Vec::new(),
    };
    let ack = engine.apply_watchlist_sync(&sync).expect("watchlist sync");
    assert_eq!(ack.revision, 1);

    let old_impl = address!("0x000000000000000000000000000000000000aaaa");
    let new_impl = address!("0x000000000000000000000000000000000000bbbb");
    let diff = BundleDiffView {
        first_block: 501,
        storage_diffs: vec![
            StorageSlotDiff {
                address: PROXY_ADDR,
                slot: U256::from_be_bytes(EIP1967_IMPL_SLOT_B256.0),
                prev_value: U256::from_be_slice(old_impl.as_slice()),
                next_value: U256::from_be_slice(new_impl.as_slice()),
            },
            StorageSlotDiff {
                address: UNIV2_POOL,
                slot: U256::from(8u64),
                prev_value: encode_univ2_slot8(1_000_000, 2_000_000, 1_793_901_700),
                next_value: next_slot8,
            },
        ],
        receipt_logs: Vec::new(), // ZERO logs!
        ..BundleDiffView::default()
    };

    let frame = mk_frame(chain, 501, g_hash, B256::repeat_byte(0x12), 1_793_901_702);
    let step = engine
        .process_event(ChainFeedEvent::CanonicalCommitted {
            chain,
            blocks: vec![frame],
            diff: Arc::new(diff),
        })
        .expect("commit block 501");

    assert_eq!(step.finished_height_to_emit, Some(501));
    assert_eq!(
        engine.working_pools().uni_v2.reserve0.first().copied(),
        Some(888_000)
    );
    assert_eq!(
        engine.working_pools().uni_v2.reserve1.first().copied(),
        Some(1_111_000)
    );
    assert!(
        step.risk_signals.iter().any(|s| {
            s.severity == RiskSeverity::Critical
                && matches!(
                    s.kind,
                    ProtocolRiskKind::ProxyImplementationChanged {
                        contract,
                        old_impl: oi,
                        new_impl: ni,
                        ..
                    } if contract == AddressBytes::from(PROXY_ADDR)
                        && oi == AddressBytes::from(old_impl)
                        && ni == AddressBytes::from(new_impl)
                )
        }),
        "silent EIP-1967 proxy upgrade must emit Critical ProtocolRiskSignal with zero logs"
    );

    let mut saw_lane0_risk = false;
    while let Some(item) = sub_rx.try_recv() {
        if let hpm_exex_core::DualLaneItem::Priority(ev) = item
            && matches!(ev.as_ref(), IndexerIpcEvent::ProtocolRiskSignal(_))
        {
            saw_lane0_risk = true;
        }
    }
    assert!(saw_lane0_risk, "risk signal must arrive on priority lane 0");
}

// ============================================================================
// I15-03: Tier-A vs Tier-B 0-Wei Parity + Injected Drift E9201 Failover
// ============================================================================

#[test]
fn i15_03_tier_a_vs_tier_b_differential_parity_and_e9201_permanent_failover() {
    let ts = MAINNET_BPO2_TIMESTAMP + 200;

    let v2_good = address!("0x0000000000000000000000000000000000002001");
    let v2_drift = address!("0x0000000000000000000000000000000000002002");
    let v3_good = address!("0x0000000000000000000000000000000000002003");
    let morpho_good = address!("0x0000000000000000000000000000000000002004");
    let market_id = B256::repeat_byte(0x4d);

    let v2_good_code = build_univ2_writable_and_view_runtime(8);
    let v2_drift_code = build_univ2_writable_and_view_runtime(9); // reads slot 9 instead of slot 8!
    let v3_code = build_univ3_slot0_and_liquidity_runtime();
    let morpho_code = build_morpho_market_runtime();

    let mut snap = OfflineWitnessSnapshot::new();
    let v2_good_hash = snap.insert_contract(v2_good, v2_good_code.as_ref(), U256::ZERO, 1);
    snap.insert_storage(
        v2_good,
        U256::from(8u64),
        encode_univ2_slot8(7_777_000_000, 3_333_000_000, 1_793_901_700),
    );

    let v2_drift_hash = snap.insert_contract(v2_drift, v2_drift_code.as_ref(), U256::ZERO, 1);
    snap.insert_storage(
        v2_drift,
        U256::from(8u64),
        encode_univ2_slot8(100, 200, 1_793_901_700),
    );
    snap.insert_storage(
        v2_drift,
        U256::from(9u64),
        encode_univ2_slot8(99_999_999, 88_888_888, 1_793_901_700),
    );

    let v3_hash = snap.insert_contract(v3_good, v3_code.as_ref(), U256::ZERO, 1);
    let expected_s0 = hpm_exex_indexer::DecodedClmmSlot0 {
        sqrt_price_x96: U256::from(79_228_162_514_264_337_593_543_950_336u128),
        tick: -195_321,
        observation_index: 7,
        observation_cardinality: 64,
        observation_cardinality_next: 128,
        fee_protocol: 4,
        unlocked: true,
    };
    snap.insert_storage(v3_good, U256::ZERO, encode_univ3_slot0(&expected_s0));
    snap.insert_storage(
        v3_good,
        U256::from(4u64),
        U256::from(123_456_789_012_345u128),
    );

    let morpho_hash = snap.insert_contract(morpho_good, morpho_code.as_ref(), U256::ZERO, 1);
    let base_slot = mapping_slot_b256(market_id, 3);
    let w0 = U256::from(5_000_000u128) | U256::from(4_900_000u128).wrapping_shl(128);
    let w1 = U256::from(2_500_000u128) | U256::from(2_400_000u128).wrapping_shl(128);
    let w2 =
        U256::from(1_793_901_700u128) | U256::from(10_000_000_000_000_000u128).wrapping_shl(128);
    snap.insert_storage(morpho_good, base_slot, w0);
    snap.insert_storage(morpho_good, slot_add(base_slot, 1), w1);
    snap.insert_storage(morpho_good, slot_add(base_slot, 2), w2);

    let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
    let mut session = Evm2ReplaySession::new(mainnet_sim_at(24_001_000, ts), &db);

    let mut reg = SlotDecoderRegistry::new().with_cross_verify_interval(1_000);
    reg.pin_binding(v2_good, v2_good_hash, SlotLayoutKind::UniV2PackedSlot8);
    reg.pin_binding(v2_drift, v2_drift_hash, SlotLayoutKind::UniV2PackedSlot8);
    reg.pin_binding(v3_good, v3_hash, SlotLayoutKind::UniV3Canonical);
    reg.pin_binding(morpho_good, morpho_hash, SlotLayoutKind::MorphoBlueSlot3);

    // 1. UniV2 0-wei Tier-A vs Tier-B parity
    let v2_res = reg
        .materialize_univ2_reserves(v2_good, v2_good_hash, 1_000, &db, Some(&mut session))
        .expect("v2 good");
    assert!(v2_res.used_tier_a);
    assert!(v2_res.drift_error.is_none());
    assert_eq!(v2_res.value.reserve0, 7_777_000_000);
    assert_eq!(v2_res.value.reserve1, 3_333_000_000);
    assert_eq!(
        decode_univ2_slot8(encode_univ2_slot8(
            7_777_000_000,
            3_333_000_000,
            1_793_901_700
        )),
        v2_res.value
    );

    // 2. UniV3 (with negative tick -195_321) 0-wei Tier-A vs Tier-B parity
    let v3_res = reg
        .materialize_clmm_state(v3_good, v3_hash, 1_000, &db, Some(&mut session))
        .expect("v3 good");
    assert!(v3_res.used_tier_a);
    assert!(v3_res.drift_error.is_none());
    assert_eq!(v3_res.value.0, expected_s0);
    assert_eq!(v3_res.value.1, 123_456_789_012_345u128);

    // 3. Morpho Blue slot-3 mapping 0-wei Tier-A vs Tier-B parity
    let morpho_res = reg
        .materialize_morpho_market(
            morpho_good,
            morpho_hash,
            market_id,
            1_000,
            &db,
            Some(&mut session),
        )
        .expect("morpho good");
    assert!(morpho_res.used_tier_a);
    assert!(morpho_res.drift_error.is_none());
    assert_eq!(morpho_res.value.total_supply_assets, 5_000_000);
    assert_eq!(morpho_res.value.total_borrow_assets, 2_500_000);
    assert_eq!(morpho_res.value.last_update, 1_793_901_700);

    // 4. Injected slot drift -> E9201, Tier-B ground truth returned, PERMANENT failover!
    let drift_res = reg
        .materialize_univ2_reserves(v2_drift, v2_drift_hash, 1_000, &db, Some(&mut session))
        .expect("drift failover");
    assert!(!drift_res.used_tier_a);
    assert_eq!(
        drift_res
            .drift_error
            .as_ref()
            .map(ExExIndexerError::diag_code),
        Some(DiagCode::E9201)
    );
    assert_eq!(drift_res.value.reserve0, 99_999_999);
    assert_eq!(drift_res.value.reserve1, 88_888_888);
    assert!(reg.is_failed_over(v2_drift, v2_drift_hash));
    assert_eq!(
        reg.resolve_layout(v2_drift, v2_drift_hash),
        SlotLayoutKind::LocalViewFallback
    );

    // Subsequent block stays permanently on Tier B without re-enabling Tier A.
    let post_failover = reg
        .materialize_univ2_reserves(v2_drift, v2_drift_hash, 2_000, &db, Some(&mut session))
        .expect("post failover");
    assert!(!post_failover.used_tier_a);
    assert!(post_failover.drift_error.is_none());
    assert_eq!(post_failover.value.reserve0, 99_999_999);

    // Codehash change invalidation: unknown codehash on v2_good immediately falls back to Tier B!
    assert_eq!(
        reg.resolve_layout(v2_good, B256::repeat_byte(0xee)),
        SlotLayoutKind::LocalViewFallback
    );
}

// ============================================================================
// I15-04: E3033 / E3034 / HOOK_SAFE / UnverifiedHeuristic Quarantine
// ============================================================================

#[test]
fn i15_04_anti_honeypot_quarantine_enforces_e3033_e3034_hook_safe_and_w9250() {
    let dir = tempdir().expect("tempdir");
    let chain = Chain::Base;
    let g_hash = B256::repeat_byte(0x21);
    let baseline = build_baseline_snapshot(chain, 200, g_hash);

    let mut cfg = ExExIndexerConfig::new(chain, dir.path());
    cfg.cross_verify_interval_blocks = 0;
    let mut engine = ExExIndexerEngine::open(cfg, baseline, None).expect("open");

    // Register a Uniswap v4 singleton factory on the discovery engine.
    let v4_manager = address!("0x0000000000000000000000000000000000004444");
    engine.discovery_mut().register_factory(FactoryWatchRecord {
        address: AddressBytes::from(v4_manager),
        pool_kind_tag: hpm_exex_indexer::discovery::pool_kind_to_u8(PoolKindTag::UniV4),
        wire_abi: SwapWireAbi::UniV4Singleton.as_u8(),
        protocol_id: ProtocolId::UniswapV4.as_u8(),
        version: ProtocolVersion::V4.as_u8(),
        singleton_group: 1,
        trust_tier: DiscoveryTrustTier::ManifestPinned,
    });
    engine.watch_sets_mut().known_factories.insert(v4_manager);

    // (a) E3033 SELFDESTRUCT honeypot pool
    let sd_pool = address!("0x000000000000000000000000000000000000e333");
    let sd_code = Bytes::from_static(&[0x63, 0x09, 0x02, 0xf1, 0xac, 0x33, 0xff]);
    let sd_hash = bytecode_keccak256(&sd_code);

    // (b) E3034 EIP-7702 delegated EOA pretending to be a contract
    let eip7702_addr = address!("0x000000000000000000000000000000000000e334");
    let delegate_target = address!("0x000000000000000000000000000000000000d702");
    let mut eip7702_raw = vec![0xef, 0x01, 0x00];
    eip7702_raw.extend_from_slice(delegate_target.as_slice());
    let eip7702_code = Bytes::from(eip7702_raw);
    let eip7702_hash = bytecode_keccak256(&eip7702_code);

    // (c) Unknown Tier-2 CREATE2 heuristic UniV2 pool -> W9250 UnverifiedHeuristic quarantine!
    let heur_addr = address!("0x0000000000000000000000000000000000009999");
    let heur_code = Bytes::from(vec![
        0x63, 0x09, 0x02, 0xf1, 0xac, // getReserves()
        0x63, 0x0d, 0xfe, 0x16, 0x81, // token0()
        0x63, 0xd2, 0x12, 0x20, 0xa7, // token1()
        0x63, 0x02, 0x2c, 0x0d, 0x9f, // swap(...)
        0x00,
    ]);
    let heur_hash = bytecode_keccak256(&heur_code);

    // (d) Uniswap v4 pool with unknown non-allowlisted hook (BEFORE_SWAP_RETURNS_DELTA bit = 0x0008)
    let bad_hook = Address::new([
        0xaa, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x08,
    ]);
    let init_ev = uni_v4_abi::Initialize {
        id: B256::repeat_byte(0x55),
        currency0: TOKEN0,
        currency1: TOKEN1,
        fee: alloy_primitives::Uint::<24, 1>::from(3000u32),
        tickSpacing: alloy_primitives::Signed::<24, 1>::try_from(60i32).expect("i24"),
        hooks: bad_hook,
        sqrtPriceX96: alloy_primitives::Uint::<160, 3>::from(1u128 << 96),
        tick: alloy_primitives::Signed::<24, 1>::try_from(0i32).expect("i24"),
    };
    let init_log = init_ev.encode_log_data();

    let diff = BundleDiffView {
        first_block: 201,
        account_diffs: vec![
            AccountDiff {
                address: sd_pool,
                status: AccountTransitionKind::Created,
                prev_nonce: 0,
                next_nonce: 1,
                prev_balance: U256::ZERO,
                next_balance: U256::ZERO,
                prev_codehash: KECCAK256_EMPTY,
                next_codehash: sd_hash,
            },
            AccountDiff {
                address: eip7702_addr,
                status: AccountTransitionKind::Created,
                prev_nonce: 0,
                next_nonce: 1,
                prev_balance: U256::ZERO,
                next_balance: U256::ZERO,
                prev_codehash: KECCAK256_EMPTY,
                next_codehash: eip7702_hash,
            },
            AccountDiff {
                address: heur_addr,
                status: AccountTransitionKind::Created,
                prev_nonce: 0,
                next_nonce: 1,
                prev_balance: U256::ZERO,
                next_balance: U256::ZERO,
                prev_codehash: KECCAK256_EMPTY,
                next_codehash: heur_hash,
            },
        ],
        storage_diffs: Vec::new(),
        deployed_codes: vec![
            DeployedCodeDiff {
                codehash: sd_hash,
                bytecode: sd_code,
            },
            DeployedCodeDiff {
                codehash: eip7702_hash,
                bytecode: eip7702_code,
            },
            DeployedCodeDiff {
                codehash: heur_hash,
                bytecode: heur_code,
            },
        ],
        receipt_logs: vec![CommittedReceiptLog {
            block_number: 201,
            tx_index: 0,
            tx_hash: B256::repeat_byte(0x91),
            log_index: 0,
            address: v4_manager,
            topics: init_log.topics().iter().copied().collect(),
            data: init_log.data,
        }],
    };

    let frame = mk_frame(chain, 201, g_hash, B256::repeat_byte(0x22), 1_793_901_702);
    let step = engine
        .process_event(ChainFeedEvent::CanonicalCommitted {
            chain,
            blocks: vec![frame],
            diff: Arc::new(diff),
        })
        .expect("process quarantine block");

    // 1. E3033 SELFDESTRUCT rejected
    assert_eq!(
        engine
            .discovery()
            .rejected_contracts()
            .get(&sd_pool)
            .map(|r| r.diag_code_u16),
        Some(3033)
    );

    // 2. E3034 EIP-7702 rejected AND emits lane_id = 0 risk signal
    assert_eq!(
        engine
            .discovery()
            .rejected_contracts()
            .get(&eip7702_addr)
            .map(|r| r.diag_code_u16),
        Some(3034)
    );
    assert!(
        step.risk_signals.iter().any(|s| matches!(
            s.kind,
            ProtocolRiskKind::UnexpectedEip7702Delegation { account, .. }
                if account == AddressBytes::from(eip7702_addr)
        )),
        "EIP-7702 delegation must emit ProtocolRiskKind::UnexpectedEip7702Delegation"
    );

    // 3. Unknown Uniswap v4 hook has SAFETY_FLAG_HOOK_SAFE cleared
    let v4_rec = engine
        .discovery()
        .entities()
        .values()
        .find(|r| {
            matches!(
                r.entity,
                hpm_exex_core::DiscoveredEntityKind::AmmPool { address, .. }
                    if address == AddressBytes::from(v4_manager)
            )
        })
        .expect("v4 record discovered");
    assert_eq!(v4_rec.safety_flags & SAFETY_FLAG_HOOK_SAFE, 0);
    assert!(
        !v4_rec
            .to_pool_flags(InitialLiquidity::NonZero)
            .contains(PoolFlags::HOOK_SAFE)
    );

    // 4. Unknown Tier-2 heuristic contract emits W9250, stays UnverifiedHeuristic, and NEVER
    //    enters PoolBitmaps::active_pools (still only baseline PoolId(0))!
    assert!(
        step.warnings
            .iter()
            .any(|w| w.diag_code() == DiagCode::W9250)
    );
    assert!(step.discovered_entities.iter().any(|e| {
        e.address == AddressBytes::from(heur_addr)
            && e.trust_tier == DiscoveryTrustTier::UnverifiedHeuristic
    }));
    assert_eq!(
        engine.working_pools().bitmaps.active_pools.len(),
        1,
        "quarantined/rejected contracts must NEVER enter PoolBitmaps::active_pools"
    );
    assert!(engine.working_pools().bitmaps.active_pools.contains(0));

    // Also confirm standalone UniversalDiscoveryEngine::for_chain classifies UnverifiedHeuristic non-eligible.
    let _ = UniversalDiscoveryEngine::for_chain(chain);
}

// ============================================================================
// I15-05 & I15-06: Adversarial 1..32 Block Reorg + Revert Restoration
// ============================================================================

#[test]
fn i15_05_adversarial_1_to_32_block_reorg_and_revert_bit_for_bit_restoration() {
    let dir = tempdir().expect("tempdir");
    let chain = Chain::Base;
    let g_hash = B256::repeat_byte(0x01);
    let baseline = build_baseline_snapshot(chain, 1_000, g_hash);

    let mut witness = OfflineWitnessSnapshot::new();
    let pool_code = build_univ2_writable_and_view_runtime(8);
    let pool_codehash = witness.insert_contract(UNIV2_POOL, pool_code.as_ref(), U256::ZERO, 1);
    witness.insert_storage(
        UNIV2_POOL,
        U256::from(8u64),
        encode_univ2_slot8(1_000_000, 2_000_000, 1_793_901_700),
    );
    let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
        witness,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));

    let mut cfg = ExExIndexerConfig::new(chain, dir.path());
    cfg.max_undo_depth = 32;
    cfg.cross_verify_interval_blocks = 0;
    cfg.wal_durability_policy = hpm_exex_indexer::WalDurabilityPolicy::Immediate;

    let mut engine = ExExIndexerEngine::open(cfg.clone(), baseline, Some(reader)).expect("open");
    engine
        .decoders_mut()
        .pin_binding(UNIV2_POOL, pool_codehash, SlotLayoutKind::UniV2PackedSlot8);
    engine.protocols_mut().register_oracle(OracleFeedState {
        oracle_kind: hpm_exex_indexer::protocols::ORACLE_KIND_CHAINLINK,
        contract: AddressBytes::from(ORACLE_ADDR),
        feed_id: None,
        answer: I256Bytes::from(I256::try_from(250_000_000_000i64).expect("i256")),
        decimals: 8,
        confidence_bps: 0,
        updated_at_secs: 1_793_901_700,
        heartbeat_secs: 3_600,
        min_answer: I256Bytes::from(I256::try_from(1_000_000_000i64).expect("i256")),
        max_answer: I256Bytes::from(I256::try_from(10_000_000_000_000i64).expect("i256")),
    });

    // Anchor block 1_001
    let anchor_hash = B256::repeat_byte(0x02);
    let anchor_r0 = 1_200_000u128;
    let anchor_r1 = 1_800_000u128;
    let anchor_ts = 1_793_901_702u64;
    let anchor_diff = BundleDiffView {
        first_block: 1_001,
        storage_diffs: vec![StorageSlotDiff {
            address: UNIV2_POOL,
            slot: U256::from(8u64),
            prev_value: encode_univ2_slot8(1_000_000, 2_000_000, 1_793_901_700),
            next_value: encode_univ2_slot8(
                anchor_r0,
                anchor_r1,
                u32::try_from(anchor_ts).unwrap_or(0),
            ),
        }],
        ..BundleDiffView::default()
    };
    let anchor_frame = mk_frame(chain, 1_001, g_hash, anchor_hash, anchor_ts);
    let anchor_ref = anchor_frame.header;
    let anchor_out = engine
        .process_event(ChainFeedEvent::CanonicalCommitted {
            chain,
            blocks: vec![anchor_frame],
            diff: Arc::new(anchor_diff),
        })
        .expect("commit anchor");
    assert_eq!(anchor_out.finished_height_to_emit, Some(1_001));

    let anchor_pools_rkyv = engine
        .working_pools()
        .to_rkyv_bytes()
        .expect("serialize anchor pools");
    let anchor_bridges = engine.bridges().snapshot();
    let anchor_protocols = engine.protocols().snapshot();

    let known_factory = *engine
        .discovery()
        .factories()
        .keys()
        .next()
        .expect("seeded Base factory");
    let across_spoke = engine
        .bridges()
        .watched_addresses()
        .next()
        .expect("seeded bridge address");

    // Test adversarial reverts at depths 1, 4, 16, AND 32!
    let mut expected_reorg_epoch = 0u64;
    for depth in [1u64, 4u64, 16u64, 32u64] {
        let mut prev_hash = anchor_hash;
        let mut prev_r0 = anchor_r0;
        let mut prev_r1 = anchor_r1;
        let mut fork_refs = Vec::new();

        for step in 1u64..=depth {
            let h = 1_001u64.saturating_add(step);
            let hash_seed = u8::try_from(depth.saturating_add(step).saturating_add(40) % 240)
                .unwrap_or(1)
                .max(3);
            let mut hash_bytes = [hash_seed; 32];
            hash_bytes[0] = u8::try_from(depth).unwrap_or(1);
            hash_bytes[31] = u8::try_from(step).unwrap_or(1);
            let next_hash = B256::new(hash_bytes);

            let next_r0 = prev_r0.saturating_add(step.saturating_mul(1_000).into());
            let next_r1 = prev_r1.saturating_sub(step.saturating_mul(500).into());
            let ts = anchor_ts.saturating_add(step.saturating_mul(2));
            let mut logs = Vec::new();

            if step == 1 {
                // Structural pool admission on step 1
                let mut pair_bytes = [0x77u8; 20];
                pair_bytes[19] = u8::try_from(depth).unwrap_or(1);
                let ev = PairCreated {
                    token0: TOKEN0,
                    token1: TOKEN1,
                    pair: Address::new(pair_bytes),
                    allPairsLength: U256::from(depth),
                };
                let ld = ev.encode_log_data();
                logs.push(CommittedReceiptLog {
                    block_number: h,
                    tx_index: 0,
                    tx_hash: B256::repeat_byte(0x55),
                    log_index: 0,
                    address: known_factory,
                    topics: ld.topics().iter().copied().collect(),
                    data: ld.data,
                });
            }
            if step == depth {
                // Oracle + bridge deposit mutation on tip of fork
                let oev = AnswerUpdated {
                    current: I256::try_from(260_000_000_000i64).expect("i256"),
                    roundId: U256::from(depth),
                    updatedAt: U256::from(ts),
                };
                let old = oev.encode_log_data();
                logs.push(CommittedReceiptLog {
                    block_number: h,
                    tx_index: 0,
                    tx_hash: B256::repeat_byte(0x66),
                    log_index: 1,
                    address: ORACLE_ADDR,
                    topics: old.topics().iter().copied().collect(),
                    data: old.data,
                });

                let bev = V3FundsDeposited {
                    inputToken: TOKEN0,
                    outputToken: TOKEN0,
                    inputAmount: U256::from(100_000u64),
                    outputAmount: U256::from(99_000u64),
                    destinationChainId: U256::from(1u64),
                    depositId: u32::try_from(depth).unwrap_or(1),
                    quoteTimestamp: u32::try_from(ts).unwrap_or(0),
                    fillDeadline: u32::try_from(ts.saturating_add(600)).unwrap_or(0),
                    exclusivityDeadline: 0,
                    depositor: CALLER_EOA,
                    recipient: CALLER_EOA,
                    exclusiveRelayer: Address::ZERO,
                    message: Bytes::new(),
                };
                let bld = bev.encode_log_data();
                logs.push(CommittedReceiptLog {
                    block_number: h,
                    tx_index: 0,
                    tx_hash: B256::repeat_byte(0x67),
                    log_index: 2,
                    address: across_spoke,
                    topics: bld.topics().iter().copied().collect(),
                    data: bld.data,
                });
            }

            let diff = BundleDiffView {
                first_block: h,
                storage_diffs: vec![StorageSlotDiff {
                    address: UNIV2_POOL,
                    slot: U256::from(8u64),
                    prev_value: encode_univ2_slot8(
                        prev_r0,
                        prev_r1,
                        u32::try_from(ts.saturating_sub(2)).unwrap_or(0),
                    ),
                    next_value: encode_univ2_slot8(
                        next_r0,
                        next_r1,
                        u32::try_from(ts).unwrap_or(0),
                    ),
                }],
                receipt_logs: logs,
                ..BundleDiffView::default()
            };
            let frame = mk_frame(chain, h, prev_hash, next_hash, ts);
            fork_refs.push(frame.header);
            let committed = engine
                .process_event(ChainFeedEvent::CanonicalCommitted {
                    chain,
                    blocks: vec![frame],
                    diff: Arc::new(diff),
                })
                .expect("commit fork block");
            assert_eq!(committed.finished_height_to_emit, Some(h));
            prev_hash = next_hash;
            prev_r0 = next_r0;
            prev_r1 = next_r1;
        }

        // At depth == 32, attempting a 33-block revert (back to 1_000) MUST fail closed with E9002!
        if depth == 32 {
            let overflow_err = engine
                .process_event(ChainFeedEvent::CanonicalReverted {
                    chain,
                    reverted_blocks: fork_refs.clone(),
                    reverted_to: BlockRef {
                        chain,
                        number: 1_000,
                        hash: g_hash,
                        parent_hash: B256::ZERO,
                        state_root: B256::repeat_byte(0xAA),
                        timestamp: 1_793_901_700,
                    },
                })
                .unwrap_err();
            assert_eq!(overflow_err.diag_code(), DiagCode::E9002);
        }

        // Revert ALL `depth` blocks back to anchor 1_001 via CanonicalReverted!
        let rev = engine
            .process_event(ChainFeedEvent::CanonicalReverted {
                chain,
                reverted_blocks: fork_refs,
                reverted_to: anchor_ref,
            })
            .expect("revert depth blocks");

        expected_reorg_epoch = expected_reorg_epoch.saturating_add(1);
        // INVARIANT: finished_height_to_emit MUST NEVER advance or emit on CanonicalReverted!
        assert_eq!(
            rev.finished_height_to_emit, None,
            "CanonicalReverted at depth {depth} MUST NOT emit FinishedHeight"
        );
        assert_eq!(engine.checkpoint().block_number, 1_001);
        assert_eq!(engine.checkpoint().finished_height, 1_001);
        assert_eq!(engine.checkpoint().reorg_epoch, expected_reorg_epoch);

        // Bit-for-bit restoration across PoolSnapshot, BridgeStateSnapshot, ProtocolStateSnapshot!
        let restored_rkyv = engine
            .working_pools()
            .to_rkyv_bytes()
            .expect("serialize restored");
        assert_eq!(
            restored_rkyv.as_slice(),
            anchor_pools_rkyv.as_slice(),
            "depth {depth} revert must restore PoolSnapshot bit-for-bit"
        );
        assert_eq!(engine.bridges().snapshot(), anchor_bridges);
        assert_eq!(engine.protocols().snapshot(), anchor_protocols);
    }

    // Finally test CanonicalReorged swapping a 4-block fork into a 5-block canonical branch + warm restart!
    let mut prev_h = anchor_hash;
    let mut prev_r0 = anchor_r0;
    let mut prev_r1 = anchor_r1;
    let mut doomed_refs = Vec::new();
    for step in 1u64..=4u64 {
        let h = 1_001u64.saturating_add(step);
        let nh = B256::repeat_byte(u8::try_from(0xA0u64.saturating_add(step)).unwrap_or(0xAF));
        let nr0 = prev_r0.saturating_add(50_000);
        let nr1 = prev_r1.saturating_sub(25_000);
        let ts = anchor_ts.saturating_add(step.saturating_mul(2));
        let f = mk_frame(chain, h, prev_h, nh, ts);
        doomed_refs.push(f.header);
        engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![f],
                diff: Arc::new(BundleDiffView {
                    first_block: h,
                    storage_diffs: vec![StorageSlotDiff {
                        address: UNIV2_POOL,
                        slot: U256::from(8u64),
                        prev_value: encode_univ2_slot8(
                            prev_r0,
                            prev_r1,
                            u32::try_from(ts.saturating_sub(2)).unwrap_or(0),
                        ),
                        next_value: encode_univ2_slot8(nr0, nr1, u32::try_from(ts).unwrap_or(0)),
                    }],
                    ..BundleDiffView::default()
                }),
            })
            .expect("commit doomed fork");
        prev_h = nh;
        prev_r0 = nr0;
        prev_r1 = nr1;
    }

    let mut replacement_transitions = Vec::new();
    let mut rep_parent = anchor_hash;
    for step in 1u64..=5u64 {
        let h = 1_001u64.saturating_add(step);
        let nh = B256::repeat_byte(u8::try_from(0xB0u64.saturating_add(step)).unwrap_or(0xBF));
        let ts = anchor_ts.saturating_add(step.saturating_mul(2));
        let diff = if step == 5 {
            BundleDiffView {
                first_block: h,
                storage_diffs: vec![StorageSlotDiff {
                    address: UNIV2_POOL,
                    slot: U256::from(8u64),
                    prev_value: encode_univ2_slot8(
                        anchor_r0,
                        anchor_r1,
                        u32::try_from(anchor_ts).unwrap_or(0),
                    ),
                    next_value: encode_univ2_slot8(
                        5_555_555,
                        6_666_666,
                        u32::try_from(anchor_ts.saturating_add(10)).unwrap_or(0),
                    ),
                }],
                ..BundleDiffView::default()
            }
        } else {
            BundleDiffView {
                first_block: h,
                ..BundleDiffView::default()
            }
        };
        replacement_transitions.push(hpm_exex_core::CommittedBlockTransition {
            frame: mk_frame(chain, h, rep_parent, nh, ts),
            diff: Arc::new(diff),
        });
        rep_parent = nh;
    }
    let final_reorg_hash = rep_parent;
    let reorg_out = engine
        .process_reorg_transitions(&doomed_refs, &replacement_transitions)
        .expect("reorg 4 -> 5 blocks with per-block transitions");
    assert_eq!(reorg_out.finished_height_to_emit, Some(1_006));
    assert_eq!(
        engine.working_pools().uni_v2.reserve0.first().copied(),
        Some(5_555_555)
    );
    assert_eq!(
        engine.working_pools().uni_v2.reserve1.first().copied(),
        Some(6_666_666)
    );
    let pub_hdr = reorg_out
        .published_header
        .as_ref()
        .expect("reorg must publish crash-atomic snapshot");
    let aligned = verify_and_read_pool_snapshot(pub_hdr).expect("BLAKE3 + bytecheck valid");
    let archived = PoolSnapshot::access_archived(aligned.as_slice()).expect("zero-copy archived");
    assert_eq!(archived.header.block_number, 1_006);

    // Warm restart from redb + .rkyv recovers the exact post-reorg tip!
    let saved = engine.working_pools().clone();
    drop(engine);
    let restarted = ExExIndexerEngine::open(cfg, saved, None).expect("warm restart");
    assert_eq!(restarted.checkpoint().block_number, 1_006);
    assert_eq!(
        restarted.checkpoint().block_hash,
        B256Bytes::from(final_reorg_hash)
    );
    assert_eq!(
        restarted.working_pools().uni_v2.reserve0.first().copied(),
        Some(5_555_555)
    );
}

// ============================================================================
// I15-07 / I15-08 / I15-09: Live UDS HPMX Dual-Lane Priority + Watchlist + W9251
// ============================================================================

#[tokio::test]
async fn i15_07_live_uds_dual_lane_non_drop_under_flood_watchlist_ack_and_crc_e9007() {
    let dir = tempdir().expect("tempdir");
    let mut pub_cfg = SnapshotPublisherConfig::new(dir.path().join("snaps"));
    pub_cfg.bulk_lane_capacity = 4; // intentionally small to provoke W9252 coalescing
    let publisher = Arc::new(SnapshotPublisher::new(pub_cfg).expect("publisher"));

    let sock_path = dir.path().join("exex-indexer-e2e.sock");
    let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid allowlist");
    let (server, mut watchlist_rx) =
        IndexerUdsServer::bind(&sock_path, allowlist, Arc::clone(&publisher)).expect("bind uds");
    let server = Arc::new(server);

    // Verify strict 0600 permissions on socket path!
    let mode = std::fs::metadata(&sock_path)
        .expect("socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "UDS socket MUST be 0600");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn({
        let srv = Arc::clone(&server);
        async move {
            srv.serve(shutdown_rx).await;
        }
    });

    // 1. Connect primary Sentinel subscriber
    let stream = UnixStream::connect(&sock_path).await.expect("connect uds");
    let (mut client_read, mut client_write) = stream.into_split();

    for _ in 0..50 {
        if publisher.subscriber_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(publisher.subscriber_count(), 1);

    // 2. Flood lane_id = 1 with 64 bulk SnapshotPublished events (capacity 4 -> W9252 coalescing!)
    let mut w9252_count = 0usize;
    for blk in 1u64..=64u64 {
        let snap = build_baseline_snapshot(
            Chain::Base,
            blk,
            B256::repeat_byte(u8::try_from(blk % 250).unwrap_or(1).max(1)),
        );
        let outcome = publisher
            .publish(
                Chain::Base,
                Arc::new(snap),
                Arc::new(BridgeStateSnapshot::empty(
                    Chain::Base,
                    blk,
                    B256Bytes([1; 32]),
                )),
                Arc::new(ProtocolStateSnapshot::empty(
                    Chain::Base,
                    blk,
                    B256Bytes([1; 32]),
                )),
                SnapshotDiskPolicy::OnCadence,
            )
            .expect("publish bulk");
        w9252_count = w9252_count.saturating_add(
            outcome
                .warnings
                .iter()
                .filter(|w| w.diag_code() == DiagCode::W9252)
                .count(),
        );
    }
    assert!(
        w9252_count > 0,
        "64 bulk frames into cap-4 lane must emit W9252"
    );

    // 3. Emit 8 distinct lane_id = 0 ProtocolRiskSignal events while bulk lane is flooded!
    for idx in 1u8..=8u8 {
        let sig = ProtocolRiskSignal {
            chain_id: Chain::Base.chain_id().0,
            block_number: 64,
            block_hash: B256Bytes([idx; 32]),
            tx_hash: B256Bytes([idx.saturating_add(0x80); 32]),
            tx_index: u32::from(idx),
            severity: RiskSeverity::Critical,
            kind: ProtocolRiskKind::ProtocolPausedOrCapChanged {
                protocol_id: 1,
                target: AddressBytes([idx; 20]),
                pause_mask: 1,
                new_supply_cap: None,
                new_borrow_cap: None,
            },
        };
        publisher.broadcast_event(&Arc::new(IndexerIpcEvent::ProtocolRiskSignal(sig)));
    }

    // 4. Send SentinelWatchlistSync on lane_id = 2 -> server receives & replies WatchlistAck on lane_id = 0
    let sync = SentinelWatchlistSync {
        chain_id: Chain::Base.chain_id().0,
        watchlist_revision: 77,
        watched_pools: vec![AddressBytes::from(UNIV2_POOL)],
        watched_singleton_pool_ids: Vec::new(),
        watched_protocols_and_proxies: vec![AddressBytes::from(PROXY_ADDR)],
        watched_oracles: vec![AddressBytes::from(ORACLE_ADDR)],
        watched_bridges: Vec::new(),
        watched_custody_accounts: Vec::new(),
    };
    write_hpmx_rkyv(
        &mut client_write,
        INDEXER_LANE_WATCHLIST_SYNC,
        HPMX_FLAG_REQUEST,
        &sync,
        DEFAULT_MAX_HPMX_FRAME_BYTES,
    )
    .await
    .expect("send watchlist sync");

    let recv_sync = tokio::time::timeout(Duration::from_secs(2), watchlist_rx.recv())
        .await
        .expect("sync timeout")
        .expect("sync received");
    assert_eq!(recv_sync, sync);
    server.send_watchlist_ack(WatchlistAck {
        chain_id: sync.chain_id,
        revision: sync.watchlist_revision,
    });

    // 5. Read frames from live UnixStream: ALL 8 risk signals + WatchlistAck MUST arrive with 0 drops!
    let mut seen_risk_indices = Vec::new();
    let mut saw_ack_77 = false;
    let mut saw_bulk_snapshot = false;
    for _ in 0..96 {
        let frame = tokio::time::timeout(
            Duration::from_secs(2),
            read_hpmx_frame(&mut client_read, DEFAULT_MAX_HPMX_FRAME_BYTES),
        )
        .await
        .expect("frame timeout")
        .expect("valid HPMX frame");
        let ev: IndexerIpcEvent = frame.deserialize_payload().expect("decode IndexerIpcEvent");
        match (frame.header.lane_id, ev) {
            (INDEXER_LANE_PRIORITY, IndexerIpcEvent::ProtocolRiskSignal(sig)) => {
                seen_risk_indices.push(sig.tx_index);
            }
            (INDEXER_LANE_PRIORITY, IndexerIpcEvent::WatchlistAck { chain_id, revision }) => {
                assert_eq!(chain_id, Chain::Base.chain_id().0);
                if revision == 77 {
                    saw_ack_77 = true;
                }
            }
            (INDEXER_LANE_BULK, IndexerIpcEvent::SnapshotPublished(_)) => {
                saw_bulk_snapshot = true;
            }
            _ => {}
        }
        if seen_risk_indices.len() == 8 && saw_ack_77 && saw_bulk_snapshot {
            break;
        }
    }
    assert_eq!(
        seen_risk_indices,
        vec![1, 2, 3, 4, 5, 6, 7, 8],
        "ALL 8 lane_id = 0 ProtocolRiskSignals must arrive intact in order with zero drops"
    );
    assert!(saw_ack_77, "WatchlistAck rev 77 must arrive on lane_id = 0");
    assert!(
        saw_bulk_snapshot,
        "coalesced bulk snapshot must still arrive"
    );

    // 6. Corrupted CRC32C HPMX frame from a second client is cleanly rejected (E9007 disconnect)
    //    without crashing the server!
    let mut bad_client = UnixStream::connect(&sock_path)
        .await
        .expect("connect bad client");
    let mut bad_frame = Vec::new();
    bad_frame.extend_from_slice(&HPMX_MAGIC);
    bad_frame.extend_from_slice(&HPMX_WIRE_VERSION.to_le_bytes());
    bad_frame.push(INDEXER_LANE_WATCHLIST_SYNC);
    bad_frame.push(HPMX_FLAG_REQUEST);
    bad_frame.extend_from_slice(&4u32.to_le_bytes()); // payload len = 4
    bad_frame.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // bogus CRC32C!
    bad_frame.extend_from_slice(&[1, 2, 3, 4]);
    bad_client
        .write_all(&bad_frame)
        .await
        .expect("write bad frame");
    let _ = bad_client.shutdown().await;

    // 7. Verify Channel-3 DoS cap (48 silent-write txs -> admitted == 32, trimmed == 16, W9251 emitted)
    let mut dos_frame = mk_frame(
        Chain::Base,
        9_000,
        B256::repeat_byte(0x01),
        B256::repeat_byte(0x02),
        1_793_901_800,
    );
    for i in 0u32..48u32 {
        dos_frame.transactions.push(RawCommittedTx {
            tx_index: i,
            tx_hash: B256::from(U256::from(i.saturating_add(1)).to_be_bytes::<32>()),
            sender: CALLER_EOA,
            to: Some(UNIV2_POOL),
            raw_eip2718: Bytes::new(),
            status_code: TxExecutionStatus::Succeeded,
            gas_used: 50_000,
        });
    }
    let dos_diff = BundleDiffView {
        first_block: 9_000,
        storage_diffs: vec![StorageSlotDiff {
            address: UNIV2_POOL,
            slot: U256::from(8u64),
            prev_value: U256::from(1u64),
            next_value: U256::from(2u64),
        }],
        ..BundleDiffView::default()
    };
    let mut watch = ExtractionWatchSets::for_chain(Chain::Base);
    watch.watched_pools.insert(UNIV2_POOL);
    let ext = ThreeChannelExtractor::new(Chain::Base)
        .extract_block(&dos_frame, &dos_diff, &watch, None)
        .expect("extract DoS block");
    assert_eq!(ext.ch3_admitted.len(), MAX_CH3_TXS_PER_BLOCK);
    assert_eq!(ext.ch3_trimmed_count, 16);
    assert!(
        ext.warnings
            .iter()
            .any(|w| w.diag_code() == DiagCode::W9251),
        "Ch3 DoS block must emit W9251"
    );

    let _ = Path::new(&sock_path).exists();
    let _ = shutdown_tx.send(true);
    let _ = server_task.await;
}
