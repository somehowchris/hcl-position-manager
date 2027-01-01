//! Integration tests for `ErpcForkDb` cold prefetch (`prefetch_for_bundle` / `prefetch_for_bundles`)
//! and speculative batched `block_hash(H - N)` verification with `FC-08` reorg fallback.

#![expect(
    clippy::expect_used,
    reason = "integration test fixtures assert setup invariants with expect"
)]

#[expect(
    dead_code,
    reason = "shared fixture module includes additional compiled bytecodes used by sibling tests"
)]
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use alloy_primitives::{Address, B256, U256, address, keccak256};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::{
    AssetId, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::{
    LoweredBundle, LoweredPayload, RawCallTx, SealedCodePin, SealedProxyExpectation,
    SealedTxEnvelope,
};
use hpm_registry::{EIP1967_IMPLEMENTATION_SLOT, MutableProxyPolicy, ProxyVerificationMode};
use hpm_rpc::{ErpcClient, ErpcConfig, SnapshotHeader};
use hpm_sim::{
    AssetBasePrice, BaseL1FeeConfig, ContractVerificationSpec, ErpcForkDb, MAINNET_BPO2_TIMESTAMP,
    OfflineWitnessDb, OfflineWitnessSnapshot, PostConditionEnforcement, RegistryEnforcement,
    SimBackendDb, SimError, SimStateRead, SimulationBlockMode, SimulationRequest, Simulator,
    TrackedAllowanceQuery, TrackedBalanceQuery, WitnessMissPolicy,
    compute_simulation_report_digest, runtime_codehash,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const SENDER: Address = address!("0x1000000000000000000000000000000000000001");
const RECEIVER: Address = address!("0x2000000000000000000000000000000000000002");
const COINBASE: Address = address!("0x3000000000000000000000000000000000000003");
const VAULT: Address = address!("0x4000000000000000000000000000000000000004");
const ROUTER: Address = address!("0x5000000000000000000000000000000000000005");
const POOL_A: Address = address!("0x5100000000000000000000000000000000000001");
const POOL_B: Address = address!("0x5100000000000000000000000000000000000002");
const PROXY_1: Address = address!("0x6000000000000000000000000000000000000001");
const PROXY_2: Address = address!("0x6000000000000000000000000000000000000002");
const IMPL_1: Address = address!("0x6100000000000000000000000000000000000001");
const IMPL_2: Address = address!("0x6100000000000000000000000000000000000002");
const TOKEN_0: Address = address!("0x7000000000000000000000000000000000000000");
const TOKEN_1: Address = address!("0x7000000000000000000000000000000000000001");
const TOKEN_2: Address = address!("0x7000000000000000000000000000000000000002");
const TOKEN_3: Address = address!("0x7000000000000000000000000000000000000003");
const SPENDER: Address = address!("0x8000000000000000000000000000000000000001");

type AccessListMap = BTreeMap<(Address, Vec<u8>), Vec<(Address, Vec<B256>)>>;

sol! {
    function balanceOf(address account) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
}

fn multi_slot_reader_bytecode(num_slots: u8) -> Vec<u8> {
    let mut code = Vec::new();
    code.extend_from_slice(&[0x60, 0x00, 0x35]);
    for s in 0..num_slots {
        code.extend_from_slice(&[0x60, s, 0x54, 0x01]);
    }
    code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    code
}

fn router_bytecode() -> Vec<u8> {
    let mut code = Vec::new();
    code.extend_from_slice(&[0x60, 0x00, 0x35]);
    for s in 0u8..16 {
        code.extend_from_slice(&[0x60, s, 0x54, 0x01]);
    }
    for pool in [POOL_A, POOL_B] {
        code.extend_from_slice(&[0x60, 0x20, 0x60, 0x00, 0x60, 0x20, 0x60, 0x00]);
        code.push(0x73);
        code.extend_from_slice(pool.as_slice());
        code.extend_from_slice(&[0x62, 0x07, 0xa1, 0x20, 0xfa, 0x50]);
        code.extend_from_slice(&[0x60, 0x00, 0x51, 0x01]);
    }
    code.extend_from_slice(&[0x80, 0x60, 0x00, 0x55]);
    code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    code
}

fn erc20_balance_slot(account: Address) -> U256 {
    let mut buf = [0u8; 64];
    if let Some(dst) = buf.get_mut(12..32) {
        dst.copy_from_slice(account.as_slice());
    }
    U256::from_be_bytes(keccak256(buf).0)
}

fn erc20_allowance_slot(owner: Address, spender: Address) -> U256 {
    let mut inner = [0u8; 64];
    if let Some(dst) = inner.get_mut(12..32) {
        dst.copy_from_slice(owner.as_slice());
    }
    if let Some(last) = inner.get_mut(63) {
        *last = 1;
    }
    let inner_hash = keccak256(inner);
    let mut outer = [0u8; 64];
    if let Some(dst) = outer.get_mut(12..32) {
        dst.copy_from_slice(spender.as_slice());
    }
    if let Some(dst) = outer.get_mut(32..64) {
        dst.copy_from_slice(inner_hash.as_slice());
    }
    U256::from_be_bytes(keccak256(outer).0)
}

#[derive(Clone)]
struct MockAccount {
    balance: U256,
    nonce: u64,
    code: Vec<u8>,
}

#[derive(Clone)]
struct MockBlock {
    number: u64,
    hash: B256,
    parent_hash: B256,
    state_root: B256,
    timestamp: u64,
    base_fee: u128,
    mix_hash: B256,
}

struct MockRpcBehavior {
    reject_batches: AtomicBool,
    batch_limit: AtomicUsize,
    disable_access_list: AtomicBool,
    non_canonical_reads: AtomicBool,
    storage_errors: parking_lot::Mutex<BTreeMap<U256, &'static str>>,
    fault_every_n: AtomicUsize,
    /// When non-zero, `eth_getBlockByNumber(n)` returns a forked block for heights in
    /// `[reorg_fork_floor, head.number - 1]`.
    reorg_fork_floor: AtomicU64,
    /// When non-zero, `eth_getBlockByNumber(tamper_parent_height)` preserves the canonical
    /// `block_hash` and `block_number` while tampering `parent_hash` according to
    /// `tamper_parent_mode` (`1` = arbitrary forged hash, `2` = zero hash, `3` = self hash).
    tamper_parent_height: AtomicU64,
    tamper_parent_mode: AtomicUsize,
    /// When non-zero, `eth_getBlockByNumber(drop_block_height)` returns `null`.
    drop_block_height: AtomicU64,
}

impl Default for MockRpcBehavior {
    fn default() -> Self {
        Self {
            reject_batches: AtomicBool::new(false),
            batch_limit: AtomicUsize::new(usize::MAX),
            disable_access_list: AtomicBool::new(false),
            non_canonical_reads: AtomicBool::new(false),
            storage_errors: parking_lot::Mutex::default(),
            fault_every_n: AtomicUsize::new(0),
            reorg_fork_floor: AtomicU64::new(0),
            tamper_parent_height: AtomicU64::new(0),
            tamper_parent_mode: AtomicUsize::new(0),
            drop_block_height: AtomicU64::new(0),
        }
    }
}

struct MockRpcState {
    head: MockBlock,
    blocks_by_number: BTreeMap<u64, MockBlock>,
    blocks_by_hash: BTreeMap<B256, MockBlock>,
    accounts: BTreeMap<Address, MockAccount>,
    storage: BTreeMap<(Address, U256), B256>,
    access_lists: AccessListMap,
    behavior: MockRpcBehavior,
    http_requests: AtomicUsize,
    rpc_calls: AtomicUsize,
    fault_counter: AtomicUsize,
    by_hash_calls: AtomicUsize,
}

fn block_to_json(blk: &MockBlock) -> Value {
    json!({
        "number": format!("{:#x}", blk.number),
        "hash": format!("{:#x}", blk.hash),
        "parentHash": format!("{:#x}", blk.parent_hash),
        "nonce": "0x0000000000000000",
        "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
        "stateRoot": format!("{:#x}", blk.state_root),
        "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
        "miner": "0x0000000000000000000000000000000000000000",
        "mixHash": format!("{:#x}", blk.mix_hash),
        "difficulty": "0x0",
        "extraData": "0x",
        "gasLimit": "0x1c9c380",
        "gasUsed": "0x0",
        "timestamp": format!("{:#x}", blk.timestamp),
        "baseFeePerGas": format!("{:#x}", blk.base_fee),
        "excessBlobGas": "0x2faf080",
        "transactions": [],
        "uncles": []
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "test fixture seeds multi-contract DeFi accounts, proxies, ERC-20 slots, and canonical 260-block chain"
)]
fn build_fixture_state() -> (Arc<MockRpcState>, SnapshotHeader, OfflineWitnessDb) {
    let head_num: u64 = 25_800_000;
    let base_ts = MAINNET_BPO2_TIMESTAMP + 3_600;
    let mut blocks_by_number = BTreeMap::new();
    let mut blocks_by_hash = BTreeMap::new();
    let mut parent = B256::repeat_byte(0x01);
    for n in (head_num - 260)..=head_num {
        let mut h_in = [0u8; 40];
        if let Some(dst) = h_in.get_mut(0..8) {
            dst.copy_from_slice(&n.to_be_bytes());
        }
        if let Some(dst) = h_in.get_mut(8..40) {
            dst.copy_from_slice(parent.as_slice());
        }
        let hash = keccak256(h_in);
        let blk = MockBlock {
            number: n,
            hash,
            parent_hash: parent,
            state_root: B256::repeat_byte(0xAB),
            timestamp: base_ts - (head_num - n) * 12,
            base_fee: 1_000_000_000,
            mix_hash: B256::repeat_byte(0x77),
        };
        blocks_by_number.insert(n, blk.clone());
        blocks_by_hash.insert(hash, blk);
        parent = hash;
    }
    let head = blocks_by_number.get(&head_num).expect("head block").clone();
    let header = SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number: head.number,
        block_hash: head.hash,
        parent_hash: head.parent_hash,
        state_root: head.state_root,
        timestamp: head.timestamp,
        base_fee_per_gas: head.base_fee,
        excess_blob_gas: Some(50_000_000),
        prevrandao: Some(head.mix_hash),
    };

    let erc20_code = common::decode_bytecode(common::MOCK_ERC20_HEX);
    let impl_code = common::decode_bytecode(common::MOCK_IMPL_V1_HEX);
    let pool_code = multi_slot_reader_bytecode(12);
    let rtr_code = router_bytecode();
    let proxy_code = vec![0x60, 0x00, 0x60, 0x00, 0xf3];

    let mut accounts = BTreeMap::new();
    accounts.insert(
        SENDER,
        MockAccount {
            balance: U256::from(100_000_000_000_000_000_000u128),
            nonce: 0,
            code: Vec::new(),
        },
    );
    accounts.insert(
        RECEIVER,
        MockAccount {
            balance: U256::from(1_000_000u64),
            nonce: 0,
            code: Vec::new(),
        },
    );
    accounts.insert(
        COINBASE,
        MockAccount {
            balance: U256::ZERO,
            nonce: 0,
            code: Vec::new(),
        },
    );
    accounts.insert(
        VAULT,
        MockAccount {
            balance: U256::from(5_000_000_000_000_000_000u128),
            nonce: 1,
            code: Vec::new(),
        },
    );
    accounts.insert(
        ROUTER,
        MockAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: rtr_code,
        },
    );
    accounts.insert(
        POOL_A,
        MockAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: pool_code.clone(),
        },
    );
    accounts.insert(
        POOL_B,
        MockAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: pool_code,
        },
    );
    for (proxy, imp) in [(PROXY_1, IMPL_1), (PROXY_2, IMPL_2)] {
        accounts.insert(
            proxy,
            MockAccount {
                balance: U256::ZERO,
                nonce: 1,
                code: proxy_code.clone(),
            },
        );
        accounts.insert(
            imp,
            MockAccount {
                balance: U256::ZERO,
                nonce: 1,
                code: impl_code.clone(),
            },
        );
    }
    for tok in [TOKEN_0, TOKEN_1, TOKEN_2, TOKEN_3] {
        accounts.insert(
            tok,
            MockAccount {
                balance: U256::ZERO,
                nonce: 1,
                code: erc20_code.clone(),
            },
        );
    }

    let mut storage = BTreeMap::new();
    for s in 0u64..16 {
        storage.insert((ROUTER, U256::from(s)), B256::from(U256::from(100 + s)));
    }
    for s in 0u64..12 {
        storage.insert((POOL_A, U256::from(s)), B256::from(U256::from(200 + s)));
        storage.insert((POOL_B, U256::from(s)), B256::from(U256::from(300 + s)));
    }
    let impl_slot = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
    storage.insert((PROXY_1, impl_slot), IMPL_1.into_word());
    storage.insert((PROXY_2, impl_slot), IMPL_2.into_word());

    let mut access_lists: AccessListMap = BTreeMap::new();
    let router_slots: Vec<B256> = (0u64..16).map(|s| B256::from(U256::from(s))).collect();
    let pool_slots: Vec<B256> = (0u64..12).map(|s| B256::from(U256::from(s))).collect();
    for delta in 1u64..=4 {
        let mut cd = vec![0u8; 32];
        if let Some(dst) = cd.get_mut(24..32) {
            dst.copy_from_slice(&delta.to_be_bytes());
        }
        access_lists.insert(
            (ROUTER, cd),
            vec![
                (ROUTER, router_slots.clone()),
                (POOL_A, pool_slots.clone()),
                (POOL_B, pool_slots.clone()),
            ],
        );
    }

    for (idx, tok) in [TOKEN_0, TOKEN_1, TOKEN_2, TOKEN_3].into_iter().enumerate() {
        let idx_u64 = u64::try_from(idx).expect("small index");
        for holder in [SENDER, VAULT] {
            let bslot = erc20_balance_slot(holder);
            storage.insert(
                (tok, bslot),
                B256::from(U256::from(1_000_000_000u64 + idx_u64 * 1_000)),
            );
            let cd = balanceOfCall { account: holder }.abi_encode();
            access_lists.insert((tok, cd), vec![(tok, vec![B256::from(bslot)])]);
        }
        let aslot = erc20_allowance_slot(SENDER, SPENDER);
        storage.insert((tok, aslot), B256::from(U256::from(50_000u64)));
        let cd = allowanceCall {
            owner: SENDER,
            spender: SPENDER,
        }
        .abi_encode();
        access_lists.insert((tok, cd), vec![(tok, vec![B256::from(aslot)])]);
    }

    // Build exact bit-identical `OfflineWitnessDb` oracle for ground-truth parity verification.
    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    for (&addr, acct) in &accounts {
        if !acct.code.is_empty() {
            let _ = snap.insert_contract(addr, &acct.code, acct.balance, acct.nonce);
        } else if acct.balance.is_zero() && acct.nonce == 0 {
            snap.insert_empty_account(addr);
        } else {
            snap.insert_eoa(addr, acct.balance, acct.nonce);
        }
    }
    for (&(addr, slot), &word) in &storage {
        snap.insert_storage(addr, slot, U256::from_be_bytes(word.0));
    }
    let witness_db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

    let state = Arc::new(MockRpcState {
        head,
        blocks_by_number,
        blocks_by_hash,
        accounts,
        storage,
        access_lists,
        behavior: MockRpcBehavior::default(),
        http_requests: AtomicUsize::new(0),
        rpc_calls: AtomicUsize::new(0),
        fault_counter: AtomicUsize::new(0),
        by_hash_calls: AtomicUsize::new(0),
    });
    (state, header, witness_db)
}

#[expect(
    clippy::too_many_lines,
    reason = "loopback JSON-RPC test server dispatches standard Ethereum read methods with fault and reorg toggles"
)]
fn handle_single_rpc(state: &MockRpcState, item: &Value) -> Value {
    state.rpc_calls.fetch_add(1, Ordering::Relaxed);
    let id = item.get("id").cloned().unwrap_or_else(|| json!(1));
    let method = item.get("method").and_then(Value::as_str).unwrap_or("");
    let params = item
        .get("params")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let is_pinned_state_read = matches!(
        method,
        "eth_getBalance"
            | "eth_getCode"
            | "eth_getTransactionCount"
            | "eth_getStorageAt"
            | "eth_createAccessList"
    );
    if is_pinned_state_read && state.behavior.non_canonical_reads.load(Ordering::Acquire) {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32000, "message": "block is not canonical"}
        });
    }

    let is_historical_block_num = method == "eth_getBlockByNumber"
        && params
            .first()
            .and_then(Value::as_str)
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .is_some_and(|n| n < state.head.number);
    let fault_n = state.behavior.fault_every_n.load(Ordering::Acquire);
    if fault_n > 0
        && (is_pinned_state_read || is_historical_block_num || method == "eth_getBlockByHash")
        && state.fault_counter.fetch_add(1, Ordering::Relaxed) % fault_n == (fault_n - 1)
    {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32000, "message": "header not found"}
        });
    }

    if method == "eth_createAccessList"
        && state.behavior.disable_access_list.load(Ordering::Acquire)
    {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32601, "message": "method not found"}
        });
    }

    let result = match method {
        "eth_getBlockByNumber" => {
            let num_str = params.first().and_then(Value::as_str).unwrap_or("latest");
            let num = if num_str == "latest" {
                state.head.number
            } else {
                u64::from_str_radix(num_str.trim_start_matches("0x"), 16).unwrap_or(0)
            };
            let fork_floor = state.behavior.reorg_fork_floor.load(Ordering::Acquire);
            let tamper_height = state.behavior.tamper_parent_height.load(Ordering::Acquire);
            let tamper_mode = state.behavior.tamper_parent_mode.load(Ordering::Acquire);
            let drop_height = state.behavior.drop_block_height.load(Ordering::Acquire);
            if drop_height > 0 && num == drop_height {
                Value::Null
            } else {
                state.blocks_by_number.get(&num).map_or(Value::Null, |blk| {
                    if fork_floor > 0 && num >= fork_floor && num < state.head.number {
                        let mut forked = blk.clone();
                        forked.hash =
                            keccak256([b"orphaned".as_slice(), blk.hash.as_slice()].concat());
                        forked.parent_hash = keccak256(
                            [b"orphaned-p".as_slice(), blk.parent_hash.as_slice()].concat(),
                        );
                        block_to_json(&forked)
                    } else if tamper_height > 0 && num == tamper_height && tamper_mode > 0 {
                        let mut tampered = blk.clone();
                        tampered.parent_hash = match tamper_mode {
                            2 => B256::ZERO,
                            3 => blk.hash,
                            _ => keccak256(
                                [b"forged-parent".as_slice(), blk.parent_hash.as_slice()].concat(),
                            ),
                        };
                        block_to_json(&tampered)
                    } else {
                        block_to_json(blk)
                    }
                })
            }
        }
        "eth_getBlockByHash" => {
            state.by_hash_calls.fetch_add(1, Ordering::Relaxed);
            let hash_str = params.first().and_then(Value::as_str).unwrap_or("");
            let hash = hash_str.parse::<B256>().unwrap_or(B256::ZERO);
            state
                .blocks_by_hash
                .get(&hash)
                .map_or(Value::Null, block_to_json)
        }
        "eth_getBalance" => {
            let addr = params
                .first()
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Address>().ok())
                .unwrap_or(Address::ZERO);
            let bal = state.accounts.get(&addr).map_or(U256::ZERO, |a| a.balance);
            json!(format!("{bal:#x}"))
        }
        "eth_getCode" => {
            let addr = params
                .first()
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Address>().ok())
                .unwrap_or(Address::ZERO);
            let code = state
                .accounts
                .get(&addr)
                .map_or(&[][..], |a| a.code.as_slice());
            json!(format!("0x{}", hex::encode(code)))
        }
        "eth_getTransactionCount" => {
            let addr = params
                .first()
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Address>().ok())
                .unwrap_or(Address::ZERO);
            let nonce = state.accounts.get(&addr).map_or(0u64, |a| a.nonce);
            json!(format!("{nonce:#x}"))
        }
        "eth_getStorageAt" => {
            let addr = params
                .first()
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Address>().ok())
                .unwrap_or(Address::ZERO);
            let slot_str = params.get(1).and_then(Value::as_str).unwrap_or("0x0");
            let slot =
                U256::from_str_radix(slot_str.trim_start_matches("0x"), 16).unwrap_or(U256::ZERO);
            if let Some(message) = state.behavior.storage_errors.lock().get(&slot) {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32000, "message": message}
                });
            }
            let word = state
                .storage
                .get(&(addr, slot))
                .copied()
                .unwrap_or(B256::ZERO);
            json!(format!("{word:#x}"))
        }
        "eth_createAccessList" => {
            let tx = params.first().cloned().unwrap_or(Value::Null);
            let to = tx
                .get("to")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Address>().ok())
                .unwrap_or(Address::ZERO);
            let input_hex = tx
                .get("input")
                .or_else(|| tx.get("data"))
                .and_then(Value::as_str)
                .unwrap_or("0x");
            let input_bytes = hex::decode(input_hex.trim_start_matches("0x")).unwrap_or_default();
            let items: Vec<Value> = state
                .access_lists
                .get(&(to, input_bytes))
                .map_or_default(|entries| {
                    entries
                        .iter()
                        .map(|(addr, keys)| {
                            json!({
                                "address": format!("{addr:#x}"),
                                "storageKeys": keys.iter().map(|k| format!("{k:#x}")).collect::<Vec<_>>()
                            })
                        })
                        .collect()
                });
            json!({
                "accessList": items,
                "gasUsed": "0x186a0"
            })
        }
        _ => {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32601, "message": "method not found"}
            });
        }
    };
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

#[derive(Clone, Copy, Debug)]
enum BatchFault {
    DropSocket,
    BadGateway,
    Unprocessable,
}

async fn spawn_mock_rpc(state: Arc<MockRpcState>) -> u16 {
    spawn_mock_rpc_with_faults(state, &[]).await
}

async fn spawn_mock_rpc_with_faults(
    state: Arc<MockRpcState>,
    faults: &'static [BatchFault],
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                loop {
                    let mut content_len = 0usize;
                    let mut line = String::new();
                    let mut got_headers = false;
                    loop {
                        line.clear();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {
                                if line == "\r\n" || line == "\n" {
                                    break;
                                }
                                got_headers = true;
                                if let Some(v) =
                                    line.to_ascii_lowercase().strip_prefix("content-length:")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                    if !got_headers {
                        return;
                    }
                    let mut body = vec![0u8; content_len];
                    if reader.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let request_index = st.http_requests.fetch_add(1, Ordering::Relaxed);
                    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    if parsed.as_array().is_some_and(|items| {
                        items.len() > st.behavior.batch_limit.load(Ordering::Acquire)
                    }) {
                        let _ = write_half.write_all(
                            b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        ).await;
                        return;
                    }
                    if !faults.is_empty() {
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    }
                    if parsed.is_array()
                        && let Some(fault) = faults.get(request_index)
                    {
                        let status = match fault {
                            BatchFault::DropSocket => return,
                            BatchFault::BadGateway => "502 Bad Gateway",
                            BatchFault::Unprocessable => "422 Unprocessable Content",
                        };
                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = write_half.write_all(response.as_bytes()).await;
                        return;
                    }
                    let resp_val = match parsed {
                        Value::Array(_) if st.behavior.reject_batches.load(Ordering::Acquire) => {
                            json!({
                                "jsonrpc": "2.0",
                                "id": null,
                                "error": {"code": -32600, "message": "batch requests are not supported"}
                            })
                        }
                        Value::Array(items) => Value::Array(
                            items.iter().map(|it| handle_single_rpc(&st, it)).collect(),
                        ),
                        single => handle_single_rpc(&st, &single),
                    };
                    let resp_bytes = serde_json::to_vec(&resp_val).expect("serialize response");
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        resp_bytes.len()
                    );
                    let mut frame = Vec::with_capacity(header.len() + resp_bytes.len());
                    frame.extend_from_slice(header.as_bytes());
                    frame.extend_from_slice(&resp_bytes);
                    if write_half.write_all(&frame).await.is_err()
                        || write_half.flush().await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    port
}

#[expect(
    clippy::too_many_lines,
    reason = "test builder constructs a complete sealed LoweredBundle and SimulationRequest fixture"
)]
fn build_bundle_and_request(
    header: SnapshotHeader,
    delta: u64,
) -> (LoweredBundle, SimulationRequest<'static>) {
    let mandate = RiskMandate {
        name: "prefetch-parity-test".to_owned(),
        chains: BTreeSet::from([Chain::EthereumMainnet]),
        protocols: BTreeSet::from([ProtocolId::Weth]),
        max_slippage_bps: Bps::new(50).expect("bps"),
        max_drain_bps: Bps::new(500).expect("bps"),
        health: HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden).expect("health"),
        mode: MandateMode::Passive,
        raw_calldata: RawCalldataPolicy::Allowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    };

    let mut cd = vec![0u8; 32];
    if let Some(dst) = cd.get_mut(24..32) {
        dst.copy_from_slice(&delta.to_be_bytes());
    }
    let tx_data = Bytes::from(cd);
    let rtr_hash = runtime_codehash(&router_bytecode());
    let pool_hash = runtime_codehash(&multi_slot_reader_bytecode(12));
    let proxy_hash = runtime_codehash(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
    let impl_hash = runtime_codehash(&common::decode_bytecode(common::MOCK_IMPL_V1_HEX));
    let erc20_hash = runtime_codehash(&common::decode_bytecode(common::MOCK_ERC20_HEX));

    let mut verified_codehashes = BTreeMap::new();
    verified_codehashes.insert(ROUTER, rtr_hash);
    verified_codehashes.insert(POOL_A, pool_hash);
    verified_codehashes.insert(POOL_B, pool_hash);
    verified_codehashes.insert(PROXY_1, proxy_hash);
    verified_codehashes.insert(PROXY_2, proxy_hash);
    for tok in [TOKEN_0, TOKEN_1, TOKEN_2, TOKEN_3] {
        verified_codehashes.insert(tok, erc20_hash);
    }

    let mut verified_impl_codehashes = BTreeMap::new();
    verified_impl_codehashes.insert(IMPL_1, impl_hash);
    verified_impl_codehashes.insert(IMPL_2, impl_hash);

    let sealed_code_pins = vec![
        SealedCodePin {
            address: PROXY_1,
            expected_runtime_codehash: proxy_hash,
            proxy: SealedProxyExpectation::Eip1967 {
                expected_impl_address: Some(IMPL_1),
                expected_impl_codehash: impl_hash,
            },
            invoked_selectors: Vec::new(),
        },
        SealedCodePin {
            address: PROXY_2,
            expected_runtime_codehash: proxy_hash,
            proxy: SealedProxyExpectation::Eip1967 {
                expected_impl_address: Some(IMPL_2),
                expected_impl_codehash: impl_hash,
            },
            invoked_selectors: Vec::new(),
        },
    ];

    let bundle = LoweredBundle {
        bundle_id: u32::try_from(delta).expect("bundle_id"),
        program_id: ProgramId(B256::repeat_byte(0x11)),
        wave: 0,
        chain: Chain::EthereumMainnet,
        target: ExecutionTarget::RawCalldata,
        sender: SENDER,
        executor: SENDER,
        target_address: ROUTER,
        native_value: U256::ZERO,
        nonce: 0,
        max_fee_per_gas: 5_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        gas_limit: 500_000,
        block_ref: header.to_block_ref(),
        verified_codehashes,
        verified_impl_codehashes,
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs: header.timestamp + 3600,
        transactions: vec![SealedTxEnvelope {
            to: ROUTER,
            value: U256::ZERO,
            nonce: 0,
            data: Bytes::clone(&tx_data),
        }],
        required_boundaries: Vec::new(),
        sealed_code_pins,
        postcondition_commitment: None,
        payload: LoweredPayload::RawCalldata {
            txs: vec![RawCallTx {
                to: ROUTER,
                value: U256::ZERO,
                call_data: tx_data,
            }],
        },
    };

    let mut tracked_balances = Vec::new();
    let mut tracked_allowances = Vec::new();
    let mut asset_prices = BTreeMap::new();
    for tok in [TOKEN_0, TOKEN_1, TOKEN_2, TOKEN_3] {
        tracked_balances.push(TrackedBalanceQuery {
            account: SENDER,
            token: tok,
        });
        tracked_balances.push(TrackedBalanceQuery {
            account: VAULT,
            token: tok,
        });
        tracked_allowances.push(TrackedAllowanceQuery {
            owner: SENDER,
            token: tok,
            spender: SPENDER,
        });
        asset_prices.insert(
            AssetId::erc20(Chain::EthereumMainnet, tok),
            AssetBasePrice::one(),
        );
    }

    let req = SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(0x22)),
        header,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: COINBASE,
        prevrandao: header.prevrandao.expect("prevrandao"),
        base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
        mandate,
        base_currency: AssetId::native(Chain::EthereumMainnet),
        expected_execution_id: None,
        postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
        registry_enforcement: RegistryEnforcement::AllowUnregisteredDryRun,
        registry: None,
        contract_checks: vec![ContractVerificationSpec {
            address: ROUTER,
            expected_codehash: rtr_hash,
            mode: ProxyVerificationMode::None,
            proxy_policy: MutableProxyPolicy::PinImplementationStrict,
            expected_beacon_address: None,
            expected_beacon_codehash: None,
        }],
        tracked_balances,
        tracked_allowances,
        allowed_spenders: BTreeSet::from([SPENDER]),
        allowed_recipients: BTreeSet::from([RECEIVER]),
        managed_accounts: BTreeSet::from([VAULT]),
        void_return_erc20_allowlist: BTreeSet::new(),
        expected_safe_module: None,
        asset_prices,
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: 256,
    };

    (bundle, req)
}

fn fork_without_access_lists() -> (tokio::runtime::Runtime, Arc<MockRpcState>, ErpcForkDb) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let (state, header, _) = build_fixture_state();
    state
        .behavior
        .disable_access_list
        .store(true, Ordering::Release);
    let port = rt.block_on(spawn_mock_rpc(Arc::clone(&state)));
    let client = new_fork_client(port);
    let fork = ErpcForkDb::new(Arc::clone(&client), header, BTreeMap::new()).expect("fork db");
    let (bundle, req) = build_bundle_and_request(header, 1);
    fork.prefetch_for_bundle(&bundle, &req).expect("prefetch");
    assert!(
        !client.is_access_list_supported(header.chain),
        "fixture must reject advisory probes"
    );
    (rt, state, fork)
}

#[test]
fn unsupported_access_list_batches_adjacent_storage_reads() {
    let (_rt, state, fork) = fork_without_access_lists();
    let posts = || state.http_requests.load(Ordering::Relaxed);
    let calls = || state.rpc_calls.load(Ordering::Relaxed);
    let read = |index: u64| {
        let slot = U256::from(index);
        let expected = state
            .storage
            .get(&(ROUTER, slot))
            .copied()
            .unwrap_or_default();
        let actual = fork.storage_at(ROUTER, slot).expect("pinned read");
        assert_eq!(actual, U256::from_be_bytes(expected.0), "slot {index}");
    };

    let start = posts();
    let before = calls();
    for index in 0..256 {
        read(index);
    }
    assert_eq!(calls().saturating_sub(before), 256, "read each word once");
    assert!(
        posts().saturating_sub(start) <= 18,
        "batch a long cold scan"
    );

    // The first four words are exact reads. The fifth reads through slot seven.
    // Jump straight to eight without consuming those extras and require a single read.
    fork.clear_cache();
    let before = calls();
    for index in 0..5 {
        read(index);
    }
    assert_eq!(calls().saturating_sub(before), 8, "first adjacent batch");
    read(8);
    assert_eq!(
        calls().saturating_sub(before),
        9,
        "unused words cannot widen the scan"
    );
    fork.clear_cache();
    let before = calls();
    read(5);
    assert_eq!(
        calls().saturating_sub(before),
        1,
        "clear must discard prior evidence"
    );

    for index in 6..9 {
        read(index);
    }
    state
        .behavior
        .non_canonical_reads
        .store(true, Ordering::Release);
    let start = posts();
    assert!(
        matches!(
            fork.storage_at(ROUTER, U256::from(9)),
            Err(SimError::ReorgDetected { .. })
        ),
        "canonicality failure during read-ahead must fail closed"
    );
    assert_eq!(posts().saturating_sub(start), 1, "do not retry a reorg");
}

#[test]
fn repeated_storage_scans_do_not_reissue_an_unused_tail() {
    let (_rt, state, fork) = fork_without_access_lists();
    for (length, first, posts) in [(5_u64, 8, 5), (17, 32, 7), (33, 48, 8), (65, 88, 10)] {
        fork.clear_cache();
        for start in [0_u64, 512, 1024] {
            let before = state.http_requests.load(Ordering::Relaxed);
            let calls = state.rpc_calls.load(Ordering::Relaxed);
            for i in start..start + length {
                fork.storage_at(ROUTER, U256::from(i)).expect("pinned read");
            }
            assert_eq!(state.http_requests.load(Ordering::Relaxed) - before, posts);
            let expected = if start == 0 { first } else { length };
            assert_eq!(
                state.rpc_calls.load(Ordering::Relaxed) - calls,
                usize::try_from(expected).expect("small test window"),
                "length {length}, start {start}"
            );
        }
    }
    // If a subsequently longer run asks for the deferred neighbour, the
    // next request still ends at the original boundary.
    let before = state.http_requests.load(Ordering::Relaxed);
    let calls = state.rpc_calls.load(Ordering::Relaxed);
    for i in 65_u64..88 {
        fork.storage_at(ROUTER, U256::from(1024 + i))
            .expect("continued scan");
    }
    assert_eq!(state.http_requests.load(Ordering::Relaxed) - before, 1);
    assert_eq!(state.rpc_calls.load(Ordering::Relaxed) - calls, 23);
}

#[test]
fn storage_read_ahead_shrinks_after_413_without_fanning_out_singles() {
    let (_rt, state, fork) = fork_without_access_lists();
    state.behavior.batch_limit.store(4, Ordering::Release);
    let posts = state.http_requests.load(Ordering::Relaxed);
    let calls = state.rpc_calls.load(Ordering::Relaxed);
    for index in 0_u64..33 {
        fork.storage_at(ROUTER, U256::from(index))
            .expect("pinned read");
    }
    // Four singles, four words, one rejected array, one exact retry, six groups of four.
    assert_eq!(state.http_requests.load(Ordering::Relaxed) - posts, 13);
    assert_eq!(state.rpc_calls.load(Ordering::Relaxed) - calls, 33);
}

#[test]
fn storage_read_ahead_skips_unused_failures_but_never_masks_a_reorg() {
    for reorg in [false, true] {
        let (_rt, state, fork) = fork_without_access_lists();
        for index in 0_u64..4 {
            fork.storage_at(ROUTER, U256::from(index))
                .expect("pinned read");
        }
        // An ordinary error on word five must not mask a reorg on six, even though
        // neither is needed. A transient error on seven must not trigger a retry.
        {
            let mut errors = state.behavior.storage_errors.lock();
            errors.insert(U256::from(5), "missing trie node");
            errors.insert(U256::from(7), "header not found");
            if reorg {
                errors.insert(U256::from(6), "block is not canonical");
            }
        }
        let posts = state.http_requests.load(Ordering::Relaxed);
        let key = (ROUTER, U256::from(4));
        let result = fork.storage_at(key.0, key.1);
        assert_eq!(state.http_requests.load(Ordering::Relaxed) - posts, 1);
        if reorg {
            assert!(matches!(result, Err(SimError::ReorgDetected { .. })));
            state
                .behavior
                .non_canonical_reads
                .store(true, Ordering::Release);
            assert!(
                matches!(
                    fork.storage_at(key.0, key.1),
                    Err(SimError::ReorgDetected { .. })
                ),
                "never cache a successful word from a noncanonical batch"
            );
        } else {
            let word = state.storage.get(&key).expect("fixture word");
            assert_eq!(result.expect("required word"), U256::from_be_bytes(word.0));
            state.behavior.storage_errors.lock().clear();
            fork.storage_at(ROUTER, U256::from(5))
                .expect("retry when needed");
            assert_eq!(state.http_requests.load(Ordering::Relaxed) - posts, 2);
        }
    }
}

#[test]
fn storage_read_ahead_retries_only_the_required_word_on_failure() {
    let (_rt, state, fork) = fork_without_access_lists();
    let slot = U256::from(4);
    state
        .behavior
        .storage_errors
        .lock()
        .insert(slot, "missing trie node");
    for index in 0_u64..4 {
        fork.storage_at(ROUTER, U256::from(index))
            .expect("pinned read");
    }
    let posts = state.http_requests.load(Ordering::Relaxed);
    let calls = state.rpc_calls.load(Ordering::Relaxed);
    assert!(matches!(
        fork.storage_at(ROUTER, slot),
        Err(SimError::RpcUnavailable { .. })
    ));
    assert_eq!(state.http_requests.load(Ordering::Relaxed) - posts, 2);
    assert_eq!(state.rpc_calls.load(Ordering::Relaxed) - calls, 5);
    state.behavior.storage_errors.lock().clear();
    fork.storage_at(ROUTER, slot).expect("exact recovery");
    assert_eq!(state.rpc_calls.load(Ordering::Relaxed) - calls, 6);
}

#[test]
fn storage_read_ahead_stops_at_seeded_words_and_slot_overflow() {
    let (_rt, state, fork) = fork_without_access_lists();
    fork.seed_storage(ROUTER, U256::from(6), U256::MAX);
    let calls = state.rpc_calls.load(Ordering::Relaxed);
    for index in 0_u64..5 {
        fork.storage_at(ROUTER, U256::from(index))
            .expect("pinned read");
    }
    assert_eq!(
        fork.storage_at(ROUTER, U256::from(6)).expect("seeded"),
        U256::MAX
    );
    assert_eq!(state.rpc_calls.load(Ordering::Relaxed) - calls, 6);
    fork.clear_cache();
    let calls = state.rpc_calls.load(Ordering::Relaxed);
    for offset in (0_u64..=5).rev() {
        fork.storage_at(ROUTER, U256::MAX - U256::from(offset))
            .expect("high slot");
    }
    assert_eq!(state.rpc_calls.load(Ordering::Relaxed) - calls, 6);
}

fn new_fork_client(port: u16) -> Arc<ErpcClient> {
    let cfg = ErpcConfig::from_base_url(
        &format!("http://127.0.0.1:{port}"),
        &[Chain::EthereumMainnet],
    )
    .expect("erpc config");
    Arc::new(ErpcClient::new(cfg).expect("erpc client"))
}

#[test]
fn empty_calldata_to_pinned_contract_prefetches_fallback_reads() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let (mut state, header, witness) = build_fixture_state();
    let (mut bundle, req) = build_bundle_and_request(header, 1);
    // The fixture router reads the same slots regardless of the first calldata word.
    let tx = bundle.transactions.first_mut().expect("router transaction");
    let state_mut = Arc::get_mut(&mut state).expect("unique fixture");
    let hints = state_mut
        .access_lists
        .remove(&(ROUTER, tx.data.to_vec()))
        .expect("router reads");
    state_mut.access_lists.insert((ROUTER, Vec::new()), hints);
    tx.data = Bytes::new();
    tx.value = U256::from(1);
    bundle.native_value = tx.value;
    bundle.payload = LoweredPayload::RawCalldata {
        txs: vec![RawCallTx {
            to: ROUTER,
            value: tx.value,
            call_data: Bytes::new(),
        }],
    };
    let oracle = Simulator::new(SimBackendDb::OfflineWitness(witness))
        .simulate_bundle(&bundle, &req)
        .expect("offline simulation");

    let port = rt.block_on(spawn_mock_rpc(Arc::clone(&state)));
    let fork = ErpcForkDb::new(new_fork_client(port), header, BTreeMap::new()).expect("fork db");
    let live = Simulator::new(SimBackendDb::ErpcFork(fork))
        .simulate_bundle(&bundle, &req)
        .expect("prefetched simulation");
    assert!(live.report.success, "the router fallback must succeed");
    assert_eq!(
        compute_simulation_report_digest(&live.report),
        compute_simulation_report_digest(&oracle.report),
        "advisory fallback hints must preserve the report",
    );
    assert!(
        state.http_requests.load(Ordering::Relaxed) <= 4,
        "the router fallback must prefetch the router and pool slots",
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end parity test exercises full prefetch, accessList fallback, batch rejection, 5% faults, multi-candidate batching, and reorg fail-closed"
)]
fn prefetch_for_bundle_bit_exact_parity_across_access_list_batch_fallback_and_faults() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let (_, header, witness_db) = build_fixture_state();
    let (bundle, req) = build_bundle_and_request(header, 1);

    // Ground-truth offline reference digest (zero RPC, zero prefetch).
    let oracle_out = Simulator::new(SimBackendDb::OfflineWitness(witness_db))
        .simulate_bundle(&bundle, &req)
        .expect("offline oracle simulation");
    assert!(oracle_out.report.success, "offline oracle must succeed");
    let oracle_digest = compute_simulation_report_digest(&oracle_out.report);

    // 1. Full JSON-RPC batch + advisory `eth_createAccessList` cold prefetch.
    let (state_full, header_full, _) = build_fixture_state();
    let port_full = rt.block_on(spawn_mock_rpc(Arc::clone(&state_full)));
    let client_full = new_fork_client(port_full);
    let fork_full =
        ErpcForkDb::new(Arc::clone(&client_full), header_full, BTreeMap::new()).expect("fork db");
    let out_full = Simulator::new(SimBackendDb::ErpcFork(fork_full))
        .simulate_bundle(&bundle, &req)
        .expect("full prefetched simulation");
    assert!(out_full.report.success, "full prefetched sim must succeed");
    assert_eq!(
        compute_simulation_report_digest(&out_full.report),
        oracle_digest,
        "full prefetched simulation must be bit-exact with offline witness"
    );
    assert!(
        state_full.http_requests.load(Ordering::Relaxed) <= 4,
        "cold prefetched bundle must collapse ~69 serial HTTP requests into <=4 batched round-trips, observed {}",
        state_full.http_requests.load(Ordering::Relaxed)
    );

    // 2. Advisory `eth_createAccessList` unsupported (`-32601`) degrades cleanly with exact parity.
    let (state_no_al, header_no_al, _) = build_fixture_state();
    state_no_al
        .behavior
        .disable_access_list
        .store(true, Ordering::Release);
    let port_no_al = rt.block_on(spawn_mock_rpc(Arc::clone(&state_no_al)));
    let client_no_al = new_fork_client(port_no_al);
    let fork_no_al =
        ErpcForkDb::new(Arc::clone(&client_no_al), header_no_al, BTreeMap::new()).expect("fork db");
    let out_no_al = Simulator::new(SimBackendDb::ErpcFork(fork_no_al))
        .simulate_bundle(&bundle, &req)
        .expect("accessList-unsupported fallback simulation");
    assert_eq!(
        compute_simulation_report_digest(&out_no_al.report),
        oracle_digest,
        "accessList-unsupported simulation must preserve bit-exact digest parity"
    );
    assert!(
        !client_no_al.is_access_list_supported(Chain::EthereumMainnet),
        "client must auto-disable eth_createAccessList after -32601"
    );

    // 3. JSON-RPC array batch rejection (`-32600`) transparently falls back to single reads.
    let (state_no_batch, header_no_batch, _) = build_fixture_state();
    state_no_batch
        .behavior
        .reject_batches
        .store(true, Ordering::Release);
    let port_no_batch = rt.block_on(spawn_mock_rpc(Arc::clone(&state_no_batch)));
    let client_no_batch = new_fork_client(port_no_batch);
    let fork_no_batch = ErpcForkDb::new(
        Arc::clone(&client_no_batch),
        header_no_batch,
        BTreeMap::new(),
    )
    .expect("fork db");
    let out_no_batch = Simulator::new(SimBackendDb::ErpcFork(fork_no_batch))
        .simulate_bundle(&bundle, &req)
        .expect("batch-rejected fallback simulation");
    assert_eq!(
        compute_simulation_report_digest(&out_no_batch.report),
        oracle_digest,
        "batch-rejected single-read fallback must preserve bit-exact digest parity"
    );
    assert!(
        !client_no_batch.is_json_rpc_batch_supported(Chain::EthereumMainnet),
        "client must auto-disable JSON-RPC batching after batch rejection"
    );

    // 4. 5% transient lagging-replica faults (`header not found` every 20th read) recover cleanly.
    let (state_fault, header_fault, _) = build_fixture_state();
    state_fault
        .behavior
        .fault_every_n
        .store(20, Ordering::Release);
    let port_fault = rt.block_on(spawn_mock_rpc(Arc::clone(&state_fault)));
    let client_fault = new_fork_client(port_fault);
    let fork_fault = ErpcForkDb::new(client_fault, header_fault, BTreeMap::new()).expect("fork db");
    let out_fault = Simulator::new(SimBackendDb::ErpcFork(fork_fault))
        .simulate_bundle(&bundle, &req)
        .expect("5% fault-injected simulation");
    assert_eq!(
        compute_simulation_report_digest(&out_fault.report),
        oracle_digest,
        "5% transient lagging-replica fault recovery must preserve bit-exact digest parity"
    );
    assert!(
        state_fault.http_requests.load(Ordering::Relaxed) <= 10,
        "per-item partial retry must keep HTTP requests bounded under 5% faults, observed {}",
        state_fault.http_requests.load(Ordering::Relaxed)
    );

    // 5. Multi-candidate `simulate_candidates` (4 candidates) deduplicates cold prefetch into <=4 HTTP reqs.
    let (state_cands, header_cands, _) = build_fixture_state();
    let port_cands = rt.block_on(spawn_mock_rpc(Arc::clone(&state_cands)));
    let client_cands = new_fork_client(port_cands);
    let fork_cands = ErpcForkDb::new(client_cands, header_cands, BTreeMap::new()).expect("fork db");
    let pairs: Vec<_> = (1u64..=4)
        .map(|d| build_bundle_and_request(header_cands, d))
        .collect();
    let cand_refs: Vec<_> = pairs.iter().map(|(b, r)| (b, r)).collect();
    let cand_outs = Simulator::new(SimBackendDb::ErpcFork(fork_cands))
        .simulate_candidates(&cand_refs)
        .expect("4-candidate batch simulation");
    assert_eq!(cand_outs.len(), 4, "all 4 candidates must return outputs");
    let first_out = cand_outs
        .first()
        .expect("first candidate")
        .as_ref()
        .expect("first candidate ok");
    assert_eq!(
        compute_simulation_report_digest(&first_out.report),
        oracle_digest,
        "multi-candidate prefetched output #0 must match offline oracle"
    );
    assert!(
        state_cands.http_requests.load(Ordering::Relaxed) <= 4,
        "4 cold candidates must share one deduplicated prefetch pass (<=4 HTTP reqs), observed {}",
        state_cands.http_requests.load(Ordering::Relaxed)
    );

    // 6. Explicit non-canonical reorg error during prefetch MUST fail closed with ReorgDetected.
    let (state_reorg, header_reorg, _) = build_fixture_state();
    state_reorg
        .behavior
        .non_canonical_reads
        .store(true, Ordering::Release);
    let port_reorg = rt.block_on(spawn_mock_rpc(Arc::clone(&state_reorg)));
    let client_reorg = new_fork_client(port_reorg);
    let fork_reorg = ErpcForkDb::new(client_reorg, header_reorg, BTreeMap::new()).expect("fork db");
    let err_direct = fork_reorg
        .prefetch_for_bundle(&bundle, &req)
        .expect_err("non-canonical pinned read must fail closed");
    assert!(
        matches!(err_direct, SimError::ReorgDetected { .. }),
        "expected ReorgDetected from prefetch_for_bundle, got {err_direct:?}"
    );
    let err_sim = Simulator::new(SimBackendDb::ErpcFork(fork_reorg))
        .simulate_bundle(&bundle, &req)
        .expect_err("non-canonical block must fail closed in simulate_bundle");
    assert!(
        matches!(err_sim, SimError::ReorgDetected { .. }),
        "expected ReorgDetected from simulate_bundle, got {err_sim:?}"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies speculative 1-batch hit, H-255 range, 5% faults, deep reorg FC-08 fallback, shallow reorg rejoin, and batch-rejection fallback"
)]
fn block_hash_h_minus_64_speculative_batch_and_fc08_reorg_fallback() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    // 1. Canonical happy path: `block_hash(H - 64)` completes in 1 HTTP batch and caches all
    //    intermediate ancestors for O(1) zero-RPC follow-ups.
    let (state_ok, header, _) = build_fixture_state();
    let target_64 = header.block_number - 64;
    let expected_64 = state_ok
        .blocks_by_number
        .get(&target_64)
        .expect("target H-64")
        .hash;
    let expected_32 = state_ok
        .blocks_by_number
        .get(&(header.block_number - 32))
        .expect("target H-32")
        .hash;
    let expected_255 = state_ok
        .blocks_by_number
        .get(&(header.block_number - 255))
        .expect("target H-255")
        .hash;

    let port_ok = rt.block_on(spawn_mock_rpc(Arc::clone(&state_ok)));
    let fork_ok =
        ErpcForkDb::new(new_fork_client(port_ok), header, BTreeMap::new()).expect("fork db");
    let got_64 = fork_ok.block_hash(target_64).expect("H-64 hash");
    assert_eq!(got_64, expected_64, "H-64 hash must match canonical chain");
    assert_eq!(
        state_ok.http_requests.load(Ordering::Relaxed),
        1,
        "canonical H-64 must resolve in exactly 1 speculative JSON-RPC batch"
    );
    assert_eq!(
        state_ok.by_hash_calls.load(Ordering::Relaxed),
        0,
        "canonical speculative hit must issue zero serial eth_getBlockByHash calls"
    );
    // Intermediate ancestors in [H-64, H-1] are now O(1) cache hits.
    for offset in [1u64, 17, 32, 63, 64] {
        let num = header.block_number - offset;
        let expected = state_ok.blocks_by_number.get(&num).expect("ancestor").hash;
        assert_eq!(
            fork_ok.block_hash(num).expect("cached ancestor"),
            expected,
            "cached ancestor at H-{offset} must match"
        );
    }
    assert_eq!(
        state_ok.http_requests.load(Ordering::Relaxed),
        1,
        "intermediate ancestor lookups must hit cache with zero extra RPCs"
    );
    // Extending further to H-255 only fetches the remaining uncached prefix in 1 more batch!
    assert_eq!(
        fork_ok
            .block_hash(header.block_number - 255)
            .expect("H-255 hash"),
        expected_255,
        "H-255 hash must match canonical chain"
    );
    assert_eq!(
        state_ok.http_requests.load(Ordering::Relaxed),
        2,
        "extending cached H-64 prefix to H-255 must take exactly 1 additional batch"
    );

    // 2. 5% transient lagging-replica fault on `eth_getBlockByNumber` recovers via partial retry.
    let (state_fault, header_fault, _) = build_fixture_state();
    state_fault
        .behavior
        .fault_every_n
        .store(20, Ordering::Release);
    let port_fault = rt.block_on(spawn_mock_rpc(Arc::clone(&state_fault)));
    let fork_fault =
        ErpcForkDb::new(new_fork_client(port_fault), header_fault, BTreeMap::new()).expect("db");
    assert_eq!(
        fork_fault
            .block_hash(target_64)
            .expect("fault-tolerant H-64"),
        expected_64,
        "5% lagging-replica faults on eth_getBlockByNumber must recover exact canonical hash"
    );
    assert!(
        state_fault.http_requests.load(Ordering::Relaxed) <= 3,
        "partial batch retry must recover H-64 in <=3 HTTP reqs under 5% faults"
    );

    // 3. Simulated DEEP REORG mismatch (`FC-08` integrity proof):
    //    `eth_getBlockByNumber` returns a completely orphaned fork for ALL blocks < H, while
    //    `eth_getBlockByHash` serves the pinned canonical chain anchored at `header.parent_hash`.
    let (state_deep_reorg, header_reorg, _) = build_fixture_state();
    state_deep_reorg
        .behavior
        .reorg_fork_floor
        .store(1, Ordering::Release);
    let port_deep = rt.block_on(spawn_mock_rpc(Arc::clone(&state_deep_reorg)));
    let fork_deep =
        ErpcForkDb::new(new_fork_client(port_deep), header_reorg, BTreeMap::new()).expect("db");
    let recovered_64 = fork_deep
        .block_hash(target_64)
        .expect("deep reorg fallback H-64");
    assert_eq!(
        recovered_64, expected_64,
        "FC-08: deep reorg mismatch MUST fall back to eth_getBlockByHash and NEVER return orphaned fork hash"
    );
    assert_eq!(
        fork_deep
            .block_hash(header.block_number - 32)
            .expect("cached canonical H-32"),
        expected_32,
        "FC-08: intermediate cached hashes after reorg fallback must match pinned chain"
    );
    assert_eq!(
        state_deep_reorg.by_hash_calls.load(Ordering::Relaxed),
        63,
        "deep reorg across all 63 ancestors must walk all 63 links via eth_getBlockByHash"
    );

    // 4. Simulated SHALLOW 3-block reorg (H-1..H-3 forked, H-4 common ancestor):
    //    Falls back to `eth_getBlockByHash` ONLY for the 3 orphaned blocks, then rejoins and
    //    verifies H-4..H-63 from the already-fetched speculative batch in 0 extra RPCs!
    let (state_shallow, header_shallow, _) = build_fixture_state();
    state_shallow
        .behavior
        .reorg_fork_floor
        .store(header.block_number - 3, Ordering::Release);
    let port_shallow = rt.block_on(spawn_mock_rpc(Arc::clone(&state_shallow)));
    let fork_shallow = ErpcForkDb::new(
        new_fork_client(port_shallow),
        header_shallow,
        BTreeMap::new(),
    )
    .expect("db");
    assert_eq!(
        fork_shallow
            .block_hash(target_64)
            .expect("shallow reorg H-64"),
        expected_64,
        "shallow 3-block reorg must recover exact canonical H-64"
    );
    assert_eq!(
        state_shallow.by_hash_calls.load(Ordering::Relaxed),
        3,
        "shallow 3-block reorg must only walk 3 links via eth_getBlockByHash before rejoining H-4"
    );
    assert_eq!(
        state_shallow.http_requests.load(Ordering::Relaxed),
        4,
        "shallow 3-block reorg takes 1 speculative batch + 3 parent-hash fallback calls"
    );

    // 5. Batch-rejected upstream fallback still resolves exact canonical H-64.
    let (state_no_batch, header_no_batch, _) = build_fixture_state();
    state_no_batch
        .behavior
        .reject_batches
        .store(true, Ordering::Release);
    let port_nb = rt.block_on(spawn_mock_rpc(Arc::clone(&state_no_batch)));
    let client_nb = new_fork_client(port_nb);
    let fork_nb =
        ErpcForkDb::new(Arc::clone(&client_nb), header_no_batch, BTreeMap::new()).expect("db");
    assert_eq!(
        fork_nb.block_hash(target_64).expect("single-read H-64"),
        expected_64,
        "batch-rejected fallback must still resolve exact canonical H-64"
    );
    assert!(
        !client_nb.is_json_rpc_batch_supported(Chain::EthereumMainnet),
        "batch rejection must disable JSON-RPC batching on client"
    );
}

#[test]
fn block_hash_retries_transient_header_batches_before_walking_parents() {
    use BatchFault::{BadGateway, DropSocket};

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    // A persistent drop must still use the exact parent walk after four batch attempts.
    let cases: &[(u64, &'static [BatchFault], usize, usize)] = &[
        (256, &[DropSocket], 2, 0),
        (64, &[DropSocket], 2, 0),
        (64, &[BadGateway], 2, 0),
        (8, &[DropSocket; 4], 4 + 7, 7),
    ];
    for &(offset, faults, posts, parent_reads) in cases {
        let (state, header, _) = build_fixture_state();
        let target = header.block_number - offset;
        let port = rt.block_on(spawn_mock_rpc_with_faults(Arc::clone(&state), faults));
        let client = new_fork_client(port);
        let db = ErpcForkDb::new(Arc::clone(&client), header, BTreeMap::new()).expect("db");
        assert_eq!(
            db.block_hash(target).expect("target hash"),
            state.blocks_by_number.get(&target).expect("target").hash
        );
        assert_eq!(
            state.http_requests.load(Ordering::Relaxed),
            posts,
            "{faults:?}"
        );
        assert_eq!(state.by_hash_calls.load(Ordering::Relaxed), parent_reads);
        assert!(client.is_json_rpc_batch_supported(header.chain));
        for number in target..header.block_number {
            assert_eq!(
                db.block_hash(number).expect("cached hash"),
                state.blocks_by_number.get(&number).expect("ancestor").hash
            );
        }
        assert_eq!(state.http_requests.load(Ordering::Relaxed), posts);
    }
}

#[tokio::test]
async fn speculative_headers_do_not_retry_terminal_errors_or_missing_blocks() {
    let (state, header, _) = build_fixture_state();
    let missing = header.block_number - 2;
    state
        .behavior
        .drop_block_height
        .store(missing, Ordering::Release);
    let port = spawn_mock_rpc_with_faults(Arc::clone(&state), &[BatchFault::Unprocessable]).await;
    let client = new_fork_client(port);
    let heights = missing..=(header.block_number - 1);
    let err = client
        .fetch_headers_by_range_batch(header.chain, heights.clone())
        .await
        .expect_err("HTTP 422 is terminal");
    assert!(err.to_string().contains("422"));
    assert_eq!(state.http_requests.load(Ordering::Relaxed), 1);

    let headers = client
        .fetch_headers_by_range_batch(header.chain, heights)
        .await
        .expect("null headers are omitted");
    assert_eq!(headers.len(), 1);
    assert!(!headers.contains_key(&missing));
    assert_eq!(state.http_requests.load(Ordering::Relaxed), 2);
    assert!(client.is_json_rpc_batch_supported(header.chain));
}

#[tokio::test]
async fn speculative_header_send_and_partial_retries_share_one_budget() {
    let (state, header, _) = build_fixture_state();
    state.behavior.fault_every_n.store(2, Ordering::Release);
    let port = spawn_mock_rpc_with_faults(Arc::clone(&state), &[BatchFault::DropSocket]).await;
    let client = new_fork_client(port);
    let heights = (header.block_number - 8)..=(header.block_number - 1);
    // The dropped POST leaves only three attempts for the lagging replica. Each successful
    // response resolves half the outstanding heights, leaving one unresolved after attempt 4.
    let err = client
        .fetch_headers_by_range_batch(header.chain, heights)
        .await
        .expect_err("must not renew the retry budget");
    assert!(err.to_string().contains("header not found"));
    assert_eq!(state.http_requests.load(Ordering::Relaxed), 4);
    assert_eq!(state.rpc_calls.load(Ordering::Relaxed), 8 + 4 + 2);
    assert!(client.is_json_rpc_batch_supported(header.chain));
}

#[test]
fn block_hash_tampered_speculative_parent_hash_is_hard_rejected_and_never_cached() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let (_, header_ref, _) = build_fixture_state();
    let target_64 = header_ref.block_number - 64;

    // Test tampering at start (H-1), middle (H-32), and terminal (target+1 = H-63), across
    // forged parent hash, zero parent hash, self-referential parent hash, and forged parent hash
    // paired with a missing `target_64` header in the speculative batch.
    let cases: &[(u64, usize, u64, &str)] = &[
        (header_ref.block_number - 1, 1, 0, "start forged parent"),
        (header_ref.block_number - 32, 1, 0, "middle forged parent"),
        (target_64 + 1, 1, 0, "terminal target+1 forged parent"),
        (
            target_64 + 1,
            1,
            target_64,
            "terminal target+1 forged parent with dropped target header",
        ),
        (target_64 + 1, 2, 0, "terminal target+1 zero parent"),
        (
            header_ref.block_number - 16,
            3,
            0,
            "middle self-referential parent",
        ),
    ];

    for &(tamper_height, tamper_mode, drop_height, label) in cases {
        let (state, header, _) = build_fixture_state();
        let expected_64 = state
            .blocks_by_number
            .get(&target_64)
            .expect("canonical target H-64")
            .hash;
        state
            .behavior
            .tamper_parent_height
            .store(tamper_height, Ordering::Release);
        state
            .behavior
            .tamper_parent_mode
            .store(tamper_mode, Ordering::Release);
        state
            .behavior
            .drop_block_height
            .store(drop_height, Ordering::Release);

        let port = rt.block_on(spawn_mock_rpc(Arc::clone(&state)));
        let fork_db =
            ErpcForkDb::new(new_fork_client(port), header, BTreeMap::new()).expect("fork db");

        let err = fork_db.block_hash(target_64).expect_err(&format!(
            "FC-08 ({label}): tampered parent must fail closed"
        ));
        assert!(
            matches!(err, SimError::ReorgDetected { .. }),
            "FC-08 ({label}): expected SimError::ReorgDetected, got {err:?}"
        );

        // Disable tampering and confirm nothing from the rejected batch was cached into `fork_db`:
        // the clean retry must issue a fresh upstream batch and return the exact canonical hash!
        state
            .behavior
            .tamper_parent_height
            .store(0, Ordering::Release);
        state
            .behavior
            .tamper_parent_mode
            .store(0, Ordering::Release);
        state.behavior.drop_block_height.store(0, Ordering::Release);
        let reqs_before_clean = state.http_requests.load(Ordering::Relaxed);

        let clean_hash = fork_db
            .block_hash(target_64)
            .expect("clean retry after rejected batch must succeed");
        assert_eq!(
            clean_hash, expected_64,
            "FC-08 ({label}): clean retry must yield exact canonical hash"
        );
        assert!(
            state.http_requests.load(Ordering::Relaxed) > reqs_before_clean,
            "FC-08 ({label}): rejected tampered batch must not have poisoned block_hash cache"
        );
    }
}

#[test]
fn sequential_block_hashes_batch_only_verified_ancestors() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let (state, header, _) = build_fixture_state();
    let port = rt.block_on(spawn_mock_rpc(Arc::clone(&state)));
    let db = ErpcForkDb::new(new_fork_client(port), header, BTreeMap::new()).expect("fork db");
    let head = header.block_number;
    for depth in 1..=256 {
        let height = head - depth;
        let expected = state.blocks_by_number.get(&height).expect("ancestor").hash;
        assert_eq!(db.block_hash(height).expect("verified parent"), expected);
    }
    assert_eq!(state.by_hash_calls.load(Ordering::Relaxed), 0);
    assert!(state.http_requests.load(Ordering::Relaxed) <= 12);
    assert!(state.rpc_calls.load(Ordering::Relaxed) <= 267);
    assert_eq!(
        db.block_hash(head - 257).expect("outside window"),
        B256::ZERO
    );

    db.clear_cache();
    let calls = state.rpc_calls.load(Ordering::Relaxed);
    db.block_hash(head - 2).expect("cold start after clear");
    assert_eq!(state.rpc_calls.load(Ordering::Relaxed) - calls, 2);
    db.block_hash(head - 64).expect("jump to older block");
    let calls = state.rpc_calls.load(Ordering::Relaxed);
    db.block_hash(head - 65).expect("first step after jump");
    assert_eq!(state.rpc_calls.load(Ordering::Relaxed) - calls, 2);
}

#[test]
fn sequential_block_hashes_stop_at_unverified_optional_links() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    for mode in [1, 2, 3] {
        let (state, header, _) = build_fixture_state();
        let port = rt.block_on(spawn_mock_rpc(Arc::clone(&state)));
        let db = ErpcForkDb::new(new_fork_client(port), header, BTreeMap::new()).expect("fork db");
        let head = header.block_number;
        let bad = head - 3;
        state
            .behavior
            .tamper_parent_height
            .store(bad, Ordering::Release);
        state
            .behavior
            .tamper_parent_mode
            .store(mode, Ordering::Release);
        db.block_hash(head - 2).expect("first lookup");
        let expected = state.blocks_by_number.get(&bad).expect("ancestor").hash;
        assert_eq!(db.block_hash(bad).expect("requested hash"), expected);
        assert_eq!(state.http_requests.load(Ordering::Relaxed), 2);
        assert_eq!(state.rpc_calls.load(Ordering::Relaxed), 5);
        assert!(matches!(
            db.block_hash(bad - 1),
            Err(SimError::ReorgDetected { .. })
        ));
        state
            .behavior
            .tamper_parent_mode
            .store(0, Ordering::Release);
        let expected = state
            .blocks_by_number
            .get(&(bad - 1))
            .expect("ancestor")
            .hash;
        assert_eq!(db.block_hash(bad - 1).expect("clean retry"), expected);
    }
}
