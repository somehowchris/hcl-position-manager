//! Regression tests for `POST /v1/simulate` RPC waterfall collapse, `ErpcForkDb` pre-seeding,
//! fail-closed `try_join!` error/reorg cancellation, and `spawn_blocking` CPU offload on
//! `POST /v1/diff` and `POST /v1/simulate`.

#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::needless_pass_by_value,
    reason = "integration tests assert loudly on RPC concurrency, fail-closed semantics, and 2-worker Tokio responsiveness"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256, U256, address};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode, header};
use axum::routing::post;
use axum::{Json, Router};
use hpm_api::dto::SimulateResponse;
use hpm_api::{
    ApiConfig, ApiState, ProblemDetailsDto, RpcOverridePolicy, SESSION_HEADER, SessionAuthMode,
    build_router, default_base_usdc,
};
use hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_RUNTIME_CODE;
use hpm_protocols::ProtocolModuleRegistry;
use hpm_runtime::RuntimeConfig;
use parking_lot::Mutex;
use tower::ServiceExt as _;

const SYNTH_WALLET: Address = address!("0x7a93c4e28b1f6d045e39a7c12d84f06b91e52a38");
const DEFAULT_SIM_COINBASE: Address = address!("0x4d18f7b02c95e3a618d40f2b7c6e91a38504d2f9");
const CANONICAL_MULTICALL3: Address = address!("0xcA11bde05977b3631167028862bE2a173976CA11");
const BASE_WETH: Address = address!("0x4200000000000000000000000000000000000006");
const BASE_FEE_VAULT: Address = address!("0x4200000000000000000000000000000000000019");
const BASE_L1_FEE_VAULT: Address = address!("0x420000000000000000000000000000000000001a");
const BASE_OPERATOR_FEE_VAULT: Address = address!("0x420000000000000000000000000000000000001b");
const TEST_LIVE_GUARD: Address = address!("0x5c84d2a93f17e6b084a29c51d7f30e68b421a9c7");
const TEST_BAD_GUARD: Address = address!("0x9a41e8c3f205b6d1748e2c9a3f15b7084d2e6a19");
const TEST_SESSION_TOKEN: &str = "waterfall-session-token-0123456789abcdef0123456789ab";

const TEST_WETH9_RUNTIME_HEX: &str = "60806040526004361061009d575f3560e01c8063313ce56711610062578063313ce5671461018757806370a08231146101ad57806395d89b41146101d8578063a9059cbb14610207578063d0e30db014610226578063dd62ed3e1461022e575f80fd5b806306fdde03146100b0578063095ea7b3146100fe57806318160ddd1461012d57806323b872dd146101495780632e1a7d4d14610168575f80fd5b366100ac576100aa610264565b005b5f80fd5b3480156100bb575f80fd5b506100e86040518060400160405280600d81526020016c2bb930b83832b21022ba3432b960991b81525081565b6040516100f5919061075b565b60405180910390f35b348015610109575f80fd5b5061011d6101183660046107c2565b6102f5565b60405190151581526020016100f5565b348015610138575f80fd5b50475b6040519081526020016100f5565b348015610154575f80fd5b5061011d6101633660046107ea565b610361565b348015610173575f80fd5b506100aa610182366004610823565b6105c2565b348015610192575f80fd5b5061019b601281565b60405160ff90911681526020016100f5565b3480156101b8575f80fd5b5061013b6101c736600461083a565b5f6020819052908152604090205481565b3480156101e3575f80fd5b506100e8604051806040016040528060048152602001630ae8aa8960e31b81525081565b348015610212575f80fd5b5061011d6102213660046107c2565b610748565b6100aa610264565b348015610239575f80fd5b5061013b610248366004610853565b600160209081525f928352604080842090915290825290205481565b335f9081526020819052604081208054349290610282908490610898565b909155505060405134815233907fe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c9060200160405180910390a260405134815233905f907fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef9060200160405180910390a3565b335f8181526001602090815260408083206001600160a01b038716808552925280832085905551919290917f8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b9259061034f9086815260200190565b60405180910390a35060015b92915050565b6001600160a01b0383165f908152602081905260408120548211156103cd5760405162461bcd60e51b815260206004820152601a60248201527f574554483a20696e73756666696369656e742062616c616e636500000000000060448201526064015b60405180910390fd5b6001600160a01b038416331480159061040957506001600160a01b0384165f9081526001602090815260408083203384529091529020545f1914155b15610511576001600160a01b0384165f9081526001602090815260408083203384529091529020548211156104805760405162461bcd60e51b815260206004820152601c60248201527f574554483a20696e73756666696369656e7420616c6c6f77616e63650000000060448201526064016103c4565b6001600160a01b0384165f908152600160209081526040808320338452909152812080548492906104b29084906108ab565b90915550506001600160a01b0384165f81815260016020908152604080832033808552908352928190205490519081529192917f8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925910160405180910390a35b6001600160a01b0384165f90815260208190526040812080548492906105389084906108ab565b90915550506001600160a01b0383165f9081526020819052604081208054849290610564908490610898565b92505081905550826001600160a01b0316846001600160a01b03167fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef846040516105b091815260200190565b60405180910390a35060019392505050565b335f908152602081905260409020548111156106205760405162461bcd60e51b815260206004820152601a60248201527f574554483a20696e73756666696369656e742062616c616e636500000000000060448201526064016103c4565b335f908152602081905260408120805483929061063e9084906108ab565b909155505060405181815233907f7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b659060200160405180910390a26040518181525f9033907fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef9060200160405180910390a36040515f90339083908381818185875af1925050503d805f81146106ee576040519150601f19603f3d011682016040523d82523d5f602084013e6106f3565b606091505b50509050806107445760405162461bcd60e51b815260206004820152601960248201527f574554483a20455448207472616e73666572206661696c65640000000000000060448201526064016103c4565b5050565b5f610754338484610361565b9392505050565b5f602080835283518060208501525f5b818110156107875785810183015185820160400152820161076b565b505f604082860101526040601f19601f8301168501019250505092915050565b80356001600160a01b03811681146107bd575f80fd5b919050565b5f80604083850312156107d3575f80fd5b6107dc836107a7565b946020939093013593505050565b5f805f606084860312156107fc575f80fd5b610805846107a7565b9250610813602085016107a7565b9150604084013590509250925092565b5f60208284031215610833575f80fd5b5035919050565b5f6020828403121561084a575f80fd5b610754826107a7565b5f8060408385031215610864575f80fd5b61086d836107a7565b915061087b602084016107a7565b90509250929050565b634e487b7160e01b5f52601160045260245ffd5b8082018082111561035b5761035b610884565b8181038181111561035b5761035b61088456fea2646970667358221220b50f36e54788d1d88fa2bb143e3a19dfadc406c4a893f51dcc33c63530cc701c64736f6c63430008180033";

const TEST_MULTICALL3_RUNTIME_HEX: &str = "608060405260043610610033575f3560e01c8063174dea71146100375780634d2301cc1461006057806382ad56cb14610095575b5f80fd5b61004a610045366004610446565b6100a8565b6040516100579190610485565b60405180910390f35b34801561006b575f80fd5b5061008761007a366004610531565b6001600160a01b03163190565b604051908152602001610057565b61004a6100a3366004610446565b610288565b60605f828067ffffffffffffffff8111156100c5576100c561055e565b60405190808252806020026020018201604052801561010a57816020015b604080518082019091525f8152606060208201528152602001906001900390816100e35790505b5092505f5b8181101561022c573686868381811061012a5761012a610572565b905060200281019061013c9190610586565b6040810135948501949091505f806101576020850185610531565b6001600160a01b03168361016e60608701876105a4565b60405161017c9291906105e7565b5f6040518083038185875af1925050503d805f81146101b6576040519150601f19603f3d011682016040523d82523d5f602084013e6101bb565b606091505b5090925090506101d160408501602086016105f6565b1580156101dc575081155b156101e957805160208201fd5b604051806040016040528083151581526020018281525088868151811061021257610212610572565b60200260200101819052508460010194505050505061010f565b508134146102805760405162461bcd60e51b815260206004820152601a60248201527f4d756c746963616c6c333a2076616c7565206d69736d61746368000000000000604482015260640160405180910390fd5b505092915050565b6060818067ffffffffffffffff8111156102a4576102a461055e565b6040519080825280602002602001820160405280156102e957816020015b604080518082019091525f8152606060208201528152602001906001900390816102c25790505b5091505f5b81811015610280573685858381811061030957610309610572565b905060200281019061031b9190610615565b90505f8061032c6020840184610531565b6001600160a01b031661034260408501856105a4565b6040516103509291906105e7565b5f604051808303815f865af19150503d805f8114610389576040519150601f19603f3d011682016040523d82523d5f602084013e61038e565b606091505b5090925090506103a460408401602085016105f6565b1580156103af575081155b156103bc57805160208201fd5b60405180604001604052808315158152602001828152508685815181106103e5576103e5610572565b60200260200101819052508360010193505050506102ee565b5f8083601f84011261040e575f80fd5b50813567ffffffffffffffff811115610425575f80fd5b6020830191508360208260051b850101111561043f575f80fd5b9250929050565b5f8060208385031215610457575f80fd5b823567ffffffffffffffff81111561046d575f80fd5b610479858286016103fe565b90969095509350505050565b5f60208083018184528085518083526040925060408601915060408160051b8701018488015f5b8381101561052357888303603f19018552815180511515845287015187840187905280518785018190525f5b818110156104f4578281018a01518682016060015289016104d8565b505f85820160609081019190915296890196601f909101601f19169094019093019250908601906001016104ac565b509098975050505050505050565b5f60208284031215610541575f80fd5b81356001600160a01b0381168114610557575f80fd5b9392505050565b634e487b7160e01b5f52604160045260245ffd5b634e487b7160e01b5f52603260045260245ffd5b5f8235607e1983360301811261059a575f80fd5b9190910192915050565b5f808335601e198436030181126105b9575f80fd5b83018035915067ffffffffffffffff8211156105d3575f80fd5b60200191503681900382131561043f575f80fd5b818382375f9101908152919050565b5f60208284031215610606575f80fd5b81358015158114610557575f80fd5b5f8235605e1983360301811261059a575f80fdfea2646970667358221220880ab64ae54a3b6fd3b6834c95034089f28135202cca1e76d809086240921d5864736f6c63430008180033";

/// What the node does with a read of oracle prices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PriceRead {
    Quoted,
    /// The oracle answers that it has no price.
    NoPrice,
    Refused,
    Hangs,
}

struct MockRpcState {
    price_read: Mutex<PriceRead>,
    rtt_ms: AtomicU64,
    eth_call_delay_ms: AtomicU64,
    reject_batches: AtomicBool,
    fail_weth_code: AtomicBool,
    fail_weth_balance: AtomicBool,
    fail_mc3_code: AtomicBool,
    fail_guard_code: AtomicBool,
    fail_sender_nonce: AtomicBool,
    fail_priority_fee: AtomicBool,
    mutate_guard_one_byte: AtomicBool,
    reorg_on_number_lookup: AtomicBool,
    deploy_guard: AtomicBool,
    http_reqs: AtomicU64,
    methods: Mutex<BTreeMap<String, u64>>,
    addr_methods: Mutex<BTreeMap<(String, String), u64>>,
    block_hash: String,
    reorg_block_hash: String,
    parent_hash: String,
    state_root: String,
    mix_hash: String,
    mc3_lower: String,
    weth_lower: String,
    guard_lower: String,
    bad_guard_lower: String,
    sender_lower: String,
    guard_hex: String,
    mutated_guard_hex: String,
}

impl MockRpcState {
    fn new() -> Self {
        let mut mutated_guard = HPM_POST_CONDITION_GUARD_RUNTIME_CODE.to_vec();
        if let Some(last) = mutated_guard.last_mut() {
            *last ^= 0x01;
        }
        Self {
            price_read: Mutex::new(PriceRead::Quoted),
            rtt_ms: AtomicU64::new(0),
            eth_call_delay_ms: AtomicU64::new(0),
            reject_batches: AtomicBool::new(false),
            fail_weth_code: AtomicBool::new(false),
            fail_weth_balance: AtomicBool::new(false),
            fail_mc3_code: AtomicBool::new(false),
            fail_guard_code: AtomicBool::new(false),
            fail_sender_nonce: AtomicBool::new(false),
            fail_priority_fee: AtomicBool::new(false),
            mutate_guard_one_byte: AtomicBool::new(false),
            reorg_on_number_lookup: AtomicBool::new(false),
            deploy_guard: AtomicBool::new(true),
            http_reqs: AtomicU64::new(0),
            methods: Mutex::new(BTreeMap::new()),
            addr_methods: Mutex::new(BTreeMap::new()),
            block_hash: format!(
                "{:#x}",
                B256::from_slice(blake3::hash(b"waterfall.test.block.54218400").as_bytes())
            ),
            reorg_block_hash: format!(
                "{:#x}",
                B256::from_slice(blake3::hash(b"waterfall.test.reorg.54218400").as_bytes())
            ),
            parent_hash: format!(
                "{:#x}",
                B256::from_slice(blake3::hash(b"waterfall.test.block.54218399").as_bytes())
            ),
            state_root: format!(
                "{:#x}",
                B256::from_slice(blake3::hash(b"waterfall.test.state.54218400").as_bytes())
            ),
            mix_hash: format!(
                "{:#x}",
                B256::from_slice(blake3::hash(b"waterfall.test.mix.54218400").as_bytes())
            ),
            mc3_lower: format!("{CANONICAL_MULTICALL3:#x}").to_ascii_lowercase(),
            weth_lower: format!("{BASE_WETH:#x}").to_ascii_lowercase(),
            guard_lower: format!("{TEST_LIVE_GUARD:#x}").to_ascii_lowercase(),
            bad_guard_lower: format!("{TEST_BAD_GUARD:#x}").to_ascii_lowercase(),
            sender_lower: format!("{SYNTH_WALLET:#x}").to_ascii_lowercase(),
            guard_hex: format!("0x{}", hex::encode(HPM_POST_CONDITION_GUARD_RUNTIME_CODE)),
            mutated_guard_hex: format!("0x{}", hex::encode(mutated_guard)),
        }
    }

    fn reset(&self) {
        self.rtt_ms.store(0, Ordering::SeqCst);
        self.eth_call_delay_ms.store(0, Ordering::SeqCst);
        self.reject_batches.store(false, Ordering::SeqCst);
        self.fail_weth_code.store(false, Ordering::SeqCst);
        self.fail_weth_balance.store(false, Ordering::SeqCst);
        self.fail_mc3_code.store(false, Ordering::SeqCst);
        self.fail_guard_code.store(false, Ordering::SeqCst);
        self.fail_sender_nonce.store(false, Ordering::SeqCst);
        self.fail_priority_fee.store(false, Ordering::SeqCst);
        self.mutate_guard_one_byte.store(false, Ordering::SeqCst);
        self.reorg_on_number_lookup.store(false, Ordering::SeqCst);
        self.deploy_guard.store(true, Ordering::SeqCst);
        self.http_reqs.store(0, Ordering::SeqCst);
        self.methods.lock().clear();
        self.addr_methods.lock().clear();
    }

    fn handle_one(&self, req_v: &serde_json::Value) -> serde_json::Value {
        let id = req_v
            .get("id")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(1));
        let method = req_v
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        *self.methods.lock().entry(method.to_owned()).or_insert(0) += 1;

        if matches!(
            method,
            "eth_getCode" | "eth_getBalance" | "eth_getTransactionCount"
        ) {
            let addr = req_v["params"][0]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase();
            *self
                .addr_methods
                .lock()
                .entry((method.to_owned(), addr))
                .or_insert(0) += 1;
        }

        let param_addr = req_v["params"][0].as_str().unwrap_or("");
        if self.fail_weth_code.load(Ordering::SeqCst)
            && method == "eth_getCode"
            && param_addr.eq_ignore_ascii_case(&self.weth_lower)
        {
            return serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": "injected upstream eth_getCode failure" }
            });
        }
        if self.fail_weth_balance.load(Ordering::SeqCst)
            && method == "eth_getBalance"
            && param_addr.eq_ignore_ascii_case(&self.weth_lower)
        {
            return serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": "injected upstream target eth_getBalance failure" }
            });
        }
        if self.fail_mc3_code.load(Ordering::SeqCst)
            && method == "eth_getCode"
            && param_addr.eq_ignore_ascii_case(&self.mc3_lower)
        {
            return serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": "injected upstream Multicall3 eth_getCode failure" }
            });
        }
        if self.fail_guard_code.load(Ordering::SeqCst)
            && method == "eth_getCode"
            && param_addr.eq_ignore_ascii_case(&self.guard_lower)
        {
            return serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": "injected upstream Guard eth_getCode failure" }
            });
        }
        if self.fail_sender_nonce.load(Ordering::SeqCst)
            && method == "eth_getTransactionCount"
            && param_addr.eq_ignore_ascii_case(&self.sender_lower)
        {
            return serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": "injected upstream sender eth_getTransactionCount failure" }
            });
        }

        if self.fail_priority_fee.load(Ordering::SeqCst) && method == "eth_maxPriorityFeePerGas" {
            return serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": "injected priority fee RPC failure" }
            });
        }

        let block_num: u64 = 54_218_400;
        let block_ts: u64 = 1_795_876_200;
        let result = match method {
            "eth_getBlockByNumber" | "eth_getBlockByHash" => {
                let tag = req_v["params"][0].as_str().unwrap_or("");
                let use_reorg = self.reorg_on_number_lookup.load(Ordering::SeqCst)
                    && method == "eth_getBlockByNumber"
                    && !tag.eq_ignore_ascii_case("latest");
                let hash = if use_reorg {
                    &self.reorg_block_hash
                } else {
                    &self.block_hash
                };
                serde_json::json!({
                    "number": format!("{block_num:#x}"),
                    "hash": hash,
                    "parentHash": self.parent_hash,
                    "nonce": "0x0000000000000000",
                    "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "stateRoot": self.state_root,
                    "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "miner": "0x4200000000000000000000000000000000000011",
                    "mixHash": self.mix_hash,
                    "difficulty": "0x0",
                    "extraData": "0x",
                    "gasLimit": "0x1c9c380",
                    "gasUsed": "0x5208",
                    "timestamp": format!("{block_ts:#x}"),
                    "baseFeePerGas": "0x3b9aca00",
                    "excessBlobGas": "0x0",
                    "transactions": [],
                    "uncles": []
                })
            }
            "eth_maxPriorityFeePerGas" => serde_json::json!("0x989680"),
            "eth_getTransactionCount" => {
                let addr = req_v["params"][0]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if addr == self.sender_lower {
                    serde_json::json!("0x7")
                } else if addr == self.mc3_lower
                    || addr == self.weth_lower
                    || addr == self.guard_lower
                {
                    serde_json::json!("0x1")
                } else {
                    serde_json::json!("0x0")
                }
            }
            "eth_getBalance" => {
                let addr = req_v["params"][0]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if addr == self.sender_lower {
                    serde_json::json!("0x56bc75e2d63100000")
                } else {
                    serde_json::json!("0x0")
                }
            }
            "eth_getCode" => {
                let addr = req_v["params"][0]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if addr == self.mc3_lower {
                    serde_json::json!(format!("0x{TEST_MULTICALL3_RUNTIME_HEX}"))
                } else if addr == self.weth_lower {
                    serde_json::json!(format!("0x{TEST_WETH9_RUNTIME_HEX}"))
                } else if addr == self.guard_lower && self.deploy_guard.load(Ordering::SeqCst) {
                    if self.mutate_guard_one_byte.load(Ordering::SeqCst) {
                        serde_json::json!(self.mutated_guard_hex)
                    } else {
                        serde_json::json!(self.guard_hex)
                    }
                } else if addr == self.bad_guard_lower {
                    serde_json::json!("0x60006000fd")
                } else {
                    serde_json::json!("0x")
                }
            }
            "eth_call" => {
                let tx_obj = &req_v["params"][0];
                let to = tx_obj["to"].as_str().unwrap_or("").to_ascii_lowercase();
                let data_hex = tx_obj["input"]
                    .as_str()
                    .or_else(|| tx_obj["data"].as_str())
                    .unwrap_or("0x");
                let raw = hex::decode(data_hex.trim_start_matches("0x")).unwrap_or_default();
                let price_read = *self.price_read.lock();
                if asks_for_prices(req_v) && price_read == PriceRead::Refused {
                    return serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32005, "message": "all upstream attempts failed" }
                    });
                }
                if to == self.mc3_lower && raw.len() >= 4 && raw[..4] == [0x82, 0xad, 0x56, 0xcb] {
                    let out = mock_multicall3_aggregate3_with_calldata(&raw, |_target, inner| {
                        if let Some(output) = mock_pinned_op_stack_fee(inner) {
                            return (true, output);
                        }
                        if price_read == PriceRead::Quoted
                            && inner.len() >= 36
                            && inner[..4] == [0xb3, 0x59, 0x6f, 0x07]
                        {
                            let token_hex = format!("0x{}", hex::encode(&inner[16..36]));
                            if token_hex.eq_ignore_ascii_case(&self.weth_lower) {
                                return (true, U256::from(320_000_000_000u64).to_be_bytes());
                            }
                            if token_hex
                                .eq_ignore_ascii_case("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913")
                            {
                                return (true, U256::from(100_000_000u64).to_be_bytes());
                            }
                        }
                        (false, [0u8; 32])
                    });
                    serde_json::json!(format!("0x{}", hex::encode(out)))
                } else {
                    serde_json::json!("0x")
                }
            }
            "eth_getStorageAt" => serde_json::json!(
                "0x0000000000000000000000000000000000000000000000000000000000000000"
            ),
            _ => serde_json::json!(null),
        };
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result
        })
    }
}

fn asks_for_prices(request: &serde_json::Value) -> bool {
    request.to_string().contains("b3596f07")
}

async fn rpc_handler(
    State(state): State<Arc<MockRpcState>>,
    Json(req_v): Json<serde_json::Value>,
) -> Json<serde_json::Value> {
    state.http_reqs.fetch_add(1, Ordering::SeqCst);
    let hangs = *state.price_read.lock() == PriceRead::Hangs && asks_for_prices(&req_v);
    if hangs {
        std::future::pending::<()>().await;
    }
    let rtt = state.rtt_ms.load(Ordering::SeqCst);
    if rtt > 0 {
        tokio::time::sleep(Duration::from_millis(rtt)).await;
    }
    let call_delay = state.eth_call_delay_ms.load(Ordering::SeqCst);
    if call_delay > 0
        && req_v
            .get("method")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|m| m == "eth_call")
    {
        tokio::time::sleep(Duration::from_millis(call_delay)).await;
    }
    let resp = match req_v {
        serde_json::Value::Array(items) => {
            if state.reject_batches.load(Ordering::SeqCst) {
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": serde_json::Value::Null,
                    "error": { "code": -32600, "message": "batch requests are not supported" }
                })
            } else {
                serde_json::Value::Array(items.iter().map(|item| state.handle_one(item)).collect())
            }
        }
        single => state.handle_one(&single),
    };
    Json(resp)
}

fn mock_pinned_op_stack_fee(calldata: &[u8]) -> Option<[u8; 32]> {
    let fee = [
        ("l1BaseFee()", 2_000_000_000_u64),
        ("blobBaseFee()", 1_000_000),
        ("baseFeeScalar()", 2_269),
        ("blobBaseFeeScalar()", 1_055_762),
        ("isFjord()", 1),
        ("operatorFeeScalar()", 2),
        ("operatorFeeConstant()", 1_000),
    ]
    .into_iter()
    .find_map(|(signature, fee)| {
        (calldata == hpm_lowering::swap_batch::selector_of(signature)).then_some(fee)
    })?;
    Some(U256::from(fee).to_be_bytes())
}

fn mock_multicall3_aggregate3_with_calldata<F>(calldata: &[u8], mut handler: F) -> Vec<u8>
where
    F: FnMut(&str, &[u8]) -> (bool, [u8; 32]),
{
    if calldata.len() < 68 {
        return Vec::new();
    }
    let count = usize::try_from(U256::from_be_slice(&calldata[36..68])).unwrap_or(0);
    let mut results: Vec<(bool, [u8; 32])> = Vec::with_capacity(count);
    for i in 0..count {
        let off_pos = 68 + i * 32;
        if off_pos + 32 > calldata.len() {
            break;
        }
        let elem_off =
            usize::try_from(U256::from_be_slice(&calldata[off_pos..off_pos + 32])).unwrap_or(0);
        let elem_start = 68 + elem_off;
        if elem_start + 96 > calldata.len() {
            results.push((false, [0u8; 32]));
            continue;
        }
        let target_hex = format!(
            "0x{}",
            hex::encode(&calldata[elem_start + 12..elem_start + 32])
        );
        let data_rel = usize::try_from(U256::from_be_slice(
            &calldata[elem_start + 64..elem_start + 96],
        ))
        .unwrap_or(0);
        let data_pos = elem_start + data_rel;
        let inner: &[u8] = if data_pos + 32 <= calldata.len() {
            let inner_len =
                usize::try_from(U256::from_be_slice(&calldata[data_pos..data_pos + 32]))
                    .unwrap_or(0);
            let inner_end = data_pos + 32 + inner_len;
            if inner_end <= calldata.len() {
                &calldata[data_pos + 32..inner_end]
            } else {
                &[]
            }
        } else {
            &[]
        };
        results.push(handler(&target_hex, inner));
    }

    let n = results.len();
    let mut out = Vec::with_capacity(64 + n * 160);
    out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(n).to_be_bytes::<32>());
    for i in 0..n {
        let rel_offset = n * 32 + i * 128;
        out.extend_from_slice(&U256::from(rel_offset).to_be_bytes::<32>());
    }
    for (ok, word) in results {
        out.extend_from_slice(&U256::from(u64::from(ok)).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(64u64).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
        out.extend_from_slice(&word);
    }
    out
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn build_state() -> ApiState {
    let cfg = ApiConfig {
        session_auth_mode: SessionAuthMode::Required,
        session_token: String::from(TEST_SESSION_TOKEN),
        rpc_override_policy: RpcOverridePolicy::AllowLoopbackOverride,
        ..ApiConfig::default()
    };
    let rt_cfg = RuntimeConfig::strict_defaults(default_base_usdc()).expect("runtime config");
    let state =
        ApiState::from_workspace(&workspace_root(), cfg, rt_cfg).expect("ApiState::from_workspace");
    state.set_clock_override_for_testing(Some(1_795_876_210));
    state
}

fn valid_4layer_strategy_hcl(protocols: &ProtocolModuleRegistry) -> String {
    let weth_sha = protocols
        .module_sha256("protocols/weth/protocol.hcl")
        .expect("weth sha");
    let clm_sha = protocols
        .module_sha256("protocols/beefy_clm/protocol.hcl")
        .expect("beefy_clm sha");
    let owner = SYNTH_WALLET.to_checksum(None);
    format!(
        r#"workspace "api_waterfall_strategy" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  owner           = "{owner}"
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:{weth_sha}"
}}

module "beefy_clm" {{
  source  = "protocols/beefy_clm/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:{clm_sha}"
}}

asset "eth_base" {{
  chain    = "base"
  native   = true
  decimals = 18
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

asset "moo_aero_clm" {{
  chain            = "base"
  address          = "0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41"
  decimals         = 18
  receipt_standard = "erc20"
}}

position "eth_root" {{
  chain            = "base"
  receipt_standard = "native"
  receipt_asset    = asset.eth_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}}

use "weth_pos" {{
  template = "weth.position"
  params = {{
    parent        = position.eth_root
    chain         = "base"
    wrapped_asset = asset.weth_base
    base_currency = asset.usdc_base
  }}
}}

use "wrap_eth" {{
  template = "weth.wrap_base"
  params = {{
    amount = 1000000000000000000
  }}
}}

use "clm_pos" {{
  template = "beefy_clm.position"
  params = {{
    parent          = position.weth_pos.inner.wrapped
    clm_share_asset = asset.moo_aero_clm
    base_currency   = asset.usdc_base
  }}
}}
"#
    )
}

fn authed_post(uri: &str, body_json: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(SESSION_HEADER, TEST_SESSION_TOKEN)
        .body(Body::from(body_json.to_string()))
        .unwrap()
}

async fn spawn_mock_rpc() -> (String, Arc<MockRpcState>) {
    let rpc_state = Arc::new(MockRpcState::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = Router::new()
        .route("/", post(rpc_handler))
        .with_state(Arc::clone(&rpc_state));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://127.0.0.1:{port}"), rpc_state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_fork_simulate_collapses_rpc_waterfall_and_preseeds_erpc_fork_db() {
    let (rpc_url, rpc_state) = spawn_mock_rpc().await;
    let state = build_state();
    let hcl = valid_4layer_strategy_hcl(state.protocol_modules());
    let app = build_router(state.share());

    let sim_body = serde_json::json!({
        "source": hcl,
        "chain": "base",
        "rpc_url": rpc_url,
        "guard_address": TEST_LIVE_GUARD.to_checksum(None),
        "validity_secs": 300
    });

    // Warmup at 0 ms so TLS/allocator init does not skew the RTT assertion.
    let warm = app
        .clone()
        .oneshot(authed_post("/v1/simulate", sim_body.clone()))
        .await
        .unwrap();
    assert_eq!(
        warm.status(),
        StatusCode::OK,
        "warmup simulate must succeed"
    );

    // Measure with 50 ms RTT per HTTP request.
    rpc_state.reset();
    rpc_state.rtt_ms.store(50, Ordering::SeqCst);
    let started = Instant::now();
    let resp = app
        .oneshot(authed_post("/v1/simulate", sim_body))
        .await
        .unwrap();
    let elapsed = started.elapsed();

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "live fork simulate at 50ms RTT must succeed"
    );
    let body = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let parsed: SimulateResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed.simulation_mode, "live_fork", "must run live_fork");
    assert!(parsed.guard_verified_onchain, "guard must verify onchain");
    assert!(parsed.can_approve, "clean simulation must be approvable");
    assert!(parsed.signable, "verified live_fork must be signable");
    assert!(parsed.report.success, "REVM execution must succeed");
    assert!(parsed.certificate.is_some(), "certificate must be minted");

    let http_reqs = rpc_state.http_reqs.load(Ordering::SeqCst);
    assert!(
        http_reqs <= 16,
        "expected <= 16 HTTP requests after eliminating duplicate account fetches, got {http_reqs}"
    );

    // Every pre-seeded account must be fetched AT MOST ONCE across both setup and REVM execution.
    let addr_methods = rpc_state.addr_methods.lock().clone();
    for addr in [
        CANONICAL_MULTICALL3,
        TEST_LIVE_GUARD,
        BASE_WETH,
        SYNTH_WALLET,
        DEFAULT_SIM_COINBASE,
        BASE_FEE_VAULT,
        BASE_L1_FEE_VAULT,
        BASE_OPERATOR_FEE_VAULT,
    ] {
        let lower = format!("{addr:#x}").to_ascii_lowercase();
        for method in ["eth_getCode", "eth_getBalance", "eth_getTransactionCount"] {
            let count = addr_methods
                .get(&(method.to_owned(), lower.clone()))
                .copied()
                .unwrap_or(0);
            assert!(
                count <= 1,
                "ErpcForkDb pre-seeding violation: {method}({lower}) called {count} times (expected <= 1)"
            );
        }
    }

    // M15 canonicality revalidation after REVM execution must remain intact (2 on a cold client:
    // initial latest pin + post-sim M15; 3 on `#176`'s pooled `ErpcClient` cache hit where
    // `get_code_pinned` also live-verifies canonicality).
    let block_calls = rpc_state
        .methods
        .lock()
        .get("eth_getBlockByNumber")
        .copied()
        .unwrap_or(0);
    assert!(
        (2..=3).contains(&block_calls),
        "expected initial latest pin + M15 canonicality check(s) (2..=3), got {block_calls}"
    );

    // Pre-fix serial 19-RTT waterfall took ~985 ms at 50 ms RTT; collapsed 5-RTT path takes ~260 ms.
    assert!(
        elapsed < Duration::from_millis(650),
        "expected parallelized live-fork simulate at 50ms RTT to complete in < 650ms, took {elapsed:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_fork_simulate_try_join_error_reorg_and_fallback_semantics() {
    let (rpc_url, rpc_state) = spawn_mock_rpc().await;
    let state = build_state();
    let hcl = valid_4layer_strategy_hcl(state.protocol_modules());
    let app = build_router(state.share());

    // 1. Injected eth_getCode error during concurrent try_join! cancels slow sibling eth_call
    //    (5s sleep) immediately and returns 503 HPM-E7002 without leaking or hanging.
    rpc_state.reset();
    rpc_state.fail_weth_code.store(true, Ordering::SeqCst);
    rpc_state.eth_call_delay_ms.store(5_000, Ordering::SeqCst);
    let err_t0 = Instant::now();
    let err_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "source": hcl,
                "chain": "base",
                "rpc_url": rpc_url,
                "guard_address": TEST_LIVE_GUARD.to_checksum(None)
            }),
        ))
        .await
        .unwrap();
    let err_elapsed = err_t0.elapsed();
    assert_eq!(
        err_resp.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "upstream core RPC failure must fail closed with 503"
    );
    let err_body = axum::body::to_bytes(err_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let prob: ProblemDetailsDto = serde_json::from_slice(&err_body).unwrap();
    assert_eq!(prob.code, "HPM-E7002", "expected canonical HPM-E7002 code");
    assert!(
        err_elapsed < Duration::from_millis(2_500),
        "try_join! must cancel slow 5s sibling branch promptly on error; took {err_elapsed:?}"
    );

    // 2. Post-simulation reorg detected during M15 canonicality revalidation fails closed.
    rpc_state.reset();
    rpc_state
        .reorg_on_number_lookup
        .store(true, Ordering::SeqCst);
    let reorg_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "source": hcl,
                "chain": "base",
                "rpc_url": rpc_url,
                "guard_address": TEST_LIVE_GUARD.to_checksum(None)
            }),
        ))
        .await
        .unwrap();
    assert_ne!(
        reorg_resp.status(),
        StatusCode::OK,
        "reorged pinned block MUST fail closed and never mint a signable certificate"
    );

    // 3. Explicit guard mismatch (FC-10 / HPM-E3031) MUST NOT be masked by a concurrent gas-quote failure.
    rpc_state.reset();
    rpc_state.fail_priority_fee.store(true, Ordering::SeqCst);
    let bad_guard_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "source": hcl,
                "chain": "base",
                "rpc_url": rpc_url,
                "guard_address": TEST_BAD_GUARD.to_checksum(None)
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        bad_guard_resp.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "explicit guard mismatch must still return 422 even when gas quote fails"
    );
    let bad_guard_prob: ProblemDetailsDto = serde_json::from_slice(
        &axum::body::to_bytes(bad_guard_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(bad_guard_prob.code, "HPM-E3031", "must preserve HPM-E3031");

    // 4. Offline witness fallback (no guard deployed onchain, no explicit guard_address) MUST NOT
    //    be broken by a concurrent gas-quote failure and MUST remain non-signable.
    rpc_state.reset();
    rpc_state.deploy_guard.store(false, Ordering::SeqCst);
    rpc_state.fail_priority_fee.store(true, Ordering::SeqCst);
    let fallback_resp = app
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "source": hcl,
                "chain": "base",
                "rpc_url": rpc_url
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        fallback_resp.status(),
        StatusCode::OK,
        "offline fallback preview must succeed when guard is absent onchain"
    );
    let fallback_sim: SimulateResponse = serde_json::from_slice(
        &axum::body::to_bytes(fallback_resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        fallback_sim.simulation_mode, "offline_witness",
        "must fall back to offline_witness"
    );
    assert!(
        !fallback_sim.guard_verified_onchain,
        "offline fallback must not mark guard verified"
    );
    assert!(
        !fallback_sim.signable,
        "offline fallback must NEVER be signable"
    );
}

#[test]
fn two_worker_tokio_healthz_responsive_under_concurrent_diff_and_simulate_load() {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("2-worker server runtime");
    let client_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("client runtime");

    let (rpc_url, _rpc_state) = client_rt.block_on(spawn_mock_rpc());
    let state = build_state();
    let hcl = valid_4layer_strategy_hcl(state.protocol_modules());
    let router = build_router(state);

    let api_port = server_rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        port
    });
    let api_base = format!("http://127.0.0.1:{api_port}");

    client_rt.block_on(async move {
        let client = reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(32)
            .build()
            .unwrap();
        let health_url = format!("{api_base}/healthz");
        let diff_url = format!("{api_base}/v1/diff");
        let sim_url = format!("{api_base}/v1/simulate");

        let diff_body = serde_json::json!({ "source": hcl });
        let sim_offline_body = serde_json::json!({ "source": hcl, "chain": "base" });
        let sim_live_body = serde_json::json!({
            "source": hcl,
            "chain": "base",
            "rpc_url": rpc_url,
            "guard_address": TEST_LIVE_GUARD.to_checksum(None),
            "validity_secs": 300
        });

        // Probe /healthz continuously while firing 12 /v1/diff + 3 offline + 3 live-fork /v1/simulate.
        let stop = Arc::new(AtomicBool::new(false));
        let stop_probe = Arc::clone(&stop);
        let probe_client = client.clone();
        let probe_url = health_url.clone();
        let probe_handle = tokio::spawn(async move {
            let mut latencies_ms = Vec::new();
            while !stop_probe.load(Ordering::Relaxed) {
                let t0 = Instant::now();
                let resp = probe_client.get(&probe_url).send().await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "/healthz must be 200");
                let _ = resp.bytes().await.unwrap();
                latencies_ms.push(t0.elapsed());
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            latencies_ms
        });

        let mut workers = Vec::with_capacity(18);
        for _ in 0..12 {
            let c = client.clone();
            let u = diff_url.clone();
            let b = diff_body.clone();
            workers.push(tokio::spawn(async move {
                let resp = c
                    .post(&u)
                    .header(SESSION_HEADER, TEST_SESSION_TOKEN)
                    .json(&b)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "/v1/diff must succeed");
                let _ = resp.bytes().await.unwrap();
            }));
        }
        for _ in 0..3 {
            let c = client.clone();
            let u = sim_url.clone();
            let b = sim_offline_body.clone();
            workers.push(tokio::spawn(async move {
                let resp = c
                    .post(&u)
                    .header(SESSION_HEADER, TEST_SESSION_TOKEN)
                    .json(&b)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    resp.status(),
                    StatusCode::OK,
                    "offline /v1/simulate must succeed inside spawn_blocking"
                );
                let _ = resp.bytes().await.unwrap();
            }));
        }
        for _ in 0..3 {
            let c = client.clone();
            let u = sim_url.clone();
            let b = sim_live_body.clone();
            workers.push(tokio::spawn(async move {
                let resp = c
                    .post(&u)
                    .header(SESSION_HEADER, TEST_SESSION_TOKEN)
                    .json(&b)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    resp.status(),
                    StatusCode::OK,
                    "live-fork /v1/simulate with ErpcForkDb must succeed inside spawn_blocking without nested runtime panic"
                );
                let sim: SimulateResponse = resp.json().await.unwrap();
                assert_eq!(sim.simulation_mode, "live_fork", "must execute live_fork");
                assert!(sim.signable, "must remain signable");
            }));
        }
        for handle in workers {
            handle.await.unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        let mut samples = probe_handle.await.unwrap();
        assert!(
            !samples.is_empty(),
            "prober must collect at least one /healthz sample during load"
        );
        samples.sort_unstable();
        let p50 = samples[samples.len() / 2];
        assert!(
            p50 < Duration::from_millis(10),
            "/healthz p50 on 2-worker Tokio runtime under 12 diff + 6 sim load must stay responsive; got {p50:?}"
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_preseeded_simulate_parity_across_cold_warm_lru_and_unbatched_modes() {
    let (rpc_url, rpc_state) = spawn_mock_rpc().await;
    let hcl = valid_4layer_strategy_hcl(build_state().protocol_modules());
    let sim_body = serde_json::json!({
        "source": hcl,
        "chain": "base",
        "rpc_url": rpc_url,
        "guard_address": TEST_LIVE_GUARD.to_checksum(None),
        "validity_secs": 300
    });

    // 1. Cold parallel pre-seeded `/v1/simulate` (batched JSON-RPC, fresh LRU cache).
    let state_shared = build_state();
    let app_shared = build_router(state_shared.share());
    let cold_resp = app_shared
        .clone()
        .oneshot(authed_post("/v1/simulate", sim_body.clone()))
        .await
        .unwrap();
    assert_eq!(cold_resp.status(), StatusCode::OK);
    let cold_sim: SimulateResponse = serde_json::from_slice(
        &axum::body::to_bytes(cold_resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(cold_sim.simulation_mode, "live_fork");
    assert!(cold_sim.signable && cold_sim.guard_verified_onchain);
    assert!(cold_sim.certificate.is_some());

    // 2. Second `/v1/simulate` hitting the warm `#176` loopback ErpcClient & ErpcForkDb LRU cache.
    let warm_resp = app_shared
        .oneshot(authed_post("/v1/simulate", sim_body.clone()))
        .await
        .unwrap();
    assert_eq!(warm_resp.status(), StatusCode::OK);
    let warm_sim: SimulateResponse = serde_json::from_slice(
        &axum::body::to_bytes(warm_resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();

    // 3. Fresh state against unbatched RPC (`-32600` on array payloads, individual pinned reads).
    rpc_state.reset();
    rpc_state.reject_batches.store(true, Ordering::SeqCst);
    let state_unbatched = build_state();
    let unbatched_resp = build_router(state_unbatched)
        .oneshot(authed_post("/v1/simulate", sim_body))
        .await
        .unwrap();
    assert_eq!(unbatched_resp.status(), StatusCode::OK);
    let unbatched_sim: SimulateResponse = serde_json::from_slice(
        &axum::body::to_bytes(unbatched_resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();

    for (label, other) in [
        ("warm_lru", &warm_sim),
        ("unbatched_fallback", &unbatched_sim),
    ] {
        assert_eq!(
            other.certificate, cold_sim.certificate,
            "{label}: SimulationCertificate must match cold parallel path bit-for-bit"
        );
        assert_eq!(
            other.report.approval_digest, cold_sim.report.approval_digest,
            "{label}: approval_digest must match bit-for-bit"
        );
        assert_eq!(
            other.execution_id, cold_sim.execution_id,
            "{label}: execution_id must match bit-for-bit"
        );
        assert_eq!(
            other.report, cold_sim.report,
            "{label}: full SimulationReport must match bit-for-bit"
        );
        assert_eq!(
            other.approval_digest, cold_sim.approval_digest,
            "{label}: top-level approval_digest must match bit-for-bit"
        );
        assert_eq!(
            other.guard_pin_receipts, cold_sim.guard_pin_receipts,
            "{label}: guard_pin_receipts must match bit-for-bit"
        );
        assert_eq!(
            other.unsigned_tx_count, cold_sim.unsigned_tx_count,
            "{label}: unsigned_tx_count must match"
        );
    }
}

type InjectFailure = fn(&MockRpcState);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_pin_read_failures_and_mismatches_fail_closed_without_partial_certification() {
    let (rpc_url, rpc_state) = spawn_mock_rpc().await;
    let state = build_state();
    let hcl = valid_4layer_strategy_hcl(state.protocol_modules());
    let app = build_router(state.share());

    let sim_body = serde_json::json!({
        "source": hcl,
        "chain": "base",
        "rpc_url": rpc_url,
        "guard_address": TEST_LIVE_GUARD.to_checksum(None),
        "validity_secs": 300
    });

    let cases: [(&str, InjectFailure, StatusCode, &str); 6] = [
        (
            "multicall3_code_failure",
            |s| s.fail_mc3_code.store(true, Ordering::SeqCst),
            StatusCode::SERVICE_UNAVAILABLE,
            "HPM-E7002",
        ),
        (
            "guard_code_failure",
            |s| s.fail_guard_code.store(true, Ordering::SeqCst),
            StatusCode::SERVICE_UNAVAILABLE,
            "HPM-E7002",
        ),
        (
            "sender_nonce_failure",
            |s| s.fail_sender_nonce.store(true, Ordering::SeqCst),
            StatusCode::SERVICE_UNAVAILABLE,
            "HPM-E7002",
        ),
        (
            "target_partial_balance_failure",
            |s| s.fail_weth_balance.store(true, Ordering::SeqCst),
            StatusCode::SERVICE_UNAVAILABLE,
            "HPM-E7002",
        ),
        (
            "live_fork_gas_quote_failure",
            |s| s.fail_priority_fee.store(true, Ordering::SeqCst),
            StatusCode::SERVICE_UNAVAILABLE,
            "HPM-E6002",
        ),
        (
            "guard_one_byte_codehash_mismatch",
            |s| s.mutate_guard_one_byte.store(true, Ordering::SeqCst),
            StatusCode::UNPROCESSABLE_ENTITY,
            "HPM-E3031",
        ),
    ];

    for (label, inject, expected_status, expected_code) in cases {
        rpc_state.reset();
        inject(&rpc_state);
        let resp = app
            .clone()
            .oneshot(authed_post("/v1/simulate", sim_body.clone()))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            expected_status,
            "{label}: parallel pin failure/mismatch must fail closed with {expected_status}"
        );
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let prob: ProblemDetailsDto = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            prob.code, expected_code,
            "{label}: expected canonical diagnostic code {expected_code}, got {}",
            prob.code
        );
        assert!(
            !prob.detail.contains("injected"),
            "{label}: names no upstream: {}",
            prob.detail
        );
    }
}

#[tokio::test(start_paused = true)]
async fn unanswered_prices_end_a_simulation_soon_and_are_not_called_missing() {
    let (rpc_url, rpc_state) = spawn_mock_rpc().await;
    let state = build_state();
    let body = serde_json::json!({
        "source": valid_4layer_strategy_hcl(state.protocol_modules()),
        "chain": "base",
        "rpc_url": rpc_url,
        "guard_address": TEST_LIVE_GUARD.to_checksum(None),
        "validity_secs": 300
    });
    let app = build_router(state);
    for (price_read, unanswered) in [
        (PriceRead::NoPrice, false),
        (PriceRead::Refused, true),
        (PriceRead::Hangs, true),
    ] {
        *rpc_state.price_read.lock() = price_read;
        let started = tokio::time::Instant::now();
        let response = app
            .clone()
            .oneshot(authed_post("/v1/simulate", body.clone()))
            .await
            .unwrap();
        let waited = started.elapsed();
        assert_eq!(response.status(), StatusCode::OK, "{price_read:?}");
        assert!(
            waited < Duration::from_secs(6),
            "{price_read:?}: {waited:?}"
        );
        assert_eq!(
            waited >= Duration::from_secs(5),
            unanswered,
            "{price_read:?}"
        );

        let bytes = axum::body::to_bytes(response.into_body(), 1 << 24)
            .await
            .unwrap();
        let simulated: SimulateResponse = serde_json::from_slice(&bytes).unwrap();
        assert!(
            !simulated.signable && !simulated.can_approve,
            "{price_read:?}"
        );
        assert!(simulated.certificate.is_none(), "{price_read:?}");
        let unpriced: Vec<_> = simulated
            .report
            .risk_alerts
            .iter()
            .filter(|alert| alert.alert_id.starts_with("E5010-UNPRICED"))
            .collect();
        assert!(!unpriced.is_empty(), "{price_read:?}");
        for alert in unpriced {
            assert!(alert.blocks_approval, "{price_read:?}");
            let marker = alert.details.get("price_read");
            let marker = marker.and_then(serde_json::Value::as_str);
            assert_eq!(marker, unanswered.then_some("unanswered"), "{price_read:?}");
            let says_so = alert
                .summary
                .contains("does not mean that the asset has no oracle");
            assert_eq!(says_so, unanswered, "{price_read:?}: {}", alert.summary);
        }
    }
}
