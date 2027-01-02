//! A node that answers "there is no such value" and a gateway that does not answer at all must not
//! look the same in a wallet history: the first is an unknown price, the second fails the run.
//!
//! The loopback node serves one wallet with an external transfer, an ERC-4626 deposit and a swap.
//! Only the transfer is an external cashflow, and telling so needs the vault's `asset()` and the
//! pool's `token0()`/`token1()`.
#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a malformed request or fixture in the loopback node should abort the test"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256, U256, address, hex, keccak256};
use alloy_sol_types::{SolCall, SolEvent};
use hpm_domain::{AssetId, Chain, Known, UnavailableReason, UnknownReason};
use hpm_indexer::abi_ext::univ2_ext;
use hpm_indexer::history::{
    SIMULATION_PRICING_TIMEOUT, fetch_canonical_block_pricing, fetch_optional_block_pricing,
};
use hpm_indexer::{
    CacheOrigin, CheckpointCadence, HistoricalPricingTable, IndexerError, IndexerStore,
    UnansweredBalances, WalletDiscoveryRequest, WalletHistoryReport, WalletHistoryRequest,
    discover_wallet_positions, reconstruct_wallet_history,
};
use hpm_protocols::ALL_PROTOCOLS;
use hpm_protocols::abi::{erc20 as erc20_abi, erc4626 as erc4626_abi, uniswap_v2 as uni_v2_abi};
use hpm_registry::ContractRegistry;
use hpm_rpc::multicall::{Result3, aggregate3Call};
use hpm_rpc::{
    ErpcClient, ErpcConfig, MULTICALL3_ADDRESS, RpcError, remember_unreadable, unreadable_contracts,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

const CHAIN: Chain = Chain::EthereumMainnet;
const OWNER: Address = address!("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a");
const PAYER: Address = address!("0000000000000000000000000000000000abc001");
const VAULT: Address = address!("0000000000000000000000000000000000abc002");
/// A token with a junk `balanceOf` that anybody can send to the wallet.
const JUNK: Address = address!("0000000000000000000000000000000000abc004");
/// The USDC/WETH pair, which is in our manifest. The vault is not.
const PAIR: Address = address!("b4e16d0168e52d35cacd2c6185b44281ec28c9dc");
/// The position manager of Uniswap V3, which is in our manifest.
const NFT_MANAGER: Address = address!("c36442b4a4522e871399cd717abdd847ab11fe88");
const USDC: Address = address!("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");
const WETH: Address = address!("c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2");

const FIRST: u64 = 1_000;
const MIDDLE: u64 = 1_010;
const LAST: u64 = 1_020;
const HEAD: u64 = 1_030;
/// Block of the only external cashflow.
const PAID_AT: u64 = 1_003;

/// `positions(uint256)` of [`NFT_MANAGER`], the only function of it that fails in these tests. The
/// wallet's logs decide whether it is called.
const POSITIONS: [u8; 4] = [0x99, 0xfb, 0xab, 0x88];
const GET_ASSET_PRICE: [u8; 4] = [0xb3, 0x59, 0x6f, 0x07];
const GET_ETH_BALANCE: [u8; 4] = [0x4d, 0x23, 0x01, 0xcc];

/// The Multicall3 reads of a history run, by what depends on them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Read {
    /// `AaveV3Oracle` prices.
    Prices,
    /// `asset()` of the vault, which decides whether the deposit is a cashflow.
    VaultAsset,
    /// `token0()`/`token1()` of the pair, which decide whether the swap is two cashflows.
    PairTokens,
    /// Balances at a checkpoint, which open the tax lots.
    Balances,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    Rpc(i64, &'static str),
    /// A JSON-RPC error under this HTTP status.
    HttpRpc(u16, i64, &'static str),
    Http(u16, &'static str),
    /// Output of the aggregate that is not its ABI encoding.
    BadAggregate,
    /// A correct aggregate in which every call returned one byte.
    BadCalls,
    /// An aggregate without any bytes, and one in which every call returned none.
    EmptyAggregate,
    EmptyCalls,
    Drop,
    /// The first half of a correct aggregate, then the connection closes.
    Cut,
    Hang,
}

/// Replaces the reply to the next `times` matching reads.
struct Fault {
    /// `None` matches every read of historical state.
    read: Option<Read>,
    /// Only matches aggregates with a call to this contract.
    poison: Option<Address>,
    block: Option<u64>,
    reply: Reply,
    times: AtomicUsize,
    seen: AtomicUsize,
    /// Another node behind the gateway has the state that this one says it lacks.
    is_partial: bool,
    /// The contracts exist at every block.
    is_deployed: bool,
}

impl Fault {
    fn new(read: Option<Read>, block: Option<u64>, reply: Reply, times: usize) -> Arc<Self> {
        Arc::new(Self {
            read,
            poison: None,
            block,
            reply,
            times: AtomicUsize::new(times),
            seen: AtomicUsize::new(0),
            is_partial: false,
            is_deployed: true,
        })
    }

    /// Whether the nodes lack old state according to this fault.
    fn is_pruned(&self) -> bool {
        let is_answer = |(_, answer): &(&str, Reply)| *answer == self.reply;
        !self.is_partial && ANSWERS.iter().any(is_answer)
    }

    fn take(&self, read: Option<Read>, block: u64) -> Option<Reply> {
        if self.read.is_some_and(|wanted| read != Some(wanted))
            || self.block.is_some_and(|wanted| wanted != block)
        {
            // A node that lacks a state lacks all older ones, and for every read.
            let is_older = self.block.is_none_or(|newest| block <= newest);
            return (self.is_pruned() && is_older).then_some(self.reply);
        }
        let _ = self.seen.fetch_add(1, Ordering::SeqCst);
        self.times
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .ok()
            .map(|_| self.reply)
    }
}

/// What a gateway sends when it has no answer. None of these says anything about a value.
const NO_ANSWER: [(&str, Reply); 19] = [
    ("rate budget", Reply::Rpc(-32005, "rate-limit exceeded")),
    ("provider rate limit", Reply::Rpc(429, "Too Many Requests")),
    (
        "low participants",
        Reply::Rpc(
            -32603,
            "ErrConsensusLowParticipants: not enough participants: [drpc-eth-archive-1 = \
             ErrUpstreamRequest/ErrEndpointMissingData, n/a = ErrUpstreamRateLimitRuleExceeded]",
        ),
    ),
    (
        "dispute",
        Reply::Rpc(-32603, "not enough agreement among responses"),
    ),
    (
        "relayed reset",
        Reply::Rpc(
            -32603,
            "Post \"\": read tcp 127.0.0.1:1->127.0.0.1:2: read: connection reset by peer",
        ),
    ),
    (
        // The same code as for pruned state.
        "lagging upstream",
        Reply::Rpc(
            -32014,
            "block not available: upstream does not have the requested block yet",
        ),
    ),
    (
        "reset of an upstream named after the archive",
        Reply::Rpc(-32000, "drpc-eth-archive-1: connection reset by peer"),
    ),
    (
        "missing state and a reset",
        Reply::Rpc(
            -32603,
            "historical state 0xab is not available: read tcp: connection reset by peer",
        ),
    ),
    (
        "unfinalized block",
        Reply::Rpc(-32014, "cannot query unfinalized block"),
    ),
    (
        "HTTP 503 with a revert",
        Reply::HttpRpc(503, 3, "execution reverted"),
    ),
    (
        "upstream named after reorgs",
        Reply::Rpc(-32603, "reorg-monitor-1: bad gateway"),
    ),
    ("damaged aggregate", Reply::BadAggregate),
    ("unknown error", Reply::Rpc(-32050, "something new")),
    ("HTTP 429", Reply::Http(429, "Too Many Requests")),
    ("HTTP 503", Reply::Http(503, "")),
    ("HTTP 504", Reply::Http(504, "Gateway Timeout")),
    ("dropped connection", Reply::Drop),
    ("reply cut off", Reply::Cut),
    ("timeout", Reply::Hang),
];

/// What a node sends when the value does not exist there.
const ANSWERS: [(&str, Reply); 4] = [
    (
        "missing data (eRPC)",
        Reply::Rpc(
            -32014,
            "missing trie node 0b1e (path ) state is not available",
        ),
    ),
    (
        "missing trie node (geth)",
        Reply::Rpc(-32000, "missing trie node 0b1e (path )"),
    ),
    (
        "pruned history (EIP-4444)",
        Reply::Rpc(4444, "pruned history unavailable"),
    ),
    (
        "no state (reth)",
        Reply::Rpc(-32000, "no state found for block 0x3eb"),
    ),
];

/// What a node sends instead of an aggregate that it did not run. None of its calls caused that.
const REFUSALS: [Reply; 4] = [
    Reply::Rpc(-32015, "VM execution error."),
    Reply::Rpc(3, "execution reverted"),
    Reply::Rpc(-32000, "execution reverted"),
    Reply::Rpc(-32000, "out of gas"),
];

const fn timestamp(block: u64) -> u64 {
    1_700_000_000 + block * 12
}

fn block_hash(block: u64) -> B256 {
    let mut hash = B256::repeat_byte(0xbb);
    hash[24..].copy_from_slice(&block.to_be_bytes());
    hash
}

fn quantity(value: Option<&Value>) -> u64 {
    match value.and_then(Value::as_str) {
        Some("latest") | None => HEAD,
        Some(raw) => u64::from_str_radix(raw.trim_start_matches("0x"), 16).unwrap_or(HEAD),
    }
}

fn pinned_block(value: Option<&Value>) -> u64 {
    let hash = value
        .and_then(|id| id.get("blockHash"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    hash.get(50..)
        .and_then(|tail| u64::from_str_radix(tail, 16).ok())
        .unwrap_or(HEAD)
}

fn block_json(number: u64) -> Value {
    json!({
        "number": format!("{number:#x}"),
        "hash": block_hash(number),
        "parentHash": block_hash(number - 1),
        "nonce": "0x0000000000000000",
        "sha3Uncles": B256::ZERO,
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "transactionsRoot": B256::ZERO,
        "stateRoot": keccak256(number.to_be_bytes()),
        "receiptsRoot": B256::ZERO,
        "miner": Address::ZERO,
        "mixHash": B256::ZERO,
        "difficulty": "0x0",
        "extraData": "0x",
        "gasLimit": "0x1c9c380",
        "gasUsed": "0x0",
        "timestamp": format!("{:#x}", timestamp(number)),
        "baseFeePerGas": "0x1",
        "transactions": [],
        "uncles": [],
    })
}

fn log_json(block: u64, index: u64, emitter: Address, topics: &[B256], data: &[u8]) -> Value {
    json!({
        "address": emitter,
        "topics": topics,
        "data": hex::encode_prefixed(data),
        "blockNumber": format!("{block:#x}"),
        "blockHash": block_hash(block),
        "transactionHash": keccak256(block.to_be_bytes()),
        "transactionIndex": "0x0",
        "logIndex": format!("{index:#x}"),
        "removed": false,
    })
}

fn wallet_logs() -> Vec<Value> {
    let transfer = |block, index, token, from: Address, to: Address, amount: u64| {
        let topics = [
            erc20_abi::Transfer::SIGNATURE_HASH,
            from.into_word(),
            to.into_word(),
        ];
        let data = U256::from(amount).to_be_bytes::<32>();
        log_json(block, index, token, &topics, &data)
    };
    let deposit = erc4626_abi::Deposit {
        sender: OWNER,
        owner: OWNER,
        assets: U256::from(1_000_000_000_u64),
        shares: U256::from(900_u64),
    };
    let swap = uni_v2_abi::Swap {
        sender: OWNER,
        amount0In: U256::from(3_000_000_u64),
        amount1In: U256::ZERO,
        amount0Out: U256::ZERO,
        amount1Out: U256::from(1_500_u64),
        to: OWNER,
    };
    let event = |topic0| [topic0, OWNER.into_word(), OWNER.into_word()];
    vec![
        transfer(PAID_AT, 0, WETH, PAYER, OWNER, 5_000_000_000_000_000_000),
        transfer(1_004, 0, JUNK, PAYER, OWNER, 1),
        transfer(1_005, 0, USDC, OWNER, VAULT, 1_000_000_000),
        transfer(1_005, 1, VAULT, Address::ZERO, OWNER, 900),
        log_json(
            1_005,
            2,
            VAULT,
            &event(erc4626_abi::Deposit::SIGNATURE_HASH),
            &deposit.encode_data(),
        ),
        transfer(1_013, 0, USDC, OWNER, PAIR, 3_000_000),
        transfer(1_013, 1, WETH, PAIR, OWNER, 1_500),
        log_json(
            1_013,
            2,
            PAIR,
            &event(uni_v2_abi::Swap::SIGNATURE_HASH),
            &swap.encode_data(),
        ),
    ]
}

fn matches_filter(wanted: Option<&Value>, actual: &Value) -> bool {
    let same = |candidate: &Value| {
        candidate.as_str().map(str::to_ascii_lowercase)
            == actual.as_str().map(str::to_ascii_lowercase)
    };
    match wanted {
        None | Some(Value::Null) => true,
        Some(Value::Array(any)) => any.is_empty() || any.iter().any(same),
        Some(one) => same(one),
    }
}

/// The wallet gets a position of [`NFT_MANAGER`]. Only tests about that need it.
fn nft_log() -> Value {
    let id = U256::from(4_242_u64).into();
    let topics = [
        erc20_abi::Transfer::SIGNATURE_HASH,
        PAYER.into_word(),
        OWNER.into_word(),
        id,
    ];
    log_json(1_001, 0, NFT_MANAGER, &topics, &[])
}

fn get_logs(filter: &Value, fault: Option<&Fault>) -> Value {
    let has_nft = fault.is_some_and(|fault| fault.poison == Some(NFT_MANAGER));
    let mut logs = wallet_logs();
    logs.extend(has_nft.then(nft_log));
    let blocks = quantity(filter.get("fromBlock"))..=quantity(filter.get("toBlock"));
    let found = logs.into_iter().filter(|log| {
        blocks.contains(&quantity(log.get("blockNumber")))
            && matches_filter(filter.get("address"), &log["address"])
            && (0..4).all(|slot| {
                let wanted = filter.get("topics").and_then(|topics| topics.get(slot));
                log["topics"].get(slot).map_or_else(
                    || matches!(wanted, None | Some(Value::Null)),
                    |actual| matches_filter(wanted, actual),
                )
            })
    });
    Value::Array(found.collect())
}

/// What an `eth_call` runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Runs {
    Aggregate,
    /// The client's own program, which runs each call apart from the others.
    Apart,
    /// The same program with the aggregate as its only call.
    Whole,
}

/// The contract and the data of each call in an `eth_call`. In the program the calls follow the code,
/// each with the address and the length of its data in front.
fn asked(transaction: &Value) -> (Vec<(Address, Vec<u8>)>, Runs) {
    let input = hex::decode(transaction["input"].as_str().unwrap_or_default()).unwrap();
    let in_aggregate = |data: &[u8]| -> Vec<(Address, Vec<u8>)> {
        let calls = aggregate3Call::abi_decode(data).unwrap().calls.into_iter();
        calls
            .map(|call| (call.target, call.callData.to_vec()))
            .collect()
    };
    if transaction["to"].is_string() {
        return (in_aggregate(&input), Runs::Aggregate);
    }
    let mut rest = &input[192..];
    let mut calls = Vec::new();
    while let Some((target, after)) = rest.split_first_chunk::<20>() {
        let (length, after) = after.split_first_chunk::<2>().unwrap();
        let (data, after) = after.split_at(usize::from(u16::from_be_bytes(*length)));
        calls.push((Address::from(target), data.to_vec()));
        rest = after;
    }
    match calls.as_slice() {
        [(MULTICALL3_ADDRESS, data)] if data.starts_with(&aggregate3Call::SELECTOR) => {
            (in_aggregate(data), Runs::Whole)
        }
        _ => (calls, Runs::Apart),
    }
}

fn read_of(calls: &[(Address, Vec<u8>)]) -> Option<Read> {
    calls.iter().find_map(|(_, data)| {
        let selector = data.get(..4)?;
        if selector == GET_ASSET_PRICE {
            Some(Read::Prices)
        } else if selector == erc4626_abi::assetCall::SELECTOR {
            Some(Read::VaultAsset)
        } else if selector == univ2_ext::token0Call::SELECTOR
            || selector == univ2_ext::token1Call::SELECTOR
        {
            Some(Read::PairTokens)
        } else if selector == GET_ETH_BALANCE || selector == erc20_abi::balanceOfCall::SELECTOR {
            Some(Read::Balances)
        } else {
            None
        }
    })
}

fn call_result(selector: &[u8], argument: &[u8]) -> Option<U256> {
    if selector == GET_ASSET_PRICE {
        let is_weth = argument.ends_with(WETH.as_slice());
        return Some(U256::from(
            if is_weth { 2_000_u64 } else { 1 } * 100_000_000,
        ));
    }
    if selector == erc4626_abi::assetCall::SELECTOR || selector == univ2_ext::token0Call::SELECTOR {
        return Some(USDC.into_word().into());
    }
    if selector == univ2_ext::token1Call::SELECTOR {
        return Some(WETH.into_word().into());
    }
    (selector == GET_ETH_BALANCE || selector == erc20_abi::balanceOfCall::SELECTOR)
        .then(|| U256::from(7_000_000_u64))
}

/// What the program returns for a call that ended with these flags.
fn outcome(flags: u8, data: &[u8]) -> Vec<u8> {
    let length = u32::try_from(data.len()).unwrap().to_be_bytes();
    [&[flags], &length[1..], data].concat()
}

/// Runs one request, or returns the reply that a fault puts in its place.
fn respond(request: &Value, fault: Option<&Fault>) -> Result<Value, Reply> {
    let params = &request["params"];
    match request["method"].as_str().unwrap_or_default() {
        "eth_getBlockByNumber" => Ok(block_json(quantity(params.get(0)))),
        "eth_getLogs" => Ok(get_logs(&params[0], fault)),
        // Only the client's own questions about the nodes ask for such accounts.
        "eth_getBalance"
            if params[0]
                .as_str()
                .is_some_and(|account| account.starts_with("0x000000000000000000000000")) =>
        {
            match fault {
                Some(fault) if fault.is_pruned() => Err(fault.reply),
                _ => Ok(json!("0x0")),
            }
        }
        "eth_getCode" if fault.is_none_or(|fault| fault.is_deployed) => Ok(json!("0x6001")),
        "eth_getCode" => Ok(json!("0x")),
        "eth_getBalance" => {
            let block = pinned_block(params.get(1));
            fault
                .and_then(|fault| fault.take(Some(Read::Balances), block))
                // These are damaged aggregates. The balance alone arrives.
                .filter(|reply| {
                    !matches!(
                        reply,
                        Reply::EmptyAggregate | Reply::EmptyCalls | Reply::Cut
                    )
                })
                .map_or_else(|| Ok(json!("0x6acfc0")), Err)
        }
        "eth_call" => {
            let block = pinned_block(params.get(1));
            let (calls, runs) = asked(&params[0]);
            let poison = fault.and_then(|fault| fault.poison);
            let is_poison = |(target, data): &(Address, Vec<u8>)| {
                poison == Some(*target) && (*target != NFT_MANAGER || data.starts_with(&POSITIONS))
            };
            let has_poison = calls.iter().any(is_poison);
            // A call that uses up its gas harms no others in the program, which tells about it.
            let is_meant = poison.is_none() || runs == Runs::Aggregate && has_poison;
            let fault = fault.filter(|_| is_meant);
            let junk = match fault.and_then(|fault| fault.take(read_of(&calls), block)) {
                Some(Reply::BadAggregate) => return Ok(json!("0x1234")),
                Some(Reply::EmptyAggregate) => return Ok(json!("0x")),
                Some(Reply::EmptyCalls) => Some(Vec::new()),
                Some(Reply::BadCalls) => Some(vec![1]),
                Some(reply) => return Err(reply),
                None => None,
            };
            let results = calls.iter().map(|(target, data)| {
                if junk.is_some() || *target == JUNK {
                    return Some(junk.clone().unwrap_or_else(|| vec![1]));
                }
                let (selector, argument) = data.split_at(4);
                let word = call_result(selector, argument)?;
                Some(word.to_be_bytes::<32>().to_vec())
            });
            let encoded = if runs == Runs::Apart {
                let replies = calls.iter().zip(results).flat_map(|(call, result)| {
                    if is_poison(call) {
                        return outcome(2, &[]);
                    }
                    outcome(u8::from(result.is_some()), &result.unwrap_or_default())
                });
                replies.collect()
            } else {
                let results = results.map(|result| Result3 {
                    success: result.is_some(),
                    returnData: result.unwrap_or_default().into(),
                });
                let results = aggregate3Call::abi_encode_returns(&results.collect::<Vec<_>>());
                match runs {
                    Runs::Whole if has_poison => outcome(2, &[]),
                    Runs::Whole => outcome(1, &results),
                    _ => results,
                }
            };
            Ok(json!(hex::encode_prefixed(encoded)))
        }
        other => Err(Reply::Rpc(
            -32601,
            Box::leak(format!("unexpected method {other}").into_boxed_str()),
        )),
    }
}

async fn serve(stream: TcpStream, fault: Option<Arc<Fault>>) -> std::io::Result<()> {
    let mut stream = BufReader::new(stream);
    loop {
        let mut length = 0_usize;
        loop {
            let mut line = String::new();
            if stream.read_line(&mut line).await? == 0 {
                return Ok(());
            }
            let line = line.trim().to_ascii_lowercase();
            if line.is_empty() {
                break;
            }
            if let Some(value) = line.strip_prefix("content-length:") {
                length = value.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0_u8; length];
        let _ = stream.read_exact(&mut body).await?;
        let request: Value = serde_json::from_slice(&body)?;
        // The client falls back to single requests, which keeps faults per read.
        let outcome = if request.is_array() {
            Err(Reply::Http(400, "batch requests are not supported"))
        } else {
            respond(&request, fault.as_deref())
        };
        let id = &request["id"];
        let (status, body) = match outcome {
            Ok(result) => (
                200,
                json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string(),
            ),
            Err(Reply::Rpc(code, message)) => {
                let error = json!({"code": code, "message": message});
                (
                    200,
                    json!({"jsonrpc": "2.0", "id": id, "error": error}).to_string(),
                )
            }
            Err(Reply::HttpRpc(status, code, message)) => {
                let error = json!({"code": code, "message": message});
                (
                    status,
                    json!({"jsonrpc": "2.0", "id": id, "error": error}).to_string(),
                )
            }
            Err(Reply::Http(status, body)) => (status, body.to_owned()),
            Err(
                Reply::BadAggregate
                | Reply::BadCalls
                | Reply::EmptyAggregate
                | Reply::EmptyCalls
                | Reply::Drop,
            ) => return Ok(()),
            Err(Reply::Cut) => {
                let start = r#"{"jsonrpc":"2.0","id":0,"result":"0x0000000000"#;
                let head = "HTTP/1.1 200 X\r\nContent-Type: application/json\r\n";
                let response = format!("{head}Content-Length: 9000\r\n\r\n{start}");
                return stream.write_all(response.as_bytes()).await;
            }
            Err(Reply::Hang) => {
                tokio::time::sleep(Duration::from_mins(1)).await;
                return Ok(());
            }
        };
        let response = format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await?;
    }
}

/// Starts a node with `fault` and returns a client that gives up soon only if that is the point.
async fn node(fault: Option<Arc<Fault>>) -> ErpcClient {
    let forever = fault
        .as_ref()
        .is_some_and(|f| f.times.load(Ordering::SeqCst) == usize::MAX);
    let window = Duration::from_millis(if forever { 300 } else { 10_000 });
    let hangs = fault
        .as_ref()
        .is_some_and(|f| matches!(f.reply, Reply::Hang));
    let timeout = Duration::from_secs(if hangs { 3 } else { 30 });
    node_with(fault, window, timeout).await
}

async fn node_with(fault: Option<Arc<Fault>>, window: Duration, timeout: Duration) -> ErpcClient {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = ErpcConfig::from_base_url(&format!("http://127.0.0.1:{port}"), &[CHAIN])
        .unwrap()
        .with_timeouts(timeout, timeout)
        .with_read_retry_window(window);
    let _server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let _connection = tokio::spawn(serve(stream, fault.clone()));
        }
    });
    ErpcClient::new(config).unwrap()
}

fn registry() -> Arc<ContractRegistry> {
    let contracts = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts");
    Arc::new(ContractRegistry::load_from_dir(contracts.as_ref()).unwrap())
}

fn request() -> WalletHistoryRequest {
    let base = AssetId::erc20(CHAIN, USDC);
    let mut request = WalletHistoryRequest::new(
        CHAIN,
        OWNER,
        timestamp(FIRST),
        timestamp(LAST),
        CheckpointCadence::ExplicitTimestamps(vec![
            timestamp(FIRST),
            timestamp(MIDDLE),
            timestamp(LAST),
        ]),
        990..=HEAD,
        base,
    );
    request.pricing = HistoricalPricingTable::strict_canonical_aave_oracle(base, 6);
    request.extra_tokens = vec![USDC, WETH];
    request
}

async fn history_in(
    client: &ErpcClient,
    registry: &ContractRegistry,
    store: &IndexerStore,
) -> Result<WalletHistoryReport, IndexerError> {
    reconstruct_wallet_history(client, registry, store, &request()).await
}

async fn history(
    registry: &ContractRegistry,
    fault: Option<Arc<Fault>>,
) -> Result<WalletHistoryReport, IndexerError> {
    let dir = tempfile::tempdir().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    history_in(&node(fault).await, registry, &store).await
}

/// Everything a user sees of a history: values, completeness and cashflows.
fn figures(report: &WalletHistoryReport) -> String {
    format!("{:#?}\n{:#?}", report.checkpoints, report.all_cashflows)
}

/// The reads and the block at which each is faulted. The price is that of the cashflow, not of a
/// checkpoint.
const READS: [(Read, u64); 4] = [
    (Read::Prices, PAID_AT),
    (Read::VaultAsset, LAST),
    (Read::PairTokens, LAST),
    (Read::Balances, FIRST),
];

#[tokio::test]
async fn the_healthy_history_has_one_priced_cashflow() {
    let report = history(&registry(), None).await.unwrap();
    let blocks: Vec<u64> = report
        .all_cashflows
        .iter()
        .map(|c| c.block_number)
        .collect();
    // The junk token arrives one block later. It is a cashflow without a price.
    assert_eq!(blocks, [PAID_AT, PAID_AT + 1]);
    assert_eq!(
        report.all_cashflows[0].amount_base,
        Known::Known(U256::from(10_000_000_000_u64))
    );
    assert_eq!(report.checkpoints.len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_without_an_answer_is_repeated_and_changes_nothing() {
    let registry = registry();
    let expected = Arc::new(figures(&history(&registry, None).await.unwrap()));
    let mut runs = JoinSet::new();
    for (name, reply) in NO_ANSWER {
        for (read, block) in READS {
            let (registry, expected) = (Arc::clone(&registry), Arc::clone(&expected));
            let _ = runs.spawn(async move {
                let fault = Fault::new(Some(read), Some(block), reply, 2);
                let report = history(&registry, Some(Arc::clone(&fault))).await;
                let same = report.map(|report| figures(&report) == *expected);
                assert!(matches!(same, Ok(true)), "{name} at {read:?}: {same:?}");
                assert!(fault.seen.load(Ordering::SeqCst) > 2, "{name} at {read:?}");
            });
        }
    }
    let _: Vec<()> = runs.join_all().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_that_stays_unanswered_fails_the_history() {
    let registry = registry();
    let mut runs = JoinSet::new();
    for (name, reply) in NO_ANSWER {
        for (read, block) in READS {
            let registry = Arc::clone(&registry);
            let _ = runs.spawn(async move {
                let fault = Fault::new(Some(read), Some(block), reply, usize::MAX);
                let result = history(&registry, Some(fault)).await;
                assert!(
                    matches!(
                        result,
                        Err(IndexerError::Rpc(RpcError::ReadUnanswered {
                            attempts: 2..,
                            ..
                        }))
                    ),
                    "{name} at {read:?}: {:?}",
                    result.map(|report| report.all_cashflows)
                );
            });
        }
    }
    let _: Vec<()> = runs.join_all().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_without_the_state_gives_an_unknown_price_after_one_request() {
    let registry = registry();
    for (name, reply) in ANSWERS {
        let fault = Fault::new(Some(Read::Prices), Some(PAID_AT), reply, usize::MAX);
        let report = history(&registry, Some(Arc::clone(&fault))).await.unwrap();
        assert_eq!(
            report.all_cashflows[0].amount_base,
            Known::Unknown(UnknownReason::MissingOraclePrice),
            "{name}"
        );
        assert_eq!(fault.seen.load(Ordering::SeqCst), 1, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_history_on_a_pruned_node_still_finishes() {
    let registry = registry();
    for (name, reply) in &ANSWERS {
        let fault = Fault::new(None, None, *reply, usize::MAX);
        let report = history(&registry, Some(fault)).await.unwrap();
        assert_eq!(report.checkpoints.len(), 3, "{name}");
        for checkpoint in &report.checkpoints {
            assert_eq!(
                checkpoint.native_balance,
                Known::Unavailable(UnavailableReason::ArchiveUnavailable),
                "{name}"
            );
        }
        // Cashflows in USDC need no price, because it is the base currency.
        assert_eq!(report.all_cashflows[0].block_number, PAID_AT, "{name}");
        assert_eq!(
            report.all_cashflows[0].amount_base,
            Known::Unknown(UnknownReason::MissingOraclePrice),
            "{name}"
        );

        // One aggregate for each checkpoint, and no request for the native balance alone.
        let fault = Fault::new(Some(Read::Balances), None, *reply, usize::MAX);
        let _ = history(&registry, Some(Arc::clone(&fault))).await.unwrap();
        assert_eq!(fault.seen.load(Ordering::SeqCst), 3, "{name}");
    }
}

#[tokio::test]
async fn a_run_after_a_failed_one_reports_the_healthy_figures() {
    let registry = registry();
    let expected = figures(&history(&registry, None).await.unwrap());
    let dir = tempfile::tempdir().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    let (_, low_participants) = NO_ANSWER[2];

    let fault = Fault::new(Some(Read::Balances), None, low_participants, usize::MAX);
    let failed = history_in(&node(Some(fault)).await, &registry, &store).await;
    assert!(failed.is_err());
    let report = history_in(&node(None).await, &registry, &store)
        .await
        .unwrap();
    assert_eq!(figures(&report), expected);
}

#[tokio::test]
async fn boundary_prices_fail_without_an_answer_and_are_empty_without_state() {
    let registry = registry();
    let base = AssetId::erc20(CHAIN, USDC);
    for (reply, answered) in [(ANSWERS[0].1, true), (NO_ANSWER[0].1, false)] {
        let fault = Fault::new(Some(Read::Prices), None, reply, usize::MAX);
        let client = node(Some(fault)).await;
        let header = client
            .fetch_snapshot_header(CHAIN, LAST.into())
            .await
            .unwrap();
        let report = fetch_canonical_block_pricing(&client, &registry, &[header], base, 6).await;
        assert_eq!(
            report.ok().map(|report| report.total_quotes_resolved),
            answered.then_some(0)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_simulation_waits_a_bounded_time_for_its_prices() {
    let registry = registry();
    let base = AssetId::erc20(CHAIN, USDC);
    let (_, low_participants) = NO_ANSWER[2];
    for (reply, unanswered) in [
        (None, false),
        // The node answers that it has no price.
        (Some(ANSWERS[0].1), false),
        (Some(low_participants), true),
        (Some(Reply::Hang), true),
    ] {
        let fault = reply.map(|reply| Fault::new(Some(Read::Prices), None, reply, usize::MAX));
        // Longer than the limit, as in production.
        let window = Duration::from_secs(20);
        let client = node_with(fault, window, Duration::from_secs(30)).await;
        let header = client
            .fetch_snapshot_header(CHAIN, LAST.into())
            .await
            .unwrap();
        let started = tokio::time::Instant::now();
        let prices = fetch_optional_block_pricing(&client, &registry, header, base, 6).await;
        let waited = started.elapsed();
        assert_eq!(prices.is_none(), unanswered, "{reply:?}");
        let quotes = prices.map_or(0, |report| report.total_quotes_resolved);
        assert_eq!(quotes == 0, reply.is_some(), "{reply:?}");
        assert_eq!(
            waited >= SIMULATION_PRICING_TIMEOUT,
            unanswered,
            "{reply:?}"
        );
        assert!(
            waited < SIMULATION_PRICING_TIMEOUT + Duration::from_secs(1),
            "{reply:?}: {waited:?}"
        );
    }
}

#[tokio::test]
async fn discovery_marks_or_fails_on_balances_that_nobody_answered() {
    let registry = registry();
    let (_, low_participants) = NO_ANSWER[2];
    for unanswered in [
        UnansweredBalances::MarkUnavailable,
        UnansweredBalances::Fail,
    ] {
        let fault = Fault::new(Some(Read::Balances), None, low_participants, usize::MAX);
        let mut request = WalletDiscoveryRequest::new(CHAIN, OWNER, FIRST, LAST);
        request.unanswered_balances = unanswered;
        let report =
            discover_wallet_positions(&node(Some(fault)).await, &registry, None, &request).await;
        match unanswered {
            // Never `ArchiveUnavailable`, although the gateway's message names an archive.
            UnansweredBalances::MarkUnavailable => assert_eq!(
                report.unwrap().native_balance,
                Known::Unavailable(UnavailableReason::RpcTimeout)
            ),
            UnansweredBalances::Fail => assert!(matches!(
                report,
                Err(IndexerError::Rpc(RpcError::ReadUnanswered { .. }))
            )),
        }
    }
}

/// Contracts from the wallet's own logs may return junk every time. That is their answer, or else
/// anybody could break the analysis of a wallet by sending it such a token.
#[tokio::test]
async fn junk_from_a_token_in_the_logs_does_not_fail_the_history() {
    let registry = registry();
    let started = Instant::now();
    let report = history(&registry, None).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(10), "no retry");
    let last = report.checkpoints.last().unwrap();
    let junk = last.balances.iter().find(|b| b.contract == JUNK).unwrap();
    assert_eq!(
        junk.quantity,
        Known::Unavailable(UnavailableReason::ViewCallReverted)
    );
    let vault = last.balances.iter().find(|b| b.contract == VAULT).unwrap();
    assert_eq!(vault.quantity, Known::Known(U256::from(7_000_000_u64)));

    // The same bytes for the vault's `asset()` are an answer too.
    let fault = Fault::new(
        Some(Read::VaultAsset),
        Some(LAST),
        Reply::BadCalls,
        usize::MAX,
    );
    let report = history(&registry, Some(Arc::clone(&fault))).await;
    assert!(report.is_ok(), "{:?}", report.err());
    assert_eq!(fault.seen.load(Ordering::SeqCst), 1);
}

/// The oracle, pools and tokens of our manifest return whole words, so one byte is no answer. None
/// is an answer only before the contract is deployed.
#[tokio::test(flavor = "multi_thread")]
async fn junk_from_a_contract_of_the_manifest_is_repeated_and_then_fails() {
    let registry = registry();
    let expected = Arc::new(figures(&history(&registry, None).await.unwrap()));
    let mut runs = JoinSet::new();
    for junk in [Reply::BadCalls, Reply::EmptyCalls, Reply::EmptyAggregate] {
        for (read, block) in [
            (Read::Prices, PAID_AT),
            (Read::PairTokens, LAST),
            (Read::Balances, FIRST),
        ] {
            let (registry, expected) = (Arc::clone(&registry), Arc::clone(&expected));
            let _ = runs.spawn(async move {
                let once = Fault::new(Some(read), Some(block), junk, 2);
                let report = history(&registry, Some(once)).await.unwrap();
                assert_eq!(figures(&report), *expected, "{read:?} {junk:?}");

                let always = Fault::new(Some(read), Some(block), junk, usize::MAX);
                let report = history(&registry, Some(always)).await;
                assert!(
                    matches!(
                        report,
                        Err(IndexerError::Rpc(RpcError::ReadUnanswered { .. }))
                    ),
                    "{read:?} {junk:?}: {:?}",
                    report.map(|report| report.all_cashflows)
                );
            });
        }
    }
    let _: Vec<()> = runs.join_all().await;
}

#[tokio::test]
async fn a_history_from_before_a_deployment_still_finishes() {
    let registry = registry();
    for empty in [Reply::EmptyAggregate, Reply::EmptyCalls] {
        for (read, block) in [(Read::Prices, PAID_AT), (Read::Balances, FIRST)] {
            let mut fault = Fault::new(Some(read), Some(block), empty, usize::MAX);
            Arc::get_mut(&mut fault).unwrap().is_deployed = false;
            let report = history(&registry, Some(Arc::clone(&fault))).await;
            assert!(report.is_ok(), "{read:?} {empty:?}: {:?}", report.err());
            if read == Read::Prices {
                assert_eq!(
                    report.unwrap().all_cashflows[0].amount_base,
                    Known::Unknown(UnknownReason::MissingOraclePrice),
                    "{empty:?}"
                );
            }
        }
    }
}

/// The gateway passes on what most nodes said, without a word about the one that has the state.
#[tokio::test(flavor = "multi_thread")]
async fn state_that_only_some_nodes_lack_is_read_again() {
    let registry = registry();
    let expected = figures(&history(&registry, None).await.unwrap());
    for (read, block) in READS {
        for (times, recovers) in [(2, true), (usize::MAX, false)] {
            let mut fault = Fault::new(Some(read), Some(block), ANSWERS[0].1, times);
            Arc::get_mut(&mut fault).unwrap().is_partial = true;
            let report = history(&registry, Some(fault)).await;
            match report {
                Ok(report) => assert_eq!(figures(&report), expected, "{read:?}"),
                Err(error) => assert!(
                    !recovers
                        && matches!(error, IndexerError::Rpc(RpcError::ReadUnanswered { .. })),
                    "{read:?}: {error}"
                ),
            }
        }
    }
}

/// A node behind a proxy may keep denying a block that is still canonical.
#[tokio::test]
async fn a_denied_block_with_an_unchanged_header_keeps_the_stored_checkpoints() {
    let registry = registry();
    let dir = tempfile::tempdir().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    let _report = history_in(&node(None).await, &registry, &store)
        .await
        .unwrap();

    let denied = Reply::Rpc(-32000, "hash 0xab is not currently canonical");
    let fault = Fault::new(Some(Read::Balances), None, denied, usize::MAX);
    let mut other = request();
    other.extra_tokens.push(Address::repeat_byte(0xe7));
    let client = node(Some(fault)).await;
    let failed = reconstruct_wallet_history(&client, &registry, &store, &other).await;
    assert!(
        matches!(
            failed,
            Err(IndexerError::Rpc(RpcError::ReadUnanswered { .. }))
        ),
        "{:?}",
        failed.err()
    );
    for block in [FIRST, MIDDLE, LAST] {
        let row = store.get_raw_historical_checkpoint(CHAIN, OWNER, block);
        assert!(row.unwrap().is_some(), "{block}");
    }
}

/// Balances that one node cannot serve are not a property of the wallet, so another node must be
/// asked again.
#[tokio::test]
async fn balances_of_a_pruned_node_are_not_cached() {
    let registry = registry();
    let expected = figures(&history(&registry, None).await.unwrap());
    let dir = tempfile::tempdir().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    let pruned = Fault::new(None, None, ANSWERS[0].1, usize::MAX);
    let report = history_in(&node(Some(pruned)).await, &registry, &store)
        .await
        .unwrap();
    assert_ne!(figures(&report), expected);
    let report = history_in(&node(None).await, &registry, &store)
        .await
        .unwrap();
    assert_eq!(figures(&report), expected);
}

/// A refused batch says nothing about its calls, so a run must not build anything from it. What it
/// stored would also change later runs on other nodes.
#[tokio::test]
async fn a_batch_that_was_refused_once_changes_nothing() {
    let registry = registry();
    let expected = history(&registry, None).await.unwrap();
    for refusal in REFUSALS {
        for (read, block) in READS {
            let dir = tempfile::tempdir().unwrap();
            let store = IndexerStore::open(dir.path()).unwrap();
            let fault = Fault::new(Some(read), Some(block), refusal, 1);
            let client = node(Some(Arc::clone(&fault))).await;
            let report = history_in(&client, &registry, &store).await.unwrap();
            assert_eq!(
                figures(&report),
                figures(&expected),
                "{refusal:?} at {read:?}"
            );
            assert!(fault.seen.load(Ordering::SeqCst) > 1);
            let later = history_in(&node(None).await, &registry, &store)
                .await
                .unwrap();
            assert_eq!(later.all_cashflows, expected.all_cashflows);
            for (later, expected) in later.checkpoints.iter().zip(&expected.checkpoints) {
                assert_eq!(later.balances, expected.balances, "{refusal:?} at {read:?}");
            }
        }
    }
}

#[tokio::test]
async fn a_node_that_refuses_every_batch_fails_the_history() {
    let registry = registry();
    for refusal in REFUSALS {
        let fault = Fault::new(None, None, refusal, usize::MAX);
        let failed = history(&registry, Some(fault)).await;
        assert!(
            matches!(
                failed,
                Err(IndexerError::Rpc(RpcError::ReadUnanswered { .. }))
            ),
            "{refusal:?}: {:?}",
            failed.map(|report| report.all_cashflows)
        );
    }
}

/// Runs a history in which a call to `poison` uses up all the gas, and returns the contracts that it
/// reports as unreadable.
async fn history_with_poison(
    registry: &ContractRegistry,
    store: &IndexerStore,
    poison: Address,
    refusal: Reply,
) -> (Result<WalletHistoryReport, IndexerError>, Vec<Address>) {
    let mut fault = Fault::new(None, None, refusal, usize::MAX);
    Arc::get_mut(&mut fault).unwrap().poison = Some(poison);
    let client = node_with(Some(fault), Duration::from_secs(5), Duration::from_secs(30)).await;
    remember_unreadable(async {
        let report = history_in(&client, registry, store).await;
        let unreadable = unreadable_contracts(CHAIN);
        (report, unreadable.into_iter().collect())
    })
    .await
}

/// Anybody can send a token to the wallet whose `balanceOf` uses up all the gas.
#[tokio::test]
async fn a_token_that_no_node_can_read_only_lacks_its_own_balance() {
    let registry = registry();
    let expected = history(&registry, None).await.unwrap();
    for refusal in REFUSALS {
        let dir = tempfile::tempdir().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        for _ in 0..2 {
            let (report, unreadable) = history_with_poison(&registry, &store, JUNK, refusal).await;
            let report = report.unwrap();
            assert_eq!(unreadable, [JUNK], "{refusal:?}");
            assert_eq!(report.all_cashflows, expected.all_cashflows, "{refusal:?}");
            for (got, expected) in report.checkpoints.iter().zip(&expected.checkpoints) {
                assert_eq!(got.native_balance, expected.native_balance);
                assert_eq!(got.balances.len(), expected.balances.len());
                let is_junk = got.balances.iter().any(|entry| entry.contract == JUNK);
                for (got, expected) in got.balances.iter().zip(&expected.balances) {
                    if got.contract == JUNK {
                        let missing = Known::Unavailable(UnavailableReason::RpcTimeout);
                        assert_eq!(got.quantity, missing, "{refusal:?}");
                    } else {
                        assert_eq!(got, expected, "{refusal:?}");
                    }
                }
                // The second run reads the token again.
                let is_stored = got.origin == CacheOrigin::RedbCache;
                assert!(!(is_junk && is_stored), "{refusal:?}");
            }
        }
    }
}

/// Without the tokens of a vault, its deposit counts as an external cashflow. So the analysis has to
/// name a vault that nobody can read.
#[tokio::test]
async fn a_lookup_without_an_answer_changes_no_cashflow_silently() {
    let registry = registry();
    let expected = history(&registry, None).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    let (report, unreadable) = history_with_poison(&registry, &store, VAULT, REFUSALS[0]).await;
    assert_ne!(report.unwrap().all_cashflows, expected.all_cashflows);
    assert_eq!(unreadable, [VAULT]);
}

/// Neither its lookups nor the balances at its checkpoints may lack a contract that the manifest
/// knows, or one of the tokens with an oracle price.
#[tokio::test(flavor = "multi_thread")]
async fn a_contract_of_the_manifest_is_never_unreadable() {
    let registry = registry();
    let fails = async |contract: Address| {
        let dir = tempfile::tempdir().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let run = history_with_poison(&registry, &store, contract, REFUSALS[0]);
        let (report, unreadable) = run.await;
        let error = report.map(|report| figures(&report)).unwrap_err();
        assert!(
            matches!(error, IndexerError::Rpc(RpcError::ReadUnanswered { .. })),
            "{error}"
        );
        assert!(error.to_string().contains(&contract.to_string()), "{error}");
        assert!(unreadable.is_empty(), "{unreadable:?}");
    };
    tokio::join!(fails(PAIR), fails(NFT_MANAGER), fails(USDC), fails(WETH));
}

/// The first checkpoints are complete when the last one fails.
#[tokio::test]
async fn a_late_failure_writes_no_checkpoint() {
    let registry = registry();
    let dir = tempfile::tempdir().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    let written = |block| {
        store
            .get_raw_historical_checkpoint(CHAIN, OWNER, block)
            .unwrap()
            .is_some()
    };
    let fault = Fault::new(Some(Read::Balances), Some(LAST), NO_ANSWER[0].1, usize::MAX);
    let failed = history_in(&node(Some(fault)).await, &registry, &store).await;
    assert!(failed.is_err());
    assert_eq!([FIRST, MIDDLE, LAST].map(written), [false; 3]);

    let _report = history_in(&node(None).await, &registry, &store)
        .await
        .unwrap();
    assert_eq!([FIRST, MIDDLE, LAST].map(written), [true; 3]);
}

/// The fingerprint that a row of `version` carries for the checkpoint at `FIRST`, before the wallet
/// has any logs.
fn row_fingerprint(version: &str, request: &WalletHistoryRequest) -> [u8; 32] {
    let mut protocols: Vec<u16> = request
        .protocols
        .iter()
        .map(|wanted| {
            let index = ALL_PROTOCOLS.iter().position(|known| known == wanted);
            u16::try_from(index.unwrap()).unwrap()
        })
        .collect();
    protocols.sort_unstable();
    let mut tokens = request.extra_tokens.clone();
    tokens.sort_unstable();

    let mut probes = blake3::Hasher::new();
    probes.update(format!("hpm.indexer.checkpoint.{version}").as_bytes());
    for protocol in protocols {
        probes.update(&protocol.to_le_bytes());
    }
    probes.update(&[0xff]);
    for token in tokens {
        probes.update(token.as_slice());
    }
    let mut row = blake3::Hasher::new();
    row.update(b"hpm.indexer.checkpoint.footprint.v2");
    row.update(probes.finalize().as_bytes());
    row.update(&FIRST.to_le_bytes());
    row.update(&[0xfe, 0xfd]);
    *row.finalize().as_bytes()
}

/// Releases before this one could store balances that no node had answered for, under version 2.
#[tokio::test]
async fn a_stored_row_of_version_2_is_read_again() {
    let registry = registry();
    let dir = tempfile::tempdir().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    let client = node(None).await;
    let fresh = history_in(&client, &registry, &store).await.unwrap();

    let mut row = store
        .get_raw_historical_checkpoint(CHAIN, OWNER, FIRST)
        .unwrap()
        .unwrap();
    let current = row_fingerprint("v3", &request());
    let at = row.windows(32).position(|bytes| bytes == current).unwrap();
    row[at..at + 32].copy_from_slice(&row_fingerprint("v2", &request()));
    store
        .put_raw_historical_checkpoint(CHAIN, OWNER, FIRST, &row)
        .unwrap();

    let again = history_in(&client, &registry, &store).await.unwrap();
    let origins: Vec<CacheOrigin> = again.checkpoints.iter().map(|c| c.origin).collect();
    assert_eq!(
        origins,
        [
            CacheOrigin::RpcArchive,
            CacheOrigin::RedbCache,
            CacheOrigin::RedbCache
        ]
    );
    assert_eq!(again.all_cashflows, fresh.all_cashflows);
}
