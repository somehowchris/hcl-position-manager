//! After a reorg the gateway can answer `eth_getLogs` from its cache with the logs of replaced
//! blocks for some seconds. A wallet history must not mix those with headers of the new chain.
#![expect(
    clippy::unwrap_used,
    clippy::unwrap_in_result,
    clippy::indexing_slicing,
    reason = "a malformed request or fixture in the loopback gateway should abort the test"
)]

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;

use alloy_primitives::{Address, B256, U256, address, keccak256};
use alloy_sol_types::SolEvent as _;
use hpm_domain::{AssetId, Chain};
use hpm_indexer::{
    CheckpointCadence, IndexerError, IndexerStore, WalletHistoryRequest, reconstruct_wallet_history,
};
use hpm_protocols::abi::erc20;
use hpm_registry::ContractRegistry;
use hpm_rpc::{ErpcClient, ErpcConfig, RpcError};
use serde_json::{Value, json};

const CHAIN: Chain = Chain::Base;
const OWNER: Address = address!("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a");
const PAYER: Address = address!("0000000000000000000000000000000000abc001");
const USDC: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");

/// Base has a block every 2 s.
const DAY: u64 = 86_400 / 2;
const LAST: u64 = 1_000_000;
const FIRST: u64 = LAST - 7 * DAY;

/// A payment to the wallet in this block, on the branch that the chain is on now or on a replaced
/// one.
#[derive(Clone, Copy, Debug)]
enum Paid {
    Now(u64),
    Replaced(u64),
    WithoutBlockHash(u64),
    /// The node still reports the log as pending: it has no block at all.
    Pending(u64),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cache {
    Allowed,
    Skipped,
}

struct Gateway {
    finalized: AtomicU64,
    /// Answers to `eth_getLogs` that the cache still has for unfinalized ranges.
    cached: Option<Vec<Paid>>,
    /// What the node behind the gateway answers, for one log scan after the other. The last entry
    /// stays.
    node: Vec<Vec<Paid>>,
    requests: AtomicUsize,
    /// `eth_getLogs` calls: all of them, and those that skip the cache.
    log_reads: AtomicUsize,
    uncached_log_reads: AtomicUsize,
    /// Last block of the highest range that was read through the cache.
    cached_up_to: AtomicU64,
    /// Reads of the finalized block, one of which starts every scan.
    scans: AtomicUsize,
}

const fn timestamp(block: u64) -> u64 {
    1_700_000_000 + block * 2
}

fn block_hash(block: u64) -> B256 {
    keccak256(block.to_be_bytes())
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
        "stateRoot": B256::ZERO,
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

impl Paid {
    const fn block(self) -> u64 {
        match self {
            Self::Now(block)
            | Self::Replaced(block)
            | Self::WithoutBlockHash(block)
            | Self::Pending(block) => block,
        }
    }

    fn log(self) -> Value {
        let block = self.block();
        let hash = match self {
            Self::Now(_) => Some(block_hash(block)),
            Self::Replaced(_) => Some(B256::repeat_byte(0xee)),
            Self::WithoutBlockHash(_) | Self::Pending(_) => None,
        };
        let mined = !matches!(self, Self::Pending(_));
        json!({
            "address": USDC,
            "topics": [erc20::Transfer::SIGNATURE_HASH, PAYER.into_word(), OWNER.into_word()],
            "data": B256::from(U256::from(5_000_000)),
            "blockNumber": mined.then(|| format!("{block:#x}")),
            "blockHash": hash,
            "transactionHash": keccak256((block + 1).to_be_bytes()),
            "transactionIndex": mined.then_some("0x0"),
            "logIndex": mined.then_some("0x0"),
            "removed": false,
        })
    }
}

fn number(raw: &Value) -> u64 {
    u64::from_str_radix(raw.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

impl Gateway {
    fn new(cached: Option<Vec<Paid>>, node: Vec<Vec<Paid>>) -> Arc<Self> {
        Arc::new(Self {
            finalized: AtomicU64::new(LAST - 600),
            cached,
            node,
            requests: AtomicUsize::new(0),
            log_reads: AtomicUsize::new(0),
            uncached_log_reads: AtomicUsize::new(0),
            cached_up_to: AtomicU64::new(0),
            scans: AtomicUsize::new(0),
        })
    }

    fn logs(&self, filter: &Value, cache: Cache) -> Value {
        let _ = self.log_reads.fetch_add(1, Ordering::SeqCst);
        let (from, to) = (number(&filter["fromBlock"]), number(&filter["toBlock"]));
        if cache == Cache::Skipped {
            let _ = self.uncached_log_reads.fetch_add(1, Ordering::SeqCst);
        } else {
            let _ = self.cached_up_to.fetch_max(to, Ordering::SeqCst);
        }
        // Only the filter for transfers to the wallet names it in the third topic.
        if filter["topics"][2].is_null() {
            return json!([]);
        }
        let scan = self.scans.load(Ordering::SeqCst).saturating_sub(1);
        let node = &self.node[scan.min(self.node.len() - 1)];
        let cached = self
            .cached
            .as_ref()
            .filter(|_| cache == Cache::Allowed && to > self.finalized.load(Ordering::SeqCst));
        let paid = cached.unwrap_or(node);
        let in_range = paid
            .iter()
            .filter(|paid| (from..=to).contains(&paid.block()));
        in_range.map(|paid| paid.log()).collect()
    }

    fn answer(&self, call: &Value, cache: Cache) -> Value {
        let params = &call["params"];
        let result = match call["method"].as_str().unwrap() {
            "eth_getBlockByNumber" if params[0] == "finalized" => {
                let _ = self.scans.fetch_add(1, Ordering::SeqCst);
                block_json(self.finalized.load(Ordering::SeqCst))
            }
            "eth_getBlockByNumber" => block_json(number(&params[0])),
            "eth_getLogs" => self.logs(&params[0], cache),
            "eth_getBalance" => json!("0x0"),
            _ => {
                let error = json!({"code": 3, "message": "execution reverted"});
                return json!({"jsonrpc": "2.0", "id": call["id"], "error": error});
            }
        };
        json!({"jsonrpc": "2.0", "id": call["id"], "result": result})
    }

    fn serve(&self, stream: TcpStream) -> std::io::Result<()> {
        let mut stream = BufReader::new(stream);
        loop {
            let (mut length, mut cache) = (0, Cache::Allowed);
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line)? == 0 {
                    return Ok(());
                }
                let line = line.trim().to_ascii_lowercase();
                if line.is_empty() {
                    break;
                }
                if let Some(value) = line.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line == "x-erpc-skip-cache-read: true" {
                    cache = Cache::Skipped;
                }
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body)?;
            let _ = self.requests.fetch_add(1, Ordering::SeqCst);
            let request: Value = serde_json::from_slice(&body).unwrap();
            let answer = request.as_array().map_or_else(
                || self.answer(&request, cache),
                |calls| {
                    let answers = calls.iter().map(|call| self.answer(call, cache));
                    answers.collect()
                },
            );
            let body = answer.to_string();
            write!(
                stream.get_mut(),
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )?;
        }
    }

    /// Blocks of the payments in a history of the seven days that end at `LAST`.
    async fn history(self: &Arc<Self>) -> Result<Vec<u64>, IndexerError> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let gateway = Arc::clone(self);
        let _server = thread::spawn(move || {
            for stream in listener.incoming() {
                let gateway = Arc::clone(&gateway);
                let _connection = thread::spawn(move || gateway.serve(stream.unwrap()));
            }
        });
        let client = ErpcClient::new(ErpcConfig::from_base_url(&url, &[CHAIN]).unwrap()).unwrap();
        let contracts = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts");
        let registry = ContractRegistry::load_from_dir(contracts.as_ref()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let request = WalletHistoryRequest::new(
            CHAIN,
            OWNER,
            timestamp(FIRST),
            timestamp(LAST),
            CheckpointCadence::Daily,
            FIRST..=LAST,
            AssetId::erc20(CHAIN, USDC),
        );
        let report = reconstruct_wallet_history(&client, &registry, &store, &request).await?;
        Ok(report
            .all_cashflows
            .iter()
            .map(|c| c.block_number)
            .collect())
    }
}

#[tokio::test]
async fn cached_logs_of_replaced_blocks_do_not_reach_a_history() {
    let kept = Paid::Now(LAST - 1_000);
    // The payment is gone on the new chain, or it is only there.
    for (cached, now) in [
        (vec![kept, Paid::Replaced(LAST - 100)], vec![kept]),
        (vec![kept], vec![kept, Paid::Now(LAST - 100)]),
    ] {
        let expected: Vec<u64> = now.iter().map(|paid| paid.block()).collect();
        let gateway = Gateway::new(Some(cached), vec![now]);
        assert_eq!(gateway.history().await.unwrap(), expected);
    }
}

#[tokio::test]
async fn logs_of_replaced_blocks_from_the_node_itself_are_a_reorg() {
    // The last block, its parent, a checkpoint, and a block that is only read for its timestamp.
    for block in [LAST, LAST - 1, LAST - DAY, LAST - 100] {
        let gateway = Gateway::new(None, vec![vec![Paid::Replaced(block)]]);
        let failed = gateway.history().await;
        assert!(
            matches!(
                failed,
                Err(IndexerError::Rpc(RpcError::ReorgDetected { .. }))
            ),
            "block {block}: {failed:?}"
        );
        // Such an answer to the first scan only costs a second one.
        let node = vec![vec![Paid::Replaced(block)], vec![Paid::Now(block)]];
        assert_eq!(Gateway::new(None, node).history().await.unwrap(), [block]);
    }
}

#[tokio::test]
async fn a_log_without_a_block_fails_the_history() {
    for paid in [
        Paid::WithoutBlockHash(LAST - 100),
        Paid::Pending(LAST - 100),
    ] {
        let failed = Gateway::new(None, vec![vec![paid]]).history().await;
        assert!(
            matches!(
                failed,
                Err(IndexerError::Rpc(RpcError::BlockContextMismatch { .. }))
            ),
            "{paid:?}: {failed:?}"
        );
    }
}

#[tokio::test]
async fn only_unfinalized_ranges_skip_the_cache() {
    let paid = vec![Paid::Now(LAST - DAY - 1), Paid::Now(LAST - 100)];
    let mut counts = Vec::new();
    for finalized in [LAST - 600, LAST] {
        let gateway = Gateway::new(None, vec![paid.clone()]);
        gateway.finalized.store(finalized, Ordering::SeqCst);
        assert_eq!(gateway.history().await.unwrap().len(), 2);
        let count = |of: &AtomicUsize| of.load(Ordering::SeqCst);
        let (reads, uncached) = (
            count(&gateway.log_reads),
            count(&gateway.uncached_log_reads),
        );
        assert!(gateway.cached_up_to.load(Ordering::SeqCst) <= finalized);
        assert_eq!(uncached > 0, finalized < LAST);
        counts.push((reads, count(&gateway.requests)));
    }
    assert_eq!(
        counts[0], counts[1],
        "skipping the cache takes no extra request"
    );
}
