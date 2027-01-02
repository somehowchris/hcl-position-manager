//! What a log scan makes of refusals in wordings that nobody has seen yet.
//!
//! The scans here run without a network: the test answers what the scheduler asks for, and the
//! client handles the answers as it does those of a node.

use core::sync::atomic::Ordering;
use std::collections::{BTreeMap, VecDeque};

use alloy_rpc_types_eth::Log;
use hpm_domain::Chain;
use url::Url;

use super::{
    AdaptiveRangeCursor, BatchSupport, ErpcClient, LOG_SCAN_MAX_BATCH_SIZE,
    LOG_SCAN_WINDOW_CONCURRENCY, LogScanScheduler, LogUnitBatchKind, RpcError, chain_slot,
};
use crate::guard::{ErpcConfig, ErpcEndpointPolicy, PathValidationMode};

const CHAIN: Chain = Chain::EthereumMainnet;

const FIRST: u64 = 42_900_000;
const BLOCKS: u64 = 5_000;
/// The widest range that the node accepts.
const WIDEST: u64 = 100;

fn client() -> ErpcClient {
    let url = Url::parse("http://127.0.0.1:1/main/evm/1").unwrap();
    let config = ErpcConfig::from_endpoints(
        BTreeMap::from([(CHAIN, url)]),
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    );
    ErpcClient::new(config.unwrap()).unwrap()
}

/// One log in every seventh block.
fn logs_between(from: u64, to: u64) -> Vec<Log> {
    (from..=to)
        .filter(|block| block.is_multiple_of(7))
        .map(|block| Log {
            block_number: Some(block),
            ..Log::default()
        })
        .collect()
}

/// Scans all blocks at a node that answers with `refusal` if the range is wider than what `widest`
/// returns for the number of this request. Returns how many ranges were asked for.
fn scan(
    client: &ErpcClient,
    refusal: &str,
    widest: impl Fn(u64) -> u64,
) -> (Result<Vec<Log>, RpcError>, u64) {
    // An earlier scan may have found that the node takes no batches.
    let batches = client.batch_supported.get(chain_slot(CHAIN)).unwrap();
    batches.store(true, Ordering::Release);
    let cursor = AdaptiveRangeCursor::new(FIRST, FIRST + BLOCKS - 1, 1_000).unwrap();
    let mut scheduler = LogScanScheduler::from_cursor(
        cursor,
        None,
        LOG_SCAN_WINDOW_CONCURRENCY,
        LOG_SCAN_MAX_BATCH_SIZE,
    )
    .unwrap();
    let mut pages = Vec::new();
    let mut in_flight = VecDeque::new();
    let mut asked = 0;
    while !scheduler.is_done() {
        let batches = if client.is_json_rpc_batch_supported(CHAIN) {
            BatchSupport::Enabled
        } else {
            BatchSupport::Disabled
        };
        while let Some(unit) = scheduler.next_work_unit(batches) {
            in_flight.push_back(unit.windows);
        }
        let windows = in_flight.pop_front().unwrap();
        let kind = if windows.len() > 1 {
            LogUnitBatchKind::Batch
        } else {
            LogUnitBatchKind::Single
        };
        let replies = windows
            .into_iter()
            .map(|window| {
                asked += 1;
                let reply = if window.span() <= widest(asked) {
                    Ok(logs_between(window.from, window.to))
                } else {
                    Err(RpcError::RpcCallFailed {
                        chain: CHAIN,
                        method: "eth_getLogs",
                        detail: refusal.to_owned(),
                    })
                };
                (window, reply)
            })
            .collect();
        if let Err(error) =
            client.apply_log_item_results(CHAIN, &mut scheduler, &mut pages, kind, replies)
        {
            return (Err(error), asked);
        }
        assert!(asked < 2 * BLOCKS, "endless scan: {refusal}");
    }
    pages.sort_unstable_by_key(|(from, _)| *from);
    let logs = pages.into_iter().flat_map(|(_, page)| page).collect();
    (Ok(logs), asked)
}

/// Made-up and changed wordings. `{}` stands for a number that may be a limit or something else.
const WORDINGS: [&str; 44] = [
    // Known from nodes and the gateway.
    "range 19999 exceeds limit of {}",
    "ranges over {} blocks are not supported on free plan",
    "Block range too large: maximum allowed is {} blocks on your current plan",
    "eth_getLogs is limited to a {} range",
    "getLogs request exceeded max allowed range, data: {\"details\":{\"maxAllowedRange\":{},\"requestRange\":42900}}",
    // The same with other words, units and punctuation.
    "range 19999 exceeds limit of {} blocks",
    "range 19999 exceeds limit of {} results",
    "range 19999 exceeds limit of {}/sec",
    "range 19999 exceeds limit of {}, please retry",
    "range 19999 exceeds the limit of {}",
    "ranges over {} are not supported",
    "ranges over {} block are not supported",
    "ranges over {} requests are not supported",
    "range too large: maximum allowed is {} requests per second",
    "range too large: maximum allowed is {}",
    "range too wide: maximum allowed is {} blocks",
    "eth_getLogs is limited to a {} block range",
    "eth_getLogs is limited to a {} ranges per minute",
    "eth_getLogs is limited to {} blocks",
    "You can make eth_getLogs requests with up to a {} block range",
    "please limit the query to at most {} blocks",
    "requested too many blocks from 42900000 to 42919999, maximum is set to {}",
    "exceed maximum block range: {}",
    "block span must not exceed {}",
    "query spans {} blocks",
    "La plage dépasse la limite de {} blocs",
    "区块范围超过限制 {}",
    // Limits of something else, and numbers that are no limit at all.
    "{} requests per second",
    "limited to {} requests per second",
    "rate limit of {} requests per minute exceeded",
    "Too Many Requests, retry in {} ms",
    "query returned more than {} results",
    "log response size exceeded {} bytes",
    "daily quota of {} compute units used up",
    "header not found: {}",
    "missing trie node {}",
    "unknown block {}",
    "request id {} failed",
    "internal error, trace {}",
    "invalid params: {}",
    "method not found",
    "upstream timed out after {} ms",
    "Unauthorized: key {} has expired",
    "",
];

const NUMBERS: [&str; 20] = [
    "0",
    "1",
    "2",
    "9",
    "10",
    "50",
    "100",
    "101",
    "429",
    "413",
    "10,000",
    "10.000",
    "10 000",
    "10_000",
    "1.5 million",
    "5k",
    "0x2710",
    "42900000",
    "99999999999999999999999",
    "0x4290000000000000000000000000000000000000000000000000000000000413",
];

const CODES: [&str; 5] = [
    "",
    "server returned an error response: error code -32005: ",
    "server returned an error response: error code -32012: ",
    "server returned an error response: error code -32600: ",
    "HTTP error 400 with body: ",
];

fn refusals() -> impl Iterator<Item = String> {
    CODES.iter().flat_map(|code| {
        WORDINGS.iter().flat_map(move |wording| {
            NUMBERS.iter().flat_map(move |number| {
                let text = format!("{code}{}", wording.replace("{}", number));
                [text.to_ascii_uppercase(), text]
            })
        })
    })
}

#[test]
fn a_scan_is_complete_or_fails_whatever_a_refusal_says() {
    let client = client();
    let all = logs_between(FIRST, FIRST + BLOCKS - 1);
    let (mut complete, mut failed) = (0, 0);
    for refusal in refusals() {
        let (result, asked) = scan(&client, &refusal, |_| WIDEST);
        match result {
            Ok(logs) => {
                assert!(logs == all, "wrong logs: {refusal}");
                complete += 1;
            }
            Err(_) => failed += 1,
        }
        // At worst the refusal names 10 blocks, the narrowest width that a scan believes.
        assert!(asked <= BLOCKS / 10 + 50, "{asked} requests: {refusal}");
    }
    assert!(
        complete > 0 && failed > 0,
        "{complete} complete, {failed} failed"
    );
}

#[test]
fn a_node_that_refuses_every_range_ends_the_scan_soon() {
    let client = client();
    for refusal in refusals() {
        let (result, asked) = scan(&client, &refusal, |_| 0);
        assert!(result.is_err(), "{refusal}");
        assert!(asked <= 60, "{asked} requests: {refusal}");
    }
}

#[test]
fn a_node_that_starts_to_refuse_every_range_ends_the_scan_soon() {
    let client = client();
    // These scans ask for more, so a sample of the texts has to do.
    for refusal in refusals().step_by(23) {
        let (result, asked) = scan(&client, &refusal, |nth| if nth <= 12 { 500 } else { 0 });
        assert!(result.is_err(), "{refusal}");
        assert!(asked <= BLOCKS / 2, "{asked} requests: {refusal}");
    }
}
