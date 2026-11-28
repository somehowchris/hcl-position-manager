//! Strictly RPC-only [`ErpcClient`] wrapping `alloy-rpc-client`.
//!
//! Provides EIP-1898 block-hash pinning, `scc` async-safe coalescing & code caching, `Multicall3`
//! batching, adaptive `eth_getLogs`, and archive-tier historical reads.

use core::fmt;
use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_eips::{BlockId, BlockNumberOrTag};
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256};
use alloy_rpc_client::RpcClient;
use alloy_rpc_types_eth::{
    Block, Filter, FilterBlockOption, Log, TransactionInput, TransactionRequest,
};
use bytes::Bytes;
use hpm_domain::Chain;
use tokio::sync::OnceCell;

use crate::guard::ErpcConfig;
use crate::logs::{AdaptiveRangeCursor, LogScanRequest, is_log_limit_error};
use crate::multicall::{
    MULTICALL3_ADDRESS, MulticallRequest, MulticallResult, decode_aggregate3_output,
    encode_aggregate3_call, partition_multicall_batches,
};
use crate::types::{RpcError, SnapshotHeader};

/// Cache key for block-hash-pinned `eth_getCode` responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct CodeCacheKey {
    chain: Chain,
    block_hash: B256,
    address: Address,
}

/// Request coalescing key for concurrent identical block-pinned `eth_call` queries.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CoalesceReadKey {
    chain: Chain,
    block_hash: B256,
    target: Address,
    calldata: Bytes,
}

/// Maximum cached bytecode entries retained per [`ErpcClient`] to bound memory in long-running
/// daemon processes.
const MAX_CODE_CACHE_ENTRIES: usize = 4_096;

/// Drop guard removing an in-flight `read_coalescer` singleflight entry when the leader finishes
/// or is cancelled, keeping coalescer memory strictly `O(in_flight)`.
struct CoalesceCleanupGuard<'a> {
    map: &'a scc::HashMap<CoalesceReadKey, Arc<OnceCell<Bytes>>>,
    key: Option<CoalesceReadKey>,
}

impl Drop for CoalesceCleanupGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let _ = self.map.remove_sync(&key);
        }
    }
}

/// Strictly RPC-only Alloy JSON-RPC client pinned to local `erpc` gateways (`SPEC-08 §3`).
///
/// Uses lock-free / async-safe `scc::HashMap` (zero `dashmap`, zero `std::sync::Mutex`, zero
/// `dyn` trait objects) and redacts all endpoint credentials in `Debug` output.
pub struct ErpcClient {
    config: ErpcConfig,
    clients: BTreeMap<Chain, RpcClient>,
    code_cache: scc::HashMap<CodeCacheKey, Bytes>,
    read_coalescer: scc::HashMap<CoalesceReadKey, Arc<OnceCell<Bytes>>>,
}

impl fmt::Debug for ErpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErpcClient")
            .field("config", &self.config)
            .field("cached_code_entries", &self.code_cache.len())
            .finish_non_exhaustive()
    }
}

impl ErpcClient {
    /// Constructs a validated [`ErpcClient`] targeting ONLY endpoints validated by `config`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::DisallowedEndpoint`] if `config` contains no valid endpoints.
    pub fn new(config: ErpcConfig) -> Result<Self, RpcError> {
        if config.endpoints().is_empty() {
            return Err(RpcError::DisallowedEndpoint {
                endpoint: "<empty>".to_owned(),
                reason: "at least one chain endpoint must be configured".to_owned(),
            });
        }
        let mut clients = BTreeMap::new();
        for (&chain, url) in config.endpoints() {
            let client = RpcClient::new_http(url.clone());
            clients.insert(chain, client);
        }
        Ok(Self {
            config,
            clients,
            code_cache: scc::HashMap::new(),
            read_coalescer: scc::HashMap::new(),
        })
    }

    /// Borrows the validated [`ErpcConfig`].
    #[must_use]
    pub const fn config(&self) -> &ErpcConfig {
        &self.config
    }

    fn client_for(&self, chain: Chain) -> Result<&RpcClient, RpcError> {
        self.clients
            .get(&chain)
            .ok_or(RpcError::UnconfiguredChain(chain))
    }

    /// Fetches and pins a [`SnapshotHeader`] via `eth_getBlockByNumber(block, false)`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`], [`RpcError::RpcCallFailed`], or
    /// [`RpcError::BlockNotFound`].
    pub async fn fetch_snapshot_header(
        &self,
        chain: Chain,
        block: BlockNumberOrTag,
    ) -> Result<SnapshotHeader, RpcError> {
        let client = self.client_for(chain)?;
        let maybe_block: Option<Block> = client
            .request("eth_getBlockByNumber", (block, false))
            .await
            .map_err(|e| RpcError::RpcCallFailed {
                chain,
                method: "eth_getBlockByNumber",
                detail: e.to_string(),
            })?;
        let blk = maybe_block.ok_or_else(|| RpcError::BlockNotFound {
            chain,
            selector: format!("{block:?}"),
        })?;
        Ok(SnapshotHeader {
            chain,
            block_number: blk.header.number,
            block_hash: blk.header.hash,
            parent_hash: blk.header.parent_hash,
            state_root: blk.header.state_root,
            timestamp: blk.header.timestamp,
            base_fee_per_gas: u128::from(blk.header.base_fee_per_gas.unwrap_or(0)),
            excess_blob_gas: blk.header.excess_blob_gas,
        })
    }

    /// Fetches runtime bytecode at `address` strictly pinned to `header`'s EIP-1898 `block_hash`
    /// (`requireCanonical: true`), caching per `(chain, block_hash, address)`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] if `eth_getCode` fails or the block is non-canonical.
    pub async fn get_code_pinned(
        &self,
        header: &SnapshotHeader,
        address: Address,
    ) -> Result<Bytes, RpcError> {
        let key = CodeCacheKey {
            chain: header.chain,
            block_hash: header.block_hash,
            address,
        };
        if let Some(entry) = self.code_cache.read_async(&key, |_, v| v.clone()).await {
            return Ok(entry);
        }

        let client = self.client_for(header.chain)?;
        let raw: AlloyBytes = client
            .request("eth_getCode", (address, header.eip1898_block_id()))
            .await
            .map_err(|e| RpcError::RpcCallFailed {
                chain: header.chain,
                method: "eth_getCode",
                detail: e.to_string(),
            })?;
        let bytes = Bytes::from(raw.to_vec());
        if self.code_cache.len() >= MAX_CODE_CACHE_ENTRIES {
            self.code_cache.clear_async().await;
        }
        let _ = self.code_cache.upsert_async(key, bytes.clone()).await;
        Ok(bytes)
    }

    /// Reads storage slot `slot` of `address` strictly pinned to `header`'s EIP-1898 `block_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] on transport or canonicality failure.
    pub async fn get_storage_at_pinned(
        &self,
        header: &SnapshotHeader,
        address: Address,
        slot: U256,
    ) -> Result<B256, RpcError> {
        let client = self.client_for(header.chain)?;
        client
            .request(
                "eth_getStorageAt",
                (address, slot, header.eip1898_block_id()),
            )
            .await
            .map_err(|e| RpcError::RpcCallFailed {
                chain: header.chain,
                method: "eth_getStorageAt",
                detail: e.to_string(),
            })
    }

    /// Reads native balance of `address` strictly pinned to `header`'s EIP-1898 `block_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] on transport or canonicality failure.
    pub async fn get_balance_pinned(
        &self,
        header: &SnapshotHeader,
        address: Address,
    ) -> Result<U256, RpcError> {
        let client = self.client_for(header.chain)?;
        client
            .request("eth_getBalance", (address, header.eip1898_block_id()))
            .await
            .map_err(|e| RpcError::RpcCallFailed {
                chain: header.chain,
                method: "eth_getBalance",
                detail: e.to_string(),
            })
    }

    /// Executes an EIP-1898 block-hash-pinned `eth_call` with async-safe `scc::HashMap` in-flight
    /// coalescing so concurrent identical view calls issue at most ONE RPC request.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] on upstream or execution revert error.
    pub async fn eth_call_pinned(
        &self,
        header: &SnapshotHeader,
        target: Address,
        calldata: Bytes,
    ) -> Result<Bytes, RpcError> {
        let key = CoalesceReadKey {
            chain: header.chain,
            block_hash: header.block_hash,
            target,
            calldata: calldata.clone(),
        };

        let (cell, _cleanup_guard) = if let Some(existing) = self
            .read_coalescer
            .read_async(&key, |_, v| Arc::clone(v))
            .await
        {
            (existing, None)
        } else {
            let fresh = Arc::new(OnceCell::new());
            if self
                .read_coalescer
                .insert_async(key.clone(), Arc::clone(&fresh))
                .await
                .is_ok()
            {
                (
                    fresh,
                    Some(CoalesceCleanupGuard {
                        map: &self.read_coalescer,
                        key: Some(key.clone()),
                    }),
                )
            } else {
                let cell = self
                    .read_coalescer
                    .read_async(&key, |_, v| Arc::clone(v))
                    .await
                    .unwrap_or(fresh);
                (cell, None)
            }
        };

        let result = cell
            .get_or_try_init(|| async {
                self.raw_eth_call(header.chain, target, calldata, header.eip1898_block_id())
                    .await
            })
            .await;

        match result {
            Ok(bytes) => Ok(bytes.clone()),
            Err(err) => {
                let _ = self.read_coalescer.remove_async(&key).await;
                Err(err)
            }
        }
    }

    /// Executes an archive-tier `eth_call` pinned explicitly to historical `block_number`
    /// (`SPEC-08 §4.3`, routed by `erpc` to verified Tier-A archive upstreams).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] if the historical call fails.
    pub async fn eth_call_archive(
        &self,
        chain: Chain,
        block_number: u64,
        target: Address,
        calldata: Bytes,
    ) -> Result<Bytes, RpcError> {
        self.raw_eth_call(
            chain,
            target,
            calldata,
            BlockId::Number(BlockNumberOrTag::Number(block_number)),
        )
        .await
    }

    /// Executes batched `Multicall3.aggregate3` calls pinned to `header`'s EIP-1898 `block_hash`,
    /// chunking to `<= 250` calls / `<= 128 KiB` and recursively halving batches on gas reverts.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] or [`RpcError::MulticallDecode`].
    pub async fn multicall3_pinned(
        &self,
        header: &SnapshotHeader,
        calls: &[MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        self.multicall3_at_block_id(header.chain, header.eip1898_block_id(), calls)
            .await
    }

    /// Executes batched `Multicall3.aggregate3` calls at an archive historical `block_number`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] or [`RpcError::MulticallDecode`].
    pub async fn multicall3_archive(
        &self,
        chain: Chain,
        block_number: u64,
        calls: &[MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        self.multicall3_at_block_id(
            chain,
            BlockId::Number(BlockNumberOrTag::Number(block_number)),
            calls,
        )
        .await
    }

    async fn multicall3_at_block_id(
        &self,
        chain: Chain,
        block_id: BlockId,
        calls: &[MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        if calls.is_empty() {
            return Ok(Vec::new());
        }
        let mut all_results = Vec::with_capacity(calls.len());
        for batch in partition_multicall_batches(calls) {
            let mut batch_res = self.execute_multicall_slice(chain, block_id, batch).await?;
            all_results.append(&mut batch_res);
        }
        Ok(all_results)
    }

    /// Iterative stack-based halving executor (zero async recursion / zero `Box::pin`).
    async fn execute_multicall_slice(
        &self,
        chain: Chain,
        block_id: BlockId,
        initial: &[MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        let mut stack: Vec<&[MulticallRequest]> = vec![initial];
        let mut results = Vec::with_capacity(initial.len());

        while let Some(slice) = stack.pop() {
            if slice.is_empty() {
                continue;
            }
            let calldata = encode_aggregate3_call(slice);
            match self
                .raw_eth_call(chain, MULTICALL3_ADDRESS, calldata, block_id)
                .await
            {
                Ok(raw) => {
                    let mut decoded = decode_aggregate3_output(&raw, slice.len())?;
                    results.append(&mut decoded);
                }
                Err(err) if slice.len() > 1 => {
                    let mid = slice.len() / 2;
                    let (left, right) = slice.split_at(mid);
                    // Push right first so LIFO stack evaluates left before right (preserves order!).
                    stack.push(right);
                    stack.push(left);
                    tracing::debug!(
                        %chain,
                        split_from = slice.len(),
                        left_len = left.len(),
                        right_len = right.len(),
                        reason = %err,
                        "splitting Multicall3 batch after RPC failure"
                    );
                }
                Err(err) => return Err(err),
            }
        }

        Ok(results)
    }

    /// Scans `eth_getLogs` across `[req.from_block, req.to_block]` using adaptive chunk halving
    /// whenever upstream nodes report `-32005` / response-size / range-exceeded errors.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidRange`], [`RpcError::ChunkLimitExhausted`], or
    /// [`RpcError::RpcCallFailed`].
    pub async fn get_logs_adaptive(&self, req: &LogScanRequest) -> Result<Vec<Log>, RpcError> {
        let client = self.client_for(req.chain)?;
        let mut cursor =
            AdaptiveRangeCursor::new(req.from_block, req.to_block, req.initial_chunk_size)?;
        let mut logs = Vec::new();

        while let Some((chunk_from, chunk_to)) = cursor.next_window() {
            let mut filter = Filter::new().select(FilterBlockOption::Range {
                from_block: Some(BlockNumberOrTag::Number(chunk_from)),
                to_block: Some(BlockNumberOrTag::Number(chunk_to)),
            });
            if !req.addresses.is_empty() {
                filter = filter.address(req.addresses.clone());
            }
            if let Some(ref t0) = req.topics[0] {
                filter = filter.event_signature(t0.clone());
            }
            if let Some(ref t1) = req.topics[1] {
                filter = filter.topic1(t1.clone());
            }
            if let Some(ref t2) = req.topics[2] {
                filter = filter.topic2(t2.clone());
            }
            if let Some(ref t3) = req.topics[3] {
                filter = filter.topic3(t3.clone());
            }

            match client
                .request::<_, Vec<Log>>("eth_getLogs", (filter,))
                .await
            {
                Ok(mut chunk_logs) => {
                    logs.append(&mut chunk_logs);
                    cursor.on_success(chunk_to);
                }
                Err(err) => {
                    let msg = err.to_string();
                    if is_log_limit_error(&msg) {
                        cursor.on_limit_exceeded(msg)?;
                    } else {
                        return Err(RpcError::RpcCallFailed {
                            chain: req.chain,
                            method: "eth_getLogs",
                            detail: msg,
                        });
                    }
                }
            }
        }

        Ok(logs)
    }

    /// Monotonic binary search resolving the latest block header in `[low_block, high_block]`
    /// whose timestamp is `<= target_unix_secs` (`SPEC-08 §4.1`).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidRange`], [`RpcError::BlockNotFound`], or
    /// [`RpcError::RpcCallFailed`].
    pub async fn resolve_block_by_timestamp(
        &self,
        chain: Chain,
        target_unix_secs: u64,
        mut low_block: u64,
        mut high_block: u64,
    ) -> Result<SnapshotHeader, RpcError> {
        if low_block > high_block {
            return Err(RpcError::InvalidRange(format!(
                "low_block ({low_block}) > high_block ({high_block})"
            )));
        }

        let mut best = self
            .fetch_snapshot_header(chain, BlockNumberOrTag::Number(low_block))
            .await?;
        if best.timestamp > target_unix_secs {
            return Err(RpcError::BlockNotFound {
                chain,
                selector: format!(
                    "no block in [{low_block}, {high_block}] has timestamp <= {target_unix_secs} (block {low_block} has timestamp {})",
                    best.timestamp
                ),
            });
        }
        if best.timestamp == target_unix_secs {
            return Ok(best);
        }

        let hi_hdr = self
            .fetch_snapshot_header(chain, BlockNumberOrTag::Number(high_block))
            .await?;
        if hi_hdr.timestamp <= target_unix_secs {
            return Ok(hi_hdr);
        }

        while low_block <= high_block {
            let mid = low_block.saturating_add(high_block.saturating_sub(low_block) / 2);
            let hdr = self
                .fetch_snapshot_header(chain, BlockNumberOrTag::Number(mid))
                .await?;
            if hdr.timestamp <= target_unix_secs {
                best = hdr;
                low_block = mid.saturating_add(1);
            } else if mid == 0 {
                break;
            } else {
                high_block = mid.saturating_sub(1);
            }
        }

        Ok(best)
    }

    async fn raw_eth_call(
        &self,
        chain: Chain,
        target: Address,
        calldata: Bytes,
        block_id: BlockId,
    ) -> Result<Bytes, RpcError> {
        let client = self.client_for(chain)?;
        let tx = TransactionRequest::default()
            .to(target)
            .input(TransactionInput::new(AlloyBytes::from(calldata.to_vec())));
        let raw: AlloyBytes = client
            .request("eth_call", (tx, block_id))
            .await
            .map_err(|e| RpcError::RpcCallFailed {
                chain,
                method: "eth_call",
                detail: e.to_string(),
            })?;
        Ok(Bytes::from(raw.to_vec()))
    }
}
