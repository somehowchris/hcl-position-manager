//! Strictly RPC-only [`ErpcClient`] wrapping `alloy-rpc-client`.
//!
//! Provides EIP-1898 block-hash pinning, `scc` async-safe coalescing & code caching, `Multicall3`
//! batching, adaptive `eth_getLogs`, and archive-tier historical reads.

use core::{fmt, future::Future};
use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;

use alloy_eips::{BlockId, BlockNumberOrTag, RpcBlockHash};
use alloy_json_rpc::{RpcRecv, RpcSend};
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U64, U256};
use alloy_rpc_client::RpcClient;
use alloy_rpc_types_eth::{
    Block, Filter, FilterBlockOption, Header, Log, TransactionInput, TransactionReceipt,
    TransactionRequest,
};
use bytes::Bytes;
use hpm_domain::Chain;
use serde::Deserialize;
use tokio::sync::OnceCell;

use crate::guard::{ErpcConfig, build_strict_erpc_http_client_with_timeouts};
use crate::logs::{
    AdaptiveRangeCursor, DEFAULT_LOCAL_RETH_LOG_CHUNK_BLOCKS, LogScanRequest, is_log_limit_error,
};
use crate::multicall::{
    MULTICALL3_ADDRESS, MulticallRequest, MulticallResult, block_context_calls,
    decode_aggregate3_output, encode_with_suffix, partition_with_suffix, verify_block_context,
};
use crate::types::{CanonicalReceipt, PinnedCallOutcome, RpcError, SnapshotHeader};

#[derive(Debug, Deserialize)]
struct BlockWithTransactions {
    #[serde(flatten)]
    header: Header,
    transactions: Vec<TransactionIdentity>,
}

#[derive(Debug, Deserialize)]
struct TransactionIdentity {
    hash: B256,
    from: Address,
    nonce: Option<U64>,
    #[serde(rename = "type", default)]
    kind: U64,
}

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

/// Drop guard removing an in-flight `read_coalescer` singleflight entry if the leader future is
/// cancelled before normal async cleanup runs, comparing `Arc::ptr_eq` to prevent ABA deletion of
/// a newer leader's cell.
struct CoalesceCleanupGuard<'a> {
    map: &'a scc::HashMap<CoalesceReadKey, Arc<OnceCell<Bytes>>>,
    key: Option<CoalesceReadKey>,
    cell: Arc<OnceCell<Bytes>>,
}

impl Drop for CoalesceCleanupGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let _ = self
                .map
                .remove_if_sync(&key, |v| Arc::ptr_eq(v, &self.cell));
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
    /// Constructs a validated [`ErpcClient`] targeting ONLY endpoints validated by `config`,
    /// backed by a hardened HTTP transport with redirects disabled (`Policy::none()`) and
    /// implicit system proxies disabled (`.no_proxy()`).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::DisallowedEndpoint`] if `config` contains no valid endpoints, or
    /// [`RpcError::TransportBuild`] if constructing the hardened HTTP transport fails.
    pub fn new(config: ErpcConfig) -> Result<Self, RpcError> {
        if config.endpoints().is_empty() {
            return Err(RpcError::DisallowedEndpoint {
                endpoint: "<empty>".to_owned(),
                reason: "at least one chain endpoint must be configured".to_owned(),
            });
        }
        let http_client = build_strict_erpc_http_client_with_timeouts(
            config.connect_timeout(),
            config.request_timeout(),
        )?;
        let mut clients = BTreeMap::new();
        for (&chain, url) in config.endpoints() {
            let client = RpcClient::new_http_with_client(http_client.clone(), url.clone());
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

    async fn request<P: RpcSend, R: RpcRecv>(
        &self,
        chain: Chain,
        method: &'static str,
        params: P,
    ) -> Result<R, RpcError> {
        self.client_for(chain)?
            .request(method, params)
            .await
            .map_err(|error| RpcError::RpcCallFailed {
                chain,
                method,
                detail: error.to_string(),
            })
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
        Ok(snapshot_header(chain, &blk.header))
    }

    /// Looks up a receipt and revalidates its inclusion before returning it.
    ///
    /// Reverted transactions still have canonical receipts. The caller decides whether
    /// a successful execution is required.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidReceipt`] for missing or mismatched receipt identity,
    /// [`RpcError::ReorgDetected`] on a canonicality mismatch, or an upstream read error.
    pub async fn get_receipt_canonical(
        &self,
        chain: Chain,
        tx_hash: B256,
    ) -> Result<Option<CanonicalReceipt>, RpcError> {
        let invalid = |detail| RpcError::InvalidReceipt {
            chain,
            tx_hash,
            detail,
        };
        if tx_hash.is_zero() {
            return Err(invalid("zero transaction hash"));
        }
        let receipt: Option<TransactionReceipt> = self
            .request(chain, "eth_getTransactionReceipt", (tx_hash,))
            .await?;
        let Some(receipt) = receipt else {
            return Ok(None);
        };
        if receipt.transaction_hash != tx_hash {
            return Err(invalid("returned transaction hash differs from request"));
        }
        let block_hash = receipt
            .block_hash
            .filter(|hash| !hash.is_zero())
            .ok_or_else(|| invalid("missing block hash"))?;
        let block_number = receipt
            .block_number
            .ok_or_else(|| invalid("missing block number"))?;
        let header = self.fetch_block_by_hash(chain, block_hash).await?;
        if header.block_number != block_number {
            return Err(invalid("receipt height differs from block hash's header"));
        }
        self.verify_header_canonical(&header).await?;
        Ok(Some(CanonicalReceipt { receipt, header }))
    }

    /// Finds a mined, nonce-consuming transaction by sender and nonce in the given block range.
    ///
    /// Scans from newest to oldest and checks continuity against the newest block. Rollup
    /// deposits do not consume EOA nonces and are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidRange`] for an empty range, [`RpcError::ReorgDetected`]
    /// if the inspected range changed, or a read error when a full block is unavailable.
    pub async fn find_tx_by_nonce(
        &self,
        chain: Chain,
        from: Address,
        nonce: u64,
        blocks: RangeInclusive<u64>,
    ) -> Result<Option<B256>, RpcError> {
        let anchor_height = *blocks.end();
        if blocks.is_empty() {
            return Err(RpcError::InvalidRange("empty transaction range".to_owned()));
        }
        let mut anchor: Option<SnapshotHeader> = None;
        let mut parent = None;
        let mut found = None;
        for height in blocks.rev() {
            let block: Option<BlockWithTransactions> = self
                .request(
                    chain,
                    "eth_getBlockByNumber",
                    (BlockNumberOrTag::Number(height), true),
                )
                .await?;
            let block = block.ok_or_else(|| RpcError::BlockNotFound {
                chain,
                selector: height.to_string(),
            })?;
            let header = snapshot_header(chain, &block.header);
            if header.block_number != height {
                return Err(RpcError::BlockContextMismatch {
                    chain,
                    block: height,
                    detail: "full block number",
                });
            }
            if let Some(expected) = parent
                && header.block_hash != expected
            {
                return Err(RpcError::ReorgDetected {
                    chain,
                    expected,
                    observed: header.block_hash,
                });
            }
            if height == anchor_height {
                anchor = Some(header);
            }
            parent = Some(header.parent_hash);

            for tx in block.transactions {
                if tx.from != from || is_non_eoa_nonce_tx(chain, tx.kind) {
                    continue;
                }
                let observed_nonce = tx.nonce.ok_or(RpcError::BlockContextMismatch {
                    chain,
                    block: height,
                    detail: "missing sender transaction nonce",
                })?;
                if observed_nonce != U64::from(nonce) {
                    continue;
                }
                if tx.hash.is_zero() || found.is_some() {
                    return Err(RpcError::BlockContextMismatch {
                        chain,
                        block: height,
                        detail: "invalid sender transaction identity",
                    });
                }
                found = Some(tx.hash);
            }
            if found.is_some() {
                break;
            }
        }
        if let Some(header) = anchor {
            self.verify_header_canonical(&header).await?;
        }
        Ok(found)
    }

    /// Fetches a specific block header by exact `block_hash` via `eth_getBlockByHash(hash, false)`
    /// (supporting parent-hash-chained `BLOCKHASH` ancestry resolution for `FC-08`).
    ///
    /// Fails closed with [`RpcError::ReorgDetected`] if the returned header hash disagrees with
    /// the requested `block_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`], [`RpcError::RpcCallFailed`],
    /// [`RpcError::BlockNotFound`], or [`RpcError::ReorgDetected`].
    pub async fn fetch_block_by_hash(
        &self,
        chain: Chain,
        block_hash: B256,
    ) -> Result<SnapshotHeader, RpcError> {
        let maybe_block: Option<Block> =
            retry_pinned_read(|| self.request(chain, "eth_getBlockByHash", (block_hash, false)))
                .await
                .map_err(|err| err.map_pinned_canonicality(chain, block_hash))?;
        let blk = maybe_block.ok_or_else(|| RpcError::BlockNotFound {
            chain,
            selector: format!("{block_hash}"),
        })?;
        if blk.header.hash != block_hash {
            return Err(RpcError::ReorgDetected {
                chain,
                expected: block_hash,
                observed: blk.header.hash,
            });
        }
        Ok(snapshot_header(chain, &blk.header))
    }

    /// Revalidates that `header` is STILL the canonical block at `header.block_number` on
    /// `header.chain` by querying `eth_getBlockByNumber(header.block_number, false)`.
    ///
    /// If the canonical block hash, parent hash, or state root no longer matches `header`, every
    /// cached bytecode entry for `(header.chain, header.block_hash)` is immediately purged and
    /// [`RpcError::ReorgDetected`] is returned fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::ReorgDetected`] if `header` was reorged off the canonical chain,
    /// [`RpcError::BlockNotFound`] if the block height is absent, or [`RpcError::RpcCallFailed`]
    /// on transport failure.
    pub async fn verify_header_canonical(&self, header: &SnapshotHeader) -> Result<(), RpcError> {
        let live = self
            .fetch_snapshot_header(header.chain, BlockNumberOrTag::Number(header.block_number))
            .await?;
        if live.block_hash != header.block_hash
            || live.block_number != header.block_number
            || live.timestamp != header.timestamp
            || live.parent_hash != header.parent_hash
            || live.state_root != header.state_root
            || header
                .prevrandao
                .is_some_and(|expected| live.prevrandao != Some(expected))
        {
            self.invalidate_block_cache(header.chain, header.block_hash)
                .await;
            return Err(RpcError::ReorgDetected {
                chain: header.chain,
                expected: header.block_hash,
                observed: live.block_hash,
            });
        }
        Ok(())
    }

    /// Evicts all cached bytecode entries pinned to `(chain, block_hash)`.
    pub async fn invalidate_block_cache(&self, chain: Chain, block_hash: B256) {
        self.code_cache
            .retain_async(|k, _| !(k.chain == chain && k.block_hash == block_hash))
            .await;
    }

    /// Fetches runtime bytecode at `address` directly from upstream `eth_getCode` pinned to
    /// `header`'s EIP-1898 `block_hash` (`requireCanonical: true`) WITHOUT reading from cache.
    ///
    /// Use this non-cached path for approval-critical evidence where upstream canonicality must be
    /// proven live on every single read.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] if `eth_getCode` fails or the block is non-canonical.
    pub async fn get_code_pinned_uncached(
        &self,
        header: &SnapshotHeader,
        address: Address,
    ) -> Result<Bytes, RpcError> {
        let params = (address, header.eip1898_block_id());
        let bytes: AlloyBytes =
            retry_pinned_read(|| self.request(header.chain, "eth_getCode", &params))
                .await
                .map_err(|err| err.map_pinned_canonicality(header.chain, header.block_hash))?;
        Ok(bytes.0)
    }

    /// Fetches runtime bytecode at `address` strictly pinned to `header`'s EIP-1898 `block_hash`
    /// (`requireCanonical: true`), caching per `(chain, block_hash, address)`.
    ///
    /// Before serving ANY cached hit, revalidates that `header` is still canonical via
    /// [`Self::verify_header_canonical`] so a reorged block can NEVER be served from stale cache.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::ReorgDetected`] if a cached block is no longer canonical, or
    /// [`RpcError::RpcCallFailed`] if `eth_getCode` fails or the block is non-canonical.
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
            self.verify_header_canonical(header).await?;
            return Ok(entry);
        }

        let bytes = self.get_code_pinned_uncached(header, address).await?;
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
        let params = (address, slot, header.eip1898_block_id());
        retry_pinned_read(|| async {
            self.request(header.chain, "eth_getStorageAt", &params)
                .await
        })
        .await
        .map_err(|err| err.map_pinned_canonicality(header.chain, header.block_hash))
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
        let params = (address, header.eip1898_block_id());
        retry_pinned_read(|| self.request(header.chain, "eth_getBalance", &params))
            .await
            .map_err(|err| err.map_pinned_canonicality(header.chain, header.block_hash))
    }

    /// Reads the account transaction count (nonce) of `address` strictly pinned to `header`'s
    /// EIP-1898 `block_hash` (`requireCanonical: true`) via `eth_getTransactionCount` (`FC-08`).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] on transport or canonicality failure.
    pub async fn get_transaction_count_pinned(
        &self,
        header: &SnapshotHeader,
        address: Address,
    ) -> Result<u64, RpcError> {
        let params = (address, header.eip1898_block_id());
        let count: U64 =
            retry_pinned_read(|| self.request(header.chain, "eth_getTransactionCount", &params))
                .await
                .map_err(|err| err.map_pinned_canonicality(header.chain, header.block_hash))?;
        Ok(count.to::<u64>())
    }

    /// Executes an EIP-1898 block-hash-pinned `eth_call` with async-safe `scc::HashMap` in-flight
    /// coalescing so concurrent identical view calls issue at most ONE RPC request.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::ReorgDetected`] on canonicality failure or [`RpcError::RpcCallFailed`]
    /// on upstream or execution revert error.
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
            calldata: Bytes::clone(&calldata),
        };

        let (cell, mut cleanup_guard) = if let Some(existing) = self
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
                let guard = CoalesceCleanupGuard {
                    map: &self.read_coalescer,
                    key: Some(key.clone()),
                    cell: Arc::clone(&fresh),
                };
                (fresh, Some(guard))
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

        if let Some(guard) = cleanup_guard.as_mut() {
            let _ = guard.key.take();
            let _ = self
                .read_coalescer
                .remove_if_async(&key, |v| Arc::ptr_eq(v, &cell))
                .await;
        }

        match result {
            Ok(bytes) => Ok(Bytes::clone(bytes)),
            Err(err) => {
                if cleanup_guard.is_none() {
                    let _ = self
                        .read_coalescer
                        .remove_if_async(&key, |v| Arc::ptr_eq(v, &cell))
                        .await;
                }
                Err(err)
            }
        }
    }

    /// Executes a call with its full transaction context at a canonical block hash.
    ///
    /// Returns execution reverts as outcomes, with the node's revert bytes when present.
    /// Each request is sent independently so the caller, value, and other transaction fields
    /// remain part of the observation.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`] for an unconfigured chain,
    /// [`RpcError::ReorgDetected`] for canonicality failures, or
    /// [`RpcError::RpcCallFailed`] for transport or other upstream failures.
    pub async fn eth_call_pinned_request(
        &self,
        chain: Chain,
        block_hash: B256,
        request: TransactionRequest,
    ) -> Result<PinnedCallOutcome, RpcError> {
        let block = BlockId::Hash(RpcBlockHash::from_hash(block_hash, Some(true)));
        let client = self.client_for(chain)?;
        let params = (request, block);
        retry_pinned_read(|| async {
            let result: Result<AlloyBytes, _> = client.request("eth_call", &params).await;
            match result {
                Ok(bytes) => Ok(PinnedCallOutcome::Success(bytes.0)),
                Err(error) => {
                    if let Some(response) = error.as_error_resp()
                        && (response.code == 3
                            || response
                                .message
                                .to_ascii_lowercase()
                                .contains("execution reverted"))
                    {
                        let data = response
                            .try_data_as::<AlloyBytes>()
                            .and_then(Result::ok)
                            .unwrap_or_default();
                        return Ok(PinnedCallOutcome::Reverted(data.0));
                    }
                    Err(RpcError::RpcCallFailed {
                        chain,
                        method: "eth_call",
                        detail: error.to_string(),
                    })
                }
            }
        })
        .await
        .map_err(|err| err.map_pinned_canonicality(chain, block_hash))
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

    /// Executes `Multicall3.aggregate3` calls pinned to `header`'s EIP-1898 block hash.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] or [`RpcError::MulticallDecode`].
    pub async fn multicall3_pinned(
        &self,
        header: &SnapshotHeader,
        calls: &[MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        self.multicall3_at_block_id(header.chain, header.eip1898_block_id(), calls, None)
            .await
    }

    /// Checks the block number, timestamp and parent hash returned by every pinned sub-batch.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::BlockContextMismatch`] if a context probe reverts or disagrees with
    /// the header, or a transport or decoding error if the aggregate fails.
    pub async fn multicall3_pinned_checked(
        &self,
        header: &SnapshotHeader,
        calls: &[MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        self.multicall3_at_block_id(header.chain, header.eip1898_block_id(), calls, Some(header))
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
            None,
        )
        .await
    }

    async fn multicall3_at_block_id(
        &self,
        chain: Chain,
        block_id: BlockId,
        calls: &[MulticallRequest],
        context: Option<&SnapshotHeader>,
    ) -> Result<Vec<MulticallResult>, RpcError> {
        if calls.is_empty() {
            return Ok(Vec::new());
        }
        let mut all_results = Vec::with_capacity(calls.len());
        let checks = context.map(block_context_calls);
        let suffix = checks.as_ref().map_or(&[][..], |probes| probes.as_slice());
        for batch in partition_with_suffix(calls, suffix) {
            let mut batch_res = self
                .execute_multicall_slice(chain, block_id, batch, context, suffix)
                .await?;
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
        context: Option<&SnapshotHeader>,
        suffix: &[MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        let mut stack: Vec<&[MulticallRequest]> = vec![initial];
        let mut results = Vec::with_capacity(initial.len());

        while let Some(slice) = stack.pop() {
            if slice.is_empty() {
                continue;
            }
            let calldata = encode_with_suffix(slice, suffix);
            match self
                .raw_eth_call(chain, MULTICALL3_ADDRESS, calldata, block_id)
                .await
            {
                Ok(raw) => {
                    let mut decoded = decode_aggregate3_output(&raw, slice.len() + suffix.len())?;
                    if let Some(header) = context {
                        verify_block_context(
                            header,
                            decoded.get(slice.len()..).unwrap_or_default(),
                        )?;
                        decoded.truncate(slice.len());
                    }
                    results.append(&mut decoded);
                }
                Err(err) if slice.len() > 1 && err.is_multicall_splittable() => {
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
                        "splitting Multicall3 batch after upstream size limit"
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
        let cursor =
            AdaptiveRangeCursor::new(req.from_block, req.to_block, req.initial_chunk_size)?;
        let mut filter = Filter::new();
        if !req.addresses.is_empty() {
            filter = filter.address(req.addresses.clone());
        }
        if let Some(ref topic) = req.topics[0] {
            filter = filter.event_signature(topic.clone());
        }
        if let Some(ref topic) = req.topics[1] {
            filter = filter.topic1(topic.clone());
        }
        if let Some(ref topic) = req.topics[2] {
            filter = filter.topic2(topic.clone());
        }
        if let Some(ref topic) = req.topics[3] {
            filter = filter.topic3(topic.clone());
        }
        self.get_logs_with_filter(req.chain, filter, cursor).await
    }

    /// Scans the filter's emitters and topics through the pinned header and rechecks its hash.
    ///
    /// The explicit range replaces any block selection in the filter.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidRange`] if the range is reversed, a read error when querying
    /// logs fails, or [`RpcError::ReorgDetected`] if the pinned header has changed.
    pub async fn get_logs_range_checked(
        &self,
        header: &SnapshotHeader,
        mut filter: Filter,
        from_block: u64,
    ) -> Result<Vec<Log>, RpcError> {
        if from_block > header.block_number {
            return Err(RpcError::InvalidRange(format!(
                "from_block ({from_block}) > header.block_number ({})",
                header.block_number
            )));
        }
        let logs = if from_block == header.block_number {
            filter.block_option = FilterBlockOption::AtBlockHash(header.block_hash);
            retry_pinned_read(|| {
                self.request::<_, Vec<Log>>(header.chain, "eth_getLogs", (&filter,))
            })
            .await
            .map_err(|err| err.map_pinned_canonicality(header.chain, header.block_hash))?
        } else {
            let cursor = AdaptiveRangeCursor::new(
                from_block,
                header.block_number,
                DEFAULT_LOCAL_RETH_LOG_CHUNK_BLOCKS,
            )?;
            self.get_logs_with_filter(header.chain, filter, cursor)
                .await?
        };
        let invalid_log = || RpcError::BlockContextMismatch {
            chain: header.chain,
            block: header.block_number,
            detail: "log has missing or out-of-range block identity",
        };
        let mut observed_blocks: BTreeMap<u64, B256> = BTreeMap::new();
        for log in &logs {
            let number = log.block_number.ok_or_else(invalid_log)?;
            let hash = log
                .block_hash
                .filter(|hash| !hash.is_zero())
                .ok_or_else(invalid_log)?;
            if log.removed || !(from_block..=header.block_number).contains(&number) {
                return Err(invalid_log());
            }
            if number == header.block_number && hash != header.block_hash {
                return Err(RpcError::ReorgDetected {
                    chain: header.chain,
                    expected: header.block_hash,
                    observed: hash,
                });
            }
            if header.block_number > 0
                && number == header.block_number - 1
                && hash != header.parent_hash
            {
                return Err(RpcError::ReorgDetected {
                    chain: header.chain,
                    expected: header.parent_hash,
                    observed: hash,
                });
            }
            if let Some(&prev_hash) = observed_blocks.get(&number) {
                if prev_hash != hash {
                    return Err(RpcError::ReorgDetected {
                        chain: header.chain,
                        expected: prev_hash,
                        observed: hash,
                    });
                }
            } else {
                observed_blocks.insert(number, hash);
            }
        }
        self.verify_header_canonical(header).await?;
        let parent_checked_floor = header.block_number.saturating_sub(1);
        for (number, hash) in observed_blocks {
            if number >= parent_checked_floor {
                continue;
            }
            let canonical = self
                .fetch_snapshot_header(header.chain, BlockNumberOrTag::Number(number))
                .await?;
            if canonical.block_hash != hash {
                return Err(RpcError::ReorgDetected {
                    chain: header.chain,
                    expected: canonical.block_hash,
                    observed: hash,
                });
            }
        }
        Ok(logs)
    }

    async fn get_logs_with_filter(
        &self,
        chain: Chain,
        mut filter: Filter,
        mut cursor: AdaptiveRangeCursor,
    ) -> Result<Vec<Log>, RpcError> {
        let mut logs = Vec::new();
        while let Some((from, to)) = cursor.next_window() {
            filter.block_option = FilterBlockOption::Range {
                from_block: Some(BlockNumberOrTag::Number(from)),
                to_block: Some(BlockNumberOrTag::Number(to)),
            };
            match self
                .request::<_, Vec<Log>>(chain, "eth_getLogs", (&filter,))
                .await
            {
                Ok(mut page) => {
                    logs.append(&mut page);
                    cursor.on_success(to);
                }
                Err(RpcError::RpcCallFailed { detail, .. }) if is_log_limit_error(&detail) => {
                    cursor.on_limit_exceeded(detail)?;
                }
                Err(error) => return Err(error),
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
        if low_block == high_block {
            return Ok(best);
        }

        let hi_hdr = self
            .fetch_snapshot_header(chain, BlockNumberOrTag::Number(high_block))
            .await?;
        if hi_hdr.timestamp <= target_unix_secs {
            return Ok(hi_hdr);
        }

        while high_block - low_block > 1 {
            let mid = low_block + (high_block - low_block) / 2;
            let hdr = self
                .fetch_snapshot_header(chain, BlockNumberOrTag::Number(mid))
                .await?;
            if hdr.timestamp <= target_unix_secs {
                best = hdr;
                low_block = mid;
            } else {
                high_block = mid;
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
        let tx = TransactionRequest::default()
            .to(target)
            .input(TransactionInput::new(AlloyBytes::from(calldata)));
        let params = (tx, block_id);
        let read = async || {
            self.request::<_, AlloyBytes>(chain, "eth_call", &params)
                .await
        };
        let bytes = if let BlockId::Hash(rpc_hash) = block_id {
            retry_pinned_read(read)
                .await
                .map_err(|err| err.map_pinned_canonicality(chain, rpc_hash.block_hash))?
        } else {
            read().await?
        };
        Ok(bytes.0)
    }
}

fn is_non_eoa_nonce_tx(chain: Chain, kind: U64) -> bool {
    match chain {
        Chain::Base | Chain::Optimism => kind == U64::from(0x7e_u8),
        // Arbitrum Nitro non-EOA-nonce system/deposit/contract/retryable tx types
        // (`core/types/arb_types.go`):
        // - 0x64: ArbitrumDepositTx (no Nonce field)
        // - 0x66: ArbitrumContractTx (RequestId, no Nonce field; aliased L1 contract)
        // - 0x68: ArbitrumRetryTx (ticket retry counter, not sender EOA nonce)
        // - 0x69: ArbitrumSubmitRetryableTx (RequestId, no Nonce field)
        // - 0x6a: ArbitrumInternalTx (ArbOS system tx, no Nonce field)
        // Notably 0x65 (ArbitrumUnsignedTx) carries & checks the sender's sequential EOA nonce
        // (`SkipNonceChecks = false`) and MUST NOT be excluded!
        Chain::ArbitrumOne => matches!(kind.to::<u64>(), 0x64 | 0x66 | 0x68 | 0x69 | 0x6a),
        Chain::EthereumMainnet => false,
    }
}

fn snapshot_header(chain: Chain, header: &Header) -> SnapshotHeader {
    SnapshotHeader {
        chain,
        block_number: header.number,
        block_hash: header.hash,
        parent_hash: header.parent_hash,
        state_root: header.state_root,
        timestamp: header.timestamp,
        base_fee_per_gas: u128::from(header.base_fee_per_gas.unwrap_or(0)),
        excess_blob_gas: header.excess_blob_gas,
        prevrandao: Some(header.mix_hash),
    }
}

async fn retry_pinned_read<T, Read>(mut read: impl FnMut() -> Read) -> Result<T, RpcError>
where
    Read: Future<Output = Result<T, RpcError>> + Send,
{
    for attempt in 1_u64..=3 {
        match read().await {
            Err(error) if error.can_retry_pinned_read() => {
                tokio::time::sleep(Duration::from_millis(250 * attempt)).await;
            }
            result => return result,
        }
    }
    read().await
}
