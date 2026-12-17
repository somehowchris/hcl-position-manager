//! Local Arbitrum Nitro canonical block reconciliation and `NitroRpcStateBridge`.
//!
//! Fetches `eth_getBlockByHash`, `eth_getBlockReceipts`, and `debug_traceBlockByHash`
//! (`prestateTracer { diffMode: true }`) over local self-hosted JSON-RPC (`ADR-001`), converts
//! Stylus WASM (`0xEFF000`), `ArbOS` precompile, and delayed-inbox state diffs into exact
//! [`BundleDiffView`]s, probes `ArbGasInfo` / `ArbOwnerPublic` PGA fee mode, and serves
//! [`NitroStateHandle`] requests (`ADR-030`, `SPEC-14 §2.3`, `SPEC-15 §5.2`).

use core::cmp::Ordering as CmpOrdering;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use alloy_consensus::{Signed, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxEnvelope, TxLegacy};
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_eips::eip7702::{Authorization, SignedAuthorization};
use alloy_primitives::{
    Address, B256, Bytes, KECCAK256_EMPTY, Signature, TxKind, U256, address, keccak256,
};
use hpm_domain::{BlockRef, Chain};
use hpm_exex_core::{
    AccountDiff, AccountTransitionKind, BundleDiffView, CanonicalBlockFrame, ChainFeedEvent,
    CommittedReceiptLog, DEFAULT_STATE_CHANNEL_CAPACITY, DeployedCodeDiff, NitroStateHandle,
    RawCommittedTx, StateReadRequest, StorageSlotDiff, TxExecutionStatus,
};
use hpm_sim::{SimAccountInfo, SimBytecode, SimError};
use serde::{Deserialize, Deserializer, Serialize, de};
use smallvec::SmallVec;
use url::Url;

use crate::decode::{
    ARB_GAS_INFO_PRECOMPILE, ARB_OWNER_PUBLIC_PRECOMPILE, ARB_SYS_PRECOMPILE,
    ARBOS_V20_VERSION_NUMBER, ArbitrumFeeModeSnapshot, classify_arbitrum_fee_mode,
    decode_arbos_version_return, decode_brotli_level_return, decode_l1_base_fee_estimate_return,
    decode_prices_in_wei_return, encode_arbos_version_call,
    encode_get_brotli_compression_level_call, encode_get_collect_tips_call,
    encode_get_l1_base_fee_estimate_call, encode_get_prices_in_wei_call,
};
use crate::error::NitroAdapterError;

/// Default local self-hosted Arbitrum Nitro HTTP JSON-RPC endpoint (`ADR-001`).
pub const DEFAULT_NITRO_RPC_URL: &str = "http://127.0.0.1:8547";

/// Default TCP connect timeout for hardened local Nitro JSON-RPC HTTP clients.
pub const DEFAULT_NITRO_RPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default per-request HTTP timeout for local Nitro JSON-RPC calls (including `debug_traceBlockByHash`).
pub const DEFAULT_NITRO_RPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Default retained canonical block window for reorg ancestry lookup.
pub const DEFAULT_MAX_REORG_DEPTH: usize = 64;

/// Magic 3-byte prefix (`0xEFF000`) identifying activated Arbitrum Stylus WASM programs on-chain.
pub const STYLUS_WASM_PREFIX: [u8; 3] = [0xEF, 0xF0, 0x00];

/// Canonical `ArbOS` internal state storage account (`0xA4B05FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF`).
pub const ARBOS_STATE_ADDRESS: Address = address!("0xA4B05FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");

/// Permanently banned third-party indexer, explorer, and simulation vendor host patterns (`ADR-001`).
const BANNED_HOST_PATTERNS: [&str; 16] = [
    "defillama",
    "llama.fi",
    "thegraph",
    "goldsky",
    "dune.com",
    "etherscan",
    "basescan",
    "arbiscan",
    "tenderly",
    "coingecko",
    "moralis",
    "sourcify",
    "blowfish",
    "blocknative",
    "alchemy",
    "propellerheads",
];

/// Returns `true` iff `code` begins with the Arbitrum Stylus WASM magic prefix (`0xEFF000`).
#[must_use]
pub fn is_stylus_wasm_bytecode(code: &[u8]) -> bool {
    code.starts_with(&STYLUS_WASM_PREFIX)
}

/// Returns `true` iff `address` is a canonical Arbitrum `ArbOS` precompile (`0x64..=0x73`,
/// `0xc8..=0xca`) or the `ArbOS` internal state account (`0xA4B05F...`).
#[must_use]
pub fn is_arbos_precompile(address: Address) -> bool {
    if address == ARBOS_STATE_ADDRESS {
        return true;
    }
    let bytes = address.as_slice();
    let Some(prefix) = bytes.get(0..18) else {
        return false;
    };
    if !prefix.iter().all(|&b| b == 0) {
        return false;
    }
    let (Some(&hi), Some(&lo)) = (bytes.get(18), bytes.get(19)) else {
        return false;
    };
    let tail = u16::from_be_bytes([hi, lo]);
    matches!(tail, 0x0064..=0x0073 | 0x00c8..=0x00ca)
}

/// Returns `true` iff `tx_type` is an Arbitrum Nitro delayed-inbox or `ArbOS` system envelope.
///
/// Matches `0x64` (`Deposit`), `0x65` (`Unsigned`), `0x66` (`Contract`), `0x68` (`Retryable`),
/// `0x69` (`SubmitRetryable`), `0x6a` (`Internal`), and `0x6b` (`BatchPostingReport`).
#[must_use]
pub const fn is_arbitrum_system_tx_type(tx_type: u8) -> bool {
    matches!(tx_type, 0x64 | 0x65 | 0x66 | 0x68 | 0x69 | 0x6a | 0x6b)
}

/// Host allowlist policy enforcing `ADR-001` self-hosted Arbitrum Nitro feed and RPC endpoints.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed ADR-001 endpoint allowlist policy ontology"
)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum NitroEndpointPolicy {
    /// Strict production default: allows ONLY loopback (`127.0.0.1`, `localhost`, `::1`) and
    /// cluster-internal Kubernetes Nitro service hostnames (`nitro*`, `*.svc.cluster.local`).
    #[default]
    LoopbackOrClusterInternal,
    /// Explicitly allowlisted self-hosted hostnames (still rejects every banned third-party
    /// indexer/analytics/simulation domain fail-closed).
    AllowlistedHosts(BTreeSet<String>),
}

/// Redacts embedded credentials and query strings from `url` before logging or formatting errors.
#[must_use]
pub fn redact_url_for_debug(url: &Url) -> String {
    let scheme = url.scheme();
    let host = url.host_str().unwrap_or("<no-host>");
    let port_part = url.port().map_or_else(String::new, |p| format!(":{p}"));
    let path = url.path();
    let query_marker = if url.query().is_some() {
        "?<redacted>"
    } else {
        ""
    };
    format!("{scheme}://{host}{port_part}{path}{query_marker}")
}

/// Validates that `url` is a permitted self-hosted HTTP(S) local Nitro JSON-RPC endpoint
/// (`ADR-001`).
///
/// # Errors
///
/// Returns [`NitroAdapterError::DisallowedEndpoint`] (`E9004`) if scheme or host violates policy.
pub fn validate_local_nitro_rpc_url(
    url: &Url,
    policy: &NitroEndpointPolicy,
) -> Result<(), NitroAdapterError> {
    validate_endpoint_with_schemes(url, &["http", "https"], policy)
}

/// Validates that `url` is a permitted self-hosted `ws://` / `wss://` Nitro sequencer relay
/// endpoint (`ADR-001`).
///
/// # Errors
///
/// Returns [`NitroAdapterError::DisallowedEndpoint`] (`E9004`) if scheme or host violates policy.
pub fn validate_local_nitro_ws_url(
    url: &Url,
    policy: &NitroEndpointPolicy,
) -> Result<(), NitroAdapterError> {
    validate_endpoint_with_schemes(url, &["ws", "wss"], policy)
}

fn validate_endpoint_with_schemes(
    url: &Url,
    allowed_schemes: &[&str],
    policy: &NitroEndpointPolicy,
) -> Result<(), NitroAdapterError> {
    let scheme = url.scheme();
    if !allowed_schemes.contains(&scheme) {
        return Err(NitroAdapterError::DisallowedEndpoint {
            endpoint: redact_url_for_debug(url),
            reason: format!(
                "unsupported scheme '{scheme}'; expected one of {}",
                allowed_schemes.join("/")
            ),
        });
    }

    let Some(host_raw) = url.host_str() else {
        return Err(NitroAdapterError::DisallowedEndpoint {
            endpoint: redact_url_for_debug(url),
            reason: "URL missing host".to_owned(),
        });
    };
    let host_lower = host_raw.to_ascii_lowercase();

    for banned in BANNED_HOST_PATTERNS {
        if host_lower.contains(banned) {
            return Err(NitroAdapterError::DisallowedEndpoint {
                endpoint: redact_url_for_debug(url),
                reason: format!("host matches banned third-party API pattern '{banned}'"),
            });
        }
    }

    let is_loopback = matches!(
        host_lower.as_str(),
        "127.0.0.1" | "localhost" | "[::1]" | "::1"
    );
    let is_cluster_nitro = is_cluster_nitro_host(&host_lower);

    match policy {
        NitroEndpointPolicy::LoopbackOrClusterInternal => {
            if !is_loopback && !is_cluster_nitro {
                return Err(NitroAdapterError::DisallowedEndpoint {
                    endpoint: redact_url_for_debug(url),
                    reason: format!(
                        "host '{host_lower}' is not loopback or cluster-internal Nitro node/relay"
                    ),
                });
            }
        }
        NitroEndpointPolicy::AllowlistedHosts(allowed) => {
            if !is_loopback && !allowed.contains(&host_lower) {
                return Err(NitroAdapterError::DisallowedEndpoint {
                    endpoint: redact_url_for_debug(url),
                    reason: format!("host '{host_lower}' is not in configured Nitro allowlist"),
                });
            }
        }
    }
    Ok(())
}

fn is_cluster_nitro_host(host_lower: &str) -> bool {
    host_lower == "nitro"
        || host_lower == "nitro-feed"
        || host_lower == "nitro-rpc"
        || host_lower.starts_with("nitro-")
        || host_lower.ends_with(".svc.cluster.local")
}

// =================================================================================================
// Local Nitro JSON-RPC Configuration & Hardened Client
// =================================================================================================

/// Configuration for [`NitroRpcClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NitroRpcConfig {
    /// Local Nitro HTTP JSON-RPC URL (default `http://127.0.0.1:8547`).
    pub rpc_url: Url,
    /// `ADR-001` endpoint allowlist policy.
    pub endpoint_policy: NitroEndpointPolicy,
    /// Hardened HTTP connect timeout (must be non-zero).
    pub connect_timeout: Duration,
    /// Hardened per-request HTTP timeout (must be non-zero).
    pub request_timeout: Duration,
}

impl NitroRpcConfig {
    /// Builds a [`NitroRpcConfig`] for `rpc_url` under strict
    /// [`NitroEndpointPolicy::LoopbackOrClusterInternal`].
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::DisallowedEndpoint`] (`E9004`) if `rpc_url` fails parsing or
    /// violates local-only endpoint policy.
    pub fn local(rpc_url: &str) -> Result<Self, NitroAdapterError> {
        let parsed = Url::parse(rpc_url).map_err(|err| NitroAdapterError::DisallowedEndpoint {
            endpoint: rpc_url.to_owned(),
            reason: format!("invalid Nitro RPC URL: {err}"),
        })?;
        let policy = NitroEndpointPolicy::LoopbackOrClusterInternal;
        validate_local_nitro_rpc_url(&parsed, &policy)?;
        Ok(Self {
            rpc_url: parsed,
            endpoint_policy: policy,
            connect_timeout: DEFAULT_NITRO_RPC_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_NITRO_RPC_REQUEST_TIMEOUT,
        })
    }
}

struct NitroRpcClientInner {
    rpc_url: Arc<str>,
    redacted_url: Arc<str>,
    connect_timeout: Duration,
    request_timeout: Duration,
    http: reqwest::Client,
    next_id: AtomicU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HttpPoolMode {
    SharedAsyncRuntime,
    IsolatedSyncBridge,
}

fn build_local_http_client(
    connect_timeout: Duration,
    request_timeout: Duration,
    pool_mode: HttpPoolMode,
) -> Result<reqwest::Client, NitroAdapterError> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .tcp_nodelay(true)
        .connect_timeout(connect_timeout)
        .timeout(request_timeout);
    if pool_mode == HttpPoolMode::IsolatedSyncBridge {
        builder = builder.pool_max_idle_per_host(16);
    }
    builder
        .build()
        .map_err(|err| NitroAdapterError::RpcTransport {
            method: "client_init",
            detail: err.to_string(),
        })
}

/// Hardened, `Arc`-shared local Arbitrum Nitro JSON-RPC client (`Policy::none()`, `.no_proxy()`,
/// zero third-party endpoints, zero non-test clones via [`Self::share`]).
pub struct NitroRpcClient {
    inner: Arc<NitroRpcClientInner>,
}

impl fmt::Debug for NitroRpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NitroRpcClient")
            .field("rpc_url", &self.inner.redacted_url)
            .finish()
    }
}

impl NitroRpcClient {
    /// Constructs a hardened [`NitroRpcClient`] validated against [`NitroRpcConfig::endpoint_policy`].
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::DisallowedEndpoint`] (`E9004`) if the URL is disallowed, or
    /// [`NitroAdapterError::RpcTransport`] (`E9007`) if timeouts are zero or HTTP client creation
    /// fails.
    pub fn new(config: NitroRpcConfig) -> Result<Self, NitroAdapterError> {
        validate_local_nitro_rpc_url(&config.rpc_url, &config.endpoint_policy)?;
        if config.connect_timeout.is_zero() || config.request_timeout.is_zero() {
            return Err(NitroAdapterError::RpcTransport {
                method: "client_init",
                detail: "connect_timeout and request_timeout must be non-zero".to_owned(),
            });
        }
        let http = build_local_http_client(
            config.connect_timeout,
            config.request_timeout,
            HttpPoolMode::SharedAsyncRuntime,
        )?;
        let redacted_url: Arc<str> = Arc::from(redact_url_for_debug(&config.rpc_url));
        let rpc_url: Arc<str> = Arc::from(String::from(config.rpc_url));
        Ok(Self {
            inner: Arc::new(NitroRpcClientInner {
                rpc_url,
                redacted_url,
                connect_timeout: config.connect_timeout,
                request_timeout: config.request_timeout,
                http,
                next_id: AtomicU64::new(1),
            }),
        })
    }

    /// Cheap `O(1)` shared handle (`Arc::clone`).
    #[must_use]
    pub fn share(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Builds a sibling [`NitroRpcClient`] targeting the same already-validated local endpoint
    /// with an independent HTTP connection pool so dedicated background runtimes (such as
    /// [`NitroRpcStateBridge`]) never share hyper connection drivers across Tokio runtimes.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] (`E9007`) if HTTP client construction fails.
    pub fn with_isolated_pool(&self) -> Result<Self, NitroAdapterError> {
        let http = build_local_http_client(
            self.inner.connect_timeout,
            self.inner.request_timeout,
            HttpPoolMode::IsolatedSyncBridge,
        )?;
        Ok(Self {
            inner: Arc::new(NitroRpcClientInner {
                rpc_url: Arc::clone(&self.inner.rpc_url),
                redacted_url: Arc::clone(&self.inner.redacted_url),
                connect_timeout: self.inner.connect_timeout,
                request_timeout: self.inner.request_timeout,
                http,
                next_id: AtomicU64::new(1),
            }),
        })
    }

    /// Returns the credential-redacted endpoint URL string.
    #[must_use]
    pub fn redacted_url(&self) -> &str {
        &self.inner.redacted_url
    }

    async fn rpc_call<P, R>(&self, method: &'static str, params: &P) -> Result<R, NitroAdapterError>
    where
        P: Serialize + Sync,
        R: for<'de> Deserialize<'de>,
    {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let req_body = JsonRpcRequest {
            jsonrpc: "2.0",
            id,
            method,
            params,
        };
        let resp = self
            .inner
            .http
            .post(self.inner.rpc_url.as_ref())
            .json(&req_body)
            .send()
            .await
            .map_err(|err| NitroAdapterError::RpcTransport {
                method,
                detail: format!("HTTP request to {} failed: {err}", self.inner.redacted_url),
            })?;
        let status = resp.status();
        if !status.is_success() {
            return Err(NitroAdapterError::RpcTransport {
                method,
                detail: format!("HTTP status {status} from {}", self.inner.redacted_url),
            });
        }
        let envelope: JsonRpcResponse<R> =
            resp.json()
                .await
                .map_err(|err| NitroAdapterError::RpcTransport {
                    method,
                    detail: format!("failed to parse JSON-RPC response: {err}"),
                })?;
        if let Some(rpc_err) = envelope.error {
            return Err(NitroAdapterError::RpcTransport {
                method,
                detail: format!("JSON-RPC error {}: {}", rpc_err.code, rpc_err.message),
            });
        }
        envelope
            .result
            .ok_or_else(|| NitroAdapterError::RpcTransport {
                method,
                detail: "JSON-RPC response missing both result and error".to_owned(),
            })
    }

    async fn rpc_call_allow_revert<P>(
        &self,
        method: &'static str,
        params: &P,
    ) -> Result<Option<Bytes>, NitroAdapterError>
    where
        P: Serialize + Sync,
    {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let req_body = JsonRpcRequest {
            jsonrpc: "2.0",
            id,
            method,
            params,
        };
        let resp = self
            .inner
            .http
            .post(self.inner.rpc_url.as_ref())
            .json(&req_body)
            .send()
            .await
            .map_err(|err| NitroAdapterError::RpcTransport {
                method,
                detail: format!("HTTP request to {} failed: {err}", self.inner.redacted_url),
            })?;
        let status = resp.status();
        if !status.is_success() {
            return Err(NitroAdapterError::RpcTransport {
                method,
                detail: format!("HTTP status {status} from {}", self.inner.redacted_url),
            });
        }
        let envelope: JsonRpcResponse<Bytes> =
            resp.json()
                .await
                .map_err(|err| NitroAdapterError::RpcTransport {
                    method,
                    detail: format!("failed to parse JSON-RPC response: {err}"),
                })?;
        if let Some(rpc_err) = envelope.error {
            let lower = rpc_err.message.to_ascii_lowercase();
            if lower.contains("revert")
                || lower.contains("execution reverted")
                || lower.contains("invalid opcode")
                || rpc_err.code == 3
            {
                return Ok(None);
            }
            return Err(NitroAdapterError::RpcTransport {
                method,
                detail: format!("JSON-RPC error {}: {}", rpc_err.code, rpc_err.message),
            });
        }
        Ok(envelope.result)
    }

    /// Fetches a full canonical block via `eth_getBlockByHash(block_hash, true)` and verifies the
    /// returned hash matches `block_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::ContinuityMismatch`] (`E9003`) if the node returns a different
    /// block hash, or [`NitroAdapterError::RpcTransport`] (`E9007`) if missing or unreachable.
    pub async fn get_block_by_hash(
        &self,
        block_hash: B256,
    ) -> Result<NitroRpcBlock, NitroAdapterError> {
        let hash_hex = format!("{block_hash:#x}");
        let maybe_block: Option<NitroRpcBlock> = self
            .rpc_call("eth_getBlockByHash", &(hash_hex, true))
            .await?;
        let block = maybe_block.ok_or_else(|| NitroAdapterError::RpcTransport {
            method: "eth_getBlockByHash",
            detail: format!("block {block_hash:#x} not found on local Nitro node"),
        })?;
        if block.hash != block_hash {
            return Err(NitroAdapterError::ContinuityMismatch {
                chain: Chain::ArbitrumOne,
                expected_block: block.number,
                observed_block: block.number,
                expected_parent: block_hash,
                observed_parent: block.hash,
            });
        }
        Ok(block)
    }

    /// Fetches a canonical block header by number via `eth_getBlockByNumber(hex, false)`.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] (`E9007`) on RPC transport failure.
    pub async fn get_block_header_by_number(
        &self,
        block_number: u64,
    ) -> Result<Option<NitroRpcBlockHeader>, NitroAdapterError> {
        let num_hex = format!("0x{block_number:x}");
        self.rpc_call("eth_getBlockByNumber", &(num_hex, false))
            .await
    }

    /// Fetches all transaction receipts for `block_hash` via `eth_getBlockReceipts(block_hash)`.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] (`E9007`) if missing or RPC fails.
    pub async fn get_block_receipts(
        &self,
        block_hash: B256,
    ) -> Result<Vec<NitroRpcReceipt>, NitroAdapterError> {
        let hash_hex = format!("{block_hash:#x}");
        let maybe_receipts: Option<Vec<NitroRpcReceipt>> =
            self.rpc_call("eth_getBlockReceipts", &(hash_hex,)).await?;
        maybe_receipts.ok_or_else(|| NitroAdapterError::RpcTransport {
            method: "eth_getBlockReceipts",
            detail: format!("receipts for block {block_hash:#x} not found on local Nitro node"),
        })
    }

    /// Fetches per-transaction state diffs via
    /// `debug_traceBlockByHash(block_hash, { tracer: "prestateTracer", tracerConfig: { diffMode: true } })`.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] (`E9007`) on RPC or deserialization failure.
    pub async fn debug_trace_block_prestate_diff(
        &self,
        block_hash: B256,
    ) -> Result<Vec<PrestateTxTraceEntry>, NitroAdapterError> {
        let hash_hex = format!("{block_hash:#x}");
        let tracer_opts = PrestateTracerOptions {
            tracer: "prestateTracer",
            tracer_config: PrestateTracerConfig { diff_mode: true },
        };
        let maybe_traces: Option<Vec<PrestateTxTraceEntry>> = self
            .rpc_call("debug_traceBlockByHash", &(hash_hex, tracer_opts))
            .await?;
        maybe_traces.ok_or_else(|| NitroAdapterError::RpcTransport {
            method: "debug_traceBlockByHash",
            detail: format!("prestate trace for block {block_hash:#x} returned null"),
        })
    }

    /// Executes an `eth_call` at `block_tag` (`"latest"`, `"0x..."`, or block-hash object),
    /// returning `Ok(None)` cleanly if the precompile or contract reverts.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] (`E9007`) on HTTP or non-revert RPC failures.
    pub async fn eth_call_at_tag(
        &self,
        to: Address,
        data: &[u8],
        block_tag: &str,
    ) -> Result<Option<Bytes>, NitroAdapterError> {
        let call_obj = EthCallObject {
            to: format!("{to:#x}"),
            data: format!("0x{}", hex::encode(data)),
        };
        self.rpc_call_allow_revert("eth_call", &(call_obj, block_tag))
            .await
    }

    /// Probes `ArbOS` v60+ fee & ordering mode (`ArbGasInfo` `0x0000...006c` `getCollectTips()`
    /// with fallback to `ArbOwnerPublic` `0x0000...006b` `getCollectTips()`, plus `getPricesInWei`,
    /// `getL1BaseFeeEstimate`, `arbOSVersion`, and `getBrotliCompressionLevel`).
    ///
    /// Returns 125 ms [`crate::decode::ArbitrumOrderingMode::PriorityGasAuction`] when
    /// `collects_tips == true`, and graceful
    /// [`crate::decode::ArbitrumOrderingMode::FirstComeFirstServed`] fallback when
    /// `collects_tips == false` or pre-v60.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] or [`NitroAdapterError::Decode`] (`E9007`) if
    /// mandatory `ArbGasInfo`/`ArbSys` views fail or return invalid ABI payloads.
    pub async fn probe_fee_mode(
        &self,
        block_tag: &str,
    ) -> Result<ArbitrumFeeModeSnapshot, NitroAdapterError> {
        let prices_call = encode_get_prices_in_wei_call();
        let l1_est_call = encode_get_l1_base_fee_estimate_call();
        let version_call = encode_arbos_version_call();
        let tip_call = encode_get_collect_tips_call();

        let (prices_opt, l1_est_opt, version_opt, gas_info_tips_opt) = tokio::try_join!(
            self.eth_call_at_tag(ARB_GAS_INFO_PRECOMPILE, &prices_call, block_tag),
            self.eth_call_at_tag(ARB_GAS_INFO_PRECOMPILE, &l1_est_call, block_tag),
            self.eth_call_at_tag(ARB_SYS_PRECOMPILE, &version_call, block_tag),
            self.eth_call_at_tag(ARB_GAS_INFO_PRECOMPILE, &tip_call, block_tag),
        )?;

        let prices_raw = prices_opt.ok_or_else(|| NitroAdapterError::RpcTransport {
            method: "eth_call",
            detail: "ArbGasInfo.getPricesInWei() reverted".to_owned(),
        })?;
        let prices = decode_prices_in_wei_return(&prices_raw)?;

        let l1_est_raw = l1_est_opt.ok_or_else(|| NitroAdapterError::RpcTransport {
            method: "eth_call",
            detail: "ArbGasInfo.getL1BaseFeeEstimate() reverted".to_owned(),
        })?;
        let l1_base_fee_estimate_wei = decode_l1_base_fee_estimate_return(&l1_est_raw)?;

        let version_raw = version_opt.ok_or_else(|| NitroAdapterError::RpcTransport {
            method: "eth_call",
            detail: "ArbSys.arbOSVersion() reverted".to_owned(),
        })?;
        let arbos_version = decode_arbos_version_return(&version_raw)?;

        let brotli_call = encode_get_brotli_compression_level_call();
        let brotli_fut = async {
            if arbos_version >= ARBOS_V20_VERSION_NUMBER {
                self.eth_call_at_tag(ARB_OWNER_PUBLIC_PRECOMPILE, &brotli_call, block_tag)
                    .await
            } else {
                Ok(None)
            }
        };
        let collect_tips_fut = async {
            match gas_info_tips_opt {
                Some(bytes) if !bytes.is_empty() => Ok(Some(bytes)),
                _ => match self
                    .eth_call_at_tag(ARB_OWNER_PUBLIC_PRECOMPILE, &tip_call, block_tag)
                    .await?
                {
                    Some(bytes) if !bytes.is_empty() => Ok(Some(bytes)),
                    _ => Ok(None),
                },
            }
        };

        let (brotli_opt, collect_tips_raw) = tokio::try_join!(brotli_fut, collect_tips_fut)?;
        let brotli_level = match brotli_opt {
            Some(raw) if !raw.is_empty() => decode_brotli_level_return(&raw)?,
            _ => 0,
        };

        classify_arbitrum_fee_mode(
            arbos_version,
            collect_tips_raw.as_deref().map(AsRef::as_ref),
            l1_base_fee_estimate_wei,
            prices,
            brotli_level,
        )
    }

    /// Reads native ETH balance pinned to canonical `block_hash` (EIP-1898 `requireCanonical: true`).
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] (`E9007`) on RPC failure.
    pub async fn get_balance_pinned(
        &self,
        address: Address,
        block_hash: B256,
    ) -> Result<U256, NitroAdapterError> {
        let addr_hex = format!("{address:#x}");
        let pin = Eip1898BlockHashParam::canonical(block_hash);
        let raw: HexU256 = self.rpc_call("eth_getBalance", &(addr_hex, pin)).await?;
        Ok(raw.0)
    }

    /// Reads account nonce pinned to canonical `block_hash` (EIP-1898 `requireCanonical: true`).
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] (`E9007`) on RPC failure.
    pub async fn get_nonce_pinned(
        &self,
        address: Address,
        block_hash: B256,
    ) -> Result<u64, NitroAdapterError> {
        let addr_hex = format!("{address:#x}");
        let pin = Eip1898BlockHashParam::canonical(block_hash);
        let raw: HexU64 = self
            .rpc_call("eth_getTransactionCount", &(addr_hex, pin))
            .await?;
        Ok(raw.0)
    }

    /// Reads runtime bytecode (EVM or Stylus `0xEFF000`) pinned to canonical `block_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] (`E9007`) on RPC failure.
    pub async fn get_code_pinned(
        &self,
        address: Address,
        block_hash: B256,
    ) -> Result<Bytes, NitroAdapterError> {
        let addr_hex = format!("{address:#x}");
        let pin = Eip1898BlockHashParam::canonical(block_hash);
        self.rpc_call("eth_getCode", &(addr_hex, pin)).await
    }

    /// Reads storage slot `(address, slot)` pinned to canonical `block_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] (`E9007`) on RPC failure.
    pub async fn get_storage_at_pinned(
        &self,
        address: Address,
        slot: U256,
        block_hash: B256,
    ) -> Result<U256, NitroAdapterError> {
        let addr_hex = format!("{address:#x}");
        let slot_hex = format!("0x{slot:064x}");
        let pin = Eip1898BlockHashParam::canonical(block_hash);
        let raw: HexU256 = self
            .rpc_call("eth_getStorageAt", &(addr_hex, slot_hex, pin))
            .await?;
        Ok(raw.0)
    }

    /// Fetches the raw signed EIP-2718 / Arbitrum typed transaction bytes for `tx_hash` via
    /// `eth_getRawTransactionByHash` and verifies `keccak256(raw) == tx_hash` fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] or [`NitroAdapterError::Decode`] (`E9007`) if
    /// the transaction is missing, empty, or fails hash verification.
    pub async fn get_raw_transaction_by_hash(
        &self,
        tx_hash: B256,
    ) -> Result<Bytes, NitroAdapterError> {
        let hash_hex = format!("{tx_hash:#x}");
        let raw_opt: Option<Bytes> = self
            .rpc_call("eth_getRawTransactionByHash", &(hash_hex,))
            .await?;
        let raw = raw_opt.ok_or_else(|| {
            NitroAdapterError::Decode(format!(
                "eth_getRawTransactionByHash returned null for {tx_hash:#x}"
            ))
        })?;
        if raw.is_empty() {
            return Err(NitroAdapterError::Decode(format!(
                "eth_getRawTransactionByHash returned empty bytes for {tx_hash:#x}"
            )));
        }
        let computed = keccak256(raw.as_ref());
        if computed != tx_hash {
            return Err(NitroAdapterError::Decode(format!(
                "eth_getRawTransactionByHash hash mismatch for {tx_hash:#x}: computed {computed:#x}"
            )));
        }
        Ok(raw)
    }
}

#[derive(Serialize)]
struct JsonRpcRequest<'a, P> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: &'a P,
}

#[derive(Deserialize)]
struct JsonRpcResponse<R> {
    result: Option<R>,
    error: Option<JsonRpcErrorBody>,
}

#[derive(Deserialize)]
struct JsonRpcErrorBody {
    code: i64,
    message: String,
}

#[derive(Serialize)]
struct PrestateTracerOptions {
    tracer: &'static str,
    #[serde(rename = "tracerConfig")]
    tracer_config: PrestateTracerConfig,
}

#[derive(Serialize)]
struct PrestateTracerConfig {
    #[serde(rename = "diffMode")]
    diff_mode: bool,
}

#[derive(Serialize)]
struct EthCallObject {
    to: String,
    data: String,
}

#[derive(Serialize)]
struct Eip1898BlockHashParam {
    #[serde(rename = "blockHash")]
    block_hash: String,
    #[serde(rename = "requireCanonical")]
    require_canonical: bool,
}

impl Eip1898BlockHashParam {
    fn canonical(block_hash: B256) -> Self {
        Self {
            block_hash: format!("{block_hash:#x}"),
            require_canonical: true,
        }
    }
}

// =================================================================================================
// JSON-RPC Wire Models (Block, Receipts, Prestate diffMode Tracer)
// =================================================================================================

/// Lightweight canonical header returned by `eth_getBlockByNumber(num, false)`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct NitroRpcBlockHeader {
    /// Block height.
    #[serde(deserialize_with = "deserialize_hex_u64")]
    pub number: u64,
    /// Block hash.
    pub hash: B256,
    /// Parent block hash.
    #[serde(rename = "parentHash")]
    pub parent_hash: B256,
    /// State root hash.
    #[serde(rename = "stateRoot")]
    pub state_root: B256,
    /// Block Unix timestamp in seconds.
    #[serde(deserialize_with = "deserialize_hex_u64")]
    pub timestamp: u64,
}

/// Full Arbitrum Nitro block returned by `eth_getBlockByHash(hash, true)`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct NitroRpcBlock {
    /// Block height.
    #[serde(deserialize_with = "deserialize_hex_u64")]
    pub number: u64,
    /// Canonical block hash.
    pub hash: B256,
    /// Parent block hash.
    #[serde(rename = "parentHash")]
    pub parent_hash: B256,
    /// Post-block state root.
    #[serde(rename = "stateRoot")]
    pub state_root: B256,
    /// Block Unix timestamp in seconds.
    #[serde(deserialize_with = "deserialize_hex_u64")]
    pub timestamp: u64,
    /// Optional block EIP-1559 base fee in wei.
    #[serde(
        default,
        rename = "baseFeePerGas",
        deserialize_with = "deserialize_opt_hex_u128"
    )]
    pub base_fee_per_gas: Option<u128>,
    /// Optional `excessBlobGas`.
    #[serde(
        default,
        rename = "excessBlobGas",
        deserialize_with = "deserialize_opt_hex_u64"
    )]
    pub excess_blob_gas: Option<u64>,
    /// Optional `mixHash` / EIP-4399 `PREVRANDAO`.
    #[serde(default, rename = "mixHash")]
    pub mix_hash: Option<B256>,
    /// Optional Arbitrum `l1BlockNumber` field.
    #[serde(
        default,
        rename = "l1BlockNumber",
        deserialize_with = "deserialize_opt_hex_u64"
    )]
    pub l1_block_number: Option<u64>,
    /// Ordered transactions executed in this block.
    #[serde(default)]
    pub transactions: Vec<NitroRpcTransaction>,
}

impl NitroRpcBlock {
    /// Extracts the canonical [`BlockRef`] for `Chain::ArbitrumOne`.
    #[must_use]
    pub const fn to_block_ref(&self) -> BlockRef {
        BlockRef {
            chain: Chain::ArbitrumOne,
            number: self.number,
            hash: self.hash,
            parent_hash: self.parent_hash,
            state_root: self.state_root,
            timestamp: self.timestamp,
        }
    }
}

/// EIP-2930 access-list entry returned inside [`NitroRpcTransaction`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct NitroRpcAccessListItem {
    /// Contract address in the access list.
    pub address: Address,
    /// Storage keys pre-warmed for [`Self::address`].
    #[serde(default, rename = "storageKeys")]
    pub storage_keys: Vec<B256>,
}

/// EIP-7702 authorization entry returned inside [`NitroRpcTransaction`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct NitroRpcAuthorizationItem {
    /// Target chain ID (`0` for cross-chain authorization).
    #[serde(rename = "chainId", deserialize_with = "deserialize_opt_u256_flexible")]
    pub chain_id: Option<U256>,
    /// Delegate contract address.
    pub address: Address,
    /// Authority account nonce.
    #[serde(deserialize_with = "deserialize_hex_u64")]
    pub nonce: u64,
    /// ECDSA `yParity` (`0` or `1`).
    #[serde(
        default,
        rename = "yParity",
        deserialize_with = "deserialize_opt_hex_u8"
    )]
    pub y_parity: Option<u8>,
    /// ECDSA `r` scalar.
    #[serde(default, deserialize_with = "deserialize_opt_u256_flexible")]
    pub r: Option<U256>,
    /// ECDSA `s` scalar.
    #[serde(default, deserialize_with = "deserialize_opt_u256_flexible")]
    pub s: Option<U256>,
}

/// Transaction object embedded inside [`NitroRpcBlock`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct NitroRpcTransaction {
    /// Canonical transaction hash.
    pub hash: B256,
    /// Transaction sender address.
    pub from: Address,
    /// Target contract or `None` for contract deployment.
    #[serde(default)]
    pub to: Option<Address>,
    /// Optional EIP-2718 / Arbitrum transaction type byte (`0x00..=0x04`, `0x64..=0x6b`).
    #[serde(default, rename = "type", deserialize_with = "deserialize_opt_hex_u8")]
    pub tx_type: Option<u8>,
    /// Zero-based index within the block.
    #[serde(
        default,
        rename = "transactionIndex",
        deserialize_with = "deserialize_opt_hex_u32"
    )]
    pub transaction_index: Option<u32>,
    /// Optional raw EIP-2718 bytes if provided by the node.
    #[serde(default)]
    pub raw: Option<Bytes>,
    /// Transaction input / calldata bytes.
    #[serde(default)]
    pub input: Bytes,
    /// Transaction sender nonce.
    #[serde(default, deserialize_with = "deserialize_opt_hex_u64")]
    pub nonce: Option<u64>,
    /// Transaction gas limit.
    #[serde(default, deserialize_with = "deserialize_opt_hex_u64")]
    pub gas: Option<u64>,
    /// Legacy / EIP-2930 gas price in wei.
    #[serde(
        default,
        rename = "gasPrice",
        deserialize_with = "deserialize_opt_hex_u128"
    )]
    pub gas_price: Option<u128>,
    /// EIP-1559 / EIP-4844 / EIP-7702 `maxFeePerGas` in wei.
    #[serde(
        default,
        rename = "maxFeePerGas",
        deserialize_with = "deserialize_opt_hex_u128"
    )]
    pub max_fee_per_gas: Option<u128>,
    /// EIP-1559 / EIP-4844 / EIP-7702 `maxPriorityFeePerGas` in wei.
    #[serde(
        default,
        rename = "maxPriorityFeePerGas",
        deserialize_with = "deserialize_opt_hex_u128"
    )]
    pub max_priority_fee_per_gas: Option<u128>,
    /// Native ETH value transferred in wei.
    #[serde(default, deserialize_with = "deserialize_opt_u256_flexible")]
    pub value: Option<U256>,
    /// Optional EIP-155 / typed chain ID.
    #[serde(
        default,
        rename = "chainId",
        deserialize_with = "deserialize_opt_hex_u64"
    )]
    pub chain_id: Option<u64>,
    /// Optional EIP-2930 access list.
    #[serde(default, rename = "accessList")]
    pub access_list: Option<Vec<NitroRpcAccessListItem>>,
    /// Optional EIP-4844 `maxFeePerBlobGas`.
    #[serde(
        default,
        rename = "maxFeePerBlobGas",
        deserialize_with = "deserialize_opt_hex_u128"
    )]
    pub max_fee_per_blob_gas: Option<u128>,
    /// Optional EIP-4844 versioned blob hashes.
    #[serde(default, rename = "blobVersionedHashes")]
    pub blob_versioned_hashes: Option<Vec<B256>>,
    /// Optional EIP-7702 authorization list.
    #[serde(default, rename = "authorizationList")]
    pub authorization_list: Option<Vec<NitroRpcAuthorizationItem>>,
    /// ECDSA `v` recovery value.
    #[serde(default, deserialize_with = "deserialize_opt_hex_u64")]
    pub v: Option<u64>,
    /// Typed ECDSA `yParity` (`0` or `1`).
    #[serde(
        default,
        rename = "yParity",
        deserialize_with = "deserialize_opt_hex_u8"
    )]
    pub y_parity: Option<u8>,
    /// ECDSA `r` scalar.
    #[serde(default, deserialize_with = "deserialize_opt_u256_flexible")]
    pub r: Option<U256>,
    /// ECDSA `s` scalar.
    #[serde(default, deserialize_with = "deserialize_opt_u256_flexible")]
    pub s: Option<U256>,
}

impl Default for NitroRpcTransaction {
    fn default() -> Self {
        Self {
            hash: B256::ZERO,
            from: Address::ZERO,
            to: None,
            tx_type: None,
            transaction_index: None,
            raw: None,
            input: Bytes::new(),
            nonce: None,
            gas: None,
            gas_price: None,
            max_fee_per_gas: None,
            max_priority_fee_per_gas: None,
            value: None,
            chain_id: None,
            access_list: None,
            max_fee_per_blob_gas: None,
            blob_versioned_hashes: None,
            authorization_list: None,
            v: None,
            y_parity: None,
            r: None,
            s: None,
        }
    }
}

/// Transaction receipt returned by `eth_getBlockReceipts`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct NitroRpcReceipt {
    /// Canonical transaction hash.
    #[serde(rename = "transactionHash")]
    pub transaction_hash: B256,
    /// Zero-based transaction index within the block.
    #[serde(rename = "transactionIndex", deserialize_with = "deserialize_hex_u32")]
    pub transaction_index: u32,
    /// Block height containing this receipt.
    #[serde(rename = "blockNumber", deserialize_with = "deserialize_hex_u64")]
    pub block_number: u64,
    /// Block hash containing this receipt.
    #[serde(rename = "blockHash")]
    pub block_hash: B256,
    /// Post-execution status (`0x1` succeeded, `0x0` reverted).
    #[serde(default, deserialize_with = "deserialize_opt_hex_u64")]
    pub status: Option<u64>,
    /// Gas consumed by this transaction.
    #[serde(rename = "gasUsed", deserialize_with = "deserialize_hex_u64")]
    pub gas_used: u64,
    /// Committed event logs emitted by this transaction.
    #[serde(default)]
    pub logs: Vec<NitroRpcLog>,
}

/// Event log inside [`NitroRpcReceipt`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct NitroRpcLog {
    /// Emitting contract address.
    pub address: Address,
    /// Indexed topics (`LOG0..LOG4`).
    #[serde(default)]
    pub topics: SmallVec<[B256; 4]>,
    /// Unindexed ABI-encoded event data.
    #[serde(default)]
    pub data: Bytes,
    /// Block height.
    #[serde(rename = "blockNumber", deserialize_with = "deserialize_hex_u64")]
    pub block_number: u64,
    /// Emitting transaction hash.
    #[serde(rename = "transactionHash")]
    pub transaction_hash: B256,
    /// Zero-based transaction index within the block.
    #[serde(rename = "transactionIndex", deserialize_with = "deserialize_hex_u32")]
    pub transaction_index: u32,
    /// Block-wide zero-based log index.
    #[serde(rename = "logIndex", deserialize_with = "deserialize_hex_u32")]
    pub log_index: u32,
    /// Whether this log was marked removed due to a reorg.
    #[serde(default)]
    pub removed: bool,
}

/// One per-transaction entry returned by `debug_traceBlockByHash(prestateTracer { diffMode: true })`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrestateTxTraceEntry {
    /// Optional transaction hash reported by Nitro.
    #[serde(default, rename = "txHash")]
    pub tx_hash: Option<B256>,
    /// Diff frame containing `pre` and `post` account state maps.
    #[serde(default)]
    pub result: Option<PrestateDiffFrame>,
    /// Optional error message if tracing this transaction failed on the node.
    #[serde(default)]
    pub error: Option<String>,
}

/// Geth / Nitro `prestateTracer { diffMode: true }` `pre` and `post` account diff frame.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrestateDiffFrame {
    /// Pre-transaction state for accounts modified or destroyed by this transaction.
    #[serde(default)]
    pub pre: BTreeMap<Address, PrestateAccountState>,
    /// Post-transaction state for accounts created or modified by this transaction.
    #[serde(default)]
    pub post: BTreeMap<Address, PrestateAccountState>,
}

/// Account fields emitted inside `pre` or `post` of a [`PrestateDiffFrame`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrestateAccountState {
    /// Optional native ETH balance in wei.
    #[serde(default, deserialize_with = "deserialize_opt_u256_flexible")]
    pub balance: Option<U256>,
    /// Optional account nonce (accepts JSON integer or `0x`-hex string).
    #[serde(default, deserialize_with = "deserialize_opt_u64_flexible")]
    pub nonce: Option<u64>,
    /// Optional runtime bytecode (EVM bytecode or Stylus WASM `0xEFF000...`).
    #[serde(default)]
    pub code: Option<Bytes>,
    /// Modified storage slots (`slot -> value`).
    #[serde(default, deserialize_with = "deserialize_storage_map")]
    pub storage: BTreeMap<U256, U256>,
}

// =================================================================================================
// Stylus / ArbOS Reconciliation Summary & Conversion into BundleDiffView
// =================================================================================================

/// Structured record of an Arbitrum Stylus WASM (`0xEFF000`) contract deployment or code mutation
/// detected during canonical block reconciliation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StylusContractMutation {
    /// Deployed or mutated Stylus contract address.
    pub address: Address,
    /// Pre-block codehash (`KECCAK256_EMPTY` for fresh deployments).
    pub prev_codehash: B256,
    /// Post-block Stylus WASM codehash (`keccak256(0xEFF000...)`).
    pub next_codehash: B256,
    /// Total Stylus WASM bytecode length in bytes.
    pub bytecode_len: usize,
    /// `true` iff the account was freshly deployed in this block.
    pub is_deployment: bool,
}

/// Telemetry and security summary emitted alongside every reconciled Arbitrum Nitro block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciliationSummary {
    /// Reconciled Arbitrum One block number.
    pub block_number: u64,
    /// Reconciled Arbitrum One canonical block hash.
    pub block_hash: B256,
    /// Total transactions in the reconciled block.
    pub tx_count: usize,
    /// Total non-removed committed receipt logs extracted (`Channel 1`).
    pub receipt_log_count: usize,
    /// Stylus WASM (`0xEFF000`) deployments and code mutations captured (`Channel 2`).
    pub stylus_mutations: Vec<StylusContractMutation>,
    /// Canonical `ArbOS` precompiles (`0x64..=0x73`, `0xc8..=0xca`, `0xA4B05F...`) touched.
    pub arbos_precompiles_touched: Vec<Address>,
    /// Count of delayed L1-to-L2 inbox and `ArbOS` system transactions (`0x64..=0x6b`).
    pub delayed_or_system_tx_count: usize,
}

/// Complete canonical Arbitrum One block output combining [`CanonicalBlockFrame`], consolidated
/// [`BundleDiffView`], and [`ReconciliationSummary`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciledBlock {
    /// Canonical header and committed transaction list.
    pub frame: CanonicalBlockFrame,
    /// Consolidated Reth-agnostic account, storage, bytecode (incl. Stylus `0xEFF000`), and log
    /// diff.
    pub diff: BundleDiffView,
    /// Stylus, `ArbOS`, and delayed-inbox reconciliation telemetry.
    pub summary: ReconciliationSummary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccountLifecycle {
    /// Existing account modified without destruction.
    Existing,
    /// Account freshly created in this block.
    Created,
    /// Existing account destroyed in this block.
    Destroyed,
    /// Account destroyed and later recreated/funded in this block.
    DestroyedChanged,
    /// Account created or recreated, then destroyed again in this block.
    DestroyedAgain,
}

impl AccountLifecycle {
    const fn on_destroy(self) -> Self {
        match self {
            Self::Existing | Self::Destroyed => Self::Destroyed,
            Self::Created | Self::DestroyedChanged | Self::DestroyedAgain => Self::DestroyedAgain,
        }
    }

    const fn on_present(self) -> Self {
        match self {
            Self::Existing => Self::Existing,
            Self::Created => Self::Created,
            Self::Destroyed | Self::DestroyedChanged | Self::DestroyedAgain => {
                Self::DestroyedChanged
            }
        }
    }

    const fn to_transition_kind(self) -> AccountTransitionKind {
        match self {
            Self::Existing => AccountTransitionKind::Changed,
            Self::Created => AccountTransitionKind::Created,
            Self::Destroyed => AccountTransitionKind::Destroyed,
            Self::DestroyedChanged => AccountTransitionKind::DestroyedChanged,
            Self::DestroyedAgain => AccountTransitionKind::DestroyedAgain,
        }
    }

    const fn existed_initially(self) -> bool {
        !matches!(self, Self::Created)
    }
}

#[derive(Debug)]
struct AccountAccumulator {
    lifecycle: AccountLifecycle,
    header_mutated: bool,
    prev_nonce: Option<u64>,
    next_nonce: Option<u64>,
    prev_balance: Option<U256>,
    next_balance: Option<U256>,
    prev_codehash: Option<B256>,
    next_codehash: Option<B256>,
    stylus_bytecode_len: Option<usize>,
}

impl AccountAccumulator {
    const fn new(lifecycle: AccountLifecycle) -> Self {
        Self {
            lifecycle,
            header_mutated: false,
            prev_nonce: None,
            next_nonce: None,
            prev_balance: None,
            next_balance: None,
            prev_codehash: None,
            next_codehash: None,
            stylus_bytecode_len: None,
        }
    }

    const fn transition_kind(&self) -> AccountTransitionKind {
        self.lifecycle.to_transition_kind()
    }
}

#[derive(Clone, Copy, Debug)]
struct SlotAccumulator {
    prev_value: U256,
    next_value: U256,
}

/// Pure offline conversion of local Nitro `eth_getBlockReceipts` +
/// `debug_traceBlockByHash(prestateTracer { diffMode: true })` output into an exact
/// [`BundleDiffView`] and [`ReconciliationSummary`].
///
/// Accurately consolidates multi-tx blocks, storage slot clears, account creations/destructions,
/// Stylus WASM (`0xEFF000`) deployments/mutations, `ArbOS` precompile touches, and delayed
/// L1-to-L2 inbox transactions without emitting spurious empty-account deletions on storage-only
/// mutations (`TMPO19-13`/`19`/`29`).
///
/// # Errors
///
/// Returns [`NitroAdapterError::ContinuityMismatch`] (`E9003`) if any receipt's `blockHash`
/// mismatches `block_hash`, or [`NitroAdapterError::Decode`] (`E9007`) if any trace entry carries
/// an RPC tracer error.
pub fn convert_prestate_traces_to_bundle_diff(
    block_number: u64,
    block_hash: B256,
    txs: &[NitroRpcTransaction],
    receipts: &[NitroRpcReceipt],
    traces: &[PrestateTxTraceEntry],
) -> Result<(BundleDiffView, ReconciliationSummary), NitroAdapterError> {
    // D2-16: Require complete matching receipts and traces for every transaction in the block.
    if receipts.len() != txs.len() {
        return Err(NitroAdapterError::Decode(format!(
            "incomplete block receipts for block {block_number} ({block_hash:#x}): got {} receipts for {} txs",
            receipts.len(),
            txs.len()
        )));
    }
    if traces.len() != txs.len() {
        return Err(NitroAdapterError::Decode(format!(
            "incomplete prestateTracer entries for block {block_number} ({block_hash:#x}): got {} traces for {} txs",
            traces.len(),
            txs.len()
        )));
    }
    validate_receipt_set_completeness(block_number, block_hash, txs, receipts)?;

    let mut accounts: BTreeMap<Address, AccountAccumulator> = BTreeMap::new();
    let mut slots: BTreeMap<(Address, U256), SlotAccumulator> = BTreeMap::new();
    let mut deployed_codes_map: BTreeMap<B256, Bytes> = BTreeMap::new();
    let mut arbos_touched: BTreeSet<Address> = BTreeSet::new();

    accumulate_prestate_traces(
        block_hash,
        txs,
        traces,
        &mut accounts,
        &mut slots,
        &mut deployed_codes_map,
        &mut arbos_touched,
    )?;

    let (account_diffs, stylus_mutations) = finalize_account_diffs(accounts);
    let storage_diffs = slots
        .into_iter()
        .filter(|(_, slot_acc)| slot_acc.prev_value != slot_acc.next_value)
        .map(|((address, slot), slot_acc)| StorageSlotDiff {
            address,
            slot,
            prev_value: slot_acc.prev_value,
            next_value: slot_acc.next_value,
        })
        .collect();
    let deployed_codes = deployed_codes_map
        .into_iter()
        .map(|(codehash, bytecode)| DeployedCodeDiff { codehash, bytecode })
        .collect();
    let receipt_logs =
        extract_receipt_logs(block_number, block_hash, receipts, &mut arbos_touched)?;

    let delayed_or_system_tx_count = txs
        .iter()
        .filter(|tx| tx.tx_type.is_some_and(is_arbitrum_system_tx_type))
        .count();

    let receipt_log_count = receipt_logs.len();
    let diff = BundleDiffView {
        first_block: block_number,
        account_diffs,
        storage_diffs,
        deployed_codes,
        receipt_logs,
    };
    let summary = ReconciliationSummary {
        block_number,
        block_hash,
        tx_count: txs.len(),
        receipt_log_count,
        stylus_mutations,
        arbos_precompiles_touched: arbos_touched.into_iter().collect(),
        delayed_or_system_tx_count,
    };

    Ok((diff, summary))
}

fn validate_receipt_set_completeness(
    block_number: u64,
    block_hash: B256,
    txs: &[NitroRpcTransaction],
    receipts: &[NitroRpcReceipt],
) -> Result<(), NitroAdapterError> {
    let mut by_hash: HashMap<B256, &NitroRpcReceipt> = HashMap::with_capacity(receipts.len());
    for receipt in receipts {
        if receipt.block_hash != block_hash || receipt.block_number != block_number {
            return Err(NitroAdapterError::ContinuityMismatch {
                chain: Chain::ArbitrumOne,
                expected_block: block_number,
                observed_block: receipt.block_number,
                expected_parent: block_hash,
                observed_parent: receipt.block_hash,
            });
        }
        if by_hash.insert(receipt.transaction_hash, receipt).is_some() {
            return Err(NitroAdapterError::Decode(format!(
                "duplicate receipt for tx {:#x} in block {block_number}",
                receipt.transaction_hash
            )));
        }
    }
    for tx in txs {
        let Some(receipt) = by_hash.get(&tx.hash).copied() else {
            return Err(NitroAdapterError::Decode(format!(
                "missing receipt for tx {:#x} in block {block_number}",
                tx.hash
            )));
        };
        if !matches!(receipt.status, Some(0 | 1)) {
            return Err(NitroAdapterError::Decode(format!(
                "missing or invalid receipt status {:?} for tx {:#x} in block {block_number}",
                receipt.status, tx.hash
            )));
        }
    }
    Ok(())
}

fn accumulate_prestate_traces(
    block_hash: B256,
    txs: &[NitroRpcTransaction],
    traces: &[PrestateTxTraceEntry],
    accounts: &mut BTreeMap<Address, AccountAccumulator>,
    slots: &mut BTreeMap<(Address, U256), SlotAccumulator>,
    deployed_codes_map: &mut BTreeMap<B256, Bytes>,
    arbos_touched: &mut BTreeSet<Address>,
) -> Result<(), NitroAdapterError> {
    for (idx, (tx, trace_entry)) in txs.iter().zip(traces.iter()).enumerate() {
        if let Some(trace_tx_hash) = trace_entry.tx_hash
            && trace_tx_hash != tx.hash
        {
            return Err(NitroAdapterError::Decode(format!(
                "prestateTracer txHash mismatch at index {idx} in block {block_hash:#x}: expected {:#x}, got {trace_tx_hash:#x}",
                tx.hash
            )));
        }
        if let Some(err_msg) = &trace_entry.error {
            return Err(NitroAdapterError::Decode(format!(
                "prestateTracer error on tx index {idx} in block {block_hash:#x}: {err_msg}"
            )));
        }
        let Some(frame) = &trace_entry.result else {
            return Err(NitroAdapterError::Decode(format!(
                "missing prestateTracer result on tx index {idx} ({:#x}) in block {block_hash:#x}",
                tx.hash
            )));
        };

        // Zero-allocation 2-pointer merge over sorted `BTreeMap` pre/post iterators.
        let mut pre_iter = frame.pre.iter().peekable();
        let mut post_iter = frame.post.iter().peekable();
        loop {
            let (addr, pre_opt, post_opt) = match (pre_iter.peek(), post_iter.peek()) {
                (Some(&(&pre_addr, _)), Some(&(&post_addr, _))) => match pre_addr.cmp(&post_addr) {
                    CmpOrdering::Less => {
                        let Some((&a, pre_state)) = pre_iter.next() else {
                            break;
                        };
                        (a, Some(pre_state), None)
                    }
                    CmpOrdering::Greater => {
                        let Some((&a, post_state)) = post_iter.next() else {
                            break;
                        };
                        (a, None, Some(post_state))
                    }
                    CmpOrdering::Equal => {
                        let (Some((&a, pre_state)), Some((_, post_state))) =
                            (pre_iter.next(), post_iter.next())
                        else {
                            break;
                        };
                        (a, Some(pre_state), Some(post_state))
                    }
                },
                (Some(_), None) => {
                    let Some((&a, pre_state)) = pre_iter.next() else {
                        break;
                    };
                    (a, Some(pre_state), None)
                }
                (None, Some(_)) => {
                    let Some((&a, post_state)) = post_iter.next() else {
                        break;
                    };
                    (a, None, Some(post_state))
                }
                (None, None) => break,
            };

            if is_arbos_precompile(addr) {
                arbos_touched.insert(addr);
            }
            let initial_lifecycle = if pre_opt.is_some() {
                AccountLifecycle::Existing
            } else {
                AccountLifecycle::Created
            };
            let acc = accounts
                .entry(addr)
                .or_insert_with(|| AccountAccumulator::new(initial_lifecycle));

            apply_account_prestate_step(addr, pre_opt, post_opt, acc, slots, deployed_codes_map);
        }
    }
    Ok(())
}

fn finalize_account_diffs(
    accounts: BTreeMap<Address, AccountAccumulator>,
) -> (Vec<AccountDiff>, Vec<StylusContractMutation>) {
    let mut account_diffs = Vec::new();
    let mut stylus_mutations = Vec::new();

    for (address, acc) in accounts {
        let status = acc.transition_kind();
        let prev_codehash = acc.prev_codehash.unwrap_or(KECCAK256_EMPTY);
        let next_codehash = acc.next_codehash.unwrap_or(prev_codehash);

        if let Some(bytecode_len) = acc.stylus_bytecode_len {
            stylus_mutations.push(StylusContractMutation {
                address,
                prev_codehash,
                next_codehash,
                bytecode_len,
                is_deployment: !acc.lifecycle.existed_initially()
                    || prev_codehash == KECCAK256_EMPTY,
            });
        }

        // Preserve TMPO19-13/19: only emit AccountDiff when lifecycle or header fields actually
        // changed; pure storage-only mutations in Geth diffMode omit balance/nonce/code and MUST
        // NOT synthesize a zeroed AccountDiff that would delete the contract in CoWStateDelta.
        let lifecycle_changed = !matches!(status, AccountTransitionKind::Changed);
        if lifecycle_changed || acc.header_mutated {
            let prev_balance = acc.prev_balance.unwrap_or(U256::ZERO);
            let next_balance = acc.next_balance.unwrap_or(prev_balance);
            let prev_nonce = acc.prev_nonce.unwrap_or(0);
            let next_nonce = acc.next_nonce.unwrap_or(prev_nonce);
            account_diffs.push(AccountDiff {
                address,
                status,
                prev_nonce,
                next_nonce,
                prev_balance,
                next_balance,
                prev_codehash,
                next_codehash,
            });
        }
    }
    (account_diffs, stylus_mutations)
}

fn extract_receipt_logs(
    block_number: u64,
    block_hash: B256,
    receipts: &[NitroRpcReceipt],
    arbos_touched: &mut BTreeSet<Address>,
) -> Result<Vec<CommittedReceiptLog>, NitroAdapterError> {
    let mut receipt_logs = Vec::new();
    for receipt in receipts {
        if receipt.block_hash != block_hash {
            return Err(NitroAdapterError::ContinuityMismatch {
                chain: Chain::ArbitrumOne,
                expected_block: block_number,
                observed_block: receipt.block_number,
                expected_parent: block_hash,
                observed_parent: receipt.block_hash,
            });
        }
        for log in &receipt.logs {
            if log.removed {
                continue;
            }
            if is_arbos_precompile(log.address) {
                arbos_touched.insert(log.address);
            }
            let mut topics: SmallVec<[B256; 4]> = SmallVec::new();
            for &topic in &log.topics {
                topics.push(topic);
            }
            receipt_logs.push(CommittedReceiptLog {
                block_number: log.block_number,
                tx_index: log.transaction_index,
                tx_hash: log.transaction_hash,
                log_index: log.log_index,
                address: log.address,
                topics,
                data: Bytes::clone(&log.data),
            });
        }
    }
    receipt_logs.sort_by_key(|log| (log.tx_index, log.log_index));
    Ok(receipt_logs)
}

fn apply_account_prestate_step(
    addr: Address,
    pre_opt: Option<&PrestateAccountState>,
    post_opt: Option<&PrestateAccountState>,
    acc: &mut AccountAccumulator,
    slots: &mut BTreeMap<(Address, U256), SlotAccumulator>,
    deployed_codes: &mut BTreeMap<B256, Bytes>,
) {
    let mut pre_code_hash: Option<B256> = None;
    if let Some(pre) = pre_opt {
        if let Some(bal) = pre.balance {
            acc.prev_balance.get_or_insert(bal);
            acc.next_balance.get_or_insert(bal);
        }
        if let Some(nonce) = pre.nonce {
            acc.prev_nonce.get_or_insert(nonce);
            acc.next_nonce.get_or_insert(nonce);
        }
        if let Some(code) = &pre.code
            && acc.prev_codehash.is_none()
        {
            let hash = code_bytes_hash(code);
            pre_code_hash = Some(hash);
            acc.prev_codehash = Some(hash);
            acc.next_codehash.get_or_insert(hash);
        }
    }

    match (pre_opt, post_opt) {
        (Some(pre), None) => {
            // Account destroyed (SELFDESTRUCT / EIP-161 clearing).
            acc.lifecycle = acc.lifecycle.on_destroy();
            acc.header_mutated = true;
            acc.next_balance = Some(U256::ZERO);
            acc.next_nonce = Some(0);
            acc.next_codehash = Some(KECCAK256_EMPTY);
            for (&slot, &pre_val) in &pre.storage {
                let entry = slots.entry((addr, slot)).or_insert(SlotAccumulator {
                    prev_value: pre_val,
                    next_value: pre_val,
                });
                entry.next_value = U256::ZERO;
            }
        }
        (pre_any, Some(post)) => {
            acc.lifecycle = acc.lifecycle.on_present();
            if let Some(bal) = post.balance {
                acc.prev_balance.get_or_insert(U256::ZERO);
                acc.next_balance = Some(bal);
                acc.header_mutated = true;
            }
            if let Some(nonce) = post.nonce {
                acc.prev_nonce.get_or_insert(0);
                acc.next_nonce = Some(nonce);
                acc.header_mutated = true;
            }
            if let Some(code) = &post.code {
                let unchanged_from_pre = pre_any
                    .and_then(|p| p.code.as_ref())
                    .is_some_and(|pre_code| pre_code == code);
                let hash = if unchanged_from_pre {
                    pre_code_hash
                        .or(acc.next_codehash)
                        .unwrap_or_else(|| code_bytes_hash(code))
                } else {
                    code_bytes_hash(code)
                };
                acc.prev_codehash.get_or_insert(KECCAK256_EMPTY);
                acc.next_codehash = Some(hash);
                acc.header_mutated = true;
                if !code.is_empty() {
                    if is_stylus_wasm_bytecode(code) {
                        acc.stylus_bytecode_len = Some(code.len());
                    }
                    deployed_codes
                        .entry(hash)
                        .or_insert_with(|| Bytes::clone(code));
                }
            }

            // Consolidate storage slots:
            // 1) Slots in pre.storage but absent from post.storage were cleared to ZERO.
            if let Some(pre) = pre_any {
                for (&slot, &pre_val) in &pre.storage {
                    let next_val = post.storage.get(&slot).copied().unwrap_or(U256::ZERO);
                    let entry = slots.entry((addr, slot)).or_insert(SlotAccumulator {
                        prev_value: pre_val,
                        next_value: pre_val,
                    });
                    entry.next_value = next_val;
                }
            }
            // 2) Slots present in post.storage that were absent from pre.storage transitioned from ZERO.
            for (&slot, &post_val) in &post.storage {
                let pre_has_slot = pre_any.is_some_and(|pre| pre.storage.contains_key(&slot));
                if !pre_has_slot {
                    let entry = slots.entry((addr, slot)).or_insert(SlotAccumulator {
                        prev_value: U256::ZERO,
                        next_value: U256::ZERO,
                    });
                    entry.next_value = post_val;
                }
            }
        }
        (None, None) => {}
    }
}

fn code_bytes_hash(code: &[u8]) -> B256 {
    if code.is_empty() {
        KECCAK256_EMPTY
    } else {
        keccak256(code)
    }
}

/// Reconstructs and `keccak256`-verifies the signed EIP-2718 raw transaction envelope for `tx`
/// (`D2-15`), NEVER substituting raw calldata (`tx.input`).
///
/// Returns `Ok(Some(bytes))` if `tx.raw` was provided and hash-verified OR if standard Ethereum
/// typed fields (`0x00..=0x04`) reconstructed a hash-verified envelope. Returns `Ok(None)` when
/// an RPC fallback (`eth_getRawTransactionByHash`) is required (e.g., Arbitrum system tx types
/// `0x64..=0x6b` or partial block JSON lacking signature fields).
///
/// # Errors
///
/// Returns [`NitroAdapterError::Decode`] (`E9007`) if `tx.raw` is empty or fails `keccak256` hash
/// verification, or if reconstructed typed EIP-2718 bytes do not match `tx.hash`.
pub fn reconstruct_signed_eip2718_envelope(
    tx: &NitroRpcTransaction,
) -> Result<Option<Bytes>, NitroAdapterError> {
    if let Some(raw) = &tx.raw {
        if raw.is_empty() {
            return Err(NitroAdapterError::Decode(format!(
                "tx {:#x} carries empty raw EIP-2718 envelope",
                tx.hash
            )));
        }
        let computed = keccak256(raw.as_ref());
        if computed != tx.hash {
            return Err(NitroAdapterError::Decode(format!(
                "tx {:#x} raw EIP-2718 hash mismatch: computed {computed:#x}",
                tx.hash
            )));
        }
        return Ok(Some(Bytes::clone(raw)));
    }

    let tx_type = tx.tx_type.unwrap_or(0);
    if is_arbitrum_system_tx_type(tx_type) {
        return Ok(None);
    }

    let encoded = match tx_type {
        0x00 => reconstruct_legacy_envelope(tx),
        0x01 => reconstruct_eip2930_envelope(tx),
        0x02 => reconstruct_eip1559_envelope(tx),
        0x03 => reconstruct_eip4844_envelope(tx),
        0x04 => reconstruct_eip7702_envelope(tx),
        _ => return Ok(None),
    };
    let Some(bytes) = encoded else {
        return Ok(None);
    };
    let computed = keccak256(&bytes);
    if computed != tx.hash {
        return Err(NitroAdapterError::Decode(format!(
            "reconstructed EIP-2718 tx hash mismatch for {:#x}: computed {computed:#x}",
            tx.hash
        )));
    }
    Ok(Some(Bytes::from(bytes)))
}

fn reconstruct_legacy_envelope(tx: &NitroRpcTransaction) -> Option<Vec<u8>> {
    let nonce = tx.nonce?;
    let gas_limit = tx.gas?;
    let gas_price = tx.gas_price?;
    let value = tx.value?;
    let r = tx.r?;
    let s = tx.s?;
    let v = tx.v?;
    let (chain_id, y_parity) = if v >= 35 {
        let adjusted = v.checked_sub(35)?;
        (Some(adjusted / 2), (adjusted % 2) == 1)
    } else if v == 27 || v == 28 {
        (None, v == 28)
    } else {
        return None;
    };
    let inner = TxLegacy {
        chain_id,
        nonce,
        gas_price,
        gas_limit,
        to: tx.to.map_or(TxKind::Create, TxKind::Call),
        value,
        input: Bytes::clone(&tx.input),
    };
    let env = TxEnvelope::Legacy(Signed::new_unhashed(inner, Signature::new(r, s, y_parity)));
    Some(env.encoded_2718())
}

fn reconstruct_eip2930_envelope(tx: &NitroRpcTransaction) -> Option<Vec<u8>> {
    let inner = TxEip2930 {
        chain_id: tx.chain_id.unwrap_or(Chain::ArbitrumOne.chain_id().0),
        nonce: tx.nonce?,
        gas_price: tx.gas_price?,
        gas_limit: tx.gas?,
        to: tx.to.map_or(TxKind::Create, TxKind::Call),
        value: tx.value?,
        access_list: build_alloy_access_list(tx.access_list.as_deref()),
        input: Bytes::clone(&tx.input),
    };
    let sig = Signature::new(tx.r?, tx.s?, resolve_typed_y_parity(tx)?);
    Some(TxEnvelope::Eip2930(Signed::new_unhashed(inner, sig)).encoded_2718())
}

fn reconstruct_eip1559_envelope(tx: &NitroRpcTransaction) -> Option<Vec<u8>> {
    let inner = TxEip1559 {
        chain_id: tx.chain_id.unwrap_or(Chain::ArbitrumOne.chain_id().0),
        nonce: tx.nonce?,
        gas_limit: tx.gas?,
        max_fee_per_gas: tx.max_fee_per_gas?,
        max_priority_fee_per_gas: tx.max_priority_fee_per_gas?,
        to: tx.to.map_or(TxKind::Create, TxKind::Call),
        value: tx.value?,
        access_list: build_alloy_access_list(tx.access_list.as_deref()),
        input: Bytes::clone(&tx.input),
    };
    let sig = Signature::new(tx.r?, tx.s?, resolve_typed_y_parity(tx)?);
    Some(TxEnvelope::Eip1559(Signed::new_unhashed(inner, sig)).encoded_2718())
}

fn reconstruct_eip4844_envelope(tx: &NitroRpcTransaction) -> Option<Vec<u8>> {
    let mut blob_hashes = Vec::new();
    if let Some(src) = &tx.blob_versioned_hashes {
        blob_hashes.extend_from_slice(src);
    }
    let inner = TxEip4844 {
        chain_id: tx.chain_id.unwrap_or(Chain::ArbitrumOne.chain_id().0),
        nonce: tx.nonce?,
        gas_limit: tx.gas?,
        max_fee_per_gas: tx.max_fee_per_gas?,
        max_priority_fee_per_gas: tx.max_priority_fee_per_gas?,
        to: tx.to?,
        value: tx.value?,
        access_list: build_alloy_access_list(tx.access_list.as_deref()),
        blob_versioned_hashes: blob_hashes,
        max_fee_per_blob_gas: tx.max_fee_per_blob_gas?,
        input: Bytes::clone(&tx.input),
    };
    let sig = Signature::new(tx.r?, tx.s?, resolve_typed_y_parity(tx)?);
    Some(TxEnvelope::Eip4844(Signed::new_unhashed(inner.into(), sig)).encoded_2718())
}

fn reconstruct_eip7702_envelope(tx: &NitroRpcTransaction) -> Option<Vec<u8>> {
    let auth_items = tx.authorization_list.as_deref()?;
    let mut auth_list = Vec::with_capacity(auth_items.len());
    for item in auth_items {
        let auth = Authorization {
            chain_id: item.chain_id.unwrap_or(U256::ZERO),
            address: item.address,
            nonce: item.nonce,
        };
        auth_list.push(SignedAuthorization::new_unchecked(
            auth,
            item.y_parity?,
            item.r?,
            item.s?,
        ));
    }
    let inner = TxEip7702 {
        chain_id: tx.chain_id.unwrap_or(Chain::ArbitrumOne.chain_id().0),
        nonce: tx.nonce?,
        gas_limit: tx.gas?,
        max_fee_per_gas: tx.max_fee_per_gas?,
        max_priority_fee_per_gas: tx.max_priority_fee_per_gas?,
        to: tx.to?,
        value: tx.value?,
        access_list: build_alloy_access_list(tx.access_list.as_deref()),
        authorization_list: auth_list,
        input: Bytes::clone(&tx.input),
    };
    let sig = Signature::new(tx.r?, tx.s?, resolve_typed_y_parity(tx)?);
    Some(TxEnvelope::Eip7702(Signed::new_unhashed(inner, sig)).encoded_2718())
}

fn resolve_typed_y_parity(tx: &NitroRpcTransaction) -> Option<bool> {
    if let Some(yp) = tx.y_parity {
        return match yp {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
    }
    match tx.v? {
        0 | 27 => Some(false),
        1 | 28 => Some(true),
        _ => None,
    }
}

fn build_alloy_access_list(items: Option<&[NitroRpcAccessListItem]>) -> AccessList {
    let Some(list) = items else {
        return AccessList::default();
    };
    let mut out = Vec::with_capacity(list.len());
    for entry in list {
        let mut storage_keys = Vec::with_capacity(entry.storage_keys.len());
        storage_keys.extend_from_slice(&entry.storage_keys);
        out.push(AccessListItem {
            address: entry.address,
            storage_keys,
        });
    }
    AccessList(out)
}

/// Builds a [`CanonicalBlockFrame`] from a fetched [`NitroRpcBlock`] and its verified receipts.
///
/// Enforces fail-closed completeness (`D2-15` & `D2-16`):
/// - Every transaction must have a real hash-verified EIP-2718 raw envelope (from `tx.raw` or
///   reconstructed from typed fields — NEVER substituted with `tx.input` calldata!).
/// - Every transaction must have a unique matching receipt in the same block with an explicit
///   `status` (`0` or `1`) and matching `transaction_index`.
///
/// # Errors
///
/// Returns [`NitroAdapterError::Decode`] (`E9007`) or [`NitroAdapterError::ContinuityMismatch`]
/// (`E9003`) if receipts are missing/mismatched or any transaction lacks a valid EIP-2718 envelope.
pub fn build_canonical_block_frame(
    block: &NitroRpcBlock,
    receipts: &[NitroRpcReceipt],
) -> Result<CanonicalBlockFrame, NitroAdapterError> {
    if receipts.len() != block.transactions.len() {
        return Err(NitroAdapterError::Decode(format!(
            "incomplete block receipts for block {} ({:#x}): got {} receipts for {} txs",
            block.number,
            block.hash,
            receipts.len(),
            block.transactions.len()
        )));
    }
    let mut receipt_by_hash: HashMap<B256, &NitroRpcReceipt> =
        HashMap::with_capacity(receipts.len());
    for receipt in receipts {
        if receipt.block_hash != block.hash || receipt.block_number != block.number {
            return Err(NitroAdapterError::ContinuityMismatch {
                chain: Chain::ArbitrumOne,
                expected_block: block.number,
                observed_block: receipt.block_number,
                expected_parent: block.hash,
                observed_parent: receipt.block_hash,
            });
        }
        if receipt_by_hash
            .insert(receipt.transaction_hash, receipt)
            .is_some()
        {
            return Err(NitroAdapterError::Decode(format!(
                "duplicate receipt for tx {:#x} in block {}",
                receipt.transaction_hash, block.number
            )));
        }
    }

    let mut committed_txs = Vec::with_capacity(block.transactions.len());
    for (idx, tx) in block.transactions.iter().enumerate() {
        let tx_index = match tx.transaction_index {
            Some(i) => i,
            None => u32::try_from(idx).map_err(|_| {
                NitroAdapterError::Decode("block transaction index exceeds u32".to_owned())
            })?,
        };
        let Some(receipt) = receipt_by_hash.get(&tx.hash).copied() else {
            return Err(NitroAdapterError::Decode(format!(
                "missing receipt for tx {:#x} in block {}",
                tx.hash, block.number
            )));
        };
        if receipt.transaction_index != tx_index {
            return Err(NitroAdapterError::Decode(format!(
                "receipt transaction_index {} != tx_index {tx_index} for tx {:#x}",
                receipt.transaction_index, tx.hash
            )));
        }
        let status_code = match receipt.status {
            Some(0) => TxExecutionStatus::Reverted,
            Some(1) => TxExecutionStatus::Succeeded,
            other => {
                return Err(NitroAdapterError::Decode(format!(
                    "missing or invalid receipt status {other:?} for tx {:#x}",
                    tx.hash
                )));
            }
        };
        let raw_eip2718 = reconstruct_signed_eip2718_envelope(tx)?.ok_or_else(|| {
            NitroAdapterError::Decode(format!(
                "tx {:#x} missing raw EIP-2718 envelope and complete typed signing fields",
                tx.hash
            ))
        })?;
        committed_txs.push(RawCommittedTx {
            tx_index,
            tx_hash: tx.hash,
            sender: tx.from,
            to: tx.to,
            raw_eip2718,
            status_code,
            gas_used: receipt.gas_used,
        });
    }

    Ok(CanonicalBlockFrame {
        header: block.to_block_ref(),
        base_fee_per_gas: block.base_fee_per_gas.unwrap_or(0),
        excess_blob_gas: block.excess_blob_gas,
        prevrandao: block.mix_hash.unwrap_or(B256::ZERO),
        timestamp_ms: block.timestamp.checked_mul(1_000),
        transactions: committed_txs,
    })
}

/// Consolidates multiple ascending block [`BundleDiffView`]s (e.g., replacement branch during a
/// canonical reorg) into one unified [`BundleDiffView`].
#[must_use]
pub fn merge_bundle_diffs(diffs: Vec<BundleDiffView>) -> BundleDiffView {
    let mut iter = diffs.into_iter();
    let Some(mut merged) = iter.next() else {
        return BundleDiffView::default();
    };
    let mut seen_codes: BTreeSet<B256> = merged.deployed_codes.iter().map(|c| c.codehash).collect();
    for next in iter {
        merged.account_diffs.extend(next.account_diffs);
        merged.storage_diffs.extend(next.storage_diffs);
        for code in next.deployed_codes {
            if seen_codes.insert(code.codehash) {
                merged.deployed_codes.push(code);
            }
        }
        merged.receipt_logs.extend(next.receipt_logs);
    }
    merged
}

// =================================================================================================
// NitroCanonicalReconciler (CanonicalCommitted & CanonicalReorged Emitter)
// =================================================================================================

/// Stateful local Arbitrum Nitro canonical block reconciler.
///
/// Maintains a bounded canonical block window to emit normalized
/// [`ChainFeedEvent::CanonicalCommitted`] and [`ChainFeedEvent::CanonicalReorged`] events into
/// `hpm-exex-core`.
#[derive(Debug)]
pub struct NitroCanonicalReconciler {
    rpc: NitroRpcClient,
    max_reorg_depth: usize,
    canonical_window: VecDeque<BlockRef>,
}

impl NitroCanonicalReconciler {
    /// Creates a new [`NitroCanonicalReconciler`] backed by local `rpc`.
    #[must_use]
    pub fn new(rpc: NitroRpcClient, max_reorg_depth: usize) -> Self {
        let cap = max_reorg_depth.max(1);
        Self {
            rpc,
            max_reorg_depth: cap,
            canonical_window: VecDeque::with_capacity(cap),
        }
    }

    /// Borrows the underlying [`NitroRpcClient`].
    #[must_use]
    pub const fn rpc(&self) -> &NitroRpcClient {
        &self.rpc
    }

    /// Returns the currently tracked canonical tip [`BlockRef`], if anchored.
    #[must_use]
    pub fn tip(&self) -> Option<BlockRef> {
        self.canonical_window.back().copied()
    }

    /// Seeds the reconciler's canonical window with an already-verified tip [`BlockRef`].
    pub fn seed_canonical_tip(&mut self, tip: BlockRef) {
        self.canonical_window.clear();
        self.canonical_window.push_back(tip);
    }

    /// Reconciles one canonical Arbitrum One block by `block_hash` using local Nitro JSON-RPC
    /// (`eth_getBlockByHash` + `eth_getBlockReceipts` + `debug_traceBlockByHash(prestateTracer)`).
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError`] (`E9003` or `E9007`) on hash mismatch, receipt mismatch,
    /// tracer error, or RPC failure.
    pub async fn reconcile_block(
        &self,
        block_hash: B256,
    ) -> Result<ReconciledBlock, NitroAdapterError> {
        let (mut block, receipts, traces) = tokio::try_join!(
            self.rpc.get_block_by_hash(block_hash),
            self.rpc.get_block_receipts(block_hash),
            self.rpc.debug_trace_block_prestate_diff(block_hash),
        )?;

        // D2-15: Ensure every tx carries a real hash-verified EIP-2718 raw envelope via typed
        // reconstruction or `eth_getRawTransactionByHash` fallback (never substituting `tx.input`).
        for tx in &mut block.transactions {
            if reconstruct_signed_eip2718_envelope(tx)?.is_none() {
                let raw = self.rpc.get_raw_transaction_by_hash(tx.hash).await?;
                tx.raw = Some(raw);
            }
        }

        let frame = build_canonical_block_frame(&block, &receipts)?;
        let (diff, summary) = convert_prestate_traces_to_bundle_diff(
            block.number,
            block.hash,
            &block.transactions,
            &receipts,
            &traces,
        )?;
        Ok(ReconciledBlock {
            frame,
            diff,
            summary,
        })
    }

    /// Reconciles `block_hash`, checks continuity against the retained canonical window, and emits:
    /// - `Ok(None)` for idempotent duplicate heads / already-committed canonical blocks (`D2-17`).
    /// - `Ok(Some((ChainFeedEvent::CanonicalCommitted, summary)))` for single-block advances AND
    ///   contiguous multi-block forward catch-up batches where the current tip is a direct ancestor.
    /// - `Ok(Some((ChainFeedEvent::CanonicalReorged, summary)))` ONLY when at least one previously
    ///   committed canonical block was actually orphaned (`!reverted_blocks.is_empty()`).
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::ContinuityMismatch`] (`E9003`) if `block_hash` cannot be
    /// linked back to a retained canonical ancestor within `max_reorg_depth`, or RPC/decode errors.
    pub async fn reconcile_and_build_event(
        &mut self,
        block_hash: B256,
    ) -> Result<Option<(ChainFeedEvent, ReconciliationSummary)>, NitroAdapterError> {
        // D2-17: Exact duplicate head or already-committed canonical block -> idempotent no-op!
        if self.canonical_window.iter().any(|b| b.hash == block_hash) {
            return Ok(None);
        }

        let reconciled = self.reconcile_block(block_hash).await?;
        let target_ref = reconciled.frame.header;

        let Some(current_tip) = self.canonical_window.back().copied() else {
            self.push_canonical_ref(target_ref);
            let event = ChainFeedEvent::CanonicalCommitted {
                chain: Chain::ArbitrumOne,
                blocks: vec![reconciled.frame],
                diff: Arc::new(reconciled.diff),
            };
            return Ok(Some((event, reconciled.summary)));
        };

        if target_ref.number == current_tip.number && target_ref.hash == current_tip.hash {
            return Ok(None);
        }

        // Fast path: contiguous child of current canonical tip.
        let expected_next = current_tip.number.saturating_add(1);
        if target_ref.number == expected_next && target_ref.parent_hash == current_tip.hash {
            self.push_canonical_ref(target_ref);
            let event = ChainFeedEvent::CanonicalCommitted {
                chain: Chain::ArbitrumOne,
                blocks: vec![reconciled.frame],
                diff: Arc::new(reconciled.diff),
            };
            return Ok(Some((event, reconciled.summary)));
        }

        // Ancestry walk: locate common ancestor inside canonical_window (supports BOTH forward
        // multi-block catch-up batches AND genuine reorgs!).
        let (ancestor_idx, mut branch_reversed) = self
            .walk_to_common_ancestor(reconciled, current_tip, expected_next)
            .await?;
        self.apply_ancestor_branch(ancestor_idx, &mut branch_reversed)
    }

    async fn walk_to_common_ancestor(
        &self,
        reconciled: ReconciledBlock,
        current_tip: BlockRef,
        expected_next: u64,
    ) -> Result<(usize, Vec<ReconciledBlock>), NitroAdapterError> {
        let target_ref = reconciled.frame.header;
        let mut branch_reversed = vec![reconciled];
        let mut cursor_parent = target_ref.parent_hash;
        let mut common_ancestor_pos = self
            .canonical_window
            .iter()
            .position(|b| b.hash == cursor_parent);

        while common_ancestor_pos.is_none() && branch_reversed.len() < self.max_reorg_depth {
            let parent_reconciled = self.reconcile_block(cursor_parent).await?;
            cursor_parent = parent_reconciled.frame.header.parent_hash;
            branch_reversed.push(parent_reconciled);
            common_ancestor_pos = self
                .canonical_window
                .iter()
                .position(|b| b.hash == cursor_parent);
        }

        let Some(ancestor_idx) = common_ancestor_pos else {
            return Err(NitroAdapterError::ContinuityMismatch {
                chain: Chain::ArbitrumOne,
                expected_block: expected_next,
                observed_block: target_ref.number,
                expected_parent: current_tip.hash,
                observed_parent: target_ref.parent_hash,
            });
        };
        Ok((ancestor_idx, branch_reversed))
    }

    fn apply_ancestor_branch(
        &mut self,
        ancestor_idx: usize,
        branch_reversed: &mut Vec<ReconciledBlock>,
    ) -> Result<Option<(ChainFeedEvent, ReconciliationSummary)>, NitroAdapterError> {
        let keep_len = ancestor_idx.saturating_add(1);
        let mut reverted_blocks = Vec::new();
        while self.canonical_window.len() > keep_len {
            if let Some(popped) = self.canonical_window.pop_back() {
                reverted_blocks.push(popped);
            }
        }
        reverted_blocks.reverse();

        branch_reversed.reverse();
        let mut committed_blocks = Vec::with_capacity(branch_reversed.len());
        let mut diffs = Vec::with_capacity(branch_reversed.len());
        let mut tip_summary = None;

        for blk in branch_reversed.drain(..) {
            self.push_canonical_ref(blk.frame.header);
            committed_blocks.push(blk.frame);
            diffs.push(blk.diff);
            tip_summary = Some(blk.summary);
        }

        let merged_diff = merge_bundle_diffs(diffs);
        let summary = tip_summary.ok_or_else(|| {
            NitroAdapterError::Decode("empty replacement branch during Nitro reorg".to_owned())
        })?;
        // D2-17: Forward catch-up where `current_tip` is a direct ancestor (`reverted_blocks` is
        // empty) MUST emit `CanonicalCommitted` in ascending order, NEVER `CanonicalReorged`!
        let event = if reverted_blocks.is_empty() {
            ChainFeedEvent::CanonicalCommitted {
                chain: Chain::ArbitrumOne,
                blocks: committed_blocks,
                diff: Arc::new(merged_diff),
            }
        } else {
            ChainFeedEvent::CanonicalReorged {
                chain: Chain::ArbitrumOne,
                reverted_blocks,
                committed_blocks,
                new_diff: Arc::new(merged_diff),
            }
        };
        Ok(Some((event, summary)))
    }

    fn push_canonical_ref(&mut self, block: BlockRef) {
        if self.canonical_window.len() >= self.max_reorg_depth {
            let _ = self.canonical_window.pop_front();
        }
        self.canonical_window.push_back(block);
    }
}

// =================================================================================================
// NitroRpcStateBridge (Serves hpm_exex_core::NitroStateHandle / CanonicalStateReader::NitroLocalIpc)
// =================================================================================================

/// RAII handle owning the background worker thread serving a [`NitroStateHandle`].
///
/// When all [`NitroStateHandle`] clones are dropped, the request channel closes and the worker
/// thread exits cleanly.
#[derive(Debug)]
pub struct NitroStateBridgeGuard {
    worker: Option<JoinHandle<()>>,
}

impl NitroStateBridgeGuard {
    /// Waits for the state-bridge worker thread to exit after the associated [`NitroStateHandle`]
    /// has been dropped.
    pub fn join(mut self) {
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for NitroStateBridgeGuard {
    fn drop(&mut self) {
        // Worker exits automatically once all NitroStateHandle senders are dropped.
        if let Some(handle) = self.worker.take()
            && handle.is_finished()
        {
            let _ = handle.join();
        }
    }
}

/// Bridges synchronous [`NitroStateHandle`] requests to local pinned Nitro JSON-RPC.
///
/// Enables `CanonicalStateReader::NitroLocalIpc` to back `StateOverlayStack` and
/// `Evm2ReplaySession` end-to-end without third-party RPC dependencies.
#[derive(Debug)]
pub struct NitroRpcStateBridge;

impl NitroRpcStateBridge {
    /// Spawns a dedicated background worker thread with its own lightweight `current_thread` Tokio
    /// runtime serving [`StateReadRequest`]s pinned to `(block_number, block_hash)` over local
    /// `rpc`.
    ///
    /// Pre-seeds `seeded_codes` (e.g., from [`BundleDiffView::deployed_codes`], including Stylus
    /// `0xEFF000` programs) into the bridge's `code_by_hash` lookup table so `TMPO19-29`
    /// `code_by_hash` queries resolve immediately without extra RPC calls.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] (`E9007`) if spawning the worker OS thread fails.
    pub fn spawn(
        rpc: &NitroRpcClient,
        block_number: u64,
        block_hash: B256,
        channel_capacity: usize,
        seeded_codes: Vec<DeployedCodeDiff>,
    ) -> Result<(NitroStateHandle, NitroStateBridgeGuard), NitroAdapterError> {
        let bridge_rpc = rpc.with_isolated_pool()?;
        let cap = if channel_capacity == 0 {
            DEFAULT_STATE_CHANNEL_CAPACITY
        } else {
            channel_capacity
        };
        let (handle, rx) =
            NitroStateHandle::channel_pair(Chain::ArbitrumOne, block_number, block_hash, cap);

        let worker = thread::Builder::new()
            .name("hpm-nitro-state-bridge".to_owned())
            .spawn(move || {
                serve_state_bridge_loop(bridge_rpc, block_number, block_hash, rx, seeded_codes);
            })
            .map_err(|err| NitroAdapterError::RpcTransport {
                method: "state_bridge_spawn",
                detail: format!("failed to spawn Nitro state bridge worker thread: {err}"),
            })?;

        Ok((
            handle,
            NitroStateBridgeGuard {
                worker: Some(worker),
            },
        ))
    }
}

/// Maximum concurrent RPC reads multiplexed by [`NitroRpcStateBridge`].
const NITRO_BRIDGE_MAX_IN_FLIGHT: usize = 8;

fn serve_state_bridge_loop(
    rpc: NitroRpcClient,
    block_number: u64,
    block_hash: B256,
    rx: mpsc::Receiver<StateReadRequest>,
    seeded_codes: Vec<DeployedCodeDiff>,
) {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        tracing::error!(
            block_number,
            block_hash = %block_hash,
            "failed to build local Tokio runtime for NitroRpcStateBridge"
        );
        return;
    };

    let mut code_map: HashMap<B256, Bytes> = HashMap::with_capacity(seeded_codes.len());
    for deployed in seeded_codes {
        if !deployed.bytecode.is_empty() {
            code_map.insert(deployed.codehash, deployed.bytecode);
        }
    }
    let code_index = Arc::new(tokio::sync::RwLock::new(code_map));
    let rpc = Arc::new(rpc);
    let semaphore = Arc::new(tokio::sync::Semaphore::new(NITRO_BRIDGE_MAX_IN_FLIGHT));

    rt.block_on(async move {
        let (async_tx, mut async_rx) =
            tokio::sync::mpsc::channel::<StateReadRequest>(DEFAULT_STATE_CHANNEL_CAPACITY);
        let forwarder = tokio::task::spawn_blocking(move || {
            while let Ok(req) = rx.recv() {
                if async_tx.blocking_send(req).is_err() {
                    break;
                }
            }
        });

        let mut in_flight: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        while let Some(request) = async_rx.recv().await {
            while in_flight.try_join_next().is_some() {}
            match request {
                StateReadRequest::CodeByHash { code_hash, reply } => {
                    let res = resolve_code_by_hash_shared(code_hash, &code_index).await;
                    let _ = reply.send(res);
                }
                StateReadRequest::BlockHash { number, reply } if number == block_number => {
                    let _ = reply.send(Ok(block_hash));
                }
                StateReadRequest::BasicAccount { address, reply } => {
                    let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
                        break;
                    };
                    let rpc_task = Arc::clone(&rpc);
                    let code_task = Arc::clone(&code_index);
                    in_flight.spawn(async move {
                        let _permit = permit;
                        let res =
                            fetch_basic_account_pinned(&rpc_task, address, block_hash, &code_task)
                                .await;
                        let _ = reply.send(res);
                    });
                }
                StateReadRequest::StorageAt {
                    address,
                    slot,
                    reply,
                } => {
                    let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
                        break;
                    };
                    let rpc_task = Arc::clone(&rpc);
                    in_flight.spawn(async move {
                        let _permit = permit;
                        let res = rpc_task
                            .get_storage_at_pinned(address, slot, block_hash)
                            .await
                            .map_err(|err| map_rpc_to_sim_error(block_hash, &err));
                        let _ = reply.send(res);
                    });
                }
                StateReadRequest::BlockHash { number, reply } => {
                    let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
                        break;
                    };
                    let rpc_task = Arc::clone(&rpc);
                    in_flight.spawn(async move {
                        let _permit = permit;
                        let res = fetch_block_hash(&rpc_task, number, block_hash).await;
                        let _ = reply.send(res);
                    });
                }
            }
        }

        while in_flight.join_next().await.is_some() {}
        let _ = forwarder.await;
    });
}

async fn fetch_basic_account_pinned(
    rpc: &NitroRpcClient,
    address: Address,
    block_hash: B256,
    code_index: &tokio::sync::RwLock<HashMap<B256, Bytes>>,
) -> Result<Option<SimAccountInfo>, SimError> {
    let (balance, nonce, code) = tokio::try_join!(
        rpc.get_balance_pinned(address, block_hash),
        rpc.get_nonce_pinned(address, block_hash),
        rpc.get_code_pinned(address, block_hash),
    )
    .map_err(|err| map_rpc_to_sim_error(block_hash, &err))?;

    // TMPO19-13 / TMPO19-19: absent/empty account MUST return Ok(None), never Some(empty).
    if balance.is_zero() && nonce == 0 && code.is_empty() {
        return Ok(None);
    }

    let (code_hash, sim_code) = if code.is_empty() {
        (KECCAK256_EMPTY, None)
    } else {
        let hash = keccak256(&code);
        code_index.write().await.insert(hash, Bytes::clone(&code));
        let bytecode = SimBytecode::from_stored(code);
        bytecode.seed_hash(hash);
        (hash, Some(bytecode))
    };

    Ok(Some(SimAccountInfo::new(
        balance, nonce, code_hash, sim_code,
    )))
}

async fn resolve_code_by_hash_shared(
    code_hash: B256,
    code_index: &tokio::sync::RwLock<HashMap<B256, Bytes>>,
) -> Result<SimBytecode, SimError> {
    if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
        return Ok(SimBytecode::empty());
    }
    let guard = code_index.read().await;
    let Some(raw) = guard.get(&code_hash) else {
        return Err(SimError::MissingWitness {
            key: format!("nitro_code_by_hash:{code_hash:#x}"),
        });
    };
    let bytecode = SimBytecode::from_stored(Bytes::clone(raw));
    bytecode.seed_hash(code_hash);
    Ok(bytecode)
}

async fn fetch_block_hash(
    rpc: &NitroRpcClient,
    number: u64,
    pinned_block_hash: B256,
) -> Result<B256, SimError> {
    let header = rpc
        .get_block_header_by_number(number)
        .await
        .map_err(|err| map_rpc_to_sim_error(pinned_block_hash, &err))?;
    header
        .map(|h| h.hash)
        .ok_or_else(|| SimError::MissingWitness {
            key: format!("nitro_block_hash:{number}"),
        })
}

fn map_rpc_to_sim_error(block_hash: B256, err: &NitroAdapterError) -> SimError {
    SimError::RpcUnavailable {
        chain: Chain::ArbitrumOne,
        block_hash,
        reason: err.to_string(),
    }
}

// =================================================================================================
// Hex & Flexible Integer Deserializers (Zero Panics, Zero Floats)
// =================================================================================================

struct HexU64(u64);

impl<'de> Deserialize<'de> for HexU64 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_hex_u64(deserializer).map(Self)
    }
}

struct HexU256(U256);

impl<'de> Deserialize<'de> for HexU256 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct HexU256Visitor;

        impl de::Visitor<'_> for HexU256Visitor {
            type Value = HexU256;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("hex or decimal U256 string or integer")
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(HexU256(U256::from(value)))
            }

            fn visit_u128<E: de::Error>(self, value: u128) -> Result<Self::Value, E> {
                Ok(HexU256(U256::from(value)))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                parse_u256_str(value).map(HexU256).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(HexU256Visitor)
    }
}

struct HexU128(u128);

impl<'de> Deserialize<'de> for HexU128 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct HexU128Visitor;

        impl de::Visitor<'_> for HexU128Visitor {
            type Value = HexU128;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("hex or decimal u128 string or integer")
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(HexU128(u128::from(value)))
            }

            fn visit_u128<E: de::Error>(self, value: u128) -> Result<Self::Value, E> {
                Ok(HexU128(value))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                parse_u128_hex_or_dec(value).map(HexU128).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(HexU128Visitor)
    }
}

fn parse_u64_hex_or_dec(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if let Some(hex_digits) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex_digits.is_empty() {
            return Ok(0);
        }
        u64::from_str_radix(hex_digits, 16).map_err(|err| format!("invalid hex u64 '{raw}': {err}"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|err| format!("invalid decimal u64 '{raw}': {err}"))
    }
}

fn parse_u128_hex_or_dec(raw: &str) -> Result<u128, String> {
    let trimmed = raw.trim();
    if let Some(hex_digits) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex_digits.is_empty() {
            return Ok(0);
        }
        u128::from_str_radix(hex_digits, 16)
            .map_err(|err| format!("invalid hex u128 '{raw}': {err}"))
    } else {
        trimmed
            .parse::<u128>()
            .map_err(|err| format!("invalid decimal u128 '{raw}': {err}"))
    }
}

fn parse_u256_str(raw: &str) -> Result<U256, String> {
    let trimmed = raw.trim();
    if let Some(hex_digits) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex_digits.is_empty() {
            return Ok(U256::ZERO);
        }
        U256::from_str_radix(hex_digits, 16)
            .map_err(|err| format!("invalid hex U256 '{raw}': {err}"))
    } else {
        U256::from_str_radix(trimmed, 10)
            .map_err(|err| format!("invalid decimal U256 '{raw}': {err}"))
    }
}

fn deserialize_hex_u64<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    struct HexU64Visitor;

    impl de::Visitor<'_> for HexU64Visitor {
        type Value = u64;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("hex or decimal u64 string or integer")
        }

        fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
            Ok(value)
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            parse_u64_hex_or_dec(value).map_err(E::custom)
        }
    }

    deserializer.deserialize_any(HexU64Visitor)
}

fn deserialize_hex_u32<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    let v = deserialize_hex_u64(deserializer)?;
    u32::try_from(v).map_err(de::Error::custom)
}

fn deserialize_opt_hex_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<HexU64>::deserialize(deserializer)?.map(|v| v.0))
}

fn deserialize_opt_hex_u32<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(v) = deserialize_opt_hex_u64(deserializer)? else {
        return Ok(None);
    };
    u32::try_from(v).map(Some).map_err(de::Error::custom)
}

fn deserialize_opt_hex_u8<'de, D>(deserializer: D) -> Result<Option<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(v) = deserialize_opt_hex_u64(deserializer)? else {
        return Ok(None);
    };
    u8::try_from(v).map(Some).map_err(de::Error::custom)
}

fn deserialize_opt_hex_u128<'de, D>(deserializer: D) -> Result<Option<u128>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<HexU128>::deserialize(deserializer)?.map(|v| v.0))
}

fn deserialize_opt_u64_flexible<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_opt_hex_u64(deserializer)
}

fn deserialize_opt_u256_flexible<'de, D>(deserializer: D) -> Result<Option<U256>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<HexU256>::deserialize(deserializer)?.map(|v| v.0))
}

fn deserialize_storage_map<'de, D>(deserializer: D) -> Result<BTreeMap<U256, U256>, D::Error>
where
    D: Deserializer<'de>,
{
    struct StorageMapVisitor;

    impl<'de> de::Visitor<'de> for StorageMapVisitor {
        type Value = BTreeMap<U256, U256>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("optional map of hex/decimal U256 storage slots to values")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(BTreeMap::new())
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(BTreeMap::new())
        }

        fn visit_some<D2: Deserializer<'de>>(
            self,
            deserializer: D2,
        ) -> Result<Self::Value, D2::Error> {
            deserializer.deserialize_map(self)
        }

        fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut out = BTreeMap::new();
            while let Some((k, v)) = map.next_entry::<HexU256, HexU256>()? {
                out.insert(k.0, v.0);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_option(StorageMapVisitor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpm_domain::DiagCode;
    use hpm_sim::{
        LayeredOverlayDb, OfflineWitnessDb, OfflineWitnessSnapshot, SimStateRead, WitnessMissPolicy,
    };

    #[test]
    fn enforces_adr001_self_hosted_nitro_endpoint_guard() {
        let local_ws = Url::parse("ws://127.0.0.1:9642").expect("local ws");
        assert!(
            validate_local_nitro_ws_url(&local_ws, &NitroEndpointPolicy::LoopbackOrClusterInternal)
                .is_ok()
        );

        let cluster_rpc =
            Url::parse("http://nitro-arb1.hpm.svc.cluster.local:8547").expect("cluster rpc");
        assert!(
            validate_local_nitro_rpc_url(
                &cluster_rpc,
                &NitroEndpointPolicy::LoopbackOrClusterInternal
            )
            .is_ok()
        );

        let third_party = Url::parse("https://mock-tenderly.example.invalid/rpc").expect("url");
        let err = validate_local_nitro_rpc_url(
            &third_party,
            &NitroEndpointPolicy::AllowlistedHosts(BTreeSet::from([
                ("mock-tenderly.example.invalid".to_owned()),
            ])),
        )
        .expect_err("banned vendor must fail closed even if allowlisted");
        assert_eq!(err.diag_code(), DiagCode::E9004);

        let wrong_scheme = Url::parse("http://127.0.0.1:9642").expect("http");
        assert!(
            validate_local_nitro_ws_url(
                &wrong_scheme,
                &NitroEndpointPolicy::LoopbackOrClusterInternal
            )
            .is_err()
        );
    }

    fn build_stylus_traces(
        stylus_addr: Address,
        existing_pool: Address,
        destroyed_addr: Address,
        stylus_code: &Bytes,
    ) -> Vec<PrestateTxTraceEntry> {
        let tx0 = PrestateDiffFrame {
            pre: BTreeMap::from([
                (
                    existing_pool,
                    PrestateAccountState {
                        storage: BTreeMap::from([
                            (U256::from(1u64), U256::from(100u64)),
                            (U256::from(2u64), U256::from(500u64)),
                        ]),
                        ..PrestateAccountState::default()
                    },
                ),
                (
                    ARB_GAS_INFO_PRECOMPILE,
                    PrestateAccountState {
                        storage: BTreeMap::from([(U256::from(0u64), U256::from(10u64))]),
                        ..PrestateAccountState::default()
                    },
                ),
            ]),
            post: BTreeMap::from([
                (
                    stylus_addr,
                    PrestateAccountState {
                        balance: Some(U256::ZERO),
                        nonce: Some(1),
                        code: Some(Bytes::clone(stylus_code)),
                        storage: BTreeMap::from([(U256::from(0u64), U256::from(42u64))]),
                    },
                ),
                (
                    existing_pool,
                    PrestateAccountState {
                        storage: BTreeMap::from([(U256::from(1u64), U256::from(250u64))]),
                        ..PrestateAccountState::default()
                    },
                ),
                (
                    ARB_GAS_INFO_PRECOMPILE,
                    PrestateAccountState {
                        storage: BTreeMap::from([(U256::from(0u64), U256::from(11u64))]),
                        ..PrestateAccountState::default()
                    },
                ),
            ]),
        };
        let tx1 = PrestateDiffFrame {
            pre: BTreeMap::from([
                (
                    destroyed_addr,
                    PrestateAccountState {
                        balance: Some(U256::from(1000u64)),
                        nonce: Some(5),
                        code: Some(Bytes::from_static(&[0x60, 0x00])),
                        storage: BTreeMap::from([(U256::from(3u64), U256::from(777u64))]),
                    },
                ),
                (
                    stylus_addr,
                    PrestateAccountState {
                        storage: BTreeMap::from([(U256::from(0u64), U256::from(42u64))]),
                        ..PrestateAccountState::default()
                    },
                ),
            ]),
            post: BTreeMap::from([(
                stylus_addr,
                PrestateAccountState {
                    storage: BTreeMap::from([(U256::from(0u64), U256::from(99u64))]),
                    ..PrestateAccountState::default()
                },
            )]),
        };
        vec![
            PrestateTxTraceEntry {
                tx_hash: Some(B256::repeat_byte(0x01)),
                result: Some(tx0),
                error: None,
            },
            PrestateTxTraceEntry {
                tx_hash: Some(B256::repeat_byte(0x02)),
                result: Some(tx1),
                error: None,
            },
        ]
    }

    fn build_stylus_txs_and_receipts(
        block_number: u64,
        block_hash: B256,
        stylus_addr: Address,
    ) -> (Vec<NitroRpcTransaction>, Vec<NitroRpcReceipt>) {
        let txs = vec![
            NitroRpcTransaction {
                hash: B256::repeat_byte(0x01),
                from: Address::repeat_byte(0x10),
                to: None,
                tx_type: Some(0x02),
                transaction_index: Some(0),
                raw: None,
                input: Bytes::new(),
                ..NitroRpcTransaction::default()
            },
            NitroRpcTransaction {
                hash: B256::repeat_byte(0x02),
                from: Address::repeat_byte(0x20),
                to: Some(stylus_addr),
                tx_type: Some(0x69),
                transaction_index: Some(1),
                raw: None,
                input: Bytes::new(),
                ..NitroRpcTransaction::default()
            },
        ];
        let receipts = vec![
            NitroRpcReceipt {
                transaction_hash: B256::repeat_byte(0x01),
                transaction_index: 0,
                block_number,
                block_hash,
                status: Some(1),
                gas_used: 210_000,
                logs: vec![NitroRpcLog {
                    address: stylus_addr,
                    topics: SmallVec::from_slice(&[B256::repeat_byte(0xee)]),
                    data: Bytes::from_static(&[0x01, 0x02]),
                    block_number,
                    transaction_hash: B256::repeat_byte(0x01),
                    transaction_index: 0,
                    log_index: 0,
                    removed: false,
                }],
            },
            NitroRpcReceipt {
                transaction_hash: B256::repeat_byte(0x02),
                transaction_index: 1,
                block_number,
                block_hash,
                status: Some(1),
                gas_used: 95_000,
                logs: Vec::new(),
            },
        ];
        (txs, receipts)
    }

    #[test]
    fn converts_stylus_eff000_arbos_and_storage_clear_prestate_diff_to_bundle_view() {
        let block_number = 300_000_000u64;
        let block_hash = B256::repeat_byte(0xAB);
        let stylus_addr = Address::repeat_byte(0x57);
        let existing_pool = Address::repeat_byte(0x88);
        let destroyed_addr = Address::repeat_byte(0x99);

        let stylus_code = Bytes::from_static(&[0xEF, 0xF0, 0x00, 0x01, 0x00, 0x61, 0x73, 0x6d]);
        assert!(is_stylus_wasm_bytecode(&stylus_code));
        let stylus_codehash = keccak256(&stylus_code);

        let traces = build_stylus_traces(stylus_addr, existing_pool, destroyed_addr, &stylus_code);
        let (txs, receipts) = build_stylus_txs_and_receipts(block_number, block_hash, stylus_addr);
        let (diff, summary) = convert_prestate_traces_to_bundle_diff(
            block_number,
            block_hash,
            &txs,
            &receipts,
            &traces,
        )
        .expect("reconcile traces");

        assert_eq!(summary.delayed_or_system_tx_count, 1);
        assert_eq!(
            summary.arbos_precompiles_touched,
            vec![ARB_GAS_INFO_PRECOMPILE]
        );
        let first_stylus = summary.stylus_mutations.first().expect("stylus mutation");
        assert_eq!(first_stylus.address, stylus_addr);
        assert_eq!(first_stylus.next_codehash, stylus_codehash);
        assert!(first_stylus.is_deployment);
        assert_eq!(diff.receipt_logs.len(), 1);

        let mut base_snap = OfflineWitnessSnapshot::new();
        let pool_code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
        let pool_codehash = keccak256(&pool_code);
        base_snap.insert_contract(existing_pool, pool_code.as_ref(), U256::from(1u64), 1);
        base_snap.insert_storage(existing_pool, U256::from(1u64), U256::from(100u64));
        base_snap.insert_storage(existing_pool, U256::from(2u64), U256::from(500u64));
        base_snap.insert_eoa(destroyed_addr, U256::from(1000u64), 5);
        base_snap.insert_storage(destroyed_addr, U256::from(3u64), U256::from(777u64));

        let base_db = OfflineWitnessDb::new(base_snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let cow = diff.to_cow_state_delta();
        let layered = LayeredOverlayDb::with_active(&base_db, &cow);

        let pool_info = layered
            .basic_account(existing_pool)
            .expect("read pool")
            .expect("storage-only diff must NOT delete existing contract");
        assert_eq!(pool_info.code_hash, pool_codehash);
        assert_eq!(
            layered
                .storage_at(existing_pool, U256::from(1u64))
                .expect("slot 1"),
            U256::from(250u64)
        );
        assert_eq!(
            layered
                .storage_at(existing_pool, U256::from(2u64))
                .expect("slot 2 cleared"),
            U256::ZERO
        );

        let stylus_info = layered
            .basic_account(stylus_addr)
            .expect("read stylus")
            .expect("stylus account exists");
        assert_eq!(stylus_info.code_hash, stylus_codehash);
        assert_eq!(
            layered
                .code_by_hash(stylus_codehash)
                .expect("stylus bytecode")
                .original_byte_slice(),
            stylus_code.as_ref()
        );
        assert_eq!(
            layered
                .storage_at(stylus_addr, U256::from(0u64))
                .expect("stylus slot 0"),
            U256::from(99u64)
        );

        assert_eq!(
            layered.basic_account(destroyed_addr).expect("destroyed"),
            None
        );
        assert_eq!(
            layered
                .storage_at(destroyed_addr, U256::from(3u64))
                .expect("destroyed slot"),
            U256::ZERO
        );
    }

    #[test]
    fn reconstructs_signed_eip2718_without_raw_field_and_never_substitutes_calldata() {
        let to_addr = address!("0x2222222222222222222222222222222222222222");
        let calldata = Bytes::from_static(&[0xa9, 0x05, 0x9c, 0xbb, 0x11, 0x22]);
        let r = U256::from(0x1234_5678u64);
        let s = U256::from(0x8765_4321u64);
        let inner = TxEip1559 {
            chain_id: Chain::ArbitrumOne.chain_id().0,
            nonce: 42,
            gas_limit: 120_000,
            max_fee_per_gas: 200_000_000,
            max_priority_fee_per_gas: 10_000_000,
            to: TxKind::Call(to_addr),
            value: U256::from(1_000_000u64),
            access_list: AccessList::default(),
            input: Bytes::clone(&calldata),
        };
        let env = TxEnvelope::Eip1559(Signed::new_unhashed(inner, Signature::new(r, s, true)));
        let expected_raw = Bytes::from(env.encoded_2718());
        let expected_hash = keccak256(expected_raw.as_ref());

        // Block tx WITHOUT `raw` field but WITH typed EIP-1559 fields -> reconstructs exact envelope!
        let rpc_tx = NitroRpcTransaction {
            hash: expected_hash,
            from: address!("0x1111111111111111111111111111111111111111"),
            to: Some(to_addr),
            tx_type: Some(0x02),
            transaction_index: Some(0),
            raw: None,
            input: Bytes::clone(&calldata),
            nonce: Some(42),
            gas: Some(120_000),
            max_fee_per_gas: Some(200_000_000),
            max_priority_fee_per_gas: Some(10_000_000),
            value: Some(U256::from(1_000_000u64)),
            chain_id: Some(Chain::ArbitrumOne.chain_id().0),
            y_parity: Some(1),
            r: Some(r),
            s: Some(s),
            ..NitroRpcTransaction::default()
        };
        let block_hash = B256::repeat_byte(0x55);
        let block = NitroRpcBlock {
            number: 300_000_001,
            hash: block_hash,
            parent_hash: B256::repeat_byte(0x54),
            state_root: B256::repeat_byte(0x99),
            timestamp: 1_800_000_000,
            base_fee_per_gas: Some(100_000_000),
            excess_blob_gas: Some(0),
            mix_hash: Some(B256::repeat_byte(0x77)),
            l1_block_number: Some(22_000_000),
            transactions: vec![rpc_tx],
        };
        let receipt = NitroRpcReceipt {
            transaction_hash: expected_hash,
            transaction_index: 0,
            block_number: 300_000_001,
            block_hash,
            status: Some(1),
            gas_used: 55_000,
            logs: Vec::new(),
        };
        let frame = build_canonical_block_frame(&block, core::slice::from_ref(&receipt))
            .expect("typed EIP-1559 tx without raw must reconstruct valid EIP-2718 bytes");
        assert_eq!(frame.transactions.len(), 1);
        let first_tx = frame.transactions.first().expect("one tx");
        assert_eq!(first_tx.raw_eip2718, expected_raw);
        assert_ne!(
            first_tx.raw_eip2718, calldata,
            "raw_eip2718 must NEVER be raw calldata"
        );

        // Missing both `raw` AND typed signing fields -> fails closed with E9007!
        let incomplete_block = NitroRpcBlock {
            transactions: vec![NitroRpcTransaction {
                hash: expected_hash,
                from: address!("0x1111111111111111111111111111111111111111"),
                to: Some(to_addr),
                tx_type: Some(0x02),
                transaction_index: Some(0),
                raw: None,
                input: calldata,
                ..NitroRpcTransaction::default()
            }],
            ..block
        };
        let err = build_canonical_block_frame(&incomplete_block, &[receipt])
            .expect_err("missing raw & typed fields must fail closed");
        assert_eq!(err.diag_code(), DiagCode::E9007);
    }

    #[test]
    fn rejects_missing_receipts_and_missing_or_empty_traces_fail_closed() {
        let block_number = 300_000_010u64;
        let block_hash = B256::repeat_byte(0xcd);
        let stylus_addr = Address::repeat_byte(0x57);
        let (txs, receipts) = build_stylus_txs_and_receipts(block_number, block_hash, stylus_addr);
        let traces = build_stylus_traces(
            stylus_addr,
            Address::repeat_byte(0x88),
            Address::repeat_byte(0x99),
            &Bytes::from_static(&[0xEF, 0xF0, 0x00, 0x01]),
        );

        // 1. Missing receipt -> E9007 fail closed!
        let missing_receipt_err = convert_prestate_traces_to_bundle_diff(
            block_number,
            block_hash,
            &txs,
            receipts.get(..1).expect("first receipt"),
            &traces,
        )
        .expect_err("missing receipt must fail closed");
        assert_eq!(missing_receipt_err.diag_code(), DiagCode::E9007);

        // 2. Missing trace entry -> E9007 fail closed!
        let missing_trace_err = convert_prestate_traces_to_bundle_diff(
            block_number,
            block_hash,
            &txs,
            &receipts,
            traces.get(..1).expect("first trace"),
        )
        .expect_err("missing trace must fail closed");
        assert_eq!(missing_trace_err.diag_code(), DiagCode::E9007);

        // 3. Trace with `result: None` -> E9007 fail closed (never silently skipped)!
        let mut null_result_traces = traces;
        if let Some(second) = null_result_traces.get_mut(1) {
            second.result = None;
        }
        let null_res_err = convert_prestate_traces_to_bundle_diff(
            block_number,
            block_hash,
            &txs,
            &receipts,
            &null_result_traces,
        )
        .expect_err("trace with result=None must fail closed");
        assert_eq!(null_res_err.diag_code(), DiagCode::E9007);

        // 4. Receipt missing explicit status in build_canonical_block_frame -> E9007 fail closed!
        let raw_tx = Bytes::from_static(&[0x64, 0x01, 0x02]);
        let tx_hash = keccak256(&raw_tx);
        let block = NitroRpcBlock {
            number: block_number,
            hash: block_hash,
            parent_hash: B256::repeat_byte(0xcc),
            state_root: B256::repeat_byte(0xee),
            timestamp: 1_800_000_010,
            base_fee_per_gas: Some(100_000_000),
            excess_blob_gas: Some(0),
            mix_hash: Some(B256::ZERO),
            l1_block_number: None,
            transactions: vec![NitroRpcTransaction {
                hash: tx_hash,
                from: Address::repeat_byte(0x10),
                to: Some(stylus_addr),
                tx_type: Some(0x64),
                transaction_index: Some(0),
                raw: Some(raw_tx),
                input: Bytes::new(),
                ..NitroRpcTransaction::default()
            }],
        };
        let mut no_status_receipt = receipts.first().expect("first receipt").clone();
        no_status_receipt.transaction_hash = tx_hash;
        no_status_receipt.status = None;
        let status_err = build_canonical_block_frame(&block, &[no_status_receipt])
            .expect_err("missing receipt status must fail closed");
        assert_eq!(status_err.diag_code(), DiagCode::E9007);
    }

    async fn spawn_reorg_mock_rpc(
        blocks_map: HashMap<String, (u64, B256, B256)>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind rpc");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            for _ in 0..40usize {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let blocks_ref = blocks_map.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req_str = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let Some((_, body)) = req_str.split_once("\r\n\r\n") else {
                        return;
                    };
                    let Ok(v): Result<serde_json::Value, _> = serde_json::from_str(body) else {
                        return;
                    };
                    let id = v.get("id").and_then(serde_json::Value::as_u64).unwrap_or(1);
                    let method = v
                        .get("method")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let hash_arg = v
                        .get("params")
                        .and_then(|p| p.get(0))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let result = match method {
                        "eth_getBlockByHash" => {
                            let (num, h, parent) = blocks_ref
                                .get(hash_arg)
                                .copied()
                                .expect("known mock block hash");
                            serde_json::json!({
                                "number": format!("0x{num:x}"),
                                "hash": format!("{h:#x}"),
                                "parentHash": format!("{parent:#x}"),
                                "stateRoot": format!("{:#x}", B256::repeat_byte(0xaa)),
                                "timestamp": format!("0x{:x}", 1_800_000_000u64.saturating_add(num)),
                                "baseFeePerGas": "0x5f5e100",
                                "transactions": []
                            })
                        }
                        "eth_getBlockReceipts" | "debug_traceBlockByHash" => serde_json::json!([]),
                        _ => serde_json::Value::Null,
                    };
                    let resp_body = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": result
                    })
                    .to_string();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(http.as_bytes()).await;
                });
            }
        });
        (addr, server)
    }

    #[tokio::test]
    async fn reconciler_distinguishes_duplicate_head_forward_catchup_and_genuine_reorg() {
        let h100 = B256::repeat_byte(0x10);
        let h101 = B256::repeat_byte(0x11);
        let h102 = B256::repeat_byte(0x12);
        let h103 = B256::repeat_byte(0x13);
        let h102_fork = B256::repeat_byte(0x22);
        let h103_fork = B256::repeat_byte(0x23);

        let blocks_map: HashMap<String, (u64, B256, B256)> = HashMap::from([
            (format!("{h101:#x}"), (101, h101, h100)),
            (format!("{h102:#x}"), (102, h102, h101)),
            (format!("{h103:#x}"), (103, h103, h102)),
            (format!("{h102_fork:#x}"), (102, h102_fork, h101)),
            (format!("{h103_fork:#x}"), (103, h103_fork, h102_fork)),
        ]);
        let (addr, server) = spawn_reorg_mock_rpc(blocks_map).await;

        let rpc = NitroRpcClient::new(
            NitroRpcConfig::local(&format!("http://{addr}")).expect("local rpc cfg"),
        )
        .expect("rpc client");
        let mut reconciler = NitroCanonicalReconciler::new(rpc, 16);
        reconciler.seed_canonical_tip(BlockRef {
            chain: Chain::ArbitrumOne,
            number: 100,
            hash: h100,
            parent_hash: B256::repeat_byte(0x09),
            state_root: B256::repeat_byte(0xaa),
            timestamp: 1_800_000_100,
        });

        // 1. Exact duplicate head -> idempotent Ok(None)!
        assert!(
            reconciler
                .reconcile_and_build_event(h100)
                .await
                .expect("duplicate head ok")
                .is_none()
        );

        // 2. Skipped forward notification (100 -> 103) -> CanonicalCommitted [101, 102, 103], NEVER reorg!
        let (catchup_ev, catchup_sum) = reconciler
            .reconcile_and_build_event(h103)
            .await
            .expect("forward catch-up ok")
            .expect("must emit CanonicalCommitted");
        assert_eq!(catchup_sum.block_number, 103);
        let ChainFeedEvent::CanonicalCommitted { blocks, .. } = catchup_ev else {
            assert!(
                matches!(catchup_ev, ChainFeedEvent::CanonicalCommitted { .. }),
                "expected CanonicalCommitted for forward catch-up, got {catchup_ev:?}"
            );
            return;
        };
        let nums: Vec<u64> = blocks.iter().map(|b| b.header.number).collect();
        assert_eq!(nums, vec![101, 102, 103]);

        // Duplicate tip 103 -> Ok(None)!
        assert!(
            reconciler
                .reconcile_and_build_event(h103)
                .await
                .expect("dup 103 ok")
                .is_none()
        );

        // 3. Genuine reorg (102', 103' branching off 101) -> CanonicalReorged with non-empty reverted [102, 103]!
        let (reorg_ev, reorg_sum) = reconciler
            .reconcile_and_build_event(h103_fork)
            .await
            .expect("reorg ok")
            .expect("must emit CanonicalReorged");
        assert_eq!(reorg_sum.block_hash, h103_fork);
        let ChainFeedEvent::CanonicalReorged {
            reverted_blocks,
            committed_blocks,
            ..
        } = reorg_ev
        else {
            assert!(
                matches!(reorg_ev, ChainFeedEvent::CanonicalReorged { .. }),
                "expected CanonicalReorged, got {reorg_ev:?}"
            );
            return;
        };
        let rev_hashes: Vec<B256> = reverted_blocks.iter().map(|b| b.hash).collect();
        let com_hashes: Vec<B256> = committed_blocks.iter().map(|b| b.header.hash).collect();
        assert_eq!(rev_hashes, vec![h102, h103]);
        assert_eq!(com_hashes, vec![h102_fork, h103_fork]);

        server.abort();
    }
}
