//! Local Arbitrum Nitro canonical block reconciliation and `NitroRpcStateBridge`.
//!
//! Fetches `eth_getBlockByHash`, `eth_getBlockReceipts`, and `debug_traceBlockByHash`
//! (`prestateTracer { diffMode: true }`) over local self-hosted JSON-RPC (`ADR-001`), converts
//! Stylus WASM (`0xEFF000`), `ArbOS` precompile, and delayed-inbox state diffs into exact
//! [`BundleDiffView`]s, probes `ArbGasInfo` / `ArbOwnerPublic` PGA fee mode, and serves
//! [`NitroStateHandle`] requests (`ADR-030`, `SPEC-14 §2.3`, `SPEC-15 §5.2`).

use core::cmp::Ordering as CmpOrdering;
use core::fmt;
use core::hash::{BuildHasherDefault, Hasher};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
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
use futures_util::future::{join_all, try_join_all};
use futures_util::{StreamExt, stream};
use hpm_domain::{BlockRef, Chain};
use hpm_exex_core::{
    AccountDiff, AccountTransitionKind, BundleDiffView, CanonicalBlockFrame, ChainFeedEvent,
    CommittedReceiptLog, DEFAULT_STATE_CHANNEL_CAPACITY, DeployedCodeDiff, NitroStateHandle,
    RawCommittedTx, StateReadRequest, StorageSlotDiff, TxExecutionStatus,
};
use hpm_sim::{SimAccountInfo, SimBytecode, SimError};
use serde::{Deserialize, Deserializer, Serialize, de};
use smallvec::SmallVec;
use tokio::sync::oneshot;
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

/// Default maximum number of JSON-RPC requests packed into a single HTTP batch array.
///
/// Sized conservatively so a typical cold state prefetch (`10` accounts + `50` storage slots = `80`
/// JSON-RPC calls) or canonical block raw-tx backfill (`<= 100` partial/system txs) completes in a
/// single HTTP round trip while remaining safely below standard node and proxy batch limits.
pub const DEFAULT_NITRO_RPC_BATCH_CHUNK_SIZE: usize = 100;

/// Maximum concurrent JSON-RPC batch array POSTs issued for multi-chunk prefetch or raw-tx backfill.
const NITRO_RPC_BATCH_MAX_CONCURRENCY: usize = 16;

/// Maximum concurrent full-block reconciliations issued during multi-block forward catch-up or
/// deep reorg ancestry walks after cryptographic header-chain pre-discovery.
const NITRO_RECONCILE_MAX_CONCURRENCY: usize = 16;

/// Maximum concurrent individual JSON-RPC requests used when an endpoint rejects batch arrays
/// or when isolating per-item errors after a failed mixed-state batch.
const NITRO_RPC_FALLBACK_MAX_CONCURRENCY: usize = 16;

/// Magic 3-byte prefix (`0xEFF000`) identifying activated Arbitrum Stylus WASM programs on-chain.
pub const STYLUS_WASM_PREFIX: [u8; 3] = [0xEF, 0xF0, 0x00];

/// Canonical `ArbOS` internal state storage account (`0xA4B05FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF`).
pub const ARBOS_STATE_ADDRESS: Address = address!("0xA4B05FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");

const FX_HASH_K: u64 = 0x517c_c1b7_2722_0a95;

/// Fast deterministic non-cryptographic hasher for internal fixed-width EVM keys (`Address`,
/// `B256`, `(Address, U256)`, `u64`), avoiding `SipHash` overhead during block reconciliation.
#[derive(Default)]
struct FxHasher {
    hash: u64,
}

impl FxHasher {
    #[inline]
    const fn add_to_hash(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FX_HASH_K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks8, rem) = bytes.as_chunks::<8>();
        for &chunk in chunks8 {
            self.add_to_hash(u64::from_ne_bytes(chunk));
        }
        let (chunks4, tail) = rem.as_chunks::<4>();
        for &chunk in chunks4 {
            self.add_to_hash(u64::from(u32::from_ne_bytes(chunk)));
        }
        for &byte in tail {
            self.add_to_hash(u64::from(byte));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add_to_hash(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_to_hash(u64::try_from(i).unwrap_or(u64::MAX));
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
}

type FxBuildHasher = BuildHasherDefault<FxHasher>;
type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;
type FxHashSet<K> = HashSet<K, FxBuildHasher>;

/// Single-word hashed wrapper for [`Address`] keys inside internal [`FxHashMap`] tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FastAddressKey(Address);

impl core::hash::Hash for FastAddressKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        let [
            a0,
            a1,
            a2,
            a3,
            a4,
            a5,
            a6,
            a7,
            a8,
            a9,
            a10,
            a11,
            a12,
            a13,
            a14,
            a15,
            a16,
            a17,
            a18,
            a19,
        ] = self.0.0.0;
        let lo = u64::from_ne_bytes([a0, a1, a2, a3, a4, a5, a6, a7]);
        let hi = u64::from_ne_bytes([a8, a9, a10, a11, a12, a13, a14, a15]);
        let tail = u64::from(u32::from_ne_bytes([a16, a17, a18, a19]));
        state.write_u64(lo.rotate_left(5) ^ hi ^ tail.rotate_left(13));
    }
}

/// Single-word hashed wrapper for [`U256`] storage slot keys inside internal [`FxHashMap`] tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FastU256Key(U256);

impl core::hash::Hash for FastU256Key {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        let &[l0, l1, l2, l3] = self.0.as_limbs();
        state.write_u64(l0 ^ l1.rotate_left(7) ^ l2.rotate_left(17) ^ l3.rotate_left(29));
    }
}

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
    batch_supported: AtomicBool,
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
                batch_supported: AtomicBool::new(true),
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
                batch_supported: AtomicBool::new(
                    self.inner.batch_supported.load(Ordering::Relaxed),
                ),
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

    async fn get_block_headers_by_number_batch(
        &self,
        numbers: &[u64],
    ) -> Option<Vec<Option<NitroRpcBlockHeader>>> {
        if numbers.is_empty() {
            return Some(Vec::new());
        }
        if !self.inner.batch_supported.load(Ordering::Relaxed) {
            return None;
        }
        let mut out = Vec::with_capacity(numbers.len());
        for chunk in numbers.chunks(DEFAULT_NITRO_RPC_BATCH_CHUNK_SIZE) {
            let mut entries = Vec::with_capacity(chunk.len());
            for &num in chunk {
                let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
                entries.push(JsonRpcBatchEntry {
                    jsonrpc: "2.0",
                    id,
                    method: "eth_getBlockByNumber",
                    params: JsonRpcBatchParams::BlockHeaderByNumber(
                        HexBlockNumberParam(num),
                        false,
                    ),
                });
            }
            let body = self
                .rpc_batch_body("eth_getBlockByNumber", &entries)
                .await
                .ok()??;
            let headers = self.decode_header_batch_body(&entries, &body).ok()??;
            out.extend(headers);
        }
        Some(out)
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

    async fn debug_trace_block_prestate_streamed(
        &self,
        block_hash: B256,
    ) -> Result<StreamedPrestateBlock, NitroAdapterError> {
        let hash_hex = format!("{block_hash:#x}");
        let tracer_opts = PrestateTracerOptions {
            tracer: "prestateTracer",
            tracer_config: PrestateTracerConfig { diff_mode: true },
        };
        let maybe_traces: Option<StreamedPrestateBlock> = self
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

    async fn rpc_batch_body(
        &self,
        method_label: &'static str,
        requests: &[JsonRpcBatchEntry<'_>],
    ) -> Result<Option<Bytes>, NitroAdapterError> {
        if !self.inner.batch_supported.load(Ordering::Relaxed) {
            return Ok(None);
        }
        if requests.is_empty() {
            return Ok(Some(Bytes::from_static(b"[]")));
        }
        let resp = self
            .inner
            .http
            .post(self.inner.rpc_url.as_ref())
            .json(requests)
            .send()
            .await
            .map_err(|err| NitroAdapterError::RpcTransport {
                method: method_label,
                detail: format!("HTTP request to {} failed: {err}", self.inner.redacted_url),
            })?;
        let status = resp.status();
        let status_code = status.as_u16();
        if matches!(status_code, 400 | 405 | 415 | 422 | 501) {
            self.inner.batch_supported.store(false, Ordering::Relaxed);
            return Ok(None);
        }
        if status_code == 413 {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(NitroAdapterError::RpcTransport {
                method: method_label,
                detail: format!("HTTP status {status} from {}", self.inner.redacted_url),
            });
        }
        let body = resp
            .bytes()
            .await
            .map_err(|err| NitroAdapterError::RpcTransport {
                method: method_label,
                detail: format!("failed to read JSON-RPC batch response body: {err}"),
            })?;
        Ok(Some(Bytes::from(body)))
    }

    fn decode_batch_response_bytes(
        &self,
        method_label: &'static str,
        requests: &[JsonRpcBatchEntry<'_>],
        body: &[u8],
    ) -> Result<BatchRpcOutcome, NitroAdapterError> {
        let parsed: BatchResponseWire =
            serde_json::from_slice(body).map_err(|err| NitroAdapterError::RpcTransport {
                method: method_label,
                detail: format!("failed to parse JSON-RPC batch response: {err}"),
            })?;
        self.decode_batch_response_wire(method_label, requests, parsed)
    }

    fn decode_header_batch_body(
        &self,
        requests: &[JsonRpcBatchEntry<'_>],
        body: &[u8],
    ) -> Result<Option<Vec<Option<NitroRpcBlockHeader>>>, NitroAdapterError> {
        if let Some(headers) = try_decode_header_batch_fast(body, requests) {
            return Ok(Some(headers));
        }
        match self.decode_batch_response_bytes("eth_getBlockByNumber", requests, body)? {
            BatchRpcOutcome::Responses(results) => {
                let mut out = Vec::with_capacity(results.len());
                for res in results {
                    let val = res?;
                    if val.is_null() {
                        out.push(None);
                    } else {
                        let header: NitroRpcBlockHeader =
                            serde_json::from_value(val).map_err(|err| {
                                NitroAdapterError::RpcTransport {
                                    method: "eth_getBlockByNumber",
                                    detail: format!(
                                        "failed to parse eth_getBlockByNumber header: {err}"
                                    ),
                                }
                            })?;
                        out.push(Some(header));
                    }
                }
                Ok(Some(out))
            }
            BatchRpcOutcome::Unsupported => Ok(None),
        }
    }

    fn decode_prefetch_batch_body(
        &self,
        requests: &[JsonRpcBatchEntry<'_>],
        chunk: &[PrefetchOp],
        unique_slots: &[(Address, U256)],
        body: &[u8],
        parts: &mut PrefetchPartialParts,
    ) -> Result<bool, NitroAdapterError> {
        if let Some(res) =
            try_decode_prefetch_batch_fast(body, requests, chunk, unique_slots, parts)
        {
            res?;
            return Ok(true);
        }
        match self.decode_batch_response_bytes("eth_prefetchBatch", requests, body)? {
            BatchRpcOutcome::Responses(results) => {
                apply_prefetch_batch_results(chunk, results, unique_slots, parts)?;
                Ok(true)
            }
            BatchRpcOutcome::Unsupported => Ok(false),
        }
    }

    fn decode_raw_tx_batch_body(
        &self,
        requests: &[JsonRpcBatchEntry<'_>],
        chunk: &[B256],
        body: &[u8],
        out: &mut Vec<Bytes>,
    ) -> Result<bool, NitroAdapterError> {
        if let Some(res) = try_decode_raw_tx_batch_fast(body, requests, chunk, out) {
            res?;
            return Ok(true);
        }
        match self.decode_batch_response_bytes("eth_getRawTransactionByHash", requests, body)? {
            BatchRpcOutcome::Responses(results) => {
                decode_raw_tx_batch_chunk(chunk, results, out)?;
                Ok(true)
            }
            BatchRpcOutcome::Unsupported => Ok(false),
        }
    }

    fn decode_basic_account_batch_body(
        &self,
        requests: &[JsonRpcBatchEntry<'_>],
        body: &[u8],
    ) -> Result<BasicAccountBatchOutcome, NitroAdapterError> {
        if let Some(res) = try_decode_basic_account_batch_fast(body, requests) {
            return Ok(BasicAccountBatchOutcome::Supported(res?));
        }
        match self.decode_batch_response_bytes("eth_getAccountBatch", requests, body)? {
            BatchRpcOutcome::Responses(results) => {
                let mut iter = results.into_iter();
                let bal_val = iter
                    .next()
                    .ok_or_else(|| NitroAdapterError::RpcTransport {
                        method: "eth_getBalance",
                        detail: "missing eth_getBalance item in account batch response".to_owned(),
                    })??;
                let nonce_val = iter
                    .next()
                    .ok_or_else(|| NitroAdapterError::RpcTransport {
                        method: "eth_getTransactionCount",
                        detail: "missing eth_getTransactionCount item in account batch response"
                            .to_owned(),
                    })??;
                let code_val = iter
                    .next()
                    .ok_or_else(|| NitroAdapterError::RpcTransport {
                        method: "eth_getCode",
                        detail: "missing eth_getCode item in account batch response".to_owned(),
                    })??;
                let balance = decode_batch_u256("eth_getBalance", bal_val)?;
                let nonce = decode_batch_u64("eth_getTransactionCount", nonce_val)?;
                let code = decode_batch_bytes("eth_getCode", code_val)?;
                Ok(BasicAccountBatchOutcome::Supported(
                    build_sim_account_from_parts(balance, nonce, code),
                ))
            }
            BatchRpcOutcome::Unsupported => Ok(BasicAccountBatchOutcome::Unsupported),
        }
    }

    fn decode_batch_response_wire(
        &self,
        method_label: &'static str,
        requests: &[JsonRpcBatchEntry<'_>],
        parsed: BatchResponseWire,
    ) -> Result<BatchRpcOutcome, NitroAdapterError> {
        let items = match parsed {
            BatchResponseWire::Array(arr) => arr,
            BatchResponseWire::Object => {
                // Single JSON object returned for a batch array -> server rejects JSON-RPC arrays.
                self.inner.batch_supported.store(false, Ordering::Relaxed);
                return Ok(BatchRpcOutcome::Unsupported);
            }
            BatchResponseWire::Other => {
                return Err(NitroAdapterError::RpcTransport {
                    method: method_label,
                    detail: "unexpected non-array JSON-RPC batch response".to_owned(),
                });
            }
        };

        if items.len() != requests.len() {
            if items.len() == 1
                && items
                    .first()
                    .and_then(|item| item.error.as_ref())
                    .is_some_and(|err| err.code == -32600)
            {
                self.inner.batch_supported.store(false, Ordering::Relaxed);
            }
            return Ok(BatchRpcOutcome::Unsupported);
        }

        // Fast path: most JSON-RPC servers return batch responses in exact request order.
        let in_order = items
            .iter()
            .zip(requests.iter())
            .all(|(item, req)| item.id == Some(req.id));
        if in_order {
            let mut results = Vec::with_capacity(items.len());
            for (item, req) in items.into_iter().zip(requests.iter()) {
                results.push(resolve_batch_item(req.method, item));
            }
            return Ok(BatchRpcOutcome::Responses(results));
        }

        let mut id_to_pos: FxHashMap<u64, usize> =
            FxHashMap::with_capacity_and_hasher(requests.len(), FxBuildHasher::default());
        for (pos, req) in requests.iter().enumerate() {
            id_to_pos.insert(req.id, pos);
        }

        let mut ordered: Vec<Option<Result<serde_json::Value, NitroAdapterError>>> =
            (0..requests.len()).map(|_| None).collect();
        for item in items {
            let Some(resp_id) = item.id else {
                return Ok(BatchRpcOutcome::Unsupported);
            };
            let Some(&pos) = id_to_pos.get(&resp_id) else {
                return Err(NitroAdapterError::RpcTransport {
                    method: method_label,
                    detail: format!("JSON-RPC batch response contained unexpected id {resp_id}"),
                });
            };
            let item_method = requests.get(pos).map_or(method_label, |req| req.method);
            let outcome = resolve_batch_item(item_method, item);
            let Some(slot) = ordered.get_mut(pos) else {
                return Err(NitroAdapterError::RpcTransport {
                    method: method_label,
                    detail: "JSON-RPC batch response index out of bounds".to_owned(),
                });
            };
            if slot.replace(outcome).is_some() {
                return Err(NitroAdapterError::RpcTransport {
                    method: method_label,
                    detail: format!("duplicate id {resp_id} in JSON-RPC batch response"),
                });
            }
        }

        let mut results = Vec::with_capacity(ordered.len());
        for entry in ordered {
            let resolved = entry.ok_or_else(|| NitroAdapterError::RpcTransport {
                method: method_label,
                detail: "JSON-RPC batch response missing one or more request IDs".to_owned(),
            })?;
            results.push(resolved);
        }
        Ok(BatchRpcOutcome::Responses(results))
    }

    /// Fetches balance, nonce, and runtime bytecode for `address` pinned to canonical `block_hash`
    /// in a single 3-call JSON-RPC array batch (with automatic single-request `try_join!` fallback
    /// if the endpoint rejects JSON-RPC batches).
    ///
    /// Computes contract `code_hash` at most once via [`SimBytecode::code_hash`] and returns
    /// `Ok(None)` for EIP-161 empty/absent accounts (`TMPO19-13` / `TMPO19-19`).
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] (`E9007`) on RPC or deserialization failure.
    pub async fn get_basic_account_pinned(
        &self,
        address: Address,
        block_hash: B256,
    ) -> Result<Option<SimAccountInfo>, NitroAdapterError> {
        let pin = Eip1898BlockHashParam::canonical(block_hash);
        let id_bal = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let id_nonce = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let id_code = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let entries = [
            JsonRpcBatchEntry {
                jsonrpc: "2.0",
                id: id_bal,
                method: "eth_getBalance",
                params: JsonRpcBatchParams::AccountPinned(address, &pin),
            },
            JsonRpcBatchEntry {
                jsonrpc: "2.0",
                id: id_nonce,
                method: "eth_getTransactionCount",
                params: JsonRpcBatchParams::AccountPinned(address, &pin),
            },
            JsonRpcBatchEntry {
                jsonrpc: "2.0",
                id: id_code,
                method: "eth_getCode",
                params: JsonRpcBatchParams::AccountPinned(address, &pin),
            },
        ];

        if let Some(body) = self.rpc_batch_body("eth_getAccountBatch", &entries).await?
            && let BasicAccountBatchOutcome::Supported(account) =
                self.decode_basic_account_batch_body(&entries, &body)?
        {
            return Ok(account);
        }
        self.get_basic_account_pinned_unbatched(address, block_hash)
            .await
    }

    async fn get_basic_account_pinned_unbatched(
        &self,
        address: Address,
        block_hash: B256,
    ) -> Result<Option<SimAccountInfo>, NitroAdapterError> {
        let (balance, nonce, code) = tokio::try_join!(
            self.get_balance_pinned(address, block_hash),
            self.get_nonce_pinned(address, block_hash),
            self.get_code_pinned(address, block_hash),
        )?;
        Ok(build_sim_account_from_parts(balance, nonce, code))
    }

    /// Prefetches `accounts` (balance + nonce + bytecode) and storage `slots` pinned to canonical
    /// `block_hash` using safely chunked JSON-RPC array batches
    /// ([`DEFAULT_NITRO_RPC_BATCH_CHUNK_SIZE`] calls per HTTP POST), with automatic bounded
    /// individual-request fallback when the endpoint rejects JSON-RPC batches.
    ///
    /// Deduplicates `accounts` and `slots` and computes each non-empty contract's `code_hash`
    /// once via [`SimBytecode::code_hash`].
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] (`E9007`) on RPC or deserialization failure.
    pub async fn prefetch_accounts_and_slots_pinned(
        &self,
        block_hash: B256,
        accounts: &[Address],
        slots: &[(Address, U256)],
    ) -> Result<PrefetchedNitroState, NitroAdapterError> {
        let unique_accounts = dedup_copy_slice(accounts);
        let unique_slots = dedup_copy_slice(slots);
        if unique_accounts.is_empty() && unique_slots.is_empty() {
            return Ok(PrefetchedNitroState::default());
        }
        if unique_accounts.is_empty()
            && let [only_slot] = unique_slots.as_slice()
        {
            let value = self
                .get_storage_at_pinned(only_slot.0, only_slot.1, block_hash)
                .await?;
            let mut state = PrefetchedNitroState::default();
            state.storage.insert(*only_slot, value);
            return Ok(state);
        }

        let mut ops: Vec<PrefetchOp> = Vec::with_capacity(
            unique_accounts
                .len()
                .saturating_mul(3)
                .saturating_add(unique_slots.len()),
        );
        for acct_idx in 0..unique_accounts.len() {
            ops.push(PrefetchOp::Balance(acct_idx));
            ops.push(PrefetchOp::Nonce(acct_idx));
            ops.push(PrefetchOp::Code(acct_idx));
        }
        for slot_idx in 0..unique_slots.len() {
            ops.push(PrefetchOp::Storage(slot_idx));
        }

        let mut parts = PrefetchPartialParts::new(unique_accounts.len(), unique_slots.len());
        let pin = Eip1898BlockHashParam::canonical(block_hash);
        let mut fallback_ops: Vec<PrefetchOp> = Vec::new();

        if self.inner.batch_supported.load(Ordering::Relaxed) {
            self.prefetch_chunks_concurrent(
                &ops,
                &unique_accounts,
                &unique_slots,
                &pin,
                &mut parts,
                &mut fallback_ops,
            )
            .await?;
        } else {
            fallback_ops = ops;
        }

        if !fallback_ops.is_empty() {
            self.prefetch_ops_fallback(
                block_hash,
                &unique_accounts,
                &unique_slots,
                &fallback_ops,
                &mut parts,
            )
            .await?;
        }

        parts.finalize(&unique_accounts)
    }

    async fn prefetch_chunks_concurrent(
        &self,
        ops: &[PrefetchOp],
        unique_accounts: &[Address],
        unique_slots: &[(Address, U256)],
        pin: &Eip1898BlockHashParam,
        parts: &mut PrefetchPartialParts,
        fallback_ops: &mut Vec<PrefetchOp>,
    ) -> Result<(), NitroAdapterError> {
        let chunks: Vec<&[PrefetchOp]> = ops.chunks(DEFAULT_NITRO_RPC_BATCH_CHUNK_SIZE).collect();
        if let [only_chunk] = chunks.as_slice() {
            let entries =
                self.build_prefetch_batch_entries(only_chunk, unique_accounts, unique_slots, pin)?;
            if let Some(body) = self.rpc_batch_body("eth_prefetchBatch", &entries).await? {
                if !self.decode_prefetch_batch_body(
                    &entries,
                    only_chunk,
                    unique_slots,
                    &body,
                    parts,
                )? {
                    fallback_ops.extend_from_slice(only_chunk);
                }
            } else {
                fallback_ops.extend_from_slice(only_chunk);
            }
            return Ok(());
        }

        let sem = tokio::sync::Semaphore::new(NITRO_RPC_BATCH_MAX_CONCURRENCY);
        let chunk_futs = chunks.iter().map(|&chunk| {
            let sem_ref = &sem;
            async move {
                let _permit =
                    sem_ref
                        .acquire()
                        .await
                        .map_err(|_| NitroAdapterError::RpcTransport {
                            method: "eth_prefetchBatch",
                            detail: "batch concurrency semaphore closed".to_owned(),
                        })?;
                if !self.inner.batch_supported.load(Ordering::Relaxed) {
                    return Ok((chunk, Vec::new(), None));
                }
                let entries =
                    self.build_prefetch_batch_entries(chunk, unique_accounts, unique_slots, pin)?;
                let body = self.rpc_batch_body("eth_prefetchBatch", &entries).await?;
                Ok::<_, NitroAdapterError>((chunk, entries, body))
            }
        });
        let outcomes = try_join_all(chunk_futs).await?;
        for (chunk, entries, body_opt) in outcomes {
            if let Some(body) = body_opt {
                if !self.decode_prefetch_batch_body(&entries, chunk, unique_slots, &body, parts)? {
                    fallback_ops.extend_from_slice(chunk);
                }
            } else {
                fallback_ops.extend_from_slice(chunk);
            }
        }
        Ok(())
    }

    fn build_prefetch_batch_entries<'a>(
        &self,
        chunk: &[PrefetchOp],
        unique_accounts: &[Address],
        unique_slots: &[(Address, U256)],
        pin: &'a Eip1898BlockHashParam,
    ) -> Result<Vec<JsonRpcBatchEntry<'a>>, NitroAdapterError> {
        let mut entries = Vec::with_capacity(chunk.len());
        for &op in chunk {
            let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
            let entry = match op {
                PrefetchOp::Balance(idx) => {
                    let addr = *unique_accounts.get(idx).ok_or_else(|| {
                        NitroAdapterError::RpcTransport {
                            method: "eth_getBalance",
                            detail: "prefetch account index out of bounds".to_owned(),
                        }
                    })?;
                    JsonRpcBatchEntry {
                        jsonrpc: "2.0",
                        id,
                        method: "eth_getBalance",
                        params: JsonRpcBatchParams::AccountPinned(addr, pin),
                    }
                }
                PrefetchOp::Nonce(idx) => {
                    let addr = *unique_accounts.get(idx).ok_or_else(|| {
                        NitroAdapterError::RpcTransport {
                            method: "eth_getTransactionCount",
                            detail: "prefetch account index out of bounds".to_owned(),
                        }
                    })?;
                    JsonRpcBatchEntry {
                        jsonrpc: "2.0",
                        id,
                        method: "eth_getTransactionCount",
                        params: JsonRpcBatchParams::AccountPinned(addr, pin),
                    }
                }
                PrefetchOp::Code(idx) => {
                    let addr = *unique_accounts.get(idx).ok_or_else(|| {
                        NitroAdapterError::RpcTransport {
                            method: "eth_getCode",
                            detail: "prefetch account index out of bounds".to_owned(),
                        }
                    })?;
                    JsonRpcBatchEntry {
                        jsonrpc: "2.0",
                        id,
                        method: "eth_getCode",
                        params: JsonRpcBatchParams::AccountPinned(addr, pin),
                    }
                }
                PrefetchOp::Storage(idx) => {
                    let &(addr, slot) =
                        unique_slots
                            .get(idx)
                            .ok_or_else(|| NitroAdapterError::RpcTransport {
                                method: "eth_getStorageAt",
                                detail: "prefetch storage index out of bounds".to_owned(),
                            })?;
                    JsonRpcBatchEntry {
                        jsonrpc: "2.0",
                        id,
                        method: "eth_getStorageAt",
                        params: JsonRpcBatchParams::StoragePinned(
                            addr,
                            B256::from(slot.to_be_bytes::<32>()),
                            pin,
                        ),
                    }
                }
            };
            entries.push(entry);
        }
        Ok(entries)
    }

    async fn prefetch_ops_fallback(
        &self,
        block_hash: B256,
        unique_accounts: &[Address],
        unique_slots: &[(Address, U256)],
        remaining: &[PrefetchOp],
        parts: &mut PrefetchPartialParts,
    ) -> Result<(), NitroAdapterError> {
        enum FallbackOpValue {
            Balance(usize, U256),
            Nonce(usize, u64),
            Code(usize, Bytes),
            Storage((Address, U256), U256),
        }

        let sem = tokio::sync::Semaphore::new(NITRO_RPC_FALLBACK_MAX_CONCURRENCY);
        let futs = remaining.iter().map(|&op| {
            let sem_ref = &sem;
            async move {
                let _permit =
                    sem_ref
                        .acquire()
                        .await
                        .map_err(|_| NitroAdapterError::RpcTransport {
                            method: "eth_prefetchBatch",
                            detail: "fallback concurrency semaphore closed".to_owned(),
                        })?;
                let out: Result<FallbackOpValue, NitroAdapterError> = match op {
                    PrefetchOp::Balance(idx) => {
                        let addr = *unique_accounts.get(idx).ok_or_else(|| {
                            NitroAdapterError::RpcTransport {
                                method: "eth_getBalance",
                                detail: "prefetch account index out of bounds".to_owned(),
                            }
                        })?;
                        let val = self.get_balance_pinned(addr, block_hash).await?;
                        Ok(FallbackOpValue::Balance(idx, val))
                    }
                    PrefetchOp::Nonce(idx) => {
                        let addr = *unique_accounts.get(idx).ok_or_else(|| {
                            NitroAdapterError::RpcTransport {
                                method: "eth_getTransactionCount",
                                detail: "prefetch account index out of bounds".to_owned(),
                            }
                        })?;
                        let val = self.get_nonce_pinned(addr, block_hash).await?;
                        Ok(FallbackOpValue::Nonce(idx, val))
                    }
                    PrefetchOp::Code(idx) => {
                        let addr = *unique_accounts.get(idx).ok_or_else(|| {
                            NitroAdapterError::RpcTransport {
                                method: "eth_getCode",
                                detail: "prefetch account index out of bounds".to_owned(),
                            }
                        })?;
                        let val = self.get_code_pinned(addr, block_hash).await?;
                        Ok(FallbackOpValue::Code(idx, val))
                    }
                    PrefetchOp::Storage(idx) => {
                        let key = *unique_slots.get(idx).ok_or_else(|| {
                            NitroAdapterError::RpcTransport {
                                method: "eth_getStorageAt",
                                detail: "prefetch storage index out of bounds".to_owned(),
                            }
                        })?;
                        let val = self.get_storage_at_pinned(key.0, key.1, block_hash).await?;
                        Ok(FallbackOpValue::Storage(key, val))
                    }
                };
                out
            }
        });
        let values = try_join_all(futs).await?;
        for value in values {
            match value {
                FallbackOpValue::Balance(idx, bal) => {
                    if let Some(slot) = parts.balances.get_mut(idx) {
                        *slot = Some(bal);
                    }
                }
                FallbackOpValue::Nonce(idx, nonce) => {
                    if let Some(slot) = parts.nonces.get_mut(idx) {
                        *slot = Some(nonce);
                    }
                }
                FallbackOpValue::Code(idx, code) => {
                    if let Some(slot) = parts.codes.get_mut(idx) {
                        *slot = Some(code);
                    }
                }
                FallbackOpValue::Storage(key, val) => {
                    parts.storage.insert(key, val);
                }
            }
        }
        Ok(())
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
        let pin = Eip1898BlockHashParam::canonical(block_hash);
        let raw: HexU256 = self.rpc_call("eth_getBalance", &(address, pin)).await?;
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
        let pin = Eip1898BlockHashParam::canonical(block_hash);
        let raw: HexU64 = self
            .rpc_call("eth_getTransactionCount", &(address, pin))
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
        let pin = Eip1898BlockHashParam::canonical(block_hash);
        self.rpc_call("eth_getCode", &(address, pin)).await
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
        let slot_b256 = B256::from(slot.to_be_bytes::<32>());
        let pin = Eip1898BlockHashParam::canonical(block_hash);
        let raw: HexU256 = self
            .rpc_call("eth_getStorageAt", &(address, slot_b256, pin))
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
        let raw_opt: Option<Bytes> = self
            .rpc_call("eth_getRawTransactionByHash", &(tx_hash,))
            .await?;
        verify_raw_transaction_bytes(tx_hash, raw_opt)
    }

    /// Fetches raw signed EIP-2718 / Arbitrum typed transaction bytes for every hash in `tx_hashes`
    /// via chunked JSON-RPC array batches of `eth_getRawTransactionByHash`
    /// ([`DEFAULT_NITRO_RPC_BATCH_CHUNK_SIZE`] per HTTP POST), with automatic bounded-concurrent
    /// single-request fallback when the endpoint rejects JSON-RPC batches.
    ///
    /// Preserves exact input order and enforces fail-closed `keccak256(raw) == tx_hash`
    /// verification on every returned transaction.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] or [`NitroAdapterError::Decode`] (`E9007`) if
    /// any transaction is missing, empty, fails RPC transport, or fails hash verification.
    pub async fn get_raw_transactions_by_hash_batch(
        &self,
        tx_hashes: &[B256],
    ) -> Result<Vec<Bytes>, NitroAdapterError> {
        if tx_hashes.is_empty() {
            return Ok(Vec::new());
        }
        if let [only_hash] = tx_hashes {
            let raw = self.get_raw_transaction_by_hash(*only_hash).await?;
            return Ok(vec![raw]);
        }

        let mut out = Vec::with_capacity(tx_hashes.len());
        if self.inner.batch_supported.load(Ordering::Relaxed) {
            let chunks: Vec<&[B256]> = tx_hashes
                .chunks(DEFAULT_NITRO_RPC_BATCH_CHUNK_SIZE)
                .collect();
            if let [only_chunk] = chunks.as_slice() {
                let mut entries = Vec::with_capacity(only_chunk.len());
                for &tx_hash in *only_chunk {
                    let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
                    entries.push(JsonRpcBatchEntry {
                        jsonrpc: "2.0",
                        id,
                        method: "eth_getRawTransactionByHash",
                        params: JsonRpcBatchParams::SingleHash([tx_hash]),
                    });
                }
                if let Some(body) = self
                    .rpc_batch_body("eth_getRawTransactionByHash", &entries)
                    .await?
                {
                    if !self.decode_raw_tx_batch_body(&entries, only_chunk, &body, &mut out)? {
                        let rest = self.get_raw_transactions_fallback(only_chunk).await?;
                        out.extend(rest);
                    }
                } else {
                    let rest = self.get_raw_transactions_fallback(only_chunk).await?;
                    out.extend(rest);
                }
            } else {
                let sem = tokio::sync::Semaphore::new(NITRO_RPC_BATCH_MAX_CONCURRENCY);
                let chunk_futs = chunks.iter().map(|&chunk| {
                    let sem_ref = &sem;
                    async move {
                        let _permit = sem_ref.acquire().await.map_err(|_| {
                            NitroAdapterError::RpcTransport {
                                method: "eth_getRawTransactionByHash",
                                detail: "batch concurrency semaphore closed".to_owned(),
                            }
                        })?;
                        if !self.inner.batch_supported.load(Ordering::Relaxed) {
                            return Ok((chunk, Vec::new(), None));
                        }
                        let mut entries = Vec::with_capacity(chunk.len());
                        for &tx_hash in chunk {
                            let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
                            entries.push(JsonRpcBatchEntry {
                                jsonrpc: "2.0",
                                id,
                                method: "eth_getRawTransactionByHash",
                                params: JsonRpcBatchParams::SingleHash([tx_hash]),
                            });
                        }
                        let body = self
                            .rpc_batch_body("eth_getRawTransactionByHash", &entries)
                            .await?;
                        Ok::<_, NitroAdapterError>((chunk, entries, body))
                    }
                });
                let outcomes = try_join_all(chunk_futs).await?;
                let mut fallback_hashes: Vec<B256> = Vec::new();
                let mut fallback_positions: Vec<usize> = Vec::new();
                for (chunk, entries, body_opt) in outcomes {
                    let handled = if let Some(body) = body_opt {
                        self.decode_raw_tx_batch_body(&entries, chunk, &body, &mut out)?
                    } else {
                        false
                    };
                    if !handled {
                        for &tx_hash in chunk {
                            fallback_positions.push(out.len());
                            fallback_hashes.push(tx_hash);
                            out.push(Bytes::new());
                        }
                    }
                }
                if !fallback_hashes.is_empty() {
                    let fetched = self.get_raw_transactions_fallback(&fallback_hashes).await?;
                    for (pos, raw) in fallback_positions.into_iter().zip(fetched) {
                        if let Some(slot) = out.get_mut(pos) {
                            *slot = raw;
                        }
                    }
                }
            }
        } else {
            let rest = self.get_raw_transactions_fallback(tx_hashes).await?;
            out.extend(rest);
        }
        Ok(out)
    }

    async fn get_raw_transactions_fallback(
        &self,
        tx_hashes: &[B256],
    ) -> Result<Vec<Bytes>, NitroAdapterError> {
        let sem = tokio::sync::Semaphore::new(NITRO_RPC_FALLBACK_MAX_CONCURRENCY);
        let futs = tx_hashes.iter().map(|&tx_hash| {
            let sem_ref = &sem;
            async move {
                let _permit =
                    sem_ref
                        .acquire()
                        .await
                        .map_err(|_| NitroAdapterError::RpcTransport {
                            method: "eth_getRawTransactionByHash",
                            detail: "fallback concurrency semaphore closed".to_owned(),
                        })?;
                self.get_raw_transaction_by_hash(tx_hash).await
            }
        });
        try_join_all(futs).await
    }
}

fn resolve_batch_item(
    item_method: &'static str,
    item: JsonRpcBatchResponseItem,
) -> Result<serde_json::Value, NitroAdapterError> {
    if let Some(rpc_err) = item.error {
        Err(NitroAdapterError::RpcTransport {
            method: item_method,
            detail: format!("JSON-RPC error {}: {}", rpc_err.code, rpc_err.message),
        })
    } else if let Some(val) = item.result {
        Ok(val)
    } else {
        Err(NitroAdapterError::RpcTransport {
            method: item_method,
            detail: "JSON-RPC response missing both result and error".to_owned(),
        })
    }
}

fn decode_raw_tx_batch_chunk(
    chunk: &[B256],
    results: Vec<Result<serde_json::Value, NitroAdapterError>>,
    out: &mut Vec<Bytes>,
) -> Result<(), NitroAdapterError> {
    for (&tx_hash, res) in chunk.iter().zip(results) {
        let val = res?;
        let raw_opt: Option<Bytes> = match val {
            serde_json::Value::Null => None,
            serde_json::Value::String(ref s) => {
                if let Some(hex_body) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    Some(Bytes::from(
                        alloy_primitives::hex::decode(hex_body).map_err(|err| {
                            NitroAdapterError::RpcTransport {
                                method: "eth_getRawTransactionByHash",
                                detail: format!(
                                    "failed to parse eth_getRawTransactionByHash result: {err}"
                                ),
                            }
                        })?,
                    ))
                } else {
                    serde_json::from_value(val).map_err(|err| NitroAdapterError::RpcTransport {
                        method: "eth_getRawTransactionByHash",
                        detail: format!(
                            "failed to parse eth_getRawTransactionByHash result: {err}"
                        ),
                    })?
                }
            }
            other => {
                serde_json::from_value(other).map_err(|err| NitroAdapterError::RpcTransport {
                    method: "eth_getRawTransactionByHash",
                    detail: format!("failed to parse eth_getRawTransactionByHash result: {err}"),
                })?
            }
        };
        out.push(verify_raw_transaction_bytes(tx_hash, raw_opt)?);
    }
    Ok(())
}

/// Batch-prefetched pinned account headers, runtime bytecodes, and storage slots for one
/// canonical Arbitrum Nitro `block_hash`.
#[derive(Debug, Default)]
pub struct PrefetchedNitroState {
    /// Fetched account headers (`None` for EIP-161 empty/absent accounts).
    pub accounts: HashMap<Address, Option<SimAccountInfo>>,
    /// Non-empty runtime bytecodes keyed by verified `keccak256` code hash.
    pub codes: HashMap<B256, SimBytecode>,
    /// Fetched storage slot values keyed by `(address, slot)`.
    pub storage: HashMap<(Address, U256), U256>,
}

enum BatchRpcOutcome {
    Responses(Vec<Result<serde_json::Value, NitroAdapterError>>),
    Unsupported,
}

enum BasicAccountBatchOutcome {
    Supported(Option<SimAccountInfo>),
    Unsupported,
}

#[derive(Clone, Copy)]
enum PrefetchOp {
    Balance(usize),
    Nonce(usize),
    Code(usize),
    Storage(usize),
}

struct PrefetchPartialParts {
    balances: Vec<Option<U256>>,
    nonces: Vec<Option<u64>>,
    codes: Vec<Option<Bytes>>,
    storage: HashMap<(Address, U256), U256>,
}

impl PrefetchPartialParts {
    fn new(account_count: usize, slot_count: usize) -> Self {
        Self {
            balances: (0..account_count).map(|_| None).collect(),
            nonces: (0..account_count).map(|_| None).collect(),
            codes: (0..account_count).map(|_| None).collect(),
            storage: HashMap::with_capacity(slot_count),
        }
    }

    fn finalize(
        self,
        unique_accounts: &[Address],
    ) -> Result<PrefetchedNitroState, NitroAdapterError> {
        let mut accounts = HashMap::with_capacity(unique_accounts.len());
        let mut codes = HashMap::new();
        for (((&address, bal_opt), nonce_opt), code_opt) in unique_accounts
            .iter()
            .zip(self.balances)
            .zip(self.nonces)
            .zip(self.codes)
        {
            let balance = bal_opt.ok_or_else(|| NitroAdapterError::RpcTransport {
                method: "eth_getBalance",
                detail: format!("missing eth_getBalance result for {address:#x}"),
            })?;
            let nonce = nonce_opt.ok_or_else(|| NitroAdapterError::RpcTransport {
                method: "eth_getTransactionCount",
                detail: format!("missing eth_getTransactionCount result for {address:#x}"),
            })?;
            let code = code_opt.ok_or_else(|| NitroAdapterError::RpcTransport {
                method: "eth_getCode",
                detail: format!("missing eth_getCode result for {address:#x}"),
            })?;
            let account_opt = build_sim_account_from_parts(balance, nonce, code);
            if let Some(ref info) = account_opt
                && let Some(ref sim_code) = info.code
            {
                codes.insert(info.code_hash, sim_code.share());
            }
            accounts.insert(address, account_opt);
        }
        Ok(PrefetchedNitroState {
            accounts,
            codes,
            storage: self.storage,
        })
    }
}

fn apply_prefetch_batch_results(
    chunk: &[PrefetchOp],
    results: Vec<Result<serde_json::Value, NitroAdapterError>>,
    unique_slots: &[(Address, U256)],
    parts: &mut PrefetchPartialParts,
) -> Result<(), NitroAdapterError> {
    for (&op, res) in chunk.iter().zip(results) {
        let val = res?;
        match op {
            PrefetchOp::Balance(idx) => {
                let bal = decode_batch_u256("eth_getBalance", val)?;
                if let Some(slot) = parts.balances.get_mut(idx) {
                    *slot = Some(bal);
                }
            }
            PrefetchOp::Nonce(idx) => {
                let nonce = decode_batch_u64("eth_getTransactionCount", val)?;
                if let Some(slot) = parts.nonces.get_mut(idx) {
                    *slot = Some(nonce);
                }
            }
            PrefetchOp::Code(idx) => {
                let code = decode_batch_bytes("eth_getCode", val)?;
                if let Some(slot) = parts.codes.get_mut(idx) {
                    *slot = Some(code);
                }
            }
            PrefetchOp::Storage(idx) => {
                let key =
                    *unique_slots
                        .get(idx)
                        .ok_or_else(|| NitroAdapterError::RpcTransport {
                            method: "eth_getStorageAt",
                            detail: "prefetch storage index out of bounds".to_owned(),
                        })?;
                let slot_val = decode_batch_u256("eth_getStorageAt", val)?;
                parts.storage.insert(key, slot_val);
            }
        }
    }
    Ok(())
}

fn dedup_copy_slice<T: Copy + Eq + core::hash::Hash>(items: &[T]) -> Vec<T> {
    let mut seen: FxHashSet<T> =
        FxHashSet::with_capacity_and_hasher(items.len(), FxBuildHasher::default());
    let mut out: Vec<T> = Vec::with_capacity(items.len());
    for &item in items {
        if seen.insert(item) {
            out.push(item);
        }
    }
    out
}

fn build_sim_account_from_parts(balance: U256, nonce: u64, code: Bytes) -> Option<SimAccountInfo> {
    // TMPO19-13 / TMPO19-19: absent/empty account MUST return Ok(None), never Some(empty).
    if balance.is_zero() && nonce == 0 && code.is_empty() {
        return None;
    }
    let (code_hash, sim_code) = if code.is_empty() {
        (KECCAK256_EMPTY, None)
    } else {
        let bytecode = SimBytecode::from_stored(code);
        let hash = bytecode.code_hash();
        (hash, Some(bytecode))
    };
    Some(SimAccountInfo::new(balance, nonce, code_hash, sim_code))
}

fn decode_batch_u256(
    method: &'static str,
    val: serde_json::Value,
) -> Result<U256, NitroAdapterError> {
    match val {
        serde_json::Value::String(ref s) => {
            parse_u256_str(s).map_err(|err| NitroAdapterError::RpcTransport {
                method,
                detail: format!("failed to parse {method} U256 result: {err}"),
            })
        }
        serde_json::Value::Number(ref n) => {
            n.as_u64()
                .map(U256::from)
                .ok_or_else(|| NitroAdapterError::RpcTransport {
                    method,
                    detail: format!("failed to parse {method} U256 result: invalid integer {n}"),
                })
        }
        other => {
            let raw: HexU256 =
                serde_json::from_value(other).map_err(|err| NitroAdapterError::RpcTransport {
                    method,
                    detail: format!("failed to parse {method} U256 result: {err}"),
                })?;
            Ok(raw.0)
        }
    }
}

fn decode_batch_u64(
    method: &'static str,
    val: serde_json::Value,
) -> Result<u64, NitroAdapterError> {
    match val {
        serde_json::Value::String(ref s) => {
            parse_u64_hex_or_dec(s).map_err(|err| NitroAdapterError::RpcTransport {
                method,
                detail: format!("failed to parse {method} u64 result: {err}"),
            })
        }
        serde_json::Value::Number(ref n) => {
            n.as_u64().ok_or_else(|| NitroAdapterError::RpcTransport {
                method,
                detail: format!("failed to parse {method} u64 result: invalid integer {n}"),
            })
        }
        other => {
            let raw: HexU64 =
                serde_json::from_value(other).map_err(|err| NitroAdapterError::RpcTransport {
                    method,
                    detail: format!("failed to parse {method} u64 result: {err}"),
                })?;
            Ok(raw.0)
        }
    }
}

fn decode_batch_bytes(
    method: &'static str,
    val: serde_json::Value,
) -> Result<Bytes, NitroAdapterError> {
    if let serde_json::Value::String(ref s) = val
        && let Some(hex_body) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
    {
        return alloy_primitives::hex::decode(hex_body)
            .map(Bytes::from)
            .map_err(|err| NitroAdapterError::RpcTransport {
                method,
                detail: format!("failed to parse {method} bytes result: {err}"),
            });
    }
    serde_json::from_value(val).map_err(|err| NitroAdapterError::RpcTransport {
        method,
        detail: format!("failed to parse {method} bytes result: {err}"),
    })
}

/// Scans `bytes` for the first byte `< 0x20`, `>= 0x80`, `b'"'`, or `b'\\'` via an 8-byte SWAR
/// loop. Rejecting `>= 0x80` guarantees every matched slice is valid ASCII UTF-8 without a
/// separate UTF-8 pass while falling back to `serde_json` on non-ASCII or escaped strings.
#[inline]
fn find_plain_ascii_json_str_stop(bytes: &[u8]) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const QUOTE_SPLAT: u64 = 0x2222_2222_2222_2222;
    const BS_SPLAT: u64 = 0x5C5C_5C5C_5C5C_5C5C;

    let (chunks, _) = bytes.as_chunks::<8>();
    let mut idx = 0_usize;
    for &chunk in chunks {
        let w = u64::from_ne_bytes(chunk);
        let has_ctrl_or_non_ascii = (w.wrapping_sub(0x20 * LO) | w) & HI;
        let xq = w ^ QUOTE_SPLAT;
        let has_quote = xq.wrapping_sub(LO) & !xq & HI;
        let xb = w ^ BS_SPLAT;
        let has_bs = xb.wrapping_sub(LO) & !xb & HI;
        if (has_ctrl_or_non_ascii | has_quote | has_bs) != 0 {
            break;
        }
        idx = idx.saturating_add(8);
    }
    for (off, &b) in bytes.get(idx..)?.iter().enumerate() {
        if !(0x20..0x80).contains(&b) || b == b'"' || b == b'\\' {
            return Some(idx.saturating_add(off));
        }
    }
    None
}

#[inline]
fn parse_b256_hex_bytes_fast(bytes: &[u8]) -> Option<B256> {
    let hex_digits = bytes.strip_prefix(b"0x")?;
    if hex_digits.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    alloy_primitives::hex::decode_to_slice(hex_digits, &mut out).ok()?;
    Some(B256::from(out))
}

#[derive(Clone, Copy)]
enum FastScalar<'a> {
    Str(&'a [u8]),
    U64(u64),
    Null,
}

struct SwarJsonBatchCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SwarJsonBatchCursor<'a> {
    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos = self.pos.saturating_add(1);
        }
    }

    #[inline]
    fn eat(&mut self, expected: u8) -> Option<()> {
        (self.peek() == Some(expected)).then(|| self.pos = self.pos.saturating_add(1))
    }

    #[inline]
    fn eat_literal(&mut self, lit: &[u8]) -> Option<()> {
        self.bytes
            .get(self.pos..)?
            .starts_with(lit)
            .then(|| self.pos = self.pos.saturating_add(lit.len()))
    }

    #[inline]
    fn next_delim(&mut self, close: u8) -> Option<bool> {
        self.skip_ws();
        match self.peek()? {
            b',' => {
                self.pos = self.pos.saturating_add(1);
                self.skip_ws();
                Some(true)
            }
            b if b == close => {
                self.pos = self.pos.saturating_add(1);
                Some(false)
            }
            _ => None,
        }
    }

    #[inline]
    fn parse_plain_ascii_bytes(&mut self) -> Option<&'a [u8]> {
        self.eat(b'"')?;
        let start = self.pos;
        let rest = self.bytes.get(start..)?;
        let off = find_plain_ascii_json_str_stop(rest)?;
        if rest.get(off) != Some(&b'"') {
            return None;
        }
        let end = start.saturating_add(off);
        self.pos = end.saturating_add(1);
        self.bytes.get(start..end)
    }

    #[inline]
    fn parse_u64_digits(&mut self) -> Option<u64> {
        let first = self.peek()?;
        if !first.is_ascii_digit() {
            return None;
        }
        let mut val = u64::from(first.saturating_sub(b'0'));
        self.pos = self.pos.saturating_add(1);
        if first == b'0' {
            return self
                .peek()
                .is_none_or(|b| !b.is_ascii_digit() && !matches!(b, b'.' | b'e' | b'E'))
                .then_some(0);
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                val = val
                    .checked_mul(10)?
                    .checked_add(u64::from(b.saturating_sub(b'0')))?;
                self.pos = self.pos.saturating_add(1);
            } else if matches!(b, b'.' | b'e' | b'E') {
                return None;
            } else {
                break;
            }
        }
        Some(val)
    }

    #[inline]
    fn parse_object<F: FnMut(&mut Self, &'a [u8]) -> Option<()>>(
        &mut self,
        mut f: F,
    ) -> Option<()> {
        self.skip_ws();
        self.eat(b'{')?;
        self.skip_ws();
        if self.eat(b'}').is_some() {
            return Some(());
        }
        loop {
            let key = self.parse_plain_ascii_bytes()?;
            self.skip_ws();
            self.eat(b':')?;
            f(self, key)?;
            if !self.next_delim(b'}')? {
                return Some(());
            }
        }
    }

    #[inline]
    fn parse_array<F: FnMut(&mut Self) -> Option<()>>(&mut self, mut f: F) -> Option<()> {
        self.skip_ws();
        self.eat(b'[')?;
        self.skip_ws();
        if self.eat(b']').is_some() {
            return Some(());
        }
        loop {
            f(self)?;
            if !self.next_delim(b']')? {
                return Some(());
            }
        }
    }

    fn skip_value(&mut self, depth: usize) -> Option<()> {
        if depth > 16 {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'"' => self.parse_plain_ascii_bytes().map(|_| ()),
            b'{' => self.parse_object(|c, _| c.skip_value(depth.saturating_add(1))),
            b'[' => self.parse_array(|c| c.skip_value(depth.saturating_add(1))),
            b't' => self.eat_literal(b"true"),
            b'f' => self.eat_literal(b"false"),
            b'n' => self.eat_literal(b"null"),
            b'-' => {
                self.pos = self.pos.saturating_add(1);
                self.parse_u64_digits().map(|_| ())
            }
            b'0'..=b'9' => self.parse_u64_digits().map(|_| ()),
            _ => None,
        }
    }

    #[inline]
    fn parse_hex_or_dec_u64_value(&mut self) -> Option<u64> {
        self.skip_ws();
        match self.peek()? {
            b'"' => {
                let raw = self.parse_plain_ascii_bytes()?;
                raw.strip_prefix(b"0x").map_or_else(
                    || core::str::from_utf8(raw).ok()?.trim().parse::<u64>().ok(),
                    decode_hex_u64_fast,
                )
            }
            b'0'..=b'9' => self.parse_u64_digits(),
            _ => None,
        }
    }

    fn parse_header_object(&mut self) -> Option<NitroRpcBlockHeader> {
        let mut seen = 0_u8;
        let (mut number, mut timestamp) = (0_u64, 0_u64);
        let (mut hash, mut parent_hash, mut state_root) = (B256::ZERO, B256::ZERO, B256::ZERO);
        self.parse_object(|c, key| match key {
            b"number" if (seen & 1) == 0 => {
                seen |= 1;
                number = c.parse_hex_or_dec_u64_value()?;
                Some(())
            }
            b"hash" if (seen & 2) == 0 => {
                seen |= 2;
                c.skip_ws();
                hash = parse_b256_hex_bytes_fast(c.parse_plain_ascii_bytes()?)?;
                Some(())
            }
            b"parentHash" if (seen & 4) == 0 => {
                seen |= 4;
                c.skip_ws();
                parent_hash = parse_b256_hex_bytes_fast(c.parse_plain_ascii_bytes()?)?;
                Some(())
            }
            b"stateRoot" if (seen & 8) == 0 => {
                seen |= 8;
                c.skip_ws();
                state_root = parse_b256_hex_bytes_fast(c.parse_plain_ascii_bytes()?)?;
                Some(())
            }
            b"timestamp" if (seen & 16) == 0 => {
                seen |= 16;
                timestamp = c.parse_hex_or_dec_u64_value()?;
                Some(())
            }
            b"number" | b"hash" | b"parentHash" | b"stateRoot" | b"timestamp" => None,
            _ => c.skip_value(0),
        })?;
        (seen == 0b1_1111).then_some(NitroRpcBlockHeader {
            number,
            hash,
            parent_hash,
            state_root,
            timestamp,
        })
    }

    #[inline]
    fn parse_scalar_value(&mut self) -> Option<FastScalar<'a>> {
        self.skip_ws();
        match self.peek()? {
            b'"' => Some(FastScalar::Str(self.parse_plain_ascii_bytes()?)),
            b'n' => {
                self.eat_literal(b"null")?;
                Some(FastScalar::Null)
            }
            b'0'..=b'9' => Some(FastScalar::U64(self.parse_u64_digits()?)),
            _ => None,
        }
    }

    fn parse_batch_ordered<T, F: FnMut(&mut Self) -> Option<T>>(
        &mut self,
        requests: &[JsonRpcBatchEntry<'_>],
        mut parse_result: F,
    ) -> Option<Vec<T>> {
        let mut in_order: Vec<T> = Vec::with_capacity(requests.len());
        let mut out_of_order: Option<Vec<Option<T>>> = None;
        let mut id_map: Option<FxHashMap<u64, usize>> = None;
        let mut seen_count = 0_usize;
        self.parse_array(|c| {
            let mut id: Option<u64> = None;
            let mut result: Option<T> = None;
            c.parse_object(|obj, key| match key {
                b"id" if id.is_none() => {
                    obj.skip_ws();
                    id = Some(obj.parse_u64_digits()?);
                    Some(())
                }
                b"result" if result.is_none() => {
                    result = Some(parse_result(obj)?);
                    Some(())
                }
                b"error" | b"id" | b"result" => None,
                _ => obj.skip_value(0),
            })?;
            let (item_id, val) = (id?, result?);
            if out_of_order.is_none() && requests.get(seen_count).is_some_and(|r| r.id == item_id) {
                in_order.push(val);
            } else {
                let slots = out_of_order.get_or_insert_with(|| {
                    let mut buf: Vec<Option<T>> = (0..requests.len()).map(|_| None).collect();
                    for (idx, prev) in core::mem::take(&mut in_order).into_iter().enumerate() {
                        if let Some(slot) = buf.get_mut(idx) {
                            *slot = Some(prev);
                        }
                    }
                    buf
                });
                let map = id_map.get_or_insert_with(|| {
                    let mut m = FxHashMap::with_capacity_and_hasher(
                        requests.len(),
                        FxBuildHasher::default(),
                    );
                    for (pos, req) in requests.iter().enumerate() {
                        m.insert(req.id, pos);
                    }
                    m
                });
                let pos = *map.get(&item_id)?;
                if slots.get_mut(pos)?.replace(val).is_some() {
                    return None;
                }
            }
            seen_count = seen_count.saturating_add(1);
            Some(())
        })?;
        self.skip_ws();
        if self.pos != self.bytes.len() || seen_count != requests.len() {
            return None;
        }
        if let Some(slots) = out_of_order {
            let mut out = Vec::with_capacity(slots.len());
            for slot in slots {
                out.push(slot?);
            }
            Some(out)
        } else {
            Some(in_order)
        }
    }
}

fn try_decode_header_batch_fast(
    body: &[u8],
    requests: &[JsonRpcBatchEntry<'_>],
) -> Option<Vec<Option<NitroRpcBlockHeader>>> {
    let mut cur = SwarJsonBatchCursor {
        bytes: body,
        pos: 0,
    };
    cur.parse_batch_ordered(requests, |inner| {
        inner.skip_ws();
        if inner.peek() == Some(b'n') {
            inner.eat_literal(b"null")?;
            Some(None)
        } else {
            inner.parse_header_object().map(Some)
        }
    })
}

#[inline]
fn decode_fast_scalar_u256(val: FastScalar<'_>) -> Option<U256> {
    match val {
        FastScalar::Str(raw) => raw.strip_prefix(b"0x").map_or_else(
            || {
                core::str::from_utf8(raw)
                    .ok()
                    .and_then(|s| parse_u256_str(s).ok())
            },
            decode_hex_u256_fast,
        ),
        FastScalar::U64(n) => Some(U256::from(n)),
        FastScalar::Null => None,
    }
}

#[inline]
fn decode_fast_scalar_u64(val: FastScalar<'_>) -> Option<u64> {
    match val {
        FastScalar::Str(raw) => raw.strip_prefix(b"0x").map_or_else(
            || {
                core::str::from_utf8(raw)
                    .ok()
                    .and_then(|s| parse_u64_hex_or_dec(s).ok())
            },
            decode_hex_u64_fast,
        ),
        FastScalar::U64(n) => Some(n),
        FastScalar::Null => None,
    }
}

#[inline]
fn decode_fast_scalar_bytes(val: FastScalar<'_>) -> Option<Bytes> {
    let FastScalar::Str(raw) = val else {
        return None;
    };
    let hex_body = raw.strip_prefix(b"0x")?;
    if hex_body.is_empty() {
        return Some(Bytes::new());
    }
    alloy_primitives::hex::decode(hex_body)
        .ok()
        .map(Bytes::from)
}

enum DecodedPrefetchItem {
    Balance(usize, U256),
    Nonce(usize, u64),
    Code(usize, Bytes),
    Storage((Address, U256), U256),
}

fn try_decode_prefetch_batch_fast(
    body: &[u8],
    requests: &[JsonRpcBatchEntry<'_>],
    chunk: &[PrefetchOp],
    unique_slots: &[(Address, U256)],
    parts: &mut PrefetchPartialParts,
) -> Option<Result<(), NitroAdapterError>> {
    if chunk.len() != requests.len() {
        return None;
    }
    let mut cur = SwarJsonBatchCursor {
        bytes: body,
        pos: 0,
    };
    let scalars = cur.parse_batch_ordered(requests, SwarJsonBatchCursor::parse_scalar_value)?;
    let mut decoded: Vec<DecodedPrefetchItem> = Vec::with_capacity(chunk.len());
    for (&op, val) in chunk.iter().zip(scalars) {
        decoded.push(match op {
            PrefetchOp::Balance(idx) => {
                DecodedPrefetchItem::Balance(idx, decode_fast_scalar_u256(val)?)
            }
            PrefetchOp::Nonce(idx) => DecodedPrefetchItem::Nonce(idx, decode_fast_scalar_u64(val)?),
            PrefetchOp::Code(idx) => DecodedPrefetchItem::Code(idx, decode_fast_scalar_bytes(val)?),
            PrefetchOp::Storage(idx) => {
                DecodedPrefetchItem::Storage(*unique_slots.get(idx)?, decode_fast_scalar_u256(val)?)
            }
        });
    }
    for item in decoded {
        match item {
            DecodedPrefetchItem::Balance(idx, bal) => {
                if let Some(slot) = parts.balances.get_mut(idx) {
                    *slot = Some(bal);
                }
            }
            DecodedPrefetchItem::Nonce(idx, nonce) => {
                if let Some(slot) = parts.nonces.get_mut(idx) {
                    *slot = Some(nonce);
                }
            }
            DecodedPrefetchItem::Code(idx, code) => {
                if let Some(slot) = parts.codes.get_mut(idx) {
                    *slot = Some(code);
                }
            }
            DecodedPrefetchItem::Storage(key, slot_val) => {
                parts.storage.insert(key, slot_val);
            }
        }
    }
    Some(Ok(()))
}

fn try_decode_raw_tx_batch_fast(
    body: &[u8],
    requests: &[JsonRpcBatchEntry<'_>],
    chunk: &[B256],
    out: &mut Vec<Bytes>,
) -> Option<Result<(), NitroAdapterError>> {
    if chunk.len() != requests.len() {
        return None;
    }
    let mut cur = SwarJsonBatchCursor {
        bytes: body,
        pos: 0,
    };
    let scalars = cur.parse_batch_ordered(requests, SwarJsonBatchCursor::parse_scalar_value)?;
    let mut decoded: Vec<Bytes> = Vec::with_capacity(chunk.len());
    for (&tx_hash, val) in chunk.iter().zip(scalars) {
        let raw_opt = match val {
            FastScalar::Null => None,
            FastScalar::Str(_) => Some(decode_fast_scalar_bytes(val)?),
            FastScalar::U64(_) => return None,
        };
        match verify_raw_transaction_bytes(tx_hash, raw_opt) {
            Ok(bytes) => decoded.push(bytes),
            Err(err) => return Some(Err(err)),
        }
    }
    out.extend(decoded);
    Some(Ok(()))
}

fn try_decode_basic_account_batch_fast(
    body: &[u8],
    requests: &[JsonRpcBatchEntry<'_>],
) -> Option<Result<Option<SimAccountInfo>, NitroAdapterError>> {
    if requests.len() != 3 {
        return None;
    }
    let mut cur = SwarJsonBatchCursor {
        bytes: body,
        pos: 0,
    };
    let scalars = cur.parse_batch_ordered(requests, SwarJsonBatchCursor::parse_scalar_value)?;
    let [bal_s, nonce_s, code_s] = scalars.as_slice() else {
        return None;
    };
    Some(Ok(build_sim_account_from_parts(
        decode_fast_scalar_u256(*bal_s)?,
        decode_fast_scalar_u64(*nonce_s)?,
        decode_fast_scalar_bytes(*code_s)?,
    )))
}

fn verify_raw_transaction_bytes(
    tx_hash: B256,
    raw_opt: Option<Bytes>,
) -> Result<Bytes, NitroAdapterError> {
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

#[derive(Serialize)]
struct JsonRpcBatchEntry<'a> {
    jsonrpc: &'static str,
    id: u64,
    method: &'static str,
    params: JsonRpcBatchParams<'a>,
}

struct HexBlockNumberParam(u64);

impl Serialize for HexBlockNumberParam {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        if self.0 == 0 {
            return serializer.serialize_str("0x0");
        }
        let mut buf = [0u8; 18];
        let mut pos = buf.len();
        let mut n = self.0;
        while n > 0 {
            pos = pos.saturating_sub(1);
            let nib = usize::try_from(n & 0x0f).unwrap_or(0);
            if let (Some(slot), Some(&ch)) = (buf.get_mut(pos), HEX.get(nib)) {
                *slot = ch;
            }
            n >>= 4;
        }
        pos = pos.saturating_sub(2);
        if let Some(prefix) = buf.get_mut(pos..pos.saturating_add(2)) {
            prefix.copy_from_slice(b"0x");
        }
        let hex_str = buf
            .get(pos..)
            .and_then(|slice| core::str::from_utf8(slice).ok())
            .unwrap_or("0x0");
        serializer.serialize_str(hex_str)
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum JsonRpcBatchParams<'a> {
    AccountPinned(Address, &'a Eip1898BlockHashParam),
    StoragePinned(Address, B256, &'a Eip1898BlockHashParam),
    SingleHash([B256; 1]),
    BlockHeaderByNumber(HexBlockNumberParam, bool),
}

enum BatchResponseWire {
    Array(Vec<JsonRpcBatchResponseItem>),
    Object,
    Other,
}

impl<'de> Deserialize<'de> for BatchResponseWire {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BatchResponseWireVisitor;

        impl<'de> de::Visitor<'de> for BatchResponseWireVisitor {
            type Value = BatchResponseWire;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("JSON-RPC batch response array or error object")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(item) = seq.next_element::<JsonRpcBatchResponseItem>()? {
                    items.push(item);
                }
                Ok(BatchResponseWire::Array(items))
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<de::IgnoredAny, de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(BatchResponseWire::Object)
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(BatchResponseWire::Other)
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(BatchResponseWire::Other)
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(BatchResponseWire::Other)
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(BatchResponseWire::Other)
            }

            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(BatchResponseWire::Other)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(BatchResponseWire::Other)
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(BatchResponseWire::Other)
            }
        }

        deserializer.deserialize_any(BatchResponseWireVisitor)
    }
}

#[derive(Deserialize)]
struct JsonRpcBatchResponseItem {
    #[serde(default)]
    id: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_present_json_value")]
    result: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<JsonRpcErrorBody>,
}

fn deserialize_present_json_value<'de, D>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error>
where
    D: Deserializer<'de>,
{
    serde_json::Value::deserialize(deserializer).map(Some)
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
    #[serde(default)]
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
    block_hash: B256,
    #[serde(rename = "requireCanonical")]
    require_canonical: bool,
}

impl Eip1898BlockHashParam {
    const fn canonical(block_hash: B256) -> Self {
        Self {
            block_hash,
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
    slots: FxHashMap<FastU256Key, SlotAccumulator>,
}

impl AccountAccumulator {
    fn new(lifecycle: AccountLifecycle) -> Self {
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
            slots: FxHashMap::default(),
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

#[derive(Debug)]
struct StreamedTxMeta {
    tx_hash: Option<B256>,
    error: Option<String>,
    has_result: bool,
}

#[derive(Debug)]
struct ScratchAccount {
    balance: Option<U256>,
    nonce: Option<u64>,
    code: Option<Bytes>,
    storage_start: usize,
    storage_len: usize,
}

#[derive(Default)]
struct StreamedTxScratch {
    pre_accounts: FxHashMap<FastAddressKey, ScratchAccount>,
    post_accounts: FxHashMap<FastAddressKey, ScratchAccount>,
    pre_storage: Vec<(U256, U256)>,
    post_storage: Vec<(U256, U256)>,
    pre_slot_map: FxHashMap<FastU256Key, U256>,
    post_slot_map: FxHashMap<FastU256Key, U256>,
}

impl StreamedTxScratch {
    fn clear_tx(&mut self) {
        self.pre_accounts.clear();
        self.post_accounts.clear();
        self.pre_storage.clear();
        self.post_storage.clear();
    }
}

struct StreamedPrestateBlock {
    tx_meta: Vec<StreamedTxMeta>,
    accounts: FxHashMap<FastAddressKey, AccountAccumulator>,
    deployed_codes: FxHashMap<B256, Bytes>,
    arbos_touched: SmallVec<[Address; 4]>,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum StreamAccountField {
    Balance,
    Nonce,
    Code,
    Storage,
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum StreamFrameField {
    Pre,
    Post,
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
#[serde(field_identifier)]
enum StreamTxEntryField {
    #[serde(rename = "txHash")]
    TxHash,
    #[serde(rename = "error")]
    Error,
    #[serde(rename = "result")]
    Result,
    #[serde(other)]
    Other,
}

struct ScratchAccountSeed<'a> {
    storage_buf: &'a mut Vec<(U256, U256)>,
}

impl<'de> de::DeserializeSeed<'de> for ScratchAccountSeed<'_> {
    type Value = ScratchAccount;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ScratchAccountVisitor<'a> {
            storage_buf: &'a mut Vec<(U256, U256)>,
        }

        impl<'de> de::Visitor<'de> for ScratchAccountVisitor<'_> {
            type Value = ScratchAccount;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("prestateTracer account state object")
            }

            fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut balance: Option<U256> = None;
                let mut nonce: Option<u64> = None;
                let mut code: Option<Bytes> = None;
                let mut storage_start = self.storage_buf.len();
                let mut storage_len = 0usize;

                while let Some(key) = map.next_key::<StreamAccountField>()? {
                    match key {
                        StreamAccountField::Balance => {
                            balance = map.next_value::<Option<HexU256>>()?.map(|v| v.0);
                        }
                        StreamAccountField::Nonce => {
                            nonce = map.next_value::<Option<HexU64>>()?.map(|v| v.0);
                        }
                        StreamAccountField::Code => {
                            code = map.next_value::<Option<Bytes>>()?;
                        }
                        StreamAccountField::Storage => {
                            storage_start = self.storage_buf.len();
                            map.next_value_seed(ScratchStorageOptSeed {
                                storage_buf: self.storage_buf,
                            })?;
                            storage_len = self.storage_buf.len().saturating_sub(storage_start);
                        }
                        StreamAccountField::Other => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(ScratchAccount {
                    balance,
                    nonce,
                    code,
                    storage_start,
                    storage_len,
                })
            }
        }

        deserializer.deserialize_map(ScratchAccountVisitor {
            storage_buf: self.storage_buf,
        })
    }
}

struct ScratchStorageOptSeed<'a> {
    storage_buf: &'a mut Vec<(U256, U256)>,
}

impl<'de> de::DeserializeSeed<'de> for ScratchStorageOptSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ScratchStorageOptVisitor<'a> {
            storage_buf: &'a mut Vec<(U256, U256)>,
        }

        impl<'de> de::Visitor<'de> for ScratchStorageOptVisitor<'_> {
            type Value = ();

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("optional map of storage slots to values")
            }

            fn visit_none<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }

            fn visit_unit<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }

            fn visit_some<D2: Deserializer<'de>>(self, deserializer: D2) -> Result<(), D2::Error> {
                deserializer.deserialize_map(self)
            }

            fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
                while let Some((k, v)) = map.next_entry::<HexU256, HexU256>()? {
                    self.storage_buf.push((k.0, v.0));
                }
                Ok(())
            }
        }

        deserializer.deserialize_option(ScratchStorageOptVisitor {
            storage_buf: self.storage_buf,
        })
    }
}

struct ScratchAccountMapSeed<'a> {
    accounts: &'a mut FxHashMap<FastAddressKey, ScratchAccount>,
    storage_buf: &'a mut Vec<(U256, U256)>,
}

impl<'de> de::DeserializeSeed<'de> for ScratchAccountMapSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ScratchAccountMapVisitor<'a> {
            accounts: &'a mut FxHashMap<FastAddressKey, ScratchAccount>,
            storage_buf: &'a mut Vec<(U256, U256)>,
        }

        impl<'de> de::Visitor<'de> for ScratchAccountMapVisitor<'_> {
            type Value = ();

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("prestateTracer address-to-account map")
            }

            fn visit_none<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }

            fn visit_unit<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }

            fn visit_some<D2: Deserializer<'de>>(self, deserializer: D2) -> Result<(), D2::Error> {
                deserializer.deserialize_map(self)
            }

            fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
                while let Some(addr) = map.next_key::<Address>()? {
                    let acct = map.next_value_seed(ScratchAccountSeed {
                        storage_buf: self.storage_buf,
                    })?;
                    self.accounts.insert(FastAddressKey(addr), acct);
                }
                Ok(())
            }
        }

        deserializer.deserialize_option(ScratchAccountMapVisitor {
            accounts: self.accounts,
            storage_buf: self.storage_buf,
        })
    }
}

struct StreamedDiffFrameOptSeed<'a> {
    scratch: &'a mut StreamedTxScratch,
}

impl<'de> de::DeserializeSeed<'de> for StreamedDiffFrameOptSeed<'_> {
    type Value = bool;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FrameOptVisitor<'a> {
            scratch: &'a mut StreamedTxScratch,
        }

        impl<'de> de::Visitor<'de> for FrameOptVisitor<'_> {
            type Value = bool;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("optional prestateTracer diffMode frame")
            }

            fn visit_none<E: de::Error>(self) -> Result<bool, E> {
                Ok(false)
            }

            fn visit_unit<E: de::Error>(self) -> Result<bool, E> {
                Ok(false)
            }

            fn visit_some<D2: Deserializer<'de>>(
                self,
                deserializer: D2,
            ) -> Result<bool, D2::Error> {
                deserializer.deserialize_map(self)
            }

            fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<bool, M::Error> {
                while let Some(key) = map.next_key::<StreamFrameField>()? {
                    match key {
                        StreamFrameField::Pre => {
                            map.next_value_seed(ScratchAccountMapSeed {
                                accounts: &mut self.scratch.pre_accounts,
                                storage_buf: &mut self.scratch.pre_storage,
                            })?;
                        }
                        StreamFrameField::Post => {
                            map.next_value_seed(ScratchAccountMapSeed {
                                accounts: &mut self.scratch.post_accounts,
                                storage_buf: &mut self.scratch.post_storage,
                            })?;
                        }
                        StreamFrameField::Other => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(true)
            }
        }

        deserializer.deserialize_option(FrameOptVisitor {
            scratch: self.scratch,
        })
    }
}

struct StreamedTxEntrySeed<'a> {
    scratch: &'a mut StreamedTxScratch,
}

impl<'de> de::DeserializeSeed<'de> for StreamedTxEntrySeed<'_> {
    type Value = StreamedTxMeta;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct TxEntryVisitor<'a> {
            scratch: &'a mut StreamedTxScratch,
        }

        impl<'de> de::Visitor<'de> for TxEntryVisitor<'_> {
            type Value = StreamedTxMeta;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("prestateTracer transaction entry")
            }

            fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut tx_hash: Option<B256> = None;
                let mut error: Option<String> = None;
                let mut has_result = false;
                while let Some(key) = map.next_key::<StreamTxEntryField>()? {
                    match key {
                        StreamTxEntryField::TxHash => {
                            tx_hash = map.next_value::<Option<B256>>()?;
                        }
                        StreamTxEntryField::Error => {
                            error = map.next_value::<Option<String>>()?;
                        }
                        StreamTxEntryField::Result => {
                            has_result = map.next_value_seed(StreamedDiffFrameOptSeed {
                                scratch: self.scratch,
                            })?;
                        }
                        StreamTxEntryField::Other => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(StreamedTxMeta {
                    tx_hash,
                    error,
                    has_result,
                })
            }
        }

        deserializer.deserialize_map(TxEntryVisitor {
            scratch: self.scratch,
        })
    }
}

fn flush_streamed_tx_scratch(
    scratch: &mut StreamedTxScratch,
    accounts: &mut FxHashMap<FastAddressKey, AccountAccumulator>,
    deployed_codes: &mut FxHashMap<B256, Bytes>,
    arbos_touched: &mut SmallVec<[Address; 4]>,
) {
    for (addr_key, pre_acct) in scratch.pre_accounts.drain() {
        let post_opt = scratch.post_accounts.remove(&addr_key);
        apply_scratch_account_step(
            addr_key,
            Some(pre_acct),
            post_opt,
            &scratch.pre_storage,
            &scratch.post_storage,
            &mut scratch.pre_slot_map,
            &mut scratch.post_slot_map,
            accounts,
            deployed_codes,
            arbos_touched,
        );
    }
    for (addr_key, post_acct) in scratch.post_accounts.drain() {
        apply_scratch_account_step(
            addr_key,
            None,
            Some(post_acct),
            &scratch.pre_storage,
            &scratch.post_storage,
            &mut scratch.pre_slot_map,
            &mut scratch.post_slot_map,
            accounts,
            deployed_codes,
            arbos_touched,
        );
    }
}

fn apply_post_code_transition(
    code: &Bytes,
    pre_code: Option<&Bytes>,
    pre_code_hash: Option<B256>,
    acc: &mut AccountAccumulator,
    deployed_codes: &mut FxHashMap<B256, Bytes>,
) {
    let unchanged_from_pre = pre_code.is_some_and(|p| p == code);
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

#[expect(
    clippy::too_many_arguments,
    reason = "reuses scratch storage buffers across streamed prestateTracer transactions with zero intermediate BTreeMaps"
)]
fn apply_scratch_account_step(
    addr_key: FastAddressKey,
    pre_opt: Option<ScratchAccount>,
    post_opt: Option<ScratchAccount>,
    pre_storage_buf: &[(U256, U256)],
    post_storage_buf: &[(U256, U256)],
    pre_slot_map: &mut FxHashMap<FastU256Key, U256>,
    post_slot_map: &mut FxHashMap<FastU256Key, U256>,
    accounts: &mut FxHashMap<FastAddressKey, AccountAccumulator>,
    deployed_codes: &mut FxHashMap<B256, Bytes>,
    arbos_touched: &mut SmallVec<[Address; 4]>,
) {
    if is_arbos_precompile(addr_key.0) {
        record_arbos_precompile(arbos_touched, addr_key.0);
    }
    let initial_lifecycle = if pre_opt.is_some() {
        AccountLifecycle::Existing
    } else {
        AccountLifecycle::Created
    };
    let acc = accounts
        .entry(addr_key)
        .or_insert_with(|| AccountAccumulator::new(initial_lifecycle));

    let mut pre_code_hash: Option<B256> = None;
    if let Some(ref pre) = pre_opt {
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
            acc.lifecycle = acc.lifecycle.on_destroy();
            acc.header_mutated = true;
            acc.next_balance = Some(U256::ZERO);
            acc.next_nonce = Some(0);
            acc.next_codehash = Some(KECCAK256_EMPTY);
            let pre_end = pre.storage_start.saturating_add(pre.storage_len);
            if let Some(slice) = pre_storage_buf.get(pre.storage_start..pre_end) {
                for &(slot, pre_val) in slice {
                    record_acct_slot(&mut acc.slots, FastU256Key(slot), pre_val, U256::ZERO);
                }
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
            if let Some(ref code) = post.code {
                apply_post_code_transition(
                    code,
                    pre_any.as_ref().and_then(|p| p.code.as_ref()),
                    pre_code_hash,
                    acc,
                    deployed_codes,
                );
            }

            let post_end = post.storage_start.saturating_add(post.storage_len);
            let post_slice = post_storage_buf
                .get(post.storage_start..post_end)
                .unwrap_or(&[]);
            let pre_slice = pre_any
                .as_ref()
                .and_then(|p| {
                    pre_storage_buf
                        .get(p.storage_start..p.storage_start.saturating_add(p.storage_len))
                })
                .unwrap_or(&[]);
            merge_scratch_storage_step(
                pre_slice,
                post_slice,
                pre_slot_map,
                post_slot_map,
                &mut acc.slots,
            );
        }
        (None, None) => {}
    }
}

fn merge_scratch_storage_step(
    pre_slice: &[(U256, U256)],
    post_slice: &[(U256, U256)],
    pre_slot_map: &mut FxHashMap<FastU256Key, U256>,
    post_slot_map: &mut FxHashMap<FastU256Key, U256>,
    slots: &mut FxHashMap<FastU256Key, SlotAccumulator>,
) {
    if pre_slice.is_empty() {
        for &(slot, post_val) in post_slice {
            record_acct_slot(slots, FastU256Key(slot), U256::ZERO, post_val);
        }
    } else if post_slice.is_empty() {
        for &(slot, pre_val) in pre_slice {
            record_acct_slot(slots, FastU256Key(slot), pre_val, U256::ZERO);
        }
    } else {
        pre_slot_map.clear();
        post_slot_map.clear();
        for &(slot, pre_val) in pre_slice {
            pre_slot_map.insert(FastU256Key(slot), pre_val);
        }
        for &(slot, post_val) in post_slice {
            post_slot_map.insert(FastU256Key(slot), post_val);
        }
        for (slot_key, pre_val) in pre_slot_map.drain() {
            let next_val = post_slot_map.remove(&slot_key).unwrap_or(U256::ZERO);
            record_acct_slot(slots, slot_key, pre_val, next_val);
        }
        for (slot_key, post_val) in post_slot_map.drain() {
            record_acct_slot(slots, slot_key, U256::ZERO, post_val);
        }
    }
}

impl<'de> Deserialize<'de> for StreamedPrestateBlock {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StreamedPrestateBlockVisitor;

        impl<'de> de::Visitor<'de> for StreamedPrestateBlockVisitor {
            type Value = StreamedPrestateBlock;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("array of prestateTracer transaction entries")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut tx_meta = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                let mut accounts: FxHashMap<FastAddressKey, AccountAccumulator> =
                    FxHashMap::default();
                let mut deployed_codes: FxHashMap<B256, Bytes> = FxHashMap::default();
                let mut arbos_touched: SmallVec<[Address; 4]> = SmallVec::new();
                let mut scratch = StreamedTxScratch::default();

                while let Some(meta) = seq.next_element_seed(StreamedTxEntrySeed {
                    scratch: &mut scratch,
                })? {
                    if meta.error.is_none() && meta.has_result {
                        flush_streamed_tx_scratch(
                            &mut scratch,
                            &mut accounts,
                            &mut deployed_codes,
                            &mut arbos_touched,
                        );
                    }
                    scratch.clear_tx();
                    tx_meta.push(meta);
                }

                Ok(StreamedPrestateBlock {
                    tx_meta,
                    accounts,
                    deployed_codes,
                    arbos_touched,
                })
            }
        }

        deserializer.deserialize_seq(StreamedPrestateBlockVisitor)
    }
}

fn finalize_streamed_prestate_block(
    block_number: u64,
    block_hash: B256,
    txs: &[NitroRpcTransaction],
    receipts: &[NitroRpcReceipt],
    streamed: StreamedPrestateBlock,
) -> Result<(BundleDiffView, ReconciliationSummary), NitroAdapterError> {
    if receipts.len() != txs.len() {
        return Err(NitroAdapterError::Decode(format!(
            "incomplete block receipts for block {block_number} ({block_hash:#x}): got {} receipts for {} txs",
            receipts.len(),
            txs.len()
        )));
    }
    if streamed.tx_meta.len() != txs.len() {
        return Err(NitroAdapterError::Decode(format!(
            "incomplete prestateTracer entries for block {block_number} ({block_hash:#x}): got {} traces for {} txs",
            streamed.tx_meta.len(),
            txs.len()
        )));
    }
    validate_receipt_set_completeness(block_number, block_hash, txs, receipts)?;

    for (idx, (tx, meta)) in txs.iter().zip(streamed.tx_meta.iter()).enumerate() {
        if let Some(trace_tx_hash) = meta.tx_hash
            && trace_tx_hash != tx.hash
        {
            return Err(NitroAdapterError::Decode(format!(
                "prestateTracer txHash mismatch at index {idx} in block {block_hash:#x}: expected {:#x}, got {trace_tx_hash:#x}",
                tx.hash
            )));
        }
        if let Some(err_msg) = &meta.error {
            return Err(NitroAdapterError::Decode(format!(
                "prestateTracer error on tx index {idx} in block {block_hash:#x}: {err_msg}"
            )));
        }
        if !meta.has_result {
            return Err(NitroAdapterError::Decode(format!(
                "missing prestateTracer result on tx index {idx} ({:#x}) in block {block_hash:#x}",
                tx.hash
            )));
        }
    }

    finalize_reconciled_diff(
        block_number,
        block_hash,
        txs,
        receipts,
        streamed.accounts,
        streamed.deployed_codes,
        streamed.arbos_touched,
    )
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

    let acct_cap = traces.len().min(256);
    let mut accounts: FxHashMap<FastAddressKey, AccountAccumulator> =
        FxHashMap::with_capacity_and_hasher(acct_cap, FxBuildHasher::default());
    let mut deployed_codes_map: FxHashMap<B256, Bytes> = FxHashMap::default();
    let mut arbos_touched: SmallVec<[Address; 4]> = SmallVec::new();

    accumulate_prestate_traces(
        block_hash,
        txs,
        traces,
        &mut accounts,
        &mut deployed_codes_map,
        &mut arbos_touched,
    )?;

    finalize_reconciled_diff(
        block_number,
        block_hash,
        txs,
        receipts,
        accounts,
        deployed_codes_map,
        arbos_touched,
    )
}

fn finalize_reconciled_diff(
    block_number: u64,
    block_hash: B256,
    txs: &[NitroRpcTransaction],
    receipts: &[NitroRpcReceipt],
    accounts: FxHashMap<FastAddressKey, AccountAccumulator>,
    deployed_codes_map: FxHashMap<B256, Bytes>,
    mut arbos_touched: SmallVec<[Address; 4]>,
) -> Result<(BundleDiffView, ReconciliationSummary), NitroAdapterError> {
    let (account_diffs, storage_diffs, stylus_mutations) = finalize_accounts_and_slots(accounts);

    let mut deployed_codes: Vec<DeployedCodeDiff> = deployed_codes_map
        .into_iter()
        .map(|(codehash, bytecode)| DeployedCodeDiff { codehash, bytecode })
        .collect();
    deployed_codes.sort_unstable_by_key(|diff| diff.codehash);

    let receipt_logs =
        extract_receipt_logs(block_number, block_hash, receipts, &mut arbos_touched)?;
    arbos_touched.sort_unstable();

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
        arbos_precompiles_touched: arbos_touched.into_vec(),
        delayed_or_system_tx_count,
    };

    Ok((diff, summary))
}

#[inline]
fn record_arbos_precompile(arbos_touched: &mut SmallVec<[Address; 4]>, addr: Address) {
    if !arbos_touched.contains(&addr) {
        arbos_touched.push(addr);
    }
}

fn validate_receipt_set_completeness(
    block_number: u64,
    block_hash: B256,
    txs: &[NitroRpcTransaction],
    receipts: &[NitroRpcReceipt],
) -> Result<(), NitroAdapterError> {
    let mut by_hash: FxHashMap<B256, &NitroRpcReceipt> =
        FxHashMap::with_capacity_and_hasher(receipts.len(), FxBuildHasher::default());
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
    accounts: &mut FxHashMap<FastAddressKey, AccountAccumulator>,
    deployed_codes_map: &mut FxHashMap<B256, Bytes>,
    arbos_touched: &mut SmallVec<[Address; 4]>,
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
                record_arbos_precompile(arbos_touched, addr);
            }
            let initial_lifecycle = if pre_opt.is_some() {
                AccountLifecycle::Existing
            } else {
                AccountLifecycle::Created
            };
            let acc = accounts
                .entry(FastAddressKey(addr))
                .or_insert_with(|| AccountAccumulator::new(initial_lifecycle));

            apply_account_prestate_step(pre_opt, post_opt, acc, deployed_codes_map);
        }
    }
    Ok(())
}

fn finalize_accounts_and_slots(
    accounts: FxHashMap<FastAddressKey, AccountAccumulator>,
) -> (
    Vec<AccountDiff>,
    Vec<StorageSlotDiff>,
    Vec<StylusContractMutation>,
) {
    let mut sorted_accounts: Vec<(Address, AccountAccumulator)> =
        accounts.into_iter().map(|(k, v)| (k.0, v)).collect();
    sorted_accounts.sort_unstable_by_key(|(addr, _)| *addr);

    let total_slots: usize = sorted_accounts.iter().map(|(_, a)| a.slots.len()).sum();
    let mut account_diffs = Vec::with_capacity(sorted_accounts.len());
    let mut storage_diffs = Vec::with_capacity(total_slots);
    let mut stylus_mutations = Vec::new();

    for (address, acc) in sorted_accounts {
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

        if !acc.slots.is_empty() {
            let start = storage_diffs.len();
            for (slot_key, slot_acc) in acc.slots {
                if slot_acc.prev_value != slot_acc.next_value {
                    storage_diffs.push(StorageSlotDiff {
                        address,
                        slot: slot_key.0,
                        prev_value: slot_acc.prev_value,
                        next_value: slot_acc.next_value,
                    });
                }
            }
            if storage_diffs.len() > start.saturating_add(1)
                && let Some(slice) = storage_diffs.get_mut(start..)
            {
                slice.sort_unstable_by_key(|diff| diff.slot);
            }
        }
    }
    (account_diffs, storage_diffs, stylus_mutations)
}

fn extract_receipt_logs(
    block_number: u64,
    block_hash: B256,
    receipts: &[NitroRpcReceipt],
    arbos_touched: &mut SmallVec<[Address; 4]>,
) -> Result<Vec<CommittedReceiptLog>, NitroAdapterError> {
    let total_logs: usize = receipts.iter().map(|r| r.logs.len()).sum();
    let mut receipt_logs = Vec::with_capacity(total_logs);
    let mut prev_sort_key: Option<(u32, u32)> = None;
    let mut is_sorted = true;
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
                record_arbos_precompile(arbos_touched, log.address);
            }
            let sort_key = (log.transaction_index, log.log_index);
            if let Some(prev) = prev_sort_key
                && sort_key < prev
            {
                is_sorted = false;
            }
            prev_sort_key = Some(sort_key);
            receipt_logs.push(CommittedReceiptLog {
                block_number: log.block_number,
                tx_index: log.transaction_index,
                tx_hash: log.transaction_hash,
                log_index: log.log_index,
                address: log.address,
                topics: SmallVec::from_slice(&log.topics),
                data: Bytes::clone(&log.data),
            });
        }
    }
    if !is_sorted {
        receipt_logs.sort_by_key(|log| (log.tx_index, log.log_index));
    }
    Ok(receipt_logs)
}

#[inline]
fn record_acct_slot(
    slots: &mut FxHashMap<FastU256Key, SlotAccumulator>,
    slot: FastU256Key,
    prev_val: U256,
    next_val: U256,
) {
    let entry = slots.entry(slot).or_insert(SlotAccumulator {
        prev_value: prev_val,
        next_value: prev_val,
    });
    entry.next_value = next_val;
}

fn merge_account_storage_step(
    pre_storage: &BTreeMap<U256, U256>,
    post_storage: &BTreeMap<U256, U256>,
    slots: &mut FxHashMap<FastU256Key, SlotAccumulator>,
) {
    if pre_storage.is_empty() {
        for (&slot, &post_val) in post_storage {
            record_acct_slot(slots, FastU256Key(slot), U256::ZERO, post_val);
        }
        return;
    }
    if post_storage.is_empty() {
        for (&slot, &pre_val) in pre_storage {
            record_acct_slot(slots, FastU256Key(slot), pre_val, U256::ZERO);
        }
        return;
    }
    let mut pre_iter = pre_storage.iter().peekable();
    let mut post_iter = post_storage.iter().peekable();
    loop {
        match (pre_iter.peek(), post_iter.peek()) {
            (Some(&(&pre_slot, _)), Some(&(&post_slot, _))) => match pre_slot.cmp(&post_slot) {
                CmpOrdering::Less => {
                    let Some((&slot, &pre_val)) = pre_iter.next() else {
                        break;
                    };
                    record_acct_slot(slots, FastU256Key(slot), pre_val, U256::ZERO);
                }
                CmpOrdering::Greater => {
                    let Some((&slot, &post_val)) = post_iter.next() else {
                        break;
                    };
                    record_acct_slot(slots, FastU256Key(slot), U256::ZERO, post_val);
                }
                CmpOrdering::Equal => {
                    let (Some((&slot, &pre_val)), Some((_, &post_val))) =
                        (pre_iter.next(), post_iter.next())
                    else {
                        break;
                    };
                    record_acct_slot(slots, FastU256Key(slot), pre_val, post_val);
                }
            },
            (Some(_), None) => {
                for (&slot, &pre_val) in pre_iter {
                    record_acct_slot(slots, FastU256Key(slot), pre_val, U256::ZERO);
                }
                break;
            }
            (None, Some(_)) => {
                for (&slot, &post_val) in post_iter {
                    record_acct_slot(slots, FastU256Key(slot), U256::ZERO, post_val);
                }
                break;
            }
            (None, None) => break,
        }
    }
}

fn apply_account_prestate_step(
    pre_opt: Option<&PrestateAccountState>,
    post_opt: Option<&PrestateAccountState>,
    acc: &mut AccountAccumulator,
    deployed_codes: &mut FxHashMap<B256, Bytes>,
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
                record_acct_slot(&mut acc.slots, FastU256Key(slot), pre_val, U256::ZERO);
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
                apply_post_code_transition(
                    code,
                    pre_any.and_then(|p| p.code.as_ref()),
                    pre_code_hash,
                    acc,
                    deployed_codes,
                );
            }

            // Consolidate storage slots via O(S) 2-pointer merge over sorted pre/post maps.
            if let Some(pre) = pre_any {
                merge_account_storage_step(&pre.storage, &post.storage, &mut acc.slots);
            } else {
                for (&slot, &post_val) in &post.storage {
                    record_acct_slot(&mut acc.slots, FastU256Key(slot), U256::ZERO, post_val);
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
    build_canonical_block_frame_inner(block, receipts, None)
}

fn build_canonical_block_frame_inner(
    block: &NitroRpcBlock,
    receipts: &[NitroRpcReceipt],
    mut preverified_envelopes: Option<Vec<Option<Bytes>>>,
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
    let mut receipt_by_hash: FxHashMap<B256, &NitroRpcReceipt> =
        FxHashMap::with_capacity_and_hasher(receipts.len(), FxBuildHasher::default());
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
        let preverified = preverified_envelopes
            .as_mut()
            .and_then(|v| v.get_mut(idx))
            .and_then(Option::take);
        let raw_eip2718 = if let Some(verified) = preverified {
            verified
        } else {
            reconstruct_signed_eip2718_envelope(tx)?.ok_or_else(|| {
                NitroAdapterError::Decode(format!(
                    "tx {:#x} missing raw EIP-2718 envelope and complete typed signing fields",
                    tx.hash
                ))
            })?
        };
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
    let mut extra_accts = 0usize;
    let mut extra_slots = 0usize;
    let mut extra_logs = 0usize;
    for d in diffs.iter().skip(1) {
        extra_accts = extra_accts.saturating_add(d.account_diffs.len());
        extra_slots = extra_slots.saturating_add(d.storage_diffs.len());
        extra_logs = extra_logs.saturating_add(d.receipt_logs.len());
    }
    let mut iter = diffs.into_iter();
    let Some(mut merged) = iter.next() else {
        return BundleDiffView::default();
    };
    merged.account_diffs.reserve(extra_accts);
    merged.storage_diffs.reserve(extra_slots);
    merged.receipt_logs.reserve(extra_logs);
    let mut seen_codes: FxHashSet<B256> =
        FxHashSet::with_capacity_and_hasher(merged.deployed_codes.len(), FxBuildHasher::default());
    for code in &merged.deployed_codes {
        seen_codes.insert(code.codehash);
    }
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
        self.reconcile_with_parent(block_hash, None).await
    }

    async fn reconcile_with_parent(
        &self,
        block_hash: B256,
        parent: Option<oneshot::Sender<B256>>,
    ) -> Result<ReconciledBlock, NitroAdapterError> {
        let fetch_block_and_receipts = async {
            let (block, receipts) = tokio::try_join!(
                self.rpc.get_block_by_hash(block_hash),
                self.rpc.get_block_receipts(block_hash),
            )?;
            // A missing receipt already makes this block unusable. Let the
            // normal validation report it without starting older blocks.
            if block.transactions.len() == receipts.len()
                && let Some(tx) = parent
            {
                let _ = tx.send(block.parent_hash);
            }
            Ok((block, receipts))
        };
        let ((block, receipts), streamed_traces) = tokio::try_join!(
            fetch_block_and_receipts,
            self.rpc.debug_trace_block_prestate_streamed(block_hash),
        )?;

        // D2-15: Ensure every tx carries a real hash-verified EIP-2718 raw envelope via typed
        // reconstruction or batched `eth_getRawTransactionByHash` fallback (never substituting
        // `tx.input`), retaining each verified envelope so `build_canonical_block_frame_inner`
        // never re-encodes or re-hashes transactions twice.
        let mut verified_envelopes: Vec<Option<Bytes>> =
            Vec::with_capacity(block.transactions.len());
        let mut missing_indices: Vec<usize> = Vec::new();
        let mut missing_hashes: Vec<B256> = Vec::new();
        for (idx, tx) in block.transactions.iter().enumerate() {
            if let Some(raw) = reconstruct_signed_eip2718_envelope(tx)? {
                verified_envelopes.push(Some(raw));
            } else {
                verified_envelopes.push(None);
                missing_indices.push(idx);
                missing_hashes.push(tx.hash);
            }
        }
        if !missing_hashes.is_empty() {
            let fetched_raws = self
                .rpc
                .get_raw_transactions_by_hash_batch(&missing_hashes)
                .await?;
            if fetched_raws.len() != missing_indices.len() {
                return Err(NitroAdapterError::Decode(format!(
                    "batched eth_getRawTransactionByHash returned {} items for {} requested txs",
                    fetched_raws.len(),
                    missing_indices.len()
                )));
            }
            for (tx_idx, raw) in missing_indices.into_iter().zip(fetched_raws) {
                let Some(slot) = verified_envelopes.get_mut(tx_idx) else {
                    return Err(NitroAdapterError::Decode(format!(
                        "tx index {tx_idx} out of bounds during raw tx backfill"
                    )));
                };
                *slot = Some(raw);
            }
        }

        let frame = build_canonical_block_frame_inner(&block, &receipts, Some(verified_envelopes))?;
        let (diff, summary) = finalize_streamed_prestate_block(
            block.number,
            block.hash,
            &block.transactions,
            &receipts,
            streamed_traces,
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

    async fn discover_ancestor_chain_hashes(
        &self,
        target_ref: BlockRef,
        current_tip: BlockRef,
        remaining_budget: usize,
    ) -> Vec<B256> {
        if remaining_budget <= 1
            || target_ref.number == 0
            || !self.rpc.inner.batch_supported.load(Ordering::Relaxed)
        {
            return Vec::new();
        }
        let mut verified = Vec::new();
        let mut scan_parent = target_ref.parent_hash;
        let mut scan_height = target_ref.number.saturating_sub(1);
        let mut hit_ancestor = false;
        let mut mismatched = false;

        // Stage 1: forward multi-block catch-up above `current_tip.number`.
        if target_ref.number > current_tip.number.saturating_add(1) {
            let max_span = u64::try_from(remaining_budget).unwrap_or(u64::MAX);
            let min_h = current_tip
                .number
                .saturating_add(1)
                .max(scan_height.saturating_add(1).saturating_sub(max_span));
            if min_h <= scan_height {
                let numbers: Vec<u64> = (min_h..=scan_height).collect();
                let Some(headers) = self.rpc.get_block_headers_by_number_batch(&numbers).await
                else {
                    return verified;
                };
                self.verify_header_segment(
                    &numbers,
                    &headers,
                    remaining_budget,
                    &mut verified,
                    &mut scan_parent,
                    &mut scan_height,
                    &mut hit_ancestor,
                    &mut mismatched,
                );
            }
        }

        // Stage 2: deep reorg ancestry walk down to `canonical_window`'s oldest block + 1.
        if !hit_ancestor && !mismatched && verified.len() < remaining_budget && scan_height > 0 {
            let left = remaining_budget.saturating_sub(verified.len());
            let max_span = u64::try_from(left).unwrap_or(u64::MAX);
            let window_oldest = self.canonical_window.front().map_or(0, |b| b.number);
            let min_h = window_oldest
                .saturating_add(1)
                .max(scan_height.saturating_add(1).saturating_sub(max_span));
            if min_h <= scan_height {
                let numbers: Vec<u64> = (min_h..=scan_height).collect();
                let Some(headers) = self.rpc.get_block_headers_by_number_batch(&numbers).await
                else {
                    return verified;
                };
                self.verify_header_segment(
                    &numbers,
                    &headers,
                    remaining_budget,
                    &mut verified,
                    &mut scan_parent,
                    &mut scan_height,
                    &mut hit_ancestor,
                    &mut mismatched,
                );
            }
        }

        verified
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "descending header-chain verifier threads explicit cursor and termination flags"
    )]
    fn verify_header_segment(
        &self,
        numbers: &[u64],
        headers: &[Option<NitroRpcBlockHeader>],
        budget: usize,
        verified: &mut Vec<B256>,
        scan_parent: &mut B256,
        scan_height: &mut u64,
        hit_ancestor: &mut bool,
        mismatched: &mut bool,
    ) {
        for (&height, maybe_hdr) in numbers.iter().zip(headers.iter()).rev() {
            if verified.len() >= budget {
                break;
            }
            let Some(hdr) = maybe_hdr else {
                *mismatched = true;
                break;
            };
            if hdr.number != height || hdr.hash != *scan_parent {
                *mismatched = true;
                break;
            }
            verified.push(hdr.hash);
            *scan_parent = hdr.parent_hash;
            *scan_height = height.saturating_sub(1);
            if self.canonical_window.iter().any(|b| b.hash == *scan_parent) {
                *hit_ancestor = true;
                break;
            }
            if height == 0 {
                break;
            }
        }
    }

    // When headers are unavailable or disagree with the chain, follow the
    // actual parent links. Each hash-checked block can start its parent's
    // lookup once receipts arrive, while traces are pending. Ordered buffering
    // preserves descending error precedence and bounds speculative work.
    async fn walk_by_parent_hash(
        &self,
        cursor: B256,
        branch: &mut Vec<ReconciledBlock>,
    ) -> Result<Option<usize>, NitroAdapterError> {
        let remaining = self.max_reorg_depth.saturating_sub(branch.len());
        let (first, start) = oneshot::channel();
        let _ = first.send(cursor);
        let blocks = stream::unfold(start, |next| async move {
            let hash = next.await.ok()?;
            if self.canonical_window.iter().any(|b| b.hash == hash) {
                return None;
            }
            let (parent, receiver) = oneshot::channel();
            Some((self.reconcile_with_parent(hash, Some(parent)), receiver))
        })
        .take(remaining)
        .buffered(NITRO_RECONCILE_MAX_CONCURRENCY);
        let mut blocks = core::pin::pin!(blocks);
        while let Some(result) = blocks.next().await {
            branch.push(result?);
        }
        Ok(branch.last().and_then(|last| {
            self.canonical_window
                .iter()
                .position(|b| b.hash == last.frame.header.parent_hash)
        }))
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

        if common_ancestor_pos.is_none() {
            let remaining_budget = self.max_reorg_depth.saturating_sub(branch_reversed.len());
            let verified_hashes = self
                .discover_ancestor_chain_hashes(target_ref, current_tip, remaining_budget)
                .await;
            if !verified_hashes.is_empty() {
                let sem = tokio::sync::Semaphore::new(NITRO_RECONCILE_MAX_CONCURRENCY);
                let futs = verified_hashes.iter().map(|&block_hash| {
                    let sem_ref = &sem;
                    async move {
                        let _permit = sem_ref.acquire().await.map_err(|_| {
                            NitroAdapterError::RpcTransport {
                                method: "eth_getBlockByHash",
                                detail: "reconcile concurrency semaphore closed".to_owned(),
                            }
                        })?;
                        self.reconcile_block(block_hash).await
                    }
                });
                let results = join_all(futs).await;
                for res in results {
                    let parent_reconciled = res?;
                    cursor_parent = parent_reconciled.frame.header.parent_hash;
                    branch_reversed.push(parent_reconciled);
                    common_ancestor_pos = self
                        .canonical_window
                        .iter()
                        .position(|b| b.hash == cursor_parent);
                    if common_ancestor_pos.is_some() {
                        break;
                    }
                }
            }
        }

        if common_ancestor_pos.is_none() && branch_reversed.len() < self.max_reorg_depth {
            common_ancestor_pos = self
                .walk_by_parent_hash(cursor_parent, &mut branch_reversed)
                .await?;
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

enum BridgeControlRequest {
    Prefetch {
        accounts: Vec<Address>,
        slots: Vec<(Address, U256)>,
        reply: mpsc::SyncSender<Result<(), NitroAdapterError>>,
    },
}

/// RAII handle owning the background worker thread serving a [`NitroStateHandle`].
///
/// When all [`NitroStateHandle`] clones are dropped, the request channel closes and the worker
/// thread exits cleanly.
#[derive(Debug)]
pub struct NitroStateBridgeGuard {
    control_tx: Option<tokio::sync::mpsc::UnboundedSender<BridgeControlRequest>>,
    worker: Option<JoinHandle<()>>,
}

impl NitroStateBridgeGuard {
    /// Prefetches `accounts` and storage `slots` pinned to this bridge's canonical `block_hash`
    /// via chunked JSON-RPC array batches (with automatic single-request fallback) and populates
    /// the bridge worker's in-memory caches so subsequent synchronous [`NitroStateHandle`] reads
    /// complete without extra HTTP round trips.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] (`E9007`) if the bridge worker has stopped or
    /// the local Nitro JSON-RPC endpoint fails.
    pub fn prefetch_accounts_and_slots(
        &self,
        accounts: &[Address],
        slots: &[(Address, U256)],
    ) -> Result<(), NitroAdapterError> {
        if accounts.is_empty() && slots.is_empty() {
            return Ok(());
        }
        let Some(tx) = &self.control_tx else {
            return Err(NitroAdapterError::RpcTransport {
                method: "state_bridge_prefetch",
                detail: "Nitro state bridge worker has already been joined".to_owned(),
            });
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(BridgeControlRequest::Prefetch {
            accounts: accounts.to_vec(),
            slots: slots.to_vec(),
            reply: reply_tx,
        })
        .map_err(|_| NitroAdapterError::RpcTransport {
            method: "state_bridge_prefetch",
            detail: "Nitro state bridge worker channel closed".to_owned(),
        })?;
        reply_rx
            .recv()
            .map_err(|_| NitroAdapterError::RpcTransport {
                method: "state_bridge_prefetch",
                detail: "Nitro state bridge worker exited before completing prefetch".to_owned(),
            })?
    }

    /// Waits for the state-bridge worker thread to exit after the associated [`NitroStateHandle`]
    /// has been dropped.
    pub fn join(mut self) {
        let _ = self.control_tx.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for NitroStateBridgeGuard {
    fn drop(&mut self) {
        let _ = self.control_tx.take();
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
        Self::spawn_prefetched(
            rpc,
            block_number,
            block_hash,
            channel_capacity,
            seeded_codes,
            PrefetchedNitroState::default(),
        )
    }

    /// Spawns a [`NitroRpcStateBridge`] worker pre-populated with both `seeded_codes` and
    /// batch-fetched [`PrefetchedNitroState`] (from
    /// [`NitroRpcClient::prefetch_accounts_and_slots_pinned`]).
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::RpcTransport`] (`E9007`) if spawning the worker OS thread fails.
    pub fn spawn_prefetched(
        rpc: &NitroRpcClient,
        block_number: u64,
        block_hash: B256,
        channel_capacity: usize,
        seeded_codes: Vec<DeployedCodeDiff>,
        prefetched: PrefetchedNitroState,
    ) -> Result<(NitroStateHandle, NitroStateBridgeGuard), NitroAdapterError> {
        let bridge_rpc = rpc.with_isolated_pool()?;
        let cap = if channel_capacity == 0 {
            DEFAULT_STATE_CHANNEL_CAPACITY
        } else {
            channel_capacity
        };
        let (handle, rx) =
            NitroStateHandle::channel_pair(Chain::ArbitrumOne, block_number, block_hash, cap);
        let (control_tx, control_rx) = tokio::sync::mpsc::unbounded_channel();

        let worker = thread::Builder::new()
            .name("hpm-nitro-state-bridge".to_owned())
            .spawn(move || {
                serve_state_bridge_loop(
                    bridge_rpc,
                    block_number,
                    block_hash,
                    rx,
                    control_rx,
                    seeded_codes,
                    prefetched,
                );
            })
            .map_err(|err| NitroAdapterError::RpcTransport {
                method: "state_bridge_spawn",
                detail: format!("failed to spawn Nitro state bridge worker thread: {err}"),
            })?;

        Ok((
            handle,
            NitroStateBridgeGuard {
                control_tx: Some(control_tx),
                worker: Some(worker),
            },
        ))
    }
}

/// Maximum concurrent RPC reads multiplexed by [`NitroRpcStateBridge`].
const NITRO_BRIDGE_MAX_IN_FLIGHT: usize = 8;

struct StateBridgeCaches {
    accounts: tokio::sync::RwLock<HashMap<Address, Option<SimAccountInfo>>>,
    codes: tokio::sync::RwLock<HashMap<B256, SimBytecode>>,
    storage: tokio::sync::RwLock<HashMap<(Address, U256), U256>>,
}

impl StateBridgeCaches {
    fn new(seeded_codes: Vec<DeployedCodeDiff>, prefetched: PrefetchedNitroState) -> Self {
        let mut code_map = prefetched.codes;
        code_map.reserve(seeded_codes.len());
        for deployed in seeded_codes {
            if !deployed.bytecode.is_empty() {
                code_map.insert(
                    deployed.codehash,
                    SimBytecode::from_stored(deployed.bytecode),
                );
            }
        }
        Self {
            accounts: tokio::sync::RwLock::new(prefetched.accounts),
            codes: tokio::sync::RwLock::new(code_map),
            storage: tokio::sync::RwLock::new(prefetched.storage),
        }
    }

    async fn get_account(&self, address: Address) -> Option<Option<SimAccountInfo>> {
        let guard = self.accounts.read().await;
        guard
            .get(&address)
            .map(|opt| opt.as_ref().map(SimAccountInfo::share))
    }

    async fn get_storage(&self, key: (Address, U256)) -> Option<U256> {
        self.storage.read().await.get(&key).copied()
    }

    async fn insert_account(&self, address: Address, account: Option<&SimAccountInfo>) {
        // Publish bytecode BEFORE account header (`TMPO19-29`).
        if let Some(info) = account
            && let Some(ref code) = info.code
        {
            self.codes
                .write()
                .await
                .insert(info.code_hash, code.share());
        }
        self.accounts
            .write()
            .await
            .insert(address, account.map(SimAccountInfo::share));
    }

    async fn insert_storage(&self, key: (Address, U256), value: U256) {
        self.storage.write().await.insert(key, value);
    }

    async fn insert_prefetched(&self, prefetched: PrefetchedNitroState) {
        if !prefetched.codes.is_empty() {
            let mut codes_guard = self.codes.write().await;
            codes_guard.extend(prefetched.codes);
        }
        if !prefetched.accounts.is_empty() {
            let mut accts_guard = self.accounts.write().await;
            accts_guard.extend(prefetched.accounts);
        }
        if !prefetched.storage.is_empty() {
            let mut storage_guard = self.storage.write().await;
            storage_guard.extend(prefetched.storage);
        }
    }
}

type BasicAccountReply = mpsc::SyncSender<Result<Option<SimAccountInfo>, SimError>>;
type StorageAtReply = mpsc::SyncSender<Result<U256, SimError>>;

fn serve_state_bridge_loop(
    rpc: NitroRpcClient,
    block_number: u64,
    block_hash: B256,
    rx: mpsc::Receiver<StateReadRequest>,
    mut control_rx: tokio::sync::mpsc::UnboundedReceiver<BridgeControlRequest>,
    seeded_codes: Vec<DeployedCodeDiff>,
    prefetched: PrefetchedNitroState,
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

    let caches = Arc::new(StateBridgeCaches::new(seeded_codes, prefetched));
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
        let mut control_closed = false;

        loop {
            while in_flight.try_join_next().is_some() {}
            tokio::select! {
                biased;
                maybe_ctrl = control_rx.recv(), if !control_closed => {
                    match maybe_ctrl {
                        Some(ctrl) => {
                            handle_bridge_control(ctrl, &rpc, block_hash, &caches).await;
                        }
                        None => {
                            control_closed = true;
                        }
                    }
                }
                maybe_req = async_rx.recv() => {
                    let Some(first_req) = maybe_req else {
                        break;
                    };
                    let mut batch = Vec::with_capacity(1);
                    batch.push(first_req);
                    while batch.len() < DEFAULT_NITRO_RPC_BATCH_CHUNK_SIZE {
                        match async_rx.try_recv() {
                            Ok(extra) => batch.push(extra),
                            Err(_) => break,
                        }
                    }
                    dispatch_state_requests(
                        batch,
                        block_number,
                        block_hash,
                        &rpc,
                        &caches,
                        &semaphore,
                        &mut in_flight,
                    )
                    .await;
                }
            }
        }

        while in_flight.join_next().await.is_some() {}
        let _ = forwarder.await;
    });
}

async fn handle_bridge_control(
    control: BridgeControlRequest,
    rpc: &NitroRpcClient,
    block_hash: B256,
    caches: &StateBridgeCaches,
) {
    match control {
        BridgeControlRequest::Prefetch {
            accounts,
            slots,
            reply,
        } => {
            let missing_accounts = {
                let guard = caches.accounts.read().await;
                let mut out = Vec::with_capacity(accounts.len());
                for addr in accounts {
                    if !guard.contains_key(&addr) {
                        out.push(addr);
                    }
                }
                out
            };
            let missing_slots = {
                let guard = caches.storage.read().await;
                let mut out = Vec::with_capacity(slots.len());
                for key in slots {
                    if !guard.contains_key(&key) {
                        out.push(key);
                    }
                }
                out
            };
            let res = match rpc
                .prefetch_accounts_and_slots_pinned(block_hash, &missing_accounts, &missing_slots)
                .await
            {
                Ok(fetched) => {
                    caches.insert_prefetched(fetched).await;
                    Ok(())
                }
                Err(err) => Err(err),
            };
            let _ = reply.send(res);
        }
    }
}

async fn dispatch_state_requests(
    requests: Vec<StateReadRequest>,
    block_number: u64,
    block_hash: B256,
    rpc: &Arc<NitroRpcClient>,
    caches: &Arc<StateBridgeCaches>,
    semaphore: &Arc<tokio::sync::Semaphore>,
    in_flight: &mut tokio::task::JoinSet<()>,
) {
    let mut acct_misses: Vec<(Address, BasicAccountReply)> = Vec::new();
    let mut slot_misses: Vec<(Address, U256, StorageAtReply)> = Vec::new();

    for request in requests {
        match request {
            StateReadRequest::CodeByHash { code_hash, reply } => {
                let res = resolve_code_by_hash_shared(code_hash, &caches.codes).await;
                let _ = reply.send(res);
            }
            StateReadRequest::BlockHash { number, reply } if number == block_number => {
                let _ = reply.send(Ok(block_hash));
            }
            StateReadRequest::BasicAccount { address, reply } => {
                if let Some(cached) = caches.get_account(address).await {
                    let _ = reply.send(Ok(cached));
                } else {
                    acct_misses.push((address, reply));
                }
            }
            StateReadRequest::StorageAt {
                address,
                slot,
                reply,
            } => {
                if let Some(cached) = caches.get_storage((address, slot)).await {
                    let _ = reply.send(Ok(cached));
                } else {
                    slot_misses.push((address, slot, reply));
                }
            }
            StateReadRequest::BlockHash { number, reply } => {
                let Ok(permit) = Arc::clone(semaphore).acquire_owned().await else {
                    return;
                };
                let rpc_task = Arc::clone(rpc);
                in_flight.spawn(async move {
                    let _permit = permit;
                    let res = fetch_block_hash(&rpc_task, number, block_hash).await;
                    let _ = reply.send(res);
                });
            }
        }
    }

    if acct_misses.is_empty() && slot_misses.is_empty() {
        return;
    }

    let Ok(permit) = Arc::clone(semaphore).acquire_owned().await else {
        return;
    };
    let rpc_task = Arc::clone(rpc);
    let caches_task = Arc::clone(caches);

    if acct_misses.len() == 1 && slot_misses.is_empty() {
        if let Some((address, reply)) = acct_misses.into_iter().next() {
            in_flight.spawn(async move {
                let _permit = permit;
                let res =
                    fetch_basic_account_pinned(&rpc_task, address, block_hash, &caches_task).await;
                let _ = reply.send(res);
            });
        }
        return;
    }

    if acct_misses.is_empty() && slot_misses.len() == 1 {
        if let Some((address, slot, reply)) = slot_misses.into_iter().next() {
            in_flight.spawn(async move {
                let _permit = permit;
                let res =
                    fetch_storage_at_pinned(&rpc_task, address, slot, block_hash, &caches_task)
                        .await;
                let _ = reply.send(res);
            });
        }
        return;
    }

    in_flight.spawn(async move {
        let _permit = permit;
        fetch_mixed_state_batch_pinned(
            &rpc_task,
            block_hash,
            acct_misses,
            slot_misses,
            &caches_task,
        )
        .await;
    });
}

async fn fetch_basic_account_pinned(
    rpc: &NitroRpcClient,
    address: Address,
    block_hash: B256,
    caches: &StateBridgeCaches,
) -> Result<Option<SimAccountInfo>, SimError> {
    let fetched = rpc
        .get_basic_account_pinned(address, block_hash)
        .await
        .map_err(|err| map_rpc_to_sim_error(block_hash, &err))?;
    caches.insert_account(address, fetched.as_ref()).await;
    Ok(fetched)
}

async fn fetch_storage_at_pinned(
    rpc: &NitroRpcClient,
    address: Address,
    slot: U256,
    block_hash: B256,
    caches: &StateBridgeCaches,
) -> Result<U256, SimError> {
    let val = rpc
        .get_storage_at_pinned(address, slot, block_hash)
        .await
        .map_err(|err| map_rpc_to_sim_error(block_hash, &err))?;
    caches.insert_storage((address, slot), val).await;
    Ok(val)
}

async fn fetch_mixed_state_batch_pinned(
    rpc: &NitroRpcClient,
    block_hash: B256,
    acct_misses: Vec<(Address, BasicAccountReply)>,
    slot_misses: Vec<(Address, U256, StorageAtReply)>,
    caches: &StateBridgeCaches,
) {
    let mut unique_accounts: Vec<Address> = Vec::with_capacity(acct_misses.len());
    let mut acct_waiters: HashMap<Address, Vec<BasicAccountReply>> =
        HashMap::with_capacity(acct_misses.len());
    for (addr, reply) in acct_misses {
        if !acct_waiters.contains_key(&addr) {
            unique_accounts.push(addr);
        }
        acct_waiters.entry(addr).or_default().push(reply);
    }

    let mut unique_slots: Vec<(Address, U256)> = Vec::with_capacity(slot_misses.len());
    let mut slot_waiters: HashMap<(Address, U256), Vec<StorageAtReply>> =
        HashMap::with_capacity(slot_misses.len());
    for (addr, slot, reply) in slot_misses {
        let key = (addr, slot);
        if !slot_waiters.contains_key(&key) {
            unique_slots.push(key);
        }
        slot_waiters.entry(key).or_default().push(reply);
    }

    if let Ok(fetched) = rpc
        .prefetch_accounts_and_slots_pinned(block_hash, &unique_accounts, &unique_slots)
        .await
    {
        // Reply to waiters using shared handles before moving maps into caches.
        for (addr, replies) in acct_waiters {
            let account_opt = fetched
                .accounts
                .get(&addr)
                .and_then(|opt| opt.as_ref().map(SimAccountInfo::share));
            for reply in replies {
                let _ = reply.send(Ok(account_opt.as_ref().map(SimAccountInfo::share)));
            }
        }
        for (key, replies) in slot_waiters {
            let value = fetched.storage.get(&key).copied().unwrap_or(U256::ZERO);
            for reply in replies {
                let _ = reply.send(Ok(value));
            }
        }
        caches.insert_prefetched(fetched).await;
    } else {
        // Isolate per-item errors concurrently (bounded by NITRO_RPC_FALLBACK_MAX_CONCURRENCY)
        // so one failing account/slot never poisons concurrent peers or stalls the 250 ms block budget.
        let sem = tokio::sync::Semaphore::new(NITRO_RPC_FALLBACK_MAX_CONCURRENCY);
        let acct_futs = acct_waiters.into_iter().map(|(addr, replies)| {
            let sem_ref = &sem;
            async move {
                let _permit = sem_ref.acquire().await;
                let res = fetch_basic_account_pinned(rpc, addr, block_hash, caches).await;
                match res {
                    Ok(account_opt) => {
                        for reply in replies {
                            let _ = reply.send(Ok(account_opt.as_ref().map(SimAccountInfo::share)));
                        }
                    }
                    Err(err) => {
                        for reply in replies {
                            let _ = reply.send(Err(SimError::RpcUnavailable {
                                chain: Chain::ArbitrumOne,
                                block_hash,
                                reason: err.to_string(),
                            }));
                        }
                    }
                }
            }
        });
        let slot_futs = slot_waiters.into_iter().map(|((addr, slot), replies)| {
            let sem_ref = &sem;
            async move {
                let _permit = sem_ref.acquire().await;
                let res = fetch_storage_at_pinned(rpc, addr, slot, block_hash, caches).await;
                match res {
                    Ok(value) => {
                        for reply in replies {
                            let _ = reply.send(Ok(value));
                        }
                    }
                    Err(err) => {
                        for reply in replies {
                            let _ = reply.send(Err(SimError::RpcUnavailable {
                                chain: Chain::ArbitrumOne,
                                block_hash,
                                reason: err.to_string(),
                            }));
                        }
                    }
                }
            }
        });
        let _ = tokio::join!(join_all(acct_futs), join_all(slot_futs));
    }
}

async fn resolve_code_by_hash_shared(
    code_hash: B256,
    code_index: &tokio::sync::RwLock<HashMap<B256, SimBytecode>>,
) -> Result<SimBytecode, SimError> {
    if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
        return Ok(SimBytecode::empty());
    }
    let guard = code_index.read().await;
    let Some(bytecode) = guard.get(&code_hash) else {
        return Err(SimError::MissingWitness {
            key: format!("nitro_code_by_hash:{code_hash:#x}"),
        });
    };
    Ok(bytecode.share())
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

const HEX_INVALID: u8 = 0x80;
const HEX_X: u8 = HEX_INVALID;

#[rustfmt::skip]
const HEX_NIBBLE_LUT: [u8; 256] = [
    HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    HEX_X, 10, 11, 12, 13, 14, 15, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    HEX_X, 10, 11, 12, 13, 14, 15, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
    HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X, HEX_X,
];

#[inline]
const fn strip_leading_zero_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((&b'0', rest)) = bytes.split_first() {
        bytes = rest;
    }
    bytes
}

#[inline]
fn decode_hex_u64_fast(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return Some(0);
    }
    let digits = if bytes.len() > 16 {
        strip_leading_zero_bytes(bytes)
    } else {
        bytes
    };
    if digits.len() > 16 {
        return None;
    }
    let mut acc = 0u64;
    let mut err = 0u8;
    for &b in digits {
        let n = HEX_NIBBLE_LUT
            .get(usize::from(b))
            .copied()
            .unwrap_or(HEX_INVALID);
        err |= n;
        acc = (acc << 4) | u64::from(n & 0x0F);
    }
    (err & HEX_INVALID == 0).then_some(acc)
}

#[inline]
fn decode_hex_u128_fast(bytes: &[u8]) -> Option<u128> {
    if bytes.is_empty() {
        return Some(0);
    }
    let digits = if bytes.len() > 32 {
        strip_leading_zero_bytes(bytes)
    } else {
        bytes
    };
    if digits.len() > 32 {
        return None;
    }
    let mut acc = 0u128;
    let mut err = 0u8;
    for &b in digits {
        let n = HEX_NIBBLE_LUT
            .get(usize::from(b))
            .copied()
            .unwrap_or(HEX_INVALID);
        err |= n;
        acc = (acc << 4) | u128::from(n & 0x0F);
    }
    (err & HEX_INVALID == 0).then_some(acc)
}

#[inline]
fn decode_hex_u256_fast(bytes: &[u8]) -> Option<U256> {
    let len = bytes.len();
    if len == 64 {
        let mut out = [0u8; 32];
        alloy_primitives::hex::decode_to_slice(bytes, &mut out).ok()?;
        return Some(U256::from_be_bytes(out));
    }
    if len <= 16 {
        return decode_hex_u64_fast(bytes).map(U256::from);
    }
    let digits = if len > 64 {
        strip_leading_zero_bytes(bytes)
    } else {
        bytes
    };
    let dlen = digits.len();
    if dlen == 0 {
        return Some(U256::ZERO);
    }
    if dlen > 64 {
        return None;
    }
    if dlen == 64 {
        let mut out = [0u8; 32];
        alloy_primitives::hex::decode_to_slice(digits, &mut out).ok()?;
        return Some(U256::from_be_bytes(out));
    }
    if dlen <= 16 {
        return decode_hex_u64_fast(digits).map(U256::from);
    }
    let mut padded = [b'0'; 64];
    let pad_len = 64usize.saturating_sub(dlen);
    let (_, dst) = padded.split_at_mut_checked(pad_len)?;
    dst.copy_from_slice(digits);
    let mut out = [0u8; 32];
    alloy_primitives::hex::decode_to_slice(padded, &mut out).ok()?;
    Some(U256::from_be_bytes(out))
}

#[inline]
fn parse_u64_hex_or_dec(raw: &str) -> Result<u64, String> {
    if let Some(hex_digits) = raw.strip_prefix("0x")
        && let Some(val) = decode_hex_u64_fast(hex_digits.as_bytes())
    {
        return Ok(val);
    }
    parse_u64_hex_or_dec_slow(raw)
}

#[cold]
fn parse_u64_hex_or_dec_slow(raw: &str) -> Result<u64, String> {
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

#[inline]
fn parse_u128_hex_or_dec(raw: &str) -> Result<u128, String> {
    if let Some(hex_digits) = raw.strip_prefix("0x")
        && let Some(val) = decode_hex_u128_fast(hex_digits.as_bytes())
    {
        return Ok(val);
    }
    parse_u128_hex_or_dec_slow(raw)
}

#[cold]
fn parse_u128_hex_or_dec_slow(raw: &str) -> Result<u128, String> {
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

#[inline]
fn parse_u256_str(raw: &str) -> Result<U256, String> {
    if let Some(hex_digits) = raw.strip_prefix("0x")
        && let Some(val) = decode_hex_u256_fast(hex_digits.as_bytes())
    {
        return Ok(val);
    }
    parse_u256_str_slow(raw)
}

#[cold]
fn parse_u256_str_slow(raw: &str) -> Result<U256, String> {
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

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum MockBatchMode {
        AcceptReversed,
        RejectHttp400,
        RejectJsonObject,
    }

    #[derive(Clone)]
    struct MockAccountEntry {
        balance: U256,
        nonce: u64,
        code: Bytes,
        storage: BTreeMap<U256, U256>,
    }

    #[derive(Clone)]
    struct MockBlockBundle {
        block: serde_json::Value,
        receipts: serde_json::Value,
        traces: serde_json::Value,
    }

    struct MockBatchRpcFixture {
        mode: MockBatchMode,
        http_requests: core::sync::atomic::AtomicUsize,
        rpc_calls: core::sync::atomic::AtomicUsize,
        accounts: HashMap<Address, MockAccountEntry>,
        blocks: HashMap<B256, MockBlockBundle>,
        raw_txs: HashMap<B256, serde_json::Value>,
    }

    async fn read_mock_http_body(stream: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
        use tokio::io::AsyncReadExt as _;

        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(chunk.get(..n)?);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let header_text = core::str::from_utf8(buf.get(..header_end)?).ok()?;
        let content_len = header_text
            .lines()
            .find_map(|line| {
                let (name, val) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    val.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        let body_start = header_end.saturating_add(4);
        let total = body_start.saturating_add(content_len);
        while buf.len() < total {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(chunk.get(..n)?);
        }
        Some(buf.get(body_start..total)?.to_vec())
    }

    fn parse_mock_addr(params: &[serde_json::Value]) -> Address {
        params
            .first()
            .and_then(serde_json::Value::as_str)
            .and_then(|s| s.parse().ok())
            .unwrap_or(Address::ZERO)
    }

    fn parse_mock_b256(params: &[serde_json::Value]) -> B256 {
        params
            .first()
            .and_then(serde_json::Value::as_str)
            .and_then(|s| s.parse().ok())
            .unwrap_or(B256::ZERO)
    }

    fn dispatch_mock_state_method(
        id: &serde_json::Value,
        method: &str,
        params: &[serde_json::Value],
        fx: &MockBatchRpcFixture,
    ) -> Option<serde_json::Value> {
        let addr = parse_mock_addr(params);
        let result = match method {
            "eth_getBalance" => {
                let bal = fx.accounts.get(&addr).map_or(U256::ZERO, |a| a.balance);
                serde_json::json!(format!("0x{bal:x}"))
            }
            "eth_getTransactionCount" => {
                let nonce = fx.accounts.get(&addr).map_or(0u64, |a| a.nonce);
                serde_json::json!(format!("0x{nonce:x}"))
            }
            "eth_getCode" => {
                let code_hex = fx.accounts.get(&addr).map_or_else(
                    || "0x".to_owned(),
                    |a| format!("0x{}", hex::encode(&a.code)),
                );
                serde_json::json!(code_hex)
            }
            "eth_getStorageAt" => {
                let slot_str = params
                    .get(1)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("0x0");
                let slot = parse_u256_str(slot_str).unwrap_or(U256::ZERO);
                let val = fx
                    .accounts
                    .get(&addr)
                    .and_then(|a| a.storage.get(&slot))
                    .copied()
                    .unwrap_or(U256::ZERO);
                serde_json::json!(format!("0x{val:064x}"))
            }
            _ => return None,
        };
        Some(serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result }))
    }

    fn dispatch_mock_batch_item(
        req: &serde_json::Value,
        fx: &MockBatchRpcFixture,
    ) -> serde_json::Value {
        fx.rpc_calls.fetch_add(1, Ordering::Relaxed);
        let id = req
            .get("id")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(1));
        let method = req
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let params = req
            .get("params")
            .and_then(serde_json::Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        if let Some(resp) = dispatch_mock_state_method(&id, method, params, fx) {
            return resp;
        }
        let hash = parse_mock_b256(params);
        match method {
            "eth_getBlockByHash" => {
                let res = fx
                    .blocks
                    .get(&hash)
                    .map_or(serde_json::Value::Null, |b| b.block.clone());
                serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": res })
            }
            "eth_getBlockReceipts" => {
                let res = fx
                    .blocks
                    .get(&hash)
                    .map_or(serde_json::Value::Null, |b| b.receipts.clone());
                serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": res })
            }
            "debug_traceBlockByHash" => {
                let res = fx
                    .blocks
                    .get(&hash)
                    .map_or(serde_json::Value::Null, |b| b.traces.clone());
                serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": res })
            }
            "eth_getRawTransactionByHash" => match fx.raw_txs.get(&hash) {
                Some(val) if val.get("error").is_some() => serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": val.get("error").cloned().unwrap_or(serde_json::Value::Null)
                }),
                Some(val) => {
                    serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": val.clone() })
                }
                None => {
                    serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": serde_json::Value::Null })
                }
            },
            other => serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("unknown method {other}") }
            }),
        }
    }

    async fn spawn_mock_batch_rpc(
        fx: Arc<MockBatchRpcFixture>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncWriteExt as _;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                let fx_conn = Arc::clone(&fx);
                tokio::spawn(async move {
                    while let Some(body) = read_mock_http_body(&mut stream).await {
                        fx_conn.http_requests.fetch_add(1, Ordering::Relaxed);
                        let Ok(req_json) = serde_json::from_slice::<serde_json::Value>(&body)
                        else {
                            return;
                        };
                        let (status_line, resp_json) = match req_json {
                            serde_json::Value::Array(items) => match fx_conn.mode {
                                MockBatchMode::AcceptReversed => {
                                    // Intentionally reverse response order to prove ID-based matching!
                                    let mut responses: Vec<serde_json::Value> = items
                                        .iter()
                                        .map(|item| dispatch_mock_batch_item(item, &fx_conn))
                                        .collect();
                                    responses.reverse();
                                    ("200 OK", serde_json::Value::Array(responses))
                                }
                                MockBatchMode::RejectHttp400 => (
                                    "400 Bad Request",
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": null,
                                        "error": { "code": -32600, "message": "batch requests disabled" }
                                    }),
                                ),
                                MockBatchMode::RejectJsonObject => (
                                    "200 OK",
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": null,
                                        "error": { "code": -32600, "message": "batch arrays unsupported" }
                                    }),
                                ),
                            },
                            single => ("200 OK", dispatch_mock_batch_item(&single, &fx_conn)),
                        };
                        let payload = serde_json::to_vec(&resp_json).expect("encode json");
                        let header = format!(
                            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            payload.len()
                        );
                        let mut frame =
                            Vec::with_capacity(header.len().saturating_add(payload.len()));
                        frame.extend_from_slice(header.as_bytes());
                        frame.extend_from_slice(&payload);
                        if stream.write_all(&frame).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, handle)
    }

    struct StateBridgeTestFixture {
        accounts_map: HashMap<Address, MockAccountEntry>,
        accounts: Vec<Address>,
        slots: Vec<(Address, U256)>,
    }

    fn build_state_bridge_test_accounts() -> StateBridgeTestFixture {
        let mut accounts_map = HashMap::new();
        let mut accounts = Vec::new();
        let mut slots = Vec::new();

        // 4 EVM contracts, 2 Stylus WASM (0xEFF000) contracts, 3 EOAs, 1 absent/empty account = 10 accounts + 50 slots.
        for idx in 0u8..10u8 {
            let mut raw = [0u8; 20];
            if let Some(last) = raw.last_mut() {
                *last = idx.saturating_add(1);
            }
            let addr = Address::from(raw);
            accounts.push(addr);

            if idx == 9 {
                continue;
            }

            let code = if idx < 4 {
                Bytes::from(vec![0x60, idx, 0x60, 0x00, 0xf3])
            } else if idx < 6 {
                Bytes::from(vec![0xEF, 0xF0, 0x00, 0x01, idx, 0x61, 0x73, 0x6d])
            } else {
                Bytes::new()
            };
            let mut storage = BTreeMap::new();
            if idx < 5 {
                for s in 0u64..10u64 {
                    let slot = U256::from(s);
                    let val = U256::from(
                        u64::from(idx)
                            .saturating_mul(1_000)
                            .saturating_add(s)
                            .saturating_add(7),
                    );
                    storage.insert(slot, val);
                    slots.push((addr, slot));
                }
            }
            accounts_map.insert(
                addr,
                MockAccountEntry {
                    balance: U256::from(500_000u64.saturating_add(u64::from(idx))),
                    nonce: u64::from(idx).saturating_add(1),
                    code,
                    storage,
                },
            );
        }
        StateBridgeTestFixture {
            accounts_map,
            accounts,
            slots,
        }
    }

    async fn fetch_unbatched_state_reference(
        rpc: &NitroRpcClient,
        block_hash: B256,
        accounts: &[Address],
        slots: &[(Address, U256)],
    ) -> (Vec<Option<SimAccountInfo>>, HashMap<B256, Bytes>, Vec<U256>) {
        let mut expected_accounts = Vec::with_capacity(accounts.len());
        let mut expected_codes: HashMap<B256, Bytes> = HashMap::new();
        for &addr in accounts {
            let bal = rpc.get_balance_pinned(addr, block_hash).await.expect("bal");
            let nonce = rpc.get_nonce_pinned(addr, block_hash).await.expect("nonce");
            let code = rpc.get_code_pinned(addr, block_hash).await.expect("code");
            if bal.is_zero() && nonce == 0 && code.is_empty() {
                expected_accounts.push(None);
            } else if code.is_empty() {
                expected_accounts.push(Some(SimAccountInfo::new(
                    bal,
                    nonce,
                    KECCAK256_EMPTY,
                    None,
                )));
            } else {
                let hash = keccak256(&code);
                expected_codes.insert(hash, Bytes::clone(&code));
                expected_accounts.push(Some(SimAccountInfo::new(bal, nonce, hash, None)));
            }
        }
        let mut expected_slots = Vec::with_capacity(slots.len());
        for &(addr, slot) in slots {
            expected_slots.push(
                rpc.get_storage_at_pinned(addr, slot, block_hash)
                    .await
                    .expect("slot"),
            );
        }
        (expected_accounts, expected_codes, expected_slots)
    }

    fn assert_handle_matches_reference(
        handle: &NitroStateHandle,
        accounts: &[Address],
        slots: &[(Address, U256)],
        expected_accounts: &[Option<SimAccountInfo>],
        expected_codes: &HashMap<B256, Bytes>,
        expected_slots: &[U256],
    ) {
        for (&addr, expected) in accounts.iter().zip(expected_accounts) {
            let actual = handle.basic_account(addr).expect("basic_account");
            assert_eq!(&actual, expected, "account parity mismatch for {addr:#x}");
            if let Some(info) = actual
                && !info.is_empty_code_hash()
            {
                let fetched_code = handle.code_by_hash(info.code_hash).expect("code_by_hash");
                let exp_bytes = expected_codes
                    .get(&info.code_hash)
                    .expect("expected bytecode");
                assert_eq!(fetched_code.original_byte_slice(), exp_bytes.as_ref());
                assert_eq!(fetched_code.code_hash(), info.code_hash);
            }
        }
        for (&(addr, slot), &expected_val) in slots.iter().zip(expected_slots) {
            let actual_val = handle.storage_at(addr, slot).expect("storage_at");
            assert_eq!(actual_val, expected_val, "slot parity mismatch");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn state_bridge_batched_prefetch_matches_unbatched_byte_for_byte() {
        let fx = build_state_bridge_test_accounts();
        let block_hash = B256::repeat_byte(0xab);

        let batch_fx = Arc::new(MockBatchRpcFixture {
            mode: MockBatchMode::AcceptReversed,
            http_requests: core::sync::atomic::AtomicUsize::new(0),
            rpc_calls: core::sync::atomic::AtomicUsize::new(0),
            accounts: fx.accounts_map.clone(),
            blocks: HashMap::new(),
            raw_txs: HashMap::new(),
        });
        let (batch_addr, batch_srv) = spawn_mock_batch_rpc(Arc::clone(&batch_fx)).await;
        let batch_rpc = NitroRpcClient::new(
            NitroRpcConfig::local(&format!("http://{batch_addr}")).expect("cfg"),
        )
        .expect("rpc");

        let (expected_accounts, expected_codes, expected_slots) =
            fetch_unbatched_state_reference(&batch_rpc, block_hash, &fx.accounts, &fx.slots).await;

        // 1. Prefetch 10 accounts + 50 slots via `NitroStateBridgeGuard::prefetch_accounts_and_slots` -> 1 HTTP!
        batch_fx.http_requests.store(0, Ordering::Relaxed);
        batch_fx.rpc_calls.store(0, Ordering::Relaxed);
        let (handle, guard) =
            NitroRpcStateBridge::spawn(&batch_rpc, 300_000_000, block_hash, 64, Vec::new())
                .expect("spawn bridge");
        let accts_c = fx.accounts.clone();
        let slots_c = fx.slots.clone();
        let exp_accts_c = expected_accounts.clone();
        let exp_codes_c = expected_codes.clone();
        let exp_slots_c = expected_slots.clone();
        let batch_fx_read = Arc::clone(&batch_fx);
        tokio::task::spawn_blocking(move || {
            guard
                .prefetch_accounts_and_slots(&accts_c, &slots_c)
                .expect("prefetch batch");
            assert_eq!(batch_fx_read.http_requests.load(Ordering::Relaxed), 1);
            assert_eq!(batch_fx_read.rpc_calls.load(Ordering::Relaxed), 80);
            assert_handle_matches_reference(
                &handle,
                &accts_c,
                &slots_c,
                &exp_accts_c,
                &exp_codes_c,
                &exp_slots_c,
            );
            assert_eq!(
                batch_fx_read.http_requests.load(Ordering::Relaxed),
                1,
                "post-prefetch reads must trigger zero additional HTTP requests"
            );
            drop(handle);
            guard.join();
        })
        .await
        .expect("join blocking");

        // 2. Single cold unprefetched `basic_account` uses 1 batched HTTP POST (3 JSON-RPC calls), NOT 3!
        batch_fx.http_requests.store(0, Ordering::Relaxed);
        batch_fx.rpc_calls.store(0, Ordering::Relaxed);
        let (cold_handle, cold_guard) =
            NitroRpcStateBridge::spawn(&batch_rpc, 300_000_000, block_hash, 32, Vec::new())
                .expect("spawn cold bridge");
        let stylus_addr = *fx.accounts.get(4).expect("stylus addr");
        let stylus_expected = expected_accounts.get(4).cloned().expect("stylus expected");
        tokio::task::spawn_blocking(move || {
            let actual = cold_handle
                .basic_account(stylus_addr)
                .expect("cold stylus account");
            assert_eq!(actual, stylus_expected);
            drop(cold_handle);
            cold_guard.join();
        })
        .await
        .expect("join cold");
        assert_eq!(batch_fx.http_requests.load(Ordering::Relaxed), 1);
        assert_eq!(batch_fx.rpc_calls.load(Ordering::Relaxed), 3);

        // 3. Chunking across > DEFAULT_NITRO_RPC_BATCH_CHUNK_SIZE (120 slots -> 2 HTTP batches).
        let contract0 = *fx.accounts.first().expect("contract 0");
        let many_slots: Vec<(Address, U256)> =
            (0u64..120u64).map(|s| (contract0, U256::from(s))).collect();
        batch_fx.http_requests.store(0, Ordering::Relaxed);
        let chunked = batch_rpc
            .prefetch_accounts_and_slots_pinned(block_hash, &[], &many_slots)
            .await
            .expect("chunked prefetch");
        assert_eq!(batch_fx.http_requests.load(Ordering::Relaxed), 2);
        assert_eq!(chunked.storage.len(), 120);

        batch_srv.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn state_bridge_automatically_falls_back_when_rpc_rejects_batch_arrays() {
        let fx = build_state_bridge_test_accounts();
        let block_hash = B256::repeat_byte(0xcd);
        let stylus_addr = *fx.accounts.get(4).expect("stylus addr");

        for reject_mode in [
            MockBatchMode::RejectHttp400,
            MockBatchMode::RejectJsonObject,
        ] {
            let fb_fx = Arc::new(MockBatchRpcFixture {
                mode: reject_mode,
                http_requests: core::sync::atomic::AtomicUsize::new(0),
                rpc_calls: core::sync::atomic::AtomicUsize::new(0),
                accounts: fx.accounts_map.clone(),
                blocks: HashMap::new(),
                raw_txs: HashMap::new(),
            });
            let (fb_addr, fb_srv) = spawn_mock_batch_rpc(Arc::clone(&fb_fx)).await;
            let fb_rpc = NitroRpcClient::new(
                NitroRpcConfig::local(&format!("http://{fb_addr}")).expect("cfg"),
            )
            .expect("rpc");

            let (expected_accounts, expected_codes, expected_slots) =
                fetch_unbatched_state_reference(&fb_rpc, block_hash, &fx.accounts, &fx.slots).await;
            fb_fx.http_requests.store(0, Ordering::Relaxed);

            let prefetched = fb_rpc
                .prefetch_accounts_and_slots_pinned(block_hash, &fx.accounts, &fx.slots)
                .await
                .expect("fallback prefetch must succeed transparently");
            assert!(
                fb_fx.http_requests.load(Ordering::Relaxed) >= 81,
                "fallback must execute 1 rejected batch probe + 80 individual RPC calls"
            );

            let (fb_handle, fb_guard) = NitroRpcStateBridge::spawn_prefetched(
                &fb_rpc,
                300_000_000,
                block_hash,
                64,
                Vec::new(),
                prefetched,
            )
            .expect("spawn prefetched fallback bridge");
            let accts_fb = fx.accounts.clone();
            let slots_fb = fx.slots.clone();
            let exp_accts_fb = expected_accounts.clone();
            let exp_codes_fb = expected_codes.clone();
            let exp_slots_fb = expected_slots.clone();
            tokio::task::spawn_blocking(move || {
                assert_handle_matches_reference(
                    &fb_handle,
                    &accts_fb,
                    &slots_fb,
                    &exp_accts_fb,
                    &exp_codes_fb,
                    &exp_slots_fb,
                );
                drop(fb_handle);
                fb_guard.join();
            })
            .await
            .expect("join fb");

            // After latching `batch_supported = false`, subsequent single-account reads skip batch probe.
            fb_fx.http_requests.store(0, Ordering::Relaxed);
            let single_after = fb_rpc
                .get_basic_account_pinned(stylus_addr, block_hash)
                .await
                .expect("latched fallback account");
            assert_eq!(
                single_after,
                expected_accounts.get(4).cloned().expect("stylus expected")
            );
            assert_eq!(fb_fx.http_requests.load(Ordering::Relaxed), 3);

            fb_srv.abort();
        }
    }

    struct BlockReconcileTestFixture {
        bundle: MockBlockBundle,
        raw_txs: HashMap<B256, serde_json::Value>,
        expected_order: Vec<(B256, Bytes)>,
    }

    fn build_100_tx_50_partial_block_fixture(
        block_num: u64,
        block_hash: B256,
    ) -> BlockReconcileTestFixture {
        let sender = address!("0x1111111111111111111111111111111111111111");
        let to = address!("0x2222222222222222222222222222222222222222");
        let mut txs_json = Vec::with_capacity(100);
        let mut receipts_json = Vec::with_capacity(100);
        let mut traces_json = Vec::with_capacity(100);
        let mut raw_txs = HashMap::new();
        let mut expected_order = Vec::with_capacity(100);

        for idx in 0usize..100usize {
            let nonce = u64::try_from(idx).expect("idx u64");
            let (hash, tx_json) = if idx % 2 == 0 {
                let mut raw_bytes = vec![0x64u8, 0xf8, 0x10];
                raw_bytes.extend_from_slice(&nonce.to_be_bytes());
                raw_bytes.extend_from_slice(&block_num.to_be_bytes());
                let raw = Bytes::from(raw_bytes);
                let hash = keccak256(&raw);
                raw_txs.insert(hash, serde_json::json!(format!("0x{}", hex::encode(&raw))));
                expected_order.push((hash, raw));
                let json = serde_json::json!({
                    "hash": format!("{hash:#x}"),
                    "from": format!("{sender:#x}"),
                    "to": format!("{to:#x}"),
                    "type": "0x64",
                    "transactionIndex": format!("0x{idx:x}"),
                    "input": "0x"
                });
                (hash, json)
            } else {
                let r = U256::from(0x1111_0000u64.saturating_add(nonce));
                let s = U256::from(0x2222_0000u64.saturating_add(nonce));
                let inner = TxEip1559 {
                    chain_id: Chain::ArbitrumOne.chain_id().0,
                    nonce,
                    gas_limit: 21_000,
                    max_fee_per_gas: 20_000_000,
                    max_priority_fee_per_gas: 1_000_000,
                    to: TxKind::Call(to),
                    value: U256::from(nonce),
                    access_list: AccessList::default(),
                    input: Bytes::new(),
                };
                let env =
                    TxEnvelope::Eip1559(Signed::new_unhashed(inner, Signature::new(r, s, false)));
                let raw = Bytes::from(env.encoded_2718());
                let hash = keccak256(&raw);
                expected_order.push((hash, raw));
                let json = serde_json::json!({
                    "hash": format!("{hash:#x}"),
                    "from": format!("{sender:#x}"),
                    "to": format!("{to:#x}"),
                    "type": "0x2",
                    "transactionIndex": format!("0x{idx:x}"),
                    "input": "0x",
                    "nonce": format!("0x{nonce:x}"),
                    "gas": "0x5208",
                    "maxFeePerGas": "0x1312d00",
                    "maxPriorityFeePerGas": "0xf4240",
                    "value": format!("0x{nonce:x}"),
                    "chainId": format!("0x{:x}", Chain::ArbitrumOne.chain_id().0),
                    "yParity": "0x0",
                    "r": format!("0x{r:x}"),
                    "s": format!("0x{s:x}")
                });
                (hash, json)
            };
            txs_json.push(tx_json);
            receipts_json.push(serde_json::json!({
                "transactionHash": format!("{hash:#x}"),
                "transactionIndex": format!("0x{idx:x}"),
                "blockNumber": format!("0x{block_num:x}"),
                "blockHash": format!("{block_hash:#x}"),
                "status": "0x1",
                "gasUsed": "0x5208",
                "logs": []
            }));
            traces_json.push(serde_json::json!({
                "txHash": format!("{hash:#x}"),
                "result": { "pre": {}, "post": {} }
            }));
        }

        let block_json = serde_json::json!({
            "number": format!("0x{block_num:x}"),
            "hash": format!("{block_hash:#x}"),
            "parentHash": format!("{:#x}", B256::repeat_byte(0x01)),
            "stateRoot": format!("{:#x}", B256::repeat_byte(0x02)),
            "timestamp": "0x67000000",
            "baseFeePerGas": "0x5f5e100",
            "transactions": txs_json
        });
        BlockReconcileTestFixture {
            bundle: MockBlockBundle {
                block: block_json,
                receipts: serde_json::Value::Array(receipts_json),
                traces: serde_json::Value::Array(traces_json),
            },
            raw_txs,
            expected_order,
        }
    }

    #[tokio::test]
    async fn reconcile_block_batches_50_partial_raw_txs_in_exact_order_and_falls_back() {
        let block_num = 300_000_500u64;
        let block_hash = B256::repeat_byte(0x50);
        let fx = build_100_tx_50_partial_block_fixture(block_num, block_hash);

        let batch_fx = Arc::new(MockBatchRpcFixture {
            mode: MockBatchMode::AcceptReversed,
            http_requests: core::sync::atomic::AtomicUsize::new(0),
            rpc_calls: core::sync::atomic::AtomicUsize::new(0),
            accounts: HashMap::new(),
            blocks: HashMap::from([(block_hash, fx.bundle.clone())]),
            raw_txs: fx.raw_txs.clone(),
        });
        let (batch_addr, batch_srv) = spawn_mock_batch_rpc(Arc::clone(&batch_fx)).await;
        let batch_rpc = NitroRpcClient::new(
            NitroRpcConfig::local(&format!("http://{batch_addr}")).expect("cfg"),
        )
        .expect("rpc");
        let batched = NitroCanonicalReconciler::new(batch_rpc, 16)
            .reconcile_block(block_hash)
            .await
            .expect("batched reconcile_block must succeed");

        assert_eq!(batch_fx.http_requests.load(Ordering::Relaxed), 4);
        assert_eq!(batch_fx.rpc_calls.load(Ordering::Relaxed), 53);
        assert_eq!(batched.frame.transactions.len(), 100);
        assert_eq!(batched.summary.delayed_or_system_tx_count, 50);
        for (idx, (committed, (exp_hash, exp_raw))) in batched
            .frame
            .transactions
            .iter()
            .zip(&fx.expected_order)
            .enumerate()
        {
            assert_eq!(usize::try_from(committed.tx_index).expect("idx"), idx);
            assert_eq!(&committed.tx_hash, exp_hash);
            assert_eq!(&committed.raw_eip2718, exp_raw);
        }

        // Fallback when server rejects JSON-RPC arrays -> exact bit-for-bit identical ReconciledBlock!
        let fb_fx = Arc::new(MockBatchRpcFixture {
            mode: MockBatchMode::RejectHttp400,
            http_requests: core::sync::atomic::AtomicUsize::new(0),
            rpc_calls: core::sync::atomic::AtomicUsize::new(0),
            accounts: HashMap::new(),
            blocks: HashMap::from([(block_hash, fx.bundle)]),
            raw_txs: fx.raw_txs,
        });
        let (fb_addr, fb_srv) = spawn_mock_batch_rpc(Arc::clone(&fb_fx)).await;
        let fb_rpc =
            NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{fb_addr}")).expect("cfg"))
                .expect("rpc");
        let fallback = NitroCanonicalReconciler::new(fb_rpc, 16)
            .reconcile_block(block_hash)
            .await
            .expect("fallback reconcile_block must succeed");
        assert_eq!(fallback, batched);

        batch_srv.abort();
        fb_srv.abort();
    }

    #[tokio::test]
    async fn reconcile_block_batched_raw_tx_fails_closed_on_tampered_null_or_rpc_error() {
        let block_num = 300_000_501u64;
        let block_hash = B256::repeat_byte(0x51);
        let fx = build_100_tx_50_partial_block_fixture(block_num, block_hash);
        let target_hash = fx.expected_order.get(40).expect("partial tx 40").0;

        let error_cases = [
            serde_json::json!("0x64deadbeef"), // hash mismatch
            serde_json::Value::Null,           // missing/null raw tx
            serde_json::json!({ "error": { "code": -32000, "message": "raw tx unavailable" } }),
        ];
        for bad_val in error_cases {
            let mut bad_raw_txs = fx.raw_txs.clone();
            bad_raw_txs.insert(target_hash, bad_val);
            let bad_fx = Arc::new(MockBatchRpcFixture {
                mode: MockBatchMode::AcceptReversed,
                http_requests: core::sync::atomic::AtomicUsize::new(0),
                rpc_calls: core::sync::atomic::AtomicUsize::new(0),
                accounts: HashMap::new(),
                blocks: HashMap::from([(block_hash, fx.bundle.clone())]),
                raw_txs: bad_raw_txs,
            });
            let (bad_addr, bad_srv) = spawn_mock_batch_rpc(Arc::clone(&bad_fx)).await;
            let bad_rpc = NitroRpcClient::new(
                NitroRpcConfig::local(&format!("http://{bad_addr}")).expect("cfg"),
            )
            .expect("rpc");
            let err = NitroCanonicalReconciler::new(bad_rpc, 16)
                .reconcile_block(block_hash)
                .await
                .expect_err("corrupted/missing/errored raw tx in batch must fail closed");
            assert_eq!(err.diag_code(), DiagCode::E9007);
            bad_srv.abort();
        }
    }

    #[test]
    fn fast_hex_parsers_match_slow_radix_on_all_boundary_and_error_cases() {
        let u256_cases = [
            "0x",
            "0X",
            "0x0",
            "0x00",
            "0x1",
            "0xdeadbeef",
            "0xffffffffffffffff",
            "0x10000000000000000",
            "0x0123456789abcdefABCDEF0123456789abcdef",
            "0x0000000000000000000000000000000000000000000000000000000000000000",
            "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0x000000000000000000000000000000000000000000000000000000000000000000000001",
            "0x10000000000000000000000000000000000000000000000000000000000000000",
            "  0x0aBc  ",
            "0X1f",
            "123456789012345678901234567890",
            "0xzz",
            "0x123g",
            "",
        ];
        for raw in u256_cases {
            assert_eq!(
                parse_u256_str(raw),
                parse_u256_str_slow(raw),
                "parse_u256_str mismatch on {raw:?}"
            );
        }

        let u64_cases = [
            "0x",
            "0X",
            "0x0",
            "0x00000000000000000001",
            "0xffffffffffffffff",
            "0x10000000000000000",
            "  0x2a  ",
            "42",
            "0xgg",
            "",
        ];
        for raw in u64_cases {
            assert_eq!(
                parse_u64_hex_or_dec(raw),
                parse_u64_hex_or_dec_slow(raw),
                "parse_u64_hex_or_dec mismatch on {raw:?}"
            );
        }

        let u128_cases = [
            "0x",
            "0x0",
            "0x000000000000000000000000000000000001",
            "0xffffffffffffffffffffffffffffffff",
            "0x100000000000000000000000000000000",
            "  0xbeef  ",
            "999999999999999999999",
            "0xnothex",
        ];
        for raw in u128_cases {
            assert_eq!(
                parse_u128_hex_or_dec(raw),
                parse_u128_hex_or_dec_slow(raw),
                "parse_u128_hex_or_dec mismatch on {raw:?}"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "multi-tx adversarial fixture validating sorted AccountDiff, StorageSlotDiff, unsorted receipts, and ArbOS dedup"
    )]
    fn two_pointer_storage_merge_and_unsorted_logs_preserve_exact_sorted_diff_order() {
        let block_num = 300_000_777u64;
        let block_hash = B256::repeat_byte(0x77);
        let tx0_hash = B256::repeat_byte(0x01);
        let tx1_hash = B256::repeat_byte(0x02);
        let addr_hi = Address::repeat_byte(0xBB);
        let addr_lo = Address::repeat_byte(0x11);
        let s1 = U256::from(1u64);
        let s2 = U256::from(2u64);
        let s3 = U256::from(3u64);
        let s4 = U256::from(4u64);

        let txs = vec![
            NitroRpcTransaction {
                hash: tx0_hash,
                from: addr_lo,
                transaction_index: Some(0),
                ..NitroRpcTransaction::default()
            },
            NitroRpcTransaction {
                hash: tx1_hash,
                from: addr_hi,
                transaction_index: Some(1),
                ..NitroRpcTransaction::default()
            },
        ];
        // Deliberately deliver receipts and logs out of order to verify stable sorting fallback.
        let receipts = vec![
            NitroRpcReceipt {
                transaction_hash: tx1_hash,
                transaction_index: 1,
                block_number: block_num,
                block_hash,
                status: Some(1),
                gas_used: 30_000,
                logs: vec![NitroRpcLog {
                    address: ARB_SYS_PRECOMPILE,
                    topics: SmallVec::from_slice(&[B256::repeat_byte(0xAA)]),
                    data: Bytes::from_static(&[0x02]),
                    block_number: block_num,
                    transaction_hash: tx1_hash,
                    transaction_index: 1,
                    log_index: 1,
                    removed: false,
                }],
            },
            NitroRpcReceipt {
                transaction_hash: tx0_hash,
                transaction_index: 0,
                block_number: block_num,
                block_hash,
                status: Some(1),
                gas_used: 25_000,
                logs: vec![NitroRpcLog {
                    address: ARB_GAS_INFO_PRECOMPILE,
                    topics: SmallVec::from_slice(&[B256::repeat_byte(0x99)]),
                    data: Bytes::from_static(&[0x01]),
                    block_number: block_num,
                    transaction_hash: tx0_hash,
                    transaction_index: 0,
                    log_index: 0,
                    removed: false,
                }],
            },
        ];

        // Tx 0: s1 cleared (10->0), s2 modified (20->25), s3 created (0->30), s4 modified (40->41).
        // Tx 1: s4 reverted back (41->40, net no-op must be filtered out!), s1 recreated (0->99).
        let mut pre0 = BTreeMap::new();
        pre0.insert(
            addr_hi,
            PrestateAccountState {
                balance: Some(U256::from(100u64)),
                storage: BTreeMap::from([
                    (s1, U256::from(10u64)),
                    (s2, U256::from(20u64)),
                    (s4, U256::from(40u64)),
                ]),
                ..PrestateAccountState::default()
            },
        );
        let mut post0 = BTreeMap::new();
        post0.insert(
            addr_hi,
            PrestateAccountState {
                balance: Some(U256::from(90u64)),
                storage: BTreeMap::from([
                    (s2, U256::from(25u64)),
                    (s3, U256::from(30u64)),
                    (s4, U256::from(41u64)),
                ]),
                ..PrestateAccountState::default()
            },
        );
        let mut pre1 = BTreeMap::new();
        pre1.insert(
            addr_hi,
            PrestateAccountState {
                storage: BTreeMap::from([(s4, U256::from(41u64))]),
                ..PrestateAccountState::default()
            },
        );
        let mut post1 = BTreeMap::new();
        post1.insert(
            addr_hi,
            PrestateAccountState {
                storage: BTreeMap::from([(s1, U256::from(99u64)), (s4, U256::from(40u64))]),
                ..PrestateAccountState::default()
            },
        );
        post1.insert(
            addr_lo,
            PrestateAccountState {
                balance: Some(U256::from(5u64)),
                ..PrestateAccountState::default()
            },
        );

        let traces = vec![
            PrestateTxTraceEntry {
                tx_hash: Some(tx0_hash),
                result: Some(PrestateDiffFrame {
                    pre: pre0,
                    post: post0,
                }),
                error: None,
            },
            PrestateTxTraceEntry {
                tx_hash: Some(tx1_hash),
                result: Some(PrestateDiffFrame {
                    pre: pre1,
                    post: post1,
                }),
                error: None,
            },
        ];

        let (diff, summary) =
            convert_prestate_traces_to_bundle_diff(block_num, block_hash, &txs, &receipts, &traces)
                .expect("convert");

        // Account diffs strictly sorted ascending by Address.
        assert_eq!(diff.account_diffs.len(), 2);
        assert_eq!(diff.account_diffs.first().expect("a0").address, addr_lo);
        assert_eq!(diff.account_diffs.get(1).expect("a1").address, addr_hi);

        // Storage diffs strictly sorted ascending by (Address, slot), with s4 no-op omitted.
        assert_eq!(diff.storage_diffs.len(), 3);
        assert_eq!(
            diff.storage_diffs.first().expect("s1"),
            &StorageSlotDiff {
                address: addr_hi,
                slot: s1,
                prev_value: U256::from(10u64),
                next_value: U256::from(99u64),
            }
        );
        assert_eq!(
            diff.storage_diffs.get(1).expect("s2"),
            &StorageSlotDiff {
                address: addr_hi,
                slot: s2,
                prev_value: U256::from(20u64),
                next_value: U256::from(25u64),
            }
        );
        assert_eq!(
            diff.storage_diffs.get(2).expect("s3"),
            &StorageSlotDiff {
                address: addr_hi,
                slot: s3,
                prev_value: U256::ZERO,
                next_value: U256::from(30u64),
            }
        );

        // Unsorted receipts sorted cleanly by (tx_index, log_index) and ArbOS addresses sorted.
        assert_eq!(diff.receipt_logs.len(), 2);
        assert_eq!(diff.receipt_logs.first().expect("l0").tx_index, 0);
        assert_eq!(diff.receipt_logs.get(1).expect("l1").tx_index, 1);
        assert_eq!(
            summary.arbos_precompiles_touched,
            vec![ARB_SYS_PRECOMPILE, ARB_GAS_INFO_PRECOMPILE]
        );

        // Verify streaming prestate JSON deserializer matches Vec<PrestateTxTraceEntry> bit-for-bit,
        // including when "post" appears before "pre" and across Stylus/destroy/recreate cases!
        let json = serde_json::to_string(&traces).expect("serialize traces");
        let streamed: StreamedPrestateBlock = serde_json::from_str(&json).expect("streamed parse");
        let (streamed_diff, streamed_summary) =
            finalize_streamed_prestate_block(block_num, block_hash, &txs, &receipts, streamed)
                .expect("streamed finalize");
        assert_eq!(streamed_diff, diff);
        assert_eq!(streamed_summary, summary);

        // Adversarial JSON ordering: "post" before "pre" + unknown extra fields + Stylus deployment.
        let stylus_code = Bytes::from_static(&[0xEF, 0xF0, 0x00, 0x01, 0x02, 0x03]);
        let post_before_pre_json = format!(
            r#"[{{"txHash":"{tx0_hash:#x}","extraIgnored":123,"result":{{"post":{{"{addr_hi:#x}":{{"balance":"0x5a","code":"0x{}","storage":{{"0x02":"0x19","0x03":"0x1e"}}}}}},"pre":{{"{addr_hi:#x}":{{"balance":"0x64","storage":{{"0x01":"0x0a","0x02":"0x14"}}}}}}}}}},{{"txHash":"{tx1_hash:#x}","result":{{"pre":{{"{addr_hi:#x}":{{"balance":"0x5a","storage":{{"0x02":"0x19"}}}}}},"post":{{}}}}}}]"#,
            hex::encode(&stylus_code)
        );
        let parsed_vec: Vec<PrestateTxTraceEntry> =
            serde_json::from_str(&post_before_pre_json).expect("vec parse");
        let expected = convert_prestate_traces_to_bundle_diff(
            block_num,
            block_hash,
            &txs,
            &receipts,
            &parsed_vec,
        )
        .expect("vec convert");
        let parsed_streamed: StreamedPrestateBlock =
            serde_json::from_str(&post_before_pre_json).expect("streamed parse 2");
        let actual = finalize_streamed_prestate_block(
            block_num,
            block_hash,
            &txs,
            &receipts,
            parsed_streamed,
        )
        .expect("streamed convert 2");
        assert_eq!(actual, expected);
    }

    #[test]
    fn hex_block_number_param_serializes_canonical_minimal_hex() {
        for num in [0u64, 1, 9, 10, 15, 16, 255, 256, 0x1234_abcd, u64::MAX] {
            let encoded = serde_json::to_string(&HexBlockNumberParam(num)).expect("serialize");
            assert_eq!(encoded, format!("\"0x{num:x}\""));
        }
    }

    struct BatchMockChainState {
        by_hash: HashMap<String, (u64, B256, B256)>,
        by_num: HashMap<u64, (B256, B256)>,
        fail_hashes: HashMap<String, u64>,
        trace_gate: Option<tokio::sync::Notify>,
    }

    async fn spawn_batch_capable_mock_rpc(
        state: Arc<BatchMockChainState>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind rpc");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let state_ref = Arc::clone(&state);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(4096);
                    let mut tmp = [0u8; 4096];
                    let body_start = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        if let Some(chunk) = tmp.get(..n) {
                            buf.extend_from_slice(chunk);
                        }
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos.saturating_add(4);
                        }
                    };
                    let header_str = String::from_utf8_lossy(buf.get(..body_start).unwrap_or(&[]));
                    let content_len: usize = header_str
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len().saturating_sub(body_start) < content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        if let Some(chunk) = tmp.get(..n) {
                            buf.extend_from_slice(chunk);
                        }
                    }
                    let body = buf.get(body_start..).unwrap_or(&[]);
                    let Ok(parsed): Result<serde_json::Value, _> = serde_json::from_slice(body)
                    else {
                        return;
                    };
                    let resp_val = match parsed {
                        serde_json::Value::Array(items) => {
                            let mut out = Vec::with_capacity(items.len());
                            for item in items {
                                out.push(eval_batch_mock_item(&state_ref, &item).await);
                            }
                            serde_json::Value::Array(out)
                        }
                        single => eval_batch_mock_item(&state_ref, &single).await,
                    };
                    let resp_body = resp_val.to_string();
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

    async fn eval_batch_mock_item(
        state: &BatchMockChainState,
        v: &serde_json::Value,
    ) -> serde_json::Value {
        let id = v.get("id").and_then(serde_json::Value::as_u64).unwrap_or(1);
        let method = v
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let arg0 = v
            .get("params")
            .and_then(|p| p.get(0))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if let Some(gate) = &state.trace_gate {
            if method == "eth_getBlockByHash" && arg0 == format!("{:#x}", make_chain_hash(1, 102)) {
                gate.notify_one();
            }
            if method == "debug_traceBlockByHash"
                && arg0 == format!("{:#x}", make_chain_hash(1, 103))
            {
                gate.notified().await;
                return serde_json::json!({
                    "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32000, "message": "trace 103" }
                });
            }
        }
        if method == "eth_getBlockByHash"
            && let Some(&delay_ms) = state.fail_hashes.get(arg0)
        {
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            return serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": format!("mock fail for {arg0}") }
            });
        }
        let result =
            match method {
                "eth_getBlockByNumber" => {
                    let hex = arg0.strip_prefix("0x").unwrap_or(arg0);
                    let num = u64::from_str_radix(hex, 16).unwrap_or(0);
                    state.by_num.get(&num).map_or(serde_json::Value::Null, |&(h, parent)| {
                    serde_json::json!({
                        "number": format!("0x{num:x}"),
                        "hash": format!("{h:#x}"),
                        "parentHash": format!("{parent:#x}"),
                        "stateRoot": format!("{:#x}", B256::repeat_byte(0xaa)),
                        "timestamp": format!("0x{:x}", 1_800_000_000u64.saturating_add(num)),
                    })
                })
                }
                "eth_getBlockByHash" => state.by_hash.get(arg0).map_or(
                    serde_json::Value::Null,
                    |&(num, h, parent)| {
                        serde_json::json!({
                            "number": format!("0x{num:x}"),
                            "hash": format!("{h:#x}"),
                            "parentHash": format!("{parent:#x}"),
                            "stateRoot": format!("{:#x}", B256::repeat_byte(0xaa)),
                            "timestamp": format!("0x{:x}", 1_800_000_000u64.saturating_add(num)),
                            "baseFeePerGas": "0x5f5e100",
                            "transactions": []
                        })
                    },
                ),
                "eth_getBlockReceipts" | "debug_traceBlockByHash" => serde_json::json!([]),
                _ => serde_json::Value::Null,
            };
        serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result })
    }

    fn make_chain_hash(tag: u8, num: u64) -> B256 {
        let mut bytes = [0u8; 32];
        bytes[0] = tag;
        if let Some(tail) = bytes.get_mut(24..32) {
            tail.copy_from_slice(&num.to_be_bytes());
        }
        B256::from(bytes)
    }

    fn make_seeded_ref(tag: u8, num: u64) -> BlockRef {
        BlockRef {
            chain: Chain::ArbitrumOne,
            number: num,
            hash: make_chain_hash(tag, num),
            parent_hash: make_chain_hash(tag, num.saturating_sub(1)),
            state_root: B256::repeat_byte(0xaa),
            timestamp: 1_800_000_000u64.saturating_add(num),
        }
    }

    #[tokio::test]
    async fn unbatched_walk_overlaps_traces_but_returns_the_nearest_error_first() {
        let mut by_hash = HashMap::new();
        for n in 101u64..=104 {
            let block = make_seeded_ref(1, n);
            by_hash.insert(
                format!("{:#x}", block.hash),
                (n, block.hash, block.parent_hash),
            );
        }
        let state = Arc::new(BatchMockChainState {
            by_hash,
            by_num: HashMap::new(),
            fail_hashes: HashMap::from([(format!("{:#x}", make_chain_hash(1, 102)), 0)]),
            trace_gate: Some(tokio::sync::Notify::new()),
        });
        let (addr, server) = spawn_batch_capable_mock_rpc(state).await;
        let rpc =
            NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{addr}")).expect("config"))
                .expect("rpc");
        rpc.inner.batch_supported.store(false, Ordering::Relaxed);
        let mut reconciler = NitroCanonicalReconciler::new(rpc, 4);
        let tip = make_seeded_ref(1, 100);
        reconciler.seed_canonical_tip(tip);

        // Block 103's trace waits until the lower block 102 has been requested.
        // Its error must win over 102's failure, with no partial tip advance.
        let err = tokio::time::timeout(
            Duration::from_secs(3),
            reconciler.reconcile_and_build_event(make_chain_hash(1, 104)),
        )
        .await
        .expect("parent lookup must run while the trace is pending")
        .expect_err("trace must fail");
        assert!(err.to_string().contains("trace 103"), "{err}");
        assert_eq!(reconciler.tip(), Some(tip));
        server.abort();
    }

    #[tokio::test]
    async fn batched_concurrent_walk_matches_serial_for_catchup_and_reorg() {
        let mut by_hash = HashMap::new();
        let mut by_num = HashMap::new();

        for n in 100u64..=116 {
            let h = make_chain_hash(0x01, n);
            let p = make_chain_hash(0x01, n.saturating_sub(1));
            by_hash.insert(format!("{h:#x}"), (n, h, p));
            by_num.insert(n, (h, p));
        }
        for n in 101u64..=116 {
            let h = make_chain_hash(0x02, n);
            let p = if n == 101 {
                make_chain_hash(0x01, 100)
            } else {
                make_chain_hash(0x02, n.saturating_sub(1))
            };
            by_hash.insert(format!("{h:#x}"), (n, h, p));
        }

        // 1. 16-block forward catch-up parity (batched concurrent vs serial)
        let state_catchup = Arc::new(BatchMockChainState {
            by_hash: by_hash.clone(),
            by_num: by_num.clone(),
            trace_gate: None,
            fail_hashes: HashMap::new(),
        });
        let (addr1, srv1) = spawn_batch_capable_mock_rpc(state_catchup).await;
        let fast_client =
            NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{addr1}")).expect("cfg"))
                .expect("rpc");
        let serial_client =
            NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{addr1}")).expect("cfg"))
                .expect("rpc");
        serial_client
            .inner
            .batch_supported
            .store(false, Ordering::Relaxed);

        let mut fast_walk = NitroCanonicalReconciler::new(fast_client, 32);
        let mut serial_walk = NitroCanonicalReconciler::new(serial_client, 32);
        fast_walk.seed_canonical_tip(make_seeded_ref(0x01, 100));
        serial_walk.seed_canonical_tip(make_seeded_ref(0x01, 100));

        let fast_res = fast_walk
            .reconcile_and_build_event(make_chain_hash(0x01, 116))
            .await
            .expect("fast catchup");
        let serial_res = serial_walk
            .reconcile_and_build_event(make_chain_hash(0x01, 116))
            .await
            .expect("serial catchup");
        assert_eq!(fast_res, serial_res);
        srv1.abort();

        // 2. 16-block deep reorg parity (headers reflect new fork 0x02)
        let mut by_num_fork = by_num;
        for n in 101u64..=116 {
            let h = make_chain_hash(0x02, n);
            let p = if n == 101 {
                make_chain_hash(0x01, 100)
            } else {
                make_chain_hash(0x02, n.saturating_sub(1))
            };
            by_num_fork.insert(n, (h, p));
        }
        let state_reorg = Arc::new(BatchMockChainState {
            by_hash,
            by_num: by_num_fork,
            trace_gate: None,
            fail_hashes: HashMap::new(),
        });
        let (addr2, srv2) = spawn_batch_capable_mock_rpc(state_reorg).await;
        let fast_client2 =
            NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{addr2}")).expect("cfg"))
                .expect("rpc");
        let serial_client2 =
            NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{addr2}")).expect("cfg"))
                .expect("rpc");
        serial_client2
            .inner
            .batch_supported
            .store(false, Ordering::Relaxed);
        let mut fast_walk2 = NitroCanonicalReconciler::new(fast_client2, 32);
        let mut serial_walk2 = NitroCanonicalReconciler::new(serial_client2, 32);
        for n in 100u64..=116 {
            fast_walk2.push_canonical_ref(make_seeded_ref(0x01, n));
            serial_walk2.push_canonical_ref(make_seeded_ref(0x01, n));
        }
        let fast_reorg = fast_walk2
            .reconcile_and_build_event(make_chain_hash(0x02, 116))
            .await
            .expect("fast reorg");
        let serial_reorg = serial_walk2
            .reconcile_and_build_event(make_chain_hash(0x02, 116))
            .await
            .expect("serial reorg");
        assert_eq!(fast_reorg, serial_reorg);
        assert!(matches!(
            fast_reorg,
            Some((ChainFeedEvent::CanonicalReorged { .. }, _))
        ));
        srv2.abort();
    }

    #[tokio::test]
    async fn batched_concurrent_walk_handles_midwalk_mismatch_and_descending_error_order() {
        let mut by_hash = HashMap::new();
        let mut by_num = HashMap::new();
        for n in 100u64..=116 {
            let h = make_chain_hash(0x01, n);
            let p = make_chain_hash(0x01, n.saturating_sub(1));
            by_hash.insert(format!("{h:#x}"), (n, h, p));
            by_num.insert(n, (h, p));
        }
        let mut by_num_mismatch = by_num.clone();
        for n in 101u64..=116 {
            let h = make_chain_hash(0x02, n);
            let p = if n == 101 {
                make_chain_hash(0x01, 100)
            } else {
                make_chain_hash(0x02, n.saturating_sub(1))
            };
            by_hash.insert(format!("{h:#x}"), (n, h, p));
            by_num_mismatch.insert(n, (h, p));
        }
        // Corrupt header at height 108 to force mid-walk fallback to serial parent-hash walk.
        by_num_mismatch.insert(108, (B256::repeat_byte(0xff), B256::repeat_byte(0xfe)));

        let state_mismatch = Arc::new(BatchMockChainState {
            by_hash: by_hash.clone(),
            by_num: by_num_mismatch,
            trace_gate: None,
            fail_hashes: HashMap::new(),
        });
        let (addr3, srv3) = spawn_batch_capable_mock_rpc(state_mismatch).await;
        let mismatch_client =
            NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{addr3}")).expect("cfg"))
                .expect("rpc");
        let serial_client =
            NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{addr3}")).expect("cfg"))
                .expect("rpc");
        serial_client
            .inner
            .batch_supported
            .store(false, Ordering::Relaxed);
        let mut mismatch_walk = NitroCanonicalReconciler::new(mismatch_client, 32);
        let mut serial_walk = NitroCanonicalReconciler::new(serial_client, 32);
        for n in 100u64..=116 {
            mismatch_walk.push_canonical_ref(make_seeded_ref(0x01, n));
            serial_walk.push_canonical_ref(make_seeded_ref(0x01, n));
        }
        let mm_res = mismatch_walk
            .reconcile_and_build_event(make_chain_hash(0x02, 116))
            .await
            .expect("mismatch fallback reorg");
        let serial_res = serial_walk
            .reconcile_and_build_event(make_chain_hash(0x02, 116))
            .await
            .expect("serial reorg");
        assert_eq!(mm_res, serial_res);
        srv3.abort();

        // Deterministic descending error precedence: higher block 114 fails slower than 110,
        // yet block 114's error must be returned matching serial descending walk.
        let h114 = make_chain_hash(0x01, 114);
        let h110 = make_chain_hash(0x01, 110);
        let state_err = Arc::new(BatchMockChainState {
            by_hash,
            by_num,
            trace_gate: None,
            fail_hashes: HashMap::from([(format!("{h114:#x}"), 40), (format!("{h110:#x}"), 0)]),
        });
        let (addr4, srv4) = spawn_batch_capable_mock_rpc(state_err).await;
        let err_client =
            NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{addr4}")).expect("cfg"))
                .expect("rpc");
        let mut err_walk = NitroCanonicalReconciler::new(err_client, 32);
        err_walk.seed_canonical_tip(make_seeded_ref(0x01, 100));
        let err = err_walk
            .reconcile_and_build_event(make_chain_hash(0x01, 116))
            .await
            .expect_err("expected error");
        let msg = format!("{err}");
        assert!(
            msg.contains(&format!("{h114:#x}")),
            "expected descending-first error for block 114, got: {msg}"
        );
        srv4.abort();
    }

    #[test]
    fn swar_batch_decoders_match_serde_fallback_for_in_order_and_out_of_order() {
        let client =
            NitroRpcClient::new(NitroRpcConfig::local("http://127.0.0.1:8547").expect("cfg"))
                .expect("rpc");
        let pin = Eip1898BlockHashParam::canonical(B256::repeat_byte(0x42));

        let h1 = make_chain_hash(0x11, 500);
        let p1 = make_chain_hash(0x11, 499);
        let sr1 = make_chain_hash(0x22, 500);
        let reqs = [
            JsonRpcBatchEntry {
                jsonrpc: "2.0",
                id: 10,
                method: "eth_getBlockByNumber",
                params: JsonRpcBatchParams::BlockHeaderByNumber(HexBlockNumberParam(500), false),
            },
            JsonRpcBatchEntry {
                jsonrpc: "2.0",
                id: 11,
                method: "eth_getBlockByNumber",
                params: JsonRpcBatchParams::BlockHeaderByNumber(HexBlockNumberParam(501), false),
            },
        ];
        let ooo_headers_json = format!(
            r#"[{{"jsonrpc":"2.0","id":11,"result":null}},{{"jsonrpc":"2.0","id":10,"result":{{"extra":[true,false,null,-7,{{"k":0}}],"number":"0x1f4","hash":"{h1:#x}","parentHash":"{p1:#x}","stateRoot":"{sr1:#x}","timestamp":1750000500,"logsBloom":"0x{}"}}}}]"#,
            "00".repeat(256)
        );
        let fast_hdrs = try_decode_header_batch_fast(ooo_headers_json.as_bytes(), &reqs)
            .expect("out-of-order header batch hits SWAR fast path");
        assert_eq!(fast_hdrs.len(), 2);
        assert_eq!(
            fast_hdrs.first().and_then(Option::as_ref).map(|h| h.number),
            Some(500)
        );
        assert!(fast_hdrs.get(1).is_some_and(Option::is_none));

        let addr = Address::repeat_byte(0xAA);
        let acct_reqs = [
            JsonRpcBatchEntry {
                jsonrpc: "2.0",
                id: 20,
                method: "eth_getBalance",
                params: JsonRpcBatchParams::AccountPinned(addr, &pin),
            },
            JsonRpcBatchEntry {
                jsonrpc: "2.0",
                id: 21,
                method: "eth_getTransactionCount",
                params: JsonRpcBatchParams::AccountPinned(addr, &pin),
            },
            JsonRpcBatchEntry {
                jsonrpc: "2.0",
                id: 22,
                method: "eth_getCode",
                params: JsonRpcBatchParams::AccountPinned(addr, &pin),
            },
        ];
        let acct_body = br#"[{"jsonrpc":"2.0","id":22,"result":"0x6000"},{"jsonrpc":"2.0","id":20,"result":"0x10"},{"jsonrpc":"2.0","id":21,"result":7}]"#;
        let acct_fast = try_decode_basic_account_batch_fast(acct_body, &acct_reqs)
            .expect("acct hits fast path")
            .expect("acct ok")
            .expect("non-empty acct");
        assert_eq!(acct_fast.balance, U256::from(16u64));
        assert_eq!(acct_fast.nonce, 7);

        let raw_payload = [0x02_u8, 0xc0, 0x01, 0x02];
        let raw_hash = keccak256(raw_payload);
        let raw_reqs = [JsonRpcBatchEntry {
            jsonrpc: "2.0",
            id: 30,
            method: "eth_getRawTransactionByHash",
            params: JsonRpcBatchParams::SingleHash([raw_hash]),
        }];
        let raw_body = format!(
            r#"[{{"jsonrpc":"2.0","id":30,"result":"0x{}"}}]"#,
            hex::encode(raw_payload)
        );
        let mut raw_out = Vec::new();
        assert!(
            client
                .decode_raw_tx_batch_body(&raw_reqs, &[raw_hash], raw_body.as_bytes(), &mut raw_out)
                .expect("raw ok")
        );
        assert_eq!(
            raw_out.first().map(AsRef::as_ref),
            Some(raw_payload.as_slice())
        );
    }

    #[test]
    fn swar_batch_decoders_fail_closed_to_serde_and_preserve_batch_downgrade() {
        let client =
            NitroRpcClient::new(NitroRpcConfig::local("http://127.0.0.1:8547").expect("cfg"))
                .expect("rpc");
        let pin = Eip1898BlockHashParam::canonical(B256::repeat_byte(0x42));
        let reqs = [JsonRpcBatchEntry {
            jsonrpc: "2.0",
            id: 10,
            method: "eth_getBlockByNumber",
            params: JsonRpcBatchParams::BlockHeaderByNumber(HexBlockNumberParam(500), false),
        }];
        let addr = Address::repeat_byte(0xAA);
        let acct_reqs = [
            JsonRpcBatchEntry {
                jsonrpc: "2.0",
                id: 20,
                method: "eth_getBalance",
                params: JsonRpcBatchParams::AccountPinned(addr, &pin),
            },
            JsonRpcBatchEntry {
                jsonrpc: "2.0",
                id: 21,
                method: "eth_getTransactionCount",
                params: JsonRpcBatchParams::AccountPinned(addr, &pin),
            },
            JsonRpcBatchEntry {
                jsonrpc: "2.0",
                id: 22,
                method: "eth_getCode",
                params: JsonRpcBatchParams::AccountPinned(addr, &pin),
            },
        ];

        let mut invalid_utf8 = br#"[{"id":10,"result":"X"}]"#.to_vec();
        if let Some(slot) = invalid_utf8.get_mut(20) {
            *slot = 0xFF;
        }
        for bad in [
            br#"[{"id":10,"result":null,"bad":- 5}]"#.as_slice(),
            br#"[{"id":10,"result":null,}]"#.as_slice(),
            br#"[{"id":010,"result":null}]"#.as_slice(),
            br#"[{"id":10,"result":null}] trailing"#.as_slice(),
            br#"[{"id":10,"error":{"code":-32600,"message":"no batch"}}]"#.as_slice(),
            invalid_utf8.as_slice(),
        ] {
            assert!(try_decode_header_batch_fast(bad, &reqs).is_none());
            assert!(try_decode_basic_account_batch_fast(bad, &acct_reqs).is_none());
        }

        let item_err_body =
            br#"[{"jsonrpc":"2.0","id":10,"error":{"code":-32600,"message":"item err"}}]"#;
        assert!(
            client
                .decode_header_batch_body(&reqs, item_err_body)
                .is_err()
        );

        let downgrade_body =
            br#"{"jsonrpc":"2.0","error":{"code":-32600,"message":"batch disabled"}}"#;
        let downgrade_res = client
            .decode_header_batch_body(&reqs, downgrade_body)
            .expect("single-object downgrade returns Ok(None)");
        assert!(downgrade_res.is_none());
        assert!(!client.inner.batch_supported.load(Ordering::Relaxed));
    }
}
