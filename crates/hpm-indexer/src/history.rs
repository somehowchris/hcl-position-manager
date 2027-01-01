//! Generalized RPC-Only Historical Timestamp-to-Block Binary Search & Checkpoint / Cashflow
//! Reconstruction (`SPEC-08 §4.1–§4.3`).
//!
//! Strictly enforces:
//! - 100% general logic for ANY arbitrary EVM wallet (`ADR-010`: ZERO hardcoded wallet addresses).
//! - Monotonic timestamp-to-block binary search cached in `redb` (`ts_to_block` + block headers)
//!   so repeated range queries avoid redundant RPCs!
//! - Honest [`hpm_domain::Known`] availability everywhere: missing archive state or missing
//!   pricing surfaces [`Known::Unavailable`] / [`Known::Unknown`] / [`Known::Stale`] — NEVER
//!   silently fabricating `"0"`!
//! - Direct zero-float bridge into [`hpm_accounting::HistoricalCheckpointInput`] for TWR/MWR/CSV/JSON
//!   analytics export!

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256, address};
use bytes::Bytes;
use hpm_accounting::{
    HistoricalCheckpointInput, HistoricalPositionCheckpoint, SignedU256, checked_mul_div_u256_val,
};
use hpm_domain::{
    AssetId, AssetKind, BlockRef, Chain, ContractId, Known, PositionId, ProtocolId,
    UnavailableReason, UnixMs, UnknownReason, UnsupportedReason, ValuationCompleteness,
    YieldComponentKind,
};
use hpm_kernel::Rounding;
use hpm_protocols::discovery::build_chain_discovery_spec;
use hpm_registry::ContractRegistry;
use hpm_rpc::{
    DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS, ErpcClient, MulticallFailurePolicy, MulticallRequest,
    RpcError, SnapshotHeader,
};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

use crate::discovery::{
    CheckpointFootprints, DiscoveredInteraction, DiscoveredPosition, DiscoveredPositionKind,
    InteractionDirection, LendingAccountObservation, PositionActivityStatus, TxLogKey,
    WalletDiscoveryReport, WalletDiscoveryRequest, WalletLogFootprint, WalletLogScanBounds,
    discover_wallet_positions, execute_pinned_discovery_probes, interaction_tx_key,
    run_bounded_indexed, scan_wallet_log_footprint,
};
use crate::error::IndexerError;
use crate::store::IndexerStore;

/// Bounded concurrency for independent archive header, oracle, and checkpoint RPC waves.
const HISTORY_RPC_CONCURRENCY: usize = 16;

/// Per-run in-memory cache of block headers verified canonical against live eRPC during the
/// current reconstruction attempt.
///
/// Locks are acquired strictly synchronously (never across `.await` points) and cleared atomically
/// on any reorg retry so stale fork headers can never leak across branches.
#[derive(Clone, Copy)]
struct VerifiedHeaderEntry {
    header: SnapshotHeader,
    origin: CacheOrigin,
}

#[derive(Default)]
struct RunHeaderCacheInner {
    verified: BTreeMap<u64, VerifiedHeaderEntry>,
    pending_headers: BTreeMap<u64, SnapshotHeader>,
    pending_ts_resolutions: Vec<(u64, SnapshotHeader)>,
}

#[derive(Default)]
struct RunHeaderCache {
    inner: std::sync::Arc<parking_lot::RwLock<RunHeaderCacheInner>>,
}

impl RunHeaderCache {
    fn share(&self) -> Self {
        Self {
            inner: std::sync::Arc::clone(&self.inner),
        }
    }

    fn get(&self, block_number: u64) -> Option<SnapshotHeader> {
        self.inner
            .read()
            .verified
            .get(&block_number)
            .map(|entry| entry.header)
    }

    fn get_with_origin(&self, block_number: u64) -> Option<(SnapshotHeader, CacheOrigin)> {
        self.inner
            .read()
            .verified
            .get(&block_number)
            .map(|entry| (entry.header, entry.origin))
    }

    fn insert_checked(&self, header: SnapshotHeader, origin: CacheOrigin) -> Result<(), RpcError> {
        let mut guard = self.inner.write();
        if let Some(existing) = guard.verified.get(&header.block_number)
            && (existing.header.chain != header.chain
                || existing.header.block_hash != header.block_hash
                || existing.header.parent_hash != header.parent_hash
                || existing.header.state_root != header.state_root
                || existing.header.timestamp != header.timestamp)
        {
            let expected = existing.header.block_hash;
            guard.verified.clear();
            guard.pending_headers.clear();
            guard.pending_ts_resolutions.clear();
            return Err(RpcError::ReorgDetected {
                chain: header.chain,
                expected,
                observed: header.block_hash,
            });
        }
        if let Some(prev_num) = header.block_number.checked_sub(1)
            && let Some(prev) = guard.verified.get(&prev_num)
            && (prev.header.chain != header.chain || prev.header.block_hash != header.parent_hash)
        {
            let expected = prev.header.block_hash;
            guard.verified.clear();
            guard.pending_headers.clear();
            guard.pending_ts_resolutions.clear();
            return Err(RpcError::ReorgDetected {
                chain: header.chain,
                expected,
                observed: header.parent_hash,
            });
        }
        if let Some(next_num) = header.block_number.checked_add(1)
            && let Some(next) = guard.verified.get(&next_num)
            && (next.header.chain != header.chain || next.header.parent_hash != header.block_hash)
        {
            let expected = next.header.parent_hash;
            guard.verified.clear();
            guard.pending_headers.clear();
            guard.pending_ts_resolutions.clear();
            return Err(RpcError::ReorgDetected {
                chain: header.chain,
                expected,
                observed: header.block_hash,
            });
        }
        let _ = guard
            .verified
            .insert(header.block_number, VerifiedHeaderEntry { header, origin });
        Ok(())
    }

    fn record_pending_header(&self, header: SnapshotHeader) {
        let mut guard = self.inner.write();
        let _ = guard.pending_headers.insert(header.block_number, header);
    }

    fn record_pending_ts_resolution(&self, target_unix_secs: u64, header: SnapshotHeader) {
        let mut guard = self.inner.write();
        guard
            .pending_ts_resolutions
            .push((target_unix_secs, header));
        let _ = guard.pending_headers.insert(header.block_number, header);
    }

    fn is_verified(&self, header: &SnapshotHeader) -> bool {
        self.inner
            .read()
            .verified
            .get(&header.block_number)
            .is_some_and(|entry| {
                entry.header.chain == header.chain
                    && entry.header.block_hash == header.block_hash
                    && entry.header.parent_hash == header.parent_hash
                    && entry.header.state_root == header.state_root
                    && entry.header.timestamp == header.timestamp
            })
    }

    fn clear(&self) {
        let mut guard = self.inner.write();
        guard.verified.clear();
        guard.pending_headers.clear();
        guard.pending_ts_resolutions.clear();
    }

    fn flush<B: AsRef<[u8]>>(
        &self,
        store: &IndexerStore,
        chain: Chain,
        owner: Address,
        checkpoints: &[(u64, B)],
    ) -> Result<(), IndexerError> {
        let (headers, ts_resolutions) = {
            let mut guard = self.inner.write();
            if guard.pending_headers.is_empty()
                && guard.pending_ts_resolutions.is_empty()
                && checkpoints.is_empty()
            {
                return Ok(());
            }
            let headers: Vec<SnapshotHeader> = std::mem::take(&mut guard.pending_headers)
                .into_values()
                .collect();
            let ts_resolutions = std::mem::take(&mut guard.pending_ts_resolutions);
            (headers, ts_resolutions)
        };
        store.commit_history_cache_batch(chain, owner, &headers, &ts_resolutions, checkpoints)
    }

    fn tightest_bracket(
        &self,
        target_unix_secs: u64,
        low_block: u64,
        high_block: u64,
    ) -> (Option<VerifiedHeaderEntry>, Option<VerifiedHeaderEntry>) {
        let guard = self.inner.read();
        let mut lower: Option<VerifiedHeaderEntry> = None;
        let mut upper: Option<VerifiedHeaderEntry> = None;
        for (_, &entry) in guard.verified.range(low_block..=high_block) {
            if entry.header.timestamp <= target_unix_secs {
                lower = Some(entry);
            } else {
                upper = Some(entry);
                break;
            }
        }
        (lower, upper)
    }
}

/// Origin of a timestamp-to-block or checkpoint observation (zero bool fields).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary cache-origin indicator avoiding bool struct fields"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CacheOrigin {
    /// Served entirely from persistent `redb` storage (`0` upstream RPC calls).
    RedbCache,
    /// Fetched live from eRPC archive nodes and persisted into `redb`.
    RpcArchive,
}

/// Result of resolving a Unix timestamp to the latest canonical block with
/// `header.timestamp <= target_unix_secs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimestampBlockResolution {
    /// Target timestamp requested (Unix seconds).
    pub target_unix_secs: u64,
    /// Resolved canonical [`SnapshotHeader`].
    pub header: SnapshotHeader,
    /// Whether served purely from `redb` cache or via archive RPC binary search.
    pub origin: CacheOrigin,
    /// Number of upstream `eth_getBlockByNumber` RPC calls issued during this resolution.
    pub rpc_calls_used: usize,
}

/// Sampling cadence for historical checkpoint reconstruction (`SPEC-08 §4.1`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed historical checkpoint sampling schedule ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointCadence {
    /// One checkpoint every 3,600 seconds.
    Hourly,
    /// One checkpoint every 86,400 seconds.
    Daily,
    /// One checkpoint every 604,800 seconds.
    Weekly,
    /// Custom fixed step interval in seconds (must be `>= 1`).
    CustomIntervalSecs(u64),
    /// Caller-specified explicit Unix timestamps (sorted & deduplicated automatically).
    ExplicitTimestamps(Vec<u64>),
}

/// Controls whether `redb` checkpoint caching is consulted & populated.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary checkpoint cache policy avoiding bool config flags"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CheckpointCacheMode {
    /// Reuse previously cached checkpoints from `redb` and write newly reconstructed checkpoints.
    #[default]
    UseAndPopulateCache,
    /// Bypass cached checkpoints and reconstruct fresh from eRPC archive state.
    ForceRecompute,
}

/// Single asset price quote in `base_currency` smallest units scaled by `1e18` per whole token
/// (`10^decimals` raw token units).
///
/// Exact integer valuation formula (512-bit intermediate checked math, floor-rounded):
/// `value_base = floor(raw_qty * price_base_e18 / (10^decimals * 10^18))`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetBasePrice {
    /// ERC-20 token decimals (e.g., `18` for ETH/WETH, `6` for USDC).
    pub decimals: u8,
    /// Price in `base_currency` smallest units multiplied by `1e18` per `10^decimals` raw units.
    pub price_base_e18: U256,
}

impl AssetBasePrice {
    /// Constructs an [`AssetBasePrice`] from an exact integer count of `base_currency` smallest
    /// units per whole token (`10^decimals`), scaling by `1e18` with checked multiplication.
    #[must_use]
    pub fn from_base_units_per_token(
        decimals: u8,
        base_units_per_whole_token: U256,
    ) -> Option<Self> {
        let wad = U256::from(1_000_000_000_000_000_000u128);
        let scaled = base_units_per_whole_token.checked_mul(wad)?;
        Some(Self {
            decimals,
            price_base_e18: scaled,
        })
    }
}

/// Maximum number of checkpoints permitted in a single historical reconstruction request
/// (enforced in O(1) memory BEFORE any `Vec` allocation or archive RPC call).
pub const MAX_ANALYZE_CHECKPOINTS: usize = 512;

/// Maximum inclusive time span permitted in a single historical reconstruction request (`366` days).
pub const MAX_ANALYZE_SPAN_SECS: u64 = 366 * 86_400;

/// Minimum step interval in seconds for [`CheckpointCadence::CustomIntervalSecs`].
pub const MIN_CADENCE_SECS: u64 = 60;

/// Maximum inclusive block search span permitted in a single historical reconstruction request.
pub const MAX_ANALYZE_BLOCK_SPAN: u64 = 35_000_000;

/// `AaveV3Oracle.getAssetPrice(address)` 4-byte ABI selector (`0xb3596f07`, returns 8-decimal USD).
const AAVE_ORACLE_GET_ASSET_PRICE_SELECTOR: [u8; 4] = [0xb3, 0x59, 0x6f, 0x07];

const MAINNET_WETH: Address = address!("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
const MAINNET_USDC: Address = address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
const MAINNET_USDT: Address = address!("0xdAC17F958D2ee523a2206206994597C13D831ec7");
const MAINNET_CBBTC: Address = address!("0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf");
const BASE_WETH: Address = address!("0x4200000000000000000000000000000000000006");
const BASE_USDC: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const BASE_USDBC: Address = address!("0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA");
const BASE_CBBTC: Address = address!("0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf");

/// Controls whether [`HistoricalPricingTable::price_at`] may fall back to `default_by_token` when
/// an exact per-block quote is absent for a historical checkpoint.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary historical pricing fallback policy preventing silent head-price backfill"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HistoricalPriceFallbackPolicy {
    /// Permits explicit caller-provided `default_by_token` fallback entries (legacy unit tests).
    #[default]
    AllowExplicitDefault,
    /// Strictly requires exact canonical per-block quotes in `native_by_block` /
    /// `by_block_and_token` (only the mathematical `1.0` identity price of `identity_base_asset`
    /// is invariant across blocks; all other unpriced historical tokens return
    /// `Known::Unknown(MissingOraclePrice)`).
    StrictCanonicalBlockOnly,
}

/// Controls whether [`reconstruct_wallet_history`] automatically queries onchain `AaveV3Oracle`
/// prices at each checkpoint's exact canonical block hash.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed canonical oracle hydration mode ontology"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CanonicalOraclePricingMode {
    /// Use only caller-supplied entries in [`HistoricalPricingTable`].
    #[default]
    ManualOnly,
    /// Automatically query the manifest-verified `AaveV3Oracle` at each checkpoint's (and cashflow's)
    /// exact canonical EIP-1898 block hash, converting 8-decimal USD quotes into `base_currency`
    /// smallest units with `base_decimals` precision.
    AaveV3AtCheckpointBlock {
        /// Decimal places of `WalletHistoryRequest::base_currency` (e.g. `6` for USDC, `18` for ETH).
        base_decimals: u8,
    },
}

/// Deterministic pricing lookup supplied to historical reconstruction (RPC-only; zero third-party
/// price APIs!). Missing entries return [`Known::Unknown`] with
/// [`UnknownReason::MissingOraclePrice`].
#[derive(Clone, Debug, Default)]
pub struct HistoricalPricingTable {
    /// Native gas-token (`Address::ZERO`) price per checkpoint block.
    pub native_by_block: BTreeMap<u64, Known<AssetBasePrice>>,
    /// Per-block `(block_number, token_address) -> Known<AssetBasePrice>` quotes.
    pub by_block_and_token: BTreeMap<(u64, Address), Known<AssetBasePrice>>,
    /// Optional fallback token price (used only when [`Self::fallback_policy`] is
    /// [`HistoricalPriceFallbackPolicy::AllowExplicitDefault`], or for the mathematical `1.0`
    /// identity price of [`Self::identity_base_asset`]).
    pub default_by_token: BTreeMap<Address, Known<AssetBasePrice>>,
    /// Fallback policy governing historical lookup behavior when a per-block entry is missing.
    pub fallback_policy: HistoricalPriceFallbackPolicy,
    /// Optional automatic canonical-block onchain oracle hydration mode.
    pub canonical_oracle_mode: CanonicalOraclePricingMode,
    /// Base currency token address (`Address::ZERO` for native) whose exact `1.0` identity price
    /// holds mathematically at every block.
    pub identity_base_asset: Option<Address>,
}

impl HistoricalPricingTable {
    /// Builds a strict canonical-block pricing table configured to query the manifest-verified
    /// onchain `AaveV3Oracle` at EVERY checkpoint's exact EIP-1898 block hash.
    ///
    /// Never falls back to head-block prices for historical checkpoints: any token lacking an
    /// onchain oracle price at block `B` honestly surfaces [`Known::Unknown`]
    /// ([`UnknownReason::MissingOraclePrice`]).
    #[must_use]
    pub fn strict_canonical_aave_oracle(base_currency: AssetId, base_decimals: u8) -> Self {
        let mut table = Self {
            native_by_block: BTreeMap::new(),
            by_block_and_token: BTreeMap::new(),
            default_by_token: BTreeMap::new(),
            fallback_policy: HistoricalPriceFallbackPolicy::StrictCanonicalBlockOnly,
            canonical_oracle_mode: CanonicalOraclePricingMode::AaveV3AtCheckpointBlock {
                base_decimals,
            },
            identity_base_asset: None,
        };
        table.insert_base_identity(base_currency, base_decimals);
        table
    }

    /// Inserts the exact mathematical `1.0` identity quote for `base_currency` itself.
    pub fn insert_base_identity(&mut self, base_currency: AssetId, base_decimals: u8) {
        let base_unit = pow10_u256(base_decimals);
        if let Some(identity) = AssetBasePrice::from_base_units_per_token(base_decimals, base_unit)
        {
            let key = match base_currency.kind {
                AssetKind::Native => Address::ZERO,
                AssetKind::Erc20(addr) => addr,
            };
            self.identity_base_asset = Some(key);
            let _ = self.default_by_token.insert(key, Known::Known(identity));
        }
    }

    /// Resolves the price of `asset` at `block_number` honestly via [`Known`], NEVER fabricating 0
    /// and NEVER falling back to head-block prices when
    /// [`HistoricalPriceFallbackPolicy::StrictCanonicalBlockOnly`] is active.
    #[must_use]
    pub fn price_at(&self, block_number: u64, asset: Address) -> Known<AssetBasePrice> {
        if asset == Address::ZERO
            && let Some(quote) = self.native_by_block.get(&block_number)
        {
            return quote.clone();
        }
        if let Some(quote) = self.by_block_and_token.get(&(block_number, asset)) {
            return quote.clone();
        }
        let allow_default = self.fallback_policy
            == HistoricalPriceFallbackPolicy::AllowExplicitDefault
            || self.identity_base_asset == Some(asset);
        if allow_default && let Some(quote) = self.default_by_token.get(&asset) {
            return quote.clone();
        }
        Known::Unknown(UnknownReason::MissingOraclePrice)
    }
}

/// Summary returned by [`fetch_canonical_block_pricing`] reporting exact per-block onchain oracle
/// resolution counts.
#[derive(Clone, Debug)]
pub struct CanonicalPricingReport {
    /// Strict canonical-block [`HistoricalPricingTable`] populated strictly at each queried block.
    pub table: HistoricalPricingTable,
    /// Number of distinct checkpoint blocks queried against the onchain oracle.
    pub blocks_queried: usize,
    /// Number of distinct checkpoint blocks where at least one onchain oracle price resolved.
    pub blocks_priced: usize,
    /// Total `(block, token)` quotes resolved onchain across all queried blocks.
    pub total_quotes_resolved: usize,
}

/// Returns canonical onchain ERC-20 `(address, decimals)` pairs supported by the verified
/// `AaveV3Oracle` on `chain` (100% general chain-level asset list — zero wallet addresses).
#[must_use]
pub fn canonical_oracle_token_specs(chain: Chain) -> Vec<(Address, u8)> {
    match chain {
        Chain::EthereumMainnet => vec![
            (MAINNET_WETH, 18),
            (MAINNET_USDC, 6),
            (MAINNET_USDT, 6),
            (address!("0x6B175474E89094C44Da98b954EedeAC495271d0F"), 18), // DAI
            (address!("0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0"), 18), // wstETH
            (address!("0xae78736Cd615f374D3085123A210448E74Fc6393"), 18), // rETH
            (address!("0xBe9895146f7AF43049ca1c1AE358B0541Ea49704"), 18), // cbETH
            (address!("0xCd5fE23C85820F7B72D0926FC9b05b43E359b7ee"), 18), // weETH
            (address!("0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"), 8),  // WBTC
            (MAINNET_CBBTC, 8),
            (address!("0x4c9EDD5852cd905f086C759E8383e09bff1E68B3"), 18), // USDe
            (address!("0x9D39A5DE30e57443BfF2A8307A4256c8797A3497"), 18), // sUSDe
            (address!("0xdC035D45d973E3EC169d2276DDab16f1e407384F"), 18), // USDS
        ],
        Chain::Base => vec![
            (BASE_WETH, 18),
            (BASE_USDC, 6),
            (address!("0xc1CBa3fCea344f92D9239c08C0568f6F2F0ee452"), 18), // wstETH
            (address!("0x2Ae3F1Ec7F1F5012CFEab0185bfc7aa3cf0DEc22"), 18), // cbETH
            (address!("0x04C0599Ae5A44757c0af6F9eC3b93da8976c150A"), 18), // weETH
            (BASE_CBBTC, 8),
            (BASE_USDBC, 6),
            (address!("0x820C137fa70C8691f0e44Dc420a5e53c168921Dc"), 18), // USDS
        ],
        Chain::Optimism | Chain::ArbitrumOne => Vec::new(),
    }
}

/// Validates historical reconstruction time span, cadence, checkpoint count, and block search
/// bounds in **O(1) time and O(1) memory** BEFORE any schedule `Vec` allocation or RPC call!
///
/// Returns the exact upper-bound checkpoint count `<= MAX_ANALYZE_CHECKPOINTS`.
///
/// # Errors
///
/// Returns [`IndexerError::InvalidInput`] if any bound is inverted or exceeds the safety ceilings
/// (`MAX_ANALYZE_SPAN_SECS`, `MIN_CADENCE_SECS`, `MAX_ANALYZE_CHECKPOINTS`,
/// `MAX_ANALYZE_BLOCK_SPAN`).
pub fn validate_history_bounds(
    from_ts: u64,
    to_ts: u64,
    cadence: &CheckpointCadence,
    low_block: u64,
    high_block: u64,
) -> Result<usize, IndexerError> {
    if from_ts > to_ts {
        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
            "from_ts ({from_ts}) > to_ts ({to_ts})"
        ))));
    }
    let span_secs = to_ts.saturating_sub(from_ts);
    if span_secs > MAX_ANALYZE_SPAN_SECS {
        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
            "requested history window span ({span_secs}s) exceeds MAX_ANALYZE_SPAN_SECS ({MAX_ANALYZE_SPAN_SECS}s)"
        ))));
    }
    if low_block > high_block {
        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
            "search_low_block ({low_block}) > search_high_block ({high_block})"
        ))));
    }
    let block_span = high_block.saturating_sub(low_block);
    if block_span > MAX_ANALYZE_BLOCK_SPAN {
        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
            "requested block search span ({block_span}) exceeds MAX_ANALYZE_BLOCK_SPAN ({MAX_ANALYZE_BLOCK_SPAN})"
        ))));
    }
    validate_cadence_and_count(from_ts, to_ts, cadence)
}

fn validate_cadence_and_count(
    from_ts: u64,
    to_ts: u64,
    cadence: &CheckpointCadence,
) -> Result<usize, IndexerError> {
    if from_ts > to_ts {
        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
            "from_ts ({from_ts}) > to_ts ({to_ts})"
        ))));
    }
    let span_secs = to_ts.saturating_sub(from_ts);
    if span_secs > MAX_ANALYZE_SPAN_SECS {
        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
            "requested history window span ({span_secs}s) exceeds MAX_ANALYZE_SPAN_SECS ({MAX_ANALYZE_SPAN_SECS}s)"
        ))));
    }

    match cadence {
        CheckpointCadence::ExplicitTimestamps(ts_list) => {
            if ts_list.len() > MAX_ANALYZE_CHECKPOINTS {
                return Err(IndexerError::InvalidInput(Cow::Owned(format!(
                    "explicit checkpoint count ({}) exceeds MAX_ANALYZE_CHECKPOINTS ({MAX_ANALYZE_CHECKPOINTS})",
                    ts_list.len()
                ))));
            }
            Ok(ts_list.len())
        }
        CheckpointCadence::Hourly
        | CheckpointCadence::Daily
        | CheckpointCadence::Weekly
        | CheckpointCadence::CustomIntervalSecs(_) => {
            let step = match cadence {
                CheckpointCadence::Hourly => 3_600u64,
                CheckpointCadence::Daily => 86_400u64,
                CheckpointCadence::Weekly => 604_800u64,
                CheckpointCadence::CustomIntervalSecs(s) => {
                    if *s < MIN_CADENCE_SECS {
                        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
                            "CustomIntervalSecs ({s}) must be >= MIN_CADENCE_SECS ({MIN_CADENCE_SECS})"
                        ))));
                    }
                    *s
                }
                CheckpointCadence::ExplicitTimestamps(_) => MIN_CADENCE_SECS,
            };
            let steps = span_secs / step;
            let has_tail = u64::from(!span_secs.is_multiple_of(step));
            let total_u64 = steps.saturating_add(1).saturating_add(has_tail);
            let max_u64 = u64::try_from(MAX_ANALYZE_CHECKPOINTS).unwrap_or(512);
            if total_u64 > max_u64 {
                return Err(IndexerError::InvalidInput(Cow::Owned(format!(
                    "requested checkpoint count ({total_u64}) exceeds MAX_ANALYZE_CHECKPOINTS ({MAX_ANALYZE_CHECKPOINTS}); widen interval or shorten [from_ts, to_ts]"
                ))));
            }
            Ok(usize::try_from(total_u64).unwrap_or(MAX_ANALYZE_CHECKPOINTS))
        }
    }
}

/// Computes a tight monotonic archive `[low_block, head.block_number]` search bracket.
///
/// Finds `low_block` with `header(low_block).timestamp <= target_from_ts` using minimal bounded
/// RPC calls (never silently clamping future timestamps or arbitrary `1..=1001` ranges).
///
/// # Errors
///
/// Returns [`IndexerError::InvalidInput`] if `target_from_ts > target_to_ts`, if `target_from_ts`
/// or `target_to_ts` exceeds `head.timestamp`, or if the requested span exceeds
/// [`MAX_ANALYZE_SPAN_SECS`] / [`MAX_ANALYZE_BLOCK_SPAN`]; returns [`IndexerError::Rpc`] if
/// archive headers cannot be fetched or if even block `1` is newer than `target_from_ts`.
pub async fn bracket_archive_block_range(
    client: &ErpcClient,
    chain: Chain,
    head: &SnapshotHeader,
    target_from_ts: u64,
    target_to_ts: u64,
) -> Result<(u64, u64), IndexerError> {
    if target_from_ts > target_to_ts {
        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
            "from_ts ({target_from_ts}) > to_ts ({target_to_ts})"
        ))));
    }
    let span_secs = target_to_ts.saturating_sub(target_from_ts);
    if span_secs > MAX_ANALYZE_SPAN_SECS {
        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
            "requested history window span ({span_secs}s) exceeds MAX_ANALYZE_SPAN_SECS ({MAX_ANALYZE_SPAN_SECS}s)"
        ))));
    }
    if target_from_ts > head.timestamp {
        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
            "requested from_ts ({target_from_ts}) is ahead of canonical chain head timestamp ({})",
            head.timestamp
        ))));
    }
    if target_to_ts > head.timestamp {
        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
            "requested end timestamp ({target_to_ts}) exceeds chain head block timestamp ({})",
            head.timestamp
        ))));
    }
    if head.block_number <= 1 {
        return Ok((head.block_number, head.block_number));
    }

    let secs_per_block: u64 = match chain {
        Chain::EthereumMainnet => 12,
        Chain::Base | Chain::Optimism => 2,
        Chain::ArbitrumOne => 1,
    };
    let delta_secs = head.timestamp.saturating_sub(target_from_ts);
    let mut step_blocks = delta_secs
        .checked_div(secs_per_block)
        .unwrap_or(0)
        .saturating_mul(2)
        .max(256);

    for _ in 0u8..32u8 {
        let candidate = head.block_number.saturating_sub(step_blocks).max(1);
        let hdr = client
            .fetch_snapshot_header(chain, BlockNumberOrTag::Number(candidate))
            .await?;
        if hdr.timestamp <= target_from_ts {
            let block_span = head.block_number.saturating_sub(candidate);
            if block_span > MAX_ANALYZE_BLOCK_SPAN {
                return Err(IndexerError::InvalidInput(Cow::Owned(format!(
                    "derived archive block search span ({block_span}) exceeds MAX_ANALYZE_BLOCK_SPAN ({MAX_ANALYZE_BLOCK_SPAN})"
                ))));
            }
            return Ok((candidate, head.block_number));
        }
        if candidate <= 1 {
            return Err(IndexerError::Rpc(RpcError::BlockNotFound {
                chain,
                selector: format!(
                    "earliest canonical block (1, timestamp {}) is newer than requested from_ts ({target_from_ts})",
                    hdr.timestamp
                ),
            }));
        }
        let next_step = step_blocks.saturating_mul(2);
        if next_step == step_blocks {
            break;
        }
        step_blocks = next_step;
    }

    Err(IndexerError::Rpc(RpcError::BlockNotFound {
        chain,
        selector: format!(
            "failed bracketing archive block for from_ts ({target_from_ts}) below head block {}",
            head.block_number
        ),
    }))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OracleReorgPolicy {
    Ignore,
    Propagate,
}

/// Queries the manifest-verified onchain `AaveV3Oracle` at EACH checkpoint's exact canonical
/// EIP-1898 [`SnapshotHeader`] (100% RPC-only, zero third-party price APIs, zero head-price
/// backfill!).
///
/// Missing, reverted, or zero oracle responses at block `B` are strictly omitted so
/// [`HistoricalPricingTable::price_at`] returns [`Known::Unknown`]
/// ([`UnknownReason::MissingOraclePrice`]) honestly.
pub async fn fetch_canonical_block_pricing(
    client: &ErpcClient,
    registry: &ContractRegistry,
    headers: &[SnapshotHeader],
    base_currency: AssetId,
    base_decimals: u8,
) -> CanonicalPricingReport {
    match fetch_canonical_block_pricing_inner(
        client,
        registry,
        headers,
        base_currency,
        base_decimals,
        OracleReorgPolicy::Ignore,
    )
    .await
    {
        Ok((report, _)) => report,
        Err(_) => CanonicalPricingReport {
            table: HistoricalPricingTable::strict_canonical_aave_oracle(
                base_currency,
                base_decimals,
            ),
            blocks_queried: 0,
            blocks_priced: 0,
            total_quotes_resolved: 0,
        },
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "batches canonical EIP-1898 pinned Multicall3 AaveV3Oracle queries per checkpoint block with checked 512-bit base-currency and USD-e8 conversion"
)]
async fn fetch_canonical_block_pricing_inner(
    client: &ErpcClient,
    registry: &ContractRegistry,
    headers: &[SnapshotHeader],
    base_currency: AssetId,
    base_decimals: u8,
    reorg_policy: OracleReorgPolicy,
) -> Result<(CanonicalPricingReport, BTreeMap<u64, AssetBasePrice>), IndexerError> {
    let mut table =
        HistoricalPricingTable::strict_canonical_aave_oracle(base_currency, base_decimals);
    let mut usd_e8_by_block: BTreeMap<u64, AssetBasePrice> = BTreeMap::new();
    let mut blocks_queried: usize = 0;
    let mut blocks_priced: usize = 0;
    let mut total_quotes_resolved: usize = 0;

    let Some(first_hdr) = headers.first() else {
        return Ok((
            CanonicalPricingReport {
                table,
                blocks_queried,
                blocks_priced,
                total_quotes_resolved,
            },
            usd_e8_by_block,
        ));
    };
    let chain = first_hdr.chain;

    let oracle_id_str = match chain {
        Chain::EthereumMainnet => "aave_v3_oracle_eth",
        Chain::Base => "aave_v3_oracle_base",
        Chain::Optimism | Chain::ArbitrumOne => {
            return Ok((
                CanonicalPricingReport {
                    table,
                    blocks_queried,
                    blocks_priced,
                    total_quotes_resolved,
                },
                usd_e8_by_block,
            ));
        }
    };
    let Ok(oracle_cid) = ContractId::new(oracle_id_str) else {
        return Ok((
            CanonicalPricingReport {
                table,
                blocks_queried,
                blocks_priced,
                total_quotes_resolved,
            },
            usd_e8_by_block,
        ));
    };
    let Some(oracle_entry) = registry.get_by_id(&oracle_cid) else {
        return Ok((
            CanonicalPricingReport {
                table,
                blocks_queried,
                blocks_priced,
                total_quotes_resolved,
            },
            usd_e8_by_block,
        ));
    };

    let token_specs = canonical_oracle_token_specs(chain);
    if token_specs.is_empty() {
        return Ok((
            CanonicalPricingReport {
                table,
                blocks_queried,
                blocks_priced,
                total_quotes_resolved,
            },
            usd_e8_by_block,
        ));
    }

    let mut calls = Vec::with_capacity(token_specs.len());
    for &(token_addr, _decimals) in &token_specs {
        let mut calldata = Vec::with_capacity(36);
        calldata.extend_from_slice(&AAVE_ORACLE_GET_ASSET_PRICE_SELECTOR);
        calldata.extend_from_slice(&[0u8; 12]);
        calldata.extend_from_slice(token_addr.as_slice());
        calls.push(MulticallRequest {
            target: oracle_entry.address,
            call_data: Bytes::from(calldata),
            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
        });
    }

    let weth_addr = match chain {
        Chain::Base | Chain::Optimism => BASE_WETH,
        Chain::EthereumMainnet | Chain::ArbitrumOne => MAINNET_WETH,
    };
    let wad = U256::from(1_000_000_000_000_000_000u128);
    let base_unit = pow10_u256(base_decimals);
    let Some(base_unit_wad) = base_unit.checked_mul(wad) else {
        return Ok((
            CanonicalPricingReport {
                table,
                blocks_queried,
                blocks_priced,
                total_quotes_resolved,
            },
            usd_e8_by_block,
        ));
    };

    let mut seen_blocks: BTreeSet<u64> = BTreeSet::new();
    let mut unique_headers: Vec<SnapshotHeader> = Vec::with_capacity(headers.len());
    for &hdr in headers {
        if hdr.chain != chain || !seen_blocks.insert(hdr.block_number) {
            continue;
        }
        unique_headers.push(hdr);
    }
    blocks_queried = unique_headers.len();

    let calls_ref = &calls;
    let per_block_results = run_bounded_indexed(
        HISTORY_RPC_CONCURRENCY,
        unique_headers.iter().copied().map(|hdr| async move {
            match client.multicall3_pinned(&hdr, calls_ref).await {
                Ok(res) => Ok(Some(res)),
                Err(err @ RpcError::ReorgDetected { .. })
                    if reorg_policy == OracleReorgPolicy::Propagate =>
                {
                    Err(IndexerError::Rpc(err))
                }
                Err(_) => {
                    // Archive state unavailable or oracle call failed at this canonical block: omit
                    // quotes cleanly so historical checkpoint reports honest Unknown(MissingOraclePrice).
                    Ok(None)
                }
            }
        }),
    )
    .await?;

    for (hdr, maybe_results) in unique_headers.into_iter().zip(per_block_results) {
        let Some(results) = maybe_results else {
            continue;
        };

        let mut usd_e8_by_token: BTreeMap<Address, (u8, U256)> = BTreeMap::new();
        for (&(token_addr, decimals), res) in token_specs.iter().zip(results.iter()) {
            if res.succeeded
                && let Some(word) = res.return_data.get(0..32)
            {
                let usd_e8 = U256::from_be_slice(word);
                if !usd_e8.is_zero() {
                    let _ = usd_e8_by_token.insert(token_addr, (decimals, usd_e8));
                }
            }
        }
        if usd_e8_by_token.is_empty() {
            continue;
        }

        let quotes_at_block = insert_canonical_block_oracle_quotes(
            &mut table,
            hdr.block_number,
            base_currency,
            weth_addr,
            base_unit_wad,
            &usd_e8_by_token,
        );

        let base_usd_e8 = match base_currency.kind {
            AssetKind::Native => usd_e8_by_token.get(&weth_addr).map(|&(_, p)| p),
            AssetKind::Erc20(base_addr) => usd_e8_by_token.get(&base_addr).map(|&(_, p)| p),
        };
        if let Some(denom_usd_e8) = base_usd_e8.filter(|p| !p.is_zero())
            && let Ok(usd_price_base_e18) = checked_mul_div_u256_val(
                U256::from(100_000_000u64),
                base_unit_wad,
                denom_usd_e8,
                Rounding::Down,
            )
        {
            let _ = usd_e8_by_block.insert(
                hdr.block_number,
                AssetBasePrice {
                    decimals: 8,
                    price_base_e18: usd_price_base_e18,
                },
            );
        }

        if quotes_at_block > 0 {
            blocks_priced = blocks_priced.saturating_add(1);
            total_quotes_resolved = total_quotes_resolved.saturating_add(quotes_at_block);
        }
    }

    Ok((
        CanonicalPricingReport {
            table,
            blocks_queried,
            blocks_priced,
            total_quotes_resolved,
        },
        usd_e8_by_block,
    ))
}

/// Inserts canonical-block `AaveV3Oracle` quotes into `table` strictly when the denominator asset
/// has an observed non-zero onchain oracle quote at `block_number` (`B3`).
///
/// NEVER synthesizes a nominal `$1.00` USD fallback for missing stablecoin denominator quotes: if
/// the denominator quote is absent at `block_number`, zero dependent quotes are inserted so
/// [`HistoricalPricingTable::price_at`] reports [`Known::Unknown`]
/// ([`UnknownReason::MissingOraclePrice`]).
fn insert_canonical_block_oracle_quotes(
    table: &mut HistoricalPricingTable,
    block_number: u64,
    base_currency: AssetId,
    weth_addr: Address,
    base_unit_wad: U256,
    usd_e8_by_token: &BTreeMap<Address, (u8, U256)>,
) -> usize {
    let base_usd_e8 = match base_currency.kind {
        AssetKind::Native => usd_e8_by_token.get(&weth_addr).map(|&(_, p)| p),
        AssetKind::Erc20(base_addr) => usd_e8_by_token.get(&base_addr).map(|&(_, p)| p),
    };
    let Some(denom_usd_e8) = base_usd_e8.filter(|p| !p.is_zero()) else {
        return 0;
    };

    let mut quotes_at_block: usize = 0;
    for (&addr, &(decimals, token_usd_e8)) in usd_e8_by_token {
        // Exact checked 512-bit valuation: floor(token_usd_e8 * (10^base_decimals * 1e18) / base_usd_e8)
        if let Ok(price_base_e18) =
            checked_mul_div_u256_val(token_usd_e8, base_unit_wad, denom_usd_e8, Rounding::Down)
        {
            let quote = AssetBasePrice {
                decimals,
                price_base_e18,
            };
            let _ = table
                .by_block_and_token
                .insert((block_number, addr), Known::Known(quote));
            quotes_at_block = quotes_at_block.saturating_add(1);
            if addr == weth_addr {
                let _ = table
                    .native_by_block
                    .insert(block_number, Known::Known(quote));
            }
        }
    }
    quotes_at_block
}

/// External capital cashflow direction relative to the wallet's `DeFi` portfolio.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary external cashflow direction"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CashflowDirection {
    /// External inflow / deposit into the wallet or protocol position (`+`).
    Inflow,
    /// External outflow / withdrawal from the wallet or protocol position (`-`).
    Outflow,
}

/// Deterministic external cashflow record extracted from onchain event logs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalCashflowRecord {
    /// Block number of the cashflow event.
    pub block_number: u64,
    /// Block Unix timestamp in seconds.
    pub timestamp: u64,
    /// Transaction hash.
    pub tx_hash: B256,
    /// Canonical log index inside the block.
    pub log_index: u64,
    /// Protocol family associated with this event.
    pub protocol: ProtocolId,
    /// Asset contract address.
    pub asset: Address,
    /// Cashflow direction (`Inflow` or `Outflow`).
    pub direction: CashflowDirection,
    /// Raw token units transferred/deposited/withdrawn.
    pub amount_raw: U256,
    /// Base-currency valuation of this cashflow (honest [`Known`] — never silent `"0"`!).
    pub amount_base: Known<U256>,
}

/// Single token, receipt, vault, gauge, or lending balance observed at a historical checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalBalanceEntry {
    /// Contract address.
    pub contract: Address,
    /// Owning protocol family.
    pub protocol: ProtocolId,
    /// Position archetype.
    pub kind: DiscoveredPositionKind,
    /// Attribution bucket.
    pub yield_tag: YieldComponentKind,
    /// Activity status at this checkpoint.
    pub status: PositionActivityStatus,
    /// Raw observed balance/shares/collateral (`Known::Unavailable` if archive/probe failed!).
    pub quantity: Known<U256>,
    /// Optional observed debt balance.
    pub debt: Option<Known<U256>>,
    /// Optional accrued/claimable incentive rewards.
    pub rewards: Option<Known<U256>>,
    /// Optional share-to-underlying exchange rate (`1e18`).
    pub exchange_rate_e18: Option<Known<U256>>,
    /// Valuation in `base_currency` smallest units (`Known::Stale` preserved monotonically;
    /// `Known::Unknown` / `Known::Unavailable` when price or archive state is absent).
    pub value_base: Known<U256>,
}

/// Single timestamp-ordered historical wallet checkpoint (`SPEC-08 §4.3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletHistoryCheckpoint {
    /// Pinned EVM block reference.
    pub block_ref: BlockRef,
    /// Native gas-token balance at this block (honest [`Known`]).
    pub native_balance: Known<U256>,
    /// Native balance valued in `base_currency` (honest [`Known`]).
    pub native_value_base: Known<U256>,
    /// All token, vault, receipt, gauge, lending, and CLMM positions observed at this block.
    pub balances: Vec<HistoricalBalanceEntry>,
    /// External cashflows occurring in `(prev_checkpoint_block, this_checkpoint_block]`.
    pub external_cashflows: Vec<ExternalCashflowRecord>,
    /// Aggregate portfolio mark value in `base_currency` (honest [`Known`] — NEVER fabricates
    /// `"0"` when archive state or pricing is missing!).
    pub total_mark_base: Known<U256>,
    /// Completeness status (`Complete`, `Partial`, or `Unavailable`).
    pub completeness: ValuationCompleteness,
    /// Whether served from persistent `redb` checkpoint cache or live archive eRPC.
    pub origin: CacheOrigin,
}

/// Input parameters for generalized arbitrary-wallet historical reconstruction (`SPEC-08 §4`).
#[derive(Clone, Debug)]
pub struct WalletHistoryRequest {
    /// Target EVM chain.
    pub chain: Chain,
    /// Arbitrary queried wallet address (must be non-zero; ZERO hardcoded benchmark logic!).
    pub owner: Address,
    /// Inclusive starting Unix timestamp in seconds.
    pub from_ts: u64,
    /// Inclusive ending Unix timestamp in seconds.
    pub to_ts: u64,
    /// Checkpoint sampling cadence.
    pub cadence: CheckpointCadence,
    /// Lower block bound for monotonic timestamp binary search.
    pub search_low_block: u64,
    /// Upper block bound for monotonic timestamp binary search.
    pub search_high_block: u64,
    /// Denominator currency asset identifier.
    pub base_currency: AssetId,
    /// Optional protocol filter (empty = all manifest protocols on `chain`).
    pub protocols: Vec<ProtocolId>,
    /// Initial `eth_getLogs` chunk size in blocks.
    pub initial_log_chunk_size: u64,
    /// Optional extra token/vault addresses to probe at every checkpoint.
    pub extra_tokens: Vec<Address>,
    /// Deterministic RPC/pool-derived pricing table (empty -> honest `Known::Unknown` pricing).
    pub pricing: HistoricalPricingTable,
    /// Whether to consult & populate `redb` historical checkpoint cache.
    pub cache_mode: CheckpointCacheMode,
}

impl WalletHistoryRequest {
    /// Builds a generalized historical reconstruction request covering `[from_ts, to_ts]`
    /// within inclusive block search bounds `search_blocks`.
    #[must_use]
    pub fn new(
        chain: Chain,
        owner: Address,
        from_ts: u64,
        to_ts: u64,
        cadence: CheckpointCadence,
        search_blocks: core::ops::RangeInclusive<u64>,
        base_currency: AssetId,
    ) -> Self {
        Self {
            chain,
            owner,
            from_ts,
            to_ts,
            cadence,
            search_low_block: *search_blocks.start(),
            search_high_block: *search_blocks.end(),
            base_currency,
            protocols: Vec::new(),
            initial_log_chunk_size: DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS,
            extra_tokens: Vec::new(),
            pricing: HistoricalPricingTable::default(),
            cache_mode: CheckpointCacheMode::UseAndPopulateCache,
        }
    }
}

/// Complete deterministic historical reconstruction output cleanly consumable by `hpm-accounting`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletHistoryReport {
    /// Target EVM chain.
    pub chain: Chain,
    /// Queried wallet address.
    pub owner: Address,
    /// Valuation denominator asset ID.
    pub base_currency: AssetId,
    /// Requested window start (Unix seconds).
    pub from_ts: u64,
    /// Requested window end (Unix seconds).
    pub to_ts: u64,
    /// Strictly ascending timestamp-ordered checkpoints.
    pub checkpoints: Vec<WalletHistoryCheckpoint>,
    /// Strictly ascending chronological external cashflows across the entire window.
    pub all_cashflows: Vec<ExternalCashflowRecord>,
    /// Count of timestamp resolutions performed via archive RPC binary search.
    pub rpc_timestamp_resolutions: usize,
    /// Count of timestamp resolutions satisfied directly from `redb` (`0` RPCs).
    pub cached_timestamp_resolutions: usize,
}

impl WalletHistoryReport {
    /// Converts this reconstructed historical series directly into [`HistoricalCheckpointInput`]
    /// rows consumable by [`hpm_accounting::build_historical_analytics_export`] (`SPEC-04 §4.3`).
    ///
    /// Strictly honors [`Known`] availability:
    /// - `onchain_mark_base` is `Some(v)` ONLY when `total_mark_base.accept_stale(max_stale_blocks)`
    ///   succeeds AND `completeness != ValuationCompleteness::Unavailable`.
    /// - Missing archive state or unpriced assets yield `None` (NEVER fabricating `0`!).
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "maps all checkpoints, cashflows, completeness states, and unique per-NFT position layers"
    )]
    pub fn to_accounting_checkpoints(
        &self,
        max_stale_blocks: u64,
    ) -> Vec<HistoricalCheckpointInput> {
        let mut out = Vec::with_capacity(self.checkpoints.len());
        let mut cumulative_principal = SignedU256::ZERO;

        for cp in &self.checkpoints {
            let mut interval_cf = SignedU256::ZERO;
            let mut any_cf_unpriced = false;

            for cf in &cp.external_cashflows {
                match cf.amount_base.clone().accept_stale(max_stale_blocks) {
                    Ok(val) => {
                        let signed = match cf.direction {
                            CashflowDirection::Inflow => SignedU256::positive(val),
                            CashflowDirection::Outflow => SignedU256::negative(val),
                        };
                        if let Ok(sum) = interval_cf.checked_add(signed) {
                            interval_cf = sum;
                        }
                    }
                    Err(_) => {
                        any_cf_unpriced = true;
                    }
                }
            }

            if let Ok(next_principal) = cumulative_principal.checked_add(interval_cf) {
                cumulative_principal = next_principal;
            }

            let onchain_mark_base = if cp.completeness == ValuationCompleteness::Unavailable {
                None
            } else {
                cp.total_mark_base
                    .clone()
                    .accept_stale(max_stale_blocks)
                    .ok()
            };

            let effective_completeness = if onchain_mark_base.is_none() {
                if cp.completeness == ValuationCompleteness::Complete {
                    ValuationCompleteness::Unavailable
                } else {
                    cp.completeness
                }
            } else if any_cf_unpriced && cp.completeness == ValuationCompleteness::Complete {
                ValuationCompleteness::Partial
            } else {
                cp.completeness
            };

            let mut position_layers = Vec::with_capacity(cp.balances.len());
            let mut pos_id_counts: BTreeMap<(ProtocolId, Address), usize> = BTreeMap::new();
            for bal in &cp.balances {
                let occ = pos_id_counts
                    .entry((bal.protocol, bal.contract))
                    .and_modify(|c| *c = c.saturating_add(1))
                    .or_insert(0);
                let raw_id = if *occ == 0 {
                    format!("{:?}_{:x}", bal.protocol, bal.contract)
                } else {
                    format!("{:?}_{:x}_{}", bal.protocol, bal.contract, *occ)
                };
                let Ok(pos_id) = PositionId::new(raw_id) else {
                    continue;
                };
                let layer_mark = bal.value_base.clone().accept_stale(max_stale_blocks).ok();
                let layer_comp = match (&bal.quantity, &bal.value_base) {
                    (Known::Unavailable(_) | Known::Unknown(_) | Known::Unsupported(_), _)
                    | (_, Known::Unavailable(_)) => ValuationCompleteness::Unavailable,
                    (_, Known::Unknown(_) | Known::Unsupported(_)) => {
                        ValuationCompleteness::Partial
                    }
                    (_, Known::Known(_) | Known::Stale { .. }) => {
                        if layer_mark.is_some() {
                            ValuationCompleteness::Complete
                        } else {
                            ValuationCompleteness::Partial
                        }
                    }
                };
                position_layers.push(HistoricalPositionCheckpoint {
                    position_id: pos_id,
                    protocol: format!("{:?}", bal.protocol),
                    layer_depth: 0,
                    onchain_mark_base: layer_mark,
                    swap_realizable_base: None,
                    external_cashflow_base: SignedU256::ZERO,
                    principal_base: SignedU256::ZERO,
                    native_yield_base: SignedU256::ZERO,
                    swap_fees_base: SignedU256::ZERO,
                    incentives_base: SignedU256::ZERO,
                    protocol_fees_base: SignedU256::ZERO,
                    gas_fees_base: SignedU256::ZERO,
                    realized_pnl_base: SignedU256::ZERO,
                    unrealized_pnl_base: SignedU256::ZERO,
                    completeness: layer_comp,
                });
            }

            out.push(HistoricalCheckpointInput {
                block_ref: cp.block_ref,
                onchain_mark_base,
                swap_realizable_base: None,
                external_cashflow_base: interval_cf,
                principal_base: cumulative_principal,
                native_yield_base: SignedU256::ZERO,
                swap_fees_base: SignedU256::ZERO,
                incentives_base: SignedU256::ZERO,
                protocol_fees_base: SignedU256::ZERO,
                gas_fees_base: SignedU256::ZERO,
                realized_pnl_base: SignedU256::ZERO,
                unrealized_pnl_base: SignedU256::ZERO,
                completeness: effective_completeness,
                position_layers,
            });
        }
        out
    }
}

/// Pure integer (`u128`) secant interpolation probe clamped strictly inside `(lo_blk, hi_blk)`,
/// falling back cleanly to midpoint bisection whenever `hi_ts <= lo_ts`.
fn secant_probe_block(lo_blk: u64, lo_ts: u64, hi_blk: u64, hi_ts: u64, target_ts: u64) -> u64 {
    let min_probe = lo_blk.saturating_add(1);
    let max_probe = hi_blk.saturating_sub(1);
    if min_probe >= max_probe {
        return min_probe;
    }
    let span_ts = hi_ts.saturating_sub(lo_ts);
    let span_blk = hi_blk.saturating_sub(lo_blk);
    if span_ts == 0 {
        return lo_blk.saturating_add(span_blk / 2);
    }
    let dt = target_ts.saturating_sub(lo_ts);
    let offset_u128 = u128::from(dt).saturating_mul(u128::from(span_blk)) / u128::from(span_ts);
    let offset = u64::try_from(offset_u128).unwrap_or(span_blk);
    lo_blk.saturating_add(offset).clamp(min_probe, max_probe)
}

/// Resolves `target_unix_secs` to the latest block in `[low_block, high_block]` with
/// `block.timestamp <= target_unix_secs` (`SPEC-08 §4.1`).
///
/// Uses monotonic hybrid secant interpolation + bisection fallback over archive headers backed by
/// `redb` (`ts_to_block` + block-header cache) so repeated range queries incur **ZERO redundant
/// RPC calls**.
///
/// # Errors
///
/// Returns [`IndexerError::InvalidInput`] if `low_block > high_block`, or [`IndexerError::Rpc`]
/// (`RpcError::BlockNotFound`) if even `low_block` has `timestamp > target_unix_secs`.
pub async fn resolve_block_by_timestamp_cached(
    client: &ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    target_unix_secs: u64,
    low_block: u64,
    high_block: u64,
) -> Result<TimestampBlockResolution, IndexerError> {
    let run_cache = RunHeaderCache::default();
    let res = resolve_block_by_timestamp_with_cache(
        client,
        store,
        chain,
        target_unix_secs,
        low_block,
        high_block,
        run_cache.share(),
    )
    .await?;
    let empty_cp: &[(u64, &[u8])] = &[];
    run_cache.flush(store, chain, Address::ZERO, empty_cp)?;
    Ok(res)
}

#[expect(
    clippy::too_many_lines,
    reason = "checks O(1) ts_to_block cache, tightens verified redb/in-memory bracket, and executes hybrid secant+bisection upper-bound search"
)]
async fn resolve_block_by_timestamp_with_cache(
    client: &ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    target_unix_secs: u64,
    low_block: u64,
    high_block: u64,
    run_cache: RunHeaderCache,
) -> Result<TimestampBlockResolution, IndexerError> {
    if low_block > high_block {
        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
            "low_block ({low_block}) > high_block ({high_block})"
        ))));
    }

    let mut rpc_calls_used: usize = 0;

    // 1. Direct O(1) hit in `ts_to_block` redb table — verified canonical against eRPC (`M12`),
    //    checking `(cached, next_hdr)` concurrently and deduplicating via `run_cache`.
    if let Some(cached) = store.get_cached_ts_resolution(chain, target_unix_secs)?
        && cached.block_number >= low_block
        && cached.block_number <= high_block
        && cached.timestamp <= target_unix_secs
    {
        if let Some(next_blk) = cached.block_number.checked_add(1)
            && next_blk <= high_block
        {
            // Require a verified canonical `next_blk` header with `timestamp > target_unix_secs`
            // whenever `next_blk <= high_block`! If `next_blk` is absent from cache (e.g. purged
            // on reorg or `high_block` widened), fall through to verified search rather than
            // serving a potentially stale `ts_to_block` hit!
            if let Some(next_hdr) = run_cache.get(next_blk).map_or_else(
                || store.get_cached_block_header(chain, next_blk),
                |h| Ok(Some(h)),
            )? && next_hdr.timestamp > target_unix_secs
            {
                let ((ok_c, rpcs_c), (ok_n, rpcs_n)) = try_join2(
                    verify_cached_header_with_cache(
                        client,
                        store,
                        chain,
                        cached,
                        run_cache.share(),
                    ),
                    verify_cached_header_with_cache(
                        client,
                        store,
                        chain,
                        next_hdr,
                        run_cache.share(),
                    ),
                )
                .await?;
                rpc_calls_used = rpc_calls_used.saturating_add(rpcs_c).saturating_add(rpcs_n);
                if ok_c && ok_n {
                    return Ok(TimestampBlockResolution {
                        target_unix_secs,
                        header: cached,
                        origin: CacheOrigin::RedbCache,
                        rpc_calls_used,
                    });
                }
            }
        } else {
            let (ok_c, rpcs_c) =
                verify_cached_header_with_cache(client, store, chain, cached, run_cache.share())
                    .await?;
            rpc_calls_used = rpc_calls_used.saturating_add(rpcs_c);
            if ok_c {
                return Ok(TimestampBlockResolution {
                    target_unix_secs,
                    header: cached,
                    origin: CacheOrigin::RedbCache,
                    rpc_calls_used,
                });
            }
        }
    }

    // 2. Bracket narrowing from both per-run verified cache and `redb` headers (`M12`).
    let (mut lower_entry, mut upper_entry) =
        run_cache.tightest_bracket(target_unix_secs, low_block, high_block);
    let already_adjacent = lower_entry.zip(upper_entry).is_some_and(|(lo, hi)| {
        lo.header.block_number.checked_add(1) == Some(hi.header.block_number)
    });

    if !already_adjacent {
        let mut bracket =
            store.cached_timestamp_bracket(chain, target_unix_secs, low_block, high_block)?;
        let need_lo = bracket
            .lower
            .filter(|lo| lower_entry.is_none_or(|cur| lo.block_number > cur.header.block_number));
        let need_hi = bracket
            .upper
            .filter(|hi| upper_entry.is_none_or(|cur| hi.block_number < cur.header.block_number));
        let (lo_res, hi_res) = try_join2(
            verify_optional_cached_header(client, store, chain, need_lo, run_cache.share()),
            verify_optional_cached_header(client, store, chain, need_hi, run_cache.share()),
        )
        .await?;
        rpc_calls_used = rpc_calls_used
            .saturating_add(lo_res.1)
            .saturating_add(hi_res.1);
        if need_lo.is_some() && lo_res.0.is_none() {
            bracket.lower = None;
            bracket.upper = None;
        } else {
            if let Some(lo) = lo_res.0 {
                lower_entry = Some(VerifiedHeaderEntry {
                    header: lo,
                    origin: CacheOrigin::RedbCache,
                });
            }
            if let Some(hi) = hi_res.0 {
                upper_entry = Some(VerifiedHeaderEntry {
                    header: hi,
                    origin: CacheOrigin::RedbCache,
                });
            }
        }
        let _ = bracket;
    }

    if let Some(lo_entry) = lower_entry {
        let lo = lo_entry.header;
        let proven_adjacent = upper_entry
            .is_some_and(|hi| lo.block_number.checked_add(1) == Some(hi.header.block_number));
        if proven_adjacent {
            run_cache.record_pending_ts_resolution(target_unix_secs, lo);
            let origin = if lo_entry.origin == CacheOrigin::RedbCache
                && upper_entry.is_some_and(|hi| hi.origin == CacheOrigin::RedbCache)
            {
                CacheOrigin::RedbCache
            } else {
                CacheOrigin::RpcArchive
            };
            return Ok(TimestampBlockResolution {
                target_unix_secs,
                header: lo,
                origin,
                rpc_calls_used,
            });
        }
        if lo.block_number == high_block {
            if lo.timestamp < target_unix_secs {
                return Err(IndexerError::InvalidInput(Cow::Owned(format!(
                    "requested end timestamp ({target_unix_secs}) exceeds upper bound block {high_block} timestamp ({})",
                    lo.timestamp
                ))));
            }
            // Exact timestamp match at the caller's upper bound without proving
            // `high_block + 1 > target`: serve without writing an unproven entry into `ts_to_block`.
            return Ok(TimestampBlockResolution {
                target_unix_secs,
                header: lo,
                origin: lo_entry.origin,
                rpc_calls_used,
            });
        }
    }

    let lower_hdr = lower_entry.map(|e| e.header);
    let upper_hdr = upper_entry.map(|e| e.header);

    // 3. Ensure both verified endpoints (`best.timestamp <= target < hi_bound.timestamp`).
    //    When both endpoints are missing and `low_block < high_block`, fetch them concurrently!
    let mut fetched_from_rpc = false;
    let (mut best, mut hi_bound) = match (lower_hdr, upper_hdr) {
        (Some(lo), Some(hi)) => (lo, hi),
        (None, None) if low_block < high_block => {
            let ((lo_hdr, rpcs_lo, miss_lo), (hi_hdr, rpcs_hi, miss_hi)) = try_join2(
                fetch_or_cached_header_with_cache(
                    client,
                    store,
                    chain,
                    low_block,
                    run_cache.share(),
                ),
                fetch_or_cached_header_with_cache(
                    client,
                    store,
                    chain,
                    high_block,
                    run_cache.share(),
                ),
            )
            .await?;
            rpc_calls_used = rpc_calls_used
                .saturating_add(rpcs_lo)
                .saturating_add(rpcs_hi);
            fetched_from_rpc |= miss_lo || miss_hi;
            if lo_hdr.timestamp > target_unix_secs {
                return Err(IndexerError::Rpc(RpcError::BlockNotFound {
                    chain,
                    selector: format!(
                        "no block in [{low_block}, {high_block}] has timestamp <= {target_unix_secs} (block {low_block} has timestamp {})",
                        lo_hdr.timestamp
                    ),
                }));
            }
            if hi_hdr.timestamp < target_unix_secs {
                return Err(IndexerError::InvalidInput(Cow::Owned(format!(
                    "requested end timestamp ({target_unix_secs}) exceeds upper bound block {high_block} timestamp ({})",
                    hi_hdr.timestamp
                ))));
            }
            if hi_hdr.timestamp == target_unix_secs {
                // Exact timestamp match at `high_block` without proving `high_block + 1 > target`:
                // never cache into `ts_to_block` so later wider queries cannot read an unproven clamp!
                return Ok(TimestampBlockResolution {
                    target_unix_secs,
                    header: hi_hdr,
                    origin: if !fetched_from_rpc && rpc_calls_used == 0 {
                        CacheOrigin::RedbCache
                    } else {
                        CacheOrigin::RpcArchive
                    },
                    rpc_calls_used,
                });
            }
            (lo_hdr, hi_hdr)
        }
        (lo_opt, hi_opt) => {
            let lo_hdr = if let Some(h) = lo_opt {
                h
            } else {
                let (h, rpcs, miss) = fetch_or_cached_header_with_cache(
                    client,
                    store,
                    chain,
                    low_block,
                    run_cache.share(),
                )
                .await?;
                rpc_calls_used = rpc_calls_used.saturating_add(rpcs);
                fetched_from_rpc |= miss;
                if h.timestamp > target_unix_secs {
                    return Err(IndexerError::Rpc(RpcError::BlockNotFound {
                        chain,
                        selector: format!(
                            "no block in [{low_block}, {high_block}] has timestamp <= {target_unix_secs} (block {low_block} has timestamp {})",
                            h.timestamp
                        ),
                    }));
                }
                if low_block == high_block {
                    if hi_opt.is_none() && h.timestamp < target_unix_secs {
                        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
                            "requested end timestamp ({target_unix_secs}) exceeds upper bound block {high_block} timestamp ({})",
                            h.timestamp
                        ))));
                    }
                    if hi_opt
                        .is_some_and(|ub| h.block_number.checked_add(1) == Some(ub.block_number))
                    {
                        run_cache.record_pending_ts_resolution(target_unix_secs, h);
                    }
                    return Ok(TimestampBlockResolution {
                        target_unix_secs,
                        header: h,
                        origin: if !fetched_from_rpc && rpc_calls_used == 0 {
                            CacheOrigin::RedbCache
                        } else {
                            CacheOrigin::RpcArchive
                        },
                        rpc_calls_used,
                    });
                }
                h
            };

            let hi_hdr = if let Some(h) = hi_opt {
                h
            } else {
                let (h, rpcs, miss) = fetch_or_cached_header_with_cache(
                    client,
                    store,
                    chain,
                    high_block,
                    run_cache.share(),
                )
                .await?;
                rpc_calls_used = rpc_calls_used.saturating_add(rpcs);
                fetched_from_rpc |= miss;
                if h.timestamp < target_unix_secs {
                    return Err(IndexerError::InvalidInput(Cow::Owned(format!(
                        "requested end timestamp ({target_unix_secs}) exceeds upper bound block {high_block} timestamp ({})",
                        h.timestamp
                    ))));
                }
                if h.timestamp == target_unix_secs {
                    return Ok(TimestampBlockResolution {
                        target_unix_secs,
                        header: h,
                        origin: if !fetched_from_rpc && rpc_calls_used == 0 {
                            CacheOrigin::RedbCache
                        } else {
                            CacheOrigin::RpcArchive
                        },
                        rpc_calls_used,
                    });
                }
                h
            };
            (lo_hdr, hi_hdr)
        }
    };

    // 4. Hybrid monotonic secant interpolation + bisection fallback loop (`best.ts <= target < hi_bound.ts`).
    //    NEVER breaks early on `hdr.timestamp == target_unix_secs` because L2 chains (e.g.
    //    Arbitrum One) can emit multiple consecutive blocks with identical timestamps; terminates
    //    strictly when `best.block_number + 1 == hi_bound.block_number` (proven upper bound!).
    let mut stall_count: u8 = 0;
    while best.block_number.saturating_add(1) < hi_bound.block_number {
        let lo_blk = best.block_number;
        let hi_blk = hi_bound.block_number;
        let width = hi_blk.saturating_sub(lo_blk);
        let probe = if stall_count >= 2 {
            lo_blk.saturating_add(width / 2)
        } else {
            secant_probe_block(
                lo_blk,
                best.timestamp,
                hi_blk,
                hi_bound.timestamp,
                target_unix_secs,
            )
        };

        let (hdr, rpcs, miss) =
            fetch_or_cached_header_with_cache(client, store, chain, probe, run_cache.share())
                .await?;
        rpc_calls_used = rpc_calls_used.saturating_add(rpcs);
        fetched_from_rpc |= miss;

        if hdr.timestamp <= target_unix_secs {
            best = hdr;
        } else {
            hi_bound = hdr;
        }

        let new_width = hi_bound.block_number.saturating_sub(best.block_number);
        if stall_count < 2 {
            if new_width.saturating_mul(2) <= width {
                stall_count = 0;
            } else {
                stall_count = stall_count.saturating_add(1);
            }
        }
    }

    if best.block_number.checked_add(1) == Some(hi_bound.block_number) {
        run_cache.record_pending_ts_resolution(target_unix_secs, best);
    }
    Ok(TimestampBlockResolution {
        target_unix_secs,
        header: best,
        origin: if !fetched_from_rpc && rpc_calls_used == 0 {
            CacheOrigin::RedbCache
        } else {
            CacheOrigin::RpcArchive
        },
        rpc_calls_used,
    })
}

/// Project the *last* block before the next second, including on chains with repeated
/// timestamps. The result is only a probe. The normal resolver still needs adjacent headers.
fn projected_probes(
    cache: &RunHeaderCache,
    targets: &[u64],
    mut low: u64,
    high: u64,
) -> BTreeMap<u64, u64> {
    let mut probes = BTreeMap::new();
    for &ts in targets {
        let (Some(lower), Some(upper)) = cache.tightest_bracket(ts, low, high) else {
            continue;
        };
        // Targets are sorted. Resume at this anchor rather than rescanning earlier headers.
        low = lower.header.block_number;
        let right = upper.header.block_number;
        let width = right - low;
        if width <= 1 {
            continue;
        }
        // lower.ts <= ts < upper.ts, so 1 <= delta <= duration. The product fits u128,
        // even at u64::MAX, and the projected pair lies inside the closed bracket.
        let duration = u128::from(upper.header.timestamp - lower.header.timestamp);
        let delta = u128::from(ts - lower.header.timestamp) + 1;
        // With pre-resolved edges, the left anchor can be the first block
        // in its second (the proving successor) while the right anchor is
        // the last. Estimate the rate over the inclusive interval in that
        // case. This changes only the guess, never the proof of adjacency.
        let inclusive = u128::from(
            lower.origin == CacheOrigin::RedbCache && upper.origin == CacheOrigin::RedbCache,
        );
        let offset = (delta * (u128::from(width) + inclusive)).div_ceil(duration + inclusive) - 1;
        let Ok(offset) = u64::try_from(offset) else {
            continue;
        };
        let candidate = low + offset;
        for block in [candidate, candidate + 1] {
            if block > low && block < right {
                // Charge shared reads once, to the first target requesting the height.
                probes.entry(block).or_insert(ts);
            }
        }
    }
    probes
}

/// Seed an empty range with bounded archive probes. Never replace a persisted anchor
/// (including one whose successor is missing) without the usual live verification.
async fn prefetch_cold_probes(
    client: &ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    targets: &[u64],
    low: u64,
    high: u64,
    cache: &RunHeaderCache,
) -> Result<BTreeMap<u64, usize>, IndexerError> {
    let mut calls = BTreeMap::new();
    let (Some(lo), Some(hi)) = (cache.get(low), cache.get(high)) else {
        return Ok(calls);
    };
    if lo.timestamp >= hi.timestamp
        || targets.first().is_none_or(|&ts| ts < lo.timestamp)
        || targets.last().is_none_or(|&ts| ts > hi.timestamp)
    {
        return Ok(calls);
    }

    // Sample two pairs before widening. Keep the density estimate local to
    // this schedule and carry it across interpolation rounds.
    let reader = client.header_probes(chain)?;
    let mut width = 4;
    let mut budget = targets.len() * 4;
    for _ in 0..4 {
        let probes = projected_probes(cache, targets, low, high);
        if probes.len() < HISTORY_RPC_CONCURRENCY || probes.len() > budget {
            break;
        }
        budget -= probes.len();
        let heights = probes.keys().copied().collect::<Vec<_>>();
        let mut pending = heights.as_slice();
        while !pending.is_empty() {
            if !client.is_json_rpc_batch_supported(chain) {
                return Ok(calls);
            }
            // Keep a final pair together instead of introducing a singleton POST.
            let take = if pending.len() == width + 1 {
                width - 1
            } else {
                width.min(pending.len())
            };
            let (chunk, rest) = pending.split_at(take);
            let mut crossed_target = false;
            let progress = reader
                .visit(chunk, |header| {
                    let block = header.block_number;
                    if let Err(err) = cache.insert_checked(header, CacheOrigin::RpcArchive) {
                        store
                            .invalidate_history_caches_from_block(chain, block.saturating_sub(1))?;
                        return Err(IndexerError::Rpc(err));
                    }
                    cache.record_pending_header(header);
                    if let Some(&ts) = probes.get(&block) {
                        *calls.entry(ts).or_default() += 1;
                        // A clock jump can put many targets in the same gap. Stop speculating
                        // if a prediction crosses another target, but check the whole reply first.
                        let next = targets.partition_point(|&t| t <= ts.min(header.timestamp));
                        crossed_target |= targets
                            .get(next)
                            .is_some_and(|&t| t < ts.max(header.timestamp));
                    }
                    Ok(())
                })
                .await?;
            let core::ops::ControlFlow::Continue(next_width) = progress else {
                return Ok(calls);
            };
            if crossed_target {
                return Ok(calls);
            }
            // Shrink immediately, but don't jump from a small sparse sample
            // straight to a full array of potentially dense blocks.
            width = next_width.min(width * 2).min(HISTORY_RPC_CONCURRENCY);
            pending = rest;
        }
    }
    Ok(calls)
}

/// Resolves a deterministic checkpoint schedule across `[from_ts, to_ts]` into ascending unique
/// canonical block headers, backed by `redb` caching and concurrent secant interpolation.
///
/// # Errors
///
/// Returns [`IndexerError`] on invalid cadence/range or archive lookup failure.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit range + cadence + search bounds avoiding opaque wrapper boilerplate"
)]
pub async fn resolve_checkpoint_schedule(
    client: &ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    from_ts: u64,
    to_ts: u64,
    cadence: &CheckpointCadence,
    low_block: u64,
    high_block: u64,
) -> Result<Vec<TimestampBlockResolution>, IndexerError> {
    let run_cache = RunHeaderCache::default();
    let resolved = resolve_checkpoint_schedule_with_cache(
        client, store, chain, from_ts, to_ts, cadence, low_block, high_block, &run_cache,
    )
    .await?;
    let empty_cp: &[(u64, &[u8])] = &[];
    run_cache.flush(store, chain, Address::ZERO, empty_cp)?;
    Ok(resolved)
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "explicit range + cadence + search bounds + per-run verified cache orchestrating warm dedup verification, endpoint prefetch, and concurrent secant resolution"
)]
async fn resolve_checkpoint_schedule_with_cache(
    client: &ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    from_ts: u64,
    to_ts: u64,
    cadence: &CheckpointCadence,
    low_block: u64,
    high_block: u64,
    run_cache: &RunHeaderCache,
) -> Result<Vec<TimestampBlockResolution>, IndexerError> {
    let _ = validate_history_bounds(from_ts, to_ts, cadence, low_block, high_block)?;

    let targets = expand_cadence_timestamps(from_ts, to_ts, cadence)?;
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    // 1. Collect all distinct cached headers for potential O(1) warm hits and verify them ONCE
    //    concurrently (deduplicated by block number). Any mismatched header invalidates `redb`
    //    caches cleanly and falls through to live secant resolution.
    let mut cached_to_verify: BTreeMap<u64, SnapshotHeader> = BTreeMap::new();
    let mut any_cold_target = false;
    let preflight = store.checkpoint_cache_read(chain, high_block)?;
    for &ts in &targets {
        if let Some(cached) = preflight.resolution(ts)?
            && cached.block_number >= low_block
            && cached.block_number <= high_block
            && cached.timestamp <= ts
        {
            if let Some(next_blk) = cached.block_number.checked_add(1)
                && next_blk <= high_block
            {
                if let Some(next_hdr) = preflight.header(next_blk)?
                    && next_hdr.timestamp > ts
                {
                    let _ = cached_to_verify
                        .entry(cached.block_number)
                        .or_insert(cached);
                    let _ = cached_to_verify
                        .entry(next_hdr.block_number)
                        .or_insert(next_hdr);
                } else {
                    any_cold_target = true;
                }
            } else {
                let _ = cached_to_verify
                    .entry(cached.block_number)
                    .or_insert(cached);
            }
        } else if let Some(hi) = preflight.high
            && hi.timestamp == ts
        {
            let _ = cached_to_verify.entry(hi.block_number).or_insert(hi);
        } else {
            any_cold_target = true;
        }
    }

    // The read-only tables pin their redb snapshot. Release it before live revalidation.
    drop(preflight);
    // Amortize the extra planning only on long cold schedules.
    let project_cold = targets.len() >= 4 * HISTORY_RPC_CONCURRENCY
        && cached_to_verify.is_empty()
        && low_block < high_block
        && client.is_json_rpc_batch_supported(chain)
        && !store.has_cached_header_in_range(chain, low_block, high_block)?;
    if !cached_to_verify.is_empty() {
        if cached_to_verify.len() > 2 * HISTORY_RPC_CONCURRENCY
            && client.is_json_rpc_batch_supported(chain)
        {
            if verify_cached_anchors(client, store, chain, &cached_to_verify, run_cache).await? {
                cached_to_verify.clear();
            } else {
                any_cold_target = true;
            }
        }
        let verify_outcomes = run_bounded_indexed(
            HISTORY_RPC_CONCURRENCY,
            cached_to_verify.into_values().map(|hdr| {
                let rc = run_cache.share();
                async move {
                    let (ok, _) =
                        verify_cached_header_with_cache(client, store, chain, hdr, rc).await?;
                    Ok(ok)
                }
            }),
        )
        .await?;
        if verify_outcomes.iter().any(|&ok| !ok) {
            any_cold_target = true;
        }
    }

    // 2. For cold targets, fetch the two shared `[low_block, high_block]` endpoints ONCE
    //    concurrently to seed the secant slope for every concurrent target resolver.
    if any_cold_target {
        if low_block == high_block {
            let _ = fetch_or_cached_header_with_cache(
                client,
                store,
                chain,
                low_block,
                run_cache.share(),
            )
            .await?;
        } else {
            let _ = try_join2(
                fetch_or_cached_header_with_cache(
                    client,
                    store,
                    chain,
                    low_block,
                    run_cache.share(),
                ),
                fetch_or_cached_header_with_cache(
                    client,
                    store,
                    chain,
                    high_block,
                    run_cache.share(),
                ),
            )
            .await?;
        }
    }

    let projected_calls = if project_cold {
        prefetch_cold_probes(
            client, store, chain, &targets, low_block, high_block, run_cache,
        )
        .await?
    } else if any_cold_target
        && targets.len() >= 4 * HISTORY_RPC_CONCURRENCY
        && client.is_json_rpc_batch_supported(chain)
        && let [_, inner @ .., _] = targets.as_slice()
        && let [first, .., last] = inner
        && let (Some(lo), Some(hi)) = (
            run_cache.tightest_bracket(*first, low_block, high_block).0.map(|e| e.header),
            run_cache.tightest_bracket(*last, low_block, high_block).1.map(|e| e.header),
        )
        // More blocks than elapsed seconds guarantees repeated timestamps.
        // These take extra probes to prove the last block of each second.
        && hi.block_number.saturating_sub(lo.block_number)
            > hi.timestamp.saturating_sub(lo.timestamp).max(1)
        && !store.has_cached_header_in_range(chain, lo.block_number + 1, hi.block_number - 1)?
    {
        // CLI and API pre-resolve the two boundary timestamps. Their verified
        // anchors can bound an otherwise empty interval. Never speculate over
        // an unverified persisted header, even one without a timestamp entry.
        prefetch_cold_probes(
            client,
            store,
            chain,
            inner,
            lo.block_number,
            hi.block_number,
            run_cache,
        )
        .await?
    } else {
        BTreeMap::new()
    };

    // 3. Resolve all target timestamps concurrently (warm targets hit `run_cache` with 0 RPCs;
    //    cold targets converge via hybrid secant+bisection sharing verified anchors in `run_cache`).
    let mut all_resolutions = run_bounded_indexed(
        HISTORY_RPC_CONCURRENCY,
        targets.into_iter().map(|ts| {
            let rc = run_cache.share();
            async move {
                resolve_block_by_timestamp_with_cache(
                    client, store, chain, ts, low_block, high_block, rc,
                )
                .await
            }
        }),
    )
    .await?;

    // Several timestamps can land in the same gap. Attribute their reads to the
    // retained checkpoint before deduplication, excluding the usual shared preflight.
    if !projected_calls.is_empty() {
        for group in
            all_resolutions.chunk_by_mut(|a, b| a.header.block_number == b.header.block_number)
        {
            let calls = group
                .iter()
                .map(|res| {
                    res.rpc_calls_used
                        + projected_calls
                            .get(&res.target_unix_secs)
                            .copied()
                            .unwrap_or_default()
                })
                .sum();
            if let Some(first) = group.first_mut() {
                first.rpc_calls_used = calls;
            }
        }
    }

    let mut resolved = Vec::with_capacity(all_resolutions.len());
    let mut last_block: Option<u64> = None;
    for res in all_resolutions {
        if last_block == Some(res.header.block_number) {
            continue;
        }
        last_block = Some(res.header.block_number);
        resolved.push(res);
    }

    Ok(resolved)
}

fn normalized_protocol_set(protocols: &[ProtocolId]) -> BTreeSet<u16> {
    protocols.iter().map(|&p| protocol_to_u16(p)).collect()
}

/// Reconstructs generalized timestamp-ordered historical checkpoints, external cashflows, token /
/// receipt balances, and honest [`Known`] valuations for ANY arbitrary wallet (`SPEC-08 §4`).
///
/// # Errors
///
/// Returns [`IndexerError`] on invalid inputs (`owner == Address::ZERO`, inverted timestamps or
/// block bounds) or unrecoverable log-scan transport failure. Archive state unavailability at
/// individual checkpoints is surfaced honestly inside each checkpoint as
/// [`Known::Unavailable`] ([`UnavailableReason::ArchiveUnavailable`]) rather than fabricating `"0"`.
pub async fn reconstruct_wallet_history(
    client: &ErpcClient,
    registry: &ContractRegistry,
    store: &IndexerStore,
    req: &WalletHistoryRequest,
) -> Result<WalletHistoryReport, IndexerError> {
    let (_, report) = reconstruct_wallet_history_core(
        client,
        registry,
        store,
        req,
        req.initial_log_chunk_size.max(1),
        None,
    )
    .await?;
    Ok(report)
}

impl WalletHistoryRequest {
    /// Executes arbitrary-wallet position discovery and historical reconstruction together.
    ///
    /// Shares a single `eth_getLogs` `WalletLogFootprint` scan and harmonizes
    /// `history.initial_log_chunk_size` with `discovery.initial_log_chunk_size` when unset
    /// (default), preserving 100% fail-closed EIP-1898 canonicality and reorg safety.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on invalid inputs, transport failures, or EIP-1898 canonicality
    /// errors.
    pub async fn reconstruct_with_discovery(
        &self,
        client: &ErpcClient,
        registry: &ContractRegistry,
        store: &IndexerStore,
        disc_req: &WalletDiscoveryRequest,
    ) -> Result<(WalletDiscoveryReport, WalletHistoryReport), IndexerError> {
        let hist_req = self;
        if disc_req.owner == Address::ZERO {
            return Err(IndexerError::InvalidInput(Cow::Borrowed(
                "discovery owner address must be non-zero",
            )));
        }
        if disc_req.from_block > disc_req.to_block {
            return Err(IndexerError::InvalidInput(Cow::Borrowed(
                "discovery from_block must be <= to_block",
            )));
        }
        if let Some(hdr) = disc_req.snapshot_header
            && hdr.chain != disc_req.chain
        {
            return Err(IndexerError::InvalidInput(Cow::Borrowed(
                "snapshot_header chain disagrees with WalletDiscoveryRequest chain",
            )));
        }
        if hist_req.owner == Address::ZERO {
            return Err(IndexerError::InvalidInput(Cow::Borrowed(
                "history reconstruction owner address must be non-zero",
            )));
        }
        let _ = validate_history_bounds(
            hist_req.from_ts,
            hist_req.to_ts,
            &hist_req.cadence,
            hist_req.search_low_block,
            hist_req.search_high_block,
        )?;

        // Harmonize history's chunk size with discovery's chunk size whenever history was left at
        // the conservative default while discovery specified a wider chunk size.
        let harmonized_hist_chunk = if hist_req.initial_log_chunk_size
            == DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS
            && disc_req.initial_log_chunk_size != DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS
        {
            disc_req.initial_log_chunk_size.max(1)
        } else {
            hist_req.initial_log_chunk_size.max(1)
        };

        let can_share_spec = disc_req.chain == hist_req.chain
            && disc_req.owner == hist_req.owner
            && normalized_protocol_set(&disc_req.protocols)
                == normalized_protocol_set(&hist_req.protocols);

        if can_share_spec {
            let shared_chunk = disc_req
                .initial_log_chunk_size
                .max(harmonized_hist_chunk)
                .max(1);
            let (maybe_disc, hist_report) = reconstruct_wallet_history_core(
                client,
                registry,
                store,
                hist_req,
                shared_chunk,
                Some(disc_req),
            )
            .await?;
            if let Some(disc_report) = maybe_disc {
                return Ok((disc_report, hist_report));
            }
            // Fallback if schedule was empty or block ranges did not overlap.
            let disc_report =
                discover_wallet_positions(client, registry, Some(store), disc_req).await?;
            return Ok((disc_report, hist_report));
        }

        let disc_report =
            discover_wallet_positions(client, registry, Some(store), disc_req).await?;
        let (_, hist_report) = reconstruct_wallet_history_core(
            client,
            registry,
            store,
            hist_req,
            harmonized_hist_chunk,
            None,
        )
        .await?;
        Ok((disc_report, hist_report))
    }
}

/// Resume the ledger at the first miss. Pending probes retain only their header
/// and, for rejected cache candidates, the freshly computed fingerprint.
struct ColdCheckpointPlan<'a> {
    sweep: CheckpointFootprints<'a>,
    headers: Vec<(SnapshotHeader, Option<[u8; 32]>)>,
    probe_fingerprint: [u8; 32],
    scan_from: u64,
}

struct ColdCheckpointTask {
    header: SnapshotHeader,
    footprint: std::sync::Arc<WalletLogFootprint>,
    cp_fingerprint: [u8; 32],
}

enum PreparedCheckpoint {
    Warm {
        header: SnapshotHeader,
        native_balance: Known<U256>,
        raw_positions: Vec<DiscoveredPosition>,
    },
    Cold {
        header: SnapshotHeader,
        cold_pos: usize,
    },
}

#[expect(
    clippy::too_many_lines,
    reason = "orchestrates concurrent secant schedule resolution, optional shared discovery/history log scan, concurrent cashflow/oracle/checkpoint waves, and fail-closed live unfinalized reorg verification"
)]
async fn reconstruct_wallet_history_core(
    client: &ErpcClient,
    registry: &ContractRegistry,
    store: &IndexerStore,
    req: &WalletHistoryRequest,
    effective_log_chunk_size: u64,
    shared_disc_req: Option<&WalletDiscoveryRequest>,
) -> Result<(Option<WalletDiscoveryReport>, WalletHistoryReport), IndexerError> {
    if req.owner == Address::ZERO {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "history reconstruction owner address must be non-zero",
        )));
    }
    let _ = validate_history_bounds(
        req.from_ts,
        req.to_ts,
        &req.cadence,
        req.search_low_block,
        req.search_high_block,
    )?;

    let spec = build_chain_discovery_spec(registry, req.chain, req.owner, &req.protocols)?;
    let probe_fingerprint = compute_history_probe_fingerprint(&req.protocols, &req.extra_tokens);

    let explicit_disc_pin = shared_disc_req.is_some_and(|d| d.snapshot_header.is_some());

    // Branch-atomic retry loop (`R2-M6` / `M12`): if ANY mid-schedule, post-scan, or
    // mid-checkpoint reorg is detected, clear `run_cache`, invalidate `redb` history caches from
    // the search window floor, discard partial results, and restart `(schedule, footprint,
    // all_cashflows, checkpoints)` TOGETHER on the new canonical branch! NEVER pair a replacement
    // checkpoint header with an old branch's footprint/cashflows.
    'attempt: for attempt in 0u8..2u8 {
        let run_cache = RunHeaderCache::default();

        // 1. Resolve deterministic ascending checkpoint schedule concurrently via secant + `redb`
        //    cache (every cached header verified live ONCE and recorded in `run_cache`; new headers
        //    and timestamp resolutions are buffered in `run_cache` for a single ACID batch commit
        //    strictly after the final `R2-M6` post-checkpoint canonicality barrier passes).
        let schedule = match resolve_checkpoint_schedule_with_cache(
            client,
            store,
            req.chain,
            req.from_ts,
            req.to_ts,
            &req.cadence,
            req.search_low_block,
            req.search_high_block,
            &run_cache,
        )
        .await
        {
            Ok(sched) => sched,
            Err(IndexerError::Rpc(err @ RpcError::ReorgDetected { .. })) => {
                run_cache.clear();
                store.invalidate_history_caches_from_block(req.chain, req.search_low_block)?;
                if attempt == 0 && !explicit_disc_pin {
                    continue 'attempt;
                }
                return Err(IndexerError::Rpc(err));
            }
            Err(err) => return Err(err),
        };

        let mut rpc_timestamp_resolutions: usize = 0;
        let mut cached_timestamp_resolutions: usize = 0;
        for s in &schedule {
            match s.origin {
                CacheOrigin::RedbCache => {
                    cached_timestamp_resolutions = cached_timestamp_resolutions.saturating_add(1);
                }
                CacheOrigin::RpcArchive => {
                    rpc_timestamp_resolutions = rpc_timestamp_resolutions.saturating_add(1);
                }
            }
        }

        let (Some(first_res), Some(last_res)) = (schedule.first(), schedule.last()) else {
            return Ok((
                None,
                WalletHistoryReport {
                    chain: req.chain,
                    owner: req.owner,
                    base_currency: req.base_currency,
                    from_ts: req.from_ts,
                    to_ts: req.to_ts,
                    checkpoints: Vec::new(),
                    all_cashflows: Vec::new(),
                    rpc_timestamp_resolutions,
                    cached_timestamp_resolutions,
                },
            ));
        };

        let scan_from = first_res.header.block_number;
        let scan_to = last_res.header.block_number;
        let invalidation_floor = req.search_low_block.min(scan_from);

        // 2. Scan wallet event footprint & external cashflows ONCE. When invoked via
        //    `reconstruct_wallet_discovery_and_history` with overlapping block ranges, scan the
        //    union `[min_from, max_to]` once and slice cleanly for both discovery and history!
        let shared_disc_ctx = if let Some(dreq) = shared_disc_req
            && dreq.from_block <= scan_to
            && scan_from <= dreq.to_block
        {
            let disc_header = match dreq.snapshot_header {
                Some(hdr) => hdr,
                None if dreq.to_block == scan_to => last_res.header,
                None => match fetch_or_cached_header_with_cache(
                    client,
                    store,
                    req.chain,
                    dreq.to_block,
                    run_cache.share(),
                )
                .await
                {
                    Ok((hdr, _, _)) => hdr,
                    Err(IndexerError::Rpc(
                        err @ (RpcError::ReorgDetected { .. } | RpcError::BlockNotFound { .. }),
                    )) => {
                        run_cache.clear();
                        store.invalidate_history_caches_from_block(
                            req.chain,
                            invalidation_floor.min(dreq.from_block),
                        )?;
                        if attempt == 0 && !explicit_disc_pin {
                            continue 'attempt;
                        }
                        return Err(IndexerError::Rpc(err));
                    }
                    Err(err) => return Err(err),
                },
            };
            let union_from = dreq.from_block.min(scan_from);
            let union_to = dreq.to_block.max(scan_to);
            let union_pin = if union_to == scan_to {
                last_res.header
            } else {
                disc_header
            };
            Some((dreq, disc_header, union_from, union_to, union_pin))
        } else {
            None
        };

        let mut shared_ledger = false;
        let scan_res = if let Some((dreq, disc_header, union_from, union_to, union_pin)) =
            shared_disc_ctx
        {
            match scan_wallet_log_footprint(
                client,
                registry,
                Some(store),
                &spec,
                WalletLogScanBounds {
                    pin_header: union_pin,
                    from_block: union_from,
                    to_block: union_to,
                    initial_chunk_size: effective_log_chunk_size,
                },
            )
            .await
            {
                Ok(mut union_fp) => {
                    if dreq.snapshot_header.is_some() && disc_header != union_pin {
                        client.verify_header_canonical(&disc_header).await?;
                    }
                    let (disc_fp, shared) = union_fp
                        .split_for_history(dreq.from_block..=dreq.to_block, scan_from..=scan_to);
                    shared_ledger = shared;
                    Ok((union_fp, Some((dreq, disc_header, disc_fp))))
                }
                Err(err) => Err(err),
            }
        } else {
            scan_wallet_log_footprint(
                client,
                registry,
                Some(store),
                &spec,
                WalletLogScanBounds {
                    pin_header: last_res.header,
                    from_block: scan_from,
                    to_block: scan_to,
                    initial_chunk_size: effective_log_chunk_size,
                },
            )
            .await
            .map(|fp| (fp, None))
        };
        let (footprint, mut disc_state) = match scan_res {
            Ok(pair) => pair,
            Err(IndexerError::Rpc(
                err @ (RpcError::ReorgDetected { .. } | RpcError::BlockNotFound { .. }),
            )) => {
                run_cache.clear();
                store.invalidate_history_caches_from_block(req.chain, invalidation_floor)?;
                if attempt == 0 && !explicit_disc_pin {
                    continue 'attempt;
                }
                return Err(IndexerError::Rpc(err));
            }
            Err(err) => return Err(err),
        };

        // Resolve block timestamps for genuine external cashflows only, matched 1:1 against
        // decoded protocol lifecycle legs and decoded DEX `Swap` events (`M13` / `R2-M6` / `R3-M6`).
        let mut block_hdr_map: BTreeMap<u64, SnapshotHeader> = BTreeMap::new();
        for s in &schedule {
            let _ = block_hdr_map.insert(s.header.block_number, s.header);
        }
        let shared = disc_state
            .as_ref()
            .filter(|_| shared_ledger)
            .map(|(_, _, report)| report.checkpoint_ledger().window(scan_from, scan_to));
        let external_indices = select_external_cashflow_indices_in(
            &footprint,
            shared
                .unwrap_or_else(|| footprint.checkpoint_ledger())
                .interactions,
        );
        let footprint = footprint.into_checkpoint_ledger();
        let ledger = shared.unwrap_or_else(|| footprint.checkpoint_ledger());

        // Collect all distinct missing cashflow blocks and fetch/verify them CONCURRENTLY!
        let mut missing_cf_blocks: BTreeSet<u64> = BTreeSet::new();
        for &idx in &external_indices {
            if let Some(inter) = ledger.interactions.get(idx)
                && !block_hdr_map.contains_key(&inter.block_number)
            {
                let _ = missing_cf_blocks.insert(inter.block_number);
            }
        }
        if !missing_cf_blocks.is_empty() {
            let cf_headers = match fetch_cashflow_headers(
                client,
                store,
                req.chain,
                missing_cf_blocks,
                &run_cache,
            )
            .await
            {
                Ok(headers) => headers,
                Err(IndexerError::Rpc(
                    err @ (RpcError::ReorgDetected { .. } | RpcError::BlockNotFound { .. }),
                )) => {
                    run_cache.clear();
                    store.invalidate_history_caches_from_block(req.chain, invalidation_floor)?;
                    if attempt == 0 && !explicit_disc_pin {
                        continue 'attempt;
                    }
                    return Err(IndexerError::Rpc(err));
                }
                Err(err) => return Err(err),
            };
            for hdr in cf_headers {
                let _ = block_hdr_map.insert(hdr.block_number, hdr);
            }
        }

        // 3. Partition schedule checkpoints into verified warm cache hits vs cold archive probes
        //    BEFORE pricing so canonical oracle pricing (`AaveV3Oracle`), cold checkpoint probes,
        //    and optional shared discovery probes execute concurrently via `tokio::try_join!`!
        let mut prepared: Vec<PreparedCheckpoint> = Vec::with_capacity(schedule.len());
        let mut cold_plan = None;
        let mut cache_sweep = ledger.checkpoint_footprints();

        for res in &schedule {
            let hdr = res.header;
            let block_num = hdr.block_number;

            let mut checked_fingerprint = None;
            let cached_hit = if req.cache_mode == CheckpointCacheMode::UseAndPopulateCache
                && let Some(raw_bytes) =
                    store.get_raw_historical_checkpoint(req.chain, req.owner, block_num)?
                && let Ok(cached) = decode_cached_checkpoint(&raw_bytes)
                && cached.block_hash == hdr.block_hash.0
            {
                let expected = compute_checkpoint_probe_fingerprint(
                    probe_fingerprint,
                    scan_from,
                    &cache_sweep.for_fingerprint(block_num),
                );
                checked_fingerprint = Some(expected);
                (cached.probe_fingerprint == expected).then_some(cached)
            } else {
                None
            };

            if let Some(cached) = cached_hit {
                // Header was already verified canonical in Step 1 (`run_cache`); double-check if
                // somehow absent so we NEVER serve an unverified cache entry!
                let canonical_ok = if run_cache.is_verified(&hdr) {
                    true
                } else {
                    let (ok, _) = verify_cached_header_with_cache(
                        client,
                        store,
                        req.chain,
                        hdr,
                        run_cache.share(),
                    )
                    .await?;
                    ok
                };
                if !canonical_ok {
                    run_cache.clear();
                    store.invalidate_history_caches_from_block(req.chain, invalidation_floor)?;
                    if attempt == 0 && !explicit_disc_pin {
                        continue 'attempt;
                    }
                    return Err(IndexerError::Rpc(RpcError::ReorgDetected {
                        chain: req.chain,
                        expected: hdr.block_hash,
                        observed: B256::ZERO,
                    }));
                }
                let (native_balance, raw_positions) = cached.into_runtime();
                prepared.push(PreparedCheckpoint::Warm {
                    header: hdr,
                    native_balance,
                    raw_positions,
                });
            } else {
                // Share the snapshot and copy only the remaining slices. Later
                // warm checks can advance independently of pending cold probes.
                let plan = cold_plan.get_or_insert_with(|| ColdCheckpointPlan {
                    sweep: cache_sweep.fork(),
                    headers: Vec::new(),
                    probe_fingerprint,
                    scan_from,
                });
                let cold_pos = plan.headers.len();
                plan.headers.push((hdr, checked_fingerprint));
                prepared.push(PreparedCheckpoint::Cold {
                    header: hdr,
                    cold_pos,
                });
            }
        }

        drop(cache_sweep);

        // Overlap canonical-block oracle pricing, cold checkpoint discovery probes, and optional
        // shared discovery probes concurrently!
        let oracle_headers: Vec<SnapshotHeader> = match req.pricing.canonical_oracle_mode {
            CanonicalOraclePricingMode::ManualOnly => Vec::new(),
            CanonicalOraclePricingMode::AaveV3AtCheckpointBlock { .. } => {
                block_hdr_map.values().copied().collect()
            }
        };

        let ((fetched_canonical_pricing, usd_e8_by_block), cold_results, disc_probe_res) = match tokio::try_join!(
            fetch_optional_oracle_pricing(
                client,
                registry,
                req.pricing.canonical_oracle_mode,
                &oracle_headers,
                req.base_currency,
            ),
            run_cold_checkpoint_probes(client, &spec, req.extra_tokens.as_slice(), cold_plan),
            run_optional_shared_discovery_probes(client, &spec, disc_state.as_ref()),
        ) {
            Ok(all_three) => all_three,
            Err(IndexerError::Rpc(err @ RpcError::ReorgDetected { .. })) => {
                run_cache.clear();
                store.invalidate_history_caches_from_block(req.chain, invalidation_floor)?;
                if attempt == 0 && !explicit_disc_pin {
                    continue 'attempt;
                }
                return Err(IndexerError::Rpc(err));
            }
            Err(err) => return Err(err),
        };

        drop(oracle_headers);
        let interactions = shared.map_or(footprint.interactions.as_slice(), |ledger| {
            ledger.interactions
        });
        drop(footprint.nft_transfers);
        let mut all_cashflows = Vec::with_capacity(external_indices.len());
        for idx in external_indices {
            let Some(inter) = interactions.get(idx) else {
                continue;
            };
            let direction = match inter.direction {
                InteractionDirection::Inflow => CashflowDirection::Inflow,
                InteractionDirection::Outflow => CashflowDirection::Outflow,
                InteractionDirection::Neutral => continue,
            };

            let ts = block_hdr_map
                .get(&inter.block_number)
                .map_or(0, |h| h.timestamp);
            let price = lookup_effective_price(
                fetched_canonical_pricing.as_ref(),
                &req.pricing,
                inter.block_number,
                inter.asset,
            );
            let amount_base = value_quantity_with_price(Known::Known(inter.amount), price);
            all_cashflows.push(ExternalCashflowRecord {
                block_number: inter.block_number,
                timestamp: ts,
                tx_hash: inter.tx_hash,
                log_index: inter.log_index,
                protocol: inter.protocol,
                asset: inter.asset,
                direction,
                amount_raw: inter.amount,
                amount_base,
            });
        }
        // Later assembly and final reorg verification only need the owned cashflows.
        drop(footprint.interactions);
        drop(block_hdr_map);
        all_cashflows.sort_unstable_by_key(|c| (c.block_number, c.log_index));

        let mut cold_slots: Vec<Option<(Known<U256>, Vec<DiscoveredPosition>)>> =
            Vec::with_capacity(cold_results.len());
        let mut pending_cache_writes: Vec<(u64, AlignedVec)> = Vec::new();
        for (hdr, cp_fingerprint, nat, pos) in cold_results {
            if req.cache_mode == CheckpointCacheMode::UseAndPopulateCache
                && should_cache_checkpoint(&nat, &pos)
            {
                let archived =
                    CachedCheckpointPayload::from_runtime(&hdr, cp_fingerprint, &nat, &pos);
                if let Ok(encoded) = rkyv::to_bytes::<RkyvError>(&archived) {
                    pending_cache_writes.push((hdr.block_number, encoded));
                }
            }
            cold_slots.push(Some((nat, pos)));
        }

        // Assemble checkpoints in exact deterministic ascending schedule order!
        let mut checkpoints = Vec::with_capacity(prepared.len());
        let mut prev_block: Option<u64> = None;
        for entry in prepared {
            let (hdr, native_balance, raw_positions, origin) = match entry {
                PreparedCheckpoint::Warm {
                    header,
                    native_balance,
                    raw_positions,
                } => (
                    header,
                    native_balance,
                    raw_positions,
                    CacheOrigin::RedbCache,
                ),
                PreparedCheckpoint::Cold { header, cold_pos } => {
                    let Some((native_balance, raw_positions)) =
                        cold_slots.get_mut(cold_pos).and_then(Option::take)
                    else {
                        return Err(IndexerError::InvalidInput(Cow::Borrowed(
                            "missing cold checkpoint probe result",
                        )));
                    };
                    (
                        header,
                        native_balance,
                        raw_positions,
                        CacheOrigin::RpcArchive,
                    )
                }
            };

            let block_num = hdr.block_number;
            let interval_cashflows: Vec<ExternalCashflowRecord> = all_cashflows
                .iter()
                .filter(|cf| {
                    prev_block.map_or(cf.block_number == block_num, |prev| {
                        cf.block_number > prev && cf.block_number <= block_num
                    })
                })
                .cloned()
                .collect();
            prev_block = Some(block_num);
            // Price native balance + each position honestly via Known::and_then (zero silent zero!).
            let native_price = lookup_effective_price(
                fetched_canonical_pricing.as_ref(),
                &req.pricing,
                block_num,
                Address::ZERO,
            );
            let native_value_base =
                value_quantity_with_price(dup_known_u256(&native_balance), native_price);
            let usd_e8_price = usd_e8_by_block.get(&block_num).copied();

            let mut balances = Vec::with_capacity(raw_positions.len());
            for pos in raw_positions {
                let price = lookup_effective_price(
                    fetched_canonical_pricing.as_ref(),
                    &req.pricing,
                    block_num,
                    pos.contract,
                );
                let value_base = compute_position_value_base(&pos, price, usd_e8_price);
                balances.push(HistoricalBalanceEntry {
                    contract: pos.contract,
                    protocol: pos.protocol,
                    kind: pos.kind,
                    yield_tag: pos.yield_tag,
                    status: pos.status,
                    quantity: pos.balance_or_shares,
                    debt: pos.debt_amount,
                    rewards: pos.claimable_rewards,
                    exchange_rate_e18: pos.exchange_rate_e18,
                    value_base,
                });
            }
            balances.sort_unstable_by_key(|b| (b.contract, b.kind));

            let (total_mark_base, completeness) =
                aggregate_checkpoint_mark(&native_balance, &native_value_base, &balances);

            checkpoints.push(WalletHistoryCheckpoint {
                block_ref: hdr.to_block_ref(),
                native_balance,
                native_value_base,
                balances,
                external_cashflows: interval_cashflows,
                total_mark_base,
                completeness,
                origin,
            });
        }

        // Final post-checkpoint live canonicality barrier (`R2-M6`): ALWAYS re-verify EVERY
        // schedule anchor (plus any distinct shared discovery pin header) LIVE against eRPC
        // (completely bypassing `run_cache`, with zero block-distance finality assumptions) before
        // committing new cache rows or returning! Catches arbitrarily deep reorgs that occur
        // mid-schedule resolution, mid-log-scan, or mid-checkpoint probing.
        let mut final_verify_headers: Vec<SnapshotHeader> =
            Vec::with_capacity(schedule.len().saturating_add(1));
        for s in &schedule {
            final_verify_headers.push(s.header);
        }
        if let Some((_, disc_header, _)) = &disc_state
            && !final_verify_headers.contains(disc_header)
        {
            final_verify_headers.push(*disc_header);
        }
        if let Err(err) = verify_headers_canonical_live(client, &final_verify_headers).await {
            if matches!(
                err,
                IndexerError::Rpc(RpcError::ReorgDetected { .. } | RpcError::BlockNotFound { .. })
            ) {
                run_cache.clear();
                store.invalidate_history_caches_from_block(req.chain, invalidation_floor)?;
                if attempt == 0 && !explicit_disc_pin {
                    continue 'attempt;
                }
            }
            return Err(err);
        }

        run_cache.flush(store, req.chain, req.owner, &pending_cache_writes)?;

        let disc_report = match (disc_state.take(), disc_probe_res) {
            (
                Some((dreq, disc_header, disc_fp)),
                Some((native_balance, positions, failed_probe_count)),
            ) => Some(WalletDiscoveryReport {
                chain: dreq.chain,
                owner: dreq.owner,
                header: disc_header,
                scanned_from_block: dreq.from_block,
                scanned_to_block: dreq.to_block,
                native_balance,
                positions,
                interactions: disc_fp.interactions,
                failed_probe_count,
            }),
            _ => None,
        };

        return Ok((
            disc_report,
            WalletHistoryReport {
                chain: req.chain,
                owner: req.owner,
                base_currency: req.base_currency,
                from_ts: req.from_ts,
                to_ts: req.to_ts,
                checkpoints,
                all_cashflows,
                rpc_timestamp_resolutions,
                cached_timestamp_resolutions,
            },
        ));
    }

    Err(IndexerError::Rpc(RpcError::ReorgDetected {
        chain: req.chain,
        expected: B256::ZERO,
        observed: B256::ZERO,
    }))
}

async fn verify_headers_canonical_live(
    client: &ErpcClient,
    headers: &[SnapshotHeader],
) -> Result<(), IndexerError> {
    client
        .verify_headers_canonical(headers)
        .await
        .map_err(IndexerError::Rpc)
}

/// Candidate non-zero wallet `ERC20.Transfer` leg evaluated for exact 1:1 internal-leg matching.
#[derive(Clone, Copy)]
struct Erc20LegCandidate {
    interaction_idx: usize,
    direction: InteractionDirection,
    token: Address,
    counterparty: Option<Address>,
    amount: U256,
    suppressed: bool,
}

fn transfer_counterparty(
    footprint: &WalletLogFootprint,
    inter: &DiscoveredInteraction,
) -> Option<Address> {
    let meta = footprint.erc20_transfer_meta.get(&(
        inter.block_number,
        inter.tx_index,
        inter.log_index,
    ))?;
    match inter.direction {
        InteractionDirection::Outflow => meta.to,
        InteractionDirection::Inflow => meta.from,
        InteractionDirection::Neutral => None,
    }
}

#[cfg(test)]
fn select_external_cashflow_indices(footprint: &WalletLogFootprint) -> Vec<usize> {
    select_external_cashflow_indices_in(footprint, &footprint.interactions)
}

/// Returns the sorted indices into the supplied history slice of genuine external ERC-20 cashflows,
/// applying exact 1:1 matching against:
/// 1. Decoded protocol lifecycle legs (`(direction, token, counterparty, amount)`), including
///    explicit `WETH9.Deposit`/`WETH9.Withdrawal` wrap/unwrap logs and concrete on-chain resolved
///    ERC-4626 `asset()` tokens (ZERO wildcard `token: None` and ZERO arbitrary `0x0` suppression!),
/// 2. Decoded DEX `Swap` events (`UniswapV2`/`V3`/`V4`/`Aerodrome`/`Curve`/`Balancer`)
///    corroborating exact opposing-token `(Outflow, Inflow)` transfer pairs (NEVER suppressing
///    unrelated opposite-direction transfers without a decoded `Swap` event!).
///
/// Genuine external transfers sharing a multi-action, batch, or NFT transaction are preserved
/// (`R2-M6` / `R3-M6` / `M13`)!
fn select_external_cashflow_indices_in(
    footprint: &WalletLogFootprint,
    interactions: &[DiscoveredInteraction],
) -> Vec<usize> {
    let mut by_tx: BTreeMap<TxLogKey, Vec<Erc20LegCandidate>> = BTreeMap::new();
    let mut kept = Vec::new();
    let evidence = footprint
        .protocol_legs
        .len()
        .saturating_add(footprint.dex_swaps.len());
    let sparse = evidence <= footprint.interactions.len() / 4;

    for (idx, inter) in interactions.iter().enumerate() {
        if inter.event_name != "ERC20.Transfer"
            || inter.amount.is_zero()
            || inter.direction == InteractionDirection::Neutral
        {
            continue;
        }
        // No matching step can suppress a transfer with neither lifecycle nor swap
        // evidence in its transaction. Avoid extra probes if the first logs are dense.
        let tx = interaction_tx_key(inter);
        if evidence == 0
            || (sparse
                && (idx < 16 || !kept.is_empty())
                && !footprint.protocol_legs.contains_key(&tx)
                && !footprint.dex_swaps.contains_key(&tx))
        {
            kept.push(idx);
            continue;
        }
        let counterparty = transfer_counterparty(footprint, inter);
        by_tx.entry(tx).or_default().push(Erc20LegCandidate {
            interaction_idx: idx,
            direction: inter.direction,
            token: inter.asset,
            counterparty,
            amount: inter.amount,
            suppressed: false,
        });
    }

    if by_tx.is_empty() {
        return kept;
    }
    for (tx_key, mut candidates) in by_tx {
        // 1. Exact 1:1 matching against decoded protocol lifecycle legs (most specific first).
        if let Some(proto_legs) = footprint.protocol_legs.get(&tx_key) {
            match_protocol_legs_in_tx(proto_legs, &mut candidates);
        }

        // 2. Exact 1:1 matching of opposing-token transfer pairs corroborated by an actual decoded
        //    DEX `Swap` event in `tx_key` (`R3-M6`). Without a decoded DEX `Swap` log, opposing
        //    transfers to the same counterparty are NEVER suppressed!
        if let Some(swaps) = footprint.dex_swaps.get(&tx_key) {
            match_corroborated_dex_swaps(swaps, &mut candidates);
        }

        for cand in candidates {
            if !cand.suppressed {
                kept.push(cand.interaction_idx);
            }
        }
    }

    kept.sort_unstable();
    kept
}

const CASHFLOW_INDEX_MIN_CANDIDATES: usize = 9;
const CASHFLOW_PROTO_INDEX_MIN_LEGS: usize = 3;
const CASHFLOW_SWAP_INDEX_MIN_SWAPS: usize = 2;
const NO_NEXT_CANDIDATE: usize = usize::MAX;

type SwapLegKey = (Address, Address, U256);

#[derive(Clone, Copy, Debug)]
struct SwapLegQuery {
    token: Address,
    primary_cp: Address,
    alt_cp: Option<Address>,
    amount: U256,
}

fn push_intrusive_bucket<K: Eq + std::hash::Hash>(
    buckets: &mut hashbrown::HashMap<K, (usize, usize)>,
    next_in_bucket: &mut [usize],
    key: K,
    idx: usize,
) {
    match buckets.entry(key) {
        hashbrown::hash_map::Entry::Vacant(slot) => {
            slot.insert((idx, idx));
        }
        hashbrown::hash_map::Entry::Occupied(mut slot) => {
            let (_, tail) = slot.get_mut();
            if let Some(link) = next_in_bucket.get_mut(*tail) {
                *link = idx;
            }
            *tail = idx;
        }
    }
}

fn unlink_intrusive_node(
    head: &mut usize,
    next_in_bucket: &mut [usize],
    prev: Option<usize>,
    next: usize,
) {
    if let Some(prev_idx) = prev {
        if let Some(slot) = next_in_bucket.get_mut(prev_idx) {
            *slot = next;
        }
    } else {
        *head = next;
    }
}

fn match_protocol_legs_linear(
    proto_legs: &[crate::discovery::ProtocolLifecycleLeg],
    candidates: &mut [Erc20LegCandidate],
) {
    for target_rank in [2u8, 1u8] {
        for &leg in proto_legs {
            if leg.specificity_rank() != target_rank {
                continue;
            }
            if let Some(cand) = candidates.iter_mut().find(|c| {
                !c.suppressed
                    && leg.matches_erc20_transfer(c.direction, c.token, c.counterparty, c.amount)
            }) {
                cand.suppressed = true;
            }
        }
    }
}

fn match_protocol_legs_in_tx(
    proto_legs: &[crate::discovery::ProtocolLifecycleLeg],
    candidates: &mut [Erc20LegCandidate],
) {
    if proto_legs.is_empty() || candidates.is_empty() {
        return;
    }
    if candidates.len() < CASHFLOW_INDEX_MIN_CANDIDATES
        || proto_legs.len() < CASHFLOW_PROTO_INDEX_MIN_LEGS
    {
        match_protocol_legs_linear(proto_legs, candidates);
        return;
    }

    let mut active_legs = 0usize;
    let mut all_active_fix_token = true;
    for &leg in proto_legs {
        if leg.specificity_rank() >= 1 && !leg.amount.is_zero() {
            active_legs += 1;
            if leg.token.is_none() {
                all_active_fix_token = false;
            }
        }
    }
    if active_legs == 0 {
        return;
    }
    if active_legs < CASHFLOW_PROTO_INDEX_MIN_LEGS {
        match_protocol_legs_linear(proto_legs, candidates);
        return;
    }

    if all_active_fix_token {
        match_protocol_legs_indexed(
            proto_legs,
            candidates,
            |c| (c.direction, c.token, c.amount),
            |leg| leg.token.map(|tok| (leg.direction, tok, leg.amount)),
        );
    } else {
        match_protocol_legs_indexed(
            proto_legs,
            candidates,
            |c| (c.direction, c.amount),
            |leg| Some((leg.direction, leg.amount)),
        );
    }
}

#[inline(never)]
fn match_protocol_legs_indexed<K, FC, FL>(
    proto_legs: &[crate::discovery::ProtocolLifecycleLeg],
    candidates: &mut [Erc20LegCandidate],
    cand_key: FC,
    leg_key: FL,
) where
    K: Eq + std::hash::Hash,
    FC: Fn(Erc20LegCandidate) -> K,
    FL: Fn(crate::discovery::ProtocolLifecycleLeg) -> Option<K>,
{
    let mut next_in_bucket = vec![NO_NEXT_CANDIDATE; candidates.len()];
    let mut buckets: hashbrown::HashMap<K, (usize, usize)> =
        hashbrown::HashMap::with_capacity(candidates.len());
    for (idx, &cand) in candidates.iter().enumerate() {
        if !cand.suppressed {
            push_intrusive_bucket(&mut buckets, &mut next_in_bucket, cand_key(cand), idx);
        }
    }

    // Matches are unlinked, but every leg can revisit the same unrelated prefix.
    // Allow four full scans (at least 128 misses for small batches) and finish
    // the current leg before paying for more specific indexes.
    let miss_limit = candidates.len().saturating_mul(4).max(128);
    let mut misses = 0usize;
    for target_rank in [2u8, 1u8] {
        for (leg_idx, &leg) in proto_legs.iter().enumerate() {
            if leg.specificity_rank() != target_rank || leg.amount.is_zero() {
                continue;
            }
            let Some(key) = leg_key(leg) else {
                continue;
            };
            let Some((head, _)) = buckets.get_mut(&key) else {
                continue;
            };
            if misses > miss_limit {
                // Only switch between legs. The lower rank starts at the beginning.
                drop(buckets);
                drop(next_in_bucket);
                match_protocol_rank_by_constraint(proto_legs, candidates, target_rank, leg_idx);
                if target_rank == 2 {
                    match_protocol_rank_by_constraint(proto_legs, candidates, 1, 0);
                }
                return;
            }
            let mut prev: Option<usize> = None;
            let mut cur = *head;
            while cur != NO_NEXT_CANDIDATE {
                let next = next_in_bucket
                    .get(cur)
                    .copied()
                    .unwrap_or(NO_NEXT_CANDIDATE);
                if let Some(cand) = candidates.get_mut(cur) {
                    if cand.suppressed {
                        unlink_intrusive_node(head, &mut next_in_bucket, prev, next);
                        cur = next;
                        continue;
                    }
                    if leg.matches_erc20_transfer(
                        cand.direction,
                        cand.token,
                        cand.counterparty,
                        cand.amount,
                    ) {
                        cand.suppressed = true;
                        unlink_intrusive_node(head, &mut next_in_bucket, prev, next);
                        break;
                    }
                }
                misses += 1;
                prev = Some(cur);
                cur = next;
            }
        }
    }
}

/// Rank 2 indexes both token and counterparty. Rank 1 can interleave token-only
/// and counterparty-only legs, so build those two indexes independently on demand.
#[inline(never)]
fn match_protocol_rank_by_constraint(
    proto_legs: &[crate::discovery::ProtocolLifecycleLeg],
    candidates: &mut [Erc20LegCandidate],
    rank: u8,
    start: usize,
) {
    use std::hash::BuildHasher;

    let hasher = hashbrown::DefaultHashBuilder::default();
    let mut by_counterparty = None;
    let mut by_token = None;
    for &leg in proto_legs.iter().skip(start) {
        if leg.specificity_rank() != rank || leg.amount.is_zero() {
            continue;
        }
        let index = if leg.counterparty.is_some() {
            &mut by_counterparty
        } else {
            &mut by_token
        };
        // Store a fixed candidate index for key comparisons and a moving head per
        // chain. Only suppression changes, so the key stays valid even after a match.
        let key_at = |idx: usize| {
            candidates.get(idx).map(|cand| {
                let token = leg.token.map(|_| &cand.token);
                let cp = leg.counterparty.and(cand.counterparty.as_ref());
                (cand.direction, &cand.amount, token, cp)
            })
        };
        let (heads, next) = index.get_or_insert_with(|| {
            let mut heads = hashbrown::HashTable::with_capacity(candidates.len());
            let mut next = vec![NO_NEXT_CANDIDATE; candidates.len()];
            // Prepend in reverse so each chain is in transfer order.
            for (idx, (cand, link)) in candidates.iter().zip(&mut next).enumerate().rev() {
                if cand.suppressed || (leg.counterparty.is_some() && cand.counterparty.is_none()) {
                    continue;
                }
                let key = key_at(idx);
                let (_, head) = heads
                    .entry(
                        hasher.hash_one(key),
                        |&(i, _)| key_at(i) == key,
                        |&(i, _)| hasher.hash_one(key_at(i)),
                    )
                    .or_insert((idx, NO_NEXT_CANDIDATE))
                    .into_mut();
                *link = std::mem::replace(head, idx);
            }
            (heads, next)
        });

        // A wildcard leg may have consumed the head through the other index.
        let mut earliest = |cp| {
            let key = Some((leg.direction, &leg.amount, leg.token.as_ref(), cp));
            let (_, head) = heads.find_mut(hasher.hash_one(key), |&(i, _)| key_at(i) == key)?;
            while candidates.get(*head)?.suppressed {
                *head = *next.get(*head)?;
            }
            Some(*head)
        };
        let primary = earliest(leg.counterparty.as_ref());
        let alt = leg
            .counterparty
            .and(leg.alt_counterparty.as_ref())
            .and_then(|cp| earliest(Some(cp)));
        if let Some(idx) = primary.into_iter().chain(alt).min()
            && let Some(cand) = candidates.get_mut(idx)
        {
            cand.suppressed = true;
        }
    }
}

fn swap_has_valid_bounds(swap: crate::discovery::DexSwapEvidence) -> bool {
    swap.token_in != Address::ZERO
        && swap.token_out != Address::ZERO
        && swap.token_in != swap.token_out
        && !swap.amount_in.is_zero()
        && !swap.amount_out.is_zero()
}

fn swap_matches_outflow(swap: crate::discovery::DexSwapEvidence, cand: Erc20LegCandidate) -> bool {
    if cand.suppressed
        || cand.direction != InteractionDirection::Outflow
        || cand.token != swap.token_in
        || cand.amount != swap.amount_in
    {
        return false;
    }
    cand.counterparty
        .filter(|&addr| addr != Address::ZERO)
        .is_some_and(|addr| addr == swap.out_cp_primary || swap.out_cp_alt == Some(addr))
}

fn peek_unsuppressed_swap_leg(
    buckets: &mut hashbrown::HashMap<SwapLegKey, (usize, usize)>,
    next_in_bucket: &[usize],
    candidates: &[Erc20LegCandidate],
    key: SwapLegKey,
) -> Option<usize> {
    if key.1 == Address::ZERO {
        return None;
    }
    let (head, _) = buckets.get_mut(&key)?;
    let mut cur = *head;
    while cur != NO_NEXT_CANDIDATE {
        if candidates.get(cur).is_some_and(|cand| !cand.suppressed) {
            *head = cur;
            return Some(cur);
        }
        cur = next_in_bucket
            .get(cur)
            .copied()
            .unwrap_or(NO_NEXT_CANDIDATE);
    }
    *head = NO_NEXT_CANDIDATE;
    None
}

fn peek_best_swap_leg(
    buckets: &mut hashbrown::HashMap<SwapLegKey, (usize, usize)>,
    next_in_bucket: &[usize],
    candidates: &[Erc20LegCandidate],
    query: SwapLegQuery,
) -> Option<usize> {
    let primary_idx = peek_unsuppressed_swap_leg(
        buckets,
        next_in_bucket,
        candidates,
        (query.token, query.primary_cp, query.amount),
    );
    let alt_idx = query
        .alt_cp
        .filter(|&alt| alt != Address::ZERO && alt != query.primary_cp)
        .and_then(|alt| {
            peek_unsuppressed_swap_leg(
                buckets,
                next_in_bucket,
                candidates,
                (query.token, alt, query.amount),
            )
        });
    match (primary_idx, alt_idx) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

#[inline(never)]
fn match_corroborated_dex_swaps_indexed(
    swaps: &[crate::discovery::DexSwapEvidence],
    candidates: &mut [Erc20LegCandidate],
) {
    let mut outflow_count = 0usize;
    let mut inflow_count = 0usize;
    for &cand in candidates.iter() {
        if cand.suppressed || cand.counterparty.is_none_or(|addr| addr == Address::ZERO) {
            continue;
        }
        match cand.direction {
            InteractionDirection::Outflow => outflow_count += 1,
            InteractionDirection::Inflow => inflow_count += 1,
            InteractionDirection::Neutral => {}
        }
    }
    if outflow_count == 0 || inflow_count == 0 {
        return;
    }

    let mut next_in_bucket = vec![NO_NEXT_CANDIDATE; candidates.len()];
    let mut outflows: hashbrown::HashMap<SwapLegKey, (usize, usize)> =
        hashbrown::HashMap::with_capacity(outflow_count);
    let mut inflows: hashbrown::HashMap<SwapLegKey, (usize, usize)> =
        hashbrown::HashMap::with_capacity(inflow_count);

    for (idx, &cand) in candidates.iter().enumerate() {
        if cand.suppressed {
            continue;
        }
        let Some(cp) = cand.counterparty.filter(|&addr| addr != Address::ZERO) else {
            continue;
        };
        let key = (cand.token, cp, cand.amount);
        match cand.direction {
            InteractionDirection::Outflow => {
                push_intrusive_bucket(&mut outflows, &mut next_in_bucket, key, idx);
            }
            InteractionDirection::Inflow => {
                push_intrusive_bucket(&mut inflows, &mut next_in_bucket, key, idx);
            }
            InteractionDirection::Neutral => {}
        }
    }

    for &swap in swaps {
        if !swap_has_valid_bounds(swap) {
            continue;
        }
        let Some(out_i) = peek_best_swap_leg(
            &mut outflows,
            &next_in_bucket,
            candidates,
            SwapLegQuery {
                token: swap.token_in,
                primary_cp: swap.out_cp_primary,
                alt_cp: swap.out_cp_alt,
                amount: swap.amount_in,
            },
        ) else {
            continue;
        };
        let Some(in_i) = peek_best_swap_leg(
            &mut inflows,
            &next_in_bucket,
            candidates,
            SwapLegQuery {
                token: swap.token_out,
                primary_cp: swap.in_cp_primary,
                alt_cp: swap.in_cp_alt,
                amount: swap.amount_out,
            },
        ) else {
            continue;
        };
        if out_i == in_i {
            continue;
        }
        if let Some(slot) = candidates.get_mut(out_i) {
            slot.suppressed = true;
        }
        if let Some(slot) = candidates.get_mut(in_i) {
            slot.suppressed = true;
        }
    }
}

fn match_corroborated_dex_swaps(
    swaps: &[crate::discovery::DexSwapEvidence],
    candidates: &mut [Erc20LegCandidate],
) {
    if swaps.is_empty() || candidates.len() < 2 {
        return;
    }
    if candidates.len() >= CASHFLOW_INDEX_MIN_CANDIDATES
        && swaps.len() >= CASHFLOW_SWAP_INDEX_MIN_SWAPS
    {
        match_corroborated_dex_swaps_indexed(swaps, candidates);
        return;
    }
    for &swap in swaps {
        if !swap_has_valid_bounds(swap) {
            continue;
        }
        let Some(out_i) = candidates
            .iter()
            .position(|&cand| swap_matches_outflow(swap, cand))
        else {
            continue;
        };
        let Some(out_c) = candidates.get(out_i).copied() else {
            continue;
        };
        let Some(in_i) = candidates.iter().enumerate().find_map(|(in_i, &in_c)| {
            (in_i != out_i
                && !in_c.suppressed
                && in_c.direction == InteractionDirection::Inflow
                && swap.corroborates_pair(
                    out_c.token,
                    out_c.counterparty,
                    out_c.amount,
                    in_c.token,
                    in_c.counterparty,
                    in_c.amount,
                ))
            .then_some(in_i)
        }) else {
            continue;
        };
        if let Some(slot) = candidates.get_mut(out_i) {
            slot.suppressed = true;
        }
        if let Some(slot) = candidates.get_mut(in_i) {
            slot.suppressed = true;
        }
    }
}

type ColdCheckpointOutcome = (
    SnapshotHeader,
    [u8; 32],
    Known<U256>,
    Vec<DiscoveredPosition>,
);

struct TryJoin2<A, B, F1, F2> {
    f1: std::pin::Pin<Box<F1>>,
    f2: std::pin::Pin<Box<F2>>,
    out1: Option<A>,
    out2: Option<B>,
}

impl<A, B, F1, F2> Future for TryJoin2<A, B, F1, F2>
where
    A: Unpin,
    B: Unpin,
    F1: Future<Output = Result<A, IndexerError>>,
    F2: Future<Output = Result<B, IndexerError>>,
{
    type Output = Result<(A, B), IndexerError>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        if this.out1.is_none()
            && let std::task::Poll::Ready(res) = this.f1.as_mut().poll(cx)
        {
            match res {
                Ok(v) => this.out1 = Some(v),
                Err(e) => return std::task::Poll::Ready(Err(e)),
            }
        }
        if this.out2.is_none()
            && let std::task::Poll::Ready(res) = this.f2.as_mut().poll(cx)
        {
            match res {
                Ok(v) => this.out2 = Some(v),
                Err(e) => return std::task::Poll::Ready(Err(e)),
            }
        }
        if this.out1.is_some()
            && this.out2.is_some()
            && let (Some(a), Some(b)) = (this.out1.take(), this.out2.take())
        {
            return std::task::Poll::Ready(Ok((a, b)));
        }
        std::task::Poll::Pending
    }
}

fn try_join2<A, B, F1, F2>(f1: F1, f2: F2) -> TryJoin2<A, B, F1, F2>
where
    A: Unpin,
    B: Unpin,
    F1: Future<Output = Result<A, IndexerError>>,
    F2: Future<Output = Result<B, IndexerError>>,
{
    TryJoin2 {
        f1: Box::pin(f1),
        f2: Box::pin(f2),
        out1: None,
        out2: None,
    }
}

async fn verify_optional_cached_header(
    client: &ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    header: Option<SnapshotHeader>,
    run_cache: RunHeaderCache,
) -> Result<(Option<SnapshotHeader>, usize), IndexerError> {
    if let Some(hdr) = header {
        let (ok, rpcs) =
            verify_cached_header_with_cache(client, store, chain, hdr, run_cache).await?;
        Ok((ok.then_some(hdr), rpcs))
    } else {
        Ok((None, 0))
    }
}

async fn fetch_optional_oracle_pricing(
    client: &ErpcClient,
    registry: &ContractRegistry,
    mode: CanonicalOraclePricingMode,
    headers: &[SnapshotHeader],
    base_currency: AssetId,
) -> Result<
    (
        Option<HistoricalPricingTable>,
        BTreeMap<u64, AssetBasePrice>,
    ),
    IndexerError,
> {
    match mode {
        CanonicalOraclePricingMode::ManualOnly => Ok((None, BTreeMap::new())),
        CanonicalOraclePricingMode::AaveV3AtCheckpointBlock { base_decimals } => {
            let (report, usd_map) = fetch_canonical_block_pricing_inner(
                client,
                registry,
                headers,
                base_currency,
                base_decimals,
                OracleReorgPolicy::Propagate,
            )
            .await?;
            Ok((Some(report.table), usd_map))
        }
    }
}

impl<'a> ColdCheckpointPlan<'a> {
    fn into_tasks(self) -> impl Iterator<Item = ColdCheckpointTask> + 'a {
        let mut pending = Some((self.headers.into_iter(), self.sweep));
        std::iter::from_fn(move || {
            let (headers, sweep) = pending.as_mut()?;
            let (header, checked) = headers.next()?;
            let footprint = sweep.at_block(header.block_number);
            // The dispatcher can hold an exhausted iterator while an earlier
            // probe stalls. Release the header buffer and cursor's map now.
            if headers.as_slice().is_empty() {
                pending = None;
            }
            let cp_fingerprint = checked.unwrap_or_else(|| {
                compute_checkpoint_probe_fingerprint(
                    self.probe_fingerprint,
                    self.scan_from,
                    &footprint,
                )
            });
            Some(ColdCheckpointTask {
                header,
                footprint,
                cp_fingerprint,
            })
        })
    }
}

/// Keep the task iterator lazy. The dispatcher takes inputs in ledger order
/// as slots open, even when the probes themselves finish out of order.
async fn run_cold_checkpoint_tasks<T, F>(
    tasks: impl Iterator<Item = ColdCheckpointTask> + Send,
    probe: impl FnMut(ColdCheckpointTask) -> F + Send,
) -> Result<Vec<T>, IndexerError>
where
    T: Send,
    F: Future<Output = Result<T, IndexerError>> + Send,
{
    run_bounded_indexed(HISTORY_RPC_CONCURRENCY, tasks.map(probe)).await
}

async fn run_cold_checkpoint_probes(
    client: &ErpcClient,
    spec: &hpm_protocols::discovery::DiscoveryProbeSpec,
    extra_tokens: &[Address],
    plan: Option<ColdCheckpointPlan<'_>>,
) -> Result<Vec<ColdCheckpointOutcome>, IndexerError> {
    let Some(plan) = plan else {
        return Ok(Vec::new());
    };
    run_cold_checkpoint_tasks(plan.into_tasks(), |task| async move {
        let (nat, pos, _failed) = execute_pinned_discovery_probes(
            client,
            &task.header,
            spec,
            &task.footprint,
            extra_tokens,
        )
        .await?;
        Ok((task.header, task.cp_fingerprint, nat, pos))
    })
    .await
}

async fn run_optional_shared_discovery_probes(
    client: &ErpcClient,
    spec: &hpm_protocols::discovery::DiscoveryProbeSpec,
    disc_state: Option<&(&WalletDiscoveryRequest, SnapshotHeader, WalletLogFootprint)>,
) -> Result<Option<(Known<U256>, Vec<DiscoveredPosition>, usize)>, IndexerError> {
    let Some(&(dreq, disc_header, ref disc_fp)) = disc_state else {
        return Ok(None);
    };
    let res = if disc_header.block_number < dreq.to_block {
        let sliced = disc_fp.at_block(disc_header.block_number);
        execute_pinned_discovery_probes(client, &disc_header, spec, &sliced, &dreq.extra_tokens)
            .await?
    } else {
        execute_pinned_discovery_probes(client, &disc_header, spec, disc_fp, &dreq.extra_tokens)
            .await?
    };
    Ok(Some(res))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AnchorRun {
    Cached,
    Extended,
}

async fn verify_cached_anchors(
    client: &ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    cached: &BTreeMap<u64, SnapshotHeader>,
    run_cache: &RunHeaderCache,
) -> Result<bool, IndexerError> {
    verify_anchor_run(client, store, chain, cached, run_cache, AnchorRun::Cached).await
}

/// Live-check sorted schedule anchors, proving successors or cashflow headers. No
/// member enters the run cache until every response passes the batch barrier.
async fn verify_anchor_run(
    client: &ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    cached: &BTreeMap<u64, SnapshotHeader>,
    run_cache: &RunHeaderCache,
    run: AnchorRun,
) -> Result<bool, IndexerError> {
    let headers: Vec<_> = cached.values().copied().collect();
    let verified = match run {
        AnchorRun::Cached => client.verify_headers_canonical(&headers).await,
        AnchorRun::Extended => client.verify_headers_canonical_windowed(&headers).await,
    };
    match verified {
        Ok(()) => {
            for header in headers {
                insert_verified_anchor(store, chain, header, run_cache)?;
            }
            Ok(true)
        }
        Err(err @ (RpcError::ReorgDetected { .. } | RpcError::BlockNotFound { .. })) => {
            // Preserve the invalidation even if the provider changes branch again
            // during recovery. Recheck the original candidates individually, since
            // other cached anchors can still be good on the new canonical branch.
            run_cache.clear();
            let failed = headers.iter().find(|h| match &err {
                RpcError::ReorgDetected { expected, .. } => h.block_hash == *expected,
                RpcError::BlockNotFound { selector, .. } => {
                    selector == &format!("{:?}", BlockNumberOrTag::Number(h.block_number))
                }
                _ => false,
            });
            if let Some(header) = failed.or_else(|| headers.first()) {
                store.invalidate_history_caches_from_block(chain, header.block_number)?;
            }
            // For an extended window, do the ordinary post-invalidation
            // lookup of a missing height first. A persistent null stops us
            // before replaying earlier heights. If it resolves, all other
            // candidates still need to be read again on the new branch.
            if run == AnchorRun::Extended
                && matches!(err, RpcError::BlockNotFound { .. })
                && let Some(header) = failed
            {
                fetch_or_cached_header_with_cache(
                    client,
                    store,
                    chain,
                    header.block_number,
                    run_cache.share(),
                )
                .await?;
            }
            Ok(false)
        }
        Err(err) => Err(IndexerError::Rpc(err)),
    }
}

fn insert_verified_anchor(
    store: &IndexerStore,
    chain: Chain,
    header: SnapshotHeader,
    run_cache: &RunHeaderCache,
) -> Result<(), IndexerError> {
    if let Err(err) = run_cache.insert_checked(header, CacheOrigin::RedbCache) {
        store.invalidate_history_caches_from_block(chain, header.block_number.saturating_sub(1))?;
        return Err(IndexerError::Rpc(err));
    }
    Ok(())
}

async fn verify_cached_header_with_cache(
    client: &ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    header: SnapshotHeader,
    run_cache: RunHeaderCache,
) -> Result<(bool, usize), IndexerError> {
    if run_cache.is_verified(&header) {
        return Ok((true, 0));
    }
    match client.verify_header_canonical(&header).await {
        Ok(()) => {
            insert_verified_anchor(store, chain, header, &run_cache)?;
            Ok((true, 1))
        }
        Err(RpcError::ReorgDetected { .. } | RpcError::BlockNotFound { .. }) => {
            // Clear the entire per-run verified cache and pending batch writes so no earlier
            // pre-reorg fork anchor can be served or flushed if the reorg extends deeper than
            // `header.block_number`.
            run_cache.clear();
            store.invalidate_history_caches_from_block(chain, header.block_number)?;
            Ok((false, 1))
        }
        Err(err) => Err(IndexerError::Rpc(err)),
    }
}

// A gateway can serialize members within each POST while serving many
// simultaneous requests. Batch a newly exposed suffix only if the first
// wave of ordinary reads showed queuing across several groups of responses.
fn cashflow_reads_queued(times: &mut [std::time::Duration]) -> bool {
    times.sort_unstable();
    let quarter = HISTORY_RPC_CONCURRENCY / 4;
    matches!(
        (times.get(quarter - 1), times.get(HISTORY_RPC_CONCURRENCY - quarter)),
        (Some(early), Some(late)) if !early.is_zero() && *late >= early.saturating_mul(3)
    )
}

async fn check_cashflow_prefix(
    client: &ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    blocks: &BTreeSet<u64>,
    run_cache: &RunHeaderCache,
) -> Result<bool, IndexerError> {
    let Some(&next) = blocks.iter().nth(HISTORY_RPC_CONCURRENCY) else {
        return Ok(false);
    };
    let wave = || blocks.iter().take(HISTORY_RPC_CONCURRENCY);
    if store.get_cached_block_header(chain, next)?.is_none()
        || wave().any(|&height| run_cache.get(height).is_some())
    {
        return Ok(false);
    }
    let start = std::time::Instant::now();
    let mut times = run_bounded_indexed(
        HISTORY_RPC_CONCURRENCY,
        wave().map(|&height| async move {
            fetch_or_cached_header_with_cache(client, store, chain, height, run_cache.share())
                .await?;
            Ok(start.elapsed())
        }),
    )
    .await?;
    Ok(cashflow_reads_queued(&mut times))
}

async fn fetch_cashflow_headers(
    client: &ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    blocks: BTreeSet<u64>,
    run_cache: &RunHeaderCache,
) -> Result<Vec<SnapshotHeader>, IndexerError> {
    // Repeated and rolling histories can begin with a long cached run.
    // When extending backwards, the first few transfers may be cold
    // even though the previous report cached the rest of the window.
    // Keep staging bounded independently of the number of transfers.
    if blocks.len() > 2 * HISTORY_RPC_CONCURRENCY && client.is_json_rpc_batch_supported(chain) {
        let mut cached = BTreeMap::new();
        let mut run = AnchorRun::Cached;
        for &block in &blocks {
            if run_cache.get(block).is_some() {
                continue;
            }
            let Some(header) = store.get_cached_block_header(chain, block)? else {
                if Some(&block) == blocks.first()
                    && blocks.len() > 4 * HISTORY_RPC_CONCURRENCY
                    && check_cashflow_prefix(client, store, chain, &blocks, run_cache).await?
                {
                    run = AnchorRun::Extended;
                    continue;
                }
                break;
            };
            cached.insert(block, header);
            if cached.len() == 1024 {
                let verified =
                    verify_anchor_run(client, store, chain, &cached, run_cache, run).await?;
                cached.clear();
                if !verified || !client.is_json_rpc_batch_supported(chain) {
                    break;
                }
            }
        }
        if cached.len() > 2 * HISTORY_RPC_CONCURRENCY {
            verify_anchor_run(client, store, chain, &cached, run_cache, run).await?;
        }
    }

    // Revisit every height. Verified headers are now run-cache hits. On a
    // mismatch, the cleared cache and invalidated suffix force fresh reads.
    run_bounded_indexed(
        HISTORY_RPC_CONCURRENCY,
        blocks.into_iter().map(|blk| {
            let rc = run_cache.share();
            async move {
                let (hdr, _, _) =
                    fetch_or_cached_header_with_cache(client, store, chain, blk, rc).await?;
                Ok(hdr)
            }
        }),
    )
    .await
}

async fn fetch_or_cached_header_with_cache(
    client: &ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    block_number: u64,
    run_cache: RunHeaderCache,
) -> Result<(SnapshotHeader, usize, bool), IndexerError> {
    if let Some((hdr, origin)) = run_cache.get_with_origin(block_number) {
        return Ok((hdr, 0, origin == CacheOrigin::RpcArchive));
    }
    let mut rpc_calls_used: usize = 0;
    if let Some(cached) = store.get_cached_block_header(chain, block_number)? {
        let (ok, rpcs) =
            verify_cached_header_with_cache(client, store, chain, cached, run_cache.share())
                .await?;
        rpc_calls_used = rpc_calls_used.saturating_add(rpcs);
        if ok {
            return Ok((cached, rpc_calls_used, false));
        }
    }
    rpc_calls_used = rpc_calls_used.saturating_add(1);
    let hdr = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Number(block_number))
        .await?;
    if let Err(reorg_err) = run_cache.insert_checked(hdr, CacheOrigin::RpcArchive) {
        store.invalidate_history_caches_from_block(chain, block_number.saturating_sub(1))?;
        return Err(IndexerError::Rpc(reorg_err));
    }
    run_cache.record_pending_header(hdr);
    Ok((hdr, rpc_calls_used, true))
}

fn lookup_effective_price(
    fetched: Option<&HistoricalPricingTable>,
    fallback: &HistoricalPricingTable,
    block_number: u64,
    asset: Address,
) -> Known<AssetBasePrice> {
    if let Some(canonical) = fetched {
        let quote = canonical.price_at(block_number, asset);
        if !matches!(quote, Known::Unknown(UnknownReason::MissingOraclePrice)) {
            return quote;
        }
    }
    fallback.price_at(block_number, asset)
}

fn expand_cadence_timestamps(
    from_ts: u64,
    to_ts: u64,
    cadence: &CheckpointCadence,
) -> Result<Vec<u64>, IndexerError> {
    let cap = validate_cadence_and_count(from_ts, to_ts, cadence)?;
    match cadence {
        CheckpointCadence::ExplicitTimestamps(ts_list) => {
            let mut filtered: Vec<u64> = ts_list
                .iter()
                .copied()
                .filter(|&t| t >= from_ts && t <= to_ts)
                .collect();
            filtered.sort_unstable();
            filtered.dedup();
            Ok(filtered)
        }
        CheckpointCadence::Hourly
        | CheckpointCadence::Daily
        | CheckpointCadence::Weekly
        | CheckpointCadence::CustomIntervalSecs(_) => {
            let step = match cadence {
                CheckpointCadence::Hourly => 3_600u64,
                CheckpointCadence::Daily => 86_400u64,
                CheckpointCadence::Weekly => 604_800u64,
                CheckpointCadence::CustomIntervalSecs(s) => *s,
                CheckpointCadence::ExplicitTimestamps(_) => MIN_CADENCE_SECS,
            };
            let mut out = Vec::with_capacity(cap);
            let mut cur = from_ts;
            while cur <= to_ts {
                out.push(cur);
                match cur.checked_add(step) {
                    Some(next) if next > cur => cur = next,
                    _ => break,
                }
            }
            if out.last().copied() != Some(to_ts) {
                out.push(to_ts);
            }
            Ok(out)
        }
    }
}

fn pow10_u256(decimals: u8) -> U256 {
    let exp = u32::from(decimals.min(38));
    U256::from(10u64).pow(U256::from(exp))
}

fn value_quantity_with_price(quantity: Known<U256>, price: Known<AssetBasePrice>) -> Known<U256> {
    quantity.and_then(|qty| {
        if qty.is_zero() {
            return Known::Known(U256::ZERO);
        }
        price.and_then(|p| {
            let wad = U256::from(1_000_000_000_000_000_000u128);
            let Some(denom) = pow10_u256(p.decimals).checked_mul(wad) else {
                return Known::Unavailable(UnavailableReason::MissingWitness);
            };
            // Exact dimensional valuation: floor(qty * price_base_e18 / (10^decimals * 1e18)).
            checked_mul_div_u256_val(qty, p.price_base_e18, denom, Rounding::Down).map_or(
                Known::Unavailable(UnavailableReason::MissingWitness),
                Known::Known,
            )
        })
    })
}

const fn dup_known_u256(val: &Known<U256>) -> Known<U256> {
    ArchivedKnownU256::from_known(val).into_known()
}

fn scale_by_exchange_rate(qty: Known<U256>, rate: Option<&Known<U256>>) -> Known<U256> {
    let Some(rate_k) = rate else {
        return qty;
    };
    qty.and_then(|shares| {
        if shares.is_zero() {
            return Known::Known(U256::ZERO);
        }
        dup_known_u256(rate_k).and_then(|r| {
            let wad = U256::from(1_000_000_000_000_000_000u128);
            checked_mul_div_u256_val(shares, r, wad, Rounding::Down).map_or(
                Known::Unavailable(UnavailableReason::MissingWitness),
                Known::Known,
            )
        })
    })
}

const fn propagate_lending_detail_status(
    detail: Option<&Known<LendingAccountObservation>>,
) -> Option<Known<U256>> {
    match detail {
        Some(Known::Unavailable(r)) => Some(Known::Unavailable(match r {
            UnavailableReason::RpcTimeout => UnavailableReason::RpcTimeout,
            UnavailableReason::ArchiveUnavailable => UnavailableReason::ArchiveUnavailable,
            UnavailableReason::ViewCallReverted => UnavailableReason::ViewCallReverted,
            _ => UnavailableReason::MissingWitness,
        })),
        Some(Known::Unknown(r)) => Some(Known::Unknown(match r {
            UnknownReason::UnboundInput => UnknownReason::UnboundInput,
            UnknownReason::MissingOraclePrice => UnknownReason::MissingOraclePrice,
            _ => UnknownReason::NotYetObserved,
        })),
        Some(Known::Unsupported(r)) => Some(Known::Unsupported(match r {
            UnsupportedReason::ChainUnsupported => UnsupportedReason::ChainUnsupported,
            _ => UnsupportedReason::ProtocolUnsupported,
        })),
        _ => None,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "exhaustive honest valuation across all 9 DiscoveredPositionKind archetypes"
)]
fn compute_position_value_base(
    pos: &DiscoveredPosition,
    price: Known<AssetBasePrice>,
    usd_e8_price: Option<AssetBasePrice>,
) -> Known<U256> {
    match pos.kind {
        // CLMM NFTs carry virtual liquidity `L` (or NFPM token count), NEVER a fungible token
        // amount priceable by `price(nfpm_address)`! Only closed zero-balance NFTs value as 0.
        DiscoveredPositionKind::ClmmNft => {
            if let Some(Known::Unavailable(r)) = &pos.clmm_detail {
                return Known::Unavailable(match r {
                    UnavailableReason::RpcTimeout => UnavailableReason::RpcTimeout,
                    UnavailableReason::ArchiveUnavailable => UnavailableReason::ArchiveUnavailable,
                    UnavailableReason::ViewCallReverted => UnavailableReason::ViewCallReverted,
                    _ => UnavailableReason::MissingWitness,
                });
            }
            dup_known_u256(&pos.balance_or_shares).and_then(|qty| {
                let no_fees = !matches!(
                    pos.clmm_detail,
                    Some(Known::Known(c)) if c.tokens_owed0 > 0 || c.tokens_owed1 > 0
                );
                if pos.status == PositionActivityStatus::HistoricalClosed
                    && qty.is_zero()
                    && no_fees
                {
                    Known::Known(U256::ZERO)
                } else {
                    Known::Unsupported(UnsupportedReason::ProtocolUnsupported)
                }
            })
        }

        // LendingAccount:
        // - Aave v3 `getUserAccountData` returns USD-e8 (`1e8 = $1.00`).
        // - Aave v4 `Spoke.getUserAccountData` (after `total_debt_value_unscaled_ceil()`) returns
        //   both collateral and debt in Aave v4 Value units (`SpokeUtils.toValue`: `1e26 = $1.00`,
        //   i.e. 26 decimals = 1e18 finer than USD-e8).
        //   Both convert directly via canonical `usd_e8_price`, NEVER via `price(pool_address)`!
        // - Moonwell Comptroller `getAccountLiquidity` returns borrow capacity / shortfall (NOT
        //   net collateral equity): return `Known::Unsupported` when non-zero!
        DiscoveredPositionKind::LendingAccount => {
            const AAVE_V4_VALUE_DECIMALS: u8 = 26;

            if let Some(err) = propagate_lending_detail_status(pos.lending_detail.as_ref()) {
                return err;
            }
            if matches!(pos.protocol, ProtocolId::AaveV3 | ProtocolId::AaveV4) {
                let coll = dup_known_u256(&pos.balance_or_shares);
                let debt = pos
                    .debt_amount
                    .as_ref()
                    .map_or(Known::Known(U256::ZERO), dup_known_u256);
                let net_usd_units = coll.and_then(|c| {
                    debt.and_then(|d| {
                        if c.is_zero() && d.is_zero() {
                            Known::Known(U256::ZERO)
                        } else if d > c {
                            Known::Unsupported(UnsupportedReason::ProtocolUnsupported)
                        } else {
                            Known::Known(c.saturating_sub(d))
                        }
                    })
                });
                let usd_price =
                    usd_e8_price.map_or(Known::Unknown(UnknownReason::MissingOraclePrice), |p| {
                        let price = if pos.protocol == ProtocolId::AaveV4 {
                            AssetBasePrice {
                                decimals: AAVE_V4_VALUE_DECIMALS,
                                price_base_e18: p.price_base_e18,
                            }
                        } else {
                            p
                        };
                        Known::Known(price)
                    });
                return value_quantity_with_price(net_usd_units, usd_price);
            }
            // Non-Aave LendingAccount (e.g. Moonwell Comptroller): borrow capacity != net equity!
            if matches!(
                pos.balance_or_shares,
                Known::Unavailable(_) | Known::Unknown(_)
            ) {
                return dup_known_u256(&pos.balance_or_shares);
            }
            let is_zero = matches!(
                pos.lending_detail,
                Some(Known::Known(l))
                    if l.total_collateral_base.is_zero()
                        && l.total_debt_base.is_zero()
                        && l.available_borrows_base.is_zero()
            ) || (pos.lending_detail.is_none()
                && matches!(pos.balance_or_shares, Known::Known(v) if v.is_zero())
                && pos
                    .debt_amount
                    .as_ref()
                    .is_none_or(|d| matches!(d, Known::Known(v) if v.is_zero())));
            if is_zero {
                Known::Known(U256::ZERO)
            } else {
                Known::Unsupported(UnsupportedReason::ProtocolUnsupported)
            }
        }

        // Morpho Blue `position(marketId, user)` returns `(supplyShares, borrowShares, collateral)`
        // across distinct loan & collateral assets + share indexes: never drop collateral or ignore
        // borrow shares, and never fabricate a value from `price(morpho_singleton)`!
        DiscoveredPositionKind::MorphoMarket => {
            if let Some(err) = propagate_lending_detail_status(pos.lending_detail.as_ref()) {
                return err;
            }
            let supply = dup_known_u256(&pos.balance_or_shares);
            let borrow = pos
                .debt_amount
                .as_ref()
                .map_or(Known::Known(U256::ZERO), dup_known_u256);
            let collateral = match pos.lending_detail {
                Some(Known::Known(l)) => l.total_collateral_base,
                _ => U256::ZERO,
            };
            supply.and_then(|s| {
                borrow.and_then(|b| {
                    if s.is_zero() && b.is_zero() && collateral.is_zero() {
                        Known::Known(U256::ZERO)
                    } else {
                        Known::Unsupported(UnsupportedReason::ProtocolUnsupported)
                    }
                })
            })
        }

        // LendingMarket (e.g. Moonwell mToken, Aave single reserve): scale shares by
        // `exchange_rate_e18` if present, deduct `debt_amount` monotonically, and NEVER report a
        // borrow-only / net-debt position as `Known(0)`!
        DiscoveredPositionKind::LendingMarket => {
            let gross_coll = scale_by_exchange_rate(
                dup_known_u256(&pos.balance_or_shares),
                pos.exchange_rate_e18.as_ref(),
            );
            let net_qty = if let Some(debt) = &pos.debt_amount {
                gross_coll.and_then(|coll| {
                    dup_known_u256(debt).and_then(|d| {
                        if d > coll {
                            Known::Unsupported(UnsupportedReason::ProtocolUnsupported)
                        } else {
                            Known::Known(coll.saturating_sub(d))
                        }
                    })
                })
            } else {
                gross_coll
            };
            value_quantity_with_price(net_qty, price)
        }

        // StakedGauge: value staked LP/tokens AND never silently drop non-zero/unverified
        // `claimable_rewards` (which accrue in a separate incentive token)!
        DiscoveredPositionKind::StakedGauge => {
            if let Some(rew) = &pos.claimable_rewards {
                match dup_known_u256(rew) {
                    Known::Known(v) if !v.is_zero() => {
                        return Known::Unknown(UnknownReason::MissingOraclePrice);
                    }
                    Known::Stale { value, .. } if !value.is_zero() => {
                        return Known::Unknown(UnknownReason::MissingOraclePrice);
                    }
                    Known::Unavailable(r) => return Known::Unavailable(r),
                    Known::Unknown(r) => return Known::Unknown(r),
                    Known::Unsupported(r) => return Known::Unsupported(r),
                    _ => {}
                }
            }
            let gross_qty = scale_by_exchange_rate(
                dup_known_u256(&pos.balance_or_shares),
                pos.exchange_rate_e18.as_ref(),
            );
            value_quantity_with_price(gross_qty, price)
        }

        // VaultShares, TokenBalance (incl. wstETH/Curve LP with exchange_rate_e18), YieldToken,
        // and MakinaVault: apply `exchange_rate_e18` consistently whenever present!
        DiscoveredPositionKind::VaultShares
        | DiscoveredPositionKind::TokenBalance
        | DiscoveredPositionKind::YieldToken
        | DiscoveredPositionKind::MakinaVault => {
            let gross_qty = scale_by_exchange_rate(
                dup_known_u256(&pos.balance_or_shares),
                pos.exchange_rate_e18.as_ref(),
            );
            value_quantity_with_price(gross_qty, price)
        }
    }
}

fn aggregate_checkpoint_mark(
    native_balance: &Known<U256>,
    native_value_base: &Known<U256>,
    balances: &[HistoricalBalanceEntry],
) -> (Known<U256>, ValuationCompleteness) {
    let mut sum = U256::ZERO;
    let mut worst_stale: Option<(UnixMs, u64)> = None;
    let mut first_unavailable: Option<UnavailableReason> = None;
    let mut first_unknown: Option<UnknownReason> = None;
    let mut valued_count: usize = 0;
    let mut missing_count: usize = 0;

    // Inspect native balance contribution (only requires pricing if balance > 0).
    let native_needs_price = !matches!(native_balance, Known::Known(v) if v.is_zero());
    if native_needs_price {
        accumulate_known_value(
            native_value_base,
            &mut sum,
            &mut worst_stale,
            &mut first_unavailable,
            &mut first_unknown,
            &mut valued_count,
            &mut missing_count,
        );
    }

    for entry in balances {
        // Closed zero-balance positions do not require pricing.
        if entry.status == PositionActivityStatus::HistoricalClosed
            && matches!(entry.quantity, Known::Known(v) if v.is_zero())
        {
            continue;
        }
        accumulate_known_value(
            &entry.value_base,
            &mut sum,
            &mut worst_stale,
            &mut first_unavailable,
            &mut first_unknown,
            &mut valued_count,
            &mut missing_count,
        );
    }

    if let Some(reason) = first_unavailable {
        let comp = if valued_count > 0 {
            ValuationCompleteness::Partial
        } else {
            ValuationCompleteness::Unavailable
        };
        return (Known::Unavailable(reason), comp);
    }

    if let Some(reason) = first_unknown {
        let comp = if valued_count > 0 {
            ValuationCompleteness::Partial
        } else {
            ValuationCompleteness::Unavailable
        };
        return (Known::Unknown(reason), comp);
    }

    let total = match worst_stale {
        Some((observed_at, older_than_blocks)) => Known::Stale {
            value: sum,
            observed_at,
            older_than_blocks,
        },
        None => Known::Known(sum),
    };
    let completeness = if missing_count == 0 {
        ValuationCompleteness::Complete
    } else if valued_count > 0 {
        ValuationCompleteness::Partial
    } else {
        ValuationCompleteness::Unavailable
    };
    (total, completeness)
}

fn accumulate_known_value(
    val: &Known<U256>,
    sum: &mut U256,
    worst_stale: &mut Option<(UnixMs, u64)>,
    first_unavailable: &mut Option<UnavailableReason>,
    first_unknown: &mut Option<UnknownReason>,
    valued_count: &mut usize,
    missing_count: &mut usize,
) {
    match val {
        Known::Known(v) => {
            *sum = sum.saturating_add(*v);
            *valued_count = valued_count.saturating_add(1);
        }
        Known::Stale {
            value,
            observed_at,
            older_than_blocks,
        } => {
            *sum = sum.saturating_add(*value);
            *valued_count = valued_count.saturating_add(1);
            *worst_stale = Some(match *worst_stale {
                Some((t, age)) => (UnixMs(t.0.min(observed_at.0)), age.max(*older_than_blocks)),
                None => (*observed_at, *older_than_blocks),
            });
        }
        Known::Unavailable(r) => {
            if first_unavailable.is_none() {
                *first_unavailable = Some(r.clone());
            }
            *missing_count = missing_count.saturating_add(1);
        }
        Known::Unknown(r) => {
            if first_unknown.is_none() {
                *first_unknown = Some(r.clone());
            }
            *missing_count = missing_count.saturating_add(1);
        }
        Known::Unsupported(_) => {
            if first_unknown.is_none() {
                *first_unknown = Some(UnknownReason::NotYetObserved);
            }
            *missing_count = missing_count.saturating_add(1);
        }
    }
}

const fn is_rpc_timeout<T>(val: &Known<T>) -> bool {
    matches!(val, Known::Unavailable(UnavailableReason::RpcTimeout))
}

fn should_cache_checkpoint(native: &Known<U256>, positions: &[DiscoveredPosition]) -> bool {
    // Do NOT cache transient RPC timeouts permanently on ANY balance/debt/reward/rate/detail field!
    if is_rpc_timeout(native) {
        return false;
    }
    !positions.iter().any(|p| {
        is_rpc_timeout(&p.balance_or_shares)
            || p.debt_amount.as_ref().is_some_and(is_rpc_timeout)
            || p.claimable_rewards.as_ref().is_some_and(is_rpc_timeout)
            || p.exchange_rate_e18.as_ref().is_some_and(is_rpc_timeout)
            || p.clmm_detail.as_ref().is_some_and(is_rpc_timeout)
            || p.lending_detail.as_ref().is_some_and(is_rpc_timeout)
    })
}

/// Compact `rkyv`-archived representation of a settled historical checkpoint persisted in `redb`.
#[derive(Archive, RkyvSerialize, RkyvDeserialize)]
struct CachedCheckpointPayload {
    block_hash: [u8; 32],
    probe_fingerprint: [u8; 32],
    native_balance: ArchivedKnownU256,
    positions: Vec<CachedPositionPayload>,
}

#[derive(Archive, RkyvSerialize, RkyvDeserialize)]
enum ArchivedKnownU256 {
    Known([u8; 32]),
    Stale {
        bytes: [u8; 32],
        observed_at_ms: u64,
        older_than_blocks: u64,
    },
    UnknownUnboundInput,
    UnknownNotYetObserved,
    UnknownMissingOraclePrice,
    UnsupportedProtocol,
    UnsupportedChain,
    UnavailableRpcTimeout,
    UnavailableArchive,
    UnavailableReverted,
    UnavailableMissingWitness,
}

#[derive(Archive, RkyvSerialize, RkyvDeserialize)]
struct CachedPositionPayload {
    contract: [u8; 20],
    protocol_discriminant: u16,
    kind_discriminant: u8,
    status_discriminant: u8,
    yield_discriminant: u8,
    balance_or_shares: ArchivedKnownU256,
    debt_amount: Option<ArchivedKnownU256>,
    claimable_rewards: Option<ArchivedKnownU256>,
    exchange_rate_e18: Option<ArchivedKnownU256>,
    lending_collateral_bytes: Option<[u8; 32]>,
    lending_available_bytes: Option<[u8; 32]>,
    first_seen_block: Option<u64>,
    last_seen_block: Option<u64>,
}

impl ArchivedKnownU256 {
    const fn from_known(val: &Known<U256>) -> Self {
        match val {
            Known::Known(v) => Self::Known(v.to_be_bytes::<32>()),
            Known::Stale {
                value,
                observed_at,
                older_than_blocks,
            } => Self::Stale {
                bytes: value.to_be_bytes::<32>(),
                observed_at_ms: observed_at.0,
                older_than_blocks: *older_than_blocks,
            },
            Known::Unknown(UnknownReason::UnboundInput) => Self::UnknownUnboundInput,
            Known::Unknown(UnknownReason::MissingOraclePrice) => Self::UnknownMissingOraclePrice,
            Known::Unknown(_) => Self::UnknownNotYetObserved,
            Known::Unsupported(UnsupportedReason::ChainUnsupported) => Self::UnsupportedChain,
            Known::Unsupported(_) => Self::UnsupportedProtocol,
            Known::Unavailable(UnavailableReason::RpcTimeout) => Self::UnavailableRpcTimeout,
            Known::Unavailable(UnavailableReason::ArchiveUnavailable) => Self::UnavailableArchive,
            Known::Unavailable(UnavailableReason::ViewCallReverted) => Self::UnavailableReverted,
            Known::Unavailable(_) => Self::UnavailableMissingWitness,
        }
    }

    const fn into_known(self) -> Known<U256> {
        match self {
            Self::Known(bytes) => Known::Known(U256::from_be_bytes(bytes)),
            Self::Stale {
                bytes,
                observed_at_ms,
                older_than_blocks,
            } => Known::Stale {
                value: U256::from_be_bytes(bytes),
                observed_at: UnixMs(observed_at_ms),
                older_than_blocks,
            },
            Self::UnknownUnboundInput => Known::Unknown(UnknownReason::UnboundInput),
            Self::UnknownNotYetObserved => Known::Unknown(UnknownReason::NotYetObserved),
            Self::UnknownMissingOraclePrice => Known::Unknown(UnknownReason::MissingOraclePrice),
            Self::UnsupportedProtocol => Known::Unsupported(UnsupportedReason::ProtocolUnsupported),
            Self::UnsupportedChain => Known::Unsupported(UnsupportedReason::ChainUnsupported),
            Self::UnavailableRpcTimeout => Known::Unavailable(UnavailableReason::RpcTimeout),
            Self::UnavailableArchive => Known::Unavailable(UnavailableReason::ArchiveUnavailable),
            Self::UnavailableReverted => Known::Unavailable(UnavailableReason::ViewCallReverted),
            Self::UnavailableMissingWitness => {
                Known::Unavailable(UnavailableReason::MissingWitness)
            }
        }
    }
}

impl CachedCheckpointPayload {
    fn from_runtime(
        header: &SnapshotHeader,
        probe_fingerprint: [u8; 32],
        native: &Known<U256>,
        positions: &[DiscoveredPosition],
    ) -> Self {
        let cached_positions = positions
            .iter()
            .map(|p| CachedPositionPayload {
                contract: p.contract.into_array(),
                protocol_discriminant: protocol_to_u16(p.protocol),
                kind_discriminant: pos_kind_to_u8(p.kind),
                status_discriminant: status_to_u8(p.status),
                yield_discriminant: yield_to_u8(p.yield_tag),
                balance_or_shares: ArchivedKnownU256::from_known(&p.balance_or_shares),
                debt_amount: p.debt_amount.as_ref().map(ArchivedKnownU256::from_known),
                claimable_rewards: p
                    .claimable_rewards
                    .as_ref()
                    .map(ArchivedKnownU256::from_known),
                exchange_rate_e18: p
                    .exchange_rate_e18
                    .as_ref()
                    .map(ArchivedKnownU256::from_known),
                lending_collateral_bytes: match p.lending_detail {
                    Some(Known::Known(l)) => Some(l.total_collateral_base.to_be_bytes::<32>()),
                    _ => None,
                },
                lending_available_bytes: match p.lending_detail {
                    Some(Known::Known(l)) => Some(l.available_borrows_base.to_be_bytes::<32>()),
                    _ => None,
                },
                first_seen_block: p.first_seen_block,
                last_seen_block: p.last_seen_block,
            })
            .collect();
        Self {
            block_hash: header.block_hash.0,
            probe_fingerprint,
            native_balance: ArchivedKnownU256::from_known(native),
            positions: cached_positions,
        }
    }

    fn into_runtime(self) -> (Known<U256>, Vec<DiscoveredPosition>) {
        let nat = self.native_balance.into_known();
        let positions = self
            .positions
            .into_iter()
            .map(|p| {
                let debt_amount = p.debt_amount.map(ArchivedKnownU256::into_known);
                let lending_detail = match (p.lending_collateral_bytes, p.lending_available_bytes) {
                    (Some(coll), Some(avail)) => {
                        let debt_val = match debt_amount {
                            Some(Known::Known(d)) => d,
                            _ => U256::ZERO,
                        };
                        Some(Known::Known(LendingAccountObservation {
                            total_collateral_base: U256::from_be_bytes(coll),
                            total_debt_base: debt_val,
                            available_borrows_base: U256::from_be_bytes(avail),
                            health_factor_wad: if debt_val.is_zero() {
                                U256::MAX
                            } else {
                                U256::ZERO
                            },
                        }))
                    }
                    _ => None,
                };
                DiscoveredPosition {
                    protocol: u16_to_protocol(p.protocol_discriminant),
                    contract: Address::new(p.contract),
                    kind: u8_to_pos_kind(p.kind_discriminant),
                    status: u8_to_status(p.status_discriminant),
                    balance_or_shares: p.balance_or_shares.into_known(),
                    debt_amount,
                    claimable_rewards: p.claimable_rewards.map(ArchivedKnownU256::into_known),
                    exchange_rate_e18: p.exchange_rate_e18.map(ArchivedKnownU256::into_known),
                    clmm_detail: None,
                    lending_detail,
                    yield_tag: u8_to_yield(p.yield_discriminant),
                    first_seen_block: p.first_seen_block,
                    last_seen_block: p.last_seen_block,
                }
            })
            .collect();
        (nat, positions)
    }
}

fn compute_history_probe_fingerprint(
    protocols: &[ProtocolId],
    extra_tokens: &[Address],
) -> [u8; 32] {
    let mut proto_ids: Vec<u16> = protocols.iter().map(|&p| protocol_to_u16(p)).collect();
    proto_ids.sort_unstable();
    proto_ids.dedup();
    let mut sorted_tokens: Vec<Address> = extra_tokens.to_vec();
    sorted_tokens.sort_unstable();
    sorted_tokens.dedup();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"hpm.indexer.checkpoint.v2");
    for pid in proto_ids {
        hasher.update(&pid.to_le_bytes());
    }
    hasher.update(&[0xff]);
    for tok in sorted_tokens {
        hasher.update(tok.as_slice());
    }
    *hasher.finalize().as_bytes()
}

/// Binds the per-checkpoint cache fingerprint to `scan_from` AND the exact sorted checkpoint log
/// footprint (`touched_contracts`, `nft_holdings`) so a wider lookback query NEVER receives a
/// stale incomplete cache hit produced by a narrower earlier scan!
fn compute_checkpoint_probe_fingerprint(
    base_probe_fingerprint: [u8; 32],
    scan_from: u64,
    cp_footprint: &WalletLogFootprint,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"hpm.indexer.checkpoint.footprint.v2");
    hasher.update(&base_probe_fingerprint);
    hasher.update(&scan_from.to_le_bytes());
    hasher.update(&[0xfe]);
    for &addr in cp_footprint.touched_contracts.keys() {
        hasher.update(addr.as_slice());
    }
    hasher.update(&[0xfd]);
    for (&(nfpm, token_id), &(_, held_now, _, _)) in &cp_footprint.nft_holdings {
        hasher.update(nfpm.as_slice());
        hasher.update(&token_id.to_be_bytes::<32>());
        hasher.update(&[u8::from(held_now)]);
    }
    *hasher.finalize().as_bytes()
}

fn decode_cached_checkpoint(raw: &[u8]) -> Result<CachedCheckpointPayload, IndexerError> {
    let mut aligned = AlignedVec::<16>::with_capacity(raw.len());
    aligned.extend_from_slice(raw);
    rkyv::from_bytes::<CachedCheckpointPayload, RkyvError>(aligned.as_slice())
        .map_err(|e| IndexerError::Archive(Cow::Owned(format!("decode cached checkpoint: {e}"))))
}

fn protocol_to_u16(protocol: ProtocolId) -> u16 {
    for (idx, &p) in hpm_protocols::ALL_PROTOCOLS.iter().enumerate() {
        if p == protocol {
            return u16::try_from(idx).unwrap_or(0);
        }
    }
    0
}

fn u16_to_protocol(idx: u16) -> ProtocolId {
    hpm_protocols::ALL_PROTOCOLS
        .get(usize::from(idx))
        .copied()
        .unwrap_or(ProtocolId::Weth)
}

const fn pos_kind_to_u8(kind: DiscoveredPositionKind) -> u8 {
    match kind {
        DiscoveredPositionKind::TokenBalance => 0,
        DiscoveredPositionKind::VaultShares => 1,
        DiscoveredPositionKind::ClmmNft => 2,
        DiscoveredPositionKind::LendingAccount => 3,
        DiscoveredPositionKind::LendingMarket => 4,
        DiscoveredPositionKind::StakedGauge => 5,
        DiscoveredPositionKind::YieldToken => 6,
        DiscoveredPositionKind::MakinaVault => 7,
        DiscoveredPositionKind::MorphoMarket => 8,
    }
}

const fn u8_to_pos_kind(v: u8) -> DiscoveredPositionKind {
    match v {
        1 => DiscoveredPositionKind::VaultShares,
        2 => DiscoveredPositionKind::ClmmNft,
        3 => DiscoveredPositionKind::LendingAccount,
        4 => DiscoveredPositionKind::LendingMarket,
        5 => DiscoveredPositionKind::StakedGauge,
        6 => DiscoveredPositionKind::YieldToken,
        7 => DiscoveredPositionKind::MakinaVault,
        8 => DiscoveredPositionKind::MorphoMarket,
        _ => DiscoveredPositionKind::TokenBalance,
    }
}

const fn status_to_u8(s: PositionActivityStatus) -> u8 {
    match s {
        PositionActivityStatus::Active => 0,
        PositionActivityStatus::HistoricalClosed => 1,
        PositionActivityStatus::Unverified => 2,
    }
}

const fn u8_to_status(v: u8) -> PositionActivityStatus {
    match v {
        1 => PositionActivityStatus::HistoricalClosed,
        2 => PositionActivityStatus::Unverified,
        _ => PositionActivityStatus::Active,
    }
}

const fn yield_to_u8(y: YieldComponentKind) -> u8 {
    match y {
        YieldComponentKind::Principal => 0,
        YieldComponentKind::NativeYield => 1,
        YieldComponentKind::SwapFees => 2,
        YieldComponentKind::IncentiveEmissions => 3,
        YieldComponentKind::BorrowInterestPaid => 4,
        YieldComponentKind::ProtocolFeesPaid => 5,
        YieldComponentKind::GasFeesPaid => 6,
        YieldComponentKind::PriceMoveAndIl => 7,
    }
}

const fn u8_to_yield(v: u8) -> YieldComponentKind {
    match v {
        1 => YieldComponentKind::NativeYield,
        2 => YieldComponentKind::SwapFees,
        3 => YieldComponentKind::IncentiveEmissions,
        4 => YieldComponentKind::BorrowInterestPaid,
        5 => YieldComponentKind::ProtocolFeesPaid,
        6 => YieldComponentKind::GasFeesPaid,
        7 => YieldComponentKind::PriceMoveAndIl,
        _ => YieldComponentKind::Principal,
    }
}

// Re-export classify helper for tests verifying honest RPC unavailable mapping.
#[doc(hidden)]
#[must_use]
pub fn classify_archive_error(err: &RpcError) -> UnavailableReason {
    err.unavailable_reason()
        .unwrap_or(UnavailableReason::RpcTimeout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{
        ClmmPositionObservation, DexSwapEvidence, LendingAccountObservation, ProtocolLifecycleLeg,
        TransferCounterpartyMeta,
    };

    #[test]
    fn require_sustained_queuing_before_batching_cashflows_after_a_miss() {
        use std::time::Duration;

        let mut parallel = [Duration::from_millis(10); HISTORY_RPC_CONCURRENCY];
        *parallel.last_mut().unwrap() = Duration::from_secs(1);
        assert!(!cashflow_reads_queued(&mut parallel));

        let mut limited = (0..HISTORY_RPC_CONCURRENCY)
            .rev()
            .map(|slot| Duration::from_millis(u64::try_from(slot / 2 + 1).unwrap() * 10))
            .collect::<Vec<_>>();
        assert!(cashflow_reads_queued(&mut limited));
    }

    fn test_addr(tag: u64) -> Address {
        let mut bytes = [0u8; 20];
        let b = tag.to_be_bytes();
        if let Some(tail) = bytes.get_mut(12..20) {
            tail.copy_from_slice(&b);
        }
        Address::from(bytes)
    }

    fn checkpoint_interaction(
        block_number: u64,
        emitter: Address,
        protocol: ProtocolId,
        event_name: &'static str,
        token_id: Option<U256>,
    ) -> DiscoveredInteraction {
        DiscoveredInteraction {
            block_number,
            tx_hash: B256::ZERO,
            tx_index: 0,
            log_index: 0,
            emitter,
            protocol,
            event_name,
            direction: InteractionDirection::Inflow,
            asset: emitter,
            amount: U256::from(1),
            token_id,
        }
    }

    #[test]
    fn checkpoint_footprints_match_full_scans_and_cache_fingerprints() {
        use std::sync::Arc;

        use crate::discovery::NftTransferRecord;

        let token = test_addr(1);
        let nfpm = test_addr(2);
        let nft = U256::from(7);
        let transfer = |block_number, protocol, held_after| NftTransferRecord {
            block_number,
            nfpm,
            protocol,
            token_id: nft,
            held_after,
        };
        let weth = ProtocolId::Weth;
        let uni = ProtocolId::UniswapV3;
        let mut fp = WalletLogFootprint {
            interactions: vec![
                checkpoint_interaction(0, token, weth, "ERC20.Transfer", None),
                checkpoint_interaction(2, test_addr(3), uni, "UniswapV3.Swap", None),
                checkpoint_interaction(2, nfpm, uni, "ERC721.Transfer", Some(nft)),
                checkpoint_interaction(4, token, uni, "ERC20.Transfer", None),
                checkpoint_interaction(8, test_addr(4), weth, "ERC20.Transfer", None),
            ],
            nft_transfers: vec![
                transfer(2, uni, true),
                transfer(2, weth, false),
                transfer(5, weth, true),
                transfer(8, uni, false),
            ],
            ..WalletLogFootprint::default()
        };

        let mut sweep = fp.checkpoint_footprints();
        let cold = sweep.at_block(2);
        let warm = sweep.at_block(5);
        assert!(
            !Arc::ptr_eq(&cold, &warm),
            "changed evidence needs a new snapshot"
        );
        assert_eq!(
            warm.touched_contracts,
            BTreeMap::from([(token, (weth, 0, 4))])
        );
        assert_eq!(
            warm.nft_holdings.get(&(nfpm, nft)),
            Some(&(uni, true, 2, 5))
        );
        assert_eq!(
            cold.touched_contracts,
            BTreeMap::from([(token, (weth, 0, 0))])
        );
        assert_eq!(
            cold.nft_holdings.get(&(nfpm, nft)),
            Some(&(uni, false, 2, 2))
        );

        let check = |source: &WalletLogFootprint| {
            let mut sweep = source.checkpoint_footprints();
            for block in [0, 1, 2, 2, 5, 3, 1, 5, 7, 8, u64::MAX, 0, 6] {
                let actual = sweep.at_block(block);
                // This full scan rebuilds both maps independently of the sweep and its fallback.
                let expected = source.for_discovery_range(0, block);
                assert_eq!(
                    actual.touched_contracts, expected.touched_contracts,
                    "block {block}"
                );
                assert_eq!(actual.nft_holdings, expected.nft_holdings, "block {block}");
                assert_eq!(
                    compute_checkpoint_probe_fingerprint([7; 32], 0, &actual),
                    compute_checkpoint_probe_fingerprint([7; 32], 0, &expected),
                    "block {block}"
                );
            }
        };
        check(&WalletLogFootprint::default());
        check(&fp);
        fp.interactions.reverse();
        check(&fp);
        fp.nft_transfers.reverse();
        check(&fp);
        fp.interactions.reverse();
        check(&fp);
    }

    fn many_contracts(change_interval: usize) -> WalletLogFootprint {
        let mut fp = WalletLogFootprint::default();
        for id in 1..=2_048 {
            fp.interactions.push(checkpoint_interaction(
                0,
                test_addr(id),
                ProtocolId::Weth,
                "ERC20.Transfer",
                None,
            ));
        }
        fp.interactions.push(checkpoint_interaction(
            100,
            test_addr(9_000),
            ProtocolId::UniswapV3,
            "UniswapV3.Swap",
            None,
        ));
        for block in (0..512).step_by(change_interval).skip(1) {
            fp.interactions.push(checkpoint_interaction(
                block,
                test_addr(1),
                ProtocolId::UniswapV3,
                "ERC20.Transfer",
                None,
            ));
        }
        fp.interactions.sort_by_key(|i| i.block_number);
        fp
    }

    #[test]
    fn shared_discovery_lends_only_the_history_window_to_checkpoints_and_cashflows() {
        use crate::discovery::NftTransferRecord;

        let token = test_addr(1);
        let manager = test_addr(2);
        let mut fp = WalletLogFootprint::default();
        for block in [0, 1, 2, 2, 4, 6, 7, u64::MAX] {
            fp.interactions.push(checkpoint_interaction(
                block,
                token,
                ProtocolId::Weth,
                "ERC20.Transfer",
                None,
            ));
            for held_after in [true, false] {
                fp.nft_transfers.push(NftTransferRecord {
                    block_number: block,
                    nfpm: manager,
                    protocol: ProtocolId::UniswapV3,
                    token_id: U256::from(block % 3),
                    held_after,
                });
            }
        }
        fp.protocol_legs.insert(
            (4, B256::ZERO, 0),
            vec![ProtocolLifecycleLeg {
                direction: InteractionDirection::Inflow,
                token: Some(token),
                counterparty: None,
                alt_counterparty: None,
                amount: U256::from(1),
            }],
        );
        let pointers = (fp.interactions.as_ptr(), fp.nft_transfers.as_ptr());
        let expected = fp.for_discovery_range(2, 6);
        let original = fp.for_discovery_range(0, u64::MAX);
        let (report, shared) = fp.split_for_history(0..=u64::MAX, 2..=6);
        assert!(shared, "ordered discovery owns the union");
        assert_eq!(
            pointers,
            (report.interactions.as_ptr(), report.nft_transfers.as_ptr())
        );
        assert_eq!(report.interactions, original.interactions);
        assert_eq!(report.nft_transfers, original.nft_transfers);
        assert_eq!(report.touched_contracts, original.touched_contracts);
        assert_eq!(report.nft_holdings, original.nft_holdings);
        assert_eq!(
            report.at_block(1).nft_holdings,
            original.at_block(1).nft_holdings
        );
        let ledger = report.checkpoint_ledger().window(2, 6);
        assert_eq!(ledger.interactions, expected.interactions);
        assert_eq!(
            select_external_cashflow_indices_in(&fp, ledger.interactions),
            vec![0, 1, 3],
            "only the transfer at block four has a matching protocol leg"
        );
        let mut sweep = ledger.checkpoint_footprints();
        let mut cold = sweep.fork();
        for block in [0, 2, 4, 6, 1, 2, u64::MAX] {
            let reference = expected.at_block(block);
            let probe = cold.at_block(block);
            assert_eq!(probe.touched_contracts, reference.touched_contracts);
            assert_eq!(probe.nft_holdings, reference.nft_holdings);
            assert_eq!(
                compute_checkpoint_probe_fingerprint([7; 32], 2, &sweep.for_fingerprint(block)),
                compute_checkpoint_probe_fingerprint([7; 32], 2, &reference)
            );
        }
    }

    #[test]
    fn shared_discovery_falls_back_for_partial_unordered_or_out_of_range_rows() {
        for (blocks, end) in [([0, 1, 2, 3], 1), ([0, 2, 1, 3], 3), ([0, 1, 2, 4], 3)] {
            let mut fp = WalletLogFootprint::default();
            for block in blocks {
                fp.interactions.push(checkpoint_interaction(
                    block,
                    test_addr(1),
                    ProtocolId::Weth,
                    "ERC20.Transfer",
                    None,
                ));
            }
            let expected = fp.for_discovery_range(1, 2);
            let discovery = fp.for_discovery_range(0, end);
            let (report, shared) = fp.split_for_history(0..=end, 1..=2);
            assert!(!shared, "these rows need independent ranges");
            assert_eq!(report.interactions, discovery.interactions);
            assert_eq!(fp.interactions, expected.interactions);
        }
    }

    #[test]
    fn checkpoint_footprints_compact_both_ledgers_without_reordering_evidence() {
        use crate::discovery::NftTransferRecord;

        let mut fp = WalletLogFootprint::default();
        for block in (0..64).rev() {
            let protocol = if block == 32 {
                ProtocolId::Weth
            } else {
                ProtocolId::UniswapV3
            };
            fp.interactions.push(checkpoint_interaction(
                block,
                test_addr(1),
                protocol,
                "ERC20.Transfer",
                None,
            ));
            for held_after in [true, false] {
                fp.nft_transfers.push(NftTransferRecord {
                    block_number: block,
                    nfpm: test_addr(2),
                    protocol,
                    token_id: U256::from(1),
                    held_after,
                });
            }
        }
        let expected = fp.for_discovery_range(31, 32);
        let sizes = (fp.interactions.capacity(), fp.nft_transfers.capacity());
        fp.retain_block_range(31, 32);
        assert!(fp.interactions.capacity() < sizes.0);
        assert!(fp.nft_transfers.capacity() < sizes.1);
        let ledger = fp.into_checkpoint_ledger();
        let mut cache = ledger.checkpoint_footprints();
        let _ = cache.for_fingerprint(32);
        let mut cold = cache.fork();
        for block in [30, 31, 32, 31, 63] {
            let baseline = expected.at_block(block);
            let actual = cold.at_block(block);
            assert_eq!(actual.touched_contracts, baseline.touched_contracts);
            assert_eq!(actual.nft_holdings, baseline.nft_holdings);
            assert_eq!(
                compute_checkpoint_probe_fingerprint([7; 32], 31, &cache.for_fingerprint(block)),
                compute_checkpoint_probe_fingerprint([7; 32], 31, &baseline)
            );
        }
    }

    #[test]
    fn checkpoint_footprints_share_only_unchanged_probe_evidence() {
        use std::sync::Arc;

        let token = test_addr(1);
        let fp = many_contracts(256);
        let queued: Vec<_> = {
            let mut sweep = fp.checkpoint_footprints();
            (0..512).map(|block| sweep.at_block(block)).collect()
        };
        let first = queued.first().unwrap();
        let last = queued.last().unwrap();
        assert_eq!(Arc::strong_count(first), 256);
        assert_eq!(Arc::strong_count(last), 256);
        assert_eq!(
            first.touched_contracts.get(&token),
            Some(&(ProtocolId::Weth, 0, 0))
        );
        assert_eq!(
            last.touched_contracts.get(&token),
            Some(&(ProtocolId::Weth, 0, 256))
        );
        assert_eq!(
            compute_checkpoint_probe_fingerprint([1; 32], 0, first),
            compute_checkpoint_probe_fingerprint([1; 32], 0, last),
            "equal fingerprints alone cannot justify sharing a probe map"
        );
        let released = Arc::downgrade(last);
        drop(queued);
        assert!(
            released.upgrade().is_none(),
            "no snapshot survives its last probe"
        );
    }

    #[test]
    fn checkpoint_footprints_skip_only_repeat_keys_and_catch_up_before_probing() {
        use std::sync::Arc;

        use crate::discovery::NftTransferRecord;

        let token = test_addr(1);
        let later = test_addr(2);
        let transfer = |block_number, held_after| NftTransferRecord {
            block_number,
            nfpm: test_addr(3),
            token_id: U256::from(1),
            protocol: ProtocolId::UniswapV3,
            held_after,
        };
        let mut fp = WalletLogFootprint {
            interactions: [token, token, later, token, later, token]
                .into_iter()
                .zip(1..)
                .map(|(addr, block)| {
                    checkpoint_interaction(block, addr, ProtocolId::Weth, "ERC20.Transfer", None)
                })
                .collect(),
            nft_transfers: vec![transfer(1, true), transfer(5, false)],
            ..WalletLogFootprint::default()
        };
        // Without a trusted count, even a repeated address must advance the full cursor.
        let mut unindexed = fp.checkpoint_footprints();
        unindexed.for_fingerprint(1);
        assert_eq!(
            unindexed.for_fingerprint(2).touched_contracts,
            fp.at_block(2).touched_contracts
        );
        fp.retain_block_range(1, 6);
        let ledger = fp.into_checkpoint_ledger();
        let mut cache = ledger.checkpoint_footprints();
        let early = cache.for_fingerprint(1);
        assert!(
            !early.touched_contracts.contains_key(&later),
            "no future key"
        );
        let complete = cache.for_fingerprint(3);
        let repeated = cache.for_fingerprint(4);
        assert!(
            Arc::ptr_eq(&complete, &repeated),
            "no new key or NFT transfer"
        );
        let mut cold = cache.fork();
        for block in [5, 6, 2, 6] {
            let actual = cache.for_fingerprint(block);
            let expected = ledger.at_block(block);
            assert_eq!(actual.nft_holdings, expected.nft_holdings);
            assert_eq!(
                compute_checkpoint_probe_fingerprint([9; 32], 1, &actual),
                compute_checkpoint_probe_fingerprint([9; 32], 1, &expected)
            );
        }
        for block in [4, 5, 6] {
            let actual = cold.at_block(block);
            let expected = ledger.at_block(block);
            assert_eq!(actual.touched_contracts, expected.touched_contracts);
            assert_eq!(actual.nft_holdings, expected.nft_holdings);
        }
    }

    fn checkpoint_header(block_number: u64) -> SnapshotHeader {
        SnapshotHeader {
            chain: Chain::Base,
            block_number,
            block_hash: B256::repeat_byte(1),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: block_number,
            base_fee_per_gas: 1,
            excess_blob_gas: None,
            prevrandao: None,
        }
    }

    #[tokio::test]
    #[ignore = "manual dense and sparse comparison with simulated cold probes"]
    async fn bench_checkpoint_window() {
        use std::time::Instant;

        for interval in [1, 256] {
            let fp = many_contracts(interval);
            let tasks = || {
                ColdCheckpointPlan {
                    sweep: fp.checkpoint_footprints(),
                    headers: (0..512).map(|b| (checkpoint_header(b), None)).collect(),
                    probe_fingerprint: [7; 32],
                    scan_from: 0,
                }
                .into_tasks()
            };
            let probe = |task: ColdCheckpointTask| async move {
                tokio::task::yield_now().await;
                Ok(std::hint::black_box(task).cp_fingerprint)
            };
            let start = Instant::now();
            let eager_jobs: Vec<_> = tasks().map(probe).collect();
            let eager = run_bounded_indexed(HISTORY_RPC_CONCURRENCY, eager_jobs)
                .await
                .unwrap();
            let eager_time = start.elapsed();
            let start = Instant::now();
            let bounded = run_cold_checkpoint_tasks(tasks(), probe).await.unwrap();
            let bounded_time = start.elapsed();
            assert_eq!(eager, bounded);
            println!(
                "2048 contracts, change every {interval} blocks, eager {eager_time:?}, bounded {bounded_time:?}"
            );
        }
    }

    #[tokio::test]
    async fn checkpoint_footprints_admit_one_window_and_stop_on_reorg() {
        use std::sync::{Arc, Weak};

        // A different map at every checkpoint. A synchronous first success
        // makes the dispatcher poll the last active slot before its siblings.
        let mut fp = WalletLogFootprint::default();
        for block in 0..64 {
            fp.interactions.push(checkpoint_interaction(
                block,
                test_addr(block + 1),
                ProtocolId::Weth,
                "ERC20.Transfer",
                None,
            ));
        }
        // Reject either after the whole window starts, or immediately in
        // the moved slot while its unpolled siblings' inputs are still held.
        let last_slot = u64::try_from(HISTORY_RPC_CONCURRENCY - 1).unwrap();
        for reorg_at in [Some(0), Some(last_slot), None] {
            let plan = ColdCheckpointPlan {
                sweep: fp.checkpoint_footprints(),
                headers: (0..64)
                    .map(|block| (checkpoint_header(block), None))
                    .collect(),
                probe_fingerprint: [7; 32],
                scan_from: 0,
            };
            let mut live: Vec<Weak<WalletLogFootprint>> = Vec::new();
            let mut admitted = 0;
            let mut peak = 0;
            let tasks = plan.into_tasks().inspect(|task| {
                assert_eq!(
                    task.header.block_number, admitted,
                    "sweep in schedule order"
                );
                admitted += 1;
                live.retain(|snapshot| snapshot.strong_count() != 0);
                live.push(Arc::downgrade(&task.footprint));
                peak = peak.max(live.len());
            });
            let source = &fp;
            let polled = &parking_lot::Mutex::new(Vec::new());
            let result = run_cold_checkpoint_tasks(tasks, |task| async move {
                let block = task.header.block_number;
                polled.lock().push(block);
                if reorg_at == Some(0) || (block != 0 && reorg_at != Some(block)) {
                    tokio::task::yield_now().await;
                }
                if reorg_at == Some(block) {
                    return Err(IndexerError::Rpc(RpcError::ReorgDetected {
                        chain: Chain::Base,
                        expected: task.header.block_hash,
                        observed: B256::repeat_byte(2),
                    }));
                }
                let expected = source.for_discovery_range(0, block);
                assert_eq!(
                    task.cp_fingerprint,
                    compute_checkpoint_probe_fingerprint([7; 32], 0, &expected)
                );
                assert_eq!(task.footprint.touched_contracts, expected.touched_contracts);
                Ok(block)
            })
            .await;
            assert_eq!(peak, HISTORY_RPC_CONCURRENCY);
            assert!(
                live.iter().all(|snapshot| snapshot.strong_count() == 0),
                "release on completion or error"
            );
            if reorg_at.is_some() {
                assert!(
                    matches!(
                        result,
                        Err(IndexerError::Rpc(RpcError::ReorgDetected { .. }))
                    ),
                    "propagate reorg"
                );
                // Only the first success can admit a replacement. The moved
                // slot fails before the replacement or any sibling is polled.
                if reorg_at == Some(last_slot) {
                    assert_eq!(admitted, last_slot + 2);
                    assert_eq!(*polled.lock(), [0, last_slot]);
                } else {
                    assert_eq!(admitted, last_slot + 1);
                    assert_eq!(*polled.lock(), (0..=last_slot).collect::<Vec<_>>());
                }
            } else {
                assert_eq!(result.unwrap(), (0..64).collect::<Vec<_>>());
            }
        }
    }

    fn mixed_checkpoint_plan(fp: &WalletLogFootprint, end: u64) -> ColdCheckpointPlan<'_> {
        // Even heights hit the cache. Odd heights alternate between absent
        // rows and stale rows with a freshly checked fingerprint.
        let mut cache = fp.checkpoint_footprints();
        cache.for_fingerprint(0);
        let mut plan = ColdCheckpointPlan {
            sweep: cache.fork(),
            headers: Vec::new(),
            probe_fingerprint: [7; 32],
            scan_from: 0,
        };
        for block in 1..end {
            if block % 2 == 0 {
                cache.for_fingerprint(block);
            } else {
                let checked = (block % 4 == 3).then(|| {
                    compute_checkpoint_probe_fingerprint([7; 32], 0, &cache.for_fingerprint(block))
                });
                plan.headers.push((checkpoint_header(block), checked));
            }
        }
        plan
    }

    #[derive(Clone, Copy)]
    enum StalledAttempt {
        Cancel,
        Reorg,
        Retry,
    }

    fn check_stalled_attempt(count: usize, branch: u64, attempt: StalledAttempt) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::task::{Context, Poll, Waker};

        let end = u64::try_from(count * 2).unwrap();
        let mut fp = WalletLogFootprint::default();
        for block in 0..end {
            let fork = if block == 0 { 0 } else { branch * end };
            fp.interactions.push(checkpoint_interaction(
                block,
                test_addr(fork + block + 1),
                ProtocolId::Weth,
                "ERC20.Transfer",
                None,
            ));
        }
        // Stall the first miss and the last slots. All intervening probes
        // finish synchronously, allowing refills around the stalled miss.
        let limit = count.min(HISTORY_RPC_CONCURRENCY);
        let cutoff = count - limit + 1;
        let started = &AtomicUsize::new(0);
        let released = &AtomicBool::new(false);
        let active = &Arc::new(());
        let mut snapshots = Vec::new();
        let tasks = mixed_checkpoint_plan(&fp, end)
            .into_tasks()
            .inspect(|task| {
                snapshots.push(Arc::downgrade(&task.footprint));
                assert!(
                    snapshots.iter().filter(|s| s.strong_count() != 0).count() <= limit,
                    "too many live input maps"
                );
            });
        let source = &fp;
        let mut job = Box::pin(run_cold_checkpoint_tasks(tasks, |task| async move {
            let guard = Arc::clone(active);
            assert!(
                Arc::strong_count(active) <= limit + 1,
                "too many live probes"
            );
            started.fetch_add(1, Ordering::Relaxed);
            let block = task.header.block_number;
            if block == 1 || usize::try_from(block / 2).unwrap() >= cutoff {
                std::future::poll_fn(|_| {
                    if released.load(Ordering::Relaxed) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
            if block == 1 && matches!(attempt, StalledAttempt::Reorg) {
                return Err(IndexerError::Rpc(RpcError::ReorgDetected {
                    chain: Chain::Base,
                    expected: task.header.block_hash,
                    observed: B256::repeat_byte(2),
                }));
            }
            let expected = source.at_block(block);
            assert_eq!(task.footprint.touched_contracts, expected.touched_contracts);
            assert_eq!(
                task.cp_fingerprint,
                compute_checkpoint_probe_fingerprint([7; 32], 0, &expected)
            );
            drop(guard);
            Ok(block)
        }));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(job.as_mut().poll(&mut cx).is_pending());
        assert_eq!(started.load(Ordering::Relaxed), count);
        assert_eq!(Arc::strong_count(active), limit + 1);
        released.store(true, Ordering::Relaxed);
        match attempt {
            StalledAttempt::Cancel => {}
            StalledAttempt::Reorg => assert!(matches!(
                job.as_mut().poll(&mut cx),
                Poll::Ready(Err(IndexerError::Rpc(RpcError::ReorgDetected { .. })))
            )),
            StalledAttempt::Retry => assert!(
                matches!(job.as_mut().poll(&mut cx), Poll::Ready(Ok(rows)) if rows == (1..end).step_by(2).collect::<Vec<_>>()),
                "restore cold order on the new branch"
            ),
        }
        drop(job);
        assert_eq!(Arc::strong_count(active), 1);
        assert!(
            snapshots.iter().all(|s| s.strong_count() == 0),
            "all snapshots released"
        );
    }

    #[test]
    fn checkpoint_window_owns_only_pending_inputs_on_cancel() {
        use std::sync::Arc;
        use std::task::{Context, Waker};

        let fp = many_contracts(1);
        // Drop before polling, with the first window full, or after all but
        // the first probe finish. Every input has a distinct last-seen height.
        for stalled in [0, HISTORY_RPC_CONCURRENCY, 1] {
            let live = parking_lot::Mutex::new(Vec::new());
            let plan = ColdCheckpointPlan {
                sweep: fp.checkpoint_footprints(),
                headers: (0..64).map(|b| (checkpoint_header(b), None)).collect(),
                probe_fingerprint: [7; 32],
                scan_from: 0,
            };
            let tasks = plan.into_tasks().inspect(|task| {
                live.lock().push(Arc::downgrade(&task.footprint));
            });
            let mut job = Box::pin(run_cold_checkpoint_tasks(tasks, |task| async move {
                if usize::try_from(task.header.block_number).unwrap() < stalled {
                    std::future::pending::<()>().await;
                }
                Ok(task.footprint.touched_contracts.len())
            }));
            assert!(live.lock().is_empty(), "no inputs before the first poll");
            if stalled != 0 {
                let mut cx = Context::from_waker(Waker::noop());
                assert!(job.as_mut().poll(&mut cx).is_pending());
                let maps = live.lock();
                assert_eq!(maps.len(), if stalled == 1 { 64 } else { stalled });
                assert_eq!(
                    maps.iter().filter(|m| m.strong_count() > 0).count(),
                    stalled
                );
            }
            drop(job);
            assert!(live.lock().iter().all(|m| m.strong_count() == 0));
        }
    }

    #[test]
    fn checkpoint_window_stalled_first_miss_releases_on_cancel_and_reorg_before_retry() {
        let limit = HISTORY_RPC_CONCURRENCY;
        for misses in [1, limit, limit + 1, 4 * limit] {
            check_stalled_attempt(misses, 0, StalledAttempt::Cancel);
            check_stalled_attempt(misses, 1, StalledAttempt::Reorg);
            check_stalled_attempt(misses, 2, StalledAttempt::Retry);
        }
    }

    #[test]
    fn checkpoint_footprints_randomized_mixed_cache_and_reorg_attempts() {
        use crate::discovery::NftTransferRecord;

        for seed in 1..=48u64 {
            for attempt in 0..=1 {
                // Replay the same prefix, then give each branch different contracts and NFTs.
                let mut state = seed;
                let mut next = || {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state
                };
                let mut source = WalletLogFootprint::default();
                for block in 100..132 {
                    let branch = if block < 116 { 0 } else { attempt * 32 };
                    for _ in 0..next() % 9 {
                        let protocol = if next() % 2 == 0 {
                            ProtocolId::Weth
                        } else {
                            ProtocolId::UniswapV3
                        };
                        let emitter = test_addr(branch + 1 + next() % 5);
                        let (name, token_id) = match next() % 4 {
                            0 => ("UniswapV3.Swap", None),
                            1 | 2 => {
                                let token_id = U256::from(next() % 3);
                                source.nft_transfers.push(NftTransferRecord {
                                    block_number: block,
                                    nfpm: emitter,
                                    token_id,
                                    protocol,
                                    held_after: next() % 2 == 0,
                                });
                                ("ERC721.Transfer", Some(token_id))
                            }
                            _ => ("ERC20.Transfer", None),
                        };
                        source.interactions.push(checkpoint_interaction(
                            block, emitter, protocol, name, token_id,
                        ));
                    }
                }
                // Exercise the forward path on most seeds and each unordered fallback.
                if matches!(seed % 8, 1 | 3) {
                    source.interactions.reverse();
                }
                if matches!(seed % 8, 2 | 3) {
                    source.nft_transfers.reverse();
                }
                source.retain_block_range(100, 131);
                let mut sweep = source.checkpoint_footprints();
                let mut cold = None;
                let check = |block, actual: &WalletLogFootprint| {
                    let expected = source.for_discovery_range(0, block);
                    let context = format!("seed {seed}, attempt {attempt}, block {block}");
                    assert_eq!(
                        actual.touched_contracts, expected.touched_contracts,
                        "{context}"
                    );
                    assert_eq!(actual.nft_holdings, expected.nft_holdings, "{context}");
                    assert_eq!(
                        compute_checkpoint_probe_fingerprint([9; 32], 100, actual),
                        compute_checkpoint_probe_fingerprint([9; 32], 100, &expected),
                        "{context}"
                    );
                };
                for high in 100..=132 {
                    for block in [high, high - next() % 12, high] {
                        if next() % 2 == 0 {
                            let cached = sweep.for_fingerprint(block);
                            let expected = source.for_discovery_range(0, block);
                            assert_eq!(
                                compute_checkpoint_probe_fingerprint([9; 32], 100, &cached),
                                compute_checkpoint_probe_fingerprint([9; 32], 100, &expected),
                                "seed {seed}, attempt {attempt}, block {block}"
                            );
                        } else {
                            let plan = cold.get_or_insert_with(|| ColdCheckpointPlan {
                                sweep: sweep.fork(),
                                headers: Vec::new(),
                                probe_fingerprint: [9; 32],
                                scan_from: 100,
                            });
                            plan.headers.push((checkpoint_header(block), None));
                        }
                    }
                }
                drop(sweep);
                // Retain the deferred snapshots and verify them in reverse completion order.
                let mut queued: Vec<_> = cold.unwrap().into_tasks().collect();
                while let Some(task) = queued.pop() {
                    check(task.header.block_number, &task.footprint);
                }
            }
        }
    }

    #[test]
    #[ignore = "manual comparison of full scans and cold checkpoint snapshots"]
    fn bench_checkpoint_footprints() {
        use std::time::Instant;

        use crate::discovery::NftTransferRecord;

        for (events, assets) in [(50_000u64, 50), (100_000, 10)] {
            let mut fp = WalletLogFootprint::default();
            let nfpm = test_addr(99);
            let protocol = ProtocolId::Weth;
            for i in 0..events {
                let block_number = 1_000 + i / 2;
                let asset = test_addr(1 + i % assets);
                let token_id = (i % 47 == 0).then(|| U256::from(i / 47 % 8));
                let event_name = if let Some(token_id) = token_id {
                    fp.nft_transfers.push(NftTransferRecord {
                        block_number,
                        nfpm,
                        protocol,
                        token_id,
                        held_after: i / 47 / 8 % 2 == 0,
                    });
                    "ERC721.Transfer"
                } else if i % 23 == 0 {
                    "UniswapV3.Swap"
                } else {
                    "ERC20.Transfer"
                };
                fp.interactions.push(DiscoveredInteraction {
                    block_number,
                    tx_hash: B256::ZERO,
                    tx_index: i % 2,
                    log_index: i % 2,
                    emitter: if token_id.is_some() { nfpm } else { asset },
                    protocol,
                    event_name,
                    direction: InteractionDirection::Inflow,
                    asset,
                    amount: U256::from(i + 1),
                    token_id,
                });
            }
            let blocks = (0..512).map(|j| 1_000 + (events - 1) / 2 * j / 511);
            let start = Instant::now();
            let full: Vec<_> = blocks.clone().map(|b| fp.at_block(b)).collect();
            let full_time = start.elapsed();
            let start = Instant::now();
            let mut sweep = fp.checkpoint_footprints();
            let snapshots: Vec<_> = blocks.map(|b| sweep.at_block(b)).collect();
            let sweep_time = start.elapsed();
            for (expected, actual) in full.iter().zip(snapshots) {
                assert_eq!(actual.touched_contracts, expected.touched_contracts);
                assert_eq!(actual.nft_holdings, expected.nft_holdings);
            }
            println!("{events} events, 512 checkpoints, full {full_time:?}, sweep {sweep_time:?}");
        }
    }

    fn push_test_erc20_transfer(
        fp: &mut WalletLogFootprint,
        loc: (u64, u64, u64),
        direction: InteractionDirection,
        token: Address,
        counterparty: Option<Address>,
        amount: U256,
    ) {
        let (block, tx_idx, log_idx) = loc;
        let mut tx_bytes = [0u8; 32];
        if let Some(blk_slice) = tx_bytes.get_mut(16..24) {
            blk_slice.copy_from_slice(&block.to_be_bytes());
        }
        if let Some(tx_slice) = tx_bytes.get_mut(24..32) {
            tx_slice.copy_from_slice(&tx_idx.to_be_bytes());
        }
        fp.interactions.push(DiscoveredInteraction {
            block_number: block,
            tx_hash: B256::from(tx_bytes),
            tx_index: tx_idx,
            log_index: log_idx,
            emitter: token,
            protocol: ProtocolId::UniswapV3,
            event_name: "ERC20.Transfer",
            direction,
            asset: token,
            amount,
            token_id: None,
        });
        let meta = match direction {
            InteractionDirection::Outflow => TransferCounterpartyMeta {
                from: None,
                to: counterparty,
            },
            InteractionDirection::Inflow => TransferCounterpartyMeta {
                from: counterparty,
                to: None,
            },
            InteractionDirection::Neutral => TransferCounterpartyMeta {
                from: None,
                to: None,
            },
        };
        fp.erc20_transfer_meta.insert(loc, meta);
    }

    fn reference_naive_select_external_cashflow_indices(
        footprint: &WalletLogFootprint,
    ) -> Vec<usize> {
        let mut by_tx: BTreeMap<TxLogKey, Vec<Erc20LegCandidate>> = BTreeMap::new();
        for (idx, inter) in footprint.interactions.iter().enumerate() {
            if inter.event_name != "ERC20.Transfer"
                || inter.amount.is_zero()
                || inter.direction == InteractionDirection::Neutral
            {
                continue;
            }
            let counterparty = transfer_counterparty(footprint, inter);
            by_tx
                .entry(interaction_tx_key(inter))
                .or_default()
                .push(Erc20LegCandidate {
                    interaction_idx: idx,
                    direction: inter.direction,
                    token: inter.asset,
                    counterparty,
                    amount: inter.amount,
                    suppressed: false,
                });
        }

        let mut kept = Vec::new();
        for (tx_key, mut candidates) in by_tx {
            if let Some(proto_legs) = footprint.protocol_legs.get(&tx_key) {
                for target_rank in [2u8, 1u8] {
                    for &leg in proto_legs {
                        if leg.specificity_rank() != target_rank {
                            continue;
                        }
                        if let Some(cand) = candidates.iter_mut().find(|c| {
                            !c.suppressed
                                && leg.matches_erc20_transfer(
                                    c.direction,
                                    c.token,
                                    c.counterparty,
                                    c.amount,
                                )
                        }) {
                            cand.suppressed = true;
                        }
                    }
                }
            }
            if let Some(swaps) = footprint.dex_swaps.get(&tx_key) {
                let len = candidates.len();
                for &swap in swaps {
                    let mut matched_pair: Option<(usize, usize)> = None;
                    for out_i in 0..len {
                        let Some(out_c) = candidates.get(out_i).copied() else {
                            continue;
                        };
                        if out_c.suppressed || out_c.direction != InteractionDirection::Outflow {
                            continue;
                        }
                        if let Some(in_i) = (0..len).find(|&in_i| {
                            candidates.get(in_i).is_some_and(|in_c| {
                                !in_c.suppressed
                                    && in_c.direction == InteractionDirection::Inflow
                                    && swap.corroborates_pair(
                                        out_c.token,
                                        out_c.counterparty,
                                        out_c.amount,
                                        in_c.token,
                                        in_c.counterparty,
                                        in_c.amount,
                                    )
                            })
                        }) {
                            matched_pair = Some((out_i, in_i));
                            break;
                        }
                    }
                    if let Some((out_i, in_i)) = matched_pair {
                        if let Some(slot) = candidates.get_mut(out_i) {
                            slot.suppressed = true;
                        }
                        if let Some(slot) = candidates.get_mut(in_i) {
                            slot.suppressed = true;
                        }
                    }
                }
            }
            for cand in candidates {
                if !cand.suppressed {
                    kept.push(cand.interaction_idx);
                }
            }
        }
        kept.sort_unstable();
        kept
    }

    #[test]
    fn cashflow_matching_matches_naive_on_normal_multi_tx_workload() {
        let mut normal = WalletLogFootprint::default();
        for tx in 0..16u64 {
            let block = 10_000 + tx;
            let tok_a = test_addr(10 + (tx % 4));
            let tok_b = test_addr(20 + (tx % 4));
            let pool = test_addr(100 + tx);
            let vault = test_addr(200 + tx);
            push_test_erc20_transfer(
                &mut normal,
                (block, 0, 0),
                InteractionDirection::Outflow,
                tok_a,
                Some(pool),
                U256::from(1_000 + tx),
            );
            push_test_erc20_transfer(
                &mut normal,
                (block, 0, 1),
                InteractionDirection::Inflow,
                tok_b,
                Some(pool),
                U256::from(2_000 + tx),
            );
            push_test_erc20_transfer(
                &mut normal,
                (block, 0, 2),
                InteractionDirection::Outflow,
                tok_a,
                Some(vault),
                U256::from(3_000 + tx),
            );
            push_test_erc20_transfer(
                &mut normal,
                (block, 0, 3),
                InteractionDirection::Inflow,
                tok_b,
                Some(test_addr(300 + tx)),
                U256::from(4_000 + tx),
            );
            let key = interaction_tx_key(normal.interactions.last().unwrap());
            normal
                .dex_swaps
                .entry(key)
                .or_default()
                .push(DexSwapEvidence {
                    emitter: pool,
                    out_cp_primary: pool,
                    out_cp_alt: None,
                    in_cp_primary: pool,
                    in_cp_alt: None,
                    token_in: tok_a,
                    token_out: tok_b,
                    amount_in: U256::from(1_000 + tx),
                    amount_out: U256::from(2_000 + tx),
                });
            normal
                .protocol_legs
                .entry(key)
                .or_default()
                .push(ProtocolLifecycleLeg {
                    direction: InteractionDirection::Outflow,
                    token: Some(tok_a),
                    counterparty: Some(vault),
                    alt_counterparty: None,
                    amount: U256::from(3_000 + tx),
                });
        }
        assert_eq!(
            select_external_cashflow_indices(&normal),
            reference_naive_select_external_cashflow_indices(&normal)
        );
    }

    #[test]
    fn cashflow_matching_matches_naive_on_batch_mev_tx() {
        let mut batch = WalletLogFootprint::default();
        let router = test_addr(9_999);
        let mut log_idx = 0u64;
        let mut swaps = Vec::new();
        let mut proto_legs = Vec::new();
        for i in 0..20u64 {
            let pool = test_addr(2_000 + i);
            swaps.push(DexSwapEvidence {
                emitter: pool,
                out_cp_primary: pool,
                out_cp_alt: Some(router),
                in_cp_primary: pool,
                in_cp_alt: None,
                token_in: test_addr(10 + (i % 5)),
                token_out: test_addr(30 + (i % 5)),
                amount_in: U256::from(99_000 + i),
                amount_out: U256::from(88_000 + i),
            });
        }
        for i in 0..60u64 {
            let (tok_a, tok_b) = (test_addr(10 + (i % 5)), test_addr(30 + (i % 5)));
            let pool = test_addr(1_000 + (i % 8));
            let (amt_in, amt_out) = (U256::from(10_000 + (i % 10)), U256::from(20_000 + (i % 10)));
            let out_cp = if i % 3 == 0 { router } else { pool };
            let in_cp = if i % 4 == 0 { router } else { pool };
            push_test_erc20_transfer(
                &mut batch,
                (20_000, 0, log_idx),
                InteractionDirection::Outflow,
                tok_a,
                Some(out_cp),
                amt_in,
            );
            push_test_erc20_transfer(
                &mut batch,
                (20_000, 0, log_idx + 1),
                InteractionDirection::Inflow,
                tok_b,
                Some(in_cp),
                amt_out,
            );
            log_idx += 2;
            swaps.push(DexSwapEvidence {
                emitter: pool,
                out_cp_primary: pool,
                out_cp_alt: Some(router),
                in_cp_primary: pool,
                in_cp_alt: Some(router),
                token_in: tok_a,
                token_out: tok_b,
                amount_in: amt_in,
                amount_out: amt_out,
            });
        }
        for i in 0..20u64 {
            let (tok, vault) = (test_addr(50 + (i % 4)), test_addr(3_000 + (i % 5)));
            let amt = U256::from(50_000 + (i % 4));
            push_test_erc20_transfer(
                &mut batch,
                (20_000, 0, log_idx),
                InteractionDirection::Outflow,
                tok,
                Some(vault),
                amt,
            );
            push_test_erc20_transfer(
                &mut batch,
                (20_000, 0, log_idx + 1),
                InteractionDirection::Inflow,
                tok,
                Some(test_addr(4_000 + i)),
                amt,
            );
            log_idx += 2;
            proto_legs.push(ProtocolLifecycleLeg {
                direction: InteractionDirection::Outflow,
                token: (i % 4 != 0).then_some(tok),
                counterparty: Some(vault),
                alt_counterparty: Some(router),
                amount: amt,
            });
        }
        let key = interaction_tx_key(batch.interactions.first().unwrap());
        batch.dex_swaps.insert(key, swaps);
        batch.protocol_legs.insert(key, proto_legs);
        assert_eq!(
            select_external_cashflow_indices(&batch),
            reference_naive_select_external_cashflow_indices(&batch)
        );
    }

    fn build_edge_case_protocol_legs(
        tok_c: Address,
        vault: Address,
        amt: U256,
    ) -> Vec<ProtocolLifecycleLeg> {
        vec![
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Outflow,
                token: None,
                counterparty: None,
                alt_counterparty: None,
                amount: amt,
            },
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Outflow,
                token: Some(tok_c),
                counterparty: None,
                alt_counterparty: None,
                amount: amt,
            },
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Outflow,
                token: Some(tok_c),
                counterparty: Some(vault),
                alt_counterparty: None,
                amount: amt,
            },
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Outflow,
                token: None,
                counterparty: Some(vault),
                alt_counterparty: None,
                amount: amt,
            },
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Inflow,
                token: Some(tok_c),
                counterparty: Some(Address::ZERO),
                alt_counterparty: None,
                amount: amt,
            },
        ]
    }

    fn build_edge_case_swaps(
        tok_a: Address,
        tok_b: Address,
        pool: Address,
        router: Address,
        amt: U256,
    ) -> Vec<DexSwapEvidence> {
        vec![
            DexSwapEvidence {
                emitter: pool,
                out_cp_primary: pool,
                out_cp_alt: Some(router),
                in_cp_primary: pool,
                in_cp_alt: Some(router),
                token_in: tok_a,
                token_out: tok_a,
                amount_in: amt,
                amount_out: amt,
            },
            DexSwapEvidence {
                emitter: pool,
                out_cp_primary: pool,
                out_cp_alt: Some(router),
                in_cp_primary: pool,
                in_cp_alt: None,
                token_in: tok_a,
                token_out: tok_b,
                amount_in: amt,
                amount_out: U256::from(999_999u64),
            },
            DexSwapEvidence {
                emitter: pool,
                out_cp_primary: Address::ZERO,
                out_cp_alt: Some(router),
                in_cp_primary: Address::ZERO,
                in_cp_alt: Some(router),
                token_in: tok_a,
                token_out: tok_b,
                amount_in: amt,
                amount_out: amt,
            },
            DexSwapEvidence {
                emitter: pool,
                out_cp_primary: pool,
                out_cp_alt: Some(router),
                in_cp_primary: pool,
                in_cp_alt: Some(router),
                token_in: tok_a,
                token_out: tok_b,
                amount_in: amt,
                amount_out: amt,
            },
        ]
    }

    #[test]
    fn cashflow_matching_sparse_evidence_preserves_external_transfer_order() {
        use InteractionDirection::{Inflow, Neutral, Outflow};

        let (a, b, c) = (test_addr(1), test_addr(2), test_addr(3));
        let (pool, router, vault) = (test_addr(10), test_addr(11), test_addr(12));
        let amt = U256::from(500u64);
        let mut fp = WalletLogFootprint::default();
        let transfers = [
            (0, Outflow, a, pool, amt),
            (0, Outflow, a, pool, amt),
            (0, Inflow, b, pool, amt),
            (1, Outflow, a, pool, amt),
            (1, Inflow, b, pool, amt),
            (2, Outflow, c, vault, amt),
            (2, Inflow, b, vault, amt),
            (3, Outflow, c, vault, amt),
            (3, Outflow, c, vault, U256::ZERO),
            (3, Neutral, c, vault, amt),
        ];
        for (idx, (tx, dir, token, cp, amount)) in transfers.into_iter().enumerate() {
            let loc = (30_000, tx, u64::try_from(idx).unwrap());
            push_test_erc20_transfer(&mut fp, loc, dir, token, Some(cp), amount);
        }
        assert_eq!(
            select_external_cashflow_indices(&fp),
            [0, 1, 2, 3, 4, 5, 6, 7]
        );

        // Only the first matching pair in tx 0 and the vault outflow in tx 2
        // are internal. Identical legs in tx 1 and tx 3 have no evidence.
        let swap_key = interaction_tx_key(fp.interactions.first().unwrap());
        let vault_key = interaction_tx_key(fp.interactions.get(5).unwrap());
        fp.dex_swaps
            .insert(swap_key, build_edge_case_swaps(a, b, pool, router, amt));
        fp.protocol_legs
            .insert(vault_key, build_edge_case_protocol_legs(c, vault, amt));

        let actual = select_external_cashflow_indices(&fp);
        assert_eq!(
            actual,
            reference_naive_select_external_cashflow_indices(&fp)
        );
        assert_eq!(actual, [1, 3, 4, 6, 7]);
    }

    #[test]
    fn cashflow_matching_edge_cases_match_naive_bit_for_bit() {
        let (tok_a, tok_b, tok_c) = (test_addr(1), test_addr(2), test_addr(3));
        let (pool, router, vault) = (test_addr(10), test_addr(11), test_addr(12));
        let amt = U256::from(500u64);

        let mut fp = WalletLogFootprint::default();
        let legs = [
            (InteractionDirection::Outflow, tok_a, Some(Address::ZERO)),
            (InteractionDirection::Inflow, tok_b, None),
            (InteractionDirection::Outflow, tok_a, Some(router)),
            (InteractionDirection::Outflow, tok_a, Some(pool)),
            (InteractionDirection::Outflow, tok_a, Some(pool)),
            (InteractionDirection::Inflow, tok_b, Some(router)),
            (InteractionDirection::Inflow, tok_b, Some(pool)),
            (InteractionDirection::Inflow, tok_b, Some(pool)),
            (InteractionDirection::Outflow, tok_c, Some(vault)),
            (InteractionDirection::Outflow, tok_c, Some(router)),
            (InteractionDirection::Outflow, tok_a, Some(vault)),
            (InteractionDirection::Inflow, tok_c, Some(Address::ZERO)),
        ];
        for (idx, (dir, tok, cp)) in legs.into_iter().enumerate() {
            let log_idx = u64::try_from(idx).unwrap();
            push_test_erc20_transfer(&mut fp, (30_000, 0, log_idx), dir, tok, cp, amt);
        }

        let key = interaction_tx_key(fp.interactions.first().unwrap());
        fp.protocol_legs
            .insert(key, build_edge_case_protocol_legs(tok_c, vault, amt));
        fp.dex_swaps
            .insert(key, build_edge_case_swaps(tok_a, tok_b, pool, router, amt));

        let actual = select_external_cashflow_indices(&fp);
        let expected = reference_naive_select_external_cashflow_indices(&fp);
        assert_eq!(actual, expected);
        assert_eq!(actual, vec![0, 1, 4, 7]);
    }

    #[test]
    fn cashflow_matching_repeated_misses_preserve_order_and_quotas() {
        let (a, b) = (test_addr(1), test_addr(2));
        let (vault, router) = (Some(test_addr(3)), Some(test_addr(4)));
        let zero = Some(Address::ZERO);
        let direction = InteractionDirection::Outflow;
        let amount = U256::from(100u64);
        let mut fp = WalletLogFootprint::default();
        for (idx, (token, cp)) in [
            (a, zero),
            (a, zero),
            (a, vault),
            (a, router),
            (a, vault),
            (b, vault),
            (b, router),
            (b, vault),
            (b, None),
            (b, vault),
            (b, zero),
        ]
        .into_iter()
        .enumerate()
        {
            let loc = (30_001, 0, u64::try_from(idx).unwrap());
            push_test_erc20_transfer(&mut fp, loc, direction, token, cp, amount);
        }
        let key = interaction_tx_key(fp.interactions.first().unwrap());
        let leg = |token, counterparty, alt_counterparty| ProtocolLifecycleLeg {
            direction,
            token,
            counterparty,
            alt_counterparty,
            amount,
        };
        let by_vault = leg(None, vault, None);
        let by_b = leg(Some(b), None, router);
        // Force the switch in either rank, after one leg of that rank has matched.
        for token in [Some(a), None] {
            let mut legs = vec![leg(Some(a), zero, None), by_vault];
            legs.extend([leg(token, Some(test_addr(5)), None); 20]);
            legs.extend([
                // Exact before wildcard, earlier alternative (2) before primary (3).
                leg(Some(a), router, vault),
                // Alternate wildcard kinds. Both indexes must skip consumed heads,
                // and token-only legs can take a transfer without metadata (8).
                by_b,
                by_vault,
                by_b,
                by_b,
                leg(None, None, vault),
            ]);
            fp.protocol_legs.insert(key, legs);
            let actual = select_external_cashflow_indices(&fp);
            assert_eq!(
                actual,
                reference_naive_select_external_cashflow_indices(&fp)
            );
            assert_eq!(actual, vec![1, 3, 9, 10]);
        }
    }

    fn build_fuzz_footprint(seed: u64, rng: &mut u64, scale: usize) -> WalletLogFootprint {
        let mut next = || -> u64 {
            *rng ^= *rng << 13;
            *rng ^= *rng >> 7;
            *rng ^= *rng << 17;
            *rng
        };
        let tokens = [Address::ZERO, test_addr(1), test_addr(2), test_addr(3)];
        let cps = [
            None,
            Some(Address::ZERO),
            Some(test_addr(10)),
            Some(test_addr(11)),
            Some(test_addr(12)),
        ];
        let amounts = [
            U256::ZERO,
            U256::from(100u64),
            U256::from(200u64),
            U256::from(300u64),
        ];
        let mut fp = WalletLogFootprint::default();
        let n_xfers = usize::try_from(1 + (next() % 28)).unwrap() * scale;
        let n_legs = usize::try_from(next() % 10).unwrap() * scale;
        let n_swaps = usize::try_from(next() % 12).unwrap();

        for i in 0..n_xfers {
            let dir = match next() % 3 {
                0 => InteractionDirection::Outflow,
                1 => InteractionDirection::Inflow,
                _ => InteractionDirection::Neutral,
            };
            let tok = *tokens
                .get(usize::try_from(1 + (next() % 3)).unwrap())
                .unwrap();
            let cp = *cps.get(usize::try_from(next() % 5).unwrap()).unwrap();
            let amt = *amounts.get(usize::try_from(next() % 4).unwrap()).unwrap();
            push_test_erc20_transfer(
                &mut fp,
                (40_000 + seed, 0, u64::try_from(i).unwrap()),
                dir,
                tok,
                cp,
                amt,
            );
        }

        let key = interaction_tx_key(fp.interactions.first().unwrap());
        let proto_legs = (0..n_legs)
            .map(|_| ProtocolLifecycleLeg {
                direction: if next() % 2 == 0 {
                    InteractionDirection::Outflow
                } else {
                    InteractionDirection::Inflow
                },
                token: (next() % 4 != 0).then(|| {
                    *tokens
                        .get(usize::try_from(1 + (next() % 3)).unwrap())
                        .unwrap()
                }),
                counterparty: *cps.get(usize::try_from(next() % 5).unwrap()).unwrap(),
                alt_counterparty: *cps.get(usize::try_from(next() % 5).unwrap()).unwrap(),
                amount: *amounts.get(usize::try_from(next() % 4).unwrap()).unwrap(),
            })
            .collect();
        fp.protocol_legs.insert(key, proto_legs);

        let pick_cp = |v: u64| match v % 4 {
            0 => Address::ZERO,
            1 => test_addr(10),
            2 => test_addr(11),
            _ => test_addr(12),
        };
        let swaps = (0..n_swaps)
            .map(|_| DexSwapEvidence {
                emitter: test_addr(10),
                out_cp_primary: pick_cp(next()),
                out_cp_alt: (next() % 2 == 0).then(|| pick_cp(next())),
                in_cp_primary: pick_cp(next()),
                in_cp_alt: (next() % 2 == 0).then(|| pick_cp(next())),
                token_in: *tokens.get(usize::try_from(next() % 4).unwrap()).unwrap(),
                token_out: *tokens.get(usize::try_from(next() % 4).unwrap()).unwrap(),
                amount_in: *amounts.get(usize::try_from(next() % 4).unwrap()).unwrap(),
                amount_out: *amounts.get(usize::try_from(next() % 4).unwrap()).unwrap(),
            })
            .collect();
        fp.dex_swaps.insert(key, swaps);
        fp
    }

    #[test]
    fn cashflow_matching_deterministic_differential_fuzz_matches_naive() {
        let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
        // Keep the same small token and amount sets as the transaction grows.
        for scale in [1, 16] {
            for seed in 0..64u64 {
                let fp = build_fuzz_footprint(seed, &mut rng, scale);
                assert_eq!(
                    select_external_cashflow_indices(&fp),
                    reference_naive_select_external_cashflow_indices(&fp),
                    "differential mismatch on seed {seed}, scale {scale}"
                );
            }
        }
    }

    #[test]
    fn archived_known_u256_roundtrips_every_variant_losslessly() {
        let cases = [
            Known::Known(U256::from(42u64)),
            Known::Stale {
                value: U256::from(99u64),
                observed_at: UnixMs(1_700_000_000_000),
                older_than_blocks: 7,
            },
            Known::Unknown(UnknownReason::UnboundInput),
            Known::Unknown(UnknownReason::NotYetObserved),
            Known::Unknown(UnknownReason::MissingOraclePrice),
            Known::Unsupported(UnsupportedReason::ProtocolUnsupported),
            Known::Unsupported(UnsupportedReason::ChainUnsupported),
            Known::Unavailable(UnavailableReason::RpcTimeout),
            Known::Unavailable(UnavailableReason::ArchiveUnavailable),
            Known::Unavailable(UnavailableReason::ViewCallReverted),
            Known::Unavailable(UnavailableReason::MissingWitness),
        ];

        for expected in cases {
            let archived = ArchivedKnownU256::from_known(&expected);
            let bytes = rkyv::to_bytes::<RkyvError>(&archived).unwrap();
            let decoded = rkyv::from_bytes::<ArchivedKnownU256, RkyvError>(&bytes).unwrap();
            assert_eq!(decoded.into_known(), expected);
        }
    }

    #[test]
    fn should_cache_checkpoint_rejects_rpc_timeout_in_any_field() {
        let ok_pos = DiscoveredPosition {
            protocol: ProtocolId::AaveV3,
            contract: Address::repeat_byte(0xAA),
            kind: DiscoveredPositionKind::LendingMarket,
            status: PositionActivityStatus::Active,
            balance_or_shares: Known::Known(U256::from(100u64)),
            debt_amount: Some(Known::Known(U256::from(25u64))),
            claimable_rewards: Some(Known::Unknown(UnknownReason::NotYetObserved)),
            exchange_rate_e18: Some(Known::Unsupported(UnsupportedReason::ProtocolUnsupported)),
            clmm_detail: Some(Known::Known(ClmmPositionObservation {
                token_id: U256::from(1u64),
                token0: Address::repeat_byte(0x01),
                token1: Address::repeat_byte(0x02),
                tick_lower: -60,
                tick_upper: 60,
                liquidity: 1_000,
                tokens_owed0: 0,
                tokens_owed1: 0,
            })),
            lending_detail: Some(Known::Known(LendingAccountObservation {
                total_collateral_base: U256::from(500u64),
                total_debt_base: U256::from(100u64),
                available_borrows_base: U256::from(250u64),
                health_factor_wad: U256::from(2_000_000_000_000_000_000u128),
            })),
            yield_tag: YieldComponentKind::NativeYield,
            first_seen_block: Some(10),
            last_seen_block: Some(20),
        };

        assert!(should_cache_checkpoint(
            &Known::Known(U256::from(1u64)),
            std::slice::from_ref(&ok_pos)
        ));
        assert!(should_cache_checkpoint(
            &Known::Unavailable(UnavailableReason::ArchiveUnavailable),
            std::slice::from_ref(&ok_pos)
        ));
        assert!(!should_cache_checkpoint(
            &Known::Unavailable(UnavailableReason::RpcTimeout),
            std::slice::from_ref(&ok_pos)
        ));

        let mut bad_balance = ok_pos.clone();
        bad_balance.balance_or_shares = Known::Unavailable(UnavailableReason::RpcTimeout);
        assert!(!should_cache_checkpoint(
            &Known::Known(U256::ZERO),
            &[bad_balance]
        ));

        let mut bad_debt = ok_pos.clone();
        bad_debt.debt_amount = Some(Known::Unavailable(UnavailableReason::RpcTimeout));
        assert!(!should_cache_checkpoint(
            &Known::Known(U256::ZERO),
            &[bad_debt]
        ));

        let mut bad_rewards = ok_pos.clone();
        bad_rewards.claimable_rewards = Some(Known::Unavailable(UnavailableReason::RpcTimeout));
        assert!(!should_cache_checkpoint(
            &Known::Known(U256::ZERO),
            &[bad_rewards]
        ));

        let mut bad_rate = ok_pos.clone();
        bad_rate.exchange_rate_e18 = Some(Known::Unavailable(UnavailableReason::RpcTimeout));
        assert!(!should_cache_checkpoint(
            &Known::Known(U256::ZERO),
            &[bad_rate]
        ));

        let mut bad_clmm = ok_pos.clone();
        bad_clmm.clmm_detail = Some(Known::Unavailable(UnavailableReason::RpcTimeout));
        assert!(!should_cache_checkpoint(
            &Known::Known(U256::ZERO),
            &[bad_clmm]
        ));

        let mut bad_lending = ok_pos;
        bad_lending.lending_detail = Some(Known::Unavailable(UnavailableReason::RpcTimeout));
        assert!(!should_cache_checkpoint(
            &Known::Known(U256::ZERO),
            &[bad_lending]
        ));
    }

    #[test]
    fn bounds_reject_ten_year_one_second_cadence_in_o1_memory() {
        let start = 1_700_000_000u64;
        let ten_years = 10u64 * 365 * 86_400;
        let err = expand_cadence_timestamps(
            start,
            start + ten_years,
            &CheckpointCadence::CustomIntervalSecs(1),
        )
        .expect_err("10-year 1s cadence MUST fail immediately before allocating");
        assert!(matches!(err, IndexerError::InvalidInput(_)));

        // Below MIN_CADENCE_SECS fails immediately even on short windows.
        let err_cad = validate_history_bounds(
            start,
            start + 300,
            &CheckpointCadence::CustomIntervalSecs(MIN_CADENCE_SECS - 1),
            1,
            100,
        )
        .expect_err("cadence below MIN_CADENCE_SECS must be rejected");
        assert!(matches!(err_cad, IndexerError::InvalidInput(_)));

        // Exceeding MAX_ANALYZE_CHECKPOINTS fails immediately in O(1).
        let err_cnt = validate_history_bounds(
            start,
            start + 60 * 600,
            &CheckpointCadence::CustomIntervalSecs(60),
            1,
            10_000,
        )
        .expect_err("601 checkpoints must exceed MAX_ANALYZE_CHECKPOINTS=512");
        assert!(matches!(err_cnt, IndexerError::InvalidInput(_)));

        // Exceeding MAX_ANALYZE_BLOCK_SPAN fails immediately.
        let err_blk = validate_history_bounds(
            start,
            start + 86_400,
            &CheckpointCadence::Daily,
            1,
            MAX_ANALYZE_BLOCK_SPAN + 5,
        )
        .expect_err("oversized block span must be rejected");
        assert!(matches!(err_blk, IndexerError::InvalidInput(_)));

        // Valid 30-day daily window passes cleanly.
        let count = validate_history_bounds(
            start,
            start + 30 * 86_400,
            &CheckpointCadence::Daily,
            100,
            200_000,
        )
        .expect("30-day daily schedule should pass");
        assert_eq!(count, 31);
    }

    #[test]
    fn strict_canonical_pricing_never_backfills_head_prices_onto_unpriced_blocks() {
        let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC);
        let mut table = HistoricalPricingTable::strict_canonical_aave_oracle(base_usdc, 6);
        let eth_at_100 =
            AssetBasePrice::from_base_units_per_token(18, U256::from(3_100_000_000u64))
                .expect("price");
        let eth_at_200 =
            AssetBasePrice::from_base_units_per_token(18, U256::from(3_400_000_000u64))
                .expect("price");
        let _ = table
            .by_block_and_token
            .insert((100, BASE_WETH), Known::Known(eth_at_100));
        let _ = table
            .by_block_and_token
            .insert((200, BASE_WETH), Known::Known(eth_at_200));
        // Even if someone inserts a head fallback in `default_by_token`, strict mode MUST ignore it!
        let _ = table
            .default_by_token
            .insert(BASE_WETH, Known::Known(eth_at_200));

        assert_eq!(table.price_at(100, BASE_WETH), Known::Known(eth_at_100));
        assert_eq!(table.price_at(200, BASE_WETH), Known::Known(eth_at_200));
        // Block 150 has NO canonical quote -> MUST return Unknown(MissingOraclePrice), NEVER eth_at_200!
        assert_eq!(
            table.price_at(150, BASE_WETH),
            Known::Unknown(UnknownReason::MissingOraclePrice)
        );
        // Base currency mathematical 1.0 identity holds at every block.
        assert!(matches!(table.price_at(150, BASE_USDC), Known::Known(_)));
    }

    #[test]
    fn missing_stablecoin_denominator_quote_leaves_dependent_assets_unknown() {
        let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC);
        let mut table = HistoricalPricingTable::strict_canonical_aave_oracle(base_usdc, 6);
        let base_unit_wad = pow10_u256(6)
            .checked_mul(U256::from(1_000_000_000_000_000_000u128))
            .expect("base_unit_wad");

        // Oracle returned a live USD quote for WETH ($3,200) at block 25_000_000,
        // but NO quote for the base stablecoin denominator BASE_USDC!
        let mut missing_denom: BTreeMap<Address, (u8, U256)> = BTreeMap::new();
        let _ = missing_denom.insert(BASE_WETH, (18, U256::from(320_000_000_000u64)));

        let inserted = insert_canonical_block_oracle_quotes(
            &mut table,
            25_000_000,
            base_usdc,
            BASE_WETH,
            base_unit_wad,
            &missing_denom,
        );
        assert_eq!(
            inserted, 0,
            "missing base stablecoin oracle quote must NOT synthesize nominal $1.00 USD fallback"
        );
        assert_eq!(
            table.price_at(25_000_000, BASE_WETH),
            Known::Unknown(UnknownReason::MissingOraclePrice)
        );
        assert_eq!(
            table.price_at(25_000_000, Address::ZERO),
            Known::Unknown(UnknownReason::MissingOraclePrice)
        );

        // Once the canonical block DOES return a non-zero BASE_USDC denominator quote ($0.9995),
        // WETH is priced cleanly via exact checked 512-bit cross-rate!
        let mut with_denom = missing_denom;
        let _ = with_denom.insert(BASE_USDC, (6, U256::from(99_950_000u64)));
        let inserted_ok = insert_canonical_block_oracle_quotes(
            &mut table,
            25_000_001,
            base_usdc,
            BASE_WETH,
            base_unit_wad,
            &with_denom,
        );
        assert_eq!(inserted_ok, 2);
        assert!(matches!(
            table.price_at(25_000_001, BASE_WETH),
            Known::Known(_)
        ));
        assert!(matches!(
            table.price_at(25_000_001, Address::ZERO),
            Known::Known(_)
        ));
    }

    #[test]
    fn w3_compute_position_value_base_handles_aave_usd_e8_lending_debt_morpho_clmm_lst_and_gauges()
    {
        let usdc_usd_e8_price = AssetBasePrice {
            decimals: 8,
            price_base_e18: U256::from(1_000_000u64) * U256::from(1_000_000_000_000_000_000u128),
        };
        let unit_6dec_price = AssetBasePrice {
            decimals: 6,
            price_base_e18: U256::from(1_000_000u64) * U256::from(1_000_000_000_000_000_000u128),
        };
        let bogus_pool_price = Known::Known(AssetBasePrice {
            decimals: 18,
            price_base_e18: U256::from(999_000_000u64) * U256::from(1_000_000_000_000_000_000u128),
        });

        let base_pos = |protocol, kind| DiscoveredPosition {
            protocol,
            contract: Address::repeat_byte(0xAB),
            kind,
            status: PositionActivityStatus::Active,
            balance_or_shares: Known::Known(U256::ZERO),
            debt_amount: None,
            claimable_rewards: None,
            exchange_rate_e18: None,
            clmm_detail: None,
            lending_detail: None,
            yield_tag: YieldComponentKind::NativeYield,
            first_seen_block: Some(100),
            last_seen_block: Some(100),
        };

        // 1. Aave LendingAccount converts USD-e8 directly (never using `bogus_pool_price`!).
        //    $1,000 collateral - $400 debt = $600 => 600_000_000 USDC base units!
        let mut aave = base_pos(ProtocolId::AaveV3, DiscoveredPositionKind::LendingAccount);
        aave.balance_or_shares = Known::Known(U256::from(100_000_000_000u64));
        aave.debt_amount = Some(Known::Known(U256::from(40_000_000_000u64)));
        assert_eq!(
            compute_position_value_base(&aave, bogus_pool_price.clone(), Some(usdc_usd_e8_price)),
            Known::Known(U256::from(600_000_000u64))
        );
        // Without canonical USD-e8 conversion, Aave reports MissingOraclePrice (never pool price!).
        assert_eq!(
            compute_position_value_base(&aave, bogus_pool_price.clone(), None),
            Known::Unknown(UnknownReason::MissingOraclePrice)
        );

        // 2. Active CLMM NFT returns Unsupported (never multiplies raw L by price(nfpm_address)!).
        let mut clmm = base_pos(ProtocolId::UniswapV3, DiscoveredPositionKind::ClmmNft);
        clmm.balance_or_shares = Known::Known(U256::from(123_456u64));
        assert_eq!(
            compute_position_value_base(&clmm, bogus_pool_price.clone(), Some(usdc_usd_e8_price)),
            Known::Unsupported(UnsupportedReason::ProtocolUnsupported)
        );
        // Closed zero-balance CLMM NFT values cleanly as 0.
        clmm.status = PositionActivityStatus::HistoricalClosed;
        clmm.balance_or_shares = Known::Known(U256::ZERO);
        assert_eq!(
            compute_position_value_base(&clmm, bogus_pool_price.clone(), Some(usdc_usd_e8_price)),
            Known::Known(U256::ZERO)
        );

        // 3. LendingMarket borrow-only position (balance=0, debt=500) returns Unsupported (NOT 0!).
        let mut borrow_only = base_pos(
            ProtocolId::MoonwellCore,
            DiscoveredPositionKind::LendingMarket,
        );
        borrow_only.debt_amount = Some(Known::Known(U256::from(500_000_000u64)));
        assert_eq!(
            compute_position_value_base(&borrow_only, Known::Known(unit_6dec_price), None),
            Known::Unsupported(UnsupportedReason::ProtocolUnsupported)
        );
        // LendingMarket with 1000 shares @ 1.2x exchange_rate (=1200) - 500 debt = 700!
        borrow_only.balance_or_shares = Known::Known(U256::from(1_000_000_000u64));
        borrow_only.exchange_rate_e18 =
            Some(Known::Known(U256::from(1_200_000_000_000_000_000u128)));
        assert_eq!(
            compute_position_value_base(&borrow_only, Known::Known(unit_6dec_price), None),
            Known::Known(U256::from(700_000_000u64))
        );

        // 4. Morpho collateral-only position returns Unsupported (NOT 0!).
        let mut morpho = base_pos(ProtocolId::MorphoBlue, DiscoveredPositionKind::MorphoMarket);
        morpho.lending_detail = Some(Known::Known(LendingAccountObservation {
            total_collateral_base: U256::from(5_000_000u64),
            total_debt_base: U256::ZERO,
            available_borrows_base: U256::ZERO,
            health_factor_wad: U256::MAX,
        }));
        assert_eq!(
            compute_position_value_base(&morpho, bogus_pool_price, Some(usdc_usd_e8_price)),
            Known::Unsupported(UnsupportedReason::ProtocolUnsupported)
        );

        // 5. TokenBalance with LST exchange_rate_e18 = 1.15 scales 1000 -> 1150!
        let mut lst = base_pos(ProtocolId::Lido, DiscoveredPositionKind::TokenBalance);
        lst.balance_or_shares = Known::Known(U256::from(1_000_000_000u64));
        lst.exchange_rate_e18 = Some(Known::Known(U256::from(1_150_000_000_000_000_000u128)));
        assert_eq!(
            compute_position_value_base(&lst, Known::Known(unit_6dec_price), None),
            Known::Known(U256::from(1_150_000_000u64))
        );

        // 6. StakedGauge with non-zero claimable_rewards refuses silent omission!
        let mut gauge = base_pos(ProtocolId::AerodromeV2, DiscoveredPositionKind::StakedGauge);
        gauge.balance_or_shares = Known::Known(U256::from(1_000_000u64));
        gauge.claimable_rewards = Some(Known::Known(U256::from(42u64)));
        assert_eq!(
            compute_position_value_base(&gauge, Known::Known(unit_6dec_price), None),
            Known::Unknown(UnknownReason::MissingOraclePrice)
        );
    }

    #[test]
    fn w5_aave_v4_historical_nav_uses_26_decimal_value_scale() {
        // USDC base currency (6 decimals): $1 = 1_000_000 base units.
        let usdc_usd_e8_price = AssetBasePrice {
            decimals: 8,
            price_base_e18: U256::from(1_000_000u64) * U256::from(1_000_000_000_000_000_000u128),
        };
        // ETH base currency (18 decimals) @ $2,000/ETH: $1 = 5e14 wei.
        let eth_usd_e8_price = AssetBasePrice {
            decimals: 8,
            price_base_e18: U256::from(500_000_000_000_000u64)
                * U256::from(1_000_000_000_000_000_000u128),
        };
        let bogus_pool_price = Known::Known(AssetBasePrice {
            decimals: 18,
            price_base_e18: U256::from(999_000_000u64) * U256::from(1_000_000_000_000_000_000u128),
        });
        let v4_one_dollar = U256::from(10u64).pow(U256::from(26u64));

        // 1. $1 debt-free Aave v4 collateral (`10^26`) -> exact $1 NAV (`1_000_000` USDC), NEVER 10^24!
        let mut aave_v4 = DiscoveredPosition {
            protocol: ProtocolId::AaveV4,
            contract: Address::repeat_byte(0xA4),
            kind: DiscoveredPositionKind::LendingAccount,
            status: PositionActivityStatus::Active,
            balance_or_shares: Known::Known(v4_one_dollar),
            debt_amount: Some(Known::Known(U256::ZERO)),
            claimable_rewards: None,
            exchange_rate_e18: None,
            clmm_detail: None,
            lending_detail: None,
            yield_tag: YieldComponentKind::NativeYield,
            first_seen_block: Some(100),
            last_seen_block: Some(100),
        };
        assert_eq!(
            compute_position_value_base(
                &aave_v4,
                bogus_pool_price.clone(),
                Some(usdc_usd_e8_price)
            ),
            Known::Known(U256::from(1_000_000u64)),
            "$1 debt-free Aave v4 collateral must value as $1.00 USDC"
        );
        assert_eq!(
            compute_position_value_base(&aave_v4, bogus_pool_price.clone(), Some(eth_usd_e8_price)),
            Known::Known(U256::from(500_000_000_000_000u64)),
            "$1 debt-free Aave v4 collateral must value as 0.0005 ETH at $2,000/ETH"
        );

        // 2. $1,500 collateral (`1500 * 10^26`) with $400 unscaled RAY debt (`400 * 10^26`) -> $1,100 net NAV!
        let raw_debt_ray =
            U256::from(400u64) * v4_one_dollar * U256::from(10u64).pow(U256::from(27u64));
        let unscaled_debt = hpm_protocols::abi::aave_v4::unscale_debt_value_ray_ceil(raw_debt_ray);
        aave_v4.balance_or_shares = Known::Known(U256::from(1_500u64) * v4_one_dollar);
        aave_v4.debt_amount = Some(Known::Known(unscaled_debt));
        assert_eq!(
            compute_position_value_base(
                &aave_v4,
                bogus_pool_price.clone(),
                Some(usdc_usd_e8_price)
            ),
            Known::Known(U256::from(1_100_000_000u64)),
            "$1,500 collateral - $400 debt must value as $1,100.00 USDC"
        );
        // Same position in ETH base currency @ $2,000/ETH -> 0.55 ETH (`55 * 10^16` wei).
        assert_eq!(
            compute_position_value_base(&aave_v4, bogus_pool_price.clone(), Some(eth_usd_e8_price)),
            Known::Known(U256::from(550_000_000_000_000_000u128)),
            "$1,100 net Aave v4 NAV must value as 0.55 ETH at $2,000/ETH"
        );

        // 3. Underwater Aave v4 (debt > collateral) stays Unsupported (never clamps to 0).
        aave_v4.debt_amount = Some(Known::Known(U256::from(1_600u64) * v4_one_dollar));
        assert_eq!(
            compute_position_value_base(&aave_v4, bogus_pool_price, Some(usdc_usd_e8_price)),
            Known::Unsupported(UnsupportedReason::ProtocolUnsupported)
        );
    }

    #[test]
    fn run_header_cache_rejects_same_height_and_parent_hash_mismatches_and_clears_atomically() {
        let mk = |num: u64, hash_b: u8, parent_b: u8, sr_b: u8, ts: u64| SnapshotHeader {
            chain: Chain::Base,
            block_number: num,
            block_hash: B256::repeat_byte(hash_b),
            parent_hash: B256::repeat_byte(parent_b),
            state_root: B256::repeat_byte(sr_b),
            timestamp: ts,
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        };

        let h99 = mk(99, 0x10, 0x01, 0xA0, 1_000);
        let h100 = mk(100, 0x20, 0x10, 0xA1, 1_002);
        let h101 = mk(101, 0x30, 0x20, 0xA2, 1_004);

        // 1. Contiguous valid headers insert cleanly; identical re-insert succeeds;
        //    `is_verified` rejects any tampered identity field.
        let cache = RunHeaderCache::default();
        assert!(cache.insert_checked(h99, CacheOrigin::RedbCache).is_ok());
        assert!(cache.insert_checked(h100, CacheOrigin::RpcArchive).is_ok());
        assert!(cache.insert_checked(h101, CacheOrigin::RpcArchive).is_ok());
        assert!(cache.insert_checked(h100, CacheOrigin::RedbCache).is_ok());
        assert!(cache.is_verified(&h100));
        assert!(!cache.is_verified(&mk(100, 0x20, 0xFF, 0xA1, 1_002)));
        assert!(!cache.is_verified(&mk(100, 0x20, 0x10, 0xFF, 1_002)));
        assert!(!cache.is_verified(&mk(100, 0x20, 0x10, 0xA1, 9_999)));

        // 2. Same-height conflicting hash clears the ENTIRE cache and returns ReorgDetected.
        let err = cache
            .insert_checked(mk(100, 0x29, 0x10, 0xA1, 1_002), CacheOrigin::RpcArchive)
            .expect_err("same-height hash conflict must fail closed");
        assert!(matches!(err, RpcError::ReorgDetected { .. }));
        assert!(cache.get(99).is_none());
        assert!(cache.get(100).is_none());
        assert!(cache.get(101).is_none());

        // 3. Predecessor parent-hash mismatch (block N inserted whose parent_hash != N-1.block_hash)
        //    clears the entire cache atomically and returns ReorgDetected.
        assert!(cache.insert_checked(h99, CacheOrigin::RedbCache).is_ok());
        let bad_100 = mk(100, 0x22, 0xEE, 0xA1, 1_002);
        let err = cache
            .insert_checked(bad_100, CacheOrigin::RpcArchive)
            .expect_err("predecessor parent-hash mismatch must fail closed");
        assert!(matches!(err, RpcError::ReorgDetected { .. }));
        assert!(cache.get(99).is_none());
        assert!(cache.get(100).is_none());

        // 4. Successor parent-hash mismatch (block N inserted whose block_hash != N+1.parent_hash)
        //    clears the entire cache atomically and returns ReorgDetected.
        assert!(cache.insert_checked(h101, CacheOrigin::RpcArchive).is_ok());
        let bad_pred_100 = mk(100, 0x99, 0x10, 0xA1, 1_002);
        let err = cache
            .insert_checked(bad_pred_100, CacheOrigin::RpcArchive)
            .expect_err("successor parent-hash mismatch must fail closed");
        assert!(matches!(err, RpcError::ReorgDetected { .. }));
        assert!(cache.get(100).is_none());
        assert!(cache.get(101).is_none());
    }

    #[test]
    fn public_history_futures_are_send_for_axum_handlers() {
        fn assert_send<F: Future + Send>(_: F) {}

        async fn call_ts(
            client: &ErpcClient,
            store: &IndexerStore,
            cadence: &CheckpointCadence,
            s: &str,
        ) {
            let _ = resolve_block_by_timestamp_cached(client, store, Chain::Base, 0, 0, 1).await;
            let _ = (cadence, s);
        }

        async fn call_sched(
            client: &ErpcClient,
            store: &IndexerStore,
            cadence: &CheckpointCadence,
            s: &str,
        ) {
            let _ =
                resolve_checkpoint_schedule(client, store, Chain::Base, 0, 1, cadence, 0, 1).await;
            let _ = s;
        }

        async fn call_hist(
            client: &ErpcClient,
            registry: &ContractRegistry,
            store: &IndexerStore,
            req: &WalletHistoryRequest,
            s: &str,
        ) {
            let _ = reconstruct_wallet_history(client, registry, store, req).await;
            let _ = s;
        }

        async fn call_both(
            client: &ErpcClient,
            registry: &ContractRegistry,
            store: &IndexerStore,
            disc: &WalletDiscoveryRequest,
            hist: &WalletHistoryRequest,
            s: &str,
        ) {
            let _ = hist
                .reconstruct_with_discovery(client, registry, store, disc)
                .await;
            let _ = s;
        }

        fn check(
            client: ErpcClient,
            registry: ContractRegistry,
            store: IndexerStore,
            cadence: CheckpointCadence,
            disc: WalletDiscoveryRequest,
            hist: WalletHistoryRequest,
            s: String,
        ) {
            assert_send(async move {
                call_ts(&client, &store, &cadence, &s).await;
                call_sched(&client, &store, &cadence, &s).await;
                call_hist(&client, &registry, &store, &hist, &s).await;
                call_both(&client, &registry, &store, &disc, &hist, &s).await;
            });
        }
        let check_fn: fn(
            ErpcClient,
            ContractRegistry,
            IndexerStore,
            CheckpointCadence,
            WalletDiscoveryRequest,
            WalletHistoryRequest,
            String,
        ) = check;
        let _ = check_fn;
    }

    #[tokio::test]
    #[expect(
        clippy::indexing_slicing,
        clippy::too_many_lines,
        reason = "loopback JSON-RPC parity test for batched schedule resolution across disk and in-memory stores"
    )]
    async fn batched_checkpoint_schedule_matches_between_on_disk_and_in_memory_stores() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use std::time::Duration;

        use hpm_rpc::{ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
        use url::Url;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let live_batches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let batches = Arc::clone(&live_batches);
        let missing = Arc::new(AtomicBool::new(false));
        let missing_srv = Arc::clone(&missing);

        let srv = thread::spawn(move || {
            let block_json = |num: u64| -> serde_json::Value {
                let mut hash = [0u8; 32];
                hash[24..32].copy_from_slice(&num.to_be_bytes());
                let mut parent = [0u8; 32];
                parent[24..32].copy_from_slice(&num.saturating_sub(1).to_be_bytes());
                let ts = 1_795_000_000u64.saturating_add(num.saturating_mul(12));
                serde_json::json!({
                    "number": format!("{num:#x}"),
                    "hash": format!("{:#x}", B256::from(hash)),
                    "parentHash": format!("{:#x}", B256::from(parent)),
                    "nonce": "0x0000000000000000",
                    "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "stateRoot": format!("{:#x}", B256::repeat_byte(0xAA)),
                    "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "miner": "0x0000000000000000000000000000000000000000",
                    "mixHash": format!("{:#x}", B256::repeat_byte(0x77)),
                    "difficulty": "0x0",
                    "extraData": "0x",
                    "gasLimit": "0x1c9c380",
                    "gasUsed": "0x5208",
                    "timestamp": format!("{ts:#x}"),
                    "baseFeePerGas": "0x3b9aca00",
                    "transactions": [],
                    "uncles": []
                })
            };

            let handle_one = |req_v: &serde_json::Value| -> serde_json::Value {
                let id = req_v["id"].clone();
                let method = req_v["method"].as_str().unwrap_or_default();
                let result = match method {
                    "eth_getBlockByNumber" => {
                        let raw = req_v["params"][0].as_str().unwrap_or("0x0");
                        let num =
                            u64::from_str_radix(raw.trim_start_matches("0x"), 16).unwrap_or(0);
                        if num == 135 && missing_srv.load(Ordering::SeqCst) {
                            serde_json::Value::Null
                        } else {
                            block_json(num)
                        }
                    }
                    "eth_getBlockByHash" => {
                        let hash_hex = req_v["params"][0].as_str().unwrap_or_default();
                        let parsed: B256 = hash_hex.parse().unwrap_or(B256::ZERO);
                        let mut tail = [0u8; 8];
                        tail.copy_from_slice(&parsed.as_slice()[24..32]);
                        block_json(u64::from_be_bytes(tail))
                    }
                    _ => serde_json::json!(null),
                };
                serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result })
            };

            while !stop_srv.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut content_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                while let Ok(n) = stream.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().ok();
                            }
                        }
                    }
                    if let (Some(he), Some(cl)) = (header_end, content_len)
                        && buf.len() >= he + cl
                    {
                        break;
                    }
                }
                let Some(he) = header_end else {
                    continue;
                };
                let body = &buf[he..];
                let req_v: serde_json::Value =
                    serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
                if req_v.is_array()
                    && String::from_utf8_lossy(&buf[..he])
                        .to_ascii_lowercase()
                        .contains("x-erpc-skip-cache-read: true")
                {
                    batches.fetch_add(1, Ordering::SeqCst);
                }
                let resp_v = match req_v {
                    serde_json::Value::Array(items) => {
                        serde_json::Value::Array(items.iter().map(handle_one).collect())
                    }
                    single => handle_one(&single),
                };
                let resp_body = resp_v.to_string();
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(http.as_bytes());
            }
        });

        let mut endpoints = BTreeMap::new();
        endpoints.insert(
            Chain::Base,
            Url::parse(&format!("http://127.0.0.1:{port}")).unwrap(),
        );
        let erpc = ErpcClient::new(
            ErpcConfig::from_endpoints(
                endpoints,
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::AllowLocalForkPath,
            )
            .unwrap(),
        )
        .unwrap();

        let dir = tempfile::TempDir::new().unwrap();
        let disk_store = IndexerStore::open(dir.path()).unwrap();
        let mem_store = IndexerStore::open_in_memory().unwrap();

        let from_ts = 1_795_000_000u64 + 100 * 12;
        let to_ts = 1_795_000_000u64 + 130 * 12;
        let cadence = CheckpointCadence::CustomIntervalSecs(120);

        let disk_cold = resolve_checkpoint_schedule(
            &erpc,
            &disk_store,
            Chain::Base,
            from_ts,
            to_ts,
            &cadence,
            95,
            135,
        )
        .await
        .unwrap();
        let mem_cold = resolve_checkpoint_schedule(
            &erpc,
            &mem_store,
            Chain::Base,
            from_ts,
            to_ts,
            &cadence,
            95,
            135,
        )
        .await
        .unwrap();

        assert_eq!(disk_cold.len(), 4);
        assert_eq!(disk_cold, mem_cold);

        // Second call MUST serve every resolved checkpoint from the batched redb cache!
        let disk_warm = resolve_checkpoint_schedule(
            &erpc,
            &disk_store,
            Chain::Base,
            from_ts,
            to_ts,
            &cadence,
            95,
            135,
        )
        .await
        .unwrap();
        let mem_warm = resolve_checkpoint_schedule(
            &erpc,
            &mem_store,
            Chain::Base,
            from_ts,
            to_ts,
            &cadence,
            95,
            135,
        )
        .await
        .unwrap();
        assert_eq!(disk_warm, mem_warm);
        assert!(
            mem_warm.iter().all(|r| r.origin == CacheOrigin::RedbCache),
            "warm batched schedule must hit redb cache for every checkpoint: {mem_warm:?}"
        );

        // Request twenty cached anchor/successor pairs. Short schedules above
        // keep the original single reads. Larger ones must still bypass eRPC's cache.
        assert_eq!(live_batches.load(Ordering::SeqCst), 0);
        let store = IndexerStore::open_in_memory().unwrap();
        let longer = from_ts + 19 * 120;
        let resolve = || {
            resolve_checkpoint_schedule(
                &erpc,
                &store,
                Chain::Base,
                from_ts,
                longer,
                &cadence,
                95,
                295,
            )
        };
        let expected = resolve().await.unwrap();
        let warm = resolve().await.unwrap();
        assert!(live_batches.load(Ordering::SeqCst) > 0);
        assert_eq!(warm.len(), 20);
        assert!(
            warm.iter()
                .zip(&expected)
                .all(|(a, b)| a.header.to_block_ref() == b.header.to_block_ref()
                    && a.header.state_root == b.header.state_root
                    && a.origin == CacheOrigin::RedbCache
                    && a.rpc_calls_used == 0)
        );

        // A stale header with the same hash must still invalidate the suffix.
        let target = warm[17];
        let stale = SnapshotHeader {
            state_root: B256::ZERO,
            ..target.header
        };
        store
            .cache_ts_resolution(Chain::Base, target.target_unix_secs, &stale)
            .unwrap();
        let recovered = resolve().await.unwrap();
        assert_eq!(recovered.len(), warm.len());
        assert!(
            recovered
                .iter()
                .zip(&warm)
                .all(|(a, b)| a.header.to_block_ref() == b.header.to_block_ref()
                    && a.header.state_root == b.header.state_root)
        );
        assert_eq!(recovered[17].origin, CacheOrigin::RpcArchive);
        let saved = store
            .get_cached_ts_resolution(Chain::Base, target.target_unix_secs)
            .unwrap()
            .unwrap();
        assert_eq!(saved.state_root, target.header.state_root);
        assert_eq!(saved.to_block_ref(), target.header.to_block_ref());

        // Warm cashflow blocks between checkpoints must also bypass eRPC's cache.
        // Use a separate store so no schedule lookup can satisfy this check.
        let cash_store = IndexerStore::open_in_memory().unwrap();
        let blocks: BTreeSet<_> = (100..141).collect();
        let read = || async {
            fetch_cashflow_headers(
                &erpc,
                &cash_store,
                Chain::Base,
                blocks.clone(),
                &RunHeaderCache::default(),
            )
            .await
            .unwrap()
        };
        let cold = read().await;
        cash_store.cache_block_headers_batch(&cold).unwrap();
        let before = live_batches.load(Ordering::SeqCst);
        let warm = read().await;
        assert!(live_batches.load(Ordering::SeqCst) > before);
        let records = |headers: &[SnapshotHeader]| {
            headers
                .iter()
                .map(crate::store::CachedHeaderRecord::from_snapshot_header)
                .collect::<Vec<_>>()
        };
        assert_eq!(records(&warm), records(&cold));

        // Even with the right hash a changed state root must trigger a
        // fresh read. Do not leave the rejected cache suffix on disk.
        let stale = SnapshotHeader {
            state_root: B256::ZERO,
            ..cold[37]
        };
        cash_store.cache_block_header(&stale).unwrap();
        assert_eq!(records(&read().await), records(&cold));
        assert!(
            cash_store
                .get_cached_block_header(Chain::Base, 140)
                .unwrap()
                .is_none()
        );

        // A null in an extended run must invalidate the suffix and
        // retry the missing height before replaying earlier checks.
        cash_store.cache_block_headers_batch(&cold).unwrap();
        let cached = cold.iter().map(|h| (h.block_number, *h)).collect();
        let cache = RunHeaderCache::default();
        cache
            .insert_checked(cold[0], CacheOrigin::RedbCache)
            .unwrap();
        missing.store(true, Ordering::SeqCst);
        let result = verify_anchor_run(
            &erpc,
            &cash_store,
            Chain::Base,
            &cached,
            &cache,
            AnchorRun::Extended,
        )
        .await;
        assert!(
            matches!(result, Err(IndexerError::Rpc(RpcError::BlockNotFound { selector, .. })) if selector == "0x87")
        );
        assert!(cache.get(100).is_none());
        assert!(
            cash_store
                .get_cached_block_header(Chain::Base, 134)
                .unwrap()
                .is_some()
        );
        assert!(
            cash_store
                .get_cached_block_header(Chain::Base, 135)
                .unwrap()
                .is_none()
        );
        assert!(
            cash_store
                .get_cached_block_header(Chain::Base, 140)
                .unwrap()
                .is_none()
        );

        stop.store(true, Ordering::SeqCst);
        let _ = srv.join();
    }
}
