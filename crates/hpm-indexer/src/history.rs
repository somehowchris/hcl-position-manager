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
    DiscoveredInteraction, DiscoveredPosition, DiscoveredPositionKind, InteractionDirection,
    LendingAccountObservation, PositionActivityStatus, TxLogKey, WalletLogFootprint,
    WalletLogScanBounds, execute_pinned_discovery_probes, interaction_tx_key,
    scan_wallet_log_footprint,
};
use crate::error::IndexerError;
use crate::store::IndexerStore;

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
    for hdr in headers {
        if hdr.chain != chain || !seen_blocks.insert(hdr.block_number) {
            continue;
        }
        blocks_queried = blocks_queried.saturating_add(1);

        let results = match client.multicall3_pinned(hdr, &calls).await {
            Ok(res) => res,
            Err(err @ RpcError::ReorgDetected { .. })
                if reorg_policy == OracleReorgPolicy::Propagate =>
            {
                return Err(IndexerError::Rpc(err));
            }
            Err(_) => {
                // Archive state unavailable or oracle call failed at this canonical block: omit
                // quotes cleanly so historical checkpoint reports honest Unknown(MissingOraclePrice).
                continue;
            }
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

/// In-memory write buffer accumulating fetched archive block headers and proven timestamp
/// resolutions so `resolve_block_by_timestamp_cached`, `resolve_checkpoint_schedule`, and
/// `reconstruct_wallet_history` commit all cache updates in a single ACID `redb` transaction.
#[derive(Default)]
struct PendingHistoryCacheWrites {
    headers: BTreeMap<u64, SnapshotHeader>,
    ts_resolutions: Vec<(u64, SnapshotHeader)>,
}

impl PendingHistoryCacheWrites {
    fn invalidate_from_block(&mut self, from_block: u64) {
        let _ = self.headers.split_off(&from_block);
        let ts_cutoff = from_block.saturating_sub(1);
        self.ts_resolutions
            .retain(|(_, hdr)| hdr.block_number < ts_cutoff);
    }

    fn flush<B: AsRef<[u8]>>(
        &mut self,
        store: &IndexerStore,
        chain: Chain,
        owner: Address,
        checkpoints: &[(u64, B)],
    ) -> Result<(), IndexerError> {
        if self.headers.is_empty() && self.ts_resolutions.is_empty() && checkpoints.is_empty() {
            return Ok(());
        }
        let headers: Vec<SnapshotHeader> = self.headers.values().copied().collect();
        store.commit_history_cache_batch(
            chain,
            owner,
            &headers,
            &self.ts_resolutions,
            checkpoints,
        )?;
        self.headers.clear();
        self.ts_resolutions.clear();
        Ok(())
    }
}

/// Resolves `target_unix_secs` to the latest block in `[low_block, high_block]` with
/// `block.timestamp <= target_unix_secs` (`SPEC-08 §4.1`).
///
/// Uses monotonic binary search over archive headers backed by `redb` (`ts_to_block` + block-header
/// cache) so repeated range queries incur **ZERO redundant RPC calls**.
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
    let mut pending = PendingHistoryCacheWrites::default();
    let res = resolve_block_by_timestamp_buffered(
        client,
        store,
        &mut pending,
        chain,
        target_unix_secs,
        low_block,
        high_block,
    )
    .await?;
    let empty_cp: &[(u64, &[u8])] = &[];
    pending.flush(store, chain, Address::ZERO, empty_cp)?;
    Ok(res)
}

#[expect(
    clippy::too_many_lines,
    reason = "checks O(1) ts_to_block cache, tightens redb + pending bracket, and executes monotonic archive binary search"
)]
async fn resolve_block_by_timestamp_buffered(
    client: &ErpcClient,
    store: &IndexerStore,
    pending: &mut PendingHistoryCacheWrites,
    chain: Chain,
    target_unix_secs: u64,
    low_block: u64,
    high_block: u64,
) -> Result<TimestampBlockResolution, IndexerError> {
    if low_block > high_block {
        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
            "low_block ({low_block}) > high_block ({high_block})"
        ))));
    }

    let mut rpc_calls_used: usize = 0;

    // 1. Direct O(1) hit in `ts_to_block` redb table — verified canonical against eRPC (`M12`).
    if let Some(cached) = store.get_cached_ts_resolution(chain, target_unix_secs)?
        && cached.block_number >= low_block
        && cached.block_number <= high_block
        && cached.timestamp <= target_unix_secs
    {
        let mut canonical_ok = verify_cached_header_or_invalidate(
            client,
            store,
            pending,
            chain,
            &cached,
            &mut rpc_calls_used,
        )
        .await?;
        if canonical_ok
            && let Some(next_blk) = cached.block_number.checked_add(1)
            && next_blk <= high_block
        {
            // Require a verified canonical `next_blk` header with `timestamp > target_unix_secs`
            // whenever `next_blk <= high_block`! If `next_blk` is absent from cache (e.g. purged
            // on reorg or `high_block` widened), fall through to verified binary search rather
            // than serving a potentially stale `ts_to_block` hit!
            let next_hdr = if let Some(&hdr) = pending.headers.get(&next_blk) {
                Some(hdr)
            } else {
                store.get_cached_block_header(chain, next_blk)?
            };
            if let Some(next_hdr) = next_hdr {
                canonical_ok = next_hdr.timestamp > target_unix_secs
                    && verify_cached_header_or_invalidate(
                        client,
                        store,
                        pending,
                        chain,
                        &next_hdr,
                        &mut rpc_calls_used,
                    )
                    .await?;
            } else {
                canonical_ok = false;
            }
        }
        if canonical_ok {
            return Ok(TimestampBlockResolution {
                target_unix_secs,
                header: cached,
                origin: CacheOrigin::RedbCache,
                rpc_calls_used,
            });
        }
    }

    // 2. Bracket narrowing from cached archive block headers in `redb` + current batch buffer —
    //    verified canonical (`M12`).
    let mut bracket =
        store.cached_timestamp_bracket(chain, target_unix_secs, low_block, high_block)?;
    for (&blk, &hdr) in pending.headers.range(low_block..=high_block) {
        if hdr.timestamp <= target_unix_secs {
            if bracket.lower.is_none_or(|prev| blk > prev.block_number) {
                bracket.lower = Some(hdr);
            }
        } else if bracket.upper.is_none_or(|prev| blk < prev.block_number) {
            bracket.upper = Some(hdr);
        }
    }
    if let Some(lo) = bracket.lower
        && !verify_cached_header_or_invalidate(
            client,
            store,
            pending,
            chain,
            &lo,
            &mut rpc_calls_used,
        )
        .await?
    {
        bracket.lower = None;
        bracket.upper = None;
    }
    if let Some(hi) = bracket.upper
        && !verify_cached_header_or_invalidate(
            client,
            store,
            pending,
            chain,
            &hi,
            &mut rpc_calls_used,
        )
        .await?
    {
        bracket.upper = None;
    }

    if let Some(lo) = bracket.lower {
        let proven_adjacent = bracket
            .upper
            .is_some_and(|hi| lo.block_number.checked_add(1) == Some(hi.block_number));
        if proven_adjacent {
            pending.ts_resolutions.push((target_unix_secs, lo));
            let _ = pending.headers.insert(lo.block_number, lo);
            return Ok(TimestampBlockResolution {
                target_unix_secs,
                header: lo,
                origin: CacheOrigin::RedbCache,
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
            // Exact timestamp match at the caller's upper bound without proving `high_block + 1 > target`:
            // serve from block-header cache without writing an unproven entry into `ts_to_block`.
            return Ok(TimestampBlockResolution {
                target_unix_secs,
                header: lo,
                origin: CacheOrigin::RedbCache,
                rpc_calls_used,
            });
        }
    }

    let mut search_low = bracket.lower.map_or(low_block, |h| h.block_number);
    let mut search_high = bracket
        .upper
        .map_or(high_block, |h| h.block_number.saturating_sub(1));
    let mut proven_upper_bound: Option<u64> = bracket.upper.map(|h| h.block_number);

    let mut best = if let Some(h) = bracket.lower {
        h
    } else {
        let lo_hdr = fetch_or_cached_header(
            client,
            store,
            pending,
            chain,
            search_low,
            &mut rpc_calls_used,
        )
        .await?;
        if lo_hdr.timestamp > target_unix_secs {
            return Err(IndexerError::Rpc(RpcError::BlockNotFound {
                chain,
                selector: format!(
                    "no block in [{low_block}, {high_block}] has timestamp <= {target_unix_secs} (block {low_block} has timestamp {})",
                    lo_hdr.timestamp
                ),
            }));
        }
        if search_low == search_high {
            if proven_upper_bound.is_none() && lo_hdr.timestamp < target_unix_secs {
                return Err(IndexerError::InvalidInput(Cow::Owned(format!(
                    "requested end timestamp ({target_unix_secs}) exceeds upper bound block {search_high} timestamp ({})",
                    lo_hdr.timestamp
                ))));
            }
            if proven_upper_bound.is_some_and(|ub| lo_hdr.block_number.checked_add(1) == Some(ub)) {
                pending.ts_resolutions.push((target_unix_secs, lo_hdr));
                let _ = pending.headers.insert(lo_hdr.block_number, lo_hdr);
            }
            return Ok(TimestampBlockResolution {
                target_unix_secs,
                header: lo_hdr,
                origin: if rpc_calls_used == 0 {
                    CacheOrigin::RedbCache
                } else {
                    CacheOrigin::RpcArchive
                },
                rpc_calls_used,
            });
        }
        lo_hdr
    };

    if bracket.upper.is_none() {
        let hi_hdr = fetch_or_cached_header(
            client,
            store,
            pending,
            chain,
            search_high,
            &mut rpc_calls_used,
        )
        .await?;
        if hi_hdr.timestamp < target_unix_secs {
            return Err(IndexerError::InvalidInput(Cow::Owned(format!(
                "requested end timestamp ({target_unix_secs}) exceeds upper bound block {search_high} timestamp ({})",
                hi_hdr.timestamp
            ))));
        }
        if hi_hdr.timestamp == target_unix_secs {
            // Exact timestamp match at `high_block` without proving `high_block + 1 > target_unix_secs`:
            // never cache into `ts_to_block` so later wider queries cannot read an unproven clamp!
            return Ok(TimestampBlockResolution {
                target_unix_secs,
                header: hi_hdr,
                origin: if rpc_calls_used == 0 {
                    CacheOrigin::RedbCache
                } else {
                    CacheOrigin::RpcArchive
                },
                rpc_calls_used,
            });
        }
        proven_upper_bound = Some(hi_hdr.block_number);
        search_high = search_high.saturating_sub(1);
    }

    search_low = search_low.saturating_add(1);
    while search_low <= search_high {
        let mid = search_low.saturating_add(search_high.saturating_sub(search_low) / 2);
        let hdr =
            fetch_or_cached_header(client, store, pending, chain, mid, &mut rpc_calls_used).await?;
        if hdr.timestamp <= target_unix_secs {
            // True upper-bound binary search: NEVER break early on `==`, because L2 chains
            // (e.g. Arbitrum One) can emit multiple consecutive blocks with identical timestamps!
            best = hdr;
            match mid.checked_add(1) {
                Some(next) => search_low = next,
                None => break,
            }
        } else {
            proven_upper_bound = Some(proven_upper_bound.map_or(mid, |prev| prev.min(mid)));
            if mid == 0 {
                break;
            }
            search_high = mid.saturating_sub(1);
        }
    }

    if proven_upper_bound.is_some_and(|ub| best.block_number.checked_add(1) == Some(ub)) {
        pending.ts_resolutions.push((target_unix_secs, best));
        let _ = pending.headers.insert(best.block_number, best);
    }
    Ok(TimestampBlockResolution {
        target_unix_secs,
        header: best,
        origin: if rpc_calls_used == 0 {
            CacheOrigin::RedbCache
        } else {
            CacheOrigin::RpcArchive
        },
        rpc_calls_used,
    })
}

/// Resolves a deterministic checkpoint schedule across `[from_ts, to_ts]` into ascending unique
/// canonical block headers, backed by `redb` caching.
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
    let mut pending = PendingHistoryCacheWrites::default();
    let resolved = resolve_checkpoint_schedule_buffered(
        client,
        store,
        &mut pending,
        chain,
        from_ts,
        to_ts,
        cadence,
        low_block,
        high_block,
    )
    .await?;
    let empty_cp: &[(u64, &[u8])] = &[];
    pending.flush(store, chain, Address::ZERO, empty_cp)?;
    Ok(resolved)
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit range + cadence + search bounds + batch write buffer"
)]
async fn resolve_checkpoint_schedule_buffered(
    client: &ErpcClient,
    store: &IndexerStore,
    pending: &mut PendingHistoryCacheWrites,
    chain: Chain,
    from_ts: u64,
    to_ts: u64,
    cadence: &CheckpointCadence,
    low_block: u64,
    high_block: u64,
) -> Result<Vec<TimestampBlockResolution>, IndexerError> {
    let _ = validate_history_bounds(from_ts, to_ts, cadence, low_block, high_block)?;

    let targets = expand_cadence_timestamps(from_ts, to_ts, cadence)?;
    let mut resolved = Vec::with_capacity(targets.len());
    let mut last_block: Option<u64> = None;

    for ts in targets {
        let res = resolve_block_by_timestamp_buffered(
            client, store, pending, chain, ts, low_block, high_block,
        )
        .await?;
        if last_block == Some(res.header.block_number) {
            continue;
        }
        last_block = Some(res.header.block_number);
        resolved.push(res);
    }

    Ok(resolved)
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
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates cached timestamp schedule resolution, adaptive log footprint scan, per-checkpoint archive Multicall3 probes, redb caching, and honest Known valuation"
)]
pub async fn reconstruct_wallet_history(
    client: &ErpcClient,
    registry: &ContractRegistry,
    store: &IndexerStore,
    req: &WalletHistoryRequest,
) -> Result<WalletHistoryReport, IndexerError> {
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

    // Branch-atomic retry loop (`R2-M6` / `M12`): if ANY post-scan or mid-checkpoint reorg is
    // detected, invalidate `redb` history caches from `scan_from`, discard partial results, and
    // restart `(schedule, footprint, all_cashflows, checkpoints)` TOGETHER on the new canonical
    // branch! NEVER pair a replacement checkpoint header with an old branch's footprint/cashflows.
    'attempt: for attempt in 0u8..2u8 {
        // Buffer all newly fetched archive headers, timestamp resolutions, and checkpoints across
        // this attempt so they commit atomically in ONE ACID `redb` write transaction strictly
        // after the final `R2-M6` post-checkpoint canonicality gate passes!
        let mut pending = PendingHistoryCacheWrites::default();

        // 1. Resolve deterministic ascending checkpoint schedule (cached in redb ts_to_block).
        let schedule = resolve_checkpoint_schedule_buffered(
            client,
            store,
            &mut pending,
            req.chain,
            req.from_ts,
            req.to_ts,
            &req.cadence,
            req.search_low_block,
            req.search_high_block,
        )
        .await?;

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
            return Ok(WalletHistoryReport {
                chain: req.chain,
                owner: req.owner,
                base_currency: req.base_currency,
                from_ts: req.from_ts,
                to_ts: req.to_ts,
                checkpoints: Vec::new(),
                all_cashflows: Vec::new(),
                rpc_timestamp_resolutions,
                cached_timestamp_resolutions,
            });
        };

        let scan_from = first_res.header.block_number;
        let scan_to = last_res.header.block_number;

        // 2. Scan wallet event footprint & external cashflows across [scan_from, scan_to].
        let footprint = scan_wallet_log_footprint(
            client,
            registry,
            Some(store),
            &spec,
            WalletLogScanBounds {
                pin_header: last_res.header,
                from_block: scan_from,
                to_block: scan_to,
                initial_chunk_size: req.initial_log_chunk_size.max(1),
            },
        )
        .await?;

        // Verify canonicality of ALL resolved schedule anchors AFTER log scanning so a mid-scan
        // reorg restarts `(schedule, footprint, cashflows, checkpoints)` together (`R2-M6`).
        if let Err(err) = verify_schedule_canonical(client, &schedule).await {
            if matches!(
                err,
                RpcError::ReorgDetected { .. } | RpcError::BlockNotFound { .. }
            ) {
                store.invalidate_history_caches_from_block(req.chain, scan_from)?;
                if attempt == 0 {
                    continue 'attempt;
                }
            }
            return Err(IndexerError::Rpc(err));
        }

        // Resolve block timestamps for genuine external cashflows only, matched 1:1 against
        // decoded protocol lifecycle legs (with concrete on-chain ERC-4626 `asset()` tokens and
        // explicit `WETH9.Deposit`/`Withdrawal` events) and decoded DEX `Swap` events (`M13` /
        // `R2-M6` / `R3-M6`)!
        let mut block_hdr_map: BTreeMap<u64, SnapshotHeader> = BTreeMap::new();
        for s in &schedule {
            let _ = block_hdr_map.insert(s.header.block_number, s.header);
        }
        let external_indices = select_external_cashflow_indices(&footprint);
        // Resolve canonical block headers for all external cashflows BEFORE pricing so canonical
        // per-block oracle quotes cover both checkpoint blocks AND cashflow blocks!
        for &idx in &external_indices {
            if let Some(inter) = footprint.interactions.get(idx)
                && !block_hdr_map.contains_key(&inter.block_number)
            {
                let mut dummy_rpcs = 0usize;
                let hdr = fetch_or_cached_header(
                    client,
                    store,
                    &mut pending,
                    req.chain,
                    inter.block_number,
                    &mut dummy_rpcs,
                )
                .await?;
                let _ = block_hdr_map.insert(inter.block_number, hdr);
            }
        }

        // Canonical-block onchain oracle pricing (`Blocker 3` / `Major 8`): when enabled, query
        // `AaveV3Oracle` strictly at each checkpoint & cashflow block's canonical EIP-1898 header!
        let (fetched_canonical_pricing, usd_e8_by_block): (
            Option<HistoricalPricingTable>,
            BTreeMap<u64, AssetBasePrice>,
        ) = match req.pricing.canonical_oracle_mode {
            CanonicalOraclePricingMode::ManualOnly => (None, BTreeMap::new()),
            CanonicalOraclePricingMode::AaveV3AtCheckpointBlock { base_decimals } => {
                let oracle_headers: Vec<SnapshotHeader> = block_hdr_map.values().copied().collect();
                match fetch_canonical_block_pricing_inner(
                    client,
                    registry,
                    &oracle_headers,
                    req.base_currency,
                    base_decimals,
                    OracleReorgPolicy::Propagate,
                )
                .await
                {
                    Ok((report, usd_map)) => (Some(report.table), usd_map),
                    Err(IndexerError::Rpc(err @ RpcError::ReorgDetected { .. })) => {
                        store.invalidate_history_caches_from_block(req.chain, scan_from)?;
                        if attempt == 0 {
                            continue 'attempt;
                        }
                        return Err(IndexerError::Rpc(err));
                    }
                    Err(err) => return Err(err),
                }
            }
        };

        let mut all_cashflows = Vec::with_capacity(external_indices.len());
        for idx in external_indices {
            let Some(inter) = footprint.interactions.get(idx) else {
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
        all_cashflows.sort_unstable_by_key(|c| (c.block_number, c.log_index));

        // 3. Reconstruct each checkpoint in strictly ascending timestamp/block order. Buffer
        //    newly built cache writes until final post-loop canonicality verification succeeds!
        let mut checkpoints = Vec::with_capacity(schedule.len());
        let mut pending_cache_writes: Vec<(u64, AlignedVec)> = Vec::new();
        let mut prev_block: Option<u64> = None;

        for res in &schedule {
            let hdr = res.header;
            let block_num = hdr.block_number;

            // Partition cashflows belonging to (prev_block, block_num] (or == block_num on first).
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

            // Slice log footprint strictly up to `block_num` BEFORE checking the persistent redb
            // cache so `cp_fingerprint` binds BOTH `scan_from` AND the exact discovered asset/NFT
            // footprint at `block_num` (wider lookbacks never serve incomplete narrow-scan rows!).
            let cp_footprint = footprint.at_block(block_num);
            let cp_fingerprint =
                compute_checkpoint_probe_fingerprint(probe_fingerprint, scan_from, &cp_footprint);

            // Try persistent redb historical checkpoint cache first when enabled — ALWAYS
            // verifying live canonicality via `erpc.verify_header_canonical`. On reorg, restart
            // the entire branch atomically instead of mixing a replacement header with old logs!
            let mut cached_hit: Option<(Known<U256>, Vec<DiscoveredPosition>)> = None;
            if req.cache_mode == CheckpointCacheMode::UseAndPopulateCache
                && let Some(raw_bytes) =
                    store.get_raw_historical_checkpoint(req.chain, req.owner, block_num)?
                && let Ok(cached) = decode_cached_checkpoint(&raw_bytes)
                && cached.block_hash == hdr.block_hash.0
                && cached.probe_fingerprint == cp_fingerprint
            {
                let mut verify_rpcs = 0usize;
                if verify_cached_header_or_invalidate(
                    client,
                    store,
                    &mut pending,
                    req.chain,
                    &hdr,
                    &mut verify_rpcs,
                )
                .await?
                {
                    cached_hit = Some(cached.into_runtime());
                } else {
                    store.invalidate_history_caches_from_block(req.chain, scan_from)?;
                    if attempt == 0 {
                        continue 'attempt;
                    }
                    return Err(IndexerError::Rpc(RpcError::ReorgDetected {
                        chain: req.chain,
                        expected: hdr.block_hash,
                        observed: B256::ZERO,
                    }));
                }
            }

            let (native_balance, raw_positions, origin) = if let Some((nat, pos)) = cached_hit {
                (nat, pos, CacheOrigin::RedbCache)
            } else {
                // Execute EIP-1898-pinned archive probes at `hdr`.
                let (nat, pos, _failed) = match execute_pinned_discovery_probes(
                    client,
                    &hdr,
                    &spec,
                    &cp_footprint,
                    &req.extra_tokens,
                )
                .await
                {
                    Ok(ok) => ok,
                    Err(IndexerError::Rpc(err @ RpcError::ReorgDetected { .. })) => {
                        store.invalidate_history_caches_from_block(req.chain, scan_from)?;
                        if attempt == 0 {
                            continue 'attempt;
                        }
                        return Err(IndexerError::Rpc(err));
                    }
                    Err(err) => return Err(err),
                };
                if req.cache_mode == CheckpointCacheMode::UseAndPopulateCache
                    && should_cache_checkpoint(&nat, &pos)
                {
                    let archived =
                        CachedCheckpointPayload::from_runtime(&hdr, cp_fingerprint, &nat, &pos);
                    if let Ok(encoded) = rkyv::to_bytes::<RkyvError>(&archived) {
                        pending_cache_writes.push((block_num, encoded));
                    }
                }
                (nat, pos, CacheOrigin::RpcArchive)
            };

            // Price native balance + each position honestly via Known::and_then (zero silent zero!).
            let native_price = lookup_effective_price(
                fetched_canonical_pricing.as_ref(),
                &req.pricing,
                block_num,
                Address::ZERO,
            );
            let native_value_base = value_quantity_with_price(native_balance.clone(), native_price);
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

        // Final post-checkpoint canonicality gate (`R2-M6`): ensures no reorg occurred during
        // live Multicall3 checkpoint probes before committing new cache rows or returning!
        if let Err(err) = verify_schedule_canonical(client, &schedule).await {
            if matches!(
                err,
                RpcError::ReorgDetected { .. } | RpcError::BlockNotFound { .. }
            ) {
                store.invalidate_history_caches_from_block(req.chain, scan_from)?;
                if attempt == 0 {
                    continue 'attempt;
                }
            }
            return Err(IndexerError::Rpc(err));
        }

        pending.flush(store, req.chain, req.owner, &pending_cache_writes)?;

        return Ok(WalletHistoryReport {
            chain: req.chain,
            owner: req.owner,
            base_currency: req.base_currency,
            from_ts: req.from_ts,
            to_ts: req.to_ts,
            checkpoints,
            all_cashflows,
            rpc_timestamp_resolutions,
            cached_timestamp_resolutions,
        });
    }

    Err(IndexerError::Rpc(RpcError::ReorgDetected {
        chain: req.chain,
        expected: B256::ZERO,
        observed: B256::ZERO,
    }))
}

async fn verify_schedule_canonical(
    client: &ErpcClient,
    schedule: &[TimestampBlockResolution],
) -> Result<(), RpcError> {
    for res in schedule {
        client.verify_header_canonical(&res.header).await?;
    }
    Ok(())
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

/// Returns the sorted indices into `footprint.interactions` of genuine external ERC-20 cashflows,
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
fn select_external_cashflow_indices(footprint: &WalletLogFootprint) -> Vec<usize> {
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

    for target_rank in [2u8, 1u8] {
        for &leg in proto_legs {
            if leg.specificity_rank() != target_rank || leg.amount.is_zero() {
                continue;
            }
            let Some(key) = leg_key(leg) else {
                continue;
            };
            let Some((head, _)) = buckets.get_mut(&key) else {
                continue;
            };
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
                prev = Some(cur);
                cur = next;
            }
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

async fn verify_cached_header_or_invalidate(
    client: &ErpcClient,
    store: &IndexerStore,
    pending: &mut PendingHistoryCacheWrites,
    chain: Chain,
    header: &SnapshotHeader,
    rpc_calls_used: &mut usize,
) -> Result<bool, IndexerError> {
    *rpc_calls_used = rpc_calls_used.saturating_add(1);
    match client.verify_header_canonical(header).await {
        Ok(()) => Ok(true),
        Err(RpcError::ReorgDetected { .. } | RpcError::BlockNotFound { .. }) => {
            pending.invalidate_from_block(header.block_number);
            store.invalidate_history_caches_from_block(chain, header.block_number)?;
            Ok(false)
        }
        Err(err) => Err(IndexerError::Rpc(err)),
    }
}

async fn fetch_or_cached_header(
    client: &ErpcClient,
    store: &IndexerStore,
    pending: &mut PendingHistoryCacheWrites,
    chain: Chain,
    block_number: u64,
    rpc_calls_used: &mut usize,
) -> Result<SnapshotHeader, IndexerError> {
    let cached = if let Some(&hdr) = pending.headers.get(&block_number) {
        Some(hdr)
    } else {
        store.get_cached_block_header(chain, block_number)?
    };
    if let Some(cached) = cached
        && verify_cached_header_or_invalidate(
            client,
            store,
            pending,
            chain,
            &cached,
            rpc_calls_used,
        )
        .await?
    {
        return Ok(cached);
    }
    *rpc_calls_used = rpc_calls_used.saturating_add(1);
    let hdr = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Number(block_number))
        .await?;
    let _ = pending.headers.insert(hdr.block_number, hdr);
    Ok(hdr)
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

    fn test_addr(tag: u64) -> Address {
        let mut bytes = [0u8; 20];
        let b = tag.to_be_bytes();
        if let Some(tail) = bytes.get_mut(12..20) {
            tail.copy_from_slice(&b);
        }
        Address::from(bytes)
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

    fn build_fuzz_footprint(seed: u64, rng: &mut u64) -> WalletLogFootprint {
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
        let n_xfers = usize::try_from(1 + (next() % 28)).unwrap();
        let n_legs = usize::try_from(next() % 10).unwrap();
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
        for seed in 0..64u64 {
            let fp = build_fuzz_footprint(seed, &mut rng);
            assert_eq!(
                select_external_cashflow_indices(&fp),
                reference_naive_select_external_cashflow_indices(&fp),
                "differential mismatch on seed {seed}"
            );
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
                        block_json(num)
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

        stop.store(true, Ordering::SeqCst);
        let _ = srv.join();
    }
}
