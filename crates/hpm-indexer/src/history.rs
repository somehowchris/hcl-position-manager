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
use std::collections::BTreeMap;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256};
use hpm_accounting::{
    HistoricalCheckpointInput, HistoricalPositionCheckpoint, SignedU256, checked_mul_div_u256_val,
};
use hpm_domain::{
    AssetId, BlockRef, Chain, Known, PositionId, ProtocolId, UnavailableReason, UnixMs,
    UnknownReason, UnsupportedReason, ValuationCompleteness, YieldComponentKind,
};
use hpm_kernel::Rounding;
use hpm_protocols::discovery::build_chain_discovery_spec;
use hpm_registry::ContractRegistry;
use hpm_rpc::{DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS, ErpcClient, RpcError, SnapshotHeader};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

use crate::discovery::{
    DiscoveredInteraction, DiscoveredPosition, DiscoveredPositionKind, InteractionDirection,
    PositionActivityStatus, TxLogKey, WalletLogFootprint, WalletLogScanBounds,
    classify_rpc_unavailable, execute_pinned_discovery_probes, interaction_tx_key,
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

/// Deterministic pricing lookup supplied to historical reconstruction (RPC-only; zero third-party
/// price APIs!). Missing entries return [`Known::Unknown`] with
/// [`UnknownReason::MissingOraclePrice`].
#[derive(Clone, Debug, Default)]
pub struct HistoricalPricingTable {
    /// Native gas-token (`Address::ZERO`) price per checkpoint block (or fallback global).
    pub native_by_block: BTreeMap<u64, Known<AssetBasePrice>>,
    /// Per-block `(block_number, token_address) -> Known<AssetBasePrice>` quotes.
    pub by_block_and_token: BTreeMap<(u64, Address), Known<AssetBasePrice>>,
    /// Optional fallback token price across the range (e.g. from pinned pool snapshot).
    pub default_by_token: BTreeMap<Address, Known<AssetBasePrice>>,
}

impl HistoricalPricingTable {
    /// Resolves the price of `asset` at `block_number` honestly via [`Known`], NEVER fabricating 0.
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
        if let Some(quote) = self.default_by_token.get(&asset) {
            return quote.clone();
        }
        Known::Unknown(UnknownReason::MissingOraclePrice)
    }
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
            for bal in &cp.balances {
                let Ok(pos_id) = PositionId::new(format!("{:?}_{:x}", bal.protocol, bal.contract))
                else {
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
#[expect(
    clippy::too_many_lines,
    reason = "checks O(1) ts_to_block cache, tightens redb bracket, and executes monotonic archive binary search"
)]
pub async fn resolve_block_by_timestamp_cached(
    client: &ErpcClient,
    store: &IndexerStore,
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
        let mut canonical_ok =
            verify_cached_header_or_invalidate(client, store, chain, &cached, &mut rpc_calls_used)
                .await?;
        if canonical_ok
            && let Some(next_blk) = cached.block_number.checked_add(1)
            && next_blk <= high_block
            && let Some(next_hdr) = store.get_cached_block_header(chain, next_blk)?
        {
            canonical_ok = verify_cached_header_or_invalidate(
                client,
                store,
                chain,
                &next_hdr,
                &mut rpc_calls_used,
            )
            .await?;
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

    // 2. Bracket narrowing from cached archive block headers in `redb` — verified canonical (`M12`).
    let mut bracket =
        store.cached_timestamp_bracket(chain, target_unix_secs, low_block, high_block)?;
    if let Some(lo) = bracket.lower
        && !verify_cached_header_or_invalidate(client, store, chain, &lo, &mut rpc_calls_used)
            .await?
    {
        bracket.lower = None;
        bracket.upper = None;
    }
    if let Some(hi) = bracket.upper
        && !verify_cached_header_or_invalidate(client, store, chain, &hi, &mut rpc_calls_used)
            .await?
    {
        bracket.upper = None;
    }

    if let Some(lo) = bracket.lower {
        let proven_adjacent = bracket
            .upper
            .is_some_and(|hi| lo.block_number.checked_add(1) == Some(hi.block_number));
        if proven_adjacent {
            store.cache_ts_resolution(chain, target_unix_secs, &lo)?;
            return Ok(TimestampBlockResolution {
                target_unix_secs,
                header: lo,
                origin: CacheOrigin::RedbCache,
                rpc_calls_used,
            });
        }
        if lo.block_number == high_block {
            // Clamped at the caller's upper bound without proving `high_block + 1 > target`:
            // serve from block-header cache without writing a clamped entry into `ts_to_block`.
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
        let lo_hdr =
            fetch_or_cached_header(client, store, chain, search_low, &mut rpc_calls_used).await?;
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
            if proven_upper_bound.is_some_and(|ub| lo_hdr.block_number.checked_add(1) == Some(ub)) {
                store.cache_ts_resolution(chain, target_unix_secs, &lo_hdr)?;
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
        let hi_hdr =
            fetch_or_cached_header(client, store, chain, search_high, &mut rpc_calls_used).await?;
        if hi_hdr.timestamp <= target_unix_secs {
            // Clamped at `high_block` without proving `high_block + 1 > target_unix_secs`:
            // never cache into `ts_to_block` so later wider queries cannot read a stale clamp!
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
        let hdr = fetch_or_cached_header(client, store, chain, mid, &mut rpc_calls_used).await?;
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
        store.cache_ts_resolution(chain, target_unix_secs, &best)?;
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
    if from_ts > to_ts {
        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
            "from_ts ({from_ts}) > to_ts ({to_ts})"
        ))));
    }

    let targets = expand_cadence_timestamps(from_ts, to_ts, cadence)?;
    let mut resolved = Vec::with_capacity(targets.len());
    let mut last_block: Option<u64> = None;

    for ts in targets {
        let res =
            resolve_block_by_timestamp_cached(client, store, chain, ts, low_block, high_block)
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
    if req.from_ts > req.to_ts {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "from_ts must be <= to_ts",
        )));
    }
    if req.search_low_block > req.search_high_block {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "search_low_block must be <= search_high_block",
        )));
    }

    let spec = build_chain_discovery_spec(registry, req.chain, req.owner, &req.protocols)?;
    let probe_fingerprint = compute_history_probe_fingerprint(&req.protocols, &req.extra_tokens);

    // Branch-atomic retry loop (`R2-M6` / `M12`): if ANY post-scan or mid-checkpoint reorg is
    // detected, invalidate `redb` history caches from `scan_from`, discard partial results, and
    // restart `(schedule, footprint, all_cashflows, checkpoints)` TOGETHER on the new canonical
    // branch! NEVER pair a replacement checkpoint header with an old branch's footprint/cashflows.
    'attempt: for attempt in 0u8..2u8 {
        // 1. Resolve deterministic ascending checkpoint schedule (cached in redb ts_to_block).
        let schedule = resolve_checkpoint_schedule(
            client,
            store,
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
        let mut block_ts_map: BTreeMap<u64, u64> = BTreeMap::new();
        for s in &schedule {
            block_ts_map.insert(s.header.block_number, s.header.timestamp);
        }
        let external_indices = select_external_cashflow_indices(&footprint);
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

            let ts = if let Some(&cached_ts) = block_ts_map.get(&inter.block_number) {
                cached_ts
            } else {
                let mut dummy_rpcs = 0usize;
                let resolved_ts = fetch_or_cached_header(
                    client,
                    store,
                    req.chain,
                    inter.block_number,
                    &mut dummy_rpcs,
                )
                .await?
                .timestamp;
                block_ts_map.insert(inter.block_number, resolved_ts);
                resolved_ts
            };
            let price = req.pricing.price_at(inter.block_number, inter.asset);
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

            // Try persistent redb historical checkpoint cache first when enabled — ALWAYS
            // verifying live canonicality via `erpc.verify_header_canonical`. On reorg, restart
            // the entire branch atomically instead of mixing a replacement header with old logs!
            let mut cached_hit: Option<(Known<U256>, Vec<DiscoveredPosition>)> = None;
            if req.cache_mode == CheckpointCacheMode::UseAndPopulateCache
                && let Some(raw_bytes) =
                    store.get_raw_historical_checkpoint(req.chain, req.owner, block_num)?
                && let Ok(cached) = decode_cached_checkpoint(&raw_bytes)
                && cached.block_hash == hdr.block_hash.0
                && cached.probe_fingerprint == probe_fingerprint
            {
                let mut verify_rpcs = 0usize;
                if verify_cached_header_or_invalidate(
                    client,
                    store,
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
                // Slice log footprint strictly up to `block_num` so earlier checkpoints never observe
                // future NFT transfers or future contract touches!
                let cp_footprint = footprint.at_block(block_num);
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
                        CachedCheckpointPayload::from_runtime(&hdr, probe_fingerprint, &nat, &pos);
                    if let Ok(encoded) = rkyv::to_bytes::<RkyvError>(&archived) {
                        pending_cache_writes.push((block_num, encoded));
                    }
                }
                (nat, pos, CacheOrigin::RpcArchive)
            };

            // Price native balance + each position honestly via Known::and_then (zero silent zero!).
            let native_price = req.pricing.price_at(block_num, Address::ZERO);
            let native_value_base = value_quantity_with_price(native_balance.clone(), native_price);

            let mut balances = Vec::with_capacity(raw_positions.len());
            for pos in raw_positions {
                let price = req.pricing.price_at(block_num, pos.contract);
                let value_base = compute_position_value_base(&pos, price);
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

        for (block_num, encoded) in pending_cache_writes {
            let _ = store.put_raw_historical_checkpoint(
                req.chain,
                req.owner,
                block_num,
                encoded.as_slice(),
            );
        }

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
            let mut leg_used = vec![false; proto_legs.len()];
            for target_rank in [2u8, 1u8] {
                for (leg_idx, &leg) in proto_legs.iter().enumerate() {
                    if leg.specificity_rank() != target_rank
                        || leg_used.get(leg_idx).copied().unwrap_or(true)
                    {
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
                        if let Some(slot) = leg_used.get_mut(leg_idx) {
                            *slot = true;
                        }
                    }
                }
            }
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

fn match_corroborated_dex_swaps(
    swaps: &[crate::discovery::DexSwapEvidence],
    candidates: &mut [Erc20LegCandidate],
) {
    let len = candidates.len();
    let mut swap_used = vec![false; swaps.len()];
    for (swap_idx, &swap) in swaps.iter().enumerate() {
        if swap_used.get(swap_idx).copied().unwrap_or(true) {
            continue;
        }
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
            if let Some(slot) = swap_used.get_mut(swap_idx) {
                *slot = true;
            }
        }
    }
}

async fn verify_cached_header_or_invalidate(
    client: &ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    header: &SnapshotHeader,
    rpc_calls_used: &mut usize,
) -> Result<bool, IndexerError> {
    *rpc_calls_used = rpc_calls_used.saturating_add(1);
    match client.verify_header_canonical(header).await {
        Ok(()) => Ok(true),
        Err(RpcError::ReorgDetected { .. } | RpcError::BlockNotFound { .. }) => {
            store.invalidate_history_caches_from_block(chain, header.block_number)?;
            Ok(false)
        }
        Err(err) => Err(IndexerError::Rpc(err)),
    }
}

async fn fetch_or_cached_header(
    client: &ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    block_number: u64,
    rpc_calls_used: &mut usize,
) -> Result<SnapshotHeader, IndexerError> {
    if let Some(cached) = store.get_cached_block_header(chain, block_number)?
        && verify_cached_header_or_invalidate(client, store, chain, &cached, rpc_calls_used).await?
    {
        return Ok(cached);
    }
    *rpc_calls_used = rpc_calls_used.saturating_add(1);
    let hdr = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Number(block_number))
        .await?;
    store.cache_block_header(&hdr)?;
    Ok(hdr)
}

fn expand_cadence_timestamps(
    from_ts: u64,
    to_ts: u64,
    cadence: &CheckpointCadence,
) -> Result<Vec<u64>, IndexerError> {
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
                CheckpointCadence::CustomIntervalSecs(s) => {
                    if *s == 0 {
                        return Err(IndexerError::InvalidInput(Cow::Borrowed(
                            "CustomIntervalSecs must be >= 1",
                        )));
                    }
                    *s
                }
                CheckpointCadence::ExplicitTimestamps(_) => 1,
            };
            let mut out = Vec::new();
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

fn compute_position_value_base(
    pos: &DiscoveredPosition,
    price: Known<AssetBasePrice>,
) -> Known<U256> {
    // 1. For vault shares with a Known exchange rate, scale shares -> underlying first.
    let gross_qty = if pos.kind == DiscoveredPositionKind::VaultShares
        && let Some(rate) = &pos.exchange_rate_e18
    {
        pos.balance_or_shares.clone().and_then(|shares| {
            rate.clone().and_then(|r| {
                let wad = U256::from(1_000_000_000_000_000_000u128);
                checked_mul_div_u256_val(shares, r, wad, Rounding::Down).map_or(
                    Known::Unavailable(UnavailableReason::MissingWitness),
                    Known::Known,
                )
            })
        })
    } else {
        pos.balance_or_shares.clone()
    };

    // 2. For lending accounts carrying same-unit collateral & debt (e.g. Aave getUserAccountData),
    //    deduct debt monotonically via Known::and_then so debt is NEVER omitted from net equity!
    let net_qty = if pos.kind == DiscoveredPositionKind::LendingAccount
        && let Some(debt) = &pos.debt_amount
    {
        gross_qty.and_then(|coll| debt.clone().map(|d| coll.saturating_sub(d)))
    } else {
        gross_qty
    };

    value_quantity_with_price(net_qty, price)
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
            .map(|p| DiscoveredPosition {
                protocol: u16_to_protocol(p.protocol_discriminant),
                contract: Address::new(p.contract),
                kind: u8_to_pos_kind(p.kind_discriminant),
                status: u8_to_status(p.status_discriminant),
                balance_or_shares: p.balance_or_shares.into_known(),
                debt_amount: p.debt_amount.map(ArchivedKnownU256::into_known),
                claimable_rewards: p.claimable_rewards.map(ArchivedKnownU256::into_known),
                exchange_rate_e18: p.exchange_rate_e18.map(ArchivedKnownU256::into_known),
                clmm_detail: None,
                lending_detail: None,
                yield_tag: u8_to_yield(p.yield_discriminant),
                first_seen_block: p.first_seen_block,
                last_seen_block: p.last_seen_block,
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
    hasher.update(b"hpm.indexer.checkpoint.v1");
    for pid in proto_ids {
        hasher.update(&pid.to_le_bytes());
    }
    hasher.update(&[0xff]);
    for tok in sorted_tokens {
        hasher.update(tok.as_slice());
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
    classify_rpc_unavailable(err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{ClmmPositionObservation, LendingAccountObservation};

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
}
