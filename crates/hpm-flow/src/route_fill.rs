//! Route-fill DAG rewriter (`design §5.4.5`).
//!
//! Materializes [`RouteAnswers`] into verified `ConvexSwap` flow nodes, exact-sum ERC-20
//! `Approval` nodes (`INV-DS-06`), causal dependency edges, and checked [`BalanceCheckSpec`]
//! post-condition floors.
//!
//! Every filled route is strictly verified via [`hpm_kernel::verify_flow_rewrite`] (input and
//! output conservation + per-leg minimum floor enforcement) and post-rewrite topological
//! verification (`FlowDagArena::topo_order_verified`).
//!
//! Zero `dyn`, zero `unsafe`, zero panics, and zero non-test clones.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use alloy_primitives::{Address, U256};
use hpm_domain::{
    AssetId, AssetKind, Availability, Chain, DependencyKind, ExecutionTarget, FlowNodeKind,
    GraphIdx, NodeStateDto, Stage, TokenAmountDto,
};
use hpm_execution_ir::model::{
    BalanceCheckSpec, HolderRef, LegKind, RouteAnswer, RouteAnswers, RouteQuery, RouteQueryId,
    RouteQueryKind, SwapLegSpec,
};
use hpm_kernel::verify_flow_rewrite;
use smallvec::{SmallVec, smallvec};

use crate::dag::{
    FlowDagArena, FlowGraphEdge, FlowNodePayload, FlowVertex, MakinaLockStatus, PreAsyncSafetyFlags,
};
use crate::error::FlowGraphError;
use crate::passes::MAINNET_USDT_ADDRESS;

/// Conservative default per-leg gas estimate attached to materialized `SwapLeg` vertices.
const DEFAULT_SWAP_LEG_GAS_UNITS: u64 = 140_000;

/// Pinned pricing accompanying a routed answer, in the same order as its swap legs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteFillPricing {
    /// Execution gas per routed leg, including venue and tick costs.
    pub leg_gas_units: Vec<u64>,
    /// Estimated total execution gas, including approval, funding, and dispatch.
    pub total_gas_units: u64,
    /// Total gas, DA and operator fees in the route's output token units.
    pub total_fee_in_output_units: U256,
    /// Total gas, DA and operator fees in the route's base valuation units.
    pub total_fee_in_base_units: U256,
}

/// Configuration governing how [`fill_routed_queries`] materializes swap and approval vertices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteFillConfig {
    /// Target execution backend for newly materialized swap/approval vertices.
    pub target: ExecutionTarget,
    /// Executor address (e.g. `CANONICAL_MULTICALL3` or holder EOA).
    pub executor: Address,
    /// Manifest-verified router/spender addresses keyed by `(chain, venue_name)`.
    pub venue_spenders: BTreeMap<(Chain, String), Address>,
    /// Tokens requiring an explicit `approve(spender, 0)` reset prior to non-zero approval.
    pub zero_reset_tokens: BTreeSet<(Chain, Address)>,
    /// Optional downstream consumer vertex per [`RouteQueryId`] wired with a `TokenFlow` edge
    /// from every terminal swap leg fulfilling that query.
    pub demand_consumer_nodes: BTreeMap<RouteQueryId, GraphIdx>,
    /// Observed pre-swap balances `(HolderRef, AssetId) -> balance` added onto terminal `min_out`
    /// when computing absolute post-swap [`BalanceCheckSpec`] floors.
    pub observed_balances: BTreeMap<(HolderRef, AssetId), U256>,
    /// Default slippage cap (bps) annotated onto materialized `FlowNodePayload::SwapLeg` nodes.
    pub default_max_slippage_bps: u32,
    /// Pricing carried alongside routed answers by query ID.
    pub route_pricing: BTreeMap<RouteQueryId, RouteFillPricing>,
}

impl RouteFillConfig {
    /// Constructs a [`RouteFillConfig`] with Ethereum Mainnet USDT pre-registered for zero-reset.
    #[must_use]
    pub fn new(target: ExecutionTarget, executor: Address) -> Self {
        let mut zero_reset_tokens = BTreeSet::new();
        zero_reset_tokens.insert((Chain::EthereumMainnet, MAINNET_USDT_ADDRESS));
        Self {
            target,
            executor,
            venue_spenders: BTreeMap::new(),
            zero_reset_tokens,
            demand_consumer_nodes: BTreeMap::new(),
            observed_balances: BTreeMap::new(),
            default_max_slippage_bps: 50,
            route_pricing: BTreeMap::new(),
        }
    }
}

/// Summary of nodes materialized for a single answered [`RouteQuery`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilledRouteRecord {
    /// Answered route query id.
    pub query_id: RouteQueryId,
    /// Owning holder.
    pub holder: HolderRef,
    /// Materialized `FlowNodeKind::ConvexSwap` arena indices in topological execution order.
    pub swap_nodes: Vec<GraphIdx>,
    /// Exact total input spent across root legs (verified by `verify_flow_rewrite`).
    pub total_amount_in: u128,
    /// Enforced aggregate minimum output delivered across terminal legs.
    pub enforced_min_out: u128,
    /// Total estimated execution gas when pricing was provided.
    pub total_gas_units: Option<u64>,
    /// Total priced fee in the output asset's smallest units when provided.
    pub total_fee_in_output_units: Option<U256>,
    /// Total priced fee in the supplied base valuation units.
    pub total_fee_in_base_units: Option<U256>,
}

/// Output of [`fill_routed_queries`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteFillReport {
    /// Per-query materialized swap records in deterministic `RouteQueryId` order.
    pub filled: Vec<FilledRouteRecord>,
    /// Exact-sum `FlowNodeKind::Update` (`FlowNodePayload::Approval`) vertices emitted per
    /// `(HolderRef, token_addr, spender)` (`INV-DS-06`).
    pub approval_nodes: BTreeMap<(HolderRef, Address, Address), GraphIdx>,
    /// Checked post-swap balance-floor assertions ensuring terminal outputs land on `holder`.
    pub balance_checks: Vec<BalanceCheckSpec>,
}

/// Rewrites answered [`RouteQuery`] items in `answers` into verified `ConvexSwap` flow nodes,
/// exact-sum ERC-20 `Approval` nodes, causal dependency edges, and checked [`BalanceCheckSpec`]
/// floors inside `arena`.
///
/// Every query's input conservation and terminal minimum output floor are verified through
/// [`hpm_kernel::verify_flow_rewrite`], and post-rewrite acyclicity is verified via
/// [`FlowDagArena::topo_order_verified`].
///
/// # Errors
///
/// Returns [`FlowGraphError`] (fail-closed) if any query is unanswered, `Unroutable`, violates
/// conservation/floor bounds, overflows `u128`/`U256`, lacks a verified approval spender, fails
/// [`verify_flow_rewrite`], or introduces a cycle.
pub fn fill_routed_queries(
    arena: &mut FlowDagArena,
    queries: &[RouteQuery],
    answers: &RouteAnswers,
    config: &RouteFillConfig,
) -> Result<RouteFillReport, FlowGraphError> {
    if queries.is_empty() {
        return Ok(RouteFillReport::default());
    }

    // 1. Validate every `(query, answer)` up-front via `hpm_kernel::verify_flow_rewrite` and
    //    compute exact-sum approvals across all queries BEFORE mutating `arena`!
    let spender_index = VenueSpenderIndex::from_map(&config.venue_spenders);
    let mut scratch = ValidationScratch::default();
    let mut validated: Vec<ValidatedFill<'_>> = Vec::with_capacity(queries.len());
    let mut exact_approvals: BTreeMap<(HolderRef, Address, Address), u128> = BTreeMap::new();
    let mut terminal_min_out_by_holder_asset: BTreeMap<(HolderRef, AssetId), U256> =
        BTreeMap::new();
    let mut total_swap_legs = 0usize;
    let mut total_edges_estimate = 0usize;

    for query in queries {
        let answer = answers.get(query.id).ok_or_else(|| {
            FlowGraphError::InvalidInput(format!(
                "missing RouteAnswer for RouteQueryId({})",
                query.id
            ))
        })?;
        let fill = validate_query_answer(query, answer, config, &spender_index, &mut scratch)?;
        accumulate_query_totals(
            query.holder,
            &fill,
            &scratch.leg_approvals,
            &mut exact_approvals,
            &mut terminal_min_out_by_holder_asset,
        )?;
        total_swap_legs = total_swap_legs.saturating_add(fill.legs.len());
        let consumer_edges = if config.demand_consumer_nodes.contains_key(&query.id) {
            scratch.terminal_leg_outs.len()
        } else {
            0
        };
        let intermediate_hop_edges = fill.legs.len().saturating_sub(scratch.root_leg_ins.len());
        total_edges_estimate = total_edges_estimate
            .saturating_add(scratch.leg_approvals.len())
            .saturating_add(consumer_edges)
            .saturating_add(intermediate_hop_edges);
        validated.push(fill);
    }

    // Pre-reserve exact vertex count (`approvals + swap legs`) and estimated edges to prevent
    // geometric reallocations of 656-byte `FlowVertex` entries during materialization.
    arena.reserve(
        exact_approvals.len().saturating_add(total_swap_legs),
        total_edges_estimate,
    );

    // 2. Materialize one exact-sum `Approval` vertex per `(holder, token, spender)`.
    let mut approval_nodes: BTreeMap<(HolderRef, Address, Address), GraphIdx> = BTreeMap::new();
    for ((holder, token, spender), exact_amt) in exact_approvals {
        let zero_reset = if config.zero_reset_tokens.contains(&(holder.chain, token))
            || (holder.chain == Chain::EthereumMainnet && token == MAINNET_USDT_ADDRESS)
        {
            ApprovalZeroReset::Required
        } else {
            ApprovalZeroReset::NotRequired
        };
        let idx =
            push_approval_vertex(arena, holder, token, spender, exact_amt, zero_reset, config)?;
        approval_nodes.insert((holder, token, spender), idx);
    }

    // 3. Materialize `ConvexSwap` vertices and wire causal `Approval` & `TokenFlow` edges.
    let mut filled = Vec::with_capacity(validated.len());
    let mut producers_scratch = ProducersByAssetScratch::default();
    for fill in validated {
        let record = materialize_query_swaps(
            arena,
            &fill,
            &approval_nodes,
            config,
            &mut producers_scratch,
        )?;
        filled.push(record);
    }

    // 4. Compute checked `BalanceCheckSpec` floors for every terminal `(holder, asset_out)`.
    let mut balance_checks = Vec::with_capacity(terminal_min_out_by_holder_asset.len());
    for ((holder, asset_out), added_min_out) in terminal_min_out_by_holder_asset {
        let pre_bal = config
            .observed_balances
            .get(&(holder, asset_out))
            .copied()
            .unwrap_or(U256::ZERO);
        let min_balance = pre_bal.checked_add(added_min_out).ok_or_else(|| {
            FlowGraphError::InvalidInput(format!(
                "checked BalanceCheckSpec overflow for {asset_out} on {}",
                holder.holder
            ))
        })?;
        balance_checks.push(BalanceCheckSpec {
            asset: asset_out,
            owner: holder.holder,
            min_balance,
        });
    }

    // 5. Verify post-rewrite DAG acyclicity via `hpm_kernel::verify_topo_order`.
    let _topo = arena.topo_order_verified()?;

    Ok(RouteFillReport {
        filled,
        approval_nodes,
        balance_checks,
    })
}

/// Flat stack-backed `(Chain, &str) -> Address` spender index built in sorted order from
/// [`RouteFillConfig::venue_spenders`] (zero heap allocations for `<= 8` spenders, `O(log N)`
/// binary-search fallback for large spender tables).
struct VenueSpenderIndex<'a> {
    entries: SmallVec<[(Chain, &'a str, Address); 8]>,
}

impl<'a> VenueSpenderIndex<'a> {
    fn from_map(map: &'a BTreeMap<(Chain, String), Address>) -> Self {
        let mut entries = SmallVec::with_capacity(map.len());
        for ((chain, venue), &addr) in map {
            entries.push((*chain, venue.as_str(), addr));
        }
        Self { entries }
    }

    #[inline]
    fn get(&self, chain: Chain, venue: &str) -> Option<Address> {
        if self.entries.len() <= 16 {
            self.entries
                .iter()
                .find(|&&(c, v, _)| c == chain && v == venue)
                .map(|&(_, _, addr)| addr)
        } else {
            self.entries
                .binary_search_by(|&(c, v, _)| c.cmp(&chain).then_with(|| v.cmp(venue)))
                .ok()
                .and_then(|idx| self.entries.get(idx))
                .map(|&(_, _, addr)| addr)
        }
    }
}

/// Distinct intermediate-asset threshold at which linear scratch tables spill into a `HashMap`
/// to prevent `O(L^2)` scans on deep multi-hop or wide split routes while keeping common `<= 16`
/// intermediate-asset routes on flat inline storage.
const INTERMEDIATE_SPILL_THRESHOLD: usize = 16;

/// Hybrid stack-backed / spilled map of available intermediate token balances cleared per query.
///
/// Never iterated by key, so spilled `HashMap` ordering cannot affect output determinism.
#[expect(
    clippy::large_enum_variant,
    reason = "single stack-local scratch per fill_routed_queries call; inline SmallVec avoids heap allocation on common <= 4-hop routes"
)]
enum IntermediateBalances {
    Inline(SmallVec<[(Address, U256); 4]>),
    Spilled(HashMap<Address, U256>),
}

impl Default for IntermediateBalances {
    fn default() -> Self {
        Self::Inline(SmallVec::new())
    }
}

impl IntermediateBalances {
    fn clear(&mut self) {
        match self {
            Self::Inline(entries) => entries.clear(),
            Self::Spilled(map) => map.clear(),
        }
    }

    fn consume(&mut self, key: Address, amount: U256) -> Result<(), U256> {
        let slot = match self {
            Self::Inline(entries) => entries.iter_mut().find(|(k, _)| *k == key).map(|(_, v)| v),
            Self::Spilled(map) => map.get_mut(&key),
        };
        let observed = slot.as_ref().map_or(U256::ZERO, |bal| **bal);
        let Some(remaining) = observed.checked_sub(amount) else {
            return Err(observed);
        };
        if let Some(bal) = slot {
            *bal = remaining;
        }
        Ok(())
    }

    fn credit(&mut self, key: Address, amount: U256) -> Result<(), ()> {
        match self {
            Self::Inline(entries) => {
                if let Some((_, bal)) = entries.iter_mut().find(|(k, _)| *k == key) {
                    *bal = bal.checked_add(amount).ok_or(())?;
                    return Ok(());
                }
                if entries.len() < INTERMEDIATE_SPILL_THRESHOLD {
                    entries.push((key, amount));
                    return Ok(());
                }
                let mut map = HashMap::with_capacity(entries.len().saturating_mul(2));
                for (existing_key, existing_bal) in entries.drain(..) {
                    map.insert(existing_key, existing_bal);
                }
                map.insert(key, amount);
                *self = Self::Spilled(map);
            }
            Self::Spilled(map) => match map.entry(key) {
                Entry::Occupied(mut occ) => {
                    let next = occ.get().checked_add(amount).ok_or(())?;
                    *occ.get_mut() = next;
                }
                Entry::Vacant(vac) => {
                    vac.insert(amount);
                }
            },
        }
        Ok(())
    }
}

/// Reusable stack-backed validation temporaries cleared once per query across `fill_routed_queries`.
#[derive(Default)]
struct ValidationScratch {
    root_leg_ins: SmallVec<[u128; 4]>,
    terminal_leg_outs: SmallVec<[u128; 4]>,
    available_intermediate: IntermediateBalances,
    leg_approvals: SmallVec<[(Address, Address, u128); 4]>,
}

impl ValidationScratch {
    fn clear(&mut self) {
        self.root_leg_ins.clear();
        self.terminal_leg_outs.clear();
        self.available_intermediate.clear();
        self.leg_approvals.clear();
    }
}

/// Hybrid stack-backed / spilled map of intermediate asset -> producing swap vertices, cleared per
/// query. Never iterated by key; each asset's producing vertices remain in exact leg-insertion order.
#[expect(
    clippy::large_enum_variant,
    reason = "single stack-local scratch per fill_routed_queries call; inline SmallVec avoids heap allocation on common <= 4-hop routes"
)]
enum ProducersByAssetScratch {
    Inline(SmallVec<[(AssetId, SmallVec<[GraphIdx; 2]>); 4]>),
    Spilled(HashMap<AssetId, SmallVec<[GraphIdx; 2]>>),
}

impl Default for ProducersByAssetScratch {
    fn default() -> Self {
        Self::Inline(SmallVec::new())
    }
}

impl ProducersByAssetScratch {
    fn clear(&mut self) {
        match self {
            Self::Inline(entries) => entries.clear(),
            Self::Spilled(map) => map.clear(),
        }
    }

    fn get(&self, asset: AssetId) -> Option<&[GraphIdx]> {
        match self {
            Self::Inline(entries) => entries
                .iter()
                .find(|(a, _)| *a == asset)
                .map(|(_, nodes)| nodes.as_slice()),
            Self::Spilled(map) => map.get(&asset).map(SmallVec::as_slice),
        }
    }

    fn push_producer(&mut self, asset: AssetId, swap_idx: GraphIdx) {
        match self {
            Self::Inline(entries) => {
                if let Some((_, nodes)) = entries.iter_mut().find(|(a, _)| *a == asset) {
                    nodes.push(swap_idx);
                    return;
                }
                if entries.len() < INTERMEDIATE_SPILL_THRESHOLD {
                    entries.push((asset, smallvec![swap_idx]));
                    return;
                }
                let mut map = HashMap::with_capacity(entries.len().saturating_mul(2));
                for (existing_asset, existing_nodes) in entries.drain(..) {
                    map.insert(existing_asset, existing_nodes);
                }
                map.insert(asset, smallvec![swap_idx]);
                *self = Self::Spilled(map);
            }
            Self::Spilled(map) => {
                map.entry(asset).or_default().push(swap_idx);
            }
        }
    }
}

/// Per-leg resolved ERC-20 approval `(token, spender)` pairs for one validated query.
type LegSpenderList = SmallVec<[Option<(Address, Address)>; 4]>;

fn accumulate_query_totals(
    holder: HolderRef,
    fill: &ValidatedFill<'_>,
    leg_approvals: &[(Address, Address, u128)],
    exact_approvals: &mut BTreeMap<(HolderRef, Address, Address), u128>,
    terminal_min_out_by_holder_asset: &mut BTreeMap<(HolderRef, AssetId), U256>,
) -> Result<(), FlowGraphError> {
    for &(token, spender, amt) in leg_approvals {
        let entry = exact_approvals.entry((holder, token, spender)).or_insert(0);
        let next = entry.checked_add(amt).ok_or_else(|| {
            FlowGraphError::InvalidInput(format!(
                "exact-sum approval overflow for token {token:#x} spender {spender:#x}"
            ))
        })?;
        if next == u128::MAX {
            return Err(FlowGraphError::InvalidInput(format!(
                "INV-DS-06 violation: uncapped u128::MAX approval for token {token:#x}"
            )));
        }
        *entry = next;
    }
    let out_entry = terminal_min_out_by_holder_asset
        .entry((holder, fill.asset_out))
        .or_insert(U256::ZERO);
    *out_entry = out_entry
        .checked_add(U256::from(fill.enforced_min_out))
        .ok_or_else(|| {
            FlowGraphError::InvalidInput("terminal min_out sum overflowed U256".to_owned())
        })?;
    Ok(())
}

const DEC_DIGITS_LUT: [[u8; 2]; 100] = [
    *b"00", *b"01", *b"02", *b"03", *b"04", *b"05", *b"06", *b"07", *b"08", *b"09", *b"10", *b"11",
    *b"12", *b"13", *b"14", *b"15", *b"16", *b"17", *b"18", *b"19", *b"20", *b"21", *b"22", *b"23",
    *b"24", *b"25", *b"26", *b"27", *b"28", *b"29", *b"30", *b"31", *b"32", *b"33", *b"34", *b"35",
    *b"36", *b"37", *b"38", *b"39", *b"40", *b"41", *b"42", *b"43", *b"44", *b"45", *b"46", *b"47",
    *b"48", *b"49", *b"50", *b"51", *b"52", *b"53", *b"54", *b"55", *b"56", *b"57", *b"58", *b"59",
    *b"60", *b"61", *b"62", *b"63", *b"64", *b"65", *b"66", *b"67", *b"68", *b"69", *b"70", *b"71",
    *b"72", *b"73", *b"74", *b"75", *b"76", *b"77", *b"78", *b"79", *b"80", *b"81", *b"82", *b"83",
    *b"84", *b"85", *b"86", *b"87", *b"88", *b"89", *b"90", *b"91", *b"92", *b"93", *b"94", *b"95",
    *b"96", *b"97", *b"98", *b"99",
];

/// Formats `value` in base-10 into a 40-byte stack buffer using a 2-digit lookup table (zero heap
/// allocations, zero `core::fmt` overhead).
#[inline]
fn fmt_u128_stack(mut value: u128, buf: &mut [u8; 40]) -> &str {
    if value == 0 {
        return "0";
    }
    let mut cursor = buf.len();
    while value >= 100 {
        let rem = usize::try_from(value % 100).unwrap_or(0);
        value /= 100;
        cursor = cursor.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(cursor..cursor.saturating_add(2)),
            DEC_DIGITS_LUT.get(rem),
        ) {
            dst.copy_from_slice(src);
        }
    }
    if value >= 10 {
        let rem = usize::try_from(value).unwrap_or(0);
        cursor = cursor.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(cursor..cursor.saturating_add(2)),
            DEC_DIGITS_LUT.get(rem),
        ) {
            dst.copy_from_slice(src);
        }
    } else {
        let digit = u8::try_from(value).unwrap_or(0).saturating_add(b'0');
        cursor = cursor.saturating_sub(1);
        if let Some(slot) = buf.get_mut(cursor) {
            *slot = digit;
        }
    }
    buf.get(cursor..)
        .and_then(|s| std::str::from_utf8(s).ok())
        .unwrap_or("0")
}

/// Appends `0x` + 40 lowercase hex characters for `addr` directly into `out` (matching `{addr:#x}`).
#[inline]
fn push_addr_lower_hex(out: &mut String, addr: Address) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 42];
    if let Some(prefix) = buf.get_mut(..2) {
        prefix.copy_from_slice(b"0x");
    }
    if let Some(hex_dst) = buf.get_mut(2..) {
        for ([d0, d1], &byte) in hex_dst
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(addr.as_slice().iter())
        {
            let hi = usize::from(byte >> 4);
            let lo = usize::from(byte & 0x0F);
            if let Some(&h) = HEX.get(hi) {
                *d0 = h;
            }
            if let Some(&l) = HEX.get(lo) {
                *d1 = l;
            }
        }
    }
    if let Ok(s) = std::str::from_utf8(&buf) {
        out.push_str(s);
    }
}

#[inline]
fn prefixed_decimal(prefix: &str, digits: &str) -> String {
    let mut out = String::with_capacity(prefix.len().saturating_add(digits.len()));
    out.push_str(prefix);
    out.push_str(digits);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ApprovalZeroReset {
    NotRequired,
    Required,
}

struct ValidatedFill<'a> {
    query: &'a RouteQuery,
    venue: &'a str,
    legs: &'a [SwapLegSpec],
    asset_out: AssetId,
    total_amount_in: u128,
    enforced_min_out: u128,
    pricing: Option<&'a RouteFillPricing>,
    leg_spenders: LegSpenderList,
}

const fn asset_ledger_key(asset: AssetId) -> Address {
    match asset.kind {
        AssetKind::Native => Address::ZERO,
        AssetKind::Erc20(addr) => addr,
    }
}

fn validate_query_legs(
    query: &RouteQuery,
    venue: &str,
    legs: &[SwapLegSpec],
    asset_in: AssetId,
    asset_out: AssetId,
    spender_index: &VenueSpenderIndex<'_>,
    scratch: &mut ValidationScratch,
) -> Result<LegSpenderList, FlowGraphError> {
    scratch.clear();
    let mut leg_spenders: LegSpenderList = SmallVec::with_capacity(legs.len());

    for (idx, leg) in legs.iter().enumerate() {
        if leg.token_in.chain != query.holder.chain || leg.token_out.chain != query.holder.chain {
            return Err(FlowGraphError::InvalidInput(format!(
                "RouteQueryId({}) leg #{idx} chain mismatch",
                query.id
            )));
        }
        if leg.token_in == leg.token_out {
            return Err(FlowGraphError::InvalidInput(format!(
                "RouteQueryId({}) leg #{idx} self-swap forbidden",
                query.id
            )));
        }
        let leg_in = u128::try_from(leg.amount_in).map_err(|_| {
            FlowGraphError::InvalidInput(format!(
                "RouteQueryId({}) leg #{idx} amount_in overflows u128",
                query.id
            ))
        })?;
        let leg_min_out = u128::try_from(leg.min_out).map_err(|_| {
            FlowGraphError::InvalidInput(format!(
                "RouteQueryId({}) leg #{idx} min_out overflows u128",
                query.id
            ))
        })?;
        if leg_in == 0 || leg_min_out == 0 {
            return Err(FlowGraphError::InvalidInput(format!(
                "RouteQueryId({}) leg #{idx} must have non-zero amount_in and min_out",
                query.id
            )));
        }
        if leg.token_in == asset_in {
            scratch.root_leg_ins.push(leg_in);
        } else {
            let in_key = asset_ledger_key(leg.token_in);
            if let Err(observed) = scratch
                .available_intermediate
                .consume(in_key, leg.amount_in)
            {
                return Err(FlowGraphError::RewriteWitnessRejected {
                    asset: leg.token_in,
                    reason: format!(
                        "RouteQueryId({}) leg #{idx} consumes {} of intermediate token {}, exceeding available quantity {observed} produced by earlier legs",
                        query.id, leg.amount_in, leg.token_in
                    ),
                });
            }
        }

        if leg.token_out == asset_in {
            return Err(FlowGraphError::RewriteWitnessRejected {
                asset: leg.token_out,
                reason: format!(
                    "RouteQueryId({}) leg #{idx} cycles output back into root input asset {}",
                    query.id, asset_in
                ),
            });
        }
        if leg.token_out == asset_out {
            scratch.terminal_leg_outs.push(leg_min_out);
        } else {
            let out_key = asset_ledger_key(leg.token_out);
            scratch
                .available_intermediate
                .credit(out_key, leg.min_out)
                .map_err(|()| {
                    FlowGraphError::InvalidInput(format!(
                        "RouteQueryId({}) leg #{idx} intermediate output sum overflowed U256",
                        query.id
                    ))
                })?;
        }

        let spender_opt = resolve_leg_approval(query, venue, leg, spender_index)?;
        if let Some((token_addr, spender)) = spender_opt {
            scratch.leg_approvals.push((token_addr, spender, leg_in));
        }
        leg_spenders.push(spender_opt);
    }

    Ok(leg_spenders)
}

fn verify_fill_conservation_kernel(
    query_id: RouteQueryId,
    asset_in: AssetId,
    asset_out: AssetId,
    total_amount_in: u128,
    answer_min_out: u128,
    root_leg_ins: &[u128],
    terminal_leg_outs: &[u128],
) -> Result<u128, FlowGraphError> {
    let ext_in_total = [total_amount_in];
    verify_flow_rewrite(
        &ext_in_total,
        &[],
        root_leg_ins,
        &[],
        root_leg_ins,
        root_leg_ins,
    )
    .map_err(|err| FlowGraphError::RewriteWitnessRejected {
        asset: asset_in,
        reason: format!(
            "RouteQueryId({query_id}) root input conservation failed hpm_kernel::verify_flow_rewrite: {err}"
        ),
    })?;

    let mut sum_terminal_min_out: u128 = 0;
    for &out_v in terminal_leg_outs {
        sum_terminal_min_out = sum_terminal_min_out.checked_add(out_v).ok_or_else(|| {
            FlowGraphError::RewriteWitnessRejected {
                asset: asset_out,
                reason: "terminal min_out sum overflow".to_owned(),
            }
        })?;
    }
    if sum_terminal_min_out < answer_min_out {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: asset_out,
            reason: format!(
                "RouteQueryId({query_id}) sum of terminal leg min_out ({sum_terminal_min_out}) < route min_out ({answer_min_out})"
            ),
        });
    }
    let enforced_out_total = [sum_terminal_min_out];
    let min_required_slice = [answer_min_out];
    verify_flow_rewrite(
        &[],
        &enforced_out_total,
        &[],
        terminal_leg_outs,
        &enforced_out_total,
        &min_required_slice,
    )
    .map_err(|err| FlowGraphError::RewriteWitnessRejected {
        asset: asset_out,
        reason: format!(
            "RouteQueryId({query_id}) output floor failed hpm_kernel::verify_flow_rewrite: {err}"
        ),
    })?;
    Ok(sum_terminal_min_out)
}

fn validate_query_answer<'a>(
    query: &'a RouteQuery,
    answer: &'a RouteAnswer,
    config: &'a RouteFillConfig,
    spender_index: &VenueSpenderIndex<'_>,
    scratch: &mut ValidationScratch,
) -> Result<ValidatedFill<'a>, FlowGraphError> {
    let RouteAnswer::Routed {
        venue,
        legs,
        amount_in,
        min_out,
    } = answer
    else {
        let reason = match answer {
            RouteAnswer::Unroutable { reason } => reason.as_str(),
            RouteAnswer::Routed { .. } => "",
        };
        return Err(FlowGraphError::InvalidInput(format!(
            "RouteQueryId({}) is unroutable: {reason}",
            query.id
        )));
    };

    let pricing = config.route_pricing.get(&query.id);
    validate_route_pricing(query.id, legs.len(), pricing)?;

    if legs.is_empty() {
        return Err(FlowGraphError::InvalidInput(format!(
            "RouteQueryId({}) answered with zero swap legs",
            query.id
        )));
    }
    if amount_in.is_zero() || min_out.is_zero() {
        return Err(FlowGraphError::InvalidInput(format!(
            "RouteQueryId({}) must have strictly positive amount_in and min_out",
            query.id
        )));
    }

    let (asset_in, asset_out, required_exact_in, required_min_out) = match query.kind {
        RouteQueryKind::SpendBucket {
            asset_in,
            amount_in: q_in,
            asset_out,
            ..
        } => (asset_in, asset_out, Some(q_in), U256::from(1u64)),
        RouteQueryKind::CoverDeficit {
            asset_in,
            asset_out,
            amount_out: q_out,
        } => (asset_in, asset_out, None, q_out),
    };

    if let Some(expected_in) = required_exact_in
        && *amount_in != expected_in
    {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: asset_in,
            reason: format!(
                "RouteQueryId({}) SpendBucket amount_in ({amount_in}) != query amount_in ({expected_in})",
                query.id
            ),
        });
    }
    if *min_out < required_min_out {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: asset_out,
            reason: format!(
                "RouteQueryId({}) routed min_out ({min_out}) falls below required deficit ({required_min_out})",
                query.id
            ),
        });
    }

    let total_amount_in = u128::try_from(*amount_in).map_err(|_| {
        FlowGraphError::InvalidInput(format!(
            "RouteQueryId({}) amount_in overflows u128",
            query.id
        ))
    })?;
    let answer_min_out = u128::try_from(*min_out).map_err(|_| {
        FlowGraphError::InvalidInput(format!("RouteQueryId({}) min_out overflows u128", query.id))
    })?;

    let leg_spenders = validate_query_legs(
        query,
        venue,
        legs,
        asset_in,
        asset_out,
        spender_index,
        scratch,
    )?;
    let enforced_min_out = verify_fill_conservation_kernel(
        query.id,
        asset_in,
        asset_out,
        total_amount_in,
        answer_min_out,
        &scratch.root_leg_ins,
        &scratch.terminal_leg_outs,
    )?;

    Ok(ValidatedFill {
        query,
        venue: venue.as_str(),
        legs,
        asset_out,
        total_amount_in,
        enforced_min_out,
        pricing,
        leg_spenders,
    })
}

fn validate_route_pricing(
    query_id: RouteQueryId,
    leg_count: usize,
    pricing: Option<&RouteFillPricing>,
) -> Result<(), FlowGraphError> {
    if pricing.is_some_and(|pricing| {
        pricing.leg_gas_units.len() != leg_count
            || pricing
                .leg_gas_units
                .iter()
                .copied()
                .fold(0_u64, u64::saturating_add)
                > pricing.total_gas_units
    }) {
        return Err(FlowGraphError::InvalidInput(format!(
            "RouteQueryId({query_id}) pricing does not match its swap legs"
        )));
    }

    Ok(())
}

fn resolve_leg_approval(
    query: &RouteQuery,
    venue: &str,
    leg: &SwapLegSpec,
    spender_index: &VenueSpenderIndex<'_>,
) -> Result<Option<(Address, Address)>, FlowGraphError> {
    let AssetKind::Erc20(token_addr) = leg.token_in.kind else {
        return Ok(None);
    };
    match &leg.kind {
        LegKind::WrapNative => Ok(None),
        LegKind::Pool { pools, .. } => {
            if let Some(spender) = spender_index.get(query.holder.chain, venue) {
                if spender.is_zero() {
                    return Err(FlowGraphError::InvalidInput(format!(
                        "venue `{venue}` mapped to address(0) spender"
                    )));
                }
                return Ok(Some((token_addr, spender)));
            }
            if let Some(&pool_addr) = pools.first()
                && !pool_addr.is_zero()
            {
                return Ok(Some((token_addr, pool_addr)));
            }
            Err(FlowGraphError::InvalidInput(format!(
                "RouteQueryId({}) venue `{venue}` has no verified approval spender or pool address",
                query.id
            )))
        }
    }
}

fn push_approval_vertex(
    arena: &mut FlowDagArena,
    holder: HolderRef,
    token: Address,
    spender: Address,
    amount: u128,
    zero_reset: ApprovalZeroReset,
    config: &RouteFillConfig,
) -> Result<GraphIdx, FlowGraphError> {
    let token_asset = AssetId::erc20(holder.chain, token);
    let mut amt_buf = [0u8; 40];
    let amt_str = fmt_u128_stack(amount, &mut amt_buf);
    // "approve:" (8) + addr (42) + "->" (2) + addr (42) + ":" (1) + amt_str
    let mut label = String::with_capacity(95usize.saturating_add(amt_str.len()));
    label.push_str("approve:");
    push_addr_lower_hex(&mut label, token);
    label.push_str("->");
    push_addr_lower_hex(&mut label, spender);
    label.push(':');
    label.push_str(amt_str);
    let vertex = FlowVertex {
        idx: GraphIdx(0),
        label,
        kind: FlowNodeKind::Update,
        chain: holder.chain,
        position_id: None,
        pool_id: None,
        target: config.target,
        sender: holder.holder,
        executor: config.executor,
        wave: 0,
        batch_id: None,
        bundle_id: None,
        produced_boundary: None,
        required_boundaries: SmallVec::new(),
        stage: Stage::Transaction,
        availability: Availability::Const,
        state: NodeStateDto::Ready,
        custody: None,
        resources: SmallVec::new(),
        entitlements: SmallVec::new(),
        token_in: smallvec![TokenAmountDto {
            asset: token_asset,
            amount_raw: String::from(amt_str),
            display: prefixed_decimal("approve ", amt_str),
        }],
        token_out: SmallVec::new(),
        min_amount_out: None,
        makina_lock: MakinaLockStatus::Unlocked,
        pre_async_safety: PreAsyncSafetyFlags::default(),
        payload: FlowNodePayload::Approval {
            token,
            spender,
            amount,
            requires_zero_reset: zero_reset == ApprovalZeroReset::Required,
        },
        source_span: None,
    };
    arena.push_vertex(vertex)
}

fn build_swap_leg_vertex(
    fill: &ValidatedFill<'_>,
    idx: usize,
    leg: &SwapLegSpec,
    leg_in: u128,
    leg_min_out: u128,
    config: &RouteFillConfig,
) -> FlowVertex {
    let mut qid_buf = [0u8; 40];
    let qid_str = fmt_u128_stack(u128::from(fill.query.id.0), &mut qid_buf);
    let mut idx_buf = [0u8; 40];
    let idx_str = fmt_u128_stack(u128::try_from(idx).unwrap_or(0), &mut idx_buf);
    let mut in_buf = [0u8; 40];
    let in_str = fmt_u128_stack(leg_in, &mut in_buf);
    let mut out_buf = [0u8; 40];
    let out_str = fmt_u128_stack(leg_min_out, &mut out_buf);

    // "route_fill:q" (12) + qid + ":leg" (4) + idx + ":" (1) + venue
    let label_cap = 17usize
        .saturating_add(qid_str.len())
        .saturating_add(idx_str.len())
        .saturating_add(fill.venue.len());
    let mut label = String::with_capacity(label_cap);
    label.push_str("route_fill:q");
    label.push_str(qid_str);
    label.push_str(":leg");
    label.push_str(idx_str);
    label.push(':');
    label.push_str(fill.venue);

    FlowVertex {
        idx: GraphIdx(0),
        label,
        kind: FlowNodeKind::ConvexSwap,
        chain: fill.query.holder.chain,
        position_id: None,
        pool_id: None,
        target: config.target,
        sender: fill.query.holder.holder,
        executor: config.executor,
        wave: 0,
        batch_id: None,
        bundle_id: None,
        produced_boundary: None,
        required_boundaries: SmallVec::new(),
        stage: Stage::Transaction,
        availability: Availability::Const,
        state: NodeStateDto::Ready,
        custody: None,
        resources: SmallVec::new(),
        entitlements: SmallVec::new(),
        token_in: smallvec![TokenAmountDto {
            asset: leg.token_in,
            amount_raw: String::from(in_str),
            display: prefixed_decimal("in ", in_str),
        }],
        token_out: SmallVec::new(),
        min_amount_out: Some(TokenAmountDto {
            asset: leg.token_out,
            amount_raw: String::from(out_str),
            display: prefixed_decimal("min_out ", out_str),
        }),
        makina_lock: MakinaLockStatus::Unlocked,
        pre_async_safety: PreAsyncSafetyFlags::default(),
        payload: FlowNodePayload::SwapLeg {
            asset_in: leg.token_in,
            asset_out: leg.token_out,
            amount_in: leg_in,
            expected_out: leg_min_out,
            min_amount_out: leg_min_out,
            exact_min_amount_out: Some(U256::from(leg_min_out)),
            max_slippage_bps: config.default_max_slippage_bps,
            isolated_gas_units: fill
                .pricing
                .and_then(|pricing| pricing.leg_gas_units.get(idx))
                .copied()
                .unwrap_or(DEFAULT_SWAP_LEG_GAS_UNITS),
        },
        source_span: None,
    }
}

fn materialize_query_swaps(
    arena: &mut FlowDagArena,
    fill: &ValidatedFill<'_>,
    approval_nodes: &BTreeMap<(HolderRef, Address, Address), GraphIdx>,
    config: &RouteFillConfig,
    producers_by_asset: &mut ProducersByAssetScratch,
) -> Result<FilledRouteRecord, FlowGraphError> {
    let mut swap_nodes = Vec::with_capacity(fill.legs.len());
    producers_by_asset.clear();
    let consumer_opt = config.demand_consumer_nodes.get(&fill.query.id).copied();

    for (idx, leg) in fill.legs.iter().enumerate() {
        let leg_in = u128::try_from(leg.amount_in)
            .map_err(|_| FlowGraphError::InvalidInput("leg amount_in overflows u128".to_owned()))?;
        let leg_min_out = u128::try_from(leg.min_out)
            .map_err(|_| FlowGraphError::InvalidInput("leg min_out overflows u128".to_owned()))?;

        let swap_idx = arena.push_vertex(build_swap_leg_vertex(
            fill,
            idx,
            leg,
            leg_in,
            leg_min_out,
            config,
        ))?;

        if let Some(Some((token_addr, spender))) = fill.leg_spenders.get(idx)
            && let Some(&appr_idx) = approval_nodes.get(&(fill.query.holder, *token_addr, *spender))
        {
            arena.push_edge(FlowGraphEdge {
                from: appr_idx,
                to: swap_idx,
                kind: DependencyKind::ResourceOrder,
                asset: Some(leg.token_in),
                amount_raw: Some(leg_in),
                base_value_raw: None,
            })?;
        }

        if let Some(upstream_nodes) = producers_by_asset.get(leg.token_in) {
            for &up_idx in upstream_nodes {
                arena.push_edge(FlowGraphEdge {
                    from: up_idx,
                    to: swap_idx,
                    kind: DependencyKind::TokenFlow,
                    asset: Some(leg.token_in),
                    amount_raw: Some(leg_in),
                    base_value_raw: None,
                })?;
            }
        }

        if leg.token_out == fill.asset_out {
            if let Some(consumer_idx) = consumer_opt {
                arena.push_edge(FlowGraphEdge {
                    from: swap_idx,
                    to: consumer_idx,
                    kind: DependencyKind::TokenFlow,
                    asset: Some(leg.token_out),
                    amount_raw: Some(leg_min_out),
                    base_value_raw: None,
                })?;
            }
        } else {
            producers_by_asset.push_producer(leg.token_out, swap_idx);
        }

        swap_nodes.push(swap_idx);
    }

    Ok(FilledRouteRecord {
        query_id: fill.query.id,
        holder: fill.query.holder,
        swap_nodes,
        total_amount_in: fill.total_amount_in,
        enforced_min_out: fill.enforced_min_out,
        total_gas_units: fill.pricing.map(|price| price.total_gas_units),
        total_fee_in_output_units: fill.pricing.map(|price| price.total_fee_in_output_units),
        total_fee_in_base_units: fill.pricing.map(|price| price.total_fee_in_base_units),
    })
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "unit tests combine ? propagation with assert_eq! diagnostics"
)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, address};
    use hpm_domain::Chain;
    use hpm_execution_ir::model::{BucketId, IntentIndex, PoolKindSlug};

    const HOLDER: Address = address!("1111111111111111111111111111111111111111");
    const EXECUTOR: Address = address!("cA11bde05977b3631167028862bE2a173976CA11");
    const ROUTER_V3: Address = address!("2626664c2603336E57B271c5C0b26F421741e481");
    const POOL_A: Address = address!("2222222222222222222222222222222222222222");
    const POOL_B: Address = address!("3333333333333333333333333333333333333333");
    const WETH: Address = address!("4200000000000000000000000000000000000006");
    const USDC: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    const WSTETH: Address = address!("c1CBa3fCea344f92D9239c08C0568f6F2F0ee452");

    fn v3_slug() -> Result<PoolKindSlug, FlowGraphError> {
        PoolKindSlug::new("uni_v3")
            .map_err(|e| FlowGraphError::InvalidInput(format!("pool kind slug: {e}")))
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end multi-hop + split route_fill test verifying approvals, balance checks, and kernel conservation"
    )]
    fn route_fill_materializes_multihop_and_split_swaps_exact_approvals_and_balance_floors()
    -> Result<(), FlowGraphError> {
        let chain = Chain::Base;
        let holder = HolderRef {
            chain,
            holder: HOLDER,
        };
        let weth = AssetId::erc20(chain, WETH);
        let usdc = AssetId::erc20(chain, USDC);
        let wsteth = AssetId::erc20(chain, WSTETH);

        let queries = [
            RouteQuery {
                id: RouteQueryId(0),
                holder,
                kind: RouteQueryKind::SpendBucket {
                    bucket: BucketId(B256::repeat_byte(0x01)),
                    asset_in: weth,
                    amount_in: U256::from(1_000u64),
                    asset_out: wsteth,
                },
                demand: IntentIndex(0),
            },
            RouteQuery {
                id: RouteQueryId(1),
                holder,
                kind: RouteQueryKind::CoverDeficit {
                    asset_in: weth,
                    asset_out: usdc,
                    amount_out: U256::from(1_500u64),
                },
                demand: IntentIndex(1),
            },
        ];

        let mut answers = RouteAnswers::default();
        // Query 0: multi-hop WETH -> USDC -> wstETH via uniswap_v3
        answers.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_A],
                        },
                        token_in: weth,
                        token_out: usdc,
                        amount_in: U256::from(1_000u64),
                        min_out: U256::from(2_900u64),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_B],
                        },
                        token_in: usdc,
                        token_out: wsteth,
                        amount_in: U256::from(2_900u64),
                        min_out: U256::from(880u64),
                    },
                ],
                amount_in: U256::from(1_000u64),
                min_out: U256::from(880u64),
            },
        );
        // Query 1: 2-leg split WETH -> USDC via uniswap_v3 (exact sum of WETH approvals across Q0+Q1 = 1500!)
        answers.answers.insert(
            RouteQueryId(1),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_A],
                        },
                        token_in: weth,
                        token_out: usdc,
                        amount_in: U256::from(300u64),
                        min_out: U256::from(900u64),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_B],
                        },
                        token_in: weth,
                        token_out: usdc,
                        amount_in: U256::from(200u64),
                        min_out: U256::from(600u64),
                    },
                ],
                amount_in: U256::from(500u64),
                min_out: U256::from(1_500u64),
            },
        );

        let mut cfg = RouteFillConfig::new(ExecutionTarget::Multicall3, EXECUTOR);
        cfg.venue_spenders
            .insert((chain, "uniswap_v3".to_owned()), ROUTER_V3);
        cfg.route_pricing.insert(
            RouteQueryId(0),
            RouteFillPricing {
                leg_gas_units: vec![88_000, 107_000],
                total_gas_units: 249_000,
                total_fee_in_output_units: U256::from(17),
                total_fee_in_base_units: U256::from(42),
            },
        );
        cfg.observed_balances
            .insert((holder, usdc), U256::from(500u64));

        let mut arena = FlowDagArena::new();
        let report = fill_routed_queries(&mut arena, &queries, &answers, &cfg)?;

        assert_eq!(report.filled.len(), 2);
        // Coalesced exact-sum approvals: (WETH, ROUTER_V3) = 1000 + 300 + 200 = 1500; (USDC, ROUTER_V3) = 2900
        let weth_appr_idx = report
            .approval_nodes
            .get(&(holder, WETH, ROUTER_V3))
            .copied()
            .ok_or_else(|| FlowGraphError::InvalidInput("missing WETH approval".to_owned()))?;
        let Some(weth_appr_v) = arena.get(weth_appr_idx) else {
            return Err(FlowGraphError::InvalidNode(
                weth_appr_idx,
                arena.node_count(),
            ));
        };
        assert_eq!(
            weth_appr_v.payload,
            FlowNodePayload::Approval {
                token: WETH,
                spender: ROUTER_V3,
                amount: 1_500,
                requires_zero_reset: false,
            }
        );

        // SwapLegSpec carries only `min_out` (no distinct expected output): `token_out` MUST stay
        // empty and `min_amount_out` MUST carry the floor without duplicating into `token_out`.
        let first_swap_idx = report
            .filled
            .first()
            .and_then(|r| r.swap_nodes.first())
            .copied()
            .ok_or_else(|| FlowGraphError::InvalidInput("missing first swap node".to_owned()))?;
        let Some(first_swap_v) = arena.get(first_swap_idx) else {
            return Err(FlowGraphError::InvalidNode(
                first_swap_idx,
                arena.node_count(),
            ));
        };
        assert!(
            matches!(
                first_swap_v.payload,
                FlowNodePayload::SwapLeg {
                    isolated_gas_units: 88_000,
                    ..
                }
            ),
            "the first hop keeps its routed gas"
        );
        let first_fill = report
            .filled
            .first()
            .ok_or_else(|| FlowGraphError::InvalidInput("missing priced fill".to_owned()))?;
        assert_eq!(
            first_fill.total_gas_units,
            Some(249_000),
            "total execution gas"
        );
        assert_eq!(
            first_fill.total_fee_in_output_units,
            Some(U256::from(17)),
            "total priced fee"
        );
        assert!(first_swap_v.token_out.is_empty());
        assert_eq!(
            first_fill.total_fee_in_base_units,
            Some(U256::from(42)),
            "base valuation fee"
        );
        assert_eq!(
            first_swap_v.min_amount_out,
            Some(TokenAmountDto {
                asset: usdc,
                amount_raw: "2900".to_owned(),
                display: "min_out 2900".to_owned(),
            })
        );

        // Balance checks: USDC = 500 pre + 1500 min_out = 2000; wstETH = 0 pre + 880 = 880
        assert!(report.balance_checks.contains(&BalanceCheckSpec {
            asset: usdc,
            owner: HOLDER,
            min_balance: U256::from(2_000u64),
        }));
        assert!(report.balance_checks.contains(&BalanceCheckSpec {
            asset: wsteth,
            owner: HOLDER,
            min_balance: U256::from(880u64),
        }));

        // Acyclic topological ordering must succeed!
        let topo = arena.topo_order_verified()?;
        assert_eq!(topo.len(), arena.node_count());
        Ok(())
    }

    #[test]
    fn route_fill_fails_closed_on_unroutable_or_insufficient_deficit_cover()
    -> Result<(), FlowGraphError> {
        let chain = Chain::Base;
        let holder = HolderRef {
            chain,
            holder: HOLDER,
        };
        let weth = AssetId::erc20(chain, WETH);
        let usdc = AssetId::erc20(chain, USDC);
        let query = RouteQuery {
            id: RouteQueryId(0),
            holder,
            kind: RouteQueryKind::CoverDeficit {
                asset_in: weth,
                asset_out: usdc,
                amount_out: U256::from(2_000u64),
            },
            demand: IntentIndex(0),
        };
        let mut cfg = RouteFillConfig::new(ExecutionTarget::Multicall3, EXECUTOR);
        cfg.venue_spenders
            .insert((chain, "uniswap_v3".to_owned()), ROUTER_V3);

        // 1. Unroutable answer -> fail closed without mutating arena
        let mut unroutable = RouteAnswers::default();
        unroutable.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Unroutable {
                reason: "insufficient depth".to_owned(),
            },
        );
        let mut arena = FlowDagArena::new();
        let err =
            fill_routed_queries(&mut arena, std::slice::from_ref(&query), &unroutable, &cfg).err();
        assert!(matches!(err, Some(FlowGraphError::InvalidInput(_))));
        assert_eq!(arena.node_count(), 0);

        // 2. Routed min_out (1500) < CoverDeficit required (2000) -> rejected via RewriteWitnessRejected
        let mut under_covered = RouteAnswers::default();
        under_covered.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![SwapLegSpec {
                    kind: LegKind::Pool {
                        pool_kind: v3_slug()?,
                        pools: vec![POOL_A],
                    },
                    token_in: weth,
                    token_out: usdc,
                    amount_in: U256::from(500u64),
                    min_out: U256::from(1_500u64),
                }],
                amount_in: U256::from(500u64),
                min_out: U256::from(1_500u64),
            },
        );
        let err2 = fill_routed_queries(&mut arena, &[query], &under_covered, &cfg).err();
        assert!(matches!(
            err2,
            Some(FlowGraphError::RewriteWitnessRejected { .. })
        ));
        assert_eq!(arena.node_count(), 0);
        Ok(())
    }

    #[test]
    fn route_fill_flags_mainnet_usdt_zero_reset_and_rejects_broken_root_conservation()
    -> Result<(), FlowGraphError> {
        let chain = Chain::EthereumMainnet;
        let holder = HolderRef {
            chain,
            holder: HOLDER,
        };
        let usdt = AssetId::erc20(chain, MAINNET_USDT_ADDRESS);
        let target_usdc = AssetId::erc20(chain, USDC);
        let query = RouteQuery {
            id: RouteQueryId(0),
            holder,
            kind: RouteQueryKind::SpendBucket {
                bucket: BucketId(B256::repeat_byte(0x09)),
                asset_in: usdt,
                amount_in: U256::from(1_000u64),
                asset_out: target_usdc,
            },
            demand: IntentIndex(0),
        };
        let mut cfg = RouteFillConfig::new(ExecutionTarget::Multicall3, EXECUTOR);
        cfg.venue_spenders
            .insert((chain, "uniswap_v3".to_owned()), ROUTER_V3);

        // Broken root-leg conservation: leg spends 900 != answer 1000 -> kernel verify_flow_rewrite rejects!
        let mut bad_answers = RouteAnswers::default();
        bad_answers.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![SwapLegSpec {
                    kind: LegKind::Pool {
                        pool_kind: v3_slug()?,
                        pools: vec![POOL_A],
                    },
                    token_in: usdt,
                    token_out: target_usdc,
                    amount_in: U256::from(900u64),
                    min_out: U256::from(895u64),
                }],
                amount_in: U256::from(1_000u64),
                min_out: U256::from(895u64),
            },
        );
        let mut arena = FlowDagArena::new();
        let err =
            fill_routed_queries(&mut arena, std::slice::from_ref(&query), &bad_answers, &cfg).err();
        assert!(matches!(
            err,
            Some(FlowGraphError::RewriteWitnessRejected { .. })
        ));

        // Valid Mainnet USDT fill -> approval node MUST carry `requires_zero_reset = true`
        let mut good_answers = RouteAnswers::default();
        good_answers.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![SwapLegSpec {
                    kind: LegKind::Pool {
                        pool_kind: v3_slug()?,
                        pools: vec![POOL_A],
                    },
                    token_in: usdt,
                    token_out: target_usdc,
                    amount_in: U256::from(1_000u64),
                    min_out: U256::from(995u64),
                }],
                amount_in: U256::from(1_000u64),
                min_out: U256::from(995u64),
            },
        );
        let report = fill_routed_queries(&mut arena, &[query], &good_answers, &cfg)?;
        let appr_idx = report
            .approval_nodes
            .get(&(holder, MAINNET_USDT_ADDRESS, ROUTER_V3))
            .copied()
            .ok_or_else(|| FlowGraphError::InvalidInput("missing USDT approval".to_owned()))?;
        assert_eq!(
            arena.get(appr_idx).map(|v| &v.payload),
            Some(&FlowNodePayload::Approval {
                token: MAINNET_USDT_ADDRESS,
                spender: ROUTER_V3,
                amount: 1_000,
                requires_zero_reset: true,
            })
        );
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "P1 regression testing intermediate double-spend rejection and conserved split acceptance"
    )]
    fn route_fill_rejects_intermediate_token_double_spend_fail_closed() -> Result<(), FlowGraphError>
    {
        let chain = Chain::Base;
        let holder = HolderRef {
            chain,
            holder: HOLDER,
        };
        let weth = AssetId::erc20(chain, WETH);
        let usdc = AssetId::erc20(chain, USDC);
        let wsteth = AssetId::erc20(chain, WSTETH);

        let query = RouteQuery {
            id: RouteQueryId(0),
            holder,
            kind: RouteQueryKind::SpendBucket {
                bucket: BucketId(B256::repeat_byte(0x07)),
                asset_in: weth,
                amount_in: U256::from(1_000u64),
                asset_out: wsteth,
            },
            demand: IntentIndex(0),
        };
        let mut cfg = RouteFillConfig::new(ExecutionTarget::RawCalldata, HOLDER);
        cfg.venue_spenders
            .insert((chain, "uniswap_v3".to_owned()), ROUTER_V3);

        // Leg 0 produces min_out = 2_000 USDC, but Legs 1 and 2 attempt to spend 1_200 + 1_200 = 2_400 USDC!
        let mut double_spend = RouteAnswers::default();
        double_spend.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_A],
                        },
                        token_in: weth,
                        token_out: usdc,
                        amount_in: U256::from(1_000u64),
                        min_out: U256::from(2_000u64),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_B],
                        },
                        token_in: usdc,
                        token_out: wsteth,
                        amount_in: U256::from(1_200u64),
                        min_out: U256::from(350u64),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_A],
                        },
                        token_in: usdc,
                        token_out: wsteth,
                        amount_in: U256::from(1_200u64),
                        min_out: U256::from(350u64),
                    },
                ],
                amount_in: U256::from(1_000u64),
                min_out: U256::from(700u64),
            },
        );
        let mut arena = FlowDagArena::new();
        let err = fill_routed_queries(
            &mut arena,
            std::slice::from_ref(&query),
            &double_spend,
            &cfg,
        )
        .err();
        assert!(
            matches!(
                err,
                Some(FlowGraphError::RewriteWitnessRejected { asset, .. }) if asset == usdc
            ),
            "intermediate token double-spend must be rejected fail-closed, got {err:?}"
        );
        assert_eq!(arena.node_count(), 0);

        // Conserved split consuming 1_200 + 800 == 2_000 USDC succeeds cleanly!
        let mut conserved = RouteAnswers::default();
        conserved.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_A],
                        },
                        token_in: weth,
                        token_out: usdc,
                        amount_in: U256::from(1_000u64),
                        min_out: U256::from(2_000u64),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_B],
                        },
                        token_in: usdc,
                        token_out: wsteth,
                        amount_in: U256::from(1_200u64),
                        min_out: U256::from(350u64),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_A],
                        },
                        token_in: usdc,
                        token_out: wsteth,
                        amount_in: U256::from(800u64),
                        min_out: U256::from(230u64),
                    },
                ],
                amount_in: U256::from(1_000u64),
                min_out: U256::from(580u64),
            },
        );
        let report = fill_routed_queries(&mut arena, &[query], &conserved, &cfg)?;
        assert_eq!(report.filled.len(), 1);
        assert_eq!(report.filled.first().map(|r| r.enforced_min_out), Some(580));
        Ok(())
    }

    #[test]
    fn fmt_u128_stack_and_addr_hex_match_std_formatting_on_edge_values() {
        let mut buf = [0u8; 40];
        for v in [
            0u128,
            1,
            9,
            10,
            99,
            100,
            999,
            1_000,
            99_999,
            1_000_000_000_000_000_000,
            u128::from(u64::MAX),
            u128::MAX.saturating_sub(1),
            u128::MAX,
        ] {
            assert_eq!(
                fmt_u128_stack(v, &mut buf),
                format!("{v}"),
                "fmt_u128_stack mismatch for {v}"
            );
        }

        for addr in [Address::ZERO, HOLDER, EXECUTOR, ROUTER_V3, USDC, WSTETH] {
            let mut out = String::with_capacity(42);
            push_addr_lower_hex(&mut out, addr);
            assert_eq!(
                out,
                format!("{addr:#x}"),
                "push_addr_lower_hex mismatch for {addr}"
            );
        }
    }

    #[test]
    fn venue_spender_index_handles_inline_and_spilled_binary_search_tables() {
        let mut map = BTreeMap::new();
        for idx in 0u8..24 {
            let chain = if idx % 2 == 0 {
                Chain::Base
            } else {
                Chain::EthereumMainnet
            };
            let venue = format!("venue_{idx:02}");
            let addr = Address::repeat_byte(idx.saturating_add(1));
            map.insert((chain, venue), addr);
        }
        let index = VenueSpenderIndex::from_map(&map);
        for ((chain, venue), expected) in &map {
            assert_eq!(
                index.get(*chain, venue.as_str()),
                Some(*expected),
                "spilled VenueSpenderIndex lookup mismatch for ({chain}, {venue})"
            );
        }
        assert_eq!(index.get(Chain::Base, "unknown_venue"), None);
        assert_eq!(index.get(Chain::Optimism, "venue_00"), None);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "multi-query, multi-leg DTO and report parity fixture exercising spilled VenueSpenderIndex and u128::MAX-scale amounts"
    )]
    fn route_fill_dto_and_report_parity_across_multileg_spilled_spenders_and_large_amounts()
    -> Result<(), FlowGraphError> {
        let chain = Chain::Base;
        let holder = HolderRef {
            chain,
            holder: HOLDER,
        };
        let weth = AssetId::erc20(chain, WETH);
        let usdc = AssetId::erc20(chain, USDC);
        let wsteth = AssetId::erc20(chain, WSTETH);
        let huge_in = u128::MAX.saturating_sub(2);
        let huge_mid = u128::MAX.saturating_sub(10);
        let huge_out = u128::MAX.saturating_sub(20);

        let mut cfg = RouteFillConfig::new(ExecutionTarget::Multicall3, EXECUTOR);
        // Populate 18 venues (>8 inline SmallVec capacity AND >16 binary-search threshold).
        for idx in 0u8..18 {
            cfg.venue_spenders.insert(
                (chain, format!("dex_{idx:02}")),
                Address::repeat_byte(idx.saturating_add(0x10)),
            );
        }
        cfg.venue_spenders
            .insert((chain, "uniswap_v3".to_owned()), ROUTER_V3);

        let queries = [
            RouteQuery {
                id: RouteQueryId(7),
                holder,
                kind: RouteQueryKind::SpendBucket {
                    bucket: BucketId(B256::repeat_byte(0x11)),
                    asset_in: weth,
                    amount_in: U256::from(huge_in),
                    asset_out: wsteth,
                },
                demand: IntentIndex(0),
            },
            RouteQuery {
                id: RouteQueryId(9),
                holder,
                kind: RouteQueryKind::CoverDeficit {
                    asset_in: weth,
                    asset_out: usdc,
                    amount_out: U256::from(500u64),
                },
                demand: IntentIndex(1),
            },
        ];

        let mut answers = RouteAnswers::default();
        answers.answers.insert(
            RouteQueryId(7),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_A],
                        },
                        token_in: weth,
                        token_out: usdc,
                        amount_in: U256::from(huge_in),
                        min_out: U256::from(huge_mid),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_B],
                        },
                        token_in: usdc,
                        token_out: wsteth,
                        amount_in: U256::from(huge_mid),
                        min_out: U256::from(huge_out),
                    },
                ],
                amount_in: U256::from(huge_in),
                min_out: U256::from(huge_out),
            },
        );
        answers.answers.insert(
            RouteQueryId(9),
            RouteAnswer::Routed {
                venue: "dex_17".to_owned(),
                legs: vec![SwapLegSpec {
                    kind: LegKind::Pool {
                        pool_kind: v3_slug()?,
                        pools: vec![POOL_A],
                    },
                    token_in: weth,
                    token_out: usdc,
                    amount_in: U256::from(1u64),
                    min_out: U256::from(500u64),
                }],
                amount_in: U256::from(1u64),
                min_out: U256::from(500u64),
            },
        );
        cfg.route_pricing.insert(
            RouteQueryId(7),
            RouteFillPricing {
                leg_gas_units: vec![111_000, 122_000],
                total_gas_units: 250_000,
                total_fee_in_output_units: U256::from(99u64),
                total_fee_in_base_units: U256::from(123u64),
            },
        );

        let mut arena = FlowDagArena::new();
        let report = fill_routed_queries(&mut arena, &queries, &answers, &cfg)?;

        // 3 distinct (holder, token, spender) approvals + 3 swap legs = 6 vertices.
        assert_eq!(arena.node_count(), 6);
        // 3 ResourceOrder approval edges + 1 intermediate TokenFlow edge = 4 edges.
        assert_eq!(arena.edge_count(), 4);
        assert_eq!(report.filled.len(), 2);

        let vertex_dtos: Vec<_> = arena.vertices().iter().map(FlowVertex::to_dto).collect();
        let edge_dtos: Vec<_> = arena.edges().iter().map(FlowGraphEdge::to_dto).collect();
        assert_eq!(vertex_dtos.len(), 6);
        assert_eq!(edge_dtos.len(), 4);
        let huge_mid_str = format!("{huge_mid}");
        assert!(
            edge_dtos.iter().any(|e| e.kind == DependencyKind::TokenFlow
                && e.amount_raw.as_deref() == Some(huge_mid_str.as_str())),
            "intermediate USDC TokenFlow edge DTO must carry exact huge_mid amount"
        );
        assert_eq!(
            edge_dtos
                .iter()
                .filter(|e| e.kind == DependencyKind::ResourceOrder)
                .count(),
            3,
            "all three ERC-20 swap legs must carry ResourceOrder approval edges"
        );
        assert!(
            vertex_dtos
                .iter()
                .any(|v| v.label == "route_fill:q9:leg0:dex_17"),
            "spilled VenueSpenderIndex (>16 entries) swap vertex DTO must materialize cleanly"
        );

        let weth_appr = report
            .approval_nodes
            .get(&(holder, WETH, ROUTER_V3))
            .copied()
            .ok_or_else(|| FlowGraphError::InvalidInput("missing WETH approval".to_owned()))?;
        let Some(weth_v) = arena.get(weth_appr) else {
            return Err(FlowGraphError::InvalidNode(weth_appr, arena.node_count()));
        };
        assert_eq!(
            weth_v.label,
            format!("approve:{WETH:#x}->{ROUTER_V3:#x}:{huge_in}")
        );
        assert_eq!(
            weth_v.token_in.first().map(|t| t.amount_raw.as_str()),
            Some(format!("{huge_in}").as_str())
        );

        let q7_leg1_idx = report
            .filled
            .first()
            .and_then(|r| r.swap_nodes.get(1))
            .copied()
            .ok_or_else(|| FlowGraphError::InvalidInput("missing q7 leg1".to_owned()))?;
        let Some(q7_leg1) = arena.get(q7_leg1_idx) else {
            return Err(FlowGraphError::InvalidNode(q7_leg1_idx, arena.node_count()));
        };
        assert_eq!(q7_leg1.label, "route_fill:q7:leg1:uniswap_v3");
        assert_eq!(
            q7_leg1.min_amount_out.as_ref().map(|m| m.display.as_str()),
            Some(format!("min_out {huge_out}").as_str())
        );
        assert_eq!(
            report.filled.first().and_then(|r| r.total_gas_units),
            Some(250_000)
        );
        assert_eq!(arena.topo_order_verified()?.len(), 6);
        Ok(())
    }

    #[test]
    fn intermediate_balances_handles_spill_boundary_overflow_and_clear_isolation() {
        let mut bal = IntermediateBalances::default();
        assert!(matches!(bal, IntermediateBalances::Inline(_)));

        // Fill exactly INTERMEDIATE_SPILL_THRESHOLD (16) distinct keys -> still Inline.
        for idx in 1u8..=16 {
            let addr = Address::repeat_byte(idx);
            assert!(bal.credit(addr, U256::from(100u64)).is_ok());
        }
        assert!(matches!(bal, IntermediateBalances::Inline(_)));

        // Crediting an existing key at threshold stays Inline and accumulates cleanly.
        assert!(
            bal.credit(Address::repeat_byte(1), U256::from(50u64))
                .is_ok()
        );
        assert!(matches!(bal, IntermediateBalances::Inline(_)));

        // Overflow on Inline path fails closed without mutating the balance.
        assert!(bal.credit(Address::repeat_byte(1), U256::MAX).is_err());

        // 17th distinct key triggers spill to HashMap, preserving all 16 prior balances.
        let addr_17 = Address::repeat_byte(17);
        assert!(bal.credit(addr_17, U256::from(77u64)).is_ok());
        assert!(matches!(bal, IntermediateBalances::Spilled(_)));

        // Overflow on Spilled path fails closed without mutating the balance.
        assert!(bal.credit(addr_17, U256::MAX).is_err());

        // Exact consumption parity for pre-spill and post-spill keys.
        assert_eq!(
            bal.consume(Address::repeat_byte(1), U256::from(151u64)),
            Err(U256::from(150u64))
        );
        assert!(
            bal.consume(Address::repeat_byte(1), U256::from(150u64))
                .is_ok()
        );
        assert_eq!(
            bal.consume(Address::repeat_byte(1), U256::from(1u64)),
            Err(U256::ZERO)
        );
        assert!(bal.consume(addr_17, U256::from(77u64)).is_ok());
        assert_eq!(
            bal.consume(Address::repeat_byte(99), U256::from(1u64)),
            Err(U256::ZERO)
        );

        // `clear()` wipes all spilled entries so no balance leaks into the next query.
        bal.clear();
        assert!(matches!(bal, IntermediateBalances::Spilled(_)));
        assert_eq!(
            bal.consume(Address::repeat_byte(2), U256::from(1u64)),
            Err(U256::ZERO)
        );
        assert!(
            bal.credit(Address::repeat_byte(2), U256::from(42u64))
                .is_ok()
        );
        assert!(
            bal.consume(Address::repeat_byte(2), U256::from(42u64))
                .is_ok()
        );
    }

    #[test]
    fn producers_by_asset_scratch_preserves_insertion_order_across_spill_and_clear() {
        let chain = Chain::Base;
        let mut scratch = ProducersByAssetScratch::default();
        assert!(matches!(scratch, ProducersByAssetScratch::Inline(_)));

        for idx in 1u8..=16 {
            let asset = AssetId::erc20(chain, Address::repeat_byte(idx));
            scratch.push_producer(asset, GraphIdx(u32::from(idx)));
        }
        assert!(matches!(scratch, ProducersByAssetScratch::Inline(_)));

        // Add a second and third producer to asset #1 (exceeding inline SmallVec<[GraphIdx; 2]>).
        let asset_1 = AssetId::erc20(chain, Address::repeat_byte(1));
        scratch.push_producer(asset_1, GraphIdx(101));
        scratch.push_producer(asset_1, GraphIdx(201));
        assert!(matches!(scratch, ProducersByAssetScratch::Inline(_)));

        // 17th distinct asset triggers spill while preserving exact producer order.
        let asset_17 = AssetId::erc20(chain, Address::repeat_byte(17));
        scratch.push_producer(asset_17, GraphIdx(17));
        scratch.push_producer(asset_17, GraphIdx(117));
        scratch.push_producer(asset_17, GraphIdx(217));
        assert!(matches!(scratch, ProducersByAssetScratch::Spilled(_)));

        assert_eq!(
            scratch.get(asset_1),
            Some(&[GraphIdx(1), GraphIdx(101), GraphIdx(201)][..])
        );
        assert_eq!(
            scratch.get(asset_17),
            Some(&[GraphIdx(17), GraphIdx(117), GraphIdx(217)][..])
        );
        assert_eq!(
            scratch.get(AssetId::erc20(chain, Address::repeat_byte(99))),
            None
        );

        // `clear()` leaves no stale producers across queries.
        scratch.clear();
        assert_eq!(scratch.get(asset_1), None);
        assert_eq!(scratch.get(asset_17), None);
        scratch.push_producer(asset_1, GraphIdx(999));
        assert_eq!(scratch.get(asset_1), Some(&[GraphIdx(999)][..]));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end spill-boundary, multi-producer fan-in/fan-out, and cross-query isolation parity test"
    )]
    fn route_fill_spilled_multihop_fanin_and_cross_query_isolation() -> Result<(), FlowGraphError> {
        let chain = Chain::Base;
        let holder = HolderRef {
            chain,
            holder: HOLDER,
        };
        let root_in = AssetId::erc20(chain, WETH);
        let term_out = AssetId::erc20(chain, WSTETH);
        let slug = v3_slug()?;

        // Helper to build a deterministic intermediate ERC-20 address for index `1..=64`.
        let mid_asset = |k: u8| {
            let mut bytes = [0xAA; 20];
            if let Some(last) = bytes.last_mut() {
                *last = k;
            }
            AssetId::erc20(chain, Address::from(bytes))
        };

        // Query 0: 24 distinct intermediate assets (spills both scratch tables > 16).
        // First intermediate `mid_asset(1)` is produced by 3 parallel root legs (fan-in > 2),
        // then chained through `mid_asset(2..=24)` (including native ETH as one intermediate!),
        // and consumed by 2 terminal legs into `term_out`.
        let mut q0_legs = Vec::new();
        for p in 0u64..3 {
            q0_legs.push(SwapLegSpec {
                kind: LegKind::Pool {
                    pool_kind: slug.clone(),
                    pools: vec![POOL_A],
                },
                token_in: root_in,
                token_out: mid_asset(1),
                amount_in: U256::from(100u64.saturating_add(p)),
                min_out: U256::from(200u64),
            });
        }
        // Native ETH as intermediate #2, then ERC-20 intermediates #3..=24.
        let native = AssetId::native(chain);
        q0_legs.push(SwapLegSpec {
            kind: LegKind::Pool {
                pool_kind: slug.clone(),
                pools: vec![POOL_B],
            },
            token_in: mid_asset(1),
            token_out: native,
            amount_in: U256::from(600u64),
            min_out: U256::from(600u64),
        });
        q0_legs.push(SwapLegSpec {
            kind: LegKind::WrapNative,
            token_in: native,
            token_out: mid_asset(3),
            amount_in: U256::from(600u64),
            min_out: U256::from(600u64),
        });
        for k in 3u8..24 {
            q0_legs.push(SwapLegSpec {
                kind: LegKind::Pool {
                    pool_kind: slug.clone(),
                    pools: vec![POOL_A],
                },
                token_in: mid_asset(k),
                token_out: mid_asset(k.saturating_add(1)),
                amount_in: U256::from(600u64),
                min_out: U256::from(600u64),
            });
        }
        q0_legs.push(SwapLegSpec {
            kind: LegKind::Pool {
                pool_kind: slug.clone(),
                pools: vec![POOL_B],
            },
            token_in: mid_asset(24),
            token_out: term_out,
            amount_in: U256::from(350u64),
            min_out: U256::from(300u64),
        });
        q0_legs.push(SwapLegSpec {
            kind: LegKind::Pool {
                pool_kind: slug.clone(),
                pools: vec![POOL_A],
            },
            token_in: mid_asset(24),
            token_out: term_out,
            amount_in: U256::from(250u64),
            min_out: U256::from(200u64),
        });

        let q0 = RouteQuery {
            id: RouteQueryId(0),
            holder,
            kind: RouteQueryKind::SpendBucket {
                bucket: BucketId(B256::repeat_byte(0x21)),
                asset_in: root_in,
                amount_in: U256::from(303u64),
                asset_out: term_out,
            },
            demand: IntentIndex(0),
        };
        let q1 = RouteQuery {
            id: RouteQueryId(1),
            holder,
            kind: RouteQueryKind::SpendBucket {
                bucket: BucketId(B256::repeat_byte(0x22)),
                asset_in: root_in,
                amount_in: U256::from(50u64),
                asset_out: term_out,
            },
            demand: IntentIndex(1),
        };

        let mut cfg = RouteFillConfig::new(ExecutionTarget::Multicall3, EXECUTOR);
        cfg.venue_spenders
            .insert((chain, "uni_v3".to_owned()), ROUTER_V3);

        // 1. Cross-query balance isolation: Query 1 tries to consume Query 0's `mid_asset(1)`
        //    without producing it first -> must fail closed with `observed == 0`.
        let mut leaked_answers = RouteAnswers::default();
        leaked_answers.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uni_v3".to_owned(),
                legs: q0_legs.clone(),
                amount_in: U256::from(303u64),
                min_out: U256::from(500u64),
            },
        );
        leaked_answers.answers.insert(
            RouteQueryId(1),
            RouteAnswer::Routed {
                venue: "uni_v3".to_owned(),
                legs: vec![
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: slug.clone(),
                            pools: vec![POOL_A],
                        },
                        token_in: root_in,
                        token_out: mid_asset(2),
                        amount_in: U256::from(50u64),
                        min_out: U256::from(50u64),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: slug.clone(),
                            pools: vec![POOL_B],
                        },
                        token_in: mid_asset(1),
                        token_out: term_out,
                        amount_in: U256::from(10u64),
                        min_out: U256::from(10u64),
                    },
                ],
                amount_in: U256::from(50u64),
                min_out: U256::from(10u64),
            },
        );
        let mut leak_arena = FlowDagArena::new();
        let leak_err = fill_routed_queries(
            &mut leak_arena,
            &[q0.clone(), q1.clone()],
            &leaked_answers,
            &cfg,
        )
        .err();
        assert!(
            matches!(
                leak_err,
                Some(FlowGraphError::RewriteWitnessRejected { asset, ref reason })
                    if asset == mid_asset(1) && reason.contains("available quantity 0")
            ),
            "expected fail-closed zero available balance after spill clear, got {leak_err:?}"
        );
        assert_eq!(leak_arena.node_count(), 0);

        // 2. Spilled over-consumption inside Query 0 itself -> fails closed with exact observed qty.
        let mut over_legs = q0_legs.clone();
        if let Some(last_leg) = over_legs.last_mut() {
            last_leg.amount_in = U256::from(251u64);
        }
        let mut over_answers = RouteAnswers::default();
        over_answers.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uni_v3".to_owned(),
                legs: over_legs,
                amount_in: U256::from(303u64),
                min_out: U256::from(500u64),
            },
        );
        let over_err = fill_routed_queries(
            &mut leak_arena,
            std::slice::from_ref(&q0),
            &over_answers,
            &cfg,
        )
        .err();
        assert!(
            matches!(
                over_err,
                Some(FlowGraphError::RewriteWitnessRejected { asset, ref reason })
                    if asset == mid_asset(24) && reason.contains("available quantity 250")
            ),
            "expected spilled over-consumption error citing available quantity 250, got {over_err:?}"
        );
        assert_eq!(leak_arena.node_count(), 0);

        // 3. Valid spilled Query 0 followed by Query 1 reusing `mid_asset(1)` verifies:
        //    - Fan-in leg #3 of Query 0 has TokenFlow edges from legs 0, 1, 2 in exact order.
        //    - Query 1's consumer of `mid_asset(1)` ONLY gets an edge from Query 1's own producer
        //      (never from Query 0's producers after `ProducersByAssetScratch::clear()`).
        let mut good_answers = RouteAnswers::default();
        good_answers.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uni_v3".to_owned(),
                legs: q0_legs,
                amount_in: U256::from(303u64),
                min_out: U256::from(500u64),
            },
        );
        good_answers.answers.insert(
            RouteQueryId(1),
            RouteAnswer::Routed {
                venue: "uni_v3".to_owned(),
                legs: vec![
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: slug.clone(),
                            pools: vec![POOL_A],
                        },
                        token_in: root_in,
                        token_out: mid_asset(1),
                        amount_in: U256::from(50u64),
                        min_out: U256::from(50u64),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: slug,
                            pools: vec![POOL_B],
                        },
                        token_in: mid_asset(1),
                        token_out: term_out,
                        amount_in: U256::from(50u64),
                        min_out: U256::from(45u64),
                    },
                ],
                amount_in: U256::from(50u64),
                min_out: U256::from(45u64),
            },
        );

        let mut arena = FlowDagArena::new();
        let report = fill_routed_queries(&mut arena, &[q0, q1], &good_answers, &cfg)?;
        assert_eq!(report.filled.len(), 2);

        let q0_swaps = &report
            .filled
            .first()
            .ok_or_else(|| FlowGraphError::InvalidInput("missing q0 fill".to_owned()))?
            .swap_nodes;
        let q1_swaps = &report
            .filled
            .get(1)
            .ok_or_else(|| FlowGraphError::InvalidInput("missing q1 fill".to_owned()))?
            .swap_nodes;
        let q0_fanin_consumer = *q0_swaps
            .get(3)
            .ok_or_else(|| FlowGraphError::InvalidInput("missing q0 leg3".to_owned()))?;
        let q0_fanin_sources: Vec<GraphIdx> = arena
            .edges()
            .iter()
            .filter(|e| e.kind == DependencyKind::TokenFlow && e.to == q0_fanin_consumer)
            .map(|e| e.from)
            .collect();
        assert_eq!(
            q0_fanin_sources,
            vec![
                *q0_swaps
                    .first()
                    .ok_or_else(|| FlowGraphError::InvalidInput("missing q0 leg0".to_owned()))?,
                *q0_swaps
                    .get(1)
                    .ok_or_else(|| FlowGraphError::InvalidInput("missing q0 leg1".to_owned()))?,
                *q0_swaps
                    .get(2)
                    .ok_or_else(|| FlowGraphError::InvalidInput("missing q0 leg2".to_owned()))?,
            ],
            "multi-producer fan-in TokenFlow edges must preserve exact leg-insertion order"
        );

        let q1_producer = *q1_swaps
            .first()
            .ok_or_else(|| FlowGraphError::InvalidInput("missing q1 leg0".to_owned()))?;
        let q1_consumer = *q1_swaps
            .get(1)
            .ok_or_else(|| FlowGraphError::InvalidInput("missing q1 leg1".to_owned()))?;
        let q1_sources: Vec<GraphIdx> = arena
            .edges()
            .iter()
            .filter(|e| e.kind == DependencyKind::TokenFlow && e.to == q1_consumer)
            .map(|e| e.from)
            .collect();
        assert_eq!(
            q1_sources,
            vec![q1_producer],
            "Query 1 must only see its own producer after ProducersByAssetScratch::clear()"
        );
        assert_eq!(arena.topo_order_verified()?.len(), arena.node_count());
        Ok(())
    }
}
