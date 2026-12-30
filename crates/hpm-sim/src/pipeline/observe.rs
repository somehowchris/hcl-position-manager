//! Steps 2 and 4: native balances, ERC-20 balances and allowances, and lending health read
//! through warm `evm2` static view calls (`Evm::call_tx`) on a layered state overlay.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::SolCall;
use hashbrown::{HashMap, HashSet};
use hpm_execution_ir::LoweredBundle;
use hpm_kernel::BPS_DENOMINATOR;

use super::request::{
    ProtocolHealthProbe, SimulationRequest, TrackedAllowanceQuery, TrackedBalanceQuery,
};
use super::{allowanceCall, balanceOfCall, getAccountLiquidityCall, getUserAccountDataCall};
use crate::chain_rules::ChainSimulator;
use crate::db::{ShardedMap, SimBackendDb, SimStateRead};
use crate::error::SimError;
use crate::guards::{HealthCheckStage, HealthReading};
use crate::replay::{Evm2ReplaySession, ViewOnlyEvmSession};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct L0ViewEnvKey {
    block_hash: B256,
    block_number: u64,
    timestamp: u64,
    chain_id: u64,
    beneficiary: Address,
    prevrandao: B256,
}

impl L0ViewEnvKey {
    #[inline]
    const fn from_chain_sim(block_hash: B256, chain_sim: &ChainSimulator) -> Self {
        Self {
            block_hash,
            block_number: chain_sim.block_number(),
            timestamp: chain_sim.timestamp(),
            chain_id: chain_sim.chain().chain_id().0,
            beneficiary: chain_sim.beneficiary(),
            prevrandao: chain_sim.prevrandao(),
        }
    }
}

/// Thread-safe batch-scoped cache of immutable `L0` pre-execution observations (`native ETH`,
/// `ERC-20 balanceOf`, and `ERC-20 allowance`) shared across parallel finalists on one pinned
/// block (`FC-08`).
#[derive(Default)]
pub(super) struct L0ObservationCache {
    native_eth: ShardedMap<(B256, Address), U256>,
    erc20_balance: ShardedMap<(L0ViewEnvKey, TrackedBalanceQuery), U256>,
    erc20_allowance: ShardedMap<(L0ViewEnvKey, TrackedAllowanceQuery), U256>,
}

impl L0ObservationCache {
    #[must_use]
    pub(super) fn new() -> Self {
        Self {
            native_eth: ShardedMap::new(),
            erc20_balance: ShardedMap::new(),
            erc20_allowance: ShardedMap::new(),
        }
    }

    #[inline]
    pub(super) fn get_native_eth(&self, block_hash: B256, account: Address) -> Option<U256> {
        self.native_eth.get_with(&(block_hash, account), |v| *v)
    }

    #[inline]
    pub(super) fn insert_native_eth(&self, block_hash: B256, account: Address, balance: U256) {
        self.native_eth.insert((block_hash, account), balance);
    }

    #[inline]
    fn get_erc20_balance(&self, env: L0ViewEnvKey, query: TrackedBalanceQuery) -> Option<U256> {
        self.erc20_balance.get_with(&(env, query), |v| *v)
    }

    #[inline]
    fn insert_erc20_balance(&self, env: L0ViewEnvKey, query: TrackedBalanceQuery, balance: U256) {
        self.erc20_balance.insert((env, query), balance);
    }

    #[inline]
    fn get_erc20_allowance(&self, env: L0ViewEnvKey, query: TrackedAllowanceQuery) -> Option<U256> {
        self.erc20_allowance.get_with(&(env, query), |v| *v)
    }

    #[inline]
    fn insert_erc20_allowance(
        &self,
        env: L0ViewEnvKey,
        query: TrackedAllowanceQuery,
        allowance: U256,
    ) {
        self.erc20_allowance.insert((env, query), allowance);
    }
}

/// Encodes `fn(address)` calldata (`4B selector || 12B zero pad || 20B address`) on the stack with
/// zero heap allocation.
#[inline]
pub(super) const fn encode_single_address_calldata(selector: [u8; 4], addr: Address) -> [u8; 36] {
    let [s0, s1, s2, s3] = selector;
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
    ] = addr.into_array();
    [
        s0, s1, s2, s3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a0, a1, a2, a3, a4, a5, a6, a7, a8, a9,
        a10, a11, a12, a13, a14, a15, a16, a17, a18, a19,
    ]
}

/// Encodes `balanceOf(address)` calldata on the stack (36 bytes, zero heap allocation).
#[inline]
pub(super) const fn encode_balance_of_calldata(account: Address) -> [u8; 36] {
    encode_single_address_calldata(balanceOfCall::SELECTOR, account)
}

/// Encodes `allowance(address,address)` calldata on the stack (68 bytes, zero heap allocation).
#[inline]
pub(super) const fn encode_allowance_calldata(owner: Address, spender: Address) -> [u8; 68] {
    let [s0, s1, s2, s3] = allowanceCall::SELECTOR;
    let [
        o0,
        o1,
        o2,
        o3,
        o4,
        o5,
        o6,
        o7,
        o8,
        o9,
        o10,
        o11,
        o12,
        o13,
        o14,
        o15,
        o16,
        o17,
        o18,
        o19,
    ] = owner.into_array();
    let [
        p0,
        p1,
        p2,
        p3,
        p4,
        p5,
        p6,
        p7,
        p8,
        p9,
        p10,
        p11,
        p12,
        p13,
        p14,
        p15,
        p16,
        p17,
        p18,
        p19,
    ] = spender.into_array();
    [
        s0, s1, s2, s3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, o0, o1, o2, o3, o4, o5, o6, o7, o8, o9,
        o10, o11, o12, o13, o14, o15, o16, o17, o18, o19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, p0,
        p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16, p17, p18, p19,
    ]
}

/// Lazily initialized single-engine warm [`ViewOnlyEvmSession`] over the immutable pre-execution
/// backend state (`L0`), constructed ONLY when post-execution reconciliation needs an uncached
/// pre-state view (`balanceOf` / `allowance`).
///
/// Allocates strictly ONE `view_evm` engine (zero unused `tx_evm` / 32 KiB `StackBacking`) and
/// stays warm across candidates on the same worker thread.
pub(super) struct LazyPreViewSession<'a> {
    backend: Arc<SimBackendDb>,
    session: Option<ViewOnlyEvmSession<'a, SimBackendDb>>,
}

impl LazyPreViewSession<'static> {
    pub(super) const fn new_owned(backend: Arc<SimBackendDb>) -> Self {
        Self {
            backend,
            session: None,
        }
    }
}

impl<'a> LazyPreViewSession<'a> {
    #[cfg(test)]
    pub(super) fn new(backend: &SimBackendDb) -> Self {
        Self {
            backend: Arc::new(backend.share()),
            session: None,
        }
    }

    pub(super) fn backend(&self) -> &SimBackendDb {
        self.backend.as_ref()
    }

    pub(super) fn invalidate_cached_reads(&mut self) {
        if let Some(sess) = &mut self.session {
            sess.invalidate_cached_reads();
        }
    }

    fn view_session_mut(
        &mut self,
        chain_sim: &ChainSimulator,
    ) -> &mut ViewOnlyEvmSession<'a, SimBackendDb> {
        match &mut self.session {
            Some(sess) => {
                sess.ensure_chain_sim(chain_sim);
                sess
            }
            slot @ None => slot.insert(ViewOnlyEvmSession::new_owned(
                chain_sim.share(),
                Arc::clone(&self.backend),
            )),
        }
    }

    pub(super) fn observe_pre_erc20_balance(
        &mut self,
        chain_sim: &ChainSimulator,
        block_hash: B256,
        query: TrackedBalanceQuery,
        l0_cache: Option<&L0ObservationCache>,
    ) -> Result<U256, SimError> {
        let env = L0ViewEnvKey::from_chain_sim(block_hash, chain_sim);
        if let Some(cache) = l0_cache
            && let Some(cached) = cache.get_erc20_balance(env, query)
        {
            return Ok(cached);
        }
        let calldata = encode_balance_of_calldata(query.account);
        let out = self
            .view_session_mut(chain_sim)
            .static_view_bytes(query.token, &calldata)?;
        let val = decode_u256_word(&out)?;
        if let Some(cache) = l0_cache {
            cache.insert_erc20_balance(env, query, val);
        }
        Ok(val)
    }

    pub(super) fn observe_pre_erc20_allowance(
        &mut self,
        chain_sim: &ChainSimulator,
        block_hash: B256,
        query: TrackedAllowanceQuery,
        l0_cache: Option<&L0ObservationCache>,
    ) -> Result<U256, SimError> {
        let env = L0ViewEnvKey::from_chain_sim(block_hash, chain_sim);
        if let Some(cache) = l0_cache
            && let Some(cached) = cache.get_erc20_allowance(env, query)
        {
            return Ok(cached);
        }
        let calldata = encode_allowance_calldata(query.owner, query.spender);
        let out = self
            .view_session_mut(chain_sim)
            .static_view_bytes(query.token, &calldata)?;
        let val = decode_u256_word(&out)?;
        if let Some(cache) = l0_cache {
            cache.insert_erc20_allowance(env, query, val);
        }
        Ok(val)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper discovering untracked custody ERC-20 balances with optional batch L0 cache"
)]
pub(super) fn discover_custody_erc20_balances(
    pre_views: &mut LazyPreViewSession<'_>,
    post_session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    block_hash: B256,
    l0_cache: Option<&L0ObservationCache>,
    custody_accounts: &BTreeSet<Address>,
    committed_transfers: &[crate::decode::DecodedErc20Transfer],
    pre_erc20: &mut BTreeMap<TrackedBalanceQuery, U256>,
    post_erc20: &mut BTreeMap<TrackedBalanceQuery, U256>,
) -> Vec<(Address, Address, String)> {
    let mut discovered: BTreeSet<TrackedBalanceQuery> = BTreeSet::new();

    for xfer in committed_transfers {
        if xfer.amount.is_zero() {
            continue;
        }
        if custody_accounts.contains(&xfer.from) {
            let q = TrackedBalanceQuery {
                account: xfer.from,
                token: xfer.token,
            };
            if !pre_erc20.contains_key(&q) {
                discovered.insert(q);
            }
        }
        if custody_accounts.contains(&xfer.to) {
            let q = TrackedBalanceQuery {
                account: xfer.to,
                token: xfer.token,
            };
            if !pre_erc20.contains_key(&q) {
                discovered.insert(q);
            }
        }
    }

    // M14: NEVER substitute `Transfer` log totals when `balanceOf` fails! Record a blocking
    // `E5010-BALANCEOF-FAILED` failure whenever pre- or post-state `balanceOf` reverts or returns
    // invalid data on any custody `(account, token)` touched by a committed `Transfer` log.
    let mut failures = Vec::new();
    for q in discovered {
        let calldata = encode_balance_of_calldata(q.account);
        let pre_q =
            pre_views.observe_pre_erc20_balance(post_session.chain_sim(), block_hash, q, l0_cache);
        let post_q = static_view_u256(post_session, q.token, &calldata);
        match (pre_q, post_q) {
            (Ok(pre_v), Ok(post_v)) => {
                pre_erc20.insert(q, pre_v);
                post_erc20.insert(q, post_v);
            }
            (Err(pre_err), _) => {
                failures.push((q.account, q.token, format!("pre-state: {pre_err}")));
            }
            (_, Err(post_err)) => {
                failures.push((q.account, q.token, format!("post-state: {post_err}")));
            }
        }
    }
    failures
}

pub(super) struct ObservedState {
    pub(super) eth: BTreeMap<Address, U256>,
    pub(super) erc20: BTreeMap<TrackedBalanceQuery, U256>,
    pub(super) allowances: BTreeMap<TrackedAllowanceQuery, U256>,
}

pub(super) struct ObservedStates {
    pub(super) pre: ObservedState,
    pub(super) post: ObservedState,
}

pub(super) fn observe_pre_state_snapshot(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    tracked_accounts: &BTreeSet<Address>,
    req: &SimulationRequest<'_>,
    l0_cache: Option<&L0ObservationCache>,
) -> Result<ObservedState, SimError> {
    let block_hash = req.header.block_hash;
    let env = L0ViewEnvKey::from_chain_sim(block_hash, session.chain_sim());
    let eth = observe_eth_balances_cached(
        &session.state_view(),
        tracked_accounts,
        block_hash,
        l0_cache,
    )?;
    let erc20 = observe_erc20_balances_cached(session, &req.tracked_balances, env, l0_cache)?;
    let allowances =
        observe_erc20_allowances_cached(session, &req.tracked_allowances, env, l0_cache)?;
    Ok(ObservedState {
        eth,
        erc20,
        allowances,
    })
}

pub(super) fn observe_state_snapshot(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    tracked_accounts: &BTreeSet<Address>,
    req: &SimulationRequest<'_>,
    precomputed_post_erc20: Option<&BTreeMap<TrackedBalanceQuery, U256>>,
) -> Result<ObservedState, SimError> {
    let eth = observe_eth_balances(&session.state_view(), tracked_accounts)?;
    let erc20 = match precomputed_post_erc20 {
        Some(cached) if req.tracked_balances.iter().all(|q| cached.contains_key(q)) => {
            let mut map = BTreeMap::new();
            for &q in &req.tracked_balances {
                if let Some(&val) = cached.get(&q) {
                    map.insert(q, val);
                }
            }
            map
        }
        _ => observe_erc20_balances(session, &req.tracked_balances)?,
    };
    let allowances = observe_erc20_allowances(session, &req.tracked_allowances)?;
    Ok(ObservedState {
        eth,
        erc20,
        allowances,
    })
}

fn read_aave_health(
    post_session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    pool: Address,
    account: Address,
) -> Result<(u128, u128, u32), String> {
    let calldata = encode_single_address_calldata(getUserAccountDataCall::SELECTOR, account);
    #[cfg(test)]
    TEST_STATIC_VIEW_CALLS.with(|c| c.set(c.get().saturating_add(1)));
    let raw = post_session
        .static_view_bytes(pool, &calldata)
        .map_err(|err| err.to_string())?;
    let ret = getUserAccountDataCall::abi_decode_returns(&raw).map_err(|e| {
        SimError::EvmExecutionError(format!("failed decoding Aave v3 getUserAccountData: {e}"))
            .to_string()
    })?;
    let collat = u128::try_from(ret.totalCollateralBase).ok();
    let debt = u128::try_from(ret.totalDebtBase).ok();
    let lt_bps = u32::try_from(ret.currentLiquidationThreshold).ok();
    match (collat, debt, lt_bps) {
        (Some(c), Some(d), Some(lt)) if lt <= BPS_DENOMINATOR => Ok((c, d, lt)),
        _ => Err(format!(
            "Aave v3 getUserAccountData returned out-of-range values (collat={}, debt={}, lt={})",
            ret.totalCollateralBase, ret.totalDebtBase, ret.currentLiquidationThreshold
        )),
    }
}

pub(super) fn run_protocol_health_probes(
    post_session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    probes: &[ProtocolHealthProbe],
    readings: &mut Vec<HealthReading>,
    failures: &mut Vec<(String, String)>,
) {
    // Every view runs against this one post-state and discards its changes. Share only
    // successful results, keeping the request labels, order and multiplicity intact.
    let mut aave = HashMap::new();
    let mut compound = HashSet::new();
    for probe in probes {
        match probe {
            ProtocolHealthProbe::AaveV3 {
                protocol,
                pool,
                account,
            } => {
                let key = (*pool, *account);
                let (collateral_base, debt_base, liquidation_threshold_bps) =
                    if let Some(&values) = aave.get(&key) {
                        values
                    } else {
                        match read_aave_health(post_session, *pool, *account) {
                            Ok(values) => {
                                if probes.len() > 1 {
                                    aave.insert(key, values);
                                }
                                values
                            }
                            Err(detail) => {
                                failures.push((protocol.clone(), detail));
                                continue;
                            }
                        }
                    };
                readings.push(HealthReading {
                    protocol: protocol.clone(),
                    collateral_base,
                    debt_base,
                    liquidation_threshold_bps,
                    stage: HealthCheckStage::Final,
                });
            }
            ProtocolHealthProbe::CompoundV2 {
                protocol,
                comptroller,
                account,
            } => {
                if compound.contains(&(*comptroller, *account)) {
                    continue;
                }
                let calldata =
                    encode_single_address_calldata(getAccountLiquidityCall::SELECTOR, *account);
                #[cfg(test)]
                TEST_STATIC_VIEW_CALLS.with(|c| c.set(c.get().saturating_add(1)));
                let failure_msg = match post_session
                    .static_view_bytes(*comptroller, &calldata)
                    .and_then(|raw| {
                        getAccountLiquidityCall::abi_decode_returns(&raw).map_err(|e| {
                            SimError::EvmExecutionError(format!(
                                "failed decoding Compound v2 getAccountLiquidity: {e}"
                            ))
                        })
                    }) {
                    Ok(ret) if !ret.error.is_zero() => Some(format!(
                        "Comptroller.getAccountLiquidity({account}) returned error code {}",
                        ret.error
                    )),
                    Ok(ret) if !ret.shortfall.is_zero() => Some(format!(
                        "Comptroller.getAccountLiquidity({account}) reported underwater shortfall={}",
                        ret.shortfall
                    )),
                    Ok(_) => {
                        if probes.len() > 1 {
                            compound.insert((*comptroller, *account));
                        }
                        None
                    }
                    Err(err) => Some(err.to_string()),
                };
                if let Some(msg) = failure_msg {
                    failures.push((protocol.clone(), msg));
                }
            }
        }
    }
}

pub(super) fn static_view_address(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    target: Address,
    calldata: &[u8],
) -> Result<Address, SimError> {
    let out = session.static_view_bytes(target, calldata)?;
    let slice = out
        .get(12..32)
        .ok_or_else(|| SimError::EvmExecutionError("view call returned < 32 bytes".to_owned()))?;
    Ok(Address::from_slice(slice))
}

#[inline]
fn decode_u256_word(out: &[u8]) -> Result<U256, SimError> {
    let slice = out
        .get(0..32)
        .ok_or_else(|| SimError::EvmExecutionError("view call returned < 32 bytes".to_owned()))?;
    Ok(U256::from_be_slice(slice))
}

#[cfg(test)]
thread_local! {
    static TEST_STATIC_VIEW_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn static_view_u256(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    target: Address,
    calldata: &[u8],
) -> Result<U256, SimError> {
    #[cfg(test)]
    TEST_STATIC_VIEW_CALLS.with(|c| c.set(c.get().saturating_add(1)));
    let out = session.static_view_bytes(target, calldata)?;
    decode_u256_word(&out)
}

pub(super) fn collect_managed_custody_accounts(
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
) -> BTreeSet<Address> {
    let mut set = BTreeSet::new();
    set.insert(bundle.sender);
    set.insert(bundle.executor);
    for &addr in &req.managed_accounts {
        set.insert(addr);
    }
    set
}

pub(super) fn collect_tracked_accounts(
    managed_custody: &BTreeSet<Address>,
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
) -> BTreeSet<Address> {
    let mut set: BTreeSet<Address> = managed_custody.iter().copied().collect();
    set.insert(bundle.target_address);
    for &addr in &req.allowed_recipients {
        set.insert(addr);
    }
    for q in &req.tracked_balances {
        set.insert(q.account);
    }
    set
}

fn observe_eth_balances<D: SimStateRead>(
    state: &D,
    accounts: &BTreeSet<Address>,
) -> Result<BTreeMap<Address, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &addr in accounts {
        let bal = state
            .basic_account(addr)?
            .map_or(U256::ZERO, |info| info.balance);
        out.insert(addr, bal);
    }
    Ok(out)
}

fn observe_eth_balances_cached<D: SimStateRead>(
    state: &D,
    accounts: &BTreeSet<Address>,
    block_hash: B256,
    l0_cache: Option<&L0ObservationCache>,
) -> Result<BTreeMap<Address, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &addr in accounts {
        let bal = if let Some(cache) = l0_cache
            && let Some(cached) = cache.get_native_eth(block_hash, addr)
        {
            cached
        } else {
            let fetched = state
                .basic_account(addr)?
                .map_or(U256::ZERO, |info| info.balance);
            if let Some(cache) = l0_cache {
                cache.insert_native_eth(block_hash, addr, fetched);
            }
            fetched
        };
        out.insert(addr, bal);
    }
    Ok(out)
}

pub(super) fn observe_erc20_balances(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    queries: &[TrackedBalanceQuery],
) -> Result<BTreeMap<TrackedBalanceQuery, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &q in queries {
        if out.contains_key(&q) {
            continue;
        }
        let calldata = encode_balance_of_calldata(q.account);
        let bal = static_view_u256(session, q.token, &calldata)?;
        out.insert(q, bal);
    }
    Ok(out)
}

fn observe_erc20_balances_cached(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    queries: &[TrackedBalanceQuery],
    env: L0ViewEnvKey,
    l0_cache: Option<&L0ObservationCache>,
) -> Result<BTreeMap<TrackedBalanceQuery, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &q in queries {
        if out.contains_key(&q) {
            continue;
        }
        let bal = if let Some(cache) = l0_cache
            && let Some(cached) = cache.get_erc20_balance(env, q)
        {
            cached
        } else {
            let calldata = encode_balance_of_calldata(q.account);
            let fetched = static_view_u256(session, q.token, &calldata)?;
            if let Some(cache) = l0_cache {
                cache.insert_erc20_balance(env, q, fetched);
            }
            fetched
        };
        out.insert(q, bal);
    }
    Ok(out)
}

fn observe_erc20_allowances(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    queries: &[TrackedAllowanceQuery],
) -> Result<BTreeMap<TrackedAllowanceQuery, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &q in queries {
        if out.contains_key(&q) {
            continue;
        }
        let calldata = encode_allowance_calldata(q.owner, q.spender);
        let allow = static_view_u256(session, q.token, &calldata)?;
        out.insert(q, allow);
    }
    Ok(out)
}

fn observe_erc20_allowances_cached(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    queries: &[TrackedAllowanceQuery],
    env: L0ViewEnvKey,
    l0_cache: Option<&L0ObservationCache>,
) -> Result<BTreeMap<TrackedAllowanceQuery, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &q in queries {
        if out.contains_key(&q) {
            continue;
        }
        let allow = if let Some(cache) = l0_cache
            && let Some(cached) = cache.get_erc20_allowance(env, q)
        {
            cached
        } else {
            let calldata = encode_allowance_calldata(q.owner, q.spender);
            let fetched = static_view_u256(session, q.token, &calldata)?;
            if let Some(cache) = l0_cache {
                cache.insert_erc20_allowance(env, q, fetched);
            }
            fetched
        };
        out.insert(q, allow);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;

    #[test]
    fn stack_calldata_encoders_match_alloy_sol_encode() {
        let acct = address!("0x1234567890abcdef1234567890abcdef12345678");
        let spender = address!("0xfedcba0987654321fedcba0987654321fedcba09");
        assert_eq!(
            encode_balance_of_calldata(acct).as_slice(),
            balanceOfCall { account: acct }.abi_encode().as_slice()
        );
        assert_eq!(
            encode_allowance_calldata(acct, spender).as_slice(),
            allowanceCall {
                owner: acct,
                spender,
            }
            .abi_encode()
            .as_slice()
        );
        assert_eq!(
            encode_single_address_calldata(getUserAccountDataCall::SELECTOR, acct).as_slice(),
            getUserAccountDataCall { user: acct }
                .abi_encode()
                .as_slice()
        );
        assert_eq!(
            encode_single_address_calldata(getAccountLiquidityCall::SELECTOR, acct).as_slice(),
            getAccountLiquidityCall { account: acct }
                .abi_encode()
                .as_slice()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression test verifies both COINBASE and PREVRANDAO isolation across balanceOf and allowance caches"
    )]
    fn l0_observation_cache_binds_beneficiary_and_prevrandao_for_balance_and_allowance() {
        use crate::chain_rules::{BaseL1FeeConfig, MAINNET_BPO2_TIMESTAMP, SimulationBlockMode};
        use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};
        use alloy_primitives::b256;
        use hpm_domain::Chain;
        use hpm_rpc::SnapshotHeader;

        let hdr = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 24_000_000,
            block_hash: b256!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            parent_hash: b256!(
                "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ),
            state_root: b256!("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
            timestamp: MAINNET_BPO2_TIMESTAMP + 60,
            base_fee_per_gas: 10,
            excess_blob_gas: Some(0),
            prevrandao: Some(b256!(
                "0x1111111111111111111111111111111111111111111111111111111111111111"
            )),
        };

        let token_coinbase = address!("0x3000000000000000000000000000000000000001");
        let token_randao = address!("0x3000000000000000000000000000000000000002");
        let holder = address!("0x4000000000000000000000000000000000000001");
        let spender = address!("0x4000000000000000000000000000000000000002");
        let coinbase_a = address!("0x00000000000000000000000000000000000000aa");
        let coinbase_b = address!("0x00000000000000000000000000000000000000bb");
        let randao_a = B256::from(U256::from(0x1111u64));
        let randao_b = B256::from(U256::from(0x2222u64));

        // COINBASE; PUSH1 0; MSTORE; PUSH1 32; PUSH1 0; RETURN
        let coinbase_code = [0x41u8, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        // PREVRANDAO; PUSH1 0; MSTORE; PUSH1 32; PUSH1 0; RETURN
        let randao_code = [0x44u8, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_contract(token_coinbase, &coinbase_code, U256::ZERO, 1);
        snap.insert_contract(token_randao, &randao_code, U256::ZERO, 1);
        let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));

        let sim_a = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            coinbase_a,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("sim_a")
        .with_prevrandao(randao_a);
        let sim_b = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            coinbase_b,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("sim_b")
        .with_prevrandao(randao_b);

        let cache = L0ObservationCache::new();
        let mut views = LazyPreViewSession::new(&backend);

        let bal_q_cb = TrackedBalanceQuery {
            account: holder,
            token: token_coinbase,
        };
        let allow_q_cb = TrackedAllowanceQuery {
            owner: holder,
            token: token_coinbase,
            spender,
        };
        let bal_q_rd = TrackedBalanceQuery {
            account: holder,
            token: token_randao,
        };
        let allow_q_rd = TrackedAllowanceQuery {
            owner: holder,
            token: token_randao,
            spender,
        };

        assert_eq!(
            views
                .observe_pre_erc20_balance(&sim_a, hdr.block_hash, bal_q_cb, Some(&cache))
                .expect("bal cb a"),
            U256::from(0xaa_u64)
        );
        assert_eq!(
            views
                .observe_pre_erc20_balance(&sim_b, hdr.block_hash, bal_q_cb, Some(&cache))
                .expect("bal cb b"),
            U256::from(0xbb_u64)
        );
        assert_eq!(
            views
                .observe_pre_erc20_allowance(&sim_a, hdr.block_hash, allow_q_cb, Some(&cache))
                .expect("allow cb a"),
            U256::from(0xaa_u64)
        );
        assert_eq!(
            views
                .observe_pre_erc20_allowance(&sim_b, hdr.block_hash, allow_q_cb, Some(&cache))
                .expect("allow cb b"),
            U256::from(0xbb_u64)
        );

        assert_eq!(
            views
                .observe_pre_erc20_balance(&sim_a, hdr.block_hash, bal_q_rd, Some(&cache))
                .expect("bal rd a"),
            U256::from(0x1111u64)
        );
        assert_eq!(
            views
                .observe_pre_erc20_balance(&sim_b, hdr.block_hash, bal_q_rd, Some(&cache))
                .expect("bal rd b"),
            U256::from(0x2222u64)
        );
        assert_eq!(
            views
                .observe_pre_erc20_allowance(&sim_a, hdr.block_hash, allow_q_rd, Some(&cache))
                .expect("allow rd a"),
            U256::from(0x1111u64)
        );
        assert_eq!(
            views
                .observe_pre_erc20_allowance(&sim_b, hdr.block_hash, allow_q_rd, Some(&cache))
                .expect("allow rd b"),
            U256::from(0x2222u64)
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression test verifies dedup call counts across uncached, cold-cache, and warm-cache balance and allowance observers"
    )]
    fn duplicate_erc20_balance_and_allowance_queries_dedup_static_views() {
        use crate::chain_rules::{BaseL1FeeConfig, MAINNET_BPO2_TIMESTAMP, SimulationBlockMode};
        use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};
        use alloy_primitives::b256;
        use hpm_domain::Chain;
        use hpm_rpc::SnapshotHeader;

        let hdr = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 24_000_000,
            block_hash: b256!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            parent_hash: b256!(
                "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ),
            state_root: b256!("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
            timestamp: MAINNET_BPO2_TIMESTAMP + 60,
            base_fee_per_gas: 10,
            excess_blob_gas: Some(0),
            prevrandao: Some(b256!(
                "0x1111111111111111111111111111111111111111111111111111111111111111"
            )),
        };

        let token = address!("0x30000000000000000000000000000000000000aa");
        let acct_a = address!("0x4000000000000000000000000000000000000001");
        let acct_b = address!("0x4000000000000000000000000000000000000002");
        let spender = address!("0x5000000000000000000000000000000000000001");

        // Echo calldata word 0 (address argument) as uint256 so distinct queries return distinct values:
        // PUSH1 4; CALLDATALOAD; PUSH1 0; MSTORE; PUSH1 32; PUSH1 0; RETURN
        let echo_code = [
            0x60u8, 0x04, 0x35, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_contract(token, &echo_code, U256::ZERO, 1);
        let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let sim = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("sim");
        let mut session = Evm2ReplaySession::new(sim, &backend);
        let env = L0ViewEnvKey::from_chain_sim(hdr.block_hash, session.chain_sim());

        let q1 = TrackedBalanceQuery {
            account: acct_a,
            token,
        };
        let q2 = TrackedBalanceQuery {
            account: acct_b,
            token,
        };
        let dup_bal_queries = [q1, q2, q1, q1, q2, q1, q2, q2];

        TEST_STATIC_VIEW_CALLS.with(|c| c.set(0));
        let bal_uncached =
            observe_erc20_balances(&mut session, &dup_bal_queries).expect("uncached balances");
        let calls_uncached = TEST_STATIC_VIEW_CALLS.with(std::cell::Cell::get);
        assert_eq!(
            calls_uncached, 2,
            "must deduplicate 8 queries to 2 EVM calls"
        );
        assert_eq!(bal_uncached.len(), 2);
        assert_eq!(
            bal_uncached.get(&q1),
            Some(&U256::from_be_slice(acct_a.as_slice()))
        );
        assert_eq!(
            bal_uncached.get(&q2),
            Some(&U256::from_be_slice(acct_b.as_slice()))
        );

        let cache = L0ObservationCache::new();
        TEST_STATIC_VIEW_CALLS.with(|c| c.set(0));
        let bal_cached_cold =
            observe_erc20_balances_cached(&mut session, &dup_bal_queries, env, Some(&cache))
                .expect("cached cold balances");
        assert_eq!(TEST_STATIC_VIEW_CALLS.with(std::cell::Cell::get), 2);
        assert_eq!(bal_cached_cold, bal_uncached);

        TEST_STATIC_VIEW_CALLS.with(|c| c.set(0));
        let bal_cached_warm =
            observe_erc20_balances_cached(&mut session, &dup_bal_queries, env, Some(&cache))
                .expect("cached warm balances");
        assert_eq!(TEST_STATIC_VIEW_CALLS.with(std::cell::Cell::get), 0);
        assert_eq!(bal_cached_warm, bal_uncached);

        let a1 = TrackedAllowanceQuery {
            owner: acct_a,
            token,
            spender,
        };
        let a2 = TrackedAllowanceQuery {
            owner: acct_b,
            token,
            spender,
        };
        let dup_allow_queries = [a1, a2, a1, a2, a1, a1, a2, a2];

        TEST_STATIC_VIEW_CALLS.with(|c| c.set(0));
        let allow_uncached = observe_erc20_allowances(&mut session, &dup_allow_queries)
            .expect("uncached allowances");
        assert_eq!(
            TEST_STATIC_VIEW_CALLS.with(std::cell::Cell::get),
            2,
            "must deduplicate 8 allowance queries to 2 EVM calls"
        );
        assert_eq!(allow_uncached.len(), 2);
        assert_eq!(
            allow_uncached.get(&a1),
            Some(&U256::from_be_slice(acct_a.as_slice()))
        );
        assert_eq!(
            allow_uncached.get(&a2),
            Some(&U256::from_be_slice(acct_b.as_slice()))
        );

        TEST_STATIC_VIEW_CALLS.with(|c| c.set(0));
        let allow_cached_cold =
            observe_erc20_allowances_cached(&mut session, &dup_allow_queries, env, Some(&cache))
                .expect("cached cold allowances");
        assert_eq!(TEST_STATIC_VIEW_CALLS.with(std::cell::Cell::get), 2);
        assert_eq!(allow_cached_cold, allow_uncached);

        TEST_STATIC_VIEW_CALLS.with(|c| c.set(0));
        let allow_cached_warm =
            observe_erc20_allowances_cached(&mut session, &dup_allow_queries, env, Some(&cache))
                .expect("cached warm allowances");
        assert_eq!(TEST_STATIC_VIEW_CALLS.with(std::cell::Cell::get), 0);
        assert_eq!(allow_cached_warm, allow_uncached);
    }

    #[test]
    fn lending_views_share_only_successes_per_post_state_and_keep_probe_labels() {
        use crate::chain_rules::{BaseL1FeeConfig, MAINNET_BPO2_TIMESTAMP, SimulationBlockMode};
        use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};
        use hpm_domain::Chain;
        use hpm_rpc::SnapshotHeader;

        let header = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 25_800_000,
            block_hash: B256::repeat_byte(0xaa),
            parent_hash: B256::repeat_byte(0xab),
            state_root: B256::repeat_byte(0xac),
            timestamp: MAINNET_BPO2_TIMESTAMP,
            base_fee_per_gas: 10,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0xad)),
        };
        let pool = Address::repeat_byte(0x41);
        let second_pool = Address::repeat_byte(0x42);
        let account = Address::from_word(B256::from(U256::from(17)));
        let other = Address::from_word(B256::from(U256::from(23)));
        // Echo the account in the first ABI word. It is Aave collateral or a Compound
        // error code, so the same account on the same contract needs distinct calls.
        let echo = [0x60, 4, 0x35, 0x5f, 0x52, 0x60, 0xc0, 0x5f, 0xf3];
        let mut snap = OfflineWitnessSnapshot::pinned_to(header);
        snap.insert_contract(pool, &echo, U256::ZERO, 1);
        snap.insert_contract(second_pool, &echo, U256::ZERO, 1);
        let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let chain = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("mainnet");
        let mut session = Evm2ReplaySession::new(chain, &backend);
        let aave = |name: &str, pool, account| ProtocolHealthProbe::AaveV3 {
            protocol: name.to_owned(),
            pool,
            account,
        };
        let compound = |name: &str, account| ProtocolHealthProbe::CompoundV2 {
            protocol: name.to_owned(),
            comptroller: pool,
            account,
        };
        let probes = [
            aave("first", pool, account),
            compound("ok", Address::ZERO),
            aave("other", pool, other),
            compound("bad1", account),
            aave("again", pool, account),
            compound("also ok", Address::ZERO),
            aave("pool2", second_pool, account),
            compound("bad2", account),
        ];
        for _ in 0..2 {
            let mut readings = Vec::new();
            let mut failures = Vec::new();
            TEST_STATIC_VIEW_CALLS.with(|c| c.set(0));
            run_protocol_health_probes(&mut session, &probes, &mut readings, &mut failures);
            assert_eq!(TEST_STATIC_VIEW_CALLS.with(std::cell::Cell::get), 6);
            assert_eq!(
                readings
                    .iter()
                    .map(|r| (r.protocol.as_str(), r.collateral_base))
                    .collect::<Vec<_>>(),
                [("first", 17), ("other", 23), ("again", 17), ("pool2", 17)]
            );
            assert_eq!(
                failures
                    .iter()
                    .map(|(label, _)| label.as_str())
                    .collect::<Vec<_>>(),
                ["bad1", "bad2"]
            );
            assert!(
                failures
                    .iter()
                    .all(|(_, reason)| reason.contains("error code 17"))
            );
        }
    }
}
