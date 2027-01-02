//! Steps 4 to 6: token and approval deltas, gas, valuation and guard alerts assembled into the
//! [`SimulationOutput`].
#![deny(clippy::arithmetic_side_effects)]

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, B256, Log, U256};
use hashbrown::HashMap;
use hpm_domain::{
    AnomalyAlert, ApprovalDeltaDto, AssetId, Chain, DualValuation, ExecutionId, FrictionBreakdown,
    GasBreakdown, InefficiencyStatus, Sign, SimulationReport, TokenDeltaDto, ValuationCompleteness,
    ValuationOutcome,
};
use hpm_execution_ir::LoweredBundle;
use hpm_kernel::{BPS_DENOMINATOR, Rounding, inefficiency_gap_bps_u128};
use hpm_registry::{ContractRegistry, LiveVerificationReceipt};

use super::certificate::{
    ReportPayloadParts, SimulationOutcomeEvidence, finalize_simulation_report,
};
use super::execute::{
    ConcreteCall, ExecutedBundle, erc20_false_returns_to_subcall_failures,
    inspect_multicall3_returns,
};
use super::fc10_guard::verify_mandatory_postcondition_guard;
use super::observe::{
    L0ObservationCache, LazyPreViewSession, ObservedStates, encode_allowance_calldata,
    run_protocol_health_probes, static_view_u256,
};
use super::prestate::{PreStateVerification, merge_verified_codehashes};
use super::request::{
    AssetBasePrice, DecodeEventsMode, RegistryEnforcement, SimulationRequest,
    TrackedAllowanceQuery, TrackedBalanceQuery,
};
use crate::chain_rules::ChainSimulator;
use crate::db::SimBackendDb;
use crate::decode::{
    DecodedErc20Transfer, decode_log_event, decode_revert_data, extract_erc20_approvals,
};
use crate::error::SimError;
use crate::guards::{
    BalanceReconciliationEntry, GuardEvalContext, HealthReading, Multicall3SubcallFailure,
    WitnessPinningStatus, evaluate_all_guards_with_precomputed,
};
use crate::inspector::{CallFrame, HpmInspector, SafeModuleFailure};
use crate::replay::Evm2ReplaySession;

/// Rich simulation output pairing [`SimulationReport`] with local inspection artifacts and
/// cryptographic outcome evidence.
#[derive(Clone, Debug)]
pub struct SimulationOutput {
    /// Canonical JSON-serializable [`SimulationReport`] DTO (`SPEC-03 §3.3`).
    pub report: SimulationReport,
    /// Sealed cryptographic witness authenticating `report`'s live deltas against its certificate.
    pub outcome_evidence: SimulationOutcomeEvidence,
    /// Captured internal call frames across all transactions in the bundle.
    pub call_frames: Vec<CallFrame>,
    /// ERC-20 balance changes across the requested transaction range, when it completed.
    pub tx_range_token_deltas: Option<Vec<TokenDeltaDto>>,
    /// EIP-2930 access list recorded by [`crate::HpmAccessListInspector`].
    pub access_list: AccessList,
    /// Pre-state contract & proxy verification receipts (`FC-02`).
    pub verification_receipts: Vec<LiveVerificationReceipt>,
    /// Raw committed logs retained when [`DecodeEventsMode::Deferred`] is enabled.
    deferred_logs: Vec<Log>,
}

impl SimulationOutput {
    /// Decodes any deferred committed logs into [`SimulationReport::decoded_events`] when this
    /// output was produced under [`DecodeEventsMode::Deferred`].
    ///
    /// Calling this on an output produced under [`DecodeEventsMode::Eager`] (or calling it a
    /// second time) is a cheap no-op.
    pub fn decode_deferred_events(&mut self, registry: Option<&ContractRegistry>) {
        if self.deferred_logs.is_empty() {
            return;
        }
        let chain_id = self.report.block_ref.chain.chain_id();
        self.report.decoded_events = self
            .deferred_logs
            .drain(..)
            .map(|log| decode_log_event(&log, registry, chain_id))
            .collect();
    }
}

#[derive(Clone, Copy)]
pub(super) struct AssembleContext<'a> {
    pub(super) bundle: &'a LoweredBundle,
    pub(super) execution_id: ExecutionId,
    pub(super) req: &'a SimulationRequest<'a>,
    pub(super) concrete_calls: &'a [ConcreteCall],
    pub(super) observed: &'a ObservedStates,
    pub(super) managed_custody: &'a BTreeSet<Address>,
    pub(super) committed_transfers: &'a [DecodedErc20Transfer],
    pub(super) balance_of_failures: &'a [(Address, Address, String)],
    pub(super) witness_pinning: WitnessPinningStatus,
    pub(super) l0_cache: Option<&'a L0ObservationCache>,
    pub(super) decode_events_mode: DecodeEventsMode,
}

fn build_revert_reason(
    effective_outcome: EffectiveOutcome,
    bundle: &LoweredBundle,
    executed: &ExecutedBundle,
    safe_failures: &[SafeModuleFailure],
    multicall3_failures: &[Multicall3SubcallFailure],
    registry: Option<&ContractRegistry>,
) -> Option<hpm_domain::DecodedRevert> {
    if effective_outcome == EffectiveOutcome::Succeeded {
        return None;
    }
    if !executed.top_level_success {
        return Some(decode_revert_data(
            executed.reverted_target,
            &executed.revert_bytes,
            registry,
            bundle.chain.chain_id(),
            None,
        ));
    }
    if let Some(mc3_fail) = multicall3_failures.first() {
        return Some(hpm_domain::DecodedRevert {
            target: mc3_fail.target,
            selector: mc3_fail.selector.map(|s| format!("0x{}", hex::encode(s))),
            reason: mc3_fail.reason.clone(),
            raw_data_hex: "0x".to_owned(),
            source_span: None,
        });
    }
    let first_safe = safe_failures
        .first()
        .map_or(bundle.target_address, |f| f.safe_address);
    Some(hpm_domain::DecodedRevert {
        target: first_safe,
        selector: None,
        reason: "Gnosis Safe ExecutionFromModuleFailure emitted despite top-level success"
            .to_owned(),
        raw_data_hex: "0x".to_owned(),
        source_span: None,
    })
}

pub(super) struct EvaluatedEconomics {
    pub(super) dual_valuation: DualValuation,
    pub(super) risk_alerts: Vec<AnomalyAlert>,
    pub(super) effective_outcome: EffectiveOutcome,
}

pub(super) struct EconomicsInput<'a> {
    pub(super) bundle: &'a LoweredBundle,
    pub(super) req: &'a SimulationRequest<'a>,
    pub(super) chain_sim: &'a ChainSimulator,
    pub(super) observed: &'a ObservedStates,
    pub(super) executed: &'a ExecutedBundle,
    pub(super) l0_cache: Option<&'a L0ObservationCache>,
    managed_custody: &'a BTreeSet<Address>,
    committed_transfers: &'a [DecodedErc20Transfer],
    safe_failures: &'a [SafeModuleFailure],
    multicall3_failures: &'a [Multicall3SubcallFailure],
    gas_breakdown: &'a GasBreakdown,
    gas_cost_base: U256,
    approval_deltas: &'a [ApprovalDeltaDto],
    approval_next_values: &'a [U256],
    allowance_failures: &'a [(Address, Address, Address, String)],
    verification_receipts: &'a [LiveVerificationReceipt],
    verified_beacons: &'a [(Address, B256)],
    verified_eip7702_delegates: &'a BTreeMap<Address, B256>,
    balance_of_failures: &'a [(Address, Address, String)],
    witness_pinning: WitnessPinningStatus,
    health_readings: &'a [HealthReading],
    protocol_probe_failures: &'a [(String, String)],
}

struct CustodyValuationResult {
    pre_base_u128: u128,
    post_base_u128: u128,
    unpriced_custody_assets: Vec<AssetId>,
}

#[inline]
const fn account_erc20_range(account: Address) -> core::ops::RangeInclusive<TrackedBalanceQuery> {
    TrackedBalanceQuery {
        account,
        token: Address::ZERO,
    }..=TrackedBalanceQuery {
        account,
        token: Address::repeat_byte(0xff),
    }
}

struct PortfolioPricing<'a> {
    chain: Chain,
    base_currency: AssetId,
    prices: &'a BTreeMap<AssetId, AssetBasePrice>,
}

struct DualPortfolioTotals {
    pre: U256,
    post: U256,
    post_err: Option<SimError>,
}

impl DualPortfolioTotals {
    const fn new() -> Self {
        Self {
            pre: U256::ZERO,
            post: U256::ZERO,
            post_err: None,
        }
    }

    #[inline]
    fn add_post(&mut self, val: U256) {
        if self.post_err.is_none() {
            match self.post.checked_add(val) {
                Some(sum) => self.post = sum,
                None => self.post_err = Some(SimError::Math(hpm_kernel::KernelMathError::Overflow)),
            }
        }
    }

    #[inline]
    fn add_pair_with_price(
        &mut self,
        price: Option<&AssetBasePrice>,
        asset: AssetId,
        pre_bal: U256,
        post_bal: U256,
        unpriced: &mut BTreeSet<AssetId>,
    ) -> Result<(), SimError> {
        if pre_bal.is_zero() && post_bal.is_zero() {
            return Ok(());
        }
        let Some(p) = price else {
            unpriced.insert(asset);
            return Ok(());
        };
        if pre_bal == post_bal {
            let converted = p.convert(pre_bal, Rounding::Down)?;
            self.pre = self
                .pre
                .checked_add(converted)
                .ok_or(SimError::Math(hpm_kernel::KernelMathError::Overflow))?;
            self.add_post(converted);
            return Ok(());
        }
        if !pre_bal.is_zero() {
            let converted = p.convert(pre_bal, Rounding::Down)?;
            self.pre = self
                .pre
                .checked_add(converted)
                .ok_or(SimError::Math(hpm_kernel::KernelMathError::Overflow))?;
        }
        if !post_bal.is_zero() && self.post_err.is_none() {
            match p.convert(post_bal, Rounding::Down) {
                Ok(converted) => self.add_post(converted),
                Err(err) => self.post_err = Some(err),
            }
        }
        Ok(())
    }

    #[inline]
    fn add_erc20_pair(
        &mut self,
        pricing: &PortfolioPricing<'_>,
        token: Address,
        pre_bal: U256,
        post_bal: U256,
        unpriced: &mut BTreeSet<AssetId>,
    ) -> Result<(), SimError> {
        if pre_bal.is_zero() && post_bal.is_zero() {
            return Ok(());
        }
        let asset = AssetId::erc20(pricing.chain, token);
        if asset == pricing.base_currency {
            if !pre_bal.is_zero() {
                self.pre = self
                    .pre
                    .checked_add(pre_bal)
                    .ok_or(SimError::Math(hpm_kernel::KernelMathError::Overflow))?;
            }
            if !post_bal.is_zero() {
                self.add_post(post_bal);
            }
            return Ok(());
        }
        self.add_pair_with_price(
            pricing.prices.get(&asset),
            asset,
            pre_bal,
            post_bal,
            unpriced,
        )
    }

    fn finish(self) -> Result<(u128, u128), SimError> {
        let pre_u128 = u128::try_from(self.pre)
            .map_err(|_| SimError::Math(hpm_kernel::KernelMathError::Overflow))?;
        if let Some(err) = self.post_err {
            return Err(err);
        }
        let post_u128 = u128::try_from(self.post)
            .map_err(|_| SimError::Math(hpm_kernel::KernelMathError::Overflow))?;
        Ok((pre_u128, post_u128))
    }
}

#[inline]
fn merge_erc20_iter_pair<'a>(
    mut pre_it: impl Iterator<Item = (&'a TrackedBalanceQuery, &'a U256)>,
    mut post_it: impl Iterator<Item = (&'a TrackedBalanceQuery, &'a U256)>,
    custody_filter: Option<&FastAddressSet<'_>>,
    pricing: &PortfolioPricing<'_>,
    totals: &mut DualPortfolioTotals,
    unpriced: &mut BTreeSet<AssetId>,
) -> Result<(), SimError> {
    let mut cur_pre = pre_it.next();
    let mut cur_post = post_it.next();
    loop {
        match (cur_pre, cur_post) {
            (Some((&pq, &pb)), Some((&qq, &qb))) => match pq.cmp(&qq) {
                core::cmp::Ordering::Less => {
                    if !pb.is_zero() && custody_filter.is_none_or(|c| c.contains(pq.account)) {
                        totals.add_erc20_pair(pricing, pq.token, pb, U256::ZERO, unpriced)?;
                    }
                    cur_pre = pre_it.next();
                }
                core::cmp::Ordering::Greater => {
                    if !qb.is_zero() && custody_filter.is_none_or(|c| c.contains(qq.account)) {
                        totals.add_erc20_pair(pricing, qq.token, U256::ZERO, qb, unpriced)?;
                    }
                    cur_post = post_it.next();
                }
                core::cmp::Ordering::Equal => {
                    if (!pb.is_zero() || !qb.is_zero())
                        && custody_filter.is_none_or(|c| c.contains(pq.account))
                    {
                        totals.add_erc20_pair(pricing, pq.token, pb, qb, unpriced)?;
                    }
                    cur_pre = pre_it.next();
                    cur_post = post_it.next();
                }
            },
            (Some((&pq, &pb)), None) => {
                if !pb.is_zero() && custody_filter.is_none_or(|c| c.contains(pq.account)) {
                    totals.add_erc20_pair(pricing, pq.token, pb, U256::ZERO, unpriced)?;
                }
                cur_pre = pre_it.next();
            }
            (None, Some((&qq, &qb))) => {
                if !qb.is_zero() && custody_filter.is_none_or(|c| c.contains(qq.account)) {
                    totals.add_erc20_pair(pricing, qq.token, U256::ZERO, qb, unpriced)?;
                }
                cur_post = post_it.next();
            }
            (None, None) => return Ok(()),
        }
    }
}

fn evaluate_custody_base_values(
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
    custody_accounts: &BTreeSet<Address>,
    observed: &ObservedStates,
    erc20_transfers: &[DecodedErc20Transfer],
) -> Result<CustodyValuationResult, SimError> {
    let pricing = PortfolioPricing {
        chain: bundle.chain,
        base_currency: req.base_currency,
        prices: &req.asset_prices,
    };
    evaluate_custody_base_values_maps(&pricing, custody_accounts, observed, erc20_transfers)
}

fn evaluate_custody_base_values_maps(
    pricing: &PortfolioPricing<'_>,
    custody_accounts: &BTreeSet<Address>,
    observed: &ObservedStates,
    erc20_transfers: &[DecodedErc20Transfer],
) -> Result<CustodyValuationResult, SimError> {
    if custody_accounts.is_empty() {
        return Ok(CustodyValuationResult {
            pre_base_u128: 0,
            post_base_u128: 0,
            unpriced_custody_assets: Vec::new(),
        });
    }

    let mut unpriced_set = BTreeSet::new();
    let mut totals = DualPortfolioTotals::new();

    if !observed.pre.eth.is_empty() || !observed.post.eth.is_empty() {
        let native_asset = AssetId::native(pricing.chain);
        let native_is_base = native_asset == pricing.base_currency;
        let native_price = if native_is_base {
            None
        } else {
            pricing.prices.get(&native_asset)
        };
        for &acct in custody_accounts {
            let pre_bal = observed.pre.eth.get(&acct).copied().unwrap_or(U256::ZERO);
            let post_bal = observed.post.eth.get(&acct).copied().unwrap_or(U256::ZERO);
            if pre_bal.is_zero() && post_bal.is_zero() {
                continue;
            }
            if native_is_base {
                if !pre_bal.is_zero() {
                    totals.pre = totals
                        .pre
                        .checked_add(pre_bal)
                        .ok_or(SimError::Math(hpm_kernel::KernelMathError::Overflow))?;
                }
                if !post_bal.is_zero() {
                    totals.add_post(post_bal);
                }
            } else {
                totals.add_pair_with_price(
                    native_price,
                    native_asset,
                    pre_bal,
                    post_bal,
                    &mut unpriced_set,
                )?;
            }
        }
    }

    let max_erc20_len = observed.pre.erc20.len().max(observed.post.erc20.len());
    let mut cached_custody: Option<FastAddressSet<'_>> = None;
    if max_erc20_len != 0 {
        if max_erc20_len > 16 && custody_accounts.len().saturating_mul(4) < max_erc20_len {
            for &acct in custody_accounts {
                merge_erc20_iter_pair(
                    observed.pre.erc20.range(account_erc20_range(acct)),
                    observed.post.erc20.range(account_erc20_range(acct)),
                    None,
                    pricing,
                    &mut totals,
                    &mut unpriced_set,
                )?;
            }
        } else {
            let custody = FastAddressSet::from_btree(custody_accounts);
            merge_erc20_iter_pair(
                observed.pre.erc20.iter(),
                observed.post.erc20.iter(),
                Some(&custody),
                pricing,
                &mut totals,
                &mut unpriced_set,
            )?;
            cached_custody = Some(custody);
        }
    }

    let (pre_base_u128, post_base_u128) = totals.finish()?;

    // M14 defense-in-depth: ANY non-zero outbound ERC-20 transfer from a managed custody account
    // whose token lacks a price MUST also trigger `E5010-UNPRICED`, even on non-standard tokens
    // whose `balanceOf` returns 0.
    if !erc20_transfers.is_empty() {
        let custody =
            cached_custody.unwrap_or_else(|| FastAddressSet::from_btree(custody_accounts));
        for xfer in erc20_transfers {
            if !xfer.amount.is_zero() && custody.contains(xfer.from) {
                let asset = AssetId::erc20(pricing.chain, xfer.token);
                if asset != pricing.base_currency && !pricing.prices.contains_key(&asset) {
                    unpriced_set.insert(asset);
                }
            }
        }
    }

    Ok(CustodyValuationResult {
        pre_base_u128,
        post_base_u128,
        unpriced_custody_assets: unpriced_set.into_iter().collect(),
    })
}

fn evaluate_economics_and_guards(
    input: &EconomicsInput<'_>,
    bundle_pins: BTreeMap<Address, B256>,
    effective_outcome: EffectiveOutcome,
    pre_views: &mut LazyPreViewSession<'_>,
) -> Result<EvaluatedEconomics, SimError> {
    let reconciliations = build_reconciliations(
        input.bundle.chain,
        &input.observed.pre.erc20,
        &input.observed.post.erc20,
        input.committed_transfers,
    );
    let custody_val = evaluate_custody_base_values(
        input.bundle,
        input.req,
        input.managed_custody,
        input.observed,
        input.committed_transfers,
    )?;

    let dual_valuation = build_sim_dual_valuation(
        input.req.base_currency,
        custody_val.post_base_u128,
        input.req.realizable_unwind_override_base,
        input.gas_breakdown,
        input.gas_cost_base,
        effective_outcome,
        input.req.mandate.max_drain_bps.raw(),
    )?;
    let effective_verified_codehashes = merge_verified_codehashes(
        bundle_pins,
        input.verification_receipts,
        input.verified_beacons,
    )?;
    let reapproval_required_addresses: Vec<Address> = input
        .verification_receipts
        .iter()
        .filter(|r| r.requires_reapproval)
        .map(|r| r.address)
        .collect();

    let postcondition_failures =
        verify_mandatory_postcondition_guard(input, pre_views, effective_outcome);

    let guard_ctx = GuardEvalContext {
        mandate: &input.req.mandate,
        pre_base_value: custody_val.pre_base_u128,
        post_base_value: custody_val.post_base_u128,
        dual_valuation: &dual_valuation,
        approval_deltas: input.approval_deltas,
        allowed_spenders: &input.req.allowed_spenders,
        allowed_recipients: &input.req.allowed_recipients,
        verified_codehashes: &effective_verified_codehashes,
        verified_eip7702_delegates: input.verified_eip7702_delegates,
        require_all_contract_frames_verified: input.req.registry_enforcement
            == RegistryEnforcement::RequireManifestForCertification,
        call_frames: &input.executed.call_frames,
        safe_module_failures: input.safe_failures,
        multicall3_failures: input.multicall3_failures,
        selfdestructs: &input.executed.selfdestructs,
        erc20_transfers: input.committed_transfers,
        reconciliations: &reconciliations,
        health_readings: input.health_readings,
        expected_outputs: &input.req.expected_outputs,
        chain: input.bundle.chain,
        sender: input.bundle.sender,
        executor: input.bundle.executor,
        custody_accounts: input.managed_custody,
        unpriced_custody_assets: &custody_val.unpriced_custody_assets,
        reapproval_required_addresses: &reapproval_required_addresses,
        protocol_probe_failures: input.protocol_probe_failures,
        postcondition_failures: &postcondition_failures,
        balance_of_failures: input.balance_of_failures,
        allowance_failures: input.allowance_failures,
        witness_pinning: input.witness_pinning,
    };
    let risk_alerts = evaluate_all_guards_with_precomputed(
        &guard_ctx,
        Some(&input.executed.erc20_false_returns),
        Some(input.approval_next_values),
    )?;
    Ok(EvaluatedEconomics {
        dual_valuation,
        risk_alerts,
        effective_outcome,
    })
}

fn collect_combined_health_readings<'a>(
    post_session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    req: &'a SimulationRequest<'a>,
    effective_outcome: EffectiveOutcome,
    merged_buf: &'a mut Vec<HealthReading>,
) -> (&'a [HealthReading], Vec<(String, String)>) {
    let mut probe_readings = Vec::new();
    let mut protocol_probe_failures = Vec::new();
    if effective_outcome == EffectiveOutcome::Succeeded && !req.health_probes.is_empty() {
        run_protocol_health_probes(
            post_session,
            &req.health_probes,
            &mut probe_readings,
            &mut protocol_probe_failures,
        );
    }
    let slice: &[HealthReading] = if probe_readings.is_empty() {
        &req.health_readings
    } else if req.health_readings.is_empty() {
        *merged_buf = probe_readings;
        merged_buf.as_slice()
    } else {
        merged_buf.reserve(
            req.health_readings
                .len()
                .saturating_add(probe_readings.len()),
        );
        for hr in &req.health_readings {
            merged_buf.push(HealthReading {
                protocol: String::from(hr.protocol.as_str()),
                collateral_base: hr.collateral_base,
                debt_base: hr.debt_base,
                liquidation_threshold_bps: hr.liquidation_threshold_bps,
                stage: hr.stage,
            });
        }
        merged_buf.extend(probe_readings);
        merged_buf.as_slice()
    };
    (slice, protocol_probe_failures)
}

fn collect_execution_failures(
    ctx: AssembleContext<'_>,
    executed: &ExecutedBundle,
) -> (Vec<SafeModuleFailure>, Vec<Multicall3SubcallFailure>) {
    let verified_safes: Cow<'_, BTreeSet<Address>> =
        if ctx.managed_custody.contains(&ctx.bundle.target_address) {
            Cow::Borrowed(ctx.managed_custody)
        } else {
            let mut set: BTreeSet<Address> = ctx.managed_custody.iter().copied().collect();
            set.insert(ctx.bundle.target_address);
            Cow::Owned(set)
        };
    let safe_failures = HpmInspector::detect_verified_safe_failures(
        &executed.committed_logs,
        &executed.call_frames,
        &verified_safes,
        ctx.req.expected_safe_module,
    );
    let multicall3_failures = if executed.top_level_success {
        let mut failures = inspect_multicall3_returns(
            ctx.bundle,
            ctx.concrete_calls,
            &executed.tx_return_bytes,
            &ctx.req.void_return_erc20_allowlist,
        );
        if failures.is_empty() && !executed.erc20_false_returns.is_empty() {
            failures.extend(erc20_false_returns_to_subcall_failures(
                &executed.erc20_false_returns,
            ));
        }
        failures
    } else {
        Vec::new()
    };
    (safe_failures, multicall3_failures)
}

pub(super) fn assemble_simulation_output(
    ctx: AssembleContext<'_>,
    pre_views: &mut LazyPreViewSession<'_>,
    post_session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    executed: ExecutedBundle,
    prestate: PreStateVerification,
) -> Result<SimulationOutput, SimError> {
    let (safe_failures, multicall3_failures) = collect_execution_failures(ctx, &executed);
    let token_deltas = build_token_deltas(
        ctx.bundle.chain,
        ctx.managed_custody,
        &ctx.observed.pre.eth,
        &ctx.observed.post.eth,
        &ctx.observed.pre.erc20,
        &ctx.observed.post.erc20,
    );
    let erc20_approvals = extract_erc20_approvals(&executed.committed_logs);
    let reconciled_approvals = reconcile_approval_deltas(
        ctx.bundle.chain,
        ctx.req.header.block_hash,
        ctx.l0_cache,
        pre_views,
        post_session,
        ctx.observed,
        ctx.managed_custody,
        &erc20_approvals,
        &executed.call_frames,
    );
    let effective_outcome =
        if executed.top_level_success && safe_failures.is_empty() && multicall3_failures.is_empty()
        {
            EffectiveOutcome::Succeeded
        } else {
            EffectiveOutcome::Failed
        };

    let mut merged_health_buf = Vec::new();
    let (health_readings, protocol_probe_failures) = collect_combined_health_readings(
        post_session,
        ctx.req,
        effective_outcome,
        &mut merged_health_buf,
    );

    let chain_sim = post_session.chain_sim();
    let (gas_breakdown, gas_cost_base) =
        build_gas_breakdown(chain_sim, ctx.bundle, &executed, ctx.req)?;
    let PreStateVerification {
        bundle_pins,
        receipts,
        verified_beacons,
        verified_eip7702_delegates,
    } = prestate;
    let econ = evaluate_economics_and_guards(
        &EconomicsInput {
            bundle: ctx.bundle,
            req: ctx.req,
            chain_sim,
            observed: ctx.observed,
            executed: &executed,
            l0_cache: ctx.l0_cache,
            managed_custody: ctx.managed_custody,
            committed_transfers: ctx.committed_transfers,
            safe_failures: &safe_failures,
            multicall3_failures: &multicall3_failures,
            gas_breakdown: &gas_breakdown,
            gas_cost_base,
            approval_deltas: &reconciled_approvals.deltas,
            approval_next_values: &reconciled_approvals.next_values,
            allowance_failures: &reconciled_approvals.failures,
            verification_receipts: &receipts,
            verified_beacons: &verified_beacons,
            verified_eip7702_delegates: &verified_eip7702_delegates,
            balance_of_failures: ctx.balance_of_failures,
            witness_pinning: ctx.witness_pinning,
            health_readings,
            protocol_probe_failures: &protocol_probe_failures,
        },
        bundle_pins,
        effective_outcome,
        pre_views,
    )?;

    let revert_reason = build_revert_reason(
        econ.effective_outcome,
        ctx.bundle,
        &executed,
        &safe_failures,
        &multicall3_failures,
        ctx.req.registry,
    );
    Ok(finalize_output_bundle(
        ctx,
        executed,
        receipts,
        ReportPayloadParts {
            econ,
            revert_reason,
            token_deltas,
            approval_deltas: reconciled_approvals.deltas,
            gas_breakdown,
        },
    ))
}

fn finalize_output_bundle(
    ctx: AssembleContext<'_>,
    executed: ExecutedBundle,
    receipts: Vec<LiveVerificationReceipt>,
    parts: ReportPayloadParts,
) -> SimulationOutput {
    let (report, outcome_evidence) = finalize_simulation_report(ctx, &executed, &receipts, parts);
    let deferred_logs = match ctx.decode_events_mode {
        DecodeEventsMode::Eager => Vec::new(),
        DecodeEventsMode::Deferred => executed.committed_logs,
    };
    let tx_range_token_deltas = executed.tx_range_balances.map(|(before, after)| {
        build_token_deltas(
            ctx.bundle.chain,
            ctx.managed_custody,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &before,
            &after,
        )
    });
    SimulationOutput {
        report,
        outcome_evidence,
        call_frames: executed.call_frames,
        tx_range_token_deltas,
        access_list: executed.access_list,
        verification_receipts: receipts,
        deferred_logs,
    }
}

/// Zero-allocation stack-backed membership set for small `BTreeSet<Address>` inputs (`<= 8`).
struct FastAddressSet<'a> {
    inline: [Address; 8],
    inline_len: usize,
    fallback: Option<&'a BTreeSet<Address>>,
}

impl<'a> FastAddressSet<'a> {
    #[inline]
    fn from_btree(set: &'a BTreeSet<Address>) -> Self {
        let len = set.len();
        if len == 0 {
            Self {
                inline: [Address::ZERO; 8],
                inline_len: 0,
                fallback: None,
            }
        } else if len <= 8 {
            let mut inline = [Address::ZERO; 8];
            for (slot, &addr) in inline.iter_mut().zip(set.iter()) {
                *slot = addr;
            }
            Self {
                inline,
                inline_len: len,
                fallback: None,
            }
        } else {
            Self {
                inline: [Address::ZERO; 8],
                inline_len: 0,
                fallback: Some(set),
            }
        }
    }

    #[inline]
    fn contains(&self, target: Address) -> bool {
        self.fallback.map_or_else(
            || {
                self.inline_len != 0
                    && self
                        .inline
                        .get(..self.inline_len)
                        .is_some_and(|s| s.contains(&target))
            },
            |set| set.contains(&target),
        )
    }
}

fn build_token_deltas(
    chain: Chain,
    managed_custody: &BTreeSet<Address>,
    pre_eth: &BTreeMap<Address, U256>,
    post_eth: &BTreeMap<Address, U256>,
    pre_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    post_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
) -> Vec<TokenDeltaDto> {
    let cap = pre_eth
        .len()
        .min(post_eth.len())
        .saturating_add(pre_erc20.len().min(post_erc20.len()));
    let mut deltas = Vec::with_capacity(cap);

    if !pre_eth.is_empty() && !post_eth.is_empty() {
        let custody = FastAddressSet::from_btree(managed_custody);
        let native_asset = AssetId::native(chain);
        let mut pre_it = pre_eth.iter();
        let mut post_it = post_eth.iter();
        let mut cur_pre = pre_it.next();
        let mut cur_post = post_it.next();
        while let (Some((&addr, &pre)), Some((&post_addr, &post))) = (cur_pre, cur_post) {
            match addr.cmp(&post_addr) {
                core::cmp::Ordering::Less => cur_pre = pre_it.next(),
                core::cmp::Ordering::Greater => cur_post = post_it.next(),
                core::cmp::Ordering::Equal => {
                    // R5-B1: Emit an explicit entry for every managed custody account (even when
                    // pre == post) AND every non-zero native balance change so
                    // `certify_wave_spend_for_recipient` can distinguish REVM-observed zero-delta
                    // custody accounts from unobserved accounts.
                    if pre != post || custody.contains(addr) {
                        let (delta_raw_signed, display) =
                            format_u256_diff_with_suffix(pre, post, " wei");
                        deltas.push(TokenDeltaDto {
                            account: addr,
                            asset: native_asset,
                            delta_raw_signed,
                            display,
                        });
                    }
                    cur_pre = pre_it.next();
                    cur_post = post_it.next();
                }
            }
        }
    }

    if !pre_erc20.is_empty() && !post_erc20.is_empty() {
        let mut pre_it = pre_erc20.iter();
        let mut post_it = post_erc20.iter();
        let mut cur_pre = pre_it.next();
        let mut cur_post = post_it.next();
        while let (Some((&q, &pre)), Some((&post_q, &post))) = (cur_pre, cur_post) {
            match q.cmp(&post_q) {
                core::cmp::Ordering::Less => cur_pre = pre_it.next(),
                core::cmp::Ordering::Greater => cur_post = post_it.next(),
                core::cmp::Ordering::Equal => {
                    // R5-B1: Always emit every explicitly observed pre/post ERC-20 `balanceOf`
                    // pair (even when pre == post) so unobserved `(custody_account, token)` pairs
                    // fail closed.
                    let (delta_raw_signed, display) =
                        format_u256_diff_with_suffix(pre, post, " raw");
                    deltas.push(TokenDeltaDto {
                        account: q.account,
                        asset: AssetId::erc20(chain, q.token),
                        delta_raw_signed,
                        display,
                    });
                    cur_pre = pre_it.next();
                    cur_post = post_it.next();
                }
            }
        }
    }

    deltas
}

type AllowanceFailure = (Address, Address, Address, String);

struct ReconciledApprovals {
    deltas: Vec<ApprovalDeltaDto>,
    next_values: Vec<U256>,
    failures: Vec<AllowanceFailure>,
}

fn extract_abi_address_arg(input: &[u8], word_index: usize) -> Option<Address> {
    let start = word_index.checked_mul(32)?.checked_add(4)?;
    let end = start.checked_add(32)?;
    let word = input.get(start..end)?;
    Some(Address::from_slice(word.get(12..32)?))
}

fn collect_custody_approval_frame_queries(
    call_frames: &[CallFrame],
    custody: &FastAddressSet<'_>,
    pre_allowances: &BTreeMap<TrackedAllowanceQuery, U256>,
    untracked_custody: &mut BTreeMap<TrackedAllowanceQuery, Option<U256>>,
) {
    const ERC20_APPROVE_SEL: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];
    const ERC20_INCREASE_ALLOWANCE_SEL: [u8; 4] = [0x39, 0x50, 0x93, 0x51];
    const EIP2612_PERMIT_SEL: [u8; 4] = [0xd5, 0x05, 0xac, 0xcf];
    const DAI_PERMIT_SEL: [u8; 4] = [0x8f, 0xcb, 0xaf, 0x0c];

    for frame in call_frames {
        if !frame.committed || frame.kind.is_read_only() {
            continue;
        }
        let Some(sel) = frame.input.get(0..4) else {
            continue;
        };
        let maybe_triple = if sel == ERC20_APPROVE_SEL || sel == ERC20_INCREASE_ALLOWANCE_SEL {
            if custody.contains(frame.caller) {
                extract_abi_address_arg(frame.input.as_ref(), 0).map(|spender| {
                    TrackedAllowanceQuery {
                        owner: frame.caller,
                        token: frame.target,
                        spender,
                    }
                })
            } else {
                None
            }
        } else if sel == EIP2612_PERMIT_SEL || sel == DAI_PERMIT_SEL {
            match (
                extract_abi_address_arg(frame.input.as_ref(), 0),
                extract_abi_address_arg(frame.input.as_ref(), 1),
            ) {
                (Some(owner), Some(spender)) if custody.contains(owner) => {
                    Some(TrackedAllowanceQuery {
                        owner,
                        token: frame.target,
                        spender,
                    })
                }
                _ => None,
            }
        } else {
            None
        };
        if let Some(q) = maybe_triple
            && !pre_allowances.contains_key(&q)
        {
            untracked_custody.entry(q).or_insert(None);
        }
    }
}

#[inline]
fn push_approval_delta_if_active(
    chain: Chain,
    q: TrackedAllowanceQuery,
    before: U256,
    after: U256,
    deltas: &mut Vec<ApprovalDeltaDto>,
    next_values: &mut Vec<U256>,
) {
    if before != after || !after.is_zero() {
        deltas.push(ApprovalDeltaDto {
            token: AssetId::erc20(chain, q.token),
            owner: q.owner,
            spender: q.spender,
            previous_raw: format_u256_decimal(before),
            next_raw: format_u256_decimal(after),
        });
        next_values.push(after);
    }
}

/// Emits `(deltas, next_values)` in canonical ascending [`TrackedAllowanceQuery`] order via a
/// zero-allocation lockstep merge over `pre_allowances`, `post_allowances`, and the disjoint
/// `extra` (untracked) approvals map.
fn emit_approval_deltas_lockstep(
    chain: Chain,
    pre_allowances: &BTreeMap<TrackedAllowanceQuery, U256>,
    post_allowances: &BTreeMap<TrackedAllowanceQuery, U256>,
    extra: BTreeMap<TrackedAllowanceQuery, (U256, U256)>,
) -> (Vec<ApprovalDeltaDto>, Vec<U256>) {
    let mut deltas = Vec::new();
    let mut next_values = Vec::new();
    let mut post_it = post_allowances.iter().peekable();
    let mut extra_it = extra.into_iter().peekable();

    for (&q, &before) in pre_allowances {
        while extra_it.peek().is_some_and(|&(ek, _)| ek < q) {
            if let Some((ek, (eb, ea))) = extra_it.next() {
                push_approval_delta_if_active(chain, ek, eb, ea, &mut deltas, &mut next_values);
            }
        }
        while post_it.peek().is_some_and(|&(pk, _)| *pk < q) {
            let _ = post_it.next();
        }
        let after = match post_it.peek() {
            Some(&(&pk, &pv)) if pk == q => {
                let _ = post_it.next();
                pv
            }
            _ => U256::ZERO,
        };
        push_approval_delta_if_active(chain, q, before, after, &mut deltas, &mut next_values);
    }

    for (ek, (eb, ea)) in extra_it {
        push_approval_delta_if_active(chain, ek, eb, ea, &mut deltas, &mut next_values);
    }

    (deltas, next_values)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal approval reconciliation helper taking pre/post views, optional batch L0 cache, and approval observations"
)]
fn reconcile_approval_deltas(
    chain: Chain,
    block_hash: B256,
    l0_cache: Option<&L0ObservationCache>,
    pre_views: &mut LazyPreViewSession<'_>,
    post_session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    observed: &ObservedStates,
    custody_accounts: &BTreeSet<Address>,
    committed_approvals: &[crate::decode::DecodedErc20Approval],
    call_frames: &[CallFrame],
) -> ReconciledApprovals {
    let custody = FastAddressSet::from_btree(custody_accounts);
    let mut failures: Vec<AllowanceFailure> = Vec::new();
    let mut untracked_custody: BTreeMap<TrackedAllowanceQuery, Option<U256>> = BTreeMap::new();
    let mut untracked_third_party: BTreeMap<TrackedAllowanceQuery, U256> = BTreeMap::new();

    for ev in committed_approvals {
        let q = TrackedAllowanceQuery {
            owner: ev.owner,
            token: ev.token,
            spender: ev.spender,
        };
        if observed.pre.allowances.contains_key(&q) {
            continue;
        }
        if custody.contains(q.owner) {
            untracked_custody.insert(q, Some(ev.amount));
        } else {
            untracked_third_party.insert(q, ev.amount);
        }
    }
    collect_custody_approval_frame_queries(
        call_frames,
        &custody,
        &observed.pre.allowances,
        &mut untracked_custody,
    );

    let mut extra: BTreeMap<TrackedAllowanceQuery, (U256, U256)> = BTreeMap::new();

    // Fail closed for every custody `(owner, token, spender)` triple: NEVER trust a reverting or
    // malformed `allowance()` call (always record a blocking `allowance_failure`, while also
    // preserving any logged Approval amount for observability in `approval_deltas`).
    for (q, last_logged) in untracked_custody {
        let calldata = encode_allowance_calldata(q.owner, q.spender);
        let pre_q = pre_views.observe_pre_erc20_allowance(
            post_session.chain_sim(),
            block_hash,
            q,
            l0_cache,
        );
        let post_q = static_view_u256(post_session, q.token, &calldata);
        match (pre_q, post_q) {
            (Ok(before), Ok(after)) => {
                extra.insert(q, (before, after));
            }
            (Err(pre_err), _) => {
                failures.push((q.owner, q.token, q.spender, format!("pre-state: {pre_err}")));
                if let Some(logged_amount) = last_logged {
                    extra.insert(q, (U256::ZERO, logged_amount));
                }
            }
            (Ok(before), Err(post_err)) => {
                failures.push((
                    q.owner,
                    q.token,
                    q.spender,
                    format!("post-state: {post_err}"),
                ));
                if let Some(logged_amount) = last_logged {
                    extra.insert(q, (before, logged_amount));
                }
            }
        }
    }

    for (q, last_logged) in untracked_third_party {
        let calldata = encode_allowance_calldata(q.owner, q.spender);
        let before = pre_views
            .observe_pre_erc20_allowance(post_session.chain_sim(), block_hash, q, l0_cache)
            .unwrap_or(U256::ZERO);
        let after = static_view_u256(post_session, q.token, &calldata).unwrap_or(last_logged);
        extra.insert(q, (before, after));
    }

    let (deltas, next_values) = emit_approval_deltas_lockstep(
        chain,
        &observed.pre.allowances,
        &observed.post.allowances,
        extra,
    );
    ReconciledApprovals {
        deltas,
        next_values,
        failures,
    }
}

/// Zero-allocation stack-array sparse reconciliation for `transfers.len() <= 8`
/// (each transfer touches at most 2 distinct `(account, token)` keys -> `<= 16` slots).
fn build_reconciliations_sparse_small(
    chain: Chain,
    pre_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    post_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    transfers: &[DecodedErc20Transfer],
) -> Vec<BalanceReconciliationEntry> {
    const EMPTY_ENTRY: (TrackedBalanceQuery, U256, U256, U256) = (
        TrackedBalanceQuery {
            account: Address::ZERO,
            token: Address::ZERO,
        },
        U256::ZERO,
        U256::ZERO,
        U256::ZERO,
    );
    let mut buf = [EMPTY_ENTRY; 16];
    let mut len: usize = 0;

    for xfer in transfers {
        let to_key = TrackedBalanceQuery {
            account: xfer.to,
            token: xfer.token,
        };
        if let Some(&pre) = pre_erc20.get(&to_key) {
            let mut found = false;
            if let Some(active) = buf.get_mut(..len) {
                for slot in active {
                    if slot.0 == to_key {
                        slot.2 = slot.2.saturating_add(xfer.amount);
                        found = true;
                        break;
                    }
                }
            }
            if !found && let Some(slot) = buf.get_mut(len) {
                *slot = (to_key, pre, xfer.amount, U256::ZERO);
                len = len.saturating_add(1);
            }
        }

        let from_key = TrackedBalanceQuery {
            account: xfer.from,
            token: xfer.token,
        };
        if let Some(&pre) = pre_erc20.get(&from_key) {
            let mut found = false;
            if let Some(active) = buf.get_mut(..len) {
                for slot in active {
                    if slot.0 == from_key {
                        slot.3 = slot.3.saturating_add(xfer.amount);
                        found = true;
                        break;
                    }
                }
            }
            if !found && let Some(slot) = buf.get_mut(len) {
                *slot = (from_key, pre, U256::ZERO, xfer.amount);
                len = len.saturating_add(1);
            }
        }
    }

    let mut out = Vec::new();
    if let Some(active) = buf.get_mut(..len) {
        active.sort_unstable_by_key(|&(q, _, _, _)| q);
        for &(q, pre, l_in, l_out) in active.iter() {
            if l_in > l_out {
                let post = post_erc20.get(&q).copied().unwrap_or(U256::ZERO);
                out.push(BalanceReconciliationEntry {
                    account: q.account,
                    asset: AssetId::erc20(chain, q.token),
                    logged_net_in: l_in.saturating_sub(l_out),
                    actual_net_in: post.saturating_sub(pre),
                });
            }
        }
    }
    out
}

/// Sparse-transfer fast path when `transfers.len() * 4 < pre_erc20.len()`: probes `pre_erc20`
/// directly for only the endpoints touched by `transfers`, avoiding allocating and pre-populating
/// a `HashMap` over all `pre_erc20.len()` tracked balances.
fn build_reconciliations_sparse(
    chain: Chain,
    pre_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    post_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    transfers: &[DecodedErc20Transfer],
) -> Vec<BalanceReconciliationEntry> {
    if transfers.len() <= 8 {
        return build_reconciliations_sparse_small(chain, pre_erc20, post_erc20, transfers);
    }

    let mut matched: BTreeMap<TrackedBalanceQuery, (U256, U256, U256)> = BTreeMap::new();
    for xfer in transfers {
        let to_key = TrackedBalanceQuery {
            account: xfer.to,
            token: xfer.token,
        };
        if let Some(&pre) = pre_erc20.get(&to_key) {
            let entry = matched
                .entry(to_key)
                .or_insert((pre, U256::ZERO, U256::ZERO));
            entry.1 = entry.1.saturating_add(xfer.amount);
        }

        let from_key = TrackedBalanceQuery {
            account: xfer.from,
            token: xfer.token,
        };
        if let Some(&pre) = pre_erc20.get(&from_key) {
            let entry = matched
                .entry(from_key)
                .or_insert((pre, U256::ZERO, U256::ZERO));
            entry.2 = entry.2.saturating_add(xfer.amount);
        }
    }

    let mut out = Vec::new();
    for (q, (pre, l_in, l_out)) in matched {
        if l_in > l_out {
            let post = post_erc20.get(&q).copied().unwrap_or(U256::ZERO);
            out.push(BalanceReconciliationEntry {
                account: q.account,
                asset: AssetId::erc20(chain, q.token),
                logged_net_in: l_in.saturating_sub(l_out),
                actual_net_in: post.saturating_sub(pre),
            });
        }
    }
    out
}

fn build_reconciliations_inline(
    chain: Chain,
    pre_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    post_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    transfers: &[DecodedErc20Transfer],
) -> Vec<BalanceReconciliationEntry> {
    const EMPTY_QUERY: TrackedBalanceQuery = TrackedBalanceQuery {
        account: Address::ZERO,
        token: Address::ZERO,
    };
    let tracked_len = pre_erc20.len();
    let mut keys = [EMPTY_QUERY; 8];
    let mut pres = [U256::ZERO; 8];
    let mut totals = [(U256::ZERO, U256::ZERO); 8];
    for ((k_slot, p_slot), (&q, &pre)) in keys.iter_mut().zip(pres.iter_mut()).zip(pre_erc20.iter())
    {
        *k_slot = q;
        *p_slot = pre;
    }
    for xfer in transfers {
        for (key, (l_in, l_out)) in keys.iter().zip(totals.iter_mut()).take(tracked_len) {
            if key.token == xfer.token {
                if key.account == xfer.to {
                    *l_in = l_in.saturating_add(xfer.amount);
                }
                if key.account == xfer.from {
                    *l_out = l_out.saturating_add(xfer.amount);
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut post_it = post_erc20.iter().peekable();
    for ((key, &pre), &(l_in, l_out)) in keys
        .iter()
        .zip(pres.iter())
        .zip(totals.iter())
        .take(tracked_len)
    {
        if l_in > l_out {
            while post_it.peek().is_some_and(|&(pk, _)| pk < key) {
                let _ = post_it.next();
            }
            let post = match post_it.peek() {
                Some(&(&pk, &pv)) if pk == *key => {
                    let _ = post_it.next();
                    pv
                }
                _ => U256::ZERO,
            };
            out.push(BalanceReconciliationEntry {
                account: key.account,
                asset: AssetId::erc20(chain, key.token),
                logged_net_in: l_in.saturating_sub(l_out),
                actual_net_in: post.saturating_sub(pre),
            });
        }
    }
    out
}

fn build_reconciliations(
    chain: Chain,
    pre_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    post_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    transfers: &[DecodedErc20Transfer],
) -> Vec<BalanceReconciliationEntry> {
    if pre_erc20.is_empty() || transfers.is_empty() {
        return Vec::new();
    }

    let tracked_len = pre_erc20.len();
    if tracked_len <= 8 {
        return build_reconciliations_inline(chain, pre_erc20, post_erc20, transfers);
    }
    if transfers.len().saturating_mul(4) < tracked_len {
        return build_reconciliations_sparse(chain, pre_erc20, post_erc20, transfers);
    }

    let mut logged_totals: HashMap<TrackedBalanceQuery, (U256, U256)> =
        HashMap::with_capacity(tracked_len);
    for &q in pre_erc20.keys() {
        logged_totals.insert(q, (U256::ZERO, U256::ZERO));
    }
    for xfer in transfers {
        let to_key = TrackedBalanceQuery {
            account: xfer.to,
            token: xfer.token,
        };
        if let Some(entry) = logged_totals.get_mut(&to_key) {
            entry.0 = entry.0.saturating_add(xfer.amount);
        }

        let from_key = TrackedBalanceQuery {
            account: xfer.from,
            token: xfer.token,
        };
        if let Some(entry) = logged_totals.get_mut(&from_key) {
            entry.1 = entry.1.saturating_add(xfer.amount);
        }
    }

    let mut out = Vec::new();
    let mut post_it = post_erc20.iter().peekable();
    for (&q, &pre) in pre_erc20 {
        let Some(&(l_in, l_out)) = logged_totals.get(&q) else {
            continue;
        };
        if l_in > l_out {
            while post_it.peek().is_some_and(|&(pk, _)| *pk < q) {
                let _ = post_it.next();
            }
            let post = match post_it.peek() {
                Some(&(&pk, &pv)) if pk == q => {
                    let _ = post_it.next();
                    pv
                }
                _ => U256::ZERO,
            };
            out.push(BalanceReconciliationEntry {
                account: q.account,
                asset: AssetId::erc20(chain, q.token),
                logged_net_in: l_in.saturating_sub(l_out),
                actual_net_in: post.saturating_sub(pre),
            });
        }
    }
    out
}

fn build_gas_breakdown(
    chain_sim: &ChainSimulator,
    bundle: &LoweredBundle,
    executed: &ExecutedBundle,
    req: &SimulationRequest<'_>,
) -> Result<(GasBreakdown, U256), SimError> {
    let base_fee = u128::from(chain_sim.base_fee());
    let effective_gas_price = if let ChainSimulator::ArbitrumOne(ctx) = chain_sim {
        ctx.effective_gas_price(bundle.max_fee_per_gas, bundle.max_priority_fee_per_gas)
    } else {
        bundle
            .max_fee_per_gas
            .min(base_fee.saturating_add(bundle.max_priority_fee_per_gas))
    };
    let priority_fee = effective_gas_price.saturating_sub(base_fee);
    let execution_fee =
        U256::from(executed.total_gas_used).saturating_mul(U256::from(effective_gas_price));
    let total_native_fee = execution_fee
        .saturating_add(executed.total_l1_data_fee)
        .saturating_add(executed.total_operator_fee);

    let native_asset = AssetId::native(bundle.chain);
    let total_fee_base = if req.base_currency == native_asset {
        total_native_fee
    } else if let Some(price) = req.asset_prices.get(&native_asset) {
        price.convert(total_native_fee, Rounding::Up)?
    } else {
        U256::ZERO
    };

    Ok((
        GasBreakdown {
            chain: bundle.chain,
            tx_gas_used: executed.total_gas_used,
            gas_limit: bundle.gas_limit,
            base_fee_wei: format_u128_decimal(base_fee),
            priority_fee_wei: format_u128_decimal(priority_fee),
            effective_gas_price_wei: format_u128_decimal(effective_gas_price),
            execution_fee_wei: format_u256_decimal(execution_fee),
            l1_data_fee_wei: format_u256_decimal(executed.total_l1_data_fee),
            operator_fee_wei: format_u256_decimal(executed.total_operator_fee),
            total_native_fee_wei: format_u256_decimal(total_native_fee),
            total_fee_base_raw: format_u256_decimal(total_fee_base),
        },
        total_fee_base,
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EffectiveOutcome {
    Succeeded,
    Failed,
}

fn build_sim_dual_valuation(
    base_currency: AssetId,
    post_mark_base: u128,
    realizable_override: Option<u128>,
    gas: &GasBreakdown,
    gas_cost_base: U256,
    outcome: EffectiveOutcome,
    max_drain_bps: u32,
) -> Result<DualValuation, SimError> {
    if outcome == EffectiveOutcome::Failed {
        let post_str = format_u128_decimal(post_mark_base);
        return Ok(DualValuation {
            base_currency,
            mark_outcome: ValuationOutcome::Valued,
            unwind_outcome: ValuationOutcome::NoExecutableRoute,
            onchain_mark_base: Some(String::from(post_str.as_str())),
            swap_realizable_base: None,
            joint_realizable_base: None,
            inefficiency_gap_base: None,
            inefficiency_gap_bps: Some(BPS_DENOMINATOR),
            friction_breakdown: FrictionBreakdown {
                slippage_base: String::from("0"),
                protocol_exit_fees_base: String::from("0"),
                gas_cost_base: String::from(gas.total_fee_base_raw.as_str()),
                unexplained_leak_base: post_str,
            },
            status: InefficiencyStatus::CriticalAnomalyOrTrap,
            completeness: ValuationCompleteness::Partial,
        });
    }

    let Some(realizable) = realizable_override else {
        // B1: Without verified realizable unwind evidence, NEVER treat `accounting_mark`
        // (`post_mark_base`) as `realizable_exit`. Report realizable exit honestly as
        // `Incomplete` / `None` until verified unwind exit proceeds are observed!
        return Ok(DualValuation {
            base_currency,
            mark_outcome: ValuationOutcome::Valued,
            unwind_outcome: ValuationOutcome::Incomplete,
            onchain_mark_base: Some(format_u128_decimal(post_mark_base)),
            swap_realizable_base: None,
            joint_realizable_base: None,
            inefficiency_gap_base: None,
            inefficiency_gap_bps: None,
            friction_breakdown: FrictionBreakdown {
                slippage_base: String::from("0"),
                protocol_exit_fees_base: String::from("0"),
                gas_cost_base: String::from(gas.total_fee_base_raw.as_str()),
                unexplained_leak_base: String::from("0"),
            },
            status: InefficiencyStatus::Incomplete,
            completeness: ValuationCompleteness::Partial,
        });
    };

    let gap_bps = inefficiency_gap_bps_u128(post_mark_base, realizable)?;
    let gap_signed = format_u256_diff(U256::from(realizable), U256::from(post_mark_base));
    let gas_base_u128 = u128::try_from(gas_cost_base).unwrap_or(0);
    let raw_gap = post_mark_base.saturating_sub(realizable);
    let unexplained = raw_gap.saturating_sub(gas_base_u128);

    let status = if gap_bps > max_drain_bps || gap_bps > 500 {
        InefficiencyStatus::CriticalAnomalyOrTrap
    } else if gap_bps > 200 {
        InefficiencyStatus::HighIlliquidity
    } else if gap_bps > 50 {
        InefficiencyStatus::ElevatedFriction
    } else {
        InefficiencyStatus::Nominal
    };

    let realizable_str = format_u128_decimal(realizable);
    Ok(DualValuation {
        base_currency,
        mark_outcome: ValuationOutcome::Valued,
        unwind_outcome: ValuationOutcome::Valued,
        onchain_mark_base: Some(format_u128_decimal(post_mark_base)),
        swap_realizable_base: Some(String::from(realizable_str.as_str())),
        joint_realizable_base: Some(realizable_str),
        inefficiency_gap_base: Some(gap_signed),
        inefficiency_gap_bps: Some(gap_bps),
        friction_breakdown: FrictionBreakdown {
            slippage_base: String::from("0"),
            protocol_exit_fees_base: String::from("0"),
            gas_cost_base: String::from(gas.total_fee_base_raw.as_str()),
            unexplained_leak_base: format_u128_decimal(unexplained),
        },
        status,
        completeness: ValuationCompleteness::Complete,
    })
}

/// Two-digit ASCII decimal lookup table (`"00"`..`"99"`).
const DEC_DIGITS_LUT: [u8; 200] = *b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[inline]
fn write_u64_digits_backwards(mut val: u64, buf: &mut [u8], mut pos: usize) -> usize {
    while val >= 100 {
        let rem = usize::try_from(val.checked_rem(100).unwrap_or(0)).unwrap_or(0);
        val = val.checked_div(100).unwrap_or(0);
        let lut_idx = rem.saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            DEC_DIGITS_LUT.get(lut_idx..lut_idx.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    }
    if val >= 10 {
        let lut_idx = usize::try_from(val).unwrap_or(0).saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            DEC_DIGITS_LUT.get(lut_idx..lut_idx.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    } else {
        let digit = u8::try_from(val).unwrap_or(0);
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.saturating_add(digit);
        }
    }
    pos
}

#[inline]
fn write_u64_fixed_19_backwards(mut val: u64, buf: &mut [u8], mut pos: usize) -> usize {
    for _ in 0..9 {
        let rem = usize::try_from(val.checked_rem(100).unwrap_or(0)).unwrap_or(0);
        val = val.checked_div(100).unwrap_or(0);
        let lut_idx = rem.saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            DEC_DIGITS_LUT.get(lut_idx..lut_idx.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    }
    let digit = u8::try_from(val).unwrap_or(0);
    pos = pos.saturating_sub(1);
    if let Some(slot) = buf.get_mut(pos) {
        *slot = b'0'.saturating_add(digit);
    }
    pos
}

#[inline]
fn format_u128_digits_stack(mut val: u128, buf: &mut [u8; 39]) -> usize {
    const CHUNK_U128: u128 = 10_000_000_000_000_000_000; // 10^19

    let mut pos: usize = 39;
    while val >= CHUNK_U128 {
        let chunk = u64::try_from(val.checked_rem(CHUNK_U128).unwrap_or(0)).unwrap_or(0);
        val = val.checked_div(CHUNK_U128).unwrap_or(0);
        pos = write_u64_fixed_19_backwards(chunk, buf, pos);
    }
    let last_lo = u64::try_from(val).unwrap_or(0);
    write_u64_digits_backwards(last_lo, buf, pos)
}

#[inline]
fn format_u256_digits_stack(magnitude: U256, buf: &mut [u8; 78]) -> usize {
    const CHUNK_DIVISOR: u64 = 10_000_000_000_000_000_000; // 10^19
    const CHUNK_U128: u128 = 10_000_000_000_000_000_000;
    const CHUNK_U256: U256 = U256::from_limbs([CHUNK_DIVISOR, 0, 0, 0]);

    if let [lo, 0, 0, 0] = *magnitude.as_limbs() {
        return write_u64_digits_backwards(lo, buf, 78);
    }

    let mut pos: usize = 78;
    let mut rem = magnitude;
    while !matches!(*rem.as_limbs(), [_, _, 0, 0]) {
        let (q, r) = rem.div_rem(CHUNK_U256);
        let [chunk, _, _, _] = *r.as_limbs();
        rem = q;
        pos = write_u64_fixed_19_backwards(chunk, buf, pos);
    }
    let [lo, hi, _, _] = *rem.as_limbs();
    let mut v128 = u128::from(lo) | u128::from(hi).wrapping_shl(64);
    while v128 >= CHUNK_U128 {
        let chunk = u64::try_from(v128.checked_rem(CHUNK_U128).unwrap_or(0)).unwrap_or(0);
        v128 = v128.checked_div(CHUNK_U128).unwrap_or(0);
        pos = write_u64_fixed_19_backwards(chunk, buf, pos);
    }
    let last_lo = u64::try_from(v128).unwrap_or(0);
    write_u64_digits_backwards(last_lo, buf, pos)
}

#[inline]
fn format_u128_decimal(val: u128) -> String {
    if val == 0 {
        return String::from("0");
    }
    let mut buf = [0u8; 39];
    let start = format_u128_digits_stack(val, &mut buf);
    let digits = core::str::from_utf8(buf.get(start..).unwrap_or(b"0")).unwrap_or("0");
    String::from(digits)
}

#[inline]
fn format_u256_decimal(val: U256) -> String {
    if val.is_zero() {
        return String::from("0");
    }
    let mut buf = [0u8; 78];
    let start = format_u256_digits_stack(val, &mut buf);
    let digits = core::str::from_utf8(buf.get(start..).unwrap_or(b"0")).unwrap_or("0");
    String::from(digits)
}

#[inline]
fn format_signed_digits(sign: Sign, digits: &str) -> String {
    match sign {
        Sign::Positive => String::from(digits),
        Sign::Negative => {
            let mut out = String::with_capacity(1usize.saturating_add(digits.len()));
            out.push('-');
            out.push_str(digits);
            out
        }
    }
}

#[inline]
fn format_u256_diff_with_suffix(pre: U256, post: U256, suffix: &str) -> (String, String) {
    if pre == post {
        let mut display = String::with_capacity(1usize.saturating_add(suffix.len()));
        display.push('0');
        display.push_str(suffix);
        return (String::from("0"), display);
    }
    let (sign, mag) = if post >= pre {
        (Sign::Positive, post.saturating_sub(pre))
    } else {
        (Sign::Negative, pre.saturating_sub(post))
    };
    let mut buf = [0u8; 78];
    let start = format_u256_digits_stack(mag, &mut buf);
    let digits = core::str::from_utf8(buf.get(start..).unwrap_or(b"0")).unwrap_or("0");
    let raw_signed = format_signed_digits(sign, digits);
    let mut display = String::with_capacity(raw_signed.len().saturating_add(suffix.len()));
    display.push_str(&raw_signed);
    display.push_str(suffix);
    (raw_signed, display)
}

#[inline]
fn format_u256_diff(pre: U256, post: U256) -> String {
    if pre == post {
        return String::from("0");
    }
    let (sign, mag) = if post >= pre {
        (Sign::Positive, post.saturating_sub(pre))
    } else {
        (Sign::Negative, pre.saturating_sub(post))
    };
    let mut buf = [0u8; 78];
    let start = format_u256_digits_stack(mag, &mut buf);
    let digits = core::str::from_utf8(buf.get(start..).unwrap_or(b"0")).unwrap_or("0");
    format_signed_digits(sign, digits)
}

#[cfg(test)]
mod dual_valuation_honesty_tests {
    use alloy_primitives::U256;
    use hpm_domain::{
        AssetId, Chain, GasBreakdown, InefficiencyStatus, ValuationCompleteness, ValuationOutcome,
    };

    use super::{EffectiveOutcome, build_sim_dual_valuation};

    fn sample_gas() -> GasBreakdown {
        GasBreakdown {
            chain: Chain::Base,
            tx_gas_used: 120_000,
            gas_limit: 500_000,
            base_fee_wei: "1000000".to_owned(),
            priority_fee_wei: "0".to_owned(),
            effective_gas_price_wei: "1000000".to_owned(),
            execution_fee_wei: "120000000000".to_owned(),
            l1_data_fee_wei: "0".to_owned(),
            operator_fee_wei: "0".to_owned(),
            total_native_fee_wei: "120000000000".to_owned(),
            total_fee_base_raw: "120000000000".to_owned(),
        }
    }

    #[test]
    fn absent_realizable_unwind_reports_incomplete_never_copies_accounting_mark() {
        let base = AssetId::native(Chain::Base);
        let dv = build_sim_dual_valuation(
            base,
            10_000_000_000_000_000_000u128,
            None,
            &sample_gas(),
            U256::from(120_000_000_000u64),
            EffectiveOutcome::Succeeded,
            100,
        )
        .expect("build dual valuation");

        assert_eq!(dv.mark_outcome, ValuationOutcome::Valued);
        assert_eq!(
            dv.onchain_mark_base.as_deref(),
            Some("10000000000000000000")
        );
        assert_eq!(
            dv.unwind_outcome,
            ValuationOutcome::Incomplete,
            "absent unwind evidence MUST NOT claim ValuationOutcome::Valued"
        );
        assert_eq!(
            dv.swap_realizable_base, None,
            "absent unwind evidence MUST NOT copy accounting_mark into swap_realizable_base"
        );
        assert_eq!(dv.joint_realizable_base, None);
        assert_eq!(dv.inefficiency_gap_base, None);
        assert_eq!(dv.inefficiency_gap_bps, None);
        assert_eq!(dv.status, InefficiencyStatus::Incomplete);
        assert_eq!(dv.completeness, ValuationCompleteness::Partial);
    }

    #[test]
    fn verified_realizable_unwind_computes_exact_gap_and_complete_status() {
        let base = AssetId::native(Chain::Base);
        let dv = build_sim_dual_valuation(
            base,
            10_000_000_000u128,
            Some(9_970_000_000u128),
            &sample_gas(),
            U256::from(120_000_000_000u64),
            EffectiveOutcome::Succeeded,
            100,
        )
        .expect("build dual valuation");

        assert_eq!(dv.mark_outcome, ValuationOutcome::Valued);
        assert_eq!(dv.unwind_outcome, ValuationOutcome::Valued);
        assert_eq!(dv.swap_realizable_base.as_deref(), Some("9970000000"));
        assert_eq!(dv.joint_realizable_base.as_deref(), Some("9970000000"));
        assert_eq!(dv.inefficiency_gap_bps, Some(30));
        assert_eq!(dv.status, InefficiencyStatus::Nominal);
        assert_eq!(dv.completeness, ValuationCompleteness::Complete);
    }
}

#[cfg(test)]
mod report_fast_path_tests {
    use std::collections::{BTreeMap, BTreeSet};

    use alloy_primitives::{Address, U256};
    use hpm_domain::{ApprovalDeltaDto, AssetId, Chain, TokenDeltaDto};

    use super::super::observe::{ObservedState, ObservedStates};
    use super::{
        AssetBasePrice, BalanceReconciliationEntry, PortfolioPricing, TrackedAllowanceQuery,
        TrackedBalanceQuery, build_reconciliations, build_token_deltas,
        emit_approval_deltas_lockstep, evaluate_custody_base_values_maps, format_u128_decimal,
        format_u256_decimal, format_u256_diff, format_u256_diff_with_suffix,
    };
    use crate::decode::DecodedErc20Transfer;
    use crate::error::SimError;

    fn compute_portfolio_base_u128(
        chain: Chain,
        base_currency: AssetId,
        custody_accounts: &BTreeSet<Address>,
        eth_bals: &BTreeMap<Address, U256>,
        erc20_bals: &BTreeMap<TrackedBalanceQuery, U256>,
        prices: &BTreeMap<AssetId, AssetBasePrice>,
        unpriced_assets: &mut BTreeSet<AssetId>,
    ) -> Result<u128, SimError> {
        let pricing = PortfolioPricing {
            chain,
            base_currency,
            prices,
        };
        let observed = ObservedStates {
            pre: ObservedState {
                eth: eth_bals.clone(),
                erc20: erc20_bals.clone(),
                allowances: BTreeMap::new(),
            },
            post: ObservedState {
                eth: BTreeMap::new(),
                erc20: BTreeMap::new(),
                allowances: BTreeMap::new(),
            },
        };
        let res = evaluate_custody_base_values_maps(&pricing, custody_accounts, &observed, &[])?;
        for a in res.unpriced_custody_assets {
            unpriced_assets.insert(a);
        }
        Ok(res.pre_base_u128)
    }

    fn addr(n: u16) -> Address {
        let mut b = [0u8; 20];
        let be = n.to_be_bytes();
        if let Some(tail) = b.get_mut(18..20) {
            tail.copy_from_slice(&be);
        }
        Address::from(b)
    }

    #[test]
    fn stack_decimal_formatters_match_std_to_string_across_boundaries() {
        let u128_cases = [
            0u128,
            1,
            9,
            10,
            11,
            99,
            100,
            999,
            1_000,
            9_999_999_999_999_999_999,
            10_000_000_000_000_000_000,
            10_000_000_000_000_000_001,
            u128::from(u64::MAX),
            u128::from(u64::MAX).saturating_add(1),
            99_999_999_999_999_999_999_999_999_999_999_999_999,
            100_000_000_000_000_000_000_000_000_000_000_000_000,
            u128::MAX.saturating_sub(1),
            u128::MAX,
        ];
        for v in u128_cases {
            assert_eq!(
                format_u128_decimal(v),
                v.to_string(),
                "u128 mismatch for {v}"
            );
            let u = U256::from(v);
            assert_eq!(
                format_u256_decimal(u),
                u.to_string(),
                "U256(u128) mismatch for {v}"
            );
        }

        let u256_cases = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(u128::MAX),
            U256::from_limbs([0, 0, 1, 0]),
            U256::from_limbs([1, 0, 1, 0]),
            U256::from_limbs([999_999_999_999_999_999, 0, 42, 7]),
            U256::MAX.saturating_sub(U256::from(1u64)),
            U256::MAX,
        ];
        for &a in &u256_cases {
            assert_eq!(
                format_u256_decimal(a),
                a.to_string(),
                "U256 mismatch for {a}"
            );
            for &b in &u256_cases {
                let expected = if b >= a {
                    b.saturating_sub(a).to_string()
                } else {
                    format!("-{}", a.saturating_sub(b))
                };
                assert_eq!(
                    format_u256_diff(a, b),
                    expected,
                    "format_u256_diff mismatch for pre={a}, post={b}"
                );
                let (raw, disp) = format_u256_diff_with_suffix(a, b, " wei");
                assert_eq!(raw, expected, "raw diff mismatch for pre={a}, post={b}");
                assert_eq!(
                    disp,
                    format!("{expected} wei"),
                    "display diff mismatch for pre={a}, post={b}"
                );
            }
        }
    }

    #[test]
    fn build_token_deltas_lockstep_merge_matches_reference_on_asymmetric_maps() {
        let mut custody = BTreeSet::new();
        custody.insert(addr(2));
        custody.insert(addr(4));

        let mut pre_eth = BTreeMap::new();
        pre_eth.insert(addr(1), U256::from(100u64)); // only in pre
        pre_eth.insert(addr(2), U256::from(500u64)); // custody, pre == post -> must emit 0 wei
        pre_eth.insert(addr(3), U256::from(700u64)); // non-custody, pre == post -> skipped
        pre_eth.insert(addr(4), U256::from(900u64)); // custody, decreased
        pre_eth.insert(addr(6), U256::from(10u64)); // non-custody, increased

        let mut post_eth = BTreeMap::new();
        post_eth.insert(addr(2), U256::from(500u64));
        post_eth.insert(addr(3), U256::from(700u64));
        post_eth.insert(addr(4), U256::from(400u64));
        post_eth.insert(addr(5), U256::from(123u64)); // only in post
        post_eth.insert(addr(6), U256::from(35u64));

        let q1 = TrackedBalanceQuery {
            account: addr(1),
            token: addr(10),
        };
        let q2 = TrackedBalanceQuery {
            account: addr(2),
            token: addr(10),
        };
        let q3 = TrackedBalanceQuery {
            account: addr(2),
            token: addr(11),
        };
        let q4 = TrackedBalanceQuery {
            account: addr(3),
            token: addr(12),
        };

        let mut pre_erc20 = BTreeMap::new();
        pre_erc20.insert(q1, U256::from(50u64)); // only in pre
        pre_erc20.insert(q2, U256::from(1000u64)); // pre == post -> still emitted
        pre_erc20.insert(q3, U256::from(200u64)); // decreased

        let mut post_erc20 = BTreeMap::new();
        post_erc20.insert(q2, U256::from(1000u64));
        post_erc20.insert(q3, U256::from(50u64));
        post_erc20.insert(q4, U256::from(999u64)); // only in post

        let actual = build_token_deltas(
            Chain::Base,
            &custody,
            &pre_eth,
            &post_eth,
            &pre_erc20,
            &post_erc20,
        );

        let expected = vec![
            TokenDeltaDto {
                account: addr(2),
                asset: AssetId::native(Chain::Base),
                delta_raw_signed: "0".to_owned(),
                display: "0 wei".to_owned(),
            },
            TokenDeltaDto {
                account: addr(4),
                asset: AssetId::native(Chain::Base),
                delta_raw_signed: "-500".to_owned(),
                display: "-500 wei".to_owned(),
            },
            TokenDeltaDto {
                account: addr(6),
                asset: AssetId::native(Chain::Base),
                delta_raw_signed: "25".to_owned(),
                display: "25 wei".to_owned(),
            },
            TokenDeltaDto {
                account: addr(2),
                asset: AssetId::erc20(Chain::Base, addr(10)),
                delta_raw_signed: "0".to_owned(),
                display: "0 raw".to_owned(),
            },
            TokenDeltaDto {
                account: addr(2),
                asset: AssetId::erc20(Chain::Base, addr(11)),
                delta_raw_signed: "-150".to_owned(),
                display: "-150 raw".to_owned(),
            },
        ];
        assert_eq!(actual, expected, "lockstep token delta merge mismatch");
    }

    #[test]
    fn build_reconciliations_inline_and_hashmap_paths_match_reference() {
        for tracked_count in [0u16, 1, 5, 8, 9, 20] {
            let mut pre = BTreeMap::new();
            let mut post = BTreeMap::new();
            for i in 1..=tracked_count {
                let q = TrackedBalanceQuery {
                    account: addr(i),
                    token: addr(100 + (i % 4)),
                };
                pre.insert(q, U256::from(1_000u64));
                // Omit every 5th key from post to test missing-post fallback to 0
                if i % 5 != 0 {
                    post.insert(q, U256::from(1_000u64 + u64::from(i) * 80));
                }
            }
            // Also insert extra post keys not in pre to stress lockstep skipping
            post.insert(
                TrackedBalanceQuery {
                    account: addr(0),
                    token: addr(99),
                },
                U256::from(777u64),
            );
            post.insert(
                TrackedBalanceQuery {
                    account: addr(500),
                    token: addr(500),
                },
                U256::from(888u64),
            );

            let mut transfers = Vec::new();
            for i in 1..=tracked_count {
                let tok = addr(100 + (i % 4));
                // Inbound transfer
                transfers.push(DecodedErc20Transfer {
                    token: tok,
                    from: addr(900),
                    to: addr(i),
                    amount: U256::from(u64::from(i) * 100),
                });
                // Self-transfer (net 0)
                transfers.push(DecodedErc20Transfer {
                    token: tok,
                    from: addr(i),
                    to: addr(i),
                    amount: U256::from(55u64),
                });
                // Partial outbound on even indices (some become net outflow -> excluded)
                if i % 2 == 0 {
                    transfers.push(DecodedErc20Transfer {
                        token: tok,
                        from: addr(i),
                        to: addr(901),
                        amount: U256::from(u64::from(i) * 100),
                    });
                }
            }
            // Untracked transfer noise
            transfers.push(DecodedErc20Transfer {
                token: addr(777),
                from: addr(800),
                to: addr(801),
                amount: U256::from(9_999u64),
            });

            let actual = build_reconciliations(Chain::EthereumMainnet, &pre, &post, &transfers);

            // Simple BTreeMap reference implementation
            let mut ref_totals: BTreeMap<TrackedBalanceQuery, (U256, U256)> = BTreeMap::new();
            for x in &transfers {
                let to_q = TrackedBalanceQuery {
                    account: x.to,
                    token: x.token,
                };
                if pre.contains_key(&to_q) {
                    let e = ref_totals.entry(to_q).or_insert((U256::ZERO, U256::ZERO));
                    e.0 = e.0.saturating_add(x.amount);
                }
                let from_q = TrackedBalanceQuery {
                    account: x.from,
                    token: x.token,
                };
                if pre.contains_key(&from_q) {
                    let e = ref_totals.entry(from_q).or_insert((U256::ZERO, U256::ZERO));
                    e.1 = e.1.saturating_add(x.amount);
                }
            }
            let mut expected = Vec::new();
            for (&q, &pre_v) in &pre {
                if let Some(&(l_in, l_out)) = ref_totals.get(&q)
                    && l_in > l_out
                {
                    let post_v = post.get(&q).copied().unwrap_or(U256::ZERO);
                    expected.push(BalanceReconciliationEntry {
                        account: q.account,
                        asset: AssetId::erc20(Chain::EthereumMainnet, q.token),
                        logged_net_in: l_in.saturating_sub(l_out),
                        actual_net_in: post_v.saturating_sub(pre_v),
                    });
                }
            }
            assert_eq!(
                actual, expected,
                "reconciliation mismatch for tracked_count={tracked_count}"
            );
        }
    }

    #[test]
    fn compute_portfolio_base_u128_short_circuits_base_currency_and_handles_custody_sizes() {
        let base_token = addr(10);
        let priced_token = addr(11);
        let unpriced_token = addr(12);
        let base_asset = AssetId::erc20(Chain::Base, base_token);

        for custody_count in [1u16, 10] {
            let mut custody = BTreeSet::new();
            for i in 1..=custody_count {
                custody.insert(addr(i));
            }
            let mut eth = BTreeMap::new();
            eth.insert(addr(1), U256::from(2_000_000_000_000_000_000u128)); // 2 ETH
            eth.insert(addr(999), U256::from(999_999u64)); // non-custody ignored

            let mut erc20 = BTreeMap::new();
            erc20.insert(
                TrackedBalanceQuery {
                    account: addr(1),
                    token: base_token,
                },
                U256::from(500_000_000u64),
            );
            erc20.insert(
                TrackedBalanceQuery {
                    account: addr(1),
                    token: priced_token,
                },
                U256::from(400u64),
            );
            erc20.insert(
                TrackedBalanceQuery {
                    account: addr(1),
                    token: unpriced_token,
                },
                U256::from(1u64),
            );
            erc20.insert(
                TrackedBalanceQuery {
                    account: addr(1),
                    token: addr(13),
                },
                U256::ZERO, // zero balance must NOT be marked unpriced
            );

            let mut prices = BTreeMap::new();
            prices.insert(
                AssetId::native(Chain::Base),
                AssetBasePrice {
                    num: U256::from(3_000_000_000u64),
                    den: U256::from(1_000_000_000_000_000_000u128),
                },
            );
            prices.insert(
                AssetId::erc20(Chain::Base, priced_token),
                AssetBasePrice {
                    num: U256::from(5u64),
                    den: U256::from(2u64),
                },
            );

            let mut unpriced = BTreeSet::new();
            let total = compute_portfolio_base_u128(
                Chain::Base,
                base_asset,
                &custody,
                &eth,
                &erc20,
                &prices,
                &mut unpriced,
            )
            .expect("portfolio valuation");
            // 2 ETH * 3_000_000_000 + 500_000_000 base + 400 * 5 / 2 = 6_500_001_000
            assert_eq!(total, 6_500_001_000, "portfolio base total mismatch");
            assert_eq!(
                unpriced.len(),
                1,
                "only non-zero unpriced token should be recorded"
            );
            assert!(
                unpriced.contains(&AssetId::erc20(Chain::Base, unpriced_token)),
                "unpriced token must be recorded"
            );
        }

        // Overflow into > u128::MAX fails closed
        let mut custody = BTreeSet::new();
        custody.insert(addr(1));
        let mut eth = BTreeMap::new();
        eth.insert(addr(1), U256::from_limbs([0, 0, 1, 0]));
        let mut unpriced = BTreeSet::new();
        let err = compute_portfolio_base_u128(
            Chain::Base,
            AssetId::native(Chain::Base),
            &custody,
            &eth,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &mut unpriced,
        );
        assert!(
            matches!(
                err,
                Err(SimError::Math(hpm_kernel::KernelMathError::Overflow))
            ),
            "total > u128::MAX must fail with Overflow"
        );
    }

    #[test]
    fn lockstep_approval_deltas_match_reference() {
        let mk_addr = Address::repeat_byte;
        let q_allow = |o: u8, t: u8, s: u8| TrackedAllowanceQuery {
            owner: mk_addr(o),
            token: mk_addr(t),
            spender: mk_addr(s),
        };

        let mut pre = BTreeMap::new();
        let mut post = BTreeMap::new();
        for i in 1_u8..=40 {
            let q = q_allow(1, i, 2);
            match i % 5 {
                0 => {
                    pre.insert(q, U256::ZERO);
                    post.insert(q, U256::ZERO);
                }
                1 => {
                    pre.insert(q, U256::ZERO);
                    post.insert(q, U256::from(u64::from(i).saturating_mul(100)));
                }
                2 => {
                    pre.insert(q, U256::from(u64::from(i).saturating_mul(50)));
                    post.insert(q, U256::ZERO);
                }
                3 => {
                    pre.insert(q, U256::from(u64::from(i).saturating_mul(10)));
                    post.insert(q, U256::from(u64::from(i).saturating_mul(10)));
                }
                _ => {
                    pre.insert(q, U256::from(u64::from(i).saturating_mul(7)));
                }
            }
        }
        post.insert(q_allow(1, 0, 2), U256::from(999_u64));
        post.insert(q_allow(1, 200, 2), U256::from(888_u64));

        let mut extra = BTreeMap::new();
        extra.insert(q_allow(0, 1, 1), (U256::ZERO, U256::from(55_u64)));
        extra.insert(q_allow(1, 12, 3), (U256::from(10_u64), U256::from(20_u64)));
        extra.insert(q_allow(1, 25, 3), (U256::ZERO, U256::ZERO));
        extra.insert(q_allow(2, 1, 1), (U256::from(77_u64), U256::ZERO));

        for extra_case in [BTreeMap::new(), extra] {
            let mut ref_map: BTreeMap<TrackedAllowanceQuery, (U256, U256)> = BTreeMap::new();
            for (&q, &before) in &pre {
                let after = post.get(&q).copied().unwrap_or(U256::ZERO);
                ref_map.insert(q, (before, after));
            }
            for (&q, &pair) in &extra_case {
                ref_map.insert(q, pair);
            }
            let mut ref_deltas = Vec::new();
            let mut ref_next = Vec::new();
            for (q, (before, after)) in ref_map {
                if before != after || !after.is_zero() {
                    ref_deltas.push(ApprovalDeltaDto {
                        token: AssetId::erc20(Chain::Base, q.token),
                        owner: q.owner,
                        spender: q.spender,
                        previous_raw: format_u256_decimal(before),
                        next_raw: format_u256_decimal(after),
                    });
                    ref_next.push(after);
                }
            }
            let (got_deltas, got_next) =
                emit_approval_deltas_lockstep(Chain::Base, &pre, &post, extra_case);
            assert_eq!(got_deltas, ref_deltas, "lockstep approval deltas mismatch");
            assert_eq!(got_next, ref_next, "lockstep approval next_values mismatch");
        }
    }

    #[test]
    fn sparse_and_dense_reconciliations_match_reference() {
        let mk_addr = Address::repeat_byte;
        let q_bal = |a: u8, t: u8| TrackedBalanceQuery {
            account: mk_addr(a),
            token: mk_addr(t),
        };
        let reference_reconciliations = |pre_m: &BTreeMap<TrackedBalanceQuery, U256>,
                                         post_m: &BTreeMap<TrackedBalanceQuery, U256>,
                                         xfers: &[DecodedErc20Transfer]|
         -> Vec<BalanceReconciliationEntry> {
            let mut totals: BTreeMap<TrackedBalanceQuery, (U256, U256)> = pre_m
                .keys()
                .map(|&k| (k, (U256::ZERO, U256::ZERO)))
                .collect();
            for x in xfers {
                if let Some(e) = totals.get_mut(&TrackedBalanceQuery {
                    account: x.to,
                    token: x.token,
                }) {
                    e.0 = e.0.saturating_add(x.amount);
                }
                if let Some(e) = totals.get_mut(&TrackedBalanceQuery {
                    account: x.from,
                    token: x.token,
                }) {
                    e.1 = e.1.saturating_add(x.amount);
                }
            }
            let mut out = Vec::new();
            for (&q, &pre_v) in pre_m {
                if let Some(&(l_in, l_out)) = totals.get(&q)
                    && l_in > l_out
                {
                    let post_v = post_m.get(&q).copied().unwrap_or(U256::ZERO);
                    out.push(BalanceReconciliationEntry {
                        account: q.account,
                        asset: AssetId::erc20(Chain::Base, q.token),
                        logged_net_in: l_in.saturating_sub(l_out),
                        actual_net_in: post_v.saturating_sub(pre_v),
                    });
                }
            }
            out
        };

        for (k_count, t_count) in [(8_u8, 4_usize), (64, 4), (64, 12), (64, 24)] {
            let mut pre_m = BTreeMap::new();
            let mut post_m = BTreeMap::new();
            for i in 1_u8..=k_count {
                let q = q_bal(i, (i % 7).saturating_add(1));
                pre_m.insert(q, U256::from(u64::from(i).saturating_mul(1_000)));
                if i % 9 != 0 {
                    post_m.insert(
                        q,
                        U256::from(u64::from(i).saturating_mul(1_000).saturating_add(500)),
                    );
                }
            }
            let mut xfers = Vec::with_capacity(t_count.saturating_add(1));
            for idx in 0..t_count {
                let k_us = usize::from(k_count);
                let to_i = u8::try_from((idx % k_us).saturating_add(1)).unwrap_or(1);
                let from_i =
                    u8::try_from((idx.saturating_add(3) % k_us).saturating_add(1)).unwrap_or(2);
                xfers.push(DecodedErc20Transfer {
                    token: mk_addr((to_i % 7).saturating_add(1)),
                    from: mk_addr(from_i),
                    to: mk_addr(to_i),
                    amount: U256::from(250_u64),
                });
            }
            xfers.push(DecodedErc20Transfer {
                token: mk_addr(2),
                from: mk_addr(1),
                to: mk_addr(1),
                amount: U256::MAX,
            });

            let expected = reference_reconciliations(&pre_m, &post_m, &xfers);
            let actual = build_reconciliations(Chain::Base, &pre_m, &post_m, &xfers);
            assert_eq!(
                actual, expected,
                "reconciliation mismatch for K={k_count}, T={t_count}"
            );
        }
    }

    fn reference_portfolio_base_u128(
        chain: Chain,
        base_currency: AssetId,
        custody: &BTreeSet<Address>,
        eth: &BTreeMap<Address, U256>,
        erc20: &BTreeMap<TrackedBalanceQuery, U256>,
        prices: &BTreeMap<AssetId, AssetBasePrice>,
        unpriced: &mut BTreeSet<AssetId>,
    ) -> u128 {
        let mut total = U256::ZERO;
        let native = AssetId::native(chain);
        for &acct in custody {
            if let Some(&b) = eth.get(&acct)
                && !b.is_zero()
            {
                if native == base_currency {
                    total = total.checked_add(b).expect("add");
                } else if let Some(p) = prices.get(&native) {
                    total = total
                        .checked_add(p.convert(b, hpm_kernel::Rounding::Down).expect("conv"))
                        .expect("add");
                } else {
                    unpriced.insert(native);
                }
            }
        }
        for (&q, &b) in erc20 {
            if b.is_zero() || !custody.contains(&q.account) {
                continue;
            }
            let asset = AssetId::erc20(chain, q.token);
            if asset == base_currency {
                total = total.checked_add(b).expect("add");
            } else if let Some(p) = prices.get(&asset) {
                total = total
                    .checked_add(p.convert(b, hpm_kernel::Rounding::Down).expect("conv"))
                    .expect("add");
            } else {
                unpriced.insert(asset);
            }
        }
        u128::try_from(total).expect("u128")
    }

    #[test]
    fn fused_range_custody_valuation_matches_two_pass() {
        let (base_tok, priced_tok, changed_tok, unpriced_tok, m14_tok) =
            (addr(10), addr(11), addr(12), addr(13), addr(14));
        let base_asset = AssetId::erc20(Chain::Base, base_tok);
        let mk_p = |n: u64, d: u64| AssetBasePrice {
            num: U256::from(n),
            den: U256::from(d),
        };
        let prices = BTreeMap::from([
            (AssetId::native(Chain::Base), mk_p(3_000, 1)),
            (AssetId::erc20(Chain::Base, priced_tok), mk_p(5, 2)),
            (AssetId::erc20(Chain::Base, changed_tok), mk_p(7, 3)),
        ]);
        let pricing = PortfolioPricing {
            chain: Chain::Base,
            base_currency: base_asset,
            prices: &prices,
        };

        for noise_accounts in [4u16, 180u16] {
            let custody = BTreeSet::from([addr(2), addr(50)]);
            let pre_eth = BTreeMap::from([
                (addr(2), U256::from(10u64)),
                (addr(999), U256::from(999u64)),
            ]);
            let post_eth = BTreeMap::from([
                (addr(2), U256::from(10u64)),
                (addr(50), U256::from(3u64)),
                (addr(999), U256::from(999u64)),
            ]);
            let (mut pre_erc20, mut post_erc20) = (BTreeMap::new(), BTreeMap::new());
            for i in 100..100u16.saturating_add(noise_accounts) {
                let q = TrackedBalanceQuery {
                    account: addr(i),
                    token: priced_tok,
                };
                pre_erc20.insert(q, U256::from(9_999u64));
                post_erc20.insert(q, U256::from(8_888u64));
            }
            let q = |a, t| TrackedBalanceQuery {
                account: addr(a),
                token: t,
            };
            pre_erc20.insert(q(2, base_tok), U256::from(500u64));
            post_erc20.insert(q(2, base_tok), U256::from(750u64));
            pre_erc20.insert(q(2, priced_tok), U256::from(40u64));
            post_erc20.insert(q(2, priced_tok), U256::from(40u64));
            pre_erc20.insert(q(50, changed_tok), U256::from(30u64));
            post_erc20.insert(q(50, unpriced_tok), U256::from(1u64));

            let xfers = vec![DecodedErc20Transfer {
                token: m14_tok,
                from: addr(2),
                to: addr(999),
                amount: U256::from(5u64),
            }];
            let mut ref_unpriced = BTreeSet::new();
            let ref_pre = reference_portfolio_base_u128(
                Chain::Base,
                base_asset,
                &custody,
                &pre_eth,
                &pre_erc20,
                &prices,
                &mut ref_unpriced,
            );
            let ref_post = reference_portfolio_base_u128(
                Chain::Base,
                base_asset,
                &custody,
                &post_eth,
                &post_erc20,
                &prices,
                &mut ref_unpriced,
            );
            ref_unpriced.insert(AssetId::erc20(Chain::Base, m14_tok));

            let observed = ObservedStates {
                pre: ObservedState {
                    eth: pre_eth,
                    erc20: pre_erc20,
                    allowances: BTreeMap::new(),
                },
                post: ObservedState {
                    eth: post_eth,
                    erc20: post_erc20,
                    allowances: BTreeMap::new(),
                },
            };
            let got = evaluate_custody_base_values_maps(&pricing, &custody, &observed, &xfers)
                .expect("fused valuation");
            assert_eq!(got.pre_base_u128, ref_pre);
            assert_eq!(got.post_base_u128, ref_post);
            assert_eq!(
                got.unpriced_custody_assets,
                ref_unpriced.into_iter().collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn fused_custody_valuation_preserves_pre_before_post_error_precedence() {
        use super::super::observe::{ObservedState, ObservedStates};
        use super::{PortfolioPricing, evaluate_custody_base_values_maps};

        let priced_tok = addr(11);
        let bad_prices = BTreeMap::from([(
            AssetId::erc20(Chain::Base, priced_tok),
            AssetBasePrice {
                num: U256::from(1u64),
                den: U256::ZERO,
            },
        )]);
        let bad_pricing = PortfolioPricing {
            chain: Chain::Base,
            base_currency: AssetId::native(Chain::Base),
            prices: &bad_prices,
        };
        let custody = BTreeSet::from([addr(1)]);
        let q = TrackedBalanceQuery {
            account: addr(1),
            token: priced_tok,
        };
        let observed = ObservedStates {
            pre: ObservedState {
                eth: BTreeMap::from([(addr(1), U256::from(1u64))]),
                erc20: BTreeMap::from([(q, U256::from(1u64))]),
                allowances: BTreeMap::new(),
            },
            post: ObservedState {
                eth: BTreeMap::from([(addr(1), U256::MAX)]),
                erc20: BTreeMap::from([(q, U256::from(1u64))]),
                allowances: BTreeMap::new(),
            },
        };
        let err = evaluate_custody_base_values_maps(&bad_pricing, &custody, &observed, &[]);
        assert!(matches!(
            err,
            Err(SimError::Math(hpm_kernel::KernelMathError::DivisionByZero))
        ));
    }
}
