//! Steps 4 to 6: token and approval deltas, gas, valuation and guard alerts assembled into the
//! [`SimulationOutput`].
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::SolCall;
use hpm_domain::{
    AnomalyAlert, ApprovalDeltaDto, AssetId, Chain, DualValuation, FrictionBreakdown, GasBreakdown,
    InefficiencyStatus, SimulationReport, TokenDeltaDto, ValuationCompleteness, ValuationOutcome,
};
use hpm_execution_ir::LoweredBundle;
use hpm_kernel::{BPS_DENOMINATOR, Rounding, inefficiency_gap_bps_u128};
use hpm_registry::{ContractRegistry, LiveVerificationReceipt};
use revm::database::CacheDB;

use super::allowanceCall;
use super::certificate::{
    ReportPayloadParts, SimulationOutcomeEvidence, finalize_simulation_report,
};
use super::execute::{
    ConcreteCall, ExecutedBundle, inspect_multicall3_returns, inspect_silent_token_failures,
};
use super::fc10_guard::verify_mandatory_postcondition_guard;
use super::observe::{
    ObservedStates, collect_managed_custody_accounts, run_protocol_health_probes, static_view_u256,
};
use super::prestate::{PreStateVerification, merge_verified_codehashes};
use super::request::{
    AssetBasePrice, RegistryEnforcement, SimulationRequest, TrackedAllowanceQuery,
    TrackedBalanceQuery,
};
use crate::chain_rules::ChainSimulator;
use crate::db::SimBackendDb;
use crate::decode::{decode_revert_data, extract_erc20_approvals, extract_erc20_transfers};
use crate::error::SimError;
use crate::guards::{
    BalanceReconciliationEntry, GuardEvalContext, Multicall3SubcallFailure, WitnessPinningStatus,
    evaluate_all_guards,
};
use crate::inspector::{CallFrame, HpmInspector, SafeModuleFailure};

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
    /// EIP-2930 access list recorded by `revm_inspectors::access_list::AccessListInspector`.
    pub access_list: AccessList,
    /// Pre-state contract & proxy verification receipts (`FC-02`).
    pub verification_receipts: Vec<LiveVerificationReceipt>,
}

#[derive(Clone, Copy)]
pub(super) struct AssembleContext<'a> {
    pub(super) bundle: &'a LoweredBundle,
    pub(super) req: &'a SimulationRequest<'a>,
    pub(super) chain_sim: &'a ChainSimulator,
    pub(super) pre_overlay: &'a CacheDB<SimBackendDb>,
    pub(super) post_overlay: &'a CacheDB<SimBackendDb>,
    pub(super) concrete_calls: &'a [ConcreteCall],
    pub(super) observed: &'a ObservedStates,
    pub(super) balance_of_failures: &'a [(Address, Address, String)],
    pub(super) witness_pinning: WitnessPinningStatus,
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
    pub(super) pre_overlay: &'a CacheDB<SimBackendDb>,
    post_overlay: &'a CacheDB<SimBackendDb>,
    pub(super) observed: &'a ObservedStates,
    pub(super) executed: &'a ExecutedBundle,
    safe_failures: &'a [SafeModuleFailure],
    multicall3_failures: &'a [Multicall3SubcallFailure],
    gas_breakdown: &'a GasBreakdown,
    approval_deltas: &'a [ApprovalDeltaDto],
    allowance_failures: &'a [(Address, Address, Address, String)],
    verification_receipts: &'a [LiveVerificationReceipt],
    verified_beacons: &'a [(Address, B256)],
    verified_eip7702_delegates: &'a BTreeMap<Address, B256>,
    balance_of_failures: &'a [(Address, Address, String)],
    witness_pinning: WitnessPinningStatus,
}

struct CustodyValuationResult {
    custody_accounts: BTreeSet<Address>,
    pre_base_u128: u128,
    post_base_u128: u128,
    unpriced_custody_assets: Vec<AssetId>,
}

fn evaluate_custody_base_values(
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
    observed: &ObservedStates,
    erc20_transfers: &[crate::decode::DecodedErc20Transfer],
) -> Result<CustodyValuationResult, SimError> {
    let custody_accounts = collect_managed_custody_accounts(bundle, req);
    let mut unpriced_set = BTreeSet::new();
    let pre_base_u128 = compute_portfolio_base_u128(
        bundle.chain,
        req.base_currency,
        &custody_accounts,
        &observed.pre.eth,
        &observed.pre.erc20,
        &req.asset_prices,
        &mut unpriced_set,
    )?;
    let post_base_u128 = compute_portfolio_base_u128(
        bundle.chain,
        req.base_currency,
        &custody_accounts,
        &observed.post.eth,
        &observed.post.erc20,
        &req.asset_prices,
        &mut unpriced_set,
    )?;
    // M14 defense-in-depth: ANY non-zero outbound ERC-20 transfer from a managed custody account
    // whose token lacks a price MUST also trigger `E5010-UNPRICED`, even on non-standard tokens
    // whose `balanceOf` returns 0.
    for xfer in erc20_transfers {
        if !xfer.amount.is_zero() && custody_accounts.contains(&xfer.from) {
            let asset = AssetId::erc20(bundle.chain, xfer.token);
            if asset != req.base_currency && !req.asset_prices.contains_key(&asset) {
                unpriced_set.insert(asset);
            }
        }
    }
    Ok(CustodyValuationResult {
        custody_accounts,
        pre_base_u128,
        post_base_u128,
        unpriced_custody_assets: unpriced_set.into_iter().collect(),
    })
}

fn evaluate_economics_and_guards(
    input: &EconomicsInput<'_>,
) -> Result<EvaluatedEconomics, SimError> {
    let effective_outcome = if input.executed.top_level_success
        && input.safe_failures.is_empty()
        && input.multicall3_failures.is_empty()
    {
        EffectiveOutcome::Succeeded
    } else {
        EffectiveOutcome::Failed
    };
    let erc20_transfers = extract_erc20_transfers(&input.executed.committed_logs);
    let reconciliations = build_reconciliations(
        input.bundle.chain,
        &input.observed.pre.erc20,
        &input.observed.post.erc20,
        &erc20_transfers,
    );
    let custody_val =
        evaluate_custody_base_values(input.bundle, input.req, input.observed, &erc20_transfers)?;

    let dual_valuation = build_sim_dual_valuation(
        input.req.base_currency,
        custody_val.post_base_u128,
        input.req.realizable_unwind_override_base,
        input.gas_breakdown,
        effective_outcome,
        input.req.mandate.max_drain_bps.raw(),
    )?;
    let effective_verified_codehashes = merge_verified_codehashes(
        input.bundle,
        input.verification_receipts,
        input.verified_beacons,
    )?;
    let reapproval_required_addresses: Vec<Address> = input
        .verification_receipts
        .iter()
        .filter(|r| r.requires_reapproval)
        .map(|r| r.address)
        .collect();

    let mut combined_health_readings = input.req.health_readings.clone();
    let mut protocol_probe_failures = Vec::new();
    if effective_outcome == EffectiveOutcome::Succeeded {
        run_protocol_health_probes(
            input.chain_sim,
            input.post_overlay,
            &input.req.health_probes,
            &mut combined_health_readings,
            &mut protocol_probe_failures,
        );
    }

    let postcondition_failures = verify_mandatory_postcondition_guard(input, effective_outcome);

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
        erc20_transfers: &erc20_transfers,
        reconciliations: &reconciliations,
        health_readings: &combined_health_readings,
        expected_outputs: &input.req.expected_outputs,
        chain: input.bundle.chain,
        sender: input.bundle.sender,
        executor: input.bundle.executor,
        custody_accounts: &custody_val.custody_accounts,
        unpriced_custody_assets: &custody_val.unpriced_custody_assets,
        reapproval_required_addresses: &reapproval_required_addresses,
        protocol_probe_failures: &protocol_probe_failures,
        postcondition_failures: &postcondition_failures,
        balance_of_failures: input.balance_of_failures,
        allowance_failures: input.allowance_failures,
        witness_pinning: input.witness_pinning,
    };
    let risk_alerts = evaluate_all_guards(&guard_ctx)?;
    Ok(EvaluatedEconomics {
        dual_valuation,
        risk_alerts,
        effective_outcome,
    })
}

pub(super) fn assemble_simulation_output(
    ctx: AssembleContext<'_>,
    executed: ExecutedBundle,
    prestate: PreStateVerification,
) -> Result<SimulationOutput, SimError> {
    let mut verified_safes = collect_managed_custody_accounts(ctx.bundle, ctx.req);
    verified_safes.insert(ctx.bundle.target_address);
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
        if failures.is_empty() {
            failures.extend(inspect_silent_token_failures(&executed.call_frames));
        }
        failures
    } else {
        Vec::new()
    };

    let managed_custody = collect_managed_custody_accounts(ctx.bundle, ctx.req);
    let token_deltas = build_token_deltas(
        ctx.bundle.chain,
        &managed_custody,
        &ctx.observed.pre.eth,
        &ctx.observed.post.eth,
        &ctx.observed.pre.erc20,
        &ctx.observed.post.erc20,
    );
    let erc20_approvals = extract_erc20_approvals(&executed.committed_logs);
    let reconciled_approvals = reconcile_approval_deltas(
        ctx.bundle.chain,
        ctx.chain_sim,
        ctx.pre_overlay,
        ctx.post_overlay,
        ctx.observed,
        &managed_custody,
        &erc20_approvals,
        &executed.call_frames,
    );
    let gas_breakdown = build_gas_breakdown(ctx.chain_sim, ctx.bundle, &executed, ctx.req)?;
    let econ = evaluate_economics_and_guards(&EconomicsInput {
        bundle: ctx.bundle,
        req: ctx.req,
        chain_sim: ctx.chain_sim,
        pre_overlay: ctx.pre_overlay,
        post_overlay: ctx.post_overlay,
        observed: ctx.observed,
        executed: &executed,
        safe_failures: &safe_failures,
        multicall3_failures: &multicall3_failures,
        gas_breakdown: &gas_breakdown,
        approval_deltas: &reconciled_approvals.deltas,
        allowance_failures: &reconciled_approvals.failures,
        verification_receipts: &prestate.receipts,
        verified_beacons: &prestate.verified_beacons,
        verified_eip7702_delegates: &prestate.verified_eip7702_delegates,
        balance_of_failures: ctx.balance_of_failures,
        witness_pinning: ctx.witness_pinning,
    })?;

    let revert_reason = build_revert_reason(
        econ.effective_outcome,
        ctx.bundle,
        &executed,
        &safe_failures,
        &multicall3_failures,
        ctx.req.registry,
    );
    let (report, outcome_evidence) = finalize_simulation_report(
        ctx,
        &executed,
        &prestate.receipts,
        ReportPayloadParts {
            econ,
            revert_reason,
            token_deltas,
            approval_deltas: reconciled_approvals.deltas,
            gas_breakdown,
        },
    );

    Ok(SimulationOutput {
        report,
        outcome_evidence,
        call_frames: executed.call_frames,
        tx_range_token_deltas: executed.tx_range_balances.map(|(before, after)| {
            build_token_deltas(
                ctx.bundle.chain,
                &managed_custody,
                &BTreeMap::new(),
                &BTreeMap::new(),
                &before,
                &after,
            )
        }),
        access_list: executed.access_list,
        verification_receipts: prestate.receipts,
    })
}

fn build_token_deltas(
    chain: Chain,
    managed_custody: &BTreeSet<Address>,
    pre_eth: &BTreeMap<Address, U256>,
    post_eth: &BTreeMap<Address, U256>,
    pre_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    post_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
) -> Vec<TokenDeltaDto> {
    let mut deltas = Vec::new();

    for (&addr, &pre) in pre_eth {
        let Some(&post) = post_eth.get(&addr) else {
            continue;
        };
        // R5-B1: Emit an explicit entry for every managed custody account (even when pre == post)
        // AND every non-zero native balance change so `certify_wave_spend_for_recipient` can
        // distinguish REVM-observed zero-delta custody accounts from unobserved accounts.
        if pre != post || managed_custody.contains(&addr) {
            let signed = format_u256_diff(pre, post);
            deltas.push(TokenDeltaDto {
                account: addr,
                asset: AssetId::native(chain),
                display: format!("{signed} wei"),
                delta_raw_signed: signed,
            });
        }
    }

    for (&q, &pre) in pre_erc20 {
        let Some(&post) = post_erc20.get(&q) else {
            continue;
        };
        // R5-B1: Always emit every explicitly observed pre/post ERC-20 `balanceOf` pair (even when
        // pre == post) so unobserved `(custody_account, token)` pairs fail closed.
        let signed = format_u256_diff(pre, post);
        deltas.push(TokenDeltaDto {
            account: q.account,
            asset: AssetId::erc20(chain, q.token),
            display: format!("{signed} raw"),
            delta_raw_signed: signed,
        });
    }

    deltas
}

type AllowanceFailure = (Address, Address, Address, String);

struct ReconciledApprovals {
    deltas: Vec<ApprovalDeltaDto>,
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
    custody_accounts: &BTreeSet<Address>,
    reconciled: &BTreeMap<TrackedAllowanceQuery, (U256, U256)>,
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
            if custody_accounts.contains(&frame.caller) {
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
                (Some(owner), Some(spender)) if custody_accounts.contains(&owner) => {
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
            && !reconciled.contains_key(&q)
        {
            untracked_custody.entry(q).or_insert(None);
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal pipeline helper reconciling tracked allowances, committed logs, and custody call frames"
)]
fn reconcile_approval_deltas(
    chain: Chain,
    chain_sim: &ChainSimulator,
    pre_overlay: &CacheDB<SimBackendDb>,
    post_overlay: &CacheDB<SimBackendDb>,
    observed: &ObservedStates,
    custody_accounts: &BTreeSet<Address>,
    committed_approvals: &[crate::decode::DecodedErc20Approval],
    call_frames: &[CallFrame],
) -> ReconciledApprovals {
    let mut reconciled: BTreeMap<TrackedAllowanceQuery, (U256, U256)> = BTreeMap::new();
    let mut failures: Vec<AllowanceFailure> = Vec::new();
    for (&q, &before) in &observed.pre.allowances {
        let after = observed
            .post
            .allowances
            .get(&q)
            .copied()
            .unwrap_or(U256::ZERO);
        reconciled.insert(q, (before, after));
    }

    let mut untracked_custody: BTreeMap<TrackedAllowanceQuery, Option<U256>> = BTreeMap::new();
    let mut untracked_third_party: BTreeMap<TrackedAllowanceQuery, U256> = BTreeMap::new();
    for ev in committed_approvals {
        let q = TrackedAllowanceQuery {
            owner: ev.owner,
            token: ev.token,
            spender: ev.spender,
        };
        if reconciled.contains_key(&q) {
            continue;
        }
        if custody_accounts.contains(&q.owner) {
            untracked_custody.insert(q, Some(ev.amount));
        } else {
            untracked_third_party.insert(q, ev.amount);
        }
    }
    collect_custody_approval_frame_queries(
        call_frames,
        custody_accounts,
        &reconciled,
        &mut untracked_custody,
    );

    // Fail closed for every custody `(owner, token, spender)` triple: NEVER trust a reverting or
    // malformed `allowance()` call (always record a blocking `allowance_failure`, while also
    // preserving any logged Approval amount for observability in `approval_deltas`).
    for (q, last_logged) in untracked_custody {
        let calldata = allowanceCall {
            owner: q.owner,
            spender: q.spender,
        }
        .abi_encode();
        let pre_q = static_view_u256(chain_sim, pre_overlay, q.token, &calldata);
        let post_q = static_view_u256(chain_sim, post_overlay, q.token, &calldata);
        match (pre_q, post_q) {
            (Ok(before), Ok(after)) => {
                reconciled.insert(q, (before, after));
            }
            (Err(pre_err), _) => {
                failures.push((q.owner, q.token, q.spender, format!("pre-state: {pre_err}")));
                if let Some(logged_amount) = last_logged {
                    reconciled.insert(q, (U256::ZERO, logged_amount));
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
                    reconciled.insert(q, (before, logged_amount));
                }
            }
        }
    }

    for (q, last_logged) in untracked_third_party {
        let calldata = allowanceCall {
            owner: q.owner,
            spender: q.spender,
        }
        .abi_encode();
        let before =
            static_view_u256(chain_sim, pre_overlay, q.token, &calldata).unwrap_or(U256::ZERO);
        let after =
            static_view_u256(chain_sim, post_overlay, q.token, &calldata).unwrap_or(last_logged);
        reconciled.insert(q, (before, after));
    }

    let mut deltas = Vec::new();
    for (q, (before, after)) in reconciled {
        if before != after || !after.is_zero() {
            deltas.push(ApprovalDeltaDto {
                token: AssetId::erc20(chain, q.token),
                owner: q.owner,
                spender: q.spender,
                previous_raw: before.to_string(),
                next_raw: after.to_string(),
            });
        }
    }
    ReconciledApprovals { deltas, failures }
}

fn build_reconciliations(
    chain: Chain,
    pre_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    post_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    transfers: &[crate::decode::DecodedErc20Transfer],
) -> Vec<BalanceReconciliationEntry> {
    let mut logged_in: BTreeMap<TrackedBalanceQuery, U256> = BTreeMap::new();
    let mut logged_out: BTreeMap<TrackedBalanceQuery, U256> = BTreeMap::new();
    for xfer in transfers {
        let to_key = TrackedBalanceQuery {
            account: xfer.to,
            token: xfer.token,
        };
        let entry_in = logged_in.entry(to_key).or_insert(U256::ZERO);
        *entry_in = entry_in.saturating_add(xfer.amount);

        let from_key = TrackedBalanceQuery {
            account: xfer.from,
            token: xfer.token,
        };
        let entry_out = logged_out.entry(from_key).or_insert(U256::ZERO);
        *entry_out = entry_out.saturating_add(xfer.amount);
    }

    let mut out = Vec::new();
    for (&q, &pre) in pre_erc20 {
        let post = post_erc20.get(&q).copied().unwrap_or(U256::ZERO);
        let l_in = logged_in.get(&q).copied().unwrap_or(U256::ZERO);
        let l_out = logged_out.get(&q).copied().unwrap_or(U256::ZERO);
        if l_in > l_out {
            let logged_net_in = l_in.saturating_sub(l_out);
            let actual_net_in = post.saturating_sub(pre);
            out.push(BalanceReconciliationEntry {
                account: q.account,
                asset: AssetId::erc20(chain, q.token),
                logged_net_in,
                actual_net_in,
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
) -> Result<GasBreakdown, SimError> {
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

    Ok(GasBreakdown {
        chain: bundle.chain,
        tx_gas_used: executed.total_gas_used,
        gas_limit: bundle.gas_limit,
        base_fee_wei: base_fee.to_string(),
        priority_fee_wei: priority_fee.to_string(),
        effective_gas_price_wei: effective_gas_price.to_string(),
        execution_fee_wei: execution_fee.to_string(),
        l1_data_fee_wei: executed.total_l1_data_fee.to_string(),
        operator_fee_wei: executed.total_operator_fee.to_string(),
        total_native_fee_wei: total_native_fee.to_string(),
        total_fee_base_raw: total_fee_base.to_string(),
    })
}

fn compute_portfolio_base_u128(
    chain: Chain,
    base_currency: AssetId,
    custody_accounts: &BTreeSet<Address>,
    eth_bals: &BTreeMap<Address, U256>,
    erc20_bals: &BTreeMap<TrackedBalanceQuery, U256>,
    prices: &BTreeMap<AssetId, AssetBasePrice>,
    unpriced_assets: &mut BTreeSet<AssetId>,
) -> Result<u128, SimError> {
    let mut total = U256::ZERO;

    let native_asset = AssetId::native(chain);
    let native_price = if native_asset == base_currency {
        Some(AssetBasePrice::one())
    } else {
        prices.get(&native_asset).copied()
    };
    for &acct in custody_accounts {
        if let Some(&bal) = eth_bals.get(&acct)
            && !bal.is_zero()
        {
            if let Some(price) = native_price {
                let converted = price.convert(bal, Rounding::Down)?;
                total = total
                    .checked_add(converted)
                    .ok_or(SimError::Math(hpm_kernel::KernelMathError::Overflow))?;
            } else {
                unpriced_assets.insert(native_asset);
            }
        }
    }

    for (&q, &bal) in erc20_bals {
        if !custody_accounts.contains(&q.account) || bal.is_zero() {
            continue;
        }
        let asset = AssetId::erc20(chain, q.token);
        let token_price = if asset == base_currency {
            Some(AssetBasePrice::one())
        } else {
            prices.get(&asset).copied()
        };
        if let Some(price) = token_price {
            let converted = price.convert(bal, Rounding::Down)?;
            total = total
                .checked_add(converted)
                .ok_or(SimError::Math(hpm_kernel::KernelMathError::Overflow))?;
        } else {
            unpriced_assets.insert(asset);
        }
    }

    u128::try_from(total).map_err(|_| SimError::Math(hpm_kernel::KernelMathError::Overflow))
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
    outcome: EffectiveOutcome,
    max_drain_bps: u32,
) -> Result<DualValuation, SimError> {
    if outcome == EffectiveOutcome::Failed {
        return Ok(DualValuation {
            base_currency,
            mark_outcome: ValuationOutcome::Valued,
            unwind_outcome: ValuationOutcome::NoExecutableRoute,
            onchain_mark_base: Some(post_mark_base.to_string()),
            swap_realizable_base: None,
            joint_realizable_base: None,
            inefficiency_gap_base: None,
            inefficiency_gap_bps: Some(BPS_DENOMINATOR),
            friction_breakdown: FrictionBreakdown {
                slippage_base: "0".to_owned(),
                protocol_exit_fees_base: "0".to_owned(),
                gas_cost_base: gas.total_fee_base_raw.clone(),
                unexplained_leak_base: post_mark_base.to_string(),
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
            onchain_mark_base: Some(post_mark_base.to_string()),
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
    let gas_base_u128 = gas.total_fee_base_raw.parse::<u128>().unwrap_or(0);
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

    Ok(DualValuation {
        base_currency,
        mark_outcome: ValuationOutcome::Valued,
        unwind_outcome: ValuationOutcome::Valued,
        onchain_mark_base: Some(post_mark_base.to_string()),
        swap_realizable_base: Some(realizable.to_string()),
        joint_realizable_base: Some(realizable.to_string()),
        inefficiency_gap_base: Some(gap_signed),
        inefficiency_gap_bps: Some(gap_bps),
        friction_breakdown: FrictionBreakdown {
            slippage_base: "0".to_owned(),
            protocol_exit_fees_base: "0".to_owned(),
            gas_cost_base: gas.total_fee_base_raw.clone(),
            unexplained_leak_base: unexplained.to_string(),
        },
        status,
        completeness: ValuationCompleteness::Complete,
    })
}

fn format_u256_diff(pre: U256, post: U256) -> String {
    if post >= pre {
        post.saturating_sub(pre).to_string()
    } else {
        format!("-{}", pre.saturating_sub(post))
    }
}

#[cfg(test)]
mod dual_valuation_honesty_tests {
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
