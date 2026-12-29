//! Four-layer Anti-Griefing & Bait-Transaction Defense (`SPEC-14 §3.5`, `E9111`, `E9112`):
//!
//! 1. **Layer 1 (L1 Atomic Bundle Conditioning & 5-Point Credibility Probe):** Enforces
//!    `[T_threat, T_exit]` (`canRevert: false`, `T_threat` omitted from `revertingTxHashes` /
//!    `droppingTxHashes`) for backrun-safe triggers, `[T_exit, T_threat]` for frontrun-preserving
//!    drains, or 5-point decoy/coinbase-bait verification (`E9111`) before private standalone L1
//!    submission.
//! 2. **Layer 2 (Stateless `HpmPostConditionGuardV2` Preconditions):** Synthesizes an opening
//!    `assertPreconditions(PreconditionBundle)` (`0xf04f06a7`) call via
//!    [`hpm_lowering::guard::build_assert_preconditions_call`] binding the exact triggering pool
//!    balance, ERC-4626 share rate, codehash drift, or `STATICCALL` comparator on chain so a
//!    cancelled bait transaction reverts cheaply without burning exit slippage.
//! 3. **Layer 3 (Confirmation-Tier Hurdle Multipliers & Partial De-Risk Ladder):** Applies
//!    `3.00×` (Tier 0), `1.50×` (Tier 1), `1.15×` (Tier 2) multipliers and Tier-0 partial
//!    de-risk (`50%` default, escalating to `100%` on severe proven loss or codehash/admin drift).
//! 4. **Layer 4 (Per-Position Cooldowns, Re-entry Hysteresis & Rolling 24h Griefing Cap):**
//!    Enforces per-position cooldowns, strict re-entry hysteresis, rolling 24-hour cumulative
//!    protection cost caps via [`hpm_kernel::griefing_budget_exceeded`] (`E9112`), and reorg
//!    rollback of charges from orphaned blocks.

use std::collections::VecDeque;

use alloy_primitives::{Address, B256, Bytes, U256};
use hashbrown::HashMap;
use hpm_domain::Chain;
use hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_V2_ADDRESS;
use hpm_exex_core::BundleConditioningMode;
use hpm_kernel::{BPS_DENOMINATOR, ConfirmationTier, griefing_budget_exceeded};
use hpm_lowering::LoweringCall;
use hpm_lowering::guard::{
    CodehashChangedCheck, Erc20BalanceAtMostCheck, Erc4626ShareRateAtMostCheck, PreconditionBundle,
    StaticCallIntAbsDiffGeCheck, StaticCallUintGeCheck, StaticCallUintLeCheck,
    build_assert_preconditions_call,
};

use crate::error::SentinelError;
use crate::policy::{ActionLadderConfig, ProtectEconomics, TriggerClass};
use crate::simulator::{AdminMutationKind, FiredTrigger, MAX_ORACLE_FEED_DECIMALS, pow10_u256};

/// Rolling window length in seconds for the Layer-4 cumulative griefing cost cap (`24 hours`).
pub const GRIEFING_BUDGET_WINDOW_SECS: u64 = 86_400;

/// Minimum intrinsic EVM gas required for a credible threat transaction (`21_000` gas).
pub const MIN_CREDIBLE_TX_GAS_USED: u64 = 21_000;

/// Result of the counterfactual `COINBASE` / `GASPRICE` decoy-bait probe (`SPEC-14 §3.5`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed three-state Layer-1 coinbase/gasprice bait probe status"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CoinbaseBaitProbeStatus {
    /// Threat transaction produced consistent status, logs, and storage writes across distinct
    /// builder coinbase and gas-price environments.
    PassedConsistent,
    /// Threat transaction diverged across coinbase / gas-price environments (bait decoy detected).
    DivergedBaitDetected,
    /// Probe was not executed (fails closed for standalone Tier-0 L1 submission).
    NotRun,
}

/// Five-point Layer-1 standalone threat credibility evidence (`SPEC-14 §3.5`, `E9111`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StandaloneCredibilityInput {
    /// Point 1: Threat transaction succeeded cleanly in counterfactual `evm2` execution.
    pub tx_succeeded_counterfactually: bool,
    /// Point 2a: Counterfactual gas consumed by the threat transaction (`>= 21_000`).
    pub gas_used: u64,
    /// Point 2b: Effective gas price offered by the threat transaction in wei.
    pub effective_gas_price_wei: u128,
    /// Point 2c: Current block base fee per gas in wei.
    pub block_base_fee_wei: u128,
    /// Point 2d: Non-trivial economic gas burn of the threat transaction in `base_currency` units.
    pub gas_cost_base: U256,
    /// Point 2e: Policy minimum credible attacker gas burn in `base_currency` units.
    pub min_credible_gas_cost_base: U256,
    /// Point 3a: Sender's verified native ETH balance on the active overlay in wei.
    pub sender_balance_wei: U256,
    /// Point 3b: Upfront native ETH required (`tx.value + tx.gas_limit * tx.max_fee_per_gas`).
    pub sender_required_upfront_wei: U256,
    /// Point 3c: Expected next sequential nonce for `tx.from`.
    pub expected_sender_nonce: u64,
    /// Point 3d: Transaction nonce carried by `T_threat`.
    pub tx_nonce: u64,
    /// Point 4: Result of the builder `COINBASE`/`GASPRICE` perturbation probe.
    pub coinbase_probe: CoinbaseBaitProbeStatus,
    /// Point 5: `true` if counterfactual trace shows self-refunding / decoy coinbase rebate trap.
    pub suspicious_self_refund_bait: bool,
}

/// Validates all 5 standalone Tier-0 L1 anti-bait credibility invariants (`SPEC-14 §3.5`).
///
/// # Errors
///
/// Returns [`SentinelError::AntiBaitCredibilityFailed`] (`E9111`) if any of the 5 checks fail.
pub fn verify_standalone_credibility(
    input: &StandaloneCredibilityInput,
) -> Result<(), SentinelError> {
    if !input.tx_succeeded_counterfactually {
        return Err(SentinelError::AntiBaitCredibilityFailed(
            "bait check 1 failed: candidate threat tx reverted or halted counterfactually"
                .to_owned(),
        ));
    }
    if input.gas_used < MIN_CREDIBLE_TX_GAS_USED {
        return Err(SentinelError::AntiBaitCredibilityFailed(format!(
            "bait check 2 failed: candidate gas_used {} < {MIN_CREDIBLE_TX_GAS_USED}",
            input.gas_used
        )));
    }
    if input.effective_gas_price_wei < input.block_base_fee_wei {
        return Err(SentinelError::AntiBaitCredibilityFailed(format!(
            "bait check 2 failed: candidate gas price {} < block base_fee {}",
            input.effective_gas_price_wei, input.block_base_fee_wei
        )));
    }
    if input.gas_cost_base < input.min_credible_gas_cost_base {
        return Err(SentinelError::AntiBaitCredibilityFailed(format!(
            "bait check 2 failed: attacker gas burn {} < minimum credible burn {}",
            input.gas_cost_base, input.min_credible_gas_cost_base
        )));
    }
    if input.sender_balance_wei < input.sender_required_upfront_wei {
        return Err(SentinelError::AntiBaitCredibilityFailed(format!(
            "bait check 3 failed: sender balance {} < required upfront cost {}",
            input.sender_balance_wei, input.sender_required_upfront_wei
        )));
    }
    if input.tx_nonce != input.expected_sender_nonce {
        return Err(SentinelError::AntiBaitCredibilityFailed(format!(
            "bait check 3 failed: future/stale nonce {} != expected {}",
            input.tx_nonce, input.expected_sender_nonce
        )));
    }
    match input.coinbase_probe {
        CoinbaseBaitProbeStatus::PassedConsistent => {}
        CoinbaseBaitProbeStatus::DivergedBaitDetected => {
            return Err(SentinelError::AntiBaitCredibilityFailed(
                "bait check 4 failed: COINBASE/GASPRICE-conditional decoy divergence detected"
                    .to_owned(),
            ));
        }
        CoinbaseBaitProbeStatus::NotRun => {
            return Err(SentinelError::AntiBaitCredibilityFailed(
                "bait check 4 failed: COINBASE/GASPRICE probe was not executed (fail-closed)"
                    .to_owned(),
            ));
        }
    }
    if input.suspicious_self_refund_bait {
        return Err(SentinelError::AntiBaitCredibilityFailed(
            "bait check 5 failed: suspicious self-refunding / builder-rebate decoy detected"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Whether executing `[T_exit, T_threat]` preserves `T_threat` execution success (`SPEC-14 §3.5`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary L1 frontrun preservation ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrontrunPreservation {
    /// Counterfactual `[T_exit, T_threat]` proved `T_threat` still succeeds after exit.
    PreservesThreat,
    /// `T_exit` invalidates or reverts `T_threat`, preventing atomic frontrun conditioning.
    DoesNotPreserve,
}

/// Whether policy requires atomic L1 bundle conditioning before standalone Tier-0 submission.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary L1 atomic bundle conditioning enforcement switch"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AtomicL1Requirement {
    /// Fail closed (`E9111`) unless atomic conditioning or 5-point standalone credibility holds.
    Required,
    /// Permit private standalone submission when atomic conditioning is unavailable.
    Optional,
}

/// Selects the Layer-1 bundle conditioning mode for a triggered exit (`SPEC-14 §3.5`).
///
/// - On Base / Optimism / Arbitrum -> [`BundleConditioningMode::L2SequencerPga`].
/// - On Ethereum L1 Tier-2 Canonical -> [`BundleConditioningMode::L1PrivateStandaloneCredible`]
///   (threat is already sealed canonically).
/// - On Ethereum L1 Tier-0 Unconfirmed:
///   - All fired triggers backrun-safe -> [`BundleConditioningMode::L1AtomicBackrun`]
///     (`[T_threat, T_exit]`, `canRevert: false`, `T_threat` omitted from `revertingTxHashes` /
///     `droppingTxHashes`).
///   - Otherwise, if `frontrun_preservation == FrontrunPreservation::PreservesThreat` ->
///     [`BundleConditioningMode::L1AtomicFrontrunIfPreserving`] (`[T_exit, T_threat]`,
///     `canRevert: false`).
///   - Otherwise, validates 5-point [`verify_standalone_credibility`] before permitting
///     [`BundleConditioningMode::L1PrivateStandaloneCredible`], failing closed with `E9111` if
///     `atomic_requirement == AtomicL1Requirement::Required` and credibility evidence is missing
///     or fails!
///
/// # Errors
///
/// Returns [`SentinelError::AntiBaitCredibilityFailed`] (`E9111`) if `fired_triggers` is empty or
/// a Tier-0 L1 decoy fails atomic conditioning and standalone credibility probes.
pub fn select_l1_bundle_conditioning(
    chain: Chain,
    confirmation_tier: ConfirmationTier,
    fired_triggers: &[FiredTrigger],
    frontrun_preservation: FrontrunPreservation,
    standalone_credibility: Option<&StandaloneCredibilityInput>,
    atomic_requirement: AtomicL1Requirement,
) -> Result<BundleConditioningMode, SentinelError> {
    if fired_triggers.is_empty() {
        return Err(SentinelError::AntiBaitCredibilityFailed(
            "cannot select bundle conditioning with zero fired triggers".to_owned(),
        ));
    }

    if chain != Chain::EthereumMainnet {
        return Ok(BundleConditioningMode::L2SequencerPga);
    }

    if matches!(confirmation_tier, ConfirmationTier::Tier2CanonicalBlock) {
        return Ok(BundleConditioningMode::L1PrivateStandaloneCredible);
    }

    let all_backrun_safe = fired_triggers
        .iter()
        .all(|t| t.class().is_l1_backrun_safe());
    if all_backrun_safe {
        return Ok(BundleConditioningMode::L1AtomicBackrun);
    }

    if matches!(frontrun_preservation, FrontrunPreservation::PreservesThreat) {
        return Ok(BundleConditioningMode::L1AtomicFrontrunIfPreserving);
    }

    match standalone_credibility {
        Some(evidence) => {
            verify_standalone_credibility(evidence)?;
            Ok(BundleConditioningMode::L1PrivateStandaloneCredible)
        }
        None if matches!(atomic_requirement, AtomicL1Requirement::Required) => {
            Err(SentinelError::AntiBaitCredibilityFailed(
                "Tier-0 L1 exit cannot be conditioned atomically and lacks 5-point standalone credibility evidence"
                    .to_owned(),
            ))
        }
        None => Ok(BundleConditioningMode::L1PrivateStandaloneCredible),
    }
}

/// Summary of a synthesized `HpmPostConditionGuardV2::assertPreconditions` opening call
/// (`SPEC-14 §3.5`, selector `0xf04f06a7`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltPreconditionGuard {
    /// Target `HpmPostConditionGuardV2` deployment address.
    pub guard_address: Address,
    /// Deadline bound into `PreconditionBundle.deadline`.
    pub deadline: U256,
    /// Total number of non-empty stateless precondition checks encoded.
    pub total_checks: usize,
    /// Lowering-ready `STATICCALL` invoking `assertPreconditions(PreconditionBundle)`.
    pub call: LoweringCall,
}

/// Assembles an ABI-typed [`PreconditionBundle`] from `fired_triggers` for
/// `HpmPostConditionGuardV2::assertPreconditions` (`0xf04f06a7`, `SPEC-14 §3.5`).
///
/// Fails closed with [`SentinelError::AntiBaitCredibilityFailed`] (`E9111`) if `deadline == 0`
/// or zero on-chain enforceable precondition checks could be synthesized from `fired_triggers`.
///
/// # Errors
///
/// Returns [`SentinelError::AntiBaitCredibilityFailed`] (`E9111`) when the precondition bundle
/// would be empty or lack a non-zero deadline.
pub fn assemble_precondition_bundle(
    deadline: U256,
    fired_triggers: &[FiredTrigger],
) -> Result<PreconditionBundle, SentinelError> {
    if deadline.is_zero() {
        return Err(SentinelError::AntiBaitCredibilityFailed(
            "HpmPostConditionGuardV2 precondition deadline must be non-zero".to_owned(),
        ));
    }

    let mut bundle = PreconditionBundle {
        deadline,
        ..PreconditionBundle::default()
    };
    for trigger in fired_triggers {
        append_trigger_precondition(&mut bundle, trigger)?;
    }

    if precondition_check_count(&bundle) == 0 {
        return Err(SentinelError::AntiBaitCredibilityFailed(
            "could not synthesize any on-chain HpmPostConditionGuardV2 precondition check from fired triggers"
                .to_owned(),
        ));
    }
    Ok(bundle)
}

fn append_trigger_precondition(
    bundle: &mut PreconditionBundle,
    trigger: &FiredTrigger,
) -> Result<(), SentinelError> {
    match trigger {
        FiredTrigger::PoolReserveDrain {
            pool,
            token,
            post_balance,
            ..
        } => {
            bundle
                .erc20BalanceAtMostChecks
                .push(Erc20BalanceAtMostCheck {
                    token: *token,
                    account: *pool,
                    maxBalance: *post_balance,
                });
            Ok(())
        }
        FiredTrigger::VaultSharePriceDrop {
            vault,
            scale_shares,
            post_assets_out,
            ..
        } => {
            bundle
                .erc4626ShareRateAtMostChecks
                .push(Erc4626ShareRateAtMostCheck {
                    vault: *vault,
                    scaleShares: *scale_shares,
                    maxAssetsOut: *post_assets_out,
                });
            Ok(())
        }
        FiredTrigger::ProxyOrAdminMutation { .. } => {
            append_proxy_or_admin_precondition(bundle, trigger)
        }
        FiredTrigger::LendingHealthFactor {
            pool,
            hf_call_data,
            hf_word_offset,
            max_raw_hf,
            ..
        } => {
            if !hf_call_data.is_empty() {
                bundle.staticCallUintLeChecks.push(StaticCallUintLeCheck {
                    target: *pool,
                    callData: Bytes::clone(hf_call_data),
                    wordOffset: *hf_word_offset,
                    maxValue: *max_raw_hf,
                });
            }
            Ok(())
        }
        FiredTrigger::PriceDepegBps {
            spot_call_target,
            spot_call_data,
            spot_word_offset,
            twap_call_target,
            twap_call_data,
            twap_word_offset,
            min_abs_diff,
            ..
        } => {
            if !spot_call_data.is_empty() && !twap_call_data.is_empty() {
                bundle
                    .staticCallIntAbsDiffGeChecks
                    .push(StaticCallIntAbsDiffGeCheck {
                        targetA: *spot_call_target,
                        callA: Bytes::clone(spot_call_data),
                        offA: *spot_word_offset,
                        targetB: *twap_call_target,
                        callB: Bytes::clone(twap_call_data),
                        offB: *twap_word_offset,
                        minAbsDiff: *min_abs_diff,
                    });
            }
            Ok(())
        }
        FiredTrigger::LpRangeCliff { .. } | FiredTrigger::OracleShock { .. } => {
            append_static_range_or_oracle_precondition(bundle, trigger)
        }
    }
}

fn append_proxy_or_admin_precondition(
    bundle: &mut PreconditionBundle,
    trigger: &FiredTrigger,
) -> Result<(), SentinelError> {
    let FiredTrigger::ProxyOrAdminMutation {
        target,
        kind,
        old_codehash,
        new_codehash,
        old_impl,
        new_impl,
        impl_getter_selector,
        ..
    } = trigger
    else {
        return Ok(());
    };

    if old_codehash.is_some_and(|h| h.is_zero()) || new_codehash.is_some_and(|h| h.is_zero()) {
        return Err(SentinelError::AntiBaitCredibilityFailed(format!(
            "zero placeholder codehash on {target} cannot bind GuardV2 precondition"
        )));
    }

    match kind {
        AdminMutationKind::ProxyImplChanged | AdminMutationKind::BeaconImplChanged => {
            if let (Some(old_addr), Some(new_addr), Some(selector)) =
                (*old_impl, *new_impl, *impl_getter_selector)
                && old_addr != new_addr
            {
                let old_u = U256::from_be_slice(old_addr.as_slice());
                let new_u = U256::from_be_slice(new_addr.as_slice());
                let call_data = Bytes::copy_from_slice(&selector);
                if new_u > old_u {
                    bundle.staticCallUintGeChecks.push(StaticCallUintGeCheck {
                        target: *target,
                        callData: call_data,
                        wordOffset: 0,
                        minValue: new_u,
                    });
                } else {
                    bundle.staticCallUintLeChecks.push(StaticCallUintLeCheck {
                        target: *target,
                        callData: call_data,
                        wordOffset: 0,
                        maxValue: new_u,
                    });
                }
            }
            Ok(())
        }
        AdminMutationKind::CodehashDrift
        | AdminMutationKind::SelfDestruct
        | AdminMutationKind::UnexpectedEip7702 => {
            if let Some(expected_old) = *old_codehash {
                if let Some(observed_new) = *new_codehash
                    && observed_new == expected_old
                {
                    return Err(SentinelError::AntiBaitCredibilityFailed(format!(
                        "unchanged runtime codehash on {target} cannot bind CodehashChangedCheck"
                    )));
                }
                bundle.codehashChangedChecks.push(CodehashChangedCheck {
                    target: *target,
                    expectedOldCodehash: expected_old,
                });
            }
            Ok(())
        }
        AdminMutationKind::DiamondFacetCut
        | AdminMutationKind::ProtocolPaused
        | AdminMutationKind::TimelockQueued => Ok(()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OracleScaleRound {
    Down,
    Up,
}

fn scale_e18_to_feed_decimals(
    price_e18: U256,
    feed_decimals: u8,
    round: OracleScaleRound,
) -> Result<U256, SentinelError> {
    if feed_decimals > MAX_ORACLE_FEED_DECIMALS {
        return Err(SentinelError::AntiBaitCredibilityFailed(format!(
            "oracle feed_decimals {feed_decimals} exceeds supported maximum {MAX_ORACLE_FEED_DECIMALS}"
        )));
    }
    if feed_decimals == 18 {
        return Ok(price_e18);
    }
    if feed_decimals < 18 {
        let shift = 18u8.saturating_sub(feed_decimals);
        let factor = pow10_u256(shift).ok_or_else(|| {
            SentinelError::AntiBaitCredibilityFailed("oracle decimal scaling overflow".to_owned())
        })?;
        match round {
            OracleScaleRound::Down => price_e18.checked_div(factor).ok_or_else(|| {
                SentinelError::AntiBaitCredibilityFailed(
                    "oracle decimal scaling division error".to_owned(),
                )
            }),
            OracleScaleRound::Up => hpm_kernel::mul_div_ceil_u256(
                price_e18.into_limbs(),
                U256::from(1u64).into_limbs(),
                factor.into_limbs(),
            )
            .map(U256::from_limbs)
            .map_err(|_| {
                SentinelError::AntiBaitCredibilityFailed(
                    "oracle decimal scaling ceil overflow".to_owned(),
                )
            }),
        }
    } else {
        let shift = feed_decimals.saturating_sub(18);
        let factor = pow10_u256(shift).ok_or_else(|| {
            SentinelError::AntiBaitCredibilityFailed("oracle decimal scaling overflow".to_owned())
        })?;
        price_e18.checked_mul(factor).ok_or_else(|| {
            SentinelError::AntiBaitCredibilityFailed(
                "oracle native threshold scaling overflow".to_owned(),
            )
        })
    }
}

fn append_static_range_or_oracle_precondition(
    bundle: &mut PreconditionBundle,
    trigger: &FiredTrigger,
) -> Result<(), SentinelError> {
    match trigger {
        FiredTrigger::LpRangeCliff {
            breached_lower,
            state_call_target,
            state_call_data,
            metric_word_offset,
            observed_metric_word,
            ..
        } if !state_call_data.is_empty() => {
            if *breached_lower {
                bundle.staticCallUintLeChecks.push(StaticCallUintLeCheck {
                    target: *state_call_target,
                    callData: Bytes::clone(state_call_data),
                    wordOffset: *metric_word_offset,
                    maxValue: *observed_metric_word,
                });
            } else {
                bundle.staticCallUintGeChecks.push(StaticCallUintGeCheck {
                    target: *state_call_target,
                    callData: Bytes::clone(state_call_data),
                    wordOffset: *metric_word_offset,
                    minValue: *observed_metric_word,
                });
            }
            Ok(())
        }
        FiredTrigger::OracleShock {
            oracle,
            old_price_e18,
            new_price_e18,
            price_jump_tripped,
            price_call_data,
            price_word_offset,
            feed_decimals,
            updated_at_word_offset,
            max_stale_timestamp_secs,
            ..
        } if !price_call_data.is_empty() => {
            if *price_jump_tripped {
                if *new_price_e18 <= *old_price_e18 {
                    let native_max = scale_e18_to_feed_decimals(
                        *new_price_e18,
                        *feed_decimals,
                        OracleScaleRound::Down,
                    )?;
                    bundle.staticCallUintLeChecks.push(StaticCallUintLeCheck {
                        target: *oracle,
                        callData: Bytes::clone(price_call_data),
                        wordOffset: *price_word_offset,
                        maxValue: native_max,
                    });
                } else {
                    let native_min = scale_e18_to_feed_decimals(
                        *new_price_e18,
                        *feed_decimals,
                        OracleScaleRound::Up,
                    )?;
                    bundle.staticCallUintGeChecks.push(StaticCallUintGeCheck {
                        target: *oracle,
                        callData: Bytes::clone(price_call_data),
                        wordOffset: *price_word_offset,
                        minValue: native_min,
                    });
                }
            }
            if let Some(max_stale_ts) = *max_stale_timestamp_secs {
                let ts_offset = updated_at_word_offset.unwrap_or(3);
                bundle.staticCallUintLeChecks.push(StaticCallUintLeCheck {
                    target: *oracle,
                    callData: Bytes::clone(price_call_data),
                    wordOffset: ts_offset,
                    maxValue: U256::from(max_stale_ts),
                });
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Counts total stateless checks inside a [`PreconditionBundle`].
#[must_use]
pub const fn precondition_check_count(bundle: &PreconditionBundle) -> usize {
    bundle
        .codehashChangedChecks
        .len()
        .saturating_add(bundle.erc20BalanceAtMostChecks.len())
        .saturating_add(bundle.erc4626ShareRateAtMostChecks.len())
        .saturating_add(bundle.staticCallUintLeChecks.len())
        .saturating_add(bundle.staticCallUintGeChecks.len())
        .saturating_add(bundle.staticCallIntAbsDiffGeChecks.len())
}

/// Synthesizes a lowering-ready [`BuiltPreconditionGuard`] invoking
/// `HpmPostConditionGuardV2::assertPreconditions(PreconditionBundle)` (`0xf04f06a7`, zero clones).
///
/// Defaults `guard_v2_address` to canonical CREATE2 [`HPM_POST_CONDITION_GUARD_V2_ADDRESS`].
///
/// # Errors
///
/// Returns [`SentinelError::AntiBaitCredibilityFailed`] (`E9111`) if `deadline == 0` or zero
/// enforceable precondition checks can be built from `fired_triggers`.
pub fn build_trigger_precondition_call(
    guard_v2_address: Option<Address>,
    deadline: U256,
    fired_triggers: &[FiredTrigger],
) -> Result<BuiltPreconditionGuard, SentinelError> {
    let guard_address = guard_v2_address.unwrap_or(HPM_POST_CONDITION_GUARD_V2_ADDRESS);
    let bundle = assemble_precondition_bundle(deadline, fired_triggers)?;
    let total_checks = precondition_check_count(&bundle);
    let call = build_assert_preconditions_call(guard_address, bundle);
    Ok(BuiltPreconditionGuard {
        guard_address,
        deadline,
        total_checks,
        call,
    })
}

/// Returns the Layer-3 confirmation-tier safety multiplier `M_tier_bps` (`30_000` / `15_000` /
/// `11_500` defaults) configured on `economics`.
#[must_use]
pub const fn tier_safety_multiplier_bps(
    economics: &ProtectEconomics,
    tier: ConfirmationTier,
) -> u32 {
    economics.safety_mult_bps(tier)
}

/// Selects the Layer-3 partial vs full unwind percentage in basis points (`1..=10_000`,
/// `SPEC-14 §3.5`).
///
/// - On `Tier0UnconfirmedMempool`: defaults to `ladder.tier0_unconfirmed_default_pct_bps` (`50%`),
///   escalating to `10_000` (`100%`) whenever proven `delta_loss_bps >= ladder.tier0_severe_full_exit_loss_bps`
///   or a [`TriggerClass::ProxyOrAdminMutation`] (codehash drift / proxy upgrade / pause) fired.
/// - On `Tier1SequencerPreconf` or `Tier2CanonicalBlock`: returns `ladder.tier1_and_tier2_pct_bps`
///   (`100%`).
#[must_use]
pub fn select_unwind_pct_bps(
    ladder: &ActionLadderConfig,
    tier: ConfirmationTier,
    delta_loss_bps: u16,
    fired_triggers: &[FiredTrigger],
) -> u16 {
    let full_bps = u16::try_from(BPS_DENOMINATOR).unwrap_or(10_000);
    match tier {
        ConfirmationTier::Tier0UnconfirmedMempool => {
            let has_structural_mutation = fired_triggers
                .iter()
                .any(|t| matches!(t.class(), TriggerClass::ProxyOrAdminMutation));
            if has_structural_mutation || delta_loss_bps >= ladder.tier0_severe_full_exit_loss_bps {
                full_bps
            } else {
                ladder.tier0_unconfirmed_default_pct_bps
            }
        }
        ConfirmationTier::Tier1SequencerPreconf | ConfirmationTier::Tier2CanonicalBlock => {
            ladder.tier1_and_tier2_pct_bps
        }
    }
}

/// Monotonic safety direction for Layer-4 re-entry hysteresis evaluation (`SPEC-14 §3.5`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary metric safety monotonicity direction"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HysteresisDirection {
    /// Higher metric values are strictly safer (e.g., lending health factor).
    HigherIsSafer,
    /// Lower metric values are strictly safer (e.g., drain / depeg / share-drop bps).
    LowerIsSafer,
}

/// Layer-4 hysteresis gate ensuring re-entry thresholds are strictly safer than exit thresholds
/// by at least `hysteresis_margin_bps` (`SPEC-14 §3.5`).
#[must_use]
pub fn hysteresis_allows_reentry(
    exit_threshold_bps: u32,
    current_metric_bps: u32,
    hysteresis_margin_bps: u16,
    direction: HysteresisDirection,
) -> bool {
    let margin = u32::from(hysteresis_margin_bps);
    match direction {
        HysteresisDirection::HigherIsSafer => {
            current_metric_bps >= exit_threshold_bps.saturating_add(margin)
        }
        HysteresisDirection::LowerIsSafer => {
            current_metric_bps.saturating_add(margin) <= exit_threshold_bps
        }
    }
}

/// Recorded Layer-4 protection cost entry persisted for rolling 24-hour budget enforcement and
/// canonical reorg rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GriefingCostCharge {
    /// Protected position identifier.
    pub position_key: B256,
    /// Canonical block height at which the exit intent was emitted.
    pub block_number: u64,
    /// Unix timestamp in seconds when the exit intent was emitted.
    pub timestamp_secs: u64,
    /// All-in exit cost (`C_total`) charged against the rolling 24-hour budget.
    pub cost_base: U256,
}

/// Tracks whether `PositionChargeBucket::total_cost` is an exact mathematical sum (`<= U256::MAX`)
/// or has saturated above `U256::MAX`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SumState {
    #[default]
    Exact,
    Saturated,
}

/// Per-position sliding-window charge bucket maintaining O(1) cooldown, 24-hour cumulative
/// protection spend, and amortized O(1) monotonic prune/rollback metadata with bit-exact
/// `U256::MAX` saturation semantics.
#[derive(Clone, Debug)]
struct PositionChargeBucket {
    total_cost: U256,
    min_timestamp: u64,
    max_timestamp: u64,
    max_block: u64,
    sum_state: SumState,
    monotonic_ts: bool,
    monotonic_block: bool,
    entries: VecDeque<GriefingCostCharge>,
}

impl Default for PositionChargeBucket {
    fn default() -> Self {
        Self {
            total_cost: U256::ZERO,
            min_timestamp: 0,
            max_timestamp: 0,
            max_block: 0,
            sum_state: SumState::Exact,
            monotonic_ts: true,
            monotonic_block: true,
            entries: VecDeque::new(),
        }
    }
}

impl PositionChargeBucket {
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn iter(&self) -> std::collections::vec_deque::Iter<'_, GriefingCostCharge> {
        self.entries.iter()
    }

    fn max_timestamp(&self) -> Option<u64> {
        if self.entries.is_empty() {
            None
        } else {
            Some(self.max_timestamp)
        }
    }

    const fn reset_empty(&mut self) {
        self.total_cost = U256::ZERO;
        self.sum_state = SumState::Exact;
        self.min_timestamp = 0;
        self.max_timestamp = 0;
        self.max_block = 0;
        self.monotonic_ts = true;
        self.monotonic_block = true;
    }

    fn push_first(&mut self, charge: GriefingCostCharge) {
        self.entries.push_back(charge);
        self.total_cost = charge.cost_base;
        self.sum_state = SumState::Exact;
        self.min_timestamp = charge.timestamp_secs;
        self.max_timestamp = charge.timestamp_secs;
        self.max_block = charge.block_number;
        self.monotonic_ts = true;
        self.monotonic_block = true;
    }

    fn add_to_sum(&mut self, cost_base: U256) {
        if self.sum_state == SumState::Saturated {
            return;
        }
        if let Some(sum) = self.total_cost.checked_add(cost_base) {
            self.total_cost = sum;
        } else {
            self.total_cost = U256::MAX;
            self.sum_state = SumState::Saturated;
        }
    }

    fn push_entry(&mut self, charge: GriefingCostCharge) {
        if self.entries.is_empty() {
            self.push_first(charge);
            return;
        }
        if let Some(back) = self.entries.back() {
            if charge.timestamp_secs < back.timestamp_secs {
                self.monotonic_ts = false;
            }
            if charge.block_number < back.block_number {
                self.monotonic_block = false;
            }
        }
        self.entries.push_back(charge);
        self.min_timestamp = self.min_timestamp.min(charge.timestamp_secs);
        self.max_timestamp = self.max_timestamp.max(charge.timestamp_secs);
        self.max_block = self.max_block.max(charge.block_number);
        self.add_to_sum(charge.cost_base);
    }

    fn spent_24h_base(&self, now_secs: u64) -> U256 {
        if self.entries.is_empty() {
            return U256::ZERO;
        }
        if now_secs.saturating_sub(self.min_timestamp) < GRIEFING_BUDGET_WINDOW_SECS {
            return self.total_cost;
        }
        if now_secs.saturating_sub(self.max_timestamp) >= GRIEFING_BUDGET_WINDOW_SECS {
            return U256::ZERO;
        }
        if self.monotonic_ts {
            return self.spent_24h_monotonic(now_secs);
        }
        let mut total = U256::ZERO;
        for charge in &self.entries {
            if now_secs.saturating_sub(charge.timestamp_secs) < GRIEFING_BUDGET_WINDOW_SECS {
                total = total.saturating_add(charge.cost_base);
                if total == U256::MAX {
                    break;
                }
            }
        }
        total
    }

    fn partition_point_expired(&self, now_secs: u64) -> usize {
        let is_expired = |c: &GriefingCostCharge| {
            now_secs.saturating_sub(c.timestamp_secs) >= GRIEFING_BUDGET_WINDOW_SECS
        };
        let (front, back) = self.entries.as_slices();
        if front.is_empty() {
            return back.partition_point(is_expired);
        }
        if front.last().is_some_and(is_expired) {
            front.len().saturating_add(back.partition_point(is_expired))
        } else {
            front.partition_point(is_expired)
        }
    }

    fn spent_24h_monotonic(&self, now_secs: u64) -> U256 {
        // Common live-chain case: only a handful of entries at the front expired since the last
        // `record_charge`. Summing a tiny front prefix avoids random binary-search probes across
        // large deques while keeping worst-case queries O(log N + min(expired, live)).
        const SMALL_EXPIRED_PREFIX_LIMIT: usize = 8;
        if self.sum_state == SumState::Exact {
            let mut expired_sum = U256::ZERO;
            for (checked, charge) in self.entries.iter().enumerate() {
                if now_secs.saturating_sub(charge.timestamp_secs) < GRIEFING_BUDGET_WINDOW_SECS {
                    return self.total_cost.saturating_sub(expired_sum);
                }
                expired_sum = expired_sum.saturating_add(charge.cost_base);
                if checked.saturating_add(1) == SMALL_EXPIRED_PREFIX_LIMIT {
                    break;
                }
            }
        }

        let first_live = self.partition_point_expired(now_secs);
        let live_count = self.entries.len().saturating_sub(first_live);
        let (front, back) = self.entries.as_slices();
        if self.sum_state == SumState::Exact && first_live < live_count {
            let mut expired_sum = U256::ZERO;
            let front_take = first_live.min(front.len());
            if let Some(slice) = front.get(..front_take) {
                for charge in slice {
                    expired_sum = expired_sum.saturating_add(charge.cost_base);
                }
            }
            let back_take = first_live.saturating_sub(front_take);
            if let Some(slice) = back.get(..back_take) {
                for charge in slice {
                    expired_sum = expired_sum.saturating_add(charge.cost_base);
                }
            }
            return self.total_cost.saturating_sub(expired_sum);
        }

        let mut total = U256::ZERO;
        if let Some(front_tail) = front.get(first_live..) {
            for charge in front_tail {
                total = total.saturating_add(charge.cost_base);
                if total == U256::MAX {
                    return total;
                }
            }
            for charge in back {
                total = total.saturating_add(charge.cost_base);
                if total == U256::MAX {
                    return total;
                }
            }
        } else if let Some(back_tail) = back.get(first_live.saturating_sub(front.len())..) {
            for charge in back_tail {
                total = total.saturating_add(charge.cost_base);
                if total == U256::MAX {
                    return total;
                }
            }
        }
        total
    }

    fn record_charge(&mut self, charge: GriefingCostCharge) {
        if self.entries.is_empty() {
            self.push_first(charge);
            return;
        }
        let now_secs = charge.timestamp_secs;
        if now_secs.saturating_sub(self.max_timestamp) >= GRIEFING_BUDGET_WINDOW_SECS {
            self.entries.clear();
            self.push_first(charge);
            return;
        }
        if now_secs.saturating_sub(self.min_timestamp) < GRIEFING_BUDGET_WINDOW_SECS {
            self.push_entry(charge);
            return;
        }
        if self.monotonic_ts {
            self.prune_front_and_push(charge);
        } else {
            self.entries.retain(|c| {
                now_secs.saturating_sub(c.timestamp_secs) < GRIEFING_BUDGET_WINDOW_SECS
            });
            self.entries.push_back(charge);
            self.recompute_all_stats();
        }
    }

    fn prune_front_and_push(&mut self, charge: GriefingCostCharge) {
        let now_secs = charge.timestamp_secs;
        let mut needs_recompute_sum = false;
        let mut needs_recompute_block = false;
        while let Some(front) = self.entries.front() {
            if now_secs.saturating_sub(front.timestamp_secs) < GRIEFING_BUDGET_WINDOW_SECS {
                break;
            }
            if let Some(removed) = self.entries.pop_front() {
                match self.sum_state {
                    SumState::Exact => {
                        self.total_cost = self.total_cost.saturating_sub(removed.cost_base);
                    }
                    SumState::Saturated => {
                        if !removed.cost_base.is_zero() {
                            needs_recompute_sum = true;
                        }
                    }
                }
                if !self.monotonic_block && removed.block_number == self.max_block {
                    needs_recompute_block = true;
                }
            }
        }

        if self.entries.is_empty() {
            self.push_first(charge);
            return;
        }

        if let Some(front) = self.entries.front() {
            self.min_timestamp = front.timestamp_secs;
        }
        if let Some(back) = self.entries.back() {
            if charge.timestamp_secs < back.timestamp_secs {
                self.monotonic_ts = false;
            }
            if charge.block_number < back.block_number {
                self.monotonic_block = false;
            }
        }
        self.entries.push_back(charge);

        self.min_timestamp = self.min_timestamp.min(charge.timestamp_secs);
        self.max_timestamp = self.max_timestamp.max(charge.timestamp_secs);
        if needs_recompute_block {
            self.recompute_block_stats();
        } else {
            self.max_block = self.max_block.max(charge.block_number);
        }
        if needs_recompute_sum {
            self.recompute_sum();
        } else {
            self.add_to_sum(charge.cost_base);
        }
    }

    fn rollback_above(&mut self, reverted_to_block: u64) -> usize {
        if self.entries.is_empty() || self.max_block <= reverted_to_block {
            return 0;
        }
        if self.monotonic_block {
            if self
                .entries
                .front()
                .is_some_and(|front| front.block_number > reverted_to_block)
            {
                let removed = self.entries.len();
                self.entries.clear();
                self.reset_empty();
                return removed;
            }
            return self.rollback_back_monotonic(reverted_to_block);
        }
        let before = self.entries.len();
        self.entries.retain(|c| c.block_number <= reverted_to_block);
        let removed = before.saturating_sub(self.entries.len());
        if removed > 0 {
            self.recompute_all_stats();
        }
        removed
    }

    fn rollback_back_monotonic(&mut self, reverted_to_block: u64) -> usize {
        let mut removed: usize = 0;
        let mut needs_recompute_sum = false;
        let mut needs_recompute_ts = false;
        while let Some(back) = self.entries.back() {
            if back.block_number <= reverted_to_block {
                break;
            }
            if let Some(popped) = self.entries.pop_back() {
                removed = removed.saturating_add(1);
                match self.sum_state {
                    SumState::Exact => {
                        self.total_cost = self.total_cost.saturating_sub(popped.cost_base);
                    }
                    SumState::Saturated => {
                        if !popped.cost_base.is_zero() {
                            needs_recompute_sum = true;
                        }
                    }
                }
                if !self.monotonic_ts
                    && (popped.timestamp_secs == self.min_timestamp
                        || popped.timestamp_secs == self.max_timestamp)
                {
                    needs_recompute_ts = true;
                }
            }
        }

        if self.entries.is_empty() {
            self.reset_empty();
            return removed;
        }
        if let Some(back) = self.entries.back() {
            self.max_block = back.block_number;
            if self.monotonic_ts {
                self.max_timestamp = back.timestamp_secs;
            }
        }
        if needs_recompute_ts {
            self.recompute_ts_stats();
        }
        if needs_recompute_sum {
            self.recompute_sum();
        }
        removed
    }

    fn recompute_sum(&mut self) {
        let mut total = U256::ZERO;
        let mut state = SumState::Exact;
        for charge in &self.entries {
            if let Some(sum) = total.checked_add(charge.cost_base) {
                total = sum;
            } else {
                total = U256::MAX;
                state = SumState::Saturated;
                break;
            }
        }
        self.total_cost = total;
        self.sum_state = state;
    }

    fn recompute_block_stats(&mut self) {
        let mut iter = self.entries.iter();
        let Some(first) = iter.next() else {
            self.reset_empty();
            return;
        };
        let mut max_block = first.block_number;
        let mut prev_block = first.block_number;
        let mut monotonic_block = true;
        for charge in iter {
            if charge.block_number < prev_block {
                monotonic_block = false;
            }
            max_block = max_block.max(charge.block_number);
            prev_block = charge.block_number;
        }
        self.max_block = max_block;
        self.monotonic_block = monotonic_block;
    }

    fn recompute_ts_stats(&mut self) {
        let mut iter = self.entries.iter();
        let Some(first) = iter.next() else {
            self.reset_empty();
            return;
        };
        let mut min_ts = first.timestamp_secs;
        let mut max_ts = first.timestamp_secs;
        let mut prev_ts = first.timestamp_secs;
        let mut monotonic_ts = true;
        for charge in iter {
            if charge.timestamp_secs < prev_ts {
                monotonic_ts = false;
            }
            min_ts = min_ts.min(charge.timestamp_secs);
            max_ts = max_ts.max(charge.timestamp_secs);
            prev_ts = charge.timestamp_secs;
        }
        self.min_timestamp = min_ts;
        self.max_timestamp = max_ts;
        self.monotonic_ts = monotonic_ts;
    }

    fn recompute_all_stats(&mut self) {
        let mut iter = self.entries.iter();
        let Some(first) = iter.next() else {
            self.reset_empty();
            return;
        };
        let mut total = first.cost_base;
        let mut sum_state = SumState::Exact;
        let mut min_ts = first.timestamp_secs;
        let mut max_ts = first.timestamp_secs;
        let mut prev_ts = first.timestamp_secs;
        let mut monotonic_ts = true;
        let mut max_block = first.block_number;
        let mut prev_block = first.block_number;
        let mut monotonic_block = true;

        for charge in iter {
            if sum_state == SumState::Exact {
                if let Some(sum) = total.checked_add(charge.cost_base) {
                    total = sum;
                } else {
                    total = U256::MAX;
                    sum_state = SumState::Saturated;
                }
            }
            if charge.timestamp_secs < prev_ts {
                monotonic_ts = false;
            }
            min_ts = min_ts.min(charge.timestamp_secs);
            max_ts = max_ts.max(charge.timestamp_secs);
            prev_ts = charge.timestamp_secs;

            if charge.block_number < prev_block {
                monotonic_block = false;
            }
            max_block = max_block.max(charge.block_number);
            prev_block = charge.block_number;
        }

        self.total_cost = total;
        self.sum_state = sum_state;
        self.min_timestamp = min_ts;
        self.max_timestamp = max_ts;
        self.max_block = max_block;
        self.monotonic_ts = monotonic_ts;
        self.monotonic_block = monotonic_block;
    }
}

/// Position count threshold above which [`AntiGriefingLedger`] promotes its contiguous
/// `(max_block, pos)` rollback trail index so reorg rollbacks scale as `O(K)` instead of `O(P)`.
const ROLLBACK_INDEX_PROMOTE_THRESHOLD: usize = 32;

/// Hysteresis threshold at or below which [`AntiGriefingLedger`] releases its rollback index after
/// a deep reorg shrinks the active position set.
const ROLLBACK_INDEX_DEMOTE_THRESHOLD: usize = 16;

/// Maximum unsorted out-of-order / post-reorg survivor tail length before folding back into the
/// sorted contiguous trail.
const ROLLBACK_UNSORTED_TAIL_LIMIT: usize = 64;

#[derive(Clone, Debug, Default)]
struct RollbackTrailIndex {
    /// Contiguous `(block, position_key)` trail maintained in ascending `block` order.
    sorted_trail: Vec<(u64, B256)>,
    /// Bounded unsorted tail for out-of-order updates and post-reorg survivors (`<= 64` entries).
    unsorted_tail: Vec<(u64, B256)>,
}

/// Layer-4 stateful anti-griefing ledger enforcing per-position cooldowns, rolling 24-hour
/// cumulative protection cost caps (`E9112`), and reorg rollback (`SPEC-14 §3.5`).
#[derive(Clone, Debug, Default)]
pub struct AntiGriefingLedger {
    charges_by_position: HashMap<B256, PositionChargeBucket>,
    /// Exact maximum `block_number` across all active buckets (`0` when empty), enabling `O(1)`
    /// no-op reorg checks.
    global_max_block: u64,
    /// Lazily promoted contiguous `(bucket.max_block, position_key)` rollback trail active
    /// whenever `charges_by_position.len() > ROLLBACK_INDEX_PROMOTE_THRESHOLD`. May hold stale
    /// entries skipped on pop/sync and compacted in `O(P log P)` whenever total entries exceed
    /// `charges_by_position.len() * 2 + 64`.
    positions_by_max_block: Option<RollbackTrailIndex>,
}

impl AntiGriefingLedger {
    /// Creates an empty [`AntiGriefingLedger`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Rehydrates the ledger from persisted [`GriefingCostCharge`] records (e.g., on restart from
    /// `sentinel_state.redb`).
    #[must_use]
    pub fn from_charges(charges: impl IntoIterator<Item = GriefingCostCharge>) -> Self {
        let mut ledger = Self::new();
        for charge in charges {
            let block_number = charge.block_number;
            ledger
                .charges_by_position
                .entry(charge.position_key)
                .or_default()
                .push_entry(charge);
            ledger.global_max_block = ledger.global_max_block.max(block_number);
        }
        if ledger.charges_by_position.len() > ROLLBACK_INDEX_PROMOTE_THRESHOLD {
            ledger.build_rollback_index();
        }
        ledger
    }

    fn build_rollback_index(&mut self) {
        let len = self.charges_by_position.len();
        let cap = len.saturating_add(len / 4).saturating_add(64);
        let mut sorted_trail = Vec::with_capacity(cap);
        let mut global_max: u64 = 0;
        for (&position_key, bucket) in &self.charges_by_position {
            global_max = global_max.max(bucket.max_block);
            sorted_trail.push((bucket.max_block, position_key));
        }
        sorted_trail.sort_unstable_by_key(|&(block, _)| block);
        self.global_max_block = global_max;
        self.positions_by_max_block = Some(RollbackTrailIndex {
            sorted_trail,
            unsorted_tail: Vec::new(),
        });
    }

    fn maybe_compact_rollback_index(&mut self) {
        let total_limit = self
            .charges_by_position
            .len()
            .saturating_mul(2)
            .saturating_add(64);
        let needs_compact = self.positions_by_max_block.as_ref().is_some_and(|index| {
            index.unsorted_tail.len() > ROLLBACK_UNSORTED_TAIL_LIMIT
                || index
                    .sorted_trail
                    .len()
                    .saturating_add(index.unsorted_tail.len())
                    > total_limit
        });
        if needs_compact {
            self.build_rollback_index();
        }
    }

    fn push_rollback_entry(index: &mut RollbackTrailIndex, block: u64, position_key: B256) {
        if index
            .sorted_trail
            .last()
            .is_none_or(|&(last_block, _)| block >= last_block)
        {
            index.sorted_trail.push((block, position_key));
        } else {
            index.unsorted_tail.push((block, position_key));
        }
    }

    fn sync_global_max_block(&mut self) {
        if let Some(index) = self.positions_by_max_block.as_mut() {
            let mut max_block: u64 = 0;
            while let Some(&(block, position_key)) = index.sorted_trail.last() {
                if self
                    .charges_by_position
                    .get(&position_key)
                    .is_some_and(|bucket| bucket.max_block == block)
                {
                    max_block = block;
                    break;
                }
                let _ = index.sorted_trail.pop();
            }
            index.unsorted_tail.retain(|&(block, position_key)| {
                let live = self
                    .charges_by_position
                    .get(&position_key)
                    .is_some_and(|bucket| bucket.max_block == block);
                if live {
                    max_block = max_block.max(block);
                }
                live
            });
            self.global_max_block = max_block;
            return;
        }
        self.global_max_block = self
            .charges_by_position
            .values()
            .map(|bucket| bucket.max_block)
            .max()
            .unwrap_or(0);
    }

    /// Checks whether `position_key` has satisfied its per-position exit cooldown (`cooldown_secs`).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::AntiBaitCredibilityFailed`] (`E9111`) if `now_secs` is still
    /// inside the cooldown window of the most recent recorded exit.
    pub fn check_cooldown(
        &self,
        position_key: B256,
        now_secs: u64,
        cooldown_secs: u64,
    ) -> Result<(), SentinelError> {
        if cooldown_secs == 0 {
            return Ok(());
        }
        let Some(bucket) = self.charges_by_position.get(&position_key) else {
            return Ok(());
        };
        if let Some(prev_ts) = bucket.max_timestamp()
            && now_secs.saturating_sub(prev_ts) < cooldown_secs
        {
            return Err(SentinelError::AntiBaitCredibilityFailed(format!(
                "position {position_key} is in exit cooldown ({}s elapsed < {cooldown_secs}s)",
                now_secs.saturating_sub(prev_ts)
            )));
        }
        Ok(())
    }

    /// Computes cumulative trailing 24-hour protection cost for `position_key` at `now_secs`.
    #[must_use]
    pub fn spent_24h_base(&self, position_key: B256, now_secs: u64) -> U256 {
        let Some(bucket) = self.charges_by_position.get(&position_key) else {
            return U256::ZERO;
        };
        bucket.spent_24h_base(now_secs)
    }

    /// Checks whether adding `next_cost_base` would exceed `max_protection_cost_bps_per_24h` of
    /// `v_pre_base` via `hpm_kernel::griefing_budget_exceeded` (`SPEC-14 §3.5`, `E9112`).
    ///
    /// Returns the current trailing 24-hour spend on success.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::GriefingBudgetExhausted`] (`E9112`) if the rolling cap would be
    /// exceeded, or [`SentinelError::KernelMath`] on invalid `max_bps > 10_000`.
    pub fn check_24h_griefing_budget(
        &self,
        position_key: B256,
        now_secs: u64,
        v_pre_base: U256,
        next_cost_base: U256,
        max_bps: u16,
    ) -> Result<U256, SentinelError> {
        let spent_24h = self.spent_24h_base(position_key, now_secs);
        let exceeded = griefing_budget_exceeded(
            v_pre_base.into_limbs(),
            spent_24h.into_limbs(),
            next_cost_base.into_limbs(),
            max_bps,
        )?;
        if exceeded {
            return Err(SentinelError::GriefingBudgetExhausted {
                position_key,
                spent_24h_base: spent_24h,
                next_cost_base,
                max_bps,
            });
        }
        Ok(spent_24h)
    }

    /// Records a newly emitted protection exit charge and prunes records older than 24 hours.
    pub fn record_charge(&mut self, charge: GriefingCostCharge) {
        let position_key = charge.position_key;
        match self.charges_by_position.entry(position_key) {
            hashbrown::hash_map::Entry::Occupied(mut occupied) => {
                let bucket = occupied.get_mut();
                let old_max = bucket.max_block;
                bucket.record_charge(charge);
                let new_max = bucket.max_block;
                if new_max != old_max {
                    if let Some(index) = self.positions_by_max_block.as_mut() {
                        Self::push_rollback_entry(index, new_max, position_key);
                    }
                    if new_max >= self.global_max_block {
                        self.global_max_block = new_max;
                    } else if old_max == self.global_max_block {
                        self.sync_global_max_block();
                    }
                    self.maybe_compact_rollback_index();
                }
            }
            hashbrown::hash_map::Entry::Vacant(vacant) => {
                let mut bucket = PositionChargeBucket::default();
                bucket.record_charge(charge);
                let new_max = bucket.max_block;
                vacant.insert(bucket);
                self.global_max_block = self.global_max_block.max(new_max);
                if let Some(index) = self.positions_by_max_block.as_mut() {
                    Self::push_rollback_entry(index, new_max, position_key);
                    self.maybe_compact_rollback_index();
                } else if self.charges_by_position.len() > ROLLBACK_INDEX_PROMOTE_THRESHOLD {
                    self.build_rollback_index();
                }
            }
        }
    }

    /// Rolls back all recorded charges belonging to orphaned canonical blocks strictly above
    /// `reverted_to_block` after a chain reorg or revert.
    pub fn rollback_orphaned_blocks(&mut self, reverted_to_block: u64) -> usize {
        if self.charges_by_position.is_empty() || reverted_to_block >= self.global_max_block {
            return 0;
        }

        if let Some(mut index) = self.positions_by_max_block.take() {
            let mut removed: usize = 0;

            let mut tail_idx: usize = 0;
            while tail_idx < index.unsorted_tail.len() {
                let Some(&(block, position_key)) = index.unsorted_tail.get(tail_idx) else {
                    break;
                };
                if block <= reverted_to_block {
                    tail_idx = tail_idx.saturating_add(1);
                    continue;
                }
                let _ = index.unsorted_tail.swap_remove(tail_idx);
                if let hashbrown::hash_map::Entry::Occupied(mut occupied) =
                    self.charges_by_position.entry(position_key)
                {
                    let bucket = occupied.get_mut();
                    if bucket.max_block != block {
                        continue;
                    }
                    removed = removed.saturating_add(bucket.rollback_above(reverted_to_block));
                    if bucket.is_empty() {
                        occupied.remove();
                    } else {
                        index.unsorted_tail.push((bucket.max_block, position_key));
                    }
                }
            }

            while let Some(&(block, position_key)) = index.sorted_trail.last() {
                if block <= reverted_to_block {
                    break;
                }
                let _ = index.sorted_trail.pop();
                if let hashbrown::hash_map::Entry::Occupied(mut occupied) =
                    self.charges_by_position.entry(position_key)
                {
                    let bucket = occupied.get_mut();
                    if bucket.max_block != block {
                        continue;
                    }
                    removed = removed.saturating_add(bucket.rollback_above(reverted_to_block));
                    if bucket.is_empty() {
                        occupied.remove();
                    } else {
                        index.unsorted_tail.push((bucket.max_block, position_key));
                    }
                }
            }

            if self.charges_by_position.len() > ROLLBACK_INDEX_DEMOTE_THRESHOLD {
                self.positions_by_max_block = Some(index);
                self.sync_global_max_block();
                self.maybe_compact_rollback_index();
            } else {
                self.sync_global_max_block();
            }
            return removed;
        }

        let mut removed: usize = 0;
        let mut new_global_max: u64 = 0;
        self.charges_by_position.retain(|_, bucket| {
            removed = removed.saturating_add(bucket.rollback_above(reverted_to_block));
            if bucket.is_empty() {
                false
            } else {
                new_global_max = new_global_max.max(bucket.max_block);
                true
            }
        });
        self.global_max_block = new_global_max;
        removed
    }

    /// Iterates over all active recorded charges across all positions.
    pub fn all_charges(&self) -> impl Iterator<Item = &GriefingCostCharge> {
        self.charges_by_position
            .values()
            .flat_map(PositionChargeBucket::iter)
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;
    use alloy_sol_types::SolCall;
    use hpm_domain::DiagCode;
    use hpm_lowering::guard::assertPreconditionsCall;

    use super::*;
    use crate::simulator::AdminMutationKind;

    fn sample_credibility() -> StandaloneCredibilityInput {
        StandaloneCredibilityInput {
            tx_succeeded_counterfactually: true,
            gas_used: 180_000,
            effective_gas_price_wei: 35_000_000_000,
            block_base_fee_wei: 30_000_000_000,
            gas_cost_base: U256::from(25_000_000u64), // $25
            min_credible_gas_cost_base: U256::from(10_000_000u64),
            sender_balance_wei: U256::from(5_000_000_000_000_000_000u128),
            sender_required_upfront_wei: U256::from(1_000_000_000_000_000_000u128),
            expected_sender_nonce: 42,
            tx_nonce: 42,
            coinbase_probe: CoinbaseBaitProbeStatus::PassedConsistent,
            suspicious_self_refund_bait: false,
        }
    }

    #[test]
    fn standalone_credibility_suppresses_all_five_bait_vectors_with_e9111() {
        verify_standalone_credibility(&sample_credibility()).expect("credible tx passes");

        let mut reverted = sample_credibility();
        reverted.tx_succeeded_counterfactually = false;
        assert_eq!(
            verify_standalone_credibility(&reverted)
                .expect_err("reverted decoy")
                .diag_code(),
            DiagCode::E9111
        );

        let mut zero_gas = sample_credibility();
        zero_gas.effective_gas_price_wei = 0;
        assert_eq!(
            verify_standalone_credibility(&zero_gas)
                .expect_err("zero gas decoy")
                .diag_code(),
            DiagCode::E9111
        );

        let mut future_nonce = sample_credibility();
        future_nonce.tx_nonce = 99;
        assert_eq!(
            verify_standalone_credibility(&future_nonce)
                .expect_err("future nonce decoy")
                .diag_code(),
            DiagCode::E9111
        );

        let mut coinbase_bait = sample_credibility();
        coinbase_bait.coinbase_probe = CoinbaseBaitProbeStatus::DivergedBaitDetected;
        assert_eq!(
            verify_standalone_credibility(&coinbase_bait)
                .expect_err("coinbase bait")
                .diag_code(),
            DiagCode::E9111
        );

        let mut self_refund = sample_credibility();
        self_refund.suspicious_self_refund_bait = true;
        assert_eq!(
            verify_standalone_credibility(&self_refund)
                .expect_err("self-refund bait")
                .diag_code(),
            DiagCode::E9111
        );
    }

    #[test]
    fn guard_v2_precondition_call_encodes_selector_0xf04f06a7_and_round_trips_abi() {
        let pool = address!("0x1111111111111111111111111111111111111111");
        let token = address!("0x2222222222222222222222222222222222222222");
        let vault = address!("0x3333333333333333333333333333333333333333");
        let proxy = address!("0x4444444444444444444444444444444444444444");
        let triggers = vec![
            FiredTrigger::PoolReserveDrain {
                pool,
                token,
                pre_balance: U256::from(10_000u64),
                post_balance: U256::from(7_000u64),
                observed_drain_bps: 3_000,
                threshold_bps: 1_500,
            },
            FiredTrigger::VaultSharePriceDrop {
                vault,
                scale_shares: U256::from(1_000_000u64),
                pre_assets_out: U256::from(1_000_000u64),
                post_assets_out: U256::from(940_000u64),
                observed_drop_bps: 600,
                threshold_bps: 100,
            },
            FiredTrigger::ProxyOrAdminMutation {
                target: proxy,
                kind: AdminMutationKind::CodehashDrift,
                old_codehash: Some(B256::repeat_byte(0xaa)),
                new_codehash: Some(B256::repeat_byte(0xbb)),
                storage_slot: None,
                old_impl: None,
                new_impl: None,
                impl_getter_selector: None,
            },
        ];

        let deadline = U256::from(1_800_000_000u64);
        let bundle = assemble_precondition_bundle(deadline, &triggers).expect("assemble bundle");
        assert_eq!(bundle.erc20BalanceAtMostChecks.len(), 1);
        assert_eq!(bundle.erc4626ShareRateAtMostChecks.len(), 1);
        assert_eq!(bundle.codehashChangedChecks.len(), 1);

        let encoded = assertPreconditionsCall { bundle }.abi_encode();
        assert_eq!(encoded.get(..4), Some(&[0xf0, 0x4f, 0x06, 0xa7][..]));
        let decoded = assertPreconditionsCall::abi_decode(&encoded).expect("abi decode");
        assert_eq!(decoded.bundle.deadline, deadline);
        assert_eq!(
            decoded
                .bundle
                .erc20BalanceAtMostChecks
                .first()
                .map(|c| c.maxBalance),
            Some(U256::from(7_000u64))
        );

        let built = build_trigger_precondition_call(None, deadline, &triggers)
            .expect("build precondition call");
        assert_eq!(built.guard_address, HPM_POST_CONDITION_GUARD_V2_ADDRESS);
        assert_eq!(built.call.selector, Some([0xf0, 0x4f, 0x06, 0xa7]));
        assert_eq!(built.total_checks, 3);
    }

    #[test]
    fn partial_derisk_ladder_and_layer4_cooldown_hysteresis_and_24h_griefing_cap() {
        let ladder = ActionLadderConfig::default();
        let drain_trigger = vec![FiredTrigger::PoolReserveDrain {
            pool: address!("0x1111111111111111111111111111111111111111"),
            token: address!("0x2222222222222222222222222222222222222222"),
            pre_balance: U256::from(10_000u64),
            post_balance: U256::from(8_000u64),
            observed_drain_bps: 2_000,
            threshold_bps: 1_500,
        }];
        // Tier-0 moderate loss -> 50% partial de-risk
        assert_eq!(
            select_unwind_pct_bps(
                &ladder,
                ConfirmationTier::Tier0UnconfirmedMempool,
                200,
                &drain_trigger
            ),
            5_000
        );
        // Tier-0 severe >= 500 bps loss -> 100% full exit
        assert_eq!(
            select_unwind_pct_bps(
                &ladder,
                ConfirmationTier::Tier0UnconfirmedMempool,
                500,
                &drain_trigger
            ),
            10_000
        );
        // Tier-1/Tier-2 -> 100% full exit
        assert_eq!(
            select_unwind_pct_bps(
                &ladder,
                ConfirmationTier::Tier2CanonicalBlock,
                200,
                &drain_trigger
            ),
            10_000
        );

        // Hysteresis checks
        assert!(hysteresis_allows_reentry(
            11_500,
            12_000,
            500,
            HysteresisDirection::HigherIsSafer
        ));
        assert!(!hysteresis_allows_reentry(
            11_500,
            11_999,
            500,
            HysteresisDirection::HigherIsSafer
        ));
        assert!(hysteresis_allows_reentry(
            150,
            100,
            50,
            HysteresisDirection::LowerIsSafer
        ));
        assert!(!hysteresis_allows_reentry(
            150,
            101,
            50,
            HysteresisDirection::LowerIsSafer
        ));

        // Layer-4 cooldown, 24h rolling cap (E9112), and reorg rollback
        let pos = B256::repeat_byte(0x42);
        let v_pre = U256::from(100_000u64);
        let mut ledger = AntiGriefingLedger::new();
        ledger.record_charge(GriefingCostCharge {
            position_key: pos,
            block_number: 100,
            timestamp_secs: 1_000,
            cost_base: U256::from(2_000u64), // 200 bps
        });

        // Cooldown blocks immediate re-exit
        assert_eq!(
            ledger
                .check_cooldown(pos, 1_300, 600)
                .expect_err("within cooldown")
                .diag_code(),
            DiagCode::E9111
        );
        ledger
            .check_cooldown(pos, 1_600, 600)
            .expect("cooldown elapsed");

        // Next charge of 1_500 -> 3_500 > 3_000 (300 bps of 100_000) -> E9112
        let err = ledger
            .check_24h_griefing_budget(pos, 2_000, v_pre, U256::from(1_500u64), 300)
            .expect_err("must exceed 24h cap");
        assert_eq!(err.diag_code(), DiagCode::E9112);

        // Reorg rolling back to block 99 removes the orphaned charge!
        assert_eq!(ledger.rollback_orphaned_blocks(99), 1);
        ledger
            .check_24h_griefing_budget(pos, 2_000, v_pre, U256::from(1_500u64), 300)
            .expect("budget restored after reorg rollback");
    }

    #[test]
    fn proxy_upgrade_guard_binds_implementation_getter_not_proxy_codehash_and_rejects_zero() {
        use crate::simulator::{EIP1967_IMPLEMENTATION_SLOT, SELECTOR_PROXY_IMPLEMENTATION};

        let proxy = address!("0x4444444444444444444444444444444444444444");
        let old_impl = address!("0x1000000000000000000000000000000000000001");
        let higher_impl = address!("0x2000000000000000000000000000000000000002");
        let lower_impl = address!("0x0500000000000000000000000000000000000005");
        let deadline = U256::from(1_800_000_000u64);

        // 1. EIP-1967 impl upgrade (higher address) -> StaticCallUintGeCheck, NEVER CodehashChangedCheck!
        let up_bundle = assemble_precondition_bundle(
            deadline,
            &[FiredTrigger::ProxyOrAdminMutation {
                target: proxy,
                kind: AdminMutationKind::ProxyImplChanged,
                old_codehash: None,
                new_codehash: None,
                storage_slot: Some(EIP1967_IMPLEMENTATION_SLOT),
                old_impl: Some(old_impl),
                new_impl: Some(higher_impl),
                impl_getter_selector: Some(SELECTOR_PROXY_IMPLEMENTATION),
            }],
        )
        .expect("proxy upgrade with getter must build valid bundle");
        assert_eq!(up_bundle.codehashChangedChecks.len(), 0);
        assert_eq!(up_bundle.staticCallUintGeChecks.len(), 1);
        let up_ge = up_bundle
            .staticCallUintGeChecks
            .first()
            .expect("one ge check");
        assert_eq!(up_ge.callData.as_ref(), &SELECTOR_PROXY_IMPLEMENTATION);
        assert_eq!(up_ge.minValue, U256::from_be_slice(higher_impl.as_slice()));

        // 2. EIP-1967 impl upgrade (lower address) -> StaticCallUintLeCheck.
        let down_bundle = assemble_precondition_bundle(
            deadline,
            &[FiredTrigger::ProxyOrAdminMutation {
                target: proxy,
                kind: AdminMutationKind::ProxyImplChanged,
                old_codehash: None,
                new_codehash: None,
                storage_slot: Some(EIP1967_IMPLEMENTATION_SLOT),
                old_impl: Some(old_impl),
                new_impl: Some(lower_impl),
                impl_getter_selector: Some(SELECTOR_PROXY_IMPLEMENTATION),
            }],
        )
        .expect("lower impl upgrade must build StaticCallUintLeCheck");
        assert_eq!(down_bundle.codehashChangedChecks.len(), 0);
        assert_eq!(down_bundle.staticCallUintLeChecks.len(), 1);
        assert_eq!(
            down_bundle
                .staticCallUintLeChecks
                .first()
                .expect("one le check")
                .maxValue,
            U256::from_be_slice(lower_impl.as_slice())
        );

        // 3. Zero placeholder codehash must fail closed with E9111!
        let zero_err = assemble_precondition_bundle(
            deadline,
            &[FiredTrigger::ProxyOrAdminMutation {
                target: proxy,
                kind: AdminMutationKind::ProxyImplChanged,
                old_codehash: Some(B256::ZERO),
                new_codehash: Some(B256::ZERO),
                storage_slot: Some(EIP1967_IMPLEMENTATION_SLOT),
                old_impl: Some(old_impl),
                new_impl: Some(higher_impl),
                impl_getter_selector: Some(SELECTOR_PROXY_IMPLEMENTATION),
            }],
        )
        .expect_err("zero placeholder codehash must fail closed");
        assert_eq!(zero_err.diag_code(), DiagCode::E9111);

        // 4. Direct CodehashDrift with verified distinct non-zero hashes uses CodehashChangedCheck.
        let direct_bundle = assemble_precondition_bundle(
            deadline,
            &[FiredTrigger::ProxyOrAdminMutation {
                target: proxy,
                kind: AdminMutationKind::CodehashDrift,
                old_codehash: Some(B256::repeat_byte(0xaa)),
                new_codehash: Some(B256::repeat_byte(0xbb)),
                storage_slot: None,
                old_impl: None,
                new_impl: None,
                impl_getter_selector: None,
            }],
        )
        .expect("direct codehash drift must build CodehashChangedCheck");
        assert_eq!(direct_bundle.codehashChangedChecks.len(), 1);
        assert_eq!(
            direct_bundle
                .codehashChangedChecks
                .first()
                .expect("one codehash check")
                .expectedOldCodehash,
            B256::repeat_byte(0xaa)
        );
    }

    #[test]
    fn oracle_guard_scales_8_decimal_chainlink_thresholds_and_checks_updated_at_for_stale() {
        use crate::simulator::SELECTOR_CHAINLINK_LATEST_ROUND_DATA;

        let oracle = address!("0x5555555555555555555555555555555555555555");
        let deadline = U256::from(1_800_000_000u64);
        let call_data = Bytes::from_static(&SELECTOR_CHAINLINK_LATEST_ROUND_DATA);
        let p_2000 = U256::from(2_000u64).saturating_mul(U256::from(1_000_000_000_000_000_000u128));
        let p_1800 = U256::from(1_800u64).saturating_mul(U256::from(1_000_000_000_000_000_000u128));
        let p_2300 = U256::from(2_300u64).saturating_mul(U256::from(1_000_000_000_000_000_000u128));

        // 1. 8-decimal Chainlink downward shock: $2,000 -> $1,800 (1e18 normalized -> 180_000_000_000 raw).
        let down = assemble_precondition_bundle(
            deadline,
            &[FiredTrigger::OracleShock {
                oracle,
                old_price_e18: p_2000,
                new_price_e18: p_1800,
                observed_jump_bps: 1_000,
                price_jump_tripped: true,
                stale_secs: 30,
                sequencer_down: false,
                price_call_data: Bytes::clone(&call_data),
                price_word_offset: 1,
                feed_decimals: 8,
                updated_at_word_offset: Some(3),
                max_stale_timestamp_secs: None,
            }],
        )
        .expect("downward 8-dec Chainlink guard");
        assert_eq!(down.staticCallUintLeChecks.len(), 1);
        assert_eq!(down.staticCallUintGeChecks.len(), 0);
        let down_le = down.staticCallUintLeChecks.first().expect("one le check");
        assert_eq!(down_le.wordOffset, 1);
        assert_eq!(down_le.maxValue, U256::from(180_000_000_000u64));

        // 2. 8-decimal Chainlink upward shock: $2,000 -> $2,300 (1e18 normalized -> 230_000_000_000 raw).
        let up = assemble_precondition_bundle(
            deadline,
            &[FiredTrigger::OracleShock {
                oracle,
                old_price_e18: p_2000,
                new_price_e18: p_2300,
                observed_jump_bps: 1_500,
                price_jump_tripped: true,
                stale_secs: 30,
                sequencer_down: false,
                price_call_data: Bytes::clone(&call_data),
                price_word_offset: 1,
                feed_decimals: 8,
                updated_at_word_offset: Some(3),
                max_stale_timestamp_secs: None,
            }],
        )
        .expect("upward 8-dec Chainlink guard");
        assert_eq!(up.staticCallUintGeChecks.len(), 1);
        assert_eq!(up.staticCallUintLeChecks.len(), 0);
        let up_ge = up.staticCallUintGeChecks.first().expect("one ge check");
        assert_eq!(up_ge.wordOffset, 1);
        assert_eq!(up_ge.minValue, U256::from(230_000_000_000u64));

        // 3. Stale-feed trigger (no price jump) -> checks word 3 (updatedAt <= max_stale_ts), NOT price!
        let stale = assemble_precondition_bundle(
            deadline,
            &[FiredTrigger::OracleShock {
                oracle,
                old_price_e18: p_2000,
                new_price_e18: p_2000,
                observed_jump_bps: 0,
                price_jump_tripped: false,
                stale_secs: 7_200,
                sequencer_down: false,
                price_call_data: call_data,
                price_word_offset: 1,
                feed_decimals: 8,
                updated_at_word_offset: Some(3),
                max_stale_timestamp_secs: Some(1_799_990_000),
            }],
        )
        .expect("stale feed updatedAt guard");
        assert_eq!(stale.staticCallUintGeChecks.len(), 0);
        assert_eq!(stale.staticCallUintLeChecks.len(), 1);
        let stale_le = stale.staticCallUintLeChecks.first().expect("one le check");
        assert_eq!(stale_le.wordOffset, 3);
        assert_eq!(stale_le.maxValue, U256::from(1_799_990_000u64));
    }

    /// Naive `Vec`-scanning reference implementation matching the original `AntiGriefingLedger`
    /// semantics line-for-line for differential parity proofs.
    #[derive(Clone, Debug, Default)]
    struct NaiveAntiGriefingLedger {
        charges_by_position: HashMap<B256, Vec<GriefingCostCharge>>,
    }

    impl NaiveAntiGriefingLedger {
        fn new() -> Self {
            Self::default()
        }

        fn from_charges(charges: impl IntoIterator<Item = GriefingCostCharge>) -> Self {
            let mut ledger = Self::new();
            for charge in charges {
                ledger
                    .charges_by_position
                    .entry(charge.position_key)
                    .or_default()
                    .push(charge);
            }
            ledger
        }

        fn check_cooldown(
            &self,
            position_key: B256,
            now_secs: u64,
            cooldown_secs: u64,
        ) -> Result<(), SentinelError> {
            if cooldown_secs == 0 {
                return Ok(());
            }
            let Some(entries) = self.charges_by_position.get(&position_key) else {
                return Ok(());
            };
            let last_ts = entries.iter().map(|c| c.timestamp_secs).max();
            if let Some(prev_ts) = last_ts
                && now_secs.saturating_sub(prev_ts) < cooldown_secs
            {
                return Err(SentinelError::AntiBaitCredibilityFailed(format!(
                    "position {position_key} is in exit cooldown ({}s elapsed < {cooldown_secs}s)",
                    now_secs.saturating_sub(prev_ts)
                )));
            }
            Ok(())
        }

        fn spent_24h_base(&self, position_key: B256, now_secs: u64) -> U256 {
            let Some(entries) = self.charges_by_position.get(&position_key) else {
                return U256::ZERO;
            };
            let mut total = U256::ZERO;
            for charge in entries {
                if now_secs.saturating_sub(charge.timestamp_secs) < GRIEFING_BUDGET_WINDOW_SECS {
                    total = total.saturating_add(charge.cost_base);
                }
            }
            total
        }

        fn check_24h_griefing_budget(
            &self,
            position_key: B256,
            now_secs: u64,
            v_pre_base: U256,
            next_cost_base: U256,
            max_bps: u16,
        ) -> Result<U256, SentinelError> {
            let spent_24h = self.spent_24h_base(position_key, now_secs);
            let exceeded = griefing_budget_exceeded(
                v_pre_base.into_limbs(),
                spent_24h.into_limbs(),
                next_cost_base.into_limbs(),
                max_bps,
            )?;
            if exceeded {
                return Err(SentinelError::GriefingBudgetExhausted {
                    position_key,
                    spent_24h_base: spent_24h,
                    next_cost_base,
                    max_bps,
                });
            }
            Ok(spent_24h)
        }

        fn record_charge(&mut self, charge: GriefingCostCharge) {
            let now_secs = charge.timestamp_secs;
            let entries = self
                .charges_by_position
                .entry(charge.position_key)
                .or_default();
            entries.retain(|c| {
                now_secs.saturating_sub(c.timestamp_secs) < GRIEFING_BUDGET_WINDOW_SECS
            });
            entries.push(charge);
        }

        fn rollback_orphaned_blocks(&mut self, reverted_to_block: u64) -> usize {
            let mut removed: usize = 0;
            for entries in self.charges_by_position.values_mut() {
                let before = entries.len();
                entries.retain(|c| c.block_number <= reverted_to_block);
                removed = removed.saturating_add(before.saturating_sub(entries.len()));
            }
            self.charges_by_position.retain(|_, v| !v.is_empty());
            removed
        }

        fn all_charges(&self) -> impl Iterator<Item = &GriefingCostCharge> {
            self.charges_by_position.values().flat_map(|v| v.iter())
        }
    }

    /// Deterministic xorshift64* generator for reproducible differential fuzzing without extra deps.
    struct SplitMixPrng {
        state: u64,
    }

    impl SplitMixPrng {
        const fn new(seed: u64) -> Self {
            Self { state: seed }
        }

        const fn next_u64(&mut self) -> u64 {
            let mut x = self.state;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.state = x;
            x.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn range(&mut self, upper: u64) -> u64 {
            self.next_u64().checked_rem(upper).unwrap_or(0)
        }
    }

    #[derive(Clone, Copy)]
    enum FuzzRegime {
        Monotonic,
        OutOfOrderChaos,
        SaturationStress,
        WrapAroundChurn,
        BoundaryAndOverflowChaos,
    }

    fn pos_key(idx: u8) -> B256 {
        let mut raw = [0u8; 32];
        if let Some(first) = raw.first_mut() {
            *first = idx;
        }
        if let Some(last) = raw.last_mut() {
            *last = idx.wrapping_mul(37).wrapping_add(11);
        }
        B256::from(raw)
    }

    fn assert_bucket_invariants(ledger: &AntiGriefingLedger) {
        for (key, bucket) in &ledger.charges_by_position {
            assert!(
                !bucket.entries.is_empty(),
                "bucket for {key} must never remain empty in ledger map"
            );
            let mut exact_sum = U256::ZERO;
            let mut expected_state = SumState::Exact;
            let mut min_ts = u64::MAX;
            let mut max_ts = 0u64;
            let mut max_blk = 0u64;
            let mut prev_ts: Option<u64> = None;
            let mut prev_blk: Option<u64> = None;
            let mut true_mono_ts = true;
            let mut true_mono_blk = true;

            for charge in &bucket.entries {
                assert_eq!(charge.position_key, *key);
                if expected_state == SumState::Exact {
                    if let Some(sum) = exact_sum.checked_add(charge.cost_base) {
                        exact_sum = sum;
                    } else {
                        exact_sum = U256::MAX;
                        expected_state = SumState::Saturated;
                    }
                }
                min_ts = min_ts.min(charge.timestamp_secs);
                max_ts = max_ts.max(charge.timestamp_secs);
                max_blk = max_blk.max(charge.block_number);
                if let Some(pts) = prev_ts
                    && charge.timestamp_secs < pts
                {
                    true_mono_ts = false;
                }
                if let Some(pblk) = prev_blk
                    && charge.block_number < pblk
                {
                    true_mono_blk = false;
                }
                prev_ts = Some(charge.timestamp_secs);
                prev_blk = Some(charge.block_number);
            }

            assert_eq!(bucket.total_cost, exact_sum);
            assert_eq!(bucket.sum_state, expected_state);
            assert_eq!(bucket.min_timestamp, min_ts);
            assert_eq!(bucket.max_timestamp, max_ts);
            assert_eq!(bucket.max_block, max_blk);
            if bucket.monotonic_ts {
                assert!(
                    true_mono_ts,
                    "monotonic_ts=true violated for {key}: entries not non-decreasing"
                );
            }
            if bucket.monotonic_block {
                assert!(
                    true_mono_blk,
                    "monotonic_block=true violated for {key}: entries not non-decreasing"
                );
            }
        }
    }

    fn assert_sentinel_errors_equal(actual: &SentinelError, expected: &SentinelError) {
        assert_eq!(actual.diag_code(), expected.diag_code());
        match (actual, expected) {
            (
                SentinelError::AntiBaitCredibilityFailed(a),
                SentinelError::AntiBaitCredibilityFailed(e),
            )
            | (
                SentinelError::ProtectPolicyInvalidThresholdBps(a),
                SentinelError::ProtectPolicyInvalidThresholdBps(e),
            ) => assert_eq!(a, e),
            (
                SentinelError::GriefingBudgetExhausted {
                    position_key: ap,
                    spent_24h_base: asp,
                    next_cost_base: an,
                    max_bps: am,
                },
                SentinelError::GriefingBudgetExhausted {
                    position_key: ep,
                    spent_24h_base: esp,
                    next_cost_base: en,
                    max_bps: em,
                },
            ) => {
                assert_eq!(ap, ep);
                assert_eq!(asp, esp);
                assert_eq!(an, en);
                assert_eq!(am, em);
            }
            _ => assert_eq!(actual.to_string(), expected.to_string()),
        }
    }

    fn assert_all_charges_match(actual: &AntiGriefingLedger, expected: &NaiveAntiGriefingLedger) {
        let mut expected_total = 0usize;
        for entries in expected.charges_by_position.values() {
            expected_total = expected_total.saturating_add(entries.len());
        }
        // Track per-position sequence cursors with zero BTreeMap/Vec-per-position clones;
        // `all_charges()` yields buckets in hash order while preserving exact per-position order.
        let mut cursors: Vec<(B256, usize)> =
            Vec::with_capacity(expected.charges_by_position.len());
        let mut actual_total = 0usize;
        for charge in actual.all_charges() {
            actual_total = actual_total.saturating_add(1);
            let exp_entries = expected
                .charges_by_position
                .get(&charge.position_key)
                .expect("actual charge position must exist in reference");
            let cursor =
                if let Some((_, c)) = cursors.iter_mut().find(|(k, _)| *k == charge.position_key) {
                    c
                } else {
                    cursors.push((charge.position_key, 0));
                    &mut cursors.last_mut().expect("cursor entry just pushed").1
                };
            assert_eq!(
                exp_entries.get(*cursor),
                Some(charge),
                "charge sequence mismatch for position {} at index {}",
                charge.position_key,
                *cursor
            );
            *cursor = cursor.saturating_add(1);
        }
        assert_eq!(actual_total, expected_total);
        assert_eq!(cursors.len(), expected.charges_by_position.len());
        for (pos, seen) in cursors {
            let exp_len = expected.charges_by_position.get(&pos).map_or(0, Vec::len);
            assert_eq!(seen, exp_len, "charge count mismatch for position {pos}");
        }
    }

    fn assert_ledgers_identical(
        actual: &AntiGriefingLedger,
        expected: &NaiveAntiGriefingLedger,
        positions: &[B256],
        probe_timestamps: &[u64],
    ) {
        assert_bucket_invariants(actual);
        assert_all_charges_match(actual, expected);

        let cooldowns = [0u64, 1, 60, 600, GRIEFING_BUDGET_WINDOW_SECS];
        let v_pre = U256::from(1_000_000u64);
        let next_cost = U256::from(5_000u64);
        for &pos in positions {
            for &ts in probe_timestamps {
                assert_eq!(
                    actual.spent_24h_base(pos, ts),
                    expected.spent_24h_base(pos, ts),
                    "spent_24h_base mismatch for {pos} at ts={ts}"
                );
                for cd in cooldowns {
                    let a_cd = actual.check_cooldown(pos, ts, cd);
                    let e_cd = expected.check_cooldown(pos, ts, cd);
                    match (a_cd, e_cd) {
                        (Ok(()), Ok(())) => {}
                        (Err(ae), Err(ee)) => assert_sentinel_errors_equal(&ae, &ee),
                        (a, e) => {
                            assert_eq!(
                                a.is_ok(),
                                e.is_ok(),
                                "cooldown mismatch at ts={ts} cd={cd}"
                            );
                        }
                    }
                }
                let a_bud = actual.check_24h_griefing_budget(pos, ts, v_pre, next_cost, 300);
                let e_bud = expected.check_24h_griefing_budget(pos, ts, v_pre, next_cost, 300);
                match (a_bud, e_bud) {
                    (Ok(av), Ok(ev)) => assert_eq!(av, ev),
                    (Err(ae), Err(ee)) => assert_sentinel_errors_equal(&ae, &ee),
                    (a, e) => assert_eq!(a.is_ok(), e.is_ok(), "budget mismatch at ts={ts}"),
                }
            }
        }
    }

    const fn charge(
        position_key: B256,
        block_number: u64,
        timestamp_secs: u64,
        cost_base: U256,
    ) -> GriefingCostCharge {
        GriefingCostCharge {
            position_key,
            block_number,
            timestamp_secs,
            cost_base,
        }
    }

    const U256_HALF_MAX: U256 = U256::from_limbs([u64::MAX, u64::MAX, u64::MAX, u64::MAX >> 1]);

    #[test]
    fn ledger_empty_single_and_1000_charge_monotonic_sliding_window_parity() {
        let p0 = pos_key(0);
        let p1 = pos_key(1);
        let positions = [p0, p1];
        let mut actual = AntiGriefingLedger::new();
        let mut expected = NaiveAntiGriefingLedger::new();

        assert_ledgers_identical(&actual, &expected, &positions, &[0, 1_000, u64::MAX]);

        let first = charge(p0, 10, 1_000_000, U256::from(7_500u64));
        actual.record_charge(first);
        expected.record_charge(first);
        assert_ledgers_identical(
            &actual,
            &expected,
            &positions,
            &[
                0,
                999_999,
                1_000_000,
                1_000_000 + GRIEFING_BUDGET_WINDOW_SECS - 1,
                1_000_000 + GRIEFING_BUDGET_WINDOW_SECS,
                u64::MAX,
            ],
        );

        let mut ts = 2_000_000u64;
        let mut blk = 1_000u64;
        for i in 0u64..1_000 {
            ts += 80;
            blk += 2;
            let c = charge(p0, blk, ts, U256::from(1_000u64 + (i % 97) * 13));
            actual.record_charge(c);
            expected.record_charge(c);
        }
        for i in 0u64..50 {
            ts += 800;
            blk += 5;
            let c = charge(p0, blk, ts, U256::from(2_000u64 + i * 7));
            actual.record_charge(c);
            expected.record_charge(c);
        }

        let bucket = actual
            .charges_by_position
            .get(&p0)
            .expect("p0 bucket present");
        let (front, back) = bucket.entries.as_slices();
        assert!(
            !front.is_empty() && !back.is_empty(),
            "test must exercise wrapped VecDeque with both slices non-empty"
        );

        let probes = [
            ts,
            ts + 100,
            ts + 1_000,
            ts + 15_000,
            ts + GRIEFING_BUDGET_WINDOW_SECS / 2,
            ts + GRIEFING_BUDGET_WINDOW_SECS - 10_000,
            ts + GRIEFING_BUDGET_WINDOW_SECS - 1,
            ts + GRIEFING_BUDGET_WINDOW_SECS,
            ts + GRIEFING_BUDGET_WINDOW_SECS + 5_000,
        ];
        assert_ledgers_identical(&actual, &expected, &positions, &probes);

        for target in [blk + 50, blk - 100] {
            assert_eq!(
                actual.rollback_orphaned_blocks(target),
                expected.rollback_orphaned_blocks(target)
            );
            assert_ledgers_identical(&actual, &expected, &positions, &probes);
        }

        let jump = charge(
            p0,
            blk + 1_000,
            ts + GRIEFING_BUDGET_WINDOW_SECS * 3,
            U256::from(42u64),
        );
        actual.record_charge(jump);
        expected.record_charge(jump);
        assert_ledgers_identical(
            &actual,
            &expected,
            &positions,
            &[jump.timestamp_secs, jump.timestamp_secs + 10],
        );
        assert_eq!(
            actual.rollback_orphaned_blocks(0),
            expected.rollback_orphaned_blocks(0)
        );
        assert_ledgers_identical(&actual, &expected, &positions, &[jump.timestamp_secs]);
    }

    #[test]
    fn ledger_out_of_order_timestamps_blocks_and_rehydration_parity() {
        let p0 = pos_key(2);
        let p1 = pos_key(3);
        let positions = [p0, p1];

        let seed_charges = vec![
            charge(p0, 500, 1_000_000, U256::from(300u64)),
            charge(p0, 200, 1_050_000, U256::from(400u64)),
            charge(p0, 300, 1_020_000, U256::from(500u64)),
            charge(p1, 0, 0, U256::from(100u64)),
            charge(p1, u64::MAX, u64::MAX, U256::from(200u64)),
        ];

        let mut actual = AntiGriefingLedger::from_charges(seed_charges.iter().copied());
        let mut expected = NaiveAntiGriefingLedger::from_charges(seed_charges);
        let probes = [
            0,
            100,
            GRIEFING_BUDGET_WINDOW_SECS,
            1_000_000,
            1_050_000,
            1_086_400,
            1_120_000,
            u64::MAX - 1,
            u64::MAX,
        ];
        assert_ledgers_identical(&actual, &expected, &positions, &probes);

        let c_no_prune = charge(p0, 250, 1_010_000, U256::from(77u64));
        actual.record_charge(c_no_prune);
        expected.record_charge(c_no_prune);
        assert_ledgers_identical(&actual, &expected, &positions, &probes);

        let c_heal = charge(p0, 600, 1_110_000, U256::from(88u64));
        actual.record_charge(c_heal);
        expected.record_charge(c_heal);
        assert_ledgers_identical(
            &actual,
            &expected,
            &positions,
            &[1_050_000, 1_110_000, 1_150_000],
        );
        let p0_bucket = actual.charges_by_position.get(&p0).expect("p0 present");
        assert!(
            p0_bucket.monotonic_ts && p0_bucket.monotonic_block,
            "bucket should heal monotonic flags once out-of-order entries expire"
        );

        assert_eq!(
            actual.rollback_orphaned_blocks(u64::MAX - 1),
            expected.rollback_orphaned_blocks(u64::MAX - 1)
        );
        assert_ledgers_identical(&actual, &expected, &positions, &[0, 100, u64::MAX]);
    }

    #[test]
    fn ledger_mixed_monotonicity_front_prune_and_back_rollback_parity() {
        let p2 = pos_key(4);
        let p3 = pos_key(5);
        let mut actual = AntiGriefingLedger::new();
        let mut expected = NaiveAntiGriefingLedger::new();

        for c in [
            charge(p2, 900, 500_000, U256::from(10u64)),
            charge(p2, 400, 560_000, U256::from(20u64)),
            charge(
                p2,
                450,
                500_000 + GRIEFING_BUDGET_WINDOW_SECS,
                U256::from(30u64),
            ),
        ] {
            actual.record_charge(c);
            expected.record_charge(c);
        }
        assert_ledgers_identical(&actual, &expected, &[p2, p3], &[560_000, 586_400]);

        for c in [
            charge(p3, 10, 700_000, U256::from(11u64)),
            charge(p3, 20, 690_000, U256::from(22u64)),
            charge(p3, 30, 750_000, U256::from(33u64)),
        ] {
            actual.record_charge(c);
            expected.record_charge(c);
        }
        assert_eq!(
            actual.rollback_orphaned_blocks(15),
            expected.rollback_orphaned_blocks(15)
        );
        assert_ledgers_identical(
            &actual,
            &expected,
            &[p2, p3],
            &[690_000, 700_000, 750_000, 786_400],
        );
    }

    #[test]
    fn ledger_u256_max_saturation_and_prune_desaturation_transitions() {
        let p0 = pos_key(10);
        let positions = [p0];
        let mut actual = AntiGriefingLedger::new();
        let mut expected = NaiveAntiGriefingLedger::new();

        for c in [
            charge(p0, 1, 1_000_000, U256::ZERO),
            charge(p0, 2, 1_000_100, U256::MAX),
        ] {
            actual.record_charge(c);
            expected.record_charge(c);
        }
        assert_eq!(
            actual.charges_by_position.get(&p0).map(|b| b.sum_state),
            Some(SumState::Exact)
        );
        assert_ledgers_identical(&actual, &expected, &positions, &[1_000_100]);

        let c_small = charge(p0, 3, 1_050_000, U256::from(50u64));
        actual.record_charge(c_small);
        expected.record_charge(c_small);
        assert_eq!(
            actual.charges_by_position.get(&p0).map(|b| b.sum_state),
            Some(SumState::Saturated)
        );
        assert_ledgers_identical(
            &actual,
            &expected,
            &positions,
            &[
                1_050_000,
                1_000_000 + GRIEFING_BUDGET_WINDOW_SECS,
                1_000_100 + GRIEFING_BUDGET_WINDOW_SECS,
                1_050_000 + GRIEFING_BUDGET_WINDOW_SECS,
            ],
        );

        let c_prune_zero = charge(
            p0,
            4,
            1_000_050 + GRIEFING_BUDGET_WINDOW_SECS,
            U256::from(7u64),
        );
        actual.record_charge(c_prune_zero);
        expected.record_charge(c_prune_zero);
        assert_eq!(
            actual.charges_by_position.get(&p0).map(|b| b.sum_state),
            Some(SumState::Saturated)
        );
        assert_ledgers_identical(
            &actual,
            &expected,
            &positions,
            &[
                c_prune_zero.timestamp_secs,
                1_000_100 + GRIEFING_BUDGET_WINDOW_SECS,
            ],
        );

        let c_prune_max = charge(
            p0,
            5,
            1_000_100 + GRIEFING_BUDGET_WINDOW_SECS,
            U256::from(9u64),
        );
        actual.record_charge(c_prune_max);
        expected.record_charge(c_prune_max);
        assert_eq!(
            actual.charges_by_position.get(&p0).map(|b| b.sum_state),
            Some(SumState::Exact)
        );
        assert_eq!(
            actual.spent_24h_base(p0, c_prune_max.timestamp_secs),
            U256::from(66u64)
        );
        assert_ledgers_identical(
            &actual,
            &expected,
            &positions,
            &[c_prune_max.timestamp_secs],
        );
    }

    #[test]
    fn ledger_u256_max_saturation_rollback_desaturation_transitions() {
        let p1 = pos_key(11);
        let mut actual = AntiGriefingLedger::new();
        let mut expected = NaiveAntiGriefingLedger::new();
        let half_plus_one = U256_HALF_MAX.saturating_add(U256::from(1u64));

        for c in [
            charge(p1, 100, 2_000_000, U256::from(123u64)),
            charge(p1, 101, 2_000_010, half_plus_one),
            charge(p1, 102, 2_000_020, half_plus_one),
        ] {
            actual.record_charge(c);
            expected.record_charge(c);
        }
        assert_eq!(
            actual.charges_by_position.get(&p1).map(|b| b.sum_state),
            Some(SumState::Saturated)
        );
        assert_eq!(
            actual.rollback_orphaned_blocks(101),
            expected.rollback_orphaned_blocks(101)
        );
        assert_eq!(
            actual.charges_by_position.get(&p1).map(|b| b.sum_state),
            Some(SumState::Exact)
        );
        assert_ledgers_identical(&actual, &expected, &[p1], &[2_000_020]);
    }

    #[test]
    fn ledger_clone_independence_across_mutations() {
        let p0 = pos_key(20);
        let p1 = pos_key(21);
        let positions = [p0, p1];
        let mut orig = AntiGriefingLedger::new();
        let mut orig_ref = NaiveAntiGriefingLedger::new();

        for (i, charge) in [
            GriefingCostCharge {
                position_key: p0,
                block_number: 10,
                timestamp_secs: 1_000_000,
                cost_base: U256::MAX,
            },
            GriefingCostCharge {
                position_key: p0,
                block_number: 11,
                timestamp_secs: 1_000_100,
                cost_base: U256::from(500u64),
            },
            GriefingCostCharge {
                position_key: p1,
                block_number: 50,
                timestamp_secs: 1_000_200,
                cost_base: U256::from(700u64),
            },
            GriefingCostCharge {
                position_key: p1,
                block_number: 30,
                timestamp_secs: 1_000_150,
                cost_base: U256::from(800u64),
            },
        ]
        .into_iter()
        .enumerate()
        {
            let _ = i;
            orig.record_charge(charge);
            orig_ref.record_charge(charge);
        }

        let mut cloned = orig.clone();
        let mut cloned_ref = orig_ref.clone();

        // Mutate clone: prune saturated p0 and rollback p1
        let clone_charge = GriefingCostCharge {
            position_key: p0,
            block_number: 12,
            timestamp_secs: 1_000_000 + GRIEFING_BUDGET_WINDOW_SECS,
            cost_base: U256::from(42u64),
        };
        cloned.record_charge(clone_charge);
        cloned_ref.record_charge(clone_charge);
        assert_eq!(
            cloned.rollback_orphaned_blocks(35),
            cloned_ref.rollback_orphaned_blocks(35)
        );

        let probes = [
            1_000_200,
            1_000_000 + GRIEFING_BUDGET_WINDOW_SECS,
            1_000_200 + GRIEFING_BUDGET_WINDOW_SECS,
        ];
        // Original must be completely untouched
        assert_ledgers_identical(&orig, &orig_ref, &positions, &probes);
        // Clone must match mutated reference
        assert_ledgers_identical(&cloned, &cloned_ref, &positions, &probes);

        // Mutate original independently and confirm clone is untouched
        assert_eq!(
            orig.rollback_orphaned_blocks(0),
            orig_ref.rollback_orphaned_blocks(0)
        );
        assert_ledgers_identical(&orig, &orig_ref, &positions, &probes);
        assert_ledgers_identical(&cloned, &cloned_ref, &positions, &probes);
    }

    fn pick_fuzz_cost(prng: &mut SplitMixPrng, regime: FuzzRegime) -> U256 {
        match regime {
            FuzzRegime::SaturationStress => match prng.range(6) {
                0 => U256::ZERO,
                1 => U256::from(1u64),
                2 => U256::MAX,
                3 => U256_HALF_MAX,
                4 => U256_HALF_MAX.saturating_add(U256::from(1u64)),
                _ => U256::from(prng.range(10_000)),
            },
            FuzzRegime::BoundaryAndOverflowChaos => match prng.range(8) {
                0 => U256::ZERO,
                1 => U256::from(1u64),
                2 => U256_HALF_MAX,
                3 => U256_HALF_MAX.saturating_add(U256::from(1u64)),
                4 => U256::MAX.saturating_sub(U256::from(1u64)),
                5 => U256::MAX,
                6 => U256::from(2u64),
                _ => U256::from(prng.range(500)),
            },
            FuzzRegime::Monotonic | FuzzRegime::OutOfOrderChaos | FuzzRegime::WrapAroundChurn => {
                if prng.range(25) == 0 {
                    U256::ZERO
                } else {
                    U256::from(prng.range(100_000))
                }
            }
        }
    }

    fn next_fuzz_coords(
        prng: &mut SplitMixPrng,
        regime: FuzzRegime,
        cur_blk: &mut u64,
        cur_ts: &mut u64,
    ) -> (u64, u64) {
        match regime {
            FuzzRegime::Monotonic => {
                *cur_blk = cur_blk.saturating_add(prng.range(4));
                *cur_ts = cur_ts.saturating_add(prng.range(12_000));
                (*cur_blk, *cur_ts)
            }
            FuzzRegime::WrapAroundChurn => {
                *cur_blk = cur_blk.saturating_add(prng.range(3).saturating_add(1));
                *cur_ts = cur_ts.saturating_add(prng.range(14_400).saturating_add(3_600));
                (*cur_blk, *cur_ts)
            }
            FuzzRegime::OutOfOrderChaos => {
                let blk = if prng.range(3) == 0 {
                    cur_blk.saturating_sub(prng.range(60))
                } else {
                    *cur_blk = cur_blk.saturating_add(prng.range(5));
                    *cur_blk
                };
                let ts = match prng.range(5) {
                    0 => cur_ts.saturating_sub(prng.range(120_000)),
                    1 => cur_ts
                        .saturating_add(GRIEFING_BUDGET_WINDOW_SECS)
                        .saturating_add(prng.range(500)),
                    _ => {
                        *cur_ts = cur_ts.saturating_add(prng.range(20_000));
                        *cur_ts
                    }
                };
                (blk, ts)
            }
            FuzzRegime::SaturationStress => {
                let blk = if prng.range(4) == 0 {
                    cur_blk.saturating_sub(prng.range(20))
                } else {
                    *cur_blk = cur_blk.saturating_add(prng.range(4));
                    *cur_blk
                };
                let ts = if prng.range(4) == 0 {
                    cur_ts.saturating_sub(prng.range(30_000))
                } else {
                    *cur_ts = cur_ts.saturating_add(prng.range(40_000));
                    *cur_ts
                };
                (blk, ts)
            }
            FuzzRegime::BoundaryAndOverflowChaos => {
                let blk = match prng.range(6) {
                    0 => 0,
                    1 => u64::MAX,
                    2 => cur_blk.saturating_sub(prng.range(15)),
                    _ => {
                        *cur_blk = cur_blk.saturating_add(prng.range(3));
                        *cur_blk
                    }
                };
                let ts = match prng.range(9) {
                    0 => 0,
                    1 => GRIEFING_BUDGET_WINDOW_SECS,
                    2 => u64::MAX.saturating_sub(GRIEFING_BUDGET_WINDOW_SECS),
                    3 => u64::MAX,
                    4 => cur_ts.saturating_sub(GRIEFING_BUDGET_WINDOW_SECS),
                    5 => cur_ts
                        .saturating_add(GRIEFING_BUDGET_WINDOW_SECS)
                        .saturating_sub(1),
                    6 => cur_ts.saturating_add(GRIEFING_BUDGET_WINDOW_SECS),
                    7 => cur_ts.saturating_sub(prng.range(90_000)),
                    _ => {
                        *cur_ts = cur_ts.saturating_add(prng.range(30_000));
                        *cur_ts
                    }
                };
                (blk, ts)
            }
        }
    }

    fn collect_dynamic_boundary_probes(
        expected: &NaiveAntiGriefingLedger,
        positions: &[B256],
        cur_ts: u64,
    ) -> Vec<u64> {
        let mut probes = vec![
            0,
            cur_ts.saturating_sub(1),
            cur_ts,
            cur_ts
                .saturating_add(GRIEFING_BUDGET_WINDOW_SECS)
                .saturating_sub(1),
            cur_ts.saturating_add(GRIEFING_BUDGET_WINDOW_SECS),
            u64::MAX,
        ];
        for pos in positions {
            let Some(entries) = expected.charges_by_position.get(pos) else {
                continue;
            };
            let len = entries.len();
            let sample_indices = [0, len / 2, len.saturating_sub(1)];
            for idx in sample_indices {
                if let Some(entry) = entries.get(idx) {
                    let ts = entry.timestamp_secs;
                    probes.push(ts.saturating_sub(1));
                    probes.push(ts);
                    probes.push(
                        ts.saturating_add(GRIEFING_BUDGET_WINDOW_SECS)
                            .saturating_sub(1),
                    );
                    probes.push(ts.saturating_add(GRIEFING_BUDGET_WINDOW_SECS));
                    probes.push(
                        ts.saturating_add(GRIEFING_BUDGET_WINDOW_SECS)
                            .saturating_add(1),
                    );
                }
            }
        }
        probes.sort_unstable();
        probes.dedup();
        probes
    }

    fn assert_extreme_budget_and_cooldown_parity(
        actual: &AntiGriefingLedger,
        expected: &NaiveAntiGriefingLedger,
        positions: &[B256],
        probe_timestamps: &[u64],
    ) {
        let extreme_cooldowns = [0u64, 1, 599, 600, GRIEFING_BUDGET_WINDOW_SECS, u64::MAX];
        let budget_cases = [
            (U256::ZERO, U256::ZERO, 0u16),
            (U256::from(10_000u64), U256::from(1u64), 1u16),
            (U256::MAX, U256::from(1u64), 10_000u16),
            (U256::from(1_000_000u64), U256::MAX, 300u16),
            (U256::from(1_000_000u64), U256::from(1u64), 10_001u16),
        ];
        for &pos in positions {
            for &ts in probe_timestamps {
                for cd in extreme_cooldowns {
                    let a_cd = actual.check_cooldown(pos, ts, cd);
                    let e_cd = expected.check_cooldown(pos, ts, cd);
                    assert_eq!(a_cd.is_ok(), e_cd.is_ok());
                    if let (Err(ae), Err(ee)) = (a_cd, e_cd) {
                        assert_sentinel_errors_equal(&ae, &ee);
                    }
                }
                for (v_pre, next_cost, max_bps) in budget_cases {
                    let a_bud =
                        actual.check_24h_griefing_budget(pos, ts, v_pre, next_cost, max_bps);
                    let e_bud =
                        expected.check_24h_griefing_budget(pos, ts, v_pre, next_cost, max_bps);
                    match (a_bud, e_bud) {
                        (Ok(av), Ok(ev)) => assert_eq!(av, ev),
                        (Err(ae), Err(ee)) => assert_sentinel_errors_equal(&ae, &ee),
                        (a, e) => assert_eq!(a.is_ok(), e.is_ok()),
                    }
                }
            }
        }
    }

    fn verify_wrapped_monotonic_subpaths(saturate_prefix: U256, saturate_tail: U256) {
        let p = pos_key(40);
        let mut actual = AntiGriefingLedger::new();
        let mut expected = NaiveAntiGriefingLedger::new();

        // Batch 1: 40 entries spaced by 2_100s (span 81_900s < 86_400s) -> cap >= 64, head = 0.
        let mut blk = 100u64;
        for i in 0u64..40 {
            blk = blk.saturating_add(1);
            let ts = 1_000_000u64.saturating_add(i.saturating_mul(2_100));
            let c = charge(p, blk, ts, U256::from(i.saturating_add(10)));
            actual.record_charge(c);
            expected.record_charge(c);
        }

        // Batch 2: 32 entries spaced by 2_700s starting at 1_084_600 -> pops all 40 of batch 1
        // incrementally (never calling clear()) so head advances past 0 and tail wraps around.
        let batch2_anchor = 1_081_900u64;
        for j in 0u64..32 {
            blk = blk.saturating_add(1);
            let c_ts = batch2_anchor.saturating_add(j.saturating_add(1).saturating_mul(2_700));
            let cost = if j == 2 {
                saturate_prefix
            } else if j == 29 {
                saturate_tail
            } else {
                U256::from(j.saturating_mul(17).saturating_add(5))
            };
            let c = charge(p, blk, c_ts, cost);
            actual.record_charge(c);
            expected.record_charge(c);
        }

        let bucket = actual.charges_by_position.get(&p).expect("bucket present");
        let (front, back) = bucket.entries.as_slices();
        assert_eq!(bucket.entries.len(), 32);
        assert!(
            !front.is_empty() && !back.is_empty(),
            "wrapped VecDeque must have both slices non-empty (front={}, back={})",
            front.len(),
            back.len()
        );

        // Probe every single entry boundary (0..32) covering small-prefix (<=8), Exact subtraction,
        // live-tail sum across front/seam/back, and Saturated->finite live-tail transitions.
        let mut probes = Vec::new();
        for j in 0u64..32 {
            let entry_ts = batch2_anchor.saturating_add(j.saturating_add(1).saturating_mul(2_700));
            probes.push(
                entry_ts
                    .saturating_add(GRIEFING_BUDGET_WINDOW_SECS)
                    .saturating_sub(1),
            );
            probes.push(entry_ts.saturating_add(GRIEFING_BUDGET_WINDOW_SECS));
        }
        assert_ledgers_identical(&actual, &expected, &[p], &probes);
    }

    fn verify_prune_front_monotonic_flip_and_desaturation() {
        let p = pos_key(41);
        // Rehydrate persisted charges spanning >24h: monotonic_ts=true, monotonic_block=false,
        // sum_state=Saturated.
        let persisted = [
            charge(p, 100, 1_000, U256::MAX),
            charge(p, 50, 2_000, U256::from(10u64)),
            charge(p, 80, 100_000, U256::from(20u64)),
        ];
        let mut actual = AntiGriefingLedger::from_charges(persisted);
        let mut expected = NaiveAntiGriefingLedger::from_charges(persisted);
        let bucket_before = actual.charges_by_position.get(&p).expect("bucket present");
        assert!(bucket_before.monotonic_ts);
        assert!(!bucket_before.monotonic_block);
        assert_eq!(bucket_before.sum_state, SumState::Saturated);

        // Exact 86_400 boundary pops e0 (block=100, cost=U256::MAX), AND 87_400 < 100_000 flips
        // monotonic_ts from true -> false while simultaneously desaturating and recomputing max_block.
        let flip_charge = charge(
            p,
            40,
            1_000u64.saturating_add(GRIEFING_BUDGET_WINDOW_SECS),
            U256::from(30u64),
        );
        actual.record_charge(flip_charge);
        expected.record_charge(flip_charge);

        let bucket_after = actual.charges_by_position.get(&p).expect("bucket present");
        assert!(!bucket_after.monotonic_ts);
        assert_eq!(bucket_after.sum_state, SumState::Exact);
        assert_eq!(bucket_after.total_cost, U256::from(60u64));
        assert_eq!(bucket_after.min_timestamp, 2_000);
        assert_eq!(bucket_after.max_timestamp, 100_000);
        assert_eq!(bucket_after.max_block, 80);

        let probes = [
            0,
            2_000,
            87_400,
            88_399,
            88_400,
            100_000,
            173_799,
            173_800,
            186_399,
            186_400,
            u64::MAX,
        ];
        assert_ledgers_identical(&actual, &expected, &[p], &probes);
    }

    fn verify_exact_u256_max_and_cooldown_boundaries() {
        let p = pos_key(42);
        let mut actual = AntiGriefingLedger::new();
        let mut expected = NaiveAntiGriefingLedger::new();
        let half_plus_one = U256_HALF_MAX.saturating_add(U256::from(1u64));

        // Exact(U256::MAX): U256_HALF_MAX + (U256_HALF_MAX + 1) == U256::MAX without saturating.
        for c in [
            charge(p, 10, 1_000, U256_HALF_MAX),
            charge(p, 11, 1_100, half_plus_one),
        ] {
            actual.record_charge(c);
            expected.record_charge(c);
        }
        let b = actual.charges_by_position.get(&p).expect("bucket present");
        assert_eq!(b.sum_state, SumState::Exact);
        assert_eq!(b.total_cost, U256::MAX);
        assert_eq!(
            actual.spent_24h_base(p, 1_000u64.saturating_add(GRIEFING_BUDGET_WINDOW_SECS)),
            half_plus_one
        );

        // +1 transitions to Saturated; +0 followed by rollback of +0 stays Saturated; rollback of +1
        // desaturates back to Exact(U256::MAX).
        for c in [
            charge(p, 12, 1_200, U256::from(1u64)),
            charge(p, 13, 1_300, U256::ZERO),
        ] {
            actual.record_charge(c);
            expected.record_charge(c);
        }
        assert_eq!(
            actual.charges_by_position.get(&p).map(|x| x.sum_state),
            Some(SumState::Saturated)
        );
        assert_eq!(
            actual.rollback_orphaned_blocks(12),
            expected.rollback_orphaned_blocks(12)
        );
        assert_eq!(
            actual.charges_by_position.get(&p).map(|x| x.sum_state),
            Some(SumState::Saturated)
        );
        assert_eq!(
            actual.rollback_orphaned_blocks(11),
            expected.rollback_orphaned_blocks(11)
        );
        let b_desat = actual.charges_by_position.get(&p).expect("bucket present");
        assert_eq!(b_desat.sum_state, SumState::Exact);
        assert_eq!(b_desat.total_cost, U256::MAX);

        // Exact cooldown equality: max_ts = 1_100, cooldown = 600 => 1_699 Err(E9111), 1_700 Ok(()).
        assert!(actual.check_cooldown(p, 1_699, 600).is_err());
        assert!(actual.check_cooldown(p, 1_700, 600).is_ok());
        assert!(actual.check_cooldown(p, 500, 600).is_err());
        assert!(actual.check_cooldown(p, 500, 0).is_ok());

        let probes = [
            0,
            500,
            1_099,
            1_100,
            1_699,
            1_700,
            87_399,
            87_400,
            87_499,
            87_500,
            u64::MAX,
        ];
        assert_ledgers_identical(&actual, &expected, &[p], &probes);
        assert_extreme_budget_and_cooldown_parity(&actual, &expected, &[p], &probes);
    }

    #[test]
    fn ledger_exact_boundary_and_monotonic_subpath_parity() {
        verify_wrapped_monotonic_subpaths(U256::from(33u64), U256::from(44u64));
        verify_wrapped_monotonic_subpaths(U256::MAX, U256::from(44u64));
        verify_wrapped_monotonic_subpaths(U256::MAX, U256::MAX);
        verify_prune_front_monotonic_flip_and_desaturation();
        verify_exact_u256_max_and_cooldown_boundaries();
    }

    fn run_differential_regime(seed: u64, regime: FuzzRegime, steps: usize) {
        let mut prng = SplitMixPrng::new(seed);
        let positions = [pos_key(30), pos_key(31), pos_key(32), pos_key(33)];
        let mut actual = AntiGriefingLedger::new();
        let mut expected = NaiveAntiGriefingLedger::new();
        let mut cur_ts = 1_700_000_000u64;
        let mut cur_blk = 10_000u64;

        for step in 0..steps {
            let op = prng.range(20);
            if op < 13 {
                let pos_idx = usize::try_from(prng.range(4)).unwrap_or(0);
                let position_key = positions
                    .get(pos_idx)
                    .copied()
                    .unwrap_or_else(|| pos_key(30));
                let (block_number, timestamp_secs) =
                    next_fuzz_coords(&mut prng, regime, &mut cur_blk, &mut cur_ts);
                let c = charge(
                    position_key,
                    block_number,
                    timestamp_secs,
                    pick_fuzz_cost(&mut prng, regime),
                );
                actual.record_charge(c);
                expected.record_charge(c);
            } else if op < 17 {
                let target_blk = match prng.range(5) {
                    0 => cur_blk.saturating_add(10),
                    1 => cur_blk.saturating_sub(prng.range(25)),
                    2 => cur_blk.saturating_sub(prng.range(200)),
                    3 => u64::MAX,
                    _ => 0,
                };
                assert_eq!(
                    actual.rollback_orphaned_blocks(target_blk),
                    expected.rollback_orphaned_blocks(target_blk),
                    "rollback count mismatch at step {step}"
                );
            } else if op == 17 {
                let snapshot: Vec<GriefingCostCharge> = expected.all_charges().copied().collect();
                actual = AntiGriefingLedger::from_charges(snapshot.iter().copied());
                expected = NaiveAntiGriefingLedger::from_charges(snapshot);
            } else {
                let cloned_actual = actual.clone();
                let cloned_expected = expected.clone();
                assert_ledgers_identical(
                    &cloned_actual,
                    &cloned_expected,
                    &positions,
                    &[cur_ts, cur_ts.saturating_add(43_200)],
                );
            }

            let probes = collect_dynamic_boundary_probes(&expected, &positions, cur_ts);
            assert_ledgers_identical(&actual, &expected, &positions, &probes);
            if step.is_multiple_of(25) {
                assert_extreme_budget_and_cooldown_parity(&actual, &expected, &positions, &probes);
            }
        }
    }

    fn run_differential_regimes_parallel(cases: &[(u64, FuzzRegime, usize)]) {
        std::thread::scope(|scope| {
            let handles: Vec<_> = cases
                .iter()
                .map(|&(seed, regime, steps)| {
                    scope.spawn(move || run_differential_regime(seed, regime, steps))
                })
                .collect();
            for handle in handles {
                handle.join().expect("differential regime worker panicked");
            }
        });
    }

    #[test]
    fn ledger_randomized_differential_against_naive_reference() {
        run_differential_regimes_parallel(&[
            (0x10a5_0001, FuzzRegime::Monotonic, 220),
            (0x10a5_0002, FuzzRegime::OutOfOrderChaos, 220),
            (0x10a5_0003, FuzzRegime::SaturationStress, 220),
            (0x10a5_0004, FuzzRegime::WrapAroundChurn, 220),
        ]);
    }

    fn assert_rollback_index_invariants(ledger: &AntiGriefingLedger) {
        let expected_global_max = ledger
            .charges_by_position
            .values()
            .map(|b| b.max_block)
            .max()
            .unwrap_or(0);
        assert_eq!(
            ledger.global_max_block, expected_global_max,
            "global_max_block must stay exact"
        );
        for bucket in ledger.charges_by_position.values() {
            assert!(
                !bucket.is_empty(),
                "empty buckets must never remain in charges_by_position"
            );
        }
        if let Some(index) = ledger.positions_by_max_block.as_ref() {
            assert!(
                index.sorted_trail.is_sorted_by_key(|&(block, _)| block),
                "sorted_trail must stay sorted ascending by block"
            );
            assert!(
                index.unsorted_tail.len() <= ROLLBACK_UNSORTED_TAIL_LIMIT,
                "unsorted_tail len {} must stay bounded by {ROLLBACK_UNSORTED_TAIL_LIMIT}",
                index.unsorted_tail.len()
            );
            let max_allowed = ledger
                .charges_by_position
                .len()
                .saturating_mul(2)
                .saturating_add(64);
            let total_entries = index
                .sorted_trail
                .len()
                .saturating_add(index.unsorted_tail.len());
            assert!(
                total_entries <= max_allowed,
                "rollback trail len {total_entries} must stay bounded by {max_allowed}"
            );
            let entries: hashbrown::HashSet<(u64, B256)> = index
                .sorted_trail
                .iter()
                .chain(index.unsorted_tail.iter())
                .copied()
                .collect();
            for (&pos, bucket) in &ledger.charges_by_position {
                assert!(
                    entries.contains(&(bucket.max_block, pos)),
                    "missing rollback trail entry for active position {pos}"
                );
            }
        } else {
            assert!(
                ledger.charges_by_position.len() <= ROLLBACK_INDEX_PROMOTE_THRESHOLD,
                "ledgers above promotion threshold must maintain rollback index"
            );
        }
    }

    #[test]
    fn ledger_indexed_rollback_differential_across_promotion_demotion_and_reorgs() {
        let mut prng = SplitMixPrng::new(0x48a5_0099);
        let positions: Vec<B256> = (0..80u32)
            .map(|i| {
                let mut bytes = [0u8; 32];
                bytes[0] = 0x77;
                bytes[28..32].copy_from_slice(&i.to_be_bytes());
                B256::from(bytes)
            })
            .collect();
        let mut actual = AntiGriefingLedger::new();
        let mut expected = NaiveAntiGriefingLedger::new();
        let mut cur_ts = 1_700_000_000u64;
        let mut cur_blk = 20_000u64;

        // Phase 1: Populate 80 positions across monotonic + out-of-order + same-block charges
        // to cross promotion threshold (> 32) and verify exact index invariants.
        for step in 0..400usize {
            let op = prng.range(20);
            if op < 14 {
                let idx = usize::try_from(prng.range(80)).unwrap_or(0);
                let position_key = positions.get(idx).copied().unwrap_or(B256::ZERO);
                let regime = if step % 3 == 0 {
                    FuzzRegime::OutOfOrderChaos
                } else {
                    FuzzRegime::Monotonic
                };
                let (block_number, timestamp_secs) =
                    next_fuzz_coords(&mut prng, regime, &mut cur_blk, &mut cur_ts);
                let c = charge(
                    position_key,
                    block_number,
                    timestamp_secs,
                    pick_fuzz_cost(&mut prng, regime),
                );
                actual.record_charge(c);
                expected.record_charge(c);
            } else if op < 18 {
                let target_blk = match prng.range(6) {
                    0 => cur_blk.saturating_add(50),
                    1 => cur_blk.saturating_sub(prng.range(5)),
                    2 => cur_blk.saturating_sub(prng.range(60)),
                    3 => cur_blk.saturating_sub(500),
                    4 => u64::MAX,
                    _ => 0,
                };
                assert_eq!(
                    actual.rollback_orphaned_blocks(target_blk),
                    expected.rollback_orphaned_blocks(target_blk),
                    "indexed rollback mismatch at step {step}"
                );
            } else if op == 18 {
                let snapshot: Vec<GriefingCostCharge> = expected.all_charges().copied().collect();
                actual = AntiGriefingLedger::from_charges(snapshot.iter().copied());
                expected = NaiveAntiGriefingLedger::from_charges(snapshot);
            } else {
                let cloned_actual = actual.clone();
                assert_rollback_index_invariants(&cloned_actual);
                assert_ledgers_identical(
                    &cloned_actual,
                    &expected,
                    positions.get(..8).unwrap_or(&[]),
                    &[cur_ts, cur_ts.saturating_add(43_200)],
                );
            }
            assert_rollback_index_invariants(&actual);
        }

        // Phase 2: Explicit 2,000-position shallow, no-op, partial, and full reorg verification
        // (including same-block collisions and demotion back to unindexed mode).
        let mut big_actual = AntiGriefingLedger::new();
        let mut big_expected = NaiveAntiGriefingLedger::new();
        let mut big_positions = Vec::with_capacity(2_000);
        for i in 0..2_000u32 {
            let mut bytes = [0u8; 32];
            bytes[0] = 0x99;
            bytes[28..32].copy_from_slice(&i.to_be_bytes());
            let pk = B256::from(bytes);
            big_positions.push(pk);
            let base_blk = 10_000u64.saturating_add(u64::from(i / 4));
            let c1 = charge(pk, base_blk, 1_700_000_000, U256::from(100u64));
            big_actual.record_charge(c1);
            big_expected.record_charge(c1);
            if i < 5 {
                let c2 = charge(pk, 20_005, 1_700_000_120, U256::from(250u64));
                big_actual.record_charge(c2);
                big_expected.record_charge(c2);
            }
        }
        assert!(big_actual.positions_by_max_block.is_some());
        assert_rollback_index_invariants(&big_actual);

        // No-op reorg above tip.
        assert_eq!(big_actual.rollback_orphaned_blocks(20_005), 0);
        assert_eq!(big_expected.rollback_orphaned_blocks(20_005), 0);
        assert_rollback_index_invariants(&big_actual);

        // Shallow reorg hitting only the 5 tip-active positions (leaving their base_blk charges intact).
        assert_eq!(big_actual.rollback_orphaned_blocks(20_000), 5);
        assert_eq!(big_expected.rollback_orphaned_blocks(20_000), 5);
        assert_rollback_index_invariants(&big_actual);
        assert_ledgers_identical(
            &big_actual,
            &big_expected,
            big_positions.get(..16).unwrap_or(&[]),
            &[1_700_000_200],
        );

        // Full reorg to block 0 demotes the rollback index cleanly.
        assert_eq!(big_actual.rollback_orphaned_blocks(0), 2_000);
        assert_eq!(big_expected.rollback_orphaned_blocks(0), 2_000);
        assert!(big_actual.positions_by_max_block.is_none());
        assert_rollback_index_invariants(&big_actual);
    }

    #[test]
    fn ledger_adversarial_state_machine_fuzz_2500_steps_bit_exact_parity() {
        run_differential_regimes_parallel(&[
            (0x96a5_0001, FuzzRegime::Monotonic, 500),
            (0x96a5_0002, FuzzRegime::OutOfOrderChaos, 500),
            (0x96a5_0003, FuzzRegime::SaturationStress, 500),
            (0x96a5_0004, FuzzRegime::WrapAroundChurn, 500),
            (0x96a5_0005, FuzzRegime::BoundaryAndOverflowChaos, 500),
        ]);
    }
}
