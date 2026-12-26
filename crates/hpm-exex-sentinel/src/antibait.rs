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

/// Layer-4 stateful anti-griefing ledger enforcing per-position cooldowns, rolling 24-hour
/// cumulative protection cost caps (`E9112`), and reorg rollback (`SPEC-14 §3.5`).
#[derive(Clone, Debug, Default)]
pub struct AntiGriefingLedger {
    charges_by_position: HashMap<B256, Vec<GriefingCostCharge>>,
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
            ledger
                .charges_by_position
                .entry(charge.position_key)
                .or_default()
                .push(charge);
        }
        ledger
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

    /// Computes cumulative trailing 24-hour protection cost for `position_key` at `now_secs`.
    #[must_use]
    pub fn spent_24h_base(&self, position_key: B256, now_secs: u64) -> U256 {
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
        let now_secs = charge.timestamp_secs;
        let entries = self
            .charges_by_position
            .entry(charge.position_key)
            .or_default();
        entries.retain(|c| now_secs.saturating_sub(c.timestamp_secs) < GRIEFING_BUDGET_WINDOW_SECS);
        entries.push(charge);
    }

    /// Rolls back all recorded charges belonging to orphaned canonical blocks strictly above
    /// `reverted_to_block` after a chain reorg or revert.
    pub fn rollback_orphaned_blocks(&mut self, reverted_to_block: u64) -> usize {
        let mut removed: usize = 0;
        for entries in self.charges_by_position.values_mut() {
            let before = entries.len();
            entries.retain(|c| c.block_number <= reverted_to_block);
            removed = removed.saturating_add(before.saturating_sub(entries.len()));
        }
        self.charges_by_position.retain(|_, v| !v.is_empty());
        removed
    }

    /// Iterates over all active recorded charges across all positions.
    pub fn all_charges(&self) -> impl Iterator<Item = &GriefingCostCharge> {
        self.charges_by_position.values().flat_map(|v| v.iter())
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
}
