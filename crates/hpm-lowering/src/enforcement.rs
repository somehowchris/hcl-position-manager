//! Enforcement assignment: the one inclusion-time mode each bound of a step gets (design §6.1,
//! §5.8 "Enforcement assignment", DD-18, DD-42).
//!
//! A step's bounds are those its provider declares on the call ([`BoundCall::bounds`]) plus the
//! engine's own: the code identity of every contract the call reaches ([`BoundCall::pins`]) and
//! the round deadline. [`assign_enforcement`] gives each exactly one [`EnforcementMode`] by the
//! §6.1 matrix, or refuses the step with `E7100`. This module holds the sequential-holder (EOA)
//! column; a Safe stack is refused with `E1208` until its batch lowering lands.
//!
//! **EOA column.**
//!
//! | Bound | Mode |
//! |---|---|
//! | max spent, token | `NativeArg` (`by = arg`; an approval in the round must not exceed what its consumers may spend, DD-43); `Allowance` (`by = allowance`, backed by the round's approval it names, checked by `lower_round`); `SimulationGateOnly(ProtocolRateOnEoa)` for a fixed rate on a manifest-pinned target; else refused |
//! | max spent, native | refused, declared or not (any call value): §6.1 names a `TxValue` mode the model does not have |
//! | min received, market | `NativeArg`, or `NativeCheck` from a router balance check ([`assign_balance_check`]); else refused, also when a market yield of the class map declares none |
//! | min received, protocol rate | `NativeArg`; `SimulationGateOnly(ProtocolRateOnEoa)` for a fixed rate on a manifest-pinned target; else refused, also when a protocol-rate entry of the class map has neither a minimum nor a max spent |
//! | min received, discovered | none: no step bound, and never spent in the same round (`E7101`) |
//! | deadline | equal to the round deadline (§7.2); `NativeArg`; a non-market step without a deadline argument gets `SimulationGateOnly(NoDeadlineArg)` and is cancelled at expiry; a market step without one is refused |
//! | recipient | `NativeArg`, and the address must be the holder |
//! | code identity | `SimulationGateOnly(CodeIdentityOnEoa)`; a call target without a pin, or two identities for one address, is refused |
//!
//! **What "native argument" checks.** A `NativeArg` mode is assigned only when the bound is
//! non-vacuous (a minimum of zero, a maximum of `U256::MAX`, a deadline after the round deadline
//! and a recipient other than the holder are vacuous), the call's parameter [`AbiShape`] is
//! provided, and decoding the call's ABI-encoded arguments at the exact [`ArgPath`] yields the
//! bound's exact scalar value and canonical type (`uintN` for amounts/deadlines, `address` for
//! recipients). A missing ABI shape, unknown path, truncated payload, dirty padding bits, or value
//! sitting in a different argument fails closed with [`Unenforceable::NotInCalldata`].

#![deny(clippy::arithmetic_side_effects)]

use std::cmp::Ordering;
use std::fmt;

use alloy_primitives::{Address, U256};
use hpm_domain::{AccountStack, AssetId, AssetKind};
use hpm_execution_ir::model::{
    AbiScalar, AbiShape, ApprovalSpec, ArgPath, ArgStep, BalanceCheckSpec, BoundCall, BoundKind,
    BoundSource, CodeIdentity, DeclaredBound, EnforcementMode, GuardCheckRef, GuardSection,
    RateKind, SimOnlyReason, StepBound, YieldClass, YieldClassMap,
};

use crate::approval_allowance;
use crate::guard::{
    DecodedGuardDetails, SnapshotBalanceDeltaCheck, SnapshotMaxSpendCheck,
    SnapshotPostConditionBundle,
};
use crate::v2::{Layering, RoundLoweringError};

/// Why a bound has no inclusion-time enforcement point on the holder (`E7100`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed refusal reasons of the §6.1 matrix"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Unenforceable {
    /// The bound's source cannot carry this kind of bound (a minimum by `allowance()`, a
    /// recipient or deadline without an argument, a native amount by an argument).
    SourceMismatch,
    /// Native value is bounded by the transaction value, and the model has no mode for it.
    TxValueMode,
    /// The bound limits nothing: a minimum of zero, a maximum of `U256::MAX`, or a deadline
    /// after the round deadline.
    Vacuous,
    /// A deadline before the round deadline: every deadline equals the approval's expiry (§7.2),
    /// and a step without a deadline argument is cancelled only at that expiry.
    DeadlineMismatch,
    /// The recipient is not the holder.
    ForeignRecipient,
    /// The bound's value is not an ABI word of the calldata.
    NotInCalldata,
    /// A protocol-rate amount without an argument whose rate is not declared fixed (DD-42).
    RateNotFixed,
    /// A fixed protocol rate on a target whose pin is not a manifest entry (DD-42).
    TargetNotManifestPinned,
    /// A market step's minimum or deadline without an argument.
    MarketNeedsArgument,
    /// A market or protocol-rate yield of the class map whose minimum the step does not declare
    /// (INV-DS-06).
    MissingMinimum,
    /// A declared code identity disagrees with the call's pin of the same address, or two pins
    /// name one address.
    IdentityConflict,
    /// The `allowance()` source names no preceding ERC-20 approval of this asset to this
    /// target, or not the last one before the call (an ERC-721 approval is never an amount).
    ApprovalMissing,
    /// The approval lets the target pull more than the bound allows.
    ApprovalExceedsBound,
    /// A call to the token between the approval and its consumer may change the allowance.
    AllowanceMayChange,
    /// The balance check's floor does not guarantee the minimum over the balance before the
    /// batch.
    FloorBelowBound,
    /// A single call declares duplicate `MaxSpent` bounds for the same asset, which would inflate
    /// approval consumption caps.
    DuplicateBound,
}

impl fmt::Display for Unenforceable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SourceMismatch => "its source cannot carry this bound",
            Self::TxValueMode => "native value has no transaction-value enforcement mode",
            Self::Vacuous => "the bound is vacuous",
            Self::DeadlineMismatch => "the deadline is not the approval's expiry",
            Self::ForeignRecipient => "the recipient is not the holder",
            Self::NotInCalldata => "the bound's value does not match the decoded ABI argument",
            Self::RateNotFixed => "the protocol rate is not declared fixed",
            Self::TargetNotManifestPinned => "the target is not manifest-pinned",
            Self::MarketNeedsArgument => "a market step needs a native argument",
            Self::MissingMinimum => "the step declares no minimum for this yield",
            Self::IdentityConflict => "the code identity disagrees with the call's pin",
            Self::ApprovalMissing => "no exact ERC-20 approval precedes the call",
            Self::ApprovalExceedsBound => "the approval exceeds the bound",
            Self::AllowanceMayChange => "a call to the token may change the allowance first",
            Self::FloorBelowBound => "the balance floor does not guarantee the minimum",
            Self::DuplicateBound => "the call declares duplicate max-spent bounds for one asset",
        })
    }
}

/// Assigns one enforcement mode to every bound of `call` (§6.1).
///
/// `abi_shape` is the parameter tuple [`AbiShape`] of `call` used to decode `NativeArg` bounds at
/// their exact [`ArgPath`] (pass `None` only when `call` has no `BoundSource::Arg` bounds; any
/// `BoundSource::Arg` bound without an ABI shape fails closed with `NotInCalldata`).
/// `deadline` is the round deadline (the approval's expiry): every declared deadline must equal
/// it, and it is the engine's own deadline bound of a step whose provider declares none.
/// `guard` is the decoded guard of a Safe batch; a sequential holder has none. Returns the
/// declared bounds in order (a discovered minimum excluded), then the engine deadline when none
/// is declared, then one code-identity bound per pin not already declared.
///
/// An `Allowance` mode is provisional here: it holds only once the round's approval it names is
/// checked against the bound, which `lower_round` does over the whole round.
///
/// # Errors
///
/// Returns [`RoundLoweringError::UnenforceableBound`] or [`RoundLoweringError::UnpinnedTarget`]
/// (`E7100`) when a mandatory bound has no mode: a declared bound, a market or protocol-rate
/// yield of `classes` the step does not bound, or native value. Returns
/// [`RoundLoweringError::UnsupportedLayering`] (`E1208`) for a Safe stack or a guard offered to
/// an EOA.
pub fn assign_enforcement(
    stack: &AccountStack,
    call: &BoundCall,
    abi_shape: Option<&AbiShape>,
    classes: &YieldClassMap,
    guard: Option<&DecodedGuardDetails>,
    deadline: u64,
) -> Result<Vec<StepBound>, RoundLoweringError> {
    match (stack, guard) {
        (AccountStack::Eoa(eoa), None) => {
            assign_eoa(eoa.address, call, abi_shape, classes, deadline)
        }
        (AccountStack::Eoa(_), Some(_)) => Err(RoundLoweringError::UnsupportedLayering(
            Layering::GuardOnSequentialHolder,
        )),
        (AccountStack::Safe(_), _) => Err(RoundLoweringError::UnsupportedLayering(
            Layering::SafeHolder,
        )),
    }
}

/// [`assign_enforcement`] for the EOA `holder`.
pub(crate) fn assign_eoa(
    holder: Address,
    call: &BoundCall,
    abi_shape: Option<&AbiShape>,
    classes: &YieldClassMap,
    round_deadline: u64,
) -> Result<Vec<StepBound>, RoundLoweringError> {
    EoaStep {
        holder,
        call,
        abi_shape,
        classes,
        round_deadline,
    }
    .assign(None)
}

pub(crate) fn assign_atomic(
    holder: Address,
    call: &BoundCall,
    abi_shape: Option<&AbiShape>,
    classes: &YieldClassMap,
    round_deadline: u64,
) -> Result<(Vec<StepBound>, SnapshotPostConditionBundle), RoundLoweringError> {
    let mut guard = SnapshotPostConditionBundle {
        deadline: U256::from(round_deadline),
        ..SnapshotPostConditionBundle::default()
    };
    let bounds = EoaStep {
        holder,
        call,
        abi_shape,
        classes,
        round_deadline,
    }
    .assign(Some(&mut guard))?;
    Ok((bounds, guard))
}

/// Maps a router balance check to `NativeCheck` (§6.1 "Min received, market"; §6.2 command
/// batches).
///
/// `command` is the check's index among the batch's commands, `pre_balance` the holder's
/// planned balance of `check.asset` before the batch, and `min_received` the batch's enforced
/// minimum output of that asset (the sum of its legs' minimum outputs). The command enforces the
/// absolute floor `check.min_balance`; the bound carries `min_received`, the increase over
/// `pre_balance` that floor guarantees, because the gate simulation checks bounds against
/// measured deltas.
///
/// # Errors
///
/// Returns [`RoundLoweringError::UnenforceableBound`] (`E7100`) when the check is on another
/// owner than `holder`, `min_received` is zero, or the floor is below
/// `pre_balance + min_received`.
pub fn assign_balance_check(
    call: u16,
    command: u16,
    holder: Address,
    check: &BalanceCheckSpec,
    pre_balance: U256,
    min_received: U256,
) -> Result<StepBound, RoundLoweringError> {
    let bound = BoundKind::MinReceived {
        asset: check.asset,
        amount: min_received,
        class: YieldClass::Market,
    };
    let guaranteed = pre_balance
        .checked_add(min_received)
        .is_some_and(|needed| check.min_balance >= needed);
    let refusal = if check.owner != holder {
        Some(Unenforceable::ForeignRecipient)
    } else if min_received.is_zero() {
        Some(Unenforceable::Vacuous)
    } else if guaranteed {
        None
    } else {
        Some(Unenforceable::FloorBelowBound)
    };
    match refusal {
        Some(reason) => Err(refuse(call, bound, reason)),
        None => Ok(StepBound {
            bound,
            mode: EnforcementMode::NativeCheck { call, command },
        }),
    }
}

/// Checks every `Allowance` mode of a round against the approval it names.
///
/// An `Allowance { approval_call }` mode on a max-spent bound of `calls[k]` holds only when
/// `approval_call` is the last approval of that token to `calls[k]`'s target before `k`, it is
/// an ERC-20 approval of at most the bound, and no call between them reaches the token other
/// than an approval of another spender: the approval then caps what the target can pull.
/// `assigned[k]` holds the step bounds of `calls[k]`, and `calls[k].index == k`.
///
/// # Errors
///
/// Returns [`RoundLoweringError::UnenforceableBound`] (`E7100`) for the first `Allowance` mode
/// that does not hold.
pub(crate) fn verify_allowance_caps(
    calls: &[BoundCall],
    assigned: &[Vec<StepBound>],
) -> Result<(), RoundLoweringError> {
    for (position, (call, bounds)) in calls.iter().zip(assigned).enumerate() {
        let earlier = calls.get(..position).unwrap_or_default();
        for step_bound in bounds {
            if let (
                BoundKind::MaxSpent { asset, amount },
                EnforcementMode::Allowance { approval_call },
            ) = (&step_bound.bound, &step_bound.mode)
            {
                allowance_cap(earlier, call.target, *asset, *amount, *approval_call)
                    .map_err(|reason| refuse(call.index, step_bound.bound.clone(), reason))?;
            }
        }
    }
    Ok(())
}

/// Whether the approval `approval_call` among `earlier` caps a pull of `asset` by `spender` at
/// `max`.
fn allowance_cap(
    earlier: &[BoundCall],
    spender: Address,
    asset: AssetId,
    max: U256,
    approval_call: u16,
) -> Result<(), Unenforceable> {
    let AssetKind::Erc20(token) = asset.kind else {
        return Err(Unenforceable::SourceMismatch);
    };
    let approves_pair = |call: &BoundCall| {
        call.approval
            .as_ref()
            .is_some_and(|spec| spec.token == token && spec.spender == spender)
    };
    let Some(position) = earlier.iter().rposition(approves_pair) else {
        return Err(Unenforceable::ApprovalMissing);
    };
    let (governing, between) = earlier
        .get(position..)
        .and_then(<[BoundCall]>::split_first)
        .ok_or(Unenforceable::ApprovalMissing)?;
    let allowance = governing
        .approval
        .as_ref()
        .and_then(approval_allowance)
        .filter(|_| governing.index == approval_call)
        .ok_or(Unenforceable::ApprovalMissing)?;
    if allowance == U256::MAX {
        return Err(Unenforceable::Vacuous);
    }
    if between
        .iter()
        .any(|call| call.target == token && call.approval.is_none())
    {
        Err(Unenforceable::AllowanceMayChange)
    } else if allowance > max {
        Err(Unenforceable::ApprovalExceedsBound)
    } else {
        Ok(())
    }
}

/// Checks that no ERC-20 approval of the round exceeds what its consumers may spend (§6.1 "an
/// exact approval", DD-43).
///
/// The consumers of `calls[a]`'s approval are the later calls to its spender, up to the next
/// approval of the same token and spender; together their declared max-spent bounds of the
/// token cap the approval. Unlimited (`U256::MAX`) approvals, duplicate `(call, asset)` max-spent
/// entries, and `U256` summation overflows are unconditionally rejected fail-closed. A revocation
/// (zero) always passes. Allowances set by an earlier plan are outside the round and stay with
/// flow and the gate.
///
/// # Errors
///
/// Returns [`RoundLoweringError::UnenforceableBound`] (`E7100`) on any unlimited approval,
/// duplicate consumer bound, summation overflow, or approval exceeding its consumers' total.
pub(crate) fn verify_exact_approvals(calls: &[BoundCall]) -> Result<(), RoundLoweringError> {
    for (position, call) in calls.iter().enumerate() {
        let Some((spec, allowance)) = call
            .approval
            .as_ref()
            .and_then(|spec| approval_allowance(spec).map(|allowance| (spec, allowance)))
        else {
            continue;
        };
        let asset = AssetId::erc20(call.chain, spec.token);
        if allowance == U256::MAX {
            return Err(refuse(
                call.index,
                BoundKind::MaxSpent {
                    asset,
                    amount: U256::MAX,
                },
                Unenforceable::Vacuous,
            ));
        }
        let later = calls.get(position.saturating_add(1)..).unwrap_or_default();
        let consumed = consumed_under(call.index, later, spec, asset)?;
        if allowance > consumed {
            return Err(refuse(
                call.index,
                BoundKind::MaxSpent {
                    asset,
                    amount: consumed,
                },
                Unenforceable::ApprovalExceedsBound,
            ));
        }
    }
    Ok(())
}

/// The total of `asset` the consumers of the approval `spec` may spend: the declared max-spent
/// bounds of the calls to its spender among `later`, up to the next approval of the same pair.
///
/// Rejects duplicate `MaxSpent` entries for `(call, asset)` and fails closed on `U256` addition
/// overflow instead of saturating to `U256::MAX`.
fn consumed_under(
    approval_call: u16,
    later: &[BoundCall],
    spec: &ApprovalSpec,
    asset: AssetId,
) -> Result<U256, RoundLoweringError> {
    let mut total = U256::ZERO;
    for call in later.iter().take_while(|call| {
        !call
            .approval
            .as_ref()
            .is_some_and(|next| next.token == spec.token && next.spender == spec.spender)
    }) {
        if call.target != spec.spender {
            continue;
        }
        let mut seen_for_call = false;
        for declared in &call.bounds {
            if let BoundKind::MaxSpent {
                asset: spent,
                amount,
            } = declared.kind
                && spent == asset
            {
                if seen_for_call {
                    return Err(refuse(
                        call.index,
                        BoundKind::MaxSpent { asset, amount },
                        Unenforceable::DuplicateBound,
                    ));
                }
                seen_for_call = true;
                total = total.checked_add(amount).ok_or_else(|| {
                    refuse(
                        approval_call,
                        BoundKind::MaxSpent {
                            asset,
                            amount: U256::MAX,
                        },
                        Unenforceable::ApprovalExceedsBound,
                    )
                })?;
            }
        }
    }
    Ok(total)
}

/// Short name of a bound kind, for messages.
pub(crate) const fn bound_label(bound: &BoundKind) -> &'static str {
    match bound {
        BoundKind::MaxSpent { .. } => "max-spent",
        BoundKind::MinReceived { .. } => "min-received",
        BoundKind::Deadline { .. } => "deadline",
        BoundKind::Recipient { .. } => "recipient",
        BoundKind::CodeIdentity { .. } => "code-identity",
    }
}

/// The `E7100` refusal of `bound` on call `call`.
fn refuse(call: u16, bound: BoundKind, reason: Unenforceable) -> RoundLoweringError {
    RoundLoweringError::UnenforceableBound {
        call,
        bound: Box::new(bound),
        reason,
    }
}

const fn guard_token(asset: AssetId) -> Address {
    match asset.kind {
        AssetKind::Native => Address::ZERO,
        AssetKind::Erc20(token) => token,
    }
}

/// One step of a sequential holder, being assigned.
struct EoaStep<'a> {
    holder: Address,
    call: &'a BoundCall,
    abi_shape: Option<&'a AbiShape>,
    classes: &'a YieldClassMap,
    round_deadline: u64,
}

impl EoaStep<'_> {
    /// The step's bounds with their modes, in the order [`assign_enforcement`] documents.
    fn assign(
        &self,
        mut guard: Option<&mut SnapshotPostConditionBundle>,
    ) -> Result<Vec<StepBound>, RoundLoweringError> {
        let mut pin_index =
            (self.call.pins.len() > PIN_INDEX_THRESHOLD).then(|| PinIndex::build(&self.call.pins));
        let target_pinned = pin_index.as_ref().map_or_else(
            || self.call.pins.iter().any(|(at, _)| *at == self.call.target),
            |index| index.contains(self.call.target),
        );
        if !target_pinned {
            return Err(RoundLoweringError::UnpinnedTarget {
                call: self.call.index,
                target: self.call.target,
            });
        }
        let pricing = self.pricing();
        let native = AssetId::native(self.call.chain);
        let mut has_native_max_spent = false;
        let mut has_deadline = false;
        let mut bounds = Vec::with_capacity(
            self.call
                .bounds
                .len()
                .saturating_add(self.call.pins.len())
                .saturating_add(1),
        );
        for declared in &self.call.bounds {
            let mode_res = match (&declared.kind, pin_index.as_mut()) {
                (BoundKind::CodeIdentity { address, pin }, Some(index)) => {
                    index.check_and_mark_declared(*address, pin).map(Some)
                }
                _ => self.declared_mode_with_guard(declared, pricing, guard.as_deref_mut()),
            };
            let mode = mode_res
                .map_err(|reason| refuse(self.call.index, declared.kind.clone(), reason))?;
            if let Some(mode) = mode {
                match declared.kind {
                    BoundKind::MaxSpent { asset, .. } if asset == native => {
                        has_native_max_spent = true;
                    }
                    BoundKind::Deadline { .. } => {
                        has_deadline = true;
                    }
                    _ => {}
                }
                bounds.push(StepBound {
                    bound: declared.kind.clone(),
                    mode,
                });
            }
        }
        let atomic = guard.is_some();
        if let Some(guard) = guard {
            if !self.call.value.is_zero() && !has_native_max_spent {
                let bound = BoundKind::MaxSpent {
                    asset: native,
                    amount: self.call.value,
                };
                let mode = self
                    .guard_spend(guard, native, self.call.value)
                    .map_err(|reason| {
                        refuse(
                            self.call.index,
                            BoundKind::MaxSpent {
                                asset: native,
                                amount: self.call.value,
                            },
                            reason,
                        )
                    })?;
                bounds.push(StepBound { bound, mode });
            }
        } else {
            self.refuse_native_value()?;
        }
        if !has_deadline {
            bounds.push(self.engine_deadline(if atomic { Pricing::Other } else { pricing })?);
        }
        for (address, pin) in &self.call.pins {
            self.refuse_conflicting_pin(*address, pin, pin_index.as_ref())?;
            let already_declared = pin_index.as_mut().map_or_else(
                || declares_identity(&bounds, *address, pin),
                |index| index.mark_emitted(*address),
            );
            if !already_declared {
                bounds.push(StepBound {
                    bound: BoundKind::CodeIdentity {
                        address: *address,
                        pin: pin.clone(),
                    },
                    mode: EnforcementMode::SimulationGateOnly(SimOnlyReason::CodeIdentityOnEoa),
                });
            }
        }
        self.require_minimums(&bounds)?;
        Ok(bounds)
    }

    fn declared_mode_with_guard(
        &self,
        declared: &DeclaredBound,
        pricing: Pricing,
        guard: Option<&mut SnapshotPostConditionBundle>,
    ) -> Result<Option<EnforcementMode>, Unenforceable> {
        let Some(guard) = guard else {
            return self.declared_mode(declared, pricing);
        };
        match (&declared.kind, &declared.by) {
            (BoundKind::MaxSpent { asset, amount }, BoundSource::None) => {
                self.guard_spend(guard, *asset, *amount).map(Some)
            }
            (BoundKind::MaxSpent { asset, amount }, BoundSource::TxValue)
                if asset.kind == AssetKind::Native && *amount == self.call.value =>
            {
                self.guard_spend(guard, *asset, *amount).map(Some)
            }
            (
                BoundKind::MinReceived {
                    asset,
                    amount,
                    class,
                },
                BoundSource::None,
            ) if *class != YieldClass::Discovered => {
                self.guard_receive(guard, *asset, *amount).map(Some)
            }
            (BoundKind::Deadline { .. }, BoundSource::None) => {
                self.declared_mode(declared, Pricing::Other)
            }
            _ => self.declared_mode(declared, pricing),
        }
    }

    fn guard_spend(
        &self,
        guard: &mut SnapshotPostConditionBundle,
        asset: AssetId,
        amount: U256,
    ) -> Result<EnforcementMode, Unenforceable> {
        if amount == U256::MAX || (asset.kind == AssetKind::Native && amount < self.call.value) {
            return Err(Unenforceable::Vacuous);
        }
        let index = u16::try_from(guard.snapshotMaxSpends.len())
            .map_err(|_| Unenforceable::SourceMismatch)?;
        guard.snapshotMaxSpends.push(SnapshotMaxSpendCheck {
            token: guard_token(asset),
            account: self.holder,
            maxSpend: amount,
        });
        Ok(self.guard_mode(GuardSection::SnapshotMaxSpend, index))
    }

    fn guard_receive(
        &self,
        guard: &mut SnapshotPostConditionBundle,
        asset: AssetId,
        amount: U256,
    ) -> Result<EnforcementMode, Unenforceable> {
        if amount.is_zero() {
            return Err(Unenforceable::Vacuous);
        }
        let index = u16::try_from(guard.snapshotBalanceDeltas.len())
            .map_err(|_| Unenforceable::SourceMismatch)?;
        guard.snapshotBalanceDeltas.push(SnapshotBalanceDeltaCheck {
            token: guard_token(asset),
            account: self.holder,
            minIncrease: amount,
            maxDecrease: U256::ZERO,
        });
        Ok(self.guard_mode(GuardSection::SnapshotBalanceDelta, index))
    }

    const fn guard_mode(&self, section: GuardSection, index: u16) -> EnforcementMode {
        EnforcementMode::BatchGuard {
            guard_call: self.call.index,
            check: GuardCheckRef { section, index },
        }
    }

    /// The mode of one declared bound; `None` for a discovered minimum, which has none.
    fn declared_mode(
        &self,
        declared: &DeclaredBound,
        pricing: Pricing,
    ) -> Result<Option<EnforcementMode>, Unenforceable> {
        match &declared.kind {
            BoundKind::MaxSpent { asset, amount } => {
                self.max_spent_mode(*asset, *amount, &declared.by).map(Some)
            }
            BoundKind::MinReceived {
                asset,
                amount,
                class,
            } => self.min_received_mode(*asset, *amount, *class, &declared.by),
            BoundKind::Deadline { unix } => self
                .declared_deadline_mode(*unix, &declared.by, pricing)
                .map(Some),
            BoundKind::Recipient { address } => {
                self.recipient_mode(*address, &declared.by).map(Some)
            }
            BoundKind::CodeIdentity { address, pin } => {
                self.code_identity_mode(*address, pin).map(Some)
            }
        }
    }

    /// Max spent: an exact argument, the step's own approval, or a fixed protocol rate.
    fn max_spent_mode(
        &self,
        asset: AssetId,
        amount: U256,
        by: &BoundSource,
    ) -> Result<EnforcementMode, Unenforceable> {
        if amount == U256::MAX {
            return Err(Unenforceable::Vacuous);
        }
        match (asset.kind, by) {
            (AssetKind::Native, BoundSource::TxValue) => Err(Unenforceable::TxValueMode),
            (AssetKind::Erc20(_), BoundSource::Arg { path }) => {
                self.native_arg(path, ExpectedArg::Uint(amount))
            }
            (AssetKind::Erc20(_), BoundSource::Allowance { approval_call }) => {
                Ok(EnforcementMode::Allowance {
                    approval_call: *approval_call,
                })
            }
            (AssetKind::Erc20(_), BoundSource::None) => self.fixed_protocol_rate(asset),
            (AssetKind::Erc20(_), BoundSource::TxValue)
            | (
                AssetKind::Native,
                BoundSource::Arg { .. } | BoundSource::Allowance { .. } | BoundSource::None,
            ) => Err(Unenforceable::SourceMismatch),
        }
    }

    /// Min received: an argument, or a fixed protocol rate; a discovered yield has no bound.
    fn min_received_mode(
        &self,
        asset: AssetId,
        amount: U256,
        class: YieldClass,
        by: &BoundSource,
    ) -> Result<Option<EnforcementMode>, Unenforceable> {
        let without_argument = match class {
            YieldClass::Discovered => return Ok(None),
            YieldClass::Market => Err(Unenforceable::MarketNeedsArgument),
            YieldClass::ProtocolRate => self.fixed_protocol_rate(asset),
        };
        if amount.is_zero() {
            return Err(Unenforceable::Vacuous);
        }
        match by {
            BoundSource::Arg { path } => self.native_arg(path, ExpectedArg::Uint(amount)),
            BoundSource::None => without_argument,
            BoundSource::TxValue | BoundSource::Allowance { .. } => {
                Err(Unenforceable::SourceMismatch)
            }
        }
        .map(Some)
    }

    /// A declared deadline, which must be the round deadline: an argument, or the gate and a
    /// cancel at expiry off-market.
    fn declared_deadline_mode(
        &self,
        unix: u64,
        by: &BoundSource,
        pricing: Pricing,
    ) -> Result<EnforcementMode, Unenforceable> {
        match unix.cmp(&self.round_deadline) {
            Ordering::Greater => return Err(Unenforceable::Vacuous),
            Ordering::Less => return Err(Unenforceable::DeadlineMismatch),
            Ordering::Equal => {}
        }
        match by {
            BoundSource::Arg { path } => self.native_arg(path, ExpectedArg::Uint(U256::from(unix))),
            BoundSource::None => no_deadline_argument(pricing),
            BoundSource::TxValue | BoundSource::Allowance { .. } => {
                Err(Unenforceable::SourceMismatch)
            }
        }
    }

    /// The engine's deadline bound of a step whose provider declares none.
    fn engine_deadline(&self, pricing: Pricing) -> Result<StepBound, RoundLoweringError> {
        let bound = BoundKind::Deadline {
            unix: self.round_deadline,
        };
        match no_deadline_argument(pricing) {
            Ok(mode) => Ok(StepBound { bound, mode }),
            Err(reason) => Err(refuse(self.call.index, bound, reason)),
        }
    }

    /// A recipient: the holder, carried by an argument.
    fn recipient_mode(
        &self,
        address: Address,
        by: &BoundSource,
    ) -> Result<EnforcementMode, Unenforceable> {
        if address != self.holder {
            return Err(Unenforceable::ForeignRecipient);
        }
        match by {
            BoundSource::Arg { path } => self.native_arg(path, ExpectedArg::Address(address)),
            BoundSource::TxValue | BoundSource::Allowance { .. } | BoundSource::None => {
                Err(Unenforceable::SourceMismatch)
            }
        }
    }

    /// A declared code identity, gate-checked, which must agree with the call's pin of the
    /// address.
    fn code_identity_mode(
        &self,
        address: Address,
        pin: &CodeIdentity,
    ) -> Result<EnforcementMode, Unenforceable> {
        if self
            .call
            .pins
            .iter()
            .any(|(at, held)| *at == address && held != pin)
        {
            Err(Unenforceable::IdentityConflict)
        } else {
            Ok(EnforcementMode::SimulationGateOnly(
                SimOnlyReason::CodeIdentityOnEoa,
            ))
        }
    }

    /// Refuses a pin of `address` when the call pins it a second time with another identity.
    fn refuse_conflicting_pin(
        &self,
        address: Address,
        pin: &CodeIdentity,
        pin_index: Option<&PinIndex<'_>>,
    ) -> Result<(), RoundLoweringError> {
        let mode = pin_index.map_or_else(
            || self.code_identity_mode(address, pin),
            |index| index.check_pin(address, pin),
        );
        mode.map(drop).map_err(|reason| {
            refuse(
                self.call.index,
                BoundKind::CodeIdentity {
                    address,
                    pin: pin.clone(),
                },
                reason,
            )
        })
    }

    /// Refuses native value: its max spent is mandatory and has no mode (§6.1 "native value:
    /// `TxValue`"), whether the provider declares it or not.
    fn refuse_native_value(&self) -> Result<(), RoundLoweringError> {
        if self.call.value.is_zero() {
            return Ok(());
        }
        Err(refuse(
            self.call.index,
            BoundKind::MaxSpent {
                asset: AssetId::native(self.call.chain),
                amount: self.call.value,
            },
            Unenforceable::TxValueMode,
        ))
    }

    /// Refuses a market or protocol-rate yield of the class map that the step leaves unbounded.
    ///
    /// A market yield needs a market minimum. A protocol-rate entry needs a minimum or a max
    /// spent of its asset, because the class map also lists assets spent at a protocol rate. A
    /// declared discovered minimum has no step bound, so it never covers a priced entry.
    fn require_minimums(&self, bounds: &[StepBound]) -> Result<(), RoundLoweringError> {
        let missing = self
            .classes
            .by_call
            .iter()
            .filter(|&(&(index, _), _)| index == self.call.index)
            .find(|&(&(_, asset), &(class, _))| !bounds_yield(bounds, asset, class));
        match missing {
            Some((&(_, asset), &(class, _))) => Err(refuse(
                self.call.index,
                BoundKind::MinReceived {
                    asset,
                    amount: U256::ZERO,
                    class,
                },
                Unenforceable::MissingMinimum,
            )),
            None => Ok(()),
        }
    }

    /// `NativeArg` when `self.abi_shape` is present and decoding `self.call.calldata[4..]` at the
    /// exact `path` yields `expected` with canonical ABI typing and zero dirty padding bits.
    fn native_arg(
        &self,
        path: &ArgPath,
        expected: ExpectedArg,
    ) -> Result<EnforcementMode, Unenforceable> {
        let Some(shape) = self.abi_shape else {
            return Err(Unenforceable::NotInCalldata);
        };
        if matches_arg_at_path(&self.call.calldata, shape, path, expected) {
            Ok(EnforcementMode::NativeArg {
                call: self.call.index,
                path: path.clone(),
            })
        } else {
            Err(Unenforceable::NotInCalldata)
        }
    }

    /// `SimulationGateOnly(ProtocolRateOnEoa)` for a fixed rate on a manifest-pinned target
    /// (DD-42).
    fn fixed_protocol_rate(&self, asset: AssetId) -> Result<EnforcementMode, Unenforceable> {
        match self.classes.by_call.get(&(self.call.index, asset)) {
            Some((YieldClass::ProtocolRate, RateKind::Fixed)) if self.target_is_manifest() => Ok(
                EnforcementMode::SimulationGateOnly(SimOnlyReason::ProtocolRateOnEoa),
            ),
            Some((YieldClass::ProtocolRate, RateKind::Fixed)) => {
                Err(Unenforceable::TargetNotManifestPinned)
            }
            _ => Err(Unenforceable::RateNotFixed),
        }
    }

    /// Whether the call target's pin is a contracts-manifest entry.
    fn target_is_manifest(&self) -> bool {
        self.call.pins.iter().any(|(at, pin)| {
            *at == self.call.target && matches!(pin, CodeIdentity::Manifest { .. })
        })
    }

    /// Whether the step converts at a market price: a declared market minimum, or a market
    /// yield in the class map.
    fn pricing(&self) -> Pricing {
        let declared = self.call.bounds.iter().any(|b| {
            matches!(
                b.kind,
                BoundKind::MinReceived {
                    class: YieldClass::Market,
                    ..
                }
            )
        });
        let classified = self
            .classes
            .by_call
            .iter()
            .any(|(&(index, _), &(class, _))| {
                index == self.call.index && class == YieldClass::Market
            });
        if declared || classified {
            Pricing::Market
        } else {
            Pricing::Other
        }
    }
}

/// Whether a step converts at a market price, which makes its deadline mandatory (§6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pricing {
    /// A market conversion (a swap, a concentrated-liquidity mint).
    Market,
    /// Anything else.
    Other,
}

/// The mode of a deadline the call carries in no argument: refused on a market step, else
/// enforced by the gate and a cancel at expiry (DD-42).
const fn no_deadline_argument(pricing: Pricing) -> Result<EnforcementMode, Unenforceable> {
    match pricing {
        Pricing::Market => Err(Unenforceable::MarketNeedsArgument),
        Pricing::Other => Ok(EnforcementMode::SimulationGateOnly(
            SimOnlyReason::NoDeadlineArg,
        )),
    }
}

/// Minimum `call.pins.len()` before indexing pins in a single `HashMap` to avoid `O(P^2 + P*B)`
/// linear scans while keeping small calls zero-extra-allocation.
const PIN_INDEX_THRESHOLD: usize = 24;

/// State of one contract address in [`PinIndex`].
enum PinSlot<'a> {
    /// All pins seen for this address agree on this identity, not yet emitted into `bounds`.
    Pending(&'a CodeIdentity),
    /// All pins seen for this address agree on this identity and it has been emitted into `bounds`.
    Emitted(&'a CodeIdentity),
    /// At least two pins for this address disagree on their identity.
    Conflict,
}

/// Single-allocation `O(P)` index over `BoundCall::pins` preserving exact linear conflict and
/// deduplication semantics.
struct PinIndex<'a> {
    by_address: std::collections::HashMap<Address, PinSlot<'a>>,
}

impl<'a> PinIndex<'a> {
    fn build(pins: &'a [(Address, CodeIdentity)]) -> Self {
        let mut by_address = std::collections::HashMap::with_capacity(pins.len());
        for (address, pin) in pins {
            match by_address.entry(*address) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(PinSlot::Pending(pin));
                }
                std::collections::hash_map::Entry::Occupied(mut slot) => match slot.get() {
                    PinSlot::Pending(held) | PinSlot::Emitted(held) if *held == pin => {}
                    PinSlot::Pending(_) | PinSlot::Emitted(_) | PinSlot::Conflict => {
                        slot.insert(PinSlot::Conflict);
                    }
                },
            }
        }
        Self { by_address }
    }

    fn contains(&self, address: Address) -> bool {
        self.by_address.contains_key(&address)
    }

    fn check_pin(
        &self,
        address: Address,
        pin: &CodeIdentity,
    ) -> Result<EnforcementMode, Unenforceable> {
        match self.by_address.get(&address) {
            None => Ok(EnforcementMode::SimulationGateOnly(
                SimOnlyReason::CodeIdentityOnEoa,
            )),
            Some(PinSlot::Pending(held) | PinSlot::Emitted(held)) if *held == pin => Ok(
                EnforcementMode::SimulationGateOnly(SimOnlyReason::CodeIdentityOnEoa),
            ),
            Some(PinSlot::Pending(_) | PinSlot::Emitted(_) | PinSlot::Conflict) => {
                Err(Unenforceable::IdentityConflict)
            }
        }
    }

    fn check_and_mark_declared(
        &mut self,
        address: Address,
        pin: &CodeIdentity,
    ) -> Result<EnforcementMode, Unenforceable> {
        let mode = || EnforcementMode::SimulationGateOnly(SimOnlyReason::CodeIdentityOnEoa);
        self.by_address.get_mut(&address).map_or_else(
            || Ok(mode()),
            |slot| match *slot {
                PinSlot::Pending(held) if held == pin => {
                    *slot = PinSlot::Emitted(held);
                    Ok(mode())
                }
                PinSlot::Emitted(held) if held == pin => Ok(mode()),
                PinSlot::Pending(_) | PinSlot::Emitted(_) | PinSlot::Conflict => {
                    Err(Unenforceable::IdentityConflict)
                }
            },
        )
    }

    fn mark_emitted(&mut self, address: Address) -> bool {
        self.by_address
            .get_mut(&address)
            .is_some_and(|slot| match *slot {
                PinSlot::Pending(held) => {
                    *slot = PinSlot::Emitted(held);
                    false
                }
                PinSlot::Emitted(_) | PinSlot::Conflict => true,
            })
    }
}

/// Whether `bounds` already hold the code identity `pin` of `address`.
fn declares_identity(bounds: &[StepBound], address: Address, pin: &CodeIdentity) -> bool {
    bounds.iter().any(|b| {
        matches!(&b.bound, BoundKind::CodeIdentity { address: at, pin: held } if *at == address && held == pin)
    })
}

#[cfg(test)]
mod pin_index_differential_tests {
    use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256};
    use hpm_domain::{AssetId, Chain};
    use hpm_execution_ir::model::{
        BoundCall, BoundKind, BoundSource, CodeIdentity, DeclaredBound, EnforcementMode,
        IntentIndex, SimOnlyReason, StepBound, YieldClassMap,
    };

    use super::{EoaStep, Pricing, declares_identity, refuse};
    use crate::guard::SnapshotPostConditionBundle;
    use crate::v2::RoundLoweringError;

    /// Reference linear oracle preserving the exact pre-`PinIndex` `EoaStep::assign` semantics.
    fn assign_linear_oracle(
        step: &EoaStep<'_>,
        mut guard: Option<&mut SnapshotPostConditionBundle>,
    ) -> Result<Vec<StepBound>, RoundLoweringError> {
        if !step.call.pins.iter().any(|(at, _)| *at == step.call.target) {
            return Err(RoundLoweringError::UnpinnedTarget {
                call: step.call.index,
                target: step.call.target,
            });
        }
        let pricing = step.pricing();
        let mut bounds = Vec::new();
        for declared in &step.call.bounds {
            let mode = step
                .declared_mode_with_guard(declared, pricing, guard.as_deref_mut())
                .map_err(|reason| refuse(step.call.index, declared.kind.clone(), reason))?;
            if let Some(mode) = mode {
                bounds.push(StepBound {
                    bound: declared.kind.clone(),
                    mode,
                });
            }
        }
        let atomic = guard.is_some();
        if let Some(guard) = guard {
            let native = AssetId::native(step.call.chain);
            if !step.call.value.is_zero()
                && !bounds.iter().any(
                    |bound| matches!(bound.bound, BoundKind::MaxSpent { asset, .. } if asset == native),
                )
            {
                let bound = BoundKind::MaxSpent {
                    asset: native,
                    amount: step.call.value,
                };
                let mode = step
                    .guard_spend(guard, native, step.call.value)
                    .map_err(|reason| {
                        refuse(
                            step.call.index,
                            BoundKind::MaxSpent {
                                asset: native,
                                amount: step.call.value,
                            },
                            reason,
                        )
                    })?;
                bounds.push(StepBound { bound, mode });
            }
        } else {
            step.refuse_native_value()?;
        }
        if !bounds
            .iter()
            .any(|b| matches!(b.bound, BoundKind::Deadline { .. }))
        {
            bounds.push(step.engine_deadline(if atomic { Pricing::Other } else { pricing })?);
        }
        for (address, pin) in &step.call.pins {
            step.refuse_conflicting_pin(*address, pin, None)?;
            if !declares_identity(&bounds, *address, pin) {
                bounds.push(StepBound {
                    bound: BoundKind::CodeIdentity {
                        address: *address,
                        pin: pin.clone(),
                    },
                    mode: EnforcementMode::SimulationGateOnly(SimOnlyReason::CodeIdentityOnEoa),
                });
            }
        }
        step.require_minimums(&bounds)?;
        Ok(bounds)
    }

    fn addr(idx: u16) -> Address {
        let mut raw = [0_u8; 20];
        let be = idx.to_be_bytes();
        raw[0] = 0x55;
        raw[18] = be[0];
        raw[19] = be[1];
        Address::from(raw)
    }

    fn pin(tag: u8, idx: u16) -> CodeIdentity {
        let mut raw = [tag; 32];
        let be = idx.to_be_bytes();
        raw[30] = be[0];
        raw[31] = be[1];
        CodeIdentity::Manifest {
            id: format!("contract_{tag}_{idx}"),
            codehash: B256::from(raw),
            proxy: None,
        }
    }

    fn make_call(
        target: Address,
        value: U256,
        bounds: Vec<DeclaredBound>,
        pins: Vec<(Address, CodeIdentity)>,
    ) -> BoundCall {
        BoundCall {
            index: 3,
            chain: Chain::Base,
            intent: IntentIndex(0),
            target,
            value,
            calldata: AlloyBytes::new(),
            bounds,
            pins,
            approval: None,
            verify: Vec::new(),
        }
    }

    fn assert_parity(call: &BoundCall, label: &str) {
        let holder = addr(0xFFFF);
        let classes = YieldClassMap::default();
        let deadline = 1_800_000_000_u64;
        let step = EoaStep {
            holder,
            call,
            abi_shape: None,
            classes: &classes,
            round_deadline: deadline,
        };

        // 1. EOA mode parity.
        let actual_eoa = step.assign(None);
        let oracle_eoa = assign_linear_oracle(&step, None);
        assert_eq!(actual_eoa, oracle_eoa, "EOA parity mismatch on {label}");

        // 2. Atomic batch-guard mode parity (both Result AND mutated guard bundle).
        let mut actual_guard = SnapshotPostConditionBundle {
            deadline: U256::from(deadline),
            ..SnapshotPostConditionBundle::default()
        };
        let mut oracle_guard = actual_guard.clone();
        let actual_atomic = step.assign(Some(&mut actual_guard));
        let oracle_atomic = assign_linear_oracle(&step, Some(&mut oracle_guard));
        assert_eq!(
            actual_atomic, oracle_atomic,
            "atomic Result parity mismatch on {label}"
        );
        assert_eq!(
            actual_guard, oracle_guard,
            "atomic guard parity mismatch on {label}"
        );
    }

    #[test]
    fn differential_parity_across_pin_sizes_duplicates_and_declared_bounds() {
        let native = AssetId::native(Chain::Base);
        let deadline = 1_800_000_000_u64;

        for count in [0_u16, 1, 24, 25, 64, 512] {
            let mut pins = Vec::with_capacity(usize::from(count));
            for i in 1_u16..=count {
                pins.push((addr(i), pin(1, i)));
            }
            let target = addr(1);

            // Plain case (P=0 tests unpinned target; P>=1 tests clean assign across threshold 24->25).
            let plain = make_call(target, U256::ZERO, Vec::new(), pins.clone());
            assert_parity(&plain, &format!("plain_p{count}"));

            // Native value + undeclared/declared MaxSpent and Deadline in atomic & EOA modes.
            let with_value = make_call(target, U256::from(77_u64), Vec::new(), pins.clone());
            assert_parity(&with_value, &format!("value_undeclared_p{count}"));

            let declared_native_and_deadline = vec![
                DeclaredBound {
                    call: 3,
                    kind: BoundKind::MaxSpent {
                        asset: native,
                        amount: U256::from(77_u64),
                    },
                    by: BoundSource::TxValue,
                },
                DeclaredBound {
                    call: 3,
                    kind: BoundKind::Deadline { unix: deadline },
                    by: BoundSource::None,
                },
            ];
            let with_declared = make_call(
                target,
                U256::from(77_u64),
                declared_native_and_deadline,
                pins.clone(),
            );
            assert_parity(&with_declared, &format!("value_declared_p{count}"));

            // Duplicate identical pins (including target and tail pins) + matching & extra declared CodeIdentity bounds.
            if count >= 2 {
                let mut dup_pins = pins.clone();
                dup_pins.push((addr(1), pin(1, 1)));
                dup_pins.push((addr(count), pin(1, count)));
                dup_pins.insert(1, (addr(2), pin(1, 2)));
                let declared = vec![
                    DeclaredBound {
                        call: 3,
                        kind: BoundKind::CodeIdentity {
                            address: addr(1),
                            pin: pin(1, 1),
                        },
                        by: BoundSource::None,
                    },
                    DeclaredBound {
                        call: 3,
                        kind: BoundKind::CodeIdentity {
                            address: addr(1),
                            pin: pin(1, 1),
                        },
                        by: BoundSource::None,
                    },
                    DeclaredBound {
                        call: 3,
                        kind: BoundKind::CodeIdentity {
                            address: addr(count),
                            pin: pin(1, count),
                        },
                        by: BoundSource::None,
                    },
                    DeclaredBound {
                        call: 3,
                        kind: BoundKind::CodeIdentity {
                            address: addr(9_999),
                            pin: pin(9, 9_999),
                        },
                        by: BoundSource::None,
                    },
                ];
                let dup_call = make_call(target, U256::ZERO, declared, dup_pins);
                assert_parity(&dup_call, &format!("duplicates_and_declared_p{count}"));
            }
        }
    }

    #[test]
    fn differential_parity_for_first_conflict_precedence_and_target_pin_conflicts() {
        for pad in [22_u16, 23, 60, 508] {
            let mut base_pins: Vec<(Address, CodeIdentity)> = (100_u16
                ..100_u16.saturating_add(pad))
                .map(|i| (addr(i), pin(1, i)))
                .collect();
            let a = addr(1);
            let b = addr(2);

            // Order 1: (A, p1), (B, q1), ..., (B, q2), (A, p2) -> A appears FIRST in pins so A must win!
            let mut order1 = vec![(a, pin(1, 1)), (b, pin(1, 2))];
            order1.extend(base_pins.iter().cloned());
            order1.push((b, pin(2, 2)));
            order1.push((a, pin(2, 1)));
            assert_parity(
                &make_call(a, U256::ZERO, Vec::new(), order1.clone()),
                &format!("multi_conflict_a_first_pad{pad}"),
            );

            // Order 2: (B, q1), (A, p1), ..., (A, p2), (B, q2) -> B appears FIRST in pins even though A closes sooner!
            let mut order2 = vec![(b, pin(1, 2)), (a, pin(1, 1))];
            order2.extend(base_pins.iter().cloned());
            order2.push((a, pin(2, 1)));
            order2.push((b, pin(2, 2)));
            assert_parity(
                &make_call(a, U256::ZERO, Vec::new(), order2.clone()),
                &format!("multi_conflict_b_first_pad{pad}"),
            );

            // Order 3: Unpinned target takes precedence over any pin-list conflict!
            assert_parity(
                &make_call(addr(7_777), U256::ZERO, Vec::new(), order1),
                &format!("unpinned_target_before_conflict_pad{pad}"),
            );

            // Order 4: Conflict at the very last pair of pins.
            let mut tail_conflict = Vec::with_capacity(base_pins.len().saturating_add(3));
            tail_conflict.push((a, pin(1, 1)));
            tail_conflict.append(&mut base_pins);
            tail_conflict.push((b, pin(1, 2)));
            tail_conflict.push((b, pin(2, 2)));
            assert_parity(
                &make_call(a, U256::ZERO, Vec::new(), tail_conflict),
                &format!("tail_conflict_pad{pad}"),
            );

            // Order 5: Declared CodeIdentity conflicts with one of two conflicting pins -> fails during declared pass!
            let declared_on_conflicting = vec![DeclaredBound {
                call: 3,
                kind: BoundKind::CodeIdentity {
                    address: a,
                    pin: pin(1, 1),
                },
                by: BoundSource::None,
            }];
            assert_parity(
                &make_call(a, U256::ZERO, declared_on_conflicting, order2),
                &format!("declared_hits_conflicting_pin_before_b_pad{pad}"),
            );

            // Order 6: Declared CodeIdentity disagrees with a single non-conflicting pin in call.pins.
            let mut clean_pins: Vec<(Address, CodeIdentity)> = (1_u16..=pad.saturating_add(3))
                .map(|i| (addr(i), pin(1, i)))
                .collect();
            clean_pins.push((addr(9_001), pin(1, 9_001)));
            let declared_disagrees = vec![
                DeclaredBound {
                    call: 3,
                    kind: BoundKind::CodeIdentity {
                        address: addr(2),
                        pin: pin(1, 2),
                    },
                    by: BoundSource::None,
                },
                DeclaredBound {
                    call: 3,
                    kind: BoundKind::CodeIdentity {
                        address: addr(3),
                        pin: pin(9, 3),
                    },
                    by: BoundSource::None,
                },
            ];
            assert_parity(
                &make_call(addr(1), U256::ZERO, declared_disagrees, clean_pins),
                &format!("declared_disagrees_single_pin_pad{pad}"),
            );
        }
    }
}

/// Whether `bounds` bound a yield of `asset` in `class` (see `EoaStep::require_minimums`).
fn bounds_yield(bounds: &[StepBound], asset: AssetId, class: YieldClass) -> bool {
    match class {
        YieldClass::Discovered => true,
        YieldClass::Market => bounds.iter().any(|b| {
            matches!(
                b.bound,
                BoundKind::MinReceived { asset: bounded, class: YieldClass::Market, .. }
                    if bounded == asset
            )
        }),
        YieldClass::ProtocolRate => bounds.iter().any(|b| {
            matches!(
                b.bound,
                BoundKind::MinReceived { asset: bounded, .. }
                    | BoundKind::MaxSpent { asset: bounded, .. }
                    if bounded == asset
            )
        }),
    }
}

/// Expected scalar value and canonical ABI kind for an exact `NativeArg` decoding check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpectedArg {
    /// Unsigned integer (`uint8`..=`uint256`).
    Uint(U256),
    /// 20-byte EVM `address` with 12 leading zero padding bytes.
    Address(Address),
}

/// Maximum nesting depth permitted for an [`AbiShape`] during ABI decoding.
const MAX_ABI_SHAPE_DEPTH: usize = 32;

/// Validates `shape` structurally (scalar bit/byte widths and nesting depth).
fn validate_abi_shape(shape: &AbiShape, depth: usize) -> bool {
    if depth > MAX_ABI_SHAPE_DEPTH {
        return false;
    }
    match shape {
        AbiShape::Scalar(scalar) => match scalar {
            AbiScalar::Bool | AbiScalar::Address | AbiScalar::Bytes | AbiScalar::String => true,
            AbiScalar::Uint(bits) | AbiScalar::Int(bits) => {
                (8..=256).contains(bits) && bits.is_multiple_of(8)
            }
            AbiScalar::FixedBytes(bytes) => (1..=32).contains(bytes),
        },
        AbiShape::Tuple(fields) => fields
            .iter()
            .all(|(_, field)| validate_abi_shape(field, depth.saturating_add(1))),
        AbiShape::Array(inner) | AbiShape::FixedArray(inner, _) => {
            validate_abi_shape(inner, depth.saturating_add(1))
        }
    }
}

/// Whether `shape` is dynamic under the Solidity ABI specification.
fn abi_is_dynamic(shape: &AbiShape) -> bool {
    match shape {
        AbiShape::Scalar(AbiScalar::Bytes | AbiScalar::String) | AbiShape::Array(_) => true,
        AbiShape::Scalar(_) => false,
        AbiShape::FixedArray(inner, len) => *len > 0 && abi_is_dynamic(inner),
        AbiShape::Tuple(fields) => fields.iter().any(|(_, field)| abi_is_dynamic(field)),
    }
}

/// Byte size of `shape`'s head slot inside an enclosing tuple or array (32 for dynamic types,
/// or the exact static byte width for static types).
fn abi_head_size(shape: &AbiShape) -> Option<usize> {
    if abi_is_dynamic(shape) {
        return Some(32);
    }
    match shape {
        AbiShape::Scalar(_) | AbiShape::Array(_) => Some(32),
        AbiShape::FixedArray(inner, len) => abi_head_size(inner)?.checked_mul(usize::from(*len)),
        AbiShape::Tuple(fields) => {
            let mut total = 0_usize;
            for (_, field) in fields {
                total = total.checked_add(abi_head_size(field)?)?;
            }
            Some(total)
        }
    }
}

/// Decodes a 32-byte big-endian ABI word at `offset` as a `usize` offset/length.
fn read_abi_usize(args: &[u8], offset: usize) -> Option<usize> {
    let end = offset.checked_add(32)?;
    let word = args.get(offset..end)?;
    let value = U256::from_be_slice(word);
    usize::try_from(value).ok()
}

/// Dereferences a dynamic child's relative offset against `base`, or returns `child_head` for a
/// static child.
fn resolve_child_body(
    args: &[u8],
    base: usize,
    child_head: usize,
    child_shape: &AbiShape,
) -> Option<usize> {
    if abi_is_dynamic(child_shape) {
        let rel_off = read_abi_usize(args, child_head)?;
        let target = base.checked_add(rel_off)?;
        (target <= args.len()).then_some(target)
    } else {
        Some(child_head)
    }
}

/// Resolves one step of `path` inside a container (`Tuple`, `FixedArray`, or `Array`), returning
/// the child shape and the start offset of the child's body in `args`.
fn step_abi_container<'a>(
    args: &[u8],
    container: &'a AbiShape,
    body_start: usize,
    step: ArgStep<'_>,
) -> Option<(&'a AbiShape, usize)> {
    match container {
        AbiShape::Tuple(fields) => {
            let total_head = abi_head_size_tuple(fields)?;
            if body_start.checked_add(total_head)? > args.len() {
                return None;
            }
            let idx = match step {
                ArgStep::Field(name) => {
                    let mut matched = None;
                    for (i, (field_name, _)) in fields.iter().enumerate() {
                        if field_name.as_deref() == Some(name) {
                            if matched.is_some() {
                                return None;
                            }
                            matched = Some(i);
                        }
                    }
                    matched?
                }
                ArgStep::Index(i) => {
                    let idx = usize::try_from(i).ok()?;
                    (idx < fields.len()).then_some(idx)?
                }
            };
            let mut rel_head = 0_usize;
            for (_, field) in fields.get(..idx)? {
                rel_head = rel_head.checked_add(abi_head_size(field)?)?;
            }
            let child_head = body_start.checked_add(rel_head)?;
            let child_shape = &fields.get(idx)?.1;
            let next_body = resolve_child_body(args, body_start, child_head, child_shape)?;
            Some((child_shape, next_body))
        }
        AbiShape::FixedArray(inner, len) => {
            let ArgStep::Index(i) = step else {
                return None;
            };
            let idx = usize::try_from(i).ok()?;
            let count = usize::from(*len);
            if idx >= count {
                return None;
            }
            let elem_head_sz = abi_head_size(inner)?;
            if body_start.checked_add(elem_head_sz.checked_mul(count)?)? > args.len() {
                return None;
            }
            let child_head = body_start.checked_add(elem_head_sz.checked_mul(idx)?)?;
            let next_body = resolve_child_body(args, body_start, child_head, inner)?;
            Some((inner.as_ref(), next_body))
        }
        AbiShape::Array(inner) => {
            let ArgStep::Index(i) = step else {
                return None;
            };
            let idx = usize::try_from(i).ok()?;
            let array_len = read_abi_usize(args, body_start)?;
            if idx >= array_len {
                return None;
            }
            let elems_base = body_start.checked_add(32)?;
            let elem_head_sz = abi_head_size(inner)?;
            if elems_base.checked_add(elem_head_sz.checked_mul(array_len)?)? > args.len() {
                return None;
            }
            let child_head = elems_base.checked_add(elem_head_sz.checked_mul(idx)?)?;
            let next_body = resolve_child_body(args, elems_base, child_head, inner)?;
            Some((inner.as_ref(), next_body))
        }
        AbiShape::Scalar(_) => None,
    }
}

/// Total head size of a tuple's inline parameter head table (ignoring whether the tuple itself is
/// dynamic, because its members' heads start at its body).
fn abi_head_size_tuple(fields: &[(Option<String>, AbiShape)]) -> Option<usize> {
    let mut total = 0_usize;
    for (_, field) in fields {
        total = total.checked_add(abi_head_size(field)?)?;
    }
    Some(total)
}

/// Decodes `calldata[4..]` strictly according to `shape` at exact `path` and verifies canonical
/// scalar equality against `expected`.
fn matches_arg_at_path(
    calldata: &[u8],
    shape: &AbiShape,
    path: &ArgPath,
    expected: ExpectedArg,
) -> bool {
    let Some(args) = calldata.get(4..) else {
        return false;
    };
    if !matches!(shape, AbiShape::Tuple(_)) || !validate_abi_shape(shape, 0) {
        return false;
    }
    let mut cur_shape = shape;
    let mut body_start = 0_usize;
    let mut stepped = false;
    for step in path.steps() {
        let Some((next_shape, next_body)) = step_abi_container(args, cur_shape, body_start, step)
        else {
            return false;
        };
        cur_shape = next_shape;
        body_start = next_body;
        stepped = true;
    }
    if !stepped {
        return false;
    }
    let AbiShape::Scalar(scalar) = *cur_shape else {
        return false;
    };
    let Some(end) = body_start.checked_add(32) else {
        return false;
    };
    let Some(word) = args.get(body_start..end) else {
        return false;
    };
    match (scalar, expected) {
        (AbiScalar::Uint(bits), ExpectedArg::Uint(target)) => {
            let observed = U256::from_be_slice(word);
            if bits < 256
                && observed
                    .checked_shr(usize::from(bits))
                    .is_some_and(|hi| !hi.is_zero())
            {
                return false;
            }
            observed == target
        }
        (AbiScalar::Address, ExpectedArg::Address(target)) => {
            word.get(..12) == Some([0_u8; 12].as_slice())
                && word.get(12..32) == Some(target.as_slice())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;
    use alloy_sol_types::{SolCall, sol};

    use super::*;

    sol! {
        struct DynamicSwapParams {
            bytes path;
            address recipient;
            uint256 deadline;
            uint256 amountIn;
            uint256 amountOutMinimum;
        }
        struct BatchLeg {
            bytes data;
            uint128 minOut;
        }
        function exactInput(DynamicSwapParams params) external returns (uint256);
        function batchSwap(BatchLeg[] legs) external;
    }

    #[test]
    fn abi_path_decoder_rejects_same_value_in_wrong_argument_slot() {
        let shape = AbiShape::Tuple(vec![
            (
                Some("amountIn".to_owned()),
                AbiShape::Scalar(AbiScalar::Uint(256)),
            ),
            (
                Some("minOut".to_owned()),
                AbiShape::Scalar(AbiScalar::Uint(256)),
            ),
            (
                Some("recipient".to_owned()),
                AbiShape::Scalar(AbiScalar::Address),
            ),
            (
                Some("deadline".to_owned()),
                AbiShape::Scalar(AbiScalar::Uint(256)),
            ),
        ]);
        let holder = address!("00000000000000000000000000000000000000a0");
        let mut calldata = vec![0xaa, 0xbb, 0xcc, 0xdd];
        // amountIn = 95, minOut = 0, recipient = holder, deadline = U256::MAX
        calldata.extend_from_slice(&U256::from(95_u8).to_be_bytes::<32>());
        calldata.extend_from_slice(&U256::ZERO.to_be_bytes::<32>());
        calldata.extend_from_slice(holder.into_word().as_slice());
        calldata.extend_from_slice(&U256::MAX.to_be_bytes::<32>());

        let amount_in_path = ArgPath::new("amountIn").expect("valid path");
        let min_out_path = ArgPath::new("minOut").expect("valid path");
        let deadline_path = ArgPath::new("deadline").expect("valid path");
        let recipient_path = ArgPath::new("recipient").expect("valid path");

        assert!(matches_arg_at_path(
            &calldata,
            &shape,
            &amount_in_path,
            ExpectedArg::Uint(U256::from(95_u8)),
        ));
        assert!(
            !matches_arg_at_path(
                &calldata,
                &shape,
                &min_out_path,
                ExpectedArg::Uint(U256::from(95_u8)),
            ),
            "minOut=0 must NOT pass even though amountIn=95 is another 32-byte word"
        );
        assert!(
            !matches_arg_at_path(
                &calldata,
                &shape,
                &deadline_path,
                ExpectedArg::Uint(U256::from(95_u8)),
            ),
            "deadline=MAX must NOT pass even though amountIn equals the declared value"
        );
        assert!(matches_arg_at_path(
            &calldata,
            &shape,
            &recipient_path,
            ExpectedArg::Address(holder),
        ));
        assert!(
            !matches_arg_at_path(
                &calldata,
                &shape,
                &recipient_path,
                ExpectedArg::Uint(U256::from_be_bytes(holder.into_word().0)),
            ),
            "address scalar must not match Uint bound"
        );
    }

    #[test]
    fn abi_path_decoder_handles_dynamic_structs_and_dynamic_arrays() {
        let holder = address!("00000000000000000000000000000000000000a0");
        let encoded_struct = exactInputCall {
            params: DynamicSwapParams {
                path: vec![0x01, 0x02, 0x03].into(),
                recipient: holder,
                deadline: U256::from(1_794_001_800_u64),
                amountIn: U256::from(1_000_u64),
                amountOutMinimum: U256::from(950_u64),
            },
        }
        .abi_encode();
        let struct_shape = AbiShape::Tuple(vec![(
            Some("params".to_owned()),
            AbiShape::Tuple(vec![
                (Some("path".to_owned()), AbiShape::Scalar(AbiScalar::Bytes)),
                (
                    Some("recipient".to_owned()),
                    AbiShape::Scalar(AbiScalar::Address),
                ),
                (
                    Some("deadline".to_owned()),
                    AbiShape::Scalar(AbiScalar::Uint(256)),
                ),
                (
                    Some("amountIn".to_owned()),
                    AbiShape::Scalar(AbiScalar::Uint(256)),
                ),
                (
                    Some("amountOutMinimum".to_owned()),
                    AbiShape::Scalar(AbiScalar::Uint(256)),
                ),
            ]),
        )]);
        assert!(matches_arg_at_path(
            &encoded_struct,
            &struct_shape,
            &ArgPath::new("params.amountOutMinimum").expect("path"),
            ExpectedArg::Uint(U256::from(950_u64)),
        ));
        assert!(!matches_arg_at_path(
            &encoded_struct,
            &struct_shape,
            &ArgPath::new("params.amountOutMinimum").expect("path"),
            ExpectedArg::Uint(U256::from(1_000_u64)),
        ));
        assert!(matches_arg_at_path(
            &encoded_struct,
            &struct_shape,
            &ArgPath::new("params.recipient").expect("path"),
            ExpectedArg::Address(holder),
        ));

        let encoded_array = batchSwapCall {
            legs: vec![
                BatchLeg {
                    data: vec![0xaa, 0xbb].into(),
                    minOut: 111,
                },
                BatchLeg {
                    data: vec![0xcc, 0xdd, 0xee].into(),
                    minOut: 222,
                },
            ],
        }
        .abi_encode();
        let array_shape = AbiShape::Tuple(vec![(
            Some("legs".to_owned()),
            AbiShape::Array(Box::new(AbiShape::Tuple(vec![
                (Some("data".to_owned()), AbiShape::Scalar(AbiScalar::Bytes)),
                (
                    Some("minOut".to_owned()),
                    AbiShape::Scalar(AbiScalar::Uint(128)),
                ),
            ]))),
        )]);
        assert!(matches_arg_at_path(
            &encoded_array,
            &array_shape,
            &ArgPath::new("legs[1].minOut").expect("path"),
            ExpectedArg::Uint(U256::from(222_u64)),
        ));
        assert!(!matches_arg_at_path(
            &encoded_array,
            &array_shape,
            &ArgPath::new("legs[1].minOut").expect("path"),
            ExpectedArg::Uint(U256::from(111_u64)),
        ));
    }
}
